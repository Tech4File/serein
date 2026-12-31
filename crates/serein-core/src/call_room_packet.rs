//! Bounded packetization for endpoint sender-key room media.
//!
//! A room media frame is one signed group frame (see [`crate::call_room_media`]):
//! `version | sig_len | signature | room_header | ciphertext`. It has **no
//! recipient field**; the hub forwards the same ciphertext to every authorized
//! subscriber of the sender's room track for the epoch.
//!
//! MOQT track aliases are allocated by the relay per subscriber, so every object
//! carries the public room-track header in the clear. This header has only
//! public routing context and is validated against the signed group frame's own
//! authenticated header before the frame is accepted.

use std::collections::BTreeMap;

use crate::call_packet::PacketError;
use crate::call_room_keys::{
    ROOM_FRAME_PREFIX_BYTES, ROOM_FRAME_VERSION, ROOM_SIGNATURE_MAX_BYTES, ROOM_SIGNATURE_MIN_BYTES,
};
use crate::call_room_media::{
    ROOM_FRAME_HEADER_BYTES, ROOM_FRAME_HEADER_SUITE_V2_VERSION, ROOM_FRAME_HEADER_VERSION,
    ROOM_FRAME_TAG_BYTES,
};

/// One fragment object is capped at the same 900-byte datagram budget as 1:1 media.
pub const ROOM_PACKET_MAX_OBJECT_BYTES: usize = 900;
pub const ROOM_PACKET_MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const ROOM_PACKET_MAX_IN_FLIGHT_FRAMES: usize = 4;
pub const ROOM_PACKET_MAX_IN_FLIGHT_BYTES: usize = 4 * 1024 * 1024;
pub const ROOM_PACKET_REASSEMBLY_TTL_MS: u64 = 2_000;
const ROOM_PACKET_MAGIC: &[u8; 4] = b"SRGP";
/// MAGIC(4) | first_object_id(8) | index(2) | count(2) | frame_len(4) | sig_len(1)
const ROOM_PACKET_FIXED_HEADER_BYTES: usize = 21;
/// Largest fragment payload using the maximum allowed signature size.
pub const ROOM_PACKET_MAX_PAYLOAD_BYTES: usize = ROOM_PACKET_MAX_OBJECT_BYTES
    - ROOM_PACKET_FIXED_HEADER_BYTES
    - ROOM_SIGNATURE_MAX_BYTES
    - ROOM_FRAME_HEADER_BYTES;

/// Public room-track header carried inside every media object.
pub const ROOM_MEDIA_OBJECT_MAGIC: &[u8; 4] = b"SRGM";
/// 4 MAGIC | 1 VERSION | 1 MEDIA_KIND | 16 call | 8 epoch | 16 sender | 2 profile.
pub const ROOM_MEDIA_OBJECT_HEADER_BYTES: usize = 48;
pub const ROOM_MEDIA_OBJECT_MAX_BYTES: usize =
    ROOM_MEDIA_OBJECT_HEADER_BYTES + ROOM_PACKET_MAX_OBJECT_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct RoomObjectTrack {
    pub media_kind: u8,
    pub call_id: [u8; 16],
    pub membership_epoch: u64,
    pub sender_device_id: [u8; 16],
    pub codec_profile: u16,
}

impl RoomObjectTrack {
    fn validate(self) -> Result<Self, PacketError> {
        if self.call_id.iter().all(|byte| *byte == 0)
            || self.sender_device_id.iter().all(|byte| *byte == 0)
            || self.membership_epoch == 0
            || !matches!(self.media_kind, 1 | 2)
            || !matches!(self.codec_profile, 1 | 2)
        {
            return Err(PacketError::InvalidFrame);
        }
        Ok(self)
    }
}

/// `track header || encrypted fragment` for one room media object.
pub fn encode_room_media_object(
    track: &RoomObjectTrack,
    fragment: &[u8],
) -> Result<Vec<u8>, PacketError> {
    let track = track.validate()?;
    if fragment.is_empty() || fragment.len() > ROOM_PACKET_MAX_OBJECT_BYTES {
        return Err(PacketError::InvalidFrame);
    }
    let mut object = Vec::with_capacity(ROOM_MEDIA_OBJECT_HEADER_BYTES + fragment.len());
    object.extend_from_slice(ROOM_MEDIA_OBJECT_MAGIC);
    object.push(1);
    object.push(track.media_kind);
    object.extend_from_slice(&track.call_id);
    object.extend_from_slice(&track.membership_epoch.to_be_bytes());
    object.extend_from_slice(&track.sender_device_id);
    object.extend_from_slice(&track.codec_profile.to_be_bytes());
    object.extend_from_slice(fragment);
    Ok(object)
}

pub fn decode_room_media_object(object: &[u8]) -> Result<(RoomObjectTrack, &[u8]), PacketError> {
    if object.len() <= ROOM_MEDIA_OBJECT_HEADER_BYTES
        || object.len() > ROOM_MEDIA_OBJECT_MAX_BYTES
        || object.get(..4) != Some(ROOM_MEDIA_OBJECT_MAGIC)
        || object[4] != 1
    {
        return Err(PacketError::InvalidFrame);
    }
    let media_kind = object[5];
    let call_id: [u8; 16] = object[6..22]
        .try_into()
        .map_err(|_| PacketError::InvalidFrame)?;
    let membership_epoch = u64::from_be_bytes(
        object[22..30]
            .try_into()
            .map_err(|_| PacketError::InvalidFrame)?,
    );
    let sender_device_id: [u8; 16] = object[30..46]
        .try_into()
        .map_err(|_| PacketError::InvalidFrame)?;
    let codec_profile = u16::from_be_bytes([object[46], object[47]]);
    let track = RoomObjectTrack {
        media_kind,
        call_id,
        membership_epoch,
        sender_device_id,
        codec_profile,
    }
    .validate()?;
    let fragment = &object[ROOM_MEDIA_OBJECT_HEADER_BYTES..];
    if fragment.is_empty() || fragment.len() > ROOM_PACKET_MAX_OBJECT_BYTES {
        return Err(PacketError::InvalidFrame);
    }
    let packet = parse_room_fragment(fragment)?;
    // The declared track must agree with the signed frame's authenticated header.
    if packet.header[1] != track.media_kind
        || u16::from_be_bytes([packet.header[2], packet.header[3]]) != track.codec_profile
        || &packet.header[4..20] != track.call_id.as_slice()
        || u64::from_be_bytes(packet.header[20..28].try_into().unwrap()) != track.membership_epoch
        || &packet.header[60..76] != track.sender_device_id.as_slice()
    {
        return Err(PacketError::InvalidFrame);
    }
    Ok((track, fragment))
}

/// Parsed room-fragment metadata. `header` is the signed room frame's fixed
/// authenticated header; `payload` is ciphertext bytes of the frame body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoomPacketFragment<'a> {
    pub header: &'a [u8],
    pub signature: &'a [u8],
    pub sequence: u64,
    pub first_object_id: u64,
    pub part_index: usize,
    pub part_count: usize,
    pub frame_len: usize,
    pub payload: &'a [u8],
}

impl RoomPacketFragment<'_> {
    pub fn object_id(self) -> Option<u64> {
        self.first_object_id.checked_add(self.part_index as u64)
    }
}

pub fn parse_room_fragment(packet: &[u8]) -> Result<RoomPacketFragment<'_>, PacketError> {
    if packet.len() <= ROOM_PACKET_FIXED_HEADER_BYTES + ROOM_FRAME_HEADER_BYTES
        || packet.len() > ROOM_PACKET_MAX_OBJECT_BYTES
        || packet.get(..4) != Some(ROOM_PACKET_MAGIC)
        || (packet[20] as usize) < ROOM_SIGNATURE_MIN_BYTES
        || (packet[20] as usize) > ROOM_SIGNATURE_MAX_BYTES
    {
        return Err(PacketError::InvalidPacket);
    }
    let first_object_id = u64::from_be_bytes(
        packet[4..12]
            .try_into()
            .map_err(|_| PacketError::InvalidPacket)?,
    );
    let index = u16::from_be_bytes(
        packet[12..14]
            .try_into()
            .map_err(|_| PacketError::InvalidPacket)?,
    ) as usize;
    let count = u16::from_be_bytes(
        packet[14..16]
            .try_into()
            .map_err(|_| PacketError::InvalidPacket)?,
    ) as usize;
    let frame_len = u32::from_be_bytes(
        packet[16..20]
            .try_into()
            .map_err(|_| PacketError::InvalidPacket)?,
    ) as usize;
    let signature_len = packet[20] as usize;
    let signature_start = ROOM_PACKET_FIXED_HEADER_BYTES;
    let header_start = signature_start + signature_len;
    let header_end = header_start
        .checked_add(ROOM_FRAME_HEADER_BYTES)
        .ok_or(PacketError::InvalidPacket)?;
    if header_end > packet.len() {
        return Err(PacketError::InvalidPacket);
    }
    let signature = &packet[signature_start..header_start];
    let header = &packet[header_start..header_end];
    if !matches!(
        header[0],
        ROOM_FRAME_HEADER_VERSION | ROOM_FRAME_HEADER_SUITE_V2_VERSION
    ) || !matches!(header[1], 1 | 2)
    {
        return Err(PacketError::InvalidPacket);
    }
    let overhead = ROOM_FRAME_PREFIX_BYTES
        .checked_add(signature_len)
        .and_then(|total| total.checked_add(ROOM_FRAME_HEADER_BYTES))
        .ok_or(PacketError::InvalidPacket)?;
    // `frame_len` covers prefix + signature + room header + encrypted body. The
    // encrypted body includes both AEAD tags and is what was chunked, so the tags
    // must not be subtracted from the reassembly length.
    let declared_body = frame_len
        .checked_sub(overhead)
        .ok_or(PacketError::InvalidPacket)?;
    if declared_body < 2 * ROOM_FRAME_TAG_BYTES + 1 {
        return Err(PacketError::InvalidPacket);
    }
    if frame_len > ROOM_PACKET_MAX_FRAME_BYTES || declared_body == 0 {
        return Err(PacketError::InvalidPacket);
    }
    let expected_count = declared_body.div_ceil(ROOM_PACKET_MAX_PAYLOAD_BYTES);
    if expected_count == 0
        || count != expected_count
        || index >= count
        || first_object_id
            .checked_add(count.saturating_sub(1) as u64)
            .is_none()
    {
        return Err(PacketError::InvalidPacket);
    }
    let offset = index
        .checked_mul(ROOM_PACKET_MAX_PAYLOAD_BYTES)
        .ok_or(PacketError::InvalidPacket)?;
    let expected_payload = declared_body
        .saturating_sub(offset)
        .min(ROOM_PACKET_MAX_PAYLOAD_BYTES);
    let payload = &packet[header_end..];
    if payload.len() != expected_payload {
        return Err(PacketError::InvalidPacket);
    }
    let sequence = u64::from_be_bytes(
        header[76..84]
            .try_into()
            .map_err(|_| PacketError::InvalidPacket)?,
    );
    Ok(RoomPacketFragment {
        header,
        signature,
        sequence,
        first_object_id,
        part_index: index,
        part_count: count,
        frame_len,
        payload,
    })
}

/// Split one signed room frame into fragments. Every fragment carries the
/// signature and authenticated room header so it can be bound to its track
/// before reassembly.
pub fn packetize_room_frame(
    frame: &[u8],
    first_object_id: u64,
) -> Result<Vec<Vec<u8>>, PacketError> {
    if frame.len()
        < ROOM_FRAME_PREFIX_BYTES
            + ROOM_SIGNATURE_MIN_BYTES
            + ROOM_FRAME_HEADER_BYTES
            + 2 * ROOM_FRAME_TAG_BYTES
            + 1
        || frame.len() > ROOM_PACKET_MAX_FRAME_BYTES
        || frame[0] != ROOM_FRAME_VERSION
        || (frame[1] as usize) < ROOM_SIGNATURE_MIN_BYTES
        || (frame[1] as usize) > ROOM_SIGNATURE_MAX_BYTES
    {
        return Err(PacketError::InvalidFrame);
    }
    let signature_len = frame[1] as usize;
    let header_start = ROOM_FRAME_PREFIX_BYTES + signature_len;
    let body_start = header_start + ROOM_FRAME_HEADER_BYTES;
    if body_start + 2 * ROOM_FRAME_TAG_BYTES + 1 > frame.len() {
        return Err(PacketError::InvalidFrame);
    }
    let header = &frame[header_start..body_start];
    if !matches!(
        header[0],
        ROOM_FRAME_HEADER_VERSION | ROOM_FRAME_HEADER_SUITE_V2_VERSION
    ) || !matches!(header[1], 1 | 2)
    {
        return Err(PacketError::InvalidFrame);
    }
    let body = &frame[body_start..];
    let count = body.len().div_ceil(ROOM_PACKET_MAX_PAYLOAD_BYTES);
    if count == 0
        || count > u16::MAX as usize
        || first_object_id
            .checked_add(count.saturating_sub(1) as u64)
            .is_none()
    {
        return Err(PacketError::FrameLimit);
    }
    let mut chunks = Vec::with_capacity(count);
    for (index, chunk) in body.chunks(ROOM_PACKET_MAX_PAYLOAD_BYTES).enumerate() {
        let mut packet = Vec::with_capacity(
            ROOM_PACKET_FIXED_HEADER_BYTES + signature_len + ROOM_FRAME_HEADER_BYTES + chunk.len(),
        );
        packet.extend_from_slice(ROOM_PACKET_MAGIC);
        packet.extend_from_slice(&first_object_id.to_be_bytes());
        packet.extend_from_slice(&(index as u16).to_be_bytes());
        packet.extend_from_slice(&(count as u16).to_be_bytes());
        packet.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        packet.push(signature_len as u8);
        packet.extend_from_slice(&frame[ROOM_FRAME_PREFIX_BYTES..header_start]);
        packet.extend_from_slice(header);
        packet.extend_from_slice(chunk);
        chunks.push(packet);
    }
    Ok(chunks)
}

#[derive(Debug)]
struct PendingRoomFrame {
    signature_len: u8,
    signature: Vec<u8>,
    header: Vec<u8>,
    declared_len: usize,
    part_count: usize,
    first_object_id: u64,
    created_ms: u64,
    parts: Vec<Option<Vec<u8>>>,
}

/// Volatile per-track reassembler for signed room media frames.
#[derive(Debug, Default)]
pub struct RoomPacketReassembler {
    pending: BTreeMap<u64, PendingRoomFrame>,
    buffered_bytes: usize,
}

impl RoomPacketReassembler {
    pub fn push(&mut self, packet: &[u8], now_ms: u64) -> Result<Option<Vec<u8>>, PacketError> {
        self.expire(now_ms);
        let fragment = parse_room_fragment(packet)?;
        let sequence = fragment.sequence;
        if !self.pending.contains_key(&sequence) {
            if self.pending.len() >= ROOM_PACKET_MAX_IN_FLIGHT_FRAMES
                || self.buffered_bytes.saturating_add(fragment.frame_len)
                    > ROOM_PACKET_MAX_IN_FLIGHT_BYTES
            {
                return Err(PacketError::InFlightLimit);
            }
            self.buffered_bytes += fragment.frame_len;
            self.pending.insert(
                sequence,
                PendingRoomFrame {
                    signature_len: fragment.signature.len() as u8,
                    signature: fragment.signature.to_vec(),
                    header: fragment.header.to_vec(),
                    declared_len: fragment.frame_len,
                    part_count: fragment.part_count,
                    first_object_id: fragment.first_object_id,
                    created_ms: now_ms,
                    parts: vec![None; fragment.part_count],
                },
            );
        }
        let pending = self
            .pending
            .get_mut(&sequence)
            .ok_or(PacketError::InvalidPacket)?;
        if pending.declared_len != fragment.frame_len
            || pending.part_count != fragment.part_count
            || pending.first_object_id != fragment.first_object_id
            || pending.header.as_slice() != fragment.header
            || pending.signature.as_slice() != fragment.signature
        {
            self.remove(sequence);
            return Err(PacketError::InvalidPacket);
        }
        match &pending.parts[fragment.part_index] {
            Some(existing) if existing.as_slice() == fragment.payload => return Ok(None),
            Some(_) => {
                self.remove(sequence);
                return Err(PacketError::InvalidPacket);
            }
            None => {}
        }
        pending.parts[fragment.part_index] = Some(fragment.payload.to_vec());
        if pending.parts.iter().any(Option::is_none) {
            return Ok(None);
        }
        let mut frame = Vec::with_capacity(pending.declared_len);
        frame.push(ROOM_FRAME_VERSION);
        frame.push(pending.signature_len);
        frame.extend_from_slice(&pending.signature);
        frame.extend_from_slice(&pending.header);
        for part in &pending.parts {
            frame.extend_from_slice(part.as_deref().ok_or(PacketError::InvalidPacket)?);
        }
        if frame.len() != pending.declared_len
            || frame.len() < ROOM_FRAME_PREFIX_BYTES + ROOM_FRAME_HEADER_BYTES
        {
            self.remove(sequence);
            return Err(PacketError::InvalidPacket);
        }
        self.remove(sequence);
        Ok(Some(frame))
    }

    pub fn expire(&mut self, now_ms: u64) {
        let expired: Vec<u64> = self
            .pending
            .iter()
            .filter_map(|(sequence, pending)| {
                (now_ms.saturating_sub(pending.created_ms) > ROOM_PACKET_REASSEMBLY_TTL_MS)
                    .then_some(*sequence)
            })
            .collect();
        for sequence in expired {
            self.remove(sequence);
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }
    pub fn pending_frames(&self) -> usize {
        self.pending.len()
    }
    pub fn has_pending(&self, sequence: u64) -> bool {
        self.pending.contains_key(&sequence)
    }

    fn remove(&mut self, sequence: u64) {
        if let Some(pending) = self.pending.remove(&sequence) {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(pending.declared_len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call_room_keys::{room_roster_digest, RoomRosterEntry, RoomSenderKeys};
    use crate::call_room_media::{RoomMediaContext, RoomMediaSender};
    use p256::ecdsa::SigningKey;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn context() -> RoomMediaContext {
        let roster = room_roster_digest(&[
            RoomRosterEntry::new([1; 16], [0x61; 32]).unwrap(),
            RoomRosterEntry::new([2; 16], [0x62; 32]).unwrap(),
        ])
        .unwrap();
        RoomMediaContext {
            call_id: [0x41; 16],
            membership_epoch: 5,
            roster_digest: roster,
            sender_device_id: [1; 16],
            media_kind: 1,
            codec_profile: 1,
        }
    }

    fn signed_frame() -> Vec<u8> {
        let keys = RoomSenderKeys::from_bytes([0x11; 32], [0x22; 32]).unwrap();
        let mut sender = RoomMediaSender::new(&keys, context()).unwrap();
        sender.seal(&[0x5a; 2000], &signing_key(0x71)).unwrap()
    }

    #[test]
    fn room_frame_round_trips_through_fragments_and_object_track_header() {
        let frame = signed_frame();
        let packets = packetize_room_frame(&frame, 40).unwrap();
        assert!(packets.len() > 1);
        let track = RoomObjectTrack {
            media_kind: 1,
            call_id: [0x41; 16],
            membership_epoch: 5,
            sender_device_id: [1; 16],
            codec_profile: 1,
        };
        let mut reassembler = RoomPacketReassembler::default();
        let mut completed = None;
        for packet in &packets {
            let header = parse_room_fragment(packet).unwrap();
            let object = encode_room_media_object(&track, packet).unwrap();
            let (decoded, fragment) = decode_room_media_object(&object).unwrap();
            assert_eq!(decoded, track);
            assert_eq!(fragment, packet.as_slice());
            completed = reassembler.push(fragment, 10).unwrap().or(completed);
            assert!(header.object_id().unwrap() >= 40);
        }
        assert_eq!(completed, Some(frame));
        assert_eq!(reassembler.pending_frames(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn a_wrong_track_or_truncated_fragment_is_refused() {
        let frame = signed_frame();
        let packets = packetize_room_frame(&frame, 1).unwrap();
        let track = RoomObjectTrack {
            media_kind: 1,
            call_id: [0x41; 16],
            membership_epoch: 5,
            sender_device_id: [1; 16],
            codec_profile: 1,
        };
        let object = encode_room_media_object(&track, &packets[0]).unwrap();
        let mut mislabeled = object.clone();
        mislabeled[46..48].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            decode_room_media_object(&mislabeled),
            Err(PacketError::InvalidFrame)
        );
        assert!(parse_room_fragment(&packets[0][..packets[0].len() - 1]).is_err());
        let mut wrong_magic = packets[0].clone();
        wrong_magic[0] = b'X';
        assert!(parse_room_fragment(&wrong_magic).is_err());
        // A conflicting header from another fragment is rejected and drops the frame.
        let mut reassembler = RoomPacketReassembler::default();
        assert!(packets.len() > 1);
        assert!(reassembler.push(&packets[0], 1).unwrap().is_none());
        let mut conflicting = packets[1].clone();
        conflicting[ROOM_PACKET_FIXED_HEADER_BYTES + 2] ^= 1;
        assert!(reassembler.push(&conflicting, 2).is_err());
        assert_eq!(reassembler.pending_frames(), 0);
    }
}
