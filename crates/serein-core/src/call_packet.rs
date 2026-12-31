//! Bounded packetization for already-encrypted SCMF frames sent as MOQT objects.
//! Every object carries a unique transport object ID, the authenticated public
//! SCMF route header, and unchanged encrypted body bytes; no media is decrypted.

use std::collections::BTreeMap;
use std::sync::Mutex;

pub const MAX_OBJECT_BYTES: usize = 900;
pub const PACKET_HEADER_BYTES: usize = 20;
pub const SCMF_HEADER_BYTES: usize = 69;
pub const MAX_PACKET_PAYLOAD_BYTES: usize =
    MAX_OBJECT_BYTES - PACKET_HEADER_BYTES - SCMF_HEADER_BYTES;
pub const MAX_ENCRYPTED_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_IN_FLIGHT_FRAMES: usize = 4;
pub const MAX_IN_FLIGHT_BYTES: usize = 4 * 1024 * 1024;
pub const REASSEMBLY_TTL_MS: u64 = 2_000;
const MAGIC: &[u8; 4] = b"SCMP";
const SCMF_MAGIC: &[u8; 4] = b"SCMF";

/// One unencrypted MOQT object datagram is one sealed fragment, so every object carries its
/// own plaintext header ahead of the fragment. Without it a receiver has to *assume* which
/// track an object belongs to: MOQT track aliases are chosen by whoever allocates them, and
/// the relay allocates the subscriber alias, so the alias a publisher stamps on its own
/// datagrams never reaches the far endpoint. The header names the track in terms both
/// endpoints already hold, and is validated by the same code on both sides.
pub const MEDIA_OBJECT_MAGIC: &[u8; 4] = b"SRMO";
/// 4 MAGIC | 1 VERSION | 1 MEDIA_KIND | 16 call_id | 8 membership_epoch (BE)
/// | 16 sender_device_id — exactly 46 bytes.
pub const MEDIA_OBJECT_HEADER_BYTES: usize = 46;
pub const MEDIA_KIND_AUDIO: u8 = 1;
pub const MEDIA_KIND_VIDEO: u8 = 2;
/// Largest object a receiver will accept: the header plus a maximal encrypted fragment.
pub const MAX_MEDIA_OBJECT_BYTES: usize = MEDIA_OBJECT_HEADER_BYTES + MAX_OBJECT_BYTES;

/// Public track identity carried in the clear on every media object.
///
/// Exactly the tuple the relay already authorizes per track; it reveals nothing the relay
/// did not already route on, and it lets a receiver attribute an object to a track before it
/// has seen a track response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MediaObjectTrack {
    pub media_kind: u8,
    pub call_id: [u8; 16],
    pub membership_epoch: u64,
    pub sender_device_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaObjectError {
    InvalidObject,
    InvalidTrack,
}

fn validate_media_track(track: &MediaObjectTrack) -> Result<(), MediaObjectError> {
    if track.call_id.iter().all(|byte| *byte == 0)
        || track.sender_device_id.iter().all(|byte| *byte == 0)
        || track.membership_epoch == 0
        || !matches!(track.media_kind, MEDIA_KIND_AUDIO | MEDIA_KIND_VIDEO)
    {
        return Err(MediaObjectError::InvalidTrack);
    }
    Ok(())
}

/// `track header || encrypted fragment`, bounded so a receiver can frame it before parsing.
pub fn encode_media_object(
    track: &MediaObjectTrack,
    fragment: &[u8],
) -> Result<Vec<u8>, MediaObjectError> {
    validate_media_track(track)?;
    if fragment.is_empty() || fragment.len() > MAX_OBJECT_BYTES {
        return Err(MediaObjectError::InvalidObject);
    }
    let mut object = Vec::with_capacity(MEDIA_OBJECT_HEADER_BYTES + fragment.len());
    object.extend_from_slice(MEDIA_OBJECT_MAGIC);
    object.push(1);
    object.push(track.media_kind);
    object.extend_from_slice(&track.call_id);
    object.extend_from_slice(&track.membership_epoch.to_be_bytes());
    object.extend_from_slice(&track.sender_device_id);
    object.extend_from_slice(fragment);
    Ok(object)
}

/// Parse a media object into its declared track and its still-encrypted fragment.
///
/// Rejects anything that is not exactly one canonical header plus a bounded fragment, so a
/// truncated, padded or unsupported object is refused rather than guessed at.
pub fn decode_media_object(object: &[u8]) -> Result<(MediaObjectTrack, &[u8]), MediaObjectError> {
    if object.len() <= MEDIA_OBJECT_HEADER_BYTES
        || object.len() > MAX_MEDIA_OBJECT_BYTES
        || object.get(..4) != Some(MEDIA_OBJECT_MAGIC)
        || object[4] != 1
    {
        return Err(MediaObjectError::InvalidObject);
    }
    let mut call_id = [0u8; 16];
    call_id.copy_from_slice(&object[6..22]);
    let mut epoch_bytes = [0u8; 8];
    epoch_bytes.copy_from_slice(&object[22..30]);
    let mut sender_device_id = [0u8; 16];
    sender_device_id.copy_from_slice(&object[30..46]);
    let track = MediaObjectTrack {
        media_kind: object[5],
        call_id,
        membership_epoch: u64::from_be_bytes(epoch_bytes),
        sender_device_id,
    };
    validate_media_track(&track).map_err(|_| MediaObjectError::InvalidObject)?;
    let fragment = &object[MEDIA_OBJECT_HEADER_BYTES..];
    if fragment.len() > MAX_OBJECT_BYTES {
        return Err(MediaObjectError::InvalidObject);
    }
    // A declared header must agree with the fragment's own authenticated route header.
    let parsed = parse_fragment(fragment).map_err(|_| MediaObjectError::InvalidObject)?;
    let route = &parsed.frame_header;
    // SCMF layout: 4 MAGIC | 1 VERSION @4 | 1 media kind @5 | 1 flags @6 | 2 reserved @7
    // | 16 call_id @9 | 16 sender @25 | 16 recipient @41 | 8 sequence @57 | 4 plaintext len @65.
    // The epoch is not in the frame header; the relay binds it through the MOQT group id.
    if route.len() != SCMF_HEADER_BYTES
        || route.get(..4) != Some(SCMF_MAGIC)
        || route[5] != track.media_kind
        || route[9..25] != track.call_id
        || route[25..41] != track.sender_device_id
    {
        return Err(MediaObjectError::InvalidObject);
    }
    Ok((track, fragment))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketError {
    InvalidFrame,
    InvalidPacket,
    FrameLimit,
    InFlightLimit,
}

/// Parsed public routing/fragment metadata. `payload` is a borrowed ciphertext
/// body slice; no media decryption is performed here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallPacketFragment<'a> {
    pub frame_header: &'a [u8],
    pub sequence: u64,
    pub first_object_id: u64,
    pub part_index: usize,
    pub part_count: usize,
    pub frame_len: usize,
    pub payload: &'a [u8],
}

impl CallPacketFragment<'_> {
    pub fn object_id(self) -> Option<u64> {
        self.first_object_id.checked_add(self.part_index as u64)
    }
}

/// Parse a fragmented MOQT object and enforce its complete, canonical geometry.
pub fn parse_fragment(packet: &[u8]) -> Result<CallPacketFragment<'_>, PacketError> {
    if packet.len() <= PACKET_HEADER_BYTES + SCMF_HEADER_BYTES
        || packet.len() > MAX_OBJECT_BYTES
        || packet.get(..4) != Some(MAGIC)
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
    let frame_header = &packet[PACKET_HEADER_BYTES..PACKET_HEADER_BYTES + SCMF_HEADER_BYTES];
    validate_scmf_header(frame_header, frame_len).map_err(|_| PacketError::InvalidPacket)?;
    let body_len = frame_len
        .checked_sub(SCMF_HEADER_BYTES)
        .ok_or(PacketError::InvalidPacket)?;
    let expected_count = body_len.div_ceil(MAX_PACKET_PAYLOAD_BYTES);
    if frame_len > MAX_ENCRYPTED_FRAME_BYTES
        || expected_count == 0
        || count != expected_count
        || index >= count
        || first_object_id
            .checked_add(count.saturating_sub(1) as u64)
            .is_none()
    {
        return Err(PacketError::InvalidPacket);
    }
    let offset = index
        .checked_mul(MAX_PACKET_PAYLOAD_BYTES)
        .ok_or(PacketError::InvalidPacket)?;
    let expected_payload_len = body_len
        .saturating_sub(offset)
        .min(MAX_PACKET_PAYLOAD_BYTES);
    let payload = &packet[PACKET_HEADER_BYTES + SCMF_HEADER_BYTES..];
    if payload.len() != expected_payload_len {
        return Err(PacketError::InvalidPacket);
    }
    let sequence = u64::from_be_bytes(
        frame_header[57..65]
            .try_into()
            .map_err(|_| PacketError::InvalidPacket)?,
    );
    Ok(CallPacketFragment {
        frame_header,
        sequence,
        first_object_id,
        part_index: index,
        part_count: count,
        frame_len,
        payload,
    })
}

/// Return the MOQT object ID required by this packet payload.
pub fn object_id_for_packet(packet: &[u8]) -> Result<u64, PacketError> {
    if packet.get(..4) == Some(MAGIC) {
        return parse_fragment(packet)?
            .object_id()
            .ok_or(PacketError::FrameLimit);
    }
    validate_scmf_frame(packet)?;
    Ok(u64::from_be_bytes(
        packet[57..65]
            .try_into()
            .map_err(|_| PacketError::InvalidFrame)?,
    ))
}

#[derive(Debug)]
struct PendingFrame {
    header: [u8; SCMF_HEADER_BYTES],
    declared_len: usize,
    part_count: usize,
    first_object_id: u64,
    received_bytes: usize,
    created_ms: u64,
    parts: Vec<Option<Vec<u8>>>,
}

/// Per-track reassembler. Instantiate one per authorized published/subscribed
/// track; state is volatile and bounded, with no global routing or persistence.
#[derive(Debug, Default)]
pub struct CallPacketReassembler {
    pending: BTreeMap<u64, PendingFrame>,
    buffered_bytes: usize,
}

/// Number of datagram objects required for this encrypted SCMF wire length.
pub fn packet_count_for_frame_len(frame_len: usize) -> Result<usize, PacketError> {
    if !(SCMF_HEADER_BYTES + 32..=MAX_ENCRYPTED_FRAME_BYTES).contains(&frame_len) {
        return Err(PacketError::InvalidFrame);
    }
    Ok((frame_len - SCMF_HEADER_BYTES).div_ceil(MAX_PACKET_PAYLOAD_BYTES))
}

/// Split a validated, already-encrypted SCMF frame into MOQT objects. Every
/// object is wrapped so its MOQT object ID is independent from the encrypted
/// frame sequence and remains unique across recipient-specific ciphertexts.
pub fn packetize_encrypted_frame(
    frame: &[u8],
    first_object_id: u64,
) -> Result<Vec<Vec<u8>>, PacketError> {
    validate_scmf_frame(frame)?;
    let body = &frame[SCMF_HEADER_BYTES..];
    let count = body.len().div_ceil(MAX_PACKET_PAYLOAD_BYTES);
    if count == 0
        || count > u16::MAX as usize
        || first_object_id
            .checked_add(count.saturating_sub(1) as u64)
            .is_none()
    {
        return Err(PacketError::FrameLimit);
    }
    let mut packets = Vec::with_capacity(count);
    for (index, chunk) in body.chunks(MAX_PACKET_PAYLOAD_BYTES).enumerate() {
        let mut packet = Vec::with_capacity(PACKET_HEADER_BYTES + SCMF_HEADER_BYTES + chunk.len());
        packet.extend_from_slice(MAGIC);
        packet.extend_from_slice(&first_object_id.to_be_bytes());
        packet.extend_from_slice(&(index as u16).to_be_bytes());
        packet.extend_from_slice(&(count as u16).to_be_bytes());
        packet.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        packet.extend_from_slice(&frame[..SCMF_HEADER_BYTES]);
        packet.extend_from_slice(chunk);
        packets.push(packet);
    }
    Ok(packets)
}

fn validate_scmf_header(header: &[u8], frame_len: usize) -> Result<(), PacketError> {
    if header.len() != SCMF_HEADER_BYTES
        || header.get(..4) != Some(SCMF_MAGIC)
        || !matches!(header[4], 1 | 2)
        || !matches!(header[5], 1 | 2)
        || header[6] > 1
        || header[7..9] == [0, 0]
        || header[9..25].iter().all(|byte| *byte == 0)
        || header[25..41].iter().all(|byte| *byte == 0)
        || header[41..57].iter().all(|byte| *byte == 0)
        || header[25..41] == header[41..57]
    {
        return Err(PacketError::InvalidFrame);
    }
    let plaintext_len = u32::from_be_bytes(
        header[65..69]
            .try_into()
            .map_err(|_| PacketError::InvalidFrame)?,
    ) as usize;
    if plaintext_len.checked_add(SCMF_HEADER_BYTES + 32) != Some(frame_len) {
        return Err(PacketError::InvalidFrame);
    }
    if header[5] == 1 && plaintext_len > 64 * 1024 {
        return Err(PacketError::InvalidFrame);
    }
    Ok(())
}

fn validate_scmf_frame(frame: &[u8]) -> Result<(), PacketError> {
    if frame.len() < SCMF_HEADER_BYTES + 32 || frame.len() > MAX_ENCRYPTED_FRAME_BYTES {
        return Err(PacketError::InvalidFrame);
    }
    validate_scmf_header(&frame[..SCMF_HEADER_BYTES], frame.len())
}

impl CallPacketReassembler {
    /// Accept a normal one-object frame or a fragment. Returns a complete SCMF
    /// ciphertext frame only after all fragment bytes arrive. `now_ms` must be
    /// monotonic within this instance.
    pub fn push(&mut self, packet: &[u8], now_ms: u64) -> Result<Option<Vec<u8>>, PacketError> {
        self.expire(now_ms);
        let fragment = parse_fragment(packet)?;
        let sequence = fragment.sequence;
        if !self.pending.contains_key(&sequence) {
            if self.pending.len() >= MAX_IN_FLIGHT_FRAMES
                || self.buffered_bytes.saturating_add(fragment.frame_len) > MAX_IN_FLIGHT_BYTES
            {
                return Err(PacketError::InFlightLimit);
            }
            let mut header = [0u8; SCMF_HEADER_BYTES];
            header.copy_from_slice(fragment.frame_header);
            self.buffered_bytes += fragment.frame_len;
            self.pending.insert(
                sequence,
                PendingFrame {
                    header,
                    declared_len: fragment.frame_len,
                    part_count: fragment.part_count,
                    first_object_id: fragment.first_object_id,
                    received_bytes: 0,
                    created_ms: now_ms,
                    parts: vec![None; fragment.part_count],
                },
            );
        }
        let pending = self
            .pending
            .get_mut(&sequence)
            .ok_or(PacketError::InvalidPacket)?;
        if pending.header.as_slice() != fragment.frame_header
            || pending.declared_len != fragment.frame_len
            || pending.part_count != fragment.part_count
            || pending.first_object_id != fragment.first_object_id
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
        pending.received_bytes += fragment.payload.len();
        pending.parts[fragment.part_index] = Some(fragment.payload.to_vec());
        if pending.parts.iter().any(Option::is_none) {
            return Ok(None);
        }
        let mut frame = Vec::with_capacity(pending.declared_len);
        frame.extend_from_slice(&pending.header);
        for part in &pending.parts {
            frame.extend_from_slice(part.as_deref().ok_or(PacketError::InvalidPacket)?);
        }
        if frame.len() != pending.declared_len
            || validate_scmf_frame(&frame).is_err()
            || u64::from_be_bytes(
                frame[57..65]
                    .try_into()
                    .map_err(|_| PacketError::InvalidPacket)?,
            ) != sequence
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
                (now_ms.saturating_sub(pending.created_ms) > REASSEMBLY_TTL_MS).then_some(*sequence)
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

/// Opaque synchronized native/WASM reassembly handle.
pub struct SereinCallPacketReassembler(Mutex<CallPacketReassembler>);

/// Packetize one encrypted frame beginning at a caller-supplied per-track MOQT
/// object ID into `u64_be object_id || u16_be packet_length || packet_bytes` records. Returns bytes written or a
/// negative error (`-1` invalid input, `-3` size, `-5` output too small).
///
/// # Safety
/// Non-null pointers must reference valid buffers of the supplied lengths; the
/// frame and output regions must not overlap.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_packetize(
    frame: *const u8,
    frame_len: usize,
    first_object_id: u64,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if frame.is_null() || output.is_null() || frame_len < SCMF_HEADER_BYTES + 32 {
        return -1;
    }
    if frame_len > MAX_ENCRYPTED_FRAME_BYTES {
        return -3;
    }
    let frame = unsafe { std::slice::from_raw_parts(frame, frame_len) };
    let packets = match packetize_encrypted_frame(frame, first_object_id) {
        Ok(value) => value,
        Err(PacketError::FrameLimit) => return -3,
        Err(_) => return -1,
    };
    let required = packets
        .iter()
        .try_fold(0usize, |total, packet| total.checked_add(10 + packet.len()));
    let Some(required) = required else { return -3 };
    if output_capacity < required {
        return -5;
    }
    let output = unsafe { std::slice::from_raw_parts_mut(output, required) };
    let mut cursor = 0usize;
    for packet in packets {
        let object_id = if packet.get(..4) == Some(MAGIC) {
            match parse_fragment(&packet)
                .and_then(|fragment| fragment.object_id().ok_or(PacketError::FrameLimit))
            {
                Ok(value) => value,
                Err(_) => return -3,
            }
        } else {
            match frame[57..65].try_into() {
                Ok(bytes) => u64::from_be_bytes(bytes),
                Err(_) => return -3,
            }
        };
        let Ok(length) = u16::try_from(packet.len()) else {
            return -3;
        };
        output[cursor..cursor + 8].copy_from_slice(&object_id.to_be_bytes());
        cursor += 8;
        output[cursor..cursor + 2].copy_from_slice(&length.to_be_bytes());
        cursor += 2;
        output[cursor..cursor + packet.len()].copy_from_slice(&packet);
        cursor += packet.len();
    }
    cursor as isize
}

/// Rewrite already-packetized fragments into wire objects for one track.
///
/// # Why this exists
/// A publisher builds `SCMP` fragments without knowing which MOQT objects will carry them, and
/// the far endpoint needs the public track header *inside* every object it receives: the MOQT
/// track alias is allocated by whoever publishes the subscription, so the alias a publisher
/// stamps never reaches the subscriber. This call takes the packetization output verbatim
/// (`u64_be object_id || u16_be length || packet`) and emits
/// `u64_be object_id || u16_be object_length || SRMO header || packet` records, applying the
/// track header once, in the shared core, instead of in each host. `object_length` counts the
/// header plus the fragment, because that is the wire object a host publishes.
///
/// Returns bytes written or a negative error (`-1` invalid input, `-3` size, `-5` output too
/// small). An empty `records` input writes nothing and returns 0.
///
/// # Safety
/// Non-null pointers must reference valid buffers of the supplied lengths; the record and
/// output regions must not overlap.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_media_objects_encode(
    records: *const u8,
    records_len: usize,
    media_kind: u8,
    call_id: *const u8,
    membership_epoch: u64,
    sender_device_id: *const u8,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if records.is_null() || call_id.is_null() || sender_device_id.is_null() || output.is_null() {
        return -1;
    }
    if records_len == 0 {
        return 0;
    }
    let records = unsafe { std::slice::from_raw_parts(records, records_len) };
    let mut call_bytes = [0u8; 16];
    call_bytes.copy_from_slice(unsafe { std::slice::from_raw_parts(call_id, 16) });
    let mut sender_bytes = [0u8; 16];
    sender_bytes.copy_from_slice(unsafe { std::slice::from_raw_parts(sender_device_id, 16) });
    let track = MediaObjectTrack {
        media_kind,
        call_id: call_bytes,
        membership_epoch,
        sender_device_id: sender_bytes,
    };
    if validate_media_track(&track).is_err() {
        return -1;
    }
    let mut required = 0usize;
    let mut cursor = 0usize;
    while cursor < records_len {
        if cursor + 10 > records_len {
            return -1;
        }
        let length = usize::from(u16::from_be_bytes([
            records[cursor + 8],
            records[cursor + 9],
        ]));
        cursor += 10;
        if !(PACKET_HEADER_BYTES + SCMF_HEADER_BYTES + 1..=MAX_OBJECT_BYTES).contains(&length)
            || cursor + length > records_len
        {
            return -1;
        }
        let Some(total) = required.checked_add(10 + MEDIA_OBJECT_HEADER_BYTES + length) else {
            return -3;
        };
        required = total;
        cursor += length;
    }
    if output_capacity < required {
        return -5;
    }
    let output = unsafe { std::slice::from_raw_parts_mut(output, required) };
    let header = match encode_media_object(&track, &[0u8; 1]) {
        Ok(object) => object[..MEDIA_OBJECT_HEADER_BYTES].to_vec(),
        Err(_) => return -1,
    };
    let mut source = 0usize;
    let mut write = 0usize;
    while source < records_len {
        let length = usize::from(u16::from_be_bytes([
            records[source + 8],
            records[source + 9],
        ]));
        output[write..write + 8].copy_from_slice(&records[source..source + 8]);
        // The record length covers the object the companion will publish: the public track
        // header plus the fragment, not the bare fragment.
        let object_len = match u16::try_from(MEDIA_OBJECT_HEADER_BYTES + length) {
            Ok(value) => value,
            Err(_) => return -3,
        };
        output[write + 8..write + 10].copy_from_slice(&object_len.to_be_bytes());
        write += 10;
        output[write..write + MEDIA_OBJECT_HEADER_BYTES].copy_from_slice(&header);
        write += MEDIA_OBJECT_HEADER_BYTES;
        output[write..write + length].copy_from_slice(&records[source + 10..source + 10 + length]);
        write += length;
        source += 10 + length;
    }
    write as isize
}

/// Validate a received public media object against the exact subscribed track and
/// copy its encrypted fragment. This keeps native adapters from parsing routing
/// metadata independently; the reassembler and media session still authenticate it.
///
/// # Safety
/// Pointers must reference valid, non-overlapping regions of their stated sizes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_media_object_extract(
    object: *const u8,
    object_len: usize,
    media_kind: u8,
    call_id: *const u8,
    membership_epoch: u64,
    sender_device_id: *const u8,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if object.is_null()
        || call_id.is_null()
        || sender_device_id.is_null()
        || output.is_null()
        || object_len > MAX_MEDIA_OBJECT_BYTES
    {
        return -1;
    }
    let data = unsafe { std::slice::from_raw_parts(object, object_len) };
    let (track, fragment) = match decode_media_object(data) {
        Ok(v) => v,
        Err(_) => return -1,
    };
    let expected_call = unsafe { std::slice::from_raw_parts(call_id, 16) };
    let expected_sender = unsafe { std::slice::from_raw_parts(sender_device_id, 16) };
    if track.media_kind != media_kind
        || track.call_id != expected_call
        || track.membership_epoch != membership_epoch
        || track.sender_device_id != expected_sender
    {
        return -1;
    }
    if capacity < fragment.len() {
        return -5;
    }
    unsafe { std::ptr::copy_nonoverlapping(fragment.as_ptr(), output, fragment.len()) };
    fragment.len() as isize
}

#[no_mangle]
pub extern "C" fn serein_core_call_packet_reassembler_new() -> *mut SereinCallPacketReassembler {
    Box::into_raw(Box::new(SereinCallPacketReassembler(Mutex::new(
        CallPacketReassembler::default(),
    ))))
}

/// Push one object datagram. Returns 0 while incomplete, completed frame length
/// on completion, or negative error (`-1` invalid, `-2` poisoned, `-3` bounded
/// capacity exceeded, `-4` output too small).
///
/// # Safety
/// `handle` must be live; non-null buffers must be valid and non-overlapping.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_packet_reassembler_push(
    handle: *mut SereinCallPacketReassembler,
    packet: *const u8,
    packet_len: usize,
    object_id: u64,
    now_ms: u64,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if handle.is_null()
        || packet.is_null()
        || output.is_null()
        || packet_len < PACKET_HEADER_BYTES + SCMF_HEADER_BYTES + 1
    {
        return -1;
    }
    if packet_len > MAX_OBJECT_BYTES {
        return -1;
    }
    let packet = unsafe { std::slice::from_raw_parts(packet, packet_len) };
    if object_id_for_packet(packet).ok() != Some(object_id) {
        return -1;
    }
    let declared_len = if packet.get(..4) == Some(MAGIC) {
        u32::from_be_bytes(match packet[16..20].try_into() {
            Ok(value) => value,
            Err(_) => return -1,
        }) as usize
    } else {
        packet_len
    };
    if declared_len > MAX_ENCRYPTED_FRAME_BYTES {
        return -3;
    }
    if output_capacity < declared_len {
        return -4;
    }
    let handle = unsafe { &*handle };
    let mut state = match handle.0.lock() {
        Ok(value) => value,
        Err(_) => return -2,
    };
    let frame = match state.push(packet, now_ms) {
        Ok(Some(frame)) => frame,
        Ok(None) => return 0,
        Err(PacketError::InFlightLimit | PacketError::FrameLimit) => return -3,
        Err(_) => return -1,
    };
    unsafe {
        std::ptr::copy_nonoverlapping(frame.as_ptr(), output, frame.len());
    }
    frame.len() as isize
}

/// Release a call packet reassembler.
///
/// # Safety
/// A non-null `handle` must be a live pointer returned by
/// `serein_core_call_packet_reassembler_new`. It must not be in use or used after this call.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_packet_reassembler_free(
    handle: *mut SereinCallPacketReassembler,
) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(length: usize, sequence: u64) -> Vec<u8> {
        let mut bytes = vec![0x5a; length];
        bytes[..4].copy_from_slice(SCMF_MAGIC);
        bytes[4] = 1;
        bytes[5] = 2;
        bytes[6] = 0;
        bytes[7..9].copy_from_slice(&1u16.to_be_bytes());
        bytes[9..25].fill(1);
        bytes[25..41].fill(2);
        bytes[41..57].fill(3);
        bytes[57..65].copy_from_slice(&sequence.to_be_bytes());
        bytes[65..69].copy_from_slice(&((length - 101) as u32).to_be_bytes());
        bytes
    }

    /// The call id and sender the test frame itself carries (see `frame`).
    fn object_header() -> ([u8; 16], [u8; 16]) {
        ([1u8; 16], [2u8; 16])
    }

    #[test]
    fn c_abi_object_encoding_adds_the_public_track_header_to_every_fragment() {
        let original = frame(5_000, 12);
        let body_len = original.len() - SCMF_HEADER_BYTES;
        let count = body_len.div_ceil(MAX_PACKET_PAYLOAD_BYTES);
        let mut records =
            vec![0u8; body_len + count * (PACKET_HEADER_BYTES + SCMF_HEADER_BYTES + 10)];
        let written = unsafe {
            serein_core_call_packetize(
                original.as_ptr(),
                original.len(),
                400,
                records.as_mut_ptr(),
                records.len(),
            )
        };
        assert!(written > 0);
        let records = &records[..written as usize];
        let (call_id, sender) = object_header();
        let mut output = vec![0u8; MAX_MEDIA_OBJECT_BYTES * 8];
        let encoded = unsafe {
            serein_core_call_media_objects_encode(
                records.as_ptr(),
                records.len(),
                MEDIA_KIND_VIDEO,
                call_id.as_ptr(),
                5,
                sender.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert!(encoded > 0);
        let encoded = &output[..encoded as usize];
        // Every record keeps its object id, gains the 46-byte header, and decodes back to the
        // exact relay geometry the media plane authorizes.
        let mut cursor = 0usize;
        let mut objects = 0usize;
        while cursor < encoded.len() {
            let object_id = u64::from_be_bytes(encoded[cursor..cursor + 8].try_into().unwrap());
            let length = usize::from(u16::from_be_bytes([
                encoded[cursor + 8],
                encoded[cursor + 9],
            ]));
            cursor += 10;
            let object = &encoded[cursor..cursor + length];
            let (track, fragment) = decode_media_object(object).unwrap();
            assert_eq!(track.media_kind, MEDIA_KIND_VIDEO);
            assert_eq!(track.call_id, call_id);
            assert_eq!(track.membership_epoch, 5);
            assert_eq!(track.sender_device_id, sender);
            assert_eq!(
                parse_fragment(fragment).unwrap().object_id(),
                Some(object_id)
            );
            objects += 1;
            cursor += length;
        }
        assert_eq!(objects, count);
        assert!(objects > 1);
    }

    #[test]
    fn c_abi_object_encoding_refuses_too_small_output_and_bad_track_headers() {
        let original = frame(2_000, 4);
        let packets = packetize_encrypted_frame(&original, 10).unwrap();
        let mut records = Vec::new();
        for (index, packet) in packets.iter().enumerate() {
            records.extend_from_slice(&(10 + index as u64).to_be_bytes());
            records.extend_from_slice(&(packet.len() as u16).to_be_bytes());
            records.extend_from_slice(packet);
        }
        let (call_id, sender) = object_header();
        let mut small = vec![0u8; 8];
        assert_eq!(
            unsafe {
                serein_core_call_media_objects_encode(
                    records.as_ptr(),
                    records.len(),
                    MEDIA_KIND_AUDIO,
                    call_id.as_ptr(),
                    1,
                    sender.as_ptr(),
                    small.as_mut_ptr(),
                    small.len(),
                )
            },
            -5
        );
        let mut output = vec![0u8; MAX_MEDIA_OBJECT_BYTES * 8];
        // A header that disagrees with the fragments is accepted by the encoder but is then
        // refused by decode, which is what stops a publisher labelling one track as another.
        let mut wrong_sender = sender;
        wrong_sender[0] ^= 0xff;
        let mismatched = unsafe {
            serein_core_call_media_objects_encode(
                records.as_ptr(),
                records.len(),
                MEDIA_KIND_VIDEO,
                call_id.as_ptr(),
                1,
                wrong_sender.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert!(mismatched > 0);
        let object_start = 10;
        let object_len = usize::from(u16::from_be_bytes([
            output[object_start - 2],
            output[object_start - 1],
        ]));
        assert!(decode_media_object(&output[object_start..object_start + object_len]).is_err());
        assert_eq!(
            unsafe {
                serein_core_call_media_objects_encode(
                    records.as_ptr(),
                    records.len(),
                    MEDIA_KIND_VIDEO + 9,
                    call_id.as_ptr(),
                    1,
                    sender.as_ptr(),
                    output.as_mut_ptr(),
                    output.len(),
                )
            },
            -1
        );
        // A truncated record list is refused rather than half-encoded.
        assert_eq!(
            unsafe {
                serein_core_call_media_objects_encode(
                    records.as_ptr(),
                    records.len() - 1,
                    MEDIA_KIND_VIDEO,
                    call_id.as_ptr(),
                    1,
                    sender.as_ptr(),
                    output.as_mut_ptr(),
                    output.len(),
                )
            },
            -1
        );
    }

    #[test]
    fn packetize_and_reassemble_out_of_order_with_idempotent_duplicates() {
        let original = frame(20_000, 29);
        let packets = packetize_encrypted_frame(&original, 700).unwrap();
        assert!(packets
            .iter()
            .all(|packet| packet.len() <= MAX_OBJECT_BYTES));
        let parts = packets
            .iter()
            .map(|packet| parse_fragment(packet).unwrap().part_count)
            .collect::<Vec<_>>();
        assert!(parts.iter().all(|count| *count == packets.len()));
        let mut reassembler = CallPacketReassembler::default();
        assert_eq!(reassembler.push(&packets[0], 1).unwrap(), None);
        assert_eq!(reassembler.push(&packets[0], 2).unwrap(), None);
        let mut result = None;
        for packet in packets[1..].iter().rev() {
            result = reassembler.push(packet, 3).unwrap().or(result);
        }
        assert_eq!(result, Some(original));
        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.pending_frames(), 0);
    }

    #[test]
    fn small_frames_use_the_same_independent_id_envelope() {
        let original = frame(700, 7);
        let packets = packetize_encrypted_frame(&original, 700).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(parse_fragment(&packets[0]).unwrap().object_id(), Some(700));
        assert_eq!(
            CallPacketReassembler::default()
                .push(&packets[0], 0)
                .unwrap(),
            Some(original)
        );
    }

    #[test]
    fn bounds_memory_and_expires_incomplete_frames() {
        let packets = packetize_encrypted_frame(&frame(100_000, 7), 800).unwrap();
        let mut reassembler = CallPacketReassembler::default();
        assert_eq!(reassembler.push(&packets[0], 5).unwrap(), None);
        assert_eq!(reassembler.pending_frames(), 1);
        reassembler.expire(5 + REASSEMBLY_TTL_MS + 1);
        assert_eq!(reassembler.pending_frames(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn c_abi_packetization_and_reassembly_share_the_bounded_wire_format() {
        let original = frame(5_000, 91);
        let body_len = original.len() - SCMF_HEADER_BYTES;
        let count = body_len.div_ceil(MAX_PACKET_PAYLOAD_BYTES);
        let mut records =
            vec![0u8; body_len + count * (PACKET_HEADER_BYTES + SCMF_HEADER_BYTES + 10)];
        let written = unsafe {
            serein_core_call_packetize(
                original.as_ptr(),
                original.len(),
                9_000,
                records.as_mut_ptr(),
                records.len(),
            )
        };
        assert!(written > 0);
        records.truncate(written as usize);
        let handle = serein_core_call_packet_reassembler_new();
        assert!(!handle.is_null());
        let mut output = vec![0u8; original.len()];
        let mut offset = 0usize;
        let mut completed = None;
        while offset < records.len() {
            let object_id = u64::from_be_bytes(records[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let size = u16::from_be_bytes([records[offset], records[offset + 1]]) as usize;
            offset += 2;
            let packet = &records[offset..offset + size];
            let expected_id = parse_fragment(packet).unwrap().object_id().unwrap();
            assert_eq!(object_id, expected_id);
            if offset == 10 {
                let wrong = unsafe {
                    serein_core_call_packet_reassembler_push(
                        handle,
                        packet.as_ptr(),
                        size,
                        object_id.wrapping_add(1),
                        100,
                        output.as_mut_ptr(),
                        output.len(),
                    )
                };
                assert_eq!(wrong, -1);
            }
            let result = unsafe {
                serein_core_call_packet_reassembler_push(
                    handle,
                    packet.as_ptr(),
                    size,
                    object_id,
                    100,
                    output.as_mut_ptr(),
                    output.len(),
                )
            };
            if result > 0 {
                completed = Some(result as usize);
            }
            assert!(result >= 0);
            offset += size;
        }
        assert_eq!(completed, Some(original.len()));
        assert_eq!(output, original);
        unsafe {
            serein_core_call_packet_reassembler_free(handle);
        }
    }

    #[test]
    fn rejects_corrupt_fragment_geometry_and_conflicting_route_headers() {
        let packets = packetize_encrypted_frame(&frame(2_000, 11), 900).unwrap();
        let mut malformed = packets[0].clone();
        malformed[15] = malformed[15].wrapping_add(1);
        assert_eq!(
            CallPacketReassembler::default().push(&malformed, 0),
            Err(PacketError::InvalidPacket)
        );
        let mut conflicting = packets.clone();
        conflicting[1][PACKET_HEADER_BYTES + 9] ^= 1;
        let mut reassembler = CallPacketReassembler::default();
        assert!(reassembler.push(&conflicting[0], 0).unwrap().is_none());
        assert_eq!(
            reassembler.push(&conflicting[1], 0),
            Err(PacketError::InvalidPacket)
        );
        assert_eq!(reassembler.pending_frames(), 0);
    }
}

#[cfg(test)]
mod media_object_tests {
    use super::*;

    fn ciphertext(media_kind: u8, call: [u8; 16], sender: [u8; 16]) -> Vec<u8> {
        let mut frame = vec![0u8; 101];
        frame[..4].copy_from_slice(b"SCMF");
        frame[4] = 1;
        frame[5] = media_kind;
        frame[7..9].copy_from_slice(&1u16.to_be_bytes());
        frame[9..25].copy_from_slice(&call);
        frame[25..41].copy_from_slice(&sender);
        frame[41..57].copy_from_slice(&[0x77u8; 16]);
        frame[57..65].copy_from_slice(&17u64.to_be_bytes());
        frame[65..69].copy_from_slice(&0u32.to_be_bytes());
        frame
    }

    #[test]
    fn a_media_object_round_trips_and_is_bound_to_its_declared_track() {
        let track = MediaObjectTrack {
            media_kind: MEDIA_KIND_AUDIO,
            call_id: [0x11; 16],
            membership_epoch: 9,
            sender_device_id: [0x22; 16],
        };
        let fragment = packetize_encrypted_frame(&ciphertext(1, [0x11; 16], [0x22; 16]), 40)
            .unwrap()
            .remove(0);
        let object = encode_media_object(&track, &fragment).unwrap();
        assert_eq!(object.len(), MEDIA_OBJECT_HEADER_BYTES + fragment.len());
        assert_eq!(object.get(..4), Some(MEDIA_OBJECT_MAGIC.as_slice()));
        let (declared, body) = decode_media_object(&object).unwrap();
        assert_eq!(declared, track);
        assert_eq!(body, fragment.as_slice());

        // A declared track that disagrees with the fragment's own authenticated header is
        // refused, in either direction, rather than decoded into the wrong pipeline.
        let mut wrong_kind = track;
        wrong_kind.media_kind = MEDIA_KIND_VIDEO;
        assert_eq!(
            encode_media_object(&wrong_kind, &fragment)
                .map(|object| decode_media_object(&object).is_ok()),
            Ok(false)
        );
        let mut wrong_sender = track;
        wrong_sender.sender_device_id = [0x33; 16];
        assert_eq!(
            decode_media_object(&encode_media_object(&wrong_sender, &fragment).unwrap()),
            Err(MediaObjectError::InvalidObject)
        );
        let mut wrong_call = track;
        wrong_call.call_id = [0x44; 16];
        assert!(
            decode_media_object(&encode_media_object(&wrong_call, &fragment).unwrap()).is_err()
        );
    }

    #[test]
    fn native_ffi_extracts_only_the_exact_track_for_encrypted_audio() {
        use crate::call_media::{CallMediaContext, CallMediaSession, MediaKind};
        for profile in [1, 2] {
            let context = CallMediaContext {
                call_id: [17; 16],
                sender_device_id: [34; 16],
                recipient_device_id: [51; 16],
                direction: 0,
                media_kind: MediaKind::Audio,
                codec_profile: profile,
            };
            let mut tx = CallMediaSession::new(&[1; 32], &[2; 32], context).unwrap();
            let mut rx = CallMediaSession::new(&[1; 32], &[2; 32], context).unwrap();
            let raw = if profile == 2 {
                vec![0x35; 640]
            } else {
                vec![0x57; 100]
            };
            let encrypted = tx.encrypt(&raw).unwrap();
            let packets = packetize_encrypted_frame(&encrypted, 7).unwrap();
            let track = MediaObjectTrack {
                media_kind: 1,
                call_id: context.call_id,
                membership_epoch: 9,
                sender_device_id: context.sender_device_id,
            };
            let mut reassembler = CallPacketReassembler::default();
            let mut complete = None;
            for packet in packets.iter() {
                let object = encode_media_object(&track, packet).unwrap();
                let mut out = [0u8; 900];
                let n = unsafe {
                    serein_core_call_media_object_extract(
                        object.as_ptr(),
                        object.len(),
                        1,
                        track.call_id.as_ptr(),
                        9,
                        track.sender_device_id.as_ptr(),
                        out.as_mut_ptr(),
                        out.len(),
                    )
                };
                assert_eq!(n as usize, packet.len());
                assert_eq!(&out[..n as usize], packet.as_slice());
                assert_eq!(
                    unsafe {
                        serein_core_call_media_object_extract(
                            object.as_ptr(),
                            object.len(),
                            1,
                            track.call_id.as_ptr(),
                            10,
                            track.sender_device_id.as_ptr(),
                            out.as_mut_ptr(),
                            out.len(),
                        )
                    },
                    -1
                );
                complete = reassembler.push(&out[..n as usize], 1).unwrap();
            }
            assert_eq!(rx.decrypt(&complete.unwrap()).unwrap(), raw);
        }
    }

    #[test]
    fn malformed_media_objects_are_refused_rather_than_guessed() {
        let track = MediaObjectTrack {
            media_kind: MEDIA_KIND_VIDEO,
            call_id: [0x55; 16],
            membership_epoch: 3,
            sender_device_id: [0x66; 16],
        };
        let fragment = packetize_encrypted_frame(&ciphertext(2, [0x55; 16], [0x66; 16]), 1)
            .unwrap()
            .remove(0);
        let good = encode_media_object(&track, &fragment).unwrap();

        assert_eq!(
            decode_media_object(&[]),
            Err(MediaObjectError::InvalidObject)
        );
        assert_eq!(
            decode_media_object(&good[..MEDIA_OBJECT_HEADER_BYTES]),
            Err(MediaObjectError::InvalidObject)
        );
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            decode_media_object(&bad_magic),
            Err(MediaObjectError::InvalidObject)
        );
        let mut bad_version = good.clone();
        bad_version[4] = 2;
        assert_eq!(
            decode_media_object(&bad_version),
            Err(MediaObjectError::InvalidObject)
        );
        let mut bad_kind = good.clone();
        bad_kind[5] = 3;
        assert_eq!(
            decode_media_object(&bad_kind),
            Err(MediaObjectError::InvalidObject)
        );
        let mut zero_call = good.clone();
        zero_call[6..22].fill(0);
        assert_eq!(
            decode_media_object(&zero_call),
            Err(MediaObjectError::InvalidObject)
        );
        let mut zero_epoch = good.clone();
        zero_epoch[22..30].fill(0);
        assert_eq!(
            decode_media_object(&zero_epoch),
            Err(MediaObjectError::InvalidObject)
        );
        // A trailing byte changes nothing about the declared track but must still be refused,
        // because the fragment length is part of the object's canonical geometry.
        let mut padded = good.clone();
        padded.push(0);
        assert_eq!(
            decode_media_object(&padded),
            Err(MediaObjectError::InvalidObject)
        );
        assert_eq!(
            encode_media_object(&track, &[]),
            Err(MediaObjectError::InvalidObject),
            "an empty object is not a media object"
        );
        assert_eq!(
            encode_media_object(&track, &vec![0u8; MAX_OBJECT_BYTES + 1]),
            Err(MediaObjectError::InvalidObject)
        );
    }
}
