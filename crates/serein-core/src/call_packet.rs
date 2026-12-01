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
        || header[4] != 1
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
