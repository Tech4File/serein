//! Protected QUIC v1 Handshake and 1-RTT packet codecs using TLS-provided keys.
//! Connection state, packet-number spaces, retransmission, sockets and flow control remain separate.
use rustls::quic::{DirectionalKeys, PacketKey};
use serein_core::quic::packet::MAX_UDP_PAYLOAD_BYTES;
use serein_core::quic::{
    decode_frames, encode_frames, packet_number_width, parse_long_header, parse_short_header,
    reconstruct_packet_number, truncate_packet_number, Frame, FrameEncodeError, FrameParseError,
    LongHeader, LongPacketType, PacketHeaderError, PacketNumberError, VarIntError, QUIC_V1_VERSION,
};
use serein_core::quic_crypto::{
    decode_v1_initial_packet, DecodedInitialPacket, InitialKeys, InitialPacketError,
};

const MAX_CID: usize = 20;
const MAX_FRAMES: usize = 256;
const MAX_FRAME_BYTES: usize = 60 * 1024;
pub const PACKET_REPLAY_WINDOW_BITS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayError {
    Duplicate,
    TooOld,
    PacketNumberOutOfRange,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacketError {
    Header(PacketHeaderError),
    Initial(InitialPacketError),
    FrameParse(FrameParseError),
    FrameEncode(FrameEncodeError),
    PacketNumber(PacketNumberError),
    Replay(ReplayError),
    VarInt(VarIntError),
    InvalidPacketType,
    InvalidConnectionId,
    ForbiddenFrame,
    TooLarge,
    Crypto,
}
impl From<PacketHeaderError> for PacketError {
    fn from(e: PacketHeaderError) -> Self {
        Self::Header(e)
    }
}
impl From<InitialPacketError> for PacketError {
    fn from(e: InitialPacketError) -> Self {
        Self::Initial(e)
    }
}
impl From<FrameParseError> for PacketError {
    fn from(e: FrameParseError) -> Self {
        Self::FrameParse(e)
    }
}
impl From<FrameEncodeError> for PacketError {
    fn from(e: FrameEncodeError) -> Self {
        Self::FrameEncode(e)
    }
}
impl From<PacketNumberError> for PacketError {
    fn from(e: PacketNumberError) -> Self {
        Self::PacketNumber(e)
    }
}
impl From<VarIntError> for PacketError {
    fn from(e: VarIntError) -> Self {
        Self::VarInt(e)
    }
}
impl core::fmt::Display for PacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Header(e) => e.fmt(f),
            Self::Initial(e) => e.fmt(f),
            Self::FrameParse(e) => e.fmt(f),
            Self::FrameEncode(e) => e.fmt(f),
            Self::PacketNumber(e) => e.fmt(f),
            Self::Replay(e) => write!(f, "QUIC replay rejected: {e:?}"),
            Self::VarInt(e) => e.fmt(f),
            Self::InvalidPacketType => f.write_str("unexpected QUIC packet type"),
            Self::InvalidConnectionId => f.write_str("invalid QUIC connection ID"),
            Self::ForbiddenFrame => f.write_str("frame forbidden in QUIC packet space"),
            Self::TooLarge => f.write_str("QUIC packet exceeds datagram limit"),
            Self::Crypto => f.write_str("QUIC packet protection failed"),
        }
    }
}
impl std::error::Error for PacketError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedHandshake {
    pub destination_connection_id: Vec<u8>,
    pub source_connection_id: Vec<u8>,
    pub packet_number: u64,
    pub frames: Vec<Frame>,
    /// Authenticated replay-window duplicate or too-old packet. The endpoint
    /// may acknowledge it, but must not dispatch its frames a second time.
    pub replayed: bool,
    pub consumed: usize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedOneRtt {
    pub destination_connection_id: Vec<u8>,
    pub packet_number: u64,
    pub frames: Vec<Frame>,
    /// Authenticated replay-window duplicate or too-old packet. The endpoint
    /// may acknowledge it, but must not dispatch its frames a second time.
    pub replayed: bool,
    pub consumed: usize,
}

/// Fixed-size receive replay bitmap. Use an independent instance for each QUIC packet-number space.
pub struct PacketNumberWindow {
    largest: Option<u64>,
    bitmap: [u64; PACKET_REPLAY_WINDOW_BITS / 64],
}
impl Default for PacketNumberWindow {
    fn default() -> Self {
        Self::new()
    }
}
impl PacketNumberWindow {
    pub fn new() -> Self {
        Self {
            largest: None,
            bitmap: [0; PACKET_REPLAY_WINDOW_BITS / 64],
        }
    }
    pub fn largest_received(&self) -> Option<u64> {
        self.largest
    }
    /// Call only after packet AEAD authentication.
    pub fn record(&mut self, pn: u64) -> Result<(), ReplayError> {
        if pn > serein_core::quic::MAX_QUIC_PACKET_NUMBER {
            return Err(ReplayError::PacketNumberOutOfRange);
        }
        let Some(largest) = self.largest else {
            self.largest = Some(pn);
            self.bitmap[0] = 1;
            return Ok(());
        };
        if pn > largest {
            let advance = usize::try_from(pn - largest).unwrap_or(usize::MAX);
            if advance >= PACKET_REPLAY_WINDOW_BITS {
                self.bitmap.fill(0)
            } else {
                let words = advance / 64;
                let bits = advance % 64;
                let old = self.bitmap;
                self.bitmap.fill(0);
                for target in (words..self.bitmap.len()).rev() {
                    let source = target - words;
                    self.bitmap[target] |= old[source] << bits;
                    if bits != 0 && source > 0 {
                        self.bitmap[target] |= old[source - 1] >> (64 - bits)
                    }
                }
            }
            self.largest = Some(pn);
            self.bitmap[0] |= 1;
            return Ok(());
        }
        let distance = usize::try_from(largest - pn).unwrap_or(usize::MAX);
        if distance >= PACKET_REPLAY_WINDOW_BITS {
            return Err(ReplayError::TooOld);
        }
        let word = distance / 64;
        let mask = 1u64 << (distance % 64);
        if self.bitmap[word] & mask != 0 {
            return Err(ReplayError::Duplicate);
        }
        self.bitmap[word] |= mask;
        Ok(())
    }
}

pub fn decode_initial_checked(
    keys: &InitialKeys,
    datagram: &[u8],
    window: &mut PacketNumberWindow,
) -> Result<DecodedInitialPacket, PacketError> {
    let mut packet =
        decode_v1_initial_packet(keys, datagram, window.largest_received(), MAX_FRAMES)?;
    match window.record(packet.packet_number) {
        Ok(()) => {}
        Err(ReplayError::Duplicate | ReplayError::TooOld) => packet.replayed = true,
        Err(error) => return Err(PacketError::Replay(error)),
    }
    Ok(packet)
}

pub fn encode_handshake(
    keys: &DirectionalKeys,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    largest_acked: Option<u64>,
    frames: &[Frame],
) -> Result<Vec<u8>, PacketError> {
    if dcid.len() > MAX_CID || scid.len() > MAX_CID {
        return Err(PacketError::InvalidConnectionId);
    }
    if frames.iter().any(|f| !handshake_allowed(f)) {
        return Err(PacketError::ForbiddenFrame);
    }
    let pn_len = packet_number_width(pn, largest_acked)?;
    let mut plain = encode_frames(frames, MAX_FRAME_BYTES)?;
    let mut prefix = Vec::with_capacity(64 + dcid.len() + scid.len());
    prefix.push(0xe0 | (pn_len as u8 - 1));
    prefix.extend_from_slice(&QUIC_V1_VERSION.to_be_bytes());
    prefix.push(dcid.len() as u8);
    prefix.extend_from_slice(dcid);
    prefix.push(scid.len() as u8);
    prefix.extend_from_slice(scid);
    let (pn_offset, payload_len, padding) = long_padding(
        prefix.len(),
        pn_len,
        plain.len(),
        keys.packet.tag_len(),
        keys.header.sample_len(),
    )?;
    plain.resize(
        plain
            .len()
            .checked_add(padding)
            .ok_or(PacketError::TooLarge)?,
        0,
    );
    let mut packet = prefix;
    push_varint(
        &mut packet,
        u64::try_from(payload_len).map_err(|_| PacketError::TooLarge)?,
    )?;
    if packet.len() != pn_offset {
        return Err(PacketError::TooLarge);
    }
    packet.extend_from_slice(&truncate_packet_number(pn, pn_len)?);
    protect(keys, packet, pn_offset, pn_len, pn, plain)
}

pub fn decode_handshake(
    keys: &DirectionalKeys,
    datagram: &[u8],
    largest: Option<u64>,
) -> Result<DecodedHandshake, PacketError> {
    let (len, off, dcid, scid) = match parse_long_header(datagram)? {
        LongHeader::Protected {
            version: QUIC_V1_VERSION,
            packet_type: LongPacketType::Handshake,
            destination_connection_id,
            source_connection_id,
            packet_number_offset,
            packet_len,
            ..
        } => (
            packet_len,
            packet_number_offset,
            destination_connection_id.to_vec(),
            source_connection_id.to_vec(),
        ),
        _ => return Err(PacketError::InvalidPacketType),
    };
    let mut packet = datagram.get(..len).ok_or(PacketError::TooLarge)?.to_vec();
    let (pn, plain) = unprotect(keys, &mut packet, off, largest)?;
    let frames = decode_frames(&plain, MAX_FRAMES)?;
    if frames.iter().any(|f| !handshake_allowed(f)) {
        return Err(PacketError::ForbiddenFrame);
    }
    Ok(DecodedHandshake {
        destination_connection_id: dcid,
        source_connection_id: scid,
        packet_number: pn,
        frames,
        replayed: false,
        consumed: len,
    })
}

pub fn decode_handshake_checked(
    keys: &DirectionalKeys,
    datagram: &[u8],
    window: &mut PacketNumberWindow,
) -> Result<DecodedHandshake, PacketError> {
    let mut packet = decode_handshake(keys, datagram, window.largest_received())?;
    match window.record(packet.packet_number) {
        Ok(()) => {}
        Err(ReplayError::Duplicate | ReplayError::TooOld) => packet.replayed = true,
        Err(error) => return Err(PacketError::Replay(error)),
    }
    Ok(packet)
}

/// Encode a 1-RTT packet with Key Phase 0. Callers that manage key updates use
/// `encode_one_rtt_phased`.
pub fn encode_one_rtt(
    keys: &DirectionalKeys,
    dcid: &[u8],
    pn: u64,
    largest_acked: Option<u64>,
    frames: &[Frame],
) -> Result<Vec<u8>, PacketError> {
    encode_one_rtt_phased(keys, dcid, pn, largest_acked, frames, false)
}

/// Encode a 1-RTT packet, setting the Key Phase bit (RFC 9001 §6). The bit is
/// part of the header-protected first byte, so the peer must remove header
/// protection before it can tell which generation of keys protects the payload.
pub fn encode_one_rtt_phased(
    keys: &DirectionalKeys,
    dcid: &[u8],
    pn: u64,
    largest_acked: Option<u64>,
    frames: &[Frame],
    key_phase: bool,
) -> Result<Vec<u8>, PacketError> {
    if dcid.len() > MAX_CID {
        return Err(PacketError::InvalidConnectionId);
    }
    if frames.iter().any(|f| !application_allowed(f)) {
        return Err(PacketError::ForbiddenFrame);
    }
    let pn_len = packet_number_width(pn, largest_acked)?;
    let mut plain = encode_frames(frames, MAX_FRAME_BYTES)?;
    let mut packet = Vec::with_capacity(
        1 + dcid.len() + 4 + plain.len() + keys.packet.tag_len() + keys.header.sample_len(),
    );
    packet.push(0x40 | if key_phase { 0x04 } else { 0 } | (pn_len as u8 - 1));
    packet.extend_from_slice(dcid);
    let off = packet.len();
    packet.extend_from_slice(&truncate_packet_number(pn, pn_len)?);
    let sample_end = off
        .checked_add(4)
        .and_then(|x| x.checked_add(keys.header.sample_len()))
        .ok_or(PacketError::TooLarge)?;
    let packet_end = packet
        .len()
        .checked_add(plain.len())
        .and_then(|x| x.checked_add(keys.packet.tag_len()))
        .ok_or(PacketError::TooLarge)?;
    if packet_end < sample_end {
        plain.resize(
            plain
                .len()
                .checked_add(sample_end - packet_end)
                .ok_or(PacketError::TooLarge)?,
            0,
        )
    }
    protect(keys, packet, off, pn_len, pn, plain)
}

pub fn decode_one_rtt(
    keys: &DirectionalKeys,
    datagram: &[u8],
    dcid_len: usize,
    largest: Option<u64>,
) -> Result<DecodedOneRtt, PacketError> {
    let visible = parse_short_header(datagram, dcid_len)?;
    let off = visible.packet_number_offset;
    let dcid = visible.destination_connection_id.to_vec();
    let mut packet = datagram.to_vec();
    let (pn, plain) = unprotect(keys, &mut packet, off, largest)?;
    let first = packet[0];
    if first & 0x80 != 0 || first & 0x40 == 0 || first & 0x18 != 0 || first & 0x04 != 0 {
        // This entry point is Phase 0 only; key update uses `decode_one_rtt_phased`.
        return Err(PacketError::InvalidPacketType);
    }
    let frames = decode_frames(&plain, MAX_FRAMES)?;
    if frames.iter().any(|f| !application_allowed(f)) {
        return Err(PacketError::ForbiddenFrame);
    }
    Ok(DecodedOneRtt {
        destination_connection_id: dcid,
        packet_number: pn,
        frames,
        replayed: false,
        consumed: datagram.len(),
    })
}
pub fn decode_one_rtt_checked(
    keys: &DirectionalKeys,
    datagram: &[u8],
    dcid_len: usize,
    window: &mut PacketNumberWindow,
) -> Result<DecodedOneRtt, PacketError> {
    let mut packet = decode_one_rtt(keys, datagram, dcid_len, window.largest_received())?;
    match window.record(packet.packet_number) {
        Ok(()) => {}
        Err(ReplayError::Duplicate | ReplayError::TooOld) => packet.replayed = true,
        Err(error) => return Err(PacketError::Replay(error)),
    }
    Ok(packet)
}

/// What a 1-RTT packet looked like before key selection: the decoded frames plus
/// the Key Phase bit and which generation actually opened the payload.
pub struct PhasedOneRtt {
    pub decoded: DecodedOneRtt,
    pub key_phase: bool,
    /// The payload only opened with the *next* generation of keys.
    pub used_next_keys: bool,
}

/// Decode a 1-RTT packet by Key Phase (RFC 9001 §6.2/§6.3).
///
/// Header protection keys never change across key updates, so the caller always
/// passes the current `DirectionalKeys`; only the payload key is chosen by phase.
/// A packet whose phase differs from `expected_phase` is opened with the next
/// generation, and — because reordering is normal — with the previous generation
/// as the second attempt.
pub fn decode_one_rtt_phased(
    keys: &DirectionalKeys,
    next: Option<&dyn PacketKey>,
    previous: Option<&dyn PacketKey>,
    datagram: &[u8],
    dcid_len: usize,
    window: &mut PacketNumberWindow,
    expected_phase: bool,
) -> Result<PhasedOneRtt, PacketError> {
    let visible = parse_short_header(datagram, dcid_len)?;
    let off = visible.packet_number_offset;
    let dcid = visible.destination_connection_id.to_vec();
    let mut packet = datagram.to_vec();
    let (pn, pn_end) = unprotect_header(keys, &mut packet, off, window.largest_received())?;
    let first = packet[0];
    if first & 0x80 != 0 || first & 0x40 == 0 || first & 0x18 != 0 {
        return Err(PacketError::InvalidPacketType);
    }
    let key_phase = first & 0x04 != 0;
    let candidates = if key_phase == expected_phase {
        [Some(&*keys.packet), None]
    } else {
        [next, previous]
    };
    let (aad, ciphertext) = packet.split_at(pn_end);
    let (plain, used_next_keys) = candidates
        .into_iter()
        .enumerate()
        .find_map(|(index, key)| {
            let key = key?;
            let mut buffer = ciphertext.to_vec();
            key.decrypt_in_place(pn, aad, &mut buffer)
                .ok()
                .map(|plain| (plain.to_vec(), index == 0 && key_phase != expected_phase))
        })
        .ok_or(PacketError::Crypto)?;
    let frames = decode_frames(&plain, MAX_FRAMES)?;
    if frames.iter().any(|f| !application_allowed(f)) {
        return Err(PacketError::ForbiddenFrame);
    }
    let mut decoded = DecodedOneRtt {
        destination_connection_id: dcid,
        packet_number: pn,
        frames,
        replayed: false,
        consumed: datagram.len(),
    };
    match window.record(pn) {
        Ok(()) => {}
        Err(ReplayError::Duplicate | ReplayError::TooOld) => decoded.replayed = true,
        Err(error) => return Err(PacketError::Replay(error)),
    }
    Ok(PhasedOneRtt {
        decoded,
        key_phase,
        used_next_keys,
    })
}

fn long_padding(
    prefix: usize,
    pn_len: usize,
    plain: usize,
    tag: usize,
    sample: usize,
) -> Result<(usize, usize, usize), PacketError> {
    let mut pad = 0usize;
    loop {
        let payload = pn_len
            .checked_add(plain)
            .and_then(|x| x.checked_add(pad))
            .and_then(|x| x.checked_add(tag))
            .ok_or(PacketError::TooLarge)?;
        let width = serein_core::quic::varint_width(
            u64::try_from(payload).map_err(|_| PacketError::TooLarge)?,
        )?;
        let off = prefix.checked_add(width).ok_or(PacketError::TooLarge)?;
        let end = off.checked_add(payload).ok_or(PacketError::TooLarge)?;
        let need = off
            .checked_add(4)
            .and_then(|x| x.checked_add(sample))
            .ok_or(PacketError::TooLarge)?;
        if end >= need {
            if end > MAX_UDP_PAYLOAD_BYTES {
                return Err(PacketError::TooLarge);
            }
            return Ok((off, payload, pad));
        }
        pad = pad.checked_add(need - end).ok_or(PacketError::TooLarge)?;
    }
}
fn protect(
    keys: &DirectionalKeys,
    mut packet: Vec<u8>,
    off: usize,
    pn_len: usize,
    pn: u64,
    mut plain: Vec<u8>,
) -> Result<Vec<u8>, PacketError> {
    let tag = keys
        .packet
        .encrypt_in_place(pn, &packet, &mut plain)
        .map_err(|_| PacketError::Crypto)?;
    packet.extend_from_slice(&plain);
    packet.extend_from_slice(tag.as_ref());
    if packet.len() > MAX_UDP_PAYLOAD_BYTES {
        return Err(PacketError::TooLarge);
    }
    let start = off.checked_add(4).ok_or(PacketError::TooLarge)?;
    let end = start
        .checked_add(keys.header.sample_len())
        .ok_or(PacketError::TooLarge)?;
    let sample = packet.get(start..end).ok_or(PacketError::TooLarge)?;
    let mut first = packet[0];
    let mut pnb = packet
        .get(off..off + pn_len)
        .ok_or(PacketError::TooLarge)?
        .to_vec();
    keys.header
        .encrypt_in_place(sample, &mut first, &mut pnb)
        .map_err(|_| PacketError::Crypto)?;
    packet[0] = first;
    packet[off..off + pn_len].copy_from_slice(&pnb);
    Ok(packet)
}
fn unprotect(
    keys: &DirectionalKeys,
    packet: &mut [u8],
    off: usize,
    largest: Option<u64>,
) -> Result<(u64, Vec<u8>), PacketError> {
    let (pn, pn_end) = unprotect_header(keys, packet, off, largest)?;
    let (aad, ciphertext) = packet.split_at_mut(pn_end);
    let plain = keys
        .packet
        .decrypt_in_place(pn, aad, ciphertext)
        .map_err(|_| PacketError::Crypto)?
        .to_vec();
    Ok((pn, plain))
}

/// Remove header protection only, returning the packet number and the offset
/// where the protected payload starts. The Key Phase bit is readable after this
/// step, which is what lets a receiver pick the right key generation before it
/// touches the payload (RFC 9001 §6.2).
fn unprotect_header(
    keys: &DirectionalKeys,
    packet: &mut [u8],
    off: usize,
    largest: Option<u64>,
) -> Result<(u64, usize), PacketError> {
    let start = off.checked_add(4).ok_or(PacketError::TooLarge)?;
    let end = start
        .checked_add(keys.header.sample_len())
        .ok_or(PacketError::TooLarge)?;
    let sample = packet.get(start..end).ok_or(PacketError::TooLarge)?;
    let area_end = off.checked_add(4).ok_or(PacketError::TooLarge)?;
    let mut first = *packet.first().ok_or(PacketError::InvalidPacketType)?;
    let mut pna = packet
        .get(off..area_end)
        .ok_or(PacketError::TooLarge)?
        .to_vec();
    keys.header
        .decrypt_in_place(sample, &mut first, &mut pna)
        .map_err(|_| PacketError::Crypto)?;
    let pn_len = usize::from(first & 3) + 1;
    let pn_end = off
        .checked_add(pn_len)
        .filter(|x| *x <= packet.len())
        .ok_or(PacketError::TooLarge)?;
    packet[0] = first;
    packet[off..pn_end].copy_from_slice(&pna[..pn_len]);
    let truncated = packet[off..pn_end]
        .iter()
        .fold(0u32, |a, b| (a << 8) | u32::from(*b));
    let pn = reconstruct_packet_number(truncated, pn_len, largest)?;
    Ok((pn, pn_end))
}
fn push_varint(out: &mut Vec<u8>, v: u64) -> Result<(), PacketError> {
    let mut bytes = [0; 8];
    let n = serein_core::quic::encode_varint(v, &mut bytes)?;
    out.extend_from_slice(&bytes[..n]);
    Ok(())
}
fn handshake_allowed(f: &Frame) -> bool {
    matches!(
        f,
        Frame::Padding
            | Frame::Ping
            | Frame::Ack { .. }
            | Frame::Crypto { .. }
            | Frame::ConnectionClose {
                application: false,
                ..
            }
    )
}
fn application_allowed(_frame: &Frame) -> bool {
    // QUIC CRYPTO is valid in 1-RTT as well (for TLS post-handshake messages).
    true
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    #[test]
    fn sliding_window_accepts_reordering_and_rejects_duplicates() {
        let mut w = PacketNumberWindow::new();
        assert_eq!(w.record(100), Ok(()));
        assert_eq!(w.record(98), Ok(()));
        assert_eq!(w.record(99), Ok(()));
        assert_eq!(w.record(99), Err(ReplayError::Duplicate));
        assert_eq!(w.record(102), Ok(()));
        assert_eq!(w.largest_received(), Some(102));
        assert_eq!(w.record(100), Err(ReplayError::Duplicate));
    }
    #[test]
    fn sliding_window_shifts_across_word_boundaries_and_rejects_too_old() {
        let mut w = PacketNumberWindow::new();
        assert_eq!(w.record(1), Ok(()));
        assert_eq!(w.record(64), Ok(()));
        assert_eq!(w.record(1), Err(ReplayError::Duplicate));
        assert_eq!(w.record(4160), Ok(()));
        assert_eq!(w.record(64), Err(ReplayError::TooOld));
    }
    #[test]
    fn replay_window_rejects_out_of_range_without_advancing() {
        let mut w = PacketNumberWindow::new();
        assert_eq!(
            w.record(serein_core::quic::MAX_QUIC_PACKET_NUMBER + 1),
            Err(ReplayError::PacketNumberOutOfRange)
        );
        assert_eq!(w.largest_received(), None);
    }
}
