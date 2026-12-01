//! QUIC v1 header boundary parser. It does not remove header protection or
//! authenticate/decrypt a packet; returned packet-number offsets are only for a
//! later cryptographic stage.

use crate::{decode_varint, VarIntError};

pub const QUIC_V1_VERSION: u32 = 1;
pub const MAX_CONNECTION_ID_LEN: usize = 20;
pub const MAX_UDP_PAYLOAD_BYTES: usize = 65_527;
const RETRY_INTEGRITY_TAG_LEN: usize = 16;
const AEAD_TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketHeaderError {
    VarInt(VarIntError),
    Truncated,
    InvalidHeaderForm,
    FixedBitNotSet,
    ConnectionIdTooLong,
    InvalidVersionNegotiationList,
    InvalidRetry,
    InvalidProtectedPacketLength,
    UnsupportedVersion(u32),
    DatagramTooLarge,
}

impl From<VarIntError> for PacketHeaderError {
    fn from(value: VarIntError) -> Self {
        Self::VarInt(value)
    }
}

impl core::fmt::Display for PacketHeaderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::VarInt(error) => error.fmt(f),
            Self::Truncated => f.write_str("truncated QUIC packet header"),
            Self::InvalidHeaderForm => f.write_str("invalid QUIC header form"),
            Self::FixedBitNotSet => f.write_str("QUIC fixed bit is not set"),
            Self::ConnectionIdTooLong => f.write_str("QUIC connection ID exceeds 20 bytes"),
            Self::InvalidVersionNegotiationList => {
                f.write_str("invalid QUIC Version Negotiation version list")
            }
            Self::InvalidRetry => f.write_str("invalid QUIC Retry packet"),
            Self::InvalidProtectedPacketLength => {
                f.write_str("invalid QUIC protected packet length")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported QUIC version {version:#010x}")
            }
            Self::DatagramTooLarge => f.write_str("UDP datagram exceeds the QUIC parser limit"),
        }
    }
}

impl std::error::Error for PacketHeaderError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LongPacketType {
    Initial,
    ZeroRtt,
    Handshake,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LongHeader<'a> {
    VersionNegotiation {
        destination_connection_id: &'a [u8],
        source_connection_id: &'a [u8],
        versions: Vec<u32>,
        packet_len: usize,
    },
    Retry {
        version: u32,
        destination_connection_id: &'a [u8],
        source_connection_id: &'a [u8],
        token: &'a [u8],
        integrity_tag: &'a [u8; RETRY_INTEGRITY_TAG_LEN],
        packet_len: usize,
    },
    Protected {
        version: u32,
        packet_type: LongPacketType,
        destination_connection_id: &'a [u8],
        source_connection_id: &'a [u8],
        token: Option<&'a [u8]>,
        packet_number_offset: usize,
        protected_payload_len: usize,
        packet_len: usize,
    },
}

/// Parse one QUIC long-header packet prefix from a UDP datagram.
///
/// For Initial, 0-RTT and Handshake packets, the QUIC Length field determines
/// `packet_len`, so a caller can parse a coalesced packet at the returned
/// boundary. Version Negotiation and Retry consume the rest of the datagram.
/// Packet-number bytes remain protected; this parser does not validate them.
pub fn parse_long_header(input: &[u8]) -> Result<LongHeader<'_>, PacketHeaderError> {
    if input.len() > MAX_UDP_PAYLOAD_BYTES {
        return Err(PacketHeaderError::DatagramTooLarge);
    }
    if input.len() < 7 {
        return Err(PacketHeaderError::Truncated);
    }
    let first = input[0];
    if first & 0x80 == 0 {
        return Err(PacketHeaderError::InvalidHeaderForm);
    }
    let version = u32::from_be_bytes(
        input[1..5]
            .try_into()
            .map_err(|_| PacketHeaderError::Truncated)?,
    );
    if version != 0 && first & 0x40 == 0 {
        return Err(PacketHeaderError::FixedBitNotSet);
    }

    let mut cursor = 5;
    let destination_connection_id = take_connection_id(input, &mut cursor)?;
    let source_connection_id = take_connection_id(input, &mut cursor)?;

    if version == 0 {
        let remaining = input.len() - cursor;
        if remaining == 0 || remaining % 4 != 0 {
            return Err(PacketHeaderError::InvalidVersionNegotiationList);
        }
        let versions: Vec<u32> = input[cursor..]
            .chunks_exact(4)
            .map(|bytes| u32::from_be_bytes(bytes.try_into().expect("four-byte chunk")))
            .collect();
        if versions.iter().any(|version| *version == 0) {
            return Err(PacketHeaderError::InvalidVersionNegotiationList);
        }
        return Ok(LongHeader::VersionNegotiation {
            destination_connection_id,
            source_connection_id,
            versions,
            packet_len: input.len(),
        });
    }

    if version != QUIC_V1_VERSION {
        return Err(PacketHeaderError::UnsupportedVersion(version));
    }

    let packet_type_bits = (first >> 4) & 0x03;
    if packet_type_bits == 0x03 {
        let remaining = input.len() - cursor;
        if remaining <= RETRY_INTEGRITY_TAG_LEN {
            return Err(PacketHeaderError::InvalidRetry);
        }
        let token_len = remaining - RETRY_INTEGRITY_TAG_LEN;
        let token_end = cursor
            .checked_add(token_len)
            .ok_or(PacketHeaderError::InvalidRetry)?;
        let token = input
            .get(cursor..token_end)
            .ok_or(PacketHeaderError::InvalidRetry)?;
        let integrity_tag: &[u8; RETRY_INTEGRITY_TAG_LEN] = input
            .get(token_end..)
            .ok_or(PacketHeaderError::InvalidRetry)?
            .try_into()
            .map_err(|_| PacketHeaderError::InvalidRetry)?;
        return Ok(LongHeader::Retry {
            version,
            destination_connection_id,
            source_connection_id,
            token,
            integrity_tag,
            packet_len: input.len(),
        });
    }

    let (packet_type, token) = match packet_type_bits {
        0 => {
            let (token_len, consumed) = decode_varint(&input[cursor..])?;
            cursor += consumed;
            let token_len = usize::try_from(token_len).map_err(|_| PacketHeaderError::Truncated)?;
            let token_end = cursor
                .checked_add(token_len)
                .ok_or(PacketHeaderError::Truncated)?;
            let token = input
                .get(cursor..token_end)
                .ok_or(PacketHeaderError::Truncated)?;
            cursor = token_end;
            (LongPacketType::Initial, Some(token))
        }
        1 => (LongPacketType::ZeroRtt, None),
        2 => (LongPacketType::Handshake, None),
        _ => unreachable!("two packet-type bits"),
    };

    let (protected_payload_len, consumed) = decode_varint(&input[cursor..])?;
    cursor += consumed;
    if protected_payload_len == 0 {
        return Err(PacketHeaderError::InvalidProtectedPacketLength);
    }
    let protected_payload_len = usize::try_from(protected_payload_len)
        .map_err(|_| PacketHeaderError::InvalidProtectedPacketLength)?;
    let packet_len = cursor
        .checked_add(protected_payload_len)
        .ok_or(PacketHeaderError::InvalidProtectedPacketLength)?;
    if packet_len > input.len() || protected_payload_len < 1 + AEAD_TAG_LEN {
        return Err(PacketHeaderError::InvalidProtectedPacketLength);
    }

    Ok(LongHeader::Protected {
        version,
        packet_type,
        destination_connection_id,
        source_connection_id,
        token,
        packet_number_offset: cursor,
        protected_payload_len,
        packet_len,
    })
}

/// Parse the visible prefix of a QUIC v1 short-header packet.
///
/// Short headers omit the destination connection ID length, so the caller must
/// supply the length negotiated for this connection. Header protection and
/// packet authentication must still be performed before trusting protected
/// fields or payload bytes.
pub fn parse_short_header(
    input: &[u8],
    destination_connection_id_len: usize,
) -> Result<ShortHeader<'_>, PacketHeaderError> {
    if input.len() > MAX_UDP_PAYLOAD_BYTES {
        return Err(PacketHeaderError::DatagramTooLarge);
    }
    if destination_connection_id_len > MAX_CONNECTION_ID_LEN {
        return Err(PacketHeaderError::ConnectionIdTooLong);
    }
    if input.is_empty() || input[0] & 0x80 != 0 {
        return Err(PacketHeaderError::InvalidHeaderForm);
    }
    if input[0] & 0x40 == 0 {
        return Err(PacketHeaderError::FixedBitNotSet);
    }
    let packet_number_offset = 1_usize
        .checked_add(destination_connection_id_len)
        .ok_or(PacketHeaderError::Truncated)?;
    let minimum_len = packet_number_offset
        .checked_add(1 + AEAD_TAG_LEN)
        .ok_or(PacketHeaderError::Truncated)?;
    if input.len() < minimum_len {
        return Err(PacketHeaderError::Truncated);
    }
    let destination_connection_id = input
        .get(1..packet_number_offset)
        .ok_or(PacketHeaderError::Truncated)?;
    Ok(ShortHeader {
        first_byte: input[0],
        destination_connection_id,
        packet_number_offset,
        packet_len: input.len(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShortHeader<'a> {
    pub first_byte: u8,
    pub destination_connection_id: &'a [u8],
    pub packet_number_offset: usize,
    pub packet_len: usize,
}

pub const MAX_QUIC_PACKET_NUMBER: u64 = (1_u64 << 62) - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketNumberError {
    InvalidLength,
    TruncatedValueOutOfRange,
    ReconstructedValueOutOfRange,
}
impl core::fmt::Display for PacketNumberError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("QUIC packet-number width must be 1 to 4 bytes"),
            Self::TruncatedValueOutOfRange => {
                f.write_str("truncated QUIC packet number exceeds its encoded width")
            }
            Self::ReconstructedValueOutOfRange => {
                f.write_str("reconstructed QUIC packet number exceeds 62 bits")
            }
        }
    }
}
impl std::error::Error for PacketNumberError {}

/// Reconstruct the full packet number from the low 1–4 protected-header bytes
/// after header protection has been removed, following RFC 9000 section 17.1.
pub fn reconstruct_packet_number(
    truncated: u32,
    encoded_width: usize,
    largest_received: Option<u64>,
) -> Result<u64, PacketNumberError> {
    if !(1..=4).contains(&encoded_width) {
        return Err(PacketNumberError::InvalidLength);
    }
    let window = 1_u64 << (encoded_width * 8);
    let mask = window - 1;
    if u64::from(truncated) > mask {
        return Err(PacketNumberError::TruncatedValueOutOfRange);
    }
    let expected = largest_received.map_or(0, |largest| largest.saturating_add(1));
    let mut candidate = (expected & !mask) | u64::from(truncated);
    let half_window = window / 2;
    if candidate.saturating_add(half_window) <= expected
        && candidate <= MAX_QUIC_PACKET_NUMBER.saturating_sub(window)
    {
        candidate = candidate.saturating_add(window);
    } else if candidate > expected.saturating_add(half_window) && candidate >= window {
        candidate -= window;
    }
    if candidate > MAX_QUIC_PACKET_NUMBER {
        return Err(PacketNumberError::ReconstructedValueOutOfRange);
    }
    Ok(candidate)
}

/// Choose a shortest safe QUIC packet-number width for the send sequence.
pub fn packet_number_width(
    packet_number: u64,
    largest_acked: Option<u64>,
) -> Result<usize, PacketNumberError> {
    if packet_number > MAX_QUIC_PACKET_NUMBER
        || largest_acked
            .is_some_and(|acked| acked > MAX_QUIC_PACKET_NUMBER || packet_number <= acked)
    {
        return Err(PacketNumberError::ReconstructedValueOutOfRange);
    }
    let distance = packet_number.saturating_sub(largest_acked.unwrap_or(0));
    for width in 1..=4 {
        if distance < (1_u64 << (width * 8 - 1)) {
            return Ok(width);
        }
    }
    Err(PacketNumberError::ReconstructedValueOutOfRange)
}

/// Return the network-order low bytes used in a QUIC protected packet header.
pub fn truncate_packet_number(
    packet_number: u64,
    width: usize,
) -> Result<Vec<u8>, PacketNumberError> {
    if !(1..=4).contains(&width) {
        return Err(PacketNumberError::InvalidLength);
    }
    if packet_number > MAX_QUIC_PACKET_NUMBER {
        return Err(PacketNumberError::ReconstructedValueOutOfRange);
    }
    let bytes = packet_number.to_be_bytes();
    Ok(bytes[8 - width..].to_vec())
}

fn take_connection_id<'a>(
    input: &'a [u8],
    cursor: &mut usize,
) -> Result<&'a [u8], PacketHeaderError> {
    let len = usize::from(*input.get(*cursor).ok_or(PacketHeaderError::Truncated)?);
    *cursor += 1;
    if len > MAX_CONNECTION_ID_LEN {
        return Err(PacketHeaderError::ConnectionIdTooLong);
    }
    let end = (*cursor)
        .checked_add(len)
        .ok_or(PacketHeaderError::Truncated)?;
    let cid = input
        .get(*cursor..end)
        .ok_or(PacketHeaderError::Truncated)?;
    *cursor = end;
    Ok(cid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_initial_sample() -> Vec<u8> {
        // RFC 9001 Appendix A.2 header and packet number; append the remainder
        // to the Length indicated in this packet so the boundary is complete.
        let mut packet = vec![
            0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08,
            0x00, 0x00, 0x44, 0x9e, 0x00, 0x00, 0x00, 0x02,
        ];
        packet.resize(1200, 0);
        packet
    }

    #[test]
    fn packet_number_reconstruction_handles_window_wrap_and_width_checks() {
        assert_eq!(
            reconstruct_packet_number(0x9b32, 2, Some(0x9b3d)),
            Ok(0x9b32)
        );
        assert_eq!(reconstruct_packet_number(0x50, 1, Some(0x100)), Ok(0x150));
        assert_eq!(reconstruct_packet_number(0x50, 1, Some(0x1ff)), Ok(0x250));
        assert_eq!(reconstruct_packet_number(0xff, 1, Some(0x100)), Ok(0xff));
        assert_eq!(
            reconstruct_packet_number(0x100, 1, Some(10)),
            Err(PacketNumberError::TruncatedValueOutOfRange)
        );
        assert_eq!(
            reconstruct_packet_number(0, 0, None),
            Err(PacketNumberError::InvalidLength)
        );
        assert_eq!(packet_number_width(0, None), Ok(1));
        assert_eq!(packet_number_width(127, Some(0)), Ok(1));
        assert_eq!(packet_number_width(128, Some(0)), Ok(2));
        assert_eq!(
            packet_number_width((1 << 31) + 1, Some(0)),
            Err(PacketNumberError::ReconstructedValueOutOfRange)
        );
        assert_eq!(
            truncate_packet_number(0x123456, 3),
            Ok(vec![0x12, 0x34, 0x56])
        );
    }

    #[test]
    fn parses_rfc_9001_client_initial_header_and_length_boundary() {
        let packet = client_initial_sample();
        assert_eq!(
            parse_long_header(&packet).unwrap(),
            LongHeader::Protected {
                version: 1,
                packet_type: LongPacketType::Initial,
                destination_connection_id: &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
                source_connection_id: &[],
                token: Some(&[]),
                packet_number_offset: 18,
                protected_payload_len: 1182,
                packet_len: 1200,
            }
        );
    }

    #[test]
    fn parses_version_negotiation_and_all_v1_long_packet_types() {
        let version_negotiation = [0x80, 0, 0, 0, 0, 1, 0xaa, 1, 0xbb, 0, 0, 0, 1, 0, 0, 0, 2];
        assert_eq!(
            parse_long_header(&version_negotiation).unwrap(),
            LongHeader::VersionNegotiation {
                destination_connection_id: &[0xaa],
                source_connection_id: &[0xbb],
                versions: vec![1, 2],
                packet_len: version_negotiation.len(),
            }
        );

        for (first, expected) in [
            (0xd0, LongPacketType::ZeroRtt),
            (0xe0, LongPacketType::Handshake),
        ] {
            let mut packet = vec![first, 0, 0, 0, 1, 0, 0, 17];
            packet.extend_from_slice(&[0; 17]);
            assert!(matches!(
                parse_long_header(&packet),
                Ok(LongHeader::Protected { packet_type, packet_len, .. })
                    if packet_type == expected && packet_len == packet.len()
            ));
        }
    }

    #[test]
    fn parses_retry_token_and_integrity_tag_as_borrowed_slices() {
        let mut retry = vec![0xf0, 0, 0, 0, 1, 1, 0xaa, 1, 0xbb, 0x99, 0x88];
        retry.extend_from_slice(&[0x5a; RETRY_INTEGRITY_TAG_LEN]);
        match parse_long_header(&retry).unwrap() {
            LongHeader::Retry {
                token,
                integrity_tag,
                packet_len,
                ..
            } => {
                assert_eq!(token, &[0x99, 0x88]);
                assert_eq!(integrity_tag, &[0x5a; RETRY_INTEGRITY_TAG_LEN]);
                assert_eq!(packet_len, retry.len());
            }
            other => panic!("unexpected parsed header: {other:?}"),
        }
    }

    #[test]
    fn parses_short_header_with_known_connection_id_length() {
        let mut packet = vec![0x40];
        packet.extend_from_slice(&[1, 2, 3, 4]);
        packet.extend_from_slice(&[0; 17]);
        assert_eq!(
            parse_short_header(&packet, 4).unwrap(),
            ShortHeader {
                first_byte: 0x40,
                destination_connection_id: &[1, 2, 3, 4],
                packet_number_offset: 5,
                packet_len: packet.len(),
            }
        );
    }

    #[test]
    fn parses_coalesced_long_packets_using_each_length_field() {
        let mut packet = vec![0xd0, 0, 0, 0, 1, 0, 0, 17];
        packet.extend_from_slice(&[0; 17]);
        let first_len = packet.len();
        packet.extend_from_slice(&[0xe0, 0, 0, 0, 1, 0, 0, 17]);
        packet.extend_from_slice(&[0; 17]);
        match parse_long_header(&packet).unwrap() {
            LongHeader::Protected {
                packet_type,
                packet_len,
                ..
            } => {
                assert_eq!(packet_type, LongPacketType::ZeroRtt);
                assert_eq!(packet_len, first_len);
            }
            other => panic!("unexpected parsed header: {other:?}"),
        }
        assert!(matches!(
            parse_long_header(&packet[first_len..]),
            Ok(LongHeader::Protected {
                packet_type: LongPacketType::Handshake,
                ..
            })
        ));
    }

    #[test]
    fn rejects_truncated_cids_tokens_lengths_and_invalid_vn_lists() {
        assert_eq!(
            parse_long_header(&[0xc0, 0, 0, 0, 1, 21, 0]),
            Err(PacketHeaderError::ConnectionIdTooLong)
        );
        assert_eq!(
            parse_long_header(&[0xc0, 0, 0, 0, 1, 1, 0xaa, 1]),
            Err(PacketHeaderError::Truncated)
        );
        assert_eq!(
            parse_long_header(&[0x80, 0, 0, 0, 0, 0, 0]),
            Err(PacketHeaderError::InvalidVersionNegotiationList)
        );
        assert_eq!(
            parse_long_header(&[0x80, 0, 0, 0, 0, 0, 0, 0]),
            Err(PacketHeaderError::InvalidVersionNegotiationList)
        );
        let version_zero = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_long_header(&version_zero),
            Err(PacketHeaderError::InvalidVersionNegotiationList)
        );
        assert_eq!(
            parse_long_header(&[0xc0, 0, 0, 0, 1, 0, 0, 0, 0]),
            Err(PacketHeaderError::InvalidProtectedPacketLength)
        );
    }

    #[test]
    fn enforces_fixed_bit_version_and_short_header_connection_id_bound() {
        assert_eq!(
            parse_long_header(&[0x80, 0, 0, 0, 1, 0, 0]),
            Err(PacketHeaderError::FixedBitNotSet)
        );
        assert_eq!(
            parse_long_header(&[0xc0, 0, 0, 0, 2, 0, 0]),
            Err(PacketHeaderError::UnsupportedVersion(2))
        );
        assert_eq!(
            parse_short_header(&[0x80], 0),
            Err(PacketHeaderError::InvalidHeaderForm)
        );
        assert_eq!(
            parse_short_header(&[0x00], 0),
            Err(PacketHeaderError::FixedBitNotSet)
        );
        assert_eq!(
            parse_short_header(&[0x40], 21),
            Err(PacketHeaderError::ConnectionIdTooLong)
        );
    }
}
