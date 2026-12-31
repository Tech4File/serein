//! First-party QUIC protocol foundations for Serein.
//!
//! This crate currently implements bounded RFC 9000 variable-length integers,
//! supported-frame parsing/encoding, packet-number reconstruction, visible
//! packet-header parsing, and role-validated transport parameters. The shared
//! `serein-core::quic_crypto` module also provides QUIC v1 Initial packet
//! protection/encoding and Retry integrity verification, reusing existing
//! core crypto dependencies.
//! This crate is the dependency-free protocol core: framing, packet protection,
//! MOQT codecs, RFC 9002 RTT/loss detection, the RFC 9002 NewReno congestion
//! controller with its §7.7 pacer, and RFC 9000 §4 flow control in both forms:
//! connection-level (`flow_control`) and per-stream (`stream_flow`). TLS 1.3 lives in `serein-quic-transport` (`rustls`), the UDP
//! event loop lives in the backend's `quic_server`, and the call hub is the
//! backend's `call_hub`. The transport layer above now answers a Retry round,
//! sends stateless resets, validates a new path before migrating, and re-keys on
//! the RFC 9001 §6 key phase; what it still lacks is an independent protocol
//! review and cross-implementation interop, so calls stay
//! `source_implemented_unverified` everywhere they are described.

#![forbid(unsafe_code)]

pub mod congestion;
pub mod flow_control;
pub mod frame;
pub mod moqt;
pub mod moqt_datagram;
pub mod packet;
pub mod qpack;
mod qpack_tables;
pub mod recovery;
pub mod stream_flow;
pub mod transport_parameters;
pub mod webtransport_datagram;
pub mod webtransport_h3;
pub use congestion::{
    initial_window_bytes, minimum_window_bytes, CongestionController, CongestionError,
};
pub use frame::{decode_frames, encode_frames, Frame, FrameEncodeError, FrameParseError};
pub use packet::{
    packet_number_width, parse_long_header, parse_short_header, reconstruct_packet_number,
    truncate_packet_number, LongHeader, LongPacketType, PacketHeaderError, PacketNumberError,
    ShortHeader, MAX_QUIC_PACKET_NUMBER, QUIC_V1_VERSION,
};
pub use recovery::{
    ack_frame_ranges, AckOutcome, AckRange, RecoveryError, RecoveryState, SentPacket,
};
pub use transport_parameters::{
    decode_transport_parameters, encode_transport_parameters, validate_connection_id_bindings,
    EndpointRole, TransportParameter, TransportParameterError,
};

/// Largest value representable by a QUIC variable-length integer (2^62 - 1).
pub const MAX_VARINT: u64 = (1_u64 << 62) - 1;

/// Errors returned by QUIC variable-length integer encoding and decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VarIntError {
    /// The requested value is larger than the QUIC 62-bit integer range.
    ValueOutOfRange,
    /// The input does not contain the complete encoded value.
    Truncated { needed: usize, available: usize },
    /// The caller-provided output slice is too small.
    OutputTooSmall { needed: usize, available: usize },
}

impl core::fmt::Display for VarIntError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ValueOutOfRange => f.write_str("value exceeds the QUIC 62-bit integer range"),
            Self::Truncated { needed, available } => {
                write!(
                    f,
                    "truncated QUIC integer: need {needed} bytes, have {available}"
                )
            }
            Self::OutputTooSmall { needed, available } => {
                write!(f, "output too small: need {needed} bytes, have {available}")
            }
        }
    }
}

impl std::error::Error for VarIntError {}

/// Return the shortest QUIC variable-length encoding width for `value`.
#[inline]
pub const fn varint_width(value: u64) -> Result<usize, VarIntError> {
    if value <= 63 {
        Ok(1)
    } else if value <= 16_383 {
        Ok(2)
    } else if value <= 1_073_741_823 {
        Ok(4)
    } else if value <= MAX_VARINT {
        Ok(8)
    } else {
        Err(VarIntError::ValueOutOfRange)
    }
}

/// Encode `value` in the shortest RFC 9000 variable-length representation.
///
/// The function checks the value and output capacity before modifying `output`.
/// The returned byte count is the number of bytes written at the beginning of
/// the provided slice; bytes after that range are left untouched.
pub fn encode_varint(value: u64, output: &mut [u8]) -> Result<usize, VarIntError> {
    let width = varint_width(value)?;
    if output.len() < width {
        return Err(VarIntError::OutputTooSmall {
            needed: width,
            available: output.len(),
        });
    }

    let prefix = match width {
        1 => 0b00,
        2 => 0b01,
        4 => 0b10,
        8 => 0b11,
        _ => unreachable!("QUIC varint widths are fixed by RFC 9000"),
    };
    let mut encoded = value.to_be_bytes();
    encoded[8 - width] |= prefix << 6;
    output[..width].copy_from_slice(&encoded[8 - width..]);
    Ok(width)
}

/// Decode one QUIC variable-length integer from the start of `input`.
///
/// Returns the decoded value and the number of bytes consumed. QUIC integer
/// fields may use a longer representation than the minimum; callers that parse
/// fields with a stricter shortest-encoding rule (notably frame types) must
/// enforce that rule at the field's protocol layer.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), VarIntError> {
    let Some(&first) = input.first() else {
        return Err(VarIntError::Truncated {
            needed: 1,
            available: 0,
        });
    };

    let width = 1_usize << (first >> 6);
    if input.len() < width {
        return Err(VarIntError::Truncated {
            needed: width,
            available: input.len(),
        });
    }

    let mut value = u64::from(first & 0x3f);
    for &byte in &input[1..width] {
        value = (value << 8) | u64::from(byte);
    }
    Ok((value, width))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOUNDARIES: &[(u64, &[u8])] = &[
        (0, &[0x00]),
        (63, &[0x3f]),
        (64, &[0x40, 0x40]),
        (16_383, &[0x7f, 0xff]),
        (16_384, &[0x80, 0x00, 0x40, 0x00]),
        (1_073_741_823, &[0xbf, 0xff, 0xff, 0xff]),
        (
            1_073_741_824,
            &[0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00],
        ),
        (
            MAX_VARINT,
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];

    #[test]
    fn rfc_value_boundaries_encode_to_shortest_form_and_round_trip() {
        for &(value, expected) in BOUNDARIES {
            let mut output = [0xa5; 8];
            let written = encode_varint(value, &mut output).unwrap();
            assert_eq!(&output[..written], expected, "value {value}");
            assert!(output[written..].iter().all(|byte| *byte == 0xa5));
            assert_eq!(decode_varint(&output[..written]).unwrap(), (value, written));
            assert_eq!(varint_width(value).unwrap(), written);
        }
    }

    #[test]
    fn decode_consumes_only_one_value() {
        assert_eq!(decode_varint(&[0x25, 0x99, 0x77]).unwrap(), (37, 1));
        assert_eq!(decode_varint(&[0x40, 0x40, 0x99]).unwrap(), (64, 2));
    }

    #[test]
    fn decoder_accepts_valid_non_minimal_integer_encodings() {
        assert_eq!(decode_varint(&[0x40, 0x01]).unwrap(), (1, 2));
        assert_eq!(decode_varint(&[0x80, 0x00, 0x00, 0x01]).unwrap(), (1, 4));
        assert_eq!(decode_varint(&[0xc0, 0, 0, 0, 0, 0, 0, 1]).unwrap(), (1, 8));
    }

    #[test]
    fn truncated_inputs_report_required_and_available_lengths() {
        assert_eq!(
            decode_varint(&[]),
            Err(VarIntError::Truncated {
                needed: 1,
                available: 0
            })
        );
        assert_eq!(
            decode_varint(&[0x40]),
            Err(VarIntError::Truncated {
                needed: 2,
                available: 1
            })
        );
        assert_eq!(
            decode_varint(&[0x80, 0, 0]),
            Err(VarIntError::Truncated {
                needed: 4,
                available: 3
            })
        );
        assert_eq!(
            decode_varint(&[0xc0; 7]),
            Err(VarIntError::Truncated {
                needed: 8,
                available: 7
            })
        );
    }

    #[test]
    fn encoding_rejects_out_of_range_without_mutating_output() {
        let mut output = [0x5a; 8];
        assert_eq!(
            encode_varint(MAX_VARINT + 1, &mut output),
            Err(VarIntError::ValueOutOfRange)
        );
        assert_eq!(output, [0x5a; 8]);
        assert_eq!(varint_width(u64::MAX), Err(VarIntError::ValueOutOfRange));
    }

    #[test]
    fn encoding_checks_capacity_before_writing() {
        let mut output = [0x7b; 3];
        assert_eq!(
            encode_varint(16_384, &mut output),
            Err(VarIntError::OutputTooSmall {
                needed: 4,
                available: 3
            })
        );
        assert_eq!(output, [0x7b; 3]);
    }
}
