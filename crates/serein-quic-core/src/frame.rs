//! Bounded parser for a deliberately limited subset of QUIC v1 frames.
//!
//! This decoder consumes an already deprotected/decrypted packet payload. It
//! does not parse packets, authenticate data, or implement connection state.
//! Unsupported frame types fail closed and must be added before interoperable
//! connections can be claimed.

use crate::{decode_varint, encode_varint, varint_width, VarIntError, MAX_VARINT};

const MAX_CONNECTION_ID_LEN: usize = 20;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame {
    Padding,
    Ping,
    Ack {
        largest_acknowledged: u64,
        ack_delay: u64,
        first_ack_range: u64,
        additional_ranges: Vec<(u64, u64)>,
        ecn_counts: Option<[u64; 3]>,
    },
    ResetStream {
        stream_id: u64,
        application_error_code: u64,
        final_size: u64,
    },
    StopSending {
        stream_id: u64,
        application_error_code: u64,
    },
    Crypto {
        offset: u64,
        data: Vec<u8>,
    },
    NewToken(Vec<u8>),
    Stream {
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    },
    MaxData(u64),
    MaxStreamData {
        stream_id: u64,
        maximum: u64,
    },
    MaxStreams {
        bidirectional: bool,
        maximum: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        stream_id: u64,
        limit: u64,
    },
    StreamsBlocked {
        bidirectional: bool,
        limit: u64,
    },
    NewConnectionId {
        sequence: u64,
        retire_prior_to: u64,
        connection_id: Vec<u8>,
        stateless_reset_token: [u8; 16],
    },
    RetireConnectionId(u64),
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    ConnectionClose {
        application: bool,
        error_code: u64,
        frame_type: Option<u64>,
        reason: Vec<u8>,
    },
    HandshakeDone,
    Datagram(Vec<u8>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameParseError {
    VarInt(VarIntError),
    NonMinimalFrameType,
    Truncated,
    InvalidValue,
    TooManyFrames,
    UnsupportedFrameType(u64),
}

impl From<VarIntError> for FrameParseError {
    fn from(value: VarIntError) -> Self {
        Self::VarInt(value)
    }
}

impl core::fmt::Display for FrameParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::VarInt(error) => error.fmt(f),
            Self::NonMinimalFrameType => f.write_str("non-minimal QUIC frame type encoding"),
            Self::Truncated => f.write_str("truncated QUIC frame"),
            Self::InvalidValue => f.write_str("invalid QUIC frame value"),
            Self::TooManyFrames => f.write_str("QUIC frame-count limit exceeded"),
            Self::UnsupportedFrameType(frame_type) => {
                write!(f, "unsupported QUIC frame type {frame_type}")
            }
        }
    }
}

impl std::error::Error for FrameParseError {}

struct Reader<'a> {
    input: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, cursor: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len() - self.cursor
    }

    fn varint(&mut self) -> Result<u64, FrameParseError> {
        let (value, consumed) = decode_varint(&self.input[self.cursor..])?;
        self.cursor += consumed;
        Ok(value)
    }

    fn frame_type(&mut self) -> Result<u64, FrameParseError> {
        let start = self.cursor;
        let value = self.varint()?;
        let encoded_width = self.cursor - start;
        if varint_width(value)? != encoded_width {
            return Err(FrameParseError::NonMinimalFrameType);
        }
        Ok(value)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], FrameParseError> {
        let end = self
            .cursor
            .checked_add(length)
            .ok_or(FrameParseError::Truncated)?;
        let bytes = self
            .input
            .get(self.cursor..end)
            .ok_or(FrameParseError::Truncated)?;
        self.cursor = end;
        Ok(bytes)
    }

    fn length_prefixed_bytes(&mut self) -> Result<Vec<u8>, FrameParseError> {
        let length = usize::try_from(self.varint()?).map_err(|_| FrameParseError::InvalidValue)?;
        Ok(self.take(length)?.to_vec())
    }
}

/// Parse frames from a QUIC packet payload after packet protection is removed.
///
/// `max_frames` bounds both the returned list and repeated control structures.
/// A frame with a length-delimited payload is additionally bounded by the
/// supplied packet slice. Unknown frame types fail closed; this subset is not a
/// complete QUIC implementation.
pub fn decode_frames(input: &[u8], max_frames: usize) -> Result<Vec<Frame>, FrameParseError> {
    let mut reader = Reader::new(input);
    let mut frames = Vec::new();
    while reader.remaining() != 0 {
        let frame_type = reader.frame_type()?;
        // A padding frame is any run of zero bytes. Collapse each run to one
        // logical frame so large valid PADDING payloads do not exhaust the
        // semantic frame-count bound byte by byte.
        if frame_type == 0 && matches!(frames.last(), Some(Frame::Padding)) {
            continue;
        }
        if frames.len() >= max_frames {
            return Err(FrameParseError::TooManyFrames);
        }
        let frame = match frame_type {
            0x00 => Frame::Padding,
            0x01 => Frame::Ping,
            0x02 | 0x03 => {
                let largest_acknowledged = reader.varint()?;
                let ack_delay = reader.varint()?;
                let range_count =
                    usize::try_from(reader.varint()?).map_err(|_| FrameParseError::InvalidValue)?;
                if range_count >= max_frames {
                    return Err(FrameParseError::TooManyFrames);
                }
                let minimum_range_bytes = range_count
                    .checked_mul(2)
                    .and_then(|bytes| bytes.checked_add(if frame_type == 0x03 { 4 } else { 1 }))
                    .ok_or(FrameParseError::InvalidValue)?;
                if range_count >= max_frames || minimum_range_bytes > reader.remaining() {
                    return Err(if minimum_range_bytes > reader.remaining() {
                        FrameParseError::Truncated
                    } else {
                        FrameParseError::TooManyFrames
                    });
                }
                let first_ack_range = reader.varint()?;
                if first_ack_range > largest_acknowledged {
                    return Err(FrameParseError::InvalidValue);
                }
                let mut lowest = largest_acknowledged - first_ack_range;
                let mut additional_ranges = Vec::with_capacity(range_count);
                for _ in 0..range_count {
                    let gap = reader.varint()?;
                    let range = reader.varint()?;
                    let missing_and_gap =
                        gap.checked_add(2).ok_or(FrameParseError::InvalidValue)?;
                    lowest = lowest
                        .checked_sub(missing_and_gap)
                        .ok_or(FrameParseError::InvalidValue)?;
                    if range > lowest {
                        return Err(FrameParseError::InvalidValue);
                    }
                    lowest -= range;
                    additional_ranges.push((gap, range));
                }
                let ecn_counts = if frame_type == 0x03 {
                    Some([reader.varint()?, reader.varint()?, reader.varint()?])
                } else {
                    None
                };
                Frame::Ack {
                    largest_acknowledged,
                    ack_delay,
                    first_ack_range,
                    additional_ranges,
                    ecn_counts,
                }
            }
            0x04 => Frame::ResetStream {
                stream_id: reader.varint()?,
                application_error_code: reader.varint()?,
                final_size: reader.varint()?,
            },
            0x05 => Frame::StopSending {
                stream_id: reader.varint()?,
                application_error_code: reader.varint()?,
            },
            0x06 => Frame::Crypto {
                offset: reader.varint()?,
                data: reader.length_prefixed_bytes()?,
            },
            0x07 => Frame::NewToken(reader.length_prefixed_bytes()?),
            0x08..=0x0f => {
                let stream_id = reader.varint()?;
                let offset = if frame_type & 0x04 != 0 {
                    reader.varint()?
                } else {
                    0
                };
                let data = if frame_type & 0x02 != 0 {
                    reader.length_prefixed_bytes()?
                } else {
                    let rest = reader.take(reader.remaining())?;
                    rest.to_vec()
                };
                if offset
                    .checked_add(data.len() as u64)
                    .is_none_or(|end| end > MAX_VARINT)
                {
                    return Err(FrameParseError::InvalidValue);
                }
                Frame::Stream {
                    stream_id,
                    offset,
                    fin: frame_type & 0x01 != 0,
                    data,
                }
            }
            0x10 => Frame::MaxData(reader.varint()?),
            0x11 => Frame::MaxStreamData {
                stream_id: reader.varint()?,
                maximum: reader.varint()?,
            },
            0x12 | 0x13 => {
                let maximum = reader.varint()?;
                if maximum > (1_u64 << 60) {
                    return Err(FrameParseError::InvalidValue);
                }
                Frame::MaxStreams {
                    bidirectional: frame_type == 0x12,
                    maximum,
                }
            }
            0x14 => Frame::DataBlocked(reader.varint()?),
            0x15 => Frame::StreamDataBlocked {
                stream_id: reader.varint()?,
                limit: reader.varint()?,
            },
            0x16 | 0x17 => {
                let limit = reader.varint()?;
                if limit > (1_u64 << 60) {
                    return Err(FrameParseError::InvalidValue);
                }
                Frame::StreamsBlocked {
                    bidirectional: frame_type == 0x16,
                    limit,
                }
            }
            0x18 => {
                let sequence = reader.varint()?;
                let retire_prior_to = reader.varint()?;
                if retire_prior_to > sequence {
                    return Err(FrameParseError::InvalidValue);
                }
                let connection_id_len =
                    usize::from(*reader.take(1)?.first().ok_or(FrameParseError::Truncated)?);
                if !(1..=MAX_CONNECTION_ID_LEN).contains(&connection_id_len) {
                    return Err(FrameParseError::InvalidValue);
                }
                let connection_id = reader.take(connection_id_len)?.to_vec();
                let token: [u8; 16] = reader
                    .take(16)?
                    .try_into()
                    .map_err(|_| FrameParseError::Truncated)?;
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    connection_id,
                    stateless_reset_token: token,
                }
            }
            0x19 => Frame::RetireConnectionId(reader.varint()?),
            0x1a => Frame::PathChallenge(
                reader
                    .take(8)?
                    .try_into()
                    .map_err(|_| FrameParseError::Truncated)?,
            ),
            0x1b => Frame::PathResponse(
                reader
                    .take(8)?
                    .try_into()
                    .map_err(|_| FrameParseError::Truncated)?,
            ),
            0x1c | 0x1d => {
                let application = frame_type == 0x1d;
                let error_code = reader.varint()?;
                let close_frame_type = if application {
                    None
                } else {
                    Some(reader.varint()?)
                };
                let reason = reader.length_prefixed_bytes()?;
                Frame::ConnectionClose {
                    application,
                    error_code,
                    frame_type: close_frame_type,
                    reason,
                }
            }
            0x1e => Frame::HandshakeDone,
            0x30 => Frame::Datagram(reader.take(reader.remaining())?.to_vec()),
            0x31 => Frame::Datagram(reader.length_prefixed_bytes()?),
            other => return Err(FrameParseError::UnsupportedFrameType(other)),
        };
        frames.push(frame);
    }
    Ok(frames)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameEncodeError {
    VarInt(VarIntError),
    InvalidValue,
    TooManyFrames,
    PacketTooLarge,
}

impl From<VarIntError> for FrameEncodeError {
    fn from(value: VarIntError) -> Self {
        Self::VarInt(value)
    }
}
impl core::fmt::Display for FrameEncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::VarInt(error) => error.fmt(f),
            Self::InvalidValue => f.write_str("invalid QUIC frame value"),
            Self::TooManyFrames => f.write_str("QUIC frame-count limit exceeded"),
            Self::PacketTooLarge => {
                f.write_str("encoded QUIC frame payload exceeds the datagram limit")
            }
        }
    }
}
impl std::error::Error for FrameEncodeError {}

/// Encode the supported RFC 9000 frame subset using shortest-form integers.
/// The output is built transactionally and capped at the QUIC UDP payload limit.
pub fn encode_frames(frames: &[Frame], max_frames: usize) -> Result<Vec<u8>, FrameEncodeError> {
    if frames.len() > max_frames {
        return Err(FrameEncodeError::TooManyFrames);
    }
    let mut output = Vec::new();
    for frame in frames {
        encode_one_frame(frame, &mut output)?;
        if output.len() > crate::packet::MAX_UDP_PAYLOAD_BYTES {
            return Err(FrameEncodeError::PacketTooLarge);
        }
    }
    Ok(output)
}

fn push_varint(output: &mut Vec<u8>, value: u64) -> Result<(), FrameEncodeError> {
    let mut bytes = [0u8; 8];
    let width = encode_varint(value, &mut bytes)?;
    output.extend_from_slice(&bytes[..width]);
    Ok(())
}
fn push_length_prefixed(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), FrameEncodeError> {
    if bytes.len() > crate::packet::MAX_UDP_PAYLOAD_BYTES {
        return Err(FrameEncodeError::PacketTooLarge);
    }
    push_varint(
        output,
        u64::try_from(bytes.len()).map_err(|_| FrameEncodeError::PacketTooLarge)?,
    )?;
    output.extend_from_slice(bytes);
    Ok(())
}
fn encode_one_frame(frame: &Frame, output: &mut Vec<u8>) -> Result<(), FrameEncodeError> {
    match frame {
        Frame::Padding => output.push(0),
        Frame::Ping => output.push(1),
        Frame::Ack {
            largest_acknowledged,
            ack_delay,
            first_ack_range,
            additional_ranges,
            ecn_counts,
        } => {
            if additional_ranges.len() >= 256 || first_ack_range > largest_acknowledged {
                return Err(FrameEncodeError::InvalidValue);
            }
            let mut lowest = largest_acknowledged - first_ack_range;
            for (gap, range) in additional_ranges {
                let missing_and_gap = gap.checked_add(2).ok_or(FrameEncodeError::InvalidValue)?;
                lowest = lowest
                    .checked_sub(missing_and_gap)
                    .ok_or(FrameEncodeError::InvalidValue)?;
                if *range > lowest {
                    return Err(FrameEncodeError::InvalidValue);
                }
                lowest -= range;
            }
            push_varint(output, if ecn_counts.is_some() { 0x03 } else { 0x02 })?;
            push_varint(output, *largest_acknowledged)?;
            push_varint(output, *ack_delay)?;
            push_varint(output, additional_ranges.len() as u64)?;
            push_varint(output, *first_ack_range)?;
            for (gap, range) in additional_ranges {
                push_varint(output, *gap)?;
                push_varint(output, *range)?;
            }
            if let Some(counts) = ecn_counts {
                for count in counts {
                    push_varint(output, *count)?;
                }
            }
        }
        Frame::ResetStream {
            stream_id,
            application_error_code,
            final_size,
        } => {
            push_varint(output, 0x04)?;
            push_varint(output, *stream_id)?;
            push_varint(output, *application_error_code)?;
            push_varint(output, *final_size)?;
        }
        Frame::StopSending {
            stream_id,
            application_error_code,
        } => {
            push_varint(output, 0x05)?;
            push_varint(output, *stream_id)?;
            push_varint(output, *application_error_code)?;
        }
        Frame::Crypto { offset, data } => {
            if offset
                .checked_add(data.len() as u64)
                .is_none_or(|end| end > MAX_VARINT)
            {
                return Err(FrameEncodeError::InvalidValue);
            }
            push_varint(output, 0x06)?;
            push_varint(output, *offset)?;
            push_length_prefixed(output, data)?;
        }
        Frame::NewToken(token) => {
            push_varint(output, 0x07)?;
            push_length_prefixed(output, token)?;
        }
        Frame::Stream {
            stream_id,
            offset,
            fin,
            data,
        } => {
            if offset
                .checked_add(data.len() as u64)
                .is_none_or(|end| end > MAX_VARINT)
            {
                return Err(FrameEncodeError::InvalidValue);
            }
            let frame_type =
                0x08 | 0x02 | (if *offset != 0 { 0x04 } else { 0 }) | (if *fin { 0x01 } else { 0 });
            push_varint(output, frame_type)?;
            push_varint(output, *stream_id)?;
            if *offset != 0 {
                push_varint(output, *offset)?;
            }
            push_length_prefixed(output, data)?;
        }
        Frame::MaxData(maximum) => {
            push_varint(output, 0x10)?;
            push_varint(output, *maximum)?;
        }
        Frame::MaxStreamData { stream_id, maximum } => {
            push_varint(output, 0x11)?;
            push_varint(output, *stream_id)?;
            push_varint(output, *maximum)?;
        }
        Frame::MaxStreams {
            bidirectional,
            maximum,
        } => {
            push_varint(output, if *bidirectional { 0x12 } else { 0x13 })?;
            push_varint(output, *maximum)?;
        }
        Frame::DataBlocked(limit) => {
            push_varint(output, 0x14)?;
            push_varint(output, *limit)?;
        }
        Frame::StreamDataBlocked { stream_id, limit } => {
            push_varint(output, 0x15)?;
            push_varint(output, *stream_id)?;
            push_varint(output, *limit)?;
        }
        Frame::StreamsBlocked {
            bidirectional,
            limit,
        } => {
            push_varint(output, if *bidirectional { 0x16 } else { 0x17 })?;
            push_varint(output, *limit)?;
        }
        Frame::NewConnectionId {
            sequence,
            retire_prior_to,
            connection_id,
            stateless_reset_token,
        } => {
            if retire_prior_to > sequence
                || connection_id.is_empty()
                || connection_id.len() > MAX_CONNECTION_ID_LEN
            {
                return Err(FrameEncodeError::InvalidValue);
            }
            push_varint(output, 0x18)?;
            push_varint(output, *sequence)?;
            push_varint(output, *retire_prior_to)?;
            output.push(connection_id.len() as u8);
            output.extend_from_slice(connection_id);
            output.extend_from_slice(stateless_reset_token);
        }
        Frame::RetireConnectionId(sequence) => {
            push_varint(output, 0x19)?;
            push_varint(output, *sequence)?;
        }
        Frame::PathChallenge(data) => {
            push_varint(output, 0x1a)?;
            output.extend_from_slice(data);
        }
        Frame::PathResponse(data) => {
            push_varint(output, 0x1b)?;
            output.extend_from_slice(data);
        }
        Frame::ConnectionClose {
            application,
            error_code,
            frame_type,
            reason,
        } => {
            match (*application, frame_type) {
                (true, None) => {
                    push_varint(output, 0x1d)?;
                    push_varint(output, *error_code)?;
                }
                (false, Some(close_type)) => {
                    push_varint(output, 0x1c)?;
                    push_varint(output, *error_code)?;
                    push_varint(output, *close_type)?;
                }
                _ => return Err(FrameEncodeError::InvalidValue),
            }
            push_length_prefixed(output, reason)?;
        }
        Frame::HandshakeDone => push_varint(output, 0x1e)?,
        Frame::Datagram(data) => {
            push_varint(output, 0x31)?;
            push_length_prefixed(output, data)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_frames_encode_and_decode_round_trip() {
        let frames = vec![
            Frame::Padding,
            Frame::Ping,
            Frame::Ack {
                largest_acknowledged: 30,
                ack_delay: 7,
                first_ack_range: 2,
                additional_ranges: vec![(2, 3)],
                ecn_counts: Some([1, 2, 3]),
            },
            Frame::ResetStream {
                stream_id: 5,
                application_error_code: 7,
                final_size: 99,
            },
            Frame::StopSending {
                stream_id: 5,
                application_error_code: 8,
            },
            Frame::Crypto {
                offset: 4,
                data: vec![1, 2, 3],
            },
            Frame::NewToken(vec![4, 5]),
            Frame::Stream {
                stream_id: 9,
                offset: 12,
                fin: true,
                data: vec![6, 7],
            },
            Frame::MaxData(1000),
            Frame::MaxStreamData {
                stream_id: 9,
                maximum: 2000,
            },
            Frame::MaxStreams {
                bidirectional: true,
                maximum: 4,
            },
            Frame::MaxStreams {
                bidirectional: false,
                maximum: 5,
            },
            Frame::DataBlocked(3000),
            Frame::StreamDataBlocked {
                stream_id: 9,
                limit: 4000,
            },
            Frame::StreamsBlocked {
                bidirectional: true,
                limit: 6,
            },
            Frame::StreamsBlocked {
                bidirectional: false,
                limit: 7,
            },
            Frame::NewConnectionId {
                sequence: 7,
                retire_prior_to: 5,
                connection_id: vec![9, 8, 7, 6],
                stateless_reset_token: [0x5a; 16],
            },
            Frame::RetireConnectionId(2),
            Frame::PathChallenge([0x11; 8]),
            Frame::PathResponse([0x22; 8]),
            Frame::ConnectionClose {
                application: false,
                error_code: 3,
                frame_type: Some(0x0a),
                reason: b"transport close".to_vec(),
            },
            Frame::ConnectionClose {
                application: true,
                error_code: 4,
                frame_type: None,
                reason: b"application close".to_vec(),
            },
            Frame::HandshakeDone,
            Frame::Datagram(vec![0xaa, 0xbb]),
        ];
        let wire = encode_frames(&frames, 64).unwrap();
        assert_eq!(decode_frames(&wire, 64).unwrap(), frames);
    }

    #[test]
    fn frame_encoder_rejects_invalid_values_and_bounds_payload() {
        assert_eq!(
            encode_frames(
                &[Frame::Ack {
                    largest_acknowledged: 1,
                    ack_delay: 0,
                    first_ack_range: 2,
                    additional_ranges: vec![],
                    ecn_counts: None
                }],
                4
            ),
            Err(FrameEncodeError::InvalidValue)
        );
        assert_eq!(
            encode_frames(
                &[Frame::ConnectionClose {
                    application: true,
                    error_code: 1,
                    frame_type: Some(0x01),
                    reason: vec![]
                }],
                4
            ),
            Err(FrameEncodeError::InvalidValue)
        );
        assert_eq!(
            encode_frames(
                &[Frame::NewConnectionId {
                    sequence: 1,
                    retire_prior_to: 2,
                    connection_id: vec![1],
                    stateless_reset_token: [0; 16]
                }],
                4
            ),
            Err(FrameEncodeError::InvalidValue)
        );
        assert_eq!(
            encode_frames(&[Frame::Ping], 0),
            Err(FrameEncodeError::TooManyFrames)
        );
        assert_eq!(
            encode_frames(
                &[Frame::Datagram(vec![
                    0;
                    crate::packet::MAX_UDP_PAYLOAD_BYTES
                        + 1
                ])],
                4
            ),
            Err(FrameEncodeError::PacketTooLarge)
        );
    }

    #[test]
    fn parses_common_crypto_stream_and_padding_frames() {
        let payload = [
            0x00, // PADDING
            0x01, // PING
            0x06, 0x00, 0x03, 0xaa, 0xbb, 0xcc, // CRYPTO
            0x0e, 0x01, 0x00, 0x03, 0x11, 0x22, 0x33, // STREAM: LEN + OFF
        ];
        assert_eq!(
            decode_frames(&payload, 8).unwrap(),
            vec![
                Frame::Padding,
                Frame::Ping,
                Frame::Crypto {
                    offset: 0,
                    data: vec![0xaa, 0xbb, 0xcc],
                },
                Frame::Stream {
                    stream_id: 1,
                    offset: 0,
                    fin: false,
                    data: vec![0x11, 0x22, 0x33],
                },
            ]
        );
    }

    #[test]
    fn parses_ack_ack_ecn_and_checks_ranges() {
        let ack = [0x02, 0x0a, 0x00, 0x00, 0x02];
        assert_eq!(
            decode_frames(&ack, 4).unwrap(),
            vec![Frame::Ack {
                largest_acknowledged: 10,
                ack_delay: 0,
                first_ack_range: 2,
                additional_ranges: vec![],
                ecn_counts: None,
            }]
        );
        let ack_ecn = [0x03, 0x03, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03];
        assert_eq!(
            decode_frames(&ack_ecn, 4).unwrap()[0],
            Frame::Ack {
                largest_acknowledged: 3,
                ack_delay: 0,
                first_ack_range: 0,
                additional_ranges: vec![],
                ecn_counts: Some([1, 2, 3]),
            }
        );
        let underflow = [0x02, 0x01, 0x00, 0x00, 0x02];
        assert_eq!(
            decode_frames(&underflow, 4),
            Err(FrameParseError::InvalidValue)
        );
    }

    #[test]
    fn stream_without_length_consumes_the_rest_of_packet() {
        let payload = [0x08, 0x03, 0xde, 0xad];
        assert_eq!(
            decode_frames(&payload, 2).unwrap(),
            vec![Frame::Stream {
                stream_id: 3,
                offset: 0,
                fin: false,
                data: vec![0xde, 0xad],
            }]
        );
    }

    #[test]
    fn parses_connection_close_and_datagram_frames() {
        let close = [0x1d, 0x02, 0x02, b'n', b'o'];
        assert_eq!(
            decode_frames(&close, 2).unwrap(),
            vec![Frame::ConnectionClose {
                application: true,
                error_code: 2,
                frame_type: None,
                reason: b"no".to_vec(),
            }]
        );
        let datagram = [0x31, 0x03, 0x01, 0x02, 0x03];
        assert_eq!(
            decode_frames(&datagram, 2).unwrap(),
            vec![Frame::Datagram(vec![1, 2, 3])]
        );
    }

    #[test]
    fn rejects_non_minimal_frame_types_unknown_frames_and_truncation() {
        assert_eq!(
            decode_frames(&[0x40, 0x01], 2),
            Err(FrameParseError::NonMinimalFrameType)
        );
        assert_eq!(
            decode_frames(&[0x1f], 2),
            Err(FrameParseError::UnsupportedFrameType(0x1f))
        );
        assert_eq!(
            decode_frames(&[0x06, 0x00, 0x02, 0xaa], 2),
            Err(FrameParseError::Truncated)
        );
    }

    #[test]
    fn rejects_unbounded_ack_range_claims_before_allocating() {
        let mut payload = vec![0x02, 0x00, 0x00, 0xff];
        payload.extend_from_slice(&[0xff; 7]);
        assert_eq!(
            decode_frames(&payload, usize::MAX),
            Err(FrameParseError::Truncated)
        );
    }

    #[test]
    fn rejects_invalid_connection_id_retirement_and_length() {
        // NEW_CONNECTION_ID with retire_prior_to greater than sequence.
        let retire_underflow = [0x18, 0x00, 0x01];
        assert_eq!(
            decode_frames(&retire_underflow, 2),
            Err(FrameParseError::InvalidValue)
        );
        // sequence=0, retire_prior_to=0, zero-length connection ID.
        let empty_connection_id = [0x18, 0x00, 0x00, 0x00];
        assert_eq!(
            decode_frames(&empty_connection_id, 2),
            Err(FrameParseError::InvalidValue)
        );
    }

    #[test]
    fn enforces_frame_count_limit() {
        assert_eq!(
            decode_frames(&[0x01, 0x01], 1),
            Err(FrameParseError::TooManyFrames)
        );
    }

    #[test]
    fn collapses_long_padding_runs_without_exhausting_frame_limit() {
        let mut payload = vec![0x01];
        payload.extend(std::iter::repeat(0).take(1200));
        assert_eq!(
            decode_frames(&payload, 2),
            Ok(vec![Frame::Ping, Frame::Padding])
        );
    }
}
