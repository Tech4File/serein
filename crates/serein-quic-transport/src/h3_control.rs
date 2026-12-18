//! HTTP/3 critical-stream lifecycle over authenticated QUIC STREAM frames.
//!
//! This is the control-plane part of HTTP/3 only. It does not implement QPACK
//! field sections, HTTP requests, CONNECT, WebTransport or authentication and
//! MUST NOT be reported as an available call endpoint. Dynamic QPACK capacity
//! is zero; instructions using the dynamic table are rejected.
use crate::quic_transport::{StreamReassembler, StreamReassemblyError};
use serein_core::quic::{
    decode_varint,
    webtransport_h3::{ControlStream, H3Error},
    Frame, VarIntError,
};
use std::collections::HashMap;

const MAX_PEER_UNI_STREAMS: usize = 16;
const MAX_CRITICAL_BYTES: u64 = 8192;
const H3_CONTROL: u64 = 0;
const QPACK_ENCODER: u64 = 2;
const QPACK_DECODER: u64 = 3;

#[derive(Debug)]
pub enum H3ControlError {
    InvalidStream,
    DuplicateCriticalStream,
    CriticalStreamClosed,
    StreamLimit,
    InvalidStreamType,
    InvalidQpackInstruction,
    AlreadyStarted,
    Reassembly(StreamReassemblyError),
    Control(H3Error),
    Failed,
}
struct Incoming {
    reassembler: StreamReassembler,
    stream_type: Option<u64>,
    prefix: Vec<u8>,
}
pub struct H3ControlConnection {
    is_client: bool,
    started: bool,
    failed: bool,
    streams: HashMap<u64, Incoming>,
    peer_control: Option<u64>,
    peer_encoder: Option<u64>,
    peer_decoder: Option<u64>,
    control: ControlStream,
}
impl H3ControlConnection {
    pub fn new(is_client: bool) -> Self {
        Self {
            is_client,
            started: false,
            failed: false,
            streams: HashMap::new(),
            peer_control: None,
            peer_encoder: None,
            peer_decoder: None,
            control: ControlStream::default(),
        }
    }
    /// Opens the HTTP/3 control and QPACK critical streams. Empty SETTINGS means
    /// zero dynamic table capacity and advertises no WebTransport support. The
    /// caller sends the returned frames using its h3-negotiated QUIC endpoint.
    pub fn start(&mut self) -> Result<[Frame; 3], H3ControlError> {
        self.start_with_settings(&[])
    }

    /// Build explicit bounded SETTINGS for an experimental transport owner.
    /// Advertising an extension is a protocol promise: callers must implement
    /// every feature they advertise. The production default remains empty.
    pub fn start_with_settings(
        &mut self,
        settings: &[(u64, u64)],
    ) -> Result<[Frame; 3], H3ControlError> {
        if self.failed {
            return Err(H3ControlError::Failed);
        }
        if self.started {
            return Err(H3ControlError::AlreadyStarted);
        }
        if settings.len() > 64 {
            return Err(H3ControlError::StreamLimit);
        }
        let mut payload = Vec::new();
        let mut scratch = [0u8; 8];
        for &(id, value) in settings {
            for integer in [id, value] {
                let n = serein_core::quic::encode_varint(integer, &mut scratch)
                    .map_err(|_| H3ControlError::InvalidStreamType)?;
                payload.extend_from_slice(&scratch[..n]);
            }
        }
        // Reuse the decoder's duplicate/reserved/size checks before putting
        // an invalid SETTINGS frame on the wire.
        serein_core::quic::webtransport_h3::parse_settings(&payload)
            .map_err(H3ControlError::Control)?;
        let mut control = vec![0, 4];
        let n = serein_core::quic::encode_varint(payload.len() as u64, &mut scratch)
            .map_err(|_| H3ControlError::InvalidStreamType)?;
        control.extend_from_slice(&scratch[..n]);
        control.extend_from_slice(&payload);
        self.started = true;
        let first = if self.is_client { 2 } else { 3 };
        Ok([
            Frame::Stream {
                stream_id: first,
                offset: 0,
                fin: false,
                data: control,
            },
            Frame::Stream {
                stream_id: first + 4,
                offset: 0,
                fin: false,
                data: vec![2],
            },
            Frame::Stream {
                stream_id: first + 8,
                offset: 0,
                fin: false,
                data: vec![3],
            },
        ])
    }
    pub fn settings(&self) -> Option<&[(u64, u64)]> {
        self.control.settings()
    }
    /// Consume one peer-initiated unidirectional stream frame. Offsets may be
    /// reordered; critical streams are unique and must remain open. All errors
    /// poison the connection; the owner must close QUIC on error.
    pub fn receive(
        &mut self,
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<(), H3ControlError> {
        if self.failed {
            return Err(H3ControlError::Failed);
        }
        let result = self.receive_inner(stream_id, offset, fin, data);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn receive_inner(
        &mut self,
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<(), H3ControlError> {
        let peer_low_bits = if self.is_client { 3 } else { 2 };
        if stream_id & 3 != peer_low_bits {
            return Err(H3ControlError::InvalidStream);
        }
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > MAX_CRITICAL_BYTES)
        {
            return Err(H3ControlError::StreamLimit);
        }
        if !self.streams.contains_key(&stream_id) && self.streams.len() >= MAX_PEER_UNI_STREAMS {
            return Err(H3ControlError::StreamLimit);
        }
        let stream = self.streams.entry(stream_id).or_insert_with(|| Incoming {
            reassembler: StreamReassembler::new(),
            stream_type: None,
            prefix: Vec::new(),
        });
        let mut bytes = stream
            .reassembler
            .insert(offset, data, fin)
            .map_err(H3ControlError::Reassembly)?;
        if stream.stream_type.is_none() {
            stream.prefix.extend_from_slice(&bytes);
            match decode_varint(&stream.prefix) {
                Ok((kind, n)) => {
                    stream.stream_type = Some(kind);
                    bytes = stream.prefix[n..].to_vec();
                    stream.prefix.clear();
                    let slot = match kind {
                        H3_CONTROL => Some(&mut self.peer_control),
                        QPACK_ENCODER => Some(&mut self.peer_encoder),
                        QPACK_DECODER => Some(&mut self.peer_decoder),
                        _ => None,
                    };
                    if let Some(slot) = slot {
                        if slot.is_some() {
                            return Err(H3ControlError::DuplicateCriticalStream);
                        }
                        *slot = Some(stream_id);
                    }
                }
                Err(VarIntError::Truncated { .. }) if stream.prefix.len() < 8 => {
                    if stream.reassembler.is_finished() {
                        return Err(H3ControlError::InvalidStreamType);
                    }
                    return Ok(());
                }
                Err(_) => return Err(H3ControlError::InvalidStreamType),
            }
        }
        match stream.stream_type {
            Some(H3_CONTROL) => self.control.push(&bytes).map_err(H3ControlError::Control)?,
            // With zero dynamic capacity, only Set Dynamic Table Capacity(0)
            // is valid on the encoder stream. A decoder has no instructions for
            // us because this endpoint never encodes a dynamic reference.
            Some(QPACK_ENCODER) if bytes.iter().any(|b| *b != 0x20) => {
                return Err(H3ControlError::InvalidQpackInstruction)
            }
            Some(QPACK_DECODER) if !bytes.is_empty() => {
                return Err(H3ControlError::InvalidQpackInstruction)
            }
            _ => {}
        }
        if stream.reassembler.is_finished()
            && matches!(
                stream.stream_type,
                Some(H3_CONTROL | QPACK_ENCODER | QPACK_DECODER)
            )
        {
            return Err(H3ControlError::CriticalStreamClosed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_settings_roundtrip_and_invalid_settings_do_not_start() {
        let mut sender = H3ControlConnection::new(true);
        assert!(sender.start_with_settings(&[(0x33, 1), (0x33, 0)]).is_err());
        assert!(sender.start_with_settings(&[(2, 1)]).is_err());
        let frames = sender
            .start_with_settings(&[(0x33, 1), (0x2b603742, 1)])
            .unwrap();
        let mut receiver = H3ControlConnection::new(false);
        for frame in frames {
            let Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } = frame
            else {
                panic!()
            };
            receiver.receive(stream_id, offset, fin, &data).unwrap();
        }
        assert_eq!(receiver.settings(), Some(&[(0x33, 1), (0x2b603742, 1)][..]));
    }
    #[test]
    fn accepts_fragmented_reordered_control_and_forbids_closed_critical_stream() {
        let mut h3 = H3ControlConnection::new(false);
        assert!(h3.start().is_ok());
        h3.receive(2, 2, false, &[0]).unwrap();
        assert!(h3.settings().is_none());
        h3.receive(2, 0, false, &[0, 4]).unwrap();
        assert_eq!(h3.settings(), Some(&[][..]));
        h3.receive(6, 0, false, &[2, 0x20]).unwrap();
        h3.receive(10, 0, false, &[3]).unwrap();
        assert!(matches!(
            h3.receive(2, 3, true, &[]),
            Err(H3ControlError::CriticalStreamClosed)
        ));
        assert!(matches!(
            h3.receive(14, 0, false, &[0]),
            Err(H3ControlError::Failed)
        ));
    }
    #[test]
    fn rejects_duplicates_dynamic_qpack_wrong_direction_and_unbounded_offsets() {
        let mut h3 = H3ControlConnection::new(false);
        h3.receive(2, 0, false, &[0, 4, 0]).unwrap();
        assert!(matches!(
            h3.receive(6, 0, false, &[0]),
            Err(H3ControlError::DuplicateCriticalStream)
        ));
        let mut h3 = H3ControlConnection::new(false);
        assert!(matches!(
            h3.receive(2, 0, false, &[2, 0x21]),
            Err(H3ControlError::InvalidQpackInstruction)
        ));
        let mut h3 = H3ControlConnection::new(false);
        assert!(matches!(
            h3.receive(3, 0, false, &[0]),
            Err(H3ControlError::InvalidStream)
        ));
        let mut h3 = H3ControlConnection::new(false);
        assert!(matches!(
            h3.receive(2, 8192, false, &[0]),
            Err(H3ControlError::StreamLimit)
        ));
    }
}
