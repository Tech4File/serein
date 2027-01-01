//! Bounded HTTP/3 extended-CONNECT request decoding for one request stream.
//!
//! This is not WebTransport acceptance or authorization. The caller must wait
//! for the peer SETTINGS and negotiate a mutually supported WT draft, check
//! QUIC/H3 datagrams, bind the origin to the pinned Serein server identity,
//! authenticate a device ticket, and enforce lifetime/stream limits before
//! dispatching any call data.
use crate::quic_transport::{StreamReassembler, StreamReassemblyError};
use serein_core::quic::{decode_varint, encode_varint, qpack, webtransport_h3, VarIntError};

const MAX_REQUEST_BYTES: u64 = 16 * 1024;
#[derive(Debug)]
pub enum ConnectError {
    InvalidStream,
    TooLarge,
    UnexpectedFrame,
    AlreadyDecoded,
    Ended,
    InvalidVarint,
    Reassembly(StreamReassemblyError),
    Compression(qpack::QpackError),
    Fields(webtransport_h3::ConnectError),
}
pub struct ConnectRequest {
    stream_id: u64,
    reassembler: StreamReassembler,
    bytes: Vec<u8>,
    trailing: Vec<u8>,
    decoded: bool,
    failed: bool,
    authority: String,
    path: String,
    origin: String,
}
impl ConnectRequest {
    pub fn new(
        stream_id: u64,
        authority: &str,
        path: &str,
        origin: &str,
    ) -> Result<Self, ConnectError> {
        if stream_id & 3 != 0 || stream_id > serein_core::quic::MAX_VARINT {
            return Err(ConnectError::InvalidStream);
        }
        if authority.is_empty()
            || authority.len() > 253
            || !path.starts_with('/')
            || path.len() > 1024
            || !origin.starts_with("https://")
            || origin.len() > 2048
        {
            return Err(ConnectError::Fields(
                webtransport_h3::ConnectError::MissingOrMismatchedField,
            ));
        }
        Ok(Self {
            stream_id,
            reassembler: StreamReassembler::new(),
            bytes: Vec::new(),
            trailing: Vec::new(),
            decoded: false,
            failed: false,
            authority: authority.to_owned(),
            path: path.to_owned(),
            origin: origin.to_owned(),
        })
    }
    /// Any ordered bytes received immediately after the HEADERS frame (e.g.
    /// Chrome GREASE frames or WebTransport DATA capsules coalesced into the
    /// same QUIC packet). Call once after `receive` returns `Some(_)`.
    pub fn take_trailing(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.trailing)
    }
    /// Returns decoded fields only after a complete HEADERS block passes the
    /// strict exact-origin/authority/path shape check. Finite input may arrive in
    /// any QUIC offset order. A returned request is NOT an accepted session.
    pub fn receive(
        &mut self,
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Option<Vec<qpack::Field>>, ConnectError> {
        if self.failed || self.decoded {
            return Err(ConnectError::AlreadyDecoded);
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
    ) -> Result<Option<Vec<qpack::Field>>, ConnectError> {
        if stream_id != self.stream_id {
            return Err(ConnectError::InvalidStream);
        }
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|n| n > MAX_REQUEST_BYTES)
        {
            return Err(ConnectError::TooLarge);
        }
        self.bytes.extend_from_slice(
            &self
                .reassembler
                .insert(offset, data, fin)
                .map_err(ConnectError::Reassembly)?,
        );
        fn take(input: &[u8]) -> Result<Option<(u64, usize)>, ConnectError> {
            match decode_varint(input) {
                Ok(value) => Ok(Some(value)),
                Err(VarIntError::Truncated { .. }) => Ok(None),
                Err(_) => Err(ConnectError::InvalidVarint),
            }
        }
        let Some((kind, a)) = take(&self.bytes)? else {
            return if self.reassembler.is_finished() {
                Err(ConnectError::Ended)
            } else {
                Ok(None)
            };
        };
        if kind != 1 {
            return Err(ConnectError::UnexpectedFrame);
        }
        let Some((length, b)) = take(&self.bytes[a..])? else {
            return if self.reassembler.is_finished() {
                Err(ConnectError::Ended)
            } else {
                Ok(None)
            };
        };
        let length = usize::try_from(length).map_err(|_| ConnectError::TooLarge)?;
        if length > qpack::MAX_ENCODED {
            return Err(ConnectError::TooLarge);
        }
        let total = a
            .checked_add(b)
            .and_then(|n| n.checked_add(length))
            .ok_or(ConnectError::TooLarge)?;
        if self.bytes.len() < total {
            return if self.reassembler.is_finished() {
                Err(ConnectError::Ended)
            } else {
                Ok(None)
            };
        }
        if self.reassembler.is_finished() {
            return Err(ConnectError::Ended);
        }
        let trailing = if self.bytes.len() > total {
            self.bytes.split_off(total)
        } else {
            Vec::new()
        };
        let fields = qpack::decode(&self.bytes[a + b..total]).map_err(ConnectError::Compression)?;
        let refs = fields
            .iter()
            .map(|f| (f.name.as_str(), f.value.as_str()))
            .collect::<Vec<_>>();
        webtransport_h3::validate_connect(&refs, &self.authority, &self.path, &self.origin)
            .map_err(ConnectError::Fields)?;
        self.decoded = true;
        self.bytes.clear();
        self.trailing = trailing;
        Ok(Some(fields))
    }
}

/// Encode a bounded HTTP/3 HEADERS frame, useful for tests or an explicit
/// refusal response. A status by itself does not authorize a WebTransport call.
pub fn headers_frame(fields: &[(&str, &str)]) -> Result<Vec<u8>, ConnectError> {
    let section = qpack::encode(fields).map_err(ConnectError::Compression)?;
    let mut buffer = [0u8; 8];
    let size =
        encode_varint(section.len() as u64, &mut buffer).map_err(|_| ConnectError::TooLarge)?;
    let mut frame = Vec::with_capacity(1 + size + section.len());
    frame.push(1);
    frame.extend_from_slice(&buffer[..size]);
    frame.extend_from_slice(&section);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn headers(origin: &str) -> Vec<u8> {
        headers_frame(&[
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            (":scheme", "https"),
            (":authority", "relay.example:443"),
            (":path", "/call"),
            ("origin", origin),
        ])
        .unwrap()
    }
    fn decoder() -> ConnectRequest {
        ConnectRequest::new(0, "relay.example:443", "/call", "https://chat.example").unwrap()
    }
    #[test]
    fn validates_fragmented_reordered_connect_without_accepting_session() {
        let bytes = headers("https://chat.example");
        let split = bytes.len() / 2;
        let mut request = decoder();
        assert!(request
            .receive(0, split as u64, false, &bytes[split..])
            .unwrap()
            .is_none());
        let fields = request
            .receive(0, 0, false, &bytes[..split])
            .unwrap()
            .unwrap();
        assert_eq!(fields[0].value, "CONNECT");
        assert!(matches!(
            request.receive(0, bytes.len() as u64, false, &[]),
            Err(ConnectError::AlreadyDecoded)
        ));
    }
    #[test]
    fn rejects_wrong_origin_stream_fin_and_non_headers() {
        assert!(matches!(
            decoder().receive(0, 0, false, &headers("https://evil.example")),
            Err(ConnectError::Fields(_))
        ));
        assert!(matches!(
            decoder().receive(4, 0, false, &headers("https://chat.example")),
            Err(ConnectError::InvalidStream)
        ));
        assert!(matches!(
            decoder().receive(0, 0, true, &headers("https://chat.example")),
            Err(ConnectError::Ended)
        ));
        assert!(matches!(
            decoder().receive(0, 0, false, &[0, 0]),
            Err(ConnectError::UnexpectedFrame)
        ));
    }
    #[test]
    fn preserves_trailing_frame_bytes_coalesced_after_headers() {
        let mut bytes = headers("https://chat.example");
        let trailing_frame = [0x00u8, 0x02, 0xaa, 0xbb];
        bytes.extend_from_slice(&trailing_frame);
        let mut request = decoder();
        let fields = request.receive(0, 0, false, &bytes).unwrap().unwrap();
        assert_eq!(fields[0].value, "CONNECT");
        assert_eq!(request.take_trailing(), trailing_frame);
        assert!(request.take_trailing().is_empty());
    }
}
