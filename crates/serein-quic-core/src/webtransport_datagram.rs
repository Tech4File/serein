//! Bounded HTTP Datagram context framing for a WebTransport CONNECT stream.
//!
//! This is a framing primitive, NOT an HTTP/3 or WebTransport server. The caller
//! must independently authenticate the HTTP/3 connection, verify the origin and
//! CONNECT response, and validate session lifetime before using these bytes.
//! HTTP Datagrams prepend the Quarter Stream ID to a QUIC DATAGRAM payload.
use crate::{decode_varint, encode_varint, MAX_VARINT};

/// Datagram budget for the current Serein QUIC packet path, including context.
pub const MAX_WEBTRANSPORT_DATAGRAM_BYTES: usize = 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramError {
    InvalidConnectStream,
    InvalidContext,
    WrongSession,
    TooLarge,
}

fn quarter_stream_id(connect_stream: u64) -> Result<u64, DatagramError> {
    // A CONNECT request is initiated by the client on a bidirectional stream.
    if connect_stream > MAX_VARINT || connect_stream & 3 != 0 {
        return Err(DatagramError::InvalidConnectStream);
    }
    Ok(connect_stream / 4)
}

/// Frame a datagram only for an already-authorized WebTransport session.
pub fn encode(connect_stream: u64, payload: &[u8]) -> Result<Vec<u8>, DatagramError> {
    let context = quarter_stream_id(connect_stream)?;
    let mut prefix = [0; 8];
    let size = encode_varint(context, &mut prefix).map_err(|_| DatagramError::InvalidContext)?;
    if payload.len() > MAX_WEBTRANSPORT_DATAGRAM_BYTES - size {
        return Err(DatagramError::TooLarge);
    }
    let mut result = Vec::with_capacity(size + payload.len());
    result.extend_from_slice(&prefix[..size]);
    result.extend_from_slice(payload);
    Ok(result)
}

/// Strip the context only if it names the expected live session.
pub fn decode(expected_connect_stream: u64, datagram: &[u8]) -> Result<&[u8], DatagramError> {
    let expected = quarter_stream_id(expected_connect_stream)?;
    if datagram.len() > MAX_WEBTRANSPORT_DATAGRAM_BYTES {
        return Err(DatagramError::TooLarge);
    }
    let (context, size) = decode_varint(datagram).map_err(|_| DatagramError::InvalidContext)?;
    if context != expected {
        return Err(DatagramError::WrongSession);
    }
    Ok(&datagram[size..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_context_boundaries_and_empty_payload() {
        for stream in [0, 4, 252, 256, 65_532, 65_536, MAX_VARINT & !3] {
            for payload in [&[][..], &[1, 2, 3][..]] {
                let bytes = encode(stream, payload).unwrap();
                assert_eq!(decode(stream, &bytes).unwrap(), payload);
            }
        }
    }
    #[test]
    fn refuses_other_sessions_malformed_input_and_non_client_streams() {
        assert_eq!(
            decode(4, &encode(0, b"x").unwrap()),
            Err(DatagramError::WrongSession)
        );
        assert_eq!(decode(0, &[]), Err(DatagramError::InvalidContext));
        assert_eq!(decode(0, &[0x40]), Err(DatagramError::InvalidContext));
        for stream in [1, 2, 3, MAX_VARINT] {
            assert_eq!(
                encode(stream, b"x"),
                Err(DatagramError::InvalidConnectStream)
            );
        }
    }
    #[test]
    fn enforces_budget_including_context() {
        let data = vec![7; MAX_WEBTRANSPORT_DATAGRAM_BYTES - 1];
        let framed = encode(0, &data).unwrap();
        assert_eq!(framed.len(), MAX_WEBTRANSPORT_DATAGRAM_BYTES);
        assert_eq!(decode(0, &framed).unwrap(), data);
        assert_eq!(
            encode(0, &[0; MAX_WEBTRANSPORT_DATAGRAM_BYTES]),
            Err(DatagramError::TooLarge)
        );
        assert_eq!(
            decode(0, &[0; MAX_WEBTRANSPORT_DATAGRAM_BYTES + 1]),
            Err(DatagramError::TooLarge)
        );
    }
}
