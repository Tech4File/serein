//! Bounded HTTP/3 control-frame and WebTransport stream-prefix primitives.
//!
//! This module does not implement QPACK, HTTP/3 requests, TLS, a WebTransport
//! session, or network I/O. It is not an authorization or readiness decision.
//! Callers must independently enforce the negotiated draft and connection state.
use crate::{decode_varint, encode_varint, VarIntError, MAX_VARINT};
use std::collections::HashSet;

pub const MAX_H3_CONTROL_FRAME_BYTES: usize = 4096;
pub const MAX_H3_SETTINGS: usize = 64;
pub const H3_FRAME_SETTINGS: u64 = 0x04;
pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const WT_BIDI_STREAM: u64 = 0x41;
pub const WT_UNI_STREAM: u64 = 0x54;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H3Error {
    TooLarge,
    InvalidVarint,
    InvalidStream,
    WrongSession,
    WrongStreamType,
    MissingSettings,
    DuplicateSettings,
    ForbiddenControlFrame,
    ReservedSetting,
    DuplicateSetting,
    TooManySettings,
    TruncatedSettings,
    CriticalStreamClosed,
}

fn read_varint(bytes: &[u8]) -> Result<Option<(u64, usize)>, H3Error> {
    match decode_varint(bytes) {
        Ok(value) => Ok(Some(value)),
        Err(VarIntError::Truncated { .. }) => Ok(None),
        Err(_) => Err(H3Error::InvalidVarint),
    }
}

fn append_varint(out: &mut Vec<u8>, value: u64) -> Result<(), H3Error> {
    let mut buf = [0; 8];
    let n = encode_varint(value, &mut buf).map_err(|_| H3Error::InvalidVarint)?;
    out.extend_from_slice(&buf[..n]);
    Ok(())
}

/// Encode a WebTransport uni/bidi stream prefix. The session is the ID of the
/// client-initiated CONNECT request stream, not the quarter-stream datagram ID.
pub fn encode_stream_prefix(session: u64, bidirectional: bool) -> Result<Vec<u8>, H3Error> {
    if session > MAX_VARINT || session & 3 != 0 {
        return Err(H3Error::InvalidStream);
    }
    let mut result = Vec::with_capacity(16);
    append_varint(
        &mut result,
        if bidirectional {
            WT_BIDI_STREAM
        } else {
            WT_UNI_STREAM
        },
    )?;
    append_varint(&mut result, session)?;
    Ok(result)
}

/// Return consumed bytes on a complete matching prefix, None for partial input.
pub fn decode_stream_prefix(
    input: &[u8],
    session: u64,
    bidirectional: bool,
) -> Result<Option<usize>, H3Error> {
    if session > MAX_VARINT || session & 3 != 0 {
        return Err(H3Error::InvalidStream);
    }
    let Some((kind, width)) = read_varint(input)? else {
        return Ok(None);
    };
    if kind
        != if bidirectional {
            WT_BIDI_STREAM
        } else {
            WT_UNI_STREAM
        }
    {
        return Err(H3Error::WrongStreamType);
    }
    let Some((actual, n)) = read_varint(&input[width..])? else {
        return Ok(None);
    };
    if actual != session {
        return Err(H3Error::WrongSession);
    }
    Ok(Some(width + n))
}

/// Parse one complete SETTINGS payload; duplicate and HTTP/2-reserved IDs are
/// rejected, while unknown IDs are retained for version-specific negotiation.
pub fn parse_settings(payload: &[u8]) -> Result<Vec<(u64, u64)>, H3Error> {
    if payload.len() > MAX_H3_CONTROL_FRAME_BYTES {
        return Err(H3Error::TooLarge);
    }
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    let mut offset = 0;
    while offset < payload.len() {
        if values.len() == MAX_H3_SETTINGS {
            return Err(H3Error::TooManySettings);
        }
        let (id, n) = read_varint(&payload[offset..])?.ok_or(H3Error::TruncatedSettings)?;
        offset += n;
        let (value, n) = read_varint(&payload[offset..])?.ok_or(H3Error::TruncatedSettings)?;
        offset += n;
        if matches!(id, 0 | 2..=5) {
            return Err(H3Error::ReservedSetting);
        }
        if !seen.insert(id) {
            return Err(H3Error::DuplicateSetting);
        }
        values.push((id, value));
    }
    Ok(values)
}

/// Parse a bounded Structured Fields list of string application protocols.
/// This conservative profile rejects parameters, non-string members, malformed
/// escapes and empty members. It does not imply WebTransport or MOQT readiness.
pub fn offers_protocol(value: &str, required: &str) -> Result<bool, ConnectError> {
    if value.len() > 2048 || required.is_empty() {
        return Err(ConnectError::InvalidValue);
    }
    let bytes = value.as_bytes();
    let mut pos = 0;
    let mut count = 0;
    let mut found = false;
    loop {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos == bytes.len() || bytes[pos] != b'"' {
            return Err(ConnectError::InvalidValue);
        }
        pos += 1;
        let mut item = Vec::new();
        let mut ended = false;
        while pos < bytes.len() {
            let c = bytes[pos];
            pos += 1;
            if c == b'"' {
                ended = true;
                break;
            }
            let c = if c == b'\\' {
                if pos == bytes.len() || !matches!(bytes[pos], b'\\' | b'"') {
                    return Err(ConnectError::InvalidValue);
                }
                let escaped = bytes[pos];
                pos += 1;
                escaped
            } else {
                c
            };
            if !(0x20..=0x7e).contains(&c) || item.len() >= 512 {
                return Err(ConnectError::InvalidValue);
            }
            item.push(c);
        }
        if !ended || item.is_empty() {
            return Err(ConnectError::InvalidValue);
        }
        count += 1;
        if count > 16 {
            return Err(ConnectError::TooManyFields);
        }
        found |= item == required.as_bytes();
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos == bytes.len() {
            return Ok(found);
        }
        if bytes[pos] != b',' {
            return Err(ConnectError::InvalidValue);
        }
        pos += 1;
    }
}

/// Limits for decoded header fields; the QPACK decoder must enforce its own
/// encoded-size, dynamic-table, and decompression bounds before calling this.
pub const MAX_CONNECT_FIELDS: usize = 32;
pub const MAX_CONNECT_FIELD_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectError {
    TooManyFields,
    TooLarge,
    InvalidName,
    InvalidValue,
    PseudoAfterRegular,
    DuplicateField,
    UnexpectedPseudo,
    ForbiddenField,
    MissingOrMismatchedField,
}

/// Validate already-decoded WebTransport extended-CONNECT fields against
/// operator-configured, exact values. This does NOT validate QPACK, create a
/// session, prove TLS identity, authenticate an account, or consume a ticket.
/// Those checks must all occur independently before any media is accepted.
pub fn validate_connect(
    fields: &[(&str, &str)],
    expected_authority: &str,
    expected_path: &str,
    expected_origin: &str,
) -> Result<(), ConnectError> {
    if fields.len() > MAX_CONNECT_FIELDS {
        return Err(ConnectError::TooManyFields);
    }
    let total = fields
        .iter()
        .try_fold(0usize, |sum, (name, value)| {
            sum.checked_add(name.len())?.checked_add(value.len())
        })
        .ok_or(ConnectError::TooLarge)?;
    if total > MAX_CONNECT_FIELD_BYTES {
        return Err(ConnectError::TooLarge);
    }
    let mut seen = HashSet::new();
    let mut regular = false;
    let mut method = None;
    let mut protocol = None;
    let mut scheme = None;
    let mut authority = None;
    let mut path = None;
    let mut origin = None;
    for &(name, value) in fields {
        let core_name = name.strip_prefix(':').unwrap_or(name);
        if core_name.is_empty()
            || !core_name.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&c)
            })
        {
            return Err(ConnectError::InvalidName);
        }
        if value
            .bytes()
            .any(|c| c == 0 || c == b'\r' || c == b'\n' || (c < 0x20 && c != b'\t') || c == 0x7f)
        {
            return Err(ConnectError::InvalidValue);
        }
        if name.starts_with(':') {
            if regular {
                return Err(ConnectError::PseudoAfterRegular);
            }
            if !seen.insert(name) {
                return Err(ConnectError::DuplicateField);
            }
            match name {
                ":method" => method = Some(value),
                ":protocol" => protocol = Some(value),
                ":scheme" => scheme = Some(value),
                ":authority" => authority = Some(value),
                ":path" => path = Some(value),
                _ => return Err(ConnectError::UnexpectedPseudo),
            }
        } else {
            regular = true;
            match name {
                "origin" => {
                    if !seen.insert(name) {
                        return Err(ConnectError::DuplicateField);
                    }
                    origin = Some(value);
                }
                // Browser credentials and one-use tickets are never accepted
                // from request headers; authentication happens in-band later.
                "connection"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "authorization"
                | "proxy-authorization"
                | "cookie" => return Err(ConnectError::ForbiddenField),
                _ => {}
            }
        }
    }
    if method != Some("CONNECT")
        || protocol != Some("webtransport")
        || scheme != Some("https")
        || authority != Some(expected_authority)
        || path != Some(expected_path)
        || origin != Some(expected_origin)
        || expected_authority.is_empty()
        || !expected_path.starts_with('/')
        || !expected_origin.starts_with("https://")
    {
        return Err(ConnectError::MissingOrMismatchedField);
    }
    Ok(())
}

/// Bounded incremental HTTP/3 control stream parser. Feed ordered stream bytes
/// *after* its stream-type prefix. Any error poisons the instance. The caller
/// must map errors to HTTP/3 connection errors and ensure exactly one control
/// stream. SETTINGS are exposed only after the full frame validates.
#[derive(Default)]
pub struct ControlStream {
    buffer: Vec<u8>,
    settings: Option<Vec<(u64, u64)>>,
    failed: bool,
}

impl ControlStream {
    pub fn settings(&self) -> Option<&[(u64, u64)]> {
        self.settings.as_deref()
    }
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), H3Error> {
        if self.failed {
            return Err(H3Error::ForbiddenControlFrame);
        }
        let result = self.process(bytes);
        if result.is_err() {
            self.failed = true;
            self.buffer.clear();
        }
        result
    }
    fn process(&mut self, bytes: &[u8]) -> Result<(), H3Error> {
        // Includes the maximum 16 bytes of frame type and length headers.
        if self.buffer.len().saturating_add(bytes.len()) > MAX_H3_CONTROL_FRAME_BYTES + 16 {
            return Err(H3Error::TooLarge);
        }
        self.buffer.extend_from_slice(bytes);
        loop {
            let Some((kind, a)) = read_varint(&self.buffer)? else {
                return Ok(());
            };
            let Some((length, b)) = read_varint(&self.buffer[a..])? else {
                return Ok(());
            };
            let length = usize::try_from(length).map_err(|_| H3Error::TooLarge)?;
            if length > MAX_H3_CONTROL_FRAME_BYTES {
                return Err(H3Error::TooLarge);
            }
            if self.settings.is_none() && kind != H3_FRAME_SETTINGS {
                return Err(H3Error::MissingSettings);
            }
            if matches!(kind, H3_FRAME_DATA | H3_FRAME_HEADERS | WT_BIDI_STREAM) {
                return Err(H3Error::ForbiddenControlFrame);
            }
            if kind == H3_FRAME_SETTINGS && self.settings.is_some() {
                return Err(H3Error::DuplicateSettings);
            }
            let total = a + b + length;
            if self.buffer.len() < total {
                return Ok(());
            }
            if kind == H3_FRAME_SETTINGS {
                self.settings = Some(parse_settings(&self.buffer[a + b..total])?);
            }
            self.buffer.drain(..total);
        }
    }
    pub fn finish(&mut self) -> Result<(), H3Error> {
        self.failed = true;
        self.buffer.clear();
        // HTTP/3 control streams are critical: even clean FIN is an error.
        Err(H3Error::CriticalStreamClosed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decoded_connect_requires_exact_origin_authority_path_and_shape() {
        let fields = [
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            (":scheme", "https"),
            (":authority", "relay.example:4433"),
            (":path", "/call"),
            ("origin", "https://chat.example"),
        ];
        let check = |f: &[(&str, &str)]| {
            validate_connect(f, "relay.example:4433", "/call", "https://chat.example")
        };
        assert_eq!(check(&fields), Ok(()));
        let mut wrong = fields;
        wrong[5].1 = "https://evil.example";
        assert_eq!(check(&wrong), Err(ConnectError::MissingOrMismatchedField));
        wrong = fields;
        wrong[3].1 = "relay.example:4434";
        assert_eq!(check(&wrong), Err(ConnectError::MissingOrMismatchedField));
        wrong = fields;
        wrong[4].1 = "/call?ticket=secret";
        assert_eq!(check(&wrong), Err(ConnectError::MissingOrMismatchedField));
        let mut duplicate = fields.to_vec();
        duplicate.push(("origin", "https://chat.example"));
        assert_eq!(check(&duplicate), Err(ConnectError::DuplicateField));
        let mut credential = fields.to_vec();
        credential.push(("authorization", "Bearer secret"));
        assert_eq!(check(&credential), Err(ConnectError::ForbiddenField));
        let mut pseudo_late = fields.to_vec();
        pseudo_late.push((":path", "/call"));
        assert_eq!(check(&pseudo_late), Err(ConnectError::PseudoAfterRegular));
        let mut invalid = fields.to_vec();
        invalid.push(("Bad", "x"));
        assert_eq!(check(&invalid), Err(ConnectError::InvalidName));
        let mut inject = fields.to_vec();
        inject.push(("x", "ok\r\nInjected: yes"));
        assert_eq!(check(&inject), Err(ConnectError::InvalidValue));
    }

    #[test]
    fn prefix_round_trip_and_partial_are_session_bound() {
        for bidi in [true, false] {
            for id in [0, 4, 252, 256, MAX_VARINT & !3] {
                let bytes = encode_stream_prefix(id, bidi).unwrap();
                for n in 0..bytes.len() {
                    assert_eq!(decode_stream_prefix(&bytes[..n], id, bidi), Ok(None));
                }
                assert_eq!(
                    decode_stream_prefix(&bytes, id, bidi),
                    Ok(Some(bytes.len()))
                );
                assert_eq!(
                    decode_stream_prefix(&bytes, id, !bidi),
                    Err(H3Error::WrongStreamType)
                );
            }
        }
        assert_eq!(
            decode_stream_prefix(&encode_stream_prefix(4, true).unwrap(), 8, true),
            Err(H3Error::WrongSession)
        );
        assert_eq!(encode_stream_prefix(3, true), Err(H3Error::InvalidStream));
    }
    #[test]
    fn control_stream_handles_fragmentation_and_unknown_settings() {
        let mut stream = ControlStream::default();
        let wire = [4, 4, 0x21, 7, 8, 1];
        for byte in wire {
            stream.push(&[byte]).unwrap();
        }
        assert_eq!(stream.settings(), Some(&[(0x21, 7), (8, 1)][..]));
        stream.push(&[0x21, 0]).unwrap(); // unknown frame ignored after settings
        assert_eq!(stream.finish(), Err(H3Error::CriticalStreamClosed));
    }
    #[test]
    fn rejects_invalid_settings_and_unsafe_control_sequence() {
        assert_eq!(
            parse_settings(&[8, 1, 8, 0]),
            Err(H3Error::DuplicateSetting)
        );
        for id in [0, 2, 3, 4, 5] {
            assert_eq!(parse_settings(&[id, 0]), Err(H3Error::ReservedSetting));
        }
        assert_eq!(parse_settings(&[8]), Err(H3Error::TruncatedSettings));
        assert_eq!(
            ControlStream::default().push(&[1, 0]),
            Err(H3Error::MissingSettings)
        );
        let mut c = ControlStream::default();
        c.push(&[4, 0]).unwrap();
        assert_eq!(c.push(&[4, 0]), Err(H3Error::DuplicateSettings));
        assert_eq!(c.push(&[0x21, 0]), Err(H3Error::ForbiddenControlFrame));
        let mut c = ControlStream::default();
        c.push(&[4, 0]).unwrap();
        assert_eq!(c.push(&[0, 0]), Err(H3Error::ForbiddenControlFrame));
    }
    #[test]
    fn refuses_huge_input_without_allocating_the_advertised_size() {
        let mut c = ControlStream::default();
        let mut wire = vec![4];
        append_varint(&mut wire, 4097).unwrap();
        assert_eq!(c.push(&wire), Err(H3Error::TooLarge));
        let mut settings = vec![];
        for id in 100..=164 {
            append_varint(&mut settings, id).unwrap();
            append_varint(&mut settings, 0).unwrap();
        }
        assert_eq!(parse_settings(&settings), Err(H3Error::TooManySettings));
    }
}

#[cfg(test)]
mod protocol_offer_tests {
    use super::*;
    #[test]
    fn structured_protocol_list_checks_whole_input() {
        assert_eq!(
            offers_protocol("\"other\", \"moqt-22\"", "moqt-22"),
            Ok(true)
        );
        assert_eq!(offers_protocol("\"moqt-22x\"", "moqt-22"), Ok(false));
        assert_eq!(
            offers_protocol("\"moqt-22\", \"bad\\\\\\\"name\"", "moqt-22"),
            Ok(true)
        );
        for invalid in [
            "",
            "moqt-22",
            "\"moqt-22\",",
            "\"moqt-22\";p=1",
            "\"moqt-22\", junk",
            "\"moqt-22\", \"bad\\q\"",
            "\"\"",
        ] {
            assert!(
                offers_protocol(invalid, "moqt-22").is_err(),
                "accepted {invalid:?}"
            );
        }
        assert!(offers_protocol(&vec!["\"x\""; 17].join(","), "x").is_err());
    }
}
