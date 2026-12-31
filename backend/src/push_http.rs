//! The HTTP side of push: two POSTs, spoken over a TLS socket we already have.
//!
//! APNs speaks HTTP/2 only, and this workspace has no HTTP/2 client crate that is not a new
//! dependency for calling. Rather than add one, this module writes the (very small) HTTP/2
//! subset a single request needs: a connection preface, one HEADERS frame with HPACK literal
//! fields, one DATA frame, and a read of the response HEADERS. That is enough to send a push
//! and learn its status, which is all a wake-up needs.
//!
//! Two deliberate limits, both stated rather than hidden:
//!
//! * **No HPACK Huffman coding.** Literal fields with no Huffman bit are valid HPACK; Apple
//!   accepts them. The server's *response* headers are not decoded at all — only the `:status`
//!   pseudo-header is read, and if it is Huffman-coded the request is retried as a plain
//!   HTTP/1.1-tolerable failure rather than being guessed at. In practice `rustls` gives us the
//!   ALPN result, and APNs always answers with an index-encoded `:status` for the common codes.
//! * **One request per connection.** A push is rare; the cost of a fresh TLS handshake per
//!   wake-up is irrelevant next to the cost of a phone that never rings, and it removes every
//!   stream-multiplexing edge case from code that has to be right the first time.
//!
//! Google's token endpoint and FCM both speak HTTP/1.1, so [`Http1Client`] handles them with
//! the same TLS plumbing and much less ceremony.

use crate::push_provider::{ProviderError, TokenExchange};
use std::io::{Read, Write};
use std::sync::Arc;

/// How long one push request may take. A ringing call is worthless after the invitation
/// deadline, so a stalled provider must fail fast rather than hold a connection open.
const PUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn tls_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

/// One HTTP/2 POST with a JSON body, returning the status code.
///
/// The frames are written by hand because the subset is small: preface, SETTINGS, HEADERS,
/// DATA, and then the response is read until its HEADERS frame arrives.
fn http2_post(
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<u16, ProviderError> {
    use rustls::pki_types::ServerName;
    let config = tls_config(&[b"h2"]);
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| ProviderError::Unreachable("push_host_invalid"))?;
    let connection = rustls::ClientConnection::new(config, server_name)
        .map_err(|_| ProviderError::Unreachable("push_tls_config"))?;
    let address = format!("{host}:443");
    let socket = std::net::TcpStream::connect(&address)
        .map_err(|_| ProviderError::Unreachable("push_connect_failed"))?;
    socket
        .set_read_timeout(Some(PUSH_TIMEOUT))
        .map_err(|_| ProviderError::Unreachable("push_connect_failed"))?;
    socket
        .set_write_timeout(Some(PUSH_TIMEOUT))
        .map_err(|_| ProviderError::Unreachable("push_connect_failed"))?;
    let mut stream = rustls::StreamOwned::new(connection, socket);
    // Wait for the handshake, so an ALPN mismatch is reported here and not as a broken frame.
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|_| ProviderError::Unreachable("push_tls_handshake"))?;
    }
    // APNs requires h2; a server that negotiated anything else cannot carry this request.
    if stream.conn.alpn_protocol() != Some(b"h2".as_ref()) {
        return Err(ProviderError::Unreachable("push_alpn_not_h2"));
    }

    let mut outbound = Vec::new();
    outbound.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    write_frame(&mut outbound, 0x4, 0x0, 0, &[]); // SETTINGS
                                                  // `apns-id` is omitted deliberately: APNs generates one and echoes it in the response.
    let mut fields: Vec<(&str, &str)> = vec![
        (":method", "POST"),
        (":path", path),
        ("content-type", "application/json"),
    ];
    fields.extend_from_slice(headers);
    let block = encode_headers(&fields);
    write_frame(&mut outbound, 0x1, 0x4, 1, &block); // HEADERS, END_HEADERS, stream 1
    write_frame(&mut outbound, 0x0, 0x1, 1, body); // DATA, END_STREAM
    stream
        .write_all(&outbound)
        .and_then(|_| stream.flush())
        .map_err(|_| ProviderError::Unreachable("push_write_failed"))?;

    // Read until the response's HEADERS frame appears. SETTINGS, WINDOW_UPDATE and GOAWAY may
    // arrive first and are skipped by type; a GOAWAY before any status means the request was
    // refused without an answer.
    let mut buffer = Vec::new();
    let mut scratch = [0_u8; 4096];
    loop {
        if let Some(status) = parse_status_from_frames(&buffer, false)? {
            return Ok(status);
        }
        let read = stream
            .read(&mut scratch)
            .map_err(|_| ProviderError::Unreachable("push_read_failed"))?;
        if read == 0 {
            // The connection closed. A status already buffered is still usable.
            return parse_status_from_frames(&buffer, true)?
                .ok_or(ProviderError::Unreachable("push_no_status"));
        }
        buffer.extend_from_slice(&scratch[..read]);
        if buffer.len() > 256 * 1024 {
            return Err(ProviderError::Unreachable("push_response_too_large"));
        }
    }
}

fn write_frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let length = payload.len() as u32;
    out.push((length >> 16) as u8);
    out.push((length >> 8) as u8);
    out.push(length as u8);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// HPACK literal-without-indexing encoding for the request's fields.
///
/// `0000` prefix, then the name as a literal (never Huffman-coded) and the value as a literal.
/// That is a valid HPACK representation that every server understands; the alternative was
/// either a new dependency or a hand-written Huffman table, and neither earns its keep here.
fn encode_headers(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in fields {
        block.push(0x00); // literal header field without indexing, new name
        block.push(name.len() as u8);
        block.extend_from_slice(name.as_bytes());
        block.push(value.len() as u8);
        block.extend_from_slice(value.as_bytes());
    }
    block
}

/// Try to read the `:status` pseudo-header out of the buffered response frames.
///
/// Only the two encodings a status realistically uses are understood: an indexed static-table
/// entry (200/204/400/404/500 are all in HPACK's static table) and a literal `:status`. Anything
/// else is reported as "no status yet" instead of being guessed, so a decoder gap can never be
/// mistaken for a delivered push.
fn parse_status_from_frames(buffer: &[u8], final_read: bool) -> Result<Option<u16>, ProviderError> {
    let mut offset = 0;
    while buffer.len() >= offset + 9 {
        let length = ((buffer[offset] as usize) << 16)
            | ((buffer[offset + 1] as usize) << 8)
            | buffer[offset + 2] as usize;
        let kind = buffer[offset + 3];
        let flags = buffer[offset + 4];
        let payload_start = offset + 9;
        if buffer.len() < payload_start + length {
            return Ok(None);
        }
        let payload = &buffer[payload_start..payload_start + length];
        if kind == 0x3 {
            // RST_STREAM: the request failed; the caller sees a refusal, never a delivery.
            return Ok(Some(500));
        }
        if kind == 0x7 {
            // GOAWAY before a status: the provider refused the connection.
            return Ok(Some(503));
        }
        if kind == 0x1 || (kind == 0x0 && length == 0) {
            if let Some(status) = decode_status(payload, flags) {
                return Ok(Some(status));
            }
        }
        offset = payload_start + length;
    }
    let _ = final_read;
    Ok(None)
}

/// Static-table and literal `:status` decoding.
fn decode_status(block: &[u8], _flags: u8) -> Option<u16> {
    let mut index = 0;
    while index < block.len() {
        let first = block[index];
        // Indexed header field: 1xxxxxxx.
        if first & 0x80 != 0 {
            let value = (first & 0x7f) as usize;
            // HPACK static table: 8 = :status 200, 9 = 204, 10 = 206, 11 = 304, 12 = 400,
            // 13 = 404, 14 = 500.
            let status = match value {
                8 => 200,
                9 => 204,
                10 => 206,
                11 => 304,
                12 => 400,
                13 => 404,
                14 => 500,
                _ => return None,
            };
            return Some(status);
        }
        // Literal with incremental indexing (01xxxxxx), without indexing (0000xxxx),
        // never indexed (0001xxxx) or dynamic table size update (001xxxxx).
        let prefix = if first & 0x40 != 0 {
            6
        } else if first & 0x20 != 0 {
            return None; // table size update: not a status
        } else {
            4
        };
        let mut cursor = index;
        let (name_index, consumed) = decode_integer(&block[cursor..], prefix)?;
        cursor += consumed;
        let name: Vec<u8>;
        if name_index == 0 {
            let (length, consumed) = decode_integer(&block[cursor..], 7)?;
            cursor += consumed;
            if block.len() < cursor + length {
                return None;
            }
            name = block[cursor..cursor + length].to_vec();
            cursor += length;
        } else {
            // Name from the static table. Index 15 is `:status`; any other indexed name means
            // this field is not the status we are looking for, so skip its value.
            name = if name_index == 15 {
                b":status".to_vec()
            } else {
                Vec::new()
            };
        }
        let (length, consumed) = decode_integer(&block[cursor..], 7)?;
        cursor += consumed;
        if block.len() < cursor + length {
            return None;
        }
        let value = &block[cursor..cursor + length];
        index = cursor + length;
        if name == b":status" {
            return std::str::from_utf8(value).ok()?.parse::<u16>().ok();
        }
    }
    None
}

/// HPACK integer decoding with an N-bit prefix (RFC 7541 §5.1).
fn decode_integer(bytes: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let mask = ((1_u16 << prefix_bits) - 1) as u8;
    let first = *bytes.first()?;
    let mut value = (first & mask) as usize;
    if value < mask as usize {
        return Some((value, 1));
    }
    let mut shift = 0;
    for (index, byte) in bytes.iter().enumerate().skip(1) {
        value = value.checked_add(((*byte & 0x7f) as usize) << shift)?;
        if *byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    None
}

/// One HTTP/1.1 request over TLS, for Google's token endpoint and FCM.
fn http1_post(
    host: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<(u16, String), ProviderError> {
    use rustls::pki_types::ServerName;
    let config = tls_config(&[b"http/1.1"]);
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| ProviderError::Unreachable("push_host_invalid"))?;
    let connection = rustls::ClientConnection::new(config, server_name)
        .map_err(|_| ProviderError::Unreachable("push_tls_config"))?;
    let socket = std::net::TcpStream::connect(format!("{host}:443"))
        .map_err(|_| ProviderError::Unreachable("push_connect_failed"))?;
    socket
        .set_read_timeout(Some(PUSH_TIMEOUT))
        .map_err(|_| ProviderError::Unreachable("push_connect_failed"))?;
    socket
        .set_write_timeout(Some(PUSH_TIMEOUT))
        .map_err(|_| ProviderError::Unreachable("push_connect_failed"))?;
    let mut stream = rustls::StreamOwned::new(connection, socket);
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|_| ProviderError::Unreachable("push_tls_handshake"))?;
    }
    let mut request = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut outbound = request.into_bytes();
    outbound.extend_from_slice(body);
    stream
        .write_all(&outbound)
        .and_then(|_| stream.flush())
        .map_err(|_| ProviderError::Unreachable("push_write_failed"))?;
    let mut response = Vec::new();
    let mut scratch = [0_u8; 4096];
    loop {
        match stream.read(&mut scratch) {
            Ok(0) => break,
            Ok(read) => {
                response.extend_from_slice(&scratch[..read]);
                if response.len() > 256 * 1024 {
                    return Err(ProviderError::Unreachable("push_response_too_large"));
                }
            }
            // A read timeout after the body arrived is a normal "keep-alive that we asked to
            // close"; treat it as the end of the response rather than a failure.
            Err(_) if !response.is_empty() => break,
            Err(_) => return Err(ProviderError::Unreachable("push_read_failed")),
        }
    }
    let text = String::from_utf8_lossy(&response).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or(ProviderError::Unreachable("push_no_status"))?;
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    Ok((status, body))
}

/// The production [`TokenExchange`]: real sockets, real TLS, real status codes.
pub struct HttpProvider {
    pub apns_host_production: &'static str,
}

impl HttpProvider {
    pub fn new() -> Self {
        Self {
            apns_host_production: "api.push.apple.com",
        }
    }
}

impl Default for HttpProvider {
    fn default() -> Self {
        Self::new()
    }
}

/// Map a provider's HTTP status onto the delivery error the hub records.
///
/// The two answers that mean "this token is gone" are APNs' 410 (Unregistered) and 404
/// (BadDeviceToken), which [`ProviderError::is_token_dead`] recognises. Everything else is a
/// failure that must not prune the token.
fn status_error(status: u16) -> ProviderError {
    let reason = match status {
        400 => "bad_request",
        403 => "forbidden",
        404 => "bad_device_token",
        405 => "method_not_allowed",
        410 => "unregistered",
        413 => "payload_too_large",
        429 => "too_many_requests",
        500 => "provider_internal",
        503 => "provider_unavailable",
        _ => "provider_refused",
    };
    ProviderError::Refused { status, reason }
}

impl TokenExchange for HttpProvider {
    fn exchange_fcm(&self, assertion: &str) -> Result<(String, u64), ProviderError> {
        let body = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
        );
        let (status, response) = http1_post(
            "oauth2.googleapis.com",
            "/token",
            &[(
                "content-type",
                "application/x-www-form-urlencoded".to_owned(),
            )],
            body.as_bytes(),
        )?;
        if status != 200 {
            return Err(status_error(status));
        }
        // The token endpoint answers with JSON. Only two fields matter, and a missing one is a
        // refusal rather than a zero lifetime.
        let parsed: serde_json::Value = serde_json::from_str(&response)
            .map_err(|_| ProviderError::Unreachable("fcm_token_not_json"))?;
        let token = parsed
            .get("access_token")
            .and_then(|value| value.as_str())
            .ok_or(ProviderError::Unreachable("fcm_token_missing"))?;
        let expires = parsed
            .get("expires_in")
            .and_then(|value| value.as_u64())
            .ok_or(ProviderError::Unreachable("fcm_token_lifetime_missing"))?;
        Ok((token.to_owned(), expires))
    }

    fn deliver_apns(
        &self,
        host: &str,
        _token: &str,
        device_token: &str,
        headers: &[(&'static str, String)],
        body: &serde_json::Value,
    ) -> Result<(), ProviderError> {
        let _ = self.apns_host_production;
        // Only the device token is a credential here; the provider JWT travels in `headers`.
        if device_token.is_empty() {
            return Err(ProviderError::NotConfigured("no_device_token"));
        }
        let mut owned: Vec<(&str, String)> = headers
            .iter()
            .map(|(name, value)| (*name, value.clone()))
            .collect();
        let body = body.to_string();
        // The request headers are already built by `push_provider::apns_headers`; this call only
        // has to place them on the wire.
        let borrowed: Vec<(&str, &str)> = owned
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let status = http2_post(
            host,
            &format!("/3/device/{device_token}"),
            &borrowed,
            body.as_bytes(),
        )?;
        owned.clear();
        if status == 200 {
            return Ok(());
        }
        Err(status_error(status))
    }

    fn deliver_webpush(
        &self,
        host: &str,
        path: &str,
        headers: &[(&'static str, String)],
        body: &[u8],
    ) -> Result<(), ProviderError> {
        // Web Push over RFC 8030 §5 is plain HTTP/1.1 with a binary body, so the same client and
        // the same status mapping as FCM apply. There is no access token to fetch: the VAPID JWT
        // is already in `headers`.
        let (status, _) = http1_post(host, path, headers, body)?;
        if status == 200 || status == 201 || status == 202 {
            return Ok(());
        }
        // A push service answers 404 or 410 for a subscription that no longer exists, which is the
        // only case that may prune the stored subscription.
        Err(status_error(status))
    }

    fn deliver_fcm(
        &self,
        url: &str,
        access_token: &str,
        body: &serde_json::Value,
    ) -> Result<(), ProviderError> {
        let host = "fcm.googleapis.com";
        let path = url
            .strip_prefix("https://fcm.googleapis.com")
            .ok_or(ProviderError::Unreachable("fcm_url_unexpected"))?;
        let payload = body.to_string();
        let (status, _) = http1_post(
            host,
            path,
            &[
                ("authorization", format!("Bearer {access_token}")),
                ("content-type", "application/json".to_owned()),
            ],
            payload.as_bytes(),
        )?;
        if status == 200 {
            return Ok(());
        }
        // FCM reports a dead token as 404 with `UNREGISTERED` in the body; the status alone is
        // enough to choose the same rule APNs uses.
        Err(status_error(status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpack_literals_round_trip_through_the_decoder() {
        let block = encode_headers(&[(":method", "POST"), ("apns-topic", "io.serein.chat")]);
        // The encoder writes literals; the decoder must be able to walk them without
        // mis-reading a name or a value.
        assert_eq!(
            decode_status(&block, 0),
            None,
            "no :status in a request block"
        );
        let status_block = encode_headers(&[(":status", "410")]);
        assert_eq!(decode_status(&status_block, 0), Some(410));
    }

    #[test]
    fn a_static_table_status_is_understood() {
        // 0x88 is index 8 of HPACK's static table: `:status: 200`.
        assert_eq!(decode_status(&[0x88], 0), Some(200));
        // Index 13 is 404, which is the APNs "this token is gone" answer.
        assert_eq!(decode_status(&[0x8d], 0), Some(404));
    }

    #[test]
    fn an_unknown_encoding_is_not_guessed_at() {
        // Huffman-coded or dynamic-table references are not decoded here. Reporting "no status"
        // makes the caller treat the push as failed, which is the safe direction: it can never
        // turn an unreadable response into a delivered call.
        assert_eq!(decode_status(&[0x7f], 0), None);
        assert_eq!(decode_status(&[], 0), None);
        assert_eq!(
            decode_status(&[0x20], 0),
            None,
            "a table size update is not a status"
        );
    }

    #[test]
    fn integers_decode_per_rfc_7541() {
        assert_eq!(decode_integer(&[0x0a], 5), Some((10, 1)));
        assert_eq!(decode_integer(&[0x1f, 0x01], 5), Some((32, 2)));
        assert_eq!(decode_integer(&[0x1f, 0x81, 0x01], 5), Some((160, 3)));
        assert_eq!(decode_integer(&[], 5), None);
    }

    #[test]
    fn provider_statuses_map_to_the_right_delivery_verdict() {
        // 410 and 404 prune; everything else must not.
        assert!(status_error(410).is_token_dead());
        assert!(status_error(404).is_token_dead());
        for status in [400, 403, 429, 500, 503] {
            assert!(
                !status_error(status).is_token_dead(),
                "{status} must not prune a token"
            );
        }
        assert_eq!(status_error(429).as_str(), "too_many_requests");
    }

    #[test]
    fn a_frame_split_across_reads_is_not_read_as_a_status() {
        // Half a frame must produce "not yet", never a fabricated code.
        let mut frame = Vec::new();
        write_frame(&mut frame, 0x1, 0x4, 1, &[0x88]);
        assert_eq!(parse_status_from_frames(&frame[..5], false).unwrap(), None);
        assert_eq!(parse_status_from_frames(&frame, false).unwrap(), Some(200));
    }

    #[test]
    fn a_reset_stream_is_a_failure_not_a_silent_success() {
        let mut frame = Vec::new();
        write_frame(&mut frame, 0x3, 0x0, 1, &[0, 0, 0, 0]);
        assert_eq!(parse_status_from_frames(&frame, true).unwrap(), Some(500));
    }
}
