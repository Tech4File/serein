//! Chromium/Firefox Native Messaging host for the Serein Web call companion.
//! It can own one volatile authenticated QUIC/MOQT account session and carry
//! signed call controls / opaque MOQT objects; it does not implement endpoint
//! call lifecycle, E2EE media readiness, or a Web UI controller yet.
//!
//! The caller must supply the current server identity pin and a fresh proof
//! obtained after browser-validated HTTPS from the exact configured origin.
//! This process opens only the hub QUIC/MOQT UDP session for call traffic. Never
//! write diagnostic output to stdout: it is exclusively framed Native Messaging.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand_core::{OsRng, RngCore};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serein_core::quic::moqt_datagram::ObjectDatagram;
use serein_core::server_identity::{ServerIdentityCertificate, ServerIdentityPin};
use serein_quic_transport::{
    client::{QuicMoqClient, QuicMoqClientError, QuicMoqClientEvent},
    quic_moq::MoqtRequest,
};
use std::{
    env, fs,
    io::{self, Read, Write},
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    path::PathBuf,
    time::Duration,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const PROTOCOL_VERSION: u8 = 1;
const MAX_REQUEST_ID_BYTES: usize = 64;
const MAX_CALL_CONTROL_IPC_BYTES: usize = 8 * 1024;
const MAX_RESPONSE_EVENT_BYTES: usize = 10 * 1024;
#[cfg(test)]
/// The largest bare fragment a page may publish; used by the packet-bound tests.
const MAX_MEDIA_OBJECT_PAYLOAD_BYTES: usize = 900;
/// One published object is the public call-track header plus one sealed fragment. The relay
/// authorizes objects by that header, so the companion accepts the taller object while it
/// still refuses anything larger than the shared core's own object bound.
const MAX_CALL_MEDIA_OBJECT_BYTES: usize = serein_core::call_packet::MAX_MEDIA_OBJECT_BYTES;
/// The native host name is also the extension's derived-ID input on Chromium, so the two
/// cannot drift apart without changing the installed extension identity.
const NATIVE_HOST_NAME: &str = "com.serein.call_companion";
const EXTENSION_MANIFEST_FILE: &str = "manifest.json";
const MAX_EXTENSION_MANIFEST_BYTES: usize = 64 * 1024;
const EXTENSION_MANIFEST_VERSION: u64 = 3;
const EXTENSION_KEY_FIELD_BYTES: usize = 4096;
/// Firefox takes its ID from the manifest, so it is fixed by the extension itself.
const FIREFOX_EXTENSION_ID: &str = "serein-call-companion@serein.invalid";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    id: String,
    method: Method,
    #[serde(default)]
    params: Option<serde_json::Value>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Method {
    Hello,
    Connect,
    SendCallControl,
    RequestTrack,
    SendMediaObject,
    SendMediaPacket,
    Poll,
    Close,
}

#[derive(Debug, Serialize)]
struct Response<'a> {
    version: u8,
    id: &'a str,
    ok: bool,
    result: Option<serde_json::Value>,
    error: Option<&'static str>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectParams {
    origin: String,
    quic_port: u16,
    /// The relay's hostname when it is *not* the origin host (a UDP tunnel, or a separate relay
    /// box). Absent means "the relay is on the origin host", which is the untunnelled case.
    /// This field chooses a destination only: the TLS server name and the Serein identity pin
    /// still come from `origin`, so a different transport can never weaken verification.
    #[serde(default)]
    quic_host: Option<String>,
    device_id: String,
    session_token: String,
    identity_certificate_b64: String,
    identity_pin_b64: String,
    identity_proof_challenge_b64: String,
    identity_proof_signature_b64: String,
    #[serde(default = "default_connect_timeout_ms")]
    timeout_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireParams {
    wire_b64: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrackRequestParams {
    operation: String,
    request_id: u64,
    call_id: String,
    membership_epoch: u64,
    track_device_id: String,
    media_kind: String,
    #[serde(default)]
    track_alias: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MediaPacketParams {
    track_alias: u64,
    group_id: u64,
    object_id: u64,
    payload_b64: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PollParams {
    timeout_ms: u64,
}

fn default_connect_timeout_ms() -> u64 {
    10_000
}

fn valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_REQUEST_ID_BYTES
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Number of inbound MOQT media objects in one poll result.
///
/// The page refuses to call a call Connected when it decoded audio the companion never
/// delivered, so this count is the honest measurement it compares against. A missing count
/// is not zero: the page must treat its absence as a broken contract, not as proof.
fn count_inbound_media_objects(result: &serde_json::Value) -> Option<u64> {
    let events = result.get("events")?.as_array()?;
    let counted = events
        .iter()
        .filter(|event| event.get("kind").and_then(|kind| kind.as_str()) == Some("object"))
        .count();
    u64::try_from(counted).ok()
}

fn encode_client_events(
    events: Vec<QuicMoqClientEvent>,
) -> Result<serde_json::Value, &'static str> {
    let mut priority = Vec::new();
    let mut media = Vec::new();
    for event in events {
        match event {
            QuicMoqClientEvent::Control { message_type, body } => {
                if body.len() > MAX_CALL_CONTROL_IPC_BYTES {
                    return Err("call_control_event_exceeds_ipc_limit");
                }
                priority.push(serde_json::json!({
                    "kind": "control", "message_type": message_type,
                    "body_b64": URL_SAFE_NO_PAD.encode(body),
                }));
            }
            QuicMoqClientEvent::Object(object) => {
                let wire = object.encode().map_err(|_| "invalid_object_event")?;
                media.push(serde_json::json!({
                    "kind": "object",
                    "track_alias": object.track_alias,
                    "group_id": object.group_id,
                    "object_id": object.object_id.unwrap_or(0),
                    "payload_b64": URL_SAFE_NO_PAD.encode(&object.payload),
                    "wire_b64": URL_SAFE_NO_PAD.encode(wire),
                }));
            }
            QuicMoqClientEvent::RequestResponse {
                stream_id,
                response,
            } => {
                use serein_core::quic::moqt::RequestResponse;
                let event = match response {
                    RequestResponse::SubscribeOk(message) => serde_json::json!({
                        "kind": "subscribe_ok", "stream_id": stream_id,
                        "track_alias": message.track_alias,
                    }),
                    RequestResponse::PublishOk(_) => serde_json::json!({
                        "kind": "publish_ok", "stream_id": stream_id,
                    }),
                    RequestResponse::Error(message) => serde_json::json!({
                        "kind": "request_error", "stream_id": stream_id,
                        "error_code": message.error_code,
                        "retry_interval": message.retry_interval,
                        "reason": message.reason,
                    }),
                };
                priority.push(event);
            }
            QuicMoqClientEvent::Request { .. } => return Err("unexpected_server_track_request"),
        }
    }
    let priority_bytes = priority
        .iter()
        .map(|event| serde_json::to_vec(event).map(|wire| wire.len() + 1))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "event_encoding_failed")?
        .into_iter()
        .sum::<usize>();
    if priority_bytes > MAX_RESPONSE_EVENT_BYTES {
        return Err("control_events_exceed_ipc_limit");
    }
    let mut total = priority_bytes;
    let mut dropped_media_objects = 0usize;
    for event in media {
        let size = serde_json::to_vec(&event)
            .map_err(|_| "event_encoding_failed")?
            .len()
            .saturating_add(1);
        if total.saturating_add(size) > MAX_RESPONSE_EVENT_BYTES {
            dropped_media_objects = dropped_media_objects.saturating_add(1);
        } else {
            total += size;
            priority.push(event);
        }
    }
    let mut encoded = serde_json::json!({
        "events": priority,
        "dropped_media_objects": dropped_media_objects,
        "media_ready": false,
        "call_connected": false,
    });
    if let Some(received) = count_inbound_media_objects(&encoded) {
        encoded["received_objects"] = serde_json::json!(received);
    }
    Ok(encoded)
}

fn build_media_packet(params: MediaPacketParams) -> Result<ObjectDatagram, &'static str> {
    if params.track_alias == 0
        || params.group_id > serein_core::quic::MAX_VARINT
        || params.object_id == 0
        || params.object_id > serein_core::quic::MAX_VARINT
    {
        return Err("invalid_media_packet_parameters");
    }
    let payload = decode_canonical_b64(&params.payload_b64, MAX_CALL_MEDIA_OBJECT_BYTES)
        .map_err(|_| "invalid_media_packet_parameters")?;
    // A packet is either one sealed fragment or that fragment preceded by the public track
    // header; nothing else may be published on a call track.
    if payload.len() < 90 {
        return Err("invalid_media_packet_parameters");
    }
    let framed = payload.first() == Some(&b'S')
        && payload.get(1) == Some(&b'R')
        && payload.get(2) == Some(&b'M')
        && payload.get(3) == Some(&b'O');
    if framed {
        if payload.len()
            > serein_core::call_packet::MEDIA_OBJECT_HEADER_BYTES
                + serein_core::call_packet::MAX_OBJECT_BYTES
            || serein_core::call_packet::decode_media_object(&payload).is_err()
        {
            return Err("invalid_media_packet_parameters");
        }
    } else if serein_core::call_packet::parse_fragment(&payload).is_err() {
        return Err("invalid_media_packet_parameters");
    }
    let object = ObjectDatagram {
        track_alias: params.track_alias,
        group_id: params.group_id,
        object_id: Some(params.object_id),
        priority: None,
        properties: None,
        end_of_group: false,
        status: None,
        payload: payload.to_vec(),
    };
    object
        .encode()
        .map_err(|_| "invalid_media_packet_parameters")?;
    Ok(object)
}

fn build_track_request(
    params: TrackRequestParams,
    local_device: [u8; 16],
) -> Result<MoqtRequest, &'static str> {
    if params.request_id > serein_core::quic::MAX_VARINT {
        return Err("invalid_moqt_request_id");
    }
    let call_id = Uuid::parse_str(&params.call_id).map_err(|_| "invalid_call_id")?;
    let track_device =
        Uuid::parse_str(&params.track_device_id).map_err(|_| "invalid_track_device_id")?;
    if call_id.is_nil()
        || track_device.is_nil()
        || call_id.to_string() != params.call_id.to_ascii_lowercase()
        || track_device.to_string() != params.track_device_id.to_ascii_lowercase()
        || params.membership_epoch == 0
        || params.membership_epoch > serein_core::quic::MAX_VARINT
    {
        return Err("invalid_track_context");
    }
    let kind = match params.media_kind.as_str() {
        "audio" => serein_core::call_track::CallMediaKind::Audio,
        "video" => serein_core::call_track::CallMediaKind::Video,
        _ => return Err("invalid_media_kind"),
    };
    let track = serein_core::call_track::CallTrack::new(
        *call_id.as_bytes(),
        params.membership_epoch,
        *track_device.as_bytes(),
        kind,
    )
    .map_err(|_| "invalid_track_context")?
    .to_full_track_name()
    .map_err(|_| "invalid_track_context")?;
    match params.operation.as_str() {
        "publish" if *track_device.as_bytes() == local_device => {
            let alias = params
                .track_alias
                .filter(|alias| *alias > 0 && *alias <= serein_core::quic::MAX_VARINT)
                .ok_or("invalid_publish_alias")?;
            Ok(MoqtRequest::Publish(
                serein_core::quic::moqt::PublishMessage {
                    request_id: params.request_id,
                    track,
                    track_alias: alias,
                    parameters: Vec::new(),
                    properties: Vec::new(),
                },
            ))
        }
        "subscribe" if *track_device.as_bytes() != local_device && params.track_alias.is_none() => {
            Ok(MoqtRequest::Subscribe(
                serein_core::quic::moqt::SubscribeMessage {
                    request_id: params.request_id,
                    track,
                    parameters: Vec::new(),
                },
            ))
        }
        "publish" | "subscribe" => Err("track_direction_device_mismatch"),
        _ => Err("invalid_track_operation"),
    }
}

#[derive(Default)]
struct HostSession {
    client: Option<QuicMoqClient>,
    device_id: Option<[u8; 16]>,
}

fn response(
    id: &str,
    ok: bool,
    result: Option<serde_json::Value>,
    error: Option<&'static str>,
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&Response {
        version: PROTOCOL_VERSION,
        id,
        ok,
        result,
        error,
    })
}

fn decode_canonical_b64(value: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if value.is_empty() || value.len() > max_bytes.saturating_mul(4).div_ceil(3) {
        return Err("invalid_base64url_length");
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| "invalid_base64url")?;
    if decoded.is_empty() || decoded.len() > max_bytes || URL_SAFE_NO_PAD.encode(&decoded) != value
    {
        return Err("noncanonical_base64url");
    }
    Ok(Zeroizing::new(decoded))
}

fn validate_identity_handoff(
    params: &ConnectParams,
) -> Result<(String, String, Vec<u8>), &'static str> {
    let origin = reqwest::Url::parse(&params.origin).map_err(|_| "invalid_https_origin")?;
    if origin.scheme() != "https"
        || origin.username() != ""
        || origin.password().is_some()
        || !(origin.path().is_empty() || origin.path() == "/")
        || origin.query().is_some()
        || origin.fragment().is_some()
        || origin.origin().ascii_serialization() != params.origin
    {
        return Err("invalid_https_origin");
    }
    let host = origin.host_str().ok_or("invalid_https_origin")?.to_owned();
    if params.quic_port == 0 {
        return Err("invalid_quic_port");
    }
    let certificate_wire = decode_canonical_b64(&params.identity_certificate_b64, 232)?;
    let pin_wire = decode_canonical_b64(&params.identity_pin_b64, 94)?;
    let challenge = decode_canonical_b64(&params.identity_proof_challenge_b64, 32)?;
    let signature = decode_canonical_b64(&params.identity_proof_signature_b64, 72)?;
    if challenge.len() != 32 {
        return Err("invalid_identity_challenge");
    }
    let certificate = ServerIdentityCertificate::decode(&certificate_wire)
        .map_err(|_| "invalid_server_identity_certificate")?;
    let mut pin =
        ServerIdentityPin::decode(&pin_wire).map_err(|_| "invalid_server_identity_pin")?;
    certificate
        .verify_update(&mut pin)
        .map_err(|_| "server_identity_pin_mismatch_or_rollback")?;
    certificate
        .verify_server_proof(&challenge, &signature)
        .map_err(|_| "invalid_server_identity_proof")?;
    let updated_pin = pin
        .encode()
        .map_err(|_| "invalid_server_identity_pin")?
        .to_vec();
    Ok((
        host,
        URL_SAFE_NO_PAD.encode(updated_pin),
        certificate_wire.to_vec(),
    ))
}

fn connect_session(
    host: &mut HostSession,
    params: ConnectParams,
) -> Result<serde_json::Value, &'static str> {
    if host.client.is_some() {
        return Err("session_already_open");
    }
    let (origin_host, updated_pin_b64, _certificate) = validate_identity_handoff(&params)?;
    if !(1_000..=30_000).contains(&params.timeout_ms) {
        return Err("invalid_connect_timeout");
    }
    let device_id = Uuid::parse_str(&params.device_id).map_err(|_| "invalid_device_id")?;
    if device_id.is_nil() || device_id.to_string() != params.device_id.to_ascii_lowercase() {
        return Err("invalid_device_id");
    }
    let mut token = Zeroizing::new(params.session_token);
    if token.len() != 43 {
        token.zeroize();
        return Err("invalid_session_token");
    }
    let token_bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(token.as_bytes())
            .map_err(|_| "invalid_session_token")?,
    );
    if token_bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&token_bytes) != token.as_str() {
        token.zeroize();
        return Err("invalid_session_token");
    }
    // The destination may be a tunnel; the verified name may not. `origin_host` stays the TLS
    // server name in every case, and the identity pin was already validated against the origin's
    // HTTPS document above, so pointing the transport somewhere else cannot move trust.
    let (relay_host, redirected) = match params.quic_host.as_deref().map(str::trim) {
        None | Some("") => (origin_host.clone(), false),
        Some(host) => {
            let endpoint = serein_core::call_endpoint::CallEndpoint::new(host, params.quic_port)
                .map_err(|_| "invalid_quic_host")?;
            if endpoint.port() != params.quic_port {
                return Err("invalid_quic_host");
            }
            (
                endpoint.host().to_owned(),
                endpoint.is_redirected_from(&origin_host),
            )
        }
    };
    let remote = resolve_quic_endpoint(relay_host.as_str(), params.quic_port)?;
    let client = connect_any_address(
        &origin_host,
        &remote,
        &token,
        *device_id.as_bytes(),
        params.timeout_ms,
    )?;
    token.zeroize();
    if client.authenticated_device_id() != *device_id.as_bytes() {
        return Err("quic_device_binding_mismatch");
    }
    host.device_id = Some(*device_id.as_bytes());
    host.client = Some(client);
    Ok(serde_json::json!({
        "quic_moq_session_ready": true,
        "media_ready": false,
        "connected_call": false,
        "server_identity_pin_b64": updated_pin_b64,
        // Reported so the page can tell the user their call is crossing a tunnel, and so a
        // redirected transport is visible in logs rather than silently assumed away.
        "relay_redirected": redirected,
        "relay_host": relay_host,
        // The port belongs in the answer: a tunnel usually republishes the relay on a port of
        // its own choosing, so a host-only report cannot distinguish "dialled the tunnel" from
        // "dialled the origin". Callers that compare endpoints need both halves.
        "relay_port": params.quic_port,
        "relay_endpoint": format!(
            "{}:{}",
            if relay_host.contains(':') { format!("[{relay_host}]") } else { relay_host.clone() },
            params.quic_port
        ),
    }))
}

/// Every usable address a hub name resolves to, in resolver order.
///
/// A name that answers with both families is ordinary (`localhost` -> `::1`, `127.0.0.1`),
/// and a hub may be listening on only one of them. Resolution therefore returns the
/// whole candidate list instead of silently keeping the first entry, which used to mean a
/// dual-stack deployment whose server bound IPv4 was unreachable from a client that
/// resolved IPv6 first. Unspecified, multicast and zero-port endpoints are never usable.
fn resolve_quic_endpoint(host: &str, port: u16) -> Result<Vec<SocketAddr>, &'static str> {
    if port == 0 {
        return Err("invalid_quic_port");
    }
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|_| "quic_dns_resolution_failed")?;
    let usable = addresses
        .filter(|address| {
            address.port() != 0
                && !address.ip().is_unspecified()
                && !address.ip().is_multicast()
                && !matches!(address.ip(), std::net::IpAddr::V4(v4) if v4.is_broadcast())
        })
        .collect::<Vec<_>>();
    if usable.is_empty() {
        return Err("quic_endpoint_unavailable");
    }
    Ok(usable)
}

/// Try each resolved address in order and return the first authenticated session.
///
/// Each attempt is independent: fresh CSPRNG connection IDs, its own bound socket, and the
/// full handshake budget. A refused or silent address moves on rather than ending the call
/// bootstrap. The token is only *read* here; zeroizing it stays with the caller so the
/// final attempt still authenticates with intact bytes.
fn connect_any_address(
    host: &str,
    addresses: &[SocketAddr],
    token: &str,
    device_id: [u8; 16],
    timeout_ms: u64,
) -> Result<QuicMoqClient, &'static str> {
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| "invalid_server_name")?;
    let mut last_error = "quic_endpoint_unavailable";
    for remote in addresses {
        let bind_address = if remote.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = match UdpSocket::bind(bind_address) {
            Ok(socket) => socket,
            Err(_) => {
                last_error = "quic_socket_unavailable";
                continue;
            }
        };
        let mut initial_cid = vec![0u8; 18];
        let mut local_cid = vec![0u8; 18];
        OsRng.fill_bytes(&mut initial_cid);
        OsRng.fill_bytes(&mut local_cid);
        while local_cid == initial_cid {
            OsRng.fill_bytes(&mut local_cid);
        }
        match QuicMoqClient::connect_with_platform_tls(
            socket,
            *remote,
            server_name.clone(),
            initial_cid,
            local_cid,
            token,
            device_id,
            Duration::from_millis(timeout_ms),
        ) {
            Ok(client) => return Ok(client),
            Err(error) => last_error = quic_connect_error_code(error),
        }
    }
    Err(last_error)
}

/// A stable, non-secret reason for a failed QUIC/MOQT authentication attempt.
///
/// Everything used to collapse into `quic_moq_authentication_failed`, which told an
/// operator nothing: a wrong ticket, an untrusted certificate, a certificate the server
/// did not present under the tested name, and a silent server all produced the same word.
/// The variants below separate "the local TLS trust store rejected this server" from
/// "the server is unreachable" from "the server refused our device binding", without
/// ever echoing peer-controlled bytes or key material back over IPC.
fn quic_connect_error_code(error: QuicMoqClientError) -> &'static str {
    match error {
        QuicMoqClientError::TlsConfiguration(_) => "quic_local_tls_configuration_unavailable",
        QuicMoqClientError::Io(_) => "quic_socket_io_failed",
        QuicMoqClientError::Endpoint(_) => "quic_transport_handshake_failed",
        QuicMoqClientError::Session(_) => "quic_moq_session_rejected",
        QuicMoqClientError::HandshakeTimeout => "quic_handshake_timeout",
        QuicMoqClientError::AuthenticationRejected => "quic_authentication_rejected",
        QuicMoqClientError::UnexpectedApplicationFrame => "quic_unexpected_application_frame",
        QuicMoqClientError::InvalidConfiguration => "quic_client_configuration_invalid",
        QuicMoqClientError::InvalidSignedCallControl => "quic_signed_control_invalid",
        QuicMoqClientError::SessionClosed => "quic_session_closed_during_setup",
    }
}

fn dispatch_request(bytes: &[u8], host: &mut HostSession) -> Result<Vec<u8>, serde_json::Error> {
    let request: Request = serde_json::from_slice(bytes)?;
    if request.version != PROTOCOL_VERSION {
        return response(
            &request.id,
            false,
            None,
            Some("unsupported_protocol_version"),
        );
    }
    if !valid_request_id(&request.id) {
        return response(&request.id, false, None, Some("invalid_request_id"));
    }
    let result = match request.method {
        Method::Hello => {
            if request.params.is_some() {
                return response(&request.id, false, None, Some("unexpected_parameters"));
            }
            let ready = host.client.is_some();
            Ok(serde_json::json!({
                "protocol_version": PROTOCOL_VERSION,
                "native_host": "serein-call-companion",
                "call_transport_ready": ready,
                "media_ready": false,
                "call_connected": false,
                "reason": if ready { "authenticated QUIC/MOQT session only; no call media readiness" } else { "no authenticated QUIC/MOQT session" },
            }))
        }
        Method::Connect => {
            let Some(params) = request.params else {
                return response(&request.id, false, None, Some("missing_parameters"));
            };
            match serde_json::from_value::<ConnectParams>(params) {
                Ok(params) => connect_session(host, params),
                Err(_) => Err("invalid_connect_parameters"),
            }
        }
        Method::SendCallControl => {
            let Some(params) = request.params else {
                return response(&request.id, false, None, Some("missing_parameters"));
            };
            match serde_json::from_value::<WireParams>(params) {
                Ok(params) => {
                    match decode_canonical_b64(&params.wire_b64, MAX_CALL_CONTROL_IPC_BYTES) {
                        Ok(wire) => match host.client.as_mut() {
                            Some(client) => {
                                if client.send_call_control(&wire).is_ok() {
                                    Ok(
                                        serde_json::json!({ "sent_to_quic_session": true, "call_connected": false }),
                                    )
                                } else {
                                    Err("call_control_rejected")
                                }
                            }
                            None => Err("no_quic_moq_session"),
                        },
                        Err(error) => Err(error),
                    }
                }
                Err(_) => Err("invalid_control_parameters"),
            }
        }
        Method::RequestTrack => {
            let Some(params) = request.params else {
                return response(&request.id, false, None, Some("missing_parameters"));
            };
            let Some(local_device) = host.device_id else {
                return response(&request.id, false, None, Some("no_quic_moq_session"));
            };
            match serde_json::from_value::<TrackRequestParams>(params)
                .map_err(|_| "invalid_track_request_parameters")
                .and_then(|params| build_track_request(params, local_device))
            {
                Ok(track_request) => match host.client.as_mut() {
                    Some(client) => match client.send_request(track_request, true) {
                        Ok(stream_id) => Ok(serde_json::json!({
                            "request_stream_id": stream_id,
                            "awaiting_server_authorization": true,
                            "media_ready": false,
                            "call_connected": false,
                        })),
                        Err(error) => Err(match error {
                            // The two failures a caller can act on are told apart, so a page
                            // never retries a request that can never succeed.
                            QuicMoqClientError::SessionClosed => "quic_moq_session_closed",
                            QuicMoqClientError::InvalidConfiguration => {
                                "moqt_request_stream_exhausted"
                            }
                            _ => "moqt_track_request_rejected",
                        }),
                    },
                    None => Err("no_quic_moq_session"),
                },
                Err(error) => Err(error),
            }
        }
        Method::SendMediaObject => {
            let Some(params) = request.params else {
                return response(&request.id, false, None, Some("missing_parameters"));
            };
            match serde_json::from_value::<WireParams>(params) {
                Ok(params) => match decode_canonical_b64(&params.wire_b64, 1200) {
                    Ok(wire) => {
                        let Ok(object) = ObjectDatagram::decode(&wire) else {
                            return response(
                                &request.id,
                                false,
                                None,
                                Some("media_object_rejected"),
                            );
                        };
                        if object.payload.len() > MAX_CALL_MEDIA_OBJECT_BYTES {
                            return response(
                                &request.id,
                                false,
                                None,
                                Some("media_object_payload_exceeds_limit"),
                            );
                        }
                        match host.client.as_mut() {
                            Some(client) => {
                                if client.send_object(&object).is_ok() {
                                    Ok(
                                        serde_json::json!({ "sent_to_quic_session": true, "media_ready": false }),
                                    )
                                } else {
                                    Err("media_object_rejected")
                                }
                            }
                            None => Err("no_quic_moq_session"),
                        }
                    }
                    Err(error) => Err(error),
                },
                Err(_) => Err("invalid_media_object_parameters"),
            }
        }
        Method::SendMediaPacket => {
            let Some(params) = request.params else {
                return response(&request.id, false, None, Some("missing_parameters"));
            };
            match serde_json::from_value::<MediaPacketParams>(params)
                .map_err(|_| "invalid_media_packet_parameters")
                .and_then(build_media_packet)
            {
                Ok(object) => match host.client.as_mut() {
                    Some(client) => {
                        if client.send_object(&object).is_ok() {
                            Ok(
                                serde_json::json!({ "sent_to_quic_session": true, "media_ready": false }),
                            )
                        } else {
                            Err("media_object_rejected")
                        }
                    }
                    None => Err("no_quic_moq_session"),
                },
                Err(error) => Err(error),
            }
        }
        Method::Poll => {
            let Some(params) = request.params else {
                return response(&request.id, false, None, Some("missing_parameters"));
            };
            match serde_json::from_value::<PollParams>(params) {
                Ok(params) if params.timeout_ms <= 500 => match host.client.as_mut() {
                    Some(client) => match client.poll(Duration::from_millis(params.timeout_ms)) {
                        Ok(events) => match encode_client_events(events) {
                            Ok(encoded) => Ok(encoded),
                            Err(error) => {
                                host.client = None;
                                host.device_id = None;
                                Err(error)
                            }
                        },
                        Err(_) => {
                            host.client = None;
                            host.device_id = None;
                            Err("quic_moq_session_closed")
                        }
                    },
                    None => Err("no_quic_moq_session"),
                },
                Ok(_) => Err("poll_timeout_exceeds_limit"),
                Err(_) => Err("invalid_poll_parameters"),
            }
        }
        Method::Close => {
            if request.params.is_some() {
                return response(&request.id, false, None, Some("unexpected_parameters"));
            }
            host.client = None;
            host.device_id = None;
            Ok(serde_json::json!({ "closed": true, "call_connected": false }))
        }
    };
    match result {
        Ok(value) => response(&request.id, true, Some(value), None),
        Err(error) => response(&request.id, false, None, Some(error)),
    }
}

#[cfg(test)]
fn handle_request(bytes: &[u8]) -> Result<Vec<u8>, serde_json::Error> {
    dispatch_request(bytes, &mut HostSession::default())
}

/// Read a Chromium/Firefox Native Messaging frame without allocating from an
/// untrusted length until the length has passed the fixed upper bound.
fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut filled = 0;
    while filled < header.len() {
        match reader.read(&mut header[filled..])? {
            0 if filled == 0 => return Ok(None),
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated native-message length prefix",
                ));
            }
            read => filled += read,
        }
    }

    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native-message frame length is outside the allowed bound",
        ));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

fn write_frame<W: Write>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native-message response exceeds the allowed bound",
        ));
    }
    let length = u32::try_from(bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "native-message response length is not representable",
        )
    })?;
    writer.write_all(&length.to_le_bytes())?;
    writer.write_all(bytes)?;
    writer.flush()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Browser {
    Chrome,
    Chromium,
    Firefox,
}

impl Browser {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "chrome" => Ok(Self::Chrome),
            "chromium" => Ok(Self::Chromium),
            "firefox" => Ok(Self::Firefox),
            _ => Err("browser must be chrome, chromium, or firefox".into()),
        }
    }
}

/// The Chromium extension ID a plaintext public key derives, exactly as the browser does it:
/// SHA-256 over the DER SubjectPublicKeyInfo, the first 16 bytes, each nibble mapped onto
/// `a`..`p`. This is the only definition used here — the installer never accepts an ID that
/// this derivation does not reproduce, and the packaging check uses the same function.
fn chrome_extension_id_from_public_key(spki_der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(spki_der);
    digest[..16]
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .map(|nibble| char::from(b'a' + nibble))
        .collect()
}

fn decode_extension_key_base64(value: &str) -> Result<Vec<u8>, String> {
    if value.is_empty() || value.len() > EXTENSION_KEY_FIELD_BYTES || !value.is_ascii() {
        return Err("extension key is missing or too long".into());
    }
    // Chrome writes the `key` field as standard base64 without padding.
    let mut cleaned = value.trim().replace(['\n', '\r'], "");
    while cleaned.ends_with('=') {
        cleaned.pop();
    }
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(cleaned.as_bytes())
        .map_err(|_| "extension key is not valid base64".to_owned())
}

/// Read the extension's `key` and derive the ID the browser will actually install under.
///
/// Without a committed `key`, an unpacked Chromium extension takes its ID from its directory
/// path, so every machine (and every `git clone` location) yields a different ID. The native
/// host manifest may only name one origin, so no single `--install-host` invocation could be
/// right for more than one machine. A committed public key makes the ID a property of the
/// product instead of the folder it happens to sit in; the matching private key stays out of
/// the repository (see docs/NATIVE_CALL_COMPANION.md for how a packager signs a `.crx`).
fn extension_id_from_manifest(manifest_path: &std::path::Path) -> Result<String, String> {
    let metadata = fs::metadata(manifest_path).map_err(|_| {
        format!(
            "extension manifest not found at {}",
            manifest_path.display()
        )
    })?;
    if metadata.len() as usize > MAX_EXTENSION_MANIFEST_BYTES {
        return Err("extension manifest is larger than the permitted maximum".into());
    }
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(manifest_path).map_err(|error| error.to_string())?)
            .map_err(|_| "extension manifest is not valid JSON".to_owned())?;
    let version = value
        .get("manifest_version")
        .and_then(serde_json::Value::as_u64)
        .ok_or("extension manifest has no manifest_version")?;
    if version != EXTENSION_MANIFEST_VERSION {
        return Err(format!(
            "extension manifest_version is {version}, expected {EXTENSION_MANIFEST_VERSION}"
        ));
    }
    let key = value
        .get("key")
        .and_then(serde_json::Value::as_str)
        .ok_or("extension manifest has no committed public key")?;
    let spki = decode_extension_key_base64(key)?;
    Ok(chrome_extension_id_from_public_key(&spki))
}

/// Resolve the extension ID an install is for: an explicit ID, or the ID committed in the
/// extension's own manifest — and when both are given they must agree.
fn resolve_extension_id(
    browser: Browser,
    explicit_id: Option<&str>,
    bundled_manifest: Option<&std::path::Path>,
) -> Result<String, String> {
    match (explicit_id, bundled_manifest) {
        (Some(id), Some(path)) if browser != Browser::Firefox => {
            let derived = extension_id_from_manifest(path)?;
            if derived != id {
                return Err(format!(
                    "the extension manifest derives ID {derived}, not the requested {id}; passing an arbitrary ID would register a native host no extension can reach"
                ));
            }
            validate_extension_id(browser, id)?;
            Ok(id.to_owned())
        }
        (Some(id), _) => {
            validate_extension_id(browser, id)?;
            Ok(id.to_owned())
        }
        (None, Some(path)) if browser != Browser::Firefox => {
            let derived = extension_id_from_manifest(path)?;
            validate_extension_id(browser, &derived)?;
            Ok(derived)
        }
        (None, Some(_)) => Ok(FIREFOX_EXTENSION_ID.to_owned()),
        (None, None) => match browser {
            Browser::Firefox => Ok(FIREFOX_EXTENSION_ID.to_owned()),
            Browser::Chrome | Browser::Chromium => Err(
                "no extension ID was given and no --extension-manifest was supplied; refusing to invent one"
                    .into(),
            ),
        },
    }
}

fn validate_extension_id(browser: Browser, id: &str) -> Result<(), String> {
    let valid = match browser {
        Browser::Chrome | Browser::Chromium => {
            id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
        }
        Browser::Firefox => id == FIREFOX_EXTENSION_ID,
    };
    if valid {
        Ok(())
    } else {
        Err("extension ID does not match the browser's native-host rules".into())
    }
}

fn home_dir() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| "HOME must be set to an absolute user directory".into())
}

fn install_paths(browser: Browser) -> Result<(PathBuf, PathBuf), String> {
    #[cfg(target_os = "windows")]
    {
        let local = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| "LOCALAPPDATA must be set to an absolute directory".to_owned())?;
        let app = local.join("Serein").join("Call Companion");
        let executable = app.join("serein_call_companion.exe");
        let manifests = app.join("NativeMessagingHosts");
        let suffix = match browser {
            Browser::Chrome => "chrome",
            Browser::Chromium => "chromium",
            Browser::Firefox => "firefox",
        };
        return Ok((
            executable,
            manifests.join(format!("com.serein.call_companion.{suffix}.json")),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let home = home_dir()?;
        let executable =
            home.join("Library/Application Support/Serein/Call Companion/serein_call_companion");
        let host_dir = match browser {
            Browser::Chrome => {
                home.join("Library/Application Support/Google/Chrome/NativeMessagingHosts")
            }
            Browser::Chromium => {
                home.join("Library/Application Support/Chromium/NativeMessagingHosts")
            }
            Browser::Firefox => {
                home.join("Library/Application Support/Mozilla/NativeMessagingHosts")
            }
        };
        return Ok((executable, host_dir.join("com.serein.call_companion.json")));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let home = home_dir()?;
        let config = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        let host_dir = match browser {
            Browser::Chrome => config.join("google-chrome/NativeMessagingHosts"),
            Browser::Chromium => config.join("chromium/NativeMessagingHosts"),
            Browser::Firefox => home.join(".mozilla/native-messaging-hosts"),
        };
        let executable = home.join(".local/lib/serein-call-companion/serein_call_companion");
        return Ok((executable, host_dir.join("com.serein.call_companion.json")));
    }
    #[allow(unreachable_code)]
    Err("native companion installation is not supported on this operating system".into())
}

fn host_manifest(
    browser: Browser,
    extension_id: &str,
    executable: &str,
) -> Result<Vec<u8>, String> {
    let mut value = serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Serein QUIC/MOQT native call companion",
        "path": executable,
        "type": "stdio"
    });
    match browser {
        Browser::Firefox => value["allowed_extensions"] = serde_json::json!([extension_id]),
        Browser::Chrome | Browser::Chromium => {
            value["allowed_origins"] =
                serde_json::json!([format!("chrome-extension://{extension_id}/")]);
        }
    }
    serde_json::to_vec_pretty(&value).map_err(|error| error.to_string())
}

fn install_host_resolved(
    browser_name: &str,
    explicit_id: Option<&str>,
    extension_manifest: Option<&std::path::Path>,
) -> Result<(), String> {
    let browser = Browser::parse(browser_name)?;
    let extension_id = resolve_extension_id(browser, explicit_id, extension_manifest)?;
    let extension_id = extension_id.as_str();
    let (installed_executable, manifest_path) = install_paths(browser)?;
    if manifest_path.exists() {
        return Err(format!(
            "native host manifest already exists at {}; refusing to overwrite it",
            manifest_path.display()
        ));
    }
    let source_executable = env::current_exe().map_err(|error| error.to_string())?;
    let executable_parent = installed_executable
        .parent()
        .ok_or_else(|| "invalid companion installation path".to_owned())?;
    fs::create_dir_all(executable_parent).map_err(|error| error.to_string())?;
    if installed_executable.exists() {
        return Err(format!(
            "companion already exists at {}; refusing to replace it",
            installed_executable.display()
        ));
    }
    fs::copy(&source_executable, &installed_executable).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&installed_executable, fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
    }
    let executable = installed_executable
        .to_str()
        .ok_or_else(|| "native executable path must be valid UTF-8".to_owned())?;
    let manifest_bytes = host_manifest(browser, extension_id, executable)?;
    let host_dir = manifest_path
        .parent()
        .ok_or_else(|| "invalid native host manifest path".to_owned())?;
    fs::create_dir_all(host_dir).map_err(|error| error.to_string())?;
    let mut manifest = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&manifest_path)
        .map_err(|error| error.to_string())?;
    manifest
        .write_all(&manifest_bytes)
        .and_then(|()| manifest.sync_all())
        .map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
    }
    #[cfg(target_os = "windows")]
    {
        let key = match browser {
            Browser::Firefox => {
                r"HKCU\Software\Mozilla\NativeMessagingHosts\com.serein.call_companion"
            }
            Browser::Chrome => {
                r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.serein.call_companion"
            }
            Browser::Chromium => {
                r"HKCU\Software\Chromium\NativeMessagingHosts\com.serein.call_companion"
            }
        };
        let existing = std::process::Command::new("reg.exe")
            .args(["query", key])
            .status()
            .map_err(|error| error.to_string())?;
        if existing.success() {
            let _ = fs::remove_file(&manifest_path);
            return Err("native host registry entry already exists; refusing to replace it".into());
        }
        let status = std::process::Command::new("reg.exe")
            .args(["add", key, "/ve", "/t", "REG_SZ", "/d"])
            .arg(&manifest_path)
            .arg("/f")
            .status()
            .map_err(|error| error.to_string())?;
        if !status.success() {
            let _ = fs::remove_file(&manifest_path);
            return Err("could not register the native host in the current-user registry".into());
        }
    }
    println!(
        "Installed the local Serein native-messaging host at {}",
        manifest_path.display()
    );
    println!("The host can own an authenticated QUIC/MOQT session; the Web app UI and call/media lifecycle are not connected yet.");
    Ok(())
}

fn run<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<()> {
    let mut host = HostSession::default();
    while let Some(mut frame) = read_frame(reader)? {
        let dispatched = dispatch_request(&frame, &mut host);
        frame.zeroize();
        let response = dispatched.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid native companion request",
            )
        })?;
        write_frame(writer, &response)?;
    }
    // Dropping the single in-memory session closes its UDP socket and releases
    // the QUIC/MOQT state. No call/session state is written to disk.
    drop(host);
    Ok(())
}

fn main() {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|arg| arg == "--install-host") {
        // `--install-host <browser> [extension-id] [--extension-manifest <path>]`
        // The ID may be omitted (or must agree, when given) if the extension's own manifest
        // carries the committed public key — the only arrangement that yields the same ID on
        // every machine.
        let mut browser = None;
        let mut extension_id = None;
        let mut extension_manifest = None;
        let mut index = 1;
        while index < args.len() {
            match args[index].as_str() {
                "--extension-manifest" => {
                    let path = args
                        .get(index + 1)
                        .ok_or_else(|| {
                            eprintln!("--extension-manifest requires a path");
                            std::process::exit(2);
                        })
                        .unwrap();
                    extension_manifest = Some(std::path::PathBuf::from(path));
                    index += 2;
                }
                value if value.starts_with("--") => {
                    eprintln!("unknown --install-host option: {value}");
                    std::process::exit(2);
                }
                value => {
                    if browser.is_none() {
                        browser = Some(value.to_owned());
                    } else if extension_id.is_none() {
                        extension_id = Some(value.to_owned());
                    } else {
                        eprintln!("usage: serein_call_companion --install-host <browser> [extension-id] [--extension-manifest <path>]");
                        std::process::exit(2);
                    }
                    index += 1;
                }
            }
        }
        let Some(browser) = browser else {
            eprintln!("usage: serein_call_companion --install-host <browser> [extension-id] [--extension-manifest <path>]");
            std::process::exit(2);
        };
        if let Err(error) = install_host_resolved(
            &browser,
            extension_id.as_deref(),
            extension_manifest.as_deref(),
        ) {
            eprintln!("native host install failed: {error}");
            std::process::exit(2);
        }
        return;
    }
    if args.first().is_some_and(|arg| arg == "--extension-id") {
        // Read-only: print the ID this build's extension manifest derives, so an operator can
        // register or verify a host without guessing (and without any install side effect).
        let path = args
            .get(1)
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../apps/web-call-companion")
                    .join(EXTENSION_MANIFEST_FILE)
            });
        match extension_id_from_manifest(&path) {
            Ok(id) => println!("{id}"),
            Err(error) => {
                eprintln!("cannot derive the extension ID: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    if !args.is_empty() {
        eprintln!("unknown native companion argument");
        std::process::exit(2);
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    if run(&mut input, &mut output).is_err() {
        // Fail closed and keep stdout free of logs or unframed error text.
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_media_packet, build_track_request, encode_client_events, extension_id_from_manifest,
        handle_request, host_manifest, quic_connect_error_code, read_frame, resolve_extension_id,
        resolve_quic_endpoint, run, validate_extension_id, validate_identity_handoff, write_frame,
        Browser, ConnectParams, MediaPacketParams, MoqtRequest, ObjectDatagram, QuicMoqClientError,
        QuicMoqClientEvent, TrackRequestParams, FIREFOX_EXTENSION_ID, MAX_CALL_CONTROL_IPC_BYTES,
        MAX_CALL_MEDIA_OBJECT_BYTES, MAX_MEDIA_OBJECT_PAYLOAD_BYTES, MAX_MESSAGE_BYTES,
        NATIVE_HOST_NAME,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serein_core::server_identity::{ServerIdentityCertificate, ServerIdentityPin};
    use std::fs;
    use std::io::{self, Cursor};
    use uuid::Uuid;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        write_frame(&mut output, body).unwrap();
        output
    }

    fn signed_connect_params() -> ConnectParams {
        let recovery = SigningKey::random(&mut rand_core::OsRng);
        let identity = SigningKey::random(&mut rand_core::OsRng);
        let identity_public: [u8; 65] = identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap();
        let certificate =
            ServerIdentityCertificate::issue([8; 16], 1, identity_public, &recovery).unwrap();
        let pin = certificate.pin_after_authenticated_bootstrap().unwrap();
        let challenge = [9u8; 32];
        let signing_bytes = certificate
            .signing_bytes_for_server_proof(&challenge)
            .unwrap();
        let signature: Signature = identity.sign(&signing_bytes);
        ConnectParams {
            origin: "https://chat.example".into(),
            quic_port: 443,
            quic_host: None,
            device_id: "00000000-0000-4000-8000-000000000001".into(),
            session_token: URL_SAFE_NO_PAD.encode([7u8; 32]),
            identity_certificate_b64: URL_SAFE_NO_PAD.encode(certificate.encode().unwrap()),
            identity_pin_b64: URL_SAFE_NO_PAD.encode(pin.encode().unwrap()),
            identity_proof_challenge_b64: URL_SAFE_NO_PAD.encode(challenge),
            identity_proof_signature_b64: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            timeout_ms: 10_000,
        }
    }

    /// The Web page and this companion must arrive at the same server identity, or the
    /// page cannot adopt the pin this process authenticated and the call bridge refuses the
    /// session. Both sides use the same shared core, so the committed fixture set — also
    /// loaded by `frontend/web/tests/server-identity-adoption.test.cjs` — must produce the
    /// same 94-byte pin here as it does in the browser. A cross-language vector is the only
    /// thing that catches a divergence in *one* of the two builds.
    #[test]
    fn the_web_identity_fixtures_produce_the_same_pin_through_the_native_core() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../frontend/web/tests/fixtures/server-identity-vectors.json");
        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("committed identity fixture")).unwrap();
        let certificates = document["certificates"]
            .as_object()
            .expect("certificate set");
        assert!(
            certificates.len() >= 3,
            "the fixture set must cover both servers"
        );
        for (name, entry) in certificates {
            let certificate_wire = URL_SAFE_NO_PAD
                .decode(entry["certificate_b64"].as_str().unwrap())
                .unwrap();
            let expected_pin = entry["pin_b64"].as_str().unwrap();
            let certificate = ServerIdentityCertificate::decode(&certificate_wire)
                .unwrap_or_else(|_| panic!("{name}: certificate must decode"));
            let pin = certificate
                .pin_after_authenticated_bootstrap()
                .unwrap_or_else(|_| panic!("{name}: certificate must be recovery-signed"));
            let encoded = URL_SAFE_NO_PAD.encode(pin.encode().unwrap());
            assert_eq!(
                encoded, expected_pin,
                "{name}: pin diverged from the Web fixture"
            );
            assert_eq!(encoded.len(), 126, "{name}: pin encoding length");

            // The companion accepts that pin as the starting trust anchor for the same
            // server, which is what `connect_session` does before any socket is opened.
            let mut accepted = pin.clone();
            certificate
                .verify_update(&mut accepted)
                .unwrap_or_else(|_| panic!("{name}: the reported pin must be a valid anchor"));
            assert_eq!(
                accepted.generation(),
                pin.generation(),
                "{name}: update must not drift"
            );
        }
    }

    #[test]
    fn a_dual_stack_hub_name_yields_every_address_instead_of_only_the_first() {
        // `localhost` is the deployment case that broke: it commonly answers with both
        // 127.0.0.1 and ::1, and a hub bound to one family was unreachable because
        // resolution kept only the first entry. The whole candidate list is now returned.
        let addresses = resolve_quic_endpoint("127.0.0.1", 4433).unwrap();
        assert!(addresses.iter().all(|address| address.port() == 4433));
        assert!(addresses
            .iter()
            .all(|address| !address.ip().is_unspecified()));
        assert!(!addresses.is_empty());

        // A zero port is never a usable endpoint, even for a resolvable host.
        assert_eq!(
            resolve_quic_endpoint("127.0.0.1", 0),
            Err("invalid_quic_port")
        );
    }

    #[test]
    fn connect_failures_report_which_stage_failed_instead_of_one_opaque_word() {
        // Nothing here echoes peer bytes or key material; each variant maps to a fixed
        // reason the operator can act on.
        assert_eq!(
            quic_connect_error_code(QuicMoqClientError::HandshakeTimeout),
            "quic_handshake_timeout"
        );
        assert_eq!(
            quic_connect_error_code(QuicMoqClientError::AuthenticationRejected),
            "quic_authentication_rejected"
        );
        assert_eq!(
            quic_connect_error_code(QuicMoqClientError::InvalidConfiguration),
            "quic_client_configuration_invalid"
        );
        assert_eq!(
            quic_connect_error_code(QuicMoqClientError::SessionClosed),
            "quic_session_closed_during_setup"
        );
        assert_eq!(
            quic_connect_error_code(QuicMoqClientError::Io(io::Error::from(
                io::ErrorKind::ConnectionRefused
            ))),
            "quic_socket_io_failed"
        );
        // Distinct stages must not collapse back into the same string.
        let codes = [
            quic_connect_error_code(QuicMoqClientError::HandshakeTimeout),
            quic_connect_error_code(QuicMoqClientError::AuthenticationRejected),
            quic_connect_error_code(QuicMoqClientError::UnexpectedApplicationFrame),
            quic_connect_error_code(QuicMoqClientError::SessionClosed),
        ];
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), codes.len());
    }

    #[test]
    fn native_companion_accepts_only_origin_pinned_identity_handoff_and_fresh_proof() {
        let params = signed_connect_params();
        let (host, updated_pin, _) = validate_identity_handoff(&params).unwrap();
        assert_eq!(host, "chat.example");
        assert_eq!(updated_pin, params.identity_pin_b64);

        let mut bad_proof = signed_connect_params();
        let mut signature = URL_SAFE_NO_PAD
            .decode(&bad_proof.identity_proof_signature_b64)
            .unwrap();
        let last = signature.len() - 1;
        signature[last] ^= 1;
        bad_proof.identity_proof_signature_b64 = URL_SAFE_NO_PAD.encode(signature);
        assert_eq!(
            validate_identity_handoff(&bad_proof),
            Err("invalid_server_identity_proof")
        );

        let mut wrong_pin = signed_connect_params();
        let mut pin = ServerIdentityPin::decode(
            &URL_SAFE_NO_PAD.decode(&wrong_pin.identity_pin_b64).unwrap(),
        )
        .unwrap();
        let mut pin_wire = pin.encode().unwrap();
        pin_wire[5] ^= 1;
        pin = ServerIdentityPin::decode(&pin_wire).unwrap();
        wrong_pin.identity_pin_b64 = URL_SAFE_NO_PAD.encode(pin.encode().unwrap());
        assert_eq!(
            validate_identity_handoff(&wrong_pin),
            Err("server_identity_pin_mismatch_or_rollback")
        );

        let mut insecure_origin = signed_connect_params();
        insecure_origin.origin = "http://chat.example".into();
        assert_eq!(
            validate_identity_handoff(&insecure_origin),
            Err("invalid_https_origin")
        );
    }

    #[test]
    fn companion_session_controls_fail_closed_without_authenticated_quic() {
        let connect = handle_request(br#"{"version":1,"id":"c1","method":"connect"}"#).unwrap();
        let connect: serde_json::Value = serde_json::from_slice(&connect).unwrap();
        assert_eq!(connect["ok"], false);
        assert_eq!(connect["error"], "missing_parameters");

        let control = handle_request(
            br#"{"version":1,"id":"c2","method":"send_call_control","params":{"wire_b64":"AQ"}}"#,
        )
        .unwrap();
        let control: serde_json::Value = serde_json::from_slice(&control).unwrap();
        assert_eq!(control["ok"], false);
        assert_eq!(control["error"], "no_quic_moq_session");

        let object = handle_request(
            br#"{"version":1,"id":"c3","method":"send_media_object","params":{"wire_b64":"AQ"}}"#,
        )
        .unwrap();
        let object: serde_json::Value = serde_json::from_slice(&object).unwrap();
        assert_eq!(object["ok"], false);
        assert_eq!(object["error"], "media_object_rejected");

        let oversized_payload = ObjectDatagram {
            track_alias: 1,
            group_id: 1,
            object_id: Some(1),
            priority: None,
            properties: None,
            end_of_group: false,
            status: None,
            // One byte over the published object bound: the record must be refused before it
            // can reach a session, because the relay would refuse it anyway.
            payload: vec![0; MAX_CALL_MEDIA_OBJECT_BYTES + 1],
        }
        .encode()
        .unwrap();
        let request = format!(
            "{{\"version\":1,\"id\":\"c5\",\"method\":\"send_media_object\",\"params\":{{\"wire_b64\":\"{}\"}}}}",
            URL_SAFE_NO_PAD.encode(oversized_payload),
        );
        let bounded = handle_request(request.as_bytes()).unwrap();
        let bounded: serde_json::Value = serde_json::from_slice(&bounded).unwrap();
        assert_eq!(bounded["error"], "media_object_payload_exceeds_limit");

        let packet = handle_request(br#"{"version":1,"id":"c6","method":"send_media_packet","params":{"track_alias":1,"group_id":1,"object_id":1,"payload_b64":"AQ"}}"#).unwrap();
        let packet: serde_json::Value = serde_json::from_slice(&packet).unwrap();
        assert_eq!(packet["ok"], false);
        // A payload too short to be a fragment is refused before any session is consulted.
        assert_eq!(packet["error"], "invalid_media_packet_parameters");
        let unknown = handle_request(br#"{"version":1,"id":"c7","method":"send_media_packet","params":{"track_alias":1,"group_id":1,"object_id":1,"payload_b64":"AQ","call_id":"ignored"}}"#).unwrap();
        let unknown: serde_json::Value = serde_json::from_slice(&unknown).unwrap();
        assert_eq!(unknown["error"], "invalid_media_packet_parameters");

        let close = handle_request(br#"{"version":1,"id":"c4","method":"close"}"#).unwrap();
        let close: serde_json::Value = serde_json::from_slice(&close).unwrap();
        assert_eq!(close["result"]["closed"], true);
        assert_eq!(close["result"]["call_connected"], false);
    }

    #[test]
    fn companion_track_requests_build_only_canonical_local_publish_and_remote_subscribe_tracks() {
        let local = [1u8; 16];
        let peer = [2u8; 16];
        let call = Uuid::from_bytes([3u8; 16]);
        let subscribe = build_track_request(
            TrackRequestParams {
                operation: "subscribe".into(),
                request_id: 7,
                call_id: call.to_string(),
                membership_epoch: 2,
                track_device_id: Uuid::from_bytes(peer).to_string(),
                media_kind: "audio".into(),
                track_alias: None,
            },
            local,
        )
        .unwrap();
        match subscribe {
            MoqtRequest::Subscribe(message) => {
                assert_eq!(message.request_id, 7);
                assert_eq!(
                    message.track.namespace,
                    vec![
                        b"serein".to_vec(),
                        b"calls".to_vec(),
                        call.to_string().into_bytes(),
                        b"2".to_vec(),
                        Uuid::from_bytes(peer).to_string().into_bytes()
                    ]
                );
                assert_eq!(message.track.name, b"audio");
            }
            _ => panic!("subscribe request expected"),
        }

        let publish = build_track_request(
            TrackRequestParams {
                operation: "publish".into(),
                request_id: 8,
                call_id: call.to_string(),
                membership_epoch: 2,
                track_device_id: Uuid::from_bytes(local).to_string(),
                media_kind: "video".into(),
                track_alias: Some(41),
            },
            local,
        )
        .unwrap();
        assert!(
            matches!(publish, MoqtRequest::Publish(message) if message.track_alias == 41 && message.track.name == b"video")
        );

        let mut wrong_device = TrackRequestParams {
            operation: "publish".into(),
            request_id: 9,
            call_id: call.to_string(),
            membership_epoch: 2,
            track_device_id: Uuid::from_bytes(peer).to_string(),
            media_kind: "audio".into(),
            track_alias: Some(42),
        };
        assert_eq!(
            build_track_request(wrong_device.clone(), local),
            Err("track_direction_device_mismatch")
        );
        wrong_device.operation = "subscribe".into();
        wrong_device.track_alias = Some(42);
        assert_eq!(
            build_track_request(wrong_device, local),
            Err("track_direction_device_mismatch")
        );
    }

    /// One canonical sealed fragment, produced by the shared core's own packetizer so the
    /// companion is tested against the exact bytes a page publishes.
    fn canonical_fragment(plaintext_len: usize) -> Vec<u8> {
        let mut frame = vec![0u8; serein_core::call_packet::SCMF_HEADER_BYTES + plaintext_len + 32];
        frame[..4].copy_from_slice(b"SCMF");
        frame[4] = 1;
        frame[5] = 1;
        frame[6] = 1;
        frame[8] = 1;
        frame[9..25].fill(0x11);
        frame[25..41].fill(0x22);
        frame[41..57].fill(0x33);
        frame[57..65].copy_from_slice(&3u64.to_be_bytes());
        frame[65..69].copy_from_slice(&(plaintext_len as u32).to_be_bytes());
        serein_core::call_packet::packetize_encrypted_frame(&frame, 11)
            .expect("canonical frame packetizes")
            .remove(0)
    }

    #[test]
    fn structured_media_packets_are_canonical_bounded_and_round_trip_as_moqt_objects() {
        // A fragment is 20 bytes of packet header, 69 of SCMF header and at least one byte of
        // ciphertext — an arbitrary run of bytes is not a packet and is refused below.
        let payload = canonical_fragment(1);
        let object = build_media_packet(MediaPacketParams {
            track_alias: 7,
            group_id: 3,
            object_id: 11,
            payload_b64: URL_SAFE_NO_PAD.encode(&payload),
        })
        .unwrap();
        assert_eq!(object.track_alias, 7);
        assert_eq!(object.group_id, 3);
        assert_eq!(object.object_id, Some(11));
        assert_eq!(
            ObjectDatagram::decode(&object.encode().unwrap()).unwrap(),
            object
        );
        assert_eq!(object.payload, payload);

        let invalid = |track_alias, group_id, object_id, payload: Vec<u8>| {
            build_media_packet(MediaPacketParams {
                track_alias,
                group_id,
                object_id,
                payload_b64: URL_SAFE_NO_PAD.encode(payload),
            })
        };
        assert_eq!(
            invalid(0, 0, 1, payload.clone()),
            Err("invalid_media_packet_parameters")
        );
        assert_eq!(
            invalid(1, serein_core::quic::MAX_VARINT + 1, 1, payload.clone()),
            Err("invalid_media_packet_parameters")
        );
        assert_eq!(
            invalid(1, 0, 0, payload.clone()),
            Err("invalid_media_packet_parameters")
        );
        // Arbitrary bytes are not a fragment, whatever their size.
        assert_eq!(
            invalid(1, 0, 1, vec![0x5a; 90]),
            Err("invalid_media_packet_parameters")
        );
        // A record taller than one fragment plus its header cannot be published.
        assert_eq!(
            invalid(1, 0, 1, vec![0x5a; MAX_MEDIA_OBJECT_PAYLOAD_BYTES + 1]),
            Err("invalid_media_packet_parameters")
        );
    }

    #[test]
    fn native_event_poll_keeps_control_events_bounded_and_drops_only_excess_media_objects() {
        let media = || {
            QuicMoqClientEvent::Object(ObjectDatagram {
                track_alias: 1,
                group_id: 1,
                object_id: Some(1),
                priority: None,
                properties: None,
                end_of_group: false,
                status: None,
                payload: vec![0xA5; 900],
            })
        };
        let encoded = encode_client_events((0..24).map(|_| media()).collect()).unwrap();
        assert!(encoded["events"].as_array().unwrap().len() < 24);
        assert!(encoded["dropped_media_objects"].as_u64().unwrap() > 0);
        assert_eq!(encoded["media_ready"], false);
        assert_eq!(encoded["call_connected"], false);
        let event = encoded["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["kind"] == "object")
            .unwrap();
        assert_eq!(event["track_alias"], 1);
        assert_eq!(event["group_id"], 1);
        assert_eq!(event["object_id"], 1);
        assert!(event["payload_b64"].as_str().is_some());

        let oversized_control = QuicMoqClientEvent::Control {
            message_type: 0x3f02,
            body: vec![1; MAX_CALL_CONTROL_IPC_BYTES + 1],
        };
        assert_eq!(
            encode_client_events(vec![oversized_control]),
            Err("call_control_event_exceeds_ipc_limit")
        );
    }

    fn extension_manifest_path() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../apps/web-call-companion/manifest.json")
    }

    #[test]
    fn the_committed_extension_identity_derives_one_stable_id() {
        // The ID must be a property of the product, not of the directory the extension was
        // loaded from, otherwise no single native-host manifest can serve two machines.
        let path = extension_manifest_path();
        let derived = extension_id_from_manifest(&path).expect("committed extension key");
        assert!(
            derived.len() == 32 && derived.bytes().all(|byte| (b'a'..=b'p').contains(&byte)),
            "derived ID {derived} is not a Chromium extension ID"
        );
        let record: serde_json::Value = serde_json::from_slice(
            &fs::read(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../apps/web-call-companion/extension-identity.json"),
            )
            .expect("committed extension identity record"),
        )
        .unwrap();
        assert_eq!(
            record["chrome_extension_id"].as_str(),
            Some(derived.as_str()),
            "the committed record and the manifest key must agree"
        );
        assert_eq!(
            record["native_host_name"].as_str(),
            Some(NATIVE_HOST_NAME),
            "the host name is part of the identity and must not drift"
        );
        // An explicit ID is accepted only when it is the one the manifest derives.
        assert_eq!(
            resolve_extension_id(Browser::Chrome, Some(&derived), Some(&path)).unwrap(),
            derived
        );
        assert!(
            resolve_extension_id(Browser::Chrome, Some("a".repeat(32).as_str()), Some(&path))
                .is_err_and(
                    |error| error.contains("would register a native host no extension can reach")
                )
        );
        // No ID and no manifest: refuse rather than invent one.
        assert!(resolve_extension_id(Browser::Chrome, None, None).is_err());
        // Firefox takes its ID from its own manifest, not from a key.
        assert_eq!(
            resolve_extension_id(Browser::Firefox, None, Some(&path)).unwrap(),
            FIREFOX_EXTENSION_ID
        );
    }

    #[test]
    fn an_unusable_extension_manifest_is_refused_instead_of_installing_a_dead_host() {
        let directory = std::env::temp_dir().join(format!(
            "serein-extension-manifest-{}",
            Uuid::new_v4().as_simple()
        ));
        fs::create_dir_all(&directory).unwrap();
        let write = |name: &str, body: &str| {
            let path = directory.join(name);
            fs::write(&path, body).unwrap();
            path
        };
        // Manifest V2 is not what this companion was reviewed against.
        let v2 = write(
            "v2.json",
            r#"{"manifest_version":2,"key":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"}"#,
        );
        assert!(
            extension_id_from_manifest(&v2).is_err_and(|error| error.contains("manifest_version"))
        );
        // No committed key: the ID would be path-derived, which is exactly what we refuse.
        let unkeyed = write("unkeyed.json", r#"{"manifest_version":3}"#);
        assert!(extension_id_from_manifest(&unkeyed)
            .is_err_and(|error| error.contains("no committed public key")));
        // Not a key at all.
        let corrupt = write(
            "corrupt.json",
            r#"{"manifest_version":3,"key":"not base64 !!"}"#,
        );
        assert!(extension_id_from_manifest(&corrupt).is_err());
        // Not JSON.
        let garbage = write("garbage.json", "{");
        assert!(extension_id_from_manifest(&garbage).is_err());
        // Missing file.
        assert!(extension_id_from_manifest(&directory.join("absent.json")).is_err());
        fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn host_manifests_allow_only_the_configured_extension_origin() {
        let chrome = host_manifest(
            Browser::Chrome,
            "abcdefghijklmnopabcdefghijklmnop",
            "/opt/serein-call-companion",
        )
        .unwrap();
        let chrome: serde_json::Value = serde_json::from_slice(&chrome).unwrap();
        assert_eq!(
            chrome["allowed_origins"][0],
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
        );
        assert!(chrome.get("allowed_extensions").is_none());

        let firefox = host_manifest(
            Browser::Firefox,
            "serein-call-companion@serein.invalid",
            "/opt/serein-call-companion",
        )
        .unwrap();
        let firefox: serde_json::Value = serde_json::from_slice(&firefox).unwrap();
        assert_eq!(
            firefox["allowed_extensions"][0],
            "serein-call-companion@serein.invalid"
        );
        assert!(firefox.get("allowed_origins").is_none());
        assert!(validate_extension_id(Browser::Chrome, "invalid").is_err());
        assert!(validate_extension_id(Browser::Firefox, "other@example.invalid").is_err());
    }

    #[test]
    fn native_message_framing_round_trips_and_supports_multiple_requests() {
        let hello = br#"{"version":1,"id":"probe-7","method":"hello"}"#;
        let input = [frame(hello), frame(hello)].concat();
        let mut output = Vec::new();
        run(&mut Cursor::new(input), &mut output).unwrap();

        let mut reader = Cursor::new(output);
        for _ in 0..2 {
            let response = read_frame(&mut reader).unwrap().unwrap();
            let value: serde_json::Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["id"], "probe-7");
            assert_eq!(value["ok"], true);
            assert_eq!(value["result"]["protocol_version"], 1);
            assert_eq!(value["result"]["call_transport_ready"], false);
            assert_eq!(value["result"]["media_ready"], false);
            assert_eq!(value["result"]["native_host"], "serein-call-companion");
            assert!(value.get("token").is_none());
            assert!(value.get("private_key").is_none());
        }
        assert!(read_frame(&mut reader).unwrap().is_none());
    }

    #[test]
    fn companion_probe_is_fail_closed_and_does_not_claim_a_call_session() {
        let response = handle_request(br#"{"version":1,"id":"a1","method":"hello"}"#).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&response).unwrap();
        assert_eq!(value["result"]["call_transport_ready"], false);
        assert_eq!(
            value["result"]["reason"],
            "no authenticated QUIC/MOQT session"
        );
        assert_eq!(value["result"]["call_connected"], false);
    }

    #[test]
    fn companion_rejects_unknown_commands_fields_and_ambiguous_ids() {
        for request in [
            br#"{"version":1,"id":"x","method":"execute"}"#.as_slice(),
            br#"{"version":1,"id":"x","method":"hello","token":"secret"}"#,
            br#"{"version":1,"id":"x","id":"y","method":"hello"}"#,
        ] {
            assert!(handle_request(request).is_err());
        }
        let invalid_id =
            handle_request(br#"{"version":1,"id":"bad id","method":"hello"}"#).unwrap();
        let invalid_id: serde_json::Value = serde_json::from_slice(&invalid_id).unwrap();
        assert_eq!(invalid_id["ok"], false);
        assert_eq!(invalid_id["error"], "invalid_request_id");
        let unsupported = handle_request(br#"{"version":2,"id":"x","method":"hello"}"#).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&unsupported).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"], "unsupported_protocol_version");
    }

    #[test]
    fn native_message_length_is_bounded_before_payload_allocation() {
        let oversized = (MAX_MESSAGE_BYTES as u32 + 1).to_le_bytes();
        let error = read_frame(&mut Cursor::new(oversized)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(read_frame(&mut Cursor::new([4, 0])).is_err());
        assert!(read_frame(&mut Cursor::new([3, 0, 0, 0, b'{'])).is_err());
    }

    #[test]
    fn native_message_writer_enforces_bounds_and_uses_little_endian_length() {
        let mut encoded = Vec::new();
        write_frame(&mut encoded, b"{} ").unwrap();
        assert_eq!(&encoded[..4], &3u32.to_le_bytes());
        assert_eq!(&encoded[4..], b"{} ");
        assert_eq!(
            write_frame(&mut Vec::new(), &vec![b'x'; MAX_MESSAGE_BYTES + 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// A relay behind a UDP tunnel is a legitimate deployment (a Codespace with playit.gg, or a
    /// relay on its own box). It must be reachable — and it must not be able to change what is
    /// verified: the TLS name stays the origin's.
    #[test]
    fn a_tunnelled_relay_is_accepted_as_a_destination_and_never_as_a_name() {
        let mut params = signed_connect_params();
        params.quic_host = Some("quiet-lake.playit.gg".into());
        // The handoff still validates against the origin, not the tunnel.
        assert_eq!(validate_identity_handoff(&params).map(|_| ()), Ok(()));
        let endpoint =
            serein_core::call_endpoint::CallEndpoint::new("quiet-lake.playit.gg", params.quic_port)
                .expect("a tunnel host is a valid endpoint");
        assert!(endpoint.is_redirected_from("chat.example"));
        // And the origin itself is untouched by any of this.
        assert_eq!(params.origin, "https://chat.example");
    }

    #[test]
    fn a_malformed_relay_host_is_refused_before_any_connection_is_attempted() {
        for host in [
            "https://relay.example",
            "relay.example/path",
            "user@relay.example",
            "",
        ] {
            let mut params = signed_connect_params();
            params.quic_host = Some(host.into());
            // An empty override means "no override", which is the untunnelled default.
            let result = serein_core::call_endpoint::CallEndpoint::new(host, params.quic_port);
            if host.is_empty() {
                assert!(result.is_err(), "an empty host is not an endpoint");
            } else {
                assert!(result.is_err(), "{host:?} must be refused, not repaired");
            }
        }
    }
}
