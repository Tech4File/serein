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
    client::{QuicMoqClient, QuicMoqClientEvent},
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
const MAX_MEDIA_OBJECT_PAYLOAD_BYTES: usize = 900;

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
    Ok(serde_json::json!({
        "events": priority,
        "dropped_media_objects": dropped_media_objects,
        "media_ready": false,
        "call_connected": false,
    }))
}

fn build_media_packet(params: MediaPacketParams) -> Result<ObjectDatagram, &'static str> {
    if params.track_alias == 0
        || params.group_id > serein_core::quic::MAX_VARINT
        || params.object_id == 0
        || params.object_id > serein_core::quic::MAX_VARINT
    {
        return Err("invalid_media_packet_parameters");
    }
    let payload = decode_canonical_b64(&params.payload_b64, MAX_MEDIA_OBJECT_PAYLOAD_BYTES)
        .map_err(|_| "invalid_media_packet_parameters")?;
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
    let mut addresses = (origin_host.as_str(), params.quic_port)
        .to_socket_addrs()
        .map_err(|_| "quic_dns_resolution_failed")?;
    let remote: SocketAddr = addresses
        .find(|address| !address.ip().is_unspecified() && !address.ip().is_multicast())
        .ok_or("quic_endpoint_unavailable")?;
    let bind_address = if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_address).map_err(|_| "quic_socket_unavailable")?;
    let server_name =
        ServerName::try_from(origin_host.clone()).map_err(|_| "invalid_server_name")?;
    let mut initial_cid = vec![0u8; 18];
    let mut local_cid = vec![0u8; 18];
    OsRng.fill_bytes(&mut initial_cid);
    OsRng.fill_bytes(&mut local_cid);
    while local_cid == initial_cid {
        OsRng.fill_bytes(&mut local_cid);
    }
    let client = QuicMoqClient::connect_with_platform_tls(
        socket,
        remote,
        server_name,
        initial_cid,
        local_cid,
        &token,
        *device_id.as_bytes(),
        Duration::from_millis(params.timeout_ms),
    )
    .map_err(|_| "quic_moq_authentication_failed")?;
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
    }))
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
                        Err(_) => Err("moqt_track_request_rejected"),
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
                        if object.payload.len() > MAX_MEDIA_OBJECT_PAYLOAD_BYTES {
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

#[derive(Clone, Copy)]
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

fn validate_extension_id(browser: Browser, id: &str) -> Result<(), String> {
    let valid = match browser {
        Browser::Chrome | Browser::Chromium => {
            id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
        }
        Browser::Firefox => id == "serein-call-companion@serein.invalid",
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
        "name": "com.serein.call_companion",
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

fn install_host(browser_name: &str, extension_id: &str) -> Result<(), String> {
    let browser = Browser::parse(browser_name)?;
    validate_extension_id(browser, extension_id)?;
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
        if args.len() != 3 {
            eprintln!("usage: serein_call_companion --install-host <chrome|chromium|firefox> <extension-id>");
            std::process::exit(2);
        }
        if let Err(error) = install_host(&args[1], &args[2]) {
            eprintln!("native host install failed: {error}");
            std::process::exit(2);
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
        build_media_packet, build_track_request, encode_client_events, handle_request,
        host_manifest, read_frame, run, validate_extension_id, validate_identity_handoff,
        write_frame, Browser, ConnectParams, MediaPacketParams, MoqtRequest, ObjectDatagram,
        QuicMoqClientEvent, TrackRequestParams, MAX_CALL_CONTROL_IPC_BYTES,
        MAX_MEDIA_OBJECT_PAYLOAD_BYTES, MAX_MESSAGE_BYTES,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serein_core::server_identity::{ServerIdentityCertificate, ServerIdentityPin};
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
            device_id: "00000000-0000-4000-8000-000000000001".into(),
            session_token: URL_SAFE_NO_PAD.encode([7u8; 32]),
            identity_certificate_b64: URL_SAFE_NO_PAD.encode(certificate.encode().unwrap()),
            identity_pin_b64: URL_SAFE_NO_PAD.encode(pin.encode().unwrap()),
            identity_proof_challenge_b64: URL_SAFE_NO_PAD.encode(challenge),
            identity_proof_signature_b64: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            timeout_ms: 10_000,
        }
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
            payload: vec![0; 901],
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
        assert_eq!(packet["error"], "no_quic_moq_session");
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

    #[test]
    fn structured_media_packets_are_canonical_bounded_and_round_trip_as_moqt_objects() {
        let payload = vec![0x5a; 90];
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
            invalid(0, 0, 1, vec![1; 90]),
            Err("invalid_media_packet_parameters")
        );
        assert_eq!(
            invalid(1, serein_core::quic::MAX_VARINT + 1, 1, vec![1; 90]),
            Err("invalid_media_packet_parameters")
        );
        assert_eq!(
            invalid(1, 0, 0, vec![1; 90]),
            Err("invalid_media_packet_parameters")
        );
        assert_eq!(
            invalid(1, 0, 1, vec![1; MAX_MEDIA_OBJECT_PAYLOAD_BYTES + 1]),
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
}
