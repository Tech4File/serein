//! C ABI over the existing first-party QUIC/MOQT call client for Android/iOS.
//! The wrapper owns a bounded, volatile client session; it does not implement
//! call state, endpoint E2EE, media capture, or a fallback transport.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rustls::pki_types::ServerName;
#[cfg(target_os = "android")]
use rustls_platform_verifier as _;
use serde::Deserialize;
use serein_core::server_identity::{ServerIdentityCertificate, ServerIdentityPin};
use serein_core::{
    call_track::{CallMediaKind, CallTrack, RoomCallTrack},
    quic::{moqt, moqt_datagram::ObjectDatagram},
};
use serein_quic_transport::{
    client::{QuicMoqClient, QuicMoqClientEvent},
    quic_moq::MoqtRequest,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::{c_char, CString},
    net::{ToSocketAddrs, UdpSocket},
    ptr,
    time::Duration,
};
use zeroize::Zeroize;

const MAX_CONFIG_BYTES: usize = 12 * 1024;
const MAX_EVENT_BYTES: usize = 10 * 1024;
const MAX_TIMEOUT_MS: u64 = 500;
const MAX_TRACK_REQUESTS: usize = 32;
const MAX_NATIVE_EVENTS: usize = 64;
const MAX_NATIVE_EVENT_BATCH_BYTES: usize = 128 * 1024;
const MAX_MEDIA_OBJECT_PAYLOAD_BYTES: usize =
    serein_core::call_room_packet::ROOM_MEDIA_OBJECT_MAX_BYTES;

#[derive(Clone, Copy, Eq, PartialEq)]
struct DirectTrackBinding {
    call_id: [u8; 16],
    membership_epoch: u64,
    sender_device: [u8; 16],
    recipient_device: [u8; 16],
    media_kind: u8,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct RoomTrackBinding {
    call_id: [u8; 16],
    membership_epoch: u64,
    sender_device: [u8; 16],
    media_kind: u8,
    codec_profile: u16,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TrackBinding {
    Direct(DirectTrackBinding),
    Room(RoomTrackBinding),
}

impl TrackBinding {
    fn call_id(self) -> [u8; 16] {
        match self {
            Self::Direct(b) => b.call_id,
            Self::Room(b) => b.call_id,
        }
    }
    fn membership_epoch(self) -> u64 {
        match self {
            Self::Direct(b) => b.membership_epoch,
            Self::Room(b) => b.membership_epoch,
        }
    }
    fn media_kind(self) -> u8 {
        match self {
            Self::Direct(b) => b.media_kind,
            Self::Room(b) => b.media_kind,
        }
    }
}

fn uuid_string(bytes: [u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        use core::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[derive(Clone, Copy, Default)]
struct ObjectReplayWindow {
    highest: Option<u64>,
    seen: u128,
}

impl ObjectReplayWindow {
    fn accept(&mut self, object_id: u64) -> bool {
        let Some(highest) = self.highest else {
            self.highest = Some(object_id);
            self.seen = 1;
            return true;
        };
        if object_id > highest {
            let shift = object_id - highest;
            self.seen = if shift >= 128 {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.highest = Some(object_id);
            return true;
        }
        let distance = highest - object_id;
        if distance >= 128 {
            return false;
        }
        let bit = 1u128 << distance;
        if self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }
}

#[derive(Clone, Copy)]
struct PendingTrackRequest {
    operation: u8,
    requested_alias: u64,
    binding: TrackBinding,
}

thread_local! { static LAST_ERROR: RefCell<CString> = RefCell::new(cstring("call_client_error")); }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientConfigWire {
    version: u8,
    origin: String,
    quic_port: u16,
    #[serde(default)]
    quic_host: Option<String>,
    device_id: String,
    session_token: String,
    identity_certificate_b64: String,
    identity_pin_b64: String,
    identity_proof_challenge_b64: String,
    identity_proof_signature_b64: String,
    initial_destination_cid_b64: String,
    local_cid_b64: String,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}
fn default_timeout() -> u64 {
    10_000
}

pub struct SereinCallClientHandle {
    client: QuicMoqClient,
    local_device_id: [u8; 16],
    next_track_request_id: u64,
    pending_track_requests: HashMap<u64, PendingTrackRequest>,
    published_aliases: HashMap<u64, TrackBinding>,
    published_last_object_ids: HashMap<u64, u64>,
    subscribed_aliases: HashMap<u64, TrackBinding>,
    received_object_replay: HashMap<u64, ObjectReplayWindow>,
    /// Objects this session really published and really received. These are facts
    /// the transport knows, unlike a readiness verdict it cannot make: the media
    /// plane on the client decides mutual readiness, not the QUIC companion.
    published_objects: u64,
    received_objects: u64,
}

fn cstring(value: &str) -> CString {
    CString::new(value.chars().filter(|ch| *ch != '\0').collect::<String>()).unwrap_or_default()
}
fn set_error(value: &str) {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = cstring(value));
}
fn decode_b64(value: &str, min: usize, max: usize) -> Result<Vec<u8>, &'static str> {
    if value.is_empty() || value.len() > max.saturating_mul(4).div_ceil(3) || !value.is_ascii() {
        return Err("invalid_base64url_field");
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| "invalid_base64url_field")?;
    if decoded.len() < min || decoded.len() > max || URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err("invalid_base64url_field");
    }
    Ok(decoded)
}
fn parse_uuid(value: &str) -> Result<[u8; 16], &'static str> {
    if value.len() != 36 {
        return Err("invalid_device_id");
    }
    let mut out = [0; 16];
    let mut n = 0;
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < 36 {
        if matches!(i, 8 | 13 | 18 | 23) {
            if bytes[i] != b'-' {
                return Err("invalid_device_id");
            }
            i += 1;
            continue;
        }
        let hi = hex(bytes[i]).ok_or("invalid_device_id")?;
        let lo = hex(bytes[i + 1]).ok_or("invalid_device_id")?;
        out[n] = (hi << 4) | lo;
        n += 1;
        i += 2;
    }
    if n != 16 || out == [0; 16] {
        return Err("invalid_device_id");
    }
    Ok(out)
}
fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}
fn origin_host(origin: &str) -> Result<String, &'static str> {
    let authority = origin
        .strip_prefix("https://")
        .ok_or("https_origin_required")?;
    if authority.is_empty()
        || authority.contains(['@', '/', '?', '#', '\\'])
        || !authority.is_ascii()
    {
        return Err("invalid_https_origin");
    }

    // `origin` is the configured HTTPS identity origin (not the QUIC UDP
    // endpoint). Accept a canonical optional HTTPS port: Android's established
    // API-origin helper serializes the default port explicitly, while browsers
    // omit it. The independently supplied `quic_port` chooses the UDP socket.
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']').ok_or("invalid_https_origin")?;
        let host = &authority[1..close];
        let suffix = &authority[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or("invalid_https_origin")?)
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err("invalid_https_origin");
        }
        (host, Some(port))
    } else {
        (authority, None)
    };
    if let Some(port) = port {
        let parsed = port.parse::<u16>().ok().filter(|value| *value != 0);
        if port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || parsed.is_none()
            || parsed.is_some_and(|value| value.to_string() != port)
        {
            return Err("invalid_https_origin");
        }
    }
    if host.is_empty() || host.len() > 253 {
        return Err("invalid_https_origin");
    }
    Ok(host.to_owned())
}

fn verify_identity(config: &ClientConfigWire, token: &str) -> Result<String, &'static str> {
    let host = origin_host(&config.origin)?;
    let certificate_wire = decode_b64(&config.identity_certificate_b64, 160, 232)?;
    let pin_wire = decode_b64(&config.identity_pin_b64, 94, 94)?;
    let challenge = decode_b64(&config.identity_proof_challenge_b64, 32, 32)?;
    let signature = decode_b64(&config.identity_proof_signature_b64, 8, 72)?;
    let cert = ServerIdentityCertificate::decode(&certificate_wire)
        .map_err(|_| "invalid_server_identity_certificate")?;
    let mut pin =
        ServerIdentityPin::decode(&pin_wire).map_err(|_| "invalid_server_identity_pin")?;
    cert.verify_update(&mut pin)
        .map_err(|_| "server_identity_pin_mismatch_or_rollback")?;
    cert.verify_server_proof(&challenge, &signature)
        .map_err(|_| "invalid_server_identity_proof")?;
    if token.len() != 43
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("invalid_session_ticket");
    }
    if config.version != 1
        || config.quic_port == 0
        || config.timeout_ms == 0
        || config.timeout_ms > 60_000
    {
        return Err("invalid_connect_configuration");
    }
    Ok(host)
}

/// Config JSON uses the same origin-bound identity proof and short-lived ticket
/// handoff as the Web companion. Caller generates CIDs with the OS CSPRNG.
///
/// # Safety
/// A non-null `config_ptr` must point to `config_len` initialized bytes in a
/// single allocation that remain readable and unchanged for this call.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_connect(
    config_ptr: *const u8,
    config_len: usize,
) -> *mut SereinCallClientHandle {
    let result = std::panic::catch_unwind(|| {
        if config_ptr.is_null() || config_len == 0 || config_len > MAX_CONFIG_BYTES {
            return Err("invalid_connect_configuration");
        }
        let bytes = unsafe { std::slice::from_raw_parts(config_ptr, config_len) };
        let mut config: ClientConfigWire =
            serde_json::from_slice(bytes).map_err(|_| "invalid_connect_configuration")?;
        let token = zeroize::Zeroizing::new(std::mem::take(&mut config.session_token));
        let host = verify_identity(&config, &token)?;
        let endpoint = serein_core::call_endpoint::CallEndpoint::new(
            config.quic_host.as_deref().unwrap_or(&host),
            config.quic_port,
        )
        .map_err(|_| "invalid_quic_relay_endpoint")?;
        let device_id = parse_uuid(&config.device_id)?;
        let mut dcid = decode_b64(&config.initial_destination_cid_b64, 8, 20)?;
        let mut scid = decode_b64(&config.local_cid_b64, 8, 20)?;
        let remote = (endpoint.host(), endpoint.port())
            .to_socket_addrs()
            .map_err(|_| "quic_dns_failed")?
            .next()
            .ok_or("quic_dns_failed")?;
        let socket = UdpSocket::bind(if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .map_err(|_| "quic_socket_bind_failed")?;
        let server_name = ServerName::try_from(host.clone()).map_err(|_| "invalid_server_name")?;
        let client = QuicMoqClient::connect_with_platform_tls(
            socket,
            remote,
            server_name,
            dcid.clone(),
            scid.clone(),
            &token,
            device_id,
            Duration::from_millis(config.timeout_ms),
        )
        .map_err(|_| "quic_moq_authentication_failed");
        dcid.zeroize();
        scid.zeroize();
        client.map(|client| {
            Box::into_raw(Box::new(SereinCallClientHandle {
                client,
                local_device_id: device_id,
                next_track_request_id: 1,
                pending_track_requests: HashMap::new(),
                published_aliases: HashMap::new(),
                published_last_object_ids: HashMap::new(),
                subscribed_aliases: HashMap::new(),
                received_object_replay: HashMap::new(),
                published_objects: 0,
                received_objects: 0,
            }))
        })
    });
    match result {
        Ok(Ok(handle)) => {
            set_error("");
            handle
        }
        Ok(Err(error)) => {
            set_error(error);
            ptr::null_mut()
        }
        Err(_) => {
            set_error("call_client_internal_error");
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn serein_call_client_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// # Safety
/// A non-null `handle` must be a live handle returned by `serein_call_client_connect`
/// and exclusively accessible for this call. A non-null `wire_ptr` must point to
/// `wire_len` initialized bytes in one allocation, remain readable and unchanged
/// for this call, and not alias storage accessed through the handle.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_send_control(
    handle: *mut SereinCallClientHandle,
    wire_ptr: *const u8,
    wire_len: usize,
) -> i32 {
    if handle.is_null() || wire_ptr.is_null() || wire_len == 0 || wire_len > 45 * 1024 {
        return -1;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let wire = unsafe { std::slice::from_raw_parts(wire_ptr, wire_len) };
        unsafe { &mut *handle }.client.send_call_control(wire)
    }));
    match result {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}
fn fragment_matches_binding(
    payload: &[u8],
    object_id: u64,
    group_id: u64,
    binding: TrackBinding,
) -> bool {
    match binding {
        TrackBinding::Direct(binding) => {
            let Ok((track, packet)) = serein_core::call_packet::decode_media_object(payload) else {
                return false;
            };
            if track.call_id != binding.call_id
                || track.sender_device_id != binding.sender_device
                || track.membership_epoch != binding.membership_epoch
                || track.media_kind != binding.media_kind
            {
                return false;
            }
            let Ok(fragment) = serein_core::call_packet::parse_fragment(packet) else {
                return false;
            };
            let header = fragment.frame_header;
            fragment.object_id() == Some(object_id)
                && group_id == binding.membership_epoch
                && header.get(..4) == Some(b"SCMF")
                && header.get(5) == Some(&binding.media_kind)
                && header.get(9..25) == Some(binding.call_id.as_slice())
                && header.get(25..41) == Some(binding.sender_device.as_slice())
                && header.get(41..57) == Some(binding.recipient_device.as_slice())
        }
        TrackBinding::Room(binding) => {
            let Ok((track, packet)) =
                serein_core::call_room_packet::decode_room_media_object(payload)
            else {
                return false;
            };
            if track.call_id != binding.call_id
                || track.sender_device_id != binding.sender_device
                || track.membership_epoch != binding.membership_epoch
                || track.media_kind != binding.media_kind
                || track.codec_profile != binding.codec_profile
            {
                return false;
            }
            let Ok(fragment) = serein_core::call_room_packet::parse_room_fragment(packet) else {
                return false;
            };
            fragment.object_id() == Some(object_id) && group_id == binding.membership_epoch
        }
    }
}

/// # Safety
/// A non-null `handle` must be a live handle returned by `serein_call_client_connect`
/// and exclusively accessible for this call. The ID pointers, when non-null with
/// length 16, must each point to 16 initialized bytes that remain readable and
/// unchanged for this call and do not alias storage accessed through the handle.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_send_track_request(
    handle: *mut SereinCallClientHandle,
    operation: u8,
    call_id_ptr: *const u8,
    call_id_len: usize,
    membership_epoch: u64,
    track_device_ptr: *const u8,
    track_device_len: usize,
    peer_device_ptr: *const u8,
    peer_device_len: usize,
    media_kind: u8,
    track_alias: u64,
) -> i32 {
    if handle.is_null()
        || call_id_ptr.is_null()
        || call_id_len != 16
        || track_device_ptr.is_null()
        || track_device_len != 16
        || peer_device_ptr.is_null()
        || peer_device_len != 16
    {
        return -1;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let call_id: [u8; 16] = unsafe { std::slice::from_raw_parts(call_id_ptr, 16) }
            .try_into()
            .map_err(|_| "invalid_call_track")?;
        let track_device: [u8; 16] = unsafe { std::slice::from_raw_parts(track_device_ptr, 16) }
            .try_into()
            .map_err(|_| "invalid_call_track")?;
        let peer_device: [u8; 16] = unsafe { std::slice::from_raw_parts(peer_device_ptr, 16) }
            .try_into()
            .map_err(|_| "invalid_call_track")?;
        let handle = unsafe { &mut *handle };
        if membership_epoch == 0
            || membership_epoch > serein_core::quic::MAX_VARINT
            || handle.pending_track_requests.len() >= MAX_TRACK_REQUESTS
            || peer_device == handle.local_device_id
            || peer_device.iter().all(|byte| *byte == 0)
        {
            return Err("call_track_request_capacity_or_route_invalid");
        }
        let kind = match media_kind {
            1 => CallMediaKind::Audio,
            2 => CallMediaKind::Video,
            _ => return Err("invalid_call_media_kind"),
        };
        let track = CallTrack::new(call_id, membership_epoch, track_device, kind)
            .and_then(CallTrack::to_full_track_name)
            .map_err(|_| "invalid_call_track")?;
        let binding = match operation {
            1 if track_device == handle.local_device_id
                && track_alias > 0
                && track_alias <= serein_core::quic::MAX_VARINT
                && handle.published_aliases.len() < MAX_TRACK_REQUESTS
                && !handle.published_aliases.contains_key(&track_alias)
                && !handle
                    .pending_track_requests
                    .values()
                    .any(|p| p.operation == 1 && p.requested_alias == track_alias) =>
            {
                TrackBinding::Direct(DirectTrackBinding {
                    call_id,
                    membership_epoch,
                    sender_device: handle.local_device_id,
                    recipient_device: peer_device,
                    media_kind,
                })
            }
            2 if track_device == peer_device
                && track_alias == 0
                && handle.subscribed_aliases.len() < MAX_TRACK_REQUESTS
                && !handle.subscribed_aliases.values().any(|b| {
                    *b == TrackBinding::Direct(DirectTrackBinding {
                        call_id,
                        membership_epoch,
                        sender_device: peer_device,
                        recipient_device: handle.local_device_id,
                        media_kind,
                    })
                })
                && !handle.pending_track_requests.values().any(|p| {
                    p.operation == 2
                        && p.binding
                            == TrackBinding::Direct(DirectTrackBinding {
                                call_id,
                                membership_epoch,
                                sender_device: peer_device,
                                recipient_device: handle.local_device_id,
                                media_kind,
                            })
                }) =>
            {
                TrackBinding::Direct(DirectTrackBinding {
                    call_id,
                    membership_epoch,
                    sender_device: peer_device,
                    recipient_device: handle.local_device_id,
                    media_kind,
                })
            }
            _ => return Err("call_track_direction_or_alias_invalid"),
        };
        let request_id = handle.next_track_request_id;
        let next_request_id = request_id
            .checked_add(1)
            .filter(|id| *id <= serein_core::quic::MAX_VARINT)
            .ok_or("call_track_request_id_exhausted")?;
        let request = match operation {
            1 => MoqtRequest::Publish(moqt::PublishMessage {
                request_id,
                track,
                track_alias,
                parameters: vec![],
                properties: vec![],
            }),
            2 => MoqtRequest::Subscribe(moqt::SubscribeMessage {
                request_id,
                track,
                parameters: vec![],
            }),
            _ => return Err("invalid_call_track_operation"),
        };
        let stream_id = handle
            .client
            .send_request(request, true)
            .map_err(|_| "call_track_request_rejected")?;
        if handle
            .pending_track_requests
            .insert(
                stream_id,
                PendingTrackRequest {
                    operation,
                    requested_alias: track_alias,
                    binding,
                },
            )
            .is_some()
        {
            return Err("duplicate_call_track_stream");
        }
        handle.next_track_request_id = next_request_id;
        Ok(())
    }));
    match result {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

fn clear_published_tracks(
    bindings: &mut HashMap<u64, TrackBinding>,
    object_ids: &mut HashMap<u64, u64>,
    call_id: [u8; 16],
) {
    bindings.retain(|alias, binding| {
        if binding.call_id() == call_id {
            object_ids.remove(alias);
            false
        } else {
            true
        }
    });
}

/// Publish (1) or subscribe (2) to a sender-scoped `serein/rooms/...` track for
/// staged sender-key group calls.
///
/// # Safety
/// A non-null `handle` must be a live handle returned by `serein_call_client_connect`
/// and exclusively accessible for this call. Non-null ID pointers must reference
/// 16 initialized readable bytes for this call.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_send_room_track_request(
    handle: *mut SereinCallClientHandle,
    operation: u8,
    call_id_ptr: *const u8,
    call_id_len: usize,
    membership_epoch: u64,
    track_device_ptr: *const u8,
    track_device_len: usize,
    media_kind: u8,
    codec_profile: u16,
    track_alias: u64,
) -> i32 {
    if handle.is_null()
        || call_id_ptr.is_null()
        || call_id_len != 16
        || track_device_ptr.is_null()
        || track_device_len != 16
    {
        return -1;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let call_id: [u8; 16] = unsafe { std::slice::from_raw_parts(call_id_ptr, 16) }
            .try_into()
            .map_err(|_| "invalid_room_track")?;
        let track_device: [u8; 16] = unsafe { std::slice::from_raw_parts(track_device_ptr, 16) }
            .try_into()
            .map_err(|_| "invalid_room_track")?;
        let handle = unsafe { &mut *handle };
        if membership_epoch == 0
            || membership_epoch > serein_core::quic::MAX_VARINT
            || handle.pending_track_requests.len() >= MAX_TRACK_REQUESTS
            || !matches!(codec_profile, 1 | 2)
        {
            return Err("room_track_request_capacity_or_profile_invalid");
        }
        let kind = match media_kind {
            1 => CallMediaKind::Audio,
            2 => CallMediaKind::Video,
            _ => return Err("invalid_room_media_kind"),
        };
        let track =
            RoomCallTrack::new(call_id, membership_epoch, track_device, kind, codec_profile)
                .and_then(RoomCallTrack::to_full_track_name)
                .map_err(|_| "invalid_room_track")?;
        let target_binding = TrackBinding::Room(RoomTrackBinding {
            call_id,
            membership_epoch,
            sender_device: track_device,
            media_kind,
            codec_profile,
        });
        let binding = match operation {
            1 if track_device == handle.local_device_id
                && track_alias > 0
                && track_alias <= serein_core::quic::MAX_VARINT
                && handle.published_aliases.len() < MAX_TRACK_REQUESTS
                && !handle.published_aliases.contains_key(&track_alias)
                && !handle
                    .pending_track_requests
                    .values()
                    .any(|p| p.operation == 1 && p.requested_alias == track_alias) =>
            {
                target_binding
            }
            2 if track_device != handle.local_device_id
                && track_alias == 0
                && handle.subscribed_aliases.len() < MAX_TRACK_REQUESTS
                && !handle
                    .subscribed_aliases
                    .values()
                    .any(|b| *b == target_binding)
                && !handle
                    .pending_track_requests
                    .values()
                    .any(|p| p.operation == 2 && p.binding == target_binding) =>
            {
                target_binding
            }
            _ => return Err("room_track_direction_or_alias_invalid"),
        };
        let request_id = handle.next_track_request_id;
        let next_request_id = request_id
            .checked_add(1)
            .filter(|id| *id <= serein_core::quic::MAX_VARINT)
            .ok_or("call_track_request_id_exhausted")?;
        let request = match operation {
            1 => MoqtRequest::Publish(moqt::PublishMessage {
                request_id,
                track,
                track_alias,
                parameters: vec![],
                properties: vec![],
            }),
            2 => MoqtRequest::Subscribe(moqt::SubscribeMessage {
                request_id,
                track,
                parameters: vec![],
            }),
            _ => return Err("invalid_room_track_operation"),
        };
        let stream_id = handle
            .client
            .send_request(request, true)
            .map_err(|_| "room_track_request_rejected")?;
        if handle
            .pending_track_requests
            .insert(
                stream_id,
                PendingTrackRequest {
                    operation,
                    requested_alias: track_alias,
                    binding,
                },
            )
            .is_some()
        {
            return Err("duplicate_room_track_stream");
        }
        handle.next_track_request_id = next_request_id;
        Ok(())
    }));
    match result {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

/// # Safety
/// A non-null `handle` must be a live handle returned by `serein_call_client_connect`
/// and exclusively accessible for this call. If `call_id_ptr` is non-null and
/// `call_id_len` is 16, the pointer must reference 16 initialized bytes that remain
/// readable and unchanged for this call and do not alias storage accessed through the handle.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_clear_call_tracks(
    handle: *mut SereinCallClientHandle,
    call_id_ptr: *const u8,
    call_id_len: usize,
) -> i32 {
    if handle.is_null() || call_id_ptr.is_null() || call_id_len != 16 {
        return -1;
    }
    let call_id: [u8; 16] = match unsafe { std::slice::from_raw_parts(call_id_ptr, 16) }.try_into()
    {
        Ok(value) => value,
        Err(_) => return -1,
    };
    let handle = unsafe { &mut *handle };
    // Capture aliases before removal: their object-id state must be cleared too,
    // otherwise the next call's alias 1 starts at object 1 and is rejected.
    clear_published_tracks(
        &mut handle.published_aliases,
        &mut handle.published_last_object_ids,
        call_id,
    );
    let subscribed_aliases: Vec<u64> = handle
        .subscribed_aliases
        .iter()
        .filter_map(|(alias, binding)| (binding.call_id() == call_id).then_some(*alias))
        .collect();
    handle
        .subscribed_aliases
        .retain(|_, binding| binding.call_id() != call_id);
    handle
        .pending_track_requests
        .retain(|_, pending| pending.binding.call_id() != call_id);
    for alias in subscribed_aliases {
        handle.received_object_replay.remove(&alias);
    }
    0
}

/// # Safety
/// A non-null `handle` must be a live handle returned by `serein_call_client_connect`
/// and exclusively accessible for this call. A non-null `payload_ptr` must point
/// to `payload_len` initialized bytes in one allocation, remain readable and
/// unchanged for this call, and not alias storage accessed through the handle.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_send_media_object(
    handle: *mut SereinCallClientHandle,
    track_alias: u64,
    group_id: u64,
    object_id: u64,
    payload_ptr: *const u8,
    payload_len: usize,
) -> i32 {
    if handle.is_null()
        || payload_ptr.is_null()
        || payload_len == 0
        || payload_len > MAX_MEDIA_OBJECT_PAYLOAD_BYTES
        || track_alias == 0
        || track_alias > serein_core::quic::MAX_VARINT
        || group_id == 0
        || group_id > serein_core::quic::MAX_VARINT
        || object_id > serein_core::quic::MAX_VARINT
    {
        return -1;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let handle = unsafe { &mut *handle };
        let binding = *handle
            .published_aliases
            .get(&track_alias)
            .ok_or("unpublished_media_track_alias")?;
        if handle
            .published_last_object_ids
            .get(&track_alias)
            .is_some_and(|previous| object_id <= *previous)
        {
            return Err("outgoing_media_object_id_not_increasing");
        }
        let payload = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) };
        if !fragment_matches_binding(payload, object_id, group_id, binding) {
            return Err("encrypted_media_route_or_fragment_mismatch");
        }
        let object = ObjectDatagram {
            track_alias,
            group_id,
            object_id: Some(object_id),
            priority: None,
            properties: None,
            end_of_group: false,
            status: None,
            payload: payload.to_vec(),
        };
        handle
            .client
            .send_object(&object)
            .map_err(|_| "media_object_send_failed")?;
        handle
            .published_last_object_ids
            .insert(track_alias, object_id);
        handle.published_objects = handle.published_objects.saturating_add(1);
        Ok(())
    }));
    match result {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

/// Poll for events and return an owned JSON string, or null on failure.
/// Release a returned string with `serein_call_client_string_free`.
///
/// # Safety
/// A non-null `handle` must be a live handle returned by `serein_call_client_connect`
/// and exclusively accessible for this call.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_poll_json(
    handle: *mut SereinCallClientHandle,
    timeout_ms: u64,
) -> *mut c_char {
    if handle.is_null() || timeout_ms > MAX_TIMEOUT_MS {
        return ptr::null_mut();
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        unsafe { &mut *handle }
            .client
            .poll(Duration::from_millis(timeout_ms))
    }));
    let events = match result {
        Ok(Ok(events)) if events.len() <= MAX_NATIVE_EVENTS => events,
        Ok(Ok(_)) => {
            set_error("call_event_batch_exceeds_limit");
            return ptr::null_mut();
        }
        _ => {
            set_error("quic_moq_poll_failed");
            return ptr::null_mut();
        }
    };
    let client_handle = unsafe { &mut *handle };
    let mut encoded = Vec::new();
    let mut batch_bytes = 0usize;
    for event in events {
        let item = match event {
            QuicMoqClientEvent::Control { message_type, body } => {
                serde_json::json!({"kind":"control","message_type":message_type,"body_b64":URL_SAFE_NO_PAD.encode(body)})
            }
            QuicMoqClientEvent::Object(object) => {
                // Aliases are local to the subscriber/relay. Attribute by the
                // core-validated public track, not by the publisher's alias.
                let subscription_alias = object.track_alias;
                let Some(&binding) = client_handle.subscribed_aliases.get(&subscription_alias)
                else {
                    continue;
                };
                let (media_kind, namespace, sender_device_id, codec_profile) = match binding {
                    TrackBinding::Direct(expected) => {
                        let Ok((track, _)) =
                            serein_core::call_packet::decode_media_object(&object.payload)
                        else {
                            continue;
                        };
                        if expected.call_id != track.call_id
                            || expected.membership_epoch != track.membership_epoch
                            || expected.sender_device != track.sender_device_id
                            || expected.media_kind != track.media_kind
                        {
                            continue;
                        }
                        (track.media_kind, "calls", None, None)
                    }
                    TrackBinding::Room(expected) => {
                        let Ok((track, _)) =
                            serein_core::call_room_packet::decode_room_media_object(
                                &object.payload,
                            )
                        else {
                            continue;
                        };
                        if expected.call_id != track.call_id
                            || expected.membership_epoch != track.membership_epoch
                            || expected.sender_device != track.sender_device_id
                            || expected.media_kind != track.media_kind
                            || expected.codec_profile != track.codec_profile
                        {
                            continue;
                        }
                        (
                            track.media_kind,
                            "rooms",
                            Some(uuid_string(track.sender_device_id)),
                            Some(track.codec_profile),
                        )
                    }
                };
                let Some(object_id) = object.object_id else {
                    set_error("call_media_object_id_missing");
                    return ptr::null_mut();
                };
                if object.properties.is_some()
                    || object.status.is_some()
                    || object.end_of_group
                    || !fragment_matches_binding(
                        &object.payload,
                        object_id,
                        object.group_id,
                        binding,
                    )
                {
                    set_error("call_media_object_route_invalid");
                    return ptr::null_mut();
                }
                let Some(replay_window) = client_handle
                    .received_object_replay
                    .get_mut(&subscription_alias)
                else {
                    set_error("call_media_replay_state_missing");
                    return ptr::null_mut();
                };
                if !replay_window.accept(object_id) {
                    continue;
                }
                client_handle.received_objects = client_handle.received_objects.saturating_add(1);
                let wire = match object.encode() {
                    Ok(value) => value,
                    Err(_) => {
                        set_error("call_media_object_invalid");
                        return ptr::null_mut();
                    }
                };
                let mut item = serde_json::json!({
                    "kind":"object",
                    "namespace": namespace,
                    "media_kind": media_kind,
                    "track_alias": object.track_alias,
                    "group_id": object.group_id,
                    "object_id": object_id,
                    "payload_b64": URL_SAFE_NO_PAD.encode(&object.payload),
                    "wire_b64": URL_SAFE_NO_PAD.encode(wire),
                });
                if let (Some(sender), Some(profile)) = (sender_device_id, codec_profile) {
                    item["sender_device_id"] = serde_json::json!(sender);
                    item["codec_profile"] = serde_json::json!(profile);
                }
                item
            }
            QuicMoqClientEvent::Request { .. } => {
                set_error("unexpected_server_track_request");
                return ptr::null_mut();
            }
            QuicMoqClientEvent::RequestResponse {
                stream_id,
                response,
            } => {
                if let Some(pending) = client_handle.pending_track_requests.remove(&stream_id) {
                    let (namespace, sender_device_id, codec_profile) = match pending.binding {
                        TrackBinding::Direct(_) => ("calls", None, None),
                        TrackBinding::Room(room) => (
                            "rooms",
                            Some(uuid_string(room.sender_device)),
                            Some(room.codec_profile),
                        ),
                    };
                    match response {
                        moqt::RequestResponse::Error(error) => {
                            let mut item = serde_json::json!({"kind":"request_error","namespace":namespace,"stream_id":stream_id,"operation":pending.operation,"membership_epoch":pending.binding.membership_epoch(),"media_kind":pending.binding.media_kind(),"error_code":error.error_code,"retry_interval":error.retry_interval,"reason":error.reason});
                            if let (Some(sender), Some(profile)) = (sender_device_id, codec_profile)
                            {
                                item["sender_device_id"] = serde_json::json!(sender);
                                item["codec_profile"] = serde_json::json!(profile);
                            }
                            item
                        }
                        moqt::RequestResponse::PublishOk(_) if pending.operation == 1 => {
                            if client_handle
                                .published_aliases
                                .insert(pending.requested_alias, pending.binding)
                                .is_some()
                            {
                                set_error("duplicate_published_track_alias");
                                return ptr::null_mut();
                            }
                            let mut item = serde_json::json!({"kind":"publish_ok","namespace":namespace,"stream_id":stream_id,"track_alias":pending.requested_alias,"membership_epoch":pending.binding.membership_epoch(),"media_kind":pending.binding.media_kind()});
                            if let (Some(sender), Some(profile)) = (sender_device_id, codec_profile)
                            {
                                item["sender_device_id"] = serde_json::json!(sender);
                                item["codec_profile"] = serde_json::json!(profile);
                            }
                            item
                        }
                        moqt::RequestResponse::SubscribeOk(ok) if pending.operation == 2 => {
                            if ok.track_alias == 0
                                || ok.track_alias > serein_core::quic::MAX_VARINT
                                || client_handle
                                    .subscribed_aliases
                                    .contains_key(&ok.track_alias)
                            {
                                set_error("duplicate_or_invalid_subscription_alias");
                                return ptr::null_mut();
                            }
                            client_handle
                                .subscribed_aliases
                                .insert(ok.track_alias, pending.binding);
                            client_handle
                                .received_object_replay
                                .insert(ok.track_alias, ObjectReplayWindow::default());
                            let mut item = serde_json::json!({"kind":"subscribe_ok","namespace":namespace,"stream_id":stream_id,"track_alias":ok.track_alias,"membership_epoch":pending.binding.membership_epoch(),"media_kind":pending.binding.media_kind()});
                            if let (Some(sender), Some(profile)) = (sender_device_id, codec_profile)
                            {
                                item["sender_device_id"] = serde_json::json!(sender);
                                item["codec_profile"] = serde_json::json!(profile);
                            }
                            item
                        }
                        _ => {
                            set_error("call_track_response_kind_mismatch");
                            return ptr::null_mut();
                        }
                    }
                } else {
                    serde_json::json!({"kind":"request_response","stream_id":stream_id})
                }
            }
        };
        let item_bytes = match serde_json::to_vec(&item) {
            Ok(bytes) if bytes.len() <= MAX_EVENT_BYTES => bytes.len(),
            _ => {
                set_error("call_event_exceeds_limit");
                return ptr::null_mut();
            }
        };
        batch_bytes = batch_bytes.saturating_add(item_bytes + 1);
        if batch_bytes > MAX_NATIVE_EVENT_BATCH_BYTES {
            set_error("call_event_batch_exceeds_limit");
            return ptr::null_mut();
        }
        encoded.push(item);
    }
    set_error("");
    CString::new(
        serde_json::json!({
            "events": encoded,
            "quic_moq_session_ready": true,
            // The companion carries media but never decides readiness: it cannot prove
            // the peer decoded a frame. It reports what it observed instead, and the
            // client's shared-core readiness state machine plus the lifecycle decide.
            "call_connected": false,
            "media_ready": false,
            "media_readiness_authority": "client_shared_core",
            "published_objects": client_handle.published_objects,
            "received_objects": client_handle.received_objects,
        })
        .to_string(),
    )
    .map(CString::into_raw)
    .unwrap_or(ptr::null_mut())
}

/// # Safety
/// A non-null `value` must be a live pointer returned by `serein_call_client_poll_json`.
/// Its NUL terminator must remain at the original position. The string must not
/// be in use or used after this call.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_string_free(value: *mut c_char) {
    if !value.is_null() {
        unsafe {
            drop(CString::from_raw(value));
        }
    }
}

/// # Safety
/// A non-null `handle` must be a live pointer returned by `serein_call_client_connect`.
/// It must not be in use or used after this call.
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_close(handle: *mut SereinCallClientHandle) {
    if !handle.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            drop(Box::from_raw(handle));
        }));
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn serein_call_client_android_init(
    env: *mut core::ffi::c_void,
    context: *mut core::ffi::c_void,
) -> i32 {
    use jni::{errors::Error, objects::JObject, EnvUnowned, Outcome};
    if env.is_null() || context.is_null() {
        return -1;
    }
    // jni 0.22: `EnvUnowned::from_raw` is infallible (it asserts non-null, checked
    // above) and the environment is only usable inside `with_env`, which attaches the
    // thread and contains any panic at the FFI boundary.
    let mut unowned = unsafe { EnvUnowned::from_raw(env.cast()) };
    let outcome = unowned.with_env(|env| -> Result<i32, Error> {
        let context = unsafe { JObject::from_raw(env, context.cast()) };
        Ok(
            match rustls_platform_verifier::android::init_with_env(env, context) {
                Ok(()) => 0,
                Err(_) => -1,
            },
        )
    });
    match outcome.into_outcome() {
        Outcome::Ok(value) => value,
        // A JNI error or a panic inside the platform verifier must fail closed.
        Outcome::Err(_) | Outcome::Panic(_) => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clearing_published_call_removes_only_its_alias_and_object_counter() {
        let binding = |call_id| {
            TrackBinding::Direct(DirectTrackBinding {
                call_id,
                membership_epoch: 1,
                sender_device: [3; 16],
                recipient_device: [4; 16],
                media_kind: 1,
            })
        };
        let mut bindings = HashMap::from([(1, binding([1; 16])), (2, binding([2; 16]))]);
        let mut ids = HashMap::from([(1, 88), (2, 99)]);
        clear_published_tracks(&mut bindings, &mut ids, [1; 16]);
        assert!(!bindings.contains_key(&1));
        assert!(!ids.contains_key(&1));
        assert!(bindings.contains_key(&2));
        assert_eq!(ids.get(&2), Some(&99));
    }

    #[test]
    fn origin_parser_accepts_https_authority_ports_and_rejects_paths() {
        assert_eq!(origin_host("https://example.test").unwrap(), "example.test");
        assert_eq!(
            origin_host("https://example.test:443").unwrap(),
            "example.test"
        );
        assert_eq!(
            origin_host("https://example.test:8443").unwrap(),
            "example.test"
        );
        assert_eq!(
            origin_host("https://[2001:db8::1]:443").unwrap(),
            "2001:db8::1"
        );
        for value in [
            "http://example.test",
            "https://example.test:0",
            "https://example.test:65536",
            "https://example.test:abc",
            "https://example.test:0443",
            "https://example.test/path",
            "https://user@example.test",
            "https://2001:db8::1",
        ] {
            assert!(origin_host(value).is_err(), "{value}");
        }
    }
    #[test]
    fn config_deserialization_is_closed_and_bounded() {
        assert!(
            serde_json::from_slice::<ClientConfigWire>(br#"{"version":1,"unknown":true}"#).is_err()
        );
    }
    #[test]
    fn session_ticket_device_and_cid_shapes_are_strict() {
        assert!(parse_uuid("00000000-0000-0000-0000-000000000000").is_err());
        assert!(parse_uuid("123e4567-e89b-42d3-a456-426614174000").is_ok());
        assert!(decode_b64("AQ", 1, 1).is_ok());
        assert!(decode_b64("AR", 1, 1).is_err());
    }

    #[test]
    fn object_replay_window_accepts_reordering_once_and_expires_old_ids() {
        let mut window = ObjectReplayWindow::default();
        assert!(window.accept(100));
        assert!(window.accept(98));
        assert!(!window.accept(98));
        assert!(window.accept(101));
        assert!(!window.accept(100));
        assert!(window.accept(229));
        assert!(!window.accept(101));

        let mut bounded = ObjectReplayWindow::default();
        assert!(bounded.accept(128));
        assert!(bounded.accept(1));
        assert!(!bounded.accept(1));
        assert!(bounded.accept(256));
        assert!(!bounded.accept(128));
    }

    #[test]
    fn native_media_object_route_requires_matching_encrypted_fragment_and_alias_context() {
        let call_id = [3; 16];
        let sender = [4; 16];
        let recipient = [5; 16];
        let context = serein_core::call_media::CallMediaContext {
            call_id,
            sender_device_id: sender,
            recipient_device_id: recipient,
            direction: 0,
            media_kind: serein_core::call_media::MediaKind::Audio,
            codec_profile: 1,
        };
        let mut media =
            serein_core::call_media::CallMediaSession::new(&[1; 32], &[2; 32], context).unwrap();
        let frame = media.encrypt(&vec![0x55; 1600]).unwrap();
        let objects = serein_core::call_packet::packetize_encrypted_frame(&frame, 77).unwrap();
        let binding = TrackBinding::Direct(DirectTrackBinding {
            call_id,
            membership_epoch: 9,
            sender_device: sender,
            recipient_device: recipient,
            media_kind: 1,
        });
        for (index, packet) in objects.iter().enumerate() {
            let fragment = serein_core::call_packet::parse_fragment(packet).unwrap();
            let object_id = fragment.object_id().unwrap();
            assert_eq!(object_id, 77 + index as u64);
            let track = serein_core::call_packet::MediaObjectTrack {
                media_kind: 1,
                call_id,
                membership_epoch: 9,
                sender_device_id: sender,
            };
            let wire = serein_core::call_packet::encode_media_object(&track, packet).unwrap();
            assert!(!fragment_matches_binding(packet, object_id, 9, binding));
            assert!(fragment_matches_binding(&wire, object_id, 9, binding));
            assert!(!fragment_matches_binding(&wire, object_id, 8, binding));
            assert!(!fragment_matches_binding(
                &wire,
                object_id,
                9,
                TrackBinding::Direct(DirectTrackBinding {
                    recipient_device: [6; 16],
                    ..match binding {
                        TrackBinding::Direct(inner) => inner,
                        _ => unreachable!(),
                    }
                })
            ));
            assert!(!fragment_matches_binding(&wire, object_id + 1, 9, binding));
        }
        assert!(!fragment_matches_binding(
            b"not-a-call-packet",
            77,
            9,
            binding
        ));
    }

    #[test]
    fn room_media_object_binding_accepts_srgm_and_rejects_wrong_profile_epoch_or_sender() {
        let call_id = [0x11u8; 16];
        let sender = [0x22u8; 16];
        let mut frame = vec![serein_core::call_room_keys::ROOM_FRAME_VERSION, 8];
        frame.extend_from_slice(&[0x30u8; 8]);
        let mut header = [0u8; serein_core::call_room_media::ROOM_FRAME_HEADER_BYTES];
        header[0] = serein_core::call_room_media::ROOM_FRAME_HEADER_VERSION;
        header[1] = 1;
        header[2..4].copy_from_slice(&2u16.to_be_bytes());
        header[4..20].copy_from_slice(&call_id);
        header[20..28].copy_from_slice(&4u64.to_be_bytes());
        header[28..60].copy_from_slice(&[0x55u8; 32]);
        header[60..76].copy_from_slice(&sender);
        header[76..84].copy_from_slice(&1u64.to_be_bytes());
        header[84..88].copy_from_slice(&64u32.to_be_bytes());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(
            &[0xaau8; 64 + 2 * serein_core::call_room_media::ROOM_FRAME_TAG_BYTES],
        );
        let packets = serein_core::call_room_packet::packetize_room_frame(&frame, 10).unwrap();
        let binding = TrackBinding::Room(RoomTrackBinding {
            call_id,
            membership_epoch: 4,
            sender_device: sender,
            media_kind: 1,
            codec_profile: 2,
        });
        let track = serein_core::call_room_packet::RoomObjectTrack {
            media_kind: 1,
            call_id,
            membership_epoch: 4,
            sender_device_id: sender,
            codec_profile: 2,
        };
        for (index, packet) in packets.iter().enumerate() {
            let object_id = 10 + index as u64;
            let wire =
                serein_core::call_room_packet::encode_room_media_object(&track, packet).unwrap();
            assert!(wire.len() <= MAX_MEDIA_OBJECT_PAYLOAD_BYTES);
            assert!(fragment_matches_binding(&wire, object_id, 4, binding));
            assert!(!fragment_matches_binding(&wire, object_id, 3, binding));
            assert!(!fragment_matches_binding(
                &wire,
                object_id,
                4,
                TrackBinding::Room(RoomTrackBinding {
                    codec_profile: 1,
                    ..match binding {
                        TrackBinding::Room(inner) => inner,
                        _ => unreachable!(),
                    }
                })
            ));
            assert!(!fragment_matches_binding(
                &wire,
                object_id,
                4,
                TrackBinding::Room(RoomTrackBinding {
                    sender_device: [0x33u8; 16],
                    ..match binding {
                        TrackBinding::Room(inner) => inner,
                        _ => unreachable!(),
                    }
                })
            ));
        }
    }
}
