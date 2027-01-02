// The security-capability document is one large `json!` literal that grows with every
// implemented feature; the default macro recursion limit is not sized for it.
#![recursion_limit = "512"]

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    body::{Body, Bytes},
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, Request, State,
    },
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, delete, get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use p256::{
    ecdh::diffie_hellman,
    ecdsa::{signature::Verifier, Signature as P256Signature, VerifyingKey},
    elliptic_curve::sec1::ToEncodedPoint,
    PublicKey, SecretKey,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sha2_11::Sha256 as HkdfSha256;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    env,
    io::Read,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    services::ServeDir,
    trace::TraceLayer,
};
use tracing::{info, warn};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

#[allow(dead_code)] // Volatile hub remains testable while its non-QUIC HTTP routes are disabled.
mod call_hub;
#[allow(dead_code)]
mod h3_call_connection;
mod mail;
mod push_delivery;
mod push_http;
mod push_provider;
mod push_retry;
mod quic_client;
#[allow(dead_code)]
mod quic_endpoint;
#[allow(dead_code)]
mod quic_moq;
#[allow(dead_code)]
mod quic_packet;
#[allow(dead_code)]
mod quic_server;
#[allow(dead_code)] // QUIC/MOQT call dispatch and media relay remain intentionally incomplete.
mod quic_tls;
#[allow(dead_code)]
mod quic_transport;
mod server_identity;
#[allow(dead_code)] // Bridge helpers are partly test-only.
mod webtransport_session;

use call_hub::{
    CallHub, ControlPayload, ControlRoute, MediaMode, PushPlatform, RingPlanEntry, RoutedMediaFrame,
};
use quic_client::{SEREIN_CALL_CONTROL_MOQT_TYPE, SEREIN_CALL_EVENT_MOQT_TYPE};
use serein_core::call_control::{
    decode_add_member_body, decode_call_setup_body, CallControlError, CallControlKind,
    SignedCallControl,
};

const COOKIE_NAME: &str = "serein_session";
const SESSION_SECONDS: i64 = 60 * 60 * 24 * 30;
const MAX_QUIC_CALL_MEDIA_ALIASES_PER_SESSION: usize = 32;
/// A published media object is one sealed fragment preceded by its public track header, so a
/// publisher's object is bounded by the shared core's figure, not by the bare fragment.
const MAX_QUIC_CALL_MEDIA_OBJECT_PAYLOAD_BYTES: usize =
    serein_core::call_packet::MAX_MEDIA_OBJECT_BYTES;
/// The media-kind byte the shared core uses for each call media mode.
fn media_object_kind(mode: MediaMode) -> u8 {
    match mode {
        MediaMode::Audio => serein_core::call_packet::MEDIA_KIND_AUDIO,
        MediaMode::Video => serein_core::call_packet::MEDIA_KIND_VIDEO,
    }
}

fn media_object_track(track: AuthorizedCallTrack) -> serein_core::call_packet::MediaObjectTrack {
    serein_core::call_packet::MediaObjectTrack {
        media_kind: media_object_kind(track.media_mode),
        call_id: *track.call_id.as_bytes(),
        membership_epoch: track.membership_epoch,
        sender_device_id: *track.sender_device_id.as_bytes(),
    }
}
const MAX_QUIC_CALL_MEDIA_OBJECTS_PER_SECOND: usize = 8192;
const MAX_QUIC_CALL_MEDIA_BYTES_PER_SECOND: usize = 16 * 1024 * 1024;
const MAX_QUIC_CALL_MEDIA_REASSEMBLY_BYTES_PER_SESSION: usize = 4 * 1024 * 1024;
const QUIC_CALL_TICKET_TTL: Duration = Duration::from_secs(30);
const MAX_QUIC_CALL_TICKETS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct AuthorizedCallTrack {
    call_id: Uuid,
    membership_epoch: u64,
    sender_device_id: Uuid,
    media_mode: MediaMode,
}

/// Sender-scoped group media track authorized against a committed room epoch.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct AuthorizedRoomTrack {
    call_id: Uuid,
    membership_epoch: u64,
    sender_device_id: Uuid,
    media_kind: u8,
    codec_profile: u16,
}

// Device ID -> (user ID, connection ID -> session token hash).
type QuicCallConnections = HashMap<Uuid, (Uuid, HashMap<Vec<u8>, Vec<u8>>)>;

#[derive(Default)]
struct QuicCallMediaSession {
    published_aliases: HashMap<u64, AuthorizedCallTrack>,
    published_room_aliases: HashMap<u64, AuthorizedRoomTrack>,
    /// Highest object id this connection has sent on each published alias, so an
    /// out-of-order or retransmitted datagram can be told apart from a replayed one.
    published_object_high_water: HashMap<u64, u64>,
    subscribed_aliases: HashMap<u64, AuthorizedCallTrack>,
    subscribed_room_aliases: HashMap<u64, AuthorizedRoomTrack>,
    packet_reassemblers: HashMap<u64, serein_core::call_packet::CallPacketReassembler>,
    room_packet_reassemblers: HashMap<u64, serein_core::call_room_packet::RoomPacketReassembler>,
    /// A short digest of every authenticated fragment this connection has already delivered to
    /// the hub, so a duplicate datagram is dropped once and silently.
    delivered_fragments: HashSet<[u8; 16]>,
    delivered_order: std::collections::VecDeque<[u8; 16]>,
    packet_window_started: Option<Instant>,
    packet_window_bytes: usize,
    packet_window_objects: usize,
    next_subscriber_alias: u64,
    next_subscriber_object_id: HashMap<u64, u64>,
    next_room_subscriber_object_id: HashMap<u64, u64>,
}

/// How many authenticated fragments one connection may remember as delivered. At a call-like
/// rate this is well over a minute of audio, and each entry is 16 bytes.
const MAX_TRACKED_DELIVERED_FRAGMENTS: usize = 16_384;

impl QuicCallMediaSession {
    fn allocate_subscriber_object_ids(&mut self, alias: u64, frame_len: usize) -> Option<u64> {
        let count = serein_core::call_packet::packet_count_for_frame_len(frame_len).ok()? as u64;
        let next = self.next_subscriber_object_id.entry(alias).or_insert(0);
        let first = *next;
        *next = next.checked_add(count)?;
        Some(first)
    }

    fn allow_packet(&mut self, packet_bytes: usize, now: Instant) -> bool {
        if self
            .packet_window_started
            .is_none_or(|started| now.saturating_duration_since(started) >= Duration::from_secs(1))
        {
            self.packet_window_started = Some(now);
            self.packet_window_bytes = 0;
            self.packet_window_objects = 0;
        }
        if self.packet_window_objects >= MAX_QUIC_CALL_MEDIA_OBJECTS_PER_SECOND
            || self.packet_window_bytes.saturating_add(packet_bytes)
                > MAX_QUIC_CALL_MEDIA_BYTES_PER_SECOND
        {
            return false;
        }
        self.packet_window_objects += 1;
        self.packet_window_bytes += packet_bytes;
        true
    }
}

impl QuicCallMediaSession {
    /// Pick a relay-owned alias for a new subscription on this connection.
    ///
    /// MOQT track aliases share one namespace per session, and the publisher chooses the
    /// alias it stamps on its own object datagrams. A device that both publishes and
    /// subscribes on one QUIC connection would otherwise be handed the very alias it is
    /// publishing under — the same alias would then mean two different tracks. Skip every
    /// alias this connection already uses in either direction.
    fn total_alias_count(&self) -> usize {
        self.published_aliases.len()
            + self.published_room_aliases.len()
            + self.subscribed_aliases.len()
            + self.subscribed_room_aliases.len()
    }

    fn allocate_subscriber_alias(&mut self) -> Option<u64> {
        if self.total_alias_count() >= MAX_QUIC_CALL_MEDIA_ALIASES_PER_SESSION {
            return None;
        }
        // All shipped endpoints publish audio/video on aliases 1/2. Keep those
        // available even when subscription reaches the relay first.
        if self.next_subscriber_alias < 2 {
            self.next_subscriber_alias = 2;
        }
        for _ in 0..=MAX_QUIC_CALL_MEDIA_ALIASES_PER_SESSION {
            self.next_subscriber_alias = self.next_subscriber_alias.wrapping_add(1);
            if self.next_subscriber_alias == 0 {
                self.next_subscriber_alias = 1;
            }
            let candidate = self.next_subscriber_alias;
            if !self.subscribed_aliases.contains_key(&candidate)
                && !self.published_aliases.contains_key(&candidate)
                && !self.subscribed_room_aliases.contains_key(&candidate)
                && !self.published_room_aliases.contains_key(&candidate)
            {
                return Some(candidate);
            }
        }
        None
    }

    /// A publisher may not claim an alias this connection already subscribed under.
    fn publisher_alias_is_free(&self, alias: u64) -> bool {
        !self.published_aliases.contains_key(&alias)
            && !self.subscribed_aliases.contains_key(&alias)
            && !self.published_room_aliases.contains_key(&alias)
            && !self.subscribed_room_aliases.contains_key(&alias)
    }

    /// Packetize one sender-key room frame for a subscriber alias, advancing the
    /// alias's bounded object-id counter by the exact fragment count.
    fn packetize_room_for_subscriber(&mut self, alias: u64, frame: &[u8]) -> Option<Vec<Vec<u8>>> {
        let next = self
            .next_room_subscriber_object_id
            .entry(alias)
            .or_insert(0);
        let packets = serein_core::call_room_packet::packetize_room_frame(frame, *next).ok()?;
        let advance = packets.len() as u64;
        *next = next.checked_add(advance)?;
        Some(packets)
    }
}
const QUIC_CALL_CONTROL_MAX_WIRE_BYTES: usize = 45 * 1024;
const OTP_RESEND_COOLDOWN_SECONDS: u64 = 60;
const MAX_CIPHERTEXT_CHARS: usize = serein_core::MAX_CIPHERTEXT_CHARS;
const MAX_LIVE_CONNECTIONS: usize = 20_000;
const MAX_QUEUED_PER_DEVICE: i64 = 5_000;
const EXPIRY_TOMBSTONE_TTL_DAYS: i64 = 90;
const MAX_HISTORY_SYNC_BATCH_BYTES: usize = 512 * 1024;
const MAX_HISTORY_SYNC_BATCHES: i16 = 128;
const MAX_HISTORY_SYNC_ACCOUNT_BYTES: i64 = 256 * 1024 * 1024;
const MAX_TRANSFER_CHUNK_BYTES: usize = 256 * 1024;
const MAX_TRANSFER_CHUNKS: i32 = 512;
const MAX_TRANSFER_BYTES: i64 = 64 * 1024 * 1024;
const MAX_ACTIVE_TRANSFER_BYTES_PER_ACCOUNT: i64 = 256 * 1024 * 1024;
const MAX_ACTIVE_TRANSFERS_PER_ACCOUNT: i64 = 100;
const MAX_TRANSFER_DEVICES: usize = 32;
const TRANSFER_TTL_DAYS: i64 = 7;
const API_STATUS_PAGE_HTML: &str = r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Serein API status</title><style>body{font:16px system-ui;max-width:48rem;margin:3rem auto;padding:0 1rem;background:#101820;color:#edf5f2}a{color:#8dd2b6}code{overflow-wrap:anywhere}</style><h1>Serein API service</h1><p>This backend can run without a Web, Android, or iOS client process.</p><ul><li><a href="/healthz">API/database health (JSON)</a></li><li><a href="/api/v1/security/capabilities">Feature status (JSON)</a></li></ul><p>Health status does not prove client connectivity or feature readiness.</p></html>"#;
// The web client sends only per-recipient-device AES-GCM ciphertext after local fingerprint confirmation.
// Native clients remain unsupported, and this web implementation has not been independently reviewed.
const MESSAGING_ENABLED: bool = true;

type PeerMap = DashMap<Uuid, Peer>;
struct QuicCallTicket {
    context: AuthContext,
    expires_at: Instant,
    browser_only: bool,
}

#[derive(Default)]
struct QuicCallTicketStore {
    tickets: std::sync::Mutex<HashMap<Vec<u8>, QuicCallTicket>>,
}

impl QuicCallTicketStore {
    fn issue(&self, context: &AuthContext, now: Instant, browser_only: bool) -> Result<String, ()> {
        let mut tickets = self.tickets.lock().map_err(|_| ())?;
        tickets.retain(|_, ticket| ticket.expires_at > now);
        if tickets.len() >= MAX_QUIC_CALL_TICKETS {
            return Err(());
        }
        for _ in 0..4 {
            let token = new_token();
            let hash = token_hash(&token);
            if let std::collections::hash_map::Entry::Vacant(entry) = tickets.entry(hash) {
                entry.insert(QuicCallTicket {
                    context: context.clone(),
                    expires_at: now + QUIC_CALL_TICKET_TTL,
                    browser_only,
                });
                return Ok(token);
            }
        }
        Err(())
    }

    fn consume(&self, token: &str, now: Instant, browser: bool) -> Option<AuthContext> {
        if !valid_session_token(token) {
            return None;
        }
        let mut tickets = self.tickets.lock().ok()?;
        let hash = token_hash(token);
        if tickets.get(&hash)?.browser_only != browser {
            return None;
        }
        let ticket = tickets.remove(&hash)?;
        (ticket.expires_at > now).then_some(ticket.context)
    }
}

#[derive(Clone)]
struct AppState {
    peers: Arc<PeerMap>,
    db: PgPool,
    mailer: Arc<mail::Mailer>,
    call_hub: Arc<CallHub>,
    /// What the call relay is actually doing. Set once at startup: an operator who cannot
    /// see whether the relay started has no way to tell a failed call from a wrong password,
    /// and that ambiguity is what this field exists to remove.
    call_relay: Arc<CallRelayStatus>,
    /// Provider boundary for wake-ups. With both credential pairs set this is the real
    /// APNs/FCM transport; with none it is `NoProviderTransport` and every attempt fails
    /// honestly. `/api/v1/call/capability` says which one is running.
    push_transport: Arc<dyn push_delivery::PushTransport>,
    /// Wake-ups whose first send failed for a transient reason, waiting for their backoff.
    push_retry: Arc<tokio::sync::Mutex<push_retry::RetryQueue>>,
    /// One sentence about what the transport is: `configured`, `none`, or why a configured
    /// pair was rejected. Rendered in the capability document, never inferred by a client.
    push_transport_state: &'static str,
    /// Device tokens, held in the database outside the call path. The hub still never sees a
    /// token; only the transport does, and only at the moment of one request. The state owns it
    /// so the directory outlives the transport and can be inspected by tests.
    #[allow(dead_code)]
    push_tokens: Arc<PgTokenDirectory>,
    /// The VAPID public key (base64url, uncompressed P-256 point), when a VAPID identity
    /// loaded. A browser needs exactly this to subscribe; `None` means this deployment cannot
    /// sign a Web Push and the settings row must not offer the switch.
    vapid_public_key: Option<&'static str>,
    quic_call_tickets: Arc<QuicCallTicketStore>,
    /// Opt-in browser endpoint: the exact route plus the SHA-256 of the TLS leaf it
    /// presents. `None` means no WebTransport listener was started in this process.
    webtransport: Option<Arc<WebTransportListenerInfo>>,
    quic_revocations: tokio::sync::broadcast::Sender<Uuid>,
    server_identity: Option<Arc<server_identity::ServerIdentity>>,
    cookie_secure: bool,
    allowed_origins: Arc<Vec<String>>,
}
/// Startup-time truth about the QUIC/MOQT call relay.
///
/// A call needs three things the HTTP API cannot substitute for: a UDP listener, TLS material
/// for it, and a native QUIC/MOQT client at each endpoint. Reporting `disabled` with a reason is far
/// more useful than a generic readiness payload, because the usual cause is an unset
/// `SEREIN_QUIC_LISTEN_ADDR` rather than a fault.
#[derive(Clone, Debug)]
struct CallRelayStatus {
    enabled: bool,
    /// `host:port` the relay bound to, when it started.
    listen_addr: Option<String>,
    /// Why the relay is not running, in operator language. `None` when it is running.
    reason: Option<String>,
    /// Truthful state of the opt-in browser WebTransport listener.
    webtransport: &'static str,
}

/// Public facts about the browser endpoint. Nothing secret: the TLS leaf hash is
/// what the browser will itself observe, and the signed binding is the only thing
/// that makes it trustworthy.
struct WebTransportListenerInfo {
    origin: String,
    /// Exact `https://authority/path` URL the browser connects to.
    authority: String,
    path: String,
    certificate_sha256: [u8; 32],
    not_before: u64,
    not_after: u64,
}

impl CallRelayStatus {
    fn disabled(reason: impl Into<String>) -> Self {
        Self {
            enabled: false,
            listen_addr: None,
            reason: Some(reason.into()),
            webtransport: "unavailable_not_configured",
        }
    }

    fn enabled(addr: String) -> Self {
        Self {
            enabled: true,
            listen_addr: Some(addr),
            reason: None,
            webtransport: "unavailable_not_configured",
        }
    }

    fn as_json(&self) -> Value {
        serde_json::json!({
            "enabled": self.enabled,
            "protocol": "quic_moqt_only",
            "listen_addr": self.listen_addr,
            "unavailable_reason": self.reason,
            "endpoint_requirement": "native_quic_moqt_client",
            // Browser listener presence is not interoperability evidence.
            "webtransport": self.webtransport,
        })
    }
}

#[derive(Clone)]
struct Peer {
    connection_id: Uuid,
    tx: mpsc::Sender<String>,
}
#[derive(Clone)]
struct AuthContext {
    user_id: Uuid,
    username: String,
    email: String,
    display_name: String,
    email_verified: bool,
    device_id: Uuid,
    device_name: String,
    session_hash: Vec<u8>,
}
#[derive(Deserialize)]
struct RegisterInput {
    username: String,
    email: String,
    display_name: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupKeyEnvelopeRequest {
    client_public_key: P256PublicJwk,
    #[serde(default)]
    envelope_version: Option<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushEndpointInput {
    platform: String,
    /// The device's provider token (APNs hex token or FCM registration token). Optional:
    /// registering the platform alone is still useful for the hub's decision, and a client
    /// that has not yet received a token can register again when it does.
    #[serde(default)]
    token: Option<String>,
    /// A Web Push subscription: the endpoint URL a distributor handed to the app, plus the two
    /// keys RFC 8291 needs. This path needs no Google or Apple account.
    #[serde(default)]
    webpush: Option<WebPushSubscriptionInput>,
}

#[cfg(test)]
mod push_provider_schema_tests {
    use super::*;

    #[test]
    fn the_stored_provider_list_and_the_schema_agree() {
        // A provider added to the list but not to the CHECK would be registerable and then
        // silently unstorable, which is the failure this pairing exists to prevent.
        let mut expected = String::from(
            "CREATE TABLE IF NOT EXISTS device_push_tokens (device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, platform TEXT NOT NULL CHECK(platform IN (",
        );
        for (index, platform) in PUSH_PROVIDER_PLATFORMS.iter().enumerate() {
            if index > 0 {
                expected.push(',');
            }
            expected.push_str(&format!("'{platform}'"));
        }
        expected.push_str(")), token TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(device_id,platform))");
        assert_eq!(DEVICE_PUSH_TOKENS_SCHEMA, expected);
        // And the widening ALTER must name every provider too, or an older install cannot store it.
        for platform in PUSH_PROVIDER_PLATFORMS {
            assert!(DEVICE_PUSH_TOKENS_SCHEMA.contains(platform));
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct WebPushSubscriptionInput {
    endpoint: String,
    p256dh: String,
    auth: String,
}

impl WebPushSubscriptionInput {
    fn parsed(
        &self,
    ) -> Result<
        serein_core::push_webpush::WebPushSubscription,
        serein_core::push_webpush::WebPushError,
    > {
        let subscription = serein_core::push_webpush::WebPushSubscription {
            endpoint: self.endpoint.trim().to_owned(),
            p256dh: self.p256dh.trim().to_owned(),
            auth: self.auth.trim().to_owned(),
        };
        subscription.validate()?;
        Ok(subscription)
    }
}

#[derive(Serialize)]
struct PushEndpointResponse {
    platform: &'static str,
    /// Registration is accepted; delivery is a separate, honest fact.
    delivery: &'static str,
    /// Whether this deployment now holds a provider token for the device. A `false` here is
    /// the whole reason a phone will not ring while it is asleep, so it is not hidden.
    token_stored: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRingInput {
    nonce: String,
}

#[derive(Serialize)]
struct ClaimRingResponse {
    call_id: Uuid,
    media_mode: MediaMode,
    invitation: call_hub::CallEvent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteAccountInput {
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerIdentityChallengeInput {
    challenge: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    identity: String,
    password: String,
}
#[derive(Deserialize)]
struct VerifyEmailInput {
    email: String,
    code: String,
    device_name: Option<String>,
    device_id: Option<Uuid>,
    device_platform: Option<String>,
}
#[derive(Deserialize)]
struct VerifyLoginInput {
    identity: String,
    password: String,
    code: String,
    device_name: Option<String>,
    device_id: Option<Uuid>,
    device_platform: Option<String>,
}
#[derive(Deserialize)]
struct ResendVerificationInput {
    identity: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddContactInput {
    identity: Option<String>,
    username: Option<String>,
    email: Option<String>,
}
#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
struct SettingsPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    theme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    font_scale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reduce_motion: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notifications: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    presence_visibility: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_contact_requests: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discoverable_by_email: Option<bool>,
}
#[derive(Serialize)]
struct ErrorBody {
    error: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistorySyncBatchInput {
    batch_index: i16,
    batch_count: i16,
    ciphertext_json: String,
    digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicePublicKeyInput {
    algorithm: String,
    public_key: P256PublicJwk,
    layer2_public_key: P256PublicJwk,
    #[serde(default)]
    ratchet_version: Option<u8>,
    #[serde(default)]
    signing_public_key: Option<P256PublicJwk>,
    #[serde(default)]
    key_epoch: Option<i64>,
    #[serde(default)]
    rotation_proof: Option<String>,
    #[serde(default)]
    rotation_timestamp: Option<i64>,
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct P256PublicJwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}
#[derive(Serialize)]
struct ContactRequestReply {
    id: Uuid,
    username: String,
    display_name: String,
    created_at: String,
    direction: String,
}
#[derive(Serialize)]
struct BlockReply {
    user_id: Uuid,
    username: String,
    display_name: String,
    created_at: String,
}
#[derive(Serialize)]
struct AuthReply {
    user: UserReply,
    device: DeviceReply,
}
#[derive(Serialize)]
struct UserReply {
    id: Uuid,
    username: String,
    email: String,
    display_name: String,
    email_verified: bool,
}
#[derive(Serialize, Clone)]
struct DeviceReply {
    id: Uuid,
    name: String,
}
#[derive(Serialize, Clone)]
struct ContactReply {
    user_id: Uuid,
    username: String,
    display_name: String,
    email_verified: bool,
    online: bool,
    presence_visible: bool,
    last_seen_at: Option<String>,
    devices: Vec<DeviceReply>,
    connected_at: String,
    deleted: bool,
    deleted_at: Option<String>,
}
#[derive(Serialize)]
struct DeviceSessionReply {
    id: Uuid,
    name: String,
    platform: String,
    created_at: String,
    last_seen_at: String,
    current: bool,
    online: bool,
    main: bool,
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientFrame {
    Message {
        id: Uuid,
        to: Uuid,
        iv: String,
        ciphertext: String,
        crypto_version: Option<u8>,
    },
    Ack {
        id: Uuid,
    },
    Heartbeat,
}
#[derive(Deserialize)]
struct HistoryQuery {
    after_created_at: Option<String>,
    after_id: Option<Uuid>,
    limit: Option<i64>,
}
#[derive(Deserialize)]
struct ContactLookupQuery {
    identity: String,
}
#[derive(Deserialize)]
struct ExpiredMessagesQuery {
    after_created_at: Option<String>,
    after_id: Option<Uuid>,
    limit: Option<i64>,
    contact_id: Option<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageReceiptsQuery {
    ids: Vec<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageDeletionItem {
    id: Uuid,
    #[serde(default)]
    conversation_id: Option<Uuid>,
    #[serde(default)]
    transfer_ids: Vec<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateMessageDeletionsInput {
    scope: String,
    messages: Vec<MessageDeletionItem>,
}
#[derive(Deserialize)]
struct MessageDeletionsQuery {
    after_created_at: Option<String>,
    after_id: Option<Uuid>,
    limit: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
#[allow(dead_code)]
struct CreateCallInput {
    recipients: Vec<Uuid>,
    media_mode: MediaMode,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
#[allow(dead_code)]
struct CallActionInput {
    call_id: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
#[allow(dead_code)]
struct CallControlInput {
    call_id: Uuid,
    recipient_user_id: Uuid,
    payload_b64: String,
}
#[derive(Deserialize)]
struct SendEnvelopeInput {
    id: Uuid,
    to: Uuid,
    iv: String,
    ciphertext: String,
    crypto_version: Option<u8>,
}
#[derive(Deserialize)]
struct CreateTransferInput {
    id: Uuid,
    recipient_user_id: Uuid,
    chunk_count: i32,
    total_ciphertext_bytes: i64,
    #[serde(default = "legacy_transfer_crypto_version")]
    chunk_crypto_version: u8,
    device_envelopes: Vec<TransferDeviceEnvelope>,
}
#[derive(Deserialize)]
struct TransferDeviceEnvelope {
    device_id: Uuid,
    #[serde(default = "legacy_transfer_crypto_version")]
    crypto_version: u8,
    iv: String,
    ciphertext: String,
}
fn legacy_transfer_crypto_version() -> u8 {
    1
}
#[derive(Serialize)]
struct TransferReply {
    id: Uuid,
    sender_user_id: Uuid,
    recipient_user_id: Uuid,
    sender_device_id: Uuid,
    chunk_count: i32,
    chunk_crypto_version: u8,
    total_ciphertext_bytes: i64,
    received_chunks: i64,
    ready_at: Option<String>,
    expires_at: String,
    manifest_iv: String,
    manifest_ciphertext: String,
    manifest_crypto_version: u8,
    acknowledged: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            env::var("RUST_LOG").unwrap_or_else(|_| "serein_api=info,tower_http=info".into()),
        )
        .init();
    // Validate security and mail configuration before connecting or applying schema changes.
    let cookie_secure = env::var("COOKIE_SECURE")
        .map(|v| v != "false")
        .unwrap_or(true);
    let allowed_origins = parse_web_origins(
        &env::var("ALLOWED_WEB_ORIGINS").unwrap_or_else(|_| "http://localhost:8080".into()),
    )
    .map_err(std::io::Error::other)?;
    let cors_origins = allowed_origins
        .iter()
        .map(|origin| HeaderValue::try_from(origin.as_str()))
        .collect::<Result<Vec<_>, _>>()?;
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(cors_origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            HeaderName::from_static("x-chunk-sha256"),
        ])
        .expose_headers([
            header::RETRY_AFTER,
            HeaderName::from_static("x-chunk-sha256"),
        ])
        .allow_credentials(true);
    let mailer = Arc::new(mail::Mailer::from_env().map_err(std::io::Error::other)?);
    info!(
        provider = mailer.provider_name(),
        "email delivery configuration loaded"
    );
    let database_url =
        env::var("DATABASE_URL").map_err(|_| std::io::Error::other("DATABASE_URL is required"))?;
    let db = PgPoolOptions::new()
        .max_connections(20)
        .connect(&database_url)
        .await?;
    if env::var("SEREIN_QA_SKIP_SCHEMA_INIT").as_deref() == Ok("1") {
        warn!("QA-safe startup: skipping schema initialization; database schema must already be current");
    } else {
        initialize_schema(&db).await?;
    }
    if env::var("SEREIN_QA_DISABLE_CLEANUP").as_deref() == Ok("1") {
        warn!("QA-safe startup: background database cleanup disabled");
    } else {
        let cleanup_db = db.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                match sqlx::query("DELETE FROM history_sync_requests WHERE id IN (SELECT id FROM history_sync_requests WHERE expires_at<=now() ORDER BY expires_at LIMIT 50)").execute(&cleanup_db).await { Ok(result) if result.rows_affected()>0=>info!(deleted=result.rows_affected(),"expired history-sync relay requests purged"), Ok(_)=>{}, Err(_)=>warn!("history-sync relay cleanup failed"), }
                match sqlx::query("DELETE FROM encrypted_transfers WHERE id IN (SELECT id FROM encrypted_transfers WHERE expires_at<=now() ORDER BY expires_at LIMIT 1)").execute(&cleanup_db).await {
                Ok(result) if result.rows_affected()>0=>info!(deleted=result.rows_affected(),"expired encrypted transfer purged"),
                Ok(_)=>{},
                Err(_)=>warn!("encrypted transfer cleanup failed"),
            }
                match sqlx::query("DELETE FROM contact_requests WHERE id IN (SELECT id FROM contact_requests WHERE expires_at<=now() ORDER BY expires_at LIMIT 50)").execute(&cleanup_db).await {
                Ok(result) if result.rows_affected()>0=>info!(deleted=result.rows_affected(),"expired contact requests purged"),
                Ok(_)=>{},
                Err(_)=>warn!("contact request cleanup failed"),
            }
                match sqlx::query("DELETE FROM queued_ciphertexts WHERE (recipient_device_id,id) IN (SELECT recipient_device_id,id FROM queued_ciphertexts WHERE delivered_at IS NOT NULL ORDER BY delivered_at,recipient_device_id,id LIMIT 500)").execute(&cleanup_db).await {
                Ok(result) if result.rows_affected()>0=>info!(deleted=result.rows_affected(),"legacy acknowledged ciphertext packets purged"),
                Ok(_)=>{},
                Err(_)=>warn!("acknowledged ciphertext cleanup failed"),
            }
                match sqlx::query_scalar::<_,i64>("WITH candidates AS MATERIALIZED (SELECT q.recipient_device_id,q.id FROM queued_ciphertexts q JOIN message_receipts r ON r.message_id=q.id AND r.recipient_device_id=q.recipient_device_id WHERE q.delivered_at IS NULL AND r.delivered_at IS NULL AND r.expired_at IS NULL AND q.created_at<=now()-interval '30 days' ORDER BY q.created_at,q.recipient_device_id,q.id LIMIT 500 FOR UPDATE OF q,r SKIP LOCKED), marked AS (UPDATE message_receipts r SET expired_at=now() FROM candidates c WHERE r.message_id=c.id AND r.recipient_device_id=c.recipient_device_id AND r.delivered_at IS NULL AND r.expired_at IS NULL RETURNING r.message_id,r.recipient_device_id), deleted AS (DELETE FROM queued_ciphertexts q USING marked m WHERE q.id=m.message_id AND q.recipient_device_id=m.recipient_device_id RETURNING 1) SELECT COUNT(*)::bigint FROM deleted").fetch_one(&cleanup_db).await {
                Ok(deleted) if deleted>0=>info!(deleted,"expired ciphertext packets purged with tombstones"),
                Ok(_)=>{},
                Err(_)=>warn!("expired ciphertext cleanup failed; queue rows retained"),
            }
                let _ =
                    sqlx::query("DELETE FROM message_deletion_tombstones WHERE expires_at<=now()")
                        .execute(&cleanup_db)
                        .await;
                match sqlx::query("DELETE FROM message_receipts WHERE expired_at<=now()-make_interval(days => $1)").bind(EXPIRY_TOMBSTONE_TTL_DAYS as i32).execute(&cleanup_db).await {
                Ok(result) if result.rows_affected()>0=>info!(deleted=result.rows_affected(),"expired-message tombstones purged"),
                Ok(_)=>{},
                Err(_)=>warn!("expired-message tombstone cleanup failed"),
            }
            }
        });
    }
    let server_identity = match env::var("SEREIN_SERVER_IDENTITY_DIR") {
        Ok(directory) => Some(Arc::new(server_identity::ServerIdentity::load(
            std::path::Path::new(&directory),
        )?)),
        Err(env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let (quic_revocations, _) = tokio::sync::broadcast::channel(128);
    // Bind the relay before the state is built, so `/healthz` reports what truly started
    // rather than what the environment asked for. `None` means the environment did not
    // describe a relay at all: a supported API-only deployment, but one that must be visible.
    let quic_config = quic_listener_config_from_env()?;
    let quic_server = match quic_config {
        Some((quic_addr, tls_config)) => {
            Some(quic_server::QuicUdpServer::bind(quic_addr, tls_config).await?)
        }
        None => None,
    };
    // The browser listener is optional and fails closed: it needs the native hub,
    // an exact allowlisted origin, and a provisioned Serein identity to sign the
    // endpoint binding. Without all of them it is simply not started.
    let webtransport_config = webtransport_listener_config_from_env(&allowed_origins)?;
    if webtransport_config.is_some() && (quic_server.is_none() || server_identity.is_none()) {
        return Err(std::io::Error::other(
            "SEREIN_WEBTRANSPORT_* requires the native QUIC relay and SEREIN_SERVER_IDENTITY_DIR",
        )
        .into());
    }
    let (webtransport_server, webtransport_info) = match webtransport_config {
        Some(config) => {
            let route = quic_server::WebTransportRoute {
                authority: config.authority.clone(),
                path: config.path.clone(),
                origin: config.origin.clone(),
            };
            let server =
                quic_server::QuicUdpServer::bind_webtransport(config.listen, config.tls, route)
                    .await?;
            (
                Some(server),
                Some(Arc::new(WebTransportListenerInfo {
                    origin: config.origin,
                    authority: config.authority,
                    path: config.path,
                    certificate_sha256: config.certificate_sha256,
                    not_before: config.not_before,
                    not_after: config.not_after,
                })),
            )
        }
        None => (None, None),
    };
    let mut call_relay = match &quic_server {
        Some(server) => CallRelayStatus::enabled(server.local_addr()?.to_string()),
        None => CallRelayStatus::disabled(
            "SEREIN_QUIC_LISTEN_ADDR is unset: this process has no call relay, so no call can \
             connect. TLS material (SEREIN_QUIC_TLS_CERT_PEM / SEREIN_QUIC_TLS_KEY_PEM) is \
             required alongside it.",
        ),
    };
    if webtransport_server.is_some() {
        call_relay.webtransport = "listener_started_draft02_profile_browser_interop_unverified";
    }
    // Wake-ups: a provider pair from the environment, or an honest "none". The tokens live in
    // Postgres, so a restart does not silently stop a phone from ringing.
    let push_tokens = Arc::new(PgTokenDirectory::new(db.clone()));
    let push_provider = push_provider::ProviderConfig::from_env();
    // Computed once and leaked on purpose: it is a public key, it never changes for the life of
    // the process, and every request that answers a capability read wants it.
    let vapid_public_key: Option<&'static str> = push_provider
        .vapid
        .as_ref()
        .map(|key| &*Box::leak(key.public_key_b64().into_boxed_str()));
    let push_configured = push_provider.apns.is_some()
        || push_provider.fcm.is_some()
        || (push_provider.vapid.is_some() && push_provider.vapid_subject.is_some());
    let push_transport_state: &'static str = if push_configured {
        push_provider.capability()
    } else {
        // Name the first real problem rather than a generic "none": an operator who set three
        // of four variables needs to see which one is missing.
        push_provider
            .unavailable_reason(push_provider::ProviderKind::Apns)
            .or_else(|| push_provider.unavailable_reason(push_provider::ProviderKind::Fcm))
            .or_else(|| push_provider.unavailable_reason(push_provider::ProviderKind::WebPush))
            .unwrap_or("unavailable_no_provider_credentials")
    };
    let push_transport: Arc<dyn push_delivery::PushTransport> = if push_configured {
        Arc::new(push_provider::ProviderTransport::new(
            push_provider,
            push_http::HttpProvider::new(),
            push_tokens.clone(),
        ))
    } else {
        Arc::new(push_delivery::NoProviderTransport)
    };
    info!(
        provider = push_transport.provider(),
        "call wake-up transport initialized"
    );
    if !push_configured {
        info!(
            state = push_transport_state,
            "call wake-ups will not be delivered by this process"
        );
    }
    let state = AppState {
        peers: Arc::new(PeerMap::new()),
        db,
        mailer,
        call_hub: Arc::new(CallHub::default()),
        push_transport,
        push_retry: Arc::new(tokio::sync::Mutex::new(push_retry::RetryQueue::new())),
        push_transport_state,
        push_tokens,
        vapid_public_key,
        quic_call_tickets: Arc::new(QuicCallTicketStore::default()),
        webtransport: webtransport_info,
        quic_revocations,
        server_identity,
        cookie_secure,
        allowed_origins: Arc::new(allowed_origins),
        call_relay: Arc::new(call_relay),
    };
    let call_hub_reaper = state.call_hub.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        loop {
            interval.tick().await;
            let _ = call_hub_reaper.reap_expired();
        }
    });
    // Drive the same volatile queue that the initial delivery populates.
    tokio::spawn(drive_ring_retries(state.clone()));
    let quic_shutdown = if let Some(quic_server) = quic_server {
        // One dispatcher, one call hub. Both sockets feed the same event channel;
        // a fan-out task routes each trusted command to the socket that owns the
        // connection, identified only by the dispatcher ID the socket issued.
        let (quic_events_tx, quic_events_rx) = tokio::sync::mpsc::channel(256);
        let (dispatch_commands_tx, mut dispatch_commands_rx) =
            tokio::sync::mpsc::channel::<quic_server::QuicServerCommand>(256);
        let (native_commands_tx, native_commands_rx) = tokio::sync::mpsc::channel(256);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let server_addr = quic_server.local_addr()?;
        let browser_commands_tx = if let Some(browser) = webtransport_server {
            let browser_addr = browser.local_addr()?;
            let (tx, rx) = tokio::sync::mpsc::channel(256);
            let events = quic_events_tx.clone();
            let shutdown = shutdown_rx.clone();
            tokio::spawn(async move {
                if let Err(error) = browser.run(shutdown, events, rx).await {
                    warn!(%error, "WebTransport listener stopped");
                }
            });
            info!(%browser_addr, "Serein HTTP/3 WebTransport listener started (draft-02 profile, unverified interop)");
            Some(tx)
        } else {
            None
        };
        tokio::spawn(async move {
            use quic_server::QuicServerCommand as C;
            while let Some(command) = dispatch_commands_rx.recv().await {
                let browser_id = match &command {
                    C::Authenticate { connection_id, .. }
                    | C::Close { connection_id }
                    | C::ConnectionIdentity { connection_id, .. }
                    | C::SendControl { connection_id, .. }
                    | C::SendObjectDatagram { connection_id, .. }
                    | C::SendRequestResponse { connection_id, .. } => {
                        Some(quic_server::is_webtransport_dispatch_id(connection_id))
                    }
                    C::RevokeDevice { .. } | C::RevokeAll => None,
                };
                let delivered = match (browser_id, &browser_commands_tx) {
                    // Losing the optional browser listener must not shut down
                    // the shared dispatcher or disconnect native callers.
                    (Some(true), Some(browser)) => {
                        let _ = browser.send(command).await;
                        true
                    }
                    // A browser-shaped ID with no browser socket is dropped.
                    (Some(true), None) => true,
                    (Some(false), _) => native_commands_tx.send(command).await.is_ok(),
                    (None, browser) => {
                        let copy = match &command {
                            C::RevokeDevice { device_id } => C::RevokeDevice {
                                device_id: *device_id,
                            },
                            _ => C::RevokeAll,
                        };
                        if let Some(browser) = browser {
                            let _ = browser.send(copy).await;
                        }
                        native_commands_tx.send(command).await.is_ok()
                    }
                };
                if !delivered {
                    break;
                }
            }
        });
        let mut revocations = state.quic_revocations.subscribe();
        let revocation_commands = dispatch_commands_tx.clone();
        tokio::spawn(async move {
            loop {
                let command = match revocations.recv().await {
                    Ok(device_id) => quic_server::QuicServerCommand::RevokeDevice { device_id },
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        quic_server::QuicServerCommand::RevokeAll
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                if revocation_commands.send(command).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            if let Err(error) = quic_server
                .run(shutdown_rx, quic_events_tx, native_commands_rx)
                .await
            {
                warn!(%error,"QUIC listener stopped");
            }
        });
        tokio::spawn(quic_auth_dispatch_loop(
            state.clone(),
            quic_events_rx,
            dispatch_commands_tx,
        ));
        info!(%server_addr,"Serein QUIC/MOQT listener started with authenticated call-control dispatch");
        Some(shutdown_tx)
    } else {
        None
    };
    let web_root = frontend_web_root();
    let app = Router::new()
        .route("/healthz", get(healthz)).route("/.well-known/serein/server-identity", get(server_identity_document).post(server_identity_challenge)).route("/.well-known/serein/webtransport-binding", post(webtransport_binding)).route("/api/v1/security/capabilities", get(security_capabilities)).route("/status", get(|| async { axum::response::Html(API_STATUS_PAGE_HTML) }))
        .route("/api/v1/auth/register", post(register)).route("/api/v1/auth/verify-email", post(verify_email)).route("/api/v1/auth/resend-verification", post(resend_verification)).route("/api/v1/auth/login", post(login)).route("/api/v1/auth/verify-login", post(verify_login)).route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/me", get(me).delete(delete_account)).route("/api/v1/backups/key-envelope", post(get_backup_key_envelope)).route("/api/v1/device-key", put(register_device_public_key)).route("/api/v1/device-keys", get(list_own_device_keys)).route("/api/v1/contacts/:contact_id/device-keys", get(list_contact_device_public_keys)).route("/api/v1/call-member-keys/:call_id/:user_id", get(list_active_call_member_keys)).route("/api/v1/messages", get(list_messages).post(send_message_api)).route("/api/v1/messages/deletions", get(list_message_deletions).post(create_message_deletions)).route("/api/v1/messages/expiries", get(list_expired_messages)).route("/api/v1/messages/receipts", post(list_message_receipts)).route("/api/v1/messages/read", post(mark_messages_read_api)).route("/api/v1/messages/:id/ack", post(ack_message_api)).route("/api/v1/messages/:id/read", post(mark_message_read_api)).route("/api/v1/settings", get(get_settings).put(put_settings)).route("/api/v1/contacts", get(list_contacts).post(create_contact_request))
        .route("/api/v1/contact-lookup", get(lookup_contact)).route("/api/v1/contact-requests", get(list_contact_requests).post(create_contact_request)).route("/api/v1/contact-requests/:request_id/accept", post(accept_contact_request)).route("/api/v1/contact-requests/:request_id", delete(delete_contact_request))
        .route("/api/v1/blocks", get(list_blocks)).route("/api/v1/blocks/:user_id", put(block_user).delete(unblock_user))
        .route("/api/v1/contacts/:contact_id", delete(remove_contact)).route("/api/v1/devices", get(list_devices))
        .route("/api/v1/devices/:device_id", delete(revoke_device)).route("/api/v1/devices/revoke-others", post(revoke_other_devices))
        .route("/api/v1/devices/main", post(promote_current_device_to_main)).route("/api/v1/history-sync/requests", post(create_history_sync_request).get(list_history_sync_requests)).route("/api/v1/history-sync/requests/:request_id/batches", post(put_history_sync_batch).get(get_history_sync_batches)).route("/api/v1/history-sync/requests/:request_id/ack", post(ack_history_sync_request)).route("/api/v1/history-sync/requests/:request_id", delete(cancel_history_sync_request))
        .route("/api/v1/transfers", get(list_encrypted_transfers).post(create_encrypted_transfer))
        .route("/api/v1/transfers/:transfer_id/chunks/:index", put(upload_transfer_chunk).get(download_transfer_chunk))
        .route("/api/v1/transfers/:transfer_id/ack", post(ack_encrypted_transfer)).route("/api/v1/transfers/:transfer_id", delete(abort_encrypted_transfer))
        .route("/api/v1/devices/push", post(register_push_endpoint).delete(clear_push_endpoint))
        .route("/api/v1/push/ring/claim", post(claim_ring))
        .route("/api/v1/quic/session-ticket", post(issue_quic_call_ticket)).route("/api/v1/calls", any(http_call_control_removed)).route("/api/v1/calls/*rest", any(http_call_control_removed))
        .route("/v1/ws", get(ws_handler)).fallback_service(ServeDir::new(web_root).append_index_html_on_directories(true))
        .layer(TraceLayer::new_for_http().make_span_with(|request: &Request|tracing::info_span!("http_request",method=%request.method(),version=?request.version()))).layer(middleware::from_fn(log_server_error_responses)).layer(middleware::from_fn_with_state(state.clone(),security_headers)).layer(cors).with_state(state);
    let listen_addr = env::var("LISTEN_ADDR")
        .or_else(|_| env::var("PORT").map(|port| format!("0.0.0.0:{port}")))
        .unwrap_or_else(|_| "0.0.0.0:8080".into());
    let addr: SocketAddr = listen_addr.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, "Serein API and development relay listening");
    let serve_result = axum::serve(listener, app).await;
    if let Some(shutdown) = quic_shutdown {
        let _ = shutdown.send(true);
    }
    serve_result?;
    Ok(())
}

/// Tombstone for the retired REST call-control surface.
///
/// Calls are negotiated and carried over the authenticated QUIC/MOQT hub from the
/// per-device ticket minted above; there is no HTTP fallback and there must not be
/// seven half-routes pretending otherwise. Callers that still probe the old paths
/// get one explicit, documented answer.
async fn http_call_control_removed() -> Response {
    (
        StatusCode::GONE,
        [(header::CONTENT_TYPE, "application/json")],
        Body::from(
            r#"{"error":"calls are negotiated and carried over the authenticated QUIC/MOQT hub; the HTTP call-control surface was retired","quic_session_ticket":"/api/v1/quic/session-ticket"}"#,
        ),
    )
        .into_response()
}

fn quic_ticket_origin_allowed(headers: &HeaderMap, allowed_origins: &[String]) -> bool {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| normalize_web_origin(value).ok());
    // Native clients do not have a browser Origin. Permit only an explicit,
    // non-CORS custom header; authentication and active-session checks below
    // remain mandatory. A browser cannot send this header without preflight.
    let native_client = matches!(
        headers
            .get("x-serein-native-client")
            .and_then(|value| value.to_str().ok()),
        Some("android-v1" | "ios-v1")
    );
    let allowed_web_origin =
        origin.is_some_and(|origin| allowed_origins.iter().any(|allowed| allowed == &origin));
    allowed_web_origin || (native_client && headers.get(header::ORIGIN).is_none())
}

async fn issue_quic_call_ticket(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !quic_ticket_origin_allowed(&headers, &state.allowed_origins) {
        return api_error(
            StatusCode::FORBIDDEN,
            "a configured web origin or authenticated native client is required",
        );
    }
    let context = match require_user(&state, &headers).await {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !session_is_active(&state.db, &context).await {
        return api_error(StatusCode::UNAUTHORIZED, "sign in required");
    }
    let browser = headers.contains_key(header::ORIGIN);
    // A browser reaches its own HTTP/3 endpoint and does not use native relay discovery.
    let quic_port = match env::var("SEREIN_QUIC_LISTEN_ADDR")
        .ok()
        .and_then(|value| value.parse::<SocketAddr>().ok())
        .map(|addr| addr.port())
    {
        Some(port)
            if port != 0
                && env::var_os("SEREIN_QUIC_TLS_CERT_PEM").is_some()
                && env::var_os("SEREIN_QUIC_TLS_KEY_PEM").is_some() =>
        {
            port
        }
        _ if browser => 0,
        _ => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "QUIC/MOQT listener is not configured",
            )
        }
    };
    if browser
        && !state.webtransport.as_ref().is_some_and(|listener| {
            headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
                == Some(listener.origin.as_str())
                && push_provider::unix_now() < listener.not_after
        })
    {
        warn!(
            received_origin = ?headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()),
            expected_origin = ?state.webtransport.as_ref().map(|l| l.origin.as_str()),
            expired = state.webtransport.as_ref().is_some_and(|l| push_provider::unix_now() >= l.not_after),
            "rejected browser session-ticket request: origin mismatch or expired WebTransport cert"
        );
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "browser calling is unavailable for this origin",
        );
    }
    let ticket = match state
        .quic_call_tickets
        .issue(&context, Instant::now(), browser)
    {
        Ok(ticket) => ticket,
        Err(()) => {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "call session bootstrap is at capacity",
            )
        }
    };
    // Where the relay actually is. This defaults to the host the API was reached on, which is
    // the untunnelled case; `SEREIN_QUIC_PUBLIC_HOST` names a different relay host when the QUIC
    // endpoint sits behind a UDP tunnel (playit.gg, Tailscale, a separate relay box). Transport
    // may move; trust may not — the companion still verifies the certificate against the origin's
    // host and the Serein identity pin the origin served.
    let relay_endpoint = call_relay_endpoint(&headers, quic_port);
    // A malformed relay host is a configuration error, not something to paper over: a call
    // pointed at the wrong host is worse than a call that refuses to start.
    let payload = if browser {
        serde_json::json!({
            "ticket": ticket,
            "expires_in_seconds": QUIC_CALL_TICKET_TTL.as_secs(),
            "device_id": context.device_id,
        })
    } else {
        match relay_endpoint {
            Some(endpoint) => serde_json::json!({
                "ticket": ticket,
                "expires_in_seconds": QUIC_CALL_TICKET_TTL.as_secs(),
                "quic_port": endpoint.port(),
                "quic_host": endpoint.host(),
                // True when clients are sent somewhere other than the host they reached the API on,
                // which is the tunnelled case. Reported so the UI can say so rather than leave the
                // user guessing why their call is crossing a third-party relay.
                "quic_relay_tunnelled": origin_host_of(&headers)
                    .map(|origin| endpoint.is_redirected_from(&origin))
                    .unwrap_or(false),
                "device_id": context.device_id,
            }),
            None => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "call relay endpoint is misconfigured",
                )
            }
        }
    };
    let mut response = Json(payload).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// Resolve the relay endpoint advertised in a call ticket.
///
/// Three configurations, most explicit first. The difference matters because a tunnel publishes
/// the relay at **a different host and a different port**: playit.gg hands out something like
/// `quiet-lake.playit.gg:41234` for a relay listening on `9443` inside the container. Advertising
/// only a host would leave the client connecting to the tunnel's host on the relay's internal
/// port, which is a silent, confusing dead end.
///
/// 1. `SEREIN_QUIC_PUBLIC_ENDPOINT` — `host:port` (or `[v6]:port`). Exactly what a tunnel shows.
/// 2. `SEREIN_QUIC_PUBLIC_HOST` — host only; the listen port is assumed to be published as-is.
/// 3. Nothing — the host the API was reached on, on the listen port (the untunnelled default).
///
/// Every form is validated by the shared `CallEndpoint`, so a misconfiguration refuses to issue a
/// ticket instead of pointing a call at a wrong destination.
fn call_relay_endpoint(
    headers: &HeaderMap,
    quic_port: u16,
) -> Option<serein_core::call_endpoint::CallEndpoint> {
    use serein_core::call_endpoint::CallEndpoint;
    if let Ok(value) = env::var("SEREIN_QUIC_PUBLIC_ENDPOINT") {
        let value = value.trim();
        if !value.is_empty() {
            return split_host_port(value)
                .and_then(|(host, port)| CallEndpoint::new(host, port).ok());
        }
    }
    match env::var("SEREIN_QUIC_PUBLIC_HOST") {
        Ok(host) if !host.trim().is_empty() => CallEndpoint::new(&host, quic_port).ok(),
        _ => CallEndpoint::from_origin_host(&origin_host_of(headers)?, quic_port).ok(),
    }
}

/// The host the client reached the API on, lowercased, without its port.
fn origin_host_of(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::HOST)?.to_str().ok()?;
    let host = if let Some(rest) = value.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        value.split(':').next()?
    };
    Some(host.to_ascii_lowercase())
}

/// Split `host:port`, `[v6]:port`, or a bare IPv6 literal (which must carry a port to be usable).
/// Returns `None` when no unambiguous port is present, so a missing port is an error rather than
/// a guess.
fn split_host_port(value: &str) -> Option<(&str, u16)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        (host, tail.strip_prefix(':')?)
    } else {
        let (host, port) = value.rsplit_once(':')?;
        // A bare IPv6 literal has several colons; without brackets the last group would be read
        // as a port, which would silently truncate the address.
        if host.contains(':') {
            return None;
        }
        (host, port)
    };
    Some((host, port.parse::<u16>().ok()?))
}

async fn server_identity_document(State(state): State<AppState>) -> Response {
    let Some(identity) = &state.server_identity else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "server identity has not been provisioned",
        );
    };
    let certificate = URL_SAFE_NO_PAD.encode(identity.wire());
    ([(header::CACHE_CONTROL, "no-store"), (header::CONTENT_TYPE, "application/json")], Json(serde_json::json!({ "certificate": certificate, "server_id": Uuid::from_bytes(*identity.server_id()).to_string() }))).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebTransportBindingInput {
    challenge: String,
}

/// The pinned Serein identity signs the exact browser WebTransport endpoint:
/// origin, authority, path, `moqt-22`, TLS leaf SHA-256 and a short validity,
/// over the browser's fresh challenge. A browser must verify this (with the pin
/// it already holds) before it passes the hash to `serverCertificateHashes` or
/// requests a call ticket. No ticket or account data is ever returned here.
async fn webtransport_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<WebTransportBindingInput>,
) -> Response {
    let (Some(identity), Some(listener)) = (&state.server_identity, &state.webtransport) else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "browser call transport is not configured on this server",
        );
    };
    // Bind the statement to the one origin the browser actually sent, and only
    // when that origin is allowlisted. Never echo an arbitrary origin.
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .filter(|origin| *origin == listener.origin.as_str())
        .map(str::to_owned)
    else {
        warn!(
            received_origin = ?headers.get(header::ORIGIN).and_then(|value| value.to_str().ok()),
            expected_origin = %listener.origin,
            "rejected webtransport-binding request: Origin header missing or not matching SEREIN_WEBTRANSPORT_ORIGIN"
        );
        return api_error(
            StatusCode::FORBIDDEN,
            "an allowlisted HTTPS origin is required",
        );
    };
    let Ok(challenge) = URL_SAFE_NO_PAD.decode(input.challenge.as_bytes()) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "challenge must be canonical base64url",
        );
    };
    if challenge.len() != 32 || URL_SAFE_NO_PAD.encode(&challenge) != input.challenge {
        return api_error(
            StatusCode::BAD_REQUEST,
            "challenge must be 32 canonical bytes",
        );
    }
    let binding = serein_core::server_identity::WebTransportBinding {
        origin,
        authority: listener.authority.clone(),
        path: listener.path.clone(),
        protocol: "moqt-22".to_owned(),
        certificate_sha256: listener.certificate_sha256,
        not_before: listener.not_before,
        not_after: listener.not_after,
    };
    let Ok(signature) =
        identity.sign_webtransport_binding(&binding, &challenge, push_provider::unix_now())
    else {
        // Expired or malformed configuration: rotate the certificate, never sign it.
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "browser call endpoint binding is outside its validity window",
        );
    };
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, "application/json"),
        ],
        Json(serde_json::json!({
            "origin": binding.origin,
            "url": format!("https://{}{}", binding.authority, binding.path),
            "authority": binding.authority,
            "path": binding.path,
            "protocol": binding.protocol,
            "certificate_sha256": URL_SAFE_NO_PAD.encode(binding.certificate_sha256),
            "not_before": binding.not_before,
            "not_after": binding.not_after,
            "challenge": input.challenge,
            "signature": URL_SAFE_NO_PAD.encode(signature),
        })),
    )
        .into_response()
}

async fn server_identity_challenge(
    State(state): State<AppState>,
    Json(input): Json<ServerIdentityChallengeInput>,
) -> Response {
    let Some(identity) = &state.server_identity else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "server identity has not been provisioned",
        );
    };
    let Ok(challenge) = URL_SAFE_NO_PAD.decode(input.challenge.as_bytes()) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "challenge must be canonical base64url",
        );
    };
    if challenge.len() != 32 || URL_SAFE_NO_PAD.encode(&challenge) != input.challenge {
        return api_error(
            StatusCode::BAD_REQUEST,
            "challenge must be a canonical 32-byte base64url value",
        );
    }
    let signature = match identity.sign_challenge(&challenge) {
        Ok(signature) => signature,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "invalid server identity challenge"),
    };
    ([(header::CACHE_CONTROL, "no-store"), (header::CONTENT_TYPE, "application/json")], Json(serde_json::json!({ "server_id": Uuid::from_bytes(*identity.server_id()).to_string(), "challenge": input.challenge, "signature": URL_SAFE_NO_PAD.encode(signature) }))).into_response()
}

fn frontend_web_root() -> PathBuf {
    env::var_os("SEREIN_WEB_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../frontend/web"))
}

fn frontend_assets_available() -> bool {
    let root = frontend_web_root();
    ["index.html", "app.js", "style.css"]
        .iter()
        .all(|name| root.join(name).is_file())
}

fn health_status(database_ready: bool) -> StatusCode {
    if database_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn health_payload(database_ready: bool, frontend_available: bool, email_configured: bool) -> Value {
    serde_json::json!({
        "status": if database_ready { "ready" } else { "degraded" },
        "service": "Serein",
        "components": {
            "api": "ready",
            "database": if database_ready { "ready" } else { "unavailable" },
            "frontend": if frontend_available { "available" } else { "unavailable" },
            "email_delivery": if email_configured { "configured" } else { "disabled" }
        }
    })
}

/// The report an operator reads when a call will not connect.
///
/// `status` deliberately stays `ready` when only the relay is down: messaging genuinely works,
/// and flipping the whole service to `degraded` would make the relay look like a database
/// failure. The relay is named separately, `unavailable`, with its reason attached.
fn health_with_call_relay(
    database_ready: bool,
    frontend_available: bool,
    email_configured: bool,
    relay: &CallRelayStatus,
) -> Value {
    let mut health = health_payload(database_ready, frontend_available, email_configured);
    if let Some(components) = health.get_mut("components").and_then(Value::as_object_mut) {
        components.insert(
            "call_relay".to_owned(),
            Value::String(
                if relay.enabled {
                    "ready"
                } else {
                    "unavailable"
                }
                .to_owned(),
            ),
        );
    }
    health["call_relay"] = relay.as_json();
    health
}

async fn healthz(State(state): State<AppState>) -> Response {
    let database_ready = matches!(
        tokio::time::timeout(
            Duration::from_secs(2),
            sqlx::query("SELECT 1").execute(&state.db)
        )
        .await,
        Ok(Ok(_))
    );
    let health = health_with_call_relay(
        database_ready,
        frontend_assets_available(),
        state.mailer.is_enabled(),
        &state.call_relay,
    );
    (health_status(database_ready), Json(health)).into_response()
}

async fn security_capabilities(State(state): State<AppState>) -> Json<Value> {
    Json(serde_json::json!({
        "messaging_enabled": MESSAGING_ENABLED,
        "shared_core": {
            "backend": true,
            "web_wasm": true,
            "android_native": true,
            "ios_native": true,
            "status": "partial"
        },
        "e2ee": {
            "protocol": "independent_device_bound_layer2_v2",
            "protocol_status": "in_development_unreviewed",
            "device_key_registry": "dual_public_key_source_implemented_unverified",
            "web_device_key_enrollment": "web_android_ios_source_implemented_unverified",
            "web_conversation_key_derivation": "independent_layer1_layer2_key_pairs_source_implemented_unverified",
            "authenticated_key_exchange": "not_implemented",
            "key_change_verification": "first_use_pinning_and_change_blocked",
            "forward_secrecy": "not_implemented",
            "client_encrypt_decrypt": "web_android_ios_source_implemented_unverified",
            "message_delivery": if MESSAGING_ENABLED { "enabled" } else { "disabled" },
            "independent_review": "not_started"
        },
        "file_transfers": {
            "server_chunk_store": "source_implemented_unverified",
            "web_client": "source_implemented_unverified",
            "native_clients": "source_implemented_unverified",
            "media_preview": "browser_native_supported_codecs_only",
            "independent_review": "not_started"
        },
        "calls": {
            "rest_call_routes": "retired_http_tombstone_quic_moq_only",
            "control_plane": "source_implemented_unverified",
            "quic_media_transport": "source_implemented_unverified",
            "session_signaling": "source_implemented_unverified",
            "device_session_coordination": "source_implemented_unverified",
            "webtransport_listener": state
                .webtransport
                .as_ref()
                .map(|_| "listener_started_draft02_profile_browser_interop_unverified")
                .unwrap_or("unavailable_not_configured"),
            "webtransport_endpoint_binding": "signed_by_pinned_server_identity_challenge_bound_source_implemented_unverified",
            "webtransport_browser_client": "source_implemented_requires_rebuilt_wasm_browser_interop_unverified",
            "transport_keepalive": "authenticated_server_quic_ping_every_10s_idle_timeout_30s_ack_activity_refresh",
            "media_paths": "partial_client_specific_unverified",
            "mutual_media_readiness":
                "mutual_signed_declare_and_proof_required_before_connected",
            "single_seat_per_account":
                "first_answer_wins_across_devices_with_one_bounded_handoff",
            "account_call_exclusivity":
                "one_active_call_per_account_across_all_devices_freed_on_drop",
            "video_media":
                "unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio",
            "video_web_codec":
                "webcodecs_vp8_encode_decode_behind_shared_gate_unverified_hardware",
            "video_keyframe_request":
                "signed_control_kind_12_validated_at_every_hop_and_honoured_by_a_local_rekey",
            "video_media_transport":
                "sealed_media_object_wiring_source_only_unverified",
            "video_track_authorization":
                "moqt_publish_and_subscribe_authorized_before_camera_or_video_object",
            "video_answer_intent":
                "capability_driven_browser_probe_downgrade_when_unsupported",
            "call_relay_runtime":
                "reported_live_from_healthz_call_relay_not_inferred_from_configuration",
            "video_capture":
                "webcam_mediastreamtrackprocessor_source_only_unverified",
            "video_render":
                "canvas_2d_source_only_unverified",
            "video_pipeline":
                "capture_encode_seal_transport_gate_decode_render_wired_unverified_hardware",
            "video_stage":
                "one_to_one_and_group_layouts_wired_source_only_unverified_media",
            "video_frame_plane":
                "shared_core_framing_and_keyframe_gate_no_capture_no_encode_no_transport",
            "cross_client_interoperability": "not_verified",
            "call_data_persistence": "none_by_design",
            "call_media_suite_active": "v2_aes256gcm_chacha20poly1305",
            "call_media_distinct_algorithms": true,
            "call_media_suite_v2_aes256gcm_chacha20poly1305":
                "source_implemented_unverified_pending_cargo_lock_and_builds",
            "call_media_suite_negotiation": "implemented_in_shared_core_unverified",
            "call_media_migration_policy":
                serein_core::call_suite::CALL_SUITE_MIGRATION_POLICY_NAME,
            "group_from_live_call": "gated_off_group_key_cutover_transport_and_clients_pending",
            "n_party_pairwise_setup": "source_implemented_hub_gated_unverified",
            "group_room_epoch_protocol":
                "source_implemented_staged_candidate_key_grants_readiness_commit_and_pinned_fanout_unverified",
            "group_room_media_runtime":
                "source_implemented_shared_rust_bindings_and_client_controllers_pending",
            "reconnect_grace": "transport_driven_20s_unverified",
            "security_room_teardown": "per_connection_fail_closed_room_teardown_test_only",
            "congestion_control": "rfc9002_newreno_enforced",
            "send_pacing": "rfc9002_section7_7_all_senders_enforced",
            "connection_flow_control": "rfc9000_section4_enforced",
            "stream_flow_control":
                "rfc9000_section4_1_per_stream_window_and_stream_limit_enforced",
            "stateless_reset": "rfc9000_section10_3_enforced",
            "address_validation":
                "rfc9000_section8_1_2_retry_round_with_hmac_cookies_and_per_flight_dedup",
            "retry_round": "implemented_server_and_client",
            "path_migration": "rfc9000_section9_validated_server_side_migration_with_amplification_cap",
            "key_update": "rfc9001_section6_key_phase_rekey_with_aead_limits",
            "push_ringing":
                "server_decided_suppression_shared_core_nonce_only_payload_no_identifiers",
            "push_ring_delivery": state.push_transport_state,
            "push_ring_claim": "nonce_redeemed_against_authenticated_device_retry_safe",
            // What happened to wake-ups whose first send failed transiently. Counters, not
            // promises: a retry that lands is counted as delivered, an entry that outlives its
            // invitation is counted as expired and is never sent.
            "push_ring_retry": state
                .push_retry
                .try_lock()
                .map(|queue| queue.stats().document())
                .unwrap_or_else(|_| serde_json::json!({"pending": null, "unavailable": "queue busy"})),
            "push_credential_custody": "per_device_overwrite_on_register_delete_on_clear_or_410",
            // What a browser needs to subscribe: the VAPID application server key and whether
            // this deployment can sign for it at all. Null means "do not offer the switch".
            "web_push": {
                "application_server_key": state.vapid_public_key,
                "subscription_path": "/api/v1/devices/push",
                "service_worker": "/serein-sw.js",
                "wake_when": "only_while_the_tab_or_its_worker_is_alive",
            },
        }
    }))
}

/// The one list of push providers this build can store a credential for.
///
/// A provider that is not here cannot be registered at all, which is the point: the endpoint and
/// the schema have to agree, and they now read from the same place. Only the pairing test reads
/// this list at runtime — production code goes through `ProviderKind` — so a release build would
/// otherwise warn that it is unused, which is exactly the kind of warning that hides a real one.
#[allow(dead_code)]
const PUSH_PROVIDER_PLATFORMS: &[&str] = &["ios", "android", "webpush"];

/// Kept as a literal because the schema is applied with `sqlx::query`, which takes a `&str`; the
/// test below asserts it matches [`PUSH_PROVIDER_PLATFORMS`].
const DEVICE_PUSH_TOKENS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS device_push_tokens (device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, platform TEXT NOT NULL CHECK(platform IN ('ios','android','webpush')), token TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(device_id,platform))";

async fn initialize_schema(db: &PgPool) -> Result<(), sqlx::Error> {
    let statements = [
        "CREATE TABLE IF NOT EXISTS accounts (id UUID PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, password_hash TEXT NOT NULL, email_verified BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT now())",
        "CREATE TABLE IF NOT EXISTS devices (id UUID PRIMARY KEY, user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, label TEXT NOT NULL, platform TEXT NOT NULL DEFAULT 'web' CHECK(platform IN ('web','android','ios')), created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ NULL)",
        "ALTER TABLE devices ADD COLUMN IF NOT EXISTS platform TEXT NOT NULL DEFAULT 'web' CHECK(platform IN ('web','android','ios'))",
        "UPDATE devices SET platform=CASE WHEN label ILIKE '%android%' THEN 'android' WHEN label ILIKE '%ios%' OR label ILIKE '%iphone%' OR label ILIKE '%ipad%' THEN 'ios' ELSE platform END WHERE platform='web'",
        "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS main_device_id UUID NULL REFERENCES devices(id) ON DELETE SET NULL",
        "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS main_device_designated BOOLEAN NOT NULL DEFAULT FALSE",
        "CREATE TABLE IF NOT EXISTS history_sync_requests (id UUID PRIMARY KEY,user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,main_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,child_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','transferring','ready','complete','cancelled','expired')),batch_count SMALLINT NULL CHECK(batch_count BETWEEN 1 AND 128),created_at TIMESTAMPTZ NOT NULL DEFAULT now(),expires_at TIMESTAMPTZ NOT NULL DEFAULT now()+interval '24 hours',completed_at TIMESTAMPTZ NULL,CHECK(main_device_id<>child_device_id))",
        "CREATE INDEX IF NOT EXISTS history_sync_requests_main_pending ON history_sync_requests(main_device_id,status,created_at)",
        "CREATE INDEX IF NOT EXISTS history_sync_requests_child ON history_sync_requests(child_device_id,created_at DESC)",
        "CREATE TABLE IF NOT EXISTS history_sync_batches (request_id UUID NOT NULL REFERENCES history_sync_requests(id) ON DELETE CASCADE,batch_index SMALLINT NOT NULL CHECK(batch_index BETWEEN 0 AND 127),batch_count SMALLINT NOT NULL CHECK(batch_count BETWEEN 1 AND 128),ciphertext JSONB NOT NULL,digest TEXT NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),ciphertext_bytes INTEGER NOT NULL CHECK(ciphertext_bytes BETWEEN 1 AND 524288),created_at TIMESTAMPTZ NOT NULL DEFAULT now(),expires_at TIMESTAMPTZ NOT NULL DEFAULT now()+interval '24 hours',PRIMARY KEY(request_id,batch_index),CHECK(batch_index<batch_count))",
        "CREATE INDEX IF NOT EXISTS history_sync_batches_expiry ON history_sync_batches(expires_at)",
        "CREATE INDEX IF NOT EXISTS devices_by_user ON devices(user_id, created_at DESC)",
        "CREATE TABLE IF NOT EXISTS device_public_keys (device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, algorithm TEXT NOT NULL CHECK(algorithm='ECDH-P256'), public_key JSONB NOT NULL, layer2_public_key JSONB, fingerprint TEXT NOT NULL, key_version INTEGER NOT NULL DEFAULT 1 CHECK(key_version IN (1,2)), ratchet_version SMALLINT NOT NULL DEFAULT 2 CHECK(ratchet_version IN (2,3)), signing_public_key JSONB NULL, key_epoch BIGINT NOT NULL DEFAULT 1 CHECK(key_epoch>=1), previous_fingerprint TEXT NULL, rotation_proof TEXT NULL, rotation_timestamp BIGINT NULL, rotated_at TIMESTAMPTZ NULL, registered_at TIMESTAMPTZ NOT NULL DEFAULT now())",
        "ALTER TABLE device_public_keys ADD COLUMN IF NOT EXISTS layer2_public_key JSONB",
        "ALTER TABLE device_public_keys ADD COLUMN IF NOT EXISTS ratchet_version SMALLINT NOT NULL DEFAULT 2",
        "ALTER TABLE device_public_keys ADD COLUMN IF NOT EXISTS signing_public_key JSONB NULL",
        "ALTER TABLE device_public_keys ADD COLUMN IF NOT EXISTS key_epoch BIGINT NOT NULL DEFAULT 1",
        "ALTER TABLE device_public_keys ADD COLUMN IF NOT EXISTS previous_fingerprint TEXT NULL",
        "ALTER TABLE device_public_keys ADD COLUMN IF NOT EXISTS rotation_proof TEXT NULL",
        "ALTER TABLE device_public_keys ADD COLUMN IF NOT EXISTS rotation_timestamp BIGINT NULL",
        "ALTER TABLE device_public_keys ADD COLUMN IF NOT EXISTS rotated_at TIMESTAMPTZ NULL",
        "ALTER TABLE device_public_keys DROP CONSTRAINT IF EXISTS device_public_keys_key_epoch_check",
        "ALTER TABLE device_public_keys ADD CONSTRAINT device_public_keys_key_epoch_check CHECK(key_epoch>=1)",
        "ALTER TABLE device_public_keys DROP CONSTRAINT IF EXISTS device_public_keys_ratchet_version_check",
        "ALTER TABLE device_public_keys ADD CONSTRAINT device_public_keys_ratchet_version_check CHECK(ratchet_version IN (2,3))",
        "ALTER TABLE device_public_keys DROP CONSTRAINT IF EXISTS device_public_keys_key_version_check",
        "ALTER TABLE device_public_keys ADD CONSTRAINT device_public_keys_key_version_check CHECK(key_version IN (1,2))",
        "CREATE INDEX IF NOT EXISTS device_public_keys_by_user ON device_public_keys(user_id,registered_at)",
        "CREATE TABLE IF NOT EXISTS device_key_rotation_history (device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, key_epoch BIGINT NOT NULL CHECK(key_epoch>1), old_fingerprint TEXT NOT NULL, new_fingerprint TEXT NOT NULL, proof TEXT NOT NULL, rotation_timestamp BIGINT NOT NULL CHECK(rotation_timestamp>0), rotated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(device_id,key_epoch), CHECK(old_fingerprint<>new_fingerprint))",
        "CREATE INDEX IF NOT EXISTS device_key_rotation_history_lookup ON device_key_rotation_history(device_id,key_epoch DESC)",
        "CREATE TABLE IF NOT EXISTS auth_sessions (token_hash BYTEA PRIMARY KEY, user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL)",
        r#"UPDATE accounts a
            SET main_device_id=(SELECT d.id FROM devices d
                WHERE d.user_id=a.id AND d.revoked_at IS NULL
                  AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now())
                ORDER BY CASE WHEN d.platform IN ('android','ios') THEN 0 ELSE 1 END,d.created_at ASC,d.id ASC LIMIT 1),
                main_device_designated=TRUE
            WHERE NOT a.main_device_designated
              AND EXISTS(SELECT 1 FROM devices d WHERE d.user_id=a.id AND d.revoked_at IS NULL
                AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()))"#,
        r#"UPDATE accounts a
            SET main_device_id=(SELECT d.id FROM devices d
                WHERE d.user_id=a.id AND d.revoked_at IS NULL
                  AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now())
                ORDER BY CASE WHEN d.platform IN ('android','ios') THEN 0 ELSE 1 END,d.created_at ASC,d.id ASC LIMIT 1)
            WHERE a.main_device_designated AND a.main_device_id IS NOT NULL
              AND EXISTS(SELECT 1 FROM devices d WHERE d.user_id=a.id AND d.revoked_at IS NULL
                AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()))
              AND (EXISTS(SELECT 1 FROM devices m WHERE m.user_id=a.id AND m.revoked_at IS NULL AND m.platform IN ('android','ios')
                    AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=m.id AND s.user_id=m.user_id AND s.expires_at>now()))
                   OR NOT EXISTS(SELECT 1 FROM auth_sessions s JOIN devices current_main ON current_main.id=s.device_id
                    WHERE current_main.id=a.main_device_id AND current_main.user_id=a.id AND current_main.revoked_at IS NULL
                      AND s.user_id=a.id AND s.expires_at>now()))"#,
        "UPDATE history_sync_requests r SET status='cancelled' FROM accounts a WHERE a.id=r.user_id AND r.status IN ('pending','transferring','ready') AND (r.main_device_id IS DISTINCT FROM a.main_device_id OR EXISTS(SELECT 1 FROM devices d WHERE d.id IN (r.main_device_id,r.child_device_id) AND d.revoked_at IS NOT NULL))",
        "DELETE FROM history_sync_batches b USING history_sync_requests r WHERE b.request_id=r.id AND r.status='cancelled'",
        "CREATE TABLE IF NOT EXISTS account_backup_keys (user_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, key_version SMALLINT NOT NULL DEFAULT 1 CHECK(key_version=1), at_rest_version SMALLINT NOT NULL DEFAULT 2 CHECK(at_rest_version IN (1,2)), key_material BYTEA NULL CHECK(key_material IS NULL OR octet_length(key_material)=32), nonce BYTEA NULL CHECK(nonce IS NULL OR octet_length(nonce)=12), ciphertext BYTEA NULL CHECK(ciphertext IS NULL OR octet_length(ciphertext)=48), created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())",
        "ALTER TABLE account_backup_keys ADD COLUMN IF NOT EXISTS key_material BYTEA NULL",
        "ALTER TABLE account_backup_keys ALTER COLUMN nonce DROP NOT NULL",
        "ALTER TABLE account_backup_keys ALTER COLUMN ciphertext DROP NOT NULL",
        "ALTER TABLE account_backup_keys DROP CONSTRAINT IF EXISTS account_backup_keys_at_rest_version_check",
        "ALTER TABLE account_backup_keys ADD CONSTRAINT account_backup_keys_at_rest_version_check CHECK(at_rest_version IN (1,2))",
        "ALTER TABLE account_backup_keys DROP CONSTRAINT IF EXISTS account_backup_keys_key_material_check",
        "ALTER TABLE account_backup_keys ADD CONSTRAINT account_backup_keys_key_material_check CHECK(key_material IS NULL OR octet_length(key_material)=32)",
        "ALTER TABLE account_backup_keys DROP CONSTRAINT IF EXISTS account_backup_keys_storage_shape_check",
        "ALTER TABLE account_backup_keys ADD CONSTRAINT account_backup_keys_storage_shape_check CHECK((at_rest_version=1 AND key_material IS NULL AND nonce IS NOT NULL AND ciphertext IS NOT NULL) OR (at_rest_version=2 AND key_material IS NOT NULL AND nonce IS NULL AND ciphertext IS NULL))",
        "DELETE FROM auth_sessions s USING accounts a WHERE s.user_id=a.id AND a.email_verified=FALSE",
        "CREATE TABLE IF NOT EXISTS email_verification_challenges (user_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, code_hash TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, resend_after TIMESTAMPTZ NOT NULL, attempt_count SMALLINT NOT NULL DEFAULT 0, send_count SMALLINT NOT NULL DEFAULT 1, window_started_at TIMESTAMPTZ NOT NULL DEFAULT now())",
        "CREATE INDEX IF NOT EXISTS auth_sessions_by_user ON auth_sessions(user_id, expires_at)",
        "CREATE TABLE IF NOT EXISTS contacts (owner_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, contact_id UUID NOT NULL, contact_display_name TEXT NOT NULL DEFAULT 'Deleted User', deleted_at TIMESTAMPTZ NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(owner_id, contact_id), CHECK(owner_id <> contact_id))",
        "ALTER TABLE contacts DROP CONSTRAINT IF EXISTS contacts_contact_id_fkey",
        "ALTER TABLE contacts ADD COLUMN IF NOT EXISTS contact_display_name TEXT",
        "ALTER TABLE contacts ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ NULL",
        "UPDATE contacts c SET contact_display_name=a.display_name FROM accounts a WHERE a.id=c.contact_id AND c.contact_display_name IS NULL",
        "UPDATE contacts SET contact_display_name='Deleted User' WHERE contact_display_name IS NULL",
        "ALTER TABLE contacts ALTER COLUMN contact_display_name SET DEFAULT 'Deleted User'",
        "ALTER TABLE contacts ALTER COLUMN contact_display_name SET NOT NULL",
        "CREATE INDEX IF NOT EXISTS contacts_by_deleted_peer ON contacts(owner_id,contact_id,deleted_at)",
        "CREATE TABLE IF NOT EXISTS contact_requests (id UUID PRIMARY KEY, sender_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, recipient_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL DEFAULT (now()+interval '30 days'), UNIQUE(sender_id,recipient_id), CHECK(sender_id<>recipient_id))",
        "ALTER TABLE contact_requests ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NOT NULL DEFAULT (now()+interval '30 days')",
        "CREATE INDEX IF NOT EXISTS contact_requests_incoming_expiry ON contact_requests(recipient_id,expires_at,created_at DESC)",
        "CREATE TABLE IF NOT EXISTS account_action_limits (user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, action TEXT NOT NULL, window_started_at TIMESTAMPTZ NOT NULL DEFAULT now(), attempt_count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(user_id,action))",
        "CREATE TABLE IF NOT EXISTS user_blocks (owner_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, blocked_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(owner_id,blocked_user_id), CHECK(owner_id<>blocked_user_id))",
        "CREATE TABLE IF NOT EXISTS user_settings (user_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, settings JSONB NOT NULL DEFAULT '{}'::jsonb, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())",
        "CREATE TABLE IF NOT EXISTS queued_ciphertexts (id UUID NOT NULL, sender_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, recipient_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, payload JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), delivered_at TIMESTAMPTZ NULL, PRIMARY KEY(recipient_device_id, id))",
        "ALTER TABLE queued_ciphertexts ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ NULL",
        "CREATE INDEX IF NOT EXISTS queued_ciphertexts_delivery ON queued_ciphertexts(recipient_device_id, delivered_at, created_at, id)",
        "CREATE INDEX IF NOT EXISTS queued_ciphertexts_created_at ON queued_ciphertexts(created_at)",
        "CREATE INDEX IF NOT EXISTS queued_ciphertexts_delivered_cleanup ON queued_ciphertexts(delivered_at,recipient_device_id,id) WHERE delivered_at IS NOT NULL",
        "CREATE TABLE IF NOT EXISTS message_receipts (message_id UUID NOT NULL, sender_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, sender_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, recipient_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, recipient_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, accepted_at TIMESTAMPTZ NOT NULL DEFAULT now(), delivered_at TIMESTAMPTZ NULL, read_at TIMESTAMPTZ NULL, expired_at TIMESTAMPTZ NULL, PRIMARY KEY(message_id,recipient_device_id), CHECK(read_at IS NULL OR delivered_at IS NOT NULL), CHECK(expired_at IS NULL OR delivered_at IS NULL))",
        "CREATE TABLE IF NOT EXISTS message_deletion_tombstones (message_id UUID NOT NULL, target_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, actor_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, sender_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, recipient_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, scope TEXT NOT NULL CHECK(scope IN ('me','everyone')), transfer_ids UUID[] NOT NULL DEFAULT '{}', deleted_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL DEFAULT now()+interval '90 days', PRIMARY KEY(message_id,target_user_id), CHECK(target_user_id=sender_user_id OR target_user_id=recipient_user_id))",
        "CREATE INDEX IF NOT EXISTS message_deletion_tombstones_target_cursor ON message_deletion_tombstones(target_user_id,deleted_at,message_id)",
        "CREATE INDEX IF NOT EXISTS message_deletion_tombstones_expiry ON message_deletion_tombstones(expires_at)",
        // Push tokens. This is delivery custody, not a call record: one row per device and
        // platform, overwritten on every registration, gone when the device clears it or the
        // provider says the token is dead. It stores no call id, no caller and no invitation.
        // The allowed providers are interpolated from the one list below, so adding a provider
        // cannot leave a table behind that silently rejects it.
        DEVICE_PUSH_TOKENS_SCHEMA,
        // Installations created before `webpush` existed carry the old, narrower CHECK. Widening
        // only ever adds a value, so this is safe to run on every start.
        "ALTER TABLE device_push_tokens DROP CONSTRAINT IF EXISTS device_push_tokens_platform_check, ADD CONSTRAINT device_push_tokens_platform_check CHECK(platform IN ('ios','android','webpush'))",
        "ALTER TABLE message_receipts ADD COLUMN IF NOT EXISTS expired_at TIMESTAMPTZ NULL",
        "ALTER TABLE message_receipts DROP CONSTRAINT IF EXISTS message_receipts_terminal_state_check",
        "ALTER TABLE message_receipts ADD CONSTRAINT message_receipts_terminal_state_check CHECK(expired_at IS NULL OR delivered_at IS NULL)",
        "CREATE INDEX IF NOT EXISTS message_receipts_expired_recipient_cursor ON message_receipts(recipient_user_id,recipient_device_id,expired_at,message_id) WHERE expired_at IS NOT NULL",
        "CREATE INDEX IF NOT EXISTS message_receipts_expired_cleanup ON message_receipts(expired_at) WHERE expired_at IS NOT NULL",
        "CREATE INDEX IF NOT EXISTS message_receipts_sender_message ON message_receipts(sender_user_id,message_id)",
        "CREATE INDEX IF NOT EXISTS message_receipts_recipient_message ON message_receipts(recipient_user_id,message_id)",
        "INSERT INTO message_receipts(message_id,sender_user_id,sender_device_id,recipient_user_id,recipient_device_id,accepted_at,delivered_at) SELECT q.id,sd.user_id,q.sender_device_id,rd.user_id,q.recipient_device_id,q.created_at,q.delivered_at FROM queued_ciphertexts q JOIN devices sd ON sd.id=q.sender_device_id JOIN devices rd ON rd.id=q.recipient_device_id ON CONFLICT(message_id,recipient_device_id) DO NOTHING",
        "CREATE TABLE IF NOT EXISTS encrypted_transfers (id UUID PRIMARY KEY, sender_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, sender_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, recipient_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, chunk_count INTEGER NOT NULL CHECK(chunk_count BETWEEN 1 AND 512), chunk_crypto_version SMALLINT NOT NULL DEFAULT 1 CHECK(chunk_crypto_version IN (1,2)), total_ciphertext_bytes BIGINT NOT NULL CHECK(total_ciphertext_bytes BETWEEN 1 AND 67108864), created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL, ready_at TIMESTAMPTZ NULL)",
        "ALTER TABLE encrypted_transfers ADD COLUMN IF NOT EXISTS chunk_crypto_version SMALLINT NOT NULL DEFAULT 1",
        "ALTER TABLE encrypted_transfers DROP CONSTRAINT IF EXISTS encrypted_transfers_chunk_crypto_version_check",
        "ALTER TABLE encrypted_transfers ADD CONSTRAINT encrypted_transfers_chunk_crypto_version_check CHECK(chunk_crypto_version IN (1,2))",
        "CREATE TABLE IF NOT EXISTS encrypted_transfer_device_envelopes (transfer_id UUID NOT NULL REFERENCES encrypted_transfers(id) ON DELETE CASCADE, target_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE, target_user_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, iv TEXT NOT NULL, ciphertext TEXT NOT NULL, crypto_version SMALLINT NOT NULL DEFAULT 1, acknowledged_at TIMESTAMPTZ NULL, PRIMARY KEY(transfer_id,target_device_id))",
        "ALTER TABLE encrypted_transfer_device_envelopes ADD COLUMN IF NOT EXISTS crypto_version SMALLINT NOT NULL DEFAULT 1",
        "CREATE TABLE IF NOT EXISTS encrypted_transfer_chunks (transfer_id UUID NOT NULL REFERENCES encrypted_transfers(id) ON DELETE CASCADE, chunk_index INTEGER NOT NULL CHECK(chunk_index >= 0), ciphertext BYTEA NOT NULL, sha256 BYTEA NOT NULL CHECK(octet_length(sha256)=32), created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(transfer_id,chunk_index))",
        "CREATE INDEX IF NOT EXISTS encrypted_transfers_sender_expiry ON encrypted_transfers(sender_user_id,expires_at)",
        "CREATE INDEX IF NOT EXISTS encrypted_transfers_recipient_expiry ON encrypted_transfers(recipient_user_id,expires_at)",
        "CREATE INDEX IF NOT EXISTS encrypted_transfers_expiry ON encrypted_transfers(expires_at)",
        "CREATE INDEX IF NOT EXISTS encrypted_transfers_sender_device ON encrypted_transfers(sender_device_id,expires_at)",

        "CREATE INDEX IF NOT EXISTS encrypted_transfer_envelopes_device ON encrypted_transfer_device_envelopes(target_device_id,transfer_id)",
        "CREATE INDEX IF NOT EXISTS encrypted_transfer_chunks_by_transfer ON encrypted_transfer_chunks(transfer_id,chunk_index)",
    ];
    for statement in statements {
        sqlx::query(statement).execute(db).await?;
    }
    Ok(())
}
fn normalize_web_origin(raw: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|_| "ALLOWED_WEB_ORIGINS entries must be valid origins".to_owned())?;
    let host = url
        .host_str()
        .ok_or_else(|| "ALLOWED_WEB_ORIGINS entries must include a host".to_owned())?;
    let local_http =
        url.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    if !(url.scheme() == "https" || local_http)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("ALLOWED_WEB_ORIGINS must contain HTTPS origins (HTTP only for localhost), without paths or credentials".into());
    }
    Ok(url.origin().ascii_serialization())
}

fn parse_web_origins(raw: &str) -> Result<Vec<String>, String> {
    let origins = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(normalize_web_origin)
        .collect::<Result<Vec<_>, _>>()?;
    if origins.is_empty() {
        return Err("ALLOWED_WEB_ORIGINS must contain at least one trusted origin".into());
    }
    let mut unique = Vec::with_capacity(origins.len());
    for origin in origins {
        if !unique.contains(&origin) {
            unique.push(origin);
        }
    }
    Ok(unique)
}

async fn security_headers(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let private_lookup = request.uri().path() == "/api/v1/contact-lookup";
    if let Some(origin) = request.headers().get(header::ORIGIN) {
        let allowed = origin
            .to_str()
            .ok()
            .and_then(|value| normalize_web_origin(value).ok())
            .is_some_and(|origin| {
                state
                    .allowed_origins
                    .iter()
                    .any(|allowed| allowed == &origin)
            });
        if !allowed {
            warn!(
                received_origin = ?origin.to_str().ok(),
                path = %request.uri().path(),
                "rejected request from an origin not listed in ALLOWED_WEB_ORIGINS"
            );
            return api_error(StatusCode::FORBIDDEN, "request origin is not allowed");
        }
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert("content-security-policy",HeaderValue::from_static("default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://nekos.best; font-src 'self' data:; connect-src 'self' https: wss:; media-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    if private_lookup {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(self), microphone=(self), geolocation=()"),
    );
    if state.cookie_secure {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}

async fn log_server_error_responses(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let response = next.run(request).await;
    let status = response.status();
    if status.is_server_error() {
        // Never log URI paths, query strings, headers, bodies, account IDs, or call IDs.
        warn!(method=%method, status=%status.as_u16(), "HTTP request returned server error");
    }
    response
}

fn api_error(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        Json(ErrorBody {
            error: message.into(),
        }),
    )
        .into_response()
}
fn verification_response(
    status: StatusCode,
    email: &str,
    message: &'static str,
    delivery: &'static str,
) -> Response {
    (status,Json(serde_json::json!({"error":message,"verification":{"required":true,"verified":false,"email":email,"delivery":delivery,"purpose":"email"}}))).into_response()
}
fn verification_login_response(
    email: &str,
    message: &'static str,
    delivery: &'static str,
) -> Response {
    (StatusCode::FORBIDDEN,Json(serde_json::json!({"error":message,"verification":{"required":true,"verified":false,"email":email,"delivery":delivery,"purpose":"login"}}))).into_response()
}
fn resend_cooldown_response(seconds: u64) -> Response {
    let retry = seconds.clamp(1, OTP_RESEND_COOLDOWN_SECONDS);
    let mut response=(StatusCode::TOO_MANY_REQUESTS,Json(serde_json::json!({"error":"please wait before requesting another code","retry_after_seconds":retry}))).into_response();
    if let Ok(value) = HeaderValue::try_from(retry.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}
fn resend_accepted_response() -> Response {
    let retry = OTP_RESEND_COOLDOWN_SECONDS;
    let mut response=(StatusCode::ACCEPTED,Json(serde_json::json!({"message":"If the account exists, a code may be sent.","retry_after_seconds":retry}))).into_response();
    if let Ok(value) = HeaderValue::try_from(retry.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}
fn account_unique_conflict(constraint: Option<&str>) -> Option<&'static str> {
    match constraint {
        Some("accounts_username_key") => {
            Some("That username is already taken. Choose another username.")
        }
        Some("accounts_email_key") => {
            Some("That email address is already registered. Sign in or use another email.")
        }
        _ => None,
    }
}
fn normalise_username(value: &str) -> String {
    serein_core::normalize_username(value)
}
fn normalize_device_platform(value: Option<&str>, label: &str) -> Option<&'static str> {
    if let Some(platform) = value {
        match platform.trim().to_ascii_lowercase().as_str() {
            "web" => Some("web"),
            "android" => Some("android"),
            "ios" => Some("ios"),
            _ => None,
        }
    } else {
        let label = label.to_ascii_lowercase();
        if label.contains("android") {
            Some("android")
        } else if label.contains("ios") || label.contains("iphone") || label.contains("ipad") {
            Some("ios")
        } else {
            Some("web")
        }
    }
}
fn history_page_limit(requested: Option<i64>) -> i64 {
    serein_core::history_page_limit(requested)
}
fn valid_ciphertext_parts(iv: &str, ciphertext: &str) -> bool {
    serein_core::valid_ciphertext_parts(iv, ciphertext)
}
fn valid_theme(value: &str) -> bool {
    serein_core::valid_theme(value)
}
fn valid_font_scale(value: &str) -> bool {
    serein_core::valid_font_scale(value)
}
fn valid_username(value: &str) -> bool {
    serein_core::valid_username(value)
}
fn valid_email(value: &str) -> bool {
    serein_core::valid_email(value)
}
fn registration_password_requirements(password: &str) -> [bool; 5] {
    serein_core::registration_password_requirements(password)
}
fn cookie_value(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find_map(|(k, v)| (k == COOKIE_NAME && !v.is_empty()).then(|| v.to_string()))
}
fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}
fn valid_session_token(token: &str) -> bool {
    if token.len() != 43 {
        return false;
    }
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(token) else {
        return false;
    };
    let decoded = Zeroizing::new(decoded);
    decoded.len() == 32 && URL_SAFE_NO_PAD.encode(decoded.as_slice()) == token
}
fn new_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn append_cookie(response: &mut Response, cookie: String) {
    if let Ok(value) = HeaderValue::from_bytes(cookie.as_bytes()) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}
fn attach_session_cookie(response: &mut Response, token: &str, secure: bool) {
    let s = if secure { "; Secure" } else { "" };
    append_cookie(
        response,
        format!(
            "{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{s}",
            SESSION_SECONDS
        ),
    );
}
fn clear_session_cookie(response: &mut Response, secure: bool) {
    let s = if secure { "; Secure" } else { "" };
    append_cookie(
        response,
        format!("{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{s}"),
    );
}
async fn authenticate_session_token(
    db: &PgPool,
    token: &str,
) -> Result<Option<AuthContext>, sqlx::Error> {
    if !valid_session_token(token) {
        return Ok(None);
    }
    let hash = token_hash(token);
    let row=sqlx::query_as::<_,(Uuid,String,String,String,bool,Uuid,String,Vec<u8>)>("SELECT a.id,a.username,a.email,a.display_name,a.email_verified,d.id,d.label,s.token_hash FROM auth_sessions s JOIN accounts a ON a.id=s.user_id JOIN devices d ON d.id=s.device_id WHERE s.token_hash=$1 AND s.expires_at>now() AND d.revoked_at IS NULL AND a.email_verified=TRUE").bind(&hash).fetch_optional(db).await?;
    Ok(row.map(
        |(
            user_id,
            username,
            email,
            display_name,
            email_verified,
            device_id,
            device_name,
            session_hash,
        )| AuthContext {
            user_id,
            username,
            email,
            display_name,
            email_verified,
            device_id,
            device_name,
            session_hash,
        },
    ))
}
async fn authenticate(
    db: &PgPool,
    headers: &HeaderMap,
) -> Result<Option<AuthContext>, sqlx::Error> {
    let Some(token) = cookie_value(headers) else {
        return Ok(None);
    };
    authenticate_session_token(db, &token).await
}
fn quic_setup_session_token(
    setup: &serein_core::quic::moqt::SetupMessage,
) -> Option<Zeroizing<String>> {
    use serein_core::quic::moqt::{
        SetupValue, SETUP_OPTION_AUTHORIZATION_TOKEN, SETUP_OPTION_PATH,
    };
    let mut tokens = setup
        .options
        .iter()
        .filter(|option| option.option_type == SETUP_OPTION_AUTHORIZATION_TOKEN);
    let option = tokens.next()?;
    if tokens.next().is_some() {
        return None;
    }
    let SetupValue::Bytes(bytes) = &option.value else {
        return None;
    };
    if bytes.len() != 43 || !bytes.is_ascii() {
        return None;
    }
    let token = Zeroizing::new(String::from_utf8(bytes.clone()).ok()?);
    if !valid_session_token(&token) {
        return None;
    }
    let mut paths = setup
        .options
        .iter()
        .filter(|option| option.option_type == SETUP_OPTION_PATH);
    let path = paths.next()?;
    if paths.next().is_some() {
        return None;
    }
    let SetupValue::Bytes(path) = &path.value else {
        return None;
    };
    if path == b"/serein/calls/v1" {
        Some(token)
    } else {
        None
    }
}
fn take_quic_setup_session_token(
    event: &mut quic_server::QuicServerEvent,
) -> Option<Option<Zeroizing<String>>> {
    for control in &mut event.moqt_events {
        let quic_moq::MoqtAdapterEvent::Session(serein_core::quic::moqt::SessionEvent::PeerSetup(
            setup,
        )) = control
        else {
            continue;
        };
        let token = quic_setup_session_token(setup);
        for option in &mut setup.options {
            if option.option_type == serein_core::quic::moqt::SETUP_OPTION_AUTHORIZATION_TOKEN {
                if let serein_core::quic::moqt::SetupValue::Bytes(bytes) = &mut option.value {
                    bytes.zeroize();
                }
            }
        }
        return Some(token);
    }
    None
}
fn decode_call_create_request(body: &[u8]) -> Option<(MediaMode, Vec<Uuid>)> {
    if body.len() < 19 || body[0] != 1 {
        return None;
    }
    let mode = match body[1] {
        1 => MediaMode::Audio,
        2 => MediaMode::Video,
        _ => return None,
    };
    let count = body[2] as usize;
    if !(1..call_hub::MAX_CALL_PARTICIPANTS).contains(&count) || body.len() != 3 + count * 16 {
        return None;
    }
    let mut recipients = Vec::with_capacity(count);
    for chunk in body[3..].chunks_exact(16) {
        let recipient = Uuid::from_slice(chunk).ok()?;
        if recipient.is_nil() || recipients.last().is_some_and(|prior| *prior >= recipient) {
            return None;
        }
        recipients.push(recipient);
    }
    Some((mode, recipients))
}

async fn active_quic_device_owner(
    db: &PgPool,
    device_id: Uuid,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>("SELECT d.user_id FROM devices d JOIN accounts a ON a.id=d.user_id AND a.email_verified=TRUE WHERE d.id=$1 AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now())")
        .bind(device_id).fetch_optional(db).await
}

async fn active_quic_signing_key(
    db: &PgPool,
    user_id: Uuid,
    device_id: Uuid,
) -> Result<Option<P256PublicJwk>, sqlx::Error> {
    let value = sqlx::query_scalar::<_, Value>("SELECT k.signing_public_key FROM devices d JOIN device_public_keys k ON k.device_id=d.id AND k.user_id=d.user_id JOIN accounts a ON a.id=d.user_id AND a.email_verified=TRUE WHERE d.id=$1 AND d.user_id=$2 AND d.revoked_at IS NULL AND k.signing_public_key IS NOT NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now())")
        .bind(device_id).bind(user_id).fetch_optional(db).await?;
    Ok(value.and_then(|value| serde_json::from_value(value).ok()))
}

fn canonical_call_media_track(
    track: &serein_core::quic::moqt::FullTrackName,
) -> Option<AuthorizedCallTrack> {
    let shared = serein_core::call_track::CallTrack::from_full_track_name(track).ok()?;
    let media_mode = match shared.media_kind {
        serein_core::call_track::CallMediaKind::Audio => MediaMode::Audio,
        serein_core::call_track::CallMediaKind::Video => MediaMode::Video,
    };
    Some(AuthorizedCallTrack {
        call_id: Uuid::from_bytes(shared.call_id),
        membership_epoch: shared.membership_epoch,
        sender_device_id: Uuid::from_bytes(shared.sender_device_id),
        media_mode,
    })
}

fn canonical_room_media_track(
    track: &serein_core::quic::moqt::FullTrackName,
) -> Option<AuthorizedRoomTrack> {
    let shared = serein_core::call_track::RoomCallTrack::from_full_track_name(track).ok()?;
    Some(AuthorizedRoomTrack {
        call_id: Uuid::from_bytes(shared.call_id),
        membership_epoch: shared.membership_epoch,
        sender_device_id: Uuid::from_bytes(shared.sender_device_id),
        media_kind: match shared.media_kind {
            serein_core::call_track::CallMediaKind::Audio => 1,
            serein_core::call_track::CallMediaKind::Video => 2,
        },
        codec_profile: shared.codec_profile,
    })
}

async fn authorize_quic_room_track<D: QuicCallMediaDirectory>(
    call_hub: &CallHub,
    directory: &D,
    user_id: Uuid,
    device_id: Uuid,
    track: &serein_core::quic::moqt::FullTrackName,
    publish: bool,
) -> Result<AuthorizedRoomTrack, ()> {
    let route = canonical_room_media_track(track).ok_or(())?;
    call_hub
        .room_track_authorized(
            route.call_id,
            user_id,
            device_id,
            *route.call_id.as_bytes(),
            route.membership_epoch,
            *route.sender_device_id.as_bytes(),
            route.media_kind,
            route.codec_profile,
            publish,
        )
        .map_err(|_| ())?;
    let context = call_hub.active_media_call(route.call_id).map_err(|_| ())?;
    if context.room_tip.is_none()
        || context.membership_epoch != route.membership_epoch
        || (context.media_mode == MediaMode::Audio && route.media_kind == 2)
        || context
            .joined_members
            .iter()
            .find(|(_, device)| *device == route.sender_device_id)
            .map(|(sender, _)| *sender)
            .is_none()
    {
        return Err(());
    }
    let expected_sender = context
        .joined_members
        .iter()
        .find(|(_, device)| *device == route.sender_device_id)
        .map(|(sender, _)| *sender)
        .ok_or(())?;
    if directory
        .active_device_owner(route.sender_device_id)
        .await?
        != Some(expected_sender)
        || !directory.call_roster_authorized(route.call_id).await?
    {
        return Err(());
    }
    Ok(route)
}

#[cfg(test)]
fn make_call_media_track(
    track: AuthorizedCallTrack,
) -> Result<serein_core::quic::moqt::FullTrackName, ()> {
    let media_kind = match track.media_mode {
        MediaMode::Audio => serein_core::call_track::CallMediaKind::Audio,
        MediaMode::Video => serein_core::call_track::CallMediaKind::Video,
    };
    serein_core::call_track::CallTrack::new(
        *track.call_id.as_bytes(),
        track.membership_epoch,
        *track.sender_device_id.as_bytes(),
        media_kind,
    )
    .and_then(|shared| shared.to_full_track_name())
    .map_err(|_| ())
}

async fn authorize_quic_call_track<D: QuicCallMediaDirectory>(
    call_hub: &CallHub,
    directory: &D,
    user_id: Uuid,
    device_id: Uuid,
    track: &serein_core::quic::moqt::FullTrackName,
    publish: bool,
) -> Result<AuthorizedCallTrack, ()> {
    let route = canonical_call_media_track(track).ok_or(())?;
    let context = call_hub.active_media_call(route.call_id).map_err(|_| ())?;
    // Once a room epoch commits, only the sender-key room tracks are valid;
    // the recipient-bound 1:1 tracks are retired even if the room shrinks to two.
    if context.room_required
        || context.membership_epoch != route.membership_epoch
        || (context.media_mode == MediaMode::Audio && route.media_mode == MediaMode::Video)
        || !context.joined_members.contains(&(user_id, device_id))
        || !context
            .joined_members
            .iter()
            .any(|(_, member_device)| *member_device == route.sender_device_id)
        || (publish && route.sender_device_id != device_id)
        || (!publish && route.sender_device_id == device_id)
        || directory
            .active_device_owner(route.sender_device_id)
            .await?
            != Some(
                context
                    .joined_members
                    .iter()
                    .find(|(_, member_device)| *member_device == route.sender_device_id)
                    .ok_or(())?
                    .0,
            )
        || !directory.call_roster_authorized(route.call_id).await?
    {
        return Err(());
    }
    Ok(route)
}

fn quic_request_error(error_code: u64, reason: &str) -> serein_core::quic::moqt::RequestResponse {
    serein_core::quic::moqt::RequestResponse::Error(
        serein_core::quic::moqt::RequestErrorMessage::new(error_code, 0, reason.to_owned())
            .expect("fixed request-error reason is bounded"),
    )
}

async fn authorize_quic_moqt_request<D: QuicCallMediaDirectory>(
    call_hub: &CallHub,
    directory: &D,
    (user_id, device_id): (Uuid, Uuid),
    connection_id: &[u8],
    request: quic_moq::MoqtRequest,
    connections: &QuicCallConnections,
    media_sessions: &mut HashMap<Vec<u8>, QuicCallMediaSession>,
) -> serein_core::quic::moqt::RequestResponse {
    use serein_core::quic::moqt::{RequestOkMessage, RequestResponse, SubscribeOkMessage};
    // Track aliases belong to a specific volatile room epoch. Reclaim ended or
    // superseded routes before allocating a new alias on a persistent transport.
    for session in media_sessions.values_mut() {
        session.published_aliases.retain(|_, route| {
            call_hub.call_epoch(route.call_id).ok() == Some(route.membership_epoch)
        });
        session.subscribed_aliases.retain(|_, route| {
            call_hub.call_epoch(route.call_id).ok() == Some(route.membership_epoch)
        });
        session.published_room_aliases.retain(|_, route| {
            call_hub.call_epoch(route.call_id).ok() == Some(route.membership_epoch)
        });
        session.subscribed_room_aliases.retain(|_, route| {
            call_hub.call_epoch(route.call_id).ok() == Some(route.membership_epoch)
        });
        session.published_object_high_water.retain(|alias, _| {
            session.published_aliases.contains_key(alias)
                || session.published_room_aliases.contains_key(alias)
        });
        session
            .packet_reassemblers
            .retain(|alias, _| session.published_aliases.contains_key(alias));
        session
            .room_packet_reassemblers
            .retain(|alias, _| session.published_room_aliases.contains_key(alias));
        session
            .next_subscriber_object_id
            .retain(|alias, _| session.subscribed_aliases.contains_key(alias));
        session
            .next_room_subscriber_object_id
            .retain(|alias, _| session.subscribed_room_aliases.contains_key(alias));
    }
    match request {
        quic_moq::MoqtRequest::Publish(message) => {
            if !message.parameters.is_empty() || !message.properties.is_empty() {
                return quic_request_error(3, "unsupported publish parameters");
            }
            if message
                .track
                .namespace
                .get(1)
                .is_some_and(|field| field.as_slice() == b"rooms")
            {
                let Ok(route) = authorize_quic_room_track(
                    call_hub,
                    directory,
                    user_id,
                    device_id,
                    &message.track,
                    true,
                )
                .await
                else {
                    return quic_request_error(1, "request is not authorized");
                };
                let duplicate_track = connections.get(&device_id).is_some_and(|(_, sessions)| {
                    sessions.keys().any(|publisher_connection| {
                        media_sessions
                            .get(publisher_connection)
                            .is_some_and(|session| {
                                session
                                    .published_room_aliases
                                    .values()
                                    .any(|published| *published == route)
                            })
                    })
                });
                let session = media_sessions.entry(connection_id.to_vec()).or_default();
                if duplicate_track
                    || session.total_alias_count() >= MAX_QUIC_CALL_MEDIA_ALIASES_PER_SESSION
                    || !session.publisher_alias_is_free(message.track_alias)
                {
                    return quic_request_error(1, "request is not authorized");
                }
                session
                    .published_room_aliases
                    .insert(message.track_alias, route);
                session
                    .room_packet_reassemblers
                    .entry(message.track_alias)
                    .or_default();
                return RequestResponse::PublishOk(RequestOkMessage {
                    parameters: vec![],
                    properties: vec![],
                });
            }
            let Ok(route) = authorize_quic_call_track(
                call_hub,
                directory,
                user_id,
                device_id,
                &message.track,
                true,
            )
            .await
            else {
                return quic_request_error(1, "request is not authorized");
            };
            let duplicate_track = connections.get(&device_id).is_some_and(|(_, sessions)| {
                sessions.keys().any(|publisher_connection| {
                    media_sessions
                        .get(publisher_connection)
                        .is_some_and(|session| {
                            session
                                .published_aliases
                                .values()
                                .any(|published| *published == route)
                        })
                })
            });
            let session = media_sessions.entry(connection_id.to_vec()).or_default();
            if duplicate_track
                || session.total_alias_count() >= MAX_QUIC_CALL_MEDIA_ALIASES_PER_SESSION
                || !session.publisher_alias_is_free(message.track_alias)
            {
                return quic_request_error(1, "request is not authorized");
            }
            session.published_aliases.insert(message.track_alias, route);
            session
                .packet_reassemblers
                .entry(message.track_alias)
                .or_default();
            RequestResponse::PublishOk(RequestOkMessage {
                parameters: vec![],
                properties: vec![],
            })
        }
        quic_moq::MoqtRequest::Subscribe(message) => {
            if !message.parameters.is_empty() {
                return quic_request_error(3, "unsupported subscription parameters");
            }
            if message
                .track
                .namespace
                .get(1)
                .is_some_and(|field| field.as_slice() == b"rooms")
            {
                let Ok(route) = authorize_quic_room_track(
                    call_hub,
                    directory,
                    user_id,
                    device_id,
                    &message.track,
                    false,
                )
                .await
                else {
                    return quic_request_error(1, "request is not authorized");
                };
                let session = media_sessions.entry(connection_id.to_vec()).or_default();
                if let Some((alias, _)) = session
                    .subscribed_room_aliases
                    .iter()
                    .find(|(_, subscribed)| **subscribed == route)
                {
                    return RequestResponse::SubscribeOk(SubscribeOkMessage {
                        track_alias: *alias,
                        parameters: vec![],
                        properties: vec![],
                    });
                }
                let Some(alias) = session.allocate_subscriber_alias() else {
                    return quic_request_error(9, "subscription capacity exceeded");
                };
                session.subscribed_room_aliases.insert(alias, route);
                session.next_room_subscriber_object_id.insert(alias, 0);
                return RequestResponse::SubscribeOk(SubscribeOkMessage {
                    track_alias: alias,
                    parameters: vec![],
                    properties: vec![],
                });
            }
            let Ok(route) = authorize_quic_call_track(
                call_hub,
                directory,
                user_id,
                device_id,
                &message.track,
                false,
            )
            .await
            else {
                return quic_request_error(1, "request is not authorized");
            };
            // The roster and route have already been authorized above. Reserve the
            // subscription even if the peer has not published yet: publication and
            // subscription are independent asynchronous operations on all clients.
            let session = media_sessions.entry(connection_id.to_vec()).or_default();
            // Subscribing twice to the same authorized track is not an error: the caller already
            // holds that subscription, so the answer is the alias it can use. Refusing here would
            // make a page that resubscribes (or a retry after a lost response) look unauthorized
            // and drive it into a retry loop that can never succeed.
            if let Some((alias, _)) = session
                .subscribed_aliases
                .iter()
                .find(|(_, subscribed)| **subscribed == route)
            {
                return RequestResponse::SubscribeOk(SubscribeOkMessage {
                    track_alias: *alias,
                    parameters: vec![],
                    properties: vec![],
                });
            }
            let Some(alias) = session.allocate_subscriber_alias() else {
                return quic_request_error(9, "subscription capacity exceeded");
            };
            session.subscribed_aliases.insert(alias, route);
            session.next_subscriber_object_id.insert(alias, 0);
            RequestResponse::SubscribeOk(SubscribeOkMessage {
                track_alias: alias,
                parameters: vec![],
                properties: vec![],
            })
        }
    }
}

/// Everything the QUIC call plane asks the account directory, in one place.
///
/// Track authorization and object relay used to call `sqlx` directly, which meant the media
/// path could not be exercised without a live PostgreSQL database — the one thing a call most
/// needs proven. The production implementation is `PgCallMediaDirectory`; a test supplies an
/// in-memory one, and only these read-only questions are ever asked: no call, presence, media
/// or key state is written.
trait QuicCallMediaDirectory: Sync {
    async fn active_device_owner(&self, device_id: Uuid) -> Result<Option<Uuid>, ()>;
    async fn call_roster_authorized(&self, call_id: Uuid) -> Result<bool, ()>;
}

struct PgCallMediaDirectory<'a> {
    db: &'a PgPool,
    call_hub: &'a CallHub,
}

impl QuicCallMediaDirectory for PgCallMediaDirectory<'_> {
    async fn active_device_owner(&self, device_id: Uuid) -> Result<Option<Uuid>, ()> {
        active_quic_device_owner(self.db, device_id)
            .await
            .map_err(|_| ())
    }

    /// The roster comes from the hub's own membership; the relationship check comes from
    /// the contact table. Media is only authorized while every member is still a live,
    /// unblocked contact of the caller — the same rule the control plane already applies.
    async fn call_roster_authorized(&self, call_id: Uuid) -> Result<bool, ()> {
        let pairs = self.call_hub.authorization_pairs(call_id).map_err(|_| ())?;
        for (inviter, member) in pairs {
            let authorized = sqlx::query_scalar::<_, i64>("SELECT COUNT(*)::bigint FROM contacts c WHERE c.owner_id=$1 AND c.contact_id=$2 AND c.deleted_at IS NULL AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.owner_id=$1 AND b.blocked_user_id=c.contact_id) OR (b.owner_id=c.contact_id AND b.blocked_user_id=$1))")
                .bind(inviter)
                .bind(member)
                .fetch_one(self.db)
                .await
                .map_err(|_| ())?;
            if authorized != 1 {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Binding name of the trait method, kept for the read-only source assertions in tests.
#[allow(dead_code)]
const CALL_MEDIA_DIRECTORY_ROSTER_METHOD: &str = "call_roster_authorized";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ValidatedCallMediaObject {
    frame: call_hub::MediaFrameRoute,
    fragmented: bool,
}

fn validate_quic_media_object(
    object: &serein_core::quic::moqt_datagram::ObjectDatagram,
    track: AuthorizedCallTrack,
    authenticated_sender_device: Uuid,
) -> Option<ValidatedCallMediaObject> {
    if object.payload.len() > MAX_QUIC_CALL_MEDIA_OBJECT_PAYLOAD_BYTES
        || object.status.is_some()
        || object.properties.is_some()
        || object.end_of_group
        || object.group_id != track.membership_epoch
    {
        return None;
    }
    // The declared track is the relay's own routing identity in clear text. It is not trusted
    // for routing (the published alias already decided that): it must match the authorized
    // track and the fragment's authenticated header, so a publisher cannot label one track as
    // another and have the far endpoint decode it into the wrong pipeline.
    let (declared, fragment_bytes) =
        serein_core::call_packet::decode_media_object(&object.payload).ok()?;
    if declared != media_object_track(track) {
        return None;
    }
    let fragment = serein_core::call_packet::parse_fragment(fragment_bytes).ok()?;
    let frame = call_hub::parse_media_frame_header(fragment.frame_header)?;
    let expected_object_id = fragment.object_id()?;
    if object.object_id != Some(expected_object_id)
        || frame.call_id != track.call_id
        || frame.sender_device_id != authenticated_sender_device
        || frame.sender_device_id != track.sender_device_id
        || frame.media_mode != track.media_mode
    {
        return None;
    }
    Some(ValidatedCallMediaObject {
        frame,
        fragmented: true,
    })
}

fn routed_media_objects(
    track_alias: u64,
    first_object_id: u64,
    frame: &call_hub::RoutedMediaFrame,
) -> Result<Vec<serein_core::quic::moqt_datagram::ObjectDatagram>, ()> {
    let packets =
        serein_core::call_packet::packetize_encrypted_frame(&frame.ciphertext, first_object_id)
            .map_err(|_| ())?;
    let track = media_object_track(AuthorizedCallTrack {
        call_id: frame.call_id,
        membership_epoch: frame.membership_epoch,
        sender_device_id: frame.sender_device_id,
        media_mode: frame.media_mode,
    });
    packets
        .into_iter()
        .map(|payload| {
            let object_id = serein_core::call_packet::parse_fragment(&payload)
                .ok()?
                .object_id()?;
            // Every delivered object names its own track in the clear, so the far endpoint can
            // attribute it before it has seen any track response. The alias underneath is the
            // subscriber alias this connection was handed and is not meaningful to the client.
            let payload = serein_core::call_packet::encode_media_object(&track, &payload).ok()?;
            Some(serein_core::quic::moqt_datagram::ObjectDatagram {
                track_alias,
                group_id: frame.membership_epoch,
                object_id: Some(object_id),
                priority: None,
                properties: None,
                end_of_group: false,
                status: None,
                payload,
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(())
}

/// Frame one sealed fragment exactly as the relay delivers it: the public track header the
/// shared core defines, then the fragment. Tests use this instead of hand-building a payload,
/// so a change to the framing cannot leave the tests asserting an older shape.
#[cfg(test)]
fn framed_media_object(
    track_alias: u64,
    group_id: u64,
    object_id: u64,
    track: AuthorizedCallTrack,
    fragment: &[u8],
) -> serein_core::quic::moqt_datagram::ObjectDatagram {
    serein_core::quic::moqt_datagram::ObjectDatagram {
        track_alias,
        group_id,
        object_id: Some(object_id),
        priority: None,
        properties: None,
        end_of_group: false,
        status: None,
        payload: serein_core::call_packet::encode_media_object(
            &media_object_track(track),
            fragment,
        )
        .expect("fixture fragment is bounded"),
    }
}

fn reassemble_quic_media_fragment(
    session: &mut QuicCallMediaSession,
    publisher_alias: u64,
    payload: &[u8],
) -> Result<Option<Vec<u8>>, ()> {
    let now = Instant::now();
    if !session.allow_packet(payload.len(), now) {
        return Ok(None);
    }
    let now_ms = call_packet_monotonic_ms();
    for reassembler in session.packet_reassemblers.values_mut() {
        reassembler.expire(now_ms);
    }
    let fragment = serein_core::call_packet::parse_fragment(payload).map_err(|_| ())?;
    let mut digest = Sha256::new();
    digest.update(payload);
    let digest: [u8; 16] = digest.finalize()[..16].try_into().map_err(|_| ())?;
    if session.delivered_fragments.contains(&digest) {
        // The publisher re-sent a fragment the hub already delivered: a QUIC retransmission,
        // not an attack and not new audio. Dropping it is the correct behaviour; failing the
        // relay here would end a call that is working perfectly.
        return Ok(None);
    }
    // Object ids are assigned by the publisher, so a *different* fragment claiming an id this
    // connection already sent is either a stale duplicate of a frame that has since been
    // dropped, or an attempt to overwrite an id the peer has already consumed. Neither may be
    // relayed: MOQT ids only move forward.
    if let Some(previous) = session.published_object_high_water.get(&publisher_alias) {
        if fragment
            .object_id()
            .is_some_and(|object_id| object_id < *previous)
        {
            return Ok(None);
        }
    }
    let existing = session
        .packet_reassemblers
        .get(&publisher_alias)
        .ok_or(())?;
    let buffered = session
        .packet_reassemblers
        .values()
        .map(serein_core::call_packet::CallPacketReassembler::buffered_bytes)
        .sum::<usize>();
    let additional = if existing.has_pending(fragment.sequence) {
        0
    } else {
        fragment.frame_len
    };
    if buffered.saturating_add(additional) > MAX_QUIC_CALL_MEDIA_REASSEMBLY_BYTES_PER_SESSION {
        return Ok(None);
    }
    let completed = match session
        .packet_reassemblers
        .get_mut(&publisher_alias)
        .ok_or(())?
        .push(payload, now_ms)
    {
        Ok(frame) => frame,
        Err(serein_core::call_packet::PacketError::InFlightLimit) => return Ok(None),
        Err(_) => return Err(()),
    };
    if completed.is_some() {
        let fragment = serein_core::call_packet::parse_fragment(payload).map_err(|_| ())?;
        if let Some(object_id) = fragment.object_id() {
            let high_water = session
                .published_object_high_water
                .entry(publisher_alias)
                .or_insert(object_id);
            *high_water = (*high_water).max(object_id);
        }
        if session.delivered_order.len() >= MAX_TRACKED_DELIVERED_FRAGMENTS {
            if let Some(oldest) = session.delivered_order.pop_front() {
                session.delivered_fragments.remove(&oldest);
            }
        }
        if session.delivered_fragments.insert(digest) {
            session.delivered_order.push_back(digest);
        }
    }
    Ok(completed)
}

async fn dispatch_quic_moqt_object(
    call_hub: &CallHub,
    sender_user_id: Uuid,
    sender_device_id: Uuid,
    connection_id: &[u8],
    object: serein_core::quic::moqt_datagram::ObjectDatagram,
    connections: &QuicCallConnections,
    media_sessions: &mut HashMap<Vec<u8>, QuicCallMediaSession>,
) -> Result<bool, ()> {
    let published_room_track = media_sessions
        .get(connection_id)
        .ok_or(())?
        .published_room_aliases
        .get(&object.track_alias)
        .copied();
    if let Some(track) = published_room_track {
        return dispatch_quic_room_object(
            call_hub,
            sender_user_id,
            sender_device_id,
            connection_id,
            object,
            track,
            media_sessions,
        );
    }
    let track = *media_sessions
        .get(connection_id)
        .ok_or(())?
        .published_aliases
        .get(&object.track_alias)
        .ok_or(())?;
    let validated = validate_quic_media_object(&object, track, sender_device_id).ok_or(())?;
    let frame = validated.frame;
    // Media is deadline-bound and disposable; control is neither. Anything that means
    // "this frame cannot be routed right now" — the call already ended, the peer is gone,
    // the epoch moved on — finishes here without touching the caller's transport. Only a
    // malformed *endpoint* (an object for a track this session never published, or a frame
    // that fails validation) is `Err`, because that is protocol misuse, not ordinary loss.
    // The distinction matters: closing the transport to reject one late frame also drops
    // queued control, so the peer never learns the call ended.
    let Ok(context) = call_hub.active_media_call(track.call_id) else {
        return Ok(false);
    };
    if context.room_required
        || context.membership_epoch != track.membership_epoch
        || (context.media_mode == MediaMode::Audio && track.media_mode == MediaMode::Video)
    {
        return Ok(false);
    }
    if !context
        .joined_members
        .contains(&(sender_user_id, sender_device_id))
        || !context
            .joined_members
            .iter()
            .any(|(_, member_device)| *member_device == frame.recipient_device_id)
    {
        return Ok(false);
    }
    let has_subscriber =
        connections
            .get(&frame.recipient_device_id)
            .is_some_and(|(_, sessions)| {
                sessions.keys().any(|subscriber_connection| {
                    media_sessions
                        .get(subscriber_connection)
                        .is_some_and(|subscriber| {
                            subscriber
                                .subscribed_aliases
                                .values()
                                .any(|subscribed| *subscribed == track)
                        })
                })
            });
    if !has_subscriber {
        return Ok(false);
    }
    let session = media_sessions.get_mut(connection_id).ok_or(())?;
    let now_ms = call_packet_monotonic_ms();
    for reassembler in session.packet_reassemblers.values_mut() {
        reassembler.expire(now_ms);
    }
    let ciphertext = if validated.fragmented {
        // Reassemble the fragment, not the framed object: the public track header is per
        // object and must never reach the packet reassembler or the relayed frame.
        let (_, fragment_bytes) =
            serein_core::call_packet::decode_media_object(&object.payload).map_err(|_| ())?;
        let Some(frame_bytes) =
            reassemble_quic_media_fragment(session, object.track_alias, fragment_bytes)?
        else {
            return Ok(false);
        };
        if call_hub::parse_media_frame_route(&frame_bytes) != Some(frame) {
            // A frame is only completed by the fragments that carry it, so a mismatch means a
            // frame in flight was overtaken by a newer one. Nothing about that is fatal: the
            // reassembler bounds and expires incomplete frames on its own.
            return Ok(false);
        }
        frame_bytes
    } else {
        object.payload
    };
    // `true` means queued, `false` means the hub dropped it (duplicate, too old, rate or
    // queue bound). Neither is an endpoint error, so both are success here.
    let Ok(queued) = call_hub.relay_media_frame(RoutedMediaFrame {
        call_id: frame.call_id,
        membership_epoch: track.membership_epoch,
        sender_device_id: frame.sender_device_id,
        recipient_device_id: frame.recipient_device_id,
        media_mode: frame.media_mode,
        sequence: frame.sequence,
        ciphertext,
    }) else {
        return Ok(false);
    };
    Ok(queued)
}

fn validate_quic_room_media_object(
    object: &serein_core::quic::moqt_datagram::ObjectDatagram,
    track: AuthorizedRoomTrack,
    authenticated_sender_device: Uuid,
) -> Result<(serein_core::call_room_packet::RoomObjectTrack, Vec<u8>), ()> {
    if object.payload.len() > serein_core::call_room_packet::ROOM_MEDIA_OBJECT_MAX_BYTES
        || object.status.is_some()
        || object.properties.is_some()
        || object.end_of_group
        || object.group_id != track.membership_epoch
    {
        return Err(());
    }
    let (declared, fragment) =
        serein_core::call_room_packet::decode_room_media_object(&object.payload).map_err(|_| ())?;
    if declared.call_id != *track.call_id.as_bytes()
        || declared.membership_epoch != track.membership_epoch
        || declared.sender_device_id != *track.sender_device_id.as_bytes()
        || declared.sender_device_id != *authenticated_sender_device.as_bytes()
        || declared.media_kind != track.media_kind
        || declared.codec_profile != track.codec_profile
    {
        return Err(());
    }
    let parsed = serein_core::call_room_packet::parse_room_fragment(fragment).map_err(|_| ())?;
    if object.object_id != parsed.object_id() {
        return Err(());
    }
    Ok((declared, fragment.to_vec()))
}

#[allow(clippy::too_many_arguments)]
fn dispatch_quic_room_object(
    call_hub: &CallHub,
    sender_user_id: Uuid,
    sender_device_id: Uuid,
    connection_id: &[u8],
    object: serein_core::quic::moqt_datagram::ObjectDatagram,
    track: AuthorizedRoomTrack,
    media_sessions: &mut HashMap<Vec<u8>, QuicCallMediaSession>,
) -> Result<bool, ()> {
    let (_, fragment) = validate_quic_room_media_object(&object, track, sender_device_id)?;
    let parsed = serein_core::call_room_packet::parse_room_fragment(&fragment).map_err(|_| ())?;
    let Ok(context) = call_hub.active_media_call(track.call_id) else {
        return Ok(false);
    };
    if context.room_tip.is_none()
        || context.membership_epoch != track.membership_epoch
        || !context
            .joined_members
            .contains(&(sender_user_id, sender_device_id))
        || !context
            .joined_members
            .iter()
            .any(|(_, member_device)| *member_device == track.sender_device_id)
        || (context.media_mode == MediaMode::Audio && track.media_kind == 2)
    {
        return Ok(false);
    }
    // A room frame may arrive before a peer attaches its subscription; the
    // hub's bounded TTL queue holds it only briefly and forwarding sends it
    // solely to subscribers whose aliases are authorized for this exact route.
    let now = Instant::now();
    let session = media_sessions.get_mut(connection_id).ok_or(())?;
    if !session.allow_packet(fragment.len(), now) {
        return Ok(false);
    }
    let now_ms = call_packet_monotonic_ms();
    for reassembler in session.room_packet_reassemblers.values_mut() {
        reassembler.expire(now_ms);
    }
    let mut digest = Sha256::new();
    digest.update(&fragment);
    let digest: [u8; 16] = digest.finalize()[..16].try_into().map_err(|_| ())?;
    if session.delivered_fragments.contains(&digest) {
        return Ok(false);
    }
    if let Some(previous) = session.published_object_high_water.get(&object.track_alias) {
        if parsed
            .object_id()
            .is_some_and(|object_id| object_id < *previous)
        {
            return Ok(false);
        }
    }
    let buffered = session
        .room_packet_reassemblers
        .values()
        .map(serein_core::call_room_packet::RoomPacketReassembler::buffered_bytes)
        .sum::<usize>();
    let additional = if session
        .room_packet_reassemblers
        .get(&object.track_alias)
        .is_some_and(|reassembler| reassembler.has_pending(parsed.sequence))
    {
        0
    } else {
        parsed.frame_len
    };
    if buffered.saturating_add(additional) > MAX_QUIC_CALL_MEDIA_REASSEMBLY_BYTES_PER_SESSION {
        return Ok(false);
    }
    let completed = match session
        .room_packet_reassemblers
        .get_mut(&object.track_alias)
        .ok_or(())?
        .push(&fragment, now_ms)
    {
        Ok(frame) => frame,
        Err(serein_core::call_packet::PacketError::InFlightLimit) => return Ok(false),
        Err(_) => return Err(()),
    };
    let Some(frame_bytes) = completed else {
        return Ok(false);
    };
    let (header, sequence) =
        serein_core::call_room_media::parse_room_frame_header(&frame_bytes).map_err(|_| ())?;
    if header.call_id != *track.call_id.as_bytes()
        || header.membership_epoch != track.membership_epoch
        || header.sender_device_id != *track.sender_device_id.as_bytes()
        || header.media_kind != track.media_kind
        || header.codec_profile != track.codec_profile
        || sequence != parsed.sequence
    {
        return Ok(false);
    }
    let high_water = session
        .published_object_high_water
        .entry(object.track_alias)
        .or_insert(0);
    *high_water = (*high_water).max(parsed.object_id().unwrap_or(*high_water));
    if session.delivered_order.len() >= MAX_TRACKED_DELIVERED_FRAGMENTS {
        if let Some(oldest) = session.delivered_order.pop_front() {
            session.delivered_fragments.remove(&oldest);
        }
    }
    if session.delivered_fragments.insert(digest) {
        session.delivered_order.push_back(digest);
    }
    let Ok(queued) = call_hub.relay_room_media_frame(call_hub::RoomRoutedFrame {
        call_id: track.call_id,
        membership_epoch: track.membership_epoch,
        sender_device_id: track.sender_device_id,
        sender_user_id,
        media_kind: track.media_kind,
        codec_profile: track.codec_profile,
        sequence,
        ciphertext: frame_bytes,
    }) else {
        return Ok(false);
    };
    Ok(queued)
}

/// Push this device's queued media frames out to its live subscribers.
///
/// Extracted from the dispatch loop so the exact shipping code — per-subscriber alias lookup,
/// subscriber object-id allocation, `routed_media_objects` re-fragmentation and the datagram
/// command — is what a test drives, instead of a hand-written copy of it. Returns `false` only
/// when the command channel is gone, which is the loop's cue to stop.
async fn forward_queued_media_frames(
    call_hub_ref: &CallHub,
    device_id: Uuid,
    sessions: &HashMap<Vec<u8>, Vec<u8>>,
    media_sessions: &mut HashMap<Vec<u8>, QuicCallMediaSession>,
    commands: &tokio::sync::mpsc::Sender<quic_server::QuicServerCommand>,
) -> bool {
    let frames =
        match call_hub_ref.poll_media_frames(device_id, call_hub::MAX_MEDIA_FRAMES_PER_DEVICE) {
            Ok(frames) => frames,
            Err(_) => return true,
        };
    for frame in frames {
        let route = AuthorizedCallTrack {
            call_id: frame.call_id,
            membership_epoch: frame.membership_epoch,
            sender_device_id: frame.sender_device_id,
            media_mode: frame.media_mode,
        };
        for connection_id in sessions.keys() {
            let Some((alias, first_object_id)) =
                media_sessions.get_mut(connection_id).and_then(|session| {
                    let alias = session
                        .subscribed_aliases
                        .iter()
                        .find_map(|(alias, subscribed)| (*subscribed == route).then_some(*alias))?;
                    let first =
                        session.allocate_subscriber_object_ids(alias, frame.ciphertext.len())?;
                    Some((alias, first))
                })
            else {
                continue;
            };
            let Ok(objects) = routed_media_objects(alias, first_object_id, &frame) else {
                continue;
            };
            for object in objects {
                if commands
                    .send(quic_server::QuicServerCommand::SendObjectDatagram {
                        connection_id: connection_id.clone(),
                        object,
                    })
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
    }
    true
}

/// Push queued sender-key room frames to each authorized subscriber connection.
/// One uploaded frame is packetized once per subscriber alias; the hub never
/// re-encrypts or rewrites the sender's signed group frame.
async fn forward_queued_room_media_frames(
    call_hub_ref: &CallHub,
    device_id: Uuid,
    sessions: &HashMap<Vec<u8>, Vec<u8>>,
    media_sessions: &mut HashMap<Vec<u8>, QuicCallMediaSession>,
    commands: &tokio::sync::mpsc::Sender<quic_server::QuicServerCommand>,
) -> bool {
    let frames = match call_hub_ref
        .poll_room_media_frames(device_id, call_hub::MAX_MEDIA_FRAMES_PER_DEVICE)
    {
        Ok(frames) => frames,
        Err(_) => return true,
    };
    for frame in frames {
        let route = AuthorizedRoomTrack {
            call_id: frame.call_id,
            membership_epoch: frame.membership_epoch,
            sender_device_id: frame.sender_device_id,
            media_kind: frame.media_kind,
            codec_profile: frame.codec_profile,
        };
        for connection_id in sessions.keys() {
            let alias = media_sessions.get(connection_id).and_then(|session| {
                session
                    .subscribed_room_aliases
                    .iter()
                    .find_map(|(alias, subscribed)| (*subscribed == route).then_some(*alias))
            });
            let Some(alias) = alias else { continue };
            let packets = media_sessions.get_mut(connection_id).and_then(|session| {
                session.packetize_room_for_subscriber(alias, &frame.ciphertext)
            });
            let Some(packets) = packets else { continue };
            for packet in packets {
                let parsed = match serein_core::call_room_packet::parse_room_fragment(&packet) {
                    Ok(parsed) => parsed,
                    Err(_) => continue,
                };
                let Some(object_id) = parsed.object_id() else {
                    continue;
                };
                let object_track = serein_core::call_room_packet::RoomObjectTrack {
                    media_kind: frame.media_kind,
                    call_id: *frame.call_id.as_bytes(),
                    membership_epoch: frame.membership_epoch,
                    sender_device_id: *frame.sender_device_id.as_bytes(),
                    codec_profile: frame.codec_profile,
                };
                let Ok(payload) =
                    serein_core::call_room_packet::encode_room_media_object(&object_track, &packet)
                else {
                    continue;
                };
                if commands
                    .send(quic_server::QuicServerCommand::SendObjectDatagram {
                        connection_id: connection_id.clone(),
                        object: serein_core::quic::moqt_datagram::ObjectDatagram {
                            track_alias: alias,
                            group_id: frame.membership_epoch,
                            object_id: Some(object_id),
                            priority: None,
                            properties: None,
                            end_of_group: false,
                            status: None,
                            payload,
                        },
                    })
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
    }
    true
}

fn call_packet_monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

trait QuicCallControlDirectory: Sync {
    async fn signing_key(
        &self,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<Option<P256PublicJwk>, ()>;
    async fn active_device_owner(&self, device_id: Uuid) -> Result<Option<Uuid>, ()>;
    async fn create_targets(
        &self,
        caller_user_id: Uuid,
        recipient_user_ids: &[Uuid],
    ) -> Result<Vec<(Uuid, Vec<Uuid>)>, ()>;
    async fn relationships_authorized(
        &self,
        caller_user_id: Uuid,
        recipient_user_ids: &[Uuid],
    ) -> Result<bool, ()>;
}

async fn directory_call_roster_is_authorized<D: QuicCallControlDirectory>(
    call_hub: &CallHub,
    directory: &D,
    call_id: Uuid,
) -> Result<bool, ()> {
    // Each late member is authorized against the joined member that invited
    // them, not against the original caller. This keeps a group alive after
    // the caller leaves and lets any member invite their own accepted contact.
    let pairs = call_hub.authorization_pairs(call_id).map_err(|_| ())?;
    for (inviter_user_id, member_user_id) in pairs {
        if !directory
            .relationships_authorized(inviter_user_id, &[member_user_id])
            .await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

struct PgQuicCallControlDirectory<'a> {
    db: &'a PgPool,
}

impl QuicCallControlDirectory for PgQuicCallControlDirectory<'_> {
    async fn signing_key(
        &self,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<Option<P256PublicJwk>, ()> {
        active_quic_signing_key(self.db, user_id, device_id)
            .await
            .map_err(|_| ())
    }

    async fn active_device_owner(&self, device_id: Uuid) -> Result<Option<Uuid>, ()> {
        active_quic_device_owner(self.db, device_id)
            .await
            .map_err(|_| ())
    }

    async fn create_targets(
        &self,
        caller_user_id: Uuid,
        recipient_user_ids: &[Uuid],
    ) -> Result<Vec<(Uuid, Vec<Uuid>)>, ()> {
        let permitted = sqlx::query_scalar::<_, i64>("SELECT COUNT(*)::bigint FROM contacts c WHERE c.owner_id=$1 AND c.contact_id=ANY($2) AND c.deleted_at IS NULL AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.owner_id=$1 AND b.blocked_user_id=c.contact_id) OR (b.owner_id=c.contact_id AND b.blocked_user_id=$1))")
            .bind(caller_user_id).bind(recipient_user_ids).fetch_one(self.db).await.map_err(|_| ())?;
        if permitted != recipient_user_ids.len() as i64 {
            return Err(());
        }
        let mut targets = Vec::with_capacity(recipient_user_ids.len());
        for user_id in recipient_user_ids {
            let devices = sqlx::query_scalar::<_, Uuid>("SELECT d.id FROM devices d JOIN device_public_keys k ON k.device_id=d.id AND k.user_id=d.user_id JOIN accounts a ON a.id=d.user_id AND a.email_verified=TRUE WHERE d.user_id=$1 AND d.revoked_at IS NULL AND k.layer2_public_key IS NOT NULL AND k.signing_public_key IS NOT NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) ORDER BY d.created_at,d.id LIMIT 32")
                .bind(user_id).fetch_all(self.db).await.map_err(|_| ())?;
            if devices.is_empty() {
                return Err(());
            }
            targets.push((*user_id, devices));
        }
        Ok(targets)
    }

    async fn relationships_authorized(
        &self,
        caller_user_id: Uuid,
        recipient_user_ids: &[Uuid],
    ) -> Result<bool, ()> {
        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*)::bigint FROM contacts c WHERE c.owner_id=$1 AND c.contact_id=ANY($2) AND c.deleted_at IS NULL AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.owner_id=$1 AND b.blocked_user_id=c.contact_id) OR (b.owner_id=c.contact_id AND b.blocked_user_id=$1))")
            .bind(caller_user_id).bind(recipient_user_ids).fetch_one(self.db).await.map_err(|_| ())?;
        Ok(count == recipient_user_ids.len() as i64)
    }
}

async fn dispatch_quic_call_control(
    state: &AppState,
    sender_user_id: Uuid,
    sender_device_id: Uuid,
    wire: &[u8],
) -> Result<(), ()> {
    let directory = PgQuicCallControlDirectory { db: &state.db };
    // The kind and call id are read before dispatch so that ringing can run afterwards
    // without the control dispatcher needing to know a transport exists.
    let wake_target = signed_call_wake_plan(wire);
    dispatch_quic_call_control_with_directory(
        &state.call_hub,
        &directory,
        sender_user_id,
        sender_device_id,
        wire,
    )
    .await?;
    if let Some((call_id, invitee_user_id)) = wake_target {
        ring_new_invitation(state, call_id, invitee_user_id);
    }
    Ok(())
}

fn signed_call_wake_plan(wire: &[u8]) -> Option<(Uuid, Option<Uuid>)> {
    let envelope = serein_core::call_control::SignedCallControl::decode(wire).ok()?;
    match envelope.kind() {
        serein_core::call_control::CallControlKind::CreateCall => {
            Some((Uuid::from_bytes(*envelope.call_id()), None))
        }
        serein_core::call_control::CallControlKind::AddMember => {
            let target_user = decode_add_member_body(envelope.body())?;
            Some((
                Uuid::from_bytes(*envelope.call_id()),
                Some(Uuid::from_bytes(target_user)),
            ))
        }
        _ => None,
    }
}

/// Provider I/O is optional for the call: live devices already have a hub event.
/// Never block the authenticated dispatcher on this I/O or persist its ring state.
fn ring_new_invitation(state: &AppState, call_id: Uuid, invitee_user_id: Option<Uuid>) {
    static DELIVERY_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let Ok(slot) = DELIVERY_SLOTS.try_acquire() else {
        return;
    };
    let state = state.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let Ok(plan) = state.call_hub.begin_ringing_for(call_id, invitee_user_id) else {
            return;
        };
        let report = push_delivery::deliver_plan(state.push_transport.as_ref(), &plan);
        tracing::debug!(
            delivered = report.any_delivered(),
            "call wake-up delivery attempt completed"
        );
        queue_transient_ring_failures(&state, call_id, &plan, &report);
    });
}

async fn drive_ring_retries(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let worker = state.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let now = push_provider::unix_now();
            let due = {
                let mut queue = worker.push_retry.blocking_lock();
                queue.expire(now);
                queue.due(now)
            };
            for entry in due {
                let still_pending = decode_ring_nonce(&entry.nonce_b64).is_some_and(|nonce| {
                    worker.call_hub.claim_ring(entry.device_id, &nonce) == Ok(entry.call_id)
                });
                let outcome = if still_pending {
                    worker
                        .push_transport
                        .deliver(entry.device_id, entry.platform, &entry.payload)
                } else {
                    Err(push_delivery::PushDeliveryError::Rejected)
                };
                worker.push_retry.blocking_lock().finish(
                    &entry,
                    outcome,
                    push_provider::unix_now(),
                );
            }
        })
        .await;
    }
}

/// Hand every planned wake-up whose send failed transiently to the retry queue.
///
/// Split out of `ring_new_invitation` so the policy is one readable block: the queue decides
/// *what* is retryable (`Rejected` and `ProviderUnavailable` never are); this function only
/// re-derives the bytes the first attempt used, which is why a retry cannot leak a new
/// identifier or ring a different call.
fn queue_transient_ring_failures(
    state: &AppState,
    call_id: Uuid,
    plan: &[RingPlanEntry],
    report: &push_delivery::RingingReport,
) {
    use serein_core::push_ringing::{encode_ring_push, RING_PUSH_NONCE_BYTES};
    let mut payloads: Vec<(Uuid, PushPlatform, Vec<u8>)> = Vec::new();
    let mut nonces: Vec<(Uuid, String)> = Vec::new();
    for entry in plan {
        if entry.suppression().is_some() {
            continue;
        }
        let (Some(platform), Some(nonce_b64)) = (entry.platform, entry.nonce_b64.as_deref()) else {
            continue;
        };
        let Some(nonce) = decode_ring_nonce(nonce_b64) else {
            continue;
        };
        let _ = RING_PUSH_NONCE_BYTES;
        payloads.push((entry.device_id, platform, encode_ring_push(&nonce).to_vec()));
        nonces.push((entry.device_id, nonce_b64.to_owned()));
    }
    let Ok(mut queue) = state.push_retry.try_lock() else {
        return;
    };
    let queued = queue.absorb(
        call_id,
        report,
        &payloads,
        &nonces,
        push_provider::unix_now(),
    );
    if queued > 0 {
        info!(queued, "ring wake-ups queued for retry");
    }
}

/// Decode the URL-safe unpadded nonce the hub put in a plan.
fn decode_ring_nonce(
    value: &str,
) -> Option<[u8; serein_core::push_ringing::RING_PUSH_NONCE_BYTES]> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .ok()?;
    <[u8; serein_core::push_ringing::RING_PUSH_NONCE_BYTES]>::try_from(raw).ok()
}

async fn dispatch_quic_call_control_with_directory<D: QuicCallControlDirectory>(
    call_hub: &CallHub,
    directory: &D,
    sender_user_id: Uuid,
    sender_device_id: Uuid,
    wire: &[u8],
) -> Result<(), ()> {
    if wire.is_empty() || wire.len() > QUIC_CALL_CONTROL_MAX_WIRE_BYTES {
        return Err(());
    }
    let envelope = SignedCallControl::decode(wire).map_err(|_| ())?;
    if envelope.sender_device_id() != sender_device_id.as_bytes() {
        return Err(());
    }
    let call_id = Uuid::from_bytes(*envelope.call_id());
    let recipient_device_id = Uuid::from_bytes(*envelope.recipient_device_id());
    let signing_key = directory
        .signing_key(sender_user_id, sender_device_id)
        .await
        .map_err(|_| ())?
        .ok_or(())?;

    match envelope.kind() {
        CallControlKind::CreateCall => {
            if envelope.membership_epoch() != 1 {
                return Err(());
            }
            let (mode, recipients) = decode_call_create_request(envelope.body()).ok_or(())?;
            // A multi-recipient create must not bypass the staged group cutover gate.
            if recipients.len() != 1 {
                return Err(());
            }
            let targets = directory
                .create_targets(sender_user_id, &recipients)
                .await?;
            if !targets
                .iter()
                .any(|(_, devices)| devices.contains(&recipient_device_id))
            {
                return Err(());
            }
            let route = ControlRoute {
                membership_epoch: 1,
                sender_device_id,
                recipient_device_id,
            };
            validate_call_control_envelope(wire, call_id, sender_device_id, route, &signing_key)
                .map_err(|_| ())?;
            call_hub
                .create_with_id(call_id, sender_user_id, sender_device_id, targets, mode)
                .map_err(|_| ())
        }
        CallControlKind::AcceptCall | CallControlKind::DeclineCall => {
            // A decline is unconditional; an accept carries the answerer's media intent
            // (1 = as requested, 2 = audio only) which the shared core validates.
            let accept_intent = match envelope.kind() {
                CallControlKind::DeclineCall => {
                    if envelope.body() != [1] {
                        return Err(());
                    }
                    None
                }
                _ => Some(
                    serein_core::media_negotiation::parse_accept_intent(envelope.body())
                        .map_err(|_| ())?,
                ),
            };
            let route = call_hub
                .invitation_route(call_id, sender_user_id, sender_device_id)
                .map_err(|_| ())?;
            if route.recipient_device_id != recipient_device_id
                || directory
                    .active_device_owner(recipient_device_id)
                    .await
                    .map_err(|_| ())?
                    .is_none()
            {
                return Err(());
            }
            validate_call_control_envelope(wire, call_id, sender_device_id, route, &signing_key)
                .map_err(|_| ())?;
            if !directory_call_roster_is_authorized(call_hub, directory, call_id).await? {
                return Err(());
            }
            match envelope.kind() {
                CallControlKind::AcceptCall => {
                    let intent = accept_intent.ok_or(())?;
                    let mode = call_hub.call_media_mode(call_id).map_err(|_| ())?;
                    let negotiated = serein_core::media_negotiation::negotiate_accept(
                        if mode == call_hub::MediaMode::Video {
                            serein_core::call_media::MediaKind::Video
                        } else {
                            serein_core::call_media::MediaKind::Audio
                        },
                        intent,
                    )
                    .map_err(|_| ())?;
                    call_hub.accept_with_intent(
                        call_id,
                        sender_user_id,
                        sender_device_id,
                        negotiated.downgraded_from_video,
                    )
                }
                CallControlKind::DeclineCall => {
                    call_hub.decline(call_id, sender_user_id, sender_device_id)
                }
                _ => unreachable!(),
            }
            .map_err(|_| ())
        }
        CallControlKind::LeaveCall | CallControlKind::EndCall => {
            if envelope.body() != [1] {
                return Err(());
            }
            let recipient_user_id = directory
                .active_device_owner(recipient_device_id)
                .await
                .map_err(|_| ())?
                .ok_or(())?;
            if !directory_call_roster_is_authorized(call_hub, directory, call_id).await? {
                return Err(());
            }
            let (route, is_prejoin_leave) = match envelope.kind() {
                CallControlKind::EndCall => call_hub
                    .caller_end_route(
                        call_id,
                        sender_user_id,
                        sender_device_id,
                        recipient_user_id,
                        recipient_device_id,
                    )
                    .map(|route| (route, false)),
                CallControlKind::LeaveCall => match call_hub.control_route(
                    call_id,
                    sender_user_id,
                    sender_device_id,
                    recipient_user_id,
                ) {
                    Ok(route) => Ok((route, false)),
                    Err(_) => call_hub
                        .prejoin_control_route(
                            call_id,
                            sender_user_id,
                            sender_device_id,
                            recipient_device_id,
                        )
                        .map(|(_, route)| (route, true)),
                },
                _ => return Err(()),
            }
            .map_err(|_| ())?;
            if route.recipient_device_id != recipient_device_id {
                return Err(());
            }
            validate_call_control_envelope(wire, call_id, sender_device_id, route, &signing_key)
                .map_err(|_| ())?;
            match envelope.kind() {
                CallControlKind::LeaveCall => {
                    if is_prejoin_leave {
                        call_hub.cancel_setup(call_id, sender_user_id, sender_device_id)
                    } else {
                        call_hub.leave(call_id, sender_user_id, sender_device_id)
                    }
                }
                CallControlKind::EndCall => call_hub.end(call_id, sender_user_id, sender_device_id),
                _ => unreachable!(),
            }
            .map_err(|_| ())
        }
        CallControlKind::AddMember => {
            let target_user_id =
                Uuid::from_bytes(decode_add_member_body(envelope.body()).ok_or(())?);
            if target_user_id == sender_user_id {
                return Err(());
            }
            // An invitation is addressed to an eligible device of the new contact,
            // not to an existing room member. Keep the joined-media route strict.
            let call = call_hub.active_media_call(call_id).map_err(|_| ())?;
            let route = call
                .add_member_route(
                    sender_user_id,
                    sender_device_id,
                    target_user_id,
                    recipient_device_id,
                )
                .map_err(|_| ())?;
            validate_call_control_envelope(wire, call_id, sender_device_id, route, &signing_key)
                .map_err(|_| ())?;
            if !directory_call_roster_is_authorized(call_hub, directory, call_id).await? {
                return Err(());
            }
            // A member may invite only an accepted contact of that member and only
            // to the account's currently eligible devices. The signed envelope names
            // one of those devices; the hub rings all eligible devices and lets the
            // first authenticated answer claim the account's one seat atomically.
            let targets = directory
                .create_targets(sender_user_id, &[target_user_id])
                .await?;
            let Some((_, devices)) = targets
                .into_iter()
                .find(|(user, _)| *user == target_user_id)
            else {
                return Err(());
            };
            if !devices.contains(&recipient_device_id) {
                return Err(());
            }
            match call_hub.invite_to_active_call_from_device(
                call_id,
                sender_user_id,
                sender_device_id,
                target_user_id,
                devices,
                recipient_device_id,
            ) {
                Ok(()) => Ok(()),
                Err(call_hub::HubError::AccountBusy) => {
                    // Busy target is not a security violation: keep the live room up
                    // and tell the inviting device so the UI can report it honestly.
                    call_hub.notify_call_refused(call_id, sender_device_id, target_user_id);
                    Ok(())
                }
                Err(call_hub::HubError::InvalidState | call_hub::HubError::Capacity) => Ok(()),
                Err(_) => Err(()),
            }
        }
        CallControlKind::RekeyShare => {
            use serein_core::call_room_control::{decode_room_control, RoomControlMessage};
            let message = decode_room_control(envelope.body()).map_err(|_| ())?;
            let active_epoch = call_hub.call_epoch(call_id).map_err(|_| ())?;
            if !matches!(&message, RoomControlMessage::Commit(_))
                && envelope.membership_epoch() != active_epoch
            {
                return Err(());
            }
            let recipient_user_id = directory
                .active_device_owner(recipient_device_id)
                .await
                .map_err(|_| ())?
                .ok_or(())?;
            if !directory_call_roster_is_authorized(call_hub, directory, call_id).await? {
                return Err(());
            }
            let route = call_hub
                .room_control_route(
                    call_id,
                    sender_user_id,
                    sender_device_id,
                    recipient_user_id,
                    recipient_device_id,
                    envelope.membership_epoch(),
                )
                .map_err(|_| ())?;
            validate_call_control_envelope(wire, call_id, sender_device_id, route, &signing_key)
                .map_err(|_| ())?;
            let payload_b64 = URL_SAFE_NO_PAD.encode(wire);
            let nonce = *envelope.nonce();
            match message {
                RoomControlMessage::Candidate(announcement) => {
                    // Every candidate member must still be an active device of the
                    // exact account and carry that device's pinned signing fingerprint.
                    for member in &announcement.roster {
                        let device = Uuid::from_bytes(member.device);
                        let owner = directory
                            .active_device_owner(device)
                            .await
                            .map_err(|_| ())?
                            .ok_or(())?;
                        if *owner.as_bytes() != member.account {
                            return Err(());
                        }
                        let jwk = directory
                            .signing_key(owner, device)
                            .await
                            .map_err(|_| ())?
                            .ok_or(())?;
                        let sec1 = call_signing_sec1(&jwk).ok_or(())?;
                        let fingerprint: [u8; 32] = Sha256::digest(sec1).into();
                        if fingerprint != member.signing_fingerprint {
                            return Err(());
                        }
                    }
                    // Verified predecessor tip: the last committed room tip, or
                    // the deterministic bootstrap over the joined device roster.
                    let verified_predecessor = if let Some(tip) =
                        call_hub.room_tip(call_id).map_err(|_| ())?
                    {
                        if tip != announcement.predecessor {
                            return Err(());
                        }
                        tip
                    } else {
                        let mut predecessor = Vec::new();
                        for (user_id, device_id) in
                            call_hub.joined_devices(call_id).map_err(|_| ())?
                        {
                            let jwk = directory
                                .signing_key(user_id, device_id)
                                .await
                                .map_err(|_| ())?
                                .ok_or(())?;
                            let sec1 = call_signing_sec1(&jwk).ok_or(())?;
                            let fingerprint: [u8; 32] = Sha256::digest(sec1).into();
                            predecessor.push(serein_core::call_room_candidate::RoomMember {
                                account: *user_id.as_bytes(),
                                device: *device_id.as_bytes(),
                                signing_fingerprint: fingerprint,
                            });
                        }
                        let epoch = call_hub.call_epoch(call_id).map_err(|_| ())?;
                        let expected = serein_core::call_room_candidate::room_bootstrap_commitment(
                            *call_id.as_bytes(),
                            epoch,
                            &predecessor,
                        )
                        .map_err(|_| ())?;
                        if expected != announcement.predecessor.commitment {
                            return Err(());
                        }
                        announcement.predecessor
                    };
                    call_hub
                        .stage_and_relay_room_candidate(
                            call_id,
                            sender_user_id,
                            sender_device_id,
                            recipient_user_id,
                            recipient_device_id,
                            verified_predecessor,
                            &announcement,
                            route,
                            nonce,
                            payload_b64,
                        )
                        .map_err(|_| ())?;
                }
                RoomControlMessage::KeyEnvelope(body) => {
                    call_hub
                        .record_and_relay_room_key_grant(
                            call_id,
                            sender_user_id,
                            sender_device_id,
                            recipient_user_id,
                            recipient_device_id,
                            &body,
                            route,
                            nonce,
                            payload_b64,
                        )
                        .map_err(|_| ())?;
                }
                RoomControlMessage::Ready(body) => {
                    let sec1 = call_signing_sec1(&signing_key).ok_or(())?;
                    let verifying = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| ())?;
                    let signature = P256Signature::from_slice(&body.signature).map_err(|_| ())?;
                    let signing_bytes = serein_core::call_room_candidate::room_ready_signing_bytes(
                        &body.commitment,
                        sender_device_id.as_bytes(),
                    );
                    verifying
                        .verify(&signing_bytes, &signature)
                        .map_err(|_| ())?;
                    call_hub
                        .record_and_relay_room_ready(
                            call_id,
                            sender_user_id,
                            sender_device_id,
                            recipient_user_id,
                            recipient_device_id,
                            &body,
                            route,
                            nonce,
                            payload_b64,
                        )
                        .map_err(|_| ())?;
                }
                RoomControlMessage::Commit(body) => call_hub
                    .commit_room_stage(
                        call_id,
                        sender_user_id,
                        sender_device_id,
                        recipient_device_id,
                        &body,
                        payload_b64,
                    )
                    .map_err(|_| ())?,
            }
            Ok(())
        }
        CallControlKind::KeyShare
        | CallControlKind::KeyConfirmation
        | CallControlKind::RejoinProof
        | CallControlKind::MediaReady
        | CallControlKind::KeyframeRequest => {
            let recipient_user_id = directory
                .active_device_owner(recipient_device_id)
                .await
                .map_err(|_| ())?
                .ok_or(())?;
            if !directory_call_roster_is_authorized(call_hub, directory, call_id).await? {
                return Err(());
            }
            // Mutual media readiness is metadata only: the hub checks that the body
            // really is a declare/proof of the agreed shape, then relays the signed
            // envelope opaquely and learns nothing about the media itself.
            if matches!(envelope.kind(), CallControlKind::MediaReady) {
                decode_call_setup_body(CallControlKind::MediaReady, envelope.body())
                    .map_err(|_| ())?;
            }
            // A keyframe request is a two-byte video demand. The hub checks that the body
            // is canonical and names a profile the shared video plane defines, then relays
            // the signed envelope opaquely: it never sees a frame, a key or a decoder.
            if matches!(envelope.kind(), CallControlKind::KeyframeRequest) {
                decode_call_setup_body(CallControlKind::KeyframeRequest, envelope.body())
                    .map_err(|_| ())?;
            }
            let payload_b64 = URL_SAFE_NO_PAD.encode(wire);
            let nonce = *envelope.nonce();
            if let Ok(route) =
                call_hub.control_route(call_id, sender_user_id, sender_device_id, recipient_user_id)
            {
                if route.recipient_device_id != recipient_device_id {
                    return Err(());
                }
                validate_call_control_envelope(
                    wire,
                    call_id,
                    sender_device_id,
                    route,
                    &signing_key,
                )
                .map_err(|_| ())?;
                // A reconnect proof may only be relayed between two currently
                // joined devices; it is never a setup-stage message.
                if matches!(envelope.kind(), CallControlKind::RejoinProof) {
                    return call_hub
                        .relay_verified_rejoin_proof(
                            call_id,
                            sender_user_id,
                            recipient_user_id,
                            route,
                            nonce,
                            payload_b64,
                        )
                        .map_err(|_| ());
                }
                // A keyframe demand is an event, not state: the same body is expected to
                // recur, so it takes the event relay (nonce-single-use + per-sender rate)
                // rather than the content-deduplicating one.
                if matches!(envelope.kind(), CallControlKind::KeyframeRequest) {
                    return call_hub
                        .relay_verified_keyframe_request(
                            call_id,
                            sender_user_id,
                            recipient_user_id,
                            route,
                            nonce,
                            payload_b64,
                        )
                        .map_err(|_| ());
                }
                return call_hub
                    .relay_verified_control(
                        call_id,
                        sender_user_id,
                        recipient_user_id,
                        route,
                        nonce,
                        payload_b64,
                    )
                    .map_err(|_| ());
            }
            if !matches!(
                envelope.kind(),
                CallControlKind::KeyShare | CallControlKind::KeyConfirmation
            ) {
                return Err(());
            }
            let (recipient_user_id, route) = call_hub
                .prejoin_control_route(
                    call_id,
                    sender_user_id,
                    sender_device_id,
                    recipient_device_id,
                )
                .map_err(|_| ())?;
            if recipient_user_id
                != directory
                    .active_device_owner(recipient_device_id)
                    .await
                    .map_err(|_| ())?
                    .ok_or(())?
            {
                return Err(());
            }
            validate_call_control_envelope(wire, call_id, sender_device_id, route, &signing_key)
                .map_err(|_| ())?;
            let ready = call_hub
                .relay_verified_prejoin_control(
                    call_id,
                    sender_user_id,
                    recipient_user_id,
                    route,
                    envelope.kind(),
                    ControlPayload { nonce, payload_b64 },
                )
                .map_err(|_| ())?;
            if ready {
                if !directory_call_roster_is_authorized(call_hub, directory, call_id).await? {
                    return Err(());
                }
                // Either side of the pair may send the final confirmation, and in a
                // group the member sets up against every device already inside the
                // room. Attempt both endpoints: the joined side is a no-op and a
                // member that still owes another pair stays in `Connecting`.
                for (user_id, device_id) in [
                    (sender_user_id, sender_device_id),
                    (recipient_user_id, recipient_device_id),
                ] {
                    if call_hub
                        .try_complete_authenticated_setup(call_id, user_id, device_id)
                        .map_err(|_| ())?
                    {
                        break;
                    }
                }
            }
            Ok(())
        }
    }
}

fn quic_session_is_active(
    active_sessions: &HashSet<(Uuid, Vec<u8>)>,
    device_id: Uuid,
    session_hash: &[u8],
) -> bool {
    active_sessions.contains(&(device_id, session_hash.to_vec()))
}

async fn deliver_quic_call_hub_events(
    call_hub: &CallHub,
    device_id: Uuid,
    connection_ids: &[Vec<u8>],
    commands: &tokio::sync::mpsc::Sender<quic_server::QuicServerCommand>,
) -> bool {
    let events = match call_hub.poll(device_id) {
        Ok(events) => events,
        Err(_) => {
            for connection_id in connection_ids {
                if commands
                    .send(quic_server::QuicServerCommand::Close {
                        connection_id: connection_id.clone(),
                    })
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            return true;
        }
    };
    for event in events {
        let Ok(body) = serde_json::to_vec(&event) else {
            continue;
        };
        if body.len() > serein_core::quic::moqt::MAX_MESSAGE_BODY_BYTES {
            for connection_id in connection_ids {
                if commands
                    .send(quic_server::QuicServerCommand::Close {
                        connection_id: connection_id.clone(),
                    })
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            continue;
        }
        for connection_id in connection_ids {
            if commands
                .send(quic_server::QuicServerCommand::SendControl {
                    connection_id: connection_id.clone(),
                    message_type: SEREIN_CALL_EVENT_MOQT_TYPE,
                    body: body.clone(),
                })
                .await
                .is_err()
            {
                return false;
            }
        }
    }
    true
}

async fn pump_quic_call_events(
    state: &AppState,
    commands: &tokio::sync::mpsc::Sender<quic_server::QuicServerCommand>,
    connections: &mut QuicCallConnections,
    media_sessions: &mut HashMap<Vec<u8>, QuicCallMediaSession>,
) -> bool {
    let snapshot = connections
        .iter()
        .map(|(device, (user, sessions))| {
            (*device, *user, sessions.keys().cloned().collect::<Vec<_>>())
        })
        .collect::<Vec<_>>();
    for (device_id, user_id, ids) in snapshot {
        for connection_id in ids {
            let (response, result) = tokio::sync::oneshot::channel();
            if commands
                .send(quic_server::QuicServerCommand::ConnectionIdentity {
                    connection_id: connection_id.clone(),
                    response,
                })
                .await
                .is_err()
            {
                return false;
            }
            let identity = result.await.unwrap_or(None);
            if identity != Some((user_id, device_id)) {
                if commands
                    .send(quic_server::QuicServerCommand::Close {
                        connection_id: connection_id.clone(),
                    })
                    .await
                    .is_err()
                {
                    return false;
                }
                if let Some((_, current)) = connections.get_mut(&device_id) {
                    current.remove(&connection_id);
                }
            }
        }
        if connections
            .get(&device_id)
            .is_some_and(|(_, sessions)| sessions.is_empty())
        {
            connections.remove(&device_id);
            state
                .call_hub
                .note_device_disconnected_everywhere(user_id, device_id);
        }
    }
    let live_connections = connections
        .values()
        .flat_map(|(_, sessions)| sessions.keys().cloned())
        .collect::<HashSet<_>>();
    media_sessions.retain(|connection_id, _| live_connections.contains(connection_id));
    if connections.is_empty() {
        return true;
    }

    let device_ids = connections.keys().copied().collect::<Vec<_>>();
    let active_rows = sqlx::query_as::<_, (Uuid, Vec<u8>)>(
        "SELECT d.id,s.token_hash FROM devices d JOIN accounts a ON a.id=d.user_id AND a.email_verified=TRUE JOIN auth_sessions s ON s.device_id=d.id AND s.user_id=d.user_id WHERE d.id=ANY($1) AND s.expires_at>now() AND d.revoked_at IS NULL",
    )
    .bind(&device_ids)
    .fetch_all(&state.db)
    .await;
    let active = match active_rows {
        Ok(rows) => rows.into_iter().collect::<HashSet<_>>(),
        Err(_) => {
            // Authorization could not be refreshed; fail closed rather than leave
            // authenticated call transports alive on stale session state.
            media_sessions.clear();
            for (device_id, (user_id, sessions)) in connections.drain() {
                state
                    .call_hub
                    .note_device_disconnected_everywhere(user_id, device_id);
                for connection_id in sessions.into_keys() {
                    if commands
                        .send(quic_server::QuicServerCommand::Close { connection_id })
                        .await
                        .is_err()
                    {
                        return false;
                    }
                }
            }
            return true;
        }
    };

    for device_id in device_ids {
        let stale_ids = connections
            .get(&device_id)
            .map(|(_, sessions)| {
                sessions
                    .iter()
                    .filter(|(_, session_hash)| {
                        !quic_session_is_active(&active, device_id, (*session_hash).as_slice())
                    })
                    .map(|(connection_id, _)| connection_id.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for connection_id in stale_ids {
            if commands
                .send(quic_server::QuicServerCommand::Close {
                    connection_id: connection_id.clone(),
                })
                .await
                .is_err()
            {
                return false;
            }
            media_sessions.remove(&connection_id);
            if let Some((_, sessions)) = connections.get_mut(&device_id) {
                sessions.remove(&connection_id);
            }
        }
        if let Some((user_id, sessions)) = connections.get(&device_id) {
            if sessions.is_empty() {
                let user_id = *user_id;
                connections.remove(&device_id);
                state
                    .call_hub
                    .note_device_disconnected_everywhere(user_id, device_id);
                continue;
            }
        }
        let Some((_, sessions)) = connections.get(&device_id) else {
            continue;
        };
        let active_connection_ids = sessions.keys().cloned().collect::<Vec<_>>();
        if !deliver_quic_call_hub_events(
            &state.call_hub,
            device_id,
            &active_connection_ids,
            commands,
        )
        .await
        {
            return false;
        }

        if !forward_queued_media_frames(
            &state.call_hub,
            device_id,
            sessions,
            media_sessions,
            commands,
        )
        .await
        {
            return false;
        }
        if !forward_queued_room_media_frames(
            &state.call_hub,
            device_id,
            sessions,
            media_sessions,
            commands,
        )
        .await
        {
            return false;
        }
    }
    true
}

async fn quic_auth_dispatch_loop(
    state: AppState,
    mut events: tokio::sync::mpsc::Receiver<quic_server::QuicServerEvent>,
    commands: tokio::sync::mpsc::Sender<quic_server::QuicServerCommand>,
) {
    // Bind every authenticated QUIC connection to the exact session token that
    // authorized it; a sibling session on the same device must not keep it alive.
    let mut connections = QuicCallConnections::new();
    let mut media_sessions = HashMap::<Vec<u8>, QuicCallMediaSession>::new();
    // One read-only directory handle for the whole loop: it borrows the pool, not the state.
    let media_directory = PgCallMediaDirectory {
        db: &state.db,
        call_hub: &state.call_hub,
    };
    let mut delivery = tokio::time::interval(Duration::from_millis(100));
    delivery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut auth_recheck = tokio::time::interval(Duration::from_secs(2));
    auth_recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            incoming = events.recv() => {
                let Some(mut event) = incoming else { break; };
                if event.connection_closed {
                    // An authenticated endpoint's transport is gone. If this was its
                    // last live connection, the room starts the bounded reconnect
                    // grace now: peers render "Reconnecting…" and the hub itself
                    // decides whether the member returns or is removed.
                    let (Some(user_id), Some(device_id)) =
                        (event.authenticated_user_id, event.authenticated_device_id)
                    else {
                        continue;
                    };
                    let mut last_connection = false;
                    if let Some((_, sessions)) = connections.get_mut(&device_id) {
                        sessions.remove(&event.connection_id);
                        last_connection = sessions.is_empty();
                        if last_connection {
                            connections.remove(&device_id);
                        }
                    }
                    media_sessions.remove(&event.connection_id);
                    if last_connection {
                        state
                            .call_hub
                            .note_device_disconnected_everywhere(user_id, device_id);
                    }
                    continue;
                }
                if let Some(token) = take_quic_setup_session_token(&mut event) {
                    let Some(token) = token else {
                        let _ = commands.send(quic_server::QuicServerCommand::Close { connection_id: event.connection_id }).await;
                        continue;
                    };
                    let ticket_context = state.quic_call_tickets.consume(&token, Instant::now(), event.ticket_only);
                    let authenticated = if let Some(context) = ticket_context {
                        session_is_active(&state.db, &context).await.then_some(context)
                    } else if event.ticket_only {
                        // Browser transports must never fall back to a reusable
                        // login token if their one-use call ticket is invalid.
                        None
                    } else {
                        match authenticate_session_token(&state.db, &token).await {
                            Ok(context) => context,
                            Err(_) => { warn!("QUIC session authorization lookup failed"); let _ = commands.send(quic_server::QuicServerCommand::Close { connection_id: event.connection_id }).await; continue; }
                        }
                    };
                    let Some(context) = authenticated else {
                        let _ = commands.send(quic_server::QuicServerCommand::Close { connection_id: event.connection_id }).await;
                        continue;
                    };
                    // Call admission is intentionally read-only against the account DB.
                    // In particular, do not update device presence/last_seen here; all
                    // call/session/media state remains transient in memory.
                    let connection_id = event.connection_id;
                    if commands.send(quic_server::QuicServerCommand::Authenticate { connection_id: connection_id.clone(), user_id: context.user_id, device_id: context.device_id }).await.is_err() { break; }
                    connections.entry(context.device_id)
                        .or_insert_with(|| (context.user_id, HashMap::new()))
                        .1.insert(connection_id.clone(), context.session_hash);
                    media_sessions.entry(connection_id).or_default();
                    // The device is back on a fresh authenticated transport: cancel
                    // any reconnect grace so peers see it connected again.
                    state
                        .call_hub
                        .note_device_reconnected_everywhere(context.user_id, context.device_id);
                    continue;
                }
                let (Some(user_id), Some(device_id)) = (event.authenticated_user_id, event.authenticated_device_id) else {
                    if !event.application_frames.is_empty() || !event.object_datagrams.is_empty() || event.moqt_events.iter().any(|control| !matches!(control, quic_moq::MoqtAdapterEvent::Session(serein_core::quic::moqt::SessionEvent::PeerSetup(_)))) {
                        let _ = commands.send(quic_server::QuicServerCommand::Close { connection_id: event.connection_id }).await;
                    }
                    continue;
                };
                let is_authorized_connection = connections
                    .get(&device_id)
                    .is_some_and(|(bound_user, sessions)| *bound_user == user_id && sessions.contains_key(&event.connection_id));
                if !is_authorized_connection {
                    let _ = commands.send(quic_server::QuicServerCommand::Close { connection_id: event.connection_id }).await;
                    continue;
                }
                let mut failed = !event.application_frames.is_empty();
                for control in event.moqt_events {
                    match control {
                        quic_moq::MoqtAdapterEvent::Request { stream_id, request } => {
                            let response = authorize_quic_moqt_request(
                                &state.call_hub, &media_directory, (user_id, device_id),
                                &event.connection_id, request,
                                &connections, &mut media_sessions,
                            ).await;
                            if commands.send(quic_server::QuicServerCommand::SendRequestResponse {
                                connection_id: event.connection_id.clone(), stream_id, response,
                            }).await.is_err() { failed = true; break; }
                        }
                        quic_moq::MoqtAdapterEvent::RequestResponse { .. } => {
                            failed = true;
                            break;
                        }
                        quic_moq::MoqtAdapterEvent::Session(serein_core::quic::moqt::SessionEvent::Control(message)) if message.message_type == SEREIN_CALL_CONTROL_MOQT_TYPE => {
                            if dispatch_quic_call_control(&state, user_id, device_id, &message.body).await.is_err() { failed = true; break; }
                        }
                        _ => { failed = true; break; }
                    }
                }
                if !failed {
                    let mut media_queued = false;
                    for object in event.object_datagrams {
                        // `Ok(false)` is an unroutable frame (call over, peer gone, epoch
                        // advanced, queue bound): media is disposable and must never cost the
                        // endpoint its control transport. Only protocol misuse is fatal.
                        match dispatch_quic_moqt_object(
                            &state.call_hub, user_id, device_id,
                            &event.connection_id, object,
                            &connections, &mut media_sessions,
                        ).await {
                            Ok(queued) => media_queued |= queued,
                            Err(()) => {
                                failed = true;
                                break;
                            }
                        }
                    }
                    // Flush newly queued media without waiting for the 100 ms DB revalidation
                    // tick; DB revocation and hub event delivery stay on the interval branch.
                    if !failed && media_queued {
                        let peer_devices: Vec<Uuid> = connections.keys().copied().collect();
                        let mut channel_closed = false;
                        for peer_device in peer_devices {
                            let Some((_, sessions)) = connections.get(&peer_device) else { continue };
                            if !forward_queued_media_frames(&state.call_hub, peer_device, sessions, &mut media_sessions, &commands).await
                                || !forward_queued_room_media_frames(&state.call_hub, peer_device, sessions, &mut media_sessions, &commands).await
                            {
                                channel_closed = true;
                                break;
                            }
                        }
                        if channel_closed { break; }
                    }
                }
                if failed {
                    // Invalidate the route now, before processing any queued events from
                    // this transport. Don't depend on a subsequent socket close notice.
                    if let Some((_, sessions)) = connections.get_mut(&device_id) {
                        sessions.remove(&event.connection_id);
                        if sessions.is_empty() {
                            connections.remove(&device_id);
                            state.call_hub.note_device_disconnected_everywhere(user_id, device_id);
                        }
                    }
                    media_sessions.remove(&event.connection_id);
                    let _ = commands.send(quic_server::QuicServerCommand::Close { connection_id: event.connection_id }).await;
                }
            }
            _ = delivery.tick() => {
                if !pump_quic_call_events(&state, &commands, &mut connections, &mut media_sessions).await { break; }
            }
            _ = auth_recheck.tick() => {
                let active_calls = state.call_hub.active_call_ids();
                for call_id in active_calls {
                    let Ok(pairs) = state.call_hub.authorization_pairs(call_id) else {
                        continue;
                    };
                    if pairs.is_empty() {
                        continue;
                    }
                    match roster_pairs_authorized(&state.db, &pairs).await {
                        Ok(true) => {}
                        Ok(false) => {
                            if state.call_hub.end_for_security_violation(call_id).is_ok() {
                                warn!(%call_id, "Ended active call after live roster authorization failed");
                            }
                        }
                        Err(_) => {
                            warn!(%call_id, "Live call roster authorization check hit a database error");
                        }
                    }
                }
            }
        }
    }
}

fn read_quic_pem_file(path: &str) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > quic_server::MAX_TLS_PEM_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "QUIC TLS PEM file exceeds size limit",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take((quic_server::MAX_TLS_PEM_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > quic_server::MAX_TLS_PEM_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "QUIC TLS PEM file exceeds size limit",
        ));
    }
    Ok(bytes)
}
type QuicListenerConfig = (SocketAddr, Arc<rustls::ServerConfig>);

struct WebTransportListenerConfig {
    listen: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    authority: String,
    path: String,
    origin: String,
    certificate_sha256: [u8; 32],
    not_before: u64,
    not_after: u64,
}

/// Opt-in browser listener. All five variables are required together, the
/// origin must be one of `ALLOWED_WEB_ORIGINS`, and the validity window is the
/// operator's statement of the leaf certificate's lifetime (≤14 days, the
/// browser `serverCertificateHashes` limit). Anything else refuses to start.
fn webtransport_listener_config_from_env(
    allowed_origins: &[String],
) -> Result<Option<WebTransportListenerConfig>, Box<dyn std::error::Error>> {
    let names = [
        "SEREIN_WEBTRANSPORT_LISTEN_ADDR",
        "SEREIN_WEBTRANSPORT_PUBLIC_AUTHORITY",
        "SEREIN_WEBTRANSPORT_ORIGIN",
        "SEREIN_WEBTRANSPORT_TLS_CERT_PEM",
        "SEREIN_WEBTRANSPORT_TLS_KEY_PEM",
        "SEREIN_WEBTRANSPORT_CERT_NOT_AFTER",
    ];
    let values = names.map(|name| env::var(name).ok().filter(|value| !value.trim().is_empty()));
    if values.iter().all(Option::is_none) {
        return Ok(None);
    }
    let [Some(listen), Some(authority), Some(origin), Some(cert), Some(key), Some(not_after)] =
        values
    else {
        return Err(std::io::Error::other(format!(
            "{} must be configured together",
            names.join(", ")
        ))
        .into());
    };
    let origin = normalize_web_origin(&origin).map_err(std::io::Error::other)?;
    if !origin.starts_with("https://") || !allowed_origins.contains(&origin) {
        return Err(std::io::Error::other(
            "SEREIN_WEBTRANSPORT_ORIGIN must be an HTTPS origin listed in ALLOWED_WEB_ORIGINS",
        )
        .into());
    }
    let authority = authority.trim().to_ascii_lowercase();
    // Browsers omit a default :443 from :authority, while the signed binding is exact.
    if split_host_port(&authority).is_none_or(|(_, port)| port == 0 || port == 443) {
        return Err(std::io::Error::other(
            "SEREIN_WEBTRANSPORT_PUBLIC_AUTHORITY must be host:port with an explicit non-443 port",
        )
        .into());
    }
    let cert = read_quic_pem_file(&cert)?;
    let key = read_quic_pem_file(&key)?;
    let tls = quic_server::server_config_from_pem_with_alpn(&cert, &key, b"h3")
        .map_err(std::io::Error::other)?;
    let certificate_sha256 =
        quic_server::leaf_certificate_sha256(&cert).map_err(std::io::Error::other)?;
    let not_after: u64 = not_after.trim().parse()?;
    let now = push_provider::unix_now();
    let not_before = now.saturating_sub(60);
    if not_after <= now
        || not_after - not_before > serein_core::server_identity::MAX_WEBTRANSPORT_BINDING_SECONDS
    {
        return Err(std::io::Error::other(
            "SEREIN_WEBTRANSPORT_CERT_NOT_AFTER must be in the future and at most 14 days away",
        )
        .into());
    }
    Ok(Some(WebTransportListenerConfig {
        listen: listen.parse()?,
        tls,
        authority,
        path: WEBTRANSPORT_CALL_PATH.to_owned(),
        origin,
        certificate_sha256,
        not_before,
        not_after,
    }))
}
const WEBTRANSPORT_CALL_PATH: &str = "/serein/webtransport/v1";

fn quic_listener_config_from_env() -> Result<Option<QuicListenerConfig>, Box<dyn std::error::Error>>
{
    let bind = env::var("SEREIN_QUIC_LISTEN_ADDR").ok();
    let cert = env::var("SEREIN_QUIC_TLS_CERT_PEM").ok();
    let key = env::var("SEREIN_QUIC_TLS_KEY_PEM").ok();
    match(bind,cert,key){
        (None,None,None)=>Ok(None),
        (Some(bind),Some(cert_path),Some(key_path))=>{
            let addr:SocketAddr=bind.parse()?;
            let cert=read_quic_pem_file(&cert_path)?;
            let key=read_quic_pem_file(&key_path)?;
            let config=quic_server::server_config_from_pem(&cert,&key).map_err(std::io::Error::other)?;
            Ok(Some((addr,config)))
        }
        _=>Err(std::io::Error::other("SEREIN_QUIC_LISTEN_ADDR, SEREIN_QUIC_TLS_CERT_PEM, and SEREIN_QUIC_TLS_KEY_PEM must be configured together").into()),
    }
}
fn auth_reply(ctx: &AuthContext) -> AuthReply {
    AuthReply {
        user: UserReply {
            id: ctx.user_id,
            username: ctx.username.clone(),
            email: ctx.email.clone(),
            display_name: ctx.display_name.clone(),
            email_verified: ctx.email_verified,
        },
        device: DeviceReply {
            id: ctx.device_id,
            name: ctx.device_name.clone(),
        },
    }
}
async fn create_device_session(
    db: &PgPool,
    user_id: Uuid,
    device_name: &str,
    platform: &str,
    requested_device_id: Option<Uuid>,
) -> Result<(Uuid, String), sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
    let mut device_id = requested_device_id.unwrap_or_else(Uuid::new_v4);
    let existing = sqlx::query_as::<_, (Uuid, bool)>(
        "SELECT user_id,revoked_at IS NOT NULL FROM devices WHERE id=$1 FOR UPDATE",
    )
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;
    match existing {
        Some((owner, false)) if owner == user_id => {
            sqlx::query("UPDATE devices SET label=$2,platform=$3,last_seen_at=now() WHERE id=$1")
                .bind(device_id)
                .bind(device_name)
                .bind(platform)
                .execute(&mut *tx)
                .await?;
        }
        Some(_) => {
            device_id = Uuid::new_v4();
            sqlx::query("INSERT INTO devices(id,user_id,label,platform) VALUES($1,$2,$3,$4)")
                .bind(device_id)
                .bind(user_id)
                .bind(device_name)
                .bind(platform)
                .execute(&mut *tx)
                .await?;
        }
        None => {
            sqlx::query("INSERT INTO devices(id,user_id,label,platform) VALUES($1,$2,$3,$4)")
                .bind(device_id)
                .bind(user_id)
                .bind(device_name)
                .bind(platform)
                .execute(&mut *tx)
                .await?;
        }
    }
    // A device is eligible for election only after its new 30-day auth session exists.
    let token = new_token();
    let hash = token_hash(&token);
    sqlx::query("INSERT INTO auth_sessions(token_hash,user_id,device_id,expires_at) VALUES($1,$2,$3,now()+make_interval(secs => $4::double precision))").bind(&hash).bind(user_id).bind(device_id).bind(SESSION_SECONDS as f64).execute(&mut *tx).await?;
    sqlx::query(r#"UPDATE accounts a SET main_device_id=(SELECT d.id FROM devices d WHERE d.user_id=a.id AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) ORDER BY CASE WHEN d.platform IN ('android','ios') THEN 0 ELSE 1 END,d.created_at ASC,d.id ASC LIMIT 1),main_device_designated=TRUE WHERE a.id=$1 AND NOT a.main_device_designated AND EXISTS(SELECT 1 FROM devices d WHERE d.user_id=a.id AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()))"#).bind(user_id).execute(&mut *tx).await?;
    sqlx::query(r#"UPDATE accounts a SET main_device_id=(SELECT d.id FROM devices d WHERE d.user_id=a.id AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) ORDER BY CASE WHEN d.platform IN ('android','ios') THEN 0 ELSE 1 END,d.created_at ASC,d.id ASC LIMIT 1) WHERE a.id=$1 AND a.main_device_designated AND a.main_device_id IS NOT NULL AND EXISTS(SELECT 1 FROM devices d WHERE d.user_id=a.id AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now())) AND (EXISTS(SELECT 1 FROM devices m WHERE m.user_id=a.id AND m.revoked_at IS NULL AND m.platform IN ('android','ios') AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=m.id AND s.user_id=m.user_id AND s.expires_at>now())) OR NOT EXISTS(SELECT 1 FROM auth_sessions s JOIN devices current_main ON current_main.id=s.device_id WHERE current_main.id=a.main_device_id AND current_main.user_id=a.id AND current_main.revoked_at IS NULL AND s.user_id=a.id AND s.expires_at>now()))"#).bind(user_id).execute(&mut *tx).await?;
    sqlx::query("UPDATE history_sync_requests SET status='cancelled' WHERE user_id=$1 AND status IN ('pending','transferring','ready') AND main_device_id IS DISTINCT FROM (SELECT main_device_id FROM accounts WHERE id=$1)").bind(user_id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM history_sync_batches b USING history_sync_requests r WHERE b.request_id=r.id AND r.user_id=$1 AND r.status='cancelled'").bind(user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((device_id, token))
}
async fn register(State(state): State<AppState>, Json(input): Json<RegisterInput>) -> Response {
    let username = normalise_username(&input.username);
    let email = input.email.trim().to_ascii_lowercase();
    let display = input.display_name.trim();
    if !valid_username(&username) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "username must be 3–32 lowercase letters, digits, dots, dashes, or underscores",
        );
    }
    if !valid_email(&email) {
        return api_error(StatusCode::BAD_REQUEST, "enter a valid email address");
    }
    if !(2..=48).contains(&display.chars().count()) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "display name must be 2–48 characters",
        );
    }

    let existing=match sqlx::query_as::<_,(Uuid,String,String,String,bool)>(
        "SELECT id,username,email,password_hash,email_verified FROM accounts WHERE username=$1 OR email=$2 ORDER BY id"
    ).bind(&username).bind(&email).fetch_all(&state.db).await{
        Ok(rows)=>rows,
        Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"account registration is temporarily unavailable"),
    };
    if !existing.is_empty() {
        if existing.len() == 1 {
            let (user_id, stored_username, stored_email, password_hash, verified) = &existing[0];
            let same_account = stored_username == &username && stored_email == &email;
            let password_matches = PasswordHash::new(password_hash).ok().is_some_and(|parsed| {
                Argon2::default()
                    .verify_password(input.password.as_bytes(), &parsed)
                    .is_ok()
            });
            if same_account && !verified && password_matches {
                match ensure_verification_challenge(&state.db,&state.mailer,*user_id,stored_email).await{
                    Ok(())=>return verification_response(StatusCode::ACCEPTED,stored_email,"This account needs email verification. Check your inbox or resend the code after the short wait.","email"),
                    Err(error) if cooldown_seconds(&error).is_some()||error=="send_limit"=>return verification_response(StatusCode::ACCEPTED,stored_email,"This account needs email verification. Check your inbox or wait briefly before requesting another code.","email"),
                    Err(error)=>{
                        warn!(provider=state.mailer.provider_name(),failure=otp_failure_kind(&error),provider_status=otp_provider_status(&error),"verification delivery could not be prepared for an existing unverified account");
                        return verification_response(StatusCode::SERVICE_UNAVAILABLE,stored_email,"Your account is saved but a verification code is not currently available. Try again shortly.","unavailable");
                    }
                }
            }
        }
        let message = if existing.iter().any(|row| row.1 == username) {
            account_unique_conflict(Some("accounts_username_key")).unwrap()
        } else {
            account_unique_conflict(Some("accounts_email_key")).unwrap()
        };
        return api_error(StatusCode::CONFLICT, message);
    }

    if !state.mailer.is_enabled() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "email verification is not configured",
        );
    }
    let [pw_length, pw_upper, pw_lower, pw_digit, pw_bytes] =
        registration_password_requirements(&input.password);
    if !pw_length {
        return api_error(
            StatusCode::BAD_REQUEST,
            "password must contain at least 8 characters",
        );
    }
    if !pw_bytes {
        return api_error(
            StatusCode::BAD_REQUEST,
            "password must be no more than 1024 UTF-8 bytes",
        );
    }
    if !(pw_upper && pw_lower && pw_digit) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "password must include an uppercase letter, a lowercase letter, and a number",
        );
    }
    let salt = SaltString::generate(&mut OsRng);
    let password_hash = match Argon2::default().hash_password(input.password.as_bytes(), &salt) {
        Ok(hash) => hash.to_string(),
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not create account",
            )
        }
    };
    let user_id = Uuid::new_v4();
    if let Err(error)=sqlx::query("INSERT INTO accounts(id,username,email,display_name,password_hash,email_verified) VALUES($1,$2,$3,$4,$5,FALSE)")
        .bind(user_id).bind(&username).bind(&email).bind(display).bind(password_hash).execute(&state.db).await{
        if let Some(message)=account_unique_conflict(error.as_database_error().and_then(|db_error|db_error.constraint())){return api_error(StatusCode::CONFLICT,message);}
        warn!("account registration insert failed");
        return api_error(StatusCode::SERVICE_UNAVAILABLE,"account registration is temporarily unavailable");
    }
    match ensure_account_backup_key(&state.db, user_id).await {
        Ok(mut key) => key.zeroize(),
        Err(_) => {
            warn!("per-account backup key will be provisioned on first authorized backup operation")
        }
    }
    if let Err(error) =
        issue_verification_code(&state.db, &state.mailer, user_id, &email, false).await
    {
        warn!(
            provider = state.mailer.provider_name(),
            failure = otp_failure_kind(&error),
            provider_status = otp_provider_status(&error),
            "verification email delivery failed after account creation"
        );
        return verification_response(StatusCode::SERVICE_UNAVAILABLE,&email,"Your account is saved but the verification code could not be sent. Try resending shortly.","unavailable");
    }
    (StatusCode::ACCEPTED,Json(serde_json::json!({"verification":{"required":true,"verified":false,"delivery":"email","email":email},"message":"Check your email for a verification code."}))).into_response()
}

async fn verify_email(
    State(state): State<AppState>,
    Json(input): Json<VerifyEmailInput>,
) -> Response {
    let email = input.email.trim().to_ascii_lowercase();
    if !valid_email(&email)
        || input.code.len() != 6
        || !input.code.bytes().all(|b| b.is_ascii_digit())
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "enter a valid email and six-digit verification code",
        );
    }
    let user_id = match sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM accounts WHERE email=$1 AND email_verified=FALSE",
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(id)) => id,
        Ok(None) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "verification code is invalid or expired",
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification service unavailable",
            )
        }
    };
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification service unavailable",
            )
        }
    };
    let challenge=sqlx::query_as::<_,(String,bool,i16)>("SELECT code_hash,expires_at>now(),attempt_count FROM email_verification_challenges WHERE user_id=$1 FOR UPDATE").bind(user_id).fetch_optional(&mut *tx).await;
    let challenge = match challenge {
        Ok(Some(value)) => value,
        Ok(None) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::BAD_REQUEST,
                "verification code is invalid or expired",
            );
        }
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification service unavailable",
            );
        }
    };
    let (code_hash, not_expired, attempts) = challenge;
    if !not_expired || attempts >= 5 {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::BAD_REQUEST,
            "verification code is invalid or expired",
        );
    }
    let parsed = match PasswordHash::new(&code_hash) {
        Ok(v) => v,
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "verification could not be completed",
            );
        }
    };
    if Argon2::default()
        .verify_password(input.code.as_bytes(), &parsed)
        .is_err()
    {
        if sqlx::query("UPDATE email_verification_challenges SET attempt_count=attempt_count+1 WHERE user_id=$1").bind(user_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"verification service unavailable");}
        if tx.commit().await.is_err() {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification service unavailable",
            );
        }
        return api_error(
            StatusCode::BAD_REQUEST,
            "verification code is invalid or expired",
        );
    }
    let updated = match sqlx::query(
        "UPDATE accounts SET email_verified=TRUE WHERE id=$1 AND email_verified=FALSE",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    {
        Ok(result) => result.rows_affected(),
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification service unavailable",
            );
        }
    };
    if updated != 1 {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::BAD_REQUEST,
            "verification code is invalid or expired",
        );
    }
    if sqlx::query("DELETE FROM email_verification_challenges WHERE user_id=$1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "verification service unavailable",
        );
    }
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "verification service unavailable",
        );
    }
    let device_name = input.device_name.as_deref().unwrap_or("Web browser").trim();
    let device_name = if device_name.is_empty() {
        "Web browser"
    } else {
        device_name
    };
    let Some(platform) = normalize_device_platform(input.device_platform.as_deref(), device_name)
    else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "device_platform must be web, android, or ios",
        );
    };
    let (device_id, token) =
        match create_device_session(&state.db, user_id, device_name, platform, input.device_id)
            .await
        {
            Ok(v) => v,
            Err(_) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "email verified; sign in to create a session",
                )
            }
        };
    let ctx = match sqlx::query_as::<_, (String, String, String)>(
        "SELECT username,email,display_name FROM accounts WHERE id=$1",
    )
    .bind(user_id)
    .fetch_one(&state.db)
    .await
    {
        Ok((username, email, display_name)) => AuthContext {
            user_id,
            username,
            email,
            display_name,
            email_verified: true,
            device_id,
            device_name: device_name.into(),
            session_hash: token_hash(&token),
        },
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "email verified; sign in to continue",
            )
        }
    };
    let mut response=Json(serde_json::json!({"account":auth_reply(&ctx),"verification":{"required":false,"verified":true}})).into_response();
    attach_session_cookie(&mut response, &token, state.cookie_secure);
    response
}

async fn resend_verification(
    State(state): State<AppState>,
    Json(input): Json<ResendVerificationInput>,
) -> Response {
    let identity = input.identity.trim().to_ascii_lowercase();
    if identity.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "enter your email or username");
    }
    if !state.mailer.is_enabled() {
        warn!("verification resend blocked because email delivery is disabled");
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "email verification is not configured",
        );
    }
    let account = match sqlx::query_as::<_, (Uuid, bool, String)>(
        "SELECT id,email_verified,email FROM accounts WHERE email=$1 OR username=$1",
    )
    .bind(&identity)
    .fetch_optional(&state.db)
    .await
    {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification service unavailable",
            )
        }
    };
    if let Some((user_id, _, email)) = account {
        if let Err(error) =
            issue_verification_code(&state.db, &state.mailer, user_id, &email, true).await
        {
            warn!(
                provider = state.mailer.provider_name(),
                failure = otp_failure_kind(&error),
                provider_status = otp_provider_status(&error),
                "verification resend failed"
            );
            if let Some(seconds) = cooldown_seconds(&error) {
                return resend_cooldown_response(seconds);
            }
            if error == "send_limit" {
                return api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "daily verification-code send limit reached; try again later",
                );
            }
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification email could not be sent",
            );
        }
    }
    resend_accepted_response()
}

async fn issue_verification_code(
    db: &PgPool,
    mailer: &mail::Mailer,
    user_id: Uuid,
    email: &str,
    resend: bool,
) -> Result<(), String> {
    if !mailer.is_enabled() {
        return Err("email delivery is not configured".into());
    }
    let mut raw = [0u8; 4];
    OsRng.fill_bytes(&mut raw);
    let code = format!("{:06}", u32::from_be_bytes(raw) % 1_000_000);
    let salt = SaltString::generate(&mut OsRng);
    let code_hash = Argon2::default()
        .hash_password(code.as_bytes(), &salt)
        .map_err(|e| format!("OTP hash failed: {e}"))?
        .to_string();
    let mut tx = db
        .begin()
        .await
        .map_err(|e| format!("OTP transaction failed: {e}"))?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext('email-verification'))")
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("OTP lock failed: {e}"))?;
    let old=sqlx::query_as::<_,(i16,bool,bool,i64)>("SELECT send_count,window_started_at>now()-interval '24 hours',resend_after>now(),GREATEST(1,CEIL(EXTRACT(EPOCH FROM (resend_after-now()))))::BIGINT FROM email_verification_challenges WHERE user_id=$1 FOR UPDATE").bind(user_id).fetch_optional(&mut *tx).await.map_err(|e|format!("OTP lookup failed: {e}"))?;
    let send_count = match old {
        None => 1,
        Some((count, active, waiting, retry_after)) => {
            if resend && waiting {
                return Err(format!("cooldown:{retry_after}"));
            }
            if resend && active && count >= 5 {
                return Err("send_limit".into());
            }
            if active {
                count.saturating_add(1)
            } else {
                1
            }
        }
    };
    sqlx::query("INSERT INTO email_verification_challenges(user_id,code_hash,expires_at,resend_after,attempt_count,send_count,window_started_at) VALUES($1,$2,now()+interval '10 minutes',now()+interval '60 seconds',0,$3,now()) ON CONFLICT(user_id) DO UPDATE SET code_hash=EXCLUDED.code_hash,expires_at=EXCLUDED.expires_at,resend_after=EXCLUDED.resend_after,attempt_count=0,send_count=$3,window_started_at=CASE WHEN email_verification_challenges.window_started_at<=now()-interval '24 hours' THEN now() ELSE email_verification_challenges.window_started_at END").bind(user_id).bind(code_hash).bind(send_count).execute(&mut *tx).await.map_err(|e|format!("OTP save failed: {e}"))?;
    tx.commit()
        .await
        .map_err(|e| format!("OTP commit failed: {e}"))?;
    mailer.send_otp(email, &code).await?;
    info!(
        provider = mailer.provider_name(),
        "verification email accepted by configured provider"
    );
    Ok(())
}

async fn ensure_verification_challenge(
    db: &PgPool,
    mailer: &mail::Mailer,
    user_id: Uuid,
    email: &str,
) -> Result<(), String> {
    let (exists,active)=sqlx::query_as::<_,(bool,bool)>("SELECT EXISTS(SELECT 1 FROM email_verification_challenges WHERE user_id=$1),EXISTS(SELECT 1 FROM email_verification_challenges WHERE user_id=$1 AND expires_at>now())")
        .bind(user_id).fetch_one(db).await.map_err(|_|"verification challenge lookup failed".to_owned())?;
    if active {
        return Ok(());
    }
    issue_verification_code(db, mailer, user_id, email, exists).await
}

fn cooldown_seconds(error: &str) -> Option<u64> {
    error
        .strip_prefix("cooldown:")
        .and_then(|value| value.parse().ok())
        .or_else(|| (error == "cooldown").then_some(60))
}
fn otp_provider_status(error: &str) -> Option<u16> {
    error
        .strip_prefix("mail API returned HTTP ")
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
}

fn otp_failure_kind(error: &str) -> &'static str {
    if cooldown_seconds(error).is_some() {
        "cooldown"
    } else if error == "send_limit" {
        "send_limit"
    } else if error.starts_with("mail API")
        || error == "SMTP delivery failed"
        || error == "Email delivery is not configured"
        || error == "email delivery is not configured"
    {
        "provider_delivery"
    } else if error.starts_with("OTP hash") {
        "challenge_hash_generation"
    } else if error.starts_with("OTP transaction") {
        "challenge_db_begin"
    } else if error.starts_with("OTP lock") {
        "challenge_db_lock"
    } else if error.starts_with("OTP lookup") || error.starts_with("verification challenge lookup")
    {
        "challenge_db_lookup"
    } else if error.starts_with("OTP save") {
        "challenge_db_write"
    } else if error.starts_with("OTP commit") {
        "challenge_db_commit"
    } else {
        "challenge_generation_or_delivery"
    }
}

async fn login(State(state): State<AppState>, Json(input): Json<LoginInput>) -> Response {
    let identity = input.identity.trim().to_ascii_lowercase();
    if identity.is_empty() || input.password.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "enter your username/email and password",
        );
    }
    let row = match sqlx::query_as::<_, (Uuid, String, String, bool)>(
        "SELECT id,email,password_hash,email_verified FROM accounts WHERE username=$1 OR email=$1",
    )
    .bind(&identity)
    .fetch_optional(&state.db)
    .await
    {
        Ok(row) => row,
        Err(_) => {
            warn!("login lookup failed");
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "account service unavailable",
            );
        }
    };
    let Some((user_id, email, password_hash, email_verified)) = row else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid username/email or password",
        );
    };
    let parsed = match PasswordHash::new(&password_hash) {
        Ok(p) => p,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored credential could not be verified",
            )
        }
    };
    if Argon2::default()
        .verify_password(input.password.as_bytes(), &parsed)
        .is_err()
    {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid username/email or password",
        );
    }
    if !email_verified {
        let (message,delivery)=match ensure_verification_challenge(&state.db,&state.mailer,user_id,&email).await{
            Ok(())=>("Email verification is required. Check your inbox for the code.","email"),
            Err(error) if cooldown_seconds(&error).is_some()=>("Email verification is required. A code was recently requested; wait briefly before resending.","email"),
            Err(error) if error=="send_limit"=>("Email verification is required. The resend limit was reached; try again later.","limited"),
            Err(error)=>{warn!(provider=state.mailer.provider_name(),failure=otp_failure_kind(&error),provider_status=otp_provider_status(&error),"verification email could not be prepared after unverified sign-in");("Email verification is required, but code delivery is currently unavailable. Try again shortly.","unavailable")}
        };
        return verification_response(StatusCode::FORBIDDEN, &email, message, delivery);
    }
    let (message,delivery)=match ensure_verification_challenge(&state.db,&state.mailer,user_id,&email).await{
        Ok(())=>("A sign-in code was sent to your verified email. Enter it to finish signing in.","email"),
        Err(error) if cooldown_seconds(&error).is_some()=>("A sign-in code was recently requested. Check your inbox or wait briefly before resending.","email"),
        Err(error) if error=="send_limit"=>("The sign-in code limit was reached. Try again later.","limited"),
        Err(error)=>{warn!(provider=state.mailer.provider_name(),failure=otp_failure_kind(&error),provider_status=otp_provider_status(&error),"login OTP could not be prepared");("Sign-in code delivery is currently unavailable. Try again shortly.","unavailable")}
    };
    verification_login_response(&email, message, delivery)
}
async fn verify_login(
    State(state): State<AppState>,
    Json(input): Json<VerifyLoginInput>,
) -> Response {
    let identity = input.identity.trim().to_ascii_lowercase();
    if identity.is_empty()
        || input.password.is_empty()
        || input.code.len() != 6
        || !input.code.bytes().all(|b| b.is_ascii_digit())
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "enter your sign-in credentials and six-digit code",
        );
    }
    let account=match sqlx::query_as::<_,(Uuid,String,String,String,String,bool)>("SELECT id,username,email,display_name,password_hash,email_verified FROM accounts WHERE username=$1 OR email=$1").bind(&identity).fetch_optional(&state.db).await{
        Ok(Some(value))=>value,Ok(None)=>return api_error(StatusCode::UNAUTHORIZED,"invalid sign-in credentials or code"),Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"sign-in service unavailable")
    };
    let (user_id, username, email, display_name, password_hash, email_verified) = account;
    if !email_verified {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid sign-in credentials or code",
        );
    }
    let parsed = match PasswordHash::new(&password_hash) {
        Ok(value) => value,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored credential could not be verified",
            )
        }
    };
    if Argon2::default()
        .verify_password(input.password.as_bytes(), &parsed)
        .is_err()
    {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid sign-in credentials or code",
        );
    }
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "sign-in service unavailable",
            )
        }
    };
    let challenge=sqlx::query_as::<_,(String,bool,i16)>("SELECT code_hash,expires_at>now(),attempt_count FROM email_verification_challenges WHERE user_id=$1 FOR UPDATE").bind(user_id).fetch_optional(&mut *tx).await;
    let (code_hash, not_expired, attempts) = match challenge {
        Ok(Some(value)) => value,
        Ok(None) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::BAD_REQUEST,
                "sign-in code is invalid or expired",
            );
        }
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "sign-in service unavailable",
            );
        }
    };
    if !not_expired || attempts >= 5 {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::BAD_REQUEST,
            "sign-in code is invalid or expired",
        );
    }
    let parsed = match PasswordHash::new(&code_hash) {
        Ok(value) => value,
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "sign-in could not be completed",
            );
        }
    };
    if Argon2::default()
        .verify_password(input.code.as_bytes(), &parsed)
        .is_err()
    {
        if sqlx::query("UPDATE email_verification_challenges SET attempt_count=attempt_count+1 WHERE user_id=$1").bind(user_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"sign-in service unavailable");}
        if tx.commit().await.is_err() {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "sign-in service unavailable",
            );
        }
        return api_error(
            StatusCode::BAD_REQUEST,
            "sign-in code is invalid or expired",
        );
    }
    if sqlx::query("UPDATE email_verification_challenges SET expires_at=now(),resend_after=now(),attempt_count=5 WHERE user_id=$1").bind(user_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"sign-in service unavailable");}
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sign-in service unavailable",
        );
    }
    let label = input.device_name.as_deref().unwrap_or("Web browser").trim();
    let label = if label.is_empty() {
        "Web browser"
    } else {
        label
    };
    let Some(platform) = normalize_device_platform(input.device_platform.as_deref(), label) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "device_platform must be web, android, or ios",
        );
    };
    let (device_id, token) =
        match create_device_session(&state.db, user_id, label, platform, input.device_id).await {
            Ok(value) => value,
            Err(_) => {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not create session")
            }
        };
    let ctx = AuthContext {
        user_id,
        username,
        email,
        display_name,
        email_verified: true,
        device_id,
        device_name: label.into(),
        session_hash: token_hash(&token),
    };
    let mut response=Json(serde_json::json!({"account":auth_reply(&ctx),"verification":{"required":false,"verified":true}})).into_response();
    attach_session_cookie(&mut response, &token, state.cookie_secure);
    response
}

/// Device push tokens, held in Postgres and read only at the moment of a request.
///
/// The hub still never sees a token: it records only *that* a device can be woken, and the
/// transport asks this directory for the credential itself. Two rules keep this from becoming
/// a call record — a row exists only while the device is registered, and the provider's "this
/// token is gone" answer deletes it immediately. Nothing here names a call or a caller.
struct PgTokenDirectory {
    db: sqlx::PgPool,
}

impl PgTokenDirectory {
    fn new(db: sqlx::PgPool) -> Self {
        Self { db }
    }
}

impl push_provider::TokenDirectory for PgTokenDirectory {
    fn tokens_for(&self, device_id: Uuid) -> Option<push_provider::DeviceTokens> {
        // The transport trait is synchronous (the hub plans under its own lock and the delivery
        // pass is already off the request path), so this uses `block_in_place` on the multi-
        // threaded runtime with a *short* dedicated connection, not a pool-wide stall.
        let db = self.db.clone();
        let rows = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                // A signed-out device is revoked, and a revoked device must not be rung: the
                // row survives a sign-out on purpose (so a re-sign-in can reuse the endpoint),
                // which means the liveness test has to happen here. Without the join, signing
                // out left the phone ringable for the rest of any call it had joined.
                sqlx::query_as::<_, (String, String)>(
                    "SELECT t.platform, t.token FROM device_push_tokens t JOIN devices d ON d.id=t.device_id WHERE t.device_id=$1 AND d.revoked_at IS NULL",
                )
                .bind(device_id)
                .fetch_all(&db)
                .await
            })
        })
        .ok()?;
        if rows.is_empty() {
            return None;
        }
        let mut tokens = push_provider::DeviceTokens {
            apns: None,
            fcm: None,
            webpush: None,
        };
        for (platform, token) in rows {
            match platform.as_str() {
                "ios" => tokens.apns = Some(token),
                "android" => tokens.fcm = Some(token),
                // A subscription that does not parse is treated as absent: sending to half of one
                // would produce a request no push service can verify.
                "webpush" => {
                    tokens.webpush = serde_json::from_str::<serde_json::Value>(&token)
                        .ok()
                        .and_then(|value| {
                            Some(serein_core::push_webpush::WebPushSubscription {
                                endpoint: value.get("endpoint")?.as_str()?.to_owned(),
                                p256dh: value.get("p256dh")?.as_str()?.to_owned(),
                                auth: value.get("auth")?.as_str()?.to_owned(),
                            })
                        })
                        .filter(|subscription| subscription.validate().is_ok());
                }
                _ => {}
            }
        }
        if tokens.is_empty() {
            return None;
        }
        Some(tokens)
    }

    fn forget(&self, device_id: Uuid, platform: push_provider::ProviderKind) {
        let column = match platform {
            push_provider::ProviderKind::Apns => "ios",
            push_provider::ProviderKind::Fcm => "android",
            push_provider::ProviderKind::WebPush => "webpush",
        };
        let db = self.db.clone();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let _ = sqlx::query(
                    "DELETE FROM device_push_tokens WHERE device_id=$1 AND platform=$2",
                )
                .bind(device_id)
                .bind(column)
                .execute(&db)
                .await;
            })
        });
    }
}

/// Register this device's push endpoint.
///
/// Stores the credential the hub would need and nothing else: it decides *whether* a wake-up is
/// appropriate, the credential is only *how*. A browser tab is accepted only with a Web Push
/// subscription — a closed tab is unreachable, but a live one can be woken, and refusing the
/// subscription outright would make the two-way web call the one client that cannot ring. A
/// browser registration with no subscription is still refused: the switch could not work.
async fn register_push_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PushEndpointInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(platform) = call_hub::PushPlatform::parse(&input.platform) else {
        return api_error(StatusCode::BAD_REQUEST, "unsupported push platform");
    };
    let is_browser = matches!(platform, call_hub::PushPlatform::Browser);
    if is_browser && input.webpush.is_none() && input.token.is_none() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "a browser registration needs a web push subscription",
        );
    }
    // A Web Push subscription is validated the same way and for the same reason.
    let webpush = match input.webpush.as_ref() {
        None => None,
        Some(raw) => match raw.parsed() {
            Ok(subscription) => Some(subscription),
            Err(error) => {
                return api_error(StatusCode::BAD_REQUEST, error.as_str());
            }
        },
    };
    if webpush.is_some()
        && !matches!(
            platform,
            call_hub::PushPlatform::Android
                | call_hub::PushPlatform::Ios
                | call_hub::PushPlatform::Browser
        )
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "this platform cannot hold a web push subscription",
        );
    }
    // A token is checked before it is stored: a malformed one would cost a provider round trip
    // on every ringing pass and could never succeed.
    if let Some(token) = input.token.as_deref() {
        let verdict = match platform {
            call_hub::PushPlatform::Ios => push_provider::validate_apns_device_token(token),
            call_hub::PushPlatform::Android => push_provider::validate_fcm_device_token(token),
            _ => Ok(()),
        };
        if verdict.is_err() {
            return api_error(StatusCode::BAD_REQUEST, "malformed push token");
        }
    }
    if state
        .call_hub
        .register_push_endpoint(ctx.device_id, platform)
        .is_err()
    {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "push registration unavailable",
        );
    }
    let column = match platform {
        call_hub::PushPlatform::Ios => "ios",
        call_hub::PushPlatform::Android => "android",
        call_hub::PushPlatform::Browser => "webpush",
        call_hub::PushPlatform::DesktopCompanion => "webpush",
    };
    // A vendor token and a Web Push subscription are stored the same way: one row per device and
    // provider, overwritten in place, with nothing about a call in it. The Web Push row keeps the
    // endpoint and the two keys as JSON because all three are needed to send one message.
    let stored = match (input.token.as_deref(), webpush.as_ref()) {
        (Some(token), None)
            if matches!(
                platform,
                call_hub::PushPlatform::Ios | call_hub::PushPlatform::Android
            ) =>
        {
            Some(token.to_owned())
        }
        (None, Some(subscription)) => Some(
            serde_json::json!({
                "endpoint": subscription.endpoint,
                "p256dh": subscription.p256dh,
                "auth": subscription.auth,
            })
            .to_string(),
        ),
        _ => None,
    };
    let token_stored = stored.is_some();
    if let Some(value) = stored {
        if sqlx::query(
            "INSERT INTO device_push_tokens(device_id,platform,token) VALUES($1,$2,$3) ON CONFLICT(device_id,platform) DO UPDATE SET token=EXCLUDED.token,updated_at=now()",
        )
        .bind(ctx.device_id)
        .bind(column)
        .bind(&value)
        .execute(&state.db)
        .await
        .is_err()
        {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "push registration unavailable");
        }
    }
    Json(PushEndpointResponse {
        platform: platform.as_str(),
        delivery: push_delivery_capability(&state),
        token_stored,
    })
    .into_response()
}

/// Stop waking this device (notifications off, or signing out).
async fn clear_push_endpoint(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if state.call_hub.clear_push_endpoint(ctx.device_id).is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "push registration unavailable",
        );
    }
    // Notifications off, or signing out: the credential goes with the registration. A token
    // kept after the device asked to stop being woken is exactly the thing this endpoint exists
    // to delete.
    if sqlx::query("DELETE FROM device_push_tokens WHERE device_id=$1")
        .bind(ctx.device_id)
        .execute(&state.db)
        .await
        .is_err()
    {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "push registration unavailable",
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Exchange the opaque nonce from a wake-up for the call that is ringing.
///
/// The device must be authenticated as itself and the nonce must belong to one of its own
/// pending invitations. Anything else is a flat "no ringing invitation", so a payload
/// captured from a push provider tells its holder nothing.
async fn claim_ring(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ClaimRingInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(nonce) = decode_ring_nonce(&input.nonce).filter(|nonce| *nonce != [0; 16]) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid ring nonce");
    };
    let Ok(invitation) = state
        .call_hub
        .claim_ring_event(ctx.user_id, ctx.device_id, &nonce)
    else {
        return api_error(StatusCode::NOT_FOUND, "no ringing invitation");
    };
    let mut response = Json(ClaimRingResponse {
        call_id: invitation.call_id,
        media_mode: invitation.media_mode,
        invitation,
    })
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let token = match cookie_value(&headers) {
        Some(value) => value,
        None => return api_error(StatusCode::UNAUTHORIZED, "sign in required"),
    };
    let hash = token_hash(&token);
    let mut tx = match state.db.begin().await {
        Ok(value) => value,
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not end session"),
    };
    let (user_id, device_id) = match sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT user_id,device_id FROM auth_sessions WHERE token_hash=$1",
    )
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(value)) => value,
        Ok(None) => {
            let _ = tx.rollback().await;
            return api_error(StatusCode::UNAUTHORIZED, "sign in required");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not end session");
        }
    };
    if !matches!(
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await,
        Ok(Some(_))
    ) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not lock signed-in account",
        );
    }
    if !matches!(
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM devices WHERE id=$1 FOR UPDATE")
            .bind(device_id)
            .fetch_optional(&mut *tx)
            .await,
        Ok(Some(_))
    ) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not lock signed-in device",
        );
    }
    if sqlx::query("DELETE FROM auth_sessions WHERE device_id=$1")
        .bind(device_id)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not end device sessions",
        );
    }
    if sqlx::query("UPDATE devices SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1").bind(device_id).execute(&mut *tx).await.is_err()||sqlx::query("UPDATE accounts SET main_device_id=NULL WHERE main_device_id=$1").bind(device_id).execute(&mut *tx).await.is_err()||sqlx::query("UPDATE history_sync_requests SET status='cancelled' WHERE (main_device_id=$1 OR child_device_id=$1) AND status IN ('pending','transferring','ready')").bind(device_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM history_sync_batches b USING history_sync_requests r WHERE b.request_id=r.id AND r.status='cancelled' AND (r.main_device_id=$1 OR r.child_device_id=$1)").bind(device_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM device_public_keys WHERE device_id=$1").bind(device_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM device_push_tokens WHERE device_id=$1").bind(device_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"could not revoke signed-out device");}
    if tx.commit().await.is_err() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not end session");
    }
    let _ = state.call_hub.revoke_device(device_id);
    state.peers.remove(&device_id);
    let _ = state.quic_revocations.send(device_id);
    let mut response = Json(serde_json::json!({"ok":true,"device_revoked":true})).into_response();
    clear_session_cookie(&mut response, state.cookie_secure);
    response
}
async fn me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match authenticate(&state.db, &headers).await {
        Ok(Some(ctx)) => Json(auth_reply(&ctx)).into_response(),
        Ok(None) => api_error(StatusCode::UNAUTHORIZED, "sign in required"),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "account service unavailable",
        ),
    }
}

async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeleteAccountInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if input.password.is_empty() || input.password.len() > 4096 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "enter your current password to confirm account deletion",
        );
    }
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "account deletion is temporarily unavailable",
            )
        }
    };
    let account = match sqlx::query_as::<_, (String, String, String)>(
        "SELECT username,display_name,password_hash FROM accounts WHERE id=$1 FOR UPDATE",
    )
    .bind(ctx.user_id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(value)) => value,
        Ok(None) => {
            let _ = tx.rollback().await;
            return api_error(StatusCode::UNAUTHORIZED, "sign in required");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "account deletion is temporarily unavailable",
            );
        }
    };
    let (username, display_name, password_hash) = account;
    let parsed = match PasswordHash::new(&password_hash) {
        Ok(value) => value,
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "account deletion could not be verified",
            );
        }
    };
    if Argon2::default()
        .verify_password(input.password.as_bytes(), &parsed)
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::FORBIDDEN,
            "current password is incorrect; the account was not deleted",
        );
    }
    let devices =
        match sqlx::query_scalar::<_, Uuid>("SELECT id FROM devices WHERE user_id=$1 FOR UPDATE")
            .bind(ctx.user_id)
            .fetch_all(&mut *tx)
            .await
        {
            Ok(value) => value,
            Err(_) => {
                let _ = tx.rollback().await;
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "account deletion is temporarily unavailable",
                );
            }
        };
    if sqlx::query("UPDATE contacts SET contact_display_name=COALESCE(NULLIF(btrim($2),''),contact_display_name),deleted_at=COALESCE(deleted_at,now()) WHERE contact_id=$1 AND owner_id<>$1 AND deleted_at IS NULL").bind(ctx.user_id).bind(&display_name).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"account deletion is temporarily unavailable");}
    let account_id = ctx.user_id.to_string();
    let has_legacy_messages = match sqlx::query_scalar::<_, bool>(
        "SELECT to_regclass('public.offline_messages') IS NOT NULL",
    )
    .fetch_one(&mut *tx)
    .await
    {
        Ok(value) => value,
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "account deletion is temporarily unavailable",
            );
        }
    };
    if has_legacy_messages
        && sqlx::query(
            "DELETE FROM offline_messages WHERE sender IN ($1,$2) OR recipient IN ($1,$2)",
        )
        .bind(&account_id)
        .bind(&username)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "account deletion is temporarily unavailable",
        );
    }
    if sqlx::query("DELETE FROM accounts WHERE id=$1")
        .bind(ctx.user_id)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "account deletion is temporarily unavailable",
        );
    }
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "account deletion did not complete; retry after checking the account state",
        );
    }
    let _ = state.call_hub.revoke_user(ctx.user_id);
    for device_id in devices {
        let _ = state.call_hub.revoke_device(device_id);
        state.peers.remove(&device_id);
        let _ = state.quic_revocations.send(device_id);
    }
    let mut response=Json(serde_json::json!({"ok":true,"account_deleted":true,"username_released":true,"peer_history_retained_locally":true,"recreated_username_is_new_identity":true})).into_response();
    clear_session_cookie(&mut response, state.cookie_secure);
    response
}
fn decode_p256_coordinate(value: &str) -> Option<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut coordinate = [0u8; 32];
    coordinate.copy_from_slice(&bytes);
    Some(coordinate)
}
fn p256_public_key_fingerprint(key: &P256PublicJwk) -> Option<[u8; 64]> {
    if key.kty != "EC" || key.crv != "P-256" {
        return None;
    }
    let x = decode_p256_coordinate(&key.x)?;
    let y = decode_p256_coordinate(&key.y)?;
    let mut coordinates = [0u8; 64];
    coordinates[..32].copy_from_slice(&x);
    coordinates[32..].copy_from_slice(&y);
    Some(coordinates)
}
fn p256_key_bundle_fingerprint(layer1: &P256PublicJwk, layer2: &P256PublicJwk) -> Option<String> {
    let first = p256_public_key_fingerprint(layer1)?;
    let second = p256_public_key_fingerprint(layer2)?;
    parse_p256_public_jwk(layer1)?;
    parse_p256_public_jwk(layer2)?;
    let mut material = Vec::with_capacity(64 + 128);
    material.extend_from_slice(b"Serein ECDH P-256 device key bundle v2\0");
    material.extend_from_slice(&first);
    material.extend_from_slice(&second);
    Some(hex_lower(&Sha256::digest(material)))
}

async fn ensure_account_backup_key(db: &PgPool, user_id: Uuid) -> Result<[u8; 32], String> {
    let query =
        "SELECT key_version,at_rest_version,key_material FROM account_backup_keys WHERE user_id=$1";
    if let Some((key_version, at_rest_version, key_material)) =
        sqlx::query_as::<_, (i16, i16, Option<Vec<u8>>)>(query)
            .bind(user_id)
            .fetch_optional(db)
            .await
            .map_err(|_| "backup key storage is unavailable".to_owned())?
    {
        if key_version != 1 {
            return Err("stored backup key version is unsupported".into());
        }
        if at_rest_version == 2 {
            let mut bytes = key_material
                .ok_or_else(|| "stored per-account backup key is missing".to_owned())?;
            if bytes.len() != 32 {
                bytes.zeroize();
                return Err("stored per-account backup key has an invalid length".into());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            bytes.zeroize();
            return Ok(key);
        }
        return Err(
            "this account has a legacy encrypted backup key; it must be safely migrated before use"
                .into(),
        );
    }
    let mut candidate = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *candidate);
    sqlx::query("INSERT INTO account_backup_keys(user_id,key_version,at_rest_version,key_material,nonce,ciphertext) VALUES($1,1,2,$2,NULL,NULL) ON CONFLICT(user_id) DO NOTHING")
        .bind(user_id).bind(candidate.as_slice()).execute(db).await.map_err(|_|"backup key storage is unavailable".to_owned())?;
    let stored = sqlx::query_as::<_, (i16, i16, Option<Vec<u8>>)>(query)
        .bind(user_id)
        .fetch_optional(db)
        .await
        .map_err(|_| "backup key storage is unavailable".to_owned())?;
    let (key_version, at_rest_version, mut bytes) =
        stored.ok_or_else(|| "backup key storage is unavailable".to_owned())?;
    if key_version != 1 || at_rest_version != 2 {
        return Err("stored backup key version is unsupported or requires migration".into());
    }
    let mut bytes = bytes
        .take()
        .ok_or_else(|| "stored per-account backup key is missing".to_owned())?;
    if bytes.len() != 32 {
        bytes.zeroize();
        return Err("stored per-account backup key has an invalid length".into());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(key)
}
fn parse_p256_public_jwk(jwk: &P256PublicJwk) -> Option<PublicKey> {
    let coords = p256_public_key_fingerprint(jwk)?;
    let mut sec1 = [0u8; 65];
    sec1[0] = 4;
    sec1[1..].copy_from_slice(&coords);
    PublicKey::from_sec1_bytes(&sec1).ok()
}
/// SEC1 uncompressed point of a validated P-256 signing JWK, used for room
/// signing fingerprints and fixed-width readiness-proof verification.
fn call_signing_sec1(jwk: &P256PublicJwk) -> Option<[u8; 65]> {
    let public = parse_p256_public_jwk(jwk)?;
    let point = public.to_encoded_point(false);
    point.as_bytes().try_into().ok()
}
fn validate_call_control_envelope(
    wire: &[u8],
    call_id: Uuid,
    sender_device_id: Uuid,
    route: ControlRoute,
    signing_jwk: &P256PublicJwk,
) -> Result<[u8; 32], CallControlError> {
    let envelope = SignedCallControl::decode(wire)?;
    if *envelope.call_id() != *call_id.as_bytes()
        || *envelope.sender_device_id() != *sender_device_id.as_bytes()
        || *envelope.recipient_device_id() != *route.recipient_device_id.as_bytes()
        || envelope.membership_epoch() != route.membership_epoch
    {
        return Err(CallControlError::ContextMismatch);
    }
    let signing_key =
        parse_p256_public_jwk(signing_jwk).ok_or(CallControlError::InvalidSignature)?;
    let signing_point = signing_key.to_encoded_point(false);
    let signing_sec1 = signing_point.as_bytes();
    let signing_fingerprint: [u8; 32] = Sha256::digest(signing_sec1).into();
    envelope.verify_signature(signing_sec1, &signing_fingerprint)?;
    Ok(*envelope.nonce())
}
async fn get_backup_key_envelope(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<BackupKeyEnvelopeRequest>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    match enforce_action_limit(&state.db, ctx.user_id, "backup-key-envelope", 10).await {
        Ok(true) => {}
        Ok(false) => {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "backup-key access limit reached; try later",
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "backup key access is temporarily unavailable",
            )
        }
    }
    let Some(client_public) = parse_p256_public_jwk(&input.client_public_key) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid ephemeral P-256 public key",
        );
    };
    let backup_key = match ensure_account_backup_key(&state.db, ctx.user_id).await {
        Ok(value) => Zeroizing::new(value),
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "backup key is temporarily unavailable",
            )
        }
    };
    let server_secret = SecretKey::random(&mut OsRng);
    let server_public = server_secret.public_key();
    let shared = diffie_hellman(server_secret.to_nonzero_scalar(), client_public.as_affine());
    let point = server_public.to_encoded_point(false);
    let Some(server_x) = point.x() else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup key wrapping failed",
        );
    };
    let Some(server_y) = point.y() else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup key wrapping failed",
        );
    };
    let server_public_jwk = P256PublicJwk {
        kty: "EC".into(),
        crv: "P-256".into(),
        x: URL_SAFE_NO_PAD.encode(server_x),
        y: URL_SAFE_NO_PAD.encode(server_y),
    };
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let envelope_version = input.envelope_version.unwrap_or(1);
    if !matches!(envelope_version, 1 | 2) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "unsupported backup key envelope version",
        );
    }
    let user = ctx.user_id.to_string();
    let username = normalise_username(&ctx.username);
    let device = ctx.device_id.to_string();
    let client_x = input.client_public_key.x.clone();
    let client_y = input.client_public_key.y.clone();
    let server_x_text = server_public_jwk.x.clone();
    let server_y_text = server_public_jwk.y.clone();
    let salt_text = URL_SAFE_NO_PAD.encode(salt);
    let nonce_text = URL_SAFE_NO_PAD.encode(nonce);
    let info_value = if envelope_version == 2 {
        serde_json::json!([
            "serein-backup-key-envelope-kdf-v2",
            user,
            username,
            device,
            2,
            client_x,
            client_y,
            server_x_text,
            server_y_text
        ])
    } else {
        serde_json::json!([
            "serein-backup-key-envelope-kdf-v1",
            user,
            device,
            1,
            client_x,
            client_y,
            server_x_text,
            server_y_text
        ])
    };
    let aad_value = if envelope_version == 2 {
        serde_json::json!([
            "serein-backup-key-envelope-aad-v2",
            user,
            username,
            device,
            2,
            client_x,
            client_y,
            server_x_text,
            server_y_text,
            salt_text,
            nonce_text
        ])
    } else {
        serde_json::json!([
            "serein-backup-key-envelope-aad-v1",
            user,
            device,
            1,
            client_x,
            client_y,
            server_x_text,
            server_y_text,
            salt_text,
            nonce_text
        ])
    };
    let info =
        serde_json::to_vec(&info_value).expect("backup envelope metadata is JSON-serializable");
    let aad =
        serde_json::to_vec(&aad_value).expect("backup envelope metadata is JSON-serializable");
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    if Hkdf::<HkdfSha256>::new(Some(&salt), shared.raw_secret_bytes().as_slice())
        .expand(&info, &mut *wrap_key)
        .is_err()
    {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup key wrapping failed",
        );
    }
    let cipher = match Aes256Gcm::new_from_slice(&*wrap_key) {
        Ok(value) => value,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "backup key wrapping failed",
            )
        }
    };
    let ciphertext = match cipher.encrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: &backup_key[..],
            aad: &aad,
        },
    ) {
        Ok(value) => value,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "backup key wrapping failed",
            )
        }
    };
    Json(serde_json::json!({"key_version":envelope_version,"server_public_key":server_public_jwk,"salt":salt_text,"nonce":nonce_text,"ciphertext":URL_SAFE_NO_PAD.encode(ciphertext)})).into_response()
}

fn device_key_rotation_statement(
    user_id: Uuid,
    device_id: Uuid,
    old_fingerprint: &str,
    new_fingerprint: &str,
    timestamp: i64,
    epoch: i64,
) -> Vec<u8> {
    format!("SEREIN-DEVICE-KEY-ROTATION-V1\n{user_id}\n{device_id}\n{old_fingerprint}\n{new_fingerprint}\n{timestamp}\n{epoch}\n").into_bytes()
}
fn verify_device_key_rotation_signature(
    signing_key: &P256PublicJwk,
    statement: &[u8],
    proof: &str,
) -> bool {
    if proof.len() > 256 {
        return false;
    }
    let Some(public) = parse_p256_public_jwk(signing_key) else {
        return false;
    };
    let encoded = public.to_encoded_point(false);
    let Ok(verifying) = VerifyingKey::from_sec1_bytes(encoded.as_bytes()) else {
        return false;
    };
    let Ok(signature_bytes) = URL_SAFE_NO_PAD.decode(proof) else {
        return false;
    };
    let Ok(signature) = P256Signature::from_der(&signature_bytes) else {
        return false;
    };
    verifying.verify(statement, &signature).is_ok()
}

async fn register_device_public_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DevicePublicKeyInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if input.algorithm != "ECDH-P256" {
        return api_error(StatusCode::BAD_REQUEST, "unsupported device key algorithm");
    }
    let ratchet_version = input.ratchet_version.unwrap_or(2);
    if !matches!(ratchet_version, 2..=3) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "unsupported device ratchet version",
        );
    }
    let Some(fingerprint) =
        p256_key_bundle_fingerprint(&input.public_key, &input.layer2_public_key)
    else {
        return api_error(StatusCode::BAD_REQUEST, "invalid public device key bundle");
    };
    if input
        .signing_public_key
        .as_ref()
        .is_some_and(|key| parse_p256_public_jwk(key).is_none())
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid device signing key");
    }
    if input
        .rotation_proof
        .as_ref()
        .is_some_and(|proof| proof.is_empty() || proof.len() > 256)
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid key continuity proof");
    }
    let public_key = match serde_json::to_value(&input.public_key) {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "invalid public device key"),
    };
    let layer2_public_key = match serde_json::to_value(&input.layer2_public_key) {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "invalid layer-2 public device key"),
    };
    let signing_value = match input
        .signing_public_key
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
    {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "invalid device signing key"),
    };
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "device key service unavailable",
            )
        }
    };
    let existing=sqlx::query_as::<_,(Value,Option<Value>,String,i16,Option<Value>,i64,Option<String>,Option<String>)>("SELECT k.public_key,k.layer2_public_key,k.fingerprint,k.ratchet_version,k.signing_public_key,k.key_epoch,k.previous_fingerprint,k.rotation_proof FROM device_public_keys k JOIN devices d ON d.id=k.device_id AND d.user_id=k.user_id WHERE k.device_id=$1 AND k.user_id=$2 AND d.revoked_at IS NULL FOR UPDATE OF k").bind(ctx.device_id).bind(ctx.user_id).fetch_optional(&mut *tx).await;
    let (previous_fingerprint, rotation_proof) = match existing {
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "device key status unavailable",
            );
        }
        Ok(None) => {
            if let Some(signing_key) = input.signing_public_key.as_ref() {
                let epoch = input.key_epoch.unwrap_or(1);
                let statement = device_key_rotation_statement(
                    ctx.user_id,
                    ctx.device_id,
                    "",
                    &fingerprint,
                    input.rotation_timestamp.unwrap_or(0),
                    epoch,
                );
                if epoch != 1
                    || input.rotation_timestamp.unwrap_or(0) < 1
                    || !input.rotation_proof.as_deref().is_some_and(|proof| {
                        verify_device_key_rotation_signature(signing_key, &statement, proof)
                    })
                {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "initial device signing-key proof is invalid",
                    );
                }
            }
            let result=sqlx::query("INSERT INTO device_public_keys(device_id,user_id,algorithm,public_key,layer2_public_key,fingerprint,key_version,ratchet_version,signing_public_key,key_epoch,rotation_timestamp,rotation_proof) SELECT d.id,d.user_id,'ECDH-P256',$3,$4,$5,2,$6,$7,1,$8,$9 FROM devices d WHERE d.id=$1 AND d.user_id=$2 AND d.revoked_at IS NULL ON CONFLICT(device_id) DO NOTHING").bind(ctx.device_id).bind(ctx.user_id).bind(&public_key).bind(&layer2_public_key).bind(&fingerprint).bind(ratchet_version as i16).bind(&signing_value).bind(input.rotation_timestamp).bind(&input.rotation_proof).execute(&mut *tx).await;
            if !matches!(result,Ok(ref result) if result.rows_affected()==1) {
                let _ = tx.rollback().await;
                return api_error(
                    StatusCode::CONFLICT,
                    "active device key registration changed during update",
                );
            }
            (None, None)
        }
        Ok(Some((
            old_public,
            old_layer2,
            old_fingerprint,
            old_ratchet,
            old_signing,
            old_epoch,
            old_previous,
            old_proof,
        ))) => {
            if old_ratchet > ratchet_version as i16 {
                let _ = tx.rollback().await;
                return api_error(StatusCode::CONFLICT,"ratchet capability downgrade rejected; the higher published capability is preserved");
            }
            let same_bundle = old_fingerprint == fingerprint
                && old_public == public_key
                && old_layer2.as_ref() == Some(&layer2_public_key);
            let old_signing_key = old_signing
                .as_ref()
                .and_then(|value| serde_json::from_value::<P256PublicJwk>(value.clone()).ok());
            if same_bundle {
                if let (Some(old_key), Some(new_key)) =
                    (old_signing_key.as_ref(), input.signing_public_key.as_ref())
                {
                    if old_key != new_key {
                        let _ = tx.rollback().await;
                        return api_error(
                            StatusCode::CONFLICT,
                            "device signing-key identity or epoch cannot be replaced silently",
                        );
                    }
                }
                let mut resulting_signing = old_signing.clone();
                let mut resulting_proof = old_proof.clone();
                if old_signing.is_none() {
                    if let (Some(new_key), Some(new_value)) =
                        (input.signing_public_key.as_ref(), signing_value.as_ref())
                    {
                        let epoch = input.key_epoch.unwrap_or(1);
                        let statement = device_key_rotation_statement(
                            ctx.user_id,
                            ctx.device_id,
                            "",
                            &fingerprint,
                            input.rotation_timestamp.unwrap_or(0),
                            1,
                        );
                        if epoch != 1
                            || input.rotation_timestamp.unwrap_or(0) < 1
                            || !input.rotation_proof.as_deref().is_some_and(|proof| {
                                verify_device_key_rotation_signature(new_key, &statement, proof)
                            })
                        {
                            let _ = tx.rollback().await;
                            return api_error(
                                StatusCode::CONFLICT,
                                "legacy device signing-key bootstrap proof is invalid",
                            );
                        }
                        resulting_signing = Some(new_value.clone());
                        resulting_proof = input.rotation_proof.clone();
                    }
                }
                if sqlx::query("UPDATE device_public_keys SET ratchet_version=$3,signing_public_key=COALESCE(signing_public_key,$4),rotation_timestamp=COALESCE(rotation_timestamp,$6),rotation_proof=COALESCE(rotation_proof,$7) WHERE device_id=$1 AND user_id=$2 AND fingerprint=$5").bind(ctx.device_id).bind(ctx.user_id).bind(ratchet_version as i16).bind(resulting_signing).bind(&fingerprint).bind(input.rotation_timestamp).bind(&input.rotation_proof).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"device key capability could not be updated");}
                (old_previous, resulting_proof)
            } else {
                let Some(old_signer) = old_signing_key else {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::CONFLICT,
                        "legacy device key has no signing anchor; automatic rotation is blocked",
                    );
                };
                let Some(new_signer) = input.signing_public_key.as_ref() else {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::CONFLICT,
                        "changed device key requires cryptographic continuity proof",
                    );
                };
                let epoch = input.key_epoch.unwrap_or(0);
                let Some(proof) = input.rotation_proof.as_deref() else {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::CONFLICT,
                        "changed device key requires cryptographic continuity proof",
                    );
                };
                let statement = device_key_rotation_statement(
                    ctx.user_id,
                    ctx.device_id,
                    &old_fingerprint,
                    &fingerprint,
                    input.rotation_timestamp.unwrap_or(0),
                    epoch,
                );
                if old_signer != *new_signer
                    || epoch != old_epoch.saturating_add(1)
                    || input.rotation_timestamp.unwrap_or(0) < 1
                    || !verify_device_key_rotation_signature(&old_signer, &statement, proof)
                {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::CONFLICT,
                        "device key continuity proof is invalid or out of sequence",
                    );
                }
                let queued = match sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM queued_ciphertexts WHERE recipient_device_id=$1)",
                )
                .bind(ctx.device_id)
                .fetch_one(&mut *tx)
                .await
                {
                    Ok(v) => v,
                    Err(_) => {
                        let _ = tx.rollback().await;
                        return api_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "pending message key-safety check unavailable",
                        );
                    }
                };
                if queued {
                    let _ = tx.rollback().await;
                    return api_error(StatusCode::CONFLICT,"device key rotation is waiting for all old-key queued messages to be acknowledged or expire");
                }
                let active_sync=match sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM history_sync_requests WHERE (main_device_id=$1 OR child_device_id=$1) AND status IN ('pending','transferring','ready') AND expires_at>now())").bind(ctx.device_id).fetch_one(&mut *tx).await{Ok(value)=>value,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"history-sync key-safety check unavailable");}};
                if active_sync {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::CONFLICT,
                        "finish or cancel active history sync before rotating this device key",
                    );
                }
                let updated=sqlx::query("UPDATE device_public_keys SET public_key=$3,layer2_public_key=$4,fingerprint=$5,key_version=2,ratchet_version=$6,previous_fingerprint=$7,rotation_proof=$8,key_epoch=$9,rotation_timestamp=$10,rotated_at=now() WHERE device_id=$1 AND user_id=$2 AND fingerprint=$7").bind(ctx.device_id).bind(ctx.user_id).bind(&public_key).bind(&layer2_public_key).bind(&fingerprint).bind(ratchet_version as i16).bind(&old_fingerprint).bind(proof).bind(epoch).bind(input.rotation_timestamp).execute(&mut *tx).await;
                if !matches!(updated,Ok(ref result) if result.rows_affected()==1) {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "verified device key rotation could not be saved",
                    );
                }
                if sqlx::query("INSERT INTO device_key_rotation_history(device_id,key_epoch,old_fingerprint,new_fingerprint,proof,rotation_timestamp) VALUES($1,$2,$3,$4,$5,$6)").bind(ctx.device_id).bind(epoch).bind(&old_fingerprint).bind(&fingerprint).bind(proof).bind(input.rotation_timestamp).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"key continuity proof history could not be saved");}
                (Some(old_fingerprint), Some(proof.to_owned()))
            }
        }
    };
    let stored=sqlx::query_as::<_,(Value,Option<Value>,String,i32,i16,Option<Value>,i64,Option<i64>)>("SELECT public_key,layer2_public_key,fingerprint,key_version,ratchet_version,signing_public_key,key_epoch,rotation_timestamp FROM device_public_keys WHERE device_id=$1 AND user_id=$2").bind(ctx.device_id).bind(ctx.user_id).fetch_optional(&mut *tx).await;
    let Ok(Some((
        stored_key,
        Some(stored_layer2),
        stored_fingerprint,
        2,
        stored_ratchet,
        stored_signing,
        stored_epoch,
        stored_timestamp,
    ))) = stored
    else {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device key registration could not be verified",
        );
    };
    if stored_key != public_key
        || stored_layer2 != layer2_public_key
        || stored_fingerprint != fingerprint
        || stored_ratchet != ratchet_version as i16
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "a different device key remains registered",
        );
    }
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device key registration could not be committed",
        );
    }
    Json(serde_json::json!({"registered":true,"algorithm":"ECDH-P256","fingerprint":fingerprint,"key_version":2,"ratchet_version":ratchet_version,"signing_public_key":stored_signing,"key_epoch":stored_epoch,"previous_fingerprint":previous_fingerprint,"rotation_proof":rotation_proof,"rotation_timestamp":stored_timestamp})).into_response()
}

async fn list_own_device_keys(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let main_device_id = match sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT main_device_id FROM accounts WHERE id=$1",
    )
    .bind(ctx.user_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(value)) => value,
        Ok(None) => None,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "main-device designation unavailable",
            )
        }
    };
    let main_device_online = if let Some(id) = main_device_id {
        let active_session=match sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM auth_sessions s JOIN devices d ON d.id=s.device_id AND d.user_id=s.user_id AND d.revoked_at IS NULL WHERE s.device_id=$1 AND s.user_id=$2 AND s.expires_at>now())").bind(id).bind(ctx.user_id).fetch_one(&state.db).await{Ok(value)=>value,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"main-device session status unavailable")};
        active_session && state.peers.contains_key(&id)
    } else {
        false
    };
    let current_device_platform = match sqlx::query_scalar::<_, String>(
        "SELECT platform FROM devices WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL",
    )
    .bind(ctx.device_id)
    .bind(ctx.user_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(value) => value,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "current-device platform unavailable",
            )
        }
    };
    let preferred_mobile_device_id=match sqlx::query_scalar::<_,Uuid>("SELECT d.id FROM devices d WHERE d.user_id=$1 AND d.revoked_at IS NULL AND d.platform IN ('android','ios') AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) ORDER BY d.created_at ASC,d.id ASC LIMIT 1").bind(ctx.user_id).fetch_optional(&state.db).await{Ok(value)=>value,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"mobile main-device priority unavailable")};
    let main_device_platform = if let Some(id) = main_device_id {
        match sqlx::query_scalar::<_, String>(
            "SELECT platform FROM devices WHERE id=$1 AND revoked_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&state.db)
        .await
        {
            Ok(value) => value,
            Err(_) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "main-device platform unavailable",
                )
            }
        }
    } else {
        None
    };
    let rows=sqlx::query_as::<_,(Uuid,String,Value,Option<Value>,String,i32,i16,Option<Value>,i64,Option<String>,Option<String>,Option<i64>,Value)>("SELECT k.device_id,d.platform,k.public_key,k.layer2_public_key,k.fingerprint,k.key_version,k.ratchet_version,k.signing_public_key,k.key_epoch,k.previous_fingerprint,k.rotation_proof,k.rotation_timestamp,COALESCE((SELECT jsonb_agg(jsonb_build_object('key_epoch',h.key_epoch,'old_fingerprint',h.old_fingerprint,'new_fingerprint',h.new_fingerprint,'proof',h.proof,'timestamp',h.rotation_timestamp) ORDER BY h.key_epoch) FROM (SELECT key_epoch,old_fingerprint,new_fingerprint,proof,rotation_timestamp FROM device_key_rotation_history WHERE device_id=k.device_id ORDER BY key_epoch DESC LIMIT 32) h),'[]'::jsonb) FROM device_public_keys k JOIN devices d ON d.id=k.device_id AND d.user_id=k.user_id AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) WHERE k.user_id=$1 ORDER BY d.created_at ASC,d.id ASC").bind(ctx.user_id).fetch_all(&state.db).await;
    match rows{Ok(devices)=>Json(serde_json::json!({"user_id":ctx.user_id,"current_device_id":ctx.device_id,"main_device_id":main_device_id,"main_device_platform":main_device_platform,"current_device_platform":current_device_platform,"preferred_mobile_device_id":preferred_mobile_device_id,"main_device_online":main_device_online,"devices":devices.into_iter().map(|(device_id,platform,public_key,layer2_public_key,fingerprint,key_version,ratchet_version,signing_public_key,key_epoch,previous_fingerprint,rotation_proof,rotation_timestamp,rotation_chain)|serde_json::json!({"device_id":device_id,"platform":platform,"public_key":public_key,"layer2_public_key":layer2_public_key,"fingerprint":fingerprint,"key_version":key_version,"ratchet_version":ratchet_version,"signing_public_key":signing_public_key,"key_epoch":key_epoch,"previous_fingerprint":previous_fingerprint,"rotation_proof":rotation_proof,"rotation_timestamp":rotation_timestamp,"rotation_chain":rotation_chain})).collect::<Vec<_>>() })).into_response(),Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"own-device key directory unavailable")}
}
async fn list_contact_device_public_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(contact_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let allowed=sqlx::query_scalar::<_,bool>("SELECT $1=$2 OR (EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL) AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1)))")
        .bind(ctx.user_id).bind(contact_id).fetch_one(&state.db).await;
    if !matches!(allowed, Ok(true)) {
        return api_error(StatusCode::NOT_FOUND, "contact key directory unavailable");
    }
    let username =
        match sqlx::query_scalar::<_, String>("SELECT username FROM accounts WHERE id=$1")
            .bind(contact_id)
            .fetch_optional(&state.db)
            .await
        {
            Ok(Some(value)) => value,
            Ok(None) => {
                return api_error(StatusCode::NOT_FOUND, "contact key directory unavailable")
            }
            Err(_) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "contact key directory unavailable",
                )
            }
        };
    let rows=sqlx::query_as::<_,(Uuid,String,Value,Option<Value>,String,String,i32,i16,Option<Value>,i64,Option<String>,Option<String>,Option<i64>,Value)>("SELECT k.device_id,d.platform,k.public_key,k.layer2_public_key,k.fingerprint,k.algorithm,k.key_version,k.ratchet_version,k.signing_public_key,k.key_epoch,k.previous_fingerprint,k.rotation_proof,k.rotation_timestamp,COALESCE((SELECT jsonb_agg(jsonb_build_object('key_epoch',h.key_epoch,'old_fingerprint',h.old_fingerprint,'new_fingerprint',h.new_fingerprint,'proof',h.proof,'timestamp',h.rotation_timestamp) ORDER BY h.key_epoch) FROM (SELECT key_epoch,old_fingerprint,new_fingerprint,proof,rotation_timestamp FROM device_key_rotation_history WHERE device_id=k.device_id ORDER BY key_epoch DESC LIMIT 32) h),'[]'::jsonb) FROM device_public_keys k JOIN devices d ON d.id=k.device_id AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) WHERE k.user_id=$1 ORDER BY d.created_at ASC,d.id ASC")
        .bind(contact_id).fetch_all(&state.db).await;
    match rows{Ok(devices)=>Json(serde_json::json!({"user_id":contact_id,"username":username,"devices":devices.into_iter().map(|(device_id,platform,public_key,layer2_public_key,fingerprint,algorithm,key_version,ratchet_version,signing_public_key,key_epoch,previous_fingerprint,rotation_proof,rotation_timestamp,rotation_chain)|serde_json::json!({"device_id":device_id,"platform":platform,"public_key":public_key,"layer2_public_key":layer2_public_key,"fingerprint":fingerprint,"algorithm":algorithm,"key_version":key_version,"ratchet_version":ratchet_version,"signing_public_key":signing_public_key,"key_epoch":key_epoch,"previous_fingerprint":previous_fingerprint,"rotation_proof":rotation_proof,"rotation_timestamp":rotation_timestamp,"rotation_chain":rotation_chain})).collect::<Vec<_>>()})).into_response(),Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"contact key directory unavailable")}
}
/// Read-only contact and block authorization check for every `(inviter, member)`
/// pair anchoring an active volatile call room. Does not write any call state.
async fn roster_pairs_authorized(db: &PgPool, pairs: &[(Uuid, Uuid)]) -> Result<bool, sqlx::Error> {
    for &(inviter, member) in pairs {
        if inviter == member {
            continue;
        }
        let ok = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL) \
             AND EXISTS(SELECT 1 FROM contacts WHERE owner_id=$2 AND contact_id=$1 AND deleted_at IS NULL) \
             AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))",
        )
        .bind(inviter)
        .bind(member)
        .fetch_one(db)
        .await?;
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}
/// Volatile active-call-scoped public signing-key lookup for cross-contact group
/// participants (e.g., Alice calls Bob and Bob invites Sai, where Sai is Bob's
/// accepted contact and not Alice's). Strictly read-only: no contact is created,
/// no call state is written, only allowed active devices inside `call_id` are
/// returned, and direct mutual blocks are rejected.
async fn list_active_call_member_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((call_id, target_user_id)): Path<(Uuid, Uuid)>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !state
        .call_hub
        .is_active_call_device(call_id, ctx.user_id, ctx.device_id)
    {
        return api_error(
            StatusCode::NOT_FOUND,
            "active call member key directory unavailable",
        );
    }
    let Some(allowed_devices) = state
        .call_hub
        .call_member_allowed_devices(call_id, target_user_id)
    else {
        return api_error(
            StatusCode::NOT_FOUND,
            "active call member key directory unavailable",
        );
    };
    if allowed_devices.is_empty() {
        return api_error(
            StatusCode::NOT_FOUND,
            "active call member key directory unavailable",
        );
    }
    let Ok(pairs) = state.call_hub.authorization_pairs(call_id) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "active call member key directory unavailable",
        );
    };
    match roster_pairs_authorized(&state.db, &pairs).await {
        Ok(true) => {}
        Ok(false) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "active call member key directory unavailable",
            );
        }
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "active call member key directory unavailable",
            );
        }
    }
    let blocked = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))",
    )
    .bind(ctx.user_id)
    .bind(target_user_id)
    .fetch_one(&state.db)
    .await;
    if !matches!(blocked, Ok(false)) {
        return api_error(
            StatusCode::NOT_FOUND,
            "active call member key directory unavailable",
        );
    }
    let rows = sqlx::query_as::<_, (Uuid, String, Option<Value>, i64)>(
        "SELECT k.device_id,d.platform,k.signing_public_key,k.key_epoch \
         FROM device_public_keys k \
         JOIN devices d ON d.id=k.device_id AND d.user_id=k.user_id AND d.revoked_at IS NULL \
         AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) \
         WHERE k.user_id=$1 AND d.id=ANY($2) ORDER BY d.created_at ASC,d.id ASC",
    )
    .bind(target_user_id)
    .bind(&allowed_devices)
    .fetch_all(&state.db)
    .await;
    match rows {
        Ok(devices) => Json(serde_json::json!({
            "call_id": call_id,
            "user_id": target_user_id,
            "ephemeral_room_scope": true,
            "devices": devices.into_iter().map(|(device_id, platform, signing_public_key, key_epoch)| {
                serde_json::json!({
                    "device_id": device_id,
                    "platform": platform,
                    "signing_public_key": signing_public_key,
                    "key_epoch": key_epoch,
                })
            }).collect::<Vec<_>>(),
        })).into_response(),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "active call member key directory unavailable",
        ),
    }
}
/// The truthful delivery status of this build, computed from the credentials actually loaded.
///
/// It says what this process *is*, not what it hopes: `unavailable_no_provider_credentials`
/// when nothing is configured, or `configured_*_pending_first_delivery` when a credential pair
/// loaded and no push has yet been proven end to end from here.
fn push_delivery_capability(state: &AppState) -> &'static str {
    state.push_transport_state
}

#[cfg(test)]
#[allow(dead_code)]
fn call_hub_error(error: call_hub::HubError) -> Response {
    match error {
        call_hub::HubError::InvalidInput => {
            api_error(StatusCode::BAD_REQUEST, "invalid call request")
        }
        call_hub::HubError::Capacity => {
            api_error(StatusCode::TOO_MANY_REQUESTS, "call service is at capacity")
        }
        call_hub::HubError::NotFound | call_hub::HubError::NotParticipant => {
            api_error(StatusCode::NOT_FOUND, "call is no longer available")
        }
        call_hub::HubError::WrongDevice => api_error(
            StatusCode::FORBIDDEN,
            "device is not authorized for this call",
        ),
        call_hub::HubError::InvalidState => api_error(
            StatusCode::CONFLICT,
            "call state does not allow this action",
        ),
        // One active call per account: the account is already inside another call.
        call_hub::HubError::AccountBusy => {
            api_error(StatusCode::CONFLICT, "account is already in another call")
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
async fn create_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateCallInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if input.recipients.is_empty() || input.recipients.len() >= call_hub::MAX_CALL_PARTICIPANTS {
        return api_error(
            StatusCode::BAD_REQUEST,
            "call must have one to fifteen recipients",
        );
    }
    let caller_ready = sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM device_public_keys WHERE user_id=$1 AND device_id=$2 AND layer2_public_key IS NOT NULL AND signing_public_key IS NOT NULL)")
        .bind(ctx.user_id).bind(ctx.device_id).fetch_one(&state.db).await;
    match caller_ready {
        Ok(true) => {}
        Ok(false) => {
            return api_error(
                StatusCode::CONFLICT,
                "call identity keys are not ready on this device",
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "call identity directory unavailable",
            )
        }
    }
    let mut recipients = input.recipients.clone();
    recipients.sort_unstable();
    recipients.dedup();
    if recipients.len() != input.recipients.len() || recipients.contains(&ctx.user_id) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "call recipients must be unique contacts other than the caller",
        );
    }
    let mut targets = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let allowed = sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL) AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))")
            .bind(ctx.user_id).bind(recipient).fetch_one(&state.db).await;
        match allowed {
            Ok(true) => {}
            Ok(false) => {
                return api_error(
                    StatusCode::NOT_FOUND,
                    "one or more call recipients are unavailable",
                )
            }
            Err(_) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "call authorization unavailable",
                )
            }
        }
        let devices = sqlx::query_scalar::<_, Uuid>("SELECT d.id FROM devices d JOIN device_public_keys k ON k.device_id=d.id AND k.user_id=d.user_id WHERE d.user_id=$1 AND d.revoked_at IS NULL AND k.layer2_public_key IS NOT NULL AND k.signing_public_key IS NOT NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) ORDER BY d.created_at,d.id LIMIT 32")
            .bind(recipient).fetch_all(&state.db).await;
        match devices {
            Ok(ids) if !ids.is_empty() => targets.push((recipient, ids)),
            Ok(_) => {
                return api_error(
                    StatusCode::CONFLICT,
                    "recipient has no active call-capable device",
                )
            }
            Err(_) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "call recipient directory unavailable",
                )
            }
        }
    }
    match state.call_hub.create(ctx.user_id, ctx.device_id, targets, input.media_mode) {
        Ok(call_id) => Json(serde_json::json!({"call_id":call_id,"media_mode":input.media_mode,"control_plane":"volatile","media_transport":"unavailable"})).into_response(),
        Err(error) => call_hub_error(error),
    }
}

#[cfg(test)]
#[allow(dead_code)]
async fn poll_call_events(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state.call_hub.poll(ctx.device_id) {
        Ok(events) => Json(serde_json::json!({"events":events,"media_transport":"unavailable"}))
            .into_response(),
        Err(error) => call_hub_error(error),
    }
}

#[cfg(test)]
#[allow(dead_code)]
async fn call_roster_authorized(state: &AppState, call_id: Uuid) -> Result<(), Response> {
    let (caller_user_id, recipients) = state
        .call_hub
        .authorization_roster(call_id)
        .map_err(call_hub_error)?;
    let authorized = sqlx::query_scalar::<_, i64>("SELECT COUNT(*)::bigint FROM contacts c WHERE c.owner_id=$1 AND c.contact_id=ANY($2) AND c.deleted_at IS NULL AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.owner_id=$1 AND b.blocked_user_id=c.contact_id) OR (b.owner_id=c.contact_id AND b.blocked_user_id=$1))")
        .bind(caller_user_id).bind(&recipients).fetch_one(&state.db).await.map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "call authorization unavailable"))?;
    if authorized != recipients.len() as i64 {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "call membership is no longer authorized",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(dead_code)]
async fn relay_call_control(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CallControlInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if let Err(response) = call_roster_authorized(&state, input.call_id).await {
        return response;
    }
    let route = match state.call_hub.control_route(
        input.call_id,
        ctx.user_id,
        ctx.device_id,
        input.recipient_user_id,
    ) {
        Ok(route) => route,
        Err(error) => return call_hub_error(error),
    };
    let max_encoded = call_hub::MAX_CALL_CONTROL_BYTES.div_ceil(3) * 4;
    if input.payload_b64.len() > max_encoded {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "call control message exceeds the limit",
        );
    }
    let decoded = match URL_SAFE_NO_PAD.decode(&input.payload_b64) {
        Ok(bytes) if !bytes.is_empty() && bytes.len() <= call_hub::MAX_CALL_CONTROL_BYTES => bytes,
        _ => return api_error(StatusCode::BAD_REQUEST, "invalid call control message"),
    };
    if URL_SAFE_NO_PAD.encode(&decoded) != input.payload_b64 {
        return api_error(StatusCode::BAD_REQUEST, "invalid call control message");
    }
    // Only a currently active, non-revoked device with a registered signing
    // key may originate control. The exact joined recipient device is checked
    // in the same query, so an inactive sibling device cannot be targeted.
    let signing_value = sqlx::query_scalar::<_, Value>(
        "SELECT k.signing_public_key FROM devices d JOIN device_public_keys k ON k.device_id=d.id AND k.user_id=d.user_id WHERE d.id=$1 AND d.user_id=$2 AND d.revoked_at IS NULL AND k.signing_public_key IS NOT NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) AND EXISTS(SELECT 1 FROM devices rd WHERE rd.id=$3 AND rd.user_id=$4 AND rd.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions rs WHERE rs.device_id=rd.id AND rs.user_id=rd.user_id AND rs.expires_at>now()))"
    ).bind(ctx.device_id).bind(ctx.user_id).bind(route.recipient_device_id).bind(input.recipient_user_id)
      .fetch_optional(&state.db).await.ok().flatten();
    let Some(signing_value) = signing_value else {
        return api_error(
            StatusCode::FORBIDDEN,
            "active call devices are not authorized",
        );
    };
    let Ok(signing_jwk) = serde_json::from_value::<P256PublicJwk>(signing_value) else {
        return api_error(
            StatusCode::FORBIDDEN,
            "registered call signing key is invalid",
        );
    };
    let nonce = match validate_call_control_envelope(
        &decoded,
        input.call_id,
        ctx.device_id,
        route,
        &signing_jwk,
    ) {
        Ok(nonce) => nonce,
        Err(CallControlError::ContextMismatch) => {
            return api_error(
                StatusCode::FORBIDDEN,
                "call control context is not authorized",
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::FORBIDDEN,
                "call control signature or envelope is invalid",
            )
        }
    };
    match state.call_hub.relay_verified_control(
        input.call_id,
        ctx.user_id,
        input.recipient_user_id,
        ControlRoute {
            membership_epoch: route.membership_epoch,
            sender_device_id: route.sender_device_id,
            recipient_device_id: route.recipient_device_id,
        },
        nonce,
        input.payload_b64,
    ) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => call_hub_error(error),
    }
}

#[cfg(test)]
#[allow(dead_code)]
async fn call_action(
    state: &AppState,
    headers: &HeaderMap,
    input: CallActionInput,
    action: u8,
) -> Response {
    let ctx = match require_user(state, headers).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if action == 0 {
        if let Err(response) = call_roster_authorized(state, input.call_id).await {
            return response;
        }
    }
    let result = match action {
        0 => state
            .call_hub
            .accept(input.call_id, ctx.user_id, ctx.device_id),
        1 => state
            .call_hub
            .decline(input.call_id, ctx.user_id, ctx.device_id),
        2 => state
            .call_hub
            .leave(input.call_id, ctx.user_id, ctx.device_id),
        _ => state
            .call_hub
            .end(input.call_id, ctx.user_id, ctx.device_id),
    };
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => call_hub_error(error),
    }
}
#[cfg(test)]
#[allow(dead_code)]
async fn accept_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CallActionInput>,
) -> Response {
    call_action(&state, &headers, input, 0).await
}
#[cfg(test)]
#[allow(dead_code)]
async fn decline_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CallActionInput>,
) -> Response {
    call_action(&state, &headers, input, 1).await
}
#[cfg(test)]
#[allow(dead_code)]
async fn leave_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CallActionInput>,
) -> Response {
    call_action(&state, &headers, input, 2).await
}
#[cfg(test)]
#[allow(dead_code)]
async fn end_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CallActionInput>,
) -> Response {
    call_action(&state, &headers, input, 3).await
}

async fn require_user(state: &AppState, headers: &HeaderMap) -> Result<AuthContext, Response> {
    match authenticate(&state.db, headers).await {
        Ok(Some(ctx)) => Ok(ctx),
        Ok(None) => Err(api_error(StatusCode::UNAUTHORIZED, "sign in required")),
        Err(_) => {
            warn!("session validation failed");
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "account service unavailable",
            ))
        }
    }
}
async fn session_is_active(db: &PgPool, ctx: &AuthContext) -> bool {
    sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM auth_sessions s JOIN devices d ON d.id=s.device_id JOIN accounts a ON a.id=s.user_id AND a.email_verified=TRUE WHERE s.token_hash=$1 AND s.device_id=$2 AND s.user_id=$3 AND s.expires_at>now() AND d.revoked_at IS NULL)").bind(&ctx.session_hash).bind(ctx.device_id).bind(ctx.user_id).fetch_one(db).await.unwrap_or(false)
}
async fn list_contacts(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rows=match sqlx::query_as::<_,(Uuid,String,String,bool,Option<Uuid>,Option<String>,Option<bool>,Option<String>,bool,String,bool,Option<String>)>(
        "SELECT c.contact_id,COALESCE(a.username,''),CASE WHEN c.deleted_at IS NOT NULL THEN c.contact_display_name||' (Deleted User)' ELSE COALESCE(a.display_name,c.contact_display_name) END,COALESCE(a.email_verified,FALSE),d.id,d.label,(d.last_seen_at>now()-interval '90 seconds'),CASE WHEN c.deleted_at IS NULL AND COALESCE(us.settings->>'presence_visibility','contacts')<>'nobody' THEN (SELECT to_char(MAX(d_seen.last_seen_at) AT TIME ZONE 'UTC','YYYY-MM-DD')||'T'||to_char(MAX(d_seen.last_seen_at) AT TIME ZONE 'UTC','HH24:MI:SS')||'Z' FROM devices d_seen WHERE d_seen.user_id=c.contact_id AND d_seen.revoked_at IS NULL) ELSE NULL END,(c.deleted_at IS NULL AND COALESCE(us.settings->>'presence_visibility','contacts')<>'nobody'),to_char(c.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),c.deleted_at IS NOT NULL,CASE WHEN c.deleted_at IS NULL THEN NULL ELSE to_char(c.deleted_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') END FROM contacts c LEFT JOIN accounts a ON a.id=c.contact_id LEFT JOIN user_settings us ON us.user_id=a.id LEFT JOIN devices d ON c.deleted_at IS NULL AND d.user_id=a.id AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) WHERE c.owner_id=$1 AND (a.id IS NOT NULL OR c.deleted_at IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.owner_id=c.owner_id AND b.blocked_user_id=c.contact_id) OR (b.owner_id=c.contact_id AND b.blocked_user_id=c.owner_id)) ORDER BY c.deleted_at NULLS FIRST,lower(COALESCE(a.username,c.contact_display_name)),d.created_at ASC,d.id ASC"
    ).bind(ctx.user_id).fetch_all(&state.db).await{Ok(v)=>v,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"contacts unavailable")};
    let mut grouped: HashMap<Uuid, ContactReply> = HashMap::new();
    for (
        user_id,
        username,
        display_name,
        email_verified,
        device_id,
        device_name,
        recently_active,
        last_seen_at,
        presence_visible,
        connected_at,
        deleted,
        deleted_at,
    ) in rows
    {
        let contact = grouped.entry(user_id).or_insert_with(|| ContactReply {
            user_id,
            username,
            display_name,
            email_verified,
            online: false,
            last_seen_at: None,
            presence_visible,
            devices: Vec::new(),
            connected_at: connected_at.clone(),
            deleted,
            deleted_at: deleted_at.clone(),
        });
        if presence_visible {
            if let Some(value) = last_seen_at {
                if contact
                    .last_seen_at
                    .as_ref()
                    .is_none_or(|current| value.as_str() > current.as_str())
                {
                    contact.last_seen_at = Some(value);
                }
            }
        }
        if let Some(device_id) = device_id {
            contact.online |= presence_visible
                && recently_active.unwrap_or(false)
                && state.peers.contains_key(&device_id);
            contact.devices.push(DeviceReply {
                id: device_id,
                name: device_name.unwrap_or_else(|| "Device".into()),
            });
        }
    }
    let mut result = grouped.into_values().collect::<Vec<_>>();
    result.sort_by(|a, b| {
        a.deleted.cmp(&b.deleted).then_with(|| {
            a.display_name
                .to_lowercase()
                .cmp(&b.display_name.to_lowercase())
        })
    });
    Json(result).into_response()
}
async fn get_settings(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match sqlx::query_scalar::<_,Value>("SELECT settings FROM user_settings WHERE user_id=$1").bind(ctx.user_id).fetch_optional(&state.db).await{Ok(Some(mut value))=>{if let Some(object)=value.as_object_mut(){object.entry("presence_visibility").or_insert_with(||serde_json::json!("contacts"));object.entry("allow_contact_requests").or_insert_with(||serde_json::json!(true));object.entry("discoverable_by_email").or_insert_with(||serde_json::json!(false));Json(value).into_response()}else{api_error(StatusCode::SERVICE_UNAVAILABLE,"settings are invalid")}},Ok(None)=>Json(serde_json::json!({"theme":"system","font_scale":"system","reduce_motion":false,"notifications":false,"presence_visibility":"contacts","allow_contact_requests":true,"discoverable_by_email":false})).into_response(),Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"settings unavailable")}
}
async fn put_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(patch): Json<SettingsPatch>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if patch.theme.as_deref().is_some_and(|v| !valid_theme(v)) {
        return api_error(StatusCode::BAD_REQUEST, "invalid theme setting");
    }
    if patch
        .font_scale
        .as_deref()
        .is_some_and(|v| !valid_font_scale(v))
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid font scale");
    }
    if patch
        .presence_visibility
        .as_deref()
        .is_some_and(|v| !matches!(v, "contacts" | "nobody"))
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "presence visibility must be contacts or nobody",
        );
    }
    let value = match serde_json::to_value(patch) {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "invalid settings"),
    };
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not save settings"),
    };
    if sqlx::query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(ctx.user_id)
        .fetch_optional(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not save settings");
    }
    if sqlx::query("INSERT INTO user_settings(user_id,settings) VALUES($1,$2) ON CONFLICT(user_id) DO UPDATE SET settings=user_settings.settings || EXCLUDED.settings,updated_at=now()").bind(ctx.user_id).bind(value).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"could not save settings");}
    if tx.commit().await.is_err() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not save settings");
    }
    Json(serde_json::json!({"ok":true})).into_response()
}
async fn create_message_deletions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateMessageDeletionsInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !matches!(input.scope.as_str(), "me" | "everyone")
        || input.messages.is_empty()
        || input.messages.len() > 100
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid message deletion request");
    }
    let mut seen = std::collections::HashSet::new();
    if input
        .messages
        .iter()
        .any(|item| !seen.insert(item.id) || item.transfer_ids.len() > 16)
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "duplicate message or too many attachments",
        );
    }
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "deletion request could not be saved",
            )
        }
    };
    let mut items = input.messages;
    items.sort_by_key(|item| item.id);
    let mut accepted = Vec::new();
    for item in items {
        if sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext('message-delete'))",
        )
        .bind(item.id)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "message deletion is temporarily unavailable",
            );
        }
        let pairs=match sqlx::query_as::<_,(Uuid,Uuid)>("SELECT DISTINCT sender_user_id,recipient_user_id FROM message_receipts WHERE message_id=$1").bind(item.id).fetch_all(&mut *tx).await{Ok(v)=>v,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"message ownership could not be checked");}};
        let (sender, recipient) = if pairs.len() == 1 {
            pairs[0]
        } else if pairs.is_empty() && input.scope == "me" {
            let peer = item.conversation_id.unwrap_or(ctx.user_id);
            let linked = if peer == ctx.user_id {
                true
            } else {
                sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM contacts c JOIN contacts p ON p.owner_id=c.contact_id AND p.contact_id=c.owner_id WHERE c.owner_id=$1 AND c.contact_id=$2 AND c.deleted_at IS NULL AND p.deleted_at IS NULL)").bind(ctx.user_id).bind(peer).fetch_one(&mut *tx).await.unwrap_or(false)
            };
            if !linked {
                let _ = tx.rollback().await;
                return api_error(StatusCode::NOT_FOUND, "message is unavailable for deletion");
            }
            (ctx.user_id, peer)
        } else {
            let _ = tx.rollback().await;
            return api_error(StatusCode::NOT_FOUND, "message is unavailable for deletion");
        };
        if ctx.user_id != sender && ctx.user_id != recipient {
            let _ = tx.rollback().await;
            return api_error(StatusCode::NOT_FOUND, "message is unavailable for deletion");
        }
        if input.scope == "everyone" && ctx.user_id != sender {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::FORBIDDEN,
                "only the original sender can delete for everyone",
            );
        }
        for transfer_id in &item.transfer_ids {
            let linked = sqlx::query_as::<_, (Uuid, Uuid)>(
                "SELECT sender_user_id,recipient_user_id FROM encrypted_transfers WHERE id=$1",
            )
            .bind(transfer_id)
            .fetch_optional(&mut *tx)
            .await;
            match linked {
                Ok(Some((transfer_sender, transfer_recipient)))
                    if transfer_sender == sender && transfer_recipient == recipient => {}
                Ok(None) => continue,
                _ => {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "attachment reference does not belong to this conversation",
                    );
                }
            }
        }
        let targets = if input.scope == "everyone" {
            vec![sender, recipient]
        } else {
            vec![ctx.user_id]
        };
        for target in targets {
            let stored_scope = if input.scope == "everyone" {
                "everyone"
            } else {
                "me"
            };
            if sqlx::query("INSERT INTO message_deletion_tombstones(message_id,target_user_id,actor_user_id,sender_user_id,recipient_user_id,scope,transfer_ids) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(message_id,target_user_id) DO UPDATE SET scope=CASE WHEN message_deletion_tombstones.scope='everyone' OR EXCLUDED.scope='everyone' THEN 'everyone' ELSE 'me' END,actor_user_id=EXCLUDED.actor_user_id,deleted_at=now(),expires_at=now()+interval '90 days',transfer_ids=(SELECT ARRAY(SELECT DISTINCT value FROM unnest(message_deletion_tombstones.transfer_ids || EXCLUDED.transfer_ids) AS t(value)))").bind(item.id).bind(target).bind(ctx.user_id).bind(sender).bind(recipient).bind(stored_scope).bind(&item.transfer_ids).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"deletion request could not be saved");}
        }
        if input.scope=="everyone" {
            if sqlx::query("DELETE FROM queued_ciphertexts q USING devices d WHERE q.recipient_device_id=d.id AND q.id=$1 AND d.user_id IN ($2,$3)").bind(item.id).bind(sender).bind(recipient).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM encrypted_transfers WHERE id=ANY($1)").bind(&item.transfer_ids).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"server-held message data could not be removed");}
        } else if sqlx::query("DELETE FROM queued_ciphertexts q USING devices d WHERE q.recipient_device_id=d.id AND q.id=$1 AND d.user_id=$2").bind(item.id).bind(ctx.user_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"server-held delivery copy could not be removed");}
        accepted.push(item.id);
    }
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "deletion request could not be saved",
        );
    }
    Json(serde_json::json!({"ok":true,"accepted":accepted})).into_response()
}
async fn list_message_deletions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<MessageDeletionsQuery>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if query.after_created_at.is_some() != query.after_id.is_some() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "deletion cursor requires timestamp and ID",
        );
    }
    let after = query.after_created_at.clone();
    let limit = history_page_limit(query.limit);
    let rows=match sqlx::query_as::<_,(Uuid,String,String,Vec<Uuid>,String)>("SELECT message_id,scope,to_char(deleted_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),transfer_ids,to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM message_deletion_tombstones WHERE target_user_id=$1 AND expires_at>now() AND ($2::timestamptz IS NULL OR (deleted_at,message_id)>($2::timestamptz,$3::uuid)) ORDER BY deleted_at,message_id LIMIT $4").bind(ctx.user_id).bind(after).bind(query.after_id).bind(limit+1).fetch_all(&state.db).await{Ok(v)=>v,Err(error)=>{warn!(error=%error,"message deletion sync query failed");return api_error(StatusCode::SERVICE_UNAVAILABLE,"message deletion sync unavailable")}};
    let has_more = rows.len() as i64 > limit;
    let entries:Vec<_>=rows.into_iter().take(limit as usize).map(|(id,scope,deleted_at,transfer_ids,expires_at)|serde_json::json!({"message_id":id,"scope":scope,"deleted_at":deleted_at,"expires_at":expires_at,"transfer_ids":transfer_ids})).collect();
    Json(serde_json::json!({"deletions":entries,"has_more":has_more})).into_response()
}
async fn list_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HistoryQuery>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let limit = history_page_limit(query.limit);
    let after_time = query.after_created_at.as_deref();
    let after_id = query.after_id;
    if after_time.is_some() != after_id.is_some() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "history cursor requires both timestamp and message id",
        );
    }
    let rows=match sqlx::query_as::<_,(Uuid,Value,String)>("SELECT id,payload,created_at::text FROM queued_ciphertexts WHERE recipient_device_id=$1 AND delivered_at IS NULL AND NOT EXISTS(SELECT 1 FROM message_deletion_tombstones t JOIN devices td ON td.user_id=t.target_user_id WHERE t.message_id=queued_ciphertexts.id AND td.id=queued_ciphertexts.recipient_device_id AND t.expires_at>now()) AND ($2::timestamptz IS NULL OR (created_at,id)>($2::timestamptz,$3::uuid)) ORDER BY created_at,id LIMIT $4").bind(ctx.device_id).bind(after_time).bind(after_id).bind(limit+1).fetch_all(&state.db).await{Ok(v)=>v,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"message history unavailable")};
    let mut rows = rows;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.pop();
    }
    let mut items = Vec::with_capacity(rows.len());
    let mut next = None;
    for (id, payload, created_at) in rows {
        next = Some(serde_json::json!({"after_created_at":created_at,"after_id":id}));
        items.push(serde_json::json!({"id":id,"payload":payload,"created_at":created_at}));
    }
    Json(serde_json::json!({"items":items,"next":next,"has_more":has_more})).into_response()
}
async fn list_expired_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ExpiredMessagesQuery>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let limit = history_page_limit(query.limit);
    let after_time = query.after_created_at.as_deref();
    let after_id = query.after_id;
    if after_time.is_some() != after_id.is_some() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "expiry cursor requires both timestamp and message id",
        );
    }
    let rows=match sqlx::query_as::<_,(Uuid,Uuid,String,String,String,String)>(r#"SELECT r.message_id,r.sender_user_id,a.username,a.display_name,to_char(r.accepted_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),to_char(r.expired_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') FROM message_receipts r JOIN accounts a ON a.id=r.sender_user_id WHERE r.recipient_user_id=$1 AND r.recipient_device_id=$2 AND ($3::uuid IS NULL OR r.sender_user_id=$3) AND r.expired_at IS NOT NULL AND ($4::timestamptz IS NULL OR (r.expired_at,r.message_id)>($4::timestamptz,$5::uuid)) ORDER BY r.expired_at,r.message_id LIMIT $6"#).bind(ctx.user_id).bind(ctx.device_id).bind(query.contact_id).bind(after_time).bind(after_id).bind(limit+1).fetch_all(&state.db).await{Ok(v)=>v,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"message expiry notices unavailable")};
    let mut rows = rows;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.pop();
    }
    let mut items = Vec::with_capacity(rows.len());
    let mut next = None;
    for (id, sender_user_id, username, display_name, accepted_at, expired_at) in rows {
        next = Some(serde_json::json!({"after_created_at":expired_at,"after_id":id}));
        items.push(serde_json::json!({"id":id,"sender_user_id":sender_user_id,"username":username,"display_name":display_name,"accepted_at":accepted_at,"expired_at":expired_at}));
    }
    Json(serde_json::json!({"items":items,"next":next,"has_more":has_more})).into_response()
}

async fn ack_message_api(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Persist device delivery status before deleting this device's queued ciphertext copy.
    if sqlx::query("UPDATE message_receipts SET delivered_at=COALESCE(delivered_at,now()) WHERE message_id=$1 AND recipient_user_id=$2 AND recipient_device_id=$3 AND expired_at IS NULL").bind(id).bind(ctx.user_id).bind(ctx.device_id).execute(&state.db).await.is_err(){return api_error(StatusCode::SERVICE_UNAVAILABLE,"message delivery receipt unavailable");}
    match sqlx::query("DELETE FROM queued_ciphertexts WHERE recipient_device_id=$1 AND id=$2")
        .bind(ctx.device_id)
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(_) => Json(serde_json::json!({"ok":true})).into_response(),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "message acknowledgement unavailable",
        ),
    }
}
async fn list_message_receipts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(query): Json<MessageReceiptsQuery>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if query.ids.len() > 200 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "at most 200 message IDs may be queried at once",
        );
    }
    let mut ids = query.ids;
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Json(serde_json::json!({"items":[]})).into_response();
    }
    let rows=match sqlx::query_as::<_,(Uuid,i64,i64,i64,i64,Option<String>)>("SELECT message_id,COUNT(*)::bigint,COUNT(delivered_at)::bigint,COUNT(read_at)::bigint,COUNT(expired_at)::bigint,MAX(expired_at)::text FROM message_receipts WHERE sender_user_id=$1 AND message_id=ANY($2) GROUP BY message_id").bind(ctx.user_id).bind(ids).fetch_all(&state.db).await{Ok(v)=>v,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"message receipt status unavailable")};
    let items=rows.into_iter().map(|(id,recipients,delivered,read,expired,expired_at)|serde_json::json!({"id":id,"recipient_count":recipients,"delivered_count":delivered,"read_count":read,"expired_count":expired,"expired_at":expired_at})).collect::<Vec<_>>();
    Json(serde_json::json!({"items":items})).into_response()
}
async fn mark_messages_read_api(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(query): Json<MessageReceiptsQuery>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if query.ids.len() > 200 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "at most 200 message IDs may be marked read at once",
        );
    }
    let mut ids = query.ids;
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Json(serde_json::json!({"ok":true,"updated":0})).into_response();
    }
    match sqlx::query("UPDATE message_receipts SET delivered_at=COALESCE(delivered_at,now()),read_at=COALESCE(read_at,now()) WHERE message_id=ANY($1) AND recipient_user_id=$2 AND recipient_device_id=$3 AND expired_at IS NULL").bind(ids).bind(ctx.user_id).bind(ctx.device_id).execute(&state.db).await{
        Ok(result)=>Json(serde_json::json!({"ok":true,"updated":result.rows_affected()})).into_response(),
        Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"read receipts could not be saved")
    }
}
async fn mark_message_read_api(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match sqlx::query("UPDATE message_receipts SET delivered_at=COALESCE(delivered_at,now()),read_at=COALESCE(read_at,now()) WHERE message_id=$1 AND recipient_user_id=$2 AND recipient_device_id=$3 AND expired_at IS NULL").bind(id).bind(ctx.user_id).bind(ctx.device_id).execute(&state.db).await{
        Ok(_)=>Json(serde_json::json!({"ok":true})).into_response(),
        Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"read receipt could not be saved")
    }
}
async fn send_message_api(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<SendEnvelopeInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let crypto_version = input.crypto_version.unwrap_or(1);
    if !matches!(crypto_version, 1..=3)
        || input.to == ctx.device_id
        || !valid_ciphertext_parts(&input.iv, &input.ciphertext)
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid encrypted envelope");
    }
    let target_user=match sqlx::query_scalar::<_,Uuid>("SELECT d.user_id FROM devices d WHERE d.id=$1 AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now())").bind(input.to).fetch_optional(&state.db).await{Ok(Some(v))=>v,Ok(None)=>return api_error(StatusCode::NOT_FOUND,"recipient device not found"),Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"message service unavailable")};
    let allowed=match sqlx::query_scalar::<_,bool>("SELECT ($1=$2 OR EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL)) AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))").bind(ctx.user_id).bind(target_user).fetch_one(&state.db).await{Ok(v)=>v,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"message authorization unavailable")};
    if !allowed {
        return api_error(StatusCode::FORBIDDEN, "recipient is not a contact");
    }
    let payload = serde_json::json!({"type":"message","id":input.id,"from":ctx.device_id,"crypto_version":crypto_version,"iv":input.iv,"ciphertext":input.ciphertext});
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "message service unavailable",
            )
        }
    };
    let locked = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM accounts WHERE id IN ($1,$2) ORDER BY id FOR SHARE",
    )
    .bind(ctx.user_id)
    .bind(target_user)
    .fetch_all(&mut *tx)
    .await;
    let expected_locks = if ctx.user_id == target_user { 1 } else { 2 };
    if !locked.as_ref().is_ok_and(|ids| ids.len() == expected_locks) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "message authorization unavailable",
        );
    }
    let still_allowed=sqlx::query_scalar::<_,bool>("SELECT ($1=$2 OR EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL)) AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))").bind(ctx.user_id).bind(target_user).fetch_one(&mut *tx).await;
    if !matches!(still_allowed, Ok(true)) {
        let _ = tx.rollback().await;
        return api_error(StatusCode::FORBIDDEN, "recipient is not a contact");
    }
    if sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext($2::text))")
        .bind(input.to)
        .bind("recipient-queue")
        .execute(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "message queue unavailable");
    }
    if sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext('message-delete'))")
        .bind(input.id)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "message queue unavailable");
    }
    let deleted=match sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM message_deletion_tombstones WHERE message_id=$1 AND target_user_id=$2 AND expires_at>now())").bind(input.id).bind(target_user).fetch_one(&mut *tx).await{Ok(value)=>value,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"message queue unavailable");}};
    if deleted {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "message was deleted and cannot be re-sent with this ID",
        );
    }
    let queued=match sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM queued_ciphertexts WHERE recipient_device_id=$1 AND delivered_at IS NULL AND id<>$2").bind(input.to).bind(input.id).fetch_one(&mut *tx).await{Ok(v)=>v,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"message queue unavailable");}};
    if queued >= MAX_QUEUED_PER_DEVICE {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "recipient offline queue is full",
        );
    }
    let inserted=match sqlx::query("INSERT INTO queued_ciphertexts(id,sender_device_id,recipient_device_id,payload) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING").bind(input.id).bind(ctx.device_id).bind(input.to).bind(&payload).execute(&mut *tx).await{Ok(v)=>v.rows_affected()>0,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"message could not be durably stored");}};
    if !inserted {
        let existing=match sqlx::query_as::<_,(Uuid,Value)>("SELECT sender_device_id,payload FROM queued_ciphertexts WHERE recipient_device_id=$1 AND id=$2").bind(input.to).bind(input.id).fetch_optional(&mut *tx).await{Ok(v)=>v,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"message retry could not be checked");}};
        if !matches!(existing,Some((sender,stored)) if sender==ctx.device_id && stored==payload) {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::CONFLICT,
                "message ID was already used with different content",
            );
        }
    }
    let receipt=sqlx::query("INSERT INTO message_receipts(message_id,sender_user_id,sender_device_id,recipient_user_id,recipient_device_id) VALUES($1,$2,$3,$4,$5) ON CONFLICT(message_id,recipient_device_id) DO UPDATE SET accepted_at=message_receipts.accepted_at WHERE message_receipts.sender_user_id=EXCLUDED.sender_user_id AND message_receipts.sender_device_id=EXCLUDED.sender_device_id AND message_receipts.recipient_user_id=EXCLUDED.recipient_user_id").bind(input.id).bind(ctx.user_id).bind(ctx.device_id).bind(target_user).bind(input.to).execute(&mut *tx).await;
    if !matches!(receipt,Ok(ref result) if result.rows_affected()==1) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "message ID conflicts with an existing delivery record",
        );
    }
    if tx.commit().await.is_err() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "message commit failed");
    }
    if inserted {
        let peer_tx = state.peers.get(&input.to).map(|peer| peer.tx.clone());
        if let Some(tx) = peer_tx {
            let live_payload = payload.to_string();
            tokio::spawn(async move {
                let _ = tx.send(live_payload).await;
            });
        }
    }
    let _ = sqlx::query("UPDATE devices SET last_seen_at=now() WHERE id=$1 AND user_id=$2")
        .bind(ctx.device_id)
        .bind(ctx.user_id)
        .execute(&state.db)
        .await;
    Json(serde_json::json!({"type":"accepted","id":input.id,"to":input.to})).into_response()
}
fn transfer_no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

async fn create_encrypted_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateTransferInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let minimum_tag_bytes = match input.chunk_crypto_version {
        1 => 16,
        2 => 32,
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "unsupported encrypted-transfer chunk version",
            )
        }
    };
    if input.id.is_nil()
        || input.recipient_user_id.is_nil()
        || input.chunk_count < 1
        || input.chunk_count > MAX_TRANSFER_CHUNKS
        || input.total_ciphertext_bytes < 1
        || input.total_ciphertext_bytes > MAX_TRANSFER_BYTES
        || input.total_ciphertext_bytes
            > i64::from(input.chunk_count) * MAX_TRANSFER_CHUNK_BYTES as i64
        || input.total_ciphertext_bytes < i64::from(input.chunk_count) * minimum_tag_bytes
        || input.device_envelopes.is_empty()
        || input.device_envelopes.len() > MAX_TRANSFER_DEVICES
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid encrypted transfer manifest or size limits",
        );
    }
    let mut supplied = BTreeSet::new();
    for envelope in &input.device_envelopes {
        if envelope.device_id.is_nil()
            || !supplied.insert(envelope.device_id)
            || !matches!(envelope.crypto_version, 1..=2)
            || envelope.ciphertext.len() > 16_384
            || !valid_ciphertext_parts(&envelope.iv, &envelope.ciphertext)
        {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid or duplicate per-device encrypted manifest",
            );
        }
    }
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "transfer service unavailable",
            )
        }
    };
    // Serialize quota accounting for both participants, in a stable lock order.
    let mut quota_users = vec![ctx.user_id, input.recipient_user_id];
    quota_users.sort_unstable();
    quota_users.dedup();
    for user_id in quota_users {
        if let Err(error) = sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext('encrypted-transfer-quota'))",
        )
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await
        {
            warn!(error=%error,"encrypted transfer quota advisory lock failed");
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "transfer quota lock unavailable",
            );
        }
    }
    let recipient_verified =
        match sqlx::query_scalar::<_, bool>("SELECT email_verified FROM accounts WHERE id=$1")
            .bind(input.recipient_user_id)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(Some(value)) => value,
            Ok(None) => {
                let _ = tx.rollback().await;
                return api_error(StatusCode::NOT_FOUND, "recipient account not found");
            }
            Err(_) => {
                let _ = tx.rollback().await;
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "transfer service unavailable",
                );
            }
        };
    if !recipient_verified {
        let _ = tx.rollback().await;
        return api_error(StatusCode::FORBIDDEN, "recipient account is not verified");
    }
    let user_locks = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM accounts WHERE id IN ($1,$2) ORDER BY id FOR SHARE",
    )
    .bind(ctx.user_id)
    .bind(input.recipient_user_id)
    .fetch_all(&mut *tx)
    .await;
    let expected_user_locks = if ctx.user_id == input.recipient_user_id {
        1
    } else {
        2
    };
    if !user_locks.is_ok_and(|ids| ids.len() == expected_user_locks) {
        let _ = tx.rollback().await;
        return api_error(StatusCode::NOT_FOUND, "recipient account not found");
    }
    if input.recipient_user_id != ctx.user_id {
        let contact=sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL) AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))").bind(ctx.user_id).bind(input.recipient_user_id).fetch_optional(&mut *tx).await;
        if !matches!(contact, Ok(Some(true))) {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::FORBIDDEN,
                "recipient must be an accepted contact",
            );
        }
    }
    let mut active_devices=match sqlx::query_as::<_,(Uuid,Uuid)>("SELECT d.id,d.user_id FROM devices d WHERE d.user_id IN ($1,$2) AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) ORDER BY d.id FOR SHARE").bind(ctx.user_id).bind(input.recipient_user_id).fetch_all(&mut *tx).await{Ok(rows)=>rows,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"transfer devices unavailable");}};
    // Transfer manifests are scoped to the sending session plus every active recipient device.
    // Other sender devices cannot silently inherit an in-progress transfer.
    active_devices
        .retain(|(device_id, user_id)| *user_id != ctx.user_id || *device_id == ctx.device_id);
    let recipient_device_count = active_devices
        .iter()
        .filter(|device| device.1 == input.recipient_user_id)
        .count();
    if recipient_device_count == 0 || active_devices.len() > MAX_TRANSFER_DEVICES {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "no recipient device is available or the device limit was exceeded",
        );
    }
    let expected = active_devices
        .iter()
        .map(|(id, _)| *id)
        .collect::<BTreeSet<_>>();
    if supplied != expected {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::BAD_REQUEST,
            "manifest must include the sending session and every active recipient device",
        );
    }
    // PostgreSQL SUM(BIGINT) yields NUMERIC; clamp and cast before SQLx decodes the quota totals as i64.
    let usage=sqlx::query_as::<_,(i64,i64,i64,i64)>("SELECT (SELECT LEAST(COALESCE(SUM(total_ciphertext_bytes),0),$3::numeric)::bigint FROM encrypted_transfers WHERE expires_at>now() AND (sender_user_id=$1 OR recipient_user_id=$1)),(SELECT LEAST(COALESCE(SUM(total_ciphertext_bytes),0),$3::numeric)::bigint FROM encrypted_transfers WHERE expires_at>now() AND (sender_user_id=$2 OR recipient_user_id=$2)),(SELECT COUNT(*) FROM encrypted_transfers WHERE expires_at>now() AND (sender_user_id=$1 OR recipient_user_id=$1)),(SELECT COUNT(*) FROM encrypted_transfers WHERE expires_at>now() AND (sender_user_id=$2 OR recipient_user_id=$2))").bind(ctx.user_id).bind(input.recipient_user_id).bind(MAX_ACTIVE_TRANSFER_BYTES_PER_ACCOUNT).fetch_one(&mut *tx).await;
    let (usage_sender, usage_recipient, count_sender, count_recipient) = match usage {
        Ok(value) => value,
        Err(error) => {
            warn!(error=%error,"encrypted transfer quota usage query failed");
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "transfer quota usage unavailable",
            );
        }
    };
    if usage_sender.saturating_add(input.total_ciphertext_bytes)
        > MAX_ACTIVE_TRANSFER_BYTES_PER_ACCOUNT
        || usage_recipient.saturating_add(input.total_ciphertext_bytes)
            > MAX_ACTIVE_TRANSFER_BYTES_PER_ACCOUNT
        || count_sender >= MAX_ACTIVE_TRANSFERS_PER_ACCOUNT
        || count_recipient >= MAX_ACTIVE_TRANSFERS_PER_ACCOUNT
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::INSUFFICIENT_STORAGE,
            "active encrypted-transfer quota exceeded",
        );
    }
    let expires_days = TRANSFER_TTL_DAYS as i32;
    if let Err(error)=sqlx::query("INSERT INTO encrypted_transfers(id,sender_user_id,sender_device_id,recipient_user_id,chunk_count,chunk_crypto_version,total_ciphertext_bytes,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,now()+make_interval(days => $8))").bind(input.id).bind(ctx.user_id).bind(ctx.device_id).bind(input.recipient_user_id).bind(input.chunk_count).bind(input.chunk_crypto_version as i16).bind(input.total_ciphertext_bytes).bind(expires_days).execute(&mut *tx).await{
        let _=tx.rollback().await;
        if error.as_database_error().is_some_and(|e|e.is_unique_violation()){return api_error(StatusCode::CONFLICT,"transfer ID already exists");}
        warn!("encrypted transfer creation failed");return api_error(StatusCode::SERVICE_UNAVAILABLE,"transfer could not be created");
    }
    for envelope in &input.device_envelopes {
        let Some(target_user) = active_devices
            .iter()
            .find(|pair| pair.0 == envelope.device_id)
            .map(|pair| pair.1)
        else {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::BAD_REQUEST,
                "manifest references an unavailable device",
            );
        };
        if sqlx::query("INSERT INTO encrypted_transfer_device_envelopes(transfer_id,target_device_id,target_user_id,iv,ciphertext,crypto_version) VALUES($1,$2,$3,$4,$5,$6)").bind(input.id).bind(envelope.device_id).bind(target_user).bind(&envelope.iv).bind(&envelope.ciphertext).bind(envelope.crypto_version as i16).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"per-device transfer envelopes could not be saved");}
    }
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "transfer could not be committed",
        );
    }
    transfer_no_store((StatusCode::CREATED,Json(serde_json::json!({"id":input.id,"chunk_count":input.chunk_count,"chunk_crypto_version":input.chunk_crypto_version,"total_ciphertext_bytes":input.total_ciphertext_bytes,"expires_in_days":TRANSFER_TTL_DAYS,"state":"uploading","server_can_decrypt":false}))).into_response())
}

async fn upload_transfer_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((transfer_id, index)): Path<(Uuid, i32)>,
    body: Bytes,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if content_type != "application/octet-stream"
        || index < 0
        || body.is_empty()
        || body.len() > MAX_TRANSFER_CHUNK_BYTES
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "chunk must be non-empty octet-stream data within the size limit",
        );
    }
    let provided_hash = headers
        .get("x-chunk-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let hash = Sha256::digest(body.as_ref()).to_vec();
    if provided_hash.len() != 64 || !provided_hash.eq_ignore_ascii_case(&hex_lower(&hash)) {
        return api_error(StatusCode::BAD_REQUEST, "chunk SHA-256 does not match body");
    }
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "transfer service unavailable",
            )
        }
    };
    if sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext('encrypted-transfer-upload'))",
    )
    .bind(transfer_id.to_string())
    .execute(&mut *tx)
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "transfer upload lock unavailable",
        );
    }
    let meta=sqlx::query_as::<_,(Uuid,i32,i64,bool,bool)>("SELECT sender_device_id,chunk_count,total_ciphertext_bytes,ready_at IS NOT NULL,expires_at>now() FROM encrypted_transfers WHERE id=$1 FOR UPDATE").bind(transfer_id).fetch_optional(&mut *tx).await;
    let (sender_device, chunk_count, total_bytes, ready, not_expired) = match meta {
        Ok(Some(value)) => value,
        Ok(None) => {
            let _ = tx.rollback().await;
            return api_error(StatusCode::NOT_FOUND, "transfer not found");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "transfer unavailable");
        }
    };
    if sender_device != ctx.device_id {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::FORBIDDEN,
            "only the originating device can upload transfer chunks",
        );
    }
    if !not_expired {
        let _ = tx.rollback().await;
        return api_error(StatusCode::GONE, "transfer expired");
    }
    if index >= chunk_count {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::BAD_REQUEST,
            "chunk index is outside the declared manifest",
        );
    }
    let existing = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT sha256 FROM encrypted_transfer_chunks WHERE transfer_id=$1 AND chunk_index=$2",
    )
    .bind(transfer_id)
    .bind(index)
    .fetch_optional(&mut *tx)
    .await;
    match existing {
        Ok(Some(saved_hash)) if saved_hash == hash => {
            if tx.commit().await.is_err() {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "chunk acknowledgement failed",
                );
            }
            return Json(serde_json::json!({"ok":true,"duplicate":true,"sha256":hex_lower(&hash)}))
                .into_response();
        }
        Ok(Some(_)) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::CONFLICT,
                "chunk index already contains different ciphertext",
            );
        }
        Ok(None) => {}
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "chunk state unavailable");
        }
    }
    if ready {
        let _ = tx.rollback().await;
        return api_error(StatusCode::CONFLICT, "transfer is already complete");
    }
    let current_bytes=match sqlx::query_scalar::<_,i64>("SELECT COALESCE(SUM(octet_length(ciphertext)),0) FROM encrypted_transfer_chunks WHERE transfer_id=$1").bind(transfer_id).fetch_one(&mut *tx).await{Ok(value)=>value,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"transfer quota unavailable");}};
    if current_bytes.saturating_add(body.len() as i64) > total_bytes {
        let _ = tx.rollback().await;
        return api_error(StatusCode::BAD_REQUEST, "chunk exceeds declared total size");
    }
    if sqlx::query("INSERT INTO encrypted_transfer_chunks(transfer_id,chunk_index,ciphertext,sha256) VALUES($1,$2,$3,$4)").bind(transfer_id).bind(index).bind(body.to_vec()).bind(&hash).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"chunk could not be stored");}
    let progress=match sqlx::query_as::<_,(i64,i64)>("SELECT COUNT(*),COALESCE(SUM(octet_length(ciphertext)),0) FROM encrypted_transfer_chunks WHERE transfer_id=$1").bind(transfer_id).fetch_one(&mut *tx).await{Ok(value)=>value,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"transfer progress unavailable");}};
    let (count, received_bytes) = progress;
    let completed = count == i64::from(chunk_count);
    if completed && received_bytes != total_bytes {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::BAD_REQUEST,
            "final chunk does not match declared total size",
        );
    }
    if completed
        && sqlx::query(
            "UPDATE encrypted_transfers SET ready_at=now() WHERE id=$1 AND ready_at IS NULL",
        )
        .bind(transfer_id)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "transfer could not be finalized",
        );
    }
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "chunk could not be committed",
        );
    }
    Json(serde_json::json!({"ok":true,"chunk_index":index,"received_chunks":count,"received_bytes":received_bytes,"complete":completed,"sha256":hex_lower(&hash)})).into_response()
}

async fn list_encrypted_transfers(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rows=match sqlx::query_as::<_,(Uuid,Uuid,Uuid,Uuid,i32,i16,i64,i64,Option<String>,String,String,String,i16,bool)>("SELECT f.id,f.sender_user_id,f.recipient_user_id,f.sender_device_id,f.chunk_count,f.chunk_crypto_version,f.total_ciphertext_bytes,(SELECT COUNT(*) FROM encrypted_transfer_chunks c WHERE c.transfer_id=f.id),f.ready_at::text,f.expires_at::text,e.iv,e.ciphertext,e.crypto_version,e.acknowledged_at IS NOT NULL FROM encrypted_transfers f JOIN encrypted_transfer_device_envelopes e ON e.transfer_id=f.id JOIN devices d ON d.id=e.target_device_id JOIN accounts a ON a.id=e.target_user_id WHERE e.target_device_id=$1 AND d.revoked_at IS NULL AND a.email_verified=TRUE AND f.expires_at>now() AND (f.sender_device_id=$1 OR f.ready_at IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.owner_id=f.sender_user_id AND b.blocked_user_id=f.recipient_user_id) OR (b.owner_id=f.recipient_user_id AND b.blocked_user_id=f.sender_user_id)) ORDER BY f.created_at DESC LIMIT 50").bind(ctx.device_id).fetch_all(&state.db).await{Ok(rows)=>rows,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"transfer list unavailable")};
    transfer_no_store(
        Json(
            rows.into_iter()
                .map(
                    |(
                        id,
                        sender_user_id,
                        recipient_user_id,
                        sender_device_id,
                        chunk_count,
                        chunk_crypto_version,
                        total_ciphertext_bytes,
                        received_chunks,
                        ready_at,
                        expires_at,
                        manifest_iv,
                        manifest_ciphertext,
                        manifest_crypto_version,
                        acknowledged,
                    )| TransferReply {
                        id,
                        sender_user_id,
                        recipient_user_id,
                        sender_device_id,
                        chunk_count,
                        chunk_crypto_version: chunk_crypto_version as u8,
                        total_ciphertext_bytes,
                        received_chunks,
                        ready_at,
                        expires_at,
                        manifest_iv,
                        manifest_ciphertext,
                        manifest_crypto_version: manifest_crypto_version as u8,
                        acknowledged,
                    },
                )
                .collect::<Vec<_>>(),
        )
        .into_response(),
    )
}

async fn download_transfer_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((transfer_id, index)): Path<(Uuid, i32)>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if index < 0 {
        return api_error(StatusCode::BAD_REQUEST, "invalid chunk index");
    }
    let row=sqlx::query_as::<_,(Vec<u8>,Vec<u8>)>("SELECT c.ciphertext,c.sha256 FROM encrypted_transfer_chunks c JOIN encrypted_transfers f ON f.id=c.transfer_id JOIN encrypted_transfer_device_envelopes e ON e.transfer_id=f.id JOIN devices d ON d.id=e.target_device_id JOIN accounts a ON a.id=e.target_user_id WHERE c.transfer_id=$1 AND c.chunk_index=$2 AND f.ready_at IS NOT NULL AND f.expires_at>now() AND e.target_device_id=$3 AND d.revoked_at IS NULL AND a.email_verified=TRUE AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.owner_id=f.sender_user_id AND b.blocked_user_id=f.recipient_user_id) OR (b.owner_id=f.recipient_user_id AND b.blocked_user_id=f.sender_user_id))").bind(transfer_id).bind(index).bind(ctx.device_id).fetch_optional(&state.db).await;
    let (bytes, digest) = match row {
        Ok(Some(value)) => value,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "complete transfer chunk not found"),
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "transfer chunk unavailable",
            )
        }
    };
    let mut response = Body::from(bytes).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let digest_hex = hex_lower(&digest);
    if let Ok(value) = HeaderValue::try_from(digest_hex.as_str()) {
        response.headers_mut().insert("x-chunk-sha256", value);
    }
    response
}

async fn ack_encrypted_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(transfer_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match sqlx::query("UPDATE encrypted_transfer_device_envelopes e SET acknowledged_at=COALESCE(e.acknowledged_at,now()) WHERE e.transfer_id=$1 AND e.target_device_id=$2 AND EXISTS(SELECT 1 FROM encrypted_transfers f JOIN devices d ON d.id=e.target_device_id JOIN accounts a ON a.id=e.target_user_id WHERE f.id=e.transfer_id AND d.revoked_at IS NULL AND a.email_verified=TRUE AND f.ready_at IS NOT NULL AND f.expires_at>now())").bind(transfer_id).bind(ctx.device_id).execute(&state.db).await{
        Ok(result) if result.rows_affected()==1=>Json(serde_json::json!({"ok":true})).into_response(),
        Ok(_)=>api_error(StatusCode::NOT_FOUND,"complete transfer not found"),Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"transfer acknowledgement unavailable")
    }
}

async fn abort_encrypted_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(transfer_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match sqlx::query("DELETE FROM encrypted_transfers WHERE id=$1 AND sender_device_id=$2")
        .bind(transfer_id)
        .bind(ctx.device_id)
        .execute(&state.db)
        .await
    {
        Ok(result) if result.rows_affected() == 1 => {
            Json(serde_json::json!({"ok":true})).into_response()
        }
        Ok(_) => api_error(StatusCode::NOT_FOUND, "transfer not found"),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "transfer could not be deleted",
        ),
    }
}

async fn enforce_action_limit(
    db: &PgPool,
    user_id: Uuid,
    action: &str,
    limit: i32,
) -> Result<bool, sqlx::Error> {
    let attempts=sqlx::query_scalar::<_,i32>("INSERT INTO account_action_limits(user_id,action,window_started_at,attempt_count) VALUES($1,$2,now(),1) ON CONFLICT(user_id,action) DO UPDATE SET window_started_at=CASE WHEN account_action_limits.window_started_at<now()-interval '1 hour' THEN now() ELSE account_action_limits.window_started_at END,attempt_count=CASE WHEN account_action_limits.window_started_at<now()-interval '1 hour' THEN 1 ELSE LEAST(account_action_limits.attempt_count+1,61) END RETURNING attempt_count").bind(user_id).bind(action).fetch_one(db).await?;
    Ok(attempts <= limit)
}

async fn lookup_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ContactLookupQuery>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut identity = query.identity.trim().to_ascii_lowercase();
    if identity.starts_with('@') && !identity[1..].contains('@') {
        identity.remove(0);
    }
    let by_email = identity.contains('@');
    if identity.len() > 254
        || (by_email && !valid_email(&identity))
        || (!by_email && !valid_username(&normalise_username(&identity)))
    {
        return Json(serde_json::json!({"result":null,"message":"Enter an exact username or verified email address."})).into_response();
    }
    match enforce_action_limit(&state.db, ctx.user_id, "contact-lookup", 60).await {
        Ok(true) => {}
        Ok(false) => {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "profile lookup limit reached; try again later",
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "profile lookup is temporarily unavailable",
            )
        }
    }
    let row=sqlx::query_as::<_,(Uuid,String,String,bool,Option<Uuid>,Option<Uuid>,bool,bool)>("SELECT a.id,a.username,a.display_name,EXISTS(SELECT 1 FROM contacts c WHERE c.owner_id=$2 AND c.contact_id=a.id AND c.deleted_at IS NULL), (SELECT r.id FROM contact_requests r WHERE r.sender_id=a.id AND r.recipient_id=$2 AND r.expires_at>now() ORDER BY r.created_at DESC LIMIT 1), (SELECT r.id FROM contact_requests r WHERE r.sender_id=$2 AND r.recipient_id=a.id AND r.expires_at>now() ORDER BY r.created_at DESC LIMIT 1), COALESCE(s.settings->>'allow_contact_requests','true')<>'false' AND (NOT $3 OR COALESCE(s.settings->>'discoverable_by_email','false')<>'false'), COALESCE(s.settings->>'presence_visibility','contacts')<>'nobody' FROM accounts a LEFT JOIN user_settings s ON s.user_id=a.id WHERE a.email_verified=TRUE AND a.id<>$2 AND (($3 AND lower(a.email)=$1) OR (NOT $3 AND a.username=$1)) AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.owner_id=$2 AND b.blocked_user_id=a.id) OR (b.owner_id=a.id AND b.blocked_user_id=$2)) AND (EXISTS(SELECT 1 FROM contacts c WHERE c.owner_id=$2 AND c.contact_id=a.id AND c.deleted_at IS NULL) OR EXISTS(SELECT 1 FROM contact_requests r WHERE r.sender_id=a.id AND r.recipient_id=$2 AND r.expires_at>now()) OR EXISTS(SELECT 1 FROM contact_requests r WHERE r.sender_id=$2 AND r.recipient_id=a.id AND r.expires_at>now()) OR (COALESCE(s.settings->>'allow_contact_requests','true')<>'false' AND (NOT $3 OR COALESCE(s.settings->>'discoverable_by_email','false')<>'false')))" )
        .bind(&identity).bind(ctx.user_id).bind(by_email).fetch_optional(&state.db).await;
    let candidate=match row{Ok(Some(value))=>value,Ok(None)=>return Json(serde_json::json!({"result":null,"message":"No profile is available for that exact identity. Check the spelling; email lookup is only shown when enabled by that account."})).into_response(),Err(error)=>{warn!(error=%error,"exact contact lookup failed");return api_error(StatusCode::SERVICE_UNAVAILABLE,"profile lookup is temporarily unavailable");}};
    let (
        id,
        username,
        display_name,
        connected,
        incoming_id,
        outgoing_id,
        can_request,
        presence_allowed,
    ) = candidate;
    let (relationship, request_id) = if connected {
        ("connected", None)
    } else if let Some(id) = incoming_id {
        ("incoming", Some(id))
    } else if let Some(id) = outgoing_id {
        ("pending", Some(id))
    } else if can_request {
        ("request", None)
    } else {
        return Json(serde_json::json!({"result":null,"message":"No profile is available for that exact identity."})).into_response();
    };
    let presence_visible = connected && presence_allowed;
    let online = if presence_visible {
        match sqlx::query_scalar::<_,Uuid>("SELECT d.id FROM devices d WHERE d.user_id=$1 AND d.revoked_at IS NULL AND d.last_seen_at>now()-interval '90 seconds' AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now())").bind(id).fetch_all(&state.db).await{
            Ok(ids)=>ids.iter().any(|device_id|state.peers.contains_key(device_id)),Err(error)=>{warn!(error=%error,"exact contact presence lookup failed");return api_error(StatusCode::SERVICE_UNAVAILABLE,"profile lookup is temporarily unavailable");}
        }
    } else {
        false
    };
    Json(serde_json::json!({"result":{"user_id":id,"username":username,"display_name":display_name,"relationship":relationship,"request_id":request_id,"can_request":relationship=="request","online":online,"presence_visible":presence_visible}})).into_response()
}

async fn create_contact_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<AddContactInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let supplied = [input.identity, input.username, input.email]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    if supplied.len() != 1 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "provide exactly one username or email address",
        );
    }
    let identity = supplied
        .into_iter()
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let by_email = identity.contains('@');
    if (by_email && !valid_email(&identity))
        || (!by_email && !valid_username(&normalise_username(&identity)))
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "enter a valid username or email address",
        );
    }
    match enforce_action_limit(&state.db, ctx.user_id, "contact-discovery", 10).await {
        Ok(true) => {}
        Ok(false) => {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "too many contact searches; try again later",
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "contact request service unavailable",
            )
        }
    }
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "contact request service unavailable",
            )
        }
    };
    let candidate = if by_email {
        sqlx::query_as::<_,(Uuid,bool,bool)>("SELECT a.id,a.email_verified,COALESCE(s.settings->>'allow_contact_requests','true')<>'false' AND COALESCE(s.settings->>'discoverable_by_email','false')<>'false' FROM accounts a LEFT JOIN user_settings s ON s.user_id=a.id WHERE a.email=$1").bind(&identity).fetch_optional(&mut *tx).await
    } else {
        let username = normalise_username(&identity);
        sqlx::query_as::<_,(Uuid,bool,bool)>("SELECT a.id,a.email_verified,COALESCE(s.settings->>'allow_contact_requests','true')<>'false' FROM accounts a LEFT JOIN user_settings s ON s.user_id=a.id WHERE a.username=$1").bind(&username).fetch_optional(&mut *tx).await
    };
    let candidate = match candidate {
        Ok(row) => row,
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "contact request service unavailable",
            );
        }
    };
    if let Some((target_id, verified, accepting_requests)) = candidate {
        if target_id != ctx.user_id && verified && accepting_requests {
            let locked = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM accounts WHERE id IN ($1,$2) ORDER BY id FOR SHARE",
            )
            .bind(ctx.user_id)
            .bind(target_id)
            .fetch_all(&mut *tx)
            .await;
            if !locked.is_ok_and(|ids| ids.len() == 2) {
                let _ = tx.rollback().await;
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "contact request service unavailable",
                );
            }
            let accepting_now = if by_email {
                sqlx::query_scalar::<_,bool>("SELECT COALESCE(settings->>'allow_contact_requests','true')<>'false' AND COALESCE(settings->>'discoverable_by_email','false')<>'false' FROM user_settings WHERE user_id=$1").bind(target_id).fetch_optional(&mut *tx).await
            } else {
                sqlx::query_scalar::<_,bool>("SELECT COALESCE(settings->>'allow_contact_requests','true')<>'false' FROM user_settings WHERE user_id=$1").bind(target_id).fetch_optional(&mut *tx).await
            };
            let accepting_now = match accepting_now {
                Ok(value) => value.unwrap_or(true),
                Err(_) => {
                    let _ = tx.rollback().await;
                    return api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "contact request service unavailable",
                    );
                }
            };
            if accepting_now {
                let mut lock_users = vec![ctx.user_id, target_id];
                lock_users.sort_unstable();
                lock_users.dedup();
                for user_id in lock_users {
                    if sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext('contact-request-quota'))").bind(user_id.to_string()).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"contact request service unavailable");}
                }
                let has_capacity=sqlx::query_scalar::<_,bool>("SELECT (SELECT COUNT(*) FROM contact_requests WHERE sender_id=$1 AND expires_at>now())<50 AND (SELECT COUNT(*) FROM contact_requests WHERE recipient_id=$2 AND expires_at>now())<100").bind(ctx.user_id).bind(target_id).fetch_one(&mut *tx).await;
                match has_capacity {
                    Ok(true) => {}
                    Ok(false) => {
                        if tx.commit().await.is_err() {
                            return api_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "contact request service unavailable",
                            );
                        }
                        return (StatusCode::ACCEPTED,Json(serde_json::json!({"ok":true,"message":"If the account is eligible, it will receive a connection request. This response does not reveal eligibility; sent requests appear in your pending list."}))).into_response();
                    }
                    Err(_) => {
                        let _ = tx.rollback().await;
                        return api_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "contact request service unavailable",
                        );
                    }
                }
                let eligible=sqlx::query_scalar::<_,bool>("SELECT NOT EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL) AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))").bind(ctx.user_id).bind(target_id).fetch_one(&mut *tx).await;
                match eligible{
                    Ok(true)=>{if sqlx::query("INSERT INTO contact_requests(id,sender_id,recipient_id) VALUES($1,$2,$3) ON CONFLICT(sender_id,recipient_id) DO NOTHING").bind(Uuid::new_v4()).bind(ctx.user_id).bind(target_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"contact request service unavailable");}},
                    Ok(false)=>{},Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"contact request service unavailable");}
                }
            }
        }
    }
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "contact request service unavailable",
        );
    }
    (StatusCode::ACCEPTED,Json(serde_json::json!({"ok":true,"message":"If the account is eligible, it will receive a connection request. This response does not reveal eligibility; sent requests appear in your pending list."}))).into_response()
}

async fn list_contact_requests(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rows=match sqlx::query_as::<_,(Uuid,String,String,String,String)>("(SELECT r.id,a.username,a.display_name,to_char(r.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),'incoming'::text FROM contact_requests r JOIN accounts a ON a.id=r.sender_id WHERE r.recipient_id=$1 AND r.expires_at>now()) UNION ALL (SELECT r.id,a.username,a.display_name,to_char(r.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),'sent'::text FROM contact_requests r JOIN accounts a ON a.id=r.recipient_id WHERE r.sender_id=$1 AND r.expires_at>now()) ORDER BY 4 DESC").bind(ctx.user_id).fetch_all(&state.db).await{Ok(v)=>v,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"contact requests unavailable")};
    Json(
        rows.into_iter()
            .map(
                |(id, username, display_name, created_at, direction)| ContactRequestReply {
                    id,
                    username,
                    display_name,
                    created_at,
                    direction,
                },
            )
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn accept_contact_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "contact request service unavailable",
            )
        }
    };
    let possible_sender=match sqlx::query_scalar::<_,Uuid>("SELECT sender_id FROM contact_requests WHERE id=$1 AND recipient_id=$2 AND expires_at>now()").bind(request_id).bind(ctx.user_id).fetch_optional(&mut *tx).await{Ok(Some(v))=>v,Ok(None)=>{let _=tx.rollback().await;return api_error(StatusCode::NOT_FOUND,"pending request not found");},Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"contact request service unavailable");}};
    let locked = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM accounts WHERE id IN ($1,$2) ORDER BY id FOR SHARE",
    )
    .bind(ctx.user_id)
    .bind(possible_sender)
    .fetch_all(&mut *tx)
    .await;
    if !locked.is_ok_and(|ids| ids.len() == 2) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "contact request service unavailable",
        );
    }
    let sender=match sqlx::query_scalar::<_,Uuid>("SELECT sender_id FROM contact_requests WHERE id=$1 AND recipient_id=$2 AND expires_at>now() FOR UPDATE").bind(request_id).bind(ctx.user_id).fetch_optional(&mut *tx).await{Ok(Some(v))=>v,Ok(None)=>{let _=tx.rollback().await;return api_error(StatusCode::NOT_FOUND,"pending request not found");},Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"contact request service unavailable");}};
    let blocked=match sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))").bind(ctx.user_id).bind(sender).fetch_one(&mut *tx).await{Ok(v)=>v,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"contact request service unavailable");}};
    if blocked {
        let _ = sqlx::query("DELETE FROM contact_requests WHERE id=$1")
            .bind(request_id)
            .execute(&mut *tx)
            .await;
        let _ = tx.commit().await;
        return api_error(StatusCode::NOT_FOUND, "pending request not found");
    }
    let sender_name =
        match sqlx::query_scalar::<_, String>("SELECT display_name FROM accounts WHERE id=$1")
            .bind(sender)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(Some(value)) => value,
            Ok(None) => {
                let _ = tx.rollback().await;
                return api_error(StatusCode::NOT_FOUND, "pending request not found");
            }
            Err(_) => {
                let _ = tx.rollback().await;
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "could not accept contact request",
                );
            }
        };
    for (owner, contact, label) in [
        (ctx.user_id, sender, sender_name.as_str()),
        (sender, ctx.user_id, ctx.display_name.as_str()),
    ] {
        if sqlx::query("INSERT INTO contacts(owner_id,contact_id,contact_display_name) VALUES($1,$2,$3) ON CONFLICT DO NOTHING").bind(owner).bind(contact).bind(label).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"could not accept contact request");}
    }
    if sqlx::query("DELETE FROM contact_requests WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1)").bind(ctx.user_id).bind(sender).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"could not accept contact request");}
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not accept contact request",
        );
    }
    Json(serde_json::json!({"ok":true,"contact_id":sender})).into_response()
}

async fn delete_contact_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match sqlx::query(
        "DELETE FROM contact_requests WHERE id=$1 AND (sender_id=$2 OR recipient_id=$2)",
    )
    .bind(request_id)
    .bind(ctx.user_id)
    .execute(&state.db)
    .await
    {
        Ok(result) if result.rows_affected() == 1 => {
            Json(serde_json::json!({"ok":true})).into_response()
        }
        Ok(_) => api_error(StatusCode::NOT_FOUND, "pending request not found"),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "contact request service unavailable",
        ),
    }
}

async fn list_blocks(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rows=match sqlx::query_as::<_,(Uuid,String,String,String)>("SELECT b.blocked_user_id,a.username,a.display_name,b.created_at::text FROM user_blocks b JOIN accounts a ON a.id=b.blocked_user_id WHERE b.owner_id=$1 ORDER BY a.username").bind(ctx.user_id).fetch_all(&state.db).await{Ok(v)=>v,Err(_)=>return api_error(StatusCode::SERVICE_UNAVAILABLE,"blocked users unavailable")};
    Json(
        rows.into_iter()
            .map(|(user_id, username, display_name, created_at)| BlockReply {
                user_id,
                username,
                display_name,
                created_at,
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn block_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if user_id == ctx.user_id {
        return api_error(StatusCode::BAD_REQUEST, "you cannot block yourself");
    }
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "block service unavailable"),
    };
    let locked = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM accounts WHERE id IN ($1,$2) ORDER BY id FOR UPDATE",
    )
    .bind(ctx.user_id)
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await;
    if !locked.is_ok_and(|ids| ids.len() == 2) {
        let _ = tx.rollback().await;
        return api_error(StatusCode::NOT_FOUND, "user not found");
    }
    let inserted=match sqlx::query("INSERT INTO user_blocks(owner_id,blocked_user_id) SELECT $1,id FROM accounts WHERE id=$2 ON CONFLICT DO NOTHING").bind(ctx.user_id).bind(user_id).execute(&mut *tx).await{Ok(v)=>v,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"block service unavailable");}};
    let exists = if inserted.rows_affected() == 1 {
        true
    } else {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM user_blocks WHERE owner_id=$1 AND blocked_user_id=$2)",
        )
        .bind(ctx.user_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(false)
    };
    if !exists {
        let _ = tx.rollback().await;
        return api_error(StatusCode::NOT_FOUND, "user not found");
    }
    if sqlx::query("DELETE FROM contacts WHERE (owner_id=$1 AND contact_id=$2) OR (owner_id=$2 AND contact_id=$1)").bind(ctx.user_id).bind(user_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM contact_requests WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1)").bind(ctx.user_id).bind(user_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"block service unavailable");}
    if tx.commit().await.is_err() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "block service unavailable");
    }
    let _ = state.call_hub.revoke_relationship(ctx.user_id, user_id);
    Json(serde_json::json!({"ok":true,"contact_removed":true,"history_retained":true}))
        .into_response()
}

async fn unblock_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match sqlx::query("DELETE FROM user_blocks WHERE owner_id=$1 AND blocked_user_id=$2")
        .bind(ctx.user_id)
        .bind(user_id)
        .execute(&state.db)
        .await
    {
        Ok(result) if result.rows_affected() == 1 => {
            Json(serde_json::json!({"ok":true})).into_response()
        }
        Ok(_) => api_error(StatusCode::NOT_FOUND, "blocked user not found"),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "block service unavailable"),
    }
}
async fn remove_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(contact_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "contacts unavailable"),
    };
    if sqlx::query("DELETE FROM contacts WHERE (owner_id=$1 AND contact_id=$2) OR (owner_id=$2 AND contact_id=$1)").bind(ctx.user_id).bind(contact_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"could not remove contact");}
    if tx.commit().await.is_err() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not remove contact");
    }
    let _ = state.call_hub.revoke_relationship(ctx.user_id, contact_id);
    Json(serde_json::json!({"ok":true,"history_retained":true})).into_response()
}
async fn promote_current_device_to_main(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "main-device designation unavailable",
            )
        }
    };
    if !matches!(
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
            .bind(ctx.user_id)
            .fetch_optional(&mut *tx)
            .await,
        Ok(Some(_))
    ) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not lock account device list",
        );
    }
    let platform=match sqlx::query_scalar::<_,String>("SELECT d.platform FROM devices d WHERE d.id=$1 AND d.user_id=$2 AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.token_hash=$3 AND s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) FOR UPDATE OF d").bind(ctx.device_id).bind(ctx.user_id).bind(&ctx.session_hash).fetch_optional(&mut *tx).await{Ok(Some(value))=>value,Ok(None)=>{let _=tx.rollback().await;return api_error(StatusCode::NOT_FOUND,"active device not found")},Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"main-device designation unavailable")}};
    let mobile_choice=match sqlx::query_scalar::<_,Uuid>("SELECT d.id FROM devices d WHERE d.user_id=$1 AND d.revoked_at IS NULL AND d.platform IN ('android','ios') AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) ORDER BY d.created_at ASC,d.id ASC LIMIT 1").bind(ctx.user_id).fetch_optional(&mut *tx).await{Ok(value)=>value,Err(_)=>{let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"mobile main-device priority check unavailable")}};
    if platform == "web" && mobile_choice.is_some() {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "an active iOS or Android device has main-device priority",
        );
    }
    if platform != "web" && matches!(mobile_choice,Some(id) if id!=ctx.device_id) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "the oldest active iOS or Android device has main-device priority",
        );
    }
    let updated=sqlx::query("UPDATE accounts a SET main_device_id=$2,main_device_designated=TRUE WHERE a.id=$1 AND a.main_device_id IS NULL AND EXISTS(SELECT 1 FROM devices d WHERE d.id=$2 AND d.user_id=$1 AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.token_hash=$3 AND s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()))").bind(ctx.user_id).bind(ctx.device_id).bind(&ctx.session_hash).execute(&mut *tx).await;
    if !matches!(updated,Ok(ref result) if result.rows_affected()==1) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "main device is already designated or this device cannot be promoted",
        );
    }
    if sqlx::query("UPDATE history_sync_requests SET status='cancelled' WHERE user_id=$1 AND status IN ('pending','transferring','ready') AND main_device_id<>$2").bind(ctx.user_id).bind(ctx.device_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM history_sync_batches b USING history_sync_requests r WHERE b.request_id=r.id AND r.user_id=$1 AND r.status='cancelled'").bind(ctx.user_id).execute(&mut *tx).await.is_err()||tx.commit().await.is_err(){return api_error(StatusCode::SERVICE_UNAVAILABLE,"main-device designation could not be committed");}
    Json(serde_json::json!({"ok":true,"main_device_id":ctx.device_id,"history_scope":"future-sync-only","platform":platform})).into_response()
}
async fn create_history_sync_request(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !state.peers.contains_key(&ctx.device_id) {
        return api_error(
            StatusCode::CONFLICT,
            "requesting child device must be online for history sync",
        );
    }
    let main_id =
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT main_device_id FROM accounts WHERE id=$1")
            .bind(ctx.user_id)
            .fetch_optional(&state.db)
            .await;
    let Ok(Some(Some(main_id))) = main_id else {
        return api_error(StatusCode::CONFLICT, "no main device is designated");
    };
    if !state.peers.contains_key(&main_id) {
        return api_error(
            StatusCode::CONFLICT,
            "designated main device must be online for history sync",
        );
    }
    let id = Uuid::new_v4();
    let result=sqlx::query("INSERT INTO history_sync_requests(id,user_id,main_device_id,child_device_id) SELECT $1,a.id,a.main_device_id,$2 FROM accounts a JOIN devices child ON child.id=$2 AND child.user_id=a.id AND child.revoked_at IS NULL WHERE a.id=$3 AND a.main_device_id=$4 AND a.main_device_id IS NOT NULL AND a.main_device_id<>$2 AND EXISTS(SELECT 1 FROM devices m WHERE m.id=a.main_device_id AND m.user_id=a.id AND m.revoked_at IS NULL) AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=a.main_device_id AND s.user_id=a.id AND s.expires_at>now()) AND NOT EXISTS(SELECT 1 FROM history_sync_requests r WHERE r.child_device_id=$2 AND r.status IN ('pending','transferring','ready') AND r.expires_at>now()) AND (SELECT COUNT(*) FROM history_sync_requests r WHERE r.user_id=a.id AND r.created_at>now()-interval '30 days')<20").bind(id).bind(ctx.device_id).bind(ctx.user_id).bind(main_id).execute(&state.db).await;
    match result{Ok(result) if result.rows_affected()==1=>Json(serde_json::json!({"id":id,"status":"pending","expires_in_seconds":86400,"policy":"main-device-only; no server history archive"})).into_response(),Ok(_)=>api_error(StatusCode::CONFLICT,"main device is unavailable, this device is already main, or a bounded sync request is already active"),Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"history-sync request service unavailable")}
}
async fn list_history_sync_requests(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rows=sqlx::query_as::<_,(Uuid,Uuid,Uuid,String,String,Option<i16>,String)>("SELECT r.id,r.main_device_id,r.child_device_id,d.label,r.status,r.batch_count,to_char(r.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM history_sync_requests r JOIN accounts a ON a.id=r.user_id AND a.main_device_id=r.main_device_id JOIN devices d ON d.id=r.child_device_id WHERE (r.main_device_id=$1 OR r.child_device_id=$1) AND r.user_id=$2 AND r.expires_at>now() AND r.status IN ('pending','transferring','ready') ORDER BY r.created_at ASC LIMIT 20").bind(ctx.device_id).bind(ctx.user_id).fetch_all(&state.db).await;
    match rows{Ok(rows)=>Json(rows.into_iter().map(|(id,main_device_id,child_device_id,child_device_name,status,batch_count,expires_at)|serde_json::json!({"id":id,"main_device_id":main_device_id,"child_device_id":child_device_id,"child_device_name":child_device_name,"status":status,"batch_count":batch_count,"expires_at":expires_at,"caller_is_main":ctx.device_id!=child_device_id})).collect::<Vec<_>>()).into_response(),Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"history-sync request list unavailable")}
}
async fn put_history_sync_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<Uuid>,
    Json(input): Json<HistorySyncBatchInput>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if input.batch_count < 1
        || input.batch_count > MAX_HISTORY_SYNC_BATCHES
        || input.batch_index < 0
        || input.batch_index >= input.batch_count
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid history-sync batch index or count",
        );
    }
    let payload = input.ciphertext_json.as_bytes();
    if payload.is_empty() || payload.len() > MAX_HISTORY_SYNC_BATCH_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "encrypted history batch exceeds the 512 KiB per-batch limit",
        );
    }
    let ciphertext: Value = match serde_json::from_str(&input.ciphertext_json) {
        Ok(value) => value,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "history-sync ciphertext is not valid JSON",
            )
        }
    };
    let canonical = match serde_json::to_vec(&ciphertext) {
        Ok(bytes) => bytes,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "history-sync ciphertext is invalid",
            )
        }
    };
    let digest = format!("{:x}", Sha256::digest(&canonical));
    if input.digest != digest {
        return api_error(
            StatusCode::BAD_REQUEST,
            "history-sync ciphertext digest mismatch",
        );
    }
    let byte_count = payload.len() as i32;
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "history-sync relay unavailable",
            )
        }
    };
    let locked=sqlx::query_as::<_,(Uuid,Uuid,Option<i16>,String)>("SELECT r.user_id,r.child_device_id,r.batch_count,r.status FROM history_sync_requests r JOIN accounts a ON a.id=r.user_id AND a.main_device_id=r.main_device_id JOIN devices child ON child.id=r.child_device_id AND child.revoked_at IS NULL WHERE r.id=$1 AND r.main_device_id=$2 AND r.expires_at>now() FOR UPDATE OF r").bind(request_id).bind(ctx.device_id).fetch_optional(&mut *tx).await;
    let Ok(Some((user_id, child_id, existing_count, status))) = locked else {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::NOT_FOUND,
            "history-sync request unavailable to this main device",
        );
    };
    if user_id != ctx.user_id
        || !matches!(status.as_str(), "pending" | "transferring")
        || existing_count.is_some_and(|count| count != input.batch_count)
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "history-sync request is no longer accepting this batch",
        );
    }
    if !state.peers.contains_key(&ctx.device_id) || !state.peers.contains_key(&child_id) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "main and requesting child must both be online during history sync",
        );
    }
    let stored_batch=sqlx::query("INSERT INTO history_sync_batches(request_id,batch_index,batch_count,ciphertext,digest,ciphertext_bytes) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(request_id,batch_index) DO UPDATE SET batch_count=EXCLUDED.batch_count,ciphertext=EXCLUDED.ciphertext,digest=EXCLUDED.digest,ciphertext_bytes=EXCLUDED.ciphertext_bytes,created_at=now(),expires_at=now()+interval '24 hours'").bind(request_id).bind(input.batch_index).bind(input.batch_count).bind(&ciphertext).bind(&input.digest).bind(byte_count).execute(&mut *tx).await;
    if stored_batch.is_err() {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "history-sync batch could not be stored or resumed",
        );
    }
    let stored=sqlx::query_scalar::<_,i64>("SELECT COALESCE(SUM(ciphertext_bytes),0)::bigint FROM history_sync_batches WHERE request_id=$1").bind(request_id).fetch_one(&mut *tx).await;
    let Ok(total_bytes) = stored else {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "history-sync size check unavailable",
        );
    };
    if total_bytes > 64 * 1024 * 1024 {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "history-sync request exceeds the 64 MiB encrypted transfer limit",
        );
    }
    let account_total=sqlx::query_scalar::<_,i64>("SELECT COALESCE(SUM(b.ciphertext_bytes),0)::bigint FROM history_sync_batches b JOIN history_sync_requests r ON r.id=b.request_id WHERE r.user_id=$1 AND r.created_at>now()-interval '30 days'").bind(ctx.user_id).fetch_one(&mut *tx).await;
    let Ok(account_total) = account_total else {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "history-sync account quota unavailable",
        );
    };
    if account_total > MAX_HISTORY_SYNC_ACCOUNT_BYTES {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "account history-sync quota is limited to 256 MiB per 30 days",
        );
    }
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*)::bigint FROM history_sync_batches WHERE request_id=$1",
    )
    .bind(request_id)
    .fetch_one(&mut *tx)
    .await;
    let Ok(count) = count else {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "history-sync batch check unavailable",
        );
    };
    let status = if count == input.batch_count as i64 {
        "ready"
    } else {
        "transferring"
    };
    if sqlx::query("UPDATE history_sync_requests SET status=$2,batch_count=$3 WHERE id=$1")
        .bind(request_id)
        .bind(status)
        .bind(input.batch_count)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "history-sync request could not be updated",
        );
    }
    if tx.commit().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "history-sync batch could not be committed",
        );
    }
    Json(serde_json::json!({"ok":true,"request_id":request_id,"status":status,"batch_index":input.batch_index,"batch_count":input.batch_count,"child_device_id":child_id})).into_response()
}
async fn get_history_sync_batches(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let owner=sqlx::query_as::<_,(Uuid,Uuid,String,Option<i16>)>("SELECT r.main_device_id,r.child_device_id,r.status,r.batch_count FROM history_sync_requests r JOIN accounts a ON a.id=r.user_id AND a.main_device_id=r.main_device_id JOIN devices main ON main.id=r.main_device_id AND main.revoked_at IS NULL JOIN devices child ON child.id=r.child_device_id AND child.revoked_at IS NULL WHERE r.id=$1 AND r.user_id=$2 AND r.expires_at>now()").bind(request_id).bind(ctx.user_id).fetch_optional(&state.db).await;
    let Ok(Some((main_id, child_id, status, batch_count))) = owner else {
        return api_error(StatusCode::NOT_FOUND, "history-sync request unavailable");
    };
    if child_id != ctx.device_id {
        return api_error(
            StatusCode::FORBIDDEN,
            "only the requesting child device can download this history batch",
        );
    }
    if !state.peers.contains_key(&ctx.device_id) || !state.peers.contains_key(&main_id) {
        return api_error(
            StatusCode::CONFLICT,
            "main and requesting child must both be online during history sync",
        );
    }
    if status != "ready" {
        return Json(serde_json::json!({"request_id":request_id,"status":status,"main_device_id":main_id,"batch_count":batch_count,"batches":[]})).into_response();
    }
    let batches=sqlx::query_as::<_,(i16,i16,Value,String)>("SELECT batch_index,batch_count,ciphertext,digest FROM history_sync_batches WHERE request_id=$1 AND expires_at>now() ORDER BY batch_index LIMIT 128").bind(request_id).fetch_all(&state.db).await;
    match batches{Ok(batches)=>Json(serde_json::json!({"request_id":request_id,"status":status,"main_device_id":main_id,"batch_count":batch_count,"batches":batches.into_iter().map(|(batch_index,batch_count,ciphertext,digest)|serde_json::json!({"batch_index":batch_index,"batch_count":batch_count,"ciphertext":ciphertext,"digest":digest})).collect::<Vec<_>>()})).into_response(),Err(_)=>api_error(StatusCode::SERVICE_UNAVAILABLE,"history-sync batches unavailable")}
}
async fn ack_history_sync_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "history-sync acknowledgement unavailable",
            )
        }
    };
    let updated=sqlx::query("UPDATE history_sync_requests SET status='complete',completed_at=now() WHERE id=$1 AND user_id=$2 AND child_device_id=$3 AND status='ready' AND expires_at>now() AND EXISTS(SELECT 1 FROM accounts a WHERE a.id=history_sync_requests.user_id AND a.main_device_id=history_sync_requests.main_device_id)").bind(request_id).bind(ctx.user_id).bind(ctx.device_id).execute(&mut *tx).await;
    if !matches!(updated,Ok(ref result) if result.rows_affected()==1) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "history-sync request is not ready for acknowledgement",
        );
    }
    if sqlx::query("DELETE FROM history_sync_batches WHERE request_id=$1")
        .bind(request_id)
        .execute(&mut *tx)
        .await
        .is_err()
        || tx.commit().await.is_err()
    {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "history-sync acknowledgement could not be committed",
        );
    }
    Json(serde_json::json!({"ok":true,"status":"complete"})).into_response()
}
async fn cancel_history_sync_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "history-sync cancellation unavailable",
            )
        }
    };
    let updated=sqlx::query("UPDATE history_sync_requests SET status='cancelled' WHERE id=$1 AND user_id=$2 AND status IN ('pending','transferring','ready') AND (main_device_id=$3 OR child_device_id=$3)").bind(request_id).bind(ctx.user_id).bind(ctx.device_id).execute(&mut *tx).await;
    if !matches!(updated,Ok(ref result) if result.rows_affected()==1) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::NOT_FOUND,
            "history-sync request unavailable to this device",
        );
    }
    if sqlx::query("DELETE FROM history_sync_batches WHERE request_id=$1")
        .bind(request_id)
        .execute(&mut *tx)
        .await
        .is_err()
        || tx.commit().await.is_err()
    {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "history-sync cancellation could not be committed",
        );
    }
    Json(serde_json::json!({"ok":true,"status":"cancelled"})).into_response()
}
async fn list_devices(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rows=match sqlx::query_as::<_,(Uuid,String,String,String,String,bool,bool,bool)>("SELECT d.id,d.label,d.platform,to_char(d.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),to_char(d.last_seen_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),d.id=$2,(d.last_seen_at>now()-interval '90 seconds'),COALESCE(d.id=a.main_device_id,FALSE) FROM devices d JOIN accounts a ON a.id=d.user_id WHERE d.user_id=$1 AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now()) ORDER BY d.last_seen_at DESC").bind(ctx.user_id).bind(ctx.device_id).fetch_all(&state.db).await{Ok(v)=>v,Err(error)=>{warn!(error=%error,"device session query failed");return api_error(StatusCode::SERVICE_UNAVAILABLE,"device sessions unavailable")}};
    Json(
        rows.into_iter()
            .map(
                |(id, name, platform, created_at, last_seen_at, current, recently_active, main)| {
                    DeviceSessionReply {
                        id,
                        name,
                        platform,
                        created_at,
                        last_seen_at,
                        current,
                        online: recently_active && state.peers.contains_key(&id),
                        main,
                    }
                },
            )
            .collect::<Vec<_>>(),
    )
    .into_response()
}
async fn revoke_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<Uuid>,
) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if device_id == ctx.device_id {
        return api_error(
            StatusCode::BAD_REQUEST,
            "use sign out to end this device session",
        );
    }
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "device sessions unavailable",
            )
        }
    };
    if !matches!(
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
            .bind(ctx.user_id)
            .fetch_optional(&mut *tx)
            .await,
        Ok(Some(_))
    ) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not lock account device list",
        );
    }
    let updated = match sqlx::query(
        "UPDATE devices SET revoked_at=now() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL",
    )
    .bind(device_id)
    .bind(ctx.user_id)
    .execute(&mut *tx)
    .await
    {
        Ok(v) => v.rows_affected(),
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not revoke device");
        }
    };
    if updated == 0 {
        let _ = tx.rollback().await;
        return api_error(StatusCode::NOT_FOUND, "device session not found");
    }
    if sqlx::query("UPDATE accounts SET main_device_id=NULL WHERE id=$1 AND main_device_id=$2").bind(ctx.user_id).bind(device_id).execute(&mut *tx).await.is_err()||sqlx::query("UPDATE history_sync_requests SET status='cancelled' WHERE user_id=$1 AND (main_device_id=$2 OR child_device_id=$2) AND status IN ('pending','transferring','ready')").bind(ctx.user_id).bind(device_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM auth_sessions WHERE device_id=$1 AND user_id=$2").bind(device_id).bind(ctx.user_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM history_sync_batches b USING history_sync_requests r WHERE b.request_id=r.id AND r.user_id=$1 AND r.status='cancelled'").bind(ctx.user_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM device_public_keys WHERE device_id=$1 AND user_id=$2").bind(device_id).bind(ctx.user_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM device_push_tokens WHERE device_id=$1").bind(device_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"could not revoke device");}
    if tx.commit().await.is_err() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not revoke device");
    }
    let _ = state.call_hub.revoke_device(device_id);
    state.peers.remove(&device_id);
    let _ = state.quic_revocations.send(device_id);
    Json(serde_json::json!({"ok":true,"history_retained":true})).into_response()
}
async fn revoke_other_devices(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "device sessions unavailable",
            )
        }
    };
    if !matches!(
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
            .bind(ctx.user_id)
            .fetch_optional(&mut *tx)
            .await,
        Ok(Some(_))
    ) {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not lock account device list",
        );
    }
    let ids = match sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM devices WHERE user_id=$1 AND id<>$2 AND revoked_at IS NULL",
    )
    .bind(ctx.user_id)
    .bind(ctx.device_id)
    .fetch_all(&mut *tx)
    .await
    {
        Ok(v) => v,
        Err(_) => {
            let _ = tx.rollback().await;
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not list devices");
        }
    };
    if sqlx::query(
        "UPDATE devices SET revoked_at=now() WHERE user_id=$1 AND id<>$2 AND revoked_at IS NULL",
    )
    .bind(ctx.user_id)
    .bind(ctx.device_id)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not revoke devices");
    }
    if sqlx::query("UPDATE accounts SET main_device_id=NULL WHERE id=$1 AND main_device_id<>$2").bind(ctx.user_id).bind(ctx.device_id).execute(&mut *tx).await.is_err()||sqlx::query("UPDATE history_sync_requests SET status='cancelled' WHERE user_id=$1 AND status IN ('pending','transferring','ready')").bind(ctx.user_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM auth_sessions WHERE user_id=$1 AND device_id<>$2").bind(ctx.user_id).bind(ctx.device_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM history_sync_batches b USING history_sync_requests r WHERE b.request_id=r.id AND r.user_id=$1 AND r.status='cancelled'").bind(ctx.user_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM device_public_keys WHERE user_id=$1 AND device_id<>$2").bind(ctx.user_id).bind(ctx.device_id).execute(&mut *tx).await.is_err()||sqlx::query("DELETE FROM device_push_tokens USING devices d WHERE device_push_tokens.device_id=d.id AND d.user_id=$1 AND d.id<>$2").bind(ctx.user_id).bind(ctx.device_id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;return api_error(StatusCode::SERVICE_UNAVAILABLE,"could not revoke devices");}
    if tx.commit().await.is_err() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "could not revoke devices");
    }
    for id in ids {
        let _ = state.call_hub.revoke_device(id);
        state.peers.remove(&id);
        let _ = state.quic_revocations.send(id);
    }
    Json(serde_json::json!({"ok":true,"history_retained":true})).into_response()
}
async fn ws_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let allowed = normalize_web_origin(origin)
            .ok()
            .is_some_and(|value| state.allowed_origins.iter().any(|item| item == &value));
        if !allowed {
            warn!("rejected websocket origin not listed in ALLOWED_WEB_ORIGINS");
            return api_error(StatusCode::FORBIDDEN, "web origin is not allowed");
        }
    }
    let ctx = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    ws.max_message_size(100 * 1024)
        .max_frame_size(100 * 1024)
        .on_upgrade(move |socket| handle_socket(socket, state, ctx))
        .into_response()
}
async fn handle_socket(socket: WebSocket, state: AppState, ctx: AuthContext) {
    if state.peers.len() >= MAX_LIVE_CONNECTIONS && !state.peers.contains_key(&ctx.device_id) {
        warn!("live connection cap reached");
        return;
    }
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(128);
    let connection_id = Uuid::new_v4();
    state.peers.insert(
        ctx.device_id,
        Peer {
            connection_id,
            tx: out_tx.clone(),
        },
    );
    let _ = sqlx::query(
        "UPDATE devices SET last_seen_at=now() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL",
    )
    .bind(ctx.device_id)
    .bind(ctx.user_id)
    .execute(&state.db)
    .await;
    // Replay in bounded keyset pages on a producer task. The socket loop starts immediately,
    // so the bounded channel is always drained while a large offline backlog is replayed.
    {
        let db = state.db.clone();
        let tx = out_tx.clone();
        let device_id = ctx.device_id;
        tokio::spawn(async move {
            let mut cursor_time: Option<String> = None;
            let mut cursor_id: Option<Uuid> = None;
            loop {
                let rows=sqlx::query_as::<_,(Uuid,Value,String)>("SELECT id,payload,created_at::text FROM queued_ciphertexts WHERE recipient_device_id=$1 AND delivered_at IS NULL AND ($2::timestamptz IS NULL OR (created_at,id)>($2::timestamptz,$3::uuid)) ORDER BY created_at,id LIMIT 100").bind(device_id).bind(cursor_time.as_deref()).bind(cursor_id).fetch_all(&db).await;
                let Ok(rows) = rows else {
                    break;
                };
                if rows.is_empty() {
                    break;
                }
                let count = rows.len();
                for (id, payload, created_at) in rows {
                    cursor_time = Some(created_at);
                    cursor_id = Some(id);
                    if tx.send(payload.to_string()).await.is_err() {
                        return;
                    }
                }
                if count < 100 {
                    break;
                }
            }
        });
    }
    let mut session_check = tokio::time::interval(Duration::from_secs(20));
    loop {
        tokio::select! {
            _=session_check.tick()=>{if !session_is_active(&state.db,&ctx).await{let _=ws_tx.send(Message::Close(None)).await;break;}},
            outgoing=out_rx.recv()=>match outgoing{Some(text)=>{if !session_is_active(&state.db,&ctx).await{let _=ws_tx.send(Message::Close(None)).await;break;}
                if ws_tx.send(Message::Text(text)).await.is_err(){break}},None=>break},
            incoming=ws_rx.next()=>match incoming{Some(Ok(Message::Text(text)))=>{
                if !session_is_active(&state.db,&ctx).await{let _=ws_tx.send(Message::Close(None)).await;break;}
                if text.len()>MAX_CIPHERTEXT_CHARS+1024{continue;}let Ok(frame)=serde_json::from_str::<ClientFrame>(&text)else{continue;};
                match frame{ClientFrame::Message{id,to,iv,ciphertext,crypto_version}=>{
                    let crypto_version=crypto_version.unwrap_or(1);if !matches!(crypto_version,1..=3)||to==ctx.device_id||!valid_ciphertext_parts(&iv,&ciphertext){continue;}let target_user=sqlx::query_scalar::<_,Uuid>("SELECT d.user_id FROM devices d WHERE d.id=$1 AND d.revoked_at IS NULL AND EXISTS(SELECT 1 FROM auth_sessions s WHERE s.device_id=d.id AND s.user_id=d.user_id AND s.expires_at>now())").bind(to).fetch_optional(&state.db).await.ok().flatten();let Some(target_user)=target_user else{let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"to":to,"message":"recipient device is unavailable"}).to_string())).await;continue;};let allowed=sqlx::query_scalar::<_,bool>("SELECT ($1=$2 OR EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL)) AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))").bind(ctx.user_id).bind(target_user).fetch_one(&state.db).await.unwrap_or(false);if !allowed{let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"message":"recipient is not a contact"}).to_string())).await;continue;}
                    let payload=serde_json::json!({"type":"message","id":id,"from":ctx.device_id,"crypto_version":crypto_version,"iv":iv,"ciphertext":ciphertext});
                    let mut tx=match state.db.begin().await{Ok(tx)=>tx,Err(_)=>{let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"to":to,"message":"message service unavailable"}).to_string())).await;continue;}};
                    let account_locks=sqlx::query_scalar::<_,Uuid>("SELECT id FROM accounts WHERE id IN ($1,$2) ORDER BY id FOR SHARE").bind(ctx.user_id).bind(target_user).fetch_all(&mut *tx).await;let expected_locks=if ctx.user_id==target_user{1}else{2};if !account_locks.is_ok_and(|ids|ids.len()==expected_locks){let _=tx.rollback().await;continue;}
                    let still_allowed=sqlx::query_scalar::<_,bool>("SELECT ($1=$2 OR EXISTS(SELECT 1 FROM contacts WHERE owner_id=$1 AND contact_id=$2 AND deleted_at IS NULL)) AND NOT EXISTS(SELECT 1 FROM user_blocks WHERE (owner_id=$1 AND blocked_user_id=$2) OR (owner_id=$2 AND blocked_user_id=$1))").bind(ctx.user_id).bind(target_user).fetch_one(&mut *tx).await;if !matches!(still_allowed,Ok(true)){let _=tx.rollback().await;let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"message":"recipient is not a contact"}).to_string())).await;continue;}
                    let _=sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext($2::text))").bind(to).bind("recipient-queue").execute(&mut *tx).await;
                    if sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text),hashtext('message-delete'))").bind(id).execute(&mut *tx).await.is_err(){let _=tx.rollback().await;continue;}
                    let deleted=sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM message_deletion_tombstones WHERE message_id=$1 AND target_user_id=$2 AND expires_at>now())").bind(id).bind(target_user).fetch_one(&mut *tx).await.unwrap_or(true);if deleted{let _=tx.rollback().await;let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"to":to,"message":"message was deleted and cannot be re-sent with this ID"}).to_string())).await;continue;}
                    let queued=sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM queued_ciphertexts WHERE recipient_device_id=$1 AND delivered_at IS NULL AND id<>$2").bind(to).bind(id).fetch_one(&mut *tx).await.unwrap_or(MAX_QUEUED_PER_DEVICE);
                    if queued>=MAX_QUEUED_PER_DEVICE{let _=tx.rollback().await;let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"to":to,"message":"recipient offline queue is full"}).to_string())).await;continue;}
                    let inserted=match sqlx::query("INSERT INTO queued_ciphertexts(id,sender_device_id,recipient_device_id,payload) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING").bind(id).bind(ctx.device_id).bind(to).bind(&payload).execute(&mut *tx).await{Ok(r)=>r.rows_affected()>0,Err(_)=>{warn!("ciphertext insert failed");let _=tx.rollback().await;let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"to":to,"message":"message could not be durably stored"}).to_string())).await;continue;}};
                    if !inserted{let existing=sqlx::query_as::<_,(Uuid,Value)>("SELECT sender_device_id,payload FROM queued_ciphertexts WHERE recipient_device_id=$1 AND id=$2").bind(to).bind(id).fetch_optional(&mut *tx).await.ok().flatten();if !matches!(existing,Some((sender,stored)) if sender==ctx.device_id && stored==payload){let _=tx.rollback().await;let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"to":to,"message":"message ID was already used with different content"}).to_string())).await;continue;}}
                    let receipt=sqlx::query("INSERT INTO message_receipts(message_id,sender_user_id,sender_device_id,recipient_user_id,recipient_device_id) VALUES($1,$2,$3,$4,$5) ON CONFLICT(message_id,recipient_device_id) DO UPDATE SET accepted_at=message_receipts.accepted_at WHERE message_receipts.sender_user_id=EXCLUDED.sender_user_id AND message_receipts.sender_device_id=EXCLUDED.sender_device_id AND message_receipts.recipient_user_id=EXCLUDED.recipient_user_id").bind(id).bind(ctx.user_id).bind(ctx.device_id).bind(target_user).bind(to).execute(&mut *tx).await;
                    if !matches!(receipt,Ok(ref result) if result.rows_affected()==1){let _=tx.rollback().await;let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"to":to,"message":"message ID conflicts with an existing delivery record"}).to_string())).await;continue;}
                    if tx.commit().await.is_err(){let _=ws_tx.send(Message::Text(serde_json::json!({"type":"error","id":id,"to":to,"message":"message commit failed"}).to_string())).await;continue;}
                    if inserted{let peer_tx=state.peers.get(&to).map(|peer|peer.tx.clone());if let Some(tx)=peer_tx{let live_payload=payload.to_string();tokio::spawn(async move{let _=tx.send(live_payload).await;});}}let _=sqlx::query("UPDATE devices SET last_seen_at=now() WHERE id=$1").bind(ctx.device_id).execute(&state.db).await;let _=ws_tx.send(Message::Text(serde_json::json!({"type":"accepted","id":id,"to":to}).to_string())).await;
                },ClientFrame::Ack{id}=>{let _=sqlx::query("UPDATE message_receipts SET delivered_at=COALESCE(delivered_at,now()) WHERE message_id=$1 AND recipient_user_id=$2 AND recipient_device_id=$3 AND expired_at IS NULL").bind(id).bind(ctx.user_id).bind(ctx.device_id).execute(&state.db).await;let _=sqlx::query("UPDATE queued_ciphertexts SET delivered_at=COALESCE(delivered_at,now()) WHERE recipient_device_id=$1 AND id=$2").bind(ctx.device_id).bind(id).execute(&state.db).await;},ClientFrame::Heartbeat=>{let _=sqlx::query("UPDATE devices SET last_seen_at=now() WHERE id=$1 AND revoked_at IS NULL").bind(ctx.device_id).execute(&state.db).await;}}
            },Some(Ok(Message::Close(_)))|None|Some(Err(_))=>break,_=>{}}
        }
    }
    if state
        .peers
        .get(&ctx.device_id)
        .is_some_and(|p| p.connection_id == connection_id)
    {
        state.peers.remove(&ctx.device_id);
    }
}

#[cfg(test)]
mod tests {
    use super::call_hub::{CallHub, ControlPayload, EventKind, MediaMode, RoutedMediaFrame};
    use super::{
        account_unique_conflict, cooldown_seconds, decode_call_create_request,
        deliver_quic_call_hub_events, dispatch_quic_call_control_with_directory,
        history_page_limit, http_call_control_removed, normalise_username, normalize_web_origin,
        p256_key_bundle_fingerprint, parse_web_origins, quic_moq, quic_server,
        quic_setup_session_token, quic_ticket_origin_allowed, registration_password_requirements,
        take_quic_setup_session_token, token_hash, valid_ciphertext_parts, valid_email,
        valid_font_scale, valid_session_token, valid_theme, valid_username,
        validate_call_control_envelope, AuthContext, ControlRoute, CreateTransferInput,
        DevicePublicKeyInput, Instant, LoginInput, P256PublicJwk, QuicCallControlDirectory,
        QuicCallMediaDirectory, QuicCallMediaSession, QuicCallTicketStore, TransferDeviceEnvelope,
        VerifyLoginInput, QUIC_CALL_TICKET_TTL, SEREIN_CALL_CONTROL_MOQT_TYPE,
        SEREIN_CALL_EVENT_MOQT_TYPE,
    };
    use aes_gcm::{
        aead::{Aead, KeyInit, Payload},
        Aes256Gcm, Nonce,
    };
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use hkdf::Hkdf;
    use p256::{
        ecdh::diffie_hellman,
        ecdsa::{signature::Signer, SigningKey},
        elliptic_curve::sec1::ToEncodedPoint,
        SecretKey,
    };
    use rand_core::OsRng;
    use serde_json::Value;
    use serein_core::call_control::{
        encode_call_setup_body, CallControlError, CallControlKind, CallSetupBody, SignedCallControl,
    };
    use serein_core::call_media::MediaKind;
    use serein_core::quic::moqt::{
        SetupMessage, SetupOption, SETUP_OPTION_AUTHORIZATION_TOKEN, SETUP_OPTION_PATH,
    };
    use sha2_11::Sha256 as HkdfSha256;
    use std::collections::HashMap;
    use uuid::Uuid;
    use zeroize::Zeroize;

    fn signed_test_call_control(
        key: &SigningKey,
        kind: CallControlKind,
        call_id: Uuid,
        route: ControlRoute,
        nonce: [u8; 32],
        body: Vec<u8>,
    ) -> Vec<u8> {
        let signing = SignedCallControl::signing_bytes(
            kind,
            *call_id.as_bytes(),
            route.membership_epoch,
            *route.sender_device_id.as_bytes(),
            *route.recipient_device_id.as_bytes(),
            nonce,
            &body,
        )
        .unwrap();
        let signature: p256::ecdsa::Signature = key.sign(&signing);
        SignedCallControl::from_signed_parts(
            kind,
            *call_id.as_bytes(),
            route.membership_epoch,
            *route.sender_device_id.as_bytes(),
            *route.recipient_device_id.as_bytes(),
            nonce,
            body,
            signature.to_der().as_bytes().to_vec(),
        )
        .unwrap()
        .encode()
        .unwrap()
    }

    fn test_signing_public_key(key: &SigningKey) -> P256PublicJwk {
        let point = key.verifying_key().to_encoded_point(false);
        P256PublicJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            y: URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }
    }

    #[derive(Clone)]
    struct TestCallDirectory {
        caller_user_id: Uuid,
        caller_device_id: Uuid,
        recipient_user_id: Uuid,
        recipient_devices: Vec<Uuid>,
        signing_keys: HashMap<Uuid, P256PublicJwk>,
        allow_relationship: bool,
    }

    impl QuicCallControlDirectory for TestCallDirectory {
        async fn signing_key(
            &self,
            user_id: Uuid,
            device_id: Uuid,
        ) -> Result<Option<P256PublicJwk>, ()> {
            let valid_device = (user_id == self.caller_user_id
                && device_id == self.caller_device_id)
                || (user_id == self.recipient_user_id
                    && self.recipient_devices.contains(&device_id));
            Ok(valid_device
                .then(|| self.signing_keys.get(&device_id).cloned())
                .flatten())
        }

        async fn active_device_owner(&self, device_id: Uuid) -> Result<Option<Uuid>, ()> {
            if device_id == self.caller_device_id {
                return Ok(Some(self.caller_user_id));
            }
            Ok(self
                .recipient_devices
                .contains(&device_id)
                .then_some(self.recipient_user_id))
        }

        async fn create_targets(
            &self,
            caller_user_id: Uuid,
            recipient_user_ids: &[Uuid],
        ) -> Result<Vec<(Uuid, Vec<Uuid>)>, ()> {
            if caller_user_id != self.caller_user_id
                || recipient_user_ids != [self.recipient_user_id]
            {
                return Err(());
            }
            Ok(vec![(
                self.recipient_user_id,
                self.recipient_devices.clone(),
            )])
        }

        async fn relationships_authorized(
            &self,
            caller_user_id: Uuid,
            recipient_user_ids: &[Uuid],
        ) -> Result<bool, ()> {
            Ok(self.allow_relationship
                && caller_user_id == self.caller_user_id
                && recipient_user_ids == [self.recipient_user_id])
        }
    }

    enum TestQuicClientCommand {
        SendControl(Vec<u8>, tokio::sync::oneshot::Sender<Result<(), String>>),
        SendRequest(
            quic_moq::MoqtRequest,
            tokio::sync::oneshot::Sender<Result<u64, String>>,
        ),
        SendObject(
            serein_core::quic::moqt_datagram::ObjectDatagram,
            tokio::sync::oneshot::Sender<Result<(), String>>,
        ),
        Poll(
            std::time::Duration,
            tokio::sync::oneshot::Sender<
                Result<Vec<serein_quic_transport::client::QuicMoqClientEvent>, String>,
            >,
        ),
        /// Report whether the worker's QUIC/MOQT session is still usable.
        Healthy(tokio::sync::oneshot::Sender<bool>),
        Stop,
    }

    #[derive(Clone)]
    struct TestQuicClient {
        commands: std::sync::mpsc::Sender<TestQuicClientCommand>,
    }

    impl TestQuicClient {
        /// Open a MOQT request stream (publish/subscribe) and return its stream id.
        async fn send_request(&self, request: quic_moq::MoqtRequest) -> Result<u64, String> {
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            self.commands
                .send(TestQuicClientCommand::SendRequest(request, reply_tx))
                .map_err(|error| error.to_string())?;
            reply_rx.await.map_err(|error| error.to_string())?
        }

        async fn send_object(
            &self,
            object: serein_core::quic::moqt_datagram::ObjectDatagram,
        ) -> Result<(), String> {
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            self.commands
                .send(TestQuicClientCommand::SendObject(object, reply_tx))
                .map_err(|error| error.to_string())?;
            reply_rx.await.map_err(|error| error.to_string())?
        }

        async fn is_session_healthy(&self) -> bool {
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            if self
                .commands
                .send(TestQuicClientCommand::Healthy(reply_tx))
                .is_err()
            {
                return false;
            }
            reply_rx.await.unwrap_or(false)
        }

        async fn send_control(&self, wire: Vec<u8>) -> Result<(), String> {
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            self.commands
                .send(TestQuicClientCommand::SendControl(wire, reply_tx))
                .map_err(|error| error.to_string())?;
            reply_rx.await.map_err(|error| error.to_string())?
        }

        async fn poll(
            &self,
            timeout: std::time::Duration,
        ) -> Result<Vec<serein_quic_transport::client::QuicMoqClientEvent>, String> {
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            self.commands
                .send(TestQuicClientCommand::Poll(timeout, reply_tx))
                .map_err(|error| error.to_string())?;
            reply_rx.await.map_err(|error| error.to_string())?
        }

        fn stop(&self) {
            let _ = self.commands.send(TestQuicClientCommand::Stop);
        }
    }

    fn test_quic_tls_configs() -> (
        std::sync::Arc<rustls::ClientConfig>,
        std::sync::Arc<rustls::ServerConfig>,
    ) {
        use base64::Engine as _;
        use rustls::{
            crypto::aws_lc_rs,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
            RootCertStore,
        };
        let cert_der = base64::engine::general_purpose::STANDARD
            .decode(include_str!("../tests/fixtures/quic-test-cert.der.b64").trim())
            .unwrap();
        let key_der = base64::engine::general_purpose::STANDARD
            .decode(include_str!("../tests/fixtures/quic-test-key.der.b64").trim())
            .unwrap();
        let cert = CertificateDer::from(cert_der);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = std::sync::Arc::new(aws_lc_rs::default_provider());
        let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![serein_core::quic::moqt::DRAFT_22_ALPN.to_vec()];
        let mut server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        server.alpn_protocols = vec![serein_core::quic::moqt::DRAFT_22_ALPN.to_vec()];
        (std::sync::Arc::new(client), std::sync::Arc::new(server))
    }

    async fn start_test_quic_client(
        remote: std::net::SocketAddr,
        config: std::sync::Arc<rustls::ClientConfig>,
        token: String,
        expected_device_id: Uuid,
    ) -> Result<TestQuicClient, String> {
        use rand_core::RngCore as _;
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let socket = match super::quic_client::bind_loopback_test_client_socket() {
                Ok(socket) => socket,
                Err(error) => {
                    let _ = ready_tx.send(Err(error.to_string()));
                    return;
                }
            };
            let mut initial_cid = vec![0; 8];
            let mut local_cid = vec![0; 8];
            rand_core::OsRng.fill_bytes(&mut initial_cid);
            rand_core::OsRng.fill_bytes(&mut local_cid);
            if initial_cid == local_cid {
                local_cid[0] ^= 1;
            }
            let server_name = rustls::pki_types::ServerName::try_from("localhost".to_owned())
                .expect("static test server name");
            let mut client = match serein_quic_transport::client::QuicMoqClient::connect(
                socket,
                remote,
                config,
                server_name,
                initial_cid,
                local_cid,
                &token,
                *expected_device_id.as_bytes(),
                std::time::Duration::from_secs(5),
            ) {
                Ok(client) => client,
                Err(error) => {
                    let _ = ready_tx.send(Err(format!("QUIC client connect failed: {error:?}")));
                    return;
                }
            };
            if ready_tx.send(Ok(())).is_err() {
                return;
            }
            while let Ok(command) = command_rx.recv() {
                match command {
                    TestQuicClientCommand::SendControl(wire, reply) => {
                        let result = client
                            .send_call_control(&wire)
                            .map_err(|error| format!("control send failed: {error:?}"));
                        let _ = reply.send(result);
                    }
                    TestQuicClientCommand::SendRequest(request, reply) => {
                        let result = client
                            .send_request(request, true)
                            .map_err(|error| format!("request send failed: {error:?}"));
                        let _ = reply.send(result);
                    }
                    TestQuicClientCommand::SendObject(object, reply) => {
                        let result = client
                            .send_object(&object)
                            .map_err(|error| format!("object send failed: {error:?}"));
                        let _ = reply.send(result);
                    }
                    TestQuicClientCommand::Poll(timeout, reply) => {
                        let result = client
                            .poll(timeout)
                            .map_err(|error| format!("client poll failed: {error:?}"));
                        let _ = reply.send(result);
                    }
                    TestQuicClientCommand::Healthy(reply) => {
                        let _ = reply.send(client.is_session_healthy());
                    }
                    TestQuicClientCommand::Stop => break,
                }
            }
        });
        ready_rx
            .await
            .map_err(|error| error.to_string())?
            .map(|()| TestQuicClient {
                commands: command_tx,
            })
    }

    struct TestSetupControl<'a> {
        key: &'a SigningKey,
        kind: CallControlKind,
        body: Vec<u8>,
        nonce_byte: u8,
    }

    async fn send_dispatched_setup_control(
        hub: &CallHub,
        directory: &TestCallDirectory,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_device_id: Uuid,
        control: TestSetupControl<'_>,
    ) -> Result<(), ()> {
        let (_, route) = hub
            .prejoin_control_route(
                call_id,
                sender_user_id,
                sender_device_id,
                recipient_device_id,
            )
            .map_err(|_| ())?;
        let wire = signed_test_call_control(
            control.key,
            control.kind,
            call_id,
            route,
            [control.nonce_byte; 32],
            control.body,
        );
        dispatch_quic_call_control_with_directory(
            hub,
            directory,
            sender_user_id,
            sender_device_id,
            &wire,
        )
        .await
    }

    async fn send_live_setup_control(
        client: &TestQuicClient,
        hub: &CallHub,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_device_id: Uuid,
        control: TestSetupControl<'_>,
    ) -> Result<(), String> {
        let (_, route) = hub
            .prejoin_control_route(
                call_id,
                sender_user_id,
                sender_device_id,
                recipient_device_id,
            )
            .map_err(|error| format!("no prejoin route: {error:?}"))?;
        let wire = signed_test_call_control(
            control.key,
            control.kind,
            call_id,
            route,
            [control.nonce_byte; 32],
            control.body,
        );
        client.send_control(wire).await
    }

    async fn wait_for_relayed_setup_control(
        client: &TestQuicClient,
        call_id: Uuid,
        sender_device_id: Uuid,
        recipient_device_id: Uuid,
        expected_kind: CallControlKind,
        expected_body: &[u8],
        signing_key: &P256PublicJwk,
    ) -> Result<(), String> {
        for _ in 0..20 {
            let events = client.poll(std::time::Duration::from_millis(250)).await?;
            for event in events {
                let serein_quic_transport::client::QuicMoqClientEvent::Control {
                    message_type,
                    body,
                } = event
                else {
                    continue;
                };
                if message_type != SEREIN_CALL_EVENT_MOQT_TYPE {
                    continue;
                }
                let Ok(event) = serde_json::from_slice::<Value>(&body) else {
                    continue;
                };
                if event["kind"] != "control" || event["call_id"] != call_id.to_string() {
                    continue;
                }
                let Some(payload) = event["control_payload_b64"].as_str() else {
                    continue;
                };
                let wire = URL_SAFE_NO_PAD
                    .decode(payload)
                    .map_err(|error| error.to_string())?;
                let envelope = SignedCallControl::decode(&wire)
                    .map_err(|error| format!("invalid relayed control: {error:?}"))?;
                if envelope.kind() != expected_kind
                    || envelope.body() != expected_body
                    || envelope.sender_device_id() != sender_device_id.as_bytes()
                    || envelope.recipient_device_id() != recipient_device_id.as_bytes()
                {
                    return Err(
                        "relayed control context/body did not match the expected phase".into(),
                    );
                }
                validate_call_control_envelope(
                    &wire,
                    call_id,
                    sender_device_id,
                    ControlRoute {
                        membership_epoch: 1,
                        sender_device_id,
                        recipient_device_id,
                    },
                    signing_key,
                )
                .map_err(|error| format!("relayed device signature rejected: {error:?}"))?;
                return Ok(());
            }
        }
        Err("timed out waiting for the relayed signed setup control".into())
    }

    #[tokio::test]
    async fn dispatcher_allows_signed_caller_cancel_and_prejoin_invitee_leave() {
        let caller_user = Uuid::from_u128(0x811);
        let caller_device = Uuid::from_u128(0x812);
        let invitee_user = Uuid::from_u128(0x821);
        let invitee_device = Uuid::from_u128(0x822);
        let caller_key = SigningKey::random(&mut OsRng);
        let invitee_key = SigningKey::random(&mut OsRng);
        let directory = TestCallDirectory {
            caller_user_id: caller_user,
            caller_device_id: caller_device,
            recipient_user_id: invitee_user,
            recipient_devices: vec![invitee_device],
            signing_keys: HashMap::from([
                (caller_device, test_signing_public_key(&caller_key)),
                (invitee_device, test_signing_public_key(&invitee_key)),
            ]),
            allow_relationship: true,
        };
        let hub = CallHub::default();
        let create = |call_id| {
            let mut body = vec![1, 1, 1];
            body.extend_from_slice(invitee_user.as_bytes());
            signed_test_call_control(
                &caller_key,
                CallControlKind::CreateCall,
                call_id,
                ControlRoute {
                    membership_epoch: 1,
                    sender_device_id: caller_device,
                    recipient_device_id: invitee_device,
                },
                [0x81; 32],
                body,
            )
        };

        let cancelled_call = Uuid::from_u128(0x831);
        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            caller_user,
            caller_device,
            &create(cancelled_call),
        )
        .await
        .unwrap();
        let caller_events = hub.poll(caller_device).unwrap();
        assert_eq!(caller_events.len(), 1);
        assert_eq!(caller_events[0].kind, EventKind::Calling);
        assert_eq!(hub.poll(invitee_device).unwrap()[0].kind, EventKind::Invite);
        let cancel_route = hub
            .caller_end_route(
                cancelled_call,
                caller_user,
                caller_device,
                invitee_user,
                invitee_device,
            )
            .unwrap();
        let end = signed_test_call_control(
            &caller_key,
            CallControlKind::EndCall,
            cancelled_call,
            ControlRoute {
                membership_epoch: cancel_route.membership_epoch,
                sender_device_id: caller_device,
                recipient_device_id: invitee_device,
            },
            [0x82; 32],
            vec![1],
        );
        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            caller_user,
            caller_device,
            &end,
        )
        .await
        .unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert!(hub
            .poll(invitee_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::Ended));

        let leaving_call = Uuid::from_u128(0x832);
        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            caller_user,
            caller_device,
            &create(leaving_call),
        )
        .await
        .unwrap();
        hub.poll(caller_device).unwrap();
        hub.poll(invitee_device).unwrap();
        let accept = signed_test_call_control(
            &invitee_key,
            CallControlKind::AcceptCall,
            leaving_call,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: invitee_device,
                recipient_device_id: caller_device,
            },
            [0x83; 32],
            vec![1],
        );
        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            invitee_user,
            invitee_device,
            &accept,
        )
        .await
        .unwrap();
        hub.poll(caller_device).unwrap();
        hub.poll(invitee_device).unwrap();
        let (_, leave_route) = hub
            .prejoin_control_route(leaving_call, invitee_user, invitee_device, caller_device)
            .unwrap();
        let leave = signed_test_call_control(
            &invitee_key,
            CallControlKind::LeaveCall,
            leaving_call,
            ControlRoute {
                membership_epoch: leave_route.membership_epoch,
                sender_device_id: invitee_device,
                recipient_device_id: caller_device,
            },
            [0x84; 32],
            vec![1],
        );
        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            invitee_user,
            invitee_device,
            &leave,
        )
        .await
        .unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert!(hub
            .poll(caller_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::SetupFailed));

        let ended_after_answer = Uuid::from_u128(0x833);
        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            caller_user,
            caller_device,
            &create(ended_after_answer),
        )
        .await
        .unwrap();
        hub.poll(caller_device).unwrap();
        hub.poll(invitee_device).unwrap();
        let answer = signed_test_call_control(
            &invitee_key,
            CallControlKind::AcceptCall,
            ended_after_answer,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: invitee_device,
                recipient_device_id: caller_device,
            },
            [0x85; 32],
            vec![1],
        );
        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            invitee_user,
            invitee_device,
            &answer,
        )
        .await
        .unwrap();
        hub.poll(caller_device).unwrap();
        hub.poll(invitee_device).unwrap();
        let route = hub
            .caller_end_route(
                ended_after_answer,
                caller_user,
                caller_device,
                invitee_user,
                invitee_device,
            )
            .unwrap();
        let end = signed_test_call_control(
            &caller_key,
            CallControlKind::EndCall,
            ended_after_answer,
            ControlRoute {
                membership_epoch: route.membership_epoch,
                sender_device_id: caller_device,
                recipient_device_id: invitee_device,
            },
            [0x86; 32],
            vec![1],
        );
        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            caller_user,
            caller_device,
            &end,
        )
        .await
        .unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert!(hub
            .poll(invitee_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::Ended));
    }

    #[tokio::test]
    async fn dispatcher_create_answer_and_setup_enforce_directory_and_first_winner() {
        let caller_user_id = Uuid::from_u128(0x101);
        let caller_device_id = Uuid::from_u128(0x102);
        let recipient_user_id = Uuid::from_u128(0x201);
        let recipient_device_id = Uuid::from_u128(0x202);
        let recipient_sibling_device_id = Uuid::from_u128(0x203);
        let recipient_devices = vec![recipient_device_id, recipient_sibling_device_id];
        let call_id = Uuid::from_u128(0x301);
        let key = SigningKey::random(&mut OsRng);
        let recipient_key = SigningKey::random(&mut OsRng);
        let sibling_key = SigningKey::random(&mut OsRng);
        let mut directory = TestCallDirectory {
            caller_user_id,
            caller_device_id,
            recipient_user_id,
            recipient_devices: recipient_devices.clone(),
            signing_keys: HashMap::from([
                (caller_device_id, test_signing_public_key(&key)),
                (recipient_device_id, test_signing_public_key(&recipient_key)),
                (
                    recipient_sibling_device_id,
                    test_signing_public_key(&sibling_key),
                ),
            ]),
            allow_relationship: true,
        };
        let hub = CallHub::default();
        let mut create_body = vec![1, 1, 1];
        create_body.extend_from_slice(recipient_user_id.as_bytes());
        let wire = signed_test_call_control(
            &key,
            CallControlKind::CreateCall,
            call_id,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: caller_device_id,
                recipient_device_id,
            },
            [0x41; 32],
            create_body,
        );

        let mut forged = wire.clone();
        *forged.last_mut().unwrap() ^= 0x80;
        assert!(dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            caller_user_id,
            caller_device_id,
            &forged,
        )
        .await
        .is_err());
        assert!(hub.poll(recipient_device_id).unwrap().is_empty());

        dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            caller_user_id,
            caller_device_id,
            &wire,
        )
        .await
        .expect("valid signed and directory-authorized create dispatches");
        let caller_events = hub.poll(caller_device_id).unwrap();
        assert_eq!(caller_events.len(), 1);
        assert_eq!(caller_events[0].kind, EventKind::Calling);

        let mut relay_nonce_b64 = None;
        for invite_device in &recipient_devices {
            let events = hub.poll(*invite_device).unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].kind, EventKind::Invite);
            assert_eq!(events[0].call_id, call_id);
            assert_eq!(events[0].caller_user_id, caller_user_id);
            assert_eq!(events[0].caller_device_id, caller_device_id);
            assert_eq!(events[0].media_mode, MediaMode::Audio);
            assert_eq!(events[0].membership_epoch, 1);
            if *invite_device == recipient_device_id {
                relay_nonce_b64 = Some(events[0].relay_nonce_b64.clone());
            }
        }

        let accept_primary = signed_test_call_control(
            &recipient_key,
            CallControlKind::AcceptCall,
            call_id,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: recipient_device_id,
                recipient_device_id: caller_device_id,
            },
            [0x51; 32],
            vec![1],
        );
        let accept_sibling = signed_test_call_control(
            &sibling_key,
            CallControlKind::AcceptCall,
            call_id,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: recipient_sibling_device_id,
                recipient_device_id: caller_device_id,
            },
            [0x52; 32],
            vec![1],
        );
        directory.allow_relationship = false;
        assert!(dispatch_quic_call_control_with_directory(
            &hub,
            &directory,
            recipient_user_id,
            recipient_device_id,
            &accept_primary,
        )
        .await
        .is_err());
        assert!(hub.poll(caller_device_id).unwrap().is_empty());
        directory.allow_relationship = true;

        let (primary_result, sibling_result) = tokio::join!(
            dispatch_quic_call_control_with_directory(
                &hub,
                &directory,
                recipient_user_id,
                recipient_device_id,
                &accept_primary,
            ),
            dispatch_quic_call_control_with_directory(
                &hub,
                &directory,
                recipient_user_id,
                recipient_sibling_device_id,
                &accept_sibling,
            )
        );
        assert_ne!(primary_result.is_ok(), sibling_result.is_ok());
        let winner_device = if primary_result.is_ok() {
            recipient_device_id
        } else {
            recipient_sibling_device_id
        };
        let caller_events = hub.poll(caller_device_id).unwrap();
        assert_eq!(caller_events.len(), 1);
        assert_eq!(caller_events[0].kind, EventKind::ParticipantConnecting);
        let (routed_user_id, route) = hub
            .prejoin_control_route(call_id, recipient_user_id, winner_device, caller_device_id)
            .expect("only the first answering device receives a setup route");
        assert_eq!(routed_user_id, caller_user_id);
        assert_eq!(route.sender_device_id, winner_device);
        let losing_device = if winner_device == recipient_device_id {
            recipient_sibling_device_id
        } else {
            recipient_device_id
        };
        assert!(hub
            .prejoin_control_route(call_id, recipient_user_id, losing_device, caller_device_id)
            .is_err());

        // Now exercise the exact production dispatcher with endpoint-signed
        // two-layer shares, transcript signatures, and key confirmations. The
        // PostgreSQL directory is replaced only at its async authorization seam;
        // all envelope checks, route selection, replay guards, CallHub phase
        // transitions, and first-answer behavior below are production code.
        let (callee_device_id, callee_key) = if winner_device == recipient_device_id {
            (recipient_device_id, &recipient_key)
        } else {
            (recipient_sibling_device_id, &sibling_key)
        };
        let relay_nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(relay_nonce_b64.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let caller_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes([21; 32], [22; 32])
                .unwrap();
        let callee_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes([31; 32], [32; 32])
                .unwrap();
        let (caller_l1, caller_l2) = caller_ephemeral.public_keys();
        let (callee_l1, callee_l2) = callee_ephemeral.public_keys();
        let caller_sec1 = key.verifying_key().to_encoded_point(false);
        let callee_sec1 = callee_key.verifying_key().to_encoded_point(false);
        let transcript = serein_core::call_handshake::CallHandshakeTranscript::new(
            *call_id.as_bytes(),
            1,
            relay_nonce,
            1,
            *caller_device_id.as_bytes(),
            *caller_l1,
            *caller_l2,
            caller_sec1.as_bytes(),
            *callee_device_id.as_bytes(),
            *callee_l1,
            *callee_l2,
            callee_sec1.as_bytes(),
        )
        .unwrap();
        let transcript_hash = transcript.hash();
        let caller_transcript_signature: p256::ecdsa::Signature =
            key.sign(&transcript.canonical_bytes());
        let callee_transcript_signature: p256::ecdsa::Signature =
            callee_key.sign(&transcript.canonical_bytes());

        use serein_core::call_handshake::{CallHandshakeRole, CallKeyConfirmation};
        let mut caller_established = caller_ephemeral
            .establish(
                CallHandshakeRole::Initiator,
                caller_device_id.as_bytes(),
                &transcript,
                caller_sec1.as_bytes(),
                caller_transcript_signature.to_der().as_bytes(),
                callee_sec1.as_bytes(),
                callee_transcript_signature.to_der().as_bytes(),
            )
            .unwrap();
        let mut callee_established = callee_ephemeral
            .establish(
                CallHandshakeRole::Responder,
                callee_device_id.as_bytes(),
                &transcript,
                caller_sec1.as_bytes(),
                caller_transcript_signature.to_der().as_bytes(),
                callee_sec1.as_bytes(),
                callee_transcript_signature.to_der().as_bytes(),
            )
            .unwrap();

        let caller_shares = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: *caller_l1,
            layer2: *caller_l2,
        })
        .unwrap();
        let callee_shares = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: *callee_l1,
            layer2: *callee_l2,
        })
        .unwrap();
        send_dispatched_setup_control(
            &hub,
            &directory,
            call_id,
            caller_user_id,
            caller_device_id,
            callee_device_id,
            TestSetupControl {
                key: &key,
                kind: CallControlKind::KeyShare,
                body: caller_shares,
                nonce_byte: 61,
            },
        )
        .await
        .unwrap();
        send_dispatched_setup_control(
            &hub,
            &directory,
            call_id,
            recipient_user_id,
            callee_device_id,
            caller_device_id,
            TestSetupControl {
                key: callee_key,
                kind: CallControlKind::KeyShare,
                body: callee_shares,
                nonce_byte: 62,
            },
        )
        .await
        .unwrap();
        assert!(hub.active_media_call(call_id).is_err());

        let caller_signature_body = encode_call_setup_body(&CallSetupBody::TranscriptSignature {
            transcript_hash,
            signature_der: caller_transcript_signature.to_der().as_bytes().to_vec(),
        })
        .unwrap();
        let callee_signature_body = encode_call_setup_body(&CallSetupBody::TranscriptSignature {
            transcript_hash,
            signature_der: callee_transcript_signature.to_der().as_bytes().to_vec(),
        })
        .unwrap();
        send_dispatched_setup_control(
            &hub,
            &directory,
            call_id,
            caller_user_id,
            caller_device_id,
            callee_device_id,
            TestSetupControl {
                key: &key,
                kind: CallControlKind::KeyShare,
                body: caller_signature_body,
                nonce_byte: 63,
            },
        )
        .await
        .unwrap();
        send_dispatched_setup_control(
            &hub,
            &directory,
            call_id,
            recipient_user_id,
            callee_device_id,
            caller_device_id,
            TestSetupControl {
                key: callee_key,
                kind: CallControlKind::KeyShare,
                body: callee_signature_body,
                nonce_byte: 64,
            },
        )
        .await
        .unwrap();

        let caller_confirmation = caller_established.make_key_confirmation();
        let callee_confirmation = callee_established.make_key_confirmation();
        assert!(caller_established.verify_peer_key_confirmation(&callee_confirmation));
        assert!(callee_established.verify_peer_key_confirmation(&caller_confirmation));
        let caller_confirmation_body = encode_call_setup_body(&CallSetupBody::KeyConfirmation(
            *caller_confirmation.as_bytes(),
        ))
        .unwrap();
        let callee_confirmation_body = encode_call_setup_body(&CallSetupBody::KeyConfirmation(
            *callee_confirmation.as_bytes(),
        ))
        .unwrap();
        send_dispatched_setup_control(
            &hub,
            &directory,
            call_id,
            caller_user_id,
            caller_device_id,
            callee_device_id,
            TestSetupControl {
                key: &key,
                kind: CallControlKind::KeyConfirmation,
                body: caller_confirmation_body,
                nonce_byte: 65,
            },
        )
        .await
        .unwrap();
        assert!(hub.active_media_call(call_id).is_err());
        send_dispatched_setup_control(
            &hub,
            &directory,
            call_id,
            recipient_user_id,
            callee_device_id,
            caller_device_id,
            TestSetupControl {
                key: callee_key,
                kind: CallControlKind::KeyConfirmation,
                body: callee_confirmation_body,
                nonce_byte: 66,
            },
        )
        .await
        .unwrap();
        assert!(caller_established.verify_peer_key_confirmation(
            &CallKeyConfirmation::from_bytes(*callee_confirmation.as_bytes()).unwrap()
        ));
        assert!(callee_established.verify_peer_key_confirmation(
            &CallKeyConfirmation::from_bytes(*caller_confirmation.as_bytes()).unwrap()
        ));
        let active_call = hub.active_media_call(call_id).unwrap();
        assert_eq!(active_call.membership_epoch, 2);
        assert_eq!(
            active_call.joined_members,
            vec![
                (caller_user_id, caller_device_id),
                (recipient_user_id, callee_device_id)
            ]
        );
        // Authorize a third account through a separate directory entry while the
        // original caller/recipient relationship remains authorized.
        struct AddDirectory<'a> {
            pair: &'a TestCallDirectory,
            target_user: Uuid,
            target_device: Uuid,
        }
        impl QuicCallControlDirectory for AddDirectory<'_> {
            async fn signing_key(
                &self,
                user: Uuid,
                device: Uuid,
            ) -> Result<Option<P256PublicJwk>, ()> {
                self.pair.signing_key(user, device).await
            }
            async fn active_device_owner(&self, device: Uuid) -> Result<Option<Uuid>, ()> {
                if device == self.target_device {
                    return Ok(Some(self.target_user));
                }
                self.pair.active_device_owner(device).await
            }
            async fn create_targets(
                &self,
                sender: Uuid,
                targets: &[Uuid],
            ) -> Result<Vec<(Uuid, Vec<Uuid>)>, ()> {
                if sender != self.pair.caller_user_id || targets != [self.target_user] {
                    return Err(());
                }
                Ok(vec![(self.target_user, vec![self.target_device])])
            }
            async fn relationships_authorized(
                &self,
                caller: Uuid,
                recipients: &[Uuid],
            ) -> Result<bool, ()> {
                self.pair.relationships_authorized(caller, recipients).await
            }
        }
        let third = AddDirectory {
            pair: &directory,
            target_user: Uuid::from_u128(0x701),
            target_device: Uuid::from_u128(0x702),
        };
        hub.poll(caller_device_id).unwrap();
        hub.poll(callee_device_id).unwrap();
        let add = |epoch, target_device| {
            signed_test_call_control(
                &key,
                CallControlKind::AddMember,
                call_id,
                ControlRoute {
                    membership_epoch: epoch,
                    sender_device_id: caller_device_id,
                    recipient_device_id: target_device,
                },
                [0x67; 32],
                serein_core::call_control::encode_add_member_body(*third.target_user.as_bytes())
                    .to_vec(),
            )
        };
        let valid = add(2, third.target_device);
        assert_eq!(
            super::signed_call_wake_plan(&valid),
            Some((call_id, Some(third.target_user)))
        );
        dispatch_quic_call_control_with_directory(
            &hub,
            &third,
            caller_user_id,
            caller_device_id,
            &valid,
        )
        .await
        .expect("valid AddMember invites third contact without dropping existing call");
        for invalid in [
            add(1, third.target_device),
            add(2, Uuid::from_u128(0x703)),
            add(2, callee_device_id),
        ] {
            assert!(dispatch_quic_call_control_with_directory(
                &hub,
                &third,
                caller_user_id,
                caller_device_id,
                &invalid
            )
            .await
            .is_err());
        }
        assert_eq!(hub.active_media_call(call_id).unwrap(), active_call);
        let third_events = hub.poll(third.target_device).unwrap();
        assert!(third_events
            .iter()
            .any(|event| event.kind == EventKind::Invite && event.call_id == call_id));
        let caller_events = hub.poll(caller_device_id).unwrap();
        assert!(caller_events
            .iter()
            .any(|event| event.kind == EventKind::ParticipantInvited && event.call_id == call_id));
        let callee_events = hub.poll(callee_device_id).unwrap();
        assert!(callee_events
            .iter()
            .any(|event| event.kind == EventKind::ParticipantInvited && event.call_id == call_id));
    }

    #[tokio::test]
    async fn two_udp_quic_clients_receive_dispatcher_invite_over_authenticated_moqt() {
        let caller_user_id = Uuid::from_u128(0x501);
        let caller_device_id = Uuid::from_u128(0x502);
        let recipient_user_id = Uuid::from_u128(0x503);
        let recipient_device_id = Uuid::from_u128(0x504);
        let call_id = Uuid::from_u128(0x505);
        let caller_key = SigningKey::random(&mut OsRng);
        let recipient_key = SigningKey::random(&mut OsRng);
        let directory = TestCallDirectory {
            caller_user_id,
            caller_device_id,
            recipient_user_id,
            recipient_devices: vec![recipient_device_id],
            signing_keys: HashMap::from([
                (caller_device_id, test_signing_public_key(&caller_key)),
                (recipient_device_id, test_signing_public_key(&recipient_key)),
            ]),
            allow_relationship: true,
        };
        let hub = std::sync::Arc::new(CallHub::default());
        let (client_config, server_config) = test_quic_tls_configs();
        let server =
            quic_server::QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), server_config)
                .await
                .unwrap();
        let server_addr = server.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(64);
        let (command_tx, command_rx) = tokio::sync::mpsc::channel(64);
        let server_task = tokio::spawn(server.run(shutdown_rx, event_tx, command_rx));

        // A test-only in-memory auth directory substitutes for PostgreSQL session
        // lookups. UDP, TLS 1.3, MOQT SETUP, device acknowledgement, signed call
        // dispatch, CallHub invite queueing and QUIC event egress are real.
        let caller_token = URL_SAFE_NO_PAD.encode([0x71; 32]);
        let recipient_token = URL_SAFE_NO_PAD.encode([0x72; 32]);
        let authenticated_caller_token = caller_token.clone();
        let authenticated_recipient_token = recipient_token.clone();
        let call_hub = hub.clone();
        let call_directory = directory.clone();
        let pump_commands = command_tx.clone();
        let dispatcher_task = tokio::spawn(async move {
            let mut authenticated_connections = HashMap::<Uuid, (Uuid, Vec<u8>)>::new();
            while let Some(mut event) = event_rx.recv().await {
                if let Some(token_result) = take_quic_setup_session_token(&mut event) {
                    let Some(token) = token_result else {
                        let _ = pump_commands
                            .send(quic_server::QuicServerCommand::Close {
                                connection_id: event.connection_id,
                            })
                            .await;
                        continue;
                    };
                    let (user_id, device_id) =
                        if token.as_str() == authenticated_caller_token.as_str() {
                            (caller_user_id, caller_device_id)
                        } else if token.as_str() == authenticated_recipient_token.as_str() {
                            (recipient_user_id, recipient_device_id)
                        } else {
                            let _ = pump_commands
                                .send(quic_server::QuicServerCommand::Close {
                                    connection_id: event.connection_id,
                                })
                                .await;
                            continue;
                        };
                    if pump_commands
                        .send(quic_server::QuicServerCommand::Authenticate {
                            connection_id: event.connection_id.clone(),
                            user_id,
                            device_id,
                        })
                        .await
                        .is_err()
                    {
                        return Err("QUIC auth command channel closed".to_owned());
                    }
                    authenticated_connections
                        .insert(device_id, (user_id, event.connection_id.clone()));
                    continue;
                }

                let (Some(user_id), Some(device_id)) =
                    (event.authenticated_user_id, event.authenticated_device_id)
                else {
                    continue;
                };
                if !authenticated_connections.get(&device_id).is_some_and(
                    |(bound_user, connection)| {
                        *bound_user == user_id && *connection == event.connection_id
                    },
                ) {
                    let _ = pump_commands
                        .send(quic_server::QuicServerCommand::Close {
                            connection_id: event.connection_id,
                        })
                        .await;
                    continue;
                }
                for control in event.moqt_events {
                    let quic_moq::MoqtAdapterEvent::Session(
                        serein_core::quic::moqt::SessionEvent::Control(message),
                    ) = control
                    else {
                        continue;
                    };
                    if message.message_type != SEREIN_CALL_CONTROL_MOQT_TYPE {
                        continue;
                    }
                    if dispatch_quic_call_control_with_directory(
                        &call_hub,
                        &call_directory,
                        user_id,
                        device_id,
                        &message.body,
                    )
                    .await
                    .is_err()
                    {
                        let _ = pump_commands
                            .send(quic_server::QuicServerCommand::Close {
                                connection_id: event.connection_id.clone(),
                            })
                            .await;
                        return Err("signed call control rejected".to_owned());
                    }
                    let targets = authenticated_connections
                        .iter()
                        .map(|(device_id, (_, connection_id))| {
                            (*device_id, vec![connection_id.clone()])
                        })
                        .collect::<Vec<_>>();
                    for (target_device, connection_ids) in targets {
                        if !deliver_quic_call_hub_events(
                            &call_hub,
                            target_device,
                            &connection_ids,
                            &pump_commands,
                        )
                        .await
                        {
                            return Err("call event egress command channel closed".to_owned());
                        }
                    }
                }
            }
            Ok::<(), String>(())
        });

        let (caller_result, recipient_result) = tokio::join!(
            start_test_quic_client(
                server_addr,
                client_config.clone(),
                caller_token,
                caller_device_id,
            ),
            start_test_quic_client(
                server_addr,
                client_config,
                recipient_token,
                recipient_device_id,
            )
        );
        let caller = caller_result.expect("caller establishes authenticated QUIC/MOQT session");
        let recipient =
            recipient_result.expect("recipient establishes authenticated QUIC/MOQT session");

        let mut create_body = vec![1, 1, 1];
        create_body.extend_from_slice(recipient_user_id.as_bytes());
        let create = signed_test_call_control(
            &caller_key,
            CallControlKind::CreateCall,
            call_id,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: caller_device_id,
                recipient_device_id,
            },
            [0x73; 32],
            create_body,
        );
        caller
            .send_control(create)
            .await
            .expect("signed create traverses the live MOQT control stream");
        let recipient_events = recipient
            .poll(std::time::Duration::from_secs(3))
            .await
            .expect("recipient can poll its authenticated QUIC session");
        let invite = recipient_events.iter().find_map(|event| match event {
            serein_quic_transport::client::QuicMoqClientEvent::Control { message_type, body }
                if *message_type == SEREIN_CALL_EVENT_MOQT_TYPE =>
            {
                serde_json::from_slice::<Value>(body).ok()
            }
            _ => None,
        });
        let invite = invite.expect("real server event pump delivers CallHub invite");
        assert_eq!(invite["kind"], "invite");
        assert_eq!(invite["call_id"], call_id.to_string());
        assert_eq!(invite["caller_user_id"], caller_user_id.to_string());
        let caller_ack = caller
            .poll(std::time::Duration::from_secs(3))
            .await
            .expect("caller receives create acknowledgement over MOQT");
        assert!(caller_ack.iter().any(|event| matches!(
            event,
            serein_quic_transport::client::QuicMoqClientEvent::Control { message_type, body }
                if *message_type == SEREIN_CALL_EVENT_MOQT_TYPE
                    && serde_json::from_slice::<Value>(body)
                        .is_ok_and(|value| value["kind"] == "calling")
        )));
        let relay_nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(invite["relay_nonce_b64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        let accept = signed_test_call_control(
            &recipient_key,
            CallControlKind::AcceptCall,
            call_id,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: recipient_device_id,
                recipient_device_id: caller_device_id,
            },
            [0x74; 32],
            vec![1],
        );
        recipient
            .send_control(accept)
            .await
            .expect("recipient answer traverses the authenticated MOQT control stream");
        let connecting = caller
            .poll(std::time::Duration::from_secs(3))
            .await
            .expect("caller receives answer-winner state");
        assert!(connecting.iter().any(|event| matches!(
            event,
            serein_quic_transport::client::QuicMoqClientEvent::Control { message_type, body }
                if *message_type == SEREIN_CALL_EVENT_MOQT_TYPE
                    && serde_json::from_slice::<Value>(body)
                        .is_ok_and(|value| value["kind"] == "participant_connecting")
        )));
        assert!(hub.active_media_call(call_id).is_err());
        let (accepted_user, setup_route) = hub
            .prejoin_control_route(
                call_id,
                recipient_user_id,
                recipient_device_id,
                caller_device_id,
            )
            .expect("first answer opens only the prejoin setup route");
        assert_eq!(accepted_user, caller_user_id);
        assert_eq!(setup_route.membership_epoch, 1);

        // Both endpoints derive independent ephemeral layers, sign the same
        // call/epoch/relay-nonce transcript, and route each ordered setup phase
        // over the two real authenticated QUIC/MOQT client sockets.
        let caller_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes([41; 32], [42; 32])
                .unwrap();
        let recipient_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes([51; 32], [52; 32])
                .unwrap();
        let (caller_l1, caller_l2) = caller_ephemeral.public_keys();
        let (recipient_l1, recipient_l2) = recipient_ephemeral.public_keys();
        let caller_sec1 = caller_key.verifying_key().to_encoded_point(false);
        let recipient_sec1 = recipient_key.verifying_key().to_encoded_point(false);
        let transcript = serein_core::call_handshake::CallHandshakeTranscript::new(
            *call_id.as_bytes(),
            1,
            relay_nonce,
            1,
            *caller_device_id.as_bytes(),
            *caller_l1,
            *caller_l2,
            caller_sec1.as_bytes(),
            *recipient_device_id.as_bytes(),
            *recipient_l1,
            *recipient_l2,
            recipient_sec1.as_bytes(),
        )
        .unwrap();
        let transcript_hash = transcript.hash();
        let transcript_bytes = transcript.canonical_bytes();
        let caller_transcript_signature: p256::ecdsa::Signature =
            caller_key.sign(&transcript_bytes);
        let recipient_transcript_signature: p256::ecdsa::Signature =
            recipient_key.sign(&transcript_bytes);
        let caller_public = test_signing_public_key(&caller_key);
        let recipient_public = test_signing_public_key(&recipient_key);

        let caller_shares = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: *caller_l1,
            layer2: *caller_l2,
        })
        .unwrap();
        let recipient_shares = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: *recipient_l1,
            layer2: *recipient_l2,
        })
        .unwrap();
        send_live_setup_control(
            &caller,
            &hub,
            call_id,
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            TestSetupControl {
                key: &caller_key,
                kind: CallControlKind::KeyShare,
                body: caller_shares.clone(),
                nonce_byte: 81,
            },
        )
        .await
        .unwrap();
        wait_for_relayed_setup_control(
            &recipient,
            call_id,
            caller_device_id,
            recipient_device_id,
            CallControlKind::KeyShare,
            &caller_shares,
            &caller_public,
        )
        .await
        .unwrap();
        send_live_setup_control(
            &recipient,
            &hub,
            call_id,
            recipient_user_id,
            recipient_device_id,
            caller_device_id,
            TestSetupControl {
                key: &recipient_key,
                kind: CallControlKind::KeyShare,
                body: recipient_shares.clone(),
                nonce_byte: 82,
            },
        )
        .await
        .unwrap();
        wait_for_relayed_setup_control(
            &caller,
            call_id,
            recipient_device_id,
            caller_device_id,
            CallControlKind::KeyShare,
            &recipient_shares,
            &recipient_public,
        )
        .await
        .unwrap();
        assert!(hub.active_media_call(call_id).is_err());

        let caller_signature_body = encode_call_setup_body(&CallSetupBody::TranscriptSignature {
            transcript_hash,
            signature_der: caller_transcript_signature.to_der().as_bytes().to_vec(),
        })
        .unwrap();
        let recipient_signature_body =
            encode_call_setup_body(&CallSetupBody::TranscriptSignature {
                transcript_hash,
                signature_der: recipient_transcript_signature.to_der().as_bytes().to_vec(),
            })
            .unwrap();
        send_live_setup_control(
            &caller,
            &hub,
            call_id,
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            TestSetupControl {
                key: &caller_key,
                kind: CallControlKind::KeyShare,
                body: caller_signature_body.clone(),
                nonce_byte: 83,
            },
        )
        .await
        .unwrap();
        wait_for_relayed_setup_control(
            &recipient,
            call_id,
            caller_device_id,
            recipient_device_id,
            CallControlKind::KeyShare,
            &caller_signature_body,
            &caller_public,
        )
        .await
        .unwrap();
        send_live_setup_control(
            &recipient,
            &hub,
            call_id,
            recipient_user_id,
            recipient_device_id,
            caller_device_id,
            TestSetupControl {
                key: &recipient_key,
                kind: CallControlKind::KeyShare,
                body: recipient_signature_body.clone(),
                nonce_byte: 84,
            },
        )
        .await
        .unwrap();
        wait_for_relayed_setup_control(
            &caller,
            call_id,
            recipient_device_id,
            caller_device_id,
            CallControlKind::KeyShare,
            &recipient_signature_body,
            &recipient_public,
        )
        .await
        .unwrap();

        use serein_core::call_handshake::{CallHandshakeRole, CallKeyConfirmation};
        let mut caller_established = caller_ephemeral
            .establish(
                CallHandshakeRole::Initiator,
                caller_device_id.as_bytes(),
                &transcript,
                caller_sec1.as_bytes(),
                caller_transcript_signature.to_der().as_bytes(),
                recipient_sec1.as_bytes(),
                recipient_transcript_signature.to_der().as_bytes(),
            )
            .unwrap();
        let mut recipient_established = recipient_ephemeral
            .establish(
                CallHandshakeRole::Responder,
                recipient_device_id.as_bytes(),
                &transcript,
                caller_sec1.as_bytes(),
                caller_transcript_signature.to_der().as_bytes(),
                recipient_sec1.as_bytes(),
                recipient_transcript_signature.to_der().as_bytes(),
            )
            .unwrap();
        let caller_confirmation = caller_established.make_key_confirmation();
        let recipient_confirmation = recipient_established.make_key_confirmation();
        assert!(caller_established.verify_peer_key_confirmation(&recipient_confirmation));
        assert!(recipient_established.verify_peer_key_confirmation(&caller_confirmation));
        let caller_confirmation_body = encode_call_setup_body(&CallSetupBody::KeyConfirmation(
            *caller_confirmation.as_bytes(),
        ))
        .unwrap();
        let recipient_confirmation_body = encode_call_setup_body(&CallSetupBody::KeyConfirmation(
            *recipient_confirmation.as_bytes(),
        ))
        .unwrap();
        send_live_setup_control(
            &caller,
            &hub,
            call_id,
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            TestSetupControl {
                key: &caller_key,
                kind: CallControlKind::KeyConfirmation,
                body: caller_confirmation_body.clone(),
                nonce_byte: 85,
            },
        )
        .await
        .unwrap();
        wait_for_relayed_setup_control(
            &recipient,
            call_id,
            caller_device_id,
            recipient_device_id,
            CallControlKind::KeyConfirmation,
            &caller_confirmation_body,
            &caller_public,
        )
        .await
        .unwrap();
        assert!(hub.active_media_call(call_id).is_err());
        send_live_setup_control(
            &recipient,
            &hub,
            call_id,
            recipient_user_id,
            recipient_device_id,
            caller_device_id,
            TestSetupControl {
                key: &recipient_key,
                kind: CallControlKind::KeyConfirmation,
                body: recipient_confirmation_body.clone(),
                nonce_byte: 86,
            },
        )
        .await
        .unwrap();
        wait_for_relayed_setup_control(
            &caller,
            call_id,
            recipient_device_id,
            caller_device_id,
            CallControlKind::KeyConfirmation,
            &recipient_confirmation_body,
            &recipient_public,
        )
        .await
        .unwrap();
        assert!(caller_established.verify_peer_key_confirmation(
            &CallKeyConfirmation::from_bytes(*recipient_confirmation.as_bytes()).unwrap()
        ));
        assert!(recipient_established.verify_peer_key_confirmation(
            &CallKeyConfirmation::from_bytes(*caller_confirmation.as_bytes()).unwrap()
        ));
        let active = hub.active_media_call(call_id).unwrap();
        assert_eq!(active.membership_epoch, 2);
        assert_eq!(
            active.joined_members,
            vec![
                (caller_user_id, caller_device_id),
                (recipient_user_id, recipient_device_id)
            ]
        );

        caller.stop();
        recipient.stop();
        let _ = shutdown_tx.send(true);
        server_task
            .await
            .expect("QUIC UDP server task joins")
            .expect("QUIC UDP server shuts down cleanly");
        dispatcher_task
            .await
            .expect("dispatcher event task joins")
            .expect("test dispatcher stays healthy");
    }

    /// Media that cannot be routed is dropped, never fatal.
    ///
    /// A live two-endpoint call proved this the hard way: the caller's last frames were still
    /// in flight when its signed end removed the call from the hub. Every late frame then
    /// failed its lookup, and the relay closed that endpoint's whole transport to reject it —
    /// which threw away the queued `ended` event the peer was owed, so the far side waited for
    /// an end that had already been sent. The relay's job with unroutable media is to drop it.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unroutable_media_object_is_dropped_instead_of_killing_the_control_transport() {
        let call_hub = CallHub::default();
        let sender_user = Uuid::from_u128(0x4101);
        let sender_device = Uuid::from_u128(0x4102);
        let recipient_user = Uuid::from_u128(0x4103);
        let recipient_device = Uuid::from_u128(0x4104);
        // A call the hub does not know: exactly the state every frame is in once the call
        // has ended, which is the ordinary way a frame arrives too late.
        let call_id = Uuid::from_u128(0x4105);
        let track = super::AuthorizedCallTrack {
            call_id,
            membership_epoch: 2,
            sender_device_id: sender_device,
            media_mode: MediaMode::Audio,
        };

        let mut frame = vec![0u8; 640];
        frame[..4].copy_from_slice(b"SCMF");
        frame[4] = 1;
        frame[5] = 1;
        frame[6] = 0;
        frame[7..9].copy_from_slice(&1u16.to_be_bytes());
        frame[9..25].copy_from_slice(call_id.as_bytes());
        frame[25..41].copy_from_slice(sender_device.as_bytes());
        frame[41..57].copy_from_slice(recipient_device.as_bytes());
        frame[57..65].copy_from_slice(&1u64.to_be_bytes());
        // The SCMF header declares the plaintext length, and the frame is the header plus
        // that plaintext plus the 32-byte tag: 640 bytes total.
        frame[65..69].copy_from_slice(&539u32.to_be_bytes());
        let payload = serein_core::call_packet::packetize_encrypted_frame(&frame, 1)
            .expect("frame packetizes")
            .remove(0);

        let mut publisher_session = super::QuicCallMediaSession::default();
        publisher_session.published_aliases.insert(1, track);
        publisher_session
            .packet_reassemblers
            .insert(1, Default::default());
        let mut media_sessions = HashMap::new();
        media_sessions.insert(b"sender".to_vec(), publisher_session);
        let mut connections = HashMap::new();
        connections.insert(
            sender_device,
            (
                sender_user,
                HashMap::from([(b"sender".to_vec(), Vec::new())]),
            ),
        );
        connections.insert(
            recipient_device,
            (
                recipient_user,
                HashMap::from([(b"recipient".to_vec(), Vec::new())]),
            ),
        );

        let object = super::framed_media_object(1, 2, 1, track, &payload);
        assert_eq!(
            super::dispatch_quic_moqt_object(
                &call_hub,
                sender_user,
                sender_device,
                b"sender",
                object.clone(),
                &connections,
                &mut media_sessions,
            )
            .await,
            Ok(false),
            "a frame for a call that is over is dropped quietly"
        );

        // The same is true while the call exists but the peer has not subscribed: unroutable
        // is unroutable, and the sender keeps its transport either way.
        assert_eq!(
            super::dispatch_quic_moqt_object(
                &call_hub,
                sender_user,
                sender_device,
                b"sender",
                object.clone(),
                &connections,
                &mut media_sessions,
            )
            .await,
            Ok(false)
        );

        // Only an object for a track this session never published is protocol misuse.
        let unpublishable = serein_core::quic::moqt_datagram::ObjectDatagram {
            track_alias: 77,
            ..object
        };
        assert!(super::dispatch_quic_moqt_object(
            &call_hub,
            sender_user,
            sender_device,
            b"sender",
            unpublishable,
            &connections,
            &mut media_sessions,
        )
        .await
        .is_err());
    }

    #[test]
    fn quic_media_track_names_are_canonical_and_bind_call_epoch_device_and_kind() {
        let route = super::AuthorizedCallTrack {
            call_id: Uuid::from_u128(0x1234),
            membership_epoch: 7,
            sender_device_id: Uuid::from_u128(0x5678),
            media_mode: super::MediaMode::Video,
        };
        let name = super::make_call_media_track(route).unwrap();
        assert_eq!(super::canonical_call_media_track(&name), Some(route));
        let mut noncanonical_epoch = name.clone();
        noncanonical_epoch.namespace[3] = b"07".to_vec();
        assert_eq!(super::canonical_call_media_track(&noncanonical_epoch), None);
        let mut wrong_device = name;
        wrong_device.namespace[4] = Uuid::nil().to_string().into_bytes();
        assert_eq!(super::canonical_call_media_track(&wrong_device), None);
    }

    #[test]
    fn quic_call_media_datagrams_bind_alias_epoch_sender_recipient_and_sequence() {
        let call_id = Uuid::from_u128(0x1234);
        let sender = Uuid::from_u128(0x5678);
        let recipient = Uuid::from_u128(0x9abc);
        let route = super::AuthorizedCallTrack {
            call_id,
            membership_epoch: 9,
            sender_device_id: sender,
            media_mode: super::MediaMode::Audio,
        };
        let mut ciphertext = vec![0u8; 101];
        ciphertext[..4].copy_from_slice(b"SCMF");
        ciphertext[4] = 1;
        ciphertext[5] = 1;
        ciphertext[7..9].copy_from_slice(&1u16.to_be_bytes());
        ciphertext[9..25].copy_from_slice(call_id.as_bytes());
        ciphertext[25..41].copy_from_slice(sender.as_bytes());
        ciphertext[41..57].copy_from_slice(recipient.as_bytes());
        ciphertext[57..65].copy_from_slice(&17u64.to_be_bytes());
        let packetized =
            serein_core::call_packet::packetize_encrypted_frame(&ciphertext, 500).unwrap();
        let object = super::framed_media_object(2, 9, 500, route, &packetized[0]);
        assert_eq!(
            super::validate_quic_media_object(&object, route, sender),
            Some(super::ValidatedCallMediaObject {
                frame: super::call_hub::MediaFrameRoute {
                    call_id,
                    sender_device_id: sender,
                    recipient_device_id: recipient,
                    media_mode: super::MediaMode::Audio,
                    sequence: 17,
                },
                fragmented: true,
            })
        );
        assert_eq!(
            super::validate_quic_media_object(&object, route, recipient),
            None
        );
        let mut stale_epoch = object.clone();
        stale_epoch.group_id = 8;
        assert_eq!(
            super::validate_quic_media_object(&stale_epoch, route, sender),
            None
        );
        let mut wrong_sequence = object.clone();
        wrong_sequence.object_id = Some(18);
        assert_eq!(
            super::validate_quic_media_object(&wrong_sequence, route, sender),
            None
        );
        let mut too_large = object.clone();
        too_large.payload.resize(902, 0);
        assert_eq!(
            super::validate_quic_media_object(&too_large, route, sender),
            None
        );
        let mut status_object = object.clone();
        status_object.status = Some(0);
        assert_eq!(
            super::validate_quic_media_object(&status_object, route, sender),
            None
        );
        let forwarded = super::routed_media_objects(
            33,
            500,
            &super::call_hub::RoutedMediaFrame {
                call_id,
                membership_epoch: 9,
                sender_device_id: sender,
                recipient_device_id: recipient,
                media_mode: super::MediaMode::Audio,
                sequence: 17,
                ciphertext,
            },
        )
        .unwrap();
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].track_alias, 33);
        assert_eq!(forwarded[0].group_id, 9);
        assert_eq!(forwarded[0].object_id, Some(500));
    }

    #[test]
    fn fragmented_quic_media_is_authorized_by_repeated_scmf_header_and_reassembled_before_hub_queue(
    ) {
        let call_id = Uuid::from_u128(0x2234);
        let sender = Uuid::from_u128(0x5679);
        let recipient = Uuid::from_u128(0x9abd);
        let route = super::AuthorizedCallTrack {
            call_id,
            membership_epoch: 12,
            sender_device_id: sender,
            media_mode: super::MediaMode::Video,
        };
        let mut ciphertext = vec![0x6a; 10_101];
        ciphertext[..4].copy_from_slice(b"SCMF");
        ciphertext[4] = 1;
        ciphertext[5] = 2;
        ciphertext[6] = 0;
        ciphertext[7..9].copy_from_slice(&1u16.to_be_bytes());
        ciphertext[9..25].copy_from_slice(call_id.as_bytes());
        ciphertext[25..41].copy_from_slice(sender.as_bytes());
        ciphertext[41..57].copy_from_slice(recipient.as_bytes());
        ciphertext[57..65].copy_from_slice(&23u64.to_be_bytes());
        ciphertext[65..69].copy_from_slice(&10_000u32.to_be_bytes());

        let packets =
            serein_core::call_packet::packetize_encrypted_frame(&ciphertext, 10_000).unwrap();
        assert!(packets.len() > 1);
        assert!(packets
            .iter()
            .all(|packet| packet.len() <= super::MAX_QUIC_CALL_MEDIA_OBJECT_PAYLOAD_BYTES));
        let mut receiver = serein_core::call_packet::CallPacketReassembler::default();
        let mut server_session = super::QuicCallMediaSession::default();
        server_session.packet_reassemblers.entry(4).or_default();
        let mut completed = None;
        let mut server_completed = None;
        for payload in packets.iter().rev() {
            let fragment = serein_core::call_packet::parse_fragment(payload).unwrap();
            let object =
                super::framed_media_object(4, 12, fragment.object_id().unwrap(), route, payload);
            let authorized = super::validate_quic_media_object(&object, route, sender).unwrap();
            assert!(authorized.fragmented);
            assert_eq!(authorized.frame.sequence, 23);
            // The relay frames each object with the public track header; a receiver strips it
            // before reassembly, so the test does the same rather than reassembling raw objects.
            let (declared, fragment) =
                serein_core::call_packet::decode_media_object(&object.payload).unwrap();
            assert_eq!(
                declared.media_kind,
                serein_core::call_packet::MEDIA_KIND_VIDEO
            );
            completed = receiver.push(fragment, 100).unwrap().or(completed);
            server_completed =
                super::reassemble_quic_media_fragment(&mut server_session, 4, fragment)
                    .unwrap()
                    .or(server_completed);
            let mut wrong_id = object.clone();
            wrong_id.object_id = Some(wrong_id.object_id.unwrap() + 1);
            assert!(super::validate_quic_media_object(&wrong_id, route, sender).is_none());
        }
        assert_eq!(completed, Some(ciphertext.clone()));
        assert_eq!(server_completed, Some(ciphertext.clone()));
        assert_eq!(
            server_session
                .packet_reassemblers
                .get(&4)
                .unwrap()
                .buffered_bytes(),
            0
        );
        assert_eq!(
            super::call_hub::parse_media_frame_route(completed.as_ref().unwrap()),
            Some(super::call_hub::MediaFrameRoute {
                call_id,
                sender_device_id: sender,
                recipient_device_id: recipient,
                media_mode: super::MediaMode::Video,
                sequence: 23,
            })
        );

        let routed = super::routed_media_objects(
            17,
            20_000,
            &super::call_hub::RoutedMediaFrame {
                call_id,
                membership_epoch: 12,
                sender_device_id: sender,
                recipient_device_id: recipient,
                media_mode: super::MediaMode::Video,
                sequence: 23,
                ciphertext: ciphertext.clone(),
            },
        )
        .unwrap();
        assert_eq!(routed.len(), packets.len());
        for object in routed {
            assert_eq!(object.track_alias, 17);
            assert_eq!(object.group_id, 12);
            assert_eq!(
                super::validate_quic_media_object(&object, route, sender)
                    .unwrap()
                    .frame
                    .sequence,
                23
            );
        }
    }

    #[test]
    fn authenticated_call_route_moves_from_invite_to_two_layer_setup_and_fragmented_media() {
        let hub = super::CallHub::default();
        let call_id = Uuid::from_u128(0x4401);
        let caller_user = Uuid::from_u128(0x4402);
        let caller_device = Uuid::from_u128(0x4403);
        let callee_user = Uuid::from_u128(0x4404);
        let callee_device = Uuid::from_u128(0x4405);
        hub.create_with_id(
            call_id,
            caller_user,
            caller_device,
            vec![(callee_user, vec![callee_device])],
            super::MediaMode::Video,
        )
        .unwrap();
        let invitation = hub.poll(callee_device).unwrap();
        assert_eq!(invitation.len(), 1);
        assert_eq!(invitation[0].call_id, call_id);
        hub.accept(call_id, callee_user, callee_device).unwrap();
        assert_eq!(
            hub.active_media_call(call_id),
            Err(super::call_hub::HubError::InvalidState)
        );

        let caller_key = SigningKey::random(&mut OsRng);
        let callee_key = SigningKey::random(&mut OsRng);
        let caller_public = test_signing_public_key(&caller_key);
        let callee_public = test_signing_public_key(&callee_key);
        let send_setup = |sender_user: Uuid,
                          sender_device: Uuid,
                          recipient_device: Uuid,
                          key: &SigningKey,
                          public: &P256PublicJwk,
                          kind: CallControlKind,
                          body: Vec<u8>,
                          nonce_byte: u8| {
            let (recipient_user, route) = hub
                .prejoin_control_route(call_id, sender_user, sender_device, recipient_device)
                .unwrap();
            let nonce = [nonce_byte; 32];
            let wire = signed_test_call_control(
                key,
                kind,
                call_id,
                ControlRoute {
                    membership_epoch: route.membership_epoch,
                    sender_device_id: sender_device,
                    recipient_device_id: recipient_device,
                },
                nonce,
                body,
            );
            assert_eq!(
                validate_call_control_envelope(&wire, call_id, sender_device, route, public),
                Ok(nonce)
            );
            let ready = hub
                .relay_verified_prejoin_control(
                    call_id,
                    sender_user,
                    recipient_user,
                    route,
                    kind,
                    ControlPayload {
                        nonce,
                        payload_b64: URL_SAFE_NO_PAD.encode(&wire),
                    },
                )
                .unwrap();
            (ready, wire)
        };

        // Build the canonical two-party transcript using the call-scoped relay
        // nonce delivered in the invitation. Ephemeral private keys stay local.
        let relay_nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&invitation[0].relay_nonce_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let caller_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes([21; 32], [22; 32])
                .unwrap();
        let callee_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes([31; 32], [32; 32])
                .unwrap();
        let (caller_l1, caller_l2) = caller_ephemeral.public_keys();
        let (callee_l1, callee_l2) = callee_ephemeral.public_keys();
        let caller_signing_sec1 = caller_key.verifying_key().to_encoded_point(false);
        let callee_signing_sec1 = callee_key.verifying_key().to_encoded_point(false);
        let transcript = serein_core::call_handshake::CallHandshakeTranscript::new(
            *call_id.as_bytes(),
            1,
            relay_nonce,
            // This integration test carries video, so negotiate Opus and VP8.
            0x0101,
            *caller_device.as_bytes(),
            *caller_l1,
            *caller_l2,
            caller_signing_sec1.as_bytes(),
            *callee_device.as_bytes(),
            *callee_l1,
            *callee_l2,
            callee_signing_sec1.as_bytes(),
        )
        .unwrap();
        let transcript_bytes = transcript.canonical_bytes();
        let transcript_hash = transcript.hash();
        let caller_inner: p256::ecdsa::Signature = caller_key.sign(&transcript_bytes);
        let callee_inner: p256::ecdsa::Signature = callee_key.sign(&transcript_bytes);

        let caller_shares = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: *caller_l1,
            layer2: *caller_l2,
        })
        .unwrap();
        let callee_shares = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: *callee_l1,
            layer2: *callee_l2,
        })
        .unwrap();
        assert!(
            !send_setup(
                caller_user,
                caller_device,
                callee_device,
                &caller_key,
                &caller_public,
                CallControlKind::KeyShare,
                caller_shares,
                1,
            )
            .0
        );
        assert!(
            !send_setup(
                callee_user,
                callee_device,
                caller_device,
                &callee_key,
                &callee_public,
                CallControlKind::KeyShare,
                callee_shares,
                2,
            )
            .0
        );

        let caller_signature = encode_call_setup_body(&CallSetupBody::TranscriptSignature {
            transcript_hash,
            signature_der: caller_inner.to_der().as_bytes().to_vec(),
        })
        .unwrap();
        let callee_signature = encode_call_setup_body(&CallSetupBody::TranscriptSignature {
            transcript_hash,
            signature_der: callee_inner.to_der().as_bytes().to_vec(),
        })
        .unwrap();
        assert!(
            !send_setup(
                caller_user,
                caller_device,
                callee_device,
                &caller_key,
                &caller_public,
                CallControlKind::KeyShare,
                caller_signature,
                3,
            )
            .0
        );
        assert!(
            !send_setup(
                callee_user,
                callee_device,
                caller_device,
                &callee_key,
                &callee_public,
                CallControlKind::KeyShare,
                callee_signature,
                4,
            )
            .0
        );

        use serein_core::call_handshake::{CallHandshakeRole, CallKeyConfirmation};
        let mut caller_established = caller_ephemeral
            .establish(
                CallHandshakeRole::Initiator,
                caller_device.as_bytes(),
                &transcript,
                caller_signing_sec1.as_bytes(),
                caller_inner.to_der().as_bytes(),
                callee_signing_sec1.as_bytes(),
                callee_inner.to_der().as_bytes(),
            )
            .unwrap();
        let mut callee_established = callee_ephemeral
            .establish(
                CallHandshakeRole::Responder,
                callee_device.as_bytes(),
                &transcript,
                caller_signing_sec1.as_bytes(),
                caller_inner.to_der().as_bytes(),
                callee_signing_sec1.as_bytes(),
                callee_inner.to_der().as_bytes(),
            )
            .unwrap();
        let caller_confirmation = caller_established.make_key_confirmation();
        let callee_confirmation = callee_established.make_key_confirmation();
        // Both roles derive matching independent confirmation tags from the
        // full signed transcript and both X25519 layers.
        assert!(caller_established.verify_peer_key_confirmation(&callee_confirmation));
        assert!(callee_established.verify_peer_key_confirmation(&caller_confirmation));
        let caller_confirmation_wire = encode_call_setup_body(&CallSetupBody::KeyConfirmation(
            *caller_confirmation.as_bytes(),
        ))
        .unwrap();
        let callee_confirmation_wire = encode_call_setup_body(&CallSetupBody::KeyConfirmation(
            *callee_confirmation.as_bytes(),
        ))
        .unwrap();
        assert!(
            !send_setup(
                caller_user,
                caller_device,
                callee_device,
                &caller_key,
                &caller_public,
                CallControlKind::KeyConfirmation,
                caller_confirmation_wire,
                5,
            )
            .0
        );
        assert!(
            send_setup(
                callee_user,
                callee_device,
                caller_device,
                &callee_key,
                &callee_public,
                CallControlKind::KeyConfirmation,
                callee_confirmation_wire,
                6,
            )
            .0
        );
        // Re-parse the routed payloads as the receiving endpoints do, and verify
        // the complete cryptographic confirmation before enabling media.
        assert!(caller_established.verify_peer_key_confirmation(
            &CallKeyConfirmation::from_bytes(*callee_confirmation.as_bytes()).unwrap()
        ));
        assert!(callee_established.verify_peer_key_confirmation(
            &CallKeyConfirmation::from_bytes(*caller_confirmation.as_bytes()).unwrap()
        ));

        // The lifecycle gate changes the active epoch only after both directional
        // shares, matching transcript hashes and both endpoint confirmations.
        hub.complete_authenticated_setup(call_id, callee_user, callee_device)
            .unwrap();
        let active = hub.active_media_call(call_id).unwrap();
        assert_eq!(active.membership_epoch, 2);
        assert_eq!(
            active.joined_members,
            vec![(caller_user, caller_device), (callee_user, callee_device)]
        );

        let mut endpoint_media = caller_established
            .create_media_session(
                *caller_device.as_bytes(),
                *callee_device.as_bytes(),
                0,
                MediaKind::Video as u8,
            )
            .unwrap();
        let plaintext = vec![0x5a; 2_048];
        let ciphertext = endpoint_media.encrypt(&plaintext).unwrap();
        let route = super::call_hub::parse_media_frame_route(&ciphertext).unwrap();
        assert!(hub
            .relay_media_frame(RoutedMediaFrame {
                call_id,
                membership_epoch: active.membership_epoch,
                sender_device_id: caller_device,
                recipient_device_id: callee_device,
                media_mode: super::MediaMode::Video,
                sequence: route.sequence,
                ciphertext: ciphertext.clone(),
            })
            .unwrap());
        let queued = hub.poll_media_frames(callee_device, 4).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].ciphertext, ciphertext);

        // This is the same per-subscriber packetization entrypoint used by QUIC
        // egress; transport IDs are independent of the SCMF sequence.
        let objects = super::routed_media_objects(91, 40_000, &queued[0]).unwrap();
        assert!(objects.len() > 1);
        assert_eq!(objects[0].object_id, Some(40_000));
        let mut reassembled = serein_core::call_packet::CallPacketReassembler::default();
        let mut reconstructed = None;
        for object in objects.into_iter().rev() {
            let checked = super::validate_quic_media_object(
                &object,
                super::AuthorizedCallTrack {
                    call_id,
                    membership_epoch: active.membership_epoch,
                    sender_device_id: caller_device,
                    media_mode: super::MediaMode::Video,
                },
                caller_device,
            )
            .unwrap();
            assert_eq!(checked.frame.sequence, route.sequence);
            let (_, fragment) =
                serein_core::call_packet::decode_media_object(&object.payload).unwrap();
            reconstructed = reassembled.push(fragment, 10).unwrap().or(reconstructed);
        }
        assert_eq!(reconstructed, Some(ciphertext));
        let mut receiver_media = callee_established
            .create_media_session(
                *caller_device.as_bytes(),
                *callee_device.as_bytes(),
                0,
                MediaKind::Video as u8,
            )
            .unwrap();
        assert_eq!(
            receiver_media
                .decrypt(reconstructed.unwrap().as_slice())
                .unwrap(),
            plaintext
        );
    }

    #[test]
    fn quic_connection_requires_its_exact_active_session() {
        let device_id = Uuid::from_u128(11);
        let other_device_id = Uuid::from_u128(12);
        let expired_session = vec![1, 2, 3];
        let active_sibling_session = vec![4, 5, 6];
        let active_sessions = std::collections::HashSet::from([
            (device_id, active_sibling_session.clone()),
            (other_device_id, expired_session.clone()),
        ]);

        assert!(!super::quic_session_is_active(
            &active_sessions,
            device_id,
            &expired_session,
        ));
        assert!(super::quic_session_is_active(
            &active_sessions,
            device_id,
            &active_sibling_session,
        ));
        assert!(!super::quic_session_is_active(
            &active_sessions,
            Uuid::from_u128(13),
            &active_sibling_session,
        ));
    }

    #[test]
    fn quic_call_create_payload_is_versioned_bounded_sorted_and_exact() {
        let first = Uuid::from_u128(7);
        let second = Uuid::from_u128(9);
        let mut body = vec![1, 2, 2];
        body.extend_from_slice(first.as_bytes());
        body.extend_from_slice(second.as_bytes());
        assert_eq!(
            decode_call_create_request(&body),
            Some((super::MediaMode::Video, vec![first, second]))
        );
        assert!(decode_call_create_request(&[1, 3, 1, 0]).is_none());
        assert!(decode_call_create_request(&[1, 1, 0]).is_none());
        let mut unsorted = vec![1, 1, 2];
        unsorted.extend_from_slice(second.as_bytes());
        unsorted.extend_from_slice(first.as_bytes());
        assert!(decode_call_create_request(&unsorted).is_none());
        let mut trailing = body;
        trailing.push(0);
        assert!(decode_call_create_request(&trailing).is_none());
    }

    #[test]
    fn quic_setup_auth_requires_canonical_session_token_and_exact_call_path() {
        let token = URL_SAFE_NO_PAD.encode([0x5a; 32]);
        let setup = SetupMessage::new(vec![
            SetupOption::bytes(SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec()).unwrap(),
            SetupOption::bytes(SETUP_OPTION_AUTHORIZATION_TOKEN, token.as_bytes().to_vec())
                .unwrap(),
        ])
        .unwrap();
        assert_eq!(
            quic_setup_session_token(&setup)
                .as_deref()
                .map(|value| value.as_str()),
            Some(token.as_str())
        );
        let wrong_path = SetupMessage::new(vec![
            SetupOption::bytes(SETUP_OPTION_PATH, b"/other".to_vec()).unwrap(),
            SetupOption::bytes(SETUP_OPTION_AUTHORIZATION_TOKEN, token.as_bytes().to_vec())
                .unwrap(),
        ])
        .unwrap();
        assert!(quic_setup_session_token(&wrong_path).is_none());
        let malformed = SetupMessage::new(vec![
            SetupOption::bytes(SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec()).unwrap(),
            SetupOption::bytes(SETUP_OPTION_AUTHORIZATION_TOKEN, b"not-a-token".to_vec()).unwrap(),
        ])
        .unwrap();
        assert!(quic_setup_session_token(&malformed).is_none());
    }

    #[test]
    fn quic_setup_token_is_scrubbed_from_the_transient_dispatch_event() {
        let token = URL_SAFE_NO_PAD.encode([0x3c; 32]);
        let setup = SetupMessage::new(vec![
            SetupOption::bytes(SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec()).unwrap(),
            SetupOption::bytes(SETUP_OPTION_AUTHORIZATION_TOKEN, token.as_bytes().to_vec())
                .unwrap(),
        ])
        .unwrap();
        let mut event = quic_server::QuicServerEvent {
            connection_id: vec![1],
            peer: "127.0.0.1:1234".parse().unwrap(),
            transport_ready: true,
            moqt_established: true,
            ticket_only: false,
            authenticated_user_id: None,
            authenticated_device_id: None,
            moqt_events: vec![quic_moq::MoqtAdapterEvent::Session(
                serein_core::quic::moqt::SessionEvent::PeerSetup(setup),
            )],
            object_datagrams: vec![],
            application_frames: vec![],
            connection_closed: false,
        };
        assert_eq!(
            take_quic_setup_session_token(&mut event)
                .unwrap()
                .unwrap()
                .as_str(),
            token
        );
        let quic_moq::MoqtAdapterEvent::Session(serein_core::quic::moqt::SessionEvent::PeerSetup(
            setup,
        )) = &event.moqt_events[0]
        else {
            panic!("expected peer setup")
        };
        let auth = setup
            .options
            .iter()
            .find(|option| option.option_type == SETUP_OPTION_AUTHORIZATION_TOKEN)
            .unwrap();
        let serein_core::quic::moqt::SetupValue::Bytes(bytes) = &auth.value else {
            panic!("expected auth bytes")
        };
        assert!(bytes.iter().all(|byte| *byte == 0));
    }

    #[tokio::test]
    async fn http_call_control_is_a_retired_tombstone_because_calls_run_over_quic_moqt() {
        let response = http_call_control_removed().await;
        assert_eq!(response.status(), StatusCode::GONE);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("tombstone body");
        let text = String::from_utf8(body.to_vec()).expect("utf8 body");
        assert!(
            text.contains("QUIC/MOQT"),
            "tombstone must name the real transport"
        );
        assert!(
            text.contains("/api/v1/quic/session-ticket"),
            "tombstone must point callers at the supported session bootstrap"
        );
    }
    #[test]
    fn backend_call_control_validation_checks_signature_and_exact_route_context() {
        let key = SigningKey::random(&mut OsRng);
        let public = key.verifying_key().to_encoded_point(false);
        let signing_jwk = P256PublicJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: URL_SAFE_NO_PAD.encode(public.x().unwrap()),
            y: URL_SAFE_NO_PAD.encode(public.y().unwrap()),
        };
        let call = Uuid::from_u128(101);
        let sender = Uuid::from_u128(102);
        let recipient = Uuid::from_u128(103);
        let nonce = [12; 32];
        let epoch = 7;
        let kind = CallControlKind::KeyShare;
        let signed = SignedCallControl::signing_bytes(
            kind,
            *call.as_bytes(),
            epoch,
            *sender.as_bytes(),
            *recipient.as_bytes(),
            nonce,
            b"share",
        )
        .unwrap();
        let signature: p256::ecdsa::Signature = key.sign(&signed);
        let wire = SignedCallControl::from_signed_parts(
            kind,
            *call.as_bytes(),
            epoch,
            *sender.as_bytes(),
            *recipient.as_bytes(),
            nonce,
            b"share".to_vec(),
            signature.to_der().as_bytes().to_vec(),
        )
        .unwrap()
        .encode()
        .unwrap();
        let route = ControlRoute {
            membership_epoch: epoch,
            sender_device_id: sender,
            recipient_device_id: recipient,
        };
        assert_eq!(
            validate_call_control_envelope(&wire, call, sender, route, &signing_jwk),
            Ok(nonce)
        );
        let stale_route = ControlRoute {
            membership_epoch: epoch + 1,
            ..route
        };
        assert_eq!(
            validate_call_control_envelope(&wire, call, sender, stale_route, &signing_jwk),
            Err(CallControlError::ContextMismatch)
        );
        let other = SigningKey::random(&mut OsRng);
        let other_public = other.verifying_key().to_encoded_point(false);
        let wrong_jwk = P256PublicJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: URL_SAFE_NO_PAD.encode(other_public.x().unwrap()),
            y: URL_SAFE_NO_PAD.encode(other_public.y().unwrap()),
        };
        assert_eq!(
            validate_call_control_envelope(&wire, call, sender, route, &wrong_jwk),
            Err(CallControlError::InvalidSignature)
        );
    }
    #[test]
    fn ephemeral_p256_backup_key_envelope_round_trips_with_client_exchange() {
        let server_secret = SecretKey::random(&mut OsRng);
        let client_secret = SecretKey::random(&mut OsRng);
        let server_public = server_secret.public_key();
        let client_public = client_secret.public_key();
        let server_shared =
            diffie_hellman(server_secret.to_nonzero_scalar(), client_public.as_affine());
        let client_shared =
            diffie_hellman(client_secret.to_nonzero_scalar(), server_public.as_affine());
        assert_eq!(
            server_shared.raw_secret_bytes(),
            client_shared.raw_secret_bytes()
        );
        let client_point = client_public.to_encoded_point(false);
        let server_point = server_public.to_encoded_point(false);
        let cx = URL_SAFE_NO_PAD.encode(client_point.x().unwrap());
        let cy = URL_SAFE_NO_PAD.encode(client_point.y().unwrap());
        let sx = URL_SAFE_NO_PAD.encode(server_point.x().unwrap());
        let sy = URL_SAFE_NO_PAD.encode(server_point.y().unwrap());
        let user = Uuid::new_v4().to_string();
        let username = "serein_test_user".to_string();
        let device = Uuid::new_v4().to_string();
        let salt = [4u8; 32];
        let nonce = [6u8; 12];
        let salt_text = URL_SAFE_NO_PAD.encode(salt);
        let nonce_text = URL_SAFE_NO_PAD.encode(nonce);
        let info = serde_json::to_vec(&serde_json::json!([
            "serein-backup-key-envelope-kdf-v2",
            user,
            username,
            device,
            2,
            cx,
            cy,
            sx,
            sy
        ]))
        .unwrap();
        let aad = serde_json::to_vec(&serde_json::json!([
            "serein-backup-key-envelope-aad-v2",
            user,
            username,
            device,
            2,
            cx,
            cy,
            sx,
            sy,
            salt_text,
            nonce_text
        ]))
        .unwrap();
        let mut key = [0u8; 32];
        Hkdf::<HkdfSha256>::new(Some(&salt), server_shared.raw_secret_bytes().as_slice())
            .expand(&info, &mut key)
            .unwrap();
        let backup = [11u8; 32];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &backup,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut client_key = [0u8; 32];
        Hkdf::<HkdfSha256>::new(Some(&salt), client_shared.raw_secret_bytes().as_slice())
            .expand(&info, &mut client_key)
            .unwrap();
        let client_cipher = Aes256Gcm::new_from_slice(&client_key).unwrap();
        let opened = client_cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(opened, backup);
        key.zeroize();
        client_key.zeroize();
    }
    #[test]
    fn duplicate_username_and_email_return_distinct_safe_messages() {
        assert!(account_unique_conflict(Some("accounts_username_key"))
            .unwrap()
            .contains("username"));
        assert!(account_unique_conflict(Some("accounts_email_key"))
            .unwrap()
            .contains("email"));
        assert!(account_unique_conflict(Some("unrelated_constraint")).is_none());
    }
    #[test]
    fn username_normalisation_is_ascii_lowercase() {
        assert_eq!(normalise_username("  Alice_7 "), "alice_7");
    }
    #[test]
    fn username_validation_rejects_short_and_unsafe_values() {
        assert!(valid_username("alice.7"));
        assert!(!valid_username("ab"));
        assert!(!valid_username("bad name"));
        assert!(!valid_username("Upper"));
    }
    #[test]
    fn email_validation_rejects_obvious_invalid_values() {
        assert!(valid_email("user@example.org"));
        assert!(!valid_email("no-at-sign"));
        assert!(!valid_email("user@localhost"));
    }
    #[test]
    fn quic_call_session_tickets_are_hashed_volatile_single_use_and_expiring() {
        let context = AuthContext {
            user_id: Uuid::new_v4(),
            username: "alice".into(),
            email: "alice@example.test".into(),
            display_name: "Alice".into(),
            email_verified: true,
            device_id: Uuid::new_v4(),
            device_name: "browser".into(),
            session_hash: vec![7; 32],
        };
        let store = QuicCallTicketStore::default();
        let now = Instant::now();
        let ticket = store.issue(&context, now, true).unwrap();
        assert!(store.consume(&ticket, now, false).is_none());
        assert!(valid_session_token(&ticket));
        let stored = store.tickets.lock().unwrap();
        assert!(!stored.contains_key(ticket.as_bytes()));
        assert_eq!(stored.len(), 1);
        drop(stored);
        let accepted = store
            .consume(&ticket, now, true)
            .expect("fresh ticket is accepted once");
        assert_eq!(accepted.user_id, context.user_id);
        assert_eq!(accepted.device_id, context.device_id);
        assert_eq!(accepted.session_hash, context.session_hash);
        assert!(
            store.consume(&ticket, now, true).is_none(),
            "ticket replay is rejected"
        );

        let expired = store.issue(&context, now, false).unwrap();
        assert!(store.consume(&expired, now, true).is_none());
        assert!(store
            .consume(&expired, now + QUIC_CALL_TICKET_TTL, false)
            .is_none());
        assert_eq!(store.tickets.lock().unwrap().len(), 0);
    }

    #[test]
    fn push_ringing_is_wired_decided_and_honest_about_delivery() {
        let source = include_str!("main.rs");
        let delivery = include_str!("push_delivery.rs");
        let provider = include_str!("push_provider.rs");
        let core = include_str!("../../crates/serein-core/src/push_ringing.rs");

        // The two surfaces that make ringing possible: register a device, and exchange a
        // wake-up nonce for the call that is ringing.
        assert!(source.contains(
            ".route(\"/api/v1/devices/push\", post(register_push_endpoint).delete(clear_push_endpoint))"
        ));
        assert!(source.contains(".route(\"/api/v1/push/ring/claim\", post(claim_ring))"));
        // Ringing runs after a successful dispatch, never before it: a call that was
        // refused must not wake anybody.
        let dispatch = source
            .split_once("async fn dispatch_quic_call_control(")
            .and_then(|(_, tail)| tail.split_once("fn signed_call_wake_plan"))
            .map(|(body, _)| body)
            .expect("dispatch wrapper boundaries exist");
        assert!(dispatch.contains(".await?;"));
        assert!(dispatch.contains("ring_new_invitation(state, call_id, invitee_user_id)"));
        assert!(
            dispatch.find(".await?;").unwrap() < dispatch.find("ring_new_invitation").unwrap(),
            "wake-ups must be attempted only after the call exists"
        );

        // The payload is an envelope, not a message: version, kind, nonce.
        assert!(core.contains("pub const RING_PUSH_BYTES: usize = 18;"));
        assert!(core.contains("pub const RING_PUSH_NONCE_BYTES: usize = 16;"));
        for identifier in ["call_id", "caller", "user_id", "media_mode"] {
            assert!(
                !core
                    .split_once("pub fn encode_ring_push")
                    .and_then(|(_, tail)| tail.split_once("pub fn decode_ring_push"))
                    .map(|(body, _)| body)
                    .expect("encoder boundaries exist")
                    .contains(identifier),
                "the ring payload must not carry {identifier}"
            );
        }

        // Delivery status is computed from what actually loaded, never hard-coded. A build with
        // no credentials still says "unavailable"; a build with them says which pair loaded and
        // that no push has yet been proven from here.
        assert!(source.contains("\"push_ring_delivery\": state.push_transport_state"));
        assert!(source.contains("fn push_delivery_capability(state: &AppState)"));
        assert!(provider.contains("configured_apns_and_fcm_pending_first_delivery"));
        assert!(provider.contains("unsigned_webpush_only_pending_first_delivery"));
        // The honest default still exists and still refuses everything, so a deployment that
        // configures nothing can never report a delivery.
        assert!(delivery.contains("pub struct NoProviderTransport;"));
        assert!(delivery.contains("Err(PushDeliveryError::ProviderUnavailable)"));
        // A browser tab is accepted only with a subscription, and refused at the door without
        // one: a live tab can be woken by Web Push, a closed tab cannot, and a switch that
        // cannot work is worse than a refusal.
        assert!(source.contains("a browser registration needs a web push subscription"));
        assert!(source.contains("this platform cannot hold a web push subscription"));
        // The registration answer repeats the honest delivery status and admits whether a
        // token was stored, because that is the difference between ringing and not ringing.
        assert!(source.contains("delivery: push_delivery_capability(&state)"));
        assert!(source.contains("token_stored: stored.is_some()"));
        // A wake-up is only *reported* as delivered when the provider accepted it. A transient
        // failure is queued instead, and the retry has to succeed on its own terms.
        assert!(
            delivery.contains("Only a provider-accepted push is reported as a delivered wake-up")
        );
        assert!(delivery.contains("Err(error) => {") && delivery.contains("report.failed += 1"));

        // The retry queue is real, bounded, and never rings a finished call.
        let retry = include_str!("push_retry.rs");
        assert!(source.contains("mod push_retry;"));
        assert!(source.contains("push_ring_retry"));
        assert!(source.contains("queue_transient_ring_failures(&state, call_id, &plan, &report)"));
        assert!(source.contains("tokio::spawn(drive_ring_retries(state.clone()))"));
        // Bounded: the last retry must land while the invitation is still claimable.
        assert!(retry.contains("pub const RETRY_DELAYS_SECS: &[u64] = &[1, 2, 4];"));
        assert!(retry.contains("pub const RING_FRESHNESS_SECS: u64 = 60;"));
        assert!(retry
            .contains("now.saturating_sub(entry.first_attempt_epoch_secs) < RING_FRESHNESS_SECS"));
        // Selective: a refusal is terminal, an unreachable provider is not.
        assert!(
            retry.contains("Err(PushDeliveryError::Rejected)") || retry.contains("not_retryable")
        );
        // Claim and retry both check the live hub; never persist invitation state.
        assert!(source.contains(".claim_ring_event(ctx.user_id, ctx.device_id, &nonce)"));
        assert!(source.contains(".claim_ring(entry.device_id, &nonce) == Ok(entry.call_id)"));
        // A revoked device is never rung, even though its endpoint row outlives the sign-out.
        assert!(source.contains(
            "JOIN devices d ON d.id=t.device_id WHERE t.device_id=$1 AND d.revoked_at IS NULL"
        ));
        // A dead token is forgotten; a transient failure is not.
        assert!(provider.contains("self.tokens.forget(device_id, kind)"));
        assert!(provider.contains("error.is_token_dead()"));
    }

    #[test]
    fn session_tokens_are_stored_as_fixed_length_hashes() {
        let a = token_hash("opaque-random-session");
        assert_eq!(a.len(), 32);
        assert_eq!(a, token_hash("opaque-random-session"));
        assert_ne!(a, token_hash("different-session"));
    }
    #[test]
    fn history_page_size_is_defaulted_and_bounded() {
        assert_eq!(history_page_limit(None), 100);
        assert_eq!(history_page_limit(Some(0)), 1);
        assert_eq!(history_page_limit(Some(500)), 200);
    }
    #[test]
    fn production_quic_ticket_issuance_is_origin_bound_read_only_and_volatile() {
        let source = include_str!("main.rs");
        let endpoint = source
            .split_once("async fn issue_quic_call_ticket(")
            .and_then(|(_, tail)| tail.split_once("async fn server_identity_document("))
            .map(|(body, _)| body)
            .expect("ticket endpoint source boundaries exist");
        for write in ["INSERT INTO", "UPDATE ", "DELETE FROM"] {
            assert!(
                !endpoint.contains(write),
                "call ticket issuance must not write the database: {write}"
            );
        }
        assert!(endpoint.contains("quic_ticket_origin_allowed(&headers, &state.allowed_origins)"));
        assert!(source.contains("headers.get(header::ORIGIN).is_none()"));
        assert!(endpoint.contains("session_is_active(&state.db, &context)"));
        assert!(endpoint.contains("HeaderValue::from_static(\"no-store\")"));
        assert!(source
            .contains(".route(\"/api/v1/quic/session-ticket\", post(issue_quic_call_ticket))"));
        assert!(endpoint.contains("issue(&context, Instant::now(), browser)"));
        assert!(source.contains("consume(&token, Instant::now(), event.ticket_only)"));
    }

    #[test]
    fn quic_ticket_origin_gate_accepts_configured_web_or_explicit_native_without_origin() {
        let allowed = vec!["https://web.example.test".to_owned()];
        let mut web = HeaderMap::new();
        web.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://web.example.test"),
        );
        assert!(quic_ticket_origin_allowed(&web, &allowed));

        let mut android = HeaderMap::new();
        android.insert(
            "x-serein-native-client",
            HeaderValue::from_static("android-v1"),
        );
        assert!(quic_ticket_origin_allowed(&android, &allowed));

        let mut spoofed_origin = android.clone();
        spoofed_origin.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://attacker.test"),
        );
        assert!(!quic_ticket_origin_allowed(&spoofed_origin, &allowed));

        let mut wrong_native_header = HeaderMap::new();
        wrong_native_header.insert(
            "x-serein-native-client",
            HeaderValue::from_static("android"),
        );
        assert!(!quic_ticket_origin_allowed(&wrong_native_header, &allowed));
        assert!(!quic_ticket_origin_allowed(&HeaderMap::new(), &allowed));
        let mut ios = HeaderMap::new();
        ios.insert("x-serein-native-client", HeaderValue::from_static("ios-v1"));
        assert!(quic_ticket_origin_allowed(&ios, &allowed));
        ios.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!quic_ticket_origin_allowed(&ios, &allowed));
    }

    #[test]
    fn production_quic_call_admission_is_read_only_and_call_state_is_not_persisted() {
        let source = include_str!("main.rs");
        let auth_dispatch = source
            .split_once("async fn quic_auth_dispatch_loop(")
            .and_then(|(_, tail)| tail.split_once("fn read_quic_pem_file("))
            .map(|(body, _)| body)
            .expect("QUIC dispatcher source boundaries exist");
        for write in ["INSERT INTO", "UPDATE devices", "DELETE FROM"] {
            assert!(
                !auth_dispatch.contains(write),
                "QUIC call authorization must not persist call or presence data: {write}"
            );
        }
        let directory = source
            .split_once("struct PgQuicCallControlDirectory")
            .and_then(|(_, tail)| tail.split_once("async fn dispatch_quic_call_control("))
            .map(|(body, _)| body)
            .expect("read-only directory source boundaries exist");
        for write in ["INSERT INTO", "UPDATE ", "DELETE FROM"] {
            assert!(
                !directory.contains(write),
                "call directory must remain read-only: {write}"
            );
        }
        assert!(source.contains(
            "SELECT a.id,a.username,a.email,a.display_name,a.email_verified,d.id,d.label,s.token_hash FROM auth_sessions"
        ));
    }

    #[test]
    fn account_setting_values_are_allowlisted() {
        assert!(valid_theme("dark"));
        assert!(!valid_theme("ultraviolet"));
        assert!(valid_font_scale("system"));
        assert!(valid_font_scale("large"));
        assert!(valid_font_scale("extra_large"));
        assert!(!valid_font_scale("huge"));
    }
    #[test]
    fn ciphertext_envelopes_require_gcm_iv_and_tag() {
        assert!(valid_ciphertext_parts(
            "AAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAA=="
        ));
        assert!(!valid_ciphertext_parts("short", "AAAAAAAAAAAAAAAAAAAAAA=="));
        assert!(!valid_ciphertext_parts("AAAAAAAAAAAAAAAA", "AA=="));
    }
    #[test]
    fn device_ratchet_capability_defaults_to_legacy_static_and_accepts_web_v3() {
        let public = r#"{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"}"#;
        let legacy: DevicePublicKeyInput = serde_json::from_str(&format!(
            r#"{{"algorithm":"ECDH-P256","public_key":{public},"layer2_public_key":{public}}}"#
        ))
        .unwrap();
        assert_eq!(legacy.ratchet_version, None);
        let web:DevicePublicKeyInput=serde_json::from_str(&format!(r#"{{"algorithm":"ECDH-P256","public_key":{public},"layer2_public_key":{public},"ratchet_version":3}}"#)).unwrap();
        assert_eq!(web.ratchet_version, Some(3));
    }
    #[test]
    fn transfer_manifest_crypto_version_is_explicit_and_legacy_defaults_to_one() {
        let legacy:TransferDeviceEnvelope=serde_json::from_str(r#"{"device_id":"11111111-1111-4111-8111-111111111111","iv":"AAAAAAAAAAAAAAAA","ciphertext":"AAAAAAAAAAAAAAAAAAAAAA=="}"#).unwrap();
        assert_eq!(legacy.crypto_version, 1);
        let layered:TransferDeviceEnvelope=serde_json::from_str(r#"{"device_id":"11111111-1111-4111-8111-111111111111","crypto_version":2,"iv":"AAAAAAAAAAAAAAAA","ciphertext":"AAAAAAAAAAAAAAAAAAAAAA=="}"#).unwrap();
        assert_eq!(layered.crypto_version, 2);
    }
    #[test]
    fn transfer_chunk_crypto_version_defaults_legacy_and_accepts_nested_v2() {
        let base = r#"{"id":"11111111-1111-4111-8111-111111111111","recipient_user_id":"22222222-2222-4222-8222-222222222222","chunk_count":1,"total_ciphertext_bytes":32,"device_envelopes":[]}"#;
        let legacy: CreateTransferInput = serde_json::from_str(base).unwrap();
        assert_eq!(legacy.chunk_crypto_version, 1);
        let v2: CreateTransferInput = serde_json::from_str(&base.replace(
            "\"total_ciphertext_bytes\":32",
            "\"chunk_crypto_version\":2,\"total_ciphertext_bytes\":32",
        ))
        .unwrap();
        assert_eq!(v2.chunk_crypto_version, 2);
    }
    #[test]
    fn layer2_fingerprint_binds_both_ordered_valid_device_public_keys() {
        let first = P256PublicJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY".into(),
            y: "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU".into(),
        };
        let second = P256PublicJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg".into(),
            y: "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E".into(),
        };
        let ab = p256_key_bundle_fingerprint(&first, &second).unwrap();
        let ba = p256_key_bundle_fingerprint(&second, &first).unwrap();
        assert_eq!(ab.len(), 64);
        assert_ne!(ab, ba);
    }
    #[test]
    fn device_key_bundle_fingerprint_rejects_off_curve_points() {
        let invalid = P256PublicJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            y: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
        };
        assert!(p256_key_bundle_fingerprint(&invalid, &invalid).is_none());
    }
    #[test]
    fn registration_password_policy_requires_length_case_digit_and_byte_limit() {
        assert_eq!(
            registration_password_requirements("Serein123"),
            [true, true, true, true, true]
        );
        assert_eq!(
            registration_password_requirements("password1"),
            [true, false, true, true, true]
        );
        assert_eq!(
            registration_password_requirements("PASSWORD1"),
            [true, true, false, true, true]
        );
        assert_eq!(
            registration_password_requirements("Password"),
            [true, true, true, false, true]
        );
        assert_eq!(
            registration_password_requirements("Abc123"),
            [false, true, true, true, true]
        );
        assert!(!registration_password_requirements(&format!("{}Aa1", "x".repeat(1022)))[4]);
    }
    #[test]
    fn resend_cooldown_seconds_are_parsed_and_bounded_by_response() {
        assert_eq!(cooldown_seconds("cooldown:59"), Some(59));
        assert_eq!(cooldown_seconds("cooldown"), Some(60));
        assert_eq!(cooldown_seconds("send_limit"), None);
    }
    #[test]
    fn login_payload_is_strict_and_login_otp_requires_all_credentials() {
        assert!(serde_json::from_str::<LoginInput>(
            r#"{"identity":"person@example.test","password":"correct horse battery staple"}"#
        )
        .is_ok());
        assert!(serde_json::from_str::<LoginInput>(
            r#"{"identity":"person@example.test","password":"secret","device_name":"Android"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<VerifyLoginInput>(
            r#"{"identity":"person@example.test","password":"secret","code":"123456"}"#
        )
        .is_ok());
        assert!(serde_json::from_str::<VerifyLoginInput>(
            r#"{"identity":"person@example.test","password":"secret"}"#
        )
        .is_err());
    }
    #[test]
    fn web_origins_are_exact_https_origins_and_local_http_only() {
        assert_eq!(
            normalize_web_origin("https://web.example.org/").unwrap(),
            "https://web.example.org"
        );
        assert_eq!(
            normalize_web_origin("https://web.example.org:8443").unwrap(),
            "https://web.example.org:8443"
        );
        assert!(normalize_web_origin("https://web.example.org/path").is_err());
        assert!(normalize_web_origin("http://web.example.org").is_err());
        assert_eq!(
            normalize_web_origin("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
    }
    #[test]
    fn comma_separated_web_origins_accept_multiple_exact_origins_and_reject_bad_entries() {
        assert_eq!(parse_web_origins("https://app.example.org, https://preview.example.org:8443, https://app.example.org").unwrap(),vec!["https://app.example.org","https://preview.example.org:8443"]);
        assert!(
            parse_web_origins("https://app.example.org,https://evil.example.org/path").is_err()
        );
        assert!(parse_web_origins(" , ").is_err());
    }

    #[test]
    fn api_health_is_independent_of_frontend_presence_and_optional_email() {
        let payload = super::health_payload(true, false, false);
        assert_eq!(payload["status"], "ready");
        assert_eq!(payload["components"]["api"], "ready");
        assert_eq!(payload["components"]["database"], "ready");
        assert_eq!(payload["components"]["frontend"], "unavailable");
        assert_eq!(payload["components"]["email_delivery"], "disabled");
        assert_eq!(super::health_status(true), super::StatusCode::OK);

        let database_down = super::health_payload(false, true, true);
        assert_eq!(database_down["status"], "degraded");
        assert_eq!(
            super::health_status(false),
            super::StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// An in-memory stand-in for the two read-only questions the media plane asks the account DB.
    #[derive(Clone)]
    struct TestCallMediaDirectory {
        owners: HashMap<Uuid, Uuid>,
        roster_authorized: bool,
    }

    impl QuicCallMediaDirectory for TestCallMediaDirectory {
        async fn active_device_owner(&self, device_id: Uuid) -> Result<Option<Uuid>, ()> {
            Ok(self.owners.get(&device_id).copied())
        }
        async fn call_roster_authorized(&self, _call_id: Uuid) -> Result<bool, ()> {
            Ok(self.roster_authorized)
        }
    }

    fn audio_track_name(
        call_id: Uuid,
        epoch: u64,
        device: Uuid,
    ) -> serein_core::quic::moqt::FullTrackName {
        serein_core::call_track::CallTrack::new(
            *call_id.as_bytes(),
            epoch,
            *device.as_bytes(),
            serein_core::call_track::CallMediaKind::Audio,
        )
        .unwrap()
        .to_full_track_name()
        .unwrap()
    }

    fn publish_request(
        request_id: u64,
        track: serein_core::quic::moqt::FullTrackName,
        alias: u64,
    ) -> quic_moq::MoqtRequest {
        quic_moq::MoqtRequest::Publish(serein_core::quic::moqt::PublishMessage {
            request_id,
            track,
            track_alias: alias,
            parameters: vec![],
            properties: vec![],
        })
    }

    fn subscribe_request(
        request_id: u64,
        track: serein_core::quic::moqt::FullTrackName,
    ) -> quic_moq::MoqtRequest {
        quic_moq::MoqtRequest::Subscribe(serein_core::quic::moqt::SubscribeMessage {
            request_id,
            track,
            parameters: vec![],
        })
    }

    /// One real encrypted audio frame travels endpoint -> server -> endpoint.
    ///
    /// The setup half of a call was already proven over two real UDP/QUIC clients. This is the
    /// half that had no proof anywhere: track authorization, object validation, the hub's
    /// replay/rate/queue guards, and the shipping `forward_queued_media_frames` re-fragmentation
    /// that pushes a frame to each subscriber. The two endpoints hold genuinely different
    /// two-layer key schedules, so a frame is only recoverable by the peer that derived the same
    /// pair of layers; the assertion is on the decrypted bytes, not on counts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_live_call_carries_an_encrypted_audio_frame_between_two_endpoints() {
        use serein_core::call_handshake::{
            CallEphemeralKeys, CallHandshakeRole, CallHandshakeTranscript,
        };
        use serein_core::quic::moqt::RequestResponse;

        let caller_user_id = Uuid::from_u128(0x901);
        let caller_device_id = Uuid::from_u128(0x902);
        let recipient_user_id = Uuid::from_u128(0x903);
        let recipient_device_id = Uuid::from_u128(0x904);
        let call_id = Uuid::from_u128(0x905);

        // --- join, then run the signed setup over the real prejoin relay ---------------
        let hub = std::sync::Arc::new(CallHub::default());
        let directory = TestCallMediaDirectory {
            owners: HashMap::from([
                (caller_device_id, caller_user_id),
                (recipient_device_id, recipient_user_id),
            ]),
            roster_authorized: true,
        };
        hub.create_with_id(
            call_id,
            caller_user_id,
            caller_device_id,
            vec![(recipient_user_id, vec![recipient_device_id])],
            MediaMode::Audio,
        )
        .expect("caller opens the room");
        let invitation = hub.poll(recipient_device_id).expect("recipient is invited");
        assert_eq!(
            invitation.len(),
            1,
            "the invitation is delivered once, to the invited device"
        );
        assert_eq!(invitation[0].call_id, call_id);
        // An audio call cannot downgrade further, so the answerer states it has video
        // capability; the mode is already Audio and stays Audio.
        hub.accept_with_intent(call_id, recipient_user_id, recipient_device_id, false)
            .expect("recipient answers");
        assert_eq!(
            hub.active_media_call(call_id),
            Err(super::call_hub::HubError::InvalidState),
            "accepting must not open the media plane on its own"
        );

        // --- endpoint key agreement: neither side ever sends a key ----------------------
        let caller_ephemeral = CallEphemeralKeys::from_private_bytes([61; 32], [62; 32]).unwrap();
        let recipient_ephemeral =
            CallEphemeralKeys::from_private_bytes([71; 32], [72; 32]).unwrap();
        let (caller_l1, caller_l2) = caller_ephemeral.public_keys();
        let (recipient_l1, recipient_l2) = recipient_ephemeral.public_keys();
        let caller_signing = SigningKey::random(&mut OsRng);
        let recipient_signing = SigningKey::random(&mut OsRng);
        let caller_sec1 = caller_signing.verifying_key().to_encoded_point(false);
        let recipient_sec1 = recipient_signing.verifying_key().to_encoded_point(false);
        let caller_public = test_signing_public_key(&caller_signing);
        let recipient_public = test_signing_public_key(&recipient_signing);
        let relay_nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&invitation[0].relay_nonce_b64)
            .expect("the invitation carries the call-scoped nonce")
            .try_into()
            .expect("32-byte relay nonce");
        let setup_epoch = hub.call_epoch(call_id).expect("the room has an epoch");
        let transcript = CallHandshakeTranscript::new(
            *call_id.as_bytes(),
            setup_epoch,
            relay_nonce,
            1,
            *caller_device_id.as_bytes(),
            *caller_l1,
            *caller_l2,
            caller_sec1.as_bytes(),
            *recipient_device_id.as_bytes(),
            *recipient_l1,
            *recipient_l2,
            recipient_sec1.as_bytes(),
        )
        .unwrap();
        let transcript_hash = transcript.hash();
        let caller_inner: p256::ecdsa::Signature =
            caller_signing.sign(&transcript.canonical_bytes());
        let recipient_inner: p256::ecdsa::Signature =
            recipient_signing.sign(&transcript.canonical_bytes());

        let mut caller_established = caller_ephemeral
            .establish(
                CallHandshakeRole::Initiator,
                caller_device_id.as_bytes(),
                &transcript,
                caller_sec1.as_bytes(),
                caller_inner.to_der().as_bytes(),
                recipient_sec1.as_bytes(),
                recipient_inner.to_der().as_bytes(),
            )
            .expect("the caller verifies both transcript signatures");
        let mut recipient_established = recipient_ephemeral
            .establish(
                CallHandshakeRole::Responder,
                recipient_device_id.as_bytes(),
                &transcript,
                caller_sec1.as_bytes(),
                caller_inner.to_der().as_bytes(),
                recipient_sec1.as_bytes(),
                recipient_inner.to_der().as_bytes(),
            )
            .expect("the recipient verifies both transcript signatures");
        // Media stays sealed until both independent key confirmations verify — exactly the gate
        // the client applies before it will start audio.
        assert!(
            caller_established
                .create_media_session(
                    *caller_device_id.as_bytes(),
                    *recipient_device_id.as_bytes(),
                    0,
                    1
                )
                .is_err(),
            "media sessions must stay closed before the peer confirms both key layers"
        );

        // Every setup control goes through the same signed, nonce-checked relay the
        // endpoints use; a control that the hub refused would leave the room connecting.
        let send_setup = |sender_user: Uuid,
                          sender_device: Uuid,
                          recipient_device: Uuid,
                          key: &SigningKey,
                          public: &P256PublicJwk,
                          kind: CallControlKind,
                          body: Vec<u8>,
                          nonce_byte: u8| {
            let (recipient_user, route) = hub
                .prejoin_control_route(call_id, sender_user, sender_device, recipient_device)
                .expect("the pair is in setup");
            let nonce = [nonce_byte; 32];
            let wire = signed_test_call_control(
                key,
                kind,
                call_id,
                ControlRoute {
                    membership_epoch: route.membership_epoch,
                    sender_device_id: sender_device,
                    recipient_device_id: recipient_device,
                },
                nonce,
                body,
            );
            assert_eq!(
                validate_call_control_envelope(&wire, call_id, sender_device, route, public),
                Ok(nonce)
            );
            hub.relay_verified_prejoin_control(
                call_id,
                sender_user,
                recipient_user,
                route,
                kind,
                ControlPayload {
                    nonce,
                    payload_b64: URL_SAFE_NO_PAD.encode(&wire),
                },
            )
            .expect("the hub relays a verified setup control")
        };
        let caller_shares = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: *caller_l1,
            layer2: *caller_l2,
        })
        .unwrap();
        let recipient_shares = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: *recipient_l1,
            layer2: *recipient_l2,
        })
        .unwrap();
        assert!(!send_setup(
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            &caller_signing,
            &caller_public,
            CallControlKind::KeyShare,
            caller_shares,
            1,
        ));
        assert!(!send_setup(
            recipient_user_id,
            recipient_device_id,
            caller_device_id,
            &recipient_signing,
            &recipient_public,
            CallControlKind::KeyShare,
            recipient_shares,
            2,
        ));
        let caller_signature = encode_call_setup_body(&CallSetupBody::TranscriptSignature {
            transcript_hash,
            signature_der: caller_inner.to_der().as_bytes().to_vec(),
        })
        .unwrap();
        let recipient_signature = encode_call_setup_body(&CallSetupBody::TranscriptSignature {
            transcript_hash,
            signature_der: recipient_inner.to_der().as_bytes().to_vec(),
        })
        .unwrap();
        assert!(!send_setup(
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            &caller_signing,
            &caller_public,
            CallControlKind::KeyShare,
            caller_signature,
            3,
        ));
        assert!(!send_setup(
            recipient_user_id,
            recipient_device_id,
            caller_device_id,
            &recipient_signing,
            &recipient_public,
            CallControlKind::KeyShare,
            recipient_signature,
            4,
        ));
        let caller_confirmation = caller_established.make_key_confirmation();
        let recipient_confirmation = recipient_established.make_key_confirmation();
        assert!(caller_established.verify_peer_key_confirmation(&recipient_confirmation));
        assert!(recipient_established.verify_peer_key_confirmation(&caller_confirmation));
        assert!(!send_setup(
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            &caller_signing,
            &caller_public,
            CallControlKind::KeyConfirmation,
            encode_call_setup_body(&CallSetupBody::KeyConfirmation(
                *caller_confirmation.as_bytes()
            ))
            .unwrap(),
            5,
        ));
        assert!(
            send_setup(
                recipient_user_id,
                recipient_device_id,
                caller_device_id,
                &recipient_signing,
                &recipient_public,
                CallControlKind::KeyConfirmation,
                encode_call_setup_body(&CallSetupBody::KeyConfirmation(
                    *recipient_confirmation.as_bytes()
                ))
                .unwrap(),
                6,
            ),
            "the final confirmation is what moves the room onto the media plane"
        );
        // The relay only records the confirmation; the membership transition is the transport's
        // step, exactly as the dispatcher does it after a ready control.
        for (user_id, device_id) in [
            (caller_user_id, caller_device_id),
            (recipient_user_id, recipient_device_id),
        ] {
            let _ = hub.try_complete_authenticated_setup(call_id, user_id, device_id);
        }
        let active = hub
            .active_media_call(call_id)
            .expect("both endpoints are on the media plane");
        assert_eq!(active.membership_epoch, 2);
        assert_eq!(
            active.joined_members,
            vec![
                (caller_user_id, caller_device_id),
                (recipient_user_id, recipient_device_id)
            ]
        );

        let mut sender_media = caller_established
            .create_media_session(
                *caller_device_id.as_bytes(),
                *recipient_device_id.as_bytes(),
                0,
                1,
            )
            .expect("the caller now holds a sender session");
        let mut receiver_media = recipient_established
            .create_media_session(
                *caller_device_id.as_bytes(),
                *recipient_device_id.as_bytes(),
                0,
                1,
            )
            .expect("the recipient now holds the matching receiver session");
        let epoch = hub
            .active_media_call(call_id)
            .expect("the hub carries media now")
            .membership_epoch;

        // --- dispatcher state, wired exactly like the production loop --------------------
        let (client_config, server_config) = test_quic_tls_configs();
        let server =
            quic_server::QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), server_config)
                .await
                .unwrap();
        let server_addr = server.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(64);
        let (command_tx, command_rx) = tokio::sync::mpsc::channel(64);
        let server_task = tokio::spawn(server.run(shutdown_rx, event_tx, command_rx));

        let caller_token = URL_SAFE_NO_PAD.encode([0x81; 32]);
        let recipient_token = URL_SAFE_NO_PAD.encode([0x82; 32]);
        let pump_commands = command_tx.clone();
        let pump_hub = hub.clone();
        let pump_directory = directory.clone();
        let caller_token_for_pump = caller_token.clone();
        let recipient_token_for_pump = recipient_token.clone();
        let dispatcher = tokio::spawn(async move {
            let mut connections = super::QuicCallConnections::new();
            let mut media_sessions = HashMap::<Vec<u8>, QuicCallMediaSession>::new();
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(25));
            // `forward_queued_media_frames` only runs on a tick, but `select!` is
            // random-choice: under continuous connection traffic the tick branch can lose
            // every draw long enough for the hub's 2-second live-media TTL to drop frames
            // that the endpoints were still waiting for. Draining on both branches keeps
            // the pump at tick *or better* without changing the production cadence.
            async fn drain_media_frames(
                hub: &CallHub,
                connections: &super::QuicCallConnections,
                media_sessions: &mut HashMap<Vec<u8>, QuicCallMediaSession>,
                commands: &tokio::sync::mpsc::Sender<quic_server::QuicServerCommand>,
            ) -> bool {
                let devices = connections.keys().copied().collect::<Vec<_>>();
                for device_id in devices {
                    let Some((_, sessions)) = connections.get(&device_id) else {
                        continue;
                    };
                    if !super::forward_queued_media_frames(
                        hub,
                        device_id,
                        sessions,
                        media_sessions,
                        commands,
                    )
                    .await
                    {
                        return false;
                    }
                }
                true
            }
            loop {
                tokio::select! {
                    biased;
                    _ = tick.tick() => {
                        if !drain_media_frames(&pump_hub, &connections, &mut media_sessions, &pump_commands).await {
                            return;
                        }
                    }
                    incoming = event_rx.recv() => {
                        let Some(mut event) = incoming else { return };
                        if let Some(token_result) = take_quic_setup_session_token(&mut event) {
                            let Some(token) = token_result else { continue };
                            let token_text = token.as_str().to_owned();
                            let (user_id, device_id) = if token_text == caller_token_for_pump {
                                (caller_user_id, caller_device_id)
                            } else if token_text == recipient_token_for_pump {
                                (recipient_user_id, recipient_device_id)
                            } else {
                                continue;
                            };
                            if pump_commands
                                .send(quic_server::QuicServerCommand::Authenticate {
                                    connection_id: event.connection_id.clone(),
                                    user_id,
                                    device_id,
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                            connections
                                .entry(device_id)
                                .or_insert_with(|| (user_id, HashMap::new()))
                                .1
                                .insert(event.connection_id.clone(), token_text.clone().into_bytes());
                            media_sessions.entry(event.connection_id).or_default();
                            continue;
                        }
                        let (Some(user_id), Some(device_id)) =
                            (event.authenticated_user_id, event.authenticated_device_id)
                        else {
                            continue;
                        };
                        if !connections.get(&device_id).is_some_and(|(bound, sessions)| {
                            *bound == user_id && sessions.contains_key(&event.connection_id)
                        }) {
                            continue;
                        }
                        for control in event.moqt_events {
                            if let quic_moq::MoqtAdapterEvent::Request { stream_id, request } = control {
                                let response = super::authorize_quic_moqt_request(
                                    &pump_hub, &pump_directory, (user_id, device_id),
                                    &event.connection_id, request, &connections, &mut media_sessions,
                                )
                                .await;
                                let _ = pump_commands
                                    .send(quic_server::QuicServerCommand::SendRequestResponse {
                                        connection_id: event.connection_id.clone(), stream_id, response,
                                    })
                                    .await;
                            }
                        }
                        for object in event.object_datagrams {
                            let _ = super::dispatch_quic_moqt_object(
                                &pump_hub, user_id, device_id,
                                &event.connection_id, object, &connections, &mut media_sessions,
                            )
                            .await;
                        }
                        if let Some((_, sessions)) = connections.get(&device_id) {
                            let ids = sessions.keys().cloned().collect::<Vec<_>>();
                            if !deliver_quic_call_hub_events(&pump_hub, device_id, &ids, &pump_commands)
                                .await
                            {
                                return;
                            }
                        }
                        // Events and media share one pump: a busy connection must not starve
                        // the queue that feeds the far endpoint's decoder.
                        if !drain_media_frames(&pump_hub, &connections, &mut media_sessions, &pump_commands).await {
                            return;
                        }
                    }
                }
            }
        });

        // Subscription is valid before the peer publishes, but not for a stranger.
        let mut early_sessions = HashMap::new();
        let early_connections = HashMap::new();
        let early = super::authorize_quic_moqt_request(
            &hub,
            &directory,
            (recipient_user_id, recipient_device_id),
            b"early",
            subscribe_request(91, audio_track_name(call_id, epoch, caller_device_id)),
            &early_connections,
            &mut early_sessions,
        )
        .await;
        assert!(matches!(early, RequestResponse::SubscribeOk(ref ok) if ok.track_alias > 2));
        let publish_after_subscribe = super::authorize_quic_moqt_request(
            &hub,
            &directory,
            (recipient_user_id, recipient_device_id),
            b"early",
            publish_request(93, audio_track_name(call_id, epoch, recipient_device_id), 1),
            &early_connections,
            &mut early_sessions,
        )
        .await;
        assert!(matches!(
            publish_after_subscribe,
            RequestResponse::PublishOk(_)
        ));
        let stranger = super::authorize_quic_moqt_request(
            &hub,
            &directory,
            (Uuid::from_u128(0xff1), Uuid::from_u128(0xff2)),
            b"stranger",
            subscribe_request(92, audio_track_name(call_id, epoch, caller_device_id)),
            &early_connections,
            &mut early_sessions,
        )
        .await;
        assert!(matches!(stranger, RequestResponse::Error(_)));

        let (caller_result, recipient_result) = tokio::join!(
            start_test_quic_client(
                server_addr,
                client_config.clone(),
                caller_token.clone(),
                caller_device_id,
            ),
            start_test_quic_client(
                server_addr,
                client_config,
                recipient_token.clone(),
                recipient_device_id
            ),
        );
        let caller = caller_result.expect("caller establishes a real QUIC/MOQT session");
        let recipient = recipient_result.expect("recipient establishes a real QUIC/MOQT session");

        // --- publish / subscribe through the real MOQT request path ---------------------
        let caller_track = audio_track_name(call_id, epoch, caller_device_id);
        let recipient_track = audio_track_name(call_id, epoch, recipient_device_id);
        let publish_stream = caller
            .send_request(publish_request(1, caller_track.clone(), 1))
            .await
            .expect("caller opens its publish stream");
        let subscribe_stream = recipient
            .send_request(subscribe_request(2, caller_track))
            .await
            .expect("recipient opens its subscribe stream");
        let reply_publish_stream = recipient
            .send_request(publish_request(3, recipient_track.clone(), 2))
            .await
            .expect("recipient opens its own publish stream");
        let caller_subscribe_stream = caller
            .send_request(subscribe_request(4, recipient_track))
            .await
            .expect("caller opens a subscribe stream for the answer side");

        // Every request the relay must authorize: (stream id, side, what it is).
        // Stream ids are per connection, so each side keeps its own acknowledgement map.
        let mut acked_caller: HashMap<u64, RequestResponse> = HashMap::new();
        let mut acked_recipient: HashMap<u64, RequestResponse> = HashMap::new();
        for _ in 0..40 {
            for event in recipient
                .poll(std::time::Duration::from_millis(150))
                .await
                .expect("recipient polls")
            {
                if let serein_quic_transport::client::QuicMoqClientEvent::RequestResponse {
                    stream_id,
                    response,
                } = event
                {
                    acked_recipient.insert(stream_id, response);
                }
            }
            for event in caller
                .poll(std::time::Duration::from_millis(30))
                .await
                .expect("caller polls")
            {
                if let serein_quic_transport::client::QuicMoqClientEvent::RequestResponse {
                    stream_id,
                    response,
                } = event
                {
                    acked_caller.insert(stream_id, response);
                }
            }
            if acked_caller.contains_key(&publish_stream)
                && acked_caller.contains_key(&caller_subscribe_stream)
                && acked_recipient.contains_key(&subscribe_stream)
                && acked_recipient.contains_key(&reply_publish_stream)
            {
                break;
            }
        }
        // Publishing is authorized only on your own device's track; subscribing only on a
        // peer track inside a live call. All four were signed off by the same relay code
        // the production dispatcher runs.
        assert!(
            matches!(
                acked_caller.get(&publish_stream),
                Some(RequestResponse::PublishOk(_))
            ),
            "the caller must be authorized to publish its own audio track: {:?}",
            acked_caller.get(&publish_stream)
        );
        assert!(
            matches!(
                acked_recipient.get(&reply_publish_stream),
                Some(RequestResponse::PublishOk(_))
            ),
            "the recipient must be authorized to publish its own audio track: {:?}",
            acked_recipient.get(&reply_publish_stream)
        );
        let reply_alias = match acked_recipient.get(&subscribe_stream) {
            Some(RequestResponse::SubscribeOk(ok)) => ok.track_alias,
            other => {
                panic!("the recipient must be authorized to subscribe to the caller: {other:?}")
            }
        };
        let caller_reply_alias = match acked_caller.get(&caller_subscribe_stream) {
            Some(RequestResponse::SubscribeOk(ok)) => ok.track_alias,
            other => {
                panic!("the caller must be authorized to subscribe to the recipient: {other:?}")
            }
        };
        assert!(reply_alias > 0 && caller_reply_alias > 0);
        // Aliases are per connection: the caller publishes under 1 and must be given a
        // different alias for the subscription it opened on that same connection, or the
        // same alias would stand for two tracks in one session's namespace.
        assert_ne!(
            caller_reply_alias, 1,
            "the relay must not hand a connection the same alias it is publishing under"
        );
        let _ = reply_publish_stream;

        // Authorization is per track, not per call: a track in a different call is refused.
        let stranger_track = audio_track_name(Uuid::from_u128(0x999), epoch, caller_device_id);
        let refused_stream = recipient
            .send_request(subscribe_request(5, stranger_track))
            .await
            .expect("the request stream opens");
        let mut refusal = None;
        for _ in 0..20 {
            let events = recipient
                .poll(std::time::Duration::from_millis(100))
                .await
                .expect("recipient polls");
            for event in events {
                if let serein_quic_transport::client::QuicMoqClientEvent::RequestResponse {
                    stream_id,
                    response,
                } = event
                {
                    if stream_id == refused_stream {
                        refusal = Some(response);
                    }
                }
            }
            if refusal.is_some() {
                break;
            }
        }
        match refusal.expect("the relay answers an unauthorized subscribe") {
            RequestResponse::Error(_) => {}
            other => panic!("an unauthorized track must not be subscribed: {other:?}"),
        }

        // --- the audited payload of one audio frame --------------------------------------
        let plaintext = b"an encrypted audio frame only the far endpoint can open".to_vec();
        let ciphertext = sender_media
            .encrypt(&plaintext)
            .expect("two-layer frame encryption");
        let packets = serein_core::call_packet::packetize_encrypted_frame(&ciphertext, 0)
            .expect("frame packetization");
        assert!(!packets.is_empty());
        for (index, payload) in packets.iter().enumerate() {
            let object_id = serein_core::call_packet::parse_fragment(payload)
                .expect("canonical fragment")
                .object_id()
                .expect("fragment object id");
            caller
                .send_object(super::framed_media_object(
                    1,
                    epoch,
                    object_id,
                    super::AuthorizedCallTrack {
                        call_id,
                        membership_epoch: epoch,
                        sender_device_id: caller_device_id,
                        media_mode: super::MediaMode::Audio,
                    },
                    payload,
                ))
                .await
                .unwrap_or_else(|error| panic!("caller sends fragment {index}: {error}"));
        }

        // --- the recipient receives it, re-assembles it and opens it --------------------
        let mut reassembler = serein_core::call_packet::CallPacketReassembler::default();
        let mut recovered = None;
        let mut first_forwarded_object_id: Option<u64> = None;
        for _ in 0..40 {
            let events = recipient
                .poll(std::time::Duration::from_millis(100))
                .await
                .expect("recipient polls for its audio");
            for event in events {
                if let serein_quic_transport::client::QuicMoqClientEvent::Object(object) = event {
                    assert_eq!(
                        object.track_alias, reply_alias,
                        "the hub assigns its own subscriber alias"
                    );
                    assert_eq!(
                        object.group_id, epoch,
                        "media is bound to the call membership epoch"
                    );
                    let object_id = object.object_id.expect("a forwarded object carries its id");
                    first_forwarded_object_id.get_or_insert(object_id);
                    // The relay frames each delivered object with the public track header, so a
                    // real endpoint strips it before reassembly. Doing that here also asserts the
                    // header survived the relay intact.
                    let (declared, fragment) =
                        serein_core::call_packet::decode_media_object(&object.payload)
                            .expect("forwarded object carries its declared track");
                    assert_eq!(
                        declared.sender_device_id,
                        *caller_device_id.as_bytes(),
                        "the forwarded object names the device that actually sent it"
                    );
                    assert_eq!(
                        declared.media_kind,
                        serein_core::call_packet::MEDIA_KIND_AUDIO,
                        "audio is never labelled as another media kind"
                    );
                    if let Some(frame) = reassembler
                        .push(fragment, super::call_packet_monotonic_ms())
                        .expect("forwarded fragment stays canonical")
                    {
                        recovered = Some(frame);
                        assert_eq!(
                            object_id,
                            first_forwarded_object_id.expect("first forwarded object id"),
                            "forwarded object ids are the relay's own, not the publisher's"
                        );
                        break;
                    }
                }
            }
            if recovered.is_some() {
                break;
            }
        }
        let frame = recovered.expect("the encrypted frame must traverse the real server relay");
        let opened = receiver_media
            .decrypt(&frame)
            .expect("the peer derives the same two layers and opens the frame");
        assert_eq!(
            opened, plaintext,
            "the bytes that arrived are the bytes that were sent"
        );

        // What crossed the wire is ciphertext: no plaintext window survives the relay.
        assert_eq!(
            frame, ciphertext,
            "the relay must not alter the sealed frame"
        );
        assert!(
            !frame
                .windows(plaintext.len())
                .any(|window| window == plaintext.as_slice()),
            "the relayed frame must never contain plaintext"
        );

        // Replaying the exact datagram the relay already forwarded must not deliver the
        // frame twice: the relay's per-call media sequencing and the endpoint reassembler
        // both treat it as a duplicate rather than as new audio.
        let first_fragment_id = serein_core::call_packet::parse_fragment(&packets[0])
            .expect("canonical fragment")
            .object_id()
            .expect("fragment object id");
        caller
            .send_object(super::framed_media_object(
                1,
                epoch,
                first_fragment_id,
                super::AuthorizedCallTrack {
                    call_id,
                    membership_epoch: epoch,
                    sender_device_id: caller_device_id,
                    media_mode: super::MediaMode::Audio,
                },
                &packets[0],
            ))
            .await
            .expect("the socket accepts the replayed datagram");
        let mut replayed_frames = 0_usize;
        for _ in 0..6 {
            let events = recipient
                .poll(std::time::Duration::from_millis(80))
                .await
                .expect("recipient polls");
            for event in events {
                if let serein_quic_transport::client::QuicMoqClientEvent::Object(object) = event {
                    let (_, fragment) =
                        serein_core::call_packet::decode_media_object(&object.payload)
                            .expect("a replayed object still carries its declared track");
                    if reassembler
                        .push(fragment, super::call_packet_monotonic_ms())
                        .expect("forwarded fragment stays canonical")
                        .is_some()
                    {
                        replayed_frames += 1;
                    }
                }
            }
        }
        assert_eq!(
            replayed_frames, 0,
            "a replayed media object must not be delivered twice"
        );

        caller.stop();
        recipient.stop();
        dispatcher.abort();
        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }

    /// A call stays up while audio keeps flowing.
    ///
    /// The single-frame test proves one frame can cross. A real call sends a frame every
    /// 20-60 ms for as long as it lasts, and the transport failures that end live calls show
    /// up there: handshake packet number spaces that are never discarded keep probing, the
    /// retransmission buffer fills, and the connection dies minutes in — after the user has
    /// already been told the call is Connected. This drives a stream of real encrypted frames,
    /// each re-keyed with the call's own sequence, through the shipping relay and asserts that
    /// every one of them arrives, in order, and opens.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_sustained_call_keeps_carrying_frames_without_a_transport_stall() {
        use serein_core::call_handshake::{
            CallEphemeralKeys, CallHandshakeRole, CallHandshakeTranscript,
        };
        use serein_core::quic::moqt::RequestResponse;

        let caller_user_id = Uuid::from_u128(0xa01);
        let caller_device_id = Uuid::from_u128(0xa02);
        let recipient_user_id = Uuid::from_u128(0xa03);
        let recipient_device_id = Uuid::from_u128(0xa04);
        let call_id = Uuid::from_u128(0xa05);

        let hub = std::sync::Arc::new(CallHub::default());
        let directory = TestCallMediaDirectory {
            owners: HashMap::from([
                (caller_device_id, caller_user_id),
                (recipient_device_id, recipient_user_id),
            ]),
            roster_authorized: true,
        };
        hub.create_with_id(
            call_id,
            caller_user_id,
            caller_device_id,
            vec![(recipient_user_id, vec![recipient_device_id])],
            MediaMode::Audio,
        )
        .unwrap();
        let invitation = hub.poll(recipient_device_id).unwrap();
        hub.accept_with_intent(call_id, recipient_user_id, recipient_device_id, false)
            .unwrap();

        let caller_ephemeral = CallEphemeralKeys::from_private_bytes([81; 32], [82; 32]).unwrap();
        let recipient_ephemeral =
            CallEphemeralKeys::from_private_bytes([91; 32], [92; 32]).unwrap();
        let (caller_l1, caller_l2) = caller_ephemeral.public_keys();
        let (recipient_l1, recipient_l2) = recipient_ephemeral.public_keys();
        let caller_signing = SigningKey::random(&mut OsRng);
        let recipient_signing = SigningKey::random(&mut OsRng);
        let caller_sec1 = caller_signing.verifying_key().to_encoded_point(false);
        let recipient_sec1 = recipient_signing.verifying_key().to_encoded_point(false);
        let caller_public = test_signing_public_key(&caller_signing);
        let recipient_public = test_signing_public_key(&recipient_signing);
        let relay_nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&invitation[0].relay_nonce_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let setup_epoch = hub.call_epoch(call_id).unwrap();
        let transcript = CallHandshakeTranscript::new(
            *call_id.as_bytes(),
            setup_epoch,
            relay_nonce,
            1,
            *caller_device_id.as_bytes(),
            *caller_l1,
            *caller_l2,
            caller_sec1.as_bytes(),
            *recipient_device_id.as_bytes(),
            *recipient_l1,
            *recipient_l2,
            recipient_sec1.as_bytes(),
        )
        .unwrap();
        let transcript_hash = transcript.hash();
        let caller_inner: p256::ecdsa::Signature =
            caller_signing.sign(&transcript.canonical_bytes());
        let recipient_inner: p256::ecdsa::Signature =
            recipient_signing.sign(&transcript.canonical_bytes());
        let mut caller_established = caller_ephemeral
            .establish(
                CallHandshakeRole::Initiator,
                caller_device_id.as_bytes(),
                &transcript,
                caller_sec1.as_bytes(),
                caller_inner.to_der().as_bytes(),
                recipient_sec1.as_bytes(),
                recipient_inner.to_der().as_bytes(),
            )
            .unwrap();
        let mut recipient_established = recipient_ephemeral
            .establish(
                CallHandshakeRole::Responder,
                recipient_device_id.as_bytes(),
                &transcript,
                caller_sec1.as_bytes(),
                caller_inner.to_der().as_bytes(),
                recipient_sec1.as_bytes(),
                recipient_inner.to_der().as_bytes(),
            )
            .unwrap();
        let send_setup = |sender_user: Uuid,
                          sender_device: Uuid,
                          recipient_device: Uuid,
                          key: &SigningKey,
                          public: &P256PublicJwk,
                          kind: CallControlKind,
                          body: Vec<u8>,
                          nonce_byte: u8| {
            let (recipient_user, route) = hub
                .prejoin_control_route(call_id, sender_user, sender_device, recipient_device)
                .expect("the pair is in setup");
            let nonce = [nonce_byte; 32];
            let wire = signed_test_call_control(
                key,
                kind,
                call_id,
                ControlRoute {
                    membership_epoch: route.membership_epoch,
                    sender_device_id: sender_device,
                    recipient_device_id: recipient_device,
                },
                nonce,
                body,
            );
            assert_eq!(
                validate_call_control_envelope(&wire, call_id, sender_device, route, public),
                Ok(nonce)
            );
            hub.relay_verified_prejoin_control(
                call_id,
                sender_user,
                recipient_user,
                route,
                kind,
                ControlPayload {
                    nonce,
                    payload_b64: URL_SAFE_NO_PAD.encode(&wire),
                },
            )
            .expect("the hub relays a verified setup control")
        };
        // Both sides publish their shares before either signs: the signature covers the
        // complete key set, exactly as the shipping coordinator sequences it.
        send_setup(
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            &caller_signing,
            &caller_public,
            CallControlKind::KeyShare,
            encode_call_setup_body(&CallSetupBody::PublicShares {
                layer1: *caller_l1,
                layer2: *caller_l2,
            })
            .unwrap(),
            11,
        );
        send_setup(
            recipient_user_id,
            recipient_device_id,
            caller_device_id,
            &recipient_signing,
            &recipient_public,
            CallControlKind::KeyShare,
            encode_call_setup_body(&CallSetupBody::PublicShares {
                layer1: *recipient_l1,
                layer2: *recipient_l2,
            })
            .unwrap(),
            12,
        );
        send_setup(
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            &caller_signing,
            &caller_public,
            CallControlKind::KeyShare,
            encode_call_setup_body(&CallSetupBody::TranscriptSignature {
                transcript_hash,
                signature_der: caller_inner.to_der().as_bytes().to_vec(),
            })
            .unwrap(),
            13,
        );
        send_setup(
            recipient_user_id,
            recipient_device_id,
            caller_device_id,
            &recipient_signing,
            &recipient_public,
            CallControlKind::KeyShare,
            encode_call_setup_body(&CallSetupBody::TranscriptSignature {
                transcript_hash,
                signature_der: recipient_inner.to_der().as_bytes().to_vec(),
            })
            .unwrap(),
            14,
        );
        let caller_confirmation = caller_established.make_key_confirmation();
        let recipient_confirmation = recipient_established.make_key_confirmation();
        assert!(caller_established.verify_peer_key_confirmation(&recipient_confirmation));
        assert!(recipient_established.verify_peer_key_confirmation(&caller_confirmation));
        send_setup(
            caller_user_id,
            caller_device_id,
            recipient_device_id,
            &caller_signing,
            &caller_public,
            CallControlKind::KeyConfirmation,
            encode_call_setup_body(&CallSetupBody::KeyConfirmation(
                *caller_confirmation.as_bytes(),
            ))
            .unwrap(),
            15,
        );
        send_setup(
            recipient_user_id,
            recipient_device_id,
            caller_device_id,
            &recipient_signing,
            &recipient_public,
            CallControlKind::KeyConfirmation,
            encode_call_setup_body(&CallSetupBody::KeyConfirmation(
                *recipient_confirmation.as_bytes(),
            ))
            .unwrap(),
            16,
        );
        for (user_id, device_id) in [
            (caller_user_id, caller_device_id),
            (recipient_user_id, recipient_device_id),
        ] {
            let _ = hub.try_complete_authenticated_setup(call_id, user_id, device_id);
        }
        let epoch = hub
            .active_media_call(call_id)
            .expect("the hub carries media")
            .membership_epoch;
        let mut sender = caller_established
            .create_media_session(
                *caller_device_id.as_bytes(),
                *recipient_device_id.as_bytes(),
                0,
                1,
            )
            .unwrap();
        let mut receiver = recipient_established
            .create_media_session(
                *caller_device_id.as_bytes(),
                *recipient_device_id.as_bytes(),
                0,
                1,
            )
            .unwrap();

        let (client_config, server_config) = test_quic_tls_configs();
        let server =
            quic_server::QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), server_config)
                .await
                .unwrap();
        let server_addr = server.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(64);
        let (command_tx, command_rx) = tokio::sync::mpsc::channel(64);
        let server_task = tokio::spawn(server.run(shutdown_rx, event_tx, command_rx));

        let caller_token = URL_SAFE_NO_PAD.encode([0xa1; 32]);
        let recipient_token = URL_SAFE_NO_PAD.encode([0xa2; 32]);
        let pump_commands = command_tx.clone();
        let pump_hub = hub.clone();
        let pump_directory = directory.clone();
        let caller_token_for_pump = caller_token.clone();
        let recipient_token_for_pump = recipient_token.clone();
        let dispatcher = tokio::spawn(async move {
            let mut connections = super::QuicCallConnections::new();
            let mut media_sessions = HashMap::<Vec<u8>, QuicCallMediaSession>::new();
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(10));
            loop {
                tokio::select! {
                    incoming = event_rx.recv() => {
                        let Some(mut event) = incoming else { return };
                        if let Some(token_result) = take_quic_setup_session_token(&mut event) {
                            let Some(token) = token_result else { continue };
                            let token_text = token.as_str().to_owned();
                            let (user_id, device_id) = if token_text == caller_token_for_pump {
                                (caller_user_id, caller_device_id)
                            } else if token_text == recipient_token_for_pump {
                                (recipient_user_id, recipient_device_id)
                            } else {
                                continue;
                            };
                            if pump_commands
                                .send(quic_server::QuicServerCommand::Authenticate {
                                    connection_id: event.connection_id.clone(),
                                    user_id,
                                    device_id,
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                            connections
                                .entry(device_id)
                                .or_insert_with(|| (user_id, HashMap::new()))
                                .1
                                .insert(event.connection_id.clone(), token_text.clone().into_bytes());
                            media_sessions.entry(event.connection_id).or_default();
                            continue;
                        }
                        let (Some(user_id), Some(device_id)) =
                            (event.authenticated_user_id, event.authenticated_device_id)
                        else {
                            continue;
                        };
                        if !connections.get(&device_id).is_some_and(|(bound, sessions)| {
                            *bound == user_id && sessions.contains_key(&event.connection_id)
                        }) {
                            continue;
                        }
                        for control in event.moqt_events {
                            if let quic_moq::MoqtAdapterEvent::Request { stream_id, request } = control {
                                let response = super::authorize_quic_moqt_request(
                                    &pump_hub, &pump_directory, (user_id, device_id),
                                    &event.connection_id, request, &connections, &mut media_sessions,
                                )
                                .await;
                                let _ = pump_commands
                                    .send(quic_server::QuicServerCommand::SendRequestResponse {
                                        connection_id: event.connection_id.clone(), stream_id, response,
                                    })
                                    .await;
                            }
                        }
                        for object in event.object_datagrams {
                            let _ = super::dispatch_quic_moqt_object(
                                &pump_hub, user_id, device_id,
                                &event.connection_id, object, &connections, &mut media_sessions,
                            )
                            .await;
                        }
                        if let Some((_, sessions)) = connections.get(&device_id) {
                            let ids = sessions.keys().cloned().collect::<Vec<_>>();
                            if !deliver_quic_call_hub_events(&pump_hub, device_id, &ids, &pump_commands)
                                .await
                            {
                                return;
                            }
                        }
                    }
                    _ = tick.tick() => {
                        let devices = connections.keys().copied().collect::<Vec<_>>();
                        for device_id in devices {
                            let Some((_, sessions)) = connections.get(&device_id) else { continue };
                            if !super::forward_queued_media_frames(
                                &pump_hub, device_id, sessions, &mut media_sessions, &pump_commands,
                            )
                            .await
                            {
                                return;
                            }
                        }
                    }
                }
            }
        });

        let (caller_result, recipient_result) = tokio::join!(
            start_test_quic_client(
                server_addr,
                client_config.clone(),
                caller_token.clone(),
                caller_device_id,
            ),
            start_test_quic_client(
                server_addr,
                client_config,
                recipient_token.clone(),
                recipient_device_id
            ),
        );
        let caller = caller_result.expect("caller connects");
        let recipient = recipient_result.expect("recipient connects");
        let caller_track = audio_track_name(call_id, epoch, caller_device_id);
        let publish_stream = caller
            .send_request(publish_request(1, caller_track.clone(), 1))
            .await
            .unwrap();
        let subscribe_stream = recipient
            .send_request(subscribe_request(2, caller_track))
            .await
            .unwrap();
        let mut published = false;
        let mut reply_alias = None;
        for _ in 0..40 {
            for event in caller
                .poll(std::time::Duration::from_millis(60))
                .await
                .unwrap()
            {
                if let serein_quic_transport::client::QuicMoqClientEvent::RequestResponse {
                    stream_id,
                    response,
                } = event
                {
                    if stream_id == publish_stream
                        && matches!(response, RequestResponse::PublishOk(_))
                    {
                        published = true;
                    }
                }
            }
            for event in recipient
                .poll(std::time::Duration::from_millis(60))
                .await
                .unwrap()
            {
                if let serein_quic_transport::client::QuicMoqClientEvent::RequestResponse {
                    stream_id,
                    response,
                } = event
                {
                    if stream_id == subscribe_stream {
                        if let RequestResponse::SubscribeOk(ok) = response {
                            reply_alias = Some(ok.track_alias);
                        }
                    }
                }
            }
            if published && reply_alias.is_some() {
                break;
            }
        }
        assert!(
            published && reply_alias.is_some(),
            "the relay authorized both sides"
        );
        let reply_alias = reply_alias.unwrap();

        // A call's media is best-effort by contract: the hub holds a frame for two seconds and
        // then drops it, because audio older than that is worse than silence. So this test does
        // not demand that all 120 frames arrive — it demands what a transport stall would break:
        // frames keep arriving across the whole run, they arrive in order, and the session is
        // still healthy afterwards. A stall shows up as a long silent gap, not as a stray drop.
        // 120 frames at a call-like cadence: enough for several loss detection rounds and
        // several PTO intervals, which is where the handshake spaces used to keep firing.
        const FRAMES: usize = 120;
        let mut delivered = 0usize;
        let mut dropped = 0usize;
        let mut last_delivered_index: Option<usize> = None;
        let mut largest_gap_ms = 0u64;
        let mut last_arrival = std::time::Instant::now();
        let mut reassembler = serein_core::call_packet::CallPacketReassembler::default();
        let mut next_object_id = 0u64;
        for index in 0..FRAMES {
            let mut plaintext = vec![0u8; 320];
            plaintext[..8].copy_from_slice(&(index as u64).to_le_bytes());
            plaintext[8..16].copy_from_slice(&(index as u64 * 7 + 3).to_le_bytes());
            let ciphertext = sender.encrypt(&plaintext).expect("frame encryption");
            let packets =
                serein_core::call_packet::packetize_encrypted_frame(&ciphertext, index as u64)
                    .unwrap();
            for payload in &packets {
                caller
                    .send_object(super::framed_media_object(
                        1,
                        epoch,
                        next_object_id,
                        super::AuthorizedCallTrack {
                            call_id,
                            membership_epoch: epoch,
                            sender_device_id: caller_device_id,
                            media_mode: super::MediaMode::Audio,
                        },
                        payload,
                    ))
                    .await
                    .unwrap_or_else(|error| panic!("frame {index} could not be sent: {error}"));
                next_object_id += 1;
            }
            // Wait at least one poll window for this frame, and keep reading while frames are
            // still arriving. The hub's two-second retention is the only deadline that matters.
            let wait_until = std::time::Instant::now() + std::time::Duration::from_millis(60);
            while std::time::Instant::now() < wait_until {
                for event in recipient
                    .poll(std::time::Duration::from_millis(20))
                    .await
                    .expect("the call must not drop its QUIC session mid-stream")
                {
                    if let serein_quic_transport::client::QuicMoqClientEvent::Object(object) = event
                    {
                        assert_eq!(object.track_alias, reply_alias);
                        if let Some(frame) = reassembler
                            .push(
                                serein_core::call_packet::decode_media_object(&object.payload)
                                    .expect("a delivered object carries its declared track")
                                    .1,
                                super::call_packet_monotonic_ms(),
                            )
                            .expect("forwarded fragment stays canonical")
                        {
                            let opened = receiver
                                .decrypt(&frame)
                                .expect("every frame the relay forwarded must open");
                            assert_eq!(opened.len(), 320);
                            let index_bytes: [u8; 8] = opened[..8].try_into().unwrap();
                            let arrived = u64::from_le_bytes(index_bytes) as usize;
                            // Order is a transport property and must never regress.
                            if let Some(previous) = last_delivered_index {
                                assert!(arrived > previous, "frames must never be reordered");
                            }
                            last_delivered_index = Some(arrived);
                            let gap = last_arrival.elapsed().as_millis() as u64;
                            largest_gap_ms = largest_gap_ms.max(gap);
                            last_arrival = std::time::Instant::now();
                            delivered += 1;
                        }
                    }
                }
            }
            if last_delivered_index != Some(index) {
                dropped += 1;
            }
        }
        // Drain whatever the hub is still holding for us, then judge the run.
        let flush_until = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < flush_until {
            let events = recipient
                .poll(std::time::Duration::from_millis(20))
                .await
                .expect("the session survives the drain");
            if events.is_empty()
                && std::time::Instant::now() > last_arrival + std::time::Duration::from_millis(400)
            {
                break;
            }
            for event in events {
                if let serein_quic_transport::client::QuicMoqClientEvent::Object(object) = event {
                    if let Some(frame) = reassembler
                        .push(
                            serein_core::call_packet::decode_media_object(&object.payload)
                                .expect("a delivered object carries its declared track")
                                .1,
                            super::call_packet_monotonic_ms(),
                        )
                        .expect("forwarded fragment stays canonical")
                    {
                        if receiver.decrypt(&frame).is_ok() {
                            delivered += 1;
                        }
                    }
                }
            }
        }
        // A stalled transport loses everything after the stall; a live one keeps going. Allow a
        // small drop budget for the hub's own two-second retention under a loaded test machine.
        assert!(
            delivered * 100 >= FRAMES * 90,
            "a sustained call delivered only {delivered}/{FRAMES} frames (dropped {dropped}, largest gap {largest_gap_ms} ms)"
        );
        assert!(
            last_delivered_index == Some(FRAMES - 1),
            "the last frame of a sustained call must arrive; it stopped at {:?}",
            last_delivered_index
        );
        assert!(
            largest_gap_ms < 2_000,
            "a {largest_gap_ms} ms silent gap is a transport stall, not a dropped frame"
        );

        // The transport must still be healthy after all of that, not merely not-yet-failed.
        assert!(
            caller.is_session_healthy().await && recipient.is_session_healthy().await,
            "a call that carried 120 frames must still have its QUIC session"
        );

        caller.stop();
        recipient.stop();
        dispatcher.abort();
        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }
}

#[cfg(test)]
mod call_relay_status_tests {
    use super::{health_with_call_relay, CallRelayStatus};

    /// The whole point of the relay report: a caller must never read "ready" and conclude that
    /// calls can connect. Messaging readiness stays true; the relay is named separately.
    #[test]
    fn health_names_a_disabled_relay_instead_of_reporting_a_healthy_service() {
        let relay = CallRelayStatus::disabled("SEREIN_QUIC_LISTEN_ADDR is unset");
        let health = health_with_call_relay(true, true, true, &relay);
        assert_eq!(health["status"], "ready");
        assert_eq!(health["components"]["call_relay"], "unavailable");
        assert_eq!(health["call_relay"]["enabled"], false);
        assert_eq!(
            health["call_relay"]["unavailable_reason"],
            "SEREIN_QUIC_LISTEN_ADDR is unset"
        );
        assert_eq!(health["call_relay"]["protocol"], "quic_moqt_only");
    }

    #[test]
    fn health_reports_the_running_relay_address_and_no_reason() {
        let relay = CallRelayStatus::enabled("0.0.0.0:9443".to_owned());
        let health = health_with_call_relay(true, false, false, &relay);
        assert_eq!(health["components"]["call_relay"], "ready");
        assert_eq!(health["call_relay"]["listen_addr"], "0.0.0.0:9443");
        assert_eq!(health["call_relay"]["enabled"], true);
        assert!(health["call_relay"]["unavailable_reason"].is_null());
        // The relay never substitutes for the rest of readiness.
        assert_eq!(health["components"]["database"], "ready");
        assert_eq!(health["components"]["frontend"], "unavailable");
    }

    /// There is no transport other than QUIC/MOQT, and the API says so in its own words rather
    /// than leaving a reader to assume a fallback exists.
    #[test]
    fn the_relay_report_advertises_no_fallback_transport() {
        let report = CallRelayStatus::enabled("0.0.0.0:9443".to_owned()).as_json();
        assert_eq!(report["protocol"], "quic_moqt_only");
        assert_eq!(report["endpoint_requirement"], "native_quic_moqt_client");
        assert_eq!(report["webtransport"], "unavailable_not_configured");
        // Browser and native dispatcher IDs can never collide or be confused.
        let browser = crate::quic_server::webtransport_dispatch_id(&[7; 8]);
        assert!(crate::quic_server::is_webtransport_dispatch_id(&browser));
        assert!(!crate::quic_server::is_webtransport_dispatch_id(&[7; 8]));
        assert!(!crate::quic_server::is_webtransport_dispatch_id(&[0x57; 8]));
        let text = report.to_string().to_ascii_lowercase();
        for forbidden in ["websocket", "webrtc", "http_relay"] {
            assert!(
                !text.contains(forbidden),
                "the relay report must not imply a {forbidden} fallback"
            );
        }
    }
}

#[cfg(test)]
mod call_relay_endpoint_tests {
    use super::split_host_port;

    #[test]
    fn a_tunnel_endpoint_is_host_and_port_not_the_listen_port() {
        // playit.gg style: another host, and a public port unrelated to the internal one.
        assert_eq!(
            split_host_port("quiet-lake.playit.gg:41234"),
            Some(("quiet-lake.playit.gg", 41234))
        );
        assert_eq!(
            split_host_port("127.0.0.1:41234"),
            Some(("127.0.0.1", 41234))
        );
        assert_eq!(split_host_port("[::1]:41234"), Some(("::1", 41234)));
    }

    #[test]
    fn an_ambiguous_or_missing_port_is_refused_rather_than_guessed() {
        // No port at all: the only safe reading is "misconfigured".
        assert_eq!(split_host_port("quiet-lake.playit.gg"), None);
        // A bare IPv6 literal would otherwise have its last group read as a port.
        assert_eq!(split_host_port("2001:db8::1"), None);
        assert_eq!(split_host_port("host:not-a-port"), None);
        assert_eq!(split_host_port("host:70000"), None);
        assert_eq!(split_host_port(""), None);
    }
}
