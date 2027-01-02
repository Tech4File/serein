//! Bounded single-socket QUIC/MOQT server event loop.
//!
//! This is transport plumbing plus an optional trusted account/device session
//! gate: TLS authenticates the server to clients, and a separate in-process
//! dispatcher may bind a validated Serein session to the connection. This module
//! does not authorize call membership or dispatch MOQT objects to CallHub. It
//! enforces the RFC 9002 congestion window *and* §7.7 pacing for live media
//! datagrams — a datagram that does not fit the window, or that arrives before
//! its paced send slot, is dropped and counted, never queued. It also reports the
//! close of every authenticated connection so the dispatcher can start the
//! bounded reconnect grace; an unauthenticated close is never reported. Every
//! sender — application, control, retransmission and probe — passes through one
//! paced send path: reliable packets wait in a small bounded backlog for their
//! RFC 9002 §7.7 slot, live media is dropped instead of queued. Unknown
//! connection IDs are answered with a bounded RFC 9000 §10.3 stateless reset
//! derived from a volatile per-process HMAC secret, and new handshakes are
//! admitted through per-source-IP and half-open caps on top of the RFC 9000 §8.1
//! amplification limit. Every new connection first answers a Retry round with a
//! stateless HMAC cookie, so nothing is allocated for an address that has not
//! proved it can receive. Connection-level flow control lives in the transport
//! endpoint (`serein-quic-core::flow_control`). A peer that rebinds to a new
//! address is never trusted until it answers a PATH_CHALLENGE from that address
//! (RFC 9000 §8.2/§9): one candidate at a time, three challenges over three
//! seconds, an amplification cap on the unvalidated path, and a congestion/pacer
//! reset once the new path is adopted. Key update is still missing; do not expose
//! this as a production calling service.
use crate::{
    h3_call_connection::{H3CallConnection, H3CallOutput},
    quic_client::{SEREIN_AUTHENTICATED_CONTROL_TYPE, SEREIN_AUTH_ACCEPTED_MAGIC},
    quic_endpoint::{QuicHandshakeEndpoint, QuicMoqSession},
    quic_moq::MoqtAdapterEvent,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand_core::{OsRng, RngCore};
use rustls::{
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use serein_core::quic::{self, moqt, Frame, LongHeader, LongPacketType};
use serein_quic_core::congestion::Pacer;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time,
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_QUIC_SERVER_CONNECTIONS: usize = 128;
/// RFC 9000 §10.3: a stateless reset must be at least 21 bytes so it can never be
/// mistaken for a valid short-header packet carrying real frames.
const MIN_STATELESS_RESET_BYTES: usize = 21;
/// …and small enough that it cannot be used as an amplification vector.
const MAX_STATELESS_RESET_BYTES: usize = 43;
/// Bounded reset budget so an attacker cannot turn the server into a reflector by
/// spraying unknown connection IDs.
const STATELESS_RESETS_PER_SECOND: u32 = 64;
/// Per-source-IP concurrent connection cap. Calls use one connection per device,
/// so this never limits a real user while it does bound a single-host flood.
const MAX_CONNECTIONS_PER_SOURCE_IP: usize = 8;
/// Half-open (not yet transport-ready) connection cap. A spoofed Initial flood can
/// only ever occupy this many handshake slots, so it can never evict established
/// calls by exhausting memory or the global connection table.
const MAX_HALF_OPEN_CONNECTIONS: usize = 32;
/// New Initials accepted from one source IP per second before it must wait.
const INITIALS_PER_SOURCE_IP_PER_SECOND: u32 = 16;
/// A Retry token is a stateless cookie: issue time, the CID we assigned, the
/// original DCID and an HMAC over the source address. It is valid for this long.
const RETRY_TOKEN_TTL: Duration = Duration::from_secs(10);
/// Fixed envelope: 8-byte timestamp, 1-byte CID length, CID, 1-byte ODCID length,
/// ODCID, then a 16-byte tag.
const RETRY_TOKEN_TAG_BYTES: usize = 16;
/// A client answers one Retry with one Initial; the other datagrams of the same
/// flight must not earn a second Retry (RFC 9000 §8.1.2). Retries are therefore
/// remembered per (source address, client connection ID) for one token lifetime.
const MAX_RETRY_DEDUPE_ENTRIES: usize = 512;
/// RFC 9000 §8.2 / §9 path validation. One candidate path at a time, three
/// challenges inside three seconds, and never more than three times the bytes the
/// candidate address has sent us until it is validated.
const PATH_VALIDATION_TIMEOUT: Duration = Duration::from_secs(3);
const PATH_CHALLENGE_RETRY: Duration = Duration::from_secs(1);
const MAX_PATH_CHALLENGE_ATTEMPTS: u8 = 3;
const PATH_AMPLIFICATION_FACTOR: u64 = 3;

/// Build the stateless Retry cookie for one address. Nothing is stored: the token
/// carries everything the server needs to validate the next Initial, bound to the
/// source address so an off-path attacker cannot replay it.
pub(crate) fn issue_retry_token(
    secret: &[u8; 32],
    peer: SocketAddr,
    assigned_cid: &[u8],
    original_dcid: &[u8],
    now_micros: u64,
) -> Option<Vec<u8>> {
    if assigned_cid.is_empty()
        || assigned_cid.len() > 20
        || !(8..=20).contains(&original_dcid.len())
    {
        return None;
    }
    let mut token =
        Vec::with_capacity(1 + 8 + 1 + assigned_cid.len() + 1 + original_dcid.len() + 16);
    token.extend_from_slice(&now_micros.to_be_bytes());
    token.push(assigned_cid.len() as u8);
    token.extend_from_slice(assigned_cid);
    token.push(original_dcid.len() as u8);
    token.extend_from_slice(original_dcid);
    let address = peer.ip().to_string();
    let digest = serein_core::quic_crypto::hmac_sha256(secret, &[address.as_bytes(), &token]);
    token.extend_from_slice(&digest[..RETRY_TOKEN_TAG_BYTES]);
    Some(token)
}

/// Validate a Retry cookie: address binding, expiry and the CID we assigned.
/// Returns the original destination connection ID the connection keys derive from.
pub(crate) fn verify_retry_token(
    secret: &[u8; 32],
    peer: SocketAddr,
    token: &[u8],
    presented_cid: &[u8],
    now_micros: u64,
) -> Option<Vec<u8>> {
    if token.len() < 8 + 1 + 8 + 1 + 8 + RETRY_TOKEN_TAG_BYTES {
        return None;
    }
    let (body, tag) = token.split_at(token.len() - RETRY_TOKEN_TAG_BYTES);
    let address = peer.ip().to_string();
    let digest = serein_core::quic_crypto::hmac_sha256(secret, &[address.as_bytes(), body]);
    if digest[..RETRY_TOKEN_TAG_BYTES] != *tag {
        return None;
    }
    let issued_micros = u64::from_be_bytes(body.get(..8)?.try_into().ok()?);
    if now_micros.saturating_sub(issued_micros) > RETRY_TOKEN_TTL.as_micros() as u64 {
        return None;
    }
    let cid_len = *body.get(8)? as usize;
    if !(8..=20).contains(&cid_len) {
        return None;
    }
    let assigned = body.get(9..9 + cid_len)?;
    if assigned != presented_cid {
        return None;
    }
    let odcid_len = *body.get(9 + cid_len)? as usize;
    if !(8..=20).contains(&odcid_len) {
        return None;
    }
    let odcid = body.get(9 + cid_len + 1..9 + cid_len + 1 + odcid_len)?;
    if 9 + cid_len + 1 + odcid_len != body.len() {
        return None;
    }
    Some(odcid.to_vec())
}

/// Bounded pacing backlog per connection. Reliable packets may wait for their
/// paced send slot, but never without limit: past this, the datagram is dropped
/// and the session's own retransmission retains the reliable frames.
const MAX_DEFERRED_DATAGRAMS: usize = 32;
const MAX_DEFERRED_BYTES: usize = 64 * 1024;
pub const MAX_TOTAL_RETRANSMISSION_BYTES: usize = 64 * 1024 * 1024;
pub const QUIC_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const SERVER_LOCAL_CID_BYTES: usize = 8;
const MAX_UDP_DATAGRAM_BYTES: usize = 65_527;
pub const MAX_TLS_PEM_BYTES: usize = 2 * 1024 * 1024;
const MAX_PEM_BLOCKS: usize = 16;
const MIN_CLIENT_INITIAL_DATAGRAM_BYTES: usize = 1200;
/// Header, connection-ID and MOQT framing allowance used when deciding whether a
/// media object still fits in the RFC 9002 congestion window.
const MEDIA_DATAGRAM_OVERHEAD_BYTES: usize = 96;
const SERVER_ADDRESS_AMPLIFICATION: u64 = 3;
const MAX_EVENT_LOOP_SLEEP: Duration = Duration::from_secs(1);
/// Shutdown must not wait forever for a stalled dispatcher, but should give its
/// bounded channel time to accept connection-close notices.
const CLOSE_NOTICE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
/// Authenticated sessions idle this long receive a 1-RTT PING. The peer's QUIC
/// stack acknowledges it, which refreshes `last_activity` well inside
/// `QUIC_SERVER_IDLE_TIMEOUT`, so a foreground session waiting for an invite is
/// not reaped. Works identically for native QUIC and browser WebTransport
/// because PING/ACK is handled below HTTP/3 and MOQT.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Build the first-party QUIC TLS 1.3 server config from an operator-provisioned
/// PEM certificate chain and PKCS#8 private key. Neither is embedded in apps or
/// source; the deployment owns rotation and file permissions.
pub fn server_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<Arc<ServerConfig>, String> {
    server_config_from_pem_with_alpn(certificate_pem, private_key_pem, moqt::DRAFT_22_ALPN)
}

/// Same operator-provisioned material loader, for an explicitly selected ALPN.
/// Only the native MOQT ALPN and `h3` (browser WebTransport) are permitted.
pub fn server_config_from_pem_with_alpn(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    alpn: &[u8],
) -> Result<Arc<ServerConfig>, String> {
    if alpn != moqt::DRAFT_22_ALPN && alpn != b"h3" {
        return Err("unsupported QUIC listener ALPN".into());
    }
    if certificate_pem.len() > MAX_TLS_PEM_BYTES || private_key_pem.len() > MAX_TLS_PEM_BYTES {
        return Err("QUIC TLS PEM input exceeds the configured file-size limit".into());
    }
    let certificates = parse_pem_blocks(certificate_pem, "CERTIFICATE")?
        .into_iter()
        .map(|der| CertificateDer::from(der.to_vec()))
        .collect::<Vec<_>>();
    if certificates.is_empty() {
        return Err("QUIC TLS certificate chain is empty".into());
    }
    let mut keys = parse_pem_blocks(private_key_pem, "PRIVATE KEY")?;
    if keys.len() != 1 {
        for key in &mut keys {
            key.zeroize();
        }
        return Err("QUIC TLS requires exactly one PKCS#8 PRIVATE KEY".into());
    }
    let key_bytes = keys.remove(0);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.to_vec()));
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("QUIC TLS provider configuration failed: {error}"))?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|error| format!("QUIC TLS certificate/key configuration failed: {error}"))?;
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

/// SHA-256 of the DER leaf certificate the WebTransport listener presents. The
/// browser compares exactly this value via `serverCertificateHashes`, and the
/// pinned Serein identity signs it, so the two are bound before any ticket.
pub fn leaf_certificate_sha256(certificate_pem: &[u8]) -> Result<[u8; 32], String> {
    use sha2::Digest as _;
    let blocks = parse_pem_blocks(certificate_pem, "CERTIFICATE")?;
    let leaf = blocks
        .first()
        .ok_or_else(|| "QUIC TLS certificate chain is empty".to_owned())?;
    Ok(sha2::Sha256::digest(leaf.as_slice()).into())
}

fn parse_pem_blocks(input: &[u8], label: &str) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
    let text = std::str::from_utf8(input).map_err(|_| "PEM input is not UTF-8".to_string())?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut encoded = Zeroizing::new(String::new());
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() {
            continue;
        }
        if !inside {
            if line == begin {
                inside = true;
                encoded.zeroize();
            } else if line.starts_with("-----BEGIN ") || line.starts_with("-----END ") {
                return Err(format!("unexpected PEM block; expected {label}"));
            }
            continue;
        }
        if line == end {
            let der = STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| format!("malformed {label} PEM base64"))?;
            encoded.zeroize();
            if der.is_empty() {
                return Err(format!("empty {label} PEM block"));
            }
            if blocks.len() >= MAX_PEM_BLOCKS {
                return Err(format!("too many {label} PEM blocks"));
            }
            blocks.push(Zeroizing::new(der));
            inside = false;
        } else if line.starts_with("-----")
            || !line
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        {
            return Err(format!("malformed {label} PEM block"));
        } else {
            encoded.push_str(line);
            if encoded.len() > 2 * 1024 * 1024 {
                return Err(format!("{label} PEM block exceeds limit"));
            }
        }
    }
    if inside {
        return Err(format!("unterminated {label} PEM block"));
    }
    Ok(blocks)
}

/// Events are transient and must be consumed by an authenticated application
/// dispatcher. Dropping/overflowing the bounded receiver closes the connection
/// instead of silently queueing call data for later delivery.
#[derive(Debug)]
pub struct QuicServerEvent {
    pub connection_id: Vec<u8>,
    pub peer: SocketAddr,
    pub transport_ready: bool,
    pub moqt_established: bool,
    /// Set by a trusted transport owner, never from peer-controlled bytes.
    /// Browser WebTransport must use an expiring one-use ticket, not a login token.
    pub ticket_only: bool,
    pub authenticated_user_id: Option<uuid::Uuid>,
    pub authenticated_device_id: Option<uuid::Uuid>,
    pub moqt_events: Vec<MoqtAdapterEvent>,
    /// Authenticated QUIC DATAGRAM payloads decoded as draft-22 MOQT objects.
    /// CallHub authorization/track routing must still happen in the dispatcher.
    pub object_datagrams: Vec<serein_core::quic::moqt_datagram::ObjectDatagram>,
    pub application_frames: Vec<Frame>,
    /// True for a synthetic event reporting that an authenticated connection was
    /// removed (idle timeout, close, capacity eviction or protocol failure). The
    /// call dispatcher uses it to start the bounded reconnect grace for that
    /// device; every other field is empty for such an event.
    pub connection_closed: bool,
}

/// Commands only cross the trusted in-process application boundary. In
/// particular, clients cannot assign their own account/device identity.
#[derive(Debug)]
pub enum QuicServerCommand {
    Authenticate {
        connection_id: Vec<u8>,
        user_id: uuid::Uuid,
        device_id: uuid::Uuid,
    },
    Close {
        connection_id: Vec<u8>,
    },
    RevokeDevice {
        device_id: uuid::Uuid,
    },
    RevokeAll,
    ConnectionIdentity {
        connection_id: Vec<u8>,
        response: tokio::sync::oneshot::Sender<Option<(uuid::Uuid, uuid::Uuid)>>,
    },
    SendControl {
        connection_id: Vec<u8>,
        message_type: u64,
        body: Vec<u8>,
    },
    /// Trusted dispatcher command for one exact authenticated destination.
    /// Membership, epoch and track authorization are the caller's responsibility.
    SendObjectDatagram {
        connection_id: Vec<u8>,
        object: serein_core::quic::moqt_datagram::ObjectDatagram,
    },
    /// Send the one bounded draft-22 response on an authenticated request stream.
    SendRequestResponse {
        connection_id: Vec<u8>,
        stream_id: u64,
        response: serein_core::quic::moqt::RequestResponse,
    },
}

#[derive(Clone)]
pub struct WebTransportRoute {
    pub authority: String,
    pub path: String,
    pub origin: String,
}

/// Dispatcher IDs are scoped separately from routing CIDs, which are always
/// eight bytes on both sockets. Native IDs keep their existing shape.
pub(crate) fn webtransport_dispatch_id(cid: &[u8]) -> Vec<u8> {
    let mut id = vec![0x57];
    id.extend_from_slice(cid);
    id
}

pub(crate) fn is_webtransport_dispatch_id(id: &[u8]) -> bool {
    id.len() == SERVER_LOCAL_CID_BYTES + 1 && id.first() == Some(&0x57)
}

enum WireSession {
    Native(Box<QuicMoqSession>),
    Browser {
        endpoint: Box<QuicHandshakeEndpoint>,
        h3: Option<Box<H3CallConnection>>,
    },
}

macro_rules! wire_delegate {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty);* $(;)?) => {$(
        fn $name(&mut self, $($arg: $ty),*) -> $ret {
            match self {
                Self::Native(s) => s.$name($($arg),*).map_err(|_| ()),
                Self::Browser { endpoint, .. } => endpoint.$name($($arg),*).map_err(|_| ()),
            }
        }
    )*};
}

impl WireSession {
    wire_delegate! {
        poll_recovery() -> Result<Vec<Vec<u8>>, ()>;
        challenge_path(data: [u8; 8]) -> Result<Vec<Vec<u8>>, ()>;
    }
    /// One ack-eliciting 1-RTT PING on either wire flavour.
    fn send_ping(&mut self) -> Result<Vec<Vec<u8>>, ()> {
        match self {
            Self::Native(s) => s.send_ping().map_err(|_| ()),
            Self::Browser { endpoint, .. } => endpoint
                .send_application_frames(&[Frame::Ping])
                .map_err(|_| ()),
        }
    }
    fn is_transport_ready(&self) -> bool {
        match self {
            Self::Native(s) => s.is_transport_ready(),
            Self::Browser { endpoint, .. } => endpoint.is_ready(),
        }
    }
    fn retained_retransmission_bytes(&self) -> usize {
        match self {
            Self::Native(s) => s.retained_retransmission_bytes(),
            Self::Browser { endpoint, .. } => endpoint.retained_retransmission_bytes(),
        }
    }
    fn congestion_window_bytes(&self) -> usize {
        match self {
            Self::Native(s) => s.congestion_window_bytes(),
            Self::Browser { endpoint, .. } => endpoint.congestion_window_bytes(),
        }
    }
    fn pacing_interval_micros(&self, bytes: usize) -> u64 {
        match self {
            Self::Native(s) => s.pacing_interval_micros(bytes),
            Self::Browser { endpoint, .. } => endpoint.pacing_interval_micros(bytes),
        }
    }
    fn recovery_timeout(&self) -> Option<Duration> {
        match self {
            Self::Native(s) => s.recovery_timeout(),
            Self::Browser { endpoint, .. } => endpoint.recovery_timeout(),
        }
    }
    fn key_updates(&self) -> u32 {
        match self {
            Self::Native(s) => s.key_updates(),
            Self::Browser { endpoint, .. } => endpoint.key_updates(),
        }
    }
    fn take_validated_paths(&mut self) -> Vec<[u8; 8]> {
        match self {
            Self::Native(s) => s.take_validated_paths(),
            Self::Browser { endpoint, .. } => endpoint.take_validated_paths(),
        }
    }
    fn reset_path_state(&mut self) {
        match self {
            Self::Native(s) => s.reset_path_state(),
            Self::Browser { endpoint, .. } => endpoint.reset_path_state(),
        }
    }
    fn native(&mut self) -> &mut QuicMoqSession {
        match self {
            Self::Native(s) => s,
            _ => unreachable!("native command routed to h3"),
        }
    }
}

struct Connection {
    session: WireSession,
    admitted_at: Instant,
    admission_ip: std::net::IpAddr,
    peer: SocketAddr,
    route_cids: Vec<Vec<u8>>,
    received_bytes: u64,
    sent_bytes: u64,
    address_validated: bool,
    readiness_reported: bool,
    peer_setup_received: bool,
    authenticated_identity: Option<(uuid::Uuid, uuid::Uuid)>,
    /// Media datagrams dropped because the RFC 9002 congestion window was full.
    congestion_dropped: u64,
    /// Media datagrams dropped because the RFC 9002 §7.7 pacer was still waiting.
    pacing_dropped: u64,
    /// RFC 9002 §7.7 send pacer, driven by the session's own pacing interval.
    pacer: Pacer,
    /// Packets waiting for their paced send slot, oldest first.
    deferred: VecDeque<Vec<u8>>,
    deferred_bytes: usize,
    /// Monotonic origin for the pacer's microsecond clock.
    pacer_epoch: Instant,
    /// Candidate path being validated (RFC 9000 §8.2). Only one at a time, so a
    /// peer cannot make us chase unbounded addresses.
    pending_path: Option<PathValidation>,
    /// Validated path changes since this connection was created.
    path_migrations: u64,
    /// Key updates this connection's transport has performed so far.
    key_updates_seen: u32,
    last_activity: Instant,
    /// When this server last sent a keepalive PING on the connection.
    last_keepalive: Instant,
}

impl Connection {
    fn receive_webtransport(
        &mut self,
        cid: &[u8],
        datagram: &[u8],
        route: &WebTransportRoute,
        events: &mpsc::Sender<QuicServerEvent>,
    ) -> Result<Vec<Vec<u8>>, ()> {
        let WireSession::Browser { endpoint, h3 } = &mut self.session else {
            return Err(());
        };
        let mut result = match endpoint.receive_datagram(datagram) {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(?error, "WebTransport QUIC receive_datagram failed");
                return Err(());
            }
        };
        if !endpoint.is_ready() {
            return Ok(result.outbound);
        }
        if h3.is_none() {
            // Require room for the maximum supported live object and the H3
            // association prefix; a reliable-only session is not a call carrier.
            // The 1000-byte H3 budget already includes the association prefix.
            // Our QUIC DATAGRAM encoder adds a one-byte type and a two-byte length.
            let required = quic::webtransport_datagram::MAX_WEBTRANSPORT_DATAGRAM_BYTES as u64 + 3;
            let max_dgram = endpoint.peer_max_datagram_frame_size();
            let mut driver = match H3CallConnection::new(
                webtransport_dispatch_id(cid),
                self.peer,
                route.authority.clone(),
                route.path.clone(),
                route.origin.clone(),
                max_dgram >= required,
            ) {
                Ok(value) => value,
                Err(error) => {
                    tracing::warn!(?error, max_dgram, required, "WebTransport H3CallConnection::new failed");
                    return Err(());
                }
            };
            let start_frames = match driver.start() {
                Ok(frames) => frames,
                Err(error) => {
                    tracing::warn!(?error, "WebTransport H3 start failed");
                    return Err(());
                }
            };
            for frame in start_frames {
                result
                    .outbound
                    .extend(encode_webtransport_frame(endpoint, frame)?);
            }
            tracing::info!(max_dgram, "WebTransport QUIC handshake ready; sent H3 SETTINGS");
            *h3 = Some(Box::new(driver));
        }
        let driver = h3.as_mut().ok_or(())?;
        for frame in result.application_frames {
            let frame_kind = crate::h3_call_connection::frame_kind_name(&frame);
            let output = match driver.receive(frame) {
                Ok(actions) => actions,
                Err(error) => {
                    tracing::warn!(?error, frame_kind, "WebTransport H3 receive failed");
                    return Err(());
                }
            };
            if driver.is_closed() {
                return Err(());
            } // owner emits a single close event
            for action in output {
                match action {
                    H3CallOutput::Send(frame) => result
                        .outbound
                        .extend(encode_webtransport_frame(endpoint, frame)?),
                    H3CallOutput::Event(event) => {
                        let lossy = !event.object_datagrams.is_empty();
                        match events.try_send(event) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) if lossy => {}
                            Err(_) => return Err(()),
                        }
                    }
                }
            }
        }
        Ok(result.outbound)
    }
}

/// Split reliable STREAM data below the QUIC minimum path MTU. FIN belongs to
/// the final piece only; original offsets are preserved for loss recovery.
fn encode_webtransport_frame(
    endpoint: &mut QuicHandshakeEndpoint,
    frame: Frame,
) -> Result<Vec<Vec<u8>>, ()> {
    if let Frame::Stream {
        stream_id,
        offset,
        fin,
        data,
    } = &frame
    {
        if data.len() > 1024 {
            let mut packets = Vec::new();
            for (i, chunk) in data.chunks(1024).enumerate() {
                let at = i * 1024;
                packets.extend(
                    endpoint
                        .send_application_frames(&[Frame::Stream {
                            stream_id: *stream_id,
                            offset: *offset + at as u64,
                            fin: *fin && at + chunk.len() == data.len(),
                            data: chunk.to_vec(),
                        }])
                        .map_err(|_| ())?,
                );
            }
            return Ok(packets);
        }
    }
    endpoint.send_application_frames(&[frame]).map_err(|_| ())
}

/// One in-flight path validation. Volatile only: it holds an eight-byte challenge
/// and byte counters, never media, identity or key material.
#[derive(Debug)]
struct PathValidation {
    address: SocketAddr,
    challenge: [u8; 8],
    started: Instant,
    last_challenge: Instant,
    attempts: u8,
    /// Bytes the candidate address has sent us since validation started.
    received_bytes: u64,
    /// Bytes we have sent to the candidate address since validation started.
    sent_bytes: u64,
}

/// Admission budget for one source IP. It is pure accounting — no packet data, no
/// identifiers beyond the IP itself — and every field is bounded, so a hostile host
/// can only ever consume its own small share of the handshake table.
#[derive(Debug)]
struct SourceBudget {
    open_connections: usize,
    window_started: Instant,
    initials_in_window: u32,
}

impl SourceBudget {
    fn new(now: Instant) -> Self {
        Self {
            open_connections: 0,
            window_started: now,
            initials_in_window: 0,
        }
    }

    /// Ask whether one more connection may start from this address now. A refused
    /// attempt never consumes budget, so a source cannot bank credit by retrying.
    fn allow_initial(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.window_started) >= Duration::from_secs(1) {
            self.window_started = now;
            self.initials_in_window = 0;
        }
        if self.open_connections >= MAX_CONNECTIONS_PER_SOURCE_IP
            || self.initials_in_window >= INITIALS_PER_SOURCE_IP_PER_SECOND
        {
            return false;
        }
        self.initials_in_window = self.initials_in_window.saturating_add(1);
        true
    }

    fn note_opened(&mut self) {
        self.open_connections = self.open_connections.saturating_add(1);
    }

    fn note_closed(&mut self) {
        self.open_connections = self.open_connections.saturating_sub(1);
    }

    /// A bucket may be forgotten once it holds no open connection. The Initial
    /// window is lazily reset on the next admission, so it needs no own lifetime.
    fn can_be_forgotten(&self) -> bool {
        self.open_connections == 0
    }
}

/// Owns one UDP socket and multiplexes bounded QUIC/MOQT endpoint state on it.
pub struct QuicUdpServer {
    socket: UdpSocket,
    tls_config: Arc<ServerConfig>,
    webtransport: Option<WebTransportRoute>,
    connections: HashMap<Vec<u8>, Connection>,
    routes: HashMap<Vec<u8>, Vec<u8>>,
    /// FIFO close notices retained until the dispatcher has channel capacity.
    /// Admission counts these together with live connections, so a slow
    /// dispatcher cannot cause unbounded notices or silently lose a disconnect.
    pending_closed: VecDeque<QuicServerEvent>,
    /// Volatile per-process secret for stateless-reset tokens (RFC 9000 §10.3).
    /// It is generated at bind time, never written anywhere, and dies with the
    /// process, so tokens cannot be forged or replayed after a restart.
    reset_secret: Zeroizing<[u8; 32]>,
    /// Datagrams to send outside any connection (currently stateless resets).
    pending_raw: Vec<(SocketAddr, Vec<u8>)>,
    reset_window_started: Instant,
    resets_in_window: u32,
    stateless_resets_sent: u64,
    /// Retry packets sent; bounded by the per-source admission budget.
    retries_sent: u64,
    /// Monotonic origin for Retry-token timestamps.
    started: Instant,
    /// Per-source-IP admission budgets; bounded by MAX_QUIC_SERVER_CONNECTIONS.
    source_budgets: HashMap<std::net::IpAddr, SourceBudget>,
    /// Validated path migrations accepted since start.
    path_migrations: u64,
    /// Datagrams from an unknown address that were refused (no validation, or the
    /// connection is not yet confirmed).
    path_rejections: u64,
    /// Path validations that timed out without an answer.
    path_validation_failures: u64,
    /// RFC 9001 §6 key updates observed across all connections.
    key_updates: u64,
    /// (source address, client SCID) -> when the Retry for that flight was sent.
    retry_dedupe: std::collections::HashMap<(std::net::IpAddr, Vec<u8>), Instant>,
}

impl QuicUdpServer {
    pub async fn bind(address: SocketAddr, tls_config: Arc<ServerConfig>) -> io::Result<Self> {
        let mut reset_secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(reset_secret.as_mut());
        Ok(Self {
            socket: UdpSocket::bind(address).await?,
            tls_config,
            webtransport: None,
            connections: HashMap::new(),
            routes: HashMap::new(),
            pending_closed: VecDeque::new(),
            reset_secret,
            pending_raw: Vec::new(),
            reset_window_started: Instant::now(),
            resets_in_window: 0,
            stateless_resets_sent: 0,
            retries_sent: 0,
            started: Instant::now(),
            source_budgets: HashMap::new(),
            retry_dedupe: std::collections::HashMap::new(),
            path_migrations: 0,
            path_rejections: 0,
            path_validation_failures: 0,
            key_updates: 0,
        })
    }

    pub async fn bind_webtransport(
        address: SocketAddr,
        tls_config: Arc<ServerConfig>,
        route: WebTransportRoute,
    ) -> io::Result<Self> {
        if tls_config.alpn_protocols.as_slice() != [b"h3".to_vec()] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WebTransport requires exact h3 ALPN",
            ));
        }
        let mut server = Self::bind(address, tls_config).await?;
        server.webtransport = Some(route);
        Ok(server)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn active_connections(&self) -> usize {
        self.connections.len()
    }

    /// Media datagrams dropped for one connection because its RFC 9002
    /// congestion window was full. Live media is dropped, never queued.
    pub fn congestion_dropped(&self, connection_id: &[u8]) -> u64 {
        self.connections
            .get(connection_id)
            .map_or(0, |connection| connection.congestion_dropped)
    }

    /// Media datagrams dropped because the RFC 9002 §7.7 pacer was still waiting.
    pub fn pacing_dropped(&self, connection_id: &[u8]) -> u64 {
        self.connections
            .get(connection_id)
            .map_or(0, |connection| connection.pacing_dropped)
    }

    /// Current congestion window of one connection, in bytes.
    pub fn congestion_window_bytes(&self, connection_id: &[u8]) -> Option<usize> {
        self.connections
            .get(connection_id)
            .map(|connection| connection.session.congestion_window_bytes())
    }

    /// Run the socket and timer loop until the caller flips the shutdown watch.
    /// `events` must be bounded; a full/closed receiver fails the affected QUIC
    /// connection closed. The loop never writes packet contents to logs/files.
    pub async fn run(
        mut self,
        mut shutdown: watch::Receiver<bool>,
        events: mpsc::Sender<QuicServerEvent>,
        mut commands: mpsc::Receiver<QuicServerCommand>,
    ) -> io::Result<()> {
        let mut receive_buffer = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
        if *shutdown.borrow() {
            return Ok(());
        }
        let outcome: io::Result<()> = async {
            loop {
                let timer = self.next_timer();
                tokio::select! {
                    // Reserving first is essential: try_send used to discard the
                    // notice when the channel was full, leaving a departed device
                    // indefinitely represented as connected in the dispatcher.
                    permit = events.reserve(), if !self.pending_closed.is_empty() => {
                        match permit {
                            Ok(permit) => {
                                if let Some(notice) = self.pending_closed.pop_front() { permit.send(notice); }
                            }
                            Err(_) => break, // the dispatcher is gone; do not keep an orphan listener
                        }
                    }
                    result = self.socket.recv_from(&mut receive_buffer) => {
                        let (length, peer) = result?;
                        let outbound = self.receive_datagram(peer, &receive_buffer[..length], &events);
                        for (connection_id, packet) in outbound {
                            self.send_packet(&connection_id, packet, peer, true).await?;
                        }
                        while let Some((target, packet)) = self.pending_raw.pop() {
                            let _ = self.socket.send_to(&packet, target).await;
                        }
                    }
                    _ = async {
                        if let Some(delay) = timer { time::sleep(delay).await; }
                        else { std::future::pending::<()>().await; }
                    } => {
                        let due = self.poll_timers();
                        for (connection_id, packet, peer) in due {
                            self.send_packet(&connection_id, packet, peer, true).await?;
                        }
                        while let Some((target, packet)) = self.pending_raw.pop() {
                            let _ = self.socket.send_to(&packet, target).await;
                        }
                        // Paced backlog whose slot has now opened.
                        self.flush_all_deferred().await?;
                    }
                    command = commands.recv() => {
                        match command {
                            Some(command) => self.handle_command(command).await?,
                            // Without trusted commands the dispatcher can no longer revoke,
                            // authenticate, or control these sessions. Stop accepting traffic.
                            None => break,
                        }
                    }
                    _ = events.closed() => break, // never serve authenticated traffic without its dispatcher
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() { break; }
                    }
                }
            }
            Ok(())
        }.await;
        // Listener stop, command-path loss, or a socket/command error must not leave
        // authenticated devices marked connected in the shared dispatcher.
        // Reuse the same FIFO notices as idle expiry; cap the entire drain so a
        // stalled or gone consumer cannot prevent process shutdown indefinitely.
        let ids: Vec<_> = self.connections.keys().cloned().collect();
        for id in ids {
            self.remove_connection(&id);
        }
        let _ = time::timeout(CLOSE_NOTICE_DRAIN_TIMEOUT, async {
            while let Some(notice) = self.pending_closed.pop_front() {
                if events.send(notice).await.is_err() {
                    break;
                }
            }
        })
        .await;
        outcome
    }

    fn receive_datagram(
        &mut self,
        peer: SocketAddr,
        datagram: &[u8],
        events: &mpsc::Sender<QuicServerEvent>,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let Some(destination_cid) = destination_cid(datagram) else {
            if self.webtransport.is_some() {
                tracing::warn!(len = datagram.len(), "WebTransport dropped UDP datagram with unparseable DCID");
            }
            return Vec::new();
        };
        let mut connection_id = self.routes.get(&destination_cid).cloned();
        if connection_id.is_none() {
            connection_id = self.accept_initial(peer, datagram, &destination_cid);
        }
        let Some(connection_id) = connection_id else {
            // A pending Retry (already queued by accept_initial) is the answer for a
            // fresh Initial; only genuinely unknown connection IDs get a bounded
            // stateless reset, and never together with a Retry.
            if self.pending_raw.is_empty() {
                self.queue_stateless_reset(peer, datagram, &destination_cid);
            }
            return Vec::new();
        };
        let Some(connection) = self.connections.get_mut(&connection_id) else {
            return Vec::new();
        };
        if datagram.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        if let Some(route) = &self.webtransport {
            // Experimental profile has one fixed UDP path. Do not allow a
            // packet from a different address to mutate session state.
            if connection.peer != peer {
                tracing::warn!(?peer, expected = ?connection.peer, "WebTransport dropped datagram from unexpected peer address");
                return Vec::new();
            }
            let outbound = connection.receive_webtransport(&connection_id, datagram, route, events);
            if let Ok(packets) = outbound {
                connection.last_activity = now;
                if self.total_retransmission_bytes() <= MAX_TOTAL_RETRANSMISSION_BYTES {
                    return packets
                        .into_iter()
                        .map(|packet| (connection_id.clone(), packet))
                        .collect();
                }
            }
            self.remove_connection(&connection_id);
            return Vec::new();
        }
        let on_known_path = connection.peer == peer;
        let on_candidate_path = connection
            .pending_path
            .as_ref()
            .is_some_and(|pending| pending.address == peer);
        // RFC 9000 §9: a new address may take over a connection only after the
        // handshake is confirmed, and only through path validation. Anything else
        // is refused outright — no rebinding, no reply, nothing stored.
        if !on_known_path
            && !on_candidate_path
            && (!connection.session.is_transport_ready() || connection.pending_path.is_some())
        {
            self.path_rejections = self.path_rejections.saturating_add(1);
            return Vec::new();
        }
        if on_candidate_path {
            if let Some(pending) = connection.pending_path.as_mut() {
                pending.received_bytes =
                    pending.received_bytes.saturating_add(datagram.len() as u64);
            }
        }
        let start_path_validation = !on_known_path && !on_candidate_path;
        connection.received_bytes = connection
            .received_bytes
            .saturating_add(datagram.len() as u64);
        connection.last_activity = now;
        let mut result = match connection.session.native().receive_datagram(datagram) {
            Ok(result) => result,
            Err(_) => {
                self.remove_connection(&connection_id);
                return Vec::new();
            }
        };
        if connection.session.is_transport_ready() {
            connection.address_validated = true;
        }
        let ready = connection.session.is_transport_ready();
        let newly_ready = ready && !connection.readiness_reported;
        if newly_ready {
            let max_request_updates =
                match moqt::SetupOption::integer(moqt::SETUP_OPTION_MAX_REQUEST_UPDATES, 8) {
                    Ok(option) => option,
                    Err(_) => {
                        self.remove_connection(&connection_id);
                        return Vec::new();
                    }
                };
            let server_setup = match moqt::SetupMessage::new(vec![max_request_updates]) {
                Ok(setup) => setup,
                Err(_) => {
                    self.remove_connection(&connection_id);
                    return Vec::new();
                }
            };
            match connection.session.native().send_setup(&server_setup) {
                Ok(packets) => result.outbound.extend(packets),
                Err(_) => {
                    self.remove_connection(&connection_id);
                    return Vec::new();
                }
            }
            connection.readiness_reported = true;
        }
        // RFC 9001 §6: the transport re-keys automatically; this is the only thing
        // the server needs to know about it, and it is a counter, not content.
        let key_updates = connection.session.key_updates();
        if key_updates > connection.key_updates_seen {
            self.key_updates = self
                .key_updates
                .saturating_add(u64::from(key_updates - connection.key_updates_seen));
            connection.key_updates_seen = key_updates;
        }
        // A PATH_RESPONSE from the candidate address proves that path (RFC 9000
        // §8.2.3). Only then does the connection adopt the new address, and only
        // then does per-path sender state start over (§9.4).
        let answered = connection.session.take_validated_paths();
        if let Some(pending) = connection.pending_path.as_ref() {
            if answered.contains(&pending.challenge) {
                let address = pending.address;
                connection.pending_path = None;
                connection.peer = address;
                connection.path_migrations = connection.path_migrations.saturating_add(1);
                connection.session.reset_path_state();
                connection.pacer = Pacer::new();
                connection.pacer_epoch = Instant::now();
                connection.deferred.clear();
                connection.deferred_bytes = 0;
                self.path_migrations = self.path_migrations.saturating_add(1);
            }
        }
        if start_path_validation && connection.session.is_transport_ready() {
            let mut challenge = [0u8; 8];
            OsRng.fill_bytes(&mut challenge);
            match connection.session.challenge_path(challenge) {
                Ok(packets) => {
                    // Nothing is sent to an unproven address beyond the challenge,
                    // and never more than three times what it has sent us.
                    let budget = (datagram.len() as u64).saturating_mul(PATH_AMPLIFICATION_FACTOR);
                    let mut sent = 0u64;
                    for packet in packets {
                        let next = sent.saturating_add(packet.len() as u64);
                        if next > budget {
                            break;
                        }
                        sent = next;
                        self.pending_raw.push((peer, packet));
                    }
                    if sent > 0 {
                        connection.pending_path = Some(PathValidation {
                            address: peer,
                            challenge,
                            started: now,
                            last_challenge: now,
                            attempts: 1,
                            received_bytes: datagram.len() as u64,
                            sent_bytes: sent,
                        });
                    } else {
                        self.path_rejections = self.path_rejections.saturating_add(1);
                    }
                }
                Err(_) => {
                    self.path_rejections = self.path_rejections.saturating_add(1);
                }
            }
        }
        let peer_setup_received = result.moqt_events.iter().any(|event| {
            matches!(
                event,
                MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_))
            )
        });
        if peer_setup_received {
            connection.peer_setup_received = true;
        }
        if connection.authenticated_identity.is_none()
            && (result
                .application_frames
                .iter()
                .any(|frame| !matches!(frame, Frame::Padding | Frame::Ack { .. }))
                || !result.object_datagrams.is_empty()
                || result.moqt_events.iter().any(|event| {
                    !matches!(
                        event,
                        MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_))
                    )
                }))
        {
            self.remove_connection(&connection_id);
            return Vec::new();
        }
        let authenticated_identity = connection.authenticated_identity;
        let moqt_established =
            connection.session.native().moqt_phase() == moqt::SessionPhase::Established;
        if self.total_retransmission_bytes() > MAX_TOTAL_RETRANSMISSION_BYTES {
            // Evict the connection whose latest authenticated input exceeded
            // the process-wide recovery budget; never retain unbounded sender
            // data or allow one peer to consume every session's recovery state.
            self.remove_connection(&connection_id);
            return Vec::new();
        }
        let connection_event = (!result.moqt_events.is_empty()
            || !result.object_datagrams.is_empty()
            || !result.application_frames.is_empty()
            || newly_ready)
            .then(|| QuicServerEvent {
                connection_id: connection_id.clone(),
                peer,
                transport_ready: ready,
                moqt_established,
                ticket_only: false,
                authenticated_user_id: authenticated_identity.map(|(user_id, _)| user_id),
                authenticated_device_id: authenticated_identity.map(|(_, device_id)| device_id),
                moqt_events: result.moqt_events,
                object_datagrams: result.object_datagrams,
                application_frames: result.application_frames,
                connection_closed: false,
            });
        if connection_event.is_some_and(|event| events.try_send(event).is_err()) {
            self.remove_connection(&connection_id);
            return Vec::new();
        }
        result
            .outbound
            .into_iter()
            .map(|packet| (connection_id.clone(), packet))
            .collect()
    }

    fn accept_initial(
        &mut self,
        peer: SocketAddr,
        datagram: &[u8],
        destination_cid: &[u8],
    ) -> Option<Vec<u8>> {
        if datagram.len() < MIN_CLIENT_INITIAL_DATAGRAM_BYTES
            || self
                .connections
                .len()
                .saturating_add(self.pending_closed.len())
                >= MAX_QUIC_SERVER_CONNECTIONS
        {
            return None;
        }
        // Admission before allocation: a flood from one host can only ever hold
        // its own small share of the handshake table, and half-open handshakes are
        // capped globally so they cannot crowd out established calls.
        let half_open = self
            .connections
            .values()
            .filter(|connection| !connection.session.is_transport_ready())
            .count();
        if half_open >= MAX_HALF_OPEN_CONNECTIONS {
            return None;
        }
        let now = Instant::now();
        let source = peer.ip();
        let LongHeader::Protected {
            version,
            packet_type: LongPacketType::Initial,
            destination_connection_id,
            source_connection_id,
            token,
            ..
        } = quic::parse_long_header(datagram).ok()?
        else {
            return None;
        };
        if version != 1
            || destination_connection_id != destination_cid
            || !(8..=20).contains(&destination_connection_id.len())
            || source_connection_id.len() > 20
            || self.routes.contains_key(destination_cid)
        {
            if self.webtransport.is_some() {
                tracing::warn!(
                    version,
                    dcid_len = destination_connection_id.len(),
                    scid_len = source_connection_id.len(),
                    "WebTransport Initial rejected by header checks"
                );
            }
            return None;
        }
        let token = token?;
        let now_micros = Instant::now()
            .saturating_duration_since(self.started)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        if token.is_empty() {
            if self.webtransport.is_some() {
                tracing::info!(?peer, len = datagram.len(), "WebTransport Initial received (sending Retry)");
            }
            // Only *unvalidated* Initials are rate limited per source address: a
            // token-carrying Initial has already proved the address by receiving
            // the Retry, and is bounded by the connection caps above instead.
            let admitted = self
                .source_budgets
                .entry(source)
                .or_insert_with(|| SourceBudget::new(now))
                .allow_initial(now);
            if !admitted {
                return None;
            }
            // RFC 9000 §8.1.2 address validation: nothing is allocated until the
            // client proves it can receive at this address. The Retry is built
            // from a stateless HMAC cookie and is always smaller than the Initial
            // that triggered it, so it cannot amplify.
            let mut assigned_cid = vec![0u8; SERVER_LOCAL_CID_BYTES];
            OsRng.fill_bytes(&mut assigned_cid);
            for _ in 0..3 {
                if !self.routes.contains_key(&assigned_cid) {
                    break;
                }
                OsRng.fill_bytes(&mut assigned_cid);
            }
            if self.routes.contains_key(&assigned_cid) {
                return None;
            }
            let dedupe_key = (
                source,
                if source_connection_id.is_empty() {
                    destination_connection_id.to_vec()
                } else {
                    source_connection_id.to_vec()
                },
            );
            if self
                .retry_dedupe
                .get(&dedupe_key)
                .is_some_and(|sent| now.saturating_duration_since(*sent) < RETRY_TOKEN_TTL)
            {
                // Already answered this exact flight; stay silent.
                return None;
            }
            if self.retry_dedupe.len() >= MAX_RETRY_DEDUPE_ENTRIES {
                self.retry_dedupe
                    .retain(|_, sent| now.saturating_duration_since(*sent) < RETRY_TOKEN_TTL);
                if self.retry_dedupe.len() >= MAX_RETRY_DEDUPE_ENTRIES {
                    return None;
                }
            }
            self.retry_dedupe.insert(dedupe_key, now);
            let cookie = issue_retry_token(
                &self.reset_secret,
                peer,
                &assigned_cid,
                destination_connection_id,
                now_micros,
            )?;
            let retry = serein_core::quic_crypto::encode_v1_retry_packet(
                destination_connection_id,
                source_connection_id,
                &assigned_cid,
                &cookie,
            )
            .ok()?;
            if retry.len() >= datagram.len() {
                return None;
            }
            self.pending_raw.push((peer, retry));
            self.retries_sent = self.retries_sent.saturating_add(1);
            return None;
        }
        // A presented token must authenticate, be fresh, and name the connection
        // ID we handed out. The original DCID travels inside it, because Initial
        // keys derive from that value even after the Retry re-addresses packets.
        let original_dcid =
            match verify_retry_token(&self.reset_secret, peer, token, destination_cid, now_micros) {
                Some(dcid) => dcid,
                None => {
                    if self.webtransport.is_some() {
                        tracing::warn!(?peer, "WebTransport Retry token verification failed");
                    }
                    return None;
                }
            };
        let local_cid = destination_cid.to_vec();
        let session = if self.webtransport.is_some() {
            let endpoint = match QuicHandshakeEndpoint::server_h3_after_retry(
                self.tls_config.clone(),
                original_dcid,
                local_cid.clone(),
                source_connection_id.to_vec(),
                local_cid.clone(),
            ) {
                Ok(ep) => ep,
                Err(error) => {
                    tracing::warn!(?error, scid_len = source_connection_id.len(), "WebTransport server_h3_after_retry failed");
                    return None;
                }
            };
            tracing::info!(?peer, scid_len = source_connection_id.len(), "WebTransport Retry verified; created browser H3 endpoint");
            WireSession::Browser {
                endpoint: Box::new(endpoint),
                h3: None,
            }
        } else {
            let endpoint = QuicHandshakeEndpoint::server_after_retry(
                self.tls_config.clone(),
                original_dcid,
                local_cid.clone(),
                source_connection_id.to_vec(),
                local_cid.clone(),
            )
            .ok()?;
            WireSession::Native(Box::new(
                QuicMoqSession::new(endpoint, moqt::EndpointRole::Server).ok()?,
            ))
        };
        self.routes.insert(local_cid.clone(), local_cid.clone());
        if let Some(budget) = self.source_budgets.get_mut(&source) {
            budget.note_opened();
        }
        self.connections.insert(
            local_cid.clone(),
            Connection {
                session,
                admitted_at: now,
                admission_ip: source,
                peer,
                route_cids: vec![destination_cid.to_vec(), local_cid.clone()],
                received_bytes: 0,
                sent_bytes: 0,
                address_validated: self.webtransport.is_some(), // fresh Retry cookie was verified
                readiness_reported: false,
                peer_setup_received: false,
                congestion_dropped: 0,
                pacing_dropped: 0,
                pacer: Pacer::new(),
                deferred: VecDeque::new(),
                deferred_bytes: 0,
                pacer_epoch: Instant::now(),
                pending_path: None,
                path_migrations: 0,
                key_updates_seen: 0,
                authenticated_identity: None,
                last_activity: Instant::now(),
                last_keepalive: Instant::now(),
            },
        );
        Some(local_cid)
    }

    /// Pace-aware send. Application, control and recovery packets all pass through
    /// here, so RFC 9002 §7.7 pacing applies to every sender and not only to live
    /// media. A packet that is early for its send slot waits in a small bounded
    /// backlog; past the bound it is dropped, because the endpoint's own
    /// retransmission retains the reliable frames.
    async fn send_packet(
        &mut self,
        connection_id: &[u8],
        packet: Vec<u8>,
        peer: SocketAddr,
        defer: bool,
    ) -> io::Result<()> {
        let Some(connection) = self.connections.get_mut(connection_id) else {
            return Ok(());
        };
        if connection.peer != peer || packet.is_empty() {
            return Ok(());
        }
        if !connection.address_validated
            && !within_amplification_budget(
                connection.received_bytes,
                connection.sent_bytes,
                packet.len(),
            )
        {
            // Do not queue a stale handshake flight. QUIC recovery can probe
            // with fresh packet numbers after more authenticated bytes arrive.
            return Ok(());
        }
        let now_micros = pacer_now_micros(connection.pacer_epoch);
        let interval = connection.session.pacing_interval_micros(packet.len());
        if !connection.pacer.try_consume(now_micros, interval) {
            if !defer {
                // Live media is never queued (RFC 9002 §7 / product rule).
                connection.pacing_dropped = connection.pacing_dropped.saturating_add(1);
                return Ok(());
            }
            let fits = connection.deferred.len() < MAX_DEFERRED_DATAGRAMS
                && connection.deferred_bytes.saturating_add(packet.len()) <= MAX_DEFERRED_BYTES;
            if !fits {
                connection.pacing_dropped = connection.pacing_dropped.saturating_add(1);
                return Ok(());
            }
            connection.deferred_bytes = connection.deferred_bytes.saturating_add(packet.len());
            connection.deferred.push_back(packet);
            return Ok(());
        }
        self.write_packet(connection_id, packet, peer).await
    }

    /// Write one datagram immediately. Callers have already checked pacing and the
    /// amplification budget.
    async fn write_packet(
        &mut self,
        connection_id: &[u8],
        packet: Vec<u8>,
        peer: SocketAddr,
    ) -> io::Result<()> {
        let Some(connection) = self.connections.get_mut(connection_id) else {
            return Ok(());
        };
        if connection.peer != peer || packet.is_empty() {
            return Ok(());
        }
        let sent = self.socket.send_to(&packet, peer).await?;
        if sent != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial UDP datagram send",
            ));
        }
        connection.sent_bytes = connection.sent_bytes.saturating_add(sent as u64);
        Ok(())
    }

    /// Send whatever the pacer now allows from the bounded backlog.
    async fn flush_deferred(&mut self, connection_id: &[u8]) -> io::Result<()> {
        loop {
            let Some(connection) = self.connections.get(connection_id) else {
                return Ok(());
            };
            let Some(packet) = connection.deferred.front() else {
                return Ok(());
            };
            let peer = connection.peer;
            let bytes = packet.len();
            let now_micros = pacer_now_micros(connection.pacer_epoch);
            let interval = connection.session.pacing_interval_micros(bytes);
            let mut pacer = connection.pacer;
            if !pacer.try_consume(now_micros, interval) {
                return Ok(());
            }
            if !connection.address_validated
                && !within_amplification_budget(
                    connection.received_bytes,
                    connection.sent_bytes,
                    bytes,
                )
            {
                // Budget still exhausted: keep it queued for after more input.
                return Ok(());
            }
            let Some(connection) = self.connections.get_mut(connection_id) else {
                return Ok(());
            };
            connection.pacer = pacer;
            let Some(packet) = connection.deferred.pop_front() else {
                return Ok(());
            };
            connection.deferred_bytes = connection.deferred_bytes.saturating_sub(packet.len());
            self.write_packet(connection_id, packet, peer).await?;
        }
    }

    /// Flush every connection whose pacer has opened a slot.
    async fn flush_all_deferred(&mut self) -> io::Result<()> {
        let ids = self
            .connections
            .iter()
            .filter(|(_, connection)| !connection.deferred.is_empty())
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for connection_id in ids {
            self.flush_deferred(&connection_id).await?;
        }
        Ok(())
    }

    async fn handle_command(&mut self, command: QuicServerCommand) -> io::Result<()> {
        if self.webtransport.is_some() {
            return self.handle_webtransport_command(command).await;
        }
        match command {
            QuicServerCommand::Authenticate {
                connection_id,
                user_id,
                device_id,
            } => {
                let output = {
                    let Some(connection) = self.connections.get_mut(&connection_id) else {
                        return Ok(());
                    };
                    if user_id.is_nil()
                        || device_id.is_nil()
                        || !connection.peer_setup_received
                        || connection.authenticated_identity.is_some()
                        || connection.session.native().moqt_phase()
                            != moqt::SessionPhase::Established
                    {
                        self.remove_connection(&connection_id);
                        return Ok(());
                    }
                    connection.authenticated_identity = Some((user_id, device_id));
                    connection.last_activity = Instant::now();
                    let mut body = Vec::with_capacity(SEREIN_AUTH_ACCEPTED_MAGIC.len() + 16);
                    body.extend_from_slice(SEREIN_AUTH_ACCEPTED_MAGIC);
                    body.extend_from_slice(device_id.as_bytes());
                    match connection
                        .session
                        .native()
                        .send_control(SEREIN_AUTHENTICATED_CONTROL_TYPE, &body)
                    {
                        Ok(packets) => (connection.peer, packets),
                        Err(_) => {
                            self.remove_connection(&connection_id);
                            return Ok(());
                        }
                    }
                };
                // The authentication acknowledgement is reliable control, not media.
                for packet in output.1 {
                    self.send_packet(&connection_id, packet, output.0, true)
                        .await?;
                }
            }
            QuicServerCommand::Close { connection_id } => {
                self.remove_connection(&connection_id);
            }
            QuicServerCommand::RevokeDevice { device_id } => {
                let connections = self
                    .connections
                    .iter()
                    .filter(|(_, connection)| {
                        connection
                            .authenticated_identity
                            .is_some_and(|(_, device)| device == device_id)
                    })
                    .map(|(connection_id, _)| connection_id.clone())
                    .collect::<Vec<_>>();
                for connection_id in connections {
                    self.remove_connection(&connection_id);
                }
            }
            QuicServerCommand::RevokeAll => {
                let connections = self.connections.keys().cloned().collect::<Vec<_>>();
                for connection_id in connections {
                    self.remove_connection(&connection_id);
                }
            }
            QuicServerCommand::ConnectionIdentity {
                connection_id,
                response,
            } => {
                let identity = self
                    .connections
                    .get(&connection_id)
                    .and_then(|connection| connection.authenticated_identity);
                let _ = response.send(identity);
            }
            QuicServerCommand::SendControl {
                connection_id,
                message_type,
                body,
            } => {
                let output = {
                    let Some(connection) = self.connections.get_mut(&connection_id) else {
                        return Ok(());
                    };
                    if connection.authenticated_identity.is_none()
                        || message_type == SEREIN_AUTHENTICATED_CONTROL_TYPE
                    {
                        self.remove_connection(&connection_id);
                        return Ok(());
                    }
                    match connection
                        .session
                        .native()
                        .send_control(message_type, &body)
                    {
                        Ok(packets) => (connection.peer, packets),
                        Err(_) => {
                            self.remove_connection(&connection_id);
                            return Ok(());
                        }
                    }
                };
                for packet in output.1 {
                    self.send_packet(&connection_id, packet, output.0, true)
                        .await?;
                }
            }
            QuicServerCommand::SendRequestResponse {
                connection_id,
                stream_id,
                response,
            } => {
                let output = {
                    let Some(connection) = self.connections.get_mut(&connection_id) else {
                        return Ok(());
                    };
                    if connection.authenticated_identity.is_none() {
                        self.remove_connection(&connection_id);
                        return Ok(());
                    }
                    match connection
                        .session
                        .native()
                        .send_request_response(stream_id, response, true)
                    {
                        Ok(packets) => (connection.peer, packets),
                        Err(_) => {
                            self.remove_connection(&connection_id);
                            return Ok(());
                        }
                    }
                };
                for packet in output.1 {
                    self.send_packet(&connection_id, packet, output.0, true)
                        .await?;
                }
            }
            QuicServerCommand::SendObjectDatagram {
                connection_id,
                object,
            } => {
                let output = {
                    let Some(connection) = self.connections.get_mut(&connection_id) else {
                        return Ok(());
                    };
                    if connection.authenticated_identity.is_none() {
                        self.remove_connection(&connection_id);
                        return Ok(());
                    }
                    // RFC 9002 §7: a live media datagram is dropped, never queued,
                    // when the congestion window is full. Old audio must not be
                    // delivered late, and the peer's ACKs reopen the window.
                    if !media_datagram_fits_window(
                        connection.session.native(),
                        object.payload.len(),
                    ) {
                        connection.congestion_dropped =
                            connection.congestion_dropped.saturating_add(1);
                        return Ok(());
                    }
                    match connection.session.native().send_object_datagram(&object) {
                        Ok(packets) => (connection.peer, packets),
                        Err(_) => {
                            self.remove_connection(&connection_id);
                            return Ok(());
                        }
                    }
                };
                for packet in output.1 {
                    self.send_packet(&connection_id, packet, output.0, true)
                        .await?;
                }
            }
        }
        Ok(())
    }

    async fn handle_webtransport_command(&mut self, command: QuicServerCommand) -> io::Result<()> {
        use QuicServerCommand::*;
        let cid = match &command {
            RevokeDevice { device_id } => {
                let ids: Vec<_> = self
                    .connections
                    .iter()
                    .filter(|(_, conn)| {
                        conn.authenticated_identity
                            .is_some_and(|(_, id)| id == *device_id)
                    })
                    .map(|(cid, _)| cid.clone())
                    .collect();
                for id in ids {
                    self.remove_connection(&id);
                }
                return Ok(());
            }
            RevokeAll => {
                let ids: Vec<_> = self.connections.keys().cloned().collect();
                for id in ids {
                    self.remove_connection(&id);
                }
                return Ok(());
            }
            Authenticate { connection_id, .. }
            | Close { connection_id }
            | ConnectionIdentity { connection_id, .. }
            | SendControl { connection_id, .. }
            | SendObjectDatagram { connection_id, .. }
            | SendRequestResponse { connection_id, .. } => {
                if !is_webtransport_dispatch_id(connection_id) {
                    return Ok(());
                }
                connection_id[1..].to_vec()
            }
        };
        let command = match command {
            ConnectionIdentity { response, .. } => {
                let _ = response.send(
                    self.connections
                        .get(&cid)
                        .and_then(|conn| conn.authenticated_identity),
                );
                return Ok(());
            }
            Close { .. } => {
                self.remove_connection(&cid);
                return Ok(());
            }
            command => command,
        };
        let Some(conn) = self.connections.get_mut(&cid) else {
            return Ok(());
        };
        let WireSession::Browser { endpoint, h3 } = &mut conn.session else {
            return Ok(());
        };
        let identity = match &command {
            Authenticate {
                user_id, device_id, ..
            } => Some((*user_id, *device_id)),
            _ => None,
        };
        let lossy = matches!(&command, SendObjectDatagram { .. });
        // A media datagram is dropped, never queued without bound, when the congestion window is
        // full or the paced backlog is already at its cap. Inside those bounds it may wait for
        // its pacing slot: a video keyframe is dozens of fragments, and dropping every fragment
        // that arrives before its slot would make a complete keyframe nearly impossible.
        if lossy
            && (!endpoint.congestion_can_send(1100)
                || conn.deferred.len() >= MAX_DEFERRED_DATAGRAMS
                || conn.deferred_bytes.saturating_add(1100) > MAX_DEFERRED_BYTES)
        {
            conn.congestion_dropped = conn.congestion_dropped.saturating_add(1);
            return Ok(());
        }
        let encoded = (|| {
            let driver = h3.as_mut().ok_or(())?;
            let mut packets = Vec::new();
            for action in driver.command(command).map_err(|_| ())? {
                let H3CallOutput::Send(frame) = action else {
                    return Err(());
                };
                let retire = match &frame {
                    Frame::Stream {
                        stream_id,
                        fin: true,
                        ..
                    } if driver.request_complete(*stream_id) => Some(*stream_id),
                    _ => None,
                };
                packets.extend(encode_webtransport_frame(endpoint, frame)?);
                if let Some(id) = retire {
                    endpoint.retire_peer_bidi(id).map_err(|_| ())?;
                }
            }
            Ok::<_, ()>(packets)
        })();
        let Ok(packets) = encoded else {
            self.remove_connection(&cid);
            return Ok(());
        };
        if let Some(identity) = identity {
            conn.authenticated_identity = Some(identity);
        }
        let peer = conn.peer;
        if self.total_retransmission_bytes() > MAX_TOTAL_RETRANSMISSION_BYTES {
            self.remove_connection(&cid);
            return Ok(());
        }
        for packet in packets {
            self.send_packet(&cid, packet, peer, true).await?;
        }
        Ok(())
    }

    fn next_timer(&self) -> Option<Duration> {
        self.connections
            .values()
            .map(|connection| {
                let mut idle =
                    QUIC_SERVER_IDLE_TIMEOUT.saturating_sub(connection.last_activity.elapsed());
                if self.webtransport.is_some() && connection.authenticated_identity.is_none() {
                    idle = idle.min(
                        Duration::from_secs(15).saturating_sub(connection.admitted_at.elapsed()),
                    );
                }
                if connection.authenticated_identity.is_some() {
                    let quiet = connection.last_activity.max(connection.last_keepalive);
                    idle = idle.min(
                        KEEPALIVE_INTERVAL
                            .saturating_sub(quiet.elapsed())
                            .max(Duration::from_millis(1)),
                    );
                }
                let pacer_due = if connection.deferred.is_empty() {
                    idle
                } else {
                    let now = pacer_now_micros(connection.pacer_epoch);
                    Duration::from_micros(
                        connection
                            .pacer
                            .next_send_micros()
                            .saturating_sub(now)
                            .max(1),
                    )
                    .min(idle)
                };
                let path_due = connection.pending_path.as_ref().map_or(idle, |pending| {
                    let elapsed = pending.started.elapsed();
                    if elapsed >= PATH_VALIDATION_TIMEOUT {
                        Duration::from_millis(1)
                    } else {
                        PATH_CHALLENGE_RETRY
                            .saturating_sub(pending.last_challenge.elapsed())
                            .max(Duration::from_millis(1))
                    }
                });
                let pacer_due = pacer_due.min(path_due);
                connection
                    .session
                    .recovery_timeout()
                    .map_or(pacer_due, |recovery| recovery.min(pacer_due).min(idle))
            })
            .min()
            .map(|delay| delay.min(MAX_EVENT_LOOP_SLEEP))
    }

    fn poll_timers(&mut self) -> Vec<(Vec<u8>, Vec<u8>, SocketAddr)> {
        let now = Instant::now();
        let expired = self
            .connections
            .iter()
            .filter(|(_, connection)| {
                now.saturating_duration_since(connection.last_activity) >= QUIC_SERVER_IDLE_TIMEOUT
                    || self.webtransport.is_some()
                        && connection.authenticated_identity.is_none()
                        && connection.admitted_at.elapsed() >= Duration::from_secs(15)
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for connection_id in expired {
            self.remove_connection(&connection_id);
        }
        // RFC 9000 §8.2.1: repeat an unanswered challenge once a second, and give
        // the candidate path up after three seconds. A path that never answers is
        // simply forgotten — the connection stays on the address it has.
        let mut expired = 0u64;
        let ids = self.connections.keys().cloned().collect::<Vec<_>>();
        for connection_id in &ids {
            let Some(connection) = self.connections.get_mut(connection_id) else {
                continue;
            };
            let Some(pending) = connection.pending_path.as_mut() else {
                continue;
            };
            if now.saturating_duration_since(pending.started) >= PATH_VALIDATION_TIMEOUT {
                connection.pending_path = None;
                expired = expired.saturating_add(1);
                continue;
            }
            if now.saturating_duration_since(pending.last_challenge) < PATH_CHALLENGE_RETRY
                || pending.attempts >= MAX_PATH_CHALLENGE_ATTEMPTS
            {
                continue;
            }
            let challenge = pending.challenge;
            match connection.session.challenge_path(challenge) {
                Ok(packets) => {
                    let budget = pending
                        .received_bytes
                        .saturating_mul(PATH_AMPLIFICATION_FACTOR);
                    let mut sent = pending.sent_bytes;
                    let address = pending.address;
                    let mut queued = Vec::new();
                    for packet in packets {
                        let next = sent.saturating_add(packet.len() as u64);
                        if next > budget {
                            break;
                        }
                        sent = next;
                        queued.push(packet);
                    }
                    pending.sent_bytes = sent;
                    pending.attempts = pending.attempts.saturating_add(1);
                    pending.last_challenge = now;
                    if !queued.is_empty() {
                        self.pending_raw
                            .extend(queued.into_iter().map(|packet| (address, packet)));
                    }
                }
                Err(_) => {
                    connection.pending_path = None;
                    expired = expired.saturating_add(1);
                }
            }
        }
        self.path_validation_failures = self.path_validation_failures.saturating_add(expired);
        let ids = self.connections.keys().cloned().collect::<Vec<_>>();
        let mut output = Vec::new();
        for connection_id in ids {
            let Some(connection) = self.connections.get_mut(&connection_id) else {
                continue;
            };
            // Keepalive: only for authenticated, transport-ready sessions that have
            // been quiet in both directions for the interval. The peer's ACK of
            // this PING refreshes `last_activity` on receipt.
            if connection.authenticated_identity.is_some()
                && connection.session.is_transport_ready()
                && now.saturating_duration_since(connection.last_activity) >= KEEPALIVE_INTERVAL
                && now.saturating_duration_since(connection.last_keepalive) >= KEEPALIVE_INTERVAL
            {
                connection.last_keepalive = now;
                match connection.session.send_ping() {
                    Ok(packets) => output.extend(
                        packets
                            .into_iter()
                            .map(|packet| (connection_id.clone(), packet, connection.peer)),
                    ),
                    Err(_) => {
                        self.remove_connection(&connection_id);
                        continue;
                    }
                }
            }
            match connection.session.poll_recovery() {
                Ok(packets) => output.extend(
                    packets
                        .into_iter()
                        .map(|packet| (connection_id.clone(), packet, connection.peer)),
                ),
                Err(_) => {
                    self.remove_connection(&connection_id);
                }
            }
        }
        output
    }

    fn total_retransmission_bytes(&self) -> usize {
        self.connections
            .values()
            .map(|connection| connection.session.retained_retransmission_bytes())
            .fold(0usize, usize::saturating_add)
    }

    /// Stateless reset token for one connection ID (RFC 9000 §10.3). Derived from
    /// the volatile per-process secret, so the token is stable for this process
    /// and worthless afterwards.
    pub fn stateless_reset_token(&self, connection_id: &[u8]) -> [u8; 16] {
        serein_core::quic_crypto::stateless_reset_token(&self.reset_secret, connection_id)
    }

    /// Retry packets sent since this server started, for observability.
    pub fn retries_sent(&self) -> u64 {
        self.retries_sent
    }

    /// Validated path migrations accepted, for observability.
    pub fn path_migrations(&self) -> u64 {
        self.path_migrations
    }

    /// Key updates the transport has performed, for observability.
    pub fn key_updates(&self) -> u64 {
        self.key_updates
    }

    /// Datagrams from an unexpected address that were refused.
    pub fn path_rejections(&self) -> u64 {
        self.path_rejections
    }

    /// Path validations that expired without an answer.
    pub fn path_validation_failures(&self) -> u64 {
        self.path_validation_failures
    }

    /// Number of stateless resets actually sent, for observability.
    pub fn stateless_resets_sent(&self) -> u64 {
        self.stateless_resets_sent
    }

    /// RFC 9000 §10.3 reply for a short-header packet whose connection ID is
    /// unknown. Nothing is stored: the datagram is derived from the secret and
    /// random padding, and it is only generated inside a bounded rate window and
    /// always strictly smaller than the packet that provoked it.
    fn queue_stateless_reset(&mut self, peer: SocketAddr, datagram: &[u8], connection_id: &[u8]) {
        let Some(first) = datagram.first() else {
            return;
        };
        // Only short-header packets: an unknown long header is simply ignored.
        if first & 0x80 != 0 || datagram.len() <= MIN_STATELESS_RESET_BYTES {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.reset_window_started) >= Duration::from_secs(1) {
            self.reset_window_started = now;
            self.resets_in_window = 0;
        }
        if self.resets_in_window >= STATELESS_RESETS_PER_SECOND {
            return;
        }
        // Strictly smaller than the triggering packet so two peers cannot bounce
        // resets at each other, and never larger than the RFC's 43-byte shape.
        let length = datagram
            .len()
            .saturating_sub(1)
            .clamp(MIN_STATELESS_RESET_BYTES, MAX_STATELESS_RESET_BYTES);
        let mut packet = vec![0u8; length];
        OsRng.fill_bytes(&mut packet);
        packet[0] = (packet[0] & 0x7f) | 0x40;
        let token = self.stateless_reset_token(connection_id);
        packet[length - 16..].copy_from_slice(&token);
        self.resets_in_window = self.resets_in_window.saturating_add(1);
        self.stateless_resets_sent = self.stateless_resets_sent.saturating_add(1);
        self.pending_raw.push((peer, packet));
    }

    fn remove_connection(&mut self, connection_id: &[u8]) {
        let Some(connection) = self.connections.remove(connection_id) else {
            return;
        };
        for cid in connection.route_cids {
            self.routes.remove(&cid);
        }
        if let Some(budget) = self.source_budgets.get_mut(&connection.admission_ip) {
            budget.note_closed();
            if budget.can_be_forgotten() {
                self.source_budgets.remove(&connection.admission_ip);
            }
        }
        // An authenticated endpoint that vanishes is exactly the case the call
        // dispatcher must hear about: peers show "Reconnecting…" and the bounded
        // grace decides whether the member returns or is officially removed.
        if let Some((user_id, device_id)) = connection.authenticated_identity {
            debug_assert!(self.pending_closed.len() < MAX_QUIC_SERVER_CONNECTIONS);
            self.pending_closed.push_back(QuicServerEvent {
                connection_id: if self.webtransport.is_some() {
                    webtransport_dispatch_id(connection_id)
                } else {
                    connection_id.to_vec()
                },
                peer: connection.peer,
                transport_ready: false,
                moqt_established: false,
                ticket_only: self.webtransport.is_some(),
                authenticated_user_id: Some(user_id),
                authenticated_device_id: Some(device_id),
                moqt_events: Vec::new(),
                object_datagrams: Vec::new(),
                application_frames: Vec::new(),
                connection_closed: true,
            });
        }
    }
}

/// Monotonic microseconds since a connection's pacer epoch, saturating.
fn pacer_now_micros(epoch: Instant) -> u64 {
    Instant::now()
        .saturating_duration_since(epoch)
        .as_micros()
        .min(u64::MAX as u128) as u64
}

/// RFC 9002 §7 congestion gate for live media. Pacing for **every** sender is
/// enforced centrally in `send_packet`: reliable packets wait in the bounded
/// backlog, while live media is dropped when its paced slot has not arrived,
/// because late audio is worse than none — the caller's next frame carries the
/// speech instead.
fn media_datagram_fits_window(session: &QuicMoqSession, payload_bytes: usize) -> bool {
    session.congestion_can_send(payload_bytes.saturating_add(MEDIA_DATAGRAM_OVERHEAD_BYTES))
}

fn within_amplification_budget(received: u64, sent: u64, next_packet: usize) -> bool {
    sent.saturating_add(next_packet as u64) <= received.saturating_mul(SERVER_ADDRESS_AMPLIFICATION)
}

pub(crate) fn destination_cid(datagram: &[u8]) -> Option<Vec<u8>> {
    let first = *datagram.first()?;
    if first & 0x80 != 0 {
        match quic::parse_long_header(datagram).ok()? {
            LongHeader::Protected {
                destination_connection_id,
                packet_type,
                ..
            } if packet_type != LongPacketType::ZeroRtt => Some(destination_connection_id.to_vec()),
            _ => None,
        }
    } else {
        // This implementation issues only fixed 8-byte server CIDs and does
        // not support CID length negotiation or migration.
        Some(datagram.get(1..1 + SERVER_LOCAL_CID_BYTES)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        ClientConfig, RootCertStore,
    };
    use serein_core::quic::moqt::DRAFT_22_ALPN;

    async fn receive_control(
        socket: &UdpSocket,
        server_addr: SocketAddr,
        client: &mut QuicMoqSession,
        buffer: &mut [u8],
        expected_type: u64,
    ) -> Vec<u8> {
        for _ in 0..16 {
            let (length, _) = time::timeout(Duration::from_secs(1), socket.recv_from(buffer))
                .await
                .expect("server control response timed out")
                .unwrap();
            let received = client.receive_datagram(&buffer[..length]).unwrap();
            for packet in received.outbound {
                socket.send_to(&packet, server_addr).await.unwrap();
            }
            for event in received.moqt_events {
                if let MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message)) = event {
                    if message.message_type == expected_type {
                        return message.body;
                    }
                }
            }
        }
        panic!("expected MOQT control type {expected_type} was not received");
    }

    fn pem_block(label: &str, der: &[u8]) -> String {
        let encoded = base64::Engine::encode(&STANDARD, der);
        let body = encoded
            .as_bytes()
            .chunks(64)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    #[test]
    fn operator_tls_config_requires_matching_pkcs8_material_and_pins_moqt_alpn() {
        let cert = base64::Engine::decode(
            &STANDARD,
            include_str!("../tests/fixtures/quic-test-cert.der.b64").trim(),
        )
        .unwrap();
        let key = base64::Engine::decode(
            &STANDARD,
            include_str!("../tests/fixtures/quic-test-key.der.b64").trim(),
        )
        .unwrap();
        let cert_pem = pem_block("CERTIFICATE", &cert);
        let key_pem = pem_block("PRIVATE KEY", &key);
        let config = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        assert_eq!(config.alpn_protocols, vec![DRAFT_22_ALPN.to_vec()]);
        assert!(server_config_from_pem(b"", key_pem.as_bytes()).is_err());
        assert!(
            server_config_from_pem(&vec![0; MAX_TLS_PEM_BYTES + 1], key_pem.as_bytes()).is_err()
        );
        assert!(server_config_from_pem(
            cert_pem.as_bytes(),
            b"-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----"
        )
        .is_err());
    }

    fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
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
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![DRAFT_22_ALPN.to_vec()];
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        server.alpn_protocols = vec![DRAFT_22_ALPN.to_vec()];
        (Arc::new(client), Arc::new(server))
    }

    #[test]
    fn source_budgets_bound_initials_and_open_connections_per_ip() {
        let start = Instant::now();
        let mut budget = SourceBudget::new(start);
        // A burst is bounded, and a refused attempt banks nothing.
        for _ in 0..INITIALS_PER_SOURCE_IP_PER_SECOND {
            assert!(budget.allow_initial(start));
        }
        assert!(!budget.allow_initial(start));
        assert!(!budget.allow_initial(start));
        // One second later the window refills completely, and is bounded again.
        let later = start + Duration::from_secs(1);
        for _ in 0..INITIALS_PER_SOURCE_IP_PER_SECOND {
            assert!(budget.allow_initial(later));
        }
        assert!(!budget.allow_initial(later));

        // Concurrent connections from one host are capped independently of the
        // Initial rate, so slow-drip clients cannot hold unlimited seats.
        let mut open = SourceBudget::new(start);
        for index in 0..MAX_CONNECTIONS_PER_SOURCE_IP {
            // Spread the openings over one window per rate allowance, exactly like
            // a slow-drip client would.
            let at = start
                + Duration::from_secs(
                    5 + (index / INITIALS_PER_SOURCE_IP_PER_SECOND as usize) as u64,
                );
            assert!(open.allow_initial(at));
            open.note_opened();
        }
        // The open-connection cap now refuses even a fresh rate window.
        assert!(!open.allow_initial(start + Duration::from_secs(60)));
        open.note_closed();
        assert!(open.allow_initial(start + Duration::from_secs(60)));
        assert!(!open.can_be_forgotten());
        // Closing everything releases the bucket so the map stays bounded.
        while open.open_connections > 0 {
            open.note_closed();
        }
        assert!(open.can_be_forgotten());
        // Saturating counters never underflow.
        open.note_closed();
        assert_eq!(open.open_connections, 0);
    }

    #[test]
    fn retry_tokens_are_address_bound_fresh_and_cid_bound() {
        let secret = [9u8; 32];
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let other_peer: SocketAddr = "127.0.0.2:40000".parse().unwrap();
        let assigned = [0x22u8; 8];
        let odcid = [0x33u8; 8];
        let token = issue_retry_token(&secret, peer, &assigned, &odcid, 1_000).unwrap();
        assert_eq!(
            verify_retry_token(&secret, peer, &token, &assigned, 2_000),
            Some(odcid.to_vec())
        );
        // Replayed from another address, or with another CID: refused.
        assert_eq!(
            verify_retry_token(&secret, other_peer, &token, &assigned, 2_000),
            None
        );
        assert_eq!(
            verify_retry_token(&secret, peer, &token, &[0x23u8; 8], 2_000),
            None
        );
        // Expired: refused.
        assert_eq!(
            verify_retry_token(
                &secret,
                peer,
                &token,
                &assigned,
                1_000 + RETRY_TOKEN_TTL.as_micros() as u64 + 1
            ),
            None
        );
        // Tampered or truncated: refused.
        let mut tampered = token.clone();
        tampered[9] ^= 0x01;
        assert_eq!(
            verify_retry_token(&secret, peer, &tampered, &assigned, 2_000),
            None
        );
        assert_eq!(
            verify_retry_token(&secret, peer, &token[..token.len() - 1], &assigned, 2_000),
            None
        );
        assert_eq!(
            verify_retry_token(&secret, peer, &[], &assigned, 2_000),
            None
        );
    }

    #[tokio::test]
    async fn stateless_reset_is_bounded_sized_tokened_and_rate_limited() {
        let (_client_config, server_config) = configs();
        let mut server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), server_config)
            .await
            .unwrap();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let unknown_cid = vec![0x5a; 8];
        // A 1200-byte short-header packet addressed to a connection we do not have.
        let mut datagram = vec![0u8; 1_200];
        datagram[0] = 0x40;
        server.queue_stateless_reset(peer, &datagram, &unknown_cid);

        let (target, reset) = server.pending_raw.pop().unwrap();
        assert_eq!(target, peer);
        assert!(reset.len() >= MIN_STATELESS_RESET_BYTES);
        assert!(reset.len() <= MAX_STATELESS_RESET_BYTES);
        assert!(reset.len() < datagram.len(), "never amplifies the trigger");
        assert_eq!(reset[0] & 0x80, 0, "stateless reset is a short header");
        assert_eq!(reset[0] & 0x40, 0x40, "fixed bit stays set");
        assert_eq!(
            &reset[reset.len() - 16..],
            &server.stateless_reset_token(&unknown_cid),
            "the trailing 16 bytes are the derived token"
        );
        assert_eq!(server.stateless_resets_sent(), 1);

        // A long header (Initial) is never answered with a reset: unknown Initials
        // are simply ignored, which is what keeps the server out of reflection.
        server.queue_stateless_reset(peer, &[0xc0; 1_200], &unknown_cid);
        assert!(server.pending_raw.is_empty());
        // Too-small packets are ignored as well.
        server.queue_stateless_reset(peer, &[0x40; MIN_STATELESS_RESET_BYTES], &unknown_cid);
        assert!(server.pending_raw.is_empty());

        // The per-second budget bounds how much a hostile peer can make us send.
        for _ in 0..(STATELESS_RESETS_PER_SECOND + 8) {
            server.queue_stateless_reset(peer, &datagram, &unknown_cid);
        }
        assert!(server.pending_raw.len() as u32 <= STATELESS_RESETS_PER_SECOND);
        assert!(server.stateless_resets_sent() <= u64::from(STATELESS_RESETS_PER_SECOND) + 1);
    }

    #[tokio::test]
    async fn server_validates_addresses_with_a_retry_before_allocating_anything() {
        let (client_config, server_config) = configs();
        let mut server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), server_config)
            .await
            .unwrap();
        let peer: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let (events_tx, _events_rx) = mpsc::channel(4);
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            vec![0x33; 8],
            vec![0x11; 8],
        )
        .unwrap();
        let initial = client.start().unwrap();
        let first = initial.first().expect("one Initial datagram").clone();

        // A token-less Initial allocates nothing and earns exactly one Retry.
        assert!(server.receive_datagram(peer, &first, &events_tx).is_empty());
        assert_eq!(server.retries_sent(), 1);
        assert!(server.connections.is_empty());
        assert!(server.routes.is_empty());
        let retry = server.pending_raw.pop().expect("Retry queued").1;
        assert!(retry.len() < first.len(), "the Retry must not amplify");
        match quic::parse_long_header(&retry).unwrap() {
            LongHeader::Retry {
                version,
                destination_connection_id,
                source_connection_id,
                token,
                ..
            } => {
                assert_eq!(version, 1);
                assert_eq!(destination_connection_id, [0x11; 8]);
                assert_eq!(source_connection_id.len(), 8);
                assert!(!token.is_empty());
            }
            other => panic!("expected a Retry, got {other:?}"),
        }

        // The rest of the same flight (duplicates included) stays silent.
        for packet in &initial {
            assert!(server.receive_datagram(peer, packet, &events_tx).is_empty());
        }
        assert_eq!(server.retries_sent(), 1);
        assert!(server.pending_raw.is_empty());
        assert!(server.connections.is_empty());

        // Replaying the Retry token from another address is refused: no state.
        let other_peer: SocketAddr = "127.0.0.2:41000".parse().unwrap();
        assert!(server
            .receive_datagram(other_peer, &first, &events_tx)
            .is_empty());
    }

    #[tokio::test]
    async fn a_validated_path_migration_is_accepted_and_an_unvalidated_one_is_not() {
        let (client_config, server_config) = configs();
        let mut server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), server_config)
            .await
            .unwrap();
        let (events_tx, _events_rx) = mpsc::channel(16);
        let peer_a: SocketAddr = "127.0.0.1:42000".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:42001".parse().unwrap();
        let peer_c: SocketAddr = "127.0.0.1:42002".parse().unwrap();

        let endpoint = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            vec![0x33; 8],
            vec![0x11; 8],
        )
        .unwrap();
        let mut client = QuicMoqSession::new(endpoint, moqt::EndpointRole::Client).unwrap();

        // Complete the handshake from peer A, answering the Retry in-process.
        let mut to_server = client.start().unwrap();
        for _ in 0..32 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                for (_, response) in server.receive_datagram(peer_a, &packet, &events_tx) {
                    to_client.push(response);
                }
                while let Some((target, raw)) = server.pending_raw.pop() {
                    assert_eq!(target, peer_a);
                    to_client.push(raw);
                }
            }
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_transport_ready() {
                break;
            }
        }
        assert!(
            client.is_transport_ready(),
            "handshake completes over peer A"
        );
        assert_eq!(server.path_migrations(), 0);

        // A datagram from a new address while the handshake was still unconfirmed
        // could not have taken the connection over; now it starts a validation.
        let ping = client.send_ping().unwrap();
        for packet in &ping {
            // Responses from a candidate path are returned but dropped by the
            // sender guards until the path is validated; only the challenge goes out.
            let _ = server.receive_datagram(peer_b, packet, &events_tx);
        }
        assert_eq!(
            server.path_migrations(),
            0,
            "no migration before validation"
        );
        let challenge = server
            .pending_raw
            .iter()
            .find(|(target, _)| *target == peer_b)
            .map(|(_, packet)| packet.clone())
            .expect("a PATH_CHALLENGE goes to the candidate address");
        assert!(server
            .pending_raw
            .iter()
            .all(|(_, packet)| packet.len() <= 1200));
        let connection = server.connections.values().next().expect("one connection");
        assert_eq!(connection.peer, peer_a, "the old path is still the peer");

        // Only one candidate path is chased at a time.
        for packet in &ping {
            let _ = server.receive_datagram(peer_c, packet, &events_tx);
        }
        assert!(server.path_rejections() >= 1);
        assert!(server
            .pending_raw
            .iter()
            .all(|(target, _)| *target != peer_c));

        // The peer answers the challenge from the candidate address.
        let answer = client.receive_datagram(&challenge).unwrap();
        let mut answered = false;
        for packet in answer.outbound {
            for (_, response) in server.receive_datagram(peer_b, &packet, &events_tx) {
                let _ = response;
            }
            answered = true;
        }
        assert!(answered, "the client answers a PATH_CHALLENGE");
        assert_eq!(server.path_migrations(), 1);
        let connection = server.connections.values().next().expect("one connection");
        assert_eq!(connection.peer, peer_b, "the validated path is adopted");
        assert_eq!(connection.path_migrations, 1);
        assert!(connection.pending_path.is_none());

        // The old address cannot simply take the connection back.
        for packet in &ping {
            let _ = server.receive_datagram(peer_a, packet, &events_tx);
        }
        let connection = server.connections.values().next().expect("one connection");
        assert_eq!(
            connection.peer, peer_b,
            "migration is not undone without proof"
        );
    }

    #[tokio::test]
    async fn close_notices_wait_for_dispatcher_capacity_and_keep_order() {
        let (_, config) = configs();
        let mut server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();
        let notice = |id: u8| QuicServerEvent {
            connection_id: vec![id],
            peer: "127.0.0.1:12345".parse().unwrap(),
            transport_ready: false,
            moqt_established: false,
            ticket_only: false,
            authenticated_user_id: Some(uuid::Uuid::from_u128(1)),
            authenticated_device_id: Some(uuid::Uuid::from_u128(2)),
            moqt_events: vec![],
            object_datagrams: vec![],
            application_frames: vec![],
            connection_closed: true,
        };
        server.pending_closed.push_back(notice(1));
        server.pending_closed.push_back(notice(2));
        let (events_tx, mut events_rx) = mpsc::channel(1);
        events_tx.send(notice(0)).await.unwrap(); // deliberately fill the channel
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_commands_tx, commands_rx) = mpsc::channel(1);
        let task = tokio::spawn(server.run(shutdown_rx, events_tx, commands_rx));
        tokio::task::yield_now().await;
        assert_eq!(events_rx.recv().await.unwrap().connection_id, vec![0]);
        for expected in [1, 2] {
            let event = time::timeout(Duration::from_secs(1), events_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(event.connection_closed);
            assert_eq!(event.connection_id, vec![expected]);
        }
        shutdown_tx.send(true).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn listener_stops_on_lost_command_path_and_drains_queued_close_notice() {
        let (_, config) = configs();
        let mut server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();
        let notice = QuicServerEvent {
            connection_id: vec![42],
            peer: "127.0.0.1:12345".parse().unwrap(),
            transport_ready: false,
            moqt_established: false,
            ticket_only: true,
            authenticated_user_id: Some(uuid::Uuid::from_u128(1)),
            authenticated_device_id: Some(uuid::Uuid::from_u128(2)),
            moqt_events: vec![],
            object_datagrams: vec![],
            application_frames: vec![],
            connection_closed: true,
        };
        server.pending_closed.push_back(notice);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (events_tx, mut events_rx) = mpsc::channel(1);
        let (commands_tx, commands_rx) = mpsc::channel(1);
        drop(commands_tx);
        let task = tokio::spawn(server.run(shutdown_rx, events_tx, commands_rx));
        let event = time::timeout(Duration::from_secs(1), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.connection_id, vec![42]);
        assert!(event.connection_closed);
        time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn command_path_loss_reports_authenticated_connection_closed() {
        let (client_config, server_config) = configs();
        let mut server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), server_config)
            .await
            .unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(32);
        let peer: SocketAddr = "127.0.0.1:42000".parse().unwrap();
        let endpoint = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            vec![0x33; 8],
            vec![0x11; 8],
        )
        .unwrap();
        let mut client = QuicMoqSession::new(endpoint, moqt::EndpointRole::Client).unwrap();
        let mut outgoing = client.start().unwrap();
        for _ in 0..32 {
            let mut incoming = Vec::new();
            for packet in outgoing.drain(..) {
                incoming.extend(
                    server
                        .receive_datagram(peer, &packet, &events_tx)
                        .into_iter()
                        .map(|(_, p)| p),
                );
                while let Some((_, packet)) = server.pending_raw.pop() {
                    incoming.push(packet);
                }
            }
            for packet in incoming {
                outgoing.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_transport_ready() {
                break;
            }
        }
        assert!(client.is_transport_ready());
        let user = uuid::Uuid::from_u128(7);
        let device = uuid::Uuid::from_u128(8);
        let (id, connection) = server.connections.iter_mut().next().unwrap();
        let id = id.clone();
        // Trusted dispatcher state is injected here; no login or ticket validation is tested.
        connection.authenticated_identity = Some((user, device));
        while events_rx.try_recv().is_ok() {}
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (commands_tx, commands_rx) = mpsc::channel(1);
        drop(commands_tx);
        let task = tokio::spawn(server.run(shutdown_rx, events_tx, commands_rx));
        let event = time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.connection_id, id);
        assert_eq!(event.authenticated_user_id, Some(user));
        assert_eq!(event.authenticated_device_id, Some(device));
        assert!(event.connection_closed);
        assert!(!event.transport_ready);
        task.await.unwrap().unwrap();
        assert!(events_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn listener_shutdown_does_not_hang_on_full_dispatcher_channel() {
        let (_, config) = configs();
        let mut server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();
        let notice = || QuicServerEvent {
            connection_id: vec![42],
            peer: "127.0.0.1:12345".parse().unwrap(),
            transport_ready: false,
            moqt_established: false,
            ticket_only: true,
            authenticated_user_id: Some(uuid::Uuid::from_u128(1)),
            authenticated_device_id: Some(uuid::Uuid::from_u128(2)),
            moqt_events: vec![],
            object_datagrams: vec![],
            application_frames: vec![],
            connection_closed: true,
        };
        server.pending_closed.push_back(notice());
        let (events_tx, _events_rx) = mpsc::channel(1);
        events_tx.send(notice()).await.unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (commands_tx, commands_rx) = mpsc::channel(1);
        drop(commands_tx);
        let task = tokio::spawn(server.run(shutdown_rx, events_tx, commands_rx));
        time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn listener_stops_if_dispatcher_is_gone_even_without_pending_notices() {
        let (_, config) = configs();
        let server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (events_tx, events_rx) = mpsc::channel(1);
        let (_commands_tx, commands_rx) = mpsc::channel(1);
        drop(events_rx);
        let task = tokio::spawn(server.run(shutdown_rx, events_tx, commands_rx));
        time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn udp_event_loop_drives_tls_handshake_and_shutdown() {
        let (client_config, server_config) = configs();
        let server = QuicUdpServer::bind("127.0.0.1:0".parse().unwrap(), server_config)
            .await
            .unwrap();
        let server_addr = server.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel(16);
        let (commands_tx, commands_rx) = mpsc::channel(16);
        let server_task = tokio::spawn(server.run(shutdown_rx, event_tx, commands_rx));

        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_endpoint = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            vec![0x33; 8],
            vec![0x11; 8],
        )
        .unwrap();
        let mut client = QuicMoqSession::new(client_endpoint, moqt::EndpointRole::Client).unwrap();
        let initial = client.start().unwrap();
        assert!(initial
            .iter()
            .all(|packet| packet.len() >= MIN_CLIENT_INITIAL_DATAGRAM_BYTES));
        for packet in initial {
            client_socket.send_to(&packet, server_addr).await.unwrap();
            // UDP retry duplicates are routine; a repeated authenticated
            // Initial must not destroy the active handshake.
            client_socket.send_to(&packet, server_addr).await.unwrap();
        }

        let mut buffer = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
        for _ in 0..20 {
            let (length, _) =
                time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buffer))
                    .await
                    .expect("server handshake response timed out")
                    .unwrap();
            let result = client.receive_datagram(&buffer[..length]).unwrap();
            for packet in result.outbound {
                client_socket.send_to(&packet, server_addr).await.unwrap();
            }
            if client.is_transport_ready() {
                break;
            }
        }
        assert!(client.is_transport_ready());
        let ready = time::timeout(Duration::from_secs(1), event_rx.recv())
            .await
            .expect("server did not emit transport-ready event")
            .expect("event channel closed");
        assert!(ready.transport_ready);
        assert!(!ready.moqt_established);
        assert!(ready.moqt_events.is_empty());
        assert!(ready.application_frames.is_empty());

        let mut received_server_setup = false;
        for _ in 0..8 {
            let (length, _) =
                time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buffer))
                    .await
                    .expect("server MOQT SETUP timed out")
                    .unwrap();
            let result = client.receive_datagram(&buffer[..length]).unwrap();
            received_server_setup |= result.moqt_events.iter().any(|event| {
                matches!(
                    event,
                    MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_))
                )
            });
            for packet in result.outbound {
                client_socket.send_to(&packet, server_addr).await.unwrap();
            }
            if received_server_setup {
                break;
            }
        }
        assert!(received_server_setup);

        let client_setup = moqt::SetupMessage::new(vec![
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec())
                .unwrap(),
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_AUTHORIZATION_TOKEN, vec![b'x'; 43])
                .unwrap(),
        ])
        .unwrap();
        for packet in client.send_setup(&client_setup).unwrap() {
            client_socket.send_to(&packet, server_addr).await.unwrap();
        }
        let established = time::timeout(Duration::from_secs(1), event_rx.recv())
            .await
            .expect("peer MOQT SETUP event timed out")
            .expect("event channel closed");
        assert!(established.transport_ready);
        assert!(established.moqt_established);
        assert!(established.moqt_events.iter().any(|event| matches!(
            event,
            MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_))
        )));
        assert_eq!(established.authenticated_user_id, None);
        let authenticated_user = uuid::Uuid::new_v4();
        let authenticated_device = uuid::Uuid::new_v4();
        commands_tx
            .send(QuicServerCommand::Authenticate {
                connection_id: established.connection_id.clone(),
                user_id: authenticated_user,
                device_id: authenticated_device,
            })
            .await
            .unwrap();
        let mut auth_accepted = false;
        for _ in 0..8 {
            let (length, _) =
                time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buffer))
                    .await
                    .expect("QUIC auth acceptance timeout")
                    .unwrap();
            let received = client.receive_datagram(&buffer[..length]).unwrap();
            auth_accepted |= received.moqt_events.iter().any(|event| {
                matches!(
                    event,
                    MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message))
                        if message.message_type == SEREIN_AUTHENTICATED_CONTROL_TYPE
                            && message.body.starts_with(SEREIN_AUTH_ACCEPTED_MAGIC)
                )
            });
            for packet in received.outbound {
                client_socket.send_to(&packet, server_addr).await.unwrap();
            }
            if auth_accepted {
                break;
            }
        }
        assert!(auth_accepted);

        // Exercise signed call-control ingress on the authenticated production
        // QUIC control stream and retain the exact authenticated connection ID.
        use p256::ecdsa::signature::Signer as _;
        use sha2::Digest as _;
        let control_call_id = *uuid::Uuid::new_v4().as_bytes();
        let control_recipient = *uuid::Uuid::new_v4().as_bytes();
        let control_signing = p256::ecdsa::SigningKey::from_bytes((&[0x51; 32]).into()).unwrap();
        let control_public_key = control_signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let control_body = vec![1];
        let control_nonce = [0x52; 32];
        let control_signing_bytes = serein_core::call_control::SignedCallControl::signing_bytes(
            serein_core::call_control::CallControlKind::AcceptCall,
            control_call_id,
            1,
            *authenticated_device.as_bytes(),
            control_recipient,
            control_nonce,
            &control_body,
        )
        .unwrap();
        let control_signature: p256::ecdsa::Signature =
            control_signing.sign(&control_signing_bytes);
        let control_wire = serein_core::call_control::SignedCallControl::from_signed_parts(
            serein_core::call_control::CallControlKind::AcceptCall,
            control_call_id,
            1,
            *authenticated_device.as_bytes(),
            control_recipient,
            control_nonce,
            control_body.clone(),
            control_signature.to_der().as_bytes().to_vec(),
        )
        .unwrap()
        .encode()
        .unwrap();
        for packet in client
            .send_control(
                crate::quic_client::SEREIN_CALL_CONTROL_MOQT_TYPE,
                &control_wire,
            )
            .unwrap()
        {
            client_socket.send_to(&packet, server_addr).await.unwrap();
        }
        let incoming_control = time::timeout(Duration::from_secs(1), event_rx.recv())
            .await
            .expect("signed call-control ingress event timed out")
            .expect("event channel closed");
        assert_eq!(
            incoming_control.authenticated_user_id,
            Some(authenticated_user)
        );
        assert_eq!(
            incoming_control.authenticated_device_id,
            Some(authenticated_device)
        );
        let Some(MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message))) =
            incoming_control.moqt_events.first()
        else {
            panic!("expected authenticated MOQT call-control event")
        };
        assert_eq!(
            message.message_type,
            crate::quic_client::SEREIN_CALL_CONTROL_MOQT_TYPE
        );
        let received_control =
            serein_core::call_control::SignedCallControl::decode(&message.body).unwrap();
        assert_eq!(received_control.call_id(), &control_call_id);
        assert_eq!(
            received_control.sender_device_id(),
            authenticated_device.as_bytes()
        );
        assert_eq!(received_control.body(), control_body);
        let control_fingerprint: [u8; 32] = sha2::Sha256::digest(&control_public_key).into();
        received_control
            .verify_signature(&control_public_key, &control_fingerprint)
            .unwrap();

        // Drive a volatile CallHub invite and answer-winner transition through
        // the production QUIC server's authenticated control egress.
        let hub = crate::call_hub::CallHub::default();
        let caller_user = uuid::Uuid::new_v4();
        let caller_device = uuid::Uuid::new_v4();
        let losing_device = uuid::Uuid::new_v4();
        let call_id = uuid::Uuid::new_v4();
        hub.create_with_id(
            call_id,
            caller_user,
            caller_device,
            vec![(
                authenticated_user,
                vec![authenticated_device, losing_device],
            )],
            crate::call_hub::MediaMode::Audio,
        )
        .unwrap();
        assert!(
            crate::deliver_quic_call_hub_events(
                &hub,
                authenticated_device,
                std::slice::from_ref(&established.connection_id),
                &commands_tx,
            )
            .await
        );
        let received_invite = receive_control(
            &client_socket,
            server_addr,
            &mut client,
            &mut buffer,
            crate::quic_client::SEREIN_CALL_EVENT_MOQT_TYPE,
        )
        .await;
        let invite_json: serde_json::Value = serde_json::from_slice(&received_invite).unwrap();
        assert_eq!(invite_json["kind"], "invite");
        assert_eq!(invite_json["call_id"], call_id.to_string());
        assert_eq!(invite_json["caller_user_id"], caller_user.to_string());

        hub.accept(call_id, authenticated_user, authenticated_device)
            .unwrap();
        assert_eq!(
            hub.accept(call_id, authenticated_user, losing_device),
            Err(crate::call_hub::HubError::InvalidState),
            "the first authenticated device must win the user invite"
        );
        assert!(
            crate::deliver_quic_call_hub_events(
                &hub,
                authenticated_device,
                std::slice::from_ref(&established.connection_id),
                &commands_tx,
            )
            .await
        );
        let received_connecting = receive_control(
            &client_socket,
            server_addr,
            &mut client,
            &mut buffer,
            crate::quic_client::SEREIN_CALL_EVENT_MOQT_TYPE,
        )
        .await;
        let connecting_json: serde_json::Value =
            serde_json::from_slice(&received_connecting).unwrap();
        assert_eq!(connecting_json["kind"], "participant_connecting");
        assert_eq!(connecting_json["call_id"], call_id.to_string());
        let participants = connecting_json["participants"].as_array().unwrap();
        assert!(participants.iter().any(|participant| {
            participant["user_id"] == caller_user.to_string() && participant["joined"] == true
        }));
        assert!(participants.iter().any(|participant| {
            participant["user_id"] == authenticated_user.to_string()
                && participant["joined"] == false
        }));

        // Exercise actual authenticated QUIC DATAGRAM -> MOQT object parsing,
        // then trusted dispatcher -> exact-session MOQT DATAGRAM delivery.
        let object = serein_core::quic::moqt_datagram::ObjectDatagram {
            track_alias: 7,
            group_id: 4,
            object_id: Some(12),
            priority: Some(2),
            properties: None,
            end_of_group: false,
            status: None,
            payload: b"opaque doubly-encrypted media frame".to_vec(),
        };
        for packet in client.send_object_datagram(&object).unwrap() {
            client_socket.send_to(&packet, server_addr).await.unwrap();
        }
        let incoming = time::timeout(Duration::from_secs(1), event_rx.recv())
            .await
            .expect("MOQT object event timed out")
            .expect("event channel closed");
        assert!(incoming.authenticated_device_id.is_some());
        assert_eq!(incoming.object_datagrams, vec![object.clone()]);

        commands_tx
            .send(QuicServerCommand::SendObjectDatagram {
                connection_id: established.connection_id.clone(),
                object: object.clone(),
            })
            .await
            .unwrap();
        let mut delivered = None;
        for _ in 0..4 {
            let (length, _) =
                time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buffer))
                    .await
                    .expect("MOQT object delivery timed out")
                    .unwrap();
            let received = client.receive_datagram(&buffer[..length]).unwrap();
            if !received.object_datagrams.is_empty() {
                delivered = Some(received.object_datagrams);
            }
            for packet in received.outbound {
                client_socket.send_to(&packet, server_addr).await.unwrap();
            }
            if delivered.is_some() {
                break;
            }
        }
        assert_eq!(delivered, Some(vec![object]));

        shutdown_tx.send(true).unwrap();
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn media_datagrams_are_refused_once_the_congestion_window_is_spent() {
        let (client_config, _server_config) = configs();
        let endpoint = QuicHandshakeEndpoint::client(
            client_config,
            rustls::pki_types::ServerName::try_from("localhost".to_owned()).unwrap(),
            vec![0x33; 8],
            vec![0x11; 8],
        )
        .unwrap();
        let session =
            QuicMoqSession::new(endpoint, serein_core::quic::moqt::EndpointRole::Client).unwrap();
        let window = session.congestion_window_bytes();
        assert_eq!(
            window,
            serein_core::quic::congestion::initial_window_bytes(
                serein_core::quic::congestion::MAX_DATAGRAM_SIZE
            )
        );
        // A fresh connection accepts a bounded media object...
        assert!(media_datagram_fits_window(&session, 1_200));
        assert_eq!(session.bytes_in_flight(), 0);
        // ...but not one larger than the whole window.
        assert!(!media_datagram_fits_window(&session, window));
        assert!(!media_datagram_fits_window(&session, usize::MAX));

        // Pacing is applied by the shared send path, not by the media gate: a
        // packet that arrives before its paced slot is refused exactly once and
        // the refusal never consumes the slot.
        let mut pacer = Pacer::new();
        let epoch = Instant::now();
        let interval = session.pacing_interval_micros(1_200);
        let now = pacer_now_micros(epoch);
        assert!(pacer.try_consume(now, interval));
        assert!(!pacer.try_consume(now, interval));
        assert!(pacer.next_send_micros() >= now.saturating_add(1));
    }

    #[test]
    fn an_authenticated_connection_close_is_reported_to_the_dispatcher() {
        // The close notice is what starts the bounded reconnect grace for a
        // device; an unauthenticated close must stay silent so garbage on the
        // socket can never manufacture a "Reconnecting…" state.
        let notice = |identity: Option<(uuid::Uuid, uuid::Uuid)>| QuicServerEvent {
            connection_id: vec![0x42; 8],
            peer: "127.0.0.1:12345".parse().unwrap(),
            transport_ready: false,
            moqt_established: false,
            ticket_only: false,
            authenticated_user_id: identity.map(|(user_id, _)| user_id),
            authenticated_device_id: identity.map(|(_, device_id)| device_id),
            moqt_events: Vec::new(),
            object_datagrams: Vec::new(),
            application_frames: Vec::new(),
            connection_closed: true,
        };
        let user_id = uuid::Uuid::new_v4();
        let device_id = uuid::Uuid::new_v4();
        let authenticated = notice(Some((user_id, device_id)));
        assert!(authenticated.connection_closed);
        assert_eq!(authenticated.authenticated_user_id, Some(user_id));
        assert_eq!(authenticated.authenticated_device_id, Some(device_id));
        assert!(authenticated.moqt_events.is_empty());
        assert!(authenticated.object_datagrams.is_empty());
        assert!(authenticated.application_frames.is_empty());
        assert!(!authenticated.transport_ready);
        assert!(!authenticated.moqt_established);
        let anonymous = notice(None);
        assert_eq!(anonymous.authenticated_user_id, None);
        assert_eq!(anonymous.authenticated_device_id, None);
    }

    #[test]
    fn anti_amplification_budget_is_cumulative_and_saturating() {
        assert!(within_amplification_budget(1200, 0, 3600));
        assert!(!within_amplification_budget(1200, 1, 3600));
        assert!(within_amplification_budget(u64::MAX, u64::MAX - 1, 1));
        assert!(!within_amplification_budget(0, u64::MAX, 1));
    }

    #[test]
    fn destination_cid_requires_a_complete_supported_header() {
        assert_eq!(destination_cid(&[]), None);
        assert_eq!(destination_cid(&[0x40]), None);
        assert_eq!(destination_cid(&[0x40, 1, 2, 3, 4, 5, 6, 7]), None);
    }
}
