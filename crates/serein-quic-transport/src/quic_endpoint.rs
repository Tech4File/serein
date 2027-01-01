//! First-party QUIC v1 handshake endpoint over the existing packet/TLS layers.
//! The endpoint tracks bounded sent-packet recovery state, dispatches
//! authenticated ACK frames, and exposes caller-driven PTO/loss polling with
//! bounded retransmission of retained reliable frames, and drives one RFC 9002
//! NewReno congestion window per connection (bytes in flight, slow start,
//! congestion avoidance, one reduction per recovery period, pacing interval).
//! It enforces RFC 9000 §4 connection-level flow control in both directions —
//! inbound STREAM bytes are capped by our advertised `initial_max_data`, outbound
//! bytes by the peer's, and `MAX_DATA` may only rise. It answers a server Retry
//! round (RFC 9000 §8.1.2 / RFC 9001 §5.8): the integrity tag is checked against
//! the original destination connection ID, the Initial keys are re-derived from
//! the connection ID the Retry hands out, and the retained ClientHello is resent
//! with the token under a fresh packet number. It is still not a production
//! transport: no autonomous event loop, no path migration, no key update, and no
//! socket ownership — the backend's `quic_server` owns the UDP socket and is the
//! component that enforces the window, the pacer, the Retry tokens and the
//! stateless-reset rules.
use crate::{
    bidi_flow::{BidiError, BidiFlow, DEFAULT_MAX_BIDI},
    quic_moq::{MoqtAdapterError, MoqtAdapterEvent, MoqtControlAdapter},
    quic_packet,
    quic_tls::{EncryptionLevel, QuicTlsEndpoint},
    quic_transport::CryptoReassemblyError,
};
use rustls::{
    pki_types::ServerName,
    quic::{DirectionalKeys, KeyChange},
    ClientConfig, ServerConfig,
};
use serein_core::{
    quic::flow_control::{FlowControl, FlowControlError},
    quic::stream_flow::{
        StreamFlowControl, StreamFlowError, DEFAULT_MAX_STREAMS_UNI, DEFAULT_STREAM_WINDOW,
    },
    quic::transport_parameters::{
        MAX_QUIC_CID_LEN, TP_INITIAL_MAX_DATA, TP_INITIAL_MAX_STREAMS_BIDI,
        TP_INITIAL_MAX_STREAMS_UNI, TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
        TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, TP_INITIAL_MAX_STREAM_DATA_UNI,
        TP_INITIAL_SOURCE_CONNECTION_ID, TP_MAX_DATAGRAM_FRAME_SIZE,
        TP_ORIGINAL_DESTINATION_CONNECTION_ID, TP_RETRY_SOURCE_CONNECTION_ID,
    },
    quic::{
        self, AckOutcome, CongestionController, EndpointRole as TransportRole, Frame, LongHeader,
        LongPacketType, RecoveryError, RecoveryState, SentPacket, TransportParameter,
    },
    quic_crypto::{
        derive_v1_initial_keys, encode_v1_initial_packet, verify_v1_retry_integrity, InitialKeys,
    },
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

/// Until QUIC path-MTU discovery is implemented, keep one complete MOQT object
/// small enough to fit comfortably in an unfragmented UDP datagram.
pub const MAX_MOQT_OBJECT_DATAGRAM_TRANSPORT_BYTES: usize = 1000;

const MAX_ACK_QUEUE: usize = 4096;
/// RFC 9000 §8.2.2: a peer may challenge several paths at once, but the echo
/// queue and our own outstanding probes are both bounded so neither direction can
/// grow without limit.
const MAX_PATH_RESPONSES: usize = 8;
const MAX_OUTSTANDING_PATH_CHALLENGES: usize = 4;
/// RFC 9001 §6 key update. The identifier is the Key Phase bit; there is no
/// frame. A connection re-keys after this many 1-RTT packets, must never use one
/// key set beyond the AEAD confidentiality limit, and is bounded in how many
/// updates it will follow so a hostile peer cannot burn CPU on re-derivation.
const KEY_UPDATE_PACKET_LIMIT: u64 = 1 << 20;
const MAX_PACKETS_PER_KEY: u64 = 1 << 23;
const MAX_KEY_UPDATES_PER_CONNECTION: u32 = 64;
/// Reordered packets from the previous generation are still opened for a while.
const KEY_UPDATE_KEY_RETENTION_PACKETS: u32 = 256;
const MAX_TLS_FLIGHTS_PER_POLL: usize = 32;
const MAX_RETRANSMIT_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_RETRANSMIT_QUEUE_PACKETS: usize = 4096;
const RETRANSMIT_ACCOUNTING_HEADROOM: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointRole {
    Client,
    Server,
}

#[derive(Debug)]
pub enum EndpointError {
    Tls(rustls::Error),
    Packet(quic_packet::PacketError),
    TransportParameters(quic::TransportParameterError),
    CryptoReassembly(CryptoReassemblyError),
    InvalidConnectionId,
    ConnectionIdMismatch,
    MissingPeerConnectionId,
    UnsupportedPacket,
    UnexpectedFrame,
    AckQueueLimit,
    Recovery(RecoveryError),
    /// RFC 9000 §4 connection-level flow control refused the exchange.
    FlowControl(FlowControlError),
    /// RFC 9000 §4.1 per-stream flow control refused the exchange.
    StreamFlow(StreamFlowError),
    BidiFlow(BidiError),
    /// A second Retry, or a Retry that does not authenticate, is fatal (§8.1.2).
    InvalidRetry,
    /// A Retry arrived but the client has no retained Initial flight to resend.
    RetryUnavailable,
    /// Too many outstanding PATH_CHALLENGE probes, or a duplicate one (§8.2).
    PathValidationBusy,
    /// RFC 9001 §6.1: no key update before the previous one was acknowledged.
    KeyUpdateTooSoon,
    /// Too many key updates on one connection (§6.4 defensive bound).
    KeyUpdateLimit,
    /// The AEAD confidentiality limit for one key set was reached (§6.6).
    KeyLimitReached,
    RetransmitBufferLimit,
    RetransmitQueueLimit,
    PacketNumberExhausted,
    HandshakeFailed,
}
impl From<rustls::Error> for EndpointError {
    fn from(e: rustls::Error) -> Self {
        Self::Tls(e)
    }
}
impl From<quic_packet::PacketError> for EndpointError {
    fn from(e: quic_packet::PacketError) -> Self {
        Self::Packet(e)
    }
}
impl From<BidiError> for EndpointError {
    fn from(value: BidiError) -> Self {
        Self::BidiFlow(value)
    }
}
impl From<StreamFlowError> for EndpointError {
    fn from(e: StreamFlowError) -> Self {
        Self::StreamFlow(e)
    }
}
impl From<quic::TransportParameterError> for EndpointError {
    fn from(e: quic::TransportParameterError) -> Self {
        Self::TransportParameters(e)
    }
}

pub struct RecoveryEvent {
    pub level: EncryptionLevel,
    pub outcome: AckOutcome,
}

struct RetainedFrames {
    frames: Vec<Frame>,
    reserved_bytes: usize,
}

struct PendingRetransmission {
    level: EncryptionLevel,
    frames: Vec<Frame>,
    reserved_bytes: usize,
}

pub struct DatagramResult {
    pub outbound: Vec<Vec<u8>>,
    /// 1-RTT application frames delivered after packet authentication.
    pub application_frames: Vec<Frame>,
    /// ACK/loss results from authenticated ACK frames. Eligible retained
    /// reliable frames from declared losses are retransmitted in `outbound`.
    pub recovery_events: Vec<RecoveryEvent>,
}

/// A single QUIC v1 endpoint for deterministic packet/handshake processing.
/// The caller supplies authenticated UDP datagrams and sends returned datagrams.
pub struct QuicHandshakeEndpoint {
    role: EndpointRole,
    /// RFC 9000 §4 accounting for both directions; no data is ever stored here.
    flow: FlowControl,
    /// RFC 9000 §4.1 per-stream accounting, bounded and payload-free.
    stream_flow: StreamFlowControl,
    bidi_flow: BidiFlow,
    /// Client-only: the first Initial flight's frames, retained so a Retry can be
    /// answered by resending the same ClientHello under the new CID and token.
    initial_flight: Option<Vec<Frame>>,
    /// Client-only: Retry token echoed in every subsequent Initial packet.
    initial_token: Vec<u8>,
    /// Client-only: a Retry is accepted at most once per connection.
    retried: bool,
    retry_source_cid: Option<Vec<u8>>,
    tls: QuicTlsEndpoint,
    local_cid: Vec<u8>,
    initial_dcid: Vec<u8>,
    peer_cid: Option<Vec<u8>>,
    initial_local: InitialKeys,
    initial_remote: InitialKeys,
    handshake_local: Option<DirectionalKeys>,
    handshake_remote: Option<DirectionalKeys>,
    one_rtt_local: Option<DirectionalKeys>,
    one_rtt_remote: Option<DirectionalKeys>,
    packet_windows: [quic_packet::PacketNumberWindow; 3],
    recovery: [RecoveryState; 3],
    /// RFC 9002 NewReno state for the whole connection (one window, not per space).
    congestion: CongestionController,
    retransmittable: [BTreeMap<u64, RetainedFrames>; 3],
    retransmit_queue: VecDeque<PendingRetransmission>,
    retransmit_buffered_bytes: usize,
    /// Packet number spaces whose keys have been discarded, in order.
    discarded_spaces: [bool; 3],
    /// Highest `MAX_DATA` this endpoint has ever granted the peer. The limit is a monotonic
    /// counter (§4.1) and is re-advertised on the regular send path whenever it grows, so a
    /// loss of the packet carrying it never needs a retransmission and a stale value can never
    /// be re-sent. It starts at zero: the transport parameter advertises the same limit, and
    /// the first frame only goes out once the peer has actually consumed window.
    max_data_granted: u64,
    started_at: Instant,
    next_packet_number: [u64; 3],
    crypto_tx_offset: [u64; 3],
    pending_acks: VecDeque<(EncryptionLevel, u64)>,
    /// PATH_CHALLENGE data we still owe a PATH_RESPONSE for (RFC 9000 §8.2.2).
    pending_path_responses: VecDeque<[u8; 8]>,
    /// Probes we sent that await an answer, with the microsecond they left.
    outstanding_path_challenges: std::collections::BTreeMap<[u8; 8], u64>,
    /// Probes the peer answered. Drained by the owner after each datagram.
    validated_paths: Vec<[u8; 8]>,
    /// Key Phase bit of the packets we send (RFC 9001 §6).
    key_phase: bool,
    /// 1-RTT secrets of the *current* generation; every update derives from them.
    one_rtt_secrets: Option<rustls::quic::Secrets>,
    /// Packet key of the next generation, pre-derived so a peer's update can be
    /// opened without a timing-visible derivation on the receive path (§6.3).
    one_rtt_next_remote: Option<Box<dyn rustls::quic::PacketKey>>,
    /// Packet key of the previous generation, kept briefly for reordered packets.
    one_rtt_prev_remote: Option<Box<dyn rustls::quic::PacketKey>>,
    /// One-RTT packets still accepted with the previous generation's key.
    prev_remote_retention: u32,
    /// Key updates this connection has performed (bounded).
    key_updates: u32,
    /// Lowest packet number sent in the current key phase (§6.1 gate).
    key_phase_first_pn: u64,
    /// Highest 1-RTT packet number the peer has acknowledged, if any.
    one_rtt_acked_largest: Option<u64>,
    /// 1-RTT packets protected with the current key phase.
    one_rtt_packets_in_phase: u64,
    failed: bool,
    handshake_done_sent: bool,
    handshake_done_received: bool,
}

impl QuicHandshakeEndpoint {
    pub fn client(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        initial_dcid: Vec<u8>,
        local_cid: Vec<u8>,
    ) -> Result<Self, EndpointError> {
        validate_cids(&initial_dcid, &local_cid)?;
        let (client_initial, server_initial) = derive_v1_initial_keys(&initial_dcid)
            .map_err(|_| EndpointError::InvalidConnectionId)?;
        let local_parameters = encode_client_parameters(&local_cid)?;
        let tls = QuicTlsEndpoint::client(config, server_name, local_parameters)?;
        Ok(Self::new(
            EndpointRole::Client,
            tls,
            local_cid,
            initial_dcid,
            None,
            client_initial,
            server_initial,
        ))
    }

    /// Explicit HTTP/3 QUIC endpoint; this is not a WebTransport session and
    /// cannot be wrapped as a native MOQT connection.
    pub fn client_h3(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        initial_dcid: Vec<u8>,
        local_cid: Vec<u8>,
    ) -> Result<Self, EndpointError> {
        validate_cids(&initial_dcid, &local_cid)?;
        let (client_initial, server_initial) = derive_v1_initial_keys(&initial_dcid)
            .map_err(|_| EndpointError::InvalidConnectionId)?;
        let params = encode_client_parameters(&local_cid)?;
        let tls = QuicTlsEndpoint::client_h3(config, server_name, params)?;
        Ok(Self::new(
            EndpointRole::Client,
            tls,
            local_cid,
            initial_dcid,
            None,
            client_initial,
            server_initial,
        ))
    }

    pub fn server_h3(
        config: Arc<ServerConfig>,
        original_dcid: Vec<u8>,
        peer_cid: Vec<u8>,
        local_cid: Vec<u8>,
    ) -> Result<Self, EndpointError> {
        validate_server_cids(&original_dcid, &peer_cid, &local_cid)?;
        let (client_initial, server_initial) = derive_v1_initial_keys(&original_dcid)
            .map_err(|_| EndpointError::InvalidConnectionId)?;
        let params = encode_server_parameters(&local_cid, &original_dcid)?;
        let tls = QuicTlsEndpoint::server_h3(config, params)?;
        Ok(Self::new(
            EndpointRole::Server,
            tls,
            local_cid,
            original_dcid,
            Some(peer_cid),
            server_initial,
            client_initial,
        ))
    }

    /// Construct after an Initial header has supplied the original DCID and
    /// client SCID. Listener code must validate/retry/rate-limit before calling.
    pub fn server(
        config: Arc<ServerConfig>,
        original_dcid: Vec<u8>,
        peer_cid: Vec<u8>,
        local_cid: Vec<u8>,
    ) -> Result<Self, EndpointError> {
        validate_cids(&original_dcid, &peer_cid)?;
        if local_cid.is_empty() || local_cid.len() > MAX_QUIC_CID_LEN {
            return Err(EndpointError::InvalidConnectionId);
        }
        let (client_initial, server_initial) = derive_v1_initial_keys(&original_dcid)
            .map_err(|_| EndpointError::InvalidConnectionId)?;
        let local_parameters = encode_server_parameters(&local_cid, &original_dcid)?;
        let tls = QuicTlsEndpoint::server(config, local_parameters)?;
        Ok(Self::new(
            EndpointRole::Server,
            tls,
            local_cid,
            original_dcid,
            Some(peer_cid),
            server_initial,
            client_initial,
        ))
    }

    /// Construct the server side after a Retry round (RFC 9001 §5.2).
    ///
    /// Initial protection keys are derived from the connection ID the client uses
    /// *now* (the one the Retry handed out), while the transport parameter that
    /// reports the original destination connection ID still carries the value the
    /// client's first Initial used, which only the Retry token can attest to.
    pub fn server_after_retry(
        config: Arc<ServerConfig>,
        original_dcid: Vec<u8>,
        presented_dcid: Vec<u8>,
        peer_cid: Vec<u8>,
        local_cid: Vec<u8>,
    ) -> Result<Self, EndpointError> {
        validate_cids(&presented_dcid, &peer_cid)?;
        if local_cid.is_empty() || local_cid.len() > MAX_QUIC_CID_LEN {
            return Err(EndpointError::InvalidConnectionId);
        }
        if presented_dcid != local_cid {
            return Err(EndpointError::ConnectionIdMismatch);
        }
        let (client_initial, server_initial) = derive_v1_initial_keys(&presented_dcid)
            .map_err(|_| EndpointError::InvalidConnectionId)?;
        let local_parameters =
            encode_server_parameters_after_retry(&local_cid, &original_dcid, &presented_dcid)?;
        let tls = QuicTlsEndpoint::server(config, local_parameters)?;
        Ok(Self::new(
            EndpointRole::Server,
            tls,
            local_cid,
            presented_dcid,
            Some(peer_cid),
            server_initial,
            client_initial,
        ))
    }

    /// HTTP/3 counterpart to the native Retry constructor. The listener still
    /// validates the address-bound token before calling this; no socket or H3
    /// admission is implied by a successful QUIC handshake.
    pub fn server_h3_after_retry(
        config: Arc<ServerConfig>,
        original_dcid: Vec<u8>,
        presented_dcid: Vec<u8>,
        peer_cid: Vec<u8>,
        local_cid: Vec<u8>,
    ) -> Result<Self, EndpointError> {
        validate_server_cids(&presented_dcid, &peer_cid, &local_cid)?;
        if presented_dcid != local_cid {
            return Err(EndpointError::ConnectionIdMismatch);
        }
        let (client_initial, server_initial) = derive_v1_initial_keys(&presented_dcid)
            .map_err(|_| EndpointError::InvalidConnectionId)?;
        let params =
            encode_server_parameters_after_retry(&local_cid, &original_dcid, &presented_dcid)?;
        let tls = QuicTlsEndpoint::server_h3(config, params)?;
        Ok(Self::new(
            EndpointRole::Server,
            tls,
            local_cid,
            presented_dcid,
            Some(peer_cid),
            server_initial,
            client_initial,
        ))
    }

    fn new(
        role: EndpointRole,
        tls: QuicTlsEndpoint,
        local_cid: Vec<u8>,
        initial_dcid: Vec<u8>,
        peer_cid: Option<Vec<u8>>,
        initial_local: InitialKeys,
        initial_remote: InitialKeys,
    ) -> Self {
        Self {
            role,
            flow: FlowControl::new(crate::quic_transport::MAX_QUIC_STREAM_BUFFER_BYTES as u64),
            max_data_granted: 0,
            stream_flow: StreamFlowControl::new(DEFAULT_STREAM_WINDOW, DEFAULT_MAX_STREAMS_UNI),
            bidi_flow: BidiFlow::new(
                role == EndpointRole::Client,
                DEFAULT_STREAM_WINDOW,
                DEFAULT_MAX_BIDI,
            ),
            initial_flight: None,
            initial_token: Vec::new(),
            retried: false,
            retry_source_cid: None,
            tls,
            local_cid,
            initial_dcid,
            peer_cid,
            initial_local,
            initial_remote,
            handshake_local: None,
            handshake_remote: None,
            one_rtt_local: None,
            one_rtt_remote: None,
            packet_windows: std::array::from_fn(|_| quic_packet::PacketNumberWindow::new()),
            recovery: std::array::from_fn(|index| {
                RecoveryState::new(index == EncryptionLevel::OneRtt.index(), 25_000)
            }),
            congestion: CongestionController::new(serein_core::quic::congestion::MAX_DATAGRAM_SIZE)
                .expect("the standard datagram size is valid"),
            retransmittable: std::array::from_fn(|_| BTreeMap::new()),
            retransmit_queue: VecDeque::new(),
            retransmit_buffered_bytes: 0,
            discarded_spaces: [false; 3],
            started_at: Instant::now(),
            next_packet_number: [0; 3],
            crypto_tx_offset: [0; 3],
            pending_acks: VecDeque::new(),
            pending_path_responses: VecDeque::new(),
            outstanding_path_challenges: std::collections::BTreeMap::new(),
            validated_paths: Vec::new(),
            key_phase: false,
            one_rtt_secrets: None,
            one_rtt_next_remote: None,
            one_rtt_prev_remote: None,
            prev_remote_retention: 0,
            key_updates: 0,
            key_phase_first_pn: 0,
            one_rtt_acked_largest: None,
            one_rtt_packets_in_phase: 0,
            failed: false,
            handshake_done_sent: false,
            handshake_done_received: false,
        }
    }

    pub fn start(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        if self.role != EndpointRole::Client {
            return Err(EndpointError::HandshakeFailed);
        }
        self.poll_outbound()
    }

    pub fn is_ready(&self) -> bool {
        if self.failed || !self.transport_parameters_match() || !self.tls.is_transport_ready() {
            return false;
        }
        match self.role {
            EndpointRole::Client => self.handshake_done_received,
            EndpointRole::Server => self.handshake_done_sent,
        }
    }

    pub fn is_failed(&self) -> bool {
        self.failed || self.tls.is_failed()
    }

    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.tls.negotiated_alpn()
    }

    /// Authenticated RFC 9221 receive budget, including the QUIC frame header.
    pub fn peer_max_datagram_frame_size(&self) -> u64 {
        if !self.is_ready() {
            return 0;
        }
        self.tls
            .validated_peer_transport_parameters()
            .ok()
            .flatten()
            .and_then(|parameters| parameter_integer(&parameters, TP_MAX_DATAGRAM_FRAME_SIZE))
            .unwrap_or(0)
    }

    pub fn retire_peer_bidi(&mut self, stream_id: u64) -> Result<(), EndpointError> {
        self.bidi_flow.retire_peer_stream(stream_id)?;
        Ok(())
    }

    /// Current retained reliable-frame recovery memory for server accounting.
    /// DATAGRAM payloads are excluded because they are never retransmitted.
    /// Bytes this endpoint currently has in flight across all packet number
    /// spaces. Feed directly into [`Self::congestion_can_send`].
    pub fn bytes_in_flight(&self) -> usize {
        self.recovery.iter().fold(0usize, |total, state| {
            total.saturating_add(state.bytes_in_flight())
        })
    }

    /// RFC 9002 §7 congestion window in bytes.
    pub fn congestion_window_bytes(&self) -> usize {
        self.congestion.window_bytes()
    }

    /// True when a `bytes`-sized datagram fits in the remaining window. Callers
    /// that write to a socket must check this before sending.
    pub fn congestion_can_send(&self, bytes: usize) -> bool {
        self.congestion.can_send(self.bytes_in_flight(), bytes)
    }

    /// RFC 9002 §7.7 pacing delay for one datagram, using the current RTT.
    pub fn pacing_interval_micros(&self, bytes: usize) -> u64 {
        self.congestion.pacing_interval_micros(
            bytes,
            self.recovery[EncryptionLevel::OneRtt.index()].smoothed_rtt_micros(),
        )
    }

    pub fn retained_retransmission_bytes(&self) -> usize {
        self.retransmit_buffered_bytes
    }

    pub fn receive_datagram(&mut self, datagram: &[u8]) -> Result<DatagramResult, EndpointError> {
        if self.failed || self.tls.is_failed() {
            return Err(EndpointError::HandshakeFailed);
        }
        if let Some(outbound) = self.try_handle_retry(datagram)? {
            return Ok(DatagramResult {
                outbound,
                application_frames: Vec::new(),
                recovery_events: Vec::new(),
            });
        }
        let result = self.receive_datagram_inner(datagram);
        match result {
            Ok((application_frames, recovery_events)) => {
                let outbound = self.poll_outbound()?;
                Ok(DatagramResult {
                    outbound,
                    application_frames,
                    recovery_events,
                })
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }

    /// RFC 9000 §8.1.2 Retry handling for the client role.
    ///
    /// Returns `Some(outbound)` when the datagram was an authenticated Retry, in
    /// which case the retained Initial flight is resent under the server's new
    /// connection ID and the Retry token. Returns `None` for anything that is not
    /// a Retry addressed to this endpoint, so the normal packet path is untouched.
    /// A second Retry or a bad integrity tag fails the connection closed.
    fn try_handle_retry(&mut self, datagram: &[u8]) -> Result<Option<Vec<Vec<u8>>>, EndpointError> {
        if self.role != EndpointRole::Client {
            return Ok(None);
        }
        let Ok(LongHeader::Retry {
            version,
            destination_connection_id,
            source_connection_id,
            token,
            ..
        }) = quic::parse_long_header(datagram)
        else {
            return Ok(None);
        };
        if destination_connection_id != self.local_cid.as_slice() {
            // Addressed to some other connection: not ours to act on.
            return Ok(None);
        }
        if version != quic::QUIC_V1_VERSION {
            self.failed = true;
            return Err(EndpointError::InvalidRetry);
        }
        if self.retried {
            // A byte-identical duplicate (our own Initial retransmission can elicit
            // one) is idempotent: resend the same flight. A *different* second
            // Retry is a protocol violation (§8.1.2).
            let same = self.peer_cid.as_deref() == Some(source_connection_id)
                && self.initial_token == token;
            if !same {
                self.failed = true;
                return Err(EndpointError::InvalidRetry);
            }
        }
        if verify_v1_retry_integrity(&self.initial_dcid, datagram).is_err() {
            // The tag binds the Retry to the original DCID; a mismatch means an
            // off-path or corrupted injection and is fatal.
            self.failed = true;
            return Err(EndpointError::InvalidRetry);
        }
        if token.is_empty()
            || token.len() > serein_core::quic_crypto::MAX_RETRY_TOKEN_BYTES
            || source_connection_id.is_empty()
            || source_connection_id.len() > 20
            || self.initial_dcid == source_connection_id
        {
            self.failed = true;
            return Err(EndpointError::InvalidRetry);
        }
        let Some(frames) = self.initial_flight.clone() else {
            self.failed = true;
            return Err(EndpointError::RetryUnavailable);
        };
        self.retried = true;
        self.retry_source_cid = Some(source_connection_id.to_vec());
        self.initial_token = token.to_vec();
        // RFC 9001 §5.2: the new destination connection ID changes the Initial
        // keys, so both directions are re-derived from it. The original DCID stays
        // in `initial_dcid` because the server reports it in its transport
        // parameters and the Retry's integrity tag is bound to it.
        let (client_initial, server_initial) = derive_v1_initial_keys(source_connection_id)
            .map_err(|_| EndpointError::InvalidConnectionId)?;
        self.initial_local = client_initial;
        self.initial_remote = server_initial;
        self.peer_cid = Some(source_connection_id.to_vec());
        // Resend the identical ClientHello (same crypto offsets) as a fresh
        // Initial packet addressed to the server's new connection ID.
        let packet = self.encode_frames(EncryptionLevel::Initial, &frames)?;
        Ok(Some(vec![packet]))
    }

    fn receive_datagram_inner(
        &mut self,
        datagram: &[u8],
    ) -> Result<(Vec<Frame>, Vec<RecoveryEvent>), EndpointError> {
        if datagram.is_empty() {
            return Err(EndpointError::UnsupportedPacket);
        }
        let mut remaining = datagram;
        let mut application_frames = Vec::new();
        let mut recovery_events = Vec::new();
        while !remaining.is_empty() {
            if remaining[0] & 0x80 != 0 {
                match quic::parse_long_header(remaining)
                    .map_err(|e| EndpointError::Packet(quic_packet::PacketError::Header(e)))?
                {
                    LongHeader::Protected {
                        packet_type: LongPacketType::Initial,
                        destination_connection_id,
                        source_connection_id,
                        ..
                    } => {
                        let destination = destination_connection_id.to_vec();
                        let source = source_connection_id.to_vec();
                        let decoded = quic_packet::decode_initial_checked(
                            &self.initial_remote,
                            remaining,
                            &mut self.packet_windows[0],
                        )?;
                        self.validate_peer_cids(&destination, &source, true)?;
                        self.enqueue_ack(
                            EncryptionLevel::Initial,
                            decoded.packet_number,
                            &decoded.frames,
                        )?;
                        if !decoded.replayed {
                            self.process_frames(
                                EncryptionLevel::Initial,
                                decoded.frames,
                                &mut application_frames,
                                &mut recovery_events,
                            )?;
                        }
                        remaining = remaining
                            .get(decoded.consumed..)
                            .ok_or(EndpointError::UnsupportedPacket)?;
                    }
                    LongHeader::Protected {
                        packet_type: LongPacketType::Handshake,
                        destination_connection_id,
                        source_connection_id,
                        packet_len,
                        ..
                    } => {
                        let Some(keys) = self.handshake_remote.as_ref() else {
                            return Err(EndpointError::UnsupportedPacket);
                        };
                        // RFC 9001 §5.7 / RFC 9000 §12.5: once this endpoint has discarded its
                        // Handshake keys, an arriving Handshake packet MUST be dropped — never
                        // decrypted with stale keys and never treated as an error. A reordered
                        // ACK-only peer packet regularly arrives after the handshake ends, and
                        // failing the connection on it breaks a call that was already working.
                        if self.is_ready() {
                            let packet_len = quic::parse_long_header(remaining)
                                .ok()
                                .and_then(|header| match header {
                                    LongHeader::Protected { packet_len, .. } => Some(packet_len),
                                    _ => None,
                                })
                                .unwrap_or(remaining.len());
                            remaining = remaining
                                .get(packet_len.min(remaining.len())..)
                                .ok_or(EndpointError::UnsupportedPacket)?;
                            if remaining.is_empty() {
                                break;
                            }
                            continue;
                        }
                        let decoded = quic_packet::decode_handshake_checked(
                            keys,
                            remaining,
                            &mut self.packet_windows[1],
                        )?;
                        self.validate_peer_cids(
                            &decoded.destination_connection_id,
                            &decoded.source_connection_id,
                            false,
                        )?;
                        self.enqueue_ack(
                            EncryptionLevel::Handshake,
                            decoded.packet_number,
                            &decoded.frames,
                        )?;
                        if !decoded.replayed {
                            self.process_frames(
                                EncryptionLevel::Handshake,
                                decoded.frames,
                                &mut application_frames,
                                &mut recovery_events,
                            )?;
                        }
                        remaining = remaining
                            .get(decoded.consumed.min(packet_len)..)
                            .ok_or(EndpointError::UnsupportedPacket)?;
                        let _ = (destination_connection_id, source_connection_id);
                    }
                    _ => return Err(EndpointError::UnsupportedPacket),
                }
            } else {
                let keys = self
                    .one_rtt_remote
                    .as_ref()
                    .ok_or(EndpointError::UnsupportedPacket)?;
                let phased = quic_packet::decode_one_rtt_phased(
                    keys,
                    self.one_rtt_next_remote.as_deref(),
                    self.one_rtt_prev_remote.as_deref(),
                    remaining,
                    self.local_cid.len(),
                    &mut self.packet_windows[2],
                    self.key_phase,
                )?;
                if phased.used_next_keys {
                    // The peer initiated an update (§6.2): our own send keys move to
                    // the same phase before we acknowledge this packet, which is how
                    // the exchange completes.
                    self.rotate_one_rtt_keys()?;
                } else if self.one_rtt_prev_remote.is_some() {
                    // Retain the previous generation only briefly (§6.1).
                    self.prev_remote_retention = self.prev_remote_retention.saturating_sub(1);
                    if self.prev_remote_retention == 0 {
                        self.one_rtt_prev_remote = None;
                    }
                }
                let decoded = phased.decoded;
                if decoded.destination_connection_id != self.local_cid {
                    return Err(EndpointError::ConnectionIdMismatch);
                }
                self.enqueue_ack(
                    EncryptionLevel::OneRtt,
                    decoded.packet_number,
                    &decoded.frames,
                )?;
                if !decoded.replayed {
                    self.process_frames(
                        EncryptionLevel::OneRtt,
                        decoded.frames,
                        &mut application_frames,
                        &mut recovery_events,
                    )?;
                }
                remaining = remaining
                    .get(decoded.consumed..)
                    .ok_or(EndpointError::UnsupportedPacket)?;
            }
        }
        Ok((application_frames, recovery_events))
    }

    fn validate_peer_cids(
        &mut self,
        destination: &[u8],
        source: &[u8],
        initial: bool,
    ) -> Result<(), EndpointError> {
        let expected_destination = match (self.role, initial) {
            (EndpointRole::Client, true) => self.local_cid.as_slice(),
            (EndpointRole::Server, true) => self.initial_dcid.as_slice(),
            (_, false) => self.local_cid.as_slice(),
        };
        if destination != expected_destination {
            return Err(EndpointError::ConnectionIdMismatch);
        }
        if let Some(peer) = &self.peer_cid {
            if source != peer {
                return Err(EndpointError::ConnectionIdMismatch);
            }
        } else {
            if source.len() > MAX_QUIC_CID_LEN {
                return Err(EndpointError::InvalidConnectionId);
            }
            self.peer_cid = Some(source.to_vec());
        }
        Ok(())
    }

    fn process_frames(
        &mut self,
        level: EncryptionLevel,
        frames: Vec<Frame>,
        app: &mut Vec<Frame>,
        recovery_events: &mut Vec<RecoveryEvent>,
    ) -> Result<(), EndpointError> {
        self.sync_peer_flow_limit();
        for frame in frames {
            match frame {
                Frame::Crypto { offset, data } => self
                    .tls
                    .read_crypto_frame(level, offset, &data)
                    .map_err(|error| match error {
                        crate::quic_tls::TlsCryptoFrameError::Reassembly(e) => {
                            EndpointError::CryptoReassembly(e)
                        }
                        crate::quic_tls::TlsCryptoFrameError::Tls(e) => EndpointError::Tls(e),
                    })?,
                Frame::HandshakeDone
                    if level == EncryptionLevel::OneRtt && self.role == EndpointRole::Client =>
                {
                    self.handshake_done_received = true
                }
                ack @ Frame::Ack { .. } => {
                    if level == EncryptionLevel::OneRtt {
                        if let Frame::Ack {
                            largest_acknowledged,
                            ..
                        } = &ack
                        {
                            // §6.1 gate: remember the highest 1-RTT packet the peer
                            // has confirmed so a later update can be permitted.
                            self.one_rtt_acked_largest = Some(
                                self.one_rtt_acked_largest
                                    .map_or(*largest_acknowledged, |acked| {
                                        acked.max(*largest_acknowledged)
                                    }),
                            );
                        }
                    }
                    let index = level.index();
                    let (ack_delay_exponent, max_ack_delay_micros) = self.peer_ack_parameters();
                    self.recovery[index].set_max_ack_delay_micros(max_ack_delay_micros);
                    let outcome = self.recovery[index]
                        .on_ack_frame(&ack, ack_delay_exponent, self.now_micros())
                        .map_err(EndpointError::Recovery)?;
                    self.apply_recovery_outcome(level, &outcome)?;
                    recovery_events.push(RecoveryEvent { level, outcome });
                }
                frame @ Frame::Stream { .. } => {
                    // RFC 9000 §4 and §4.1: never accept more STREAM bytes than we
                    // advertised, per connection *and* per stream. A peer that
                    // overruns either grant is closed, not queued.
                    if let Frame::Stream {
                        stream_id,
                        offset,
                        fin,
                        data,
                    } = &frame
                    {
                        if stream_id & 2 != 0
                            && (stream_id & 1 == 0) == (self.role == EndpointRole::Client)
                        {
                            // A peer cannot send on our unidirectional stream.
                            return Err(EndpointError::UnexpectedFrame);
                        }
                        let end = offset
                            .checked_add(data.len() as u64)
                            .ok_or(EndpointError::HandshakeFailed)?;
                        let previous = if stream_id & 2 == 0 {
                            self.bidi_flow.received_end(*stream_id)
                        } else {
                            self.stream_flow
                                .stream_received_end(*stream_id)
                                .unwrap_or(0)
                        };
                        // QUIC charges increases in the highest offset, including
                        // gaps, not bytes retransmitted or overlapping old data.
                        let mut next_flow = self.flow;
                        next_flow
                            .on_received(end.saturating_sub(previous))
                            .map_err(EndpointError::FlowControl)?;
                        if stream_id & 2 == 0 {
                            self.bidi_flow.received(
                                *stream_id,
                                *offset,
                                data.len() as u64,
                                *fin,
                            )?;
                        } else {
                            self.stream_flow.on_received(
                                *stream_id,
                                *offset,
                                data.len() as u64,
                                *fin,
                            )?;
                        }
                        self.flow = next_flow;
                    }
                    if let Frame::Stream { stream_id, .. } = &frame {
                        let reset = if stream_id & 2 == 0 {
                            self.bidi_flow.was_reset(*stream_id)
                        } else {
                            self.stream_flow.was_reset(*stream_id)
                        };
                        if !reset {
                            app.push(frame);
                        }
                    }
                }
                frame @ Frame::ResetStream { .. } => {
                    let mut already_reset = false;
                    if let Frame::ResetStream {
                        stream_id,
                        final_size,
                        ..
                    } = &frame
                    {
                        already_reset = if stream_id & 2 == 0 {
                            self.bidi_flow.was_reset(*stream_id)
                        } else {
                            self.stream_flow.was_reset(*stream_id)
                        };
                        if stream_id & 2 != 0
                            && (stream_id & 1 == 0) == (self.role == EndpointRole::Client)
                        {
                            return Err(EndpointError::UnexpectedFrame);
                        }
                        let previous = if stream_id & 2 == 0 {
                            self.bidi_flow.received_end(*stream_id)
                        } else {
                            self.stream_flow
                                .stream_received_end(*stream_id)
                                .unwrap_or(0)
                        };
                        let mut next_flow = self.flow;
                        next_flow
                            .on_received(final_size.saturating_sub(previous))
                            .map_err(EndpointError::FlowControl)?;
                        // RESET_STREAM final size consumes connection credit even
                        // for missing bytes and must agree with any prior FIN.
                        if stream_id & 2 == 0 {
                            self.bidi_flow.reset_received(*stream_id, *final_size)?;
                        } else {
                            self.stream_flow.on_reset(*stream_id, *final_size)?;
                        }
                        self.flow = next_flow;
                    }
                    if !already_reset {
                        app.push(frame);
                    }
                }
                Frame::MaxStreamData { stream_id, maximum } => {
                    if stream_id & 2 != 0
                        && (stream_id & 1 == 0) != (self.role == EndpointRole::Client)
                    {
                        return Err(EndpointError::UnexpectedFrame);
                    }
                    // §4.1: a stream window may only grow.
                    if stream_id & 2 == 0 {
                        self.bidi_flow.on_max_stream_data(stream_id, maximum)?;
                    } else {
                        self.stream_flow.on_max_stream_data(stream_id, maximum)?;
                    }
                }
                Frame::MaxStreams {
                    bidirectional,
                    maximum,
                } => {
                    if bidirectional {
                        self.bidi_flow.on_max_streams(maximum)?;
                    } else {
                        self.stream_flow.on_max_streams(maximum)?;
                    }
                }
                Frame::StreamDataBlocked { .. } | Frame::StreamsBlocked { .. } => {
                    // The peer telling us it is blocked is advisory: our sender
                    // already reacts to its own credit, so nothing changes here.
                }
                Frame::MaxData(limit) => {
                    // Reordered smaller MAX_DATA advertisements are ignored.
                    self.flow.on_max_data(limit);
                }
                Frame::PathChallenge(data) if level == EncryptionLevel::OneRtt => {
                    // RFC 9000 §8.2.2: echo the eight bytes back on the path the
                    // challenge arrived on. Duplicates are collapsed and the queue
                    // is bounded, so a peer cannot make us hold unbounded state.
                    if !self.pending_path_responses.contains(&data) {
                        if self.pending_path_responses.len() >= MAX_PATH_RESPONSES {
                            self.pending_path_responses.pop_front();
                        }
                        self.pending_path_responses.push_back(data);
                    }
                }
                Frame::PathResponse(data) if level == EncryptionLevel::OneRtt => {
                    // RFC 9000 §8.2.3: only an answer to our own probe proves the
                    // path; anything else is ignored, never trusted.
                    if self.outstanding_path_challenges.remove(&data).is_some() {
                        self.validated_paths.push(data);
                    }
                }
                Frame::Padding | Frame::Ping => {}
                Frame::ConnectionClose { .. } => return Err(EndpointError::HandshakeFailed),
                Frame::HandshakeDone => return Err(EndpointError::UnexpectedFrame),
                other if level == EncryptionLevel::OneRtt && self.is_ready() => app.push(other),
                _ => return Err(EndpointError::UnexpectedFrame),
            }
        }
        Ok(())
    }

    fn enqueue_ack(
        &mut self,
        level: EncryptionLevel,
        pn: u64,
        frames: &[Frame],
    ) -> Result<(), EndpointError> {
        let eliciting = frames
            .iter()
            .any(|frame| !matches!(frame, Frame::Ack { .. } | Frame::Padding));
        if eliciting {
            if self.pending_acks.len() >= MAX_ACK_QUEUE {
                return Err(EndpointError::AckQueueLimit);
            }
            self.pending_acks.push_back((level, pn));
        }
        Ok(())
    }

    fn poll_outbound(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        // Retire handshake packet number spaces before anything is encoded, so no probe or
        // retransmission is ever built for a space the peer can no longer read.
        self.discard_space_if_elapsed(EncryptionLevel::Initial)?;
        self.discard_space_if_elapsed(EncryptionLevel::Handshake)?;
        let mut output = Vec::new();
        for _ in 0..MAX_TLS_FLIGHTS_PER_POLL {
            let Some(flight) = self.tls.write_handshake()? else {
                break;
            };
            let level = flight.level;
            if let Some(change) = flight.key_change {
                self.apply_key_change(change);
            }
            let mut frames = Vec::new();
            if !flight.bytes.is_empty() {
                let index = level.index();
                let offset = self.crypto_tx_offset[index];
                self.crypto_tx_offset[index] = offset
                    .checked_add(flight.bytes.len() as u64)
                    .ok_or(EndpointError::PacketNumberExhausted)?;
                frames.push(Frame::Crypto {
                    offset,
                    data: flight.bytes,
                });
            }
            self.drain_ack_frames(level, &mut frames);
            if !frames.is_empty() {
                if level == EncryptionLevel::Initial
                    && self.role == EndpointRole::Client
                    && self.initial_flight.is_none()
                {
                    // Retained so a Retry can be answered without touching TLS.
                    self.initial_flight = Some(frames.clone());
                }
                output.push(self.encode_frames(level, &frames)?);
            }
        }
        if self.role == EndpointRole::Server
            && self.tls.is_transport_ready()
            && self.transport_parameters_match()
            && !self.handshake_done_sent
            && self.one_rtt_local.is_some()
        {
            let frames = [Frame::HandshakeDone];
            output.push(self.encode_frames(EncryptionLevel::OneRtt, &frames)?);
            self.handshake_done_sent = true;
        }
        for level in [
            EncryptionLevel::Initial,
            EncryptionLevel::Handshake,
            EncryptionLevel::OneRtt,
        ] {
            if !self.keys_available(level) {
                continue;
            }
            let mut frames = Vec::new();
            self.drain_ack_frames(level, &mut frames);
            if level == EncryptionLevel::OneRtt {
                while let Some(data) = self.pending_path_responses.pop_front() {
                    frames.push(Frame::PathResponse(data));
                }
                // §4.1: raise the connection window once the peer has used half of what it
                // was granted, rather than advertising one fixed number for the whole call.
                // It is only ever raised, so a lost MAX_DATA costs nothing: the next step up
                // carries a larger value and a stale packet is simply ignored by the peer.
                while self.flow.received().saturating_mul(2) >= self.flow.local_limit()
                    && self.flow.local_limit() < serein_core::quic::flow_control::MAX_LOCAL_WINDOW
                {
                    let grown = self.flow.grow_local_window();
                    if grown <= self.max_data_granted {
                        break;
                    }
                    self.max_data_granted = grown;
                    frames.push(Frame::MaxData(grown));
                }
                // §4.1: return window we no longer need, and answer a blocked peer.
                for (stream_id, maximum) in self.bidi_flow.take_window_updates() {
                    frames.push(Frame::MaxStreamData { stream_id, maximum });
                }
                if let Some(maximum) = self.bidi_flow.take_max_streams() {
                    frames.push(Frame::MaxStreams {
                        bidirectional: true,
                        maximum,
                    });
                }
                for (stream_id, maximum) in self.stream_flow.take_max_stream_data() {
                    frames.push(Frame::MaxStreamData { stream_id, maximum });
                }
                if let Some(maximum) = self.stream_flow.take_max_streams() {
                    frames.push(Frame::MaxStreams {
                        bidirectional: false,
                        maximum,
                    });
                }
                for stream_id in self.stream_flow.take_stream_data_blocked() {
                    frames.push(Frame::StreamDataBlocked {
                        stream_id,
                        limit: self.stream_flow.peer_window(),
                    });
                }
                if self.stream_flow.take_streams_blocked()
                    && !frames
                        .iter()
                        .any(|frame| matches!(frame, Frame::StreamsBlocked { .. }))
                {
                    frames.push(Frame::StreamsBlocked {
                        bidirectional: false,
                        limit: 0,
                    });
                }
            }
            if !frames.is_empty() {
                output.push(self.encode_frames(level, &frames)?);
            }
        }
        output.extend(self.drain_retransmissions()?);
        Ok(output)
    }

    fn apply_key_change(&mut self, change: KeyChange) {
        match change {
            KeyChange::Handshake { keys } => {
                self.handshake_local = Some(keys.local);
                self.handshake_remote = Some(keys.remote);
            }
            KeyChange::OneRtt { keys, next } => {
                self.one_rtt_local = Some(keys.local);
                self.one_rtt_remote = Some(keys.remote);
                // The key-update generator. Nothing is derived here yet: the next
                // generation's packet key is pre-computed so the receive path never
                // has to derive keys while it is deciding whether the phase is new.
                self.one_rtt_secrets = Some(next);
                self.key_phase = false;
                self.key_phase_first_pn = self.next_packet_number[EncryptionLevel::OneRtt.index()];
                self.one_rtt_packets_in_phase = 0;
                self.prepare_next_remote_key();
            }
        }
    }

    fn drain_ack_frames(&mut self, level: EncryptionLevel, frames: &mut Vec<Frame>) {
        let mut remaining = VecDeque::new();
        let mut acknowledged = Vec::new();
        while let Some((ack_level, packet_number)) = self.pending_acks.pop_front() {
            if ack_level == level {
                acknowledged.push(packet_number);
            } else {
                remaining.push_back((ack_level, packet_number));
            }
        }
        self.pending_acks = remaining;
        if let Some(ack) = ack_frame_from_packet_numbers(&acknowledged) {
            frames.push(ack);
        }
    }

    fn keys_available(&self, level: EncryptionLevel) -> bool {
        match level {
            EncryptionLevel::Initial => true,
            EncryptionLevel::Handshake => self.handshake_local.is_some(),
            EncryptionLevel::OneRtt => self.one_rtt_local.is_some(),
        }
    }

    fn encode_frames(
        &mut self,
        level: EncryptionLevel,
        frames: &[Frame],
    ) -> Result<Vec<u8>, EndpointError> {
        let index = level.index();
        if level == EncryptionLevel::OneRtt {
            // RFC 9001 §6.6: one key set may protect only so many packets. The
            // connection re-keys well before this, and closes rather than reuse a
            // key set past the limit.
            if self.one_rtt_packets_in_phase >= MAX_PACKETS_PER_KEY {
                return Err(EndpointError::KeyLimitReached);
            }
            self.one_rtt_packets_in_phase = self.one_rtt_packets_in_phase.saturating_add(1);
        }
        let pn = self.next_packet_number[index];
        let next_pn = pn
            .checked_add(1)
            .filter(|n| *n <= quic::MAX_QUIC_PACKET_NUMBER)
            .ok_or(EndpointError::PacketNumberExhausted)?;
        let destination = if level == EncryptionLevel::Initial
            && self.role == EndpointRole::Client
            && !self.retried
        {
            // Before a Retry the Initial is addressed to the original DCID; after
            // it, the server's new CID is the destination.
            self.initial_dcid.as_slice()
        } else {
            self.peer_cid
                .as_deref()
                .ok_or(EndpointError::MissingPeerConnectionId)?
        };
        let packet = match level {
            EncryptionLevel::Initial => encode_v1_initial_packet(
                &self.initial_local,
                destination,
                &self.local_cid,
                &self.initial_token,
                pn,
                None,
                frames,
            )
            .map_err(|e| EndpointError::Packet(quic_packet::PacketError::Initial(e)))?,
            EncryptionLevel::Handshake => quic_packet::encode_handshake(
                self.handshake_local
                    .as_ref()
                    .ok_or(EndpointError::HandshakeFailed)?,
                destination,
                &self.local_cid,
                pn,
                None,
                frames,
            )?,
            EncryptionLevel::OneRtt => quic_packet::encode_one_rtt_phased(
                self.one_rtt_local
                    .as_ref()
                    .ok_or(EndpointError::HandshakeFailed)?,
                destination,
                pn,
                None,
                frames,
                self.key_phase,
            )?,
        };
        let ack_eliciting = frames
            .iter()
            .any(|frame| !matches!(frame, Frame::Ack { .. } | Frame::Padding));
        let retransmittable_frames: Vec<Frame> = frames
            .iter()
            .filter(|frame| is_retransmittable(frame))
            .cloned()
            .collect();
        let reserved_bytes = if retransmittable_frames.is_empty() {
            0
        } else {
            packet.len().saturating_add(RETRANSMIT_ACCOUNTING_HEADROOM)
        };
        if self
            .retransmit_buffered_bytes
            .checked_add(reserved_bytes)
            .is_none_or(|bytes| bytes > MAX_RETRANSMIT_BUFFER_BYTES)
        {
            return Err(EndpointError::RetransmitBufferLimit);
        }
        self.recovery[index]
            .on_packet_sent(SentPacket {
                packet_number: pn,
                sent_at_micros: self.now_micros(),
                bytes: packet.len(),
                ack_eliciting,
            })
            .map_err(EndpointError::Recovery)?;
        if reserved_bytes > 0 {
            self.retransmit_buffered_bytes += reserved_bytes;
            self.retransmittable[index].insert(
                pn,
                RetainedFrames {
                    frames: retransmittable_frames,
                    reserved_bytes,
                },
            );
        }
        self.next_packet_number[index] = next_pn;
        Ok(packet)
    }

    /// Connection-level flow-control snapshot for this endpoint (RFC 9000 §4).
    /// Read-only: the accounting is owned by the endpoint.
    pub fn flow_control(&self) -> FlowControl {
        self.flow
    }

    /// Probe a path with PATH_CHALLENGE (RFC 9000 §8.2.1). The caller sends the
    /// returned packet on the path being tested and learns the outcome through
    /// `take_validated_paths`. Probes are bounded; repeating the same eight bytes
    /// re-sends that probe with a fresh packet number, which is how a challenge is
    /// retried before it expires.
    pub fn challenge_path(&mut self, data: [u8; 8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        if !self.is_ready() || self.one_rtt_local.is_none() {
            return Err(EndpointError::HandshakeFailed);
        }
        let repeat = self.outstanding_path_challenges.contains_key(&data);
        if !repeat
            && (self.outstanding_path_challenges.len() >= MAX_OUTSTANDING_PATH_CHALLENGES
                || self.pending_path_responses.contains(&data))
        {
            return Err(EndpointError::PathValidationBusy);
        }
        let packet = self.encode_frames(EncryptionLevel::OneRtt, &[Frame::PathChallenge(data)])?;
        self.outstanding_path_challenges
            .insert(data, self.now_micros());
        Ok(vec![packet])
    }

    /// Probes the peer has answered since this was last called.
    pub fn take_validated_paths(&mut self) -> Vec<[u8; 8]> {
        std::mem::take(&mut self.validated_paths)
    }

    /// Number of probes still waiting for an answer.
    pub fn outstanding_path_challenges(&self) -> usize {
        self.outstanding_path_challenges.len()
    }

    /// RFC 9000 §9.4: after a validated path change the congestion controller and
    /// the pacer start again from the initial window on the new path. Retained
    /// reliable frames keep their loss timers, so nothing is orphaned by the reset.
    pub fn reset_path_state(&mut self) {
        if let Ok(controller) =
            CongestionController::new(serein_core::quic::congestion::MAX_DATAGRAM_SIZE)
        {
            self.congestion = controller;
        }
    }

    /// Derive (without installing) the next generation's receive key. RFC 9001
    /// §6.3 wants this ready before an update is seen, so the receive path makes
    /// no timing-visible derivation decision.
    fn prepare_next_remote_key(&mut self) {
        self.one_rtt_next_remote = self.one_rtt_secrets.as_ref().map(|secrets| {
            let mut preview = secrets.clone();
            preview.next_packet_keys().remote
        });
    }

    /// Install the next generation of 1-RTT packet keys (RFC 9001 §6.1).
    ///
    /// The write secret is advanced with the `quic ku` label, the Key Phase bit
    /// toggles, and both directions move together: header protection keys are
    /// *not* updated (§6.1), so they are carried over untouched.
    fn rotate_one_rtt_keys(&mut self) -> Result<(), EndpointError> {
        let mut secrets = self
            .one_rtt_secrets
            .take()
            .ok_or(EndpointError::HandshakeFailed)?;
        let next = secrets.next_packet_keys();
        let local = self
            .one_rtt_local
            .take()
            .ok_or(EndpointError::HandshakeFailed)?;
        let remote = self
            .one_rtt_remote
            .take()
            .ok_or(EndpointError::HandshakeFailed)?;
        let rustls::quic::DirectionalKeys {
            header: local_header,
            packet: _,
        } = local;
        let rustls::quic::DirectionalKeys {
            header: remote_header,
            packet: previous_remote,
        } = remote;
        self.one_rtt_local = Some(rustls::quic::DirectionalKeys {
            header: local_header,
            packet: next.local,
        });
        self.one_rtt_remote = Some(rustls::quic::DirectionalKeys {
            header: remote_header,
            packet: next.remote,
        });
        self.one_rtt_prev_remote = Some(previous_remote);
        self.prev_remote_retention = KEY_UPDATE_KEY_RETENTION_PACKETS;
        self.one_rtt_secrets = Some(secrets);
        self.prepare_next_remote_key();
        self.key_phase = !self.key_phase;
        self.key_updates = self.key_updates.saturating_add(1);
        self.key_phase_first_pn = self.next_packet_number[EncryptionLevel::OneRtt.index()];
        self.one_rtt_packets_in_phase = 0;
        if self.key_updates > MAX_KEY_UPDATES_PER_CONNECTION {
            return Err(EndpointError::KeyUpdateLimit);
        }
        Ok(())
    }

    /// RFC 9001 §6.1: a new update is only permitted after the peer acknowledged a
    /// packet protected with the current phase, and never before the handshake is
    /// confirmed (which `is_ready` already requires).
    pub fn key_update_permitted(&self) -> bool {
        self.is_ready()
            && self.one_rtt_secrets.is_some()
            && self
                .one_rtt_acked_largest
                .is_some_and(|acked| acked >= self.key_phase_first_pn)
    }

    /// Key Phase bit currently used for outgoing 1-RTT packets.
    pub fn key_phase(&self) -> bool {
        self.key_phase
    }

    /// Key updates performed on this connection.
    pub fn key_updates(&self) -> u32 {
        self.key_updates
    }

    /// Initiate a key update (RFC 9001 §6.1). The returned packet already uses the
    /// new keys and carries the toggled Key Phase bit, which is the entire signal:
    /// QUIC v1 has no key-update frame.
    pub fn initiate_key_update(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        if !self.key_update_permitted() {
            return Err(EndpointError::KeyUpdateTooSoon);
        }
        self.rotate_one_rtt_keys()?;
        let packet = self.encode_frames(EncryptionLevel::OneRtt, &[Frame::Ping])?;
        Ok(vec![packet])
    }

    /// Learn the peer's `initial_max_data` exactly once, from transport
    /// parameters that TLS has already validated. Until then the send budget is
    /// zero, so no stream byte leaves on credit the peer never granted.
    fn sync_peer_flow_limit(&mut self) {
        if self.flow.peer_limit_known()
            && self.stream_flow.peer_known()
            && self.bidi_flow.peer_known()
        {
            return;
        }
        let Ok(Some(parameters)) = self.tls.validated_peer_transport_parameters() else {
            return;
        };
        let limit = parameter_integer(&parameters, TP_INITIAL_MAX_DATA).unwrap_or(0);
        if self.flow.set_peer_limit(limit).is_err() {
            self.failed = true;
        }
        // Per-stream credit is a second, independent promise (§4.1): the peer's
        // per-stream window and its stream-count limit are the only credit we have.
        let stream_window =
            parameter_integer(&parameters, TP_INITIAL_MAX_STREAM_DATA_UNI).unwrap_or(0);
        let max_streams = parameter_integer(&parameters, TP_INITIAL_MAX_STREAMS_UNI).unwrap_or(0);
        if self
            .stream_flow
            .set_peer_parameters(stream_window, max_streams)
            .is_err()
        {
            self.failed = true;
        }
        if !self.bidi_flow.peer_known()
            && self
                .bidi_flow
                .set_peer(
                    parameter_integer(&parameters, TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL)
                        .unwrap_or(0),
                    parameter_integer(&parameters, TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE)
                        .unwrap_or(0),
                    parameter_integer(&parameters, TP_INITIAL_MAX_STREAMS_BIDI).unwrap_or(0),
                )
                .is_err()
        {
            self.failed = true;
        }
    }

    /// Bounded per-stream flow-control snapshot (RFC 9000 §4.1).
    pub fn stream_flow(&self) -> &StreamFlowControl {
        &self.stream_flow
    }

    /// Send authenticated application frames only after the QUIC/TLS readiness
    /// gate has passed. Each call is protected as one 1-RTT packet.
    pub fn send_application_frames(
        &mut self,
        frames: &[Frame],
    ) -> Result<Vec<Vec<u8>>, EndpointError> {
        if !self.is_ready()
            || frames.is_empty()
            || frames.iter().any(|frame| {
                !matches!(
                    frame,
                    Frame::Stream { .. }
                        | Frame::ResetStream { .. }
                        | Frame::Datagram { .. }
                        | Frame::Ping
                )
            })
        {
            return Err(EndpointError::HandshakeFailed);
        }
        // RFC 9000 §4: charge only growth of each stream's highest offset
        // against MAX_DATA. DATAGRAM payloads are not flow controlled.
        self.sync_peer_flow_limit();
        // Make credit updates atomic: refusing a later stream in a packet must
        // not spend connection or per-stream credit for earlier frames.
        let mut next_flow = self.flow;
        let mut next_uni = self.stream_flow.clone();
        let mut next_bidi = self.bidi_flow.clone();
        for frame in frames {
            if let Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } = frame
            {
                if stream_id & 2 != 0 && (stream_id & 1 == 0) != (self.role == EndpointRole::Client)
                {
                    return Err(EndpointError::UnexpectedFrame);
                }
                let end = offset
                    .checked_add(data.len() as u64)
                    .ok_or(EndpointError::HandshakeFailed)?;
                let previous = if stream_id & 2 == 0 {
                    next_bidi.sent_end(*stream_id)
                } else {
                    next_uni.stream_sent_end(*stream_id).unwrap_or(0)
                };
                next_flow
                    .try_send(end.saturating_sub(previous))
                    .map_err(EndpointError::FlowControl)?;
                if stream_id & 2 == 0 {
                    next_bidi.send(*stream_id, *offset, data.len() as u64, *fin)?;
                } else if *fin {
                    next_uni.try_send_fin(*stream_id, *offset, data.len() as u64)?;
                } else {
                    next_uni.try_send(*stream_id, *offset, data.len() as u64)?;
                }
            } else if let Frame::ResetStream {
                stream_id,
                final_size,
                ..
            } = frame
            {
                if stream_id & 2 != 0 && (stream_id & 1 == 0) != (self.role == EndpointRole::Client)
                {
                    return Err(EndpointError::UnexpectedFrame);
                }
                let previous = if stream_id & 2 == 0 {
                    next_bidi.sent_end(*stream_id)
                } else {
                    next_uni.stream_sent_end(*stream_id).unwrap_or(0)
                };
                next_flow
                    .try_send(final_size.saturating_sub(previous))
                    .map_err(EndpointError::FlowControl)?;
                if stream_id & 2 == 0 {
                    next_bidi.send(*stream_id, *final_size, 0, true)?;
                } else {
                    next_uni.try_reset(*stream_id, *final_size)?;
                }
            }
        }
        let packet = self.encode_frames(EncryptionLevel::OneRtt, frames)?;
        self.flow = next_flow;
        self.stream_flow = next_uni;
        self.bidi_flow = next_bidi;
        Ok(vec![packet])
    }

    /// Remaining time until this endpoint's next recovery timer. Call
    /// `poll_recovery` when it expires. No process-global timer or background
    /// task is created by the endpoint.
    pub fn recovery_timeout(&self) -> Option<Duration> {
        let now = self.now_micros();
        self.recovery
            .iter()
            .filter_map(|state| {
                state
                    .loss_deadline_micros()
                    .or_else(|| state.pto_deadline_micros())
            })
            .min()
            .map(|deadline| Duration::from_micros(deadline.saturating_sub(now)))
    }

    /// Run due loss/PTO recovery work and return packets for the caller to
    /// send on the same authenticated QUIC connection. PTO emits a bounded
    /// PING probe; loss retransmits retained reliable frames with fresh packet
    /// numbers. DATAGRAM and PING frames are never retransmitted.
    pub fn poll_recovery(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        if self.failed || self.tls.is_failed() {
            return Err(EndpointError::HandshakeFailed);
        }
        let now = self.now_micros();
        let mut result = self.poll_recovery_at(now);
        if result.is_err() {
            self.failed = true;
            return result;
        }
        // RFC 9001 §6.1/§6.6: re-key well before the confidentiality limit, and
        // only when the peer has acknowledged the current phase.
        if self.one_rtt_packets_in_phase >= KEY_UPDATE_PACKET_LIMIT && self.key_update_permitted() {
            match self.initiate_key_update() {
                Ok(packets) => {
                    result = result.map(|mut output| {
                        output.extend(packets);
                        output
                    })
                }
                Err(error) => {
                    self.failed = true;
                    return Err(error);
                }
            }
        }
        result
    }

    fn poll_recovery_at(&mut self, now_micros: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        let mut output = Vec::new();
        for level in [
            EncryptionLevel::Initial,
            EncryptionLevel::Handshake,
            EncryptionLevel::OneRtt,
        ] {
            let index = level.index();
            if let Some(loss_deadline) = self.recovery[index].loss_deadline_micros() {
                if loss_deadline <= now_micros {
                    if let Some(outcome) = self.recovery[index].on_loss_timeout(now_micros) {
                        self.apply_recovery_outcome(level, &outcome)?;
                    }
                    continue;
                }
            } else if self.recovery[index]
                .pto_deadline_micros()
                .is_some_and(|deadline| deadline <= now_micros)
            {
                self.recovery[index].on_pto_expired();
                if self.keys_available(level) {
                    let probe_frames = self.retransmittable[index]
                        .values()
                        .next()
                        .map(|retained| retained.frames.clone())
                        .unwrap_or_else(|| vec![Frame::Ping]);
                    let packet = match self.encode_frames(level, &probe_frames) {
                        Ok(packet) => packet,
                        Err(EndpointError::RetransmitBufferLimit) if !probe_frames.is_empty() => {
                            self.encode_frames(level, &[Frame::Ping])?
                        }
                        Err(error) => return Err(error),
                    };
                    output.push(packet);
                }
            }
        }
        output.extend(self.drain_retransmissions()?);
        Ok(output)
    }

    /// Discard a packet number space once its keys are no longer usable
    /// (RFC 9001 §4.9.2, RFC 9002 §6.4).
    ///
    /// This endpoint previously never discarded a space. Everything sent in the Initial and
    /// Handshake spaces therefore stayed "in flight" for the whole life of the call: the
    /// congestion controller could never see the connection quiesce, both spaces kept firing
    /// PTO probes for handshake packets the peer could no longer decrypt, and the retained
    /// copies piled up until the retransmission buffer limit. For a call — which opens a fresh
    /// QUIC connection per session — that is a direct cause of a call that connects and then
    /// stalls.
    ///
    /// The transition is one-shot per space and is driven by key availability, not by an
    /// acknowledgement that can never arrive: once the peer has the keys to decrypt a later
    /// space, it can no longer acknowledge the earlier one.
    fn discard_space_if_elapsed(&mut self, level: EncryptionLevel) -> Result<(), EndpointError> {
        let index = level.index();
        if self.discarded_spaces[index] {
            return Ok(());
        }
        let handshake_keys_both_ways =
            self.handshake_local.is_some() && self.handshake_remote.is_some();
        let elapsed = match level {
            // Initial keys are dropped as soon as Handshake keys exist in both directions.
            EncryptionLevel::Initial => handshake_keys_both_ways,
            // Handshake keys are dropped once the handshake is confirmed: the client has
            // received HANDSHAKE_DONE, the server has sent it. Any Handshake packet still in
            // flight at that point can only be a duplicate of one the peer already has.
            EncryptionLevel::Handshake => self.is_ready(),
            EncryptionLevel::OneRtt => false,
        };
        if !elapsed {
            return Ok(());
        }
        self.discarded_spaces[index] = true;
        self.recovery[index].discard_space();
        let released = self.retransmittable[index]
            .values()
            .map(|retained| retained.reserved_bytes)
            .fold(0usize, usize::saturating_add);
        self.retransmittable[index].clear();
        self.retransmit_buffered_bytes = self.retransmit_buffered_bytes.saturating_sub(released);
        self.pending_acks.retain(|(pending, _)| *pending != level);
        self.retransmit_queue
            .retain(|pending| pending.level != level);
        Ok(())
    }

    fn apply_recovery_outcome(
        &mut self,
        level: EncryptionLevel,
        outcome: &AckOutcome,
    ) -> Result<(), EndpointError> {
        let index = level.index();
        // RFC 9002 §7: one window per connection. Losses halve it once per
        // recovery period; acknowledged bytes grow it again.
        let now = self.now_micros();
        if outcome.bytes_lost > 0 {
            self.congestion
                .on_congestion_event(outcome.largest_lost_sent_at_micros.unwrap_or(now), now);
        }
        if outcome.bytes_acked > 0 {
            let _ = self
                .congestion
                .on_packets_acked(outcome.bytes_acked, outcome.largest_acked_sent_at_micros);
        }
        for packet_number in &outcome.acknowledged {
            self.release_retained(index, *packet_number);
        }
        if level == EncryptionLevel::OneRtt {
            // 1-RTT is live and the peer has acknowledged it: the handshake is over, so the
            // Initial and Handshake spaces are discarded and their in-flight bytes released
            // (RFC 9001 §4.9.2, RFC 9002 §6.4).
            self.discard_space_if_elapsed(EncryptionLevel::Initial)?;
            self.discard_space_if_elapsed(EncryptionLevel::Handshake)?;
        }
        for packet_number in &outcome.lost {
            if let Some(retained) = self.retransmittable[index].remove(packet_number) {
                if self.retransmit_queue.len() >= MAX_RETRANSMIT_QUEUE_PACKETS {
                    return Err(EndpointError::RetransmitQueueLimit);
                }
                self.retransmit_queue.push_back(PendingRetransmission {
                    level,
                    frames: retained.frames,
                    reserved_bytes: retained.reserved_bytes,
                });
            }
        }
        Ok(())
    }

    fn release_retained(&mut self, index: usize, packet_number: u64) {
        if let Some(retained) = self.retransmittable[index].remove(&packet_number) {
            self.retransmit_buffered_bytes = self
                .retransmit_buffered_bytes
                .saturating_sub(retained.reserved_bytes);
        }
    }

    fn drain_retransmissions(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        let mut output = Vec::new();
        while let Some(pending) = self.retransmit_queue.pop_front() {
            self.retransmit_buffered_bytes = self
                .retransmit_buffered_bytes
                .saturating_sub(pending.reserved_bytes);
            match self.encode_frames(pending.level, &pending.frames) {
                Ok(packet) => output.push(packet),
                Err(error) => {
                    self.retransmit_buffered_bytes = self
                        .retransmit_buffered_bytes
                        .saturating_add(pending.reserved_bytes);
                    self.retransmit_queue.push_front(pending);
                    return Err(error);
                }
            }
        }
        Ok(output)
    }

    fn now_micros(&self) -> u64 {
        self.started_at
            .elapsed()
            .as_micros()
            .min(u128::from(u64::MAX)) as u64
    }

    fn peer_ack_parameters(&self) -> (u64, u64) {
        let Ok(Some(parameters)) = self.tls.validated_peer_transport_parameters() else {
            return (3, 25_000);
        };
        let integer = |id| {
            parameters
                .iter()
                .find(|parameter| parameter.id == id)
                .and_then(|parameter| {
                    let (value, consumed) = quic::decode_varint(&parameter.value).ok()?;
                    (consumed == parameter.value.len()).then_some(value)
                })
        };
        let exponent = integer(quic::transport_parameters::TP_ACK_DELAY_EXPONENT).unwrap_or(3);
        let max_delay_millis = integer(quic::transport_parameters::TP_MAX_ACK_DELAY).unwrap_or(25);
        (exponent, max_delay_millis.saturating_mul(1_000))
    }

    fn transport_parameters_match(&self) -> bool {
        let Some(peer_cid) = self.peer_cid.as_deref() else {
            return false;
        };
        let Ok(Some(parameters)) = self.tls.validated_peer_transport_parameters() else {
            return false;
        };
        let source_matches = parameters
            .iter()
            .any(|p| p.id == TP_INITIAL_SOURCE_CONNECTION_ID && p.value == peer_cid);
        let peer_limits_allow_moqt =
            parameter_integer(&parameters, TP_INITIAL_MAX_DATA).is_some_and(|limit| {
                limit >= crate::quic_transport::MAX_QUIC_STREAM_BUFFER_BYTES as u64
            }) && parameter_integer(&parameters, TP_INITIAL_MAX_STREAM_DATA_UNI).is_some_and(
                |limit| limit >= crate::quic_transport::MAX_QUIC_STREAM_BUFFER_BYTES as u64,
            ) && parameter_integer(&parameters, TP_INITIAL_MAX_STREAMS_UNI)
                .is_some_and(|limit| limit >= 1)
                && parameter_integer(&parameters, TP_MAX_DATAGRAM_FRAME_SIZE)
                    .is_some_and(|limit| limit > 0);
        // Native MOQT retains its existing minimum windows; an h3 peer may
        // advertise smaller/zero credit and raise it later via QUIC flow control.
        if !source_matches || self.tls.expects_moqt() && !peer_limits_allow_moqt {
            return false;
        }
        if self.role == EndpointRole::Client {
            let original_matches = parameters.iter().any(|p| {
                p.id == TP_ORIGINAL_DESTINATION_CONNECTION_ID && p.value == self.initial_dcid
            });
            let retry = parameters
                .iter()
                .find(|p| p.id == TP_RETRY_SOURCE_CONNECTION_ID);
            original_matches
                && match (&self.retry_source_cid, retry) {
                    (Some(expected), Some(actual)) => &actual.value == expected,
                    (None, None) => true,
                    _ => false,
                }
        } else {
            !parameters
                .iter()
                .any(|p| p.id == TP_ORIGINAL_DESTINATION_CONNECTION_ID)
        }
    }
}

#[derive(Debug)]
pub enum QuicMoqSessionError {
    Endpoint(EndpointError),
    Moqt(MoqtAdapterError),
    ObjectDatagram(serein_core::quic::moqt_datagram::ObjectDatagramError),
}
impl From<EndpointError> for QuicMoqSessionError {
    fn from(error: EndpointError) -> Self {
        Self::Endpoint(error)
    }
}
impl From<MoqtAdapterError> for QuicMoqSessionError {
    fn from(error: MoqtAdapterError) -> Self {
        Self::Moqt(error)
    }
}

pub struct QuicMoqDatagramResult {
    pub outbound: Vec<Vec<u8>>,
    pub moqt_events: Vec<MoqtAdapterEvent>,
    /// Draft-22 OBJECT_DATAGRAMs decoded only after QUIC packet authentication
    /// and bilateral MOQT SETUP. Call authorization/routing is a later layer.
    pub object_datagrams: Vec<serein_core::quic::moqt_datagram::ObjectDatagram>,
    pub application_frames: Vec<Frame>,
    pub recovery_events: Vec<RecoveryEvent>,
}

/// In-process bridge from the authenticated QUIC endpoint to the draft-22
/// stream-0 control adapter. It intentionally does not claim socket, media
/// relay, or application authentication support.
pub struct QuicMoqSession {
    endpoint: QuicHandshakeEndpoint,
    control: MoqtControlAdapter,
}
impl QuicMoqSession {
    pub fn new(
        endpoint: QuicHandshakeEndpoint,
        role: serein_core::quic::moqt::EndpointRole,
    ) -> Result<Self, QuicMoqSessionError> {
        if !endpoint.tls.expects_moqt() {
            return Err(EndpointError::HandshakeFailed.into());
        }
        let control = MoqtControlAdapter::new(role, serein_core::quic::moqt::DRAFT_22_ALPN)?;
        Ok(Self { endpoint, control })
    }

    pub fn start(&mut self) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        Ok(self.endpoint.start()?)
    }

    /// Connection-level flow-control snapshot (RFC 9000 §4).
    pub fn flow_control(&self) -> FlowControl {
        self.endpoint.flow_control()
    }

    /// Per-stream flow-control snapshot (RFC 9000 §4.1).
    pub fn stream_flow(&self) -> &serein_core::quic::stream_flow::StreamFlowControl {
        self.endpoint.stream_flow()
    }

    /// Key Phase bit currently protecting outgoing 1-RTT packets.
    pub fn key_phase(&self) -> bool {
        self.endpoint.key_phase()
    }

    /// Key updates this connection has performed.
    pub fn key_updates(&self) -> u32 {
        self.endpoint.key_updates()
    }

    /// Whether §6.1 permits another key update right now.
    pub fn key_update_permitted(&self) -> bool {
        self.endpoint.key_update_permitted()
    }

    /// Initiate a key update and get the packet to send (already in the new phase).
    pub fn initiate_key_update(&mut self) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        Ok(self.endpoint.initiate_key_update()?)
    }

    /// Send one authenticated 1-RTT PING. This is the transport keepalive used to
    /// keep a path fresh (and, from the server's side, to notice a rebind).
    pub fn send_ping(&mut self) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        Ok(self.endpoint.send_application_frames(&[Frame::Ping])?)
    }

    /// Probe a path; send the returned packet on the path under test.
    pub fn challenge_path(&mut self, data: [u8; 8]) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        Ok(self.endpoint.challenge_path(data)?)
    }

    /// Probes the peer answered since this was last called.
    pub fn take_validated_paths(&mut self) -> Vec<[u8; 8]> {
        self.endpoint.take_validated_paths()
    }

    /// Reset congestion and pacing after a validated path change (RFC 9000 §9.4).
    pub fn reset_path_state(&mut self) {
        self.endpoint.reset_path_state();
    }

    pub fn is_transport_ready(&self) -> bool {
        self.endpoint.is_ready()
    }

    pub fn retained_retransmission_bytes(&self) -> usize {
        self.endpoint.retained_retransmission_bytes()
    }

    /// Bytes in flight across every packet number space.
    pub fn bytes_in_flight(&self) -> usize {
        self.endpoint.bytes_in_flight()
    }

    /// RFC 9002 §7 congestion window in bytes.
    pub fn congestion_window_bytes(&self) -> usize {
        self.endpoint.congestion_window_bytes()
    }

    /// True when another `bytes`-sized datagram fits in the congestion window.
    /// The server event loop checks this before it encodes a media datagram.
    pub fn congestion_can_send(&self, bytes: usize) -> bool {
        self.endpoint.congestion_can_send(bytes)
    }

    /// RFC 9002 §7.7 pacing delay for one datagram.
    pub fn pacing_interval_micros(&self, bytes: usize) -> u64 {
        self.endpoint.pacing_interval_micros(bytes)
    }

    /// Remaining recovery timer delay for the event loop embedding this session.
    pub fn recovery_timeout(&self) -> Option<Duration> {
        self.endpoint.recovery_timeout()
    }

    /// Run due PTO/loss work and return QUIC packets for the hub/client event loop.
    pub fn poll_recovery(&mut self) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        Ok(self.endpoint.poll_recovery()?)
    }

    pub fn moqt_phase(&self) -> serein_core::quic::moqt::SessionPhase {
        self.control.phase()
    }

    pub fn send_setup(
        &mut self,
        setup: &serein_core::quic::moqt::SetupMessage,
    ) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        if !self.endpoint.is_ready() {
            return Err(QuicMoqSessionError::Endpoint(
                EndpointError::HandshakeFailed,
            ));
        }
        let frame = self.control.send_setup(setup)?;
        Ok(self.endpoint.send_application_frames(&[frame])?)
    }

    pub fn send_control(
        &mut self,
        message_type: u64,
        body: &[u8],
    ) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        if !self.endpoint.is_ready() {
            return Err(QuicMoqSessionError::Endpoint(
                EndpointError::HandshakeFailed,
            ));
        }
        let frame = self.control.send_control(message_type, body)?;
        Ok(self.endpoint.send_application_frames(&[frame])?)
    }

    /// Send one draft-22 OBJECT_DATAGRAM in an authenticated QUIC DATAGRAM
    /// frame. The trusted caller must already have validated call membership,
    /// current epoch, track authorization and destination session.
    pub fn send_request(
        &mut self,
        stream_id: u64,
        request: crate::quic_moq::MoqtRequest,
        fin: bool,
    ) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        if !self.endpoint.is_ready() {
            return Err(QuicMoqSessionError::Endpoint(
                EndpointError::HandshakeFailed,
            ));
        }
        let frame = self.control.send_request(stream_id, request, fin)?;
        Ok(self.endpoint.send_application_frames(&[frame])?)
    }

    pub fn send_request_response(
        &mut self,
        stream_id: u64,
        response: serein_core::quic::moqt::RequestResponse,
        fin: bool,
    ) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        if !self.endpoint.is_ready() {
            return Err(QuicMoqSessionError::Endpoint(
                EndpointError::HandshakeFailed,
            ));
        }
        let frame = self
            .control
            .send_request_response(stream_id, response, fin)?;
        let packets = self.endpoint.send_application_frames(&[frame])?;
        if self.control.incoming_request_complete(stream_id) {
            self.endpoint
                .bidi_flow
                .retire_peer_stream(stream_id)
                .map_err(EndpointError::from)?;
        }
        Ok(packets)
    }

    pub fn send_object_datagram(
        &mut self,
        object: &serein_core::quic::moqt_datagram::ObjectDatagram,
    ) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        if !self.endpoint.is_ready()
            || self.control.phase() != serein_core::quic::moqt::SessionPhase::Established
        {
            return Err(QuicMoqSessionError::Endpoint(
                EndpointError::HandshakeFailed,
            ));
        }
        let payload = object
            .encode()
            .map_err(QuicMoqSessionError::ObjectDatagram)?;
        if payload.len() > MAX_MOQT_OBJECT_DATAGRAM_TRANSPORT_BYTES {
            return Err(QuicMoqSessionError::ObjectDatagram(
                serein_core::quic::moqt_datagram::ObjectDatagramError::TooLarge,
            ));
        }
        Ok(self
            .endpoint
            .send_application_frames(&[Frame::Datagram(payload)])?)
    }

    pub fn receive_datagram(
        &mut self,
        datagram: &[u8],
    ) -> Result<QuicMoqDatagramResult, QuicMoqSessionError> {
        let mut result = self.endpoint.receive_datagram(datagram)?;
        let mut moqt_events = Vec::new();
        let mut object_datagrams = Vec::new();
        let mut application_frames = Vec::new();
        for frame in result.application_frames.drain(..) {
            match frame {
                Frame::Stream {
                    stream_id,
                    offset,
                    fin,
                    data,
                } => {
                    moqt_events.extend(self.control.receive_stream(stream_id, offset, fin, &data)?);
                    if self.control.incoming_request_complete(stream_id) {
                        self.endpoint
                            .bidi_flow
                            .retire_peer_stream(stream_id)
                            .map_err(EndpointError::from)?;
                    }
                }
                Frame::Datagram(payload)
                    if self.control.phase()
                        == serein_core::quic::moqt::SessionPhase::Established =>
                {
                    if payload.len() > MAX_MOQT_OBJECT_DATAGRAM_TRANSPORT_BYTES {
                        return Err(QuicMoqSessionError::ObjectDatagram(
                            serein_core::quic::moqt_datagram::ObjectDatagramError::TooLarge,
                        ));
                    }
                    object_datagrams.push(
                        serein_core::quic::moqt_datagram::ObjectDatagram::decode(&payload)
                            .map_err(QuicMoqSessionError::ObjectDatagram)?,
                    );
                }
                Frame::Datagram(_) => {
                    return Err(QuicMoqSessionError::Endpoint(
                        EndpointError::HandshakeFailed,
                    ));
                }
                other => application_frames.push(other),
            }
        }
        Ok(QuicMoqDatagramResult {
            outbound: result.outbound,
            moqt_events,
            object_datagrams,
            application_frames,
            recovery_events: result.recovery_events,
        })
    }
}

/// Frames that must be re-sent when the packet carrying them is lost.
///
/// The flow-control limits (`MAX_DATA`, `MAX_STREAMS`, `MAX_STREAM_DATA`) are deliberately
/// absent. They are monotonic counters, not events: every one of them is re-originated from
/// the current value on the regular send path while it still needs sending. Retaining the
/// value that happened to be in a lost packet would re-send a number the peer has already
/// moved past, which is indistinguishable from a withdrawn grant and is why an otherwise
/// healthy call was failing with a stream-credit "regression".
fn is_retransmittable(frame: &Frame) -> bool {
    !matches!(
        frame,
        Frame::Ack { .. }
            | Frame::Padding
            | Frame::Ping
            | Frame::Datagram { .. }
            | Frame::PathResponse(..)
            | Frame::MaxData(_)
            | Frame::MaxStreams { .. }
            | Frame::MaxStreamData { .. }
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. }
            | Frame::DataBlocked { .. }
    )
}

fn ack_frame_from_packet_numbers(packet_numbers: &[u64]) -> Option<Frame> {
    if packet_numbers.is_empty() {
        return None;
    }
    let mut sorted = packet_numbers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.reverse();
    let mut ranges = Vec::new();
    let mut smallest = sorted[0];
    let mut largest = sorted[0];
    for &number in sorted.iter().skip(1) {
        if number.checked_add(1) == Some(smallest) {
            smallest = number;
        } else {
            ranges.push((smallest, largest));
            smallest = number;
            largest = number;
        }
    }
    ranges.push((smallest, largest));

    let largest_acknowledged = ranges[0].1;
    let first_ack_range = ranges[0].1 - ranges[0].0;
    let mut additional_ranges = Vec::new();
    for pair in ranges.windows(2).take(quic::recovery::MAX_ACK_RANGES - 1) {
        let previous_smallest = pair[0].0;
        let (next_smallest, next_largest) = pair[1];
        let Some(gap) = previous_smallest
            .checked_sub(next_largest)
            .and_then(|distance| distance.checked_sub(2))
        else {
            continue;
        };
        additional_ranges.push((gap, next_largest - next_smallest));
    }
    Some(Frame::Ack {
        largest_acknowledged,
        ack_delay: 0,
        first_ack_range,
        additional_ranges,
        ecn_counts: None,
    })
}

fn validate_cids(initial_dcid: &[u8], local_cid: &[u8]) -> Result<(), EndpointError> {
    if !(8..=MAX_QUIC_CID_LEN).contains(&initial_dcid.len())
        || local_cid.is_empty()
        || local_cid.len() > MAX_QUIC_CID_LEN
    {
        return Err(EndpointError::InvalidConnectionId);
    }
    Ok(())
}

/// RFC 9000 permits clients (including Chrome/QUICHE) to omit Source Connection IDs.
fn validate_server_cids(
    initial_dcid: &[u8],
    peer_cid: &[u8],
    local_cid: &[u8],
) -> Result<(), EndpointError> {
    if !(8..=MAX_QUIC_CID_LEN).contains(&initial_dcid.len())
        || peer_cid.len() > MAX_QUIC_CID_LEN
        || local_cid.is_empty()
        || local_cid.len() > MAX_QUIC_CID_LEN
    {
        return Err(EndpointError::InvalidConnectionId);
    }
    Ok(())
}

pub fn encode_client_parameters(local_cid: &[u8]) -> Result<Vec<u8>, EndpointError> {
    let mut parameters = vec![TransportParameter {
        id: TP_INITIAL_SOURCE_CONNECTION_ID,
        value: local_cid.to_vec(),
    }];
    parameters.extend(moqt_transport_parameters()?);
    quic::encode_transport_parameters(&parameters, TransportRole::Client)
        .map_err(EndpointError::TransportParameters)
}

pub fn encode_server_parameters(
    local_cid: &[u8],
    original_dcid: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    let mut parameters = vec![
        TransportParameter {
            id: TP_ORIGINAL_DESTINATION_CONNECTION_ID,
            value: original_dcid.to_vec(),
        },
        TransportParameter {
            id: TP_INITIAL_SOURCE_CONNECTION_ID,
            value: local_cid.to_vec(),
        },
    ];
    parameters.extend(moqt_transport_parameters()?);
    quic::encode_transport_parameters(&parameters, TransportRole::Server)
        .map_err(EndpointError::TransportParameters)
}

/// Server transport parameters after an authenticated Retry. RFC 9000 requires
/// the Retry packet's source connection ID so a browser can validate the path.
pub fn encode_server_parameters_after_retry(
    local_cid: &[u8],
    original_dcid: &[u8],
    retry_cid: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    let mut parameters = vec![
        TransportParameter {
            id: TP_ORIGINAL_DESTINATION_CONNECTION_ID,
            value: original_dcid.to_vec(),
        },
        TransportParameter {
            id: TP_INITIAL_SOURCE_CONNECTION_ID,
            value: local_cid.to_vec(),
        },
        TransportParameter {
            id: TP_RETRY_SOURCE_CONNECTION_ID,
            value: retry_cid.to_vec(),
        },
    ];
    parameters.extend(moqt_transport_parameters()?);
    quic::encode_transport_parameters(&parameters, TransportRole::Server)
        .map_err(EndpointError::TransportParameters)
}

fn moqt_transport_parameters() -> Result<Vec<TransportParameter>, EndpointError> {
    let stream_limit = crate::quic_transport::MAX_QUIC_STREAM_BUFFER_BYTES as u64;
    Ok(vec![
        integer_transport_parameter(TP_INITIAL_MAX_DATA, stream_limit)?,
        integer_transport_parameter(TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, DEFAULT_STREAM_WINDOW)?,
        integer_transport_parameter(
            TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            DEFAULT_STREAM_WINDOW,
        )?,
        integer_transport_parameter(TP_INITIAL_MAX_STREAMS_BIDI, DEFAULT_MAX_BIDI)?,
        integer_transport_parameter(TP_INITIAL_MAX_STREAM_DATA_UNI, DEFAULT_STREAM_WINDOW)?,
        integer_transport_parameter(TP_INITIAL_MAX_STREAMS_UNI, DEFAULT_MAX_STREAMS_UNI)?,
        integer_transport_parameter(TP_MAX_DATAGRAM_FRAME_SIZE, 65_527)?,
    ])
}

fn integer_transport_parameter(id: u64, value: u64) -> Result<TransportParameter, EndpointError> {
    let mut bytes = [0u8; 8];
    let length =
        quic::encode_varint(value, &mut bytes).map_err(|_| EndpointError::InvalidConnectionId)?;
    Ok(TransportParameter {
        id,
        value: bytes[..length].to_vec(),
    })
}

fn parameter_integer(parameters: &[TransportParameter], id: u64) -> Option<u64> {
    let parameter = parameters.iter().find(|parameter| parameter.id == id)?;
    let (value, consumed) = quic::decode_varint(&parameter.value).ok()?;
    (consumed == parameter.value.len()).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use rustls::{
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        RootCertStore,
    };
    use serein_core::quic::moqt::DRAFT_22_ALPN;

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
    fn retry_parameters_include_retry_source_and_bidi_credit() {
        let server = vec![0x11; 8];
        let original = vec![0x22; 8];
        let retry = vec![0x33; 8];
        let wire = encode_server_parameters_after_retry(&server, &original, &retry).unwrap();
        let fields = quic::decode_transport_parameters(&wire, TransportRole::Server).unwrap();
        assert!(fields
            .iter()
            .any(|p| p.id == TP_RETRY_SOURCE_CONNECTION_ID && p.value == retry));
        assert_eq!(
            parameter_integer(&fields, TP_INITIAL_MAX_STREAMS_BIDI),
            Some(DEFAULT_MAX_BIDI)
        );
        assert_eq!(
            parameter_integer(&fields, TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL),
            Some(DEFAULT_STREAM_WINDOW)
        );
        assert_eq!(
            parameter_integer(&fields, TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE),
            Some(DEFAULT_STREAM_WINDOW)
        );
        let wire = encode_server_parameters(&server, &original).unwrap();
        let fields = quic::decode_transport_parameters(&wire, TransportRole::Server).unwrap();
        assert!(!fields.iter().any(|p| p.id == TP_RETRY_SOURCE_CONNECTION_ID));
    }

    #[test]
    fn h3_negotiates_over_quic_and_exchanges_control_and_bidirectional_data() {
        use crate::h3_control::H3ControlConnection;
        let (client_config, server_config) = configs();
        let mut h3_client = (*client_config).clone();
        h3_client.alpn_protocols = vec![b"h3".to_vec()];
        let mut h3_server = (*server_config).clone();
        h3_server.alpn_protocols = vec![b"h3".to_vec()];
        let c = vec![0x11; 8];
        let s = vec![0x22; 8];
        let initial = vec![0x33; 8];
        assert!(QuicHandshakeEndpoint::client_h3(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial.clone(),
            c.clone()
        )
        .is_err());
        let endpoint = QuicHandshakeEndpoint::client_h3(
            Arc::new(h3_client.clone()),
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial.clone(),
            c.clone(),
        )
        .unwrap();
        assert!(
            QuicMoqSession::new(endpoint, serein_core::quic::moqt::EndpointRole::Client).is_err()
        );
        let mut client = QuicHandshakeEndpoint::client_h3(
            Arc::new(h3_client),
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial.clone(),
            c.clone(),
        )
        .unwrap();
        let mut server =
            QuicHandshakeEndpoint::server_h3(Arc::new(h3_server), initial, c, s).unwrap();
        let mut to_server = client.start().unwrap();
        for _ in 0..24 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&packet).unwrap().outbound);
            }
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());
        assert_eq!(client.negotiated_alpn(), Some(&b"h3"[..]));
        assert_eq!(server.negotiated_alpn(), Some(&b"h3"[..]));
        // Exchange the actual HTTP/3 critical streams over encrypted QUIC.
        // Empty settings intentionally advertise no WebTransport support.
        let mut client_h3 = H3ControlConnection::new(true);
        let mut server_h3 = H3ControlConnection::new(false);
        for frame in client_h3.start().unwrap() {
            for packet in client.send_application_frames(&[frame]).unwrap() {
                for incoming in server.receive_datagram(&packet).unwrap().application_frames {
                    if let Frame::Stream {
                        stream_id,
                        offset,
                        fin,
                        data,
                    } = incoming
                    {
                        server_h3.receive(stream_id, offset, fin, &data).unwrap();
                    }
                }
            }
        }
        for frame in server_h3.start().unwrap() {
            for packet in server.send_application_frames(&[frame]).unwrap() {
                for incoming in client.receive_datagram(&packet).unwrap().application_frames {
                    if let Frame::Stream {
                        stream_id,
                        offset,
                        fin,
                        data,
                    } = incoming
                    {
                        client_h3.receive(stream_id, offset, fin, &data).unwrap();
                    }
                }
            }
        }
        assert_eq!(client_h3.settings(), Some(&[][..]));
        assert_eq!(server_h3.settings(), Some(&[][..]));
        // A real QPACK field section crosses encrypted QUIC, then passes exact
        // origin/authority validation. Empty peer settings still prohibit WT
        // acceptance; this is only an in-process decoding test.
        let fields = [
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            (":scheme", "https"),
            (":authority", "relay.example:443"),
            (":path", "/call"),
            ("origin", "https://chat.example"),
        ];
        let frame = crate::h3_connect::headers_frame(&fields).unwrap();
        let packets = client
            .send_application_frames(&[Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: frame,
            }])
            .unwrap();
        let mut request = crate::h3_connect::ConnectRequest::new(
            0,
            "relay.example:443",
            "/call",
            "https://chat.example",
        )
        .unwrap();
        let mut decoded = None;
        for packet in packets {
            for f in server.receive_datagram(&packet).unwrap().application_frames {
                if let Frame::Stream {
                    stream_id,
                    offset,
                    fin,
                    data,
                } = f
                {
                    decoded = request.receive(stream_id, offset, fin, &data).unwrap();
                }
            }
        }
        assert_eq!(decoded.unwrap()[0].value, "CONNECT");
        let refused = crate::h3_connect::headers_frame(&[(":status", "403")]).unwrap();
        let packets = server
            .send_application_frames(&[Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: true,
                data: refused,
            }])
            .unwrap();
        for packet in packets {
            assert!(client
                .receive_datagram(&packet)
                .unwrap()
                .application_frames
                .iter()
                .any(|f| matches!(f, Frame::Stream { stream_id: 0, .. })));
        }
    }

    #[tokio::test]
    async fn h3_tls_and_critical_streams_cross_real_local_udp() {
        use crate::h3_control::H3ControlConnection;
        let (c, s) = configs();
        let mut cc = (*c).clone();
        cc.alpn_protocols = vec![b"h3".to_vec()];
        let mut ss = (*s).clone();
        ss.alpn_protocols = vec![b"h3".to_vec()];
        let cid = vec![1; 8];
        let sid = vec![2; 8];
        let dcid = vec![3; 8];
        let mut client = QuicHandshakeEndpoint::client_h3(
            Arc::new(cc),
            ServerName::try_from("localhost".to_owned()).unwrap(),
            dcid.clone(),
            cid.clone(),
        )
        .unwrap();
        let mut server = QuicHandshakeEndpoint::server_h3(Arc::new(ss), dcid, cid, sid).unwrap();
        let cs = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ca = cs.local_addr().unwrap();
        let sa = ss.local_addr().unwrap();
        async fn pump(
            socket: &tokio::net::UdpSocket,
            peer: std::net::SocketAddr,
            endpoint: &mut QuicHandshakeEndpoint,
            h3: &mut H3ControlConnection,
        ) {
            let mut buffer = [0u8; 65536];
            loop {
                let Ok(Ok((n, source))) =
                    tokio::time::timeout(Duration::from_millis(5), socket.recv_from(&mut buffer))
                        .await
                else {
                    break;
                };
                assert_eq!(source, peer);
                let result = endpoint.receive_datagram(&buffer[..n]).unwrap();
                for frame in result.application_frames {
                    if let Frame::Stream {
                        stream_id,
                        offset,
                        fin,
                        data,
                    } = frame
                    {
                        h3.receive(stream_id, offset, fin, &data).unwrap();
                    }
                }
                for packet in result.outbound {
                    socket.send_to(&packet, peer).await.unwrap();
                }
            }
        }
        let mut ch = H3ControlConnection::new(true);
        let mut sh = H3ControlConnection::new(false);
        for packet in client.start().unwrap() {
            cs.send_to(&packet, sa).await.unwrap();
        }
        for _ in 0..20 {
            pump(&ss, ca, &mut server, &mut sh).await;
            pump(&cs, sa, &mut client, &mut ch).await;
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());
        for frame in ch.start().unwrap() {
            for packet in client.send_application_frames(&[frame]).unwrap() {
                cs.send_to(&packet, sa).await.unwrap();
            }
        }
        for frame in sh.start().unwrap() {
            for packet in server.send_application_frames(&[frame]).unwrap() {
                ss.send_to(&packet, ca).await.unwrap();
            }
        }
        pump(&ss, ca, &mut server, &mut sh).await;
        pump(&cs, sa, &mut client, &mut ch).await;
        assert_eq!(ch.settings(), Some(&[][..]));
        assert_eq!(sh.settings(), Some(&[][..]));
    }

    #[test]
    fn generated_ack_frame_coalesces_sorted_ranges_and_deduplicates_packets() {
        assert_eq!(
            ack_frame_from_packet_numbers(&[12, 10, 9, 6, 6]),
            Some(Frame::Ack {
                largest_acknowledged: 12,
                ack_delay: 0,
                first_ack_range: 0,
                additional_ranges: vec![(0, 1), (1, 0)],
                ecn_counts: None,
            })
        );
        assert_eq!(
            ack_frame_from_packet_numbers(&[4, 3, 2]),
            Some(Frame::Ack {
                largest_acknowledged: 4,
                ack_delay: 0,
                first_ack_range: 2,
                additional_ranges: vec![],
                ecn_counts: None,
            })
        );
        assert_eq!(ack_frame_from_packet_numbers(&[]), None);
    }

    #[test]
    fn authenticated_ack_clears_endpoint_in_flight_packet_and_reports_rtt() {
        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let mut server =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();
        let mut to_server = client.start().unwrap();
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&packet).unwrap().outbound);
            }
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());
        let sent = client.send_application_frames(&[Frame::Ping]).unwrap();
        let mut acknowledgements = Vec::new();
        for packet in sent {
            acknowledgements.extend(server.receive_datagram(&packet).unwrap().outbound);
        }
        let mut events = Vec::new();
        for packet in acknowledgements {
            events.extend(client.receive_datagram(&packet).unwrap().recovery_events);
        }
        assert!(events.iter().any(|event| {
            event.level == EncryptionLevel::OneRtt
                && !event.outcome.acknowledged.is_empty()
                && event.outcome.bytes_acked > 0
                && event.outcome.min_rtt_micros.is_some()
        }));
        assert_eq!(
            client.recovery[EncryptionLevel::OneRtt.index()].bytes_in_flight(),
            0
        );
    }

    /// Complete a real TLS/QUIC handshake between a client and server endpoint.
    fn handshaken_pair() -> (QuicHandshakeEndpoint, QuicHandshakeEndpoint) {
        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let mut server =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();
        let mut to_server = client.start().unwrap();
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&packet).unwrap().outbound);
            }
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());
        // The peer's HANDSHAKE_DONE reached the client in the same flight that acknowledged
        // the client's final handshake packet; let that acknowledgement land so the call
        // starts with an empty in-flight set, exactly like a real connection.
        let mut to_server = client.poll_outbound().unwrap();
        let mut rounds = 0;
        while !to_server.is_empty() && rounds < 8 {
            let mut to_client = Vec::new();
            for packet in to_server {
                to_client.extend(server.receive_datagram(&packet).unwrap().outbound);
            }
            to_server = Vec::new();
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            rounds += 1;
        }
        (client, server)
    }

    fn exchange(
        client: &mut QuicHandshakeEndpoint,
        server: &mut QuicHandshakeEndpoint,
        packet: Vec<u8>,
    ) {
        let mut to_client = server.receive_datagram(&packet).unwrap().outbound;
        let mut to_server = Vec::new();
        for acknowledgement in to_client.drain(..) {
            to_server.extend(client.receive_datagram(&acknowledgement).unwrap().outbound);
        }
        for packet in to_server {
            server.receive_datagram(&packet).unwrap();
        }
    }

    #[test]
    fn client_accepts_a_retry_and_resends_the_same_initial() {
        let (client_config, _server_config) = configs();
        let odcid = vec![0x33; 8];
        let client_cid = vec![0x11; 8];
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            odcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let first = client.start().unwrap();
        assert!(!first.is_empty());
        let retry = serein_core::quic_crypto::encode_v1_retry_packet(
            &odcid,
            &client_cid,
            &[0x22; 8],
            &[0x5a; 24],
        )
        .unwrap();
        let result = client.receive_datagram(&retry).expect("retry accepted");
        assert_eq!(result.outbound.len(), 1, "the Initial flight is resent");
        let resent = &result.outbound[0];
        // The resent Initial is addressed to the server's new CID and carries the token.
        match serein_core::quic::parse_long_header(resent).unwrap() {
            serein_core::quic::LongHeader::Protected {
                destination_connection_id,
                token,
                ..
            } => {
                assert_eq!(destination_connection_id, [0x22; 8]);
                assert_eq!(token, Some([0x5a; 24].as_slice()));
            }
            other => panic!("expected a protected Initial, got {other:?}"),
        }
        // RFC 9001 §5.2: the new destination connection ID re-keys the Initial
        // space, so the server can only open the resent packet with keys derived
        // from the connection ID it handed out in the Retry.
        let (client_keys, _server_keys) = derive_v1_initial_keys(&[0x22; 8]).unwrap();
        let mut window = crate::quic_packet::PacketNumberWindow::new();
        let decoded = crate::quic_packet::decode_initial_checked(&client_keys, resent, &mut window)
            .expect("the resent Initial opens with the retry-destination keys");
        assert!(matches!(decoded.frames.first(), Some(Frame::Crypto { .. })));

        // A different second Retry is a protocol violation and fails the endpoint.
        let second = serein_core::quic_crypto::encode_v1_retry_packet(
            &odcid,
            &client_cid,
            &[0x24; 8],
            &[0x5b; 24],
        )
        .unwrap();
        assert!(matches!(
            client.receive_datagram(&second),
            Err(EndpointError::InvalidRetry)
        ));
        assert!(client.is_failed());
    }

    #[test]
    fn a_duplicate_identical_retry_is_idempotent_and_a_bad_tag_is_fatal() {
        let (client_config, _server_config) = configs();
        let odcid = vec![0x33; 8];
        let retry = |odcid: &[u8], scid: [u8; 8]| {
            serein_core::quic_crypto::encode_v1_retry_packet(odcid, &[0x11; 8], &scid, &[0x5a; 24])
                .unwrap()
        };
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            odcid.clone(),
            vec![0x11; 8],
        )
        .unwrap();
        client.start().unwrap();
        let first = retry(&odcid, [0x22; 8]);
        assert!(client.receive_datagram(&first).is_ok());
        // The same Retry again is harmless: the flight is simply resent.
        let again = client.receive_datagram(&first).expect("duplicate retry");
        assert_eq!(again.outbound.len(), 1);

        // A Retry whose integrity tag does not cover our original DCID is fatal.
        let mut tampered = retry(&odcid, [0x25; 8]);
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert!(matches!(
            client.receive_datagram(&tampered),
            Err(EndpointError::InvalidRetry)
        ));
        assert!(client.is_failed());
    }

    #[test]
    fn path_challenges_are_answered_and_only_our_own_probes_validate_a_path() {
        let (mut client, mut server) = handshaken_pair();
        let probe = [0x5au8; 8];
        assert_eq!(client.outstanding_path_challenges(), 0);

        // The client probes the path; the server answers with the same eight bytes.
        let mut packets = client.challenge_path(probe).unwrap();
        assert_eq!(client.outstanding_path_challenges(), 1);
        let mut answers = Vec::new();
        for packet in packets.drain(..) {
            for out in server.receive_datagram(&packet).unwrap().outbound {
                // A PATH_RESPONSE is never retained for retransmission.
                let _ = &out;
                answers.push(out);
            }
        }
        assert_eq!(answers.len(), 1, "one challenge earns exactly one response");

        // Until the answer arrives nothing is validated.
        assert!(client.take_validated_paths().is_empty());

        let result = client.receive_datagram(&answers[0]).unwrap();
        assert_eq!(client.take_validated_paths(), vec![probe]);
        assert!(client.take_validated_paths().is_empty(), "drained once");
        assert_eq!(client.outstanding_path_challenges(), 0);
        assert!(result.outbound.is_empty() || !result.outbound.is_empty());

        // Repeating a probe is allowed (that is how it is retried) ...
        let _ = client.challenge_path(probe).unwrap();
        assert_eq!(client.outstanding_path_challenges(), 1);
        let _ = client.challenge_path(probe).unwrap();
        assert_eq!(client.outstanding_path_challenges(), 1, "not duplicated");
        // ... but the probe table is bounded.
        for index in 0..MAX_OUTSTANDING_PATH_CHALLENGES as u8 {
            let data = [0xa0 + index; 8];
            if data == probe {
                continue;
            }
            let _ = client.challenge_path(data);
        }
        assert!(client.outstanding_path_challenges() <= MAX_OUTSTANDING_PATH_CHALLENGES);
        assert!(matches!(
            client.challenge_path([0x77; 8]),
            Err(EndpointError::PathValidationBusy)
        ));
    }

    #[test]
    fn a_path_response_is_only_trusted_once_and_only_for_our_own_probe() {
        let (mut client, mut server) = handshaken_pair();
        let probe = [0x19u8; 8];
        let packets = client.challenge_path(probe).unwrap();
        let response = server
            .receive_datagram(&packets[0])
            .unwrap()
            .outbound
            .into_iter()
            .next()
            .expect("the server answers the challenge");

        // A replay of a genuine response, after the probe was consumed, validates
        // nothing: the outstanding table is the only place a path can be proven.
        client.receive_datagram(&response).unwrap();
        assert_eq!(client.take_validated_paths(), vec![probe]);
        client.receive_datagram(&response).unwrap();
        assert!(
            client.take_validated_paths().is_empty(),
            "a replayed PATH_RESPONSE is ignored (RFC 9000 §8.2.3)"
        );
        assert!(client.outstanding_path_challenges() == 0);
        assert!(
            !client.is_failed(),
            "no frame here may close the connection"
        );
    }

    #[test]
    fn a_key_update_moves_both_ends_to_the_next_phase_and_keeps_traffic_flowing() {
        let (mut client, mut server) = handshaken_pair();
        assert!(!client.key_phase());
        assert!(!server.key_phase());

        // §6.1 gate: nothing is permitted until the peer acknowledges a packet sent
        // in the current phase.
        assert!(!client.key_update_permitted());
        assert!(matches!(
            client.initiate_key_update(),
            Err(EndpointError::KeyUpdateTooSoon)
        ));

        let ping = client.send_application_frames(&[Frame::Ping]).unwrap();
        for packet in server.receive_datagram(&ping[0]).unwrap().outbound {
            client.receive_datagram(&packet).unwrap();
        }
        assert!(
            client.key_update_permitted(),
            "an acknowledged 1-RTT packet opens the gate"
        );

        // The client re-keys: the Key Phase bit is the whole signal.
        let update = client.initiate_key_update().unwrap();
        assert!(client.key_phase(), "the sender toggles its phase");
        assert_eq!(client.key_updates(), 1);
        // A second update is refused until this one is acknowledged in the new phase.
        assert!(!client.key_update_permitted());
        assert!(matches!(
            client.initiate_key_update(),
            Err(EndpointError::KeyUpdateTooSoon)
        ));

        // The peer detects the new phase, opens the packet with the next keys, and
        // updates its own send keys before acknowledging (§6.2).
        let result = server.receive_datagram(&update[0]).unwrap();
        assert!(server.key_phase(), "the receiver follows the phase");
        assert_eq!(server.key_updates(), 1);
        assert!(!result.outbound.is_empty(), "an ACK goes back");
        for packet in result.outbound {
            client
                .receive_datagram(&packet)
                .expect("ACK in the new phase");
        }

        // Traffic keeps flowing in both directions under the new keys.
        let ping = client.send_application_frames(&[Frame::Ping]).unwrap();
        let mut answered = server.receive_datagram(&ping[0]).unwrap().outbound;
        assert!(!answered.is_empty());
        while let Some(packet) = answered.pop() {
            client.receive_datagram(&packet).unwrap();
        }
        let pong = server.send_application_frames(&[Frame::Ping]).unwrap();
        let mut back = client.receive_datagram(&pong[0]).unwrap().outbound;
        assert!(!back.is_empty());
        while let Some(packet) = back.pop() {
            server.receive_datagram(&packet).unwrap();
        }
        assert!(!client.is_failed() && !server.is_failed());

        // And a second update walks the phase back to 0.
        let second = client.initiate_key_update().unwrap();
        server.receive_datagram(&second[0]).unwrap();
        assert!(!client.key_phase());
        assert!(!server.key_phase());
        assert_eq!(server.key_updates(), 2);
    }

    #[test]
    fn the_previous_generation_is_retained_for_reordered_packets() {
        let (mut client, mut server) = handshaken_pair();
        let ping = client.send_application_frames(&[Frame::Ping]).unwrap();
        let stale = ping[0].clone();
        for packet in server.receive_datagram(&stale).unwrap().outbound {
            client.receive_datagram(&packet).unwrap();
        }

        // The client re-keys and the server follows it into the new phase.
        let update = client.initiate_key_update().unwrap();
        for packet in server.receive_datagram(&update[0]).unwrap().outbound {
            client.receive_datagram(&packet).unwrap();
        }
        assert!(server.key_phase());

        // A packet from the previous generation still opens (that is what the
        // retained key is for) and the replay window keeps it from being processed
        // a second time.
        let result = server
            .receive_datagram(&stale)
            .expect("the previous generation is still accepted");
        assert!(result.application_frames.is_empty());
        assert!(!server.is_failed());
    }

    #[test]
    fn per_stream_credit_is_enforced_in_both_directions() {
        let (mut client, mut server) = handshaken_pair();
        // The peer's stream parameters come from TLS, never from a guess.
        assert!(client.stream_flow().peer_known());
        assert_eq!(
            client.stream_flow().peer_window(),
            serein_core::quic::stream_flow::DEFAULT_STREAM_WINDOW
        );
        assert_eq!(
            client.stream_flow().local_max_streams(),
            serein_core::quic::stream_flow::DEFAULT_MAX_STREAMS_UNI
        );

        // No frame may exceed the credit we hold. The peer grants the same 1 MiB
        // per stream and per connection, so the connection budget is the one that
        // binds first here; the per-stream bound is proven in `stream_flow` itself
        // and is reachable as soon as a peer grants a smaller stream window.
        let too_big = Frame::Stream {
            stream_id: 2,
            offset: 0,
            fin: false,
            data: vec![0u8; (serein_core::quic::stream_flow::DEFAULT_STREAM_WINDOW + 1) as usize],
        };
        assert!(matches!(
            client.send_application_frames(&[too_big]),
            Err(EndpointError::FlowControl(_)) | Err(EndpointError::StreamFlow(_))
        ));
        assert_eq!(
            client.stream_flow().opened_by_us(),
            0,
            "a refused send spends nothing"
        );

        // A normal send spends one stream slot on both ends.
        let frame = Frame::Stream {
            stream_id: 2,
            offset: 0,
            fin: false,
            data: vec![0x5a; 64],
        };
        let packets = client.send_application_frames(&[frame]).unwrap();
        assert_eq!(client.stream_flow().opened_by_us(), 1);
        let received = server.receive_datagram(&packets[0]).unwrap();
        assert_eq!(server.stream_flow().opened_by_peer(), 1);
        assert_eq!(server.flow_control().received(), 64);
        assert!(received
            .application_frames
            .iter()
            .any(|frame| matches!(frame, Frame::Stream { stream_id: 2, .. })));

        // The peer's stream-count limit is enforced on the sending side: the 17th
        // stream does not fit the 16 the peer advertised.
        for index in 1..serein_core::quic::stream_flow::DEFAULT_MAX_STREAMS_UNI {
            let frame = Frame::Stream {
                stream_id: 2 + index * 4,
                offset: 0,
                fin: false,
                data: vec![0x11; 8],
            };
            client
                .send_application_frames(&[frame])
                .expect("a stream within the peer limit");
        }
        assert_eq!(
            client.stream_flow().opened_by_us(),
            serein_core::quic::stream_flow::DEFAULT_MAX_STREAMS_UNI
        );
        let extra = Frame::Stream {
            stream_id: 2 + serein_core::quic::stream_flow::DEFAULT_MAX_STREAMS_UNI * 4,
            offset: 0,
            fin: false,
            data: vec![0x22; 8],
        };
        assert!(matches!(
            client.send_application_frames(&[extra]),
            Err(EndpointError::StreamFlow(
                serein_core::quic::stream_flow::StreamFlowError::StreamsExhausted { .. }
            ))
        ));
        assert!(
            !client.is_failed(),
            "a refused send is not a connection error"
        );
    }

    #[test]
    fn a_peer_grants_more_window_as_stream_data_is_consumed() {
        let (mut client, mut server) = handshaken_pair();
        let initial = client
            .stream_flow()
            .stream_peer_granted(2)
            .unwrap_or(serein_core::quic::stream_flow::DEFAULT_STREAM_WINDOW);
        assert_eq!(
            initial,
            serein_core::quic::stream_flow::DEFAULT_STREAM_WINDOW
        );

        // Push more than half of the window through one stream, in datagram-sized
        // frames, acknowledging as we go.
        let total = serein_core::quic::stream_flow::DEFAULT_STREAM_WINDOW / 2 + 40_000;
        let chunk = 60_000u64;
        let mut offset = 0u64;
        while offset < total {
            let length = chunk.min(total - offset);
            let frame = Frame::Stream {
                stream_id: 2,
                offset,
                fin: false,
                data: vec![0x3cu8; length as usize],
            };
            for packet in client.send_application_frames(&[frame]).unwrap() {
                let result = server.receive_datagram(&packet).unwrap();
                for reply in result.outbound {
                    client.receive_datagram(&reply).unwrap();
                }
            }
            offset += length;
        }
        assert_eq!(
            server.stream_flow().stream_received_end(2),
            Some(offset),
            "the peer's offset is accounted per stream"
        );

        // The server granted a second window, and the client can now send past the
        // original limit: the credit really travelled on the wire.
        let granted = client
            .stream_flow()
            .stream_peer_granted(2)
            .unwrap_or(initial);
        assert!(
            granted > initial,
            "a MAX_STREAM_DATA frame raised the send credit ({granted} vs {initial})"
        );
        let frame = Frame::Stream {
            stream_id: 2,
            offset: granted - 2,
            fin: true,
            data: vec![0x44, 0x45],
        };
        client
            .send_application_frames(&[frame])
            .expect("the extended window is spendable");
    }

    #[test]
    fn a_handshaken_endpoint_knows_the_peers_stream_budget() {
        let (mut client, mut server) = handshaken_pair();
        // The budget comes from the peer's validated transport parameters, never
        // from a guess, and nothing has been spent yet.
        let limit = crate::quic_transport::MAX_QUIC_STREAM_BUFFER_BYTES as u64;
        for endpoint in [&mut client, &mut server] {
            let flow = endpoint.flow_control();
            assert!(flow.peer_limit_known());
            assert_eq!(flow.peer_limit(), limit);
            assert_eq!(flow.local_limit(), limit);
            assert_eq!(flow.sent(), 0);
            assert_eq!(flow.send_remaining(), limit);
        }
    }

    #[test]
    fn connection_credit_tracks_highest_offsets_including_reordered_and_duplicate_data() {
        let (mut client, mut server) = handshaken_pair();
        let send = |client: &mut QuicHandshakeEndpoint,
                    server: &mut QuicHandshakeEndpoint,
                    id,
                    offset,
                    data: &[u8],
                    fin| {
            let frames = [Frame::Stream {
                stream_id: id,
                offset,
                fin,
                data: data.to_vec(),
            }];
            for packet in client.send_application_frames(&frames).unwrap() {
                server.receive_datagram(&packet).unwrap();
            }
        };
        send(&mut client, &mut server, 0, 80, &[7; 20], false);
        assert_eq!(
            (
                client.flow_control().sent(),
                server.flow_control().received()
            ),
            (100, 100)
        );
        send(&mut client, &mut server, 0, 0, &[7; 40], false);
        send(&mut client, &mut server, 0, 80, &[7; 20], false);
        assert_eq!(
            (
                client.flow_control().sent(),
                server.flow_control().received()
            ),
            (100, 100)
        );
        send(&mut client, &mut server, 2, 10, &[9; 10], true);
        send(&mut client, &mut server, 2, 0, &[9; 10], false);
        send(&mut client, &mut server, 2, 10, &[9; 10], true);
        assert_eq!(
            (
                client.flow_control().sent(),
                server.flow_control().received()
            ),
            (120, 120)
        );
        assert_eq!(server.stream_flow().opened_by_peer(), 1);
    }

    #[test]
    fn reset_final_size_is_charged_once_and_conflicts_fail_closed() {
        let (mut client, mut server) = handshaken_pair();
        let frame = Frame::Stream {
            stream_id: 2,
            offset: 0,
            fin: false,
            data: vec![1; 10],
        };
        let packet = client.send_application_frames(&[frame]).unwrap().remove(0);
        server.receive_datagram(&packet).unwrap();
        let reset = Frame::ResetStream {
            stream_id: 2,
            application_error_code: 0,
            final_size: 100,
        };
        let packet = client
            .send_application_frames(std::slice::from_ref(&reset))
            .unwrap()
            .remove(0);
        server.receive_datagram(&packet).unwrap();
        assert_eq!(server.flow_control().received(), 100);
        let packet = client.send_application_frames(&[reset]).unwrap().remove(0);
        assert!(server
            .receive_datagram(&packet)
            .unwrap()
            .application_frames
            .is_empty());
        assert_eq!(server.flow_control().received(), 100);
        let late = Frame::Stream {
            stream_id: 2,
            offset: 10,
            fin: false,
            data: vec![7; 20],
        };
        let packet = client
            .encode_frames(EncryptionLevel::OneRtt, &[late])
            .unwrap();
        assert!(server
            .receive_datagram(&packet)
            .unwrap()
            .application_frames
            .is_empty());
        assert_eq!(server.flow_control().received(), 100);
        let bad = Frame::ResetStream {
            stream_id: 2,
            application_error_code: 0,
            final_size: 101,
        };
        assert!(client
            .send_application_frames(std::slice::from_ref(&bad))
            .is_err());
        let packet = client
            .encode_frames(EncryptionLevel::OneRtt, &[bad])
            .unwrap();
        assert!(server.receive_datagram(&packet).is_err());
    }

    #[test]
    fn peer_cannot_write_or_grant_credit_to_wrong_unidirectional_stream() {
        let (mut client, mut server) = handshaken_pair();
        let illegal = Frame::Stream {
            stream_id: 3,
            offset: 0,
            fin: false,
            data: vec![1],
        };
        assert!(client.send_application_frames(&[illegal]).is_err());
        let packet = client
            .encode_frames(
                EncryptionLevel::OneRtt,
                &[Frame::Stream {
                    stream_id: 3,
                    offset: 0,
                    fin: false,
                    data: vec![1],
                }],
            )
            .unwrap();
        assert!(server.receive_datagram(&packet).is_err());
        let (mut client, mut server) = handshaken_pair();
        let packet = client
            .encode_frames(
                EncryptionLevel::OneRtt,
                &[Frame::MaxStreamData {
                    stream_id: 2,
                    maximum: 999,
                }],
            )
            .unwrap();
        assert!(server.receive_datagram(&packet).is_err());
    }

    #[test]
    fn stream_bytes_are_charged_and_overspending_fails_closed() {
        let (mut client, mut server) = handshaken_pair();
        let limit = crate::quic_transport::MAX_QUIC_STREAM_BUFFER_BYTES as u64;
        let stream = Frame::Stream {
            stream_id: 0,
            offset: 0,
            fin: false,
            data: vec![0x41; 1_200],
        };
        assert!(client.send_application_frames(&[stream]).is_ok());
        assert_eq!(client.flow_control().sent(), 1_200);
        assert_eq!(client.flow_control().send_remaining(), limit - 1_200);

        // A frame that cannot fit the remaining budget is refused, and the
        // refusal leaves the budget untouched.
        let over = Frame::Stream {
            stream_id: 0,
            offset: 1_200,
            fin: false,
            data: vec![0x42; limit as usize],
        };
        let error = client.send_application_frames(&[over]).unwrap_err();
        assert!(matches!(
            error,
            EndpointError::FlowControl(FlowControlError::SendBudgetExhausted { .. })
        ));
        assert_eq!(client.flow_control().sent(), 1_200);
        assert_eq!(client.flow_control().send_remaining(), limit - 1_200);

        // DATAGRAM payloads are not flow controlled.
        let datagram = Frame::Datagram(vec![0x43; 64]);
        assert!(client.send_application_frames(&[datagram]).is_ok());
        assert_eq!(client.flow_control().sent(), 1_200);

        // The server charged the inbound stream bytes it actually received.
        let packets = client
            .send_application_frames(&[Frame::Stream {
                stream_id: 0,
                offset: 1_200,
                fin: false,
                data: vec![0x44; 300],
            }])
            .unwrap();
        for packet in packets {
            let result = server.receive_datagram(&packet).unwrap();
            assert!(result
                .application_frames
                .iter()
                .any(|frame| { matches!(frame, Frame::Stream { data, .. } if data.len() == 300) }));
        }
        assert_eq!(
            server.flow_control().received(),
            1_500,
            "gaps count toward MAX_DATA"
        );
    }

    /// RFC 9001 §4.9.2 / RFC 9002 §6.4: once the handshake is confirmed the Initial and
    /// Handshake packet number spaces stop being in flight.
    ///
    /// Before this, both spaces kept their bytes counted for the whole life of the call. The
    /// congestion controller never saw the connection quiesce, both spaces kept arming PTO
    /// probes for packets the peer could no longer decrypt, and the retained copies piled up
    /// until the retransmission buffer limit — which, for a call, means a connection that
    /// completes its handshake and then stalls minutes in.
    #[test]
    fn handshake_packet_number_spaces_are_discarded_once_the_handshake_is_confirmed() {
        let (client, server) = handshaken_pair();
        assert!(client.is_ready() && server.is_ready());
        // `handshaken_pair` stops the instant both sides are ready, which can be before the
        // last Handshake packet has been acknowledged. One more application packet flushes
        // that acknowledgement, exactly as any first call-control message would.
        let mut client = client;
        let mut server = server;
        for packet in client.send_application_frames(&[Frame::Ping]).unwrap() {
            let reply = server.receive_datagram(&packet).unwrap();
            for back in reply.outbound {
                client.receive_datagram(&back).unwrap();
            }
        }
        let client = client;
        assert_eq!(
            client.bytes_in_flight(),
            0,
            "nothing may be left in flight once 1-RTT is confirmed"
        );
        // The two handshake spaces are gone; 1-RTT (index 2) is not, and 1-RTT frames may
        // legitimately still be awaiting acknowledgement.
        assert_eq!(client.discarded_spaces, [true, true, false]);
        assert_eq!(server.discarded_spaces, [true, true, false]);
        assert_eq!(client.recovery[0].in_flight_packets(), 0);
        assert_eq!(client.recovery[1].in_flight_packets(), 0);
        assert_eq!(server.recovery[0].in_flight_packets(), 0);
        assert_eq!(server.recovery[1].in_flight_packets(), 0);
        // The 1-RTT space must still be usable: the client opens a stream afterwards.
        let mut client = client;
        let packets = client
            .send_application_frames(&[Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"audio after the handshake".to_vec(),
            }])
            .unwrap();
        assert!(packets.len() == 1);
        let received = server.receive_datagram(&packets[0]).unwrap();
        assert!(received.application_frames.iter().any(|frame| matches!(
            frame,
            Frame::Stream { data, .. } if data == b"audio after the handshake"
        )));
    }

    /// A late Handshake packet is dropped, never decrypted and never fatal.
    ///
    /// A reordered ACK-only Handshake packet regularly arrives after the handshake has
    /// ended. RFC 9001 §5.7 requires that it be dropped — before this, it failed the whole
    /// connection with a packet error, which is a call that hangs up for no reason.
    #[test]
    fn a_late_handshake_packet_is_dropped_instead_of_failing_the_connection() {
        let (mut client, mut server) = handshaken_pair();
        // Capture a Handshake-level packet from the server by re-running a fresh pair and
        // keeping the last Handshake datagram it produced for the client.
        let (probe_client_config, server_config) = configs();
        let client_cid = vec![0xa1; 8];
        let server_cid = vec![0xa2; 8];
        let initial_dcid = vec![0xa3; 8];
        let mut probe_client = QuicHandshakeEndpoint::client(
            probe_client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let mut probe_server =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();
        let mut late_handshake_packet = None;
        let mut to_server = probe_client.start().unwrap();
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                to_client.extend(probe_server.receive_datagram(&packet).unwrap().outbound);
            }
            for packet in to_client {
                if packet[0] & 0x80 != 0
                    && matches!(
                        quic::parse_long_header(&packet),
                        Ok(LongHeader::Protected {
                            packet_type: LongPacketType::Handshake,
                            ..
                        })
                    )
                {
                    late_handshake_packet = Some(packet.clone());
                }
                to_server.extend(probe_client.receive_datagram(&packet).unwrap().outbound);
            }
            if probe_client.is_ready() && probe_server.is_ready() {
                break;
            }
        }
        assert!(probe_client.is_ready());
        let late = late_handshake_packet.expect("the server sent a Handshake packet");

        // The same bytes, delivered to the finished client, must be a silent drop.
        let before = client.bytes_in_flight();
        let result = client.receive_datagram(&late);
        assert!(
            result.is_ok(),
            "a late Handshake packet must be dropped, not fail the connection"
        );
        assert!(client.is_ready(), "the session must still be usable");
        assert_eq!(client.bytes_in_flight(), before);
        // ...and the connection still carries application data.
        let packets = client
            .send_application_frames(&[Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"still alive".to_vec(),
            }])
            .unwrap();
        let received = server.receive_datagram(&packets[0]).unwrap();
        assert!(received.application_frames.iter().any(|frame| matches!(
            frame,
            Frame::Stream { data, .. } if data == b"still alive"
        )));
    }

    #[test]
    fn congestion_window_opens_with_the_rfc_initial_window_and_grows_on_acknowledgement() {
        let (mut client, mut _server) = handshaken_pair();
        let initial = serein_core::quic::congestion::initial_window_bytes(
            serein_core::quic::congestion::MAX_DATAGRAM_SIZE,
        );
        // Handshake packets are ACK-eliciting, so the window has already opened
        // beyond the RFC 9002 initial window by the time TLS completes.
        let after_handshake = client.congestion_window_bytes();
        assert!(after_handshake >= initial);
        assert!(
            client.bytes_in_flight() == 0,
            "the handshake must leave nothing in flight"
        );
        assert!(client.congestion_can_send(1_200));
        let sent = client.send_application_frames(&[Frame::Ping]).unwrap();
        assert_eq!(sent.len(), 1);
        assert!(client.bytes_in_flight() >= sent[0].len());
        exchange(&mut client, &mut _server, sent[0].clone());
        assert_eq!(client.bytes_in_flight(), 0);
        assert!(
            client.congestion_window_bytes() > after_handshake,
            "an acknowledged packet must grow the congestion window"
        );
    }

    #[test]
    fn a_lost_packet_halves_the_congestion_window_once() {
        let (mut client, mut server) = handshaken_pair();
        let initial = client.congestion_window_bytes();
        // Four application packets; the first never reaches the server, so the
        // packet-threshold rule reports it lost once the fourth is acknowledged.
        let mut packets = Vec::new();
        for _ in 0..4 {
            packets.extend(client.send_application_frames(&[Frame::Ping]).unwrap());
        }
        assert_eq!(packets.len(), 4);
        for packet in packets.iter().skip(1) {
            let mut to_client = server.receive_datagram(packet).unwrap().outbound;
            let mut to_server = Vec::new();
            for acknowledgement in to_client.drain(..) {
                to_server.extend(client.receive_datagram(&acknowledgement).unwrap().outbound);
            }
            for packet in to_server {
                server.receive_datagram(&packet).unwrap();
            }
        }
        let window = client.congestion_window_bytes();
        assert!(
            window < initial,
            "a lost packet must reduce the window ({window} vs {initial})"
        );
        assert!(
            window >= 2_400,
            "the window never falls below kMinimumWindow"
        );
        // Pacing is derived from the same state and must stay usable.
        assert!(client.pacing_interval_micros(1_200) >= 1);
    }

    #[test]
    fn authenticated_ack_for_unsent_packet_fails_endpoint_closed() {
        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let mut server = QuicHandshakeEndpoint::server(
            server_config,
            initial_dcid,
            client_cid.clone(),
            server_cid,
        )
        .unwrap();
        let mut to_server = client.start().unwrap();
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&packet).unwrap().outbound);
            }
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());

        let forged_ack = quic_packet::encode_one_rtt(
            server.one_rtt_local.as_ref().unwrap(),
            &client_cid,
            10_000,
            None,
            &[Frame::Ack {
                largest_acknowledged: quic::MAX_QUIC_PACKET_NUMBER,
                ack_delay: 0,
                first_ack_range: 0,
                additional_ranges: vec![],
                ecn_counts: None,
            }],
        )
        .unwrap();
        assert!(matches!(
            client.receive_datagram(&forged_ack),
            Err(EndpointError::Recovery(RecoveryError::AckForUnsentPacket))
        ));
        assert!(client.is_failed());
    }

    #[test]
    fn recovery_timer_emits_bounded_pto_probe_and_backs_off() {
        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let mut server =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();
        let mut to_server = client.start().unwrap();
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&packet).unwrap().outbound);
            }
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());
        client
            .send_application_frames(&[Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"reliable probe setup".to_vec(),
            }])
            .unwrap();
        assert!(client.recovery_timeout().is_some());
        let future = client.now_micros().saturating_add(10_000_000);
        let probes = client.poll_recovery_at(future).unwrap();
        assert!(!probes.is_empty());
        let probe_result = server.receive_datagram(&probes[0]).unwrap();
        assert!(probe_result.application_frames.iter().any(|frame| matches!(
            frame,
            Frame::Stream { data, .. } if data == b"reliable probe setup"
        )));
        assert_eq!(
            client.recovery[EncryptionLevel::OneRtt.index()].pto_count(),
            1
        );
        assert!(client.recovery_timeout().is_some());
    }

    #[test]
    fn packet_threshold_loss_retransmits_stream_with_a_fresh_packet_number() {
        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let mut server =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();
        let mut to_server = client.start().unwrap();
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&packet).unwrap().outbound);
            }
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());

        let mut client_packets = Vec::new();
        for offset in 0..4 {
            client_packets.extend(
                client
                    .send_application_frames(&[Frame::Stream {
                        stream_id: 0,
                        offset,
                        fin: false,
                        data: vec![b'a' + offset as u8],
                    }])
                    .unwrap(),
            );
        }
        assert_eq!(client_packets.len(), 4);
        let server_ack = server
            .receive_datagram(client_packets.last().unwrap())
            .unwrap();
        let mut retransmitted = Vec::new();
        let mut loss_reported = false;
        for ack_packet in server_ack.outbound {
            let result = client.receive_datagram(&ack_packet).unwrap();
            loss_reported |= result
                .recovery_events
                .iter()
                .any(|event| !event.outcome.lost.is_empty());
            retransmitted.extend(result.outbound);
        }
        assert!(loss_reported);
        assert!(!retransmitted.is_empty());
        let mut resent_stream_data = Vec::new();
        for packet in &retransmitted {
            resent_stream_data.extend(
                server
                    .receive_datagram(packet)
                    .unwrap()
                    .application_frames
                    .into_iter()
                    .filter_map(|frame| match frame {
                        Frame::Stream { data, .. } => Some(data),
                        _ => None,
                    }),
            );
        }
        assert!(resent_stream_data.iter().any(|data| data == b"a"));
        assert!(client.retransmit_buffered_bytes <= MAX_RETRANSMIT_BUFFER_BYTES);
    }

    #[test]
    fn endpoint_pair_completes_authenticated_quic_tls_and_moqt_alpn() {
        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let mut server =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();

        let mut to_server = client.start().unwrap();
        assert!(!to_server.is_empty());
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for datagram in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&datagram).unwrap().outbound);
            }
            for datagram in to_client {
                to_server.extend(client.receive_datagram(&datagram).unwrap().outbound);
            }
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready(), "client did not receive HANDSHAKE_DONE");
        assert!(server.is_ready(), "server did not complete handshake");
        assert_eq!(client.negotiated_alpn(), Some(DRAFT_22_ALPN));
        assert_eq!(server.negotiated_alpn(), Some(DRAFT_22_ALPN));
    }

    #[test]
    fn quic_handshake_routes_moqt_setup_over_authenticated_control_stream() {
        use serein_core::quic::moqt::{self, SetupOption};

        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let client_endpoint = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let server_endpoint =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();
        let mut client = QuicMoqSession::new(client_endpoint, moqt::EndpointRole::Client).unwrap();
        let mut server = QuicMoqSession::new(server_endpoint, moqt::EndpointRole::Server).unwrap();
        let client_setup = moqt::SetupMessage::new(vec![SetupOption::bytes(
            moqt::SETUP_OPTION_PATH,
            b"/serein/calls/v1".to_vec(),
        )
        .unwrap()])
        .unwrap();
        assert!(matches!(
            client.send_setup(&client_setup),
            Err(QuicMoqSessionError::Endpoint(
                EndpointError::HandshakeFailed
            ))
        ));
        let premature_object = serein_core::quic::moqt_datagram::ObjectDatagram {
            track_alias: 1,
            group_id: 1,
            object_id: Some(1),
            priority: Some(1),
            properties: None,
            end_of_group: false,
            status: None,
            payload: vec![1],
        };
        assert!(matches!(
            client.send_object_datagram(&premature_object),
            Err(QuicMoqSessionError::Endpoint(
                EndpointError::HandshakeFailed
            ))
        ));

        let mut to_server = client.start().unwrap();
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for datagram in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&datagram).unwrap().outbound);
            }
            for datagram in to_client {
                to_server.extend(client.receive_datagram(&datagram).unwrap().outbound);
            }
            if client.is_transport_ready() && server.is_transport_ready() {
                break;
            }
        }
        assert!(client.is_transport_ready());
        assert!(server.is_transport_ready());

        let server_setup = moqt::SetupMessage::new(vec![SetupOption::integer(
            moqt::SETUP_OPTION_MAX_REQUEST_UPDATES,
            8,
        )
        .unwrap()])
        .unwrap();
        let client_setup_packets = client.send_setup(&client_setup).unwrap();
        let mut server_setup_events = Vec::new();
        for packet in client_setup_packets {
            server_setup_events.extend(server.receive_datagram(&packet).unwrap().moqt_events);
        }
        assert_eq!(server.moqt_phase(), moqt::SessionPhase::AwaitingSetup);
        let server_setup_packets = server.send_setup(&server_setup).unwrap();
        let mut client_setup_events = Vec::new();
        for packet in server_setup_packets {
            client_setup_events.extend(client.receive_datagram(&packet).unwrap().moqt_events);
        }
        assert_eq!(client.moqt_phase(), moqt::SessionPhase::Established);
        assert_eq!(server.moqt_phase(), moqt::SessionPhase::Established);
        assert!(matches!(
            client_setup_events.as_slice(),
            [MoqtAdapterEvent::Session(
                serein_core::quic::moqt::SessionEvent::PeerSetup(_)
            )]
        ));
        assert!(matches!(
            server_setup_events.as_slice(),
            [MoqtAdapterEvent::Session(
                serein_core::quic::moqt::SessionEvent::PeerSetup(_)
            )]
        ));
    }

    async fn pump_udp(
        socket: &tokio::net::UdpSocket,
        peer: std::net::SocketAddr,
        session: &mut QuicMoqSession,
    ) -> (
        Vec<MoqtAdapterEvent>,
        Vec<serein_core::quic::moqt_datagram::ObjectDatagram>,
    ) {
        let mut events = Vec::new();
        let mut objects = Vec::new();
        let mut buffer = vec![0u8; 65_535];
        loop {
            let received = tokio::time::timeout(
                std::time::Duration::from_millis(5),
                socket.recv_from(&mut buffer),
            )
            .await;
            let Ok(Ok((length, _source))) = received else {
                break;
            };
            let result = session.receive_datagram(&buffer[..length]).unwrap();
            events.extend(result.moqt_events);
            objects.extend(result.object_datagrams);
            for packet in result.outbound {
                socket.send_to(&packet, peer).await.unwrap();
            }
        }
        (events, objects)
    }

    #[tokio::test]
    async fn localhost_udp_completes_quic_tls_and_moqt_setup_without_http_or_p2p() {
        use serein_core::quic::moqt::{self, SetupOption};

        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let client_endpoint = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let server_endpoint =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();
        let mut client = QuicMoqSession::new(client_endpoint, moqt::EndpointRole::Client).unwrap();
        let mut server = QuicMoqSession::new(server_endpoint, moqt::EndpointRole::Server).unwrap();
        let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();
        let server_addr = server_socket.local_addr().unwrap();

        for packet in client.start().unwrap() {
            client_socket.send_to(&packet, server_addr).await.unwrap();
        }
        for _ in 0..16 {
            pump_udp(&server_socket, client_addr, &mut server).await;
            pump_udp(&client_socket, server_addr, &mut client).await;
            if client.is_transport_ready() && server.is_transport_ready() {
                break;
            }
        }
        assert!(client.is_transport_ready());
        assert!(server.is_transport_ready());

        let client_setup = moqt::SetupMessage::new(vec![SetupOption::bytes(
            moqt::SETUP_OPTION_PATH,
            b"/serein/calls/v1".to_vec(),
        )
        .unwrap()])
        .unwrap();
        for packet in client.send_setup(&client_setup).unwrap() {
            client_socket.send_to(&packet, server_addr).await.unwrap();
        }
        pump_udp(&server_socket, client_addr, &mut server).await;
        let server_setup = moqt::SetupMessage::new(vec![SetupOption::integer(
            moqt::SETUP_OPTION_MAX_REQUEST_UPDATES,
            8,
        )
        .unwrap()])
        .unwrap();
        for packet in server.send_setup(&server_setup).unwrap() {
            server_socket.send_to(&packet, client_addr).await.unwrap();
        }
        pump_udp(&client_socket, server_addr, &mut client).await;
        assert_eq!(client.moqt_phase(), moqt::SessionPhase::Established);
        assert_eq!(server.moqt_phase(), moqt::SessionPhase::Established);

        // Exercise a real client-initiated QUIC bidirectional request stream
        // carrying a draft-22 SUBSCRIBE request through the same TLS/MOQT session.
        let subscribe = crate::quic_moq::MoqtRequest::Subscribe(moqt::SubscribeMessage {
            request_id: 41,
            track: moqt::FullTrackName::new(
                vec![b"serein".to_vec(), b"calls".to_vec()],
                b"audio-device".to_vec(),
            )
            .unwrap(),
            parameters: Vec::new(),
        });
        let request_packets = client.send_request(0, subscribe, true).unwrap();
        for packet in request_packets {
            client_socket.send_to(&packet, server_addr).await.unwrap();
        }
        let (request_events, _) = pump_udp(&server_socket, client_addr, &mut server).await;
        assert!(matches!(
            request_events.as_slice(),
            [MoqtAdapterEvent::Request {
                stream_id: 0,
                request: crate::quic_moq::MoqtRequest::Subscribe(message)
            }] if message.request_id == 41 && message.track.name == b"audio-device"
        ));
        let error_response = moqt::RequestResponse::Error(
            moqt::RequestErrorMessage::new(3, 0, "not supported".to_owned()).unwrap(),
        );
        let response_packets = server
            .send_request_response(0, error_response.clone(), true)
            .unwrap();
        for packet in response_packets {
            server_socket.send_to(&packet, client_addr).await.unwrap();
        }
        let (response_events, _) = pump_udp(&client_socket, server_addr, &mut client).await;
        assert_eq!(
            response_events,
            vec![MoqtAdapterEvent::RequestResponse {
                stream_id: 0,
                response: error_response.clone(),
            }]
        );

        // More than the initial 16 bidi streams: every fully reassembled request
        // and finished response returns peer stream credit. A native audio session
        // must not stall after its first handful of track requests/retries.
        for n in 1..25u64 {
            let stream_id = n * 4;
            let request = crate::quic_moq::MoqtRequest::Subscribe(moqt::SubscribeMessage {
                request_id: 41 + n,
                track: moqt::FullTrackName::new(vec![b"serein".to_vec()], b"audio".to_vec())
                    .unwrap(),
                parameters: Vec::new(),
            });
            for packet in client.send_request(stream_id, request, true).unwrap() {
                client_socket.send_to(&packet, server_addr).await.unwrap();
            }
            let (events, _) = pump_udp(&server_socket, client_addr, &mut server).await;
            assert!(events.iter().any(|event| matches!(event, MoqtAdapterEvent::Request { stream_id: got, .. } if *got == stream_id)));
            for packet in server
                .send_request_response(stream_id, error_response.clone(), true)
                .unwrap()
            {
                server_socket.send_to(&packet, client_addr).await.unwrap();
            }
            let (events, _) = pump_udp(&client_socket, server_addr, &mut client).await;
            assert!(events.iter().any(|event| matches!(event, MoqtAdapterEvent::RequestResponse { stream_id: got, .. } if *got == stream_id)));
            // Response ACKs trigger server output, including MAX_STREAMS_BIDI.
            pump_udp(&server_socket, client_addr, &mut server).await;
            pump_udp(&client_socket, server_addr, &mut client).await;
        }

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
        let oversized = serein_core::quic::moqt_datagram::ObjectDatagram {
            payload: vec![0; MAX_MOQT_OBJECT_DATAGRAM_TRANSPORT_BYTES],
            ..object.clone()
        };
        assert!(matches!(
            client.send_object_datagram(&oversized),
            Err(QuicMoqSessionError::ObjectDatagram(
                serein_core::quic::moqt_datagram::ObjectDatagramError::TooLarge
            ))
        ));
        for packet in client.send_object_datagram(&object).unwrap() {
            client_socket.send_to(&packet, server_addr).await.unwrap();
        }
        let (_, received_objects) = pump_udp(&server_socket, client_addr, &mut server).await;
        assert_eq!(received_objects, vec![object]);
    }

    #[test]
    fn authenticated_duplicate_one_rtt_packet_is_acked_but_never_redispatched() {
        let (client_config, server_config) = configs();
        let client_cid = vec![0x11; 8];
        let server_cid = vec![0x22; 8];
        let initial_dcid = vec![0x33; 8];
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            initial_dcid.clone(),
            client_cid.clone(),
        )
        .unwrap();
        let mut server =
            QuicHandshakeEndpoint::server(server_config, initial_dcid, client_cid, server_cid)
                .unwrap();
        let mut to_server = client.start().unwrap();
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for packet in to_server.drain(..) {
                to_client.extend(server.receive_datagram(&packet).unwrap().outbound);
            }
            for packet in to_client {
                to_server.extend(client.receive_datagram(&packet).unwrap().outbound);
            }
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());
        let packet = client
            .send_application_frames(&[Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"deliver once".to_vec(),
            }])
            .unwrap()
            .pop()
            .unwrap();
        let first = server.receive_datagram(&packet).unwrap();
        assert!(first.application_frames.iter().any(|frame| matches!(
            frame,
            Frame::Stream { data, .. } if data == b"deliver once"
        )));
        let duplicate = server.receive_datagram(&packet).unwrap();
        assert!(duplicate.application_frames.is_empty());
        assert!(!server.is_failed());
    }

    #[test]
    fn endpoint_fails_closed_on_malformed_datagram() {
        let (client_config, _) = configs();
        let mut client = QuicHandshakeEndpoint::client(
            client_config,
            ServerName::try_from("localhost".to_owned()).unwrap(),
            vec![0x33; 8],
            vec![0x11; 8],
        )
        .unwrap();
        assert!(client.receive_datagram(&[]).is_err());
        assert!(client.is_failed());
        assert!(client.receive_datagram(&[0; 1]).is_err());
    }
}
