//! First-party QUIC v1 handshake endpoint over the existing packet/TLS layers.
//! The endpoint tracks bounded sent-packet recovery state, dispatches
//! authenticated ACK frames, and exposes caller-driven PTO/loss polling with
//! bounded retransmission of retained reliable frames. It is not a production
//! transport: no autonomous event loop, congestion/flow control, migration, key
//! updates, sockets or listener limits exist.
use crate::{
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
    quic::transport_parameters::{
        MAX_QUIC_CID_LEN, TP_INITIAL_MAX_DATA, TP_INITIAL_MAX_STREAMS_UNI,
        TP_INITIAL_MAX_STREAM_DATA_UNI, TP_INITIAL_SOURCE_CONNECTION_ID,
        TP_MAX_DATAGRAM_FRAME_SIZE, TP_ORIGINAL_DESTINATION_CONNECTION_ID,
    },
    quic::{
        self, AckOutcome, EndpointRole as TransportRole, Frame, LongHeader, LongPacketType,
        RecoveryError, RecoveryState, SentPacket, TransportParameter,
    },
    quic_crypto::{derive_v1_initial_keys, encode_v1_initial_packet, InitialKeys},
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
    retransmittable: [BTreeMap<u64, RetainedFrames>; 3],
    retransmit_queue: VecDeque<PendingRetransmission>,
    retransmit_buffered_bytes: usize,
    started_at: Instant,
    next_packet_number: [u64; 3],
    crypto_tx_offset: [u64; 3],
    pending_acks: VecDeque<(EncryptionLevel, u64)>,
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
            retransmittable: std::array::from_fn(|_| BTreeMap::new()),
            retransmit_queue: VecDeque::new(),
            retransmit_buffered_bytes: 0,
            started_at: Instant::now(),
            next_packet_number: [0; 3],
            crypto_tx_offset: [0; 3],
            pending_acks: VecDeque::new(),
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
        if self.failed || !self.transport_parameters_match() || !self.tls.is_moqt_ready() {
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

    /// Current retained reliable-frame recovery memory for server accounting.
    /// DATAGRAM payloads are excluded because they are never retransmitted.
    pub fn retained_retransmission_bytes(&self) -> usize {
        self.retransmit_buffered_bytes
    }

    pub fn receive_datagram(&mut self, datagram: &[u8]) -> Result<DatagramResult, EndpointError> {
        if self.failed || self.tls.is_failed() {
            return Err(EndpointError::HandshakeFailed);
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
                        let keys = self
                            .handshake_remote
                            .as_ref()
                            .ok_or(EndpointError::UnsupportedPacket)?;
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
                let decoded = quic_packet::decode_one_rtt_checked(
                    keys,
                    remaining,
                    self.local_cid.len(),
                    &mut self.packet_windows[2],
                )?;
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
            if source.is_empty() || source.len() > MAX_QUIC_CID_LEN {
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
                    let index = level.index();
                    let (ack_delay_exponent, max_ack_delay_micros) = self.peer_ack_parameters();
                    self.recovery[index].set_max_ack_delay_micros(max_ack_delay_micros);
                    let outcome = self.recovery[index]
                        .on_ack_frame(&ack, ack_delay_exponent, self.now_micros())
                        .map_err(EndpointError::Recovery)?;
                    self.apply_recovery_outcome(level, &outcome)?;
                    recovery_events.push(RecoveryEvent { level, outcome });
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
                output.push(self.encode_frames(level, &frames)?);
            }
        }
        if self.role == EndpointRole::Server
            && self.tls.is_moqt_ready()
            && self.transport_parameters_match()
            && !self.handshake_done_sent
        {
            if self.one_rtt_local.is_some() {
                let frames = [Frame::HandshakeDone];
                output.push(self.encode_frames(EncryptionLevel::OneRtt, &frames)?);
                self.handshake_done_sent = true;
            }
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
            KeyChange::OneRtt { keys, next: _ } => {
                self.one_rtt_local = Some(keys.local);
                self.one_rtt_remote = Some(keys.remote);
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
        let pn = self.next_packet_number[index];
        let next_pn = pn
            .checked_add(1)
            .filter(|n| *n <= quic::MAX_QUIC_PACKET_NUMBER)
            .ok_or(EndpointError::PacketNumberExhausted)?;
        let destination = if level == EncryptionLevel::Initial && self.role == EndpointRole::Client
        {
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
                &[],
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
            EncryptionLevel::OneRtt => quic_packet::encode_one_rtt(
                self.one_rtt_local
                    .as_ref()
                    .ok_or(EndpointError::HandshakeFailed)?,
                destination,
                pn,
                None,
                frames,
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
                    Frame::Stream { .. } | Frame::Datagram { .. } | Frame::Ping
                )
            })
        {
            return Err(EndpointError::HandshakeFailed);
        }
        Ok(vec![self.encode_frames(EncryptionLevel::OneRtt, frames)?])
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
        let result = self.poll_recovery_at(now);
        if result.is_err() {
            self.failed = true;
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

    fn apply_recovery_outcome(
        &mut self,
        level: EncryptionLevel,
        outcome: &AckOutcome,
    ) -> Result<(), EndpointError> {
        let index = level.index();
        for packet_number in &outcome.acknowledged {
            self.release_retained(index, *packet_number);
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
        if !source_matches || !peer_limits_allow_moqt {
            return false;
        }
        if self.role == EndpointRole::Client {
            parameters.iter().any(|p| {
                p.id == TP_ORIGINAL_DESTINATION_CONNECTION_ID && p.value == self.initial_dcid
            })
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
        let control = MoqtControlAdapter::new(role, serein_core::quic::moqt::DRAFT_22_ALPN)?;
        Ok(Self { endpoint, control })
    }

    pub fn start(&mut self) -> Result<Vec<Vec<u8>>, QuicMoqSessionError> {
        Ok(self.endpoint.start()?)
    }

    pub fn is_transport_ready(&self) -> bool {
        self.endpoint.is_ready()
    }

    pub fn retained_retransmission_bytes(&self) -> usize {
        self.endpoint.retained_retransmission_bytes()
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
        Ok(self.endpoint.send_application_frames(&[frame])?)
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

fn is_retransmittable(frame: &Frame) -> bool {
    !matches!(
        frame,
        Frame::Ack { .. } | Frame::Padding | Frame::Ping | Frame::Datagram { .. }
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

fn moqt_transport_parameters() -> Result<Vec<TransportParameter>, EndpointError> {
    let stream_limit = crate::quic_transport::MAX_QUIC_STREAM_BUFFER_BYTES as u64;
    Ok(vec![
        integer_transport_parameter(TP_INITIAL_MAX_DATA, stream_limit)?,
        integer_transport_parameter(TP_INITIAL_MAX_STREAM_DATA_UNI, stream_limit)?,
        integer_transport_parameter(TP_INITIAL_MAX_STREAMS_UNI, 1)?,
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
                response: error_response,
            }]
        );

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
