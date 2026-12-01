//! Bounded single-socket QUIC/MOQT server event loop.
//!
//! This is transport plumbing plus an optional trusted account/device session
//! gate: TLS authenticates the server to clients, and a separate in-process
//! dispatcher may bind a validated Serein session to the connection. This module
//! does not authorize call membership or dispatch MOQT objects to CallHub. Address
//! migration, QUIC Retry,
//! stateless reset, congestion control, complete flow control, and call dispatch
//! are not implemented; do not expose this as a production calling service.
use crate::{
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
use std::{
    collections::HashMap,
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
pub const MAX_TOTAL_RETRANSMISSION_BYTES: usize = 64 * 1024 * 1024;
pub const QUIC_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const SERVER_LOCAL_CID_BYTES: usize = 8;
const MAX_UDP_DATAGRAM_BYTES: usize = 65_527;
pub const MAX_TLS_PEM_BYTES: usize = 2 * 1024 * 1024;
const MAX_PEM_BLOCKS: usize = 16;
const MIN_CLIENT_INITIAL_DATAGRAM_BYTES: usize = 1200;
const SERVER_ADDRESS_AMPLIFICATION: u64 = 3;
const MAX_EVENT_LOOP_SLEEP: Duration = Duration::from_secs(1);

/// Build the first-party QUIC TLS 1.3 server config from an operator-provisioned
/// PEM certificate chain and PKCS#8 private key. Neither is embedded in apps or
/// source; the deployment owns rotation and file permissions.
pub fn server_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<Arc<ServerConfig>, String> {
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
    config.alpn_protocols = vec![moqt::DRAFT_22_ALPN.to_vec()];
    Ok(Arc::new(config))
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
    pub authenticated_user_id: Option<uuid::Uuid>,
    pub authenticated_device_id: Option<uuid::Uuid>,
    pub moqt_events: Vec<MoqtAdapterEvent>,
    /// Authenticated QUIC DATAGRAM payloads decoded as draft-22 MOQT objects.
    /// CallHub authorization/track routing must still happen in the dispatcher.
    pub object_datagrams: Vec<serein_core::quic::moqt_datagram::ObjectDatagram>,
    pub application_frames: Vec<Frame>,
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

struct Connection {
    session: QuicMoqSession,
    peer: SocketAddr,
    route_cids: Vec<Vec<u8>>,
    received_bytes: u64,
    sent_bytes: u64,
    address_validated: bool,
    readiness_reported: bool,
    peer_setup_received: bool,
    authenticated_identity: Option<(uuid::Uuid, uuid::Uuid)>,
    last_activity: Instant,
}

/// Owns one UDP socket and multiplexes bounded QUIC/MOQT endpoint state on it.
pub struct QuicUdpServer {
    socket: UdpSocket,
    tls_config: Arc<ServerConfig>,
    connections: HashMap<Vec<u8>, Connection>,
    routes: HashMap<Vec<u8>, Vec<u8>>,
}

impl QuicUdpServer {
    pub async fn bind(address: SocketAddr, tls_config: Arc<ServerConfig>) -> io::Result<Self> {
        Ok(Self {
            socket: UdpSocket::bind(address).await?,
            tls_config,
            connections: HashMap::new(),
            routes: HashMap::new(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn active_connections(&self) -> usize {
        self.connections.len()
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
        let mut commands_open = true;
        if *shutdown.borrow() {
            return Ok(());
        }
        loop {
            let timer = self.next_timer();
            tokio::select! {
                result = self.socket.recv_from(&mut receive_buffer) => {
                    let (length, peer) = result?;
                    let outbound = self.receive_datagram(peer, &receive_buffer[..length], &events);
                    for (connection_id, packet) in outbound {
                        self.send_packet(&connection_id, packet, peer).await?;
                    }
                }
                _ = async {
                    if let Some(delay) = timer { time::sleep(delay).await; }
                    else { std::future::pending::<()>().await; }
                } => {
                    let due = self.poll_timers();
                    for (connection_id, packet, peer) in due {
                        self.send_packet(&connection_id, packet, peer).await?;
                    }
                }
                command = commands.recv(), if commands_open => {
                    match command {
                        Some(command) => self.handle_command(command).await?,
                        None => commands_open = false,
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                }
            }
        }
        Ok(())
    }

    fn receive_datagram(
        &mut self,
        peer: SocketAddr,
        datagram: &[u8],
        events: &mpsc::Sender<QuicServerEvent>,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let Some(destination_cid) = destination_cid(datagram) else {
            return Vec::new();
        };
        let mut connection_id = self.routes.get(&destination_cid).cloned();
        if connection_id.is_none() {
            connection_id = self.accept_initial(peer, datagram, &destination_cid);
        }
        let Some(connection_id) = connection_id else {
            return Vec::new();
        };
        let Some(connection) = self.connections.get_mut(&connection_id) else {
            return Vec::new();
        };
        // Path migration is deliberately unsupported until path validation is
        // implemented. A CID observed from another address is never rebound.
        if connection.peer != peer || datagram.is_empty() {
            return Vec::new();
        }
        connection.received_bytes = connection
            .received_bytes
            .saturating_add(datagram.len() as u64);
        connection.last_activity = Instant::now();
        let mut result = match connection.session.receive_datagram(datagram) {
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
            match connection.session.send_setup(&server_setup) {
                Ok(packets) => result.outbound.extend(packets),
                Err(_) => {
                    self.remove_connection(&connection_id);
                    return Vec::new();
                }
            }
            connection.readiness_reported = true;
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
        let moqt_established = connection.session.moqt_phase() == moqt::SessionPhase::Established;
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
                authenticated_user_id: authenticated_identity.map(|(user_id, _)| user_id),
                authenticated_device_id: authenticated_identity.map(|(_, device_id)| device_id),
                moqt_events: result.moqt_events,
                object_datagrams: result.object_datagrams,
                application_frames: result.application_frames,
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
            || self.connections.len() >= MAX_QUIC_SERVER_CONNECTIONS
        {
            return None;
        }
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
            || !(8..=20).contains(&source_connection_id.len())
            || token.is_some_and(|value| !value.is_empty())
            || self.routes.contains_key(destination_cid)
        {
            return None;
        }
        let mut local_cid = vec![0u8; SERVER_LOCAL_CID_BYTES];
        OsRng.fill_bytes(&mut local_cid);
        for _ in 0..3 {
            if !self.routes.contains_key(&local_cid) && local_cid != destination_cid {
                break;
            }
            OsRng.fill_bytes(&mut local_cid);
        }
        if self.routes.contains_key(&local_cid) || local_cid == destination_cid {
            return None;
        }
        let endpoint = QuicHandshakeEndpoint::server(
            self.tls_config.clone(),
            destination_connection_id.to_vec(),
            source_connection_id.to_vec(),
            local_cid.clone(),
        )
        .ok()?;
        let session = QuicMoqSession::new(endpoint, moqt::EndpointRole::Server).ok()?;
        self.routes
            .insert(destination_cid.to_vec(), local_cid.clone());
        self.routes.insert(local_cid.clone(), local_cid.clone());
        self.connections.insert(
            local_cid.clone(),
            Connection {
                session,
                peer,
                route_cids: vec![destination_cid.to_vec(), local_cid.clone()],
                received_bytes: 0,
                sent_bytes: 0,
                address_validated: false,
                readiness_reported: false,
                peer_setup_received: false,
                authenticated_identity: None,
                last_activity: Instant::now(),
            },
        );
        Some(local_cid)
    }

    async fn send_packet(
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

    async fn handle_command(&mut self, command: QuicServerCommand) -> io::Result<()> {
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
                        || connection.session.moqt_phase() != moqt::SessionPhase::Established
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
                        .send_control(SEREIN_AUTHENTICATED_CONTROL_TYPE, &body)
                    {
                        Ok(packets) => (connection.peer, packets),
                        Err(_) => {
                            self.remove_connection(&connection_id);
                            return Ok(());
                        }
                    }
                };
                for packet in output.1 {
                    self.send_packet(&connection_id, packet, output.0).await?;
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
                    match connection.session.send_control(message_type, &body) {
                        Ok(packets) => (connection.peer, packets),
                        Err(_) => {
                            self.remove_connection(&connection_id);
                            return Ok(());
                        }
                    }
                };
                for packet in output.1 {
                    self.send_packet(&connection_id, packet, output.0).await?;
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
                    self.send_packet(&connection_id, packet, output.0).await?;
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
                    match connection.session.send_object_datagram(&object) {
                        Ok(packets) => (connection.peer, packets),
                        Err(_) => {
                            self.remove_connection(&connection_id);
                            return Ok(());
                        }
                    }
                };
                for packet in output.1 {
                    self.send_packet(&connection_id, packet, output.0).await?;
                }
            }
        }
        Ok(())
    }

    fn next_timer(&self) -> Option<Duration> {
        self.connections
            .values()
            .map(|connection| {
                let idle =
                    QUIC_SERVER_IDLE_TIMEOUT.saturating_sub(connection.last_activity.elapsed());
                connection
                    .session
                    .recovery_timeout()
                    .map_or(idle, |recovery| recovery.min(idle))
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
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for connection_id in expired {
            self.remove_connection(&connection_id);
        }
        let ids = self.connections.keys().cloned().collect::<Vec<_>>();
        let mut output = Vec::new();
        for connection_id in ids {
            let Some(connection) = self.connections.get_mut(&connection_id) else {
                continue;
            };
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

    fn remove_connection(&mut self, connection_id: &[u8]) {
        if let Some(connection) = self.connections.remove(connection_id) {
            for cid in connection.route_cids {
                self.routes.remove(&cid);
            }
        }
    }
}

fn within_amplification_budget(received: u64, sent: u64, next_packet: usize) -> bool {
    sent.saturating_add(next_packet as u64) <= received.saturating_mul(SERVER_ADDRESS_AMPLIFICATION)
}

fn destination_cid(datagram: &[u8]) -> Option<Vec<u8>> {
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
