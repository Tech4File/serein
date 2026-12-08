//! Synchronous, single-owner QUIC/MOQT client driver over a connected UDP socket.
//!
//! Applications must run it on a dedicated worker/executor thread. The TLS
//! `ClientConfig` must be built from the platform-approved trust policy, and
//! callers must complete their Serein server-identity pin check before passing
//! the session token. This driver uses no alternate transport.
use crate::{
    quic_endpoint::{EndpointError, QuicHandshakeEndpoint, QuicMoqSession, QuicMoqSessionError},
    quic_moq::{MoqtAdapterEvent, MoqtRequest},
};
use rustls::{pki_types::ServerName, ClientConfig};
use serein_core::quic::{moqt, moqt_datagram::ObjectDatagram};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

pub const SEREIN_AUTHENTICATED_CONTROL_TYPE: u64 = 0x3f00;
pub const SEREIN_CALL_CONTROL_MOQT_TYPE: u64 = 0x3f01;
pub const SEREIN_CALL_EVENT_MOQT_TYPE: u64 = 0x3f02;
pub const SEREIN_AUTH_ACCEPTED_MAGIC: &[u8; 5] = b"SRNQ\x01";
const MAX_UDP_DATAGRAM_BYTES: usize = 65_527;
const MAX_POLL_SLICE: Duration = Duration::from_millis(25);
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_POLL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum QuicMoqClientError {
    Io(io::Error),
    Endpoint(EndpointError),
    Session(QuicMoqSessionError),
    TlsConfiguration(rustls::Error),
    InvalidConfiguration,
    HandshakeTimeout,
    AuthenticationRejected,
    UnexpectedApplicationFrame,
    InvalidSignedCallControl,
    SessionClosed,
}
impl From<io::Error> for QuicMoqClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<EndpointError> for QuicMoqClientError {
    fn from(error: EndpointError) -> Self {
        Self::Endpoint(error)
    }
}
impl From<QuicMoqSessionError> for QuicMoqClientError {
    fn from(error: QuicMoqSessionError) -> Self {
        Self::Session(error)
    }
}

/// Events delivered only after QUIC packet authentication. Application call
/// control signatures, identity pins and media authorization remain enforced
/// by the call controller/shared core; this transport never decrypts media.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuicMoqClientEvent {
    Control {
        message_type: u64,
        body: Vec<u8>,
    },
    Request {
        stream_id: u64,
        request: MoqtRequest,
    },
    RequestResponse {
        stream_id: u64,
        response: moqt::RequestResponse,
    },
    Object(ObjectDatagram),
}

/// Owns one connected UDP socket and one QUIC/MOQT session. It is deliberately
/// `&mut self`-only: serialize all reads, writes and recovery timer polling on
/// one background worker. Dropping the value closes the local socket/session.
pub struct QuicMoqClient {
    socket: UdpSocket,
    session: QuicMoqSession,
    pending_events: Vec<QuicMoqClientEvent>,
    authenticated_device_id: [u8; 16],
    next_request_stream_id: Option<u64>,
}

impl QuicMoqClient {
    /// Establish a call session using the shared TLS 1.3 / platform-trust / exact
    /// Serein ALPN policy. The caller must have authenticated the server's
    /// Serein identity pin before invoking this method; the setup token is sent
    /// only after TLS and bilateral MOQT setup complete. Connection IDs must be
    /// unique CSPRNG output. Android must initialize the platform verifier first.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_platform_tls(
        socket: UdpSocket,
        remote: SocketAddr,
        server_name: ServerName<'static>,
        initial_destination_cid: Vec<u8>,
        local_cid: Vec<u8>,
        setup_token: &str,
        expected_device_id: [u8; 16],
        timeout: Duration,
    ) -> Result<Self, QuicMoqClientError> {
        Self::connect(
            socket,
            remote,
            Arc::new(
                crate::quic_tls::platform_client_config()
                    .map_err(QuicMoqClientError::TlsConfiguration)?,
            ),
            server_name,
            initial_destination_cid,
            local_cid,
            setup_token,
            expected_device_id,
            timeout,
        )
    }

    /// Establish QUIC TLS, bilateral draft-22 MOQT SETUP, and the server's
    /// authenticated-device acknowledgement. `setup_token` is sent only after
    /// the caller has already validated and pinned the server identity via the
    /// platform-approved origin trust path. Connection IDs must come from the
    /// caller's CSPRNG and be unique for this attempt.
    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        socket: UdpSocket,
        remote: SocketAddr,
        tls_config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        initial_destination_cid: Vec<u8>,
        local_cid: Vec<u8>,
        setup_token: &str,
        expected_device_id: [u8; 16],
        timeout: Duration,
    ) -> Result<Self, QuicMoqClientError> {
        if initial_destination_cid.len() < 8
            || local_cid.is_empty()
            || local_cid.len() > 20
            || setup_token.len() != 43
            || !setup_token.is_ascii()
            || expected_device_id == [0; 16]
            || timeout.is_zero()
            || timeout > MAX_CONNECT_TIMEOUT
        {
            return Err(QuicMoqClientError::InvalidConfiguration);
        }
        socket.connect(remote)?;
        socket.set_read_timeout(Some(MAX_POLL_SLICE))?;
        let endpoint = QuicHandshakeEndpoint::client(
            tls_config,
            server_name,
            initial_destination_cid,
            local_cid,
        )?;
        let mut session = QuicMoqSession::new(endpoint, moqt::EndpointRole::Client)?;
        let setup = moqt::SetupMessage::new(vec![
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec())
                .map_err(|_| QuicMoqClientError::InvalidConfiguration)?,
            moqt::SetupOption::bytes(
                moqt::SETUP_OPTION_AUTHORIZATION_TOKEN,
                setup_token.as_bytes().to_vec(),
            )
            .map_err(|_| QuicMoqClientError::InvalidConfiguration)?,
        ])
        .map_err(|_| QuicMoqClientError::InvalidConfiguration)?;

        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(QuicMoqClientError::InvalidConfiguration)?;
        let mut setup_sent = false;
        let mut server_setup_seen = false;
        let mut accepted = false;
        for packet in session.start()? {
            send_packet(&socket, &packet)?;
        }
        let mut receive_buffer = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
        while Instant::now() < deadline {
            for packet in session.poll_recovery()? {
                send_packet(&socket, &packet)?;
            }
            if session.is_transport_ready() && !setup_sent {
                for packet in session.send_setup(&setup)? {
                    send_packet(&socket, &packet)?;
                }
                setup_sent = true;
            }
            match socket.recv(&mut receive_buffer) {
                Ok(length) => {
                    let result = session.receive_datagram(&receive_buffer[..length])?;
                    for packet in result.outbound {
                        send_packet(&socket, &packet)?;
                    }
                    if !result.application_frames.is_empty() {
                        return Err(QuicMoqClientError::UnexpectedApplicationFrame);
                    }
                    for event in result.moqt_events {
                        match event {
                            MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_)) => {
                                server_setup_seen = true;
                            }
                            MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message))
                                if message.message_type == SEREIN_AUTHENTICATED_CONTROL_TYPE =>
                            {
                                if message.body.len() != SEREIN_AUTH_ACCEPTED_MAGIC.len() + 16
                                    || &message.body[..SEREIN_AUTH_ACCEPTED_MAGIC.len()]
                                        != SEREIN_AUTH_ACCEPTED_MAGIC
                                    || message.body[SEREIN_AUTH_ACCEPTED_MAGIC.len()..]
                                        != expected_device_id
                                {
                                    return Err(QuicMoqClientError::AuthenticationRejected);
                                }
                                accepted = true;
                            }
                            _ => return Err(QuicMoqClientError::AuthenticationRejected),
                        }
                    }
                    if setup_sent
                        && server_setup_seen
                        && accepted
                        && session.moqt_phase() == moqt::SessionPhase::Established
                    {
                        return Ok(Self {
                            socket,
                            session,
                            pending_events: Vec::new(),
                            authenticated_device_id: expected_device_id,
                            next_request_stream_id: Some(0),
                        });
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(QuicMoqClientError::Io(error)),
            }
        }
        Err(QuicMoqClientError::HandshakeTimeout)
    }

    /// Whether the QUIC/MOQT session is still usable.
    ///
    /// A call is only "Connected" while this keeps being true; the companion polls this to
    /// distinguish a live call from one whose transport has failed closed.
    pub fn is_session_healthy(&self) -> bool {
        self.session.is_transport_ready()
    }

    pub fn authenticated_device_id(&self) -> [u8; 16] {
        self.authenticated_device_id
    }
    pub fn moqt_phase(&self) -> moqt::SessionPhase {
        self.session.moqt_phase()
    }

    /// Send a signed Serein call-control envelope over the authenticated
    /// MOQT control stream. The envelope must already have passed the caller's
    /// exact call/epoch/device signing checks before transmission.
    pub fn send_call_control(&mut self, wire: &[u8]) -> Result<(), QuicMoqClientError> {
        if wire.is_empty() || wire.len() > 45 * 1024 {
            return Err(QuicMoqClientError::InvalidSignedCallControl);
        }
        let envelope = serein_core::call_control::SignedCallControl::decode(wire)
            .map_err(|_| QuicMoqClientError::InvalidSignedCallControl)?;
        if envelope.sender_device_id() != &self.authenticated_device_id {
            return Err(QuicMoqClientError::InvalidSignedCallControl);
        }
        self.send_control_inner(SEREIN_CALL_CONTROL_MOQT_TYPE, wire)
    }

    pub fn send_control(
        &mut self,
        message_type: u64,
        body: &[u8],
    ) -> Result<(), QuicMoqClientError> {
        if matches!(
            message_type,
            SEREIN_AUTHENTICATED_CONTROL_TYPE
                | SEREIN_CALL_CONTROL_MOQT_TYPE
                | SEREIN_CALL_EVENT_MOQT_TYPE
        ) {
            return Err(QuicMoqClientError::InvalidConfiguration);
        }
        self.send_control_inner(message_type, body)
    }

    fn send_control_inner(
        &mut self,
        message_type: u64,
        body: &[u8],
    ) -> Result<(), QuicMoqClientError> {
        for packet in self.session.send_control(message_type, body)? {
            send_packet(&self.socket, &packet)?;
        }
        Ok(())
    }

    /// Open the next client-initiated bidirectional request stream (IDs 0, 4,
    /// 8, …) and return its QUIC stream ID for matching the server response.
    pub fn send_request(
        &mut self,
        request: MoqtRequest,
        fin: bool,
    ) -> Result<u64, QuicMoqClientError> {
        let stream_id = self
            .next_request_stream_id
            .ok_or(QuicMoqClientError::SessionClosed)?;
        let next = stream_id
            .checked_add(4)
            .filter(|value| *value <= serein_core::quic::MAX_VARINT);
        let packets = self.session.send_request(stream_id, request, fin)?;
        for packet in packets {
            send_packet(&self.socket, &packet)?;
        }
        self.next_request_stream_id = next;
        Ok(stream_id)
    }

    pub fn send_object(&mut self, object: &ObjectDatagram) -> Result<(), QuicMoqClientError> {
        for packet in self.session.send_object_datagram(object)? {
            send_packet(&self.socket, &packet)?;
        }
        Ok(())
    }

    /// Receive and deliver authenticated control/request/object events for at
    /// most `timeout`, while also polling QUIC loss/PTO recovery. Returned media
    /// objects remain opaque ciphertext and must be routed through call-core
    /// replay/authorization checks before decrypt/playback.
    pub fn poll(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<QuicMoqClientEvent>, QuicMoqClientError> {
        if timeout.is_zero() {
            return Ok(std::mem::take(&mut self.pending_events));
        }
        if timeout > MAX_POLL_TIMEOUT {
            return Err(QuicMoqClientError::InvalidConfiguration);
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(QuicMoqClientError::InvalidConfiguration)?;
        let mut receive_buffer = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
        loop {
            for packet in self.session.poll_recovery()? {
                send_packet(&self.socket, &packet)?;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            self.socket
                .set_read_timeout(Some(remaining.min(MAX_POLL_SLICE)))?;
            match self.socket.recv(&mut receive_buffer) {
                Ok(length) => {
                    let result = self.session.receive_datagram(&receive_buffer[..length])?;
                    for packet in result.outbound {
                        send_packet(&self.socket, &packet)?;
                    }
                    if !result.application_frames.is_empty() {
                        return Err(QuicMoqClientError::UnexpectedApplicationFrame);
                    }
                    for event in result.moqt_events {
                        match event {
                            MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message))
                                if message.message_type == SEREIN_CALL_EVENT_MOQT_TYPE
                                    || message.message_type == SEREIN_CALL_CONTROL_MOQT_TYPE =>
                            {
                                self.pending_events.push(QuicMoqClientEvent::Control {
                                    message_type: message.message_type,
                                    body: message.body,
                                });
                            }
                            MoqtAdapterEvent::Request { stream_id, request } => self
                                .pending_events
                                .push(QuicMoqClientEvent::Request { stream_id, request }),
                            MoqtAdapterEvent::RequestResponse {
                                stream_id,
                                response,
                            } => self
                                .pending_events
                                .push(QuicMoqClientEvent::RequestResponse {
                                    stream_id,
                                    response,
                                }),
                            _ => return Err(QuicMoqClientError::AuthenticationRejected),
                        }
                    }
                    self.pending_events.extend(
                        result
                            .object_datagrams
                            .into_iter()
                            .map(QuicMoqClientEvent::Object),
                    );
                    if !self.pending_events.is_empty() {
                        break;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(QuicMoqClientError::Io(error)),
            }
        }
        Ok(std::mem::take(&mut self.pending_events))
    }
}

fn send_packet(socket: &UdpSocket, packet: &[u8]) -> Result<(), QuicMoqClientError> {
    if packet.is_empty() || packet.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(QuicMoqClientError::InvalidConfiguration);
    }
    let sent = socket.send(packet)?;
    if sent != packet.len() {
        return Err(QuicMoqClientError::Io(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial QUIC UDP datagram send",
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{quic_endpoint::QuicHandshakeEndpoint, quic_moq::MoqtAdapterEvent};
    use base64::Engine as _;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use rustls::{
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        RootCertStore, ServerConfig,
    };
    use serein_core::quic::{moqt, moqt_datagram::ObjectDatagram};
    use std::{sync::Arc, time::Duration};
    use tokio::{net::UdpSocket as TokioUdpSocket, sync::mpsc};

    fn test_tls_configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let cert_der = base64::engine::general_purpose::STANDARD
            .decode(include_str!("../tests/fixtures/quic-test-cert.der.b64").trim())
            .unwrap();
        let key_der = base64::engine::general_purpose::STANDARD
            .decode(include_str!("../tests/fixtures/quic-test-key.der.b64").trim())
            .unwrap();
        let certificate = CertificateDer::from(cert_der);
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![moqt::DRAFT_22_ALPN.to_vec()];
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        server.alpn_protocols = vec![moqt::DRAFT_22_ALPN.to_vec()];
        (Arc::new(client), Arc::new(server))
    }

    fn server_endpoint(config: Arc<ServerConfig>) -> QuicHandshakeEndpoint {
        QuicHandshakeEndpoint::server(config, vec![0x33; 8], vec![0x11; 8], vec![0x22; 8]).unwrap()
    }

    fn signed_control(
        key: &SigningKey,
        kind: serein_core::call_control::CallControlKind,
        call_id: [u8; 16],
        sender: [u8; 16],
        recipient: [u8; 16],
        nonce_byte: u8,
        body: Vec<u8>,
    ) -> Vec<u8> {
        let nonce = [nonce_byte; 32];
        let signed_bytes = serein_core::call_control::SignedCallControl::signing_bytes(
            kind, call_id, 1, sender, recipient, nonce, &body,
        )
        .unwrap();
        let signature: p256::ecdsa::Signature = key.sign(&signed_bytes);
        serein_core::call_control::SignedCallControl::from_signed_parts(
            kind,
            call_id,
            1,
            sender,
            recipient,
            nonce,
            body,
            signature.to_der().as_bytes().to_vec(),
        )
        .unwrap()
        .encode()
        .unwrap()
    }

    async fn next_server_control(rx: &mut mpsc::Receiver<QuicMoqClientEvent>) -> Vec<u8> {
        match tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            QuicMoqClientEvent::Control {
                message_type: SEREIN_CALL_CONTROL_MOQT_TYPE,
                body,
            } => body,
            event => panic!("expected call control at relay, got {event:?}"),
        }
    }

    fn verify_control(
        wire: &[u8],
        public_key: &[u8],
        fingerprint: &[u8; 32],
        call_id: [u8; 16],
        sender: [u8; 16],
        recipient: [u8; 16],
        expected_body: &[u8],
    ) {
        let envelope = serein_core::call_control::SignedCallControl::decode(wire).unwrap();
        assert_eq!(envelope.call_id(), &call_id);
        assert_eq!(envelope.membership_epoch(), 1);
        assert_eq!(envelope.sender_device_id(), &sender);
        assert_eq!(envelope.recipient_device_id(), &recipient);
        assert_eq!(envelope.body(), expected_body);
        envelope.verify_signature(public_key, fingerprint).unwrap();
    }

    #[tokio::test]
    async fn udp_client_completes_bilateral_signed_setup_and_delivers_encrypted_media_object() {
        let (client_config, server_config) = test_tls_configs();
        let server_socket = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let expected_device = [0x44; 16];
        let peer_device = [0x55; 16];
        let call_id = [0x77; 16];
        let responder_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes(
                [0x21; 32], [0x22; 32],
            )
            .unwrap();
        let (responder_layer1, responder_layer2) = responder_ephemeral.public_keys();
        let responder_layer1 = *responder_layer1;
        let responder_layer2 = *responder_layer2;
        let responder_shares_body = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::PublicShares {
                layer1: responder_layer1,
                layer2: responder_layer2,
            },
        )
        .unwrap();
        let responder_signing = SigningKey::from_bytes((&[0x41; 32]).into()).unwrap();
        let responder_signing_sec1 = responder_signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let relay_initiator_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes(
                [0x11; 32], [0x12; 32],
            )
            .unwrap();
        let (relay_initiator_layer1, relay_initiator_layer2) =
            relay_initiator_ephemeral.public_keys();
        let relay_initiator_signing = SigningKey::from_bytes((&[0x31; 32]).into()).unwrap();
        let relay_initiator_signing_sec1 = relay_initiator_signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let relay_transcript = serein_core::call_handshake::CallHandshakeTranscript::new(
            call_id,
            1,
            [0x66; 32],
            1,
            expected_device,
            *relay_initiator_layer1,
            *relay_initiator_layer2,
            &relay_initiator_signing_sec1,
            peer_device,
            responder_layer1,
            responder_layer2,
            &responder_signing_sec1,
        )
        .unwrap();
        let relay_expected_initiator_shares = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::PublicShares {
                layer1: *relay_initiator_layer1,
                layer2: *relay_initiator_layer2,
            },
        )
        .unwrap();
        let relay_transcript_bytes = relay_transcript.canonical_bytes();
        let relay_transcript_hash = relay_transcript.hash();
        let relay_initiator_signature: p256::ecdsa::Signature =
            relay_initiator_signing.sign(&relay_transcript_bytes);
        let relay_initiator_signature = relay_initiator_signature.to_der().as_bytes().to_vec();
        let relay_expected_initiator_signature = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::TranscriptSignature {
                transcript_hash: relay_transcript_hash,
                signature_der: relay_initiator_signature.clone(),
            },
        )
        .unwrap();
        let relay_responder_signature: p256::ecdsa::Signature =
            responder_signing.sign(&relay_transcript_bytes);
        let relay_responder_signature = relay_responder_signature.to_der().as_bytes().to_vec();
        let relay_response_signature_body = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::TranscriptSignature {
                transcript_hash: relay_transcript_hash,
                signature_der: relay_responder_signature.clone(),
            },
        )
        .unwrap();
        let relay_responder_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes(
                [0x21; 32], [0x22; 32],
            )
            .unwrap();
        let mut relay_responder_established = relay_responder_ephemeral
            .establish(
                serein_core::call_handshake::CallHandshakeRole::Responder,
                &peer_device,
                &relay_transcript,
                &relay_initiator_signing_sec1,
                &relay_initiator_signature,
                &responder_signing_sec1,
                &relay_responder_signature,
            )
            .unwrap();
        let relay_responder_confirmation = relay_responder_established.make_key_confirmation();
        let relay_response_confirmation_body = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::KeyConfirmation(
                *relay_responder_confirmation.as_bytes(),
            ),
        )
        .unwrap();
        let relay_signing = responder_signing.clone();
        let relay_response_body = responder_shares_body.clone();
        let (events_tx, mut events_rx) = mpsc::channel(16);
        let server_task = tokio::spawn(async move {
            let mut session =
                QuicMoqSession::new(server_endpoint(server_config), moqt::EndpointRole::Server)
                    .unwrap();
            let mut buffer = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
            loop {
                tokio::select! {
                    received = server_socket.recv_from(&mut buffer) => {
                        let (length, peer) = received.unwrap();
                        let result = session.receive_datagram(&buffer[..length]).unwrap();
                        for packet in result.outbound {
                            server_socket.send_to(&packet, peer).await.unwrap();
                        }
                        let peer_setup = result.moqt_events.iter().any(|event| matches!(
                            event,
                            MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_))
                        ));
                        for event in result.moqt_events {
                            match event {
                                MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message)) => {
                                    let relay_type = message.message_type;
                                    let relay_body = message.body.clone();
                                    events_tx.send(QuicMoqClientEvent::Control {
                                        message_type: relay_type,
                                        body: relay_body.clone(),
                                    }).await.unwrap();
                                    if relay_type == SEREIN_CALL_CONTROL_MOQT_TYPE {
                                        let incoming = serein_core::call_control::SignedCallControl::decode(&relay_body).unwrap();
                                        incoming.verify_signature(
                                            &relay_initiator_signing_sec1,
                                            relay_transcript.signing_fingerprint(serein_core::call_handshake::CallHandshakeRole::Initiator),
                                        ).unwrap();
                                        assert_eq!(incoming.call_id(), &call_id);
                                        assert_eq!(incoming.sender_device_id(), &expected_device);
                                        assert_eq!(incoming.recipient_device_id(), &peer_device);
                                        assert_eq!(incoming.membership_epoch(), 1);
                                        let response_body = match incoming.kind() {
                                            serein_core::call_control::CallControlKind::KeyShare
                                                if incoming.body() == relay_expected_initiator_shares =>
                                            {
                                                Some((0x08, relay_response_body.clone()))
                                            }
                                            serein_core::call_control::CallControlKind::KeyShare
                                                if incoming.body() == relay_expected_initiator_signature =>
                                            {
                                                Some((0x09, relay_response_signature_body.clone()))
                                            }
                                            serein_core::call_control::CallControlKind::KeyConfirmation => {
                                                let (_, setup) = serein_core::call_control::decode_call_setup_body(
                                                    incoming.kind(), incoming.body(),
                                                ).unwrap();
                                                let serein_core::call_control::CallSetupBody::KeyConfirmation(bytes) = setup else {
                                                    panic!("expected initiator key confirmation")
                                                };
                                                let confirmation = serein_core::call_handshake::CallKeyConfirmation::from_bytes(bytes).unwrap();
                                                assert!(relay_responder_established.verify_peer_key_confirmation(&confirmation));
                                                Some((0x0a, relay_response_confirmation_body.clone()))
                                            }
                                            _ => None,
                                        };
                                        if let Some((nonce_byte, body)) = response_body {
                                            let response = signed_control(
                                                &relay_signing,
                                                incoming.kind(),
                                                call_id,
                                                peer_device,
                                                expected_device,
                                                nonce_byte,
                                                body,
                                            );
                                            for packet in session.send_control(relay_type, &response).unwrap() {
                                                server_socket.send_to(&packet, peer).await.unwrap();
                                            }
                                        }
                                    }
                                }
                                MoqtAdapterEvent::Request { stream_id, request } => {
                                    events_tx.send(QuicMoqClientEvent::Request { stream_id, request }).await.unwrap();
                                }
                                _ => {}
                            }
                        }
                        for object in result.object_datagrams {
                            events_tx.send(QuicMoqClientEvent::Object(object)).await.unwrap();
                        }
                        if peer_setup {
                            let setup = moqt::SetupMessage::new(vec![moqt::SetupOption::integer(
                                moqt::SETUP_OPTION_MAX_REQUEST_UPDATES, 8,
                            ).unwrap()]).unwrap();
                            for packet in session.send_setup(&setup).unwrap() {
                                server_socket.send_to(&packet, peer).await.unwrap();
                            }
                            let mut body = Vec::from(SEREIN_AUTH_ACCEPTED_MAGIC.as_slice());
                            body.extend_from_slice(&expected_device);
                            for packet in session.send_control(SEREIN_AUTHENTICATED_CONTROL_TYPE, &body).unwrap() {
                                server_socket.send_to(&packet, peer).await.unwrap();
                            }
                        }
                    }

                }
            }
        });

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client = tokio::task::spawn_blocking(move || {
            QuicMoqClient::connect(
                socket,
                server_addr,
                client_config,
                ServerName::try_from("localhost".to_owned()).unwrap(),
                vec![0x33; 8],
                vec![0x11; 8],
                "A".repeat(43).as_str(),
                expected_device,
                Duration::from_secs(3),
            )
            .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(client.authenticated_device_id(), expected_device);
        assert_eq!(client.moqt_phase(), moqt::SessionPhase::Established);

        // Exercise the complete endpoint-only two-layer setup and then carry a
        // genuinely encrypted audio frame in a MOQT OBJECT_DATAGRAM over UDP.
        let relay_nonce = [0x66; 32];
        let initiator_ephemeral =
            serein_core::call_handshake::CallEphemeralKeys::from_private_bytes(
                [0x11; 32], [0x12; 32],
            )
            .unwrap();
        let (initiator_layer1, initiator_layer2) = initiator_ephemeral.public_keys();
        let initiator_signing = SigningKey::from_bytes((&[0x31; 32]).into()).unwrap();
        let initiator_signing_sec1 = initiator_signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let transcript = serein_core::call_handshake::CallHandshakeTranscript::new(
            call_id,
            1,
            relay_nonce,
            1,
            expected_device,
            *initiator_layer1,
            *initiator_layer2,
            &initiator_signing_sec1,
            peer_device,
            responder_layer1,
            responder_layer2,
            &responder_signing_sec1,
        )
        .unwrap();
        let transcript_bytes = transcript.canonical_bytes();
        let initiator_signature: p256::ecdsa::Signature = initiator_signing.sign(&transcript_bytes);
        let responder_signature: p256::ecdsa::Signature = responder_signing.sign(&transcript_bytes);
        let initiator_signature = initiator_signature.to_der().as_bytes().to_vec();
        let responder_signature = responder_signature.to_der().as_bytes().to_vec();

        // Both endpoint shares traverse signed MOQT controls over the real UDP session.
        let initiator_shares_body = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::PublicShares {
                layer1: *initiator_layer1,
                layer2: *initiator_layer2,
            },
        )
        .unwrap();
        let initiator_shares_wire = signed_control(
            &initiator_signing,
            serein_core::call_control::CallControlKind::KeyShare,
            call_id,
            expected_device,
            peer_device,
            1,
            initiator_shares_body.clone(),
        );
        client.send_call_control(&initiator_shares_wire).unwrap();
        verify_control(
            &next_server_control(&mut events_rx).await,
            &initiator_signing_sec1,
            transcript
                .signing_fingerprint(serein_core::call_handshake::CallHandshakeRole::Initiator),
            call_id,
            expected_device,
            peer_device,
            &initiator_shares_body,
        );
        let responder_shares_event = client.poll(Duration::from_secs(1)).unwrap();
        let responder_shares_wire = match responder_shares_event.as_slice() {
            [QuicMoqClientEvent::Control {
                message_type: SEREIN_CALL_CONTROL_MOQT_TYPE,
                body,
            }] => body,
            other => panic!(
                "expected responder key-share over server MOQT control stream, got {other:?}"
            ),
        };
        verify_control(
            responder_shares_wire,
            &responder_signing_sec1,
            transcript
                .signing_fingerprint(serein_core::call_handshake::CallHandshakeRole::Responder),
            call_id,
            peer_device,
            expected_device,
            &responder_shares_body,
        );

        // The full identical transcript is separately signed by each endpoint.
        let transcript_hash = transcript.hash();
        let initiator_signature_body = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::TranscriptSignature {
                transcript_hash,
                signature_der: initiator_signature.clone(),
            },
        )
        .unwrap();
        let responder_signature_body = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::TranscriptSignature {
                transcript_hash,
                signature_der: responder_signature.clone(),
            },
        )
        .unwrap();
        client
            .send_call_control(&signed_control(
                &initiator_signing,
                serein_core::call_control::CallControlKind::KeyShare,
                call_id,
                expected_device,
                peer_device,
                2,
                initiator_signature_body.clone(),
            ))
            .unwrap();
        verify_control(
            &next_server_control(&mut events_rx).await,
            &initiator_signing_sec1,
            transcript
                .signing_fingerprint(serein_core::call_handshake::CallHandshakeRole::Initiator),
            call_id,
            expected_device,
            peer_device,
            &initiator_signature_body,
        );
        let responder_signature_event = client.poll(Duration::from_secs(1)).unwrap();
        let responder_signature_wire = match responder_signature_event.as_slice() {
            [QuicMoqClientEvent::Control {
                message_type: SEREIN_CALL_CONTROL_MOQT_TYPE,
                body,
            }] => body,
            other => panic!("expected responder transcript signature over MOQT, got {other:?}"),
        };
        verify_control(
            responder_signature_wire,
            &responder_signing_sec1,
            transcript
                .signing_fingerprint(serein_core::call_handshake::CallHandshakeRole::Responder),
            call_id,
            peer_device,
            expected_device,
            &responder_signature_body,
        );

        let mut initiator_established = initiator_ephemeral
            .establish(
                serein_core::call_handshake::CallHandshakeRole::Initiator,
                &expected_device,
                &transcript,
                &initiator_signing_sec1,
                &initiator_signature,
                &responder_signing_sec1,
                &responder_signature,
            )
            .unwrap();
        let mut responder_established = responder_ephemeral
            .establish(
                serein_core::call_handshake::CallHandshakeRole::Responder,
                &peer_device,
                &transcript,
                &initiator_signing_sec1,
                &initiator_signature,
                &responder_signing_sec1,
                &responder_signature,
            )
            .unwrap();
        let initiator_confirmation = initiator_established.make_key_confirmation();
        let responder_confirmation = responder_established.make_key_confirmation();
        let initiator_confirmation_body = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::KeyConfirmation(
                *initiator_confirmation.as_bytes(),
            ),
        )
        .unwrap();
        let responder_confirmation_body = serein_core::call_control::encode_call_setup_body(
            &serein_core::call_control::CallSetupBody::KeyConfirmation(
                *responder_confirmation.as_bytes(),
            ),
        )
        .unwrap();
        client
            .send_call_control(&signed_control(
                &initiator_signing,
                serein_core::call_control::CallControlKind::KeyConfirmation,
                call_id,
                expected_device,
                peer_device,
                3,
                initiator_confirmation_body.clone(),
            ))
            .unwrap();
        let received_initiator_confirmation = next_server_control(&mut events_rx).await;
        verify_control(
            &received_initiator_confirmation,
            &initiator_signing_sec1,
            transcript
                .signing_fingerprint(serein_core::call_handshake::CallHandshakeRole::Initiator),
            call_id,
            expected_device,
            peer_device,
            &initiator_confirmation_body,
        );
        let (_, decoded_initiator_confirmation) =
            serein_core::call_control::decode_call_setup_body(
                serein_core::call_control::CallControlKind::KeyConfirmation,
                &initiator_confirmation_body,
            )
            .unwrap();
        let serein_core::call_control::CallSetupBody::KeyConfirmation(initiator_confirmation_bytes) =
            decoded_initiator_confirmation
        else {
            panic!("expected initiator confirmation")
        };
        assert!(responder_established.verify_peer_key_confirmation(
            &serein_core::call_handshake::CallKeyConfirmation::from_bytes(
                initiator_confirmation_bytes
            )
            .unwrap()
        ));
        let responder_confirmation_event = client.poll(Duration::from_secs(1)).unwrap();
        let responder_confirmation_wire = match responder_confirmation_event.as_slice() {
            [QuicMoqClientEvent::Control {
                message_type: SEREIN_CALL_CONTROL_MOQT_TYPE,
                body,
            }] => body,
            other => panic!("expected responder key confirmation over MOQT, got {other:?}"),
        };
        verify_control(
            responder_confirmation_wire,
            &responder_signing_sec1,
            transcript
                .signing_fingerprint(serein_core::call_handshake::CallHandshakeRole::Responder),
            call_id,
            peer_device,
            expected_device,
            &responder_confirmation_body,
        );
        assert!(initiator_established.verify_peer_key_confirmation(&responder_confirmation));
        let mut sender_media = initiator_established
            .create_media_session(expected_device, peer_device, 0, 1)
            .unwrap();
        let mut receiver_media = responder_established
            .create_media_session(expected_device, peer_device, 0, 1)
            .unwrap();

        let control_nonce = [0x09; 32];
        let control_body = vec![1];
        let signing_bytes = serein_core::call_control::SignedCallControl::signing_bytes(
            serein_core::call_control::CallControlKind::AcceptCall,
            call_id,
            1,
            expected_device,
            peer_device,
            control_nonce,
            &control_body,
        )
        .unwrap();
        let control_signature: p256::ecdsa::Signature = initiator_signing.sign(&signing_bytes);
        let signed_control = serein_core::call_control::SignedCallControl::from_signed_parts(
            serein_core::call_control::CallControlKind::AcceptCall,
            call_id,
            1,
            expected_device,
            peer_device,
            control_nonce,
            control_body,
            control_signature.to_der().as_bytes().to_vec(),
        )
        .unwrap()
        .encode()
        .unwrap();
        client.send_call_control(&signed_control).unwrap();
        let encoded_audio = b"encoded audio frame from endpoint";
        let encrypted_audio = sender_media.encrypt(encoded_audio).unwrap();
        client
            .send_object(&ObjectDatagram {
                track_alias: 7,
                group_id: 2,
                object_id: Some(9),
                priority: Some(1),
                properties: None,
                end_of_group: false,
                status: None,
                payload: encrypted_audio,
            })
            .unwrap();

        let control = tokio::time::timeout(Duration::from_secs(1), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let QuicMoqClientEvent::Control { message_type, body } = control else {
            panic!("expected signed call control")
        };
        assert_eq!(message_type, SEREIN_CALL_CONTROL_MOQT_TYPE);
        let received_control = serein_core::call_control::SignedCallControl::decode(&body).unwrap();
        received_control
            .verify_signature(
                &initiator_signing_sec1,
                transcript
                    .signing_fingerprint(serein_core::call_handshake::CallHandshakeRole::Initiator),
            )
            .unwrap();
        assert_eq!(received_control.body(), &[1]);

        let object = tokio::time::timeout(Duration::from_secs(1), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let QuicMoqClientEvent::Object(object) = object else {
            panic!("expected media object")
        };
        assert_eq!(object.track_alias, 7);
        assert_eq!(
            receiver_media.decrypt(&object.payload).unwrap(),
            encoded_audio
        );
        server_task.abort();
    }
}
