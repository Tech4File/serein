//! TLS 1.3 handshake adapter for the first-party QUIC transport.
//!
//! This isolates rustls' QUIC-mode TLS state machine and exposes bounded CRYPTO
//! handshake flights plus the encryption-level key changes required by the QUIC
//! packet layer. It deliberately does not open sockets, parse QUIC packets, or
//! mark a call transport usable; those pieces still need to be implemented.

use crate::quic_transport::{CryptoReassembler, CryptoReassemblyError};
use rustls::{
    crypto::aws_lc_rs,
    pki_types::ServerName,
    quic::{self, KeyChange, Version},
    ClientConfig, ServerConfig,
};
use rustls_platform_verifier::BuilderVerifierExt;
use serein_core::quic::moqt::DRAFT_22_ALPN;
use serein_core::quic::{
    decode_transport_parameters, EndpointRole, TransportParameter, TransportParameterError,
};
use std::{sync::Arc, vec::Vec};

/// Maximum buffered handshake bytes accepted from or emitted to the QUIC layer.
pub const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;
/// Maximum encoded transport-parameter extension accepted by this adapter.
pub const MAX_TRANSPORT_PARAMETERS_BYTES: usize = 4 * 1024;

/// Build the production TLS client policy for Serein QUIC/MOQT: TLS 1.3 only,
/// the platform trust store, and the exact Serein draft-22 ALPN. This performs
/// ordinary WebPKI hostname verification; applications must additionally verify
/// their configured Serein server identity pin before sending session credentials.
/// Android callers must initialize `rustls-platform-verifier` with the app's
/// `Context` before calling this function.
pub fn platform_client_config() -> Result<ClientConfig, rustls::Error> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_platform_verifier()?
        .with_no_client_auth();
    config.alpn_protocols = vec![DRAFT_22_ALPN.to_vec()];
    Ok(config)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EncryptionLevel {
    Initial,
    Handshake,
    OneRtt,
}

impl EncryptionLevel {
    pub(crate) fn index(self) -> usize {
        match self {
            Self::Initial => 0,
            Self::Handshake => 1,
            Self::OneRtt => 2,
        }
    }
}

#[derive(Debug)]
pub enum TlsCryptoFrameError {
    Reassembly(CryptoReassemblyError),
    Tls(rustls::Error),
}

enum Endpoint {
    Client(quic::ClientConnection),
    Server(quic::ServerConnection),
}

/// A single TLS handshake output flight. `level` is the encryption level that
/// QUIC must use for these bytes; the accompanying key change applies to later
/// handshake bytes/packets, not to this flight.
pub struct HandshakeFlight {
    pub level: EncryptionLevel,
    pub bytes: Vec<u8>,
    pub key_change: Option<KeyChange>,
}

/// A bounded TLS 1.3 QUIC handshake endpoint. The caller is responsible for
/// putting each received CRYPTO frame into the correct encryption-level stream,
/// packet protection, retransmission, and peer-authentication policy.
pub struct QuicTlsEndpoint {
    endpoint: Endpoint,
    write_level: EncryptionLevel,
    read_level: Option<EncryptionLevel>,
    crypto_streams: [CryptoReassembler; 3],
    failed: bool,
    expected_alpn: &'static [u8],
}

impl QuicTlsEndpoint {
    pub fn client(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        encoded_transport_parameters: Vec<u8>,
    ) -> Result<Self, rustls::Error> {
        Self::client_for_alpn(
            config,
            server_name,
            encoded_transport_parameters,
            DRAFT_22_ALPN,
        )
    }

    /// Separate exact-h3 handshake for an HTTP/3 implementation. Never use this
    /// to bypass the MOQT ALPN gate or to claim WebTransport/session readiness.
    pub fn client_h3(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        encoded_transport_parameters: Vec<u8>,
    ) -> Result<Self, rustls::Error> {
        Self::client_for_alpn(config, server_name, encoded_transport_parameters, b"h3")
    }
    fn client_for_alpn(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        encoded_transport_parameters: Vec<u8>,
        expected_alpn: &'static [u8],
    ) -> Result<Self, rustls::Error> {
        validate_exact_alpn(&config.alpn_protocols, expected_alpn)?;
        validate_transport_parameters(&encoded_transport_parameters, EndpointRole::Client)?;
        let endpoint = quic::ClientConnection::new(
            config,
            Version::V1,
            server_name,
            encoded_transport_parameters,
        )?;
        Ok(Self {
            endpoint: Endpoint::Client(endpoint),
            write_level: EncryptionLevel::Initial,
            read_level: None,
            crypto_streams: std::array::from_fn(|_| CryptoReassembler::new()),
            failed: false,
            expected_alpn,
        })
    }

    pub fn server(
        config: Arc<ServerConfig>,
        encoded_transport_parameters: Vec<u8>,
    ) -> Result<Self, rustls::Error> {
        Self::server_for_alpn(config, encoded_transport_parameters, DRAFT_22_ALPN)
    }

    pub fn server_h3(
        config: Arc<ServerConfig>,
        encoded_transport_parameters: Vec<u8>,
    ) -> Result<Self, rustls::Error> {
        Self::server_for_alpn(config, encoded_transport_parameters, b"h3")
    }
    fn server_for_alpn(
        config: Arc<ServerConfig>,
        encoded_transport_parameters: Vec<u8>,
        expected_alpn: &'static [u8],
    ) -> Result<Self, rustls::Error> {
        validate_exact_alpn(&config.alpn_protocols, expected_alpn)?;
        validate_transport_parameters(&encoded_transport_parameters, EndpointRole::Server)?;
        let endpoint =
            quic::ServerConnection::new(config, Version::V1, encoded_transport_parameters)?;
        Ok(Self {
            endpoint: Endpoint::Server(endpoint),
            write_level: EncryptionLevel::Initial,
            read_level: None,
            crypto_streams: std::array::from_fn(|_| CryptoReassembler::new()),
            failed: false,
            expected_alpn,
        })
    }

    /// Supply newly reassembled TLS handshake bytes from the indicated QUIC
    /// CRYPTO level. The QUIC engine must enforce per-level offsets and avoid
    /// redelivering retransmitted bytes; this adapter rejects level regression.
    pub fn read_handshake(
        &mut self,
        level: EncryptionLevel,
        bytes: &[u8],
    ) -> Result<(), rustls::Error> {
        if self.failed {
            return Err(rustls::Error::General("QUIC TLS endpoint is failed".into()));
        }
        if self.read_level.is_some_and(|previous| level < previous) {
            self.failed = true;
            return Err(rustls::Error::General(
                "QUIC TLS input encryption level regressed".into(),
            ));
        }
        if bytes.len() > MAX_HANDSHAKE_BYTES {
            self.failed = true;
            return Err(rustls::Error::General(
                "QUIC TLS input exceeds limit".into(),
            ));
        }
        let result = match &mut self.endpoint {
            Endpoint::Client(conn) => conn.read_hs(bytes),
            Endpoint::Server(conn) => conn.read_hs(bytes),
        };
        if result.is_err() {
            self.failed = true;
        } else {
            self.read_level = Some(level);
        }
        result
    }

    /// Reassemble a decrypted QUIC CRYPTO frame and pass only newly contiguous
    /// bytes to TLS. Callers must preserve ordering between encryption levels.
    pub fn read_crypto_frame(
        &mut self,
        level: EncryptionLevel,
        offset: u64,
        data: &[u8],
    ) -> Result<(), TlsCryptoFrameError> {
        if self.failed {
            return Err(TlsCryptoFrameError::Tls(rustls::Error::General(
                "QUIC TLS endpoint is failed".into(),
            )));
        }
        let contiguous = match self.crypto_streams[level.index()].insert(offset, data) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.failed = true;
                return Err(TlsCryptoFrameError::Reassembly(error));
            }
        };
        if contiguous.is_empty() {
            return Ok(());
        }
        self.read_handshake(level, &contiguous)
            .map_err(TlsCryptoFrameError::Tls)
    }

    /// Drain one TLS flight and surface rustls' key transition to the packet
    /// layer. Call again until `None` is returned; the caller must not discard
    /// a key transition even when the returned byte vector is empty.
    pub fn write_handshake(&mut self) -> Result<Option<HandshakeFlight>, rustls::Error> {
        if self.failed {
            return Err(rustls::Error::General("QUIC TLS endpoint is failed".into()));
        }
        let mut bytes = Vec::new();
        let key_change = match &mut self.endpoint {
            Endpoint::Client(conn) => conn.write_hs(&mut bytes),
            Endpoint::Server(conn) => conn.write_hs(&mut bytes),
        };
        if bytes.len() > MAX_HANDSHAKE_BYTES {
            bytes.fill(0);
            self.failed = true;
            return Err(rustls::Error::General(
                "QUIC TLS output exceeds limit".into(),
            ));
        }
        if bytes.is_empty() && key_change.is_none() {
            return Ok(None);
        }
        let level = self.write_level;
        if let Some(change) = &key_change {
            self.write_level = match change {
                KeyChange::Handshake { .. } => EncryptionLevel::Handshake,
                KeyChange::OneRtt { .. } => EncryptionLevel::OneRtt,
            };
        }
        Ok(Some(HandshakeFlight {
            level,
            bytes,
            key_change,
        }))
    }

    /// Decode peer parameters using the peer's role rules. `None` means TLS has
    /// not supplied the extension yet; callers must not proceed with QUIC until
    /// the handshake is complete and this returns `Some(Ok(_))`.
    pub fn validated_peer_transport_parameters(
        &self,
    ) -> Result<Option<Vec<TransportParameter>>, TransportParameterError> {
        let (encoded, role) = match &self.endpoint {
            Endpoint::Client(conn) => (conn.quic_transport_parameters(), EndpointRole::Server),
            Endpoint::Server(conn) => (conn.quic_transport_parameters(), EndpointRole::Client),
        };
        encoded
            .map(|bytes| decode_transport_parameters(bytes, role))
            .transpose()
    }

    pub fn is_handshaking(&self) -> bool {
        match &self.endpoint {
            Endpoint::Client(conn) => conn.is_handshaking(),
            Endpoint::Server(conn) => conn.is_handshaking(),
        }
    }

    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        match &self.endpoint {
            Endpoint::Client(conn) => conn.alpn_protocol(),
            Endpoint::Server(conn) => conn.alpn_protocol(),
        }
    }

    /// True only after TLS completes, the exact call/MOQT ALPN is negotiated,
    /// and role-valid peer transport parameters are available.
    pub fn is_moqt_ready(&self) -> bool {
        self.expected_alpn == DRAFT_22_ALPN && self.is_transport_ready()
    }

    /// Negotiated TLS/QUIC only; neither application session is authenticated.
    pub fn is_transport_ready(&self) -> bool {
        !self.failed
            && !self.is_handshaking()
            && self.negotiated_alpn() == Some(self.expected_alpn)
            && matches!(self.validated_peer_transport_parameters(), Ok(Some(_)))
    }

    pub fn expects_moqt(&self) -> bool {
        self.expected_alpn == DRAFT_22_ALPN
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }
}

#[cfg(test)]
fn validate_alpn(protocols: &[Vec<u8>]) -> Result<(), rustls::Error> {
    validate_exact_alpn(protocols, DRAFT_22_ALPN)
}

fn validate_exact_alpn(protocols: &[Vec<u8>], expected: &[u8]) -> Result<(), rustls::Error> {
    if protocols.len() != 1 || protocols[0].as_slice() != expected {
        return Err(rustls::Error::General(
            "QUIC TLS requires exactly the configured application ALPN".into(),
        ));
    }
    Ok(())
}

fn validate_transport_parameters(bytes: &[u8], role: EndpointRole) -> Result<(), rustls::Error> {
    if bytes.len() > MAX_TRANSPORT_PARAMETERS_BYTES {
        return Err(rustls::Error::General(
            "QUIC transport parameters exceed limit".into(),
        ));
    }
    decode_transport_parameters(bytes, role)
        .map(|_| ())
        .map_err(|_| rustls::Error::General("invalid local QUIC transport parameters".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_client_tls_builds_with_platform_trust_and_exact_serein_alpn() {
        let config = platform_client_config().expect("platform verifier initializes");
        assert_eq!(config.alpn_protocols, vec![DRAFT_22_ALPN.to_vec()]);
    }

    #[test]
    fn rejects_oversized_transport_parameters_before_constructing_tls() {
        let result = validate_transport_parameters(
            &vec![0; MAX_TRANSPORT_PARAMETERS_BYTES + 1],
            EndpointRole::Client,
        );
        assert!(result.is_err());
    }

    #[test]
    fn pins_the_exact_moqt_draft_alpn_without_fallbacks() {
        assert!(validate_alpn(&[DRAFT_22_ALPN.to_vec()]).is_ok());
        assert!(validate_alpn(&[]).is_err());
        assert!(validate_alpn(&[b"h3".to_vec()]).is_err());
        assert!(validate_alpn(&[DRAFT_22_ALPN.to_vec(), b"h3".to_vec()]).is_err());
    }

    #[test]
    fn requires_well_formed_role_valid_transport_parameters() {
        let source_id = [0x0f, 0x01, 0x2a];
        assert!(validate_transport_parameters(&source_id, EndpointRole::Client).is_ok());
        assert!(validate_transport_parameters(&source_id, EndpointRole::Server).is_ok());
        assert!(validate_transport_parameters(&[], EndpointRole::Client).is_err());
    }

    #[test]
    fn client_and_server_complete_tls13_quic_handshake_and_exchange_parameters() {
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
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![DRAFT_22_ALPN.to_vec()];
        let mut server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        server_config.alpn_protocols = vec![DRAFT_22_ALPN.to_vec()];

        let client_params = vec![0x0f, 0x01, 0x2a];
        let server_params = vec![0x0f, 0x01, 0x2b];
        let mut client = QuicTlsEndpoint::client(
            Arc::new(client_config),
            ServerName::try_from("localhost".to_owned()).unwrap(),
            client_params.clone(),
        )
        .unwrap();
        let mut server =
            QuicTlsEndpoint::server(Arc::new(server_config), server_params.clone()).unwrap();

        let mut client_reached_1rtt = false;
        let mut server_reached_1rtt = false;
        let mut client_handshake_write_keys = None;
        let mut server_handshake_read_keys = None;
        let mut client_one_rtt_write_keys = None;
        let mut server_one_rtt_read_keys = None;
        let mut client_crypto_offsets = [0u64; 3];
        let mut server_crypto_offsets = [0u64; 3];
        for _ in 0..16 {
            let mut progress = false;
            if let Some(flight) = client.write_handshake().unwrap() {
                if !flight.bytes.is_empty() {
                    let level_index = flight.level.index();
                    let offset = client_crypto_offsets[level_index];
                    server
                        .read_crypto_frame(flight.level, offset, &flight.bytes)
                        .unwrap();
                    client_crypto_offsets[level_index] += flight.bytes.len() as u64;
                }
                if let Some(change) = flight.key_change {
                    match change {
                        KeyChange::Handshake { keys } => {
                            client_handshake_write_keys = Some(keys.local);
                        }
                        KeyChange::OneRtt { keys, .. } => {
                            client_reached_1rtt = true;
                            client_one_rtt_write_keys = Some(keys.local);
                        }
                    }
                }
                progress = true;
            }
            if let Some(flight) = server.write_handshake().unwrap() {
                if !flight.bytes.is_empty() {
                    let level_index = flight.level.index();
                    let offset = server_crypto_offsets[level_index];
                    client
                        .read_crypto_frame(flight.level, offset, &flight.bytes)
                        .unwrap();
                    server_crypto_offsets[level_index] += flight.bytes.len() as u64;
                }
                if let Some(change) = flight.key_change {
                    match change {
                        KeyChange::Handshake { keys } => {
                            server_handshake_read_keys = Some(keys.remote);
                        }
                        KeyChange::OneRtt { keys, .. } => {
                            server_reached_1rtt = true;
                            server_one_rtt_read_keys = Some(keys.remote);
                        }
                    }
                }
                progress = true;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            assert!(progress, "TLS handshake stalled before completion");
        }

        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
        assert!(client_reached_1rtt);
        assert!(server_reached_1rtt);
        assert_eq!(client.negotiated_alpn(), Some(DRAFT_22_ALPN));
        assert_eq!(server.negotiated_alpn(), Some(DRAFT_22_ALPN));
        assert!(client.is_moqt_ready());
        assert!(server.is_moqt_ready());
        assert_eq!(
            client.validated_peer_transport_parameters().unwrap(),
            Some(vec![TransportParameter {
                id: 0x0f,
                value: vec![0x2b],
            }])
        );
        assert_eq!(
            server.validated_peer_transport_parameters().unwrap(),
            Some(vec![TransportParameter {
                id: 0x0f,
                value: vec![0x2a],
            }])
        );

        let crypto_frame = serein_core::quic::Frame::Crypto {
            offset: 0,
            data: b"protected handshake bytes".to_vec(),
        };
        let dst_cid = [0xa1; 8];
        let src_cid = [0xb2; 8];
        let datagram = crate::quic_packet::encode_handshake(
            client_handshake_write_keys.as_ref().unwrap(),
            &dst_cid,
            &src_cid,
            0,
            None,
            std::slice::from_ref(&crypto_frame),
        )
        .unwrap();
        let mut handshake_replay_window = crate::quic_packet::PacketNumberWindow::new();
        let decoded = crate::quic_packet::decode_handshake_checked(
            server_handshake_read_keys.as_ref().unwrap(),
            &datagram,
            &mut handshake_replay_window,
        )
        .unwrap();
        assert_eq!(decoded.destination_connection_id, dst_cid);
        assert_eq!(decoded.source_connection_id, src_cid);
        assert_eq!(decoded.packet_number, 0);
        assert_eq!(decoded.frames, vec![crypto_frame]);
        assert_eq!(decoded.consumed, datagram.len());
        assert!(
            crate::quic_packet::decode_handshake_checked(
                server_handshake_read_keys.as_ref().unwrap(),
                &datagram,
                &mut handshake_replay_window,
            )
            .unwrap()
            .replayed
        );

        let mut tampered = datagram.clone();
        *tampered.last_mut().unwrap() ^= 0x80;
        assert!(matches!(
            crate::quic_packet::decode_handshake(
                server_handshake_read_keys.as_ref().unwrap(),
                &tampered,
                None,
            ),
            Err(crate::quic_packet::PacketError::Crypto)
        ));
        assert!(matches!(
            crate::quic_packet::encode_handshake(
                client_handshake_write_keys.as_ref().unwrap(),
                &dst_cid,
                &src_cid,
                1,
                Some(0),
                &[serein_core::quic::Frame::Stream {
                    stream_id: 0,
                    offset: 0,
                    fin: true,
                    data: vec![1],
                }],
            ),
            Err(crate::quic_packet::PacketError::ForbiddenFrame)
        ));

        let application_frames = vec![
            serein_core::quic::Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"MOQT control stream test".to_vec(),
            },
            serein_core::quic::Frame::Datagram(b"opaque encrypted media".to_vec()),
        ];
        let one_rtt = crate::quic_packet::encode_one_rtt(
            client_one_rtt_write_keys.as_ref().unwrap(),
            &dst_cid,
            0,
            None,
            &application_frames,
        )
        .unwrap();
        let mut application_replay_window = crate::quic_packet::PacketNumberWindow::new();
        let decoded_application = crate::quic_packet::decode_one_rtt_checked(
            server_one_rtt_read_keys.as_ref().unwrap(),
            &one_rtt,
            dst_cid.len(),
            &mut application_replay_window,
        )
        .unwrap();
        assert_eq!(decoded_application.destination_connection_id, dst_cid);
        assert_eq!(decoded_application.packet_number, 0);
        assert_eq!(decoded_application.frames, application_frames);
        assert_eq!(decoded_application.consumed, one_rtt.len());
        assert!(
            crate::quic_packet::decode_one_rtt_checked(
                server_one_rtt_read_keys.as_ref().unwrap(),
                &one_rtt,
                dst_cid.len(),
                &mut application_replay_window,
            )
            .unwrap()
            .replayed
        );

        let mut tampered_application = one_rtt.clone();
        *tampered_application.last_mut().unwrap() ^= 0x01;
        assert!(matches!(
            crate::quic_packet::decode_one_rtt(
                server_one_rtt_read_keys.as_ref().unwrap(),
                &tampered_application,
                dst_cid.len(),
                None,
            ),
            Err(crate::quic_packet::PacketError::Crypto)
        ));
    }
}
