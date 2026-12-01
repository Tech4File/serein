//! First-party, shared QUIC v1 and MOQT draft-22 endpoint state machines.
//!
//! This crate contains no socket or HTTP/WebSocket/WebRTC implementation.
//! Platform applications provide datagram I/O and must complete authenticated
//! server identity verification before sending a session token or call control.
//! Media remains opaque double-encrypted endpoint ciphertext at this layer.

pub mod client;
pub mod quic_endpoint;
pub mod quic_moq;
pub mod quic_packet;
pub mod quic_tls;
pub mod quic_transport;

pub use quic_endpoint::{EndpointError, EndpointRole, QuicHandshakeEndpoint, QuicMoqSession};
