//! Re-export the same versioned Serein-over-MOQT control constants and client
//! session API used by native/platform QUIC clients.
pub use serein_quic_transport::client::{
    SEREIN_AUTHENTICATED_CONTROL_TYPE, SEREIN_AUTH_ACCEPTED_MAGIC, SEREIN_CALL_CONTROL_MOQT_TYPE,
    SEREIN_CALL_EVENT_MOQT_TYPE,
};

#[cfg(test)]
pub fn bind_loopback_test_client_socket() -> std::io::Result<std::net::UdpSocket> {
    std::net::UdpSocket::bind("127.0.0.1:0")
}
