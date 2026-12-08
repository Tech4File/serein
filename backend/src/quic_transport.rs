//! Implementation lives in the shared Rust QUIC transport crate.
// Re-export shim kept so `crate::quic_transport::…` paths stay stable for adapters;
// the binary itself no longer imports this module directly.
#[allow(unused_imports)]
pub use serein_quic_transport::quic_transport::*;
