//! Versioned call media cipher-suite registry, negotiation, and migration policy.
//!
//! Supported call media suites across Web (WASM), Android, iOS, and backend:
//! - [`CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305`] (ID `2`, **preferred default**):
//!   Layer 1 `AES-256-GCM` + Layer 2 `ChaCha20-Poly1305` (RFC 8439), with two
//!   independently derived endpoint keys (`distinct_algorithms = true`). Both
//!   ciphers run inside shared Rust `serein-core` via RustCrypto (`aes-gcm` and
//!   `chacha20poly1305`, `no_std`/`alloc`), ensuring identical behavior across
//!   iOS, Android, and WebAssembly without exposing raw keys across FFI.
//! - [`CALL_SUITE_LEGACY_V1_AES256GCM_DUAL`] (ID `1`, **explicit legacy compat**):
//!   Two independently derived keys, both using `AES-256-GCM`
//!   (`distinct_algorithms = false`), retained strictly for explicit v1
//!   negotiation and existing v1 `SCMF`/`SRGM` wire compatibility.
//!
//! Migration policy ([`CALL_SUITE_MIGRATION_POLICY_NAME`]):
//! - Suite `2` is preferred whenever both endpoints advertise it.
//! - Suite `1` is accepted **only** when explicitly negotiated as suite `1`.
//! - A suite `2` session strictly rejects v1 frames (`SCMF` v1 / `SRGM` v1), and
//!   a suite `1` session strictly rejects v2 frames. Frames are **never**
//!   silently reinterpreted across suites.
//! - Unknown suite identifiers or unknown advertised mask bits fail closed.

/// Legacy v1 call suite: two independently derived keys, both using AES-256-GCM.
/// Retained for explicit compatibility with existing v1 clients and frames.
/// Does NOT satisfy the distinct-algorithm requirement (`distinct_algorithms = false`).
pub const CALL_SUITE_LEGACY_V1_AES256GCM_DUAL: u16 = 1;

/// Target v2 call suite (preferred default): Layer 1 AES-256-GCM + Layer 2 ChaCha20-Poly1305.
/// Uses two genuinely different, established AEAD algorithms with independent keys
/// across Web (WASM), Android, and iOS.
pub const CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305: u16 = 2;

/// Capability bit for [`CALL_SUITE_LEGACY_V1_AES256GCM_DUAL`].
pub const CALL_SUITE_BIT_LEGACY_V1: u16 = 1 << 0;

/// Capability bit for [`CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305`].
pub const CALL_SUITE_BIT_V2_AES_CHACHA: u16 = 1 << 1;

/// All suite bits recognized by this build.
pub const CALL_SUITE_KNOWN_MASK: u16 = CALL_SUITE_BIT_LEGACY_V1 | CALL_SUITE_BIT_V2_AES_CHACHA;

/// Suite bits implemented and permitted for live media in this build.
/// Suite `2` (`AES-256-GCM` + `ChaCha20-Poly1305`) is preferred whenever mutually
/// advertised; suite `1` remains explicitly selectable for legacy v1 compatibility.
pub const CALL_SUITE_IMPLEMENTED_MASK: u16 = CALL_SUITE_BIT_LEGACY_V1 | CALL_SUITE_BIT_V2_AES_CHACHA;

/// Explicit migration policy identifier exposed in capability reports and docs.
pub const CALL_SUITE_MIGRATION_POLICY_NAME: &str =
    "prefer_v2_aes256gcm_chacha20poly1305_legacy_v1_explicit_only_fail_closed_on_mismatch";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallSuiteError {
    /// Suite ID or advertised bitmask contains an unrecognized value.
    UnknownSuite,
    /// Suite ID is known/reserved, but not implemented in this build.
    UnimplementedSuite,
    /// Both masks are valid, but they share no mutually implemented suite.
    NoMutualImplementedSuite,
    /// Advertised suite mask is empty (`0`).
    InvalidMask,
}

impl core::fmt::Display for CallSuiteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownSuite => f.write_str("unknown call cipher suite"),
            Self::UnimplementedSuite => {
                f.write_str("call cipher suite is reserved but not implemented in this build")
            }
            Self::NoMutualImplementedSuite => {
                f.write_str("no mutually supported call cipher suite")
            }
            Self::InvalidMask => f.write_str("call cipher suite mask cannot be empty"),
        }
    }
}

impl std::error::Error for CallSuiteError {}

/// Static metadata describing a registered call cipher suite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallSuiteDescriptor {
    pub id: u16,
    pub name: &'static str,
    pub layer1_cipher: &'static str,
    pub layer2_cipher: &'static str,
    pub distinct_algorithms: bool,
    pub implemented: bool,
    pub frame_version: u8,
}

/// Ordered highest-preference-first for deterministic negotiation.
const REGISTERED_SUITES: &[CallSuiteDescriptor] = &[
    CallSuiteDescriptor {
        id: CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
        name: "v2_aes256gcm_chacha20poly1305",
        layer1_cipher: "AES-256-GCM",
        layer2_cipher: "ChaCha20-Poly1305",
        distinct_algorithms: true,
        implemented: true,
        frame_version: 2,
    },
    CallSuiteDescriptor {
        id: CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
        name: "legacy_v1_dual_aes256gcm",
        layer1_cipher: "AES-256-GCM",
        layer2_cipher: "AES-256-GCM",
        distinct_algorithms: false,
        implemented: true,
        frame_version: 1,
    },
];

/// Return the descriptor for a registered suite ID, or `None` if unknown.
pub fn suite_descriptor(suite_id: u16) -> Option<CallSuiteDescriptor> {
    REGISTERED_SUITES
        .iter()
        .copied()
        .find(|descriptor| descriptor.id == suite_id)
}

/// Map a suite ID to its capability mask bit, or `None` if unknown.
pub fn suite_bit(suite_id: u16) -> Option<u16> {
    match suite_id {
        CALL_SUITE_LEGACY_V1_AES256GCM_DUAL => Some(CALL_SUITE_BIT_LEGACY_V1),
        CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 => Some(CALL_SUITE_BIT_V2_AES_CHACHA),
        _ => None,
    }
}

/// True if `suite_id` is registered (whether implemented or reserved).
pub fn is_known(suite_id: u16) -> bool {
    suite_descriptor(suite_id).is_some()
}

/// True only if `suite_id` is actually implemented in this build.
pub fn is_implemented(suite_id: u16) -> bool {
    suite_descriptor(suite_id).is_some_and(|descriptor| descriptor.implemented)
}

/// True only if the suite uses two **different** AEAD algorithms across its layers.
pub fn has_distinct_algorithms(suite_id: u16) -> bool {
    suite_descriptor(suite_id).is_some_and(|descriptor| descriptor.distinct_algorithms)
}

/// Verify that `suite_id` is both registered and implemented, failing closed otherwise.
pub fn require_implemented(suite_id: u16) -> Result<CallSuiteDescriptor, CallSuiteError> {
    match suite_descriptor(suite_id) {
        Some(descriptor) if descriptor.implemented => Ok(descriptor),
        Some(_) => Err(CallSuiteError::UnimplementedSuite),
        None => Err(CallSuiteError::UnknownSuite),
    }
}

/// Deterministically select the highest-preference mutually implemented suite.
///
/// Rejects empty masks ([`CallSuiteError::InvalidMask`]), unrecognized bits
/// ([`CallSuiteError::UnknownSuite`]), reserved-only intersections
/// ([`CallSuiteError::UnimplementedSuite`]), and disjoint masks
/// ([`CallSuiteError::NoMutualImplementedSuite`]).
pub fn negotiate_call_suite(local_mask: u16, peer_mask: u16) -> Result<u16, CallSuiteError> {
    if local_mask == 0 || peer_mask == 0 {
        return Err(CallSuiteError::InvalidMask);
    }
    if (local_mask & !CALL_SUITE_KNOWN_MASK) != 0 || (peer_mask & !CALL_SUITE_KNOWN_MASK) != 0 {
        return Err(CallSuiteError::UnknownSuite);
    }
    let mutual = local_mask & peer_mask;
    if mutual == 0 {
        return Err(CallSuiteError::NoMutualImplementedSuite);
    }
    let mutual_implemented = mutual & CALL_SUITE_IMPLEMENTED_MASK;
    if mutual_implemented == 0 {
        return Err(CallSuiteError::UnimplementedSuite);
    }
    for descriptor in REGISTERED_SUITES {
        if descriptor.implemented {
            if let Some(bit) = suite_bit(descriptor.id) {
                if (mutual_implemented & bit) != 0 {
                    return Ok(descriptor.id);
                }
            }
        }
    }
    Err(CallSuiteError::NoMutualImplementedSuite)
}

/// Return the bitmask of call cipher suites implemented in this build.
#[no_mangle]
pub extern "C" fn serein_core_call_suite_supported_mask() -> u16 {
    CALL_SUITE_IMPLEMENTED_MASK
}

/// Return the bitmask of all call cipher suites recognized (implemented or reserved).
#[no_mangle]
pub extern "C" fn serein_core_call_suite_known_mask() -> u16 {
    CALL_SUITE_KNOWN_MASK
}

/// Return `1` when `suite_id` is implemented in this build, `0` otherwise.
#[no_mangle]
pub extern "C" fn serein_core_call_suite_is_implemented(suite_id: u16) -> u8 {
    u8::from(is_implemented(suite_id))
}

/// Return `1` when `suite_id` uses two distinct AEAD algorithms, `0` otherwise.
#[no_mangle]
pub extern "C" fn serein_core_call_suite_distinct_algorithms(suite_id: u16) -> u8 {
    u8::from(has_distinct_algorithms(suite_id))
}

/// Negotiate the highest mutually implemented call cipher suite.
///
/// Returns the positive suite ID on success, or a negative error code:
/// - `-1` empty mask (`InvalidMask`)
/// - `-2` unknown suite bit (`UnknownSuite`)
/// - `-3` mutual suite is reserved/unimplemented (`UnimplementedSuite`)
/// - `-4` no mutual suite (`NoMutualImplementedSuite`)
#[no_mangle]
pub extern "C" fn serein_core_call_suite_negotiate(local_mask: u16, peer_mask: u16) -> i32 {
    match negotiate_call_suite(local_mask, peer_mask) {
        Ok(suite_id) => i32::from(suite_id),
        Err(CallSuiteError::InvalidMask) => -1,
        Err(CallSuiteError::UnknownSuite) => -2,
        Err(CallSuiteError::UnimplementedSuite) => -3,
        Err(CallSuiteError::NoMutualImplementedSuite) => -4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_report_distinct_algorithms_honestly() {
        let v1 = suite_descriptor(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL).unwrap();
        assert!(v1.implemented);
        assert!(!v1.distinct_algorithms);
        assert_eq!(v1.layer1_cipher, "AES-256-GCM");
        assert_eq!(v1.layer2_cipher, "AES-256-GCM");
        assert_eq!(v1.frame_version, 1);

        let v2 = suite_descriptor(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305).unwrap();
        assert!(v2.implemented);
        assert!(v2.distinct_algorithms);
        assert_eq!(v2.layer1_cipher, "AES-256-GCM");
        assert_eq!(v2.layer2_cipher, "ChaCha20-Poly1305");
        assert_eq!(v2.frame_version, 2);

        assert_eq!(suite_descriptor(99), None);
        assert!(is_known(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305));
        assert!(is_implemented(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305));
        assert!(has_distinct_algorithms(
            CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305
        ));
        assert!(!has_distinct_algorithms(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL));
    }

    #[test]
    fn require_implemented_accepts_v1_and_v2_and_rejects_unknown_suites() {
        assert!(require_implemented(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL).is_ok());
        assert!(require_implemented(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305).is_ok());
        assert_eq!(require_implemented(0), Err(CallSuiteError::UnknownSuite));
        assert_eq!(require_implemented(99), Err(CallSuiteError::UnknownSuite));
    }

    #[test]
    fn negotiation_matrix_prefers_v2_and_fails_closed() {
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_BIT_LEGACY_V1, CALL_SUITE_BIT_LEGACY_V1),
            Ok(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL)
        );
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_KNOWN_MASK, CALL_SUITE_BIT_LEGACY_V1),
            Ok(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL)
        );
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_BIT_LEGACY_V1, CALL_SUITE_KNOWN_MASK),
            Ok(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL)
        );
        // Whenever both peers advertise suite 2, suite 2 wins deterministically.
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_KNOWN_MASK, CALL_SUITE_KNOWN_MASK),
            Ok(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305)
        );
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_BIT_V2_AES_CHACHA, CALL_SUITE_BIT_V2_AES_CHACHA),
            Ok(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305)
        );
        // Disjoint known masks fail closed.
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_BIT_LEGACY_V1, CALL_SUITE_BIT_V2_AES_CHACHA),
            Err(CallSuiteError::NoMutualImplementedSuite)
        );
        // Empty or unknown bits fail closed.
        assert_eq!(
            negotiate_call_suite(0, CALL_SUITE_BIT_LEGACY_V1),
            Err(CallSuiteError::InvalidMask)
        );
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_BIT_LEGACY_V1, 0),
            Err(CallSuiteError::InvalidMask)
        );
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_BIT_LEGACY_V1 | (1 << 7), CALL_SUITE_BIT_LEGACY_V1),
            Err(CallSuiteError::UnknownSuite)
        );
        assert_eq!(
            negotiate_call_suite(CALL_SUITE_BIT_LEGACY_V1, CALL_SUITE_BIT_LEGACY_V1 | (1 << 15)),
            Err(CallSuiteError::UnknownSuite)
        );
    }

    #[test]
    fn c_abi_exposes_consistent_suite_metadata_and_errors() {
        assert_eq!(
            serein_core_call_suite_supported_mask(),
            CALL_SUITE_KNOWN_MASK
        );
        assert_eq!(serein_core_call_suite_known_mask(), CALL_SUITE_KNOWN_MASK);
        assert_eq!(
            serein_core_call_suite_is_implemented(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL),
            1
        );
        assert_eq!(
            serein_core_call_suite_is_implemented(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305),
            1
        );
        assert_eq!(
            serein_core_call_suite_distinct_algorithms(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL),
            0
        );
        assert_eq!(
            serein_core_call_suite_distinct_algorithms(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305),
            1
        );
        assert_eq!(
            serein_core_call_suite_negotiate(CALL_SUITE_KNOWN_MASK, CALL_SUITE_KNOWN_MASK),
            i32::from(CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305)
        );
        assert_eq!(
            serein_core_call_suite_negotiate(CALL_SUITE_KNOWN_MASK, CALL_SUITE_BIT_LEGACY_V1),
            i32::from(CALL_SUITE_LEGACY_V1_AES256GCM_DUAL)
        );
        assert_eq!(
            serein_core_call_suite_negotiate(0, CALL_SUITE_BIT_LEGACY_V1),
            -1
        );
        assert_eq!(
            serein_core_call_suite_negotiate(1 << 9, CALL_SUITE_BIT_LEGACY_V1),
            -2
        );
        assert_eq!(
            serein_core_call_suite_negotiate(
                CALL_SUITE_BIT_LEGACY_V1,
                CALL_SUITE_BIT_V2_AES_CHACHA
            ),
            -4
        );
    }
}
