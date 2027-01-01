//! Endpoint-side derivation of independent per-call media-layer secrets.
//!
//! This is a key schedule, not a key exchange or a call protocol. The two
//! `layer*_shared_secret` inputs must come from two separate, authenticated,
//! ephemeral endpoint key agreements. `transcript_hash` must cover the verified
//! peer/device identities, call or group ID, complete member roster, epoch,
//! direction/profile negotiation, and the relay's public nonce. The relay nonce
//! is public diversification input, not secret key material.
//!
//! A relay must never generate or receive either final secret. QUIC TLS protects
//! each client-to-relay hop and terminates at the relay; these application keys
//! are derived only by endpoints and protect media end-to-end across it. This
//! module does not verify signatures/transcripts, establish membership, perform
//! ECDH/PQC, or wire the results into apps. It is a primitive only.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const KEY_BYTES: usize = 32;
const LAYER1_INFO: &[u8] = b"Serein/call-media/key-schedule/v1/layer1\0";
const LAYER2_INFO: &[u8] = b"Serein/call-media/key-schedule/v1/layer2\0";
const CONTEXT_DOMAIN: &[u8] = b"Serein/call-media/key-schedule/v1/context\0";
const V2_LAYER1_INFO: &[u8] = b"Serein/call-media/key-schedule/v2/layer1-aes256gcm\0";
const V2_LAYER2_INFO: &[u8] = b"Serein/call-media/key-schedule/v2/layer2-chacha20poly1305\0";
const V2_CONTEXT_DOMAIN: &[u8] = b"Serein/call-media/key-schedule/v2/context\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallKeyScheduleError {
    InvalidInput,
    UnsupportedSuite,
    KdfFailure,
}

impl core::fmt::Display for CallKeyScheduleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("invalid call key-schedule input"),
            Self::UnsupportedSuite => f.write_str("unsupported or unimplemented call cipher suite"),
            Self::KdfFailure => f.write_str("call key derivation failed"),
        }
    }
}

impl std::error::Error for CallKeyScheduleError {}

/// Fresh, independent Layer 1 and Layer 2 call-media secrets.
///
/// The values intentionally have no `Debug` or `Clone` implementation and are
/// zeroized when dropped. They must remain in endpoint memory only and be
/// discarded on call teardown or membership-epoch replacement.
pub struct CallLayerSecrets {
    layer1: Zeroizing<[u8; KEY_BYTES]>,
    layer2: Zeroizing<[u8; KEY_BYTES]>,
}

impl CallLayerSecrets {
    /// Borrow Layer 1 material for construction of the corresponding media
    /// cipher. Do not serialize, log, persist, or send it to the relay.
    pub fn layer1(&self) -> &[u8; KEY_BYTES] {
        &self.layer1
    }

    /// Borrow Layer 2 material for construction of the corresponding media
    /// cipher. Do not serialize, log, persist, or send it to the relay.
    pub fn layer2(&self) -> &[u8; KEY_BYTES] {
        &self.layer2
    }
}

/// Derive two application-layer secrets from two independent endpoint-only
/// shared secrets and a fully authenticated call transcript.
///
/// `relay_nonce` is a fresh, public 32-byte value supplied by the relay for a
/// connection attempt. The relay may know this nonce, but it cannot calculate
/// either result without the independent endpoint-only shared secrets. The
/// transcript hash must bind that nonce and all participants/profile/epoch
/// fields; transcript authenticity must be verified by the caller before use.
///
/// The caller must use fresh independent shared secrets for each call and group
/// membership epoch. Reusing secrets across calls/epochs is a protocol error;
/// this function cannot prove input entropy or peer authentication.
pub fn derive_call_layer_secrets(
    layer1_shared_secret: &[u8; KEY_BYTES],
    layer2_shared_secret: &[u8; KEY_BYTES],
    call_id: &[u8; 16],
    membership_epoch: u64,
    transcript_hash: &[u8; 32],
    relay_nonce: &[u8; 32],
) -> Result<CallLayerSecrets, CallKeyScheduleError> {
    if all_zero(layer1_shared_secret)
        || all_zero(layer2_shared_secret)
        || layer1_shared_secret == layer2_shared_secret
        || all_zero(call_id)
        || membership_epoch == 0
        || all_zero(transcript_hash)
        || all_zero(relay_nonce)
    {
        return Err(CallKeyScheduleError::InvalidInput);
    }

    let mut context_salt = Zeroizing::new([0_u8; 32]);
    let mut digest = Sha256::new();
    digest.update(CONTEXT_DOMAIN);
    digest.update(call_id);
    digest.update(membership_epoch.to_be_bytes());
    digest.update(transcript_hash);
    digest.update(relay_nonce);
    context_salt.copy_from_slice(&digest.finalize());

    let mut layer1 = Zeroizing::new([0_u8; KEY_BYTES]);
    let mut layer2 = Zeroizing::new([0_u8; KEY_BYTES]);
    expand_secret(
        layer1_shared_secret,
        &context_salt,
        LAYER1_INFO,
        &mut layer1,
    )?;
    expand_secret(
        layer2_shared_secret,
        &context_salt,
        LAYER2_INFO,
        &mut layer2,
    )?;

    Ok(CallLayerSecrets { layer1, layer2 })
}

/// Derive independent Layer 1 and Layer 2 call-media secrets for an explicit,
/// implemented call cipher suite.
///
/// For [`crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL`], this
/// delegates directly to [`derive_call_layer_secrets`] so the v1 derivation and
/// OpenSSL HKDF-SHA256 interoperability vector remain byte-identical. Reserved
/// or unknown suites fail closed with [`CallKeyScheduleError::UnsupportedSuite`].
pub fn derive_call_layer_secrets_for_suite(
    cipher_suite: u16,
    layer1_shared_secret: &[u8; KEY_BYTES],
    layer2_shared_secret: &[u8; KEY_BYTES],
    call_id: &[u8; 16],
    membership_epoch: u64,
    transcript_hash: &[u8; 32],
    relay_nonce: &[u8; 32],
) -> Result<CallLayerSecrets, CallKeyScheduleError> {
    crate::call_suite::require_implemented(cipher_suite)
        .map_err(|_| CallKeyScheduleError::UnsupportedSuite)?;
    if cipher_suite == crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL {
        return derive_call_layer_secrets(
            layer1_shared_secret,
            layer2_shared_secret,
            call_id,
            membership_epoch,
            transcript_hash,
            relay_nonce,
        );
    }
    if all_zero(layer1_shared_secret)
        || all_zero(layer2_shared_secret)
        || layer1_shared_secret == layer2_shared_secret
        || all_zero(call_id)
        || membership_epoch == 0
        || all_zero(transcript_hash)
        || all_zero(relay_nonce)
    {
        return Err(CallKeyScheduleError::InvalidInput);
    }
    let mut context_salt = Zeroizing::new([0_u8; 32]);
    let mut digest = Sha256::new();
    digest.update(V2_CONTEXT_DOMAIN);
    digest.update(cipher_suite.to_be_bytes());
    digest.update(call_id);
    digest.update(membership_epoch.to_be_bytes());
    digest.update(transcript_hash);
    digest.update(relay_nonce);
    context_salt.copy_from_slice(&digest.finalize());

    let mut layer1 = Zeroizing::new([0_u8; KEY_BYTES]);
    let mut layer2 = Zeroizing::new([0_u8; KEY_BYTES]);
    expand_secret(
        layer1_shared_secret,
        &context_salt,
        V2_LAYER1_INFO,
        &mut layer1,
    )?;
    expand_secret(
        layer2_shared_secret,
        &context_salt,
        V2_LAYER2_INFO,
        &mut layer2,
    )?;
    Ok(CallLayerSecrets { layer1, layer2 })
}

fn expand_secret(
    input_key_material: &[u8; KEY_BYTES],
    salt: &[u8; 32],
    label: &[u8],
    output: &mut [u8; KEY_BYTES],
) -> Result<(), CallKeyScheduleError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), input_key_material);
    hkdf.expand(label, output)
        .map_err(|_| CallKeyScheduleError::KdfFailure)
}

fn all_zero(value: &[u8]) -> bool {
    value.iter().all(|byte| *byte == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    type KeyScheduleInputs = ([u8; 32], [u8; 32], [u8; 16], [u8; 32], [u8; 32]);

    fn inputs() -> KeyScheduleInputs {
        ([0x11; 32], [0x22; 32], [0x33; 16], [0x44; 32], [0x55; 32])
    }

    #[test]
    fn derives_repeatable_distinct_layers_for_matching_verified_exchange() {
        let (first, second, call, transcript, nonce) = inputs();
        let a = derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &nonce).unwrap();
        let b = derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &nonce).unwrap();
        assert_eq!(a.layer1(), b.layer1());
        assert_eq!(a.layer2(), b.layer2());
        assert_ne!(a.layer1(), a.layer2());
    }

    #[test]
    fn key_schedule_matches_independent_node_openssl_hkdf_vector() {
        let (first, second, call, transcript, nonce) = inputs();
        let keys =
            derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &nonce).unwrap();
        let expected_layer1 =
            hex32("88481fb59de8918c4adf81735200a23024691e3f276af3cf945b0b1f186ba737");
        let expected_layer2 =
            hex32("b7df7a6b5476e56a0f459755be86df27e2ac4afbf4bc82c4b8ae45fe15faf082");
        // Independently generated with Node.js/OpenSSL HKDF-SHA256.
        assert_eq!(keys.layer1(), &expected_layer1);
        assert_eq!(keys.layer2(), &expected_layer2);
    }

    fn hex32(value: &str) -> [u8; 32] {
        assert_eq!(value.len(), 64);
        let mut out = [0_u8; 32];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            out[index] = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        out
    }

    #[test]
    fn call_epoch_transcript_and_relay_nonce_are_context_bound() {
        let (first, second, call, transcript, nonce) = inputs();
        let baseline =
            derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &nonce).unwrap();

        let mut other_call = call;
        other_call[0] ^= 1;
        let call_changed =
            derive_call_layer_secrets(&first, &second, &other_call, 1, &transcript, &nonce)
                .unwrap();
        let epoch_changed =
            derive_call_layer_secrets(&first, &second, &call, 2, &transcript, &nonce).unwrap();
        let mut other_transcript = transcript;
        other_transcript[0] ^= 1;
        let transcript_changed =
            derive_call_layer_secrets(&first, &second, &call, 1, &other_transcript, &nonce)
                .unwrap();
        let mut other_nonce = nonce;
        other_nonce[0] ^= 1;
        let nonce_changed =
            derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &other_nonce)
                .unwrap();

        assert_ne!(baseline.layer1(), call_changed.layer1());
        assert_ne!(baseline.layer2(), epoch_changed.layer2());
        assert_ne!(baseline.layer1(), transcript_changed.layer1());
        assert_ne!(baseline.layer2(), nonce_changed.layer2());
    }

    #[test]
    fn derived_layer_secrets_feed_the_existing_two_layer_frame_cipher() {
        let (first, second, call, transcript, nonce) = inputs();
        let keys =
            derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &nonce).unwrap();
        let context = crate::call_media::CallMediaContext {
            call_id: call,
            sender_device_id: [0x66; 16],
            recipient_device_id: [0x77; 16],
            direction: 0,
            media_kind: crate::call_media::MediaKind::Audio,
            codec_profile: 1,
        };
        let mut sender =
            crate::call_media::CallMediaSession::new(keys.layer1(), keys.layer2(), context)
                .unwrap();
        let mut receiver =
            crate::call_media::CallMediaSession::new(keys.layer1(), keys.layer2(), context)
                .unwrap();
        let wire = sender.encrypt(b"encoded test audio").unwrap();
        assert_eq!(receiver.decrypt(&wire).unwrap(), b"encoded test audio");
    }

    #[test]
    fn rejects_missing_or_reused_secret_and_context_inputs() {
        let (first, second, call, transcript, nonce) = inputs();
        assert_eq!(
            derive_call_layer_secrets(&[0; 32], &second, &call, 1, &transcript, &nonce).err(),
            Some(CallKeyScheduleError::InvalidInput)
        );
        assert_eq!(
            derive_call_layer_secrets(&first, &first, &call, 1, &transcript, &nonce).err(),
            Some(CallKeyScheduleError::InvalidInput)
        );
        assert_eq!(
            derive_call_layer_secrets(&first, &second, &[0; 16], 1, &transcript, &nonce).err(),
            Some(CallKeyScheduleError::InvalidInput)
        );
        assert_eq!(
            derive_call_layer_secrets(&first, &second, &call, 0, &transcript, &nonce).err(),
            Some(CallKeyScheduleError::InvalidInput)
        );
        assert_eq!(
            derive_call_layer_secrets(&first, &second, &call, 1, &[0; 32], &nonce).err(),
            Some(CallKeyScheduleError::InvalidInput)
        );
        assert_eq!(
            derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &[0; 32]).err(),
            Some(CallKeyScheduleError::InvalidInput)
        );
    }

    #[test]
    fn suite_aware_key_schedule_separates_v1_and_v2_and_rejects_unknown_suites() {
        let (first, second, call, transcript, nonce) = inputs();
        let legacy =
            derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &nonce).unwrap();
        let suite_v1 = derive_call_layer_secrets_for_suite(
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            &first,
            &second,
            &call,
            1,
            &transcript,
            &nonce,
        )
        .unwrap();
        let suite_v2 = derive_call_layer_secrets_for_suite(
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            &first,
            &second,
            &call,
            1,
            &transcript,
            &nonce,
        )
        .unwrap();
        assert_eq!(suite_v1.layer1(), legacy.layer1());
        assert_eq!(suite_v1.layer2(), legacy.layer2());
        assert_ne!(suite_v2.layer1(), suite_v2.layer2());
        assert_ne!(suite_v2.layer1(), legacy.layer1());
        assert_ne!(suite_v2.layer2(), legacy.layer2());
        // Unknown suite IDs must fail closed.
        assert_eq!(
            derive_call_layer_secrets_for_suite(99, &first, &second, &call, 1, &transcript, &nonce)
                .err(),
            Some(CallKeyScheduleError::UnsupportedSuite)
        );
    }

    #[test]
    fn call_key_schedule_domains_do_not_collide_with_chat_ratchet_labels() {
        // Ensures call media secrets remain domain-separated from the messaging ratchets.
        assert_ne!(LAYER1_INFO, b"Serein/DR/v1/directional-chain");
        assert!(LAYER1_INFO.starts_with(b"Serein/call-media/key-schedule/v1/"));
        assert!(LAYER2_INFO.starts_with(b"Serein/call-media/key-schedule/v1/"));
        assert!(CONTEXT_DOMAIN.starts_with(b"Serein/call-media/key-schedule/v1/"));
        assert_ne!(LAYER1_INFO, LAYER2_INFO);
        let (first, second, call, transcript, nonce) = inputs();
        let call_keys =
            derive_call_layer_secrets(&first, &second, &call, 1, &transcript, &nonce).unwrap();
        let (chat_send, chat_recv) =
            crate::ratchet::derive_directional_chains(&first, &call, 0).unwrap();
        assert_ne!(call_keys.layer1(), &chat_send);
        assert_ne!(call_keys.layer2(), &chat_recv);
        assert_ne!(call_keys.layer1(), &chat_recv);
        assert_ne!(call_keys.layer2(), &chat_send);
    }
}
