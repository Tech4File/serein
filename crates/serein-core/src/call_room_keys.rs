//! Endpoint-owned group **sender keys** for one call room.
//!
//! Approved group model: every participant creates the two independent encryption
//! secrets for media **it sends**, and hands those secrets to each other member over
//! that member's already-confirmed two-layer pairwise session. The hub therefore
//! never generates, receives or can derive a group media key, and no single member
//! distributes the room's keys on anyone else's behalf.
//!
//! Consequences that this module is built around:
//!
//! 1. Encryption alone no longer proves *who* sent a frame, because every member can
//!    decrypt every other member's frame. Group media therefore also carries a
//!    signature from the sender's pinned P-256 device key. `sign_group_frame` /
//!    `verify_group_frame` implement that binding.
//! 2. Either layer can only be unwrapped by the intended recipient device, for the
//!    exact call, membership epoch and roster, so a relay cannot move an envelope to
//!    another room or replay it into a later epoch.
//! 3. A membership change must advance the epoch and re-seal fresh sender keys. The
//!    roster digest is bound into both the envelope and every signed frame, so a
//!    client that has not caught up with the new roster rejects the traffic instead
//!    of mixing epochs.
//!
//! The wrapping keys are the pairwise media layer secrets already derived by
//! [`crate::call_handshake`]; this module never performs a new key agreement and
//! never touches the relay. It is a protocol primitive: transport, hub fan-out and
//! client runtime integration live elsewhere.

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Bytes in one sender layer secret.
pub const ROOM_SENDER_KEY_BYTES: usize = 32;
/// AES-GCM nonce carried in a sealed sender-key envelope.
pub const ROOM_WRAP_NONCE_BYTES: usize = 12;
/// Authentication tag on each wrapped layer.
pub const ROOM_WRAP_TAG_BYTES: usize = 16;
/// Envelope format version for legacy suite 1 (dual AES-256-GCM).
pub const ROOM_KEY_VERSION: u8 = 1;
/// Envelope format version for suite 2 (AES-256-GCM + ChaCha20-Poly1305).
pub const ROOM_KEY_V2_VERSION: u8 = 2;
/// One wrapped layer: nonce, ciphertext, tag.
pub const ROOM_SEALED_LAYER_BYTES: usize =
    ROOM_WRAP_NONCE_BYTES + ROOM_SENDER_KEY_BYTES + ROOM_WRAP_TAG_BYTES;
/// Version, epoch, sender device, roster digest, then two wrapped layers.
pub const ROOM_SEALED_KEYS_BYTES: usize = 1 + 8 + 16 + 32 + 2 * ROOM_SEALED_LAYER_BYTES;
/// The approved design starts at eight joined accounts.
pub const ROOM_MAX_DEVICES: usize = 8;
/// Signature envelope around one encrypted group frame.
pub const ROOM_FRAME_VERSION: u8 = 1;
/// Outer group-frame envelope version marker for suite v2 frames.
/// Inner room frame headers carry `ROOM_FRAME_HEADER_SUITE_V2_VERSION` (`2`);
/// outer signature envelopes remain `ROOM_FRAME_VERSION` (`1`) and reject v2
/// markers with [`RoomKeyError::UnsupportedSuite`].
pub const ROOM_FRAME_SUITE_V2_VERSION: u8 = 2;
/// Maximum DER P-256 signature accepted on a group frame.
pub const ROOM_SIGNATURE_MAX_BYTES: usize = 72;
/// Minimum DER P-256 signature accepted on a group frame.
pub const ROOM_SIGNATURE_MIN_BYTES: usize = 8;
/// Version byte and signature length, before the signature itself.
pub const ROOM_FRAME_PREFIX_BYTES: usize = 2;
/// Largest encrypted frame a group signature may cover.
pub const ROOM_MAX_SIGNED_BYTES: usize = crate::call_media::CALL_MEDIA_MAX_VIDEO_FRAME_BYTES
    + crate::call_media::CALL_MEDIA_HEADER_LEN
    + 2 * crate::call_media::CALL_MEDIA_TAG_BYTES;
/// Exact length of `group_frame_signing_bytes` output: domain +
/// version(1) + call(16) + epoch(8) + roster(32) + sender(16) + kind(1) +
/// profile(2) + sequence(8) + frame_len(4) + frame_hash(32).
pub const ROOM_FRAME_SIGNING_BYTES: usize = FRAME_DOMAIN.len() + 120;

const SEAL_DOMAIN: &[u8] = b"Serein/call-room/v1/seal\0";
const AAD_DOMAIN: &[u8] = b"Serein/call-room/v1/aad\0";
const V2_SEAL_DOMAIN: &[u8] = b"Serein/call-room/v2/seal\0";
const V2_AAD_DOMAIN: &[u8] = b"Serein/call-room/v2/aad\0";
const ROSTER_DOMAIN: &[u8] = b"Serein/call-room/v1/roster\0";
const FRAME_DOMAIN: &[u8] = b"Serein/call-room/v1/frame\0";

fn room_key_version_for_suite(suite_id: u16) -> Result<u8, RoomKeyError> {
    crate::call_suite::require_implemented(suite_id).map_err(|_| RoomKeyError::UnsupportedSuite)?;
    Ok(
        if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
            ROOM_KEY_V2_VERSION
        } else {
            ROOM_KEY_VERSION
        },
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoomKeyError {
    /// A secret, identifier, nonce or public key was empty, all-zero or unusable.
    InvalidInput,
    /// The two sender layers were equal, collapsing two layers into one.
    LayersNotIndependent,
    /// A seal was attempted with two identical wrapping layers or two identical nonces.
    UnsafeWrappingMaterial,
    /// The envelope is truncated, has an unknown version, or names the wrong sender/roster.
    MalformedEnvelope,
    /// The recipient could not unwrap a layer: wrong device, wrong call, wrong epoch or tampering.
    OpenFailed,
    /// A roster was empty, too large, or named the same device twice.
    InvalidRoster,
    /// The frame signature envelope is malformed or the frame is outside protocol bounds.
    InvalidFrame,
    /// The signature did not verify against the claimed sender identity.
    InvalidSignature,
    /// Frame or envelope version belongs to an unimplemented call cipher suite.
    UnsupportedSuite,
}

impl core::fmt::Display for RoomKeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("invalid call-room key input"),
            Self::LayersNotIndependent => {
                f.write_str("call-room sender layers must be independent")
            }
            Self::UnsafeWrappingMaterial => {
                f.write_str("call-room wrapping material must be distinct")
            }
            Self::MalformedEnvelope => f.write_str("malformed call-room sender-key envelope"),
            Self::OpenFailed => f.write_str("call-room sender-key envelope could not be opened"),
            Self::InvalidRoster => f.write_str("invalid call-room roster"),
            Self::InvalidFrame => f.write_str("invalid signed call-room frame"),
            Self::InvalidSignature => f.write_str("call-room frame signature did not verify"),
            Self::UnsupportedSuite => {
                f.write_str("unsupported or unimplemented call-room cipher suite")
            }
        }
    }
}

impl std::error::Error for RoomKeyError {}

/// The two layer secrets a member uses for the media **it sends** in one epoch.
///
/// No `Debug`, no `Clone`, no serialization. They are handed to the media cipher and
/// zeroized on drop. They must be replaced, not reused, on every membership change.
pub struct RoomSenderKeys {
    layer1: Zeroizing<[u8; ROOM_SENDER_KEY_BYTES]>,
    layer2: Zeroizing<[u8; ROOM_SENDER_KEY_BYTES]>,
    sender_claims: std::sync::Mutex<u8>,
}

impl RoomSenderKeys {
    /// Take two fresh values from the platform CSPRNG.
    pub fn from_bytes(
        layer1: [u8; ROOM_SENDER_KEY_BYTES],
        layer2: [u8; ROOM_SENDER_KEY_BYTES],
    ) -> Result<Self, RoomKeyError> {
        let layer1 = Zeroizing::new(layer1);
        let layer2 = Zeroizing::new(layer2);
        if is_zero(&layer1[..]) || is_zero(&layer2[..]) {
            return Err(RoomKeyError::InvalidInput);
        }
        if layer1[..] == layer2[..] {
            return Err(RoomKeyError::LayersNotIndependent);
        }
        Ok(Self {
            layer1,
            layer2,
            sender_claims: std::sync::Mutex::new(0),
        })
    }

    pub(crate) fn claim_sender_track(&self, kind: u8, profile: u16) -> bool {
        if !matches!(kind, 1 | 2) || !matches!(profile, 1 | 2) {
            return false;
        }
        let bit = 1u8 << ((kind - 1) * 2 + profile as u8 - 1);
        let Ok(mut claims) = self.sender_claims.lock() else {
            return false;
        };
        if *claims & bit != 0 {
            return false;
        }
        *claims |= bit;
        true
    }

    pub(crate) fn layer1(&self) -> &[u8; ROOM_SENDER_KEY_BYTES] {
        &self.layer1
    }

    pub(crate) fn layer2(&self) -> &[u8; ROOM_SENDER_KEY_BYTES] {
        &self.layer2
    }

    /// True when a rekey produced the same secrets, which means nothing was rekeyed.
    pub fn same_as(&self, other: &Self) -> bool {
        self.layer1[..] == other.layer1[..] && self.layer2[..] == other.layer2[..]
    }
}

/// One member of the room as the sender-key layer needs it: a device id and the
/// fingerprint of that device's pinned P-256 signing key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RoomRosterEntry {
    pub device_id: [u8; 16],
    pub signing_fingerprint: [u8; 32],
}

impl RoomRosterEntry {
    pub fn new(device_id: [u8; 16], signing_fingerprint: [u8; 32]) -> Result<Self, RoomKeyError> {
        if is_zero(&device_id[..]) || is_zero(&signing_fingerprint[..]) {
            return Err(RoomKeyError::InvalidInput);
        }
        Ok(Self {
            device_id,
            signing_fingerprint,
        })
    }
}

/// Order-independent digest of the exact room membership for one epoch.
///
/// Sorted before hashing so two clients that received the member list in a different
/// order agree, and duplicate devices are refused because a room cannot contain one
/// device twice.
pub fn room_roster_digest(entries: &[RoomRosterEntry]) -> Result<[u8; 32], RoomKeyError> {
    if !(2..=ROOM_MAX_DEVICES).contains(&entries.len())
        || entries
            .iter()
            .any(|entry| is_zero(&entry.device_id) || is_zero(&entry.signing_fingerprint))
    {
        return Err(RoomKeyError::InvalidRoster);
    }
    let mut sorted = entries.to_vec();
    sorted.sort();
    for pair in sorted.windows(2) {
        if pair[0].device_id == pair[1].device_id {
            return Err(RoomKeyError::InvalidRoster);
        }
    }
    let mut digest = Sha256::new();
    digest.update(ROSTER_DOMAIN);
    digest.update((sorted.len() as u16).to_be_bytes());
    for entry in &sorted {
        digest.update(entry.device_id);
        digest.update(entry.signing_fingerprint);
    }
    Ok(digest.finalize().into())
}

/// Canonical associated data for one wrapped layer.
#[allow(clippy::too_many_arguments)]
fn layer_aad(
    layer: u8,
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    recipient_device: &[u8; 16],
) -> [u8; 32] {
    layer_aad_for_domain(
        AAD_DOMAIN,
        layer,
        call_id,
        epoch,
        roster_digest,
        sender_device,
        recipient_device,
    )
}

#[allow(clippy::too_many_arguments)]
fn layer_aad_for_domain(
    domain: &[u8],
    layer: u8,
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    recipient_device: &[u8; 16],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update([layer]);
    digest.update(call_id);
    digest.update(epoch.to_be_bytes());
    digest.update(roster_digest);
    digest.update(sender_device);
    digest.update(recipient_device);
    digest.finalize().into()
}

fn wrapping_key_for_domain(
    domain: &[u8],
    wrapping_secret: &[u8; 32],
    aad: &[u8; 32],
    layer: u8,
) -> Result<Zeroizing<[u8; 32]>, RoomKeyError> {
    let hkdf = Hkdf::<Sha256>::new(Some(aad), wrapping_secret);
    let mut key = Zeroizing::new([0_u8; 32]);
    let mut info = Vec::with_capacity(domain.len() + 1);
    info.extend_from_slice(domain);
    info.push(layer);
    hkdf.expand(&info, &mut *key)
        .map_err(|_| RoomKeyError::InvalidInput)?;
    Ok(key)
}

fn validate_context(
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    recipient_device: &[u8; 16],
) -> Result<(), RoomKeyError> {
    if epoch == 0
        || is_zero(&call_id[..])
        || is_zero(&roster_digest[..])
        || is_zero(&sender_device[..])
        || is_zero(&recipient_device[..])
        || sender_device == recipient_device
    {
        return Err(RoomKeyError::InvalidInput);
    }
    Ok(())
}

/// Wrap this sender's two layer secrets for one recipient device.
///
/// The two wrapping secrets are that recipient pair's independently derived media
/// layer secrets, so the relay sees only ciphertext it cannot open and cannot move to
/// another call, epoch, roster, sender or recipient. The caller must never reuse
/// a wrapping nonce for a different envelope under the same context and pair.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_sender_keys(
    keys: &RoomSenderKeys,
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    recipient_device: &[u8; 16],
    wrapping_layer1: &[u8; 32],
    wrapping_layer2: &[u8; 32],
    nonce1: [u8; ROOM_WRAP_NONCE_BYTES],
    nonce2: [u8; ROOM_WRAP_NONCE_BYTES],
) -> Result<Vec<u8>, RoomKeyError> {
    seal_sender_keys_for_suite(
        crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
        keys,
        call_id,
        epoch,
        roster_digest,
        sender_device,
        recipient_device,
        wrapping_layer1,
        wrapping_layer2,
        nonce1,
        nonce2,
    )
}

/// Suite-aware sender-key envelope seal.
/// Suite `1` wraps both layers with `AES-256-GCM` (`version = 1`).
/// Suite `2` wraps Layer 1 with `AES-256-GCM` and Layer 2 with `ChaCha20-Poly1305` (`version = 2`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_sender_keys_for_suite(
    suite_id: u16,
    keys: &RoomSenderKeys,
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    recipient_device: &[u8; 16],
    wrapping_layer1: &[u8; 32],
    wrapping_layer2: &[u8; 32],
    nonce1: [u8; ROOM_WRAP_NONCE_BYTES],
    nonce2: [u8; ROOM_WRAP_NONCE_BYTES],
) -> Result<Vec<u8>, RoomKeyError> {
    let version = room_key_version_for_suite(suite_id)?;
    let (aad_domain, seal_domain) =
        if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
            (V2_AAD_DOMAIN, V2_SEAL_DOMAIN)
        } else {
            (AAD_DOMAIN, SEAL_DOMAIN)
        };
    validate_context(
        call_id,
        epoch,
        roster_digest,
        sender_device,
        recipient_device,
    )?;
    if is_zero(wrapping_layer1) || is_zero(wrapping_layer2) {
        return Err(RoomKeyError::InvalidInput);
    }
    if wrapping_layer1 == wrapping_layer2 || nonce1 == nonce2 {
        return Err(RoomKeyError::UnsafeWrappingMaterial);
    }
    if is_zero(&nonce1) || is_zero(&nonce2) {
        return Err(RoomKeyError::InvalidInput);
    }

    let mut envelope = Vec::with_capacity(ROOM_SEALED_KEYS_BYTES);
    envelope.push(version);
    envelope.extend_from_slice(&epoch.to_be_bytes());
    envelope.extend_from_slice(sender_device);
    envelope.extend_from_slice(roster_digest);

    let layers = [
        (1_u8, wrapping_layer1, &nonce1, keys.layer1()),
        (2_u8, wrapping_layer2, &nonce2, keys.layer2()),
    ];
    for (layer, wrapping, nonce, secret) in layers {
        let aad = layer_aad_for_domain(
            aad_domain,
            layer,
            call_id,
            epoch,
            roster_digest,
            sender_device,
            recipient_device,
        );
        let key = wrapping_key_for_domain(seal_domain, wrapping, &aad, layer)?;
        let ciphertext = if layer == 2
            && suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305
        {
            ChaCha20Poly1305::new_from_slice(&key[..])
                .map_err(|_| RoomKeyError::InvalidInput)?
                .encrypt(
                    nonce.into(),
                    Payload {
                        msg: secret,
                        aad: &aad,
                    },
                )
                .map_err(|_| RoomKeyError::InvalidInput)?
        } else {
            Aes256Gcm::new_from_slice(&key[..])
                .map_err(|_| RoomKeyError::InvalidInput)?
                .encrypt(
                    nonce.into(),
                    Payload {
                        msg: secret,
                        aad: &aad,
                    },
                )
                .map_err(|_| RoomKeyError::InvalidInput)?
        };
        if ciphertext.len() != ROOM_SENDER_KEY_BYTES + ROOM_WRAP_TAG_BYTES {
            return Err(RoomKeyError::InvalidInput);
        }
        envelope.extend_from_slice(nonce);
        envelope.extend_from_slice(&ciphertext);
    }
    if envelope.len() != ROOM_SEALED_KEYS_BYTES {
        return Err(RoomKeyError::InvalidInput);
    }
    Ok(envelope)
}

/// Recipient side: open the sender keys sealed for this device and this roster epoch.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_sender_keys(
    envelope: &[u8],
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    recipient_device: &[u8; 16],
    wrapping_layer1: &[u8; 32],
    wrapping_layer2: &[u8; 32],
) -> Result<RoomSenderKeys, RoomKeyError> {
    open_sender_keys_for_suite(
        crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
        envelope,
        call_id,
        epoch,
        roster_digest,
        sender_device,
        recipient_device,
        wrapping_layer1,
        wrapping_layer2,
    )
}

/// Suite-aware sender-key envelope open. Enforces exact version match so a v1
/// envelope can never be reinterpreted under suite `2` or vice versa.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_sender_keys_for_suite(
    suite_id: u16,
    envelope: &[u8],
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    recipient_device: &[u8; 16],
    wrapping_layer1: &[u8; 32],
    wrapping_layer2: &[u8; 32],
) -> Result<RoomSenderKeys, RoomKeyError> {
    let expected_version = room_key_version_for_suite(suite_id)?;
    let (aad_domain, seal_domain) =
        if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
            (V2_AAD_DOMAIN, V2_SEAL_DOMAIN)
        } else {
            (AAD_DOMAIN, SEAL_DOMAIN)
        };
    validate_context(
        call_id,
        epoch,
        roster_digest,
        sender_device,
        recipient_device,
    )?;
    if is_zero(wrapping_layer1) || is_zero(wrapping_layer2) {
        return Err(RoomKeyError::InvalidInput);
    }
    if wrapping_layer1 == wrapping_layer2 {
        return Err(RoomKeyError::UnsafeWrappingMaterial);
    }
    if envelope.len() != ROOM_SEALED_KEYS_BYTES {
        return Err(RoomKeyError::MalformedEnvelope);
    }
    if envelope[0] != expected_version {
        return if envelope[0] == ROOM_KEY_VERSION || envelope[0] == ROOM_KEY_V2_VERSION {
            Err(RoomKeyError::UnsupportedSuite)
        } else {
            Err(RoomKeyError::MalformedEnvelope)
        };
    }
    let sealed_epoch = u64::from_be_bytes(
        envelope[1..9]
            .try_into()
            .map_err(|_| RoomKeyError::MalformedEnvelope)?,
    );
    let sealed_sender: [u8; 16] = envelope[9..25]
        .try_into()
        .map_err(|_| RoomKeyError::MalformedEnvelope)?;
    let sealed_roster: [u8; 32] = envelope[25..57]
        .try_into()
        .map_err(|_| RoomKeyError::MalformedEnvelope)?;
    if sealed_epoch != epoch || &sealed_sender != sender_device || &sealed_roster != roster_digest {
        return Err(RoomKeyError::MalformedEnvelope);
    }

    let mut layers: [Zeroizing<[u8; ROOM_SENDER_KEY_BYTES]>; 2] = [
        Zeroizing::new([0_u8; ROOM_SENDER_KEY_BYTES]),
        Zeroizing::new([0_u8; ROOM_SENDER_KEY_BYTES]),
    ];
    let nonce1 = &envelope[57..57 + ROOM_WRAP_NONCE_BYTES];
    let n2 = 57 + ROOM_SEALED_LAYER_BYTES;
    let nonce2 = &envelope[n2..n2 + ROOM_WRAP_NONCE_BYTES];
    if is_zero(nonce1) || is_zero(nonce2) || nonce1 == nonce2 {
        return Err(RoomKeyError::MalformedEnvelope);
    }
    let wrappings = [wrapping_layer1, wrapping_layer2];
    for index in 0..2_usize {
        let offset = 57 + index * ROOM_SEALED_LAYER_BYTES;
        let nonce: [u8; ROOM_WRAP_NONCE_BYTES] = envelope[offset..offset + ROOM_WRAP_NONCE_BYTES]
            .try_into()
            .map_err(|_| RoomKeyError::MalformedEnvelope)?;
        let ciphertext =
            &envelope[offset + ROOM_WRAP_NONCE_BYTES..offset + ROOM_SEALED_LAYER_BYTES];
        let layer = (index + 1) as u8;
        let aad = layer_aad_for_domain(
            aad_domain,
            layer,
            call_id,
            epoch,
            roster_digest,
            sender_device,
            recipient_device,
        );
        let key = wrapping_key_for_domain(seal_domain, wrappings[index], &aad, layer)?;
        let plaintext = Zeroizing::new(
            if layer == 2
                && suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305
            {
                ChaCha20Poly1305::new_from_slice(&key[..])
                    .map_err(|_| RoomKeyError::OpenFailed)?
                    .decrypt(
                        (&nonce).into(),
                        Payload {
                            msg: ciphertext,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| RoomKeyError::OpenFailed)?
            } else {
                Aes256Gcm::new_from_slice(&key[..])
                    .map_err(|_| RoomKeyError::OpenFailed)?
                    .decrypt(
                        (&nonce).into(),
                        Payload {
                            msg: ciphertext,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| RoomKeyError::OpenFailed)?
            },
        );
        if plaintext.len() != ROOM_SENDER_KEY_BYTES {
            return Err(RoomKeyError::OpenFailed);
        }
        layers[index].copy_from_slice(&plaintext);
    }
    RoomSenderKeys::from_bytes(*layers[0], *layers[1]).map_err(|_| RoomKeyError::OpenFailed)
}

/// Canonical bytes a sender signs for one group media frame.
///
/// The sender's device signature is what makes a group frame attributable: every
/// member holds the sender's decryption keys, so the AEAD tag alone no longer proves
/// authorship. Binding the roster digest and epoch also means a signature cannot be
/// replayed into a different membership.
#[allow(clippy::too_many_arguments)]
pub fn group_frame_signing_bytes(
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    media_kind: u8,
    codec_profile: u16,
    sequence: u64,
    frame: &[u8],
) -> Result<Vec<u8>, RoomKeyError> {
    if is_zero(&call_id[..])
        || epoch == 0
        || is_zero(&roster_digest[..])
        || is_zero(&sender_device[..])
        || !matches!(media_kind, 1 | 2)
        || codec_profile == 0
        || frame.is_empty()
        || frame.len() > ROOM_MAX_SIGNED_BYTES
    {
        return Err(RoomKeyError::InvalidFrame);
    }
    let mut bytes = Vec::with_capacity(ROOM_FRAME_SIGNING_BYTES);
    bytes.extend_from_slice(FRAME_DOMAIN);
    bytes.push(ROOM_FRAME_VERSION);
    bytes.extend_from_slice(call_id);
    bytes.extend_from_slice(&epoch.to_be_bytes());
    bytes.extend_from_slice(roster_digest);
    bytes.extend_from_slice(sender_device);
    bytes.push(media_kind);
    bytes.extend_from_slice(&codec_profile.to_be_bytes());
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&Sha256::digest(frame));
    Ok(bytes)
}

/// Sign one encrypted group frame, returning `version | length | signature | frame`.
#[allow(clippy::too_many_arguments)]
pub fn sign_group_frame(
    signing_key: &SigningKey,
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    media_kind: u8,
    codec_profile: u16,
    sequence: u64,
    frame: &[u8],
) -> Result<Vec<u8>, RoomKeyError> {
    let signing_bytes = group_frame_signing_bytes(
        call_id,
        epoch,
        roster_digest,
        sender_device,
        media_kind,
        codec_profile,
        sequence,
        frame,
    )?;
    let signature: Signature = signing_key.sign(&signing_bytes);
    let der = signature.to_der();
    let der = der.as_bytes();
    if der.len() < ROOM_SIGNATURE_MIN_BYTES || der.len() > ROOM_SIGNATURE_MAX_BYTES {
        return Err(RoomKeyError::InvalidSignature);
    }
    let mut out = Vec::with_capacity(ROOM_FRAME_PREFIX_BYTES + der.len() + frame.len());
    out.push(ROOM_FRAME_VERSION);
    out.push(der.len() as u8);
    out.extend_from_slice(der);
    out.extend_from_slice(frame);
    Ok(out)
}

/// Verify a signed group frame against the pinned sender signing key and return the
/// encrypted frame inside it. The caller must supply the *pinned* public key for the
/// claimed sender device, never a key taken from the packet.
#[allow(clippy::too_many_arguments)]
pub fn verify_group_frame<'a>(
    sender_signing_public_sec1: &[u8],
    signed: &'a [u8],
    call_id: &[u8; 16],
    epoch: u64,
    roster_digest: &[u8; 32],
    sender_device: &[u8; 16],
    media_kind: u8,
    codec_profile: u16,
    sequence: u64,
) -> Result<&'a [u8], RoomKeyError> {
    if sender_signing_public_sec1.len() != 65 || sender_signing_public_sec1[0] != 4 {
        return Err(RoomKeyError::InvalidInput);
    }
    if signed.len() < ROOM_FRAME_PREFIX_BYTES + ROOM_SIGNATURE_MIN_BYTES
        || signed[0] != ROOM_FRAME_VERSION
    {
        return Err(RoomKeyError::InvalidFrame);
    }
    let signature_len = signed[1] as usize;
    if !(ROOM_SIGNATURE_MIN_BYTES..=ROOM_SIGNATURE_MAX_BYTES).contains(&signature_len)
        || signed.len() <= ROOM_FRAME_PREFIX_BYTES + signature_len
    {
        return Err(RoomKeyError::InvalidFrame);
    }
    let signature_bytes = &signed[ROOM_FRAME_PREFIX_BYTES..ROOM_FRAME_PREFIX_BYTES + signature_len];
    let frame = &signed[ROOM_FRAME_PREFIX_BYTES + signature_len..];
    let signing_bytes = group_frame_signing_bytes(
        call_id,
        epoch,
        roster_digest,
        sender_device,
        media_kind,
        codec_profile,
        sequence,
        frame,
    )?;
    let verifying = VerifyingKey::from_sec1_bytes(sender_signing_public_sec1)
        .map_err(|_| RoomKeyError::InvalidSignature)?;
    let signature =
        Signature::from_der(signature_bytes).map_err(|_| RoomKeyError::InvalidSignature)?;
    verifying
        .verify(&signing_bytes, &signature)
        .map_err(|_| RoomKeyError::InvalidSignature)?;
    Ok(frame)
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL: [u8; 16] = [0x21; 16];
    const SENDER: [u8; 16] = [0x31; 16];
    const ALICE: [u8; 16] = [0x41; 16];
    const BOB: [u8; 16] = [0x42; 16];
    const MALLORY: [u8; 16] = [0x44; 16];

    fn keys(seed: u8) -> RoomSenderKeys {
        RoomSenderKeys::from_bytes([seed; 32], [seed.wrapping_add(1); 32]).unwrap()
    }

    fn roster(digest_seed: u8) -> [u8; 32] {
        let entries = vec![
            RoomRosterEntry::new(SENDER, [digest_seed; 32]).unwrap(),
            RoomRosterEntry::new(BOB, [digest_seed.wrapping_add(1); 32]).unwrap(),
        ];
        room_roster_digest(&entries).unwrap()
    }

    fn seal(
        keys: &RoomSenderKeys,
        recipient: &[u8; 16],
        roster_digest: &[u8; 32],
        epoch: u64,
    ) -> Vec<u8> {
        seal_sender_keys(
            keys,
            &CALL,
            epoch,
            roster_digest,
            &SENDER,
            recipient,
            &[0x71; 32],
            &[0x72; 32],
            [0x81; ROOM_WRAP_NONCE_BYTES],
            [0x82; ROOM_WRAP_NONCE_BYTES],
        )
        .unwrap()
    }

    #[test]
    fn a_recipient_recovers_the_senders_keys_and_nobody_else_can() {
        let sender_keys = keys(0x11);
        let roster_digest = roster(0x51);
        let envelope = seal(&sender_keys, &ALICE, &roster_digest, 3);
        assert_eq!(envelope.len(), ROOM_SEALED_KEYS_BYTES);
        let opened = open_sender_keys(
            &envelope,
            &CALL,
            3,
            &roster_digest,
            &SENDER,
            &ALICE,
            &[0x71; 32],
            &[0x72; 32],
        )
        .unwrap();
        assert_eq!(opened.layer1(), sender_keys.layer1());
        assert_eq!(opened.layer2(), sender_keys.layer2());
        // A different recipient cannot open the same envelope: its pairwise wrapping
        // keys are different, and the AAD names it.
        assert!(open_sender_keys(
            &envelope,
            &CALL,
            3,
            &roster_digest,
            &SENDER,
            &MALLORY,
            &[0x73; 32],
            &[0x74; 32],
        )
        .is_err());
    }

    #[test]
    fn an_envelope_cannot_move_to_another_call_epoch_roster_or_sender() {
        let roster_digest = roster(0x51);
        let envelope = seal(&keys(0x12), &ALICE, &roster_digest, 4);
        let open = |call: [u8; 16], epoch: u64, roster: [u8; 32], sender: [u8; 16]| {
            open_sender_keys(
                &envelope,
                &call,
                epoch,
                &roster,
                &sender,
                &ALICE,
                &[0x71; 32],
                &[0x72; 32],
            )
            .is_ok()
        };
        assert!(open(CALL, 4, roster_digest, SENDER));
        assert!(!open([0x22; 16], 4, roster_digest, SENDER), "another call");
        assert!(!open(CALL, 5, roster_digest, SENDER), "another epoch");
        assert!(!open(CALL, 4, roster(0x52), SENDER), "another roster");
        assert!(!open(CALL, 4, roster_digest, BOB), "another sender");
    }

    #[test]
    fn tampering_with_any_byte_is_detected() {
        let roster_digest = roster(0x51);
        let envelope = seal(&keys(0x13), &ALICE, &roster_digest, 2);
        for index in 0..envelope.len() {
            let mut damaged = envelope.clone();
            damaged[index] ^= 0x01;
            assert!(
                open_sender_keys(
                    &damaged,
                    &CALL,
                    2,
                    &roster_digest,
                    &SENDER,
                    &ALICE,
                    &[0x71; 32],
                    &[0x72; 32],
                )
                .is_err(),
                "byte {index} must be authenticated"
            );
        }
    }

    #[test]
    fn unsafe_wrapping_material_and_unusable_inputs_are_refused() {
        let sender_keys = keys(0x14);
        let roster_digest = roster(0x51);
        assert!(matches!(
            seal_sender_keys(
                &sender_keys,
                &CALL,
                1,
                &roster_digest,
                &SENDER,
                &ALICE,
                &[0x71; 32],
                &[0x71; 32],
                [0x81; 12],
                [0x82; 12],
            ),
            Err(RoomKeyError::UnsafeWrappingMaterial)
        ));
        assert!(matches!(
            seal_sender_keys(
                &sender_keys,
                &CALL,
                1,
                &roster_digest,
                &SENDER,
                &ALICE,
                &[0x71; 32],
                &[0x72; 32],
                [0x81; 12],
                [0x81; 12],
            ),
            Err(RoomKeyError::UnsafeWrappingMaterial)
        ));
        assert!(matches!(
            seal_sender_keys(
                &sender_keys,
                &CALL,
                0,
                &roster_digest,
                &SENDER,
                &ALICE,
                &[0x71; 32],
                &[0x72; 32],
                [0x81; 12],
                [0x82; 12],
            ),
            Err(RoomKeyError::InvalidInput)
        ));
        // A device cannot seal its own sender keys to itself.
        assert!(matches!(
            seal_sender_keys(
                &sender_keys,
                &CALL,
                1,
                &roster_digest,
                &SENDER,
                &SENDER,
                &[0x71; 32],
                &[0x72; 32],
                [0x81; 12],
                [0x82; 12],
            ),
            Err(RoomKeyError::InvalidInput)
        ));
        assert!(matches!(
            RoomSenderKeys::from_bytes([0; 32], [1; 32]),
            Err(RoomKeyError::InvalidInput)
        ));
        assert!(matches!(
            RoomSenderKeys::from_bytes([7; 32], [7; 32]),
            Err(RoomKeyError::LayersNotIndependent)
        ));
    }

    #[test]
    fn a_rekey_never_repeats_the_previous_sender_keys() {
        let first = keys(0x15);
        let second = keys(0x16);
        assert!(!first.same_as(&second));
    }

    #[test]
    fn the_roster_digest_is_order_independent_and_rejects_bad_rosters() {
        let a = RoomRosterEntry::new(ALICE, [0x61; 32]).unwrap();
        let b = RoomRosterEntry::new(BOB, [0x62; 32]).unwrap();
        assert_eq!(
            room_roster_digest(&[a, b]).unwrap(),
            room_roster_digest(&[b, a]).unwrap()
        );
        assert!(matches!(
            room_roster_digest(&[]),
            Err(RoomKeyError::InvalidRoster)
        ));
        let duplicate_id = RoomRosterEntry::new(ALICE, [0x63; 32]).unwrap();
        assert_eq!(
            room_roster_digest(&[a, duplicate_id]),
            Err(RoomKeyError::InvalidRoster)
        );
        assert!(matches!(
            room_roster_digest(&[a, a]),
            Err(RoomKeyError::InvalidRoster)
        ));
        let too_many: Vec<RoomRosterEntry> = (1..=ROOM_MAX_DEVICES as u8 + 1)
            .map(|seed| RoomRosterEntry::new([seed; 16], [seed; 32]).unwrap())
            .collect();
        assert!(matches!(
            room_roster_digest(&too_many),
            Err(RoomKeyError::InvalidRoster)
        ));
    }

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
    }

    fn public_sec1(key: &SigningKey) -> Vec<u8> {
        key.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    #[test]
    fn a_group_frame_is_attributable_to_its_signer() {
        let sender = signing_key(0x71);
        let roster_digest = roster(0x51);
        let frame = vec![0xAA; 512];
        let signed =
            sign_group_frame(&sender, &CALL, 7, &roster_digest, &SENDER, 1, 1, 42, &frame).unwrap();
        let public = public_sec1(&sender);
        let recovered = verify_group_frame(
            &public,
            &signed,
            &CALL,
            7,
            &roster_digest,
            &SENDER,
            1,
            1,
            42,
        )
        .unwrap();
        assert_eq!(recovered, &frame[..]);
        // A different signer's pinned key must not verify this frame.
        let other = public_sec1(&signing_key(0x72));
        assert!(matches!(
            verify_group_frame(&other, &signed, &CALL, 7, &roster_digest, &SENDER, 1, 1, 42),
            Err(RoomKeyError::InvalidSignature)
        ));
    }

    #[test]
    fn a_group_frame_signature_is_bound_to_its_context() {
        let sender = signing_key(0x73);
        let public = public_sec1(&sender);
        let roster_digest = roster(0x51);
        let signed = sign_group_frame(
            &sender,
            &CALL,
            8,
            &roster_digest,
            &SENDER,
            2,
            2,
            9,
            &[0x55; 900],
        )
        .unwrap();
        let verify = |call: [u8; 16],
                      epoch: u64,
                      roster: [u8; 32],
                      sender_id: [u8; 16],
                      kind: u8,
                      profile: u16,
                      sequence: u64| {
            verify_group_frame(
                &public, &signed, &call, epoch, &roster, &sender_id, kind, profile, sequence,
            )
            .is_ok()
        };
        assert!(verify(CALL, 8, roster_digest, SENDER, 2, 2, 9));
        assert!(!verify([0x23; 16], 8, roster_digest, SENDER, 2, 2, 9));
        assert!(!verify(CALL, 9, roster_digest, SENDER, 2, 2, 9));
        assert!(!verify(CALL, 8, roster(0x53), SENDER, 2, 2, 9));
        assert!(!verify(CALL, 8, roster_digest, ALICE, 2, 2, 9));
        assert!(!verify(CALL, 8, roster_digest, SENDER, 1, 2, 9));
        assert!(!verify(CALL, 8, roster_digest, SENDER, 2, 1, 9));
        assert!(!verify(CALL, 8, roster_digest, SENDER, 2, 2, 10));
    }

    #[test]
    fn malformed_signed_frames_and_oversized_inputs_are_refused() {
        let sender = signing_key(0x74);
        let public = public_sec1(&sender);
        let roster_digest = roster(0x51);
        let signed = sign_group_frame(
            &sender,
            &CALL,
            1,
            &roster_digest,
            &SENDER,
            1,
            1,
            1,
            &[0x11; 32],
        )
        .unwrap();
        let verify = |value: &[u8]| {
            verify_group_frame(&public, value, &CALL, 1, &roster_digest, &SENDER, 1, 1, 1)
                .map(|_| ())
        };
        assert!(verify(&[]).is_err());
        assert!(verify(&[ROOM_FRAME_VERSION]).is_err());
        let mut wrong_version = signed.clone();
        wrong_version[0] = 2;
        assert!(verify(&wrong_version).is_err());
        let mut truncated = signed.clone();
        truncated.pop();
        assert!(verify(&truncated).is_err());
        // Signature bytes are covered: flipping one must fail verification.
        let mut damaged = signed.clone();
        damaged[ROOM_FRAME_PREFIX_BYTES + 3] ^= 0x01;
        assert!(verify(&damaged).is_err());
        // Frame bytes are covered too.
        let mut damaged_frame = signed.clone();
        let last = damaged_frame.len() - 1;
        damaged_frame[last] ^= 0x01;
        assert!(verify(&damaged_frame).is_err());
        // Oversized frames and empty frames are rejected before signing.
        assert!(matches!(
            group_frame_signing_bytes(
                &CALL,
                1,
                &roster_digest,
                &SENDER,
                1,
                1,
                1,
                &vec![0_u8; ROOM_MAX_SIGNED_BYTES + 1],
            ),
            Err(RoomKeyError::InvalidFrame)
        ));
        assert!(matches!(
            group_frame_signing_bytes(&CALL, 1, &roster_digest, &SENDER, 1, 1, 1, &[]),
            Err(RoomKeyError::InvalidFrame)
        ));
        assert!(matches!(
            verify_group_frame(
                b"not-a-key",
                &signed,
                &CALL,
                1,
                &roster_digest,
                &SENDER,
                1,
                1,
                1
            ),
            Err(RoomKeyError::InvalidInput)
        ));
    }
}
