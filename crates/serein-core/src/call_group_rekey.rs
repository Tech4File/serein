//! Membership-epoch rekey for a call room that grows out of a live 1:1 call.
//!
//! The product flow is: two people are connected, then one of them adds a third to the
//! **same room**. That is a membership change, and a membership change must change the media
//! keys — otherwise the added person could decrypt everything said before they joined, and a
//! person who leaves or is revoked could keep decrypting after.
//!
//! This module is the primitive for exactly that step:
//!
//! * [`EpochSecrets`] holds the two independent layer secrets for one membership epoch.
//! * [`seal_epoch_secrets`] wraps them for **one recipient device** with its own ephemeral
//!   X25519 agreement and AEAD per layer, so the hub relays an opaque envelope and learns
//!   nothing.
//! * [`open_epoch_secrets`] is the recipient side. It is bound to the call id and epoch, so a
//!   sealed envelope cannot be replayed into a different room or a later epoch.
//! * [`RoomEpoch`] keeps the epoch strictly advancing — a stale rekey is refused rather than
//!   silently rolling the room back.
//! * [`roster_digest`] fingerprints the membership that a rekey was computed for, so a client
//!   can tell "this envelope was for the roster I think I am in" from "this was for a different
//!   membership".
//!
//! What this module deliberately does **not** do: it does not exchange DH with every member
//! (that is O(N²) and not what the product needs), does not sign anything, does not talk to the
//! hub, and is not wired into any client. It also records a real trade-off: in a 1:1 call the
//! two layers come from two independent endpoint agreements, while a group epoch distributes
//! both layers from one member to the others in one envelope. Each layer still gets its own
//! ephemeral agreement and AEAD, but a recipient that can open the envelope holds both. That is
//! inherent to group key distribution and must be a deliberate, reviewed decision before any
//! client accepts a group invite — which no client does today.
//!
//! Generation of private bytes is the caller's job, from a platform CSPRNG, matching the rest
//! of this crate; no randomness dependency is added here.

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::x25519;
use zeroize::Zeroizing;

pub const EPOCH_SECRET_BYTES: usize = 32;
pub const EPOCH_NONCE_BYTES: usize = 12;
pub const EPOCH_TAG_BYTES: usize = 16;
/// One sealed layer: ephemeral public key, nonce, ciphertext.
pub const SEALED_LAYER_BYTES: usize = 32 + EPOCH_NONCE_BYTES + EPOCH_SECRET_BYTES + EPOCH_TAG_BYTES;
/// Version byte, epoch, then two sealed layers.
pub const SEALED_ENVELOPE_BYTES: usize = 1 + 8 + 2 * SEALED_LAYER_BYTES;
pub const SEALED_ENVELOPE_VERSION: u8 = 1;

const SEAL_DOMAIN: &[u8] = b"Serein/call-group-rekey/v1/seal\0";
const AAD_DOMAIN: &[u8] = b"Serein/call-group-rekey/v1/aad\0";
const ROSTER_DOMAIN: &[u8] = b"Serein/call-group-rekey/v1/roster\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupRekeyError {
    /// A secret, id or public key was empty, all-zero, or otherwise unusable.
    InvalidInput,
    /// The two layer secrets were equal, which would collapse the two layers into one.
    LayersNotIndependent,
    /// The envelope is truncated, has an unknown version, or is otherwise malformed.
    MalformedEnvelope,
    /// The recipient could not open a layer: wrong device, wrong call, wrong epoch or tampering.
    OpenFailed,
    /// The epoch did not advance by exactly one.
    EpochNotAdvancing,
    /// A roster was empty or named the same device twice.
    InvalidRoster,
}

impl core::fmt::Display for GroupRekeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("invalid group rekey input"),
            Self::LayersNotIndependent => {
                f.write_str("group epoch layer secrets must be independent")
            }
            Self::MalformedEnvelope => f.write_str("malformed group rekey envelope"),
            Self::OpenFailed => f.write_str("group rekey envelope could not be opened"),
            Self::EpochNotAdvancing => f.write_str("membership epoch must advance by exactly one"),
            Self::InvalidRoster => f.write_str("invalid membership roster"),
        }
    }
}

impl std::error::Error for GroupRekeyError {}

/// The two independent layer secrets for one membership epoch.
///
/// No `Debug`, no `Clone`, no serialization: these exist in endpoint memory, are handed to the
/// media cipher, and are zeroized on drop.
pub struct EpochSecrets {
    layer1: Zeroizing<[u8; EPOCH_SECRET_BYTES]>,
    layer2: Zeroizing<[u8; EPOCH_SECRET_BYTES]>,
}

impl EpochSecrets {
    /// Take two secrets from the platform CSPRNG. Each epoch needs fresh ones: reusing an epoch's
    /// secrets across a membership change is the exact mistake this module exists to prevent.
    pub fn from_bytes(
        layer1: [u8; EPOCH_SECRET_BYTES],
        layer2: [u8; EPOCH_SECRET_BYTES],
    ) -> Result<Self, GroupRekeyError> {
        let layer1 = Zeroizing::new(layer1);
        let layer2 = Zeroizing::new(layer2);
        if is_zero(&layer1[..]) || is_zero(&layer2[..]) {
            return Err(GroupRekeyError::InvalidInput);
        }
        if layer1[..] == layer2[..] {
            return Err(GroupRekeyError::LayersNotIndependent);
        }
        Ok(Self { layer1, layer2 })
    }

    pub fn layer1(&self) -> &[u8; EPOCH_SECRET_BYTES] {
        &self.layer1
    }

    pub fn layer2(&self) -> &[u8; EPOCH_SECRET_BYTES] {
        &self.layer2
    }

    /// Whether two epochs are the same secrets. Useful for a client that wants to refuse a
    /// rekey which did not actually rekey anything.
    pub fn same_as(&self, other: &Self) -> bool {
        self.layer1[..] == other.layer1[..] && self.layer2[..] == other.layer2[..]
    }
}

/// One device in a room, as the rekey step sees it: an opaque device id and its static X25519
/// public key. Names, accounts and devices' roles are deliberately absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RosterDevice {
    pub device_id: [u8; 16],
    pub public_key: [u8; 32],
}

impl RosterDevice {
    pub fn new(device_id: [u8; 16], public_key: [u8; 32]) -> Result<Self, GroupRekeyError> {
        if is_zero(&device_id[..]) || is_zero(&public_key[..]) {
            return Err(GroupRekeyError::InvalidInput);
        }
        Ok(Self {
            device_id,
            public_key,
        })
    }
}

/// Order-independent fingerprint of who is in the room for this epoch.
///
/// The hub knows membership anyway; this is for the *endpoints* to agree on what they think the
/// roster is before they accept rekey material for it. Sorted, so two clients that received the
/// member list in a different order compute the same digest.
pub fn roster_digest(devices: &[RosterDevice]) -> Result<[u8; 32], GroupRekeyError> {
    if devices.is_empty() {
        return Err(GroupRekeyError::InvalidRoster);
    }
    let mut sorted: Vec<&RosterDevice> = devices.iter().collect();
    sorted.sort();
    for pair in sorted.windows(2) {
        if pair[0] == pair[1] {
            return Err(GroupRekeyError::InvalidRoster);
        }
    }
    let mut digest = Sha256::new();
    digest.update(ROSTER_DOMAIN);
    digest.update((sorted.len() as u64).to_be_bytes());
    for device in &sorted {
        digest.update(device.device_id);
        digest.update(device.public_key);
    }
    Ok(digest.finalize().into())
}

/// Wrap this epoch's two secrets for one recipient device.
///
/// Each layer gets its own ephemeral agreement and its own AEAD, and the AAD binds the layer
/// index, the call id, the epoch and both public keys. A hub relaying the envelope cannot open
/// it, cannot move it to another call, and cannot replay it into a later epoch.
pub fn seal_epoch_secrets(
    secrets: &EpochSecrets,
    call_id: &[u8; 16],
    epoch: u64,
    recipient_public: &[u8; 32],
    ephemeral_layer1_private: [u8; EPOCH_SECRET_BYTES],
    ephemeral_layer2_private: [u8; EPOCH_SECRET_BYTES],
) -> Result<Vec<u8>, GroupRekeyError> {
    if epoch == 0 || is_zero(call_id) || is_zero(recipient_public) {
        return Err(GroupRekeyError::InvalidInput);
    }
    let ephemeral1 = Zeroizing::new(ephemeral_layer1_private);
    let ephemeral2 = Zeroizing::new(ephemeral_layer2_private);
    if is_zero(&ephemeral1[..]) || is_zero(&ephemeral2[..]) || ephemeral1[..] == ephemeral2[..] {
        return Err(GroupRekeyError::InvalidInput);
    }

    let mut envelope = Vec::with_capacity(SEALED_ENVELOPE_BYTES);
    envelope.push(SEALED_ENVELOPE_VERSION);
    envelope.extend_from_slice(&epoch.to_be_bytes());
    let layers = [
        (1, &ephemeral1, secrets.layer1()),
        (2, &ephemeral2, secrets.layer2()),
    ];
    for (index, private, secret) in layers {
        let ephemeral_public = x25519(**private, [9_u8; 32]);
        if is_zero(&ephemeral_public) {
            return Err(GroupRekeyError::InvalidInput);
        }
        let shared = Zeroizing::new(x25519(**private, *recipient_public));
        if is_zero(&shared[..]) {
            // A low-order recipient key produces an all-zero agreement; refuse rather than seal
            // under a secret the peer cannot have.
            return Err(GroupRekeyError::InvalidInput);
        }
        let key = derive_seal_key(
            &shared[..],
            index,
            call_id,
            epoch,
            recipient_public,
            &ephemeral_public,
        )?;
        let nonce = derive_seal_nonce(&shared[..], index, epoch);
        let cipher =
            Aes256Gcm::new_from_slice(&key[..]).map_err(|_| GroupRekeyError::InvalidInput)?;
        let aad = seal_aad(index, call_id, epoch, recipient_public, &ephemeral_public);
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &secret[..],
                    aad: &aad,
                },
            )
            .map_err(|_| GroupRekeyError::InvalidInput)?;
        if ciphertext.len() != EPOCH_SECRET_BYTES + EPOCH_TAG_BYTES {
            return Err(GroupRekeyError::InvalidInput);
        }
        envelope.extend_from_slice(&ephemeral_public);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ciphertext);
    }
    Ok(envelope)
}

/// Recipient side: recover the epoch secrets sealed for this device.
///
/// The call id and epoch are inputs, not decorations: a sealed envelope from another call, or
/// from another epoch of this call, fails to open.
pub fn open_epoch_secrets(
    envelope: &[u8],
    call_id: &[u8; 16],
    epoch: u64,
    recipient_private: [u8; EPOCH_SECRET_BYTES],
) -> Result<EpochSecrets, GroupRekeyError> {
    if epoch == 0 || is_zero(call_id) {
        return Err(GroupRekeyError::InvalidInput);
    }
    if envelope.len() != SEALED_ENVELOPE_BYTES || envelope[0] != SEALED_ENVELOPE_VERSION {
        return Err(GroupRekeyError::MalformedEnvelope);
    }
    let sealed_epoch = u64::from_be_bytes(
        envelope[1..9]
            .try_into()
            .map_err(|_| GroupRekeyError::MalformedEnvelope)?,
    );
    if sealed_epoch != epoch {
        return Err(GroupRekeyError::OpenFailed);
    }
    let private = Zeroizing::new(recipient_private);
    if is_zero(&private[..]) {
        return Err(GroupRekeyError::InvalidInput);
    }
    let recipient_public = x25519(*private, [9_u8; 32]);
    if is_zero(&recipient_public) {
        return Err(GroupRekeyError::InvalidInput);
    }

    let mut layers: [Zeroizing<[u8; EPOCH_SECRET_BYTES]>; 2] = [
        Zeroizing::new([0_u8; EPOCH_SECRET_BYTES]),
        Zeroizing::new([0_u8; EPOCH_SECRET_BYTES]),
    ];
    for index in 1_u8..=2_u8 {
        let offset = 9 + (index as usize - 1) * SEALED_LAYER_BYTES;
        let ephemeral_public: [u8; 32] = envelope[offset..offset + 32]
            .try_into()
            .map_err(|_| GroupRekeyError::MalformedEnvelope)?;
        let nonce_bytes: [u8; EPOCH_NONCE_BYTES] = envelope
            [offset + 32..offset + 32 + EPOCH_NONCE_BYTES]
            .try_into()
            .map_err(|_| GroupRekeyError::MalformedEnvelope)?;
        let ciphertext = &envelope[offset + 32 + EPOCH_NONCE_BYTES..offset + SEALED_LAYER_BYTES];
        let shared = Zeroizing::new(x25519(*private, ephemeral_public));
        if is_zero(&shared[..]) {
            return Err(GroupRekeyError::OpenFailed);
        }
        let key = derive_seal_key(
            &shared[..],
            index,
            call_id,
            epoch,
            &recipient_public,
            &ephemeral_public,
        )?;
        let cipher =
            Aes256Gcm::new_from_slice(&key[..]).map_err(|_| GroupRekeyError::OpenFailed)?;
        let aad = seal_aad(index, call_id, epoch, &recipient_public, &ephemeral_public);
        let plaintext = cipher
            .decrypt(
                (&nonce_bytes).into(),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| GroupRekeyError::OpenFailed)?;
        if plaintext.len() != EPOCH_SECRET_BYTES {
            return Err(GroupRekeyError::OpenFailed);
        }
        layers[index as usize - 1].copy_from_slice(&plaintext);
    }
    EpochSecrets::from_bytes(*layers[0], *layers[1]).map_err(|_| GroupRekeyError::OpenFailed)
}

/// Monotonic membership epoch for one room.
///
/// The hub already counts join/leave/decline epochs; this is the endpoint's own guard so a
/// replayed or reordered rekey cannot roll the room back to keys somebody left with.
pub struct RoomEpoch {
    call_id: [u8; 16],
    epoch: u64,
}

impl RoomEpoch {
    pub fn new(call_id: [u8; 16], epoch: u64) -> Result<Self, GroupRekeyError> {
        if epoch == 0 || is_zero(&call_id) {
            return Err(GroupRekeyError::InvalidInput);
        }
        Ok(Self { call_id, epoch })
    }

    pub fn call_id(&self) -> &[u8; 16] {
        &self.call_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Advance by exactly one. A skip is refused: a client that missed an epoch must not jump
    /// over the membership change that happened in between.
    pub fn advance(&mut self, next: u64) -> Result<u64, GroupRekeyError> {
        if next != self.epoch + 1 {
            return Err(GroupRekeyError::EpochNotAdvancing);
        }
        self.epoch = next;
        Ok(next)
    }
}

fn derive_seal_key(
    shared: &[u8],
    layer_index: u8,
    call_id: &[u8; 16],
    epoch: u64,
    recipient_public: &[u8; 32],
    ephemeral_public: &[u8; 32],
) -> Result<[u8; 32], GroupRekeyError> {
    let mut salt = Sha256::new();
    salt.update(AAD_DOMAIN);
    salt.update(call_id);
    salt.update(epoch.to_be_bytes());
    salt.update([layer_index]);
    salt.update(recipient_public);
    salt.update(ephemeral_public);
    let salt: [u8; 32] = salt.finalize().into();
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut key = [0_u8; 32];
    hkdf.expand(SEAL_DOMAIN, &mut key)
        .map_err(|_| GroupRekeyError::InvalidInput)?;
    Ok(key)
}

fn derive_seal_nonce(shared: &[u8], layer_index: u8, epoch: u64) -> [u8; EPOCH_NONCE_BYTES] {
    let mut digest = Sha256::new();
    digest.update(SEAL_DOMAIN);
    digest.update(b"nonce");
    digest.update(shared);
    digest.update(epoch.to_be_bytes());
    digest.update([layer_index]);
    let full: [u8; 32] = digest.finalize().into();
    let mut nonce = [0_u8; EPOCH_NONCE_BYTES];
    nonce.copy_from_slice(&full[..EPOCH_NONCE_BYTES]);
    nonce
}

fn seal_aad(
    layer_index: u8,
    call_id: &[u8; 16],
    epoch: u64,
    recipient_public: &[u8; 32],
    ephemeral_public: &[u8; 32],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(AAD_DOMAIN);
    digest.update([layer_index]);
    digest.update(call_id);
    digest.update(epoch.to_be_bytes());
    digest.update(recipient_public);
    digest.update(ephemeral_public);
    digest.finalize().into()
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(fill: u8) -> [u8; EPOCH_SECRET_BYTES] {
        [fill; EPOCH_SECRET_BYTES]
    }

    fn device_pair(private_fill: u8) -> ([u8; 32], [u8; 32]) {
        let private = secret(private_fill);
        (private, x25519(private, [9_u8; 32]))
    }

    fn call_id() -> [u8; 16] {
        [7_u8; 16]
    }

    fn epoch_secrets() -> EpochSecrets {
        EpochSecrets::from_bytes(secret(0x11), secret(0x22)).expect("valid secrets")
    }

    #[test]
    fn a_member_recovers_the_epoch_secrets_sealed_for_them() {
        let (private, public) = device_pair(0x31);
        let secrets = epoch_secrets();
        let envelope =
            seal_epoch_secrets(&secrets, &call_id(), 4, &public, secret(0x41), secret(0x42))
                .expect("seal");
        assert_eq!(envelope.len(), SEALED_ENVELOPE_BYTES);
        let opened = open_epoch_secrets(&envelope, &call_id(), 4, private).expect("open");
        assert_eq!(opened.layer1(), secrets.layer1());
        assert_eq!(opened.layer2(), secrets.layer2());
        assert!(opened.same_as(&secrets));
    }

    #[test]
    fn another_device_cannot_open_it() {
        let (_private_a, public_a) = device_pair(0x31);
        let (private_b, _public_b) = device_pair(0x32);
        let envelope = seal_epoch_secrets(
            &epoch_secrets(),
            &call_id(),
            4,
            &public_a,
            secret(0x41),
            secret(0x42),
        )
        .expect("seal");
        assert_eq!(
            open_epoch_secrets(&envelope, &call_id(), 4, private_b).err(),
            Some(GroupRekeyError::OpenFailed)
        );
    }

    #[test]
    fn an_envelope_cannot_be_replayed_into_another_call_or_epoch() {
        let (private, public) = device_pair(0x31);
        let envelope = seal_epoch_secrets(
            &epoch_secrets(),
            &call_id(),
            4,
            &public,
            secret(0x41),
            secret(0x42),
        )
        .expect("seal");
        assert_eq!(
            open_epoch_secrets(&envelope, &[8_u8; 16], 4, private).err(),
            Some(GroupRekeyError::OpenFailed),
            "a different call id must not open"
        );
        assert_eq!(
            open_epoch_secrets(&envelope, &call_id(), 5, private).err(),
            Some(GroupRekeyError::OpenFailed),
            "a later epoch must not accept the earlier envelope"
        );
    }

    #[test]
    fn tampering_with_any_byte_is_detected() {
        let (private, public) = device_pair(0x31);
        let envelope = seal_epoch_secrets(
            &epoch_secrets(),
            &call_id(),
            4,
            &public,
            secret(0x41),
            secret(0x42),
        )
        .expect("seal");
        for index in [0_usize, 9, 20, 40, SEALED_ENVELOPE_BYTES - 1] {
            let mut damaged = envelope.clone();
            damaged[index] ^= 0x01;
            assert!(
                open_epoch_secrets(&damaged, &call_id(), 4, private).is_err(),
                "byte {index} was not authenticated"
            );
        }
    }

    #[test]
    fn sealing_the_same_secrets_twice_produces_different_envelopes() {
        let (_private, public) = device_pair(0x31);
        let secrets = epoch_secrets();
        let first =
            seal_epoch_secrets(&secrets, &call_id(), 4, &public, secret(0x41), secret(0x42))
                .expect("seal");
        let second =
            seal_epoch_secrets(&secrets, &call_id(), 4, &public, secret(0x51), secret(0x52))
                .expect("seal");
        assert_ne!(
            first, second,
            "fresh ephemeral keys must change the envelope"
        );
    }

    #[test]
    fn unusable_inputs_are_refused() {
        let (_private, public) = device_pair(0x31);
        assert_eq!(
            EpochSecrets::from_bytes(secret(0), secret(0x22)).err(),
            Some(GroupRekeyError::InvalidInput)
        );
        assert_eq!(
            EpochSecrets::from_bytes(secret(0x50), secret(0x50)).err(),
            Some(GroupRekeyError::LayersNotIndependent),
            "two identical layers would collapse the two-layer design into one"
        );
        assert_eq!(
            seal_epoch_secrets(
                &epoch_secrets(),
                &call_id(),
                0,
                &public,
                secret(0x41),
                secret(0x42)
            )
            .err(),
            Some(GroupRekeyError::InvalidInput),
            "epoch 0 is not a membership epoch"
        );
        assert_eq!(
            seal_epoch_secrets(
                &epoch_secrets(),
                &[0_u8; 16],
                1,
                &public,
                secret(0x41),
                secret(0x42)
            )
            .err(),
            Some(GroupRekeyError::InvalidInput)
        );
        assert_eq!(
            seal_epoch_secrets(
                &epoch_secrets(),
                &call_id(),
                1,
                &public,
                secret(0x41),
                secret(0x41)
            )
            .err(),
            Some(GroupRekeyError::InvalidInput),
            "the two layers need independent ephemeral keys"
        );
        assert_eq!(
            open_epoch_secrets(&[0_u8; SEALED_ENVELOPE_BYTES], &call_id(), 1, secret(0x31)).err(),
            Some(GroupRekeyError::MalformedEnvelope)
        );
        assert_eq!(
            open_epoch_secrets(&[1_u8; 3], &call_id(), 1, secret(0x31)).err(),
            Some(GroupRekeyError::MalformedEnvelope)
        );
    }

    #[test]
    fn a_rekey_after_membership_changes_never_repeats_the_old_keys() {
        // Two epochs of the same room: the second is generated after someone was added.
        let (private, public) = device_pair(0x31);
        let epoch_one = epoch_secrets();
        let epoch_two =
            EpochSecrets::from_bytes(secret(0x71), secret(0x72)).expect("fresh secrets");
        assert!(!epoch_one.same_as(&epoch_two));
        let envelope = seal_epoch_secrets(
            &epoch_two,
            &call_id(),
            2,
            &public,
            secret(0x41),
            secret(0x42),
        )
        .expect("seal");
        let opened = open_epoch_secrets(&envelope, &call_id(), 2, private).expect("open");
        assert!(opened.same_as(&epoch_two));
        assert_ne!(opened.layer1(), epoch_one.layer1());
    }

    #[test]
    fn the_roster_digest_is_order_independent_and_rejects_bad_rosters() {
        let a = RosterDevice::new([1_u8; 16], device_pair(0x31).1).expect("device a");
        let b = RosterDevice::new([2_u8; 16], device_pair(0x32).1).expect("device b");
        let c = RosterDevice::new([3_u8; 16], device_pair(0x33).1).expect("device c");
        assert_eq!(roster_digest(&[a, b, c]), roster_digest(&[c, a, b]));
        assert_ne!(roster_digest(&[a, b]), roster_digest(&[a, b, c]));
        assert_eq!(roster_digest(&[]), Err(GroupRekeyError::InvalidRoster));
        assert_eq!(roster_digest(&[a, a]), Err(GroupRekeyError::InvalidRoster));
        assert_eq!(
            RosterDevice::new([0_u8; 16], device_pair(0x31).1).err(),
            Some(GroupRekeyError::InvalidInput)
        );
    }

    #[test]
    fn the_epoch_only_ever_moves_forward_one_step() {
        let mut epoch = RoomEpoch::new(call_id(), 3).expect("room epoch");
        assert_eq!(epoch.epoch(), 3);
        assert_eq!(epoch.call_id(), &call_id());
        assert_eq!(
            epoch.advance(5),
            Err(GroupRekeyError::EpochNotAdvancing),
            "no skipping epochs"
        );
        assert_eq!(
            epoch.advance(3),
            Err(GroupRekeyError::EpochNotAdvancing),
            "no stale rekey"
        );
        assert_eq!(
            epoch.advance(2),
            Err(GroupRekeyError::EpochNotAdvancing),
            "no rollback"
        );
        assert_eq!(epoch.advance(4), Ok(4));
        assert_eq!(epoch.epoch(), 4);
        assert_eq!(
            RoomEpoch::new(call_id(), 0).err(),
            Some(GroupRekeyError::InvalidInput)
        );
        assert_eq!(
            RoomEpoch::new([0_u8; 16], 1).err(),
            Some(GroupRekeyError::InvalidInput)
        );
    }
}
