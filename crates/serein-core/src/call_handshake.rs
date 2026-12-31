//! Authenticated two-party call setup primitive.
//!
//! This module is one handshake layer, not a signaling service or calling
//! implementation. Each endpoint supplies two fresh ephemeral X25519 private
//! values from its platform CSPRNG, and signs the same canonical transcript
//! with its existing P-256 device-signing key. The caller must obtain the
//! signing keys through its authenticated/pinned device-directory policy; this
//! module cannot turn first-use pinning into independent identity proof.
//!
//! The transcript binds both device IDs, both device-signing-key fingerprints,
//! two independent ephemeral key pairs per endpoint, call ID, membership epoch,
//! media profile, and the relay's public nonce. Both endpoint signatures must
//! verify before either media key is released. The relay sees only public
//! transcript/signature material and never receives the ECDH results.
//!
//! Group membership, invitation authorization, transport, retransmission,
//! signaling, persistent identity lookup, and application integration remain
//! outside this primitive. The current protocol version is deliberately fixed
//! and unsupported versions fail closed.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use x25519_dalek::x25519;
use zeroize::{Zeroize, Zeroizing};

use crate::call_key_schedule::{
    derive_call_layer_secrets_for_suite, CallKeyScheduleError, CallLayerSecrets,
};
use crate::call_suite::{require_implemented, CALL_SUITE_LEGACY_V1_AES256GCM_DUAL};

type HmacSha256 = Hmac<Sha256>;

const TRANSCRIPT_DOMAIN: &[u8] = b"Serein/call-handshake/two-party/v1\0";
const VIDEO_TRANSCRIPT_DOMAIN: &[u8] = b"Serein/call-handshake/two-party/v2\0";
const SUITE_TRANSCRIPT_DOMAIN: &[u8] = b"Serein/call-handshake/two-party/v3\0";
const ROOM_TRANSCRIPT_DOMAIN: &[u8] = b"Serein/call-handshake/room-pair/v1\0";
const SUITE_ROOM_TRANSCRIPT_DOMAIN: &[u8] = b"Serein/call-handshake/room-pair/v2\0";
const CONFIRM_DOMAIN: &[u8] = b"Serein/call-handshake/key-confirmation/v1\0";
const CONFIRM_INITIATOR: &[u8] = b"Serein/call-handshake/confirm/initiator/v1\0";
const CONFIRM_RESPONDER: &[u8] = b"Serein/call-handshake/confirm/responder/v1\0";
const CONFIRM_LAYER1: &[u8] = b"Serein/call-handshake/confirm-key/layer1/v1\0";
const CONFIRM_LAYER2: &[u8] = b"Serein/call-handshake/confirm-key/layer2/v1\0";
const SIGNATURE_MIN_BYTES: usize = 8;
const SIGNATURE_MAX_BYTES: usize = 72;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallHandshakeError {
    InvalidInput,
    UnsupportedSuite,
    InvalidSignature,
    IdentityMismatch,
    KeyAgreementFailed,
    KeyScheduleFailed,
    KeyConfirmationRequired,
    MediaSessionAlreadyCreated,
    MediaSessionFailed,
}

impl core::fmt::Display for CallHandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("invalid call handshake input"),
            Self::UnsupportedSuite => f.write_str("unsupported or unimplemented call cipher suite"),
            Self::InvalidSignature => f.write_str("call handshake signature is invalid"),
            Self::IdentityMismatch => {
                f.write_str("call handshake identity does not match transcript")
            }
            Self::KeyAgreementFailed => f.write_str("call handshake key agreement failed"),
            Self::KeyScheduleFailed => f.write_str("call handshake key schedule failed"),
            Self::KeyConfirmationRequired => {
                f.write_str("both peer key-confirmation layers are required")
            }
            Self::MediaSessionAlreadyCreated => {
                f.write_str("media track already exists for this call direction")
            }
            Self::MediaSessionFailed => {
                f.write_str("confirmed call media session could not be created")
            }
        }
    }
}

impl std::error::Error for CallHandshakeError {}

impl From<CallKeyScheduleError> for CallHandshakeError {
    fn from(error: CallKeyScheduleError) -> Self {
        match error {
            CallKeyScheduleError::UnsupportedSuite => Self::UnsupportedSuite,
            _ => Self::KeyScheduleFailed,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallHandshakeRole {
    Initiator,
    Responder,
}

impl CallHandshakeRole {
    fn confirmation_label(self) -> &'static [u8] {
        match self {
            Self::Initiator => CONFIRM_INITIATOR,
            Self::Responder => CONFIRM_RESPONDER,
        }
    }

    fn peer(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

/// Canonical, signed two-party transcript. Create the same value on both
/// endpoints after they have each received the complete public key share set.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CallHandshakeTranscript {
    call_id: [u8; 16],
    membership_epoch: u64,
    relay_nonce: [u8; 32],
    media_profile: u16,
    cipher_suite: u16,
    initiator_device_id: [u8; 16],
    responder_device_id: [u8; 16],
    initiator_layer1_public: [u8; 32],
    initiator_layer2_public: [u8; 32],
    responder_layer1_public: [u8; 32],
    responder_layer2_public: [u8; 32],
    initiator_signing_fingerprint: [u8; 32],
    responder_signing_fingerprint: [u8; 32],
    room_commitment: Option<[u8; 32]>,
}

impl CallHandshakeTranscript {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        call_id: [u8; 16],
        membership_epoch: u64,
        relay_nonce: [u8; 32],
        media_profile: u16,
        initiator_device_id: [u8; 16],
        initiator_layer1_public: [u8; 32],
        initiator_layer2_public: [u8; 32],
        initiator_signing_public_sec1: &[u8],
        responder_device_id: [u8; 16],
        responder_layer1_public: [u8; 32],
        responder_layer2_public: [u8; 32],
        responder_signing_public_sec1: &[u8],
    ) -> Result<Self, CallHandshakeError> {
        Self::new_with_suite(
            call_id,
            membership_epoch,
            relay_nonce,
            media_profile,
            CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            initiator_device_id,
            initiator_layer1_public,
            initiator_layer2_public,
            initiator_signing_public_sec1,
            responder_device_id,
            responder_layer1_public,
            responder_layer2_public,
            responder_signing_public_sec1,
        )
    }

    /// Construct a transcript bound to an explicit, implemented call cipher suite.
    ///
    /// Legacy suite `1` keeps the exact v1/v2 two-party and v1 room wire bytes
    /// for backward compatibility. Any non-legacy suite binds `cipher_suite` into
    /// a dedicated domain-separated signing format; reserved or unknown suites
    /// fail closed with [`CallHandshakeError::UnsupportedSuite`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_suite(
        call_id: [u8; 16],
        membership_epoch: u64,
        relay_nonce: [u8; 32],
        media_profile: u16,
        cipher_suite: u16,
        initiator_device_id: [u8; 16],
        initiator_layer1_public: [u8; 32],
        initiator_layer2_public: [u8; 32],
        initiator_signing_public_sec1: &[u8],
        responder_device_id: [u8; 16],
        responder_layer1_public: [u8; 32],
        responder_layer2_public: [u8; 32],
        responder_signing_public_sec1: &[u8],
    ) -> Result<Self, CallHandshakeError> {
        require_implemented(cipher_suite).map_err(|_| CallHandshakeError::UnsupportedSuite)?;
        validate_signing_key(initiator_signing_public_sec1)?;
        validate_signing_key(responder_signing_public_sec1)?;
        let transcript = Self {
            call_id,
            membership_epoch,
            relay_nonce,
            media_profile,
            cipher_suite,
            initiator_device_id,
            responder_device_id,
            initiator_layer1_public,
            initiator_layer2_public,
            responder_layer1_public,
            responder_layer2_public,
            initiator_signing_fingerprint: Sha256::digest(initiator_signing_public_sec1).into(),
            responder_signing_fingerprint: Sha256::digest(responder_signing_public_sec1).into(),
            room_commitment: None,
        };
        transcript.validate()?;
        Ok(transcript)
    }

    /// Bind the endpoint-verified candidate epoch commitment before signing.
    pub fn for_room(mut self, commitment: [u8; 32]) -> Result<Self, CallHandshakeError> {
        if is_zero(&commitment) || self.room_commitment.is_some() {
            return Err(CallHandshakeError::InvalidInput);
        }
        self.room_commitment = Some(commitment);
        Ok(self)
    }

    fn validate(&self) -> Result<(), CallHandshakeError> {
        require_implemented(self.cipher_suite).map_err(|_| CallHandshakeError::UnsupportedSuite)?;
        if is_zero(&self.call_id)
            || self.membership_epoch == 0
            || is_zero(&self.relay_nonce)
            || self.media_profile == 0
            || !crate::call_profile::call_media_profiles_supported(self.media_profile)
            || is_zero(&self.initiator_device_id)
            || is_zero(&self.responder_device_id)
            || self.initiator_device_id == self.responder_device_id
            || is_zero(&self.initiator_signing_fingerprint)
            || is_zero(&self.responder_signing_fingerprint)
            || self.initiator_signing_fingerprint == self.responder_signing_fingerprint
        {
            return Err(CallHandshakeError::InvalidInput);
        }
        let ephemeral = [
            self.initiator_layer1_public,
            self.initiator_layer2_public,
            self.responder_layer1_public,
            self.responder_layer2_public,
        ];
        for (index, key) in ephemeral.iter().enumerate() {
            if is_zero(key) || ephemeral[..index].contains(key) {
                return Err(CallHandshakeError::InvalidInput);
            }
        }
        Ok(())
    }

    /// Fixed, unambiguous binary encoding. No JSON/map ordering participates in
    /// signatures or key derivation.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        // Keep legacy suite-1 transcripts byte-compatible. Non-legacy suites
        // use dedicated domain tags and explicitly embed the negotiated suite ID.
        let suite_bound = self.cipher_suite != CALL_SUITE_LEGACY_V1_AES256GCM_DUAL;
        let (domain, version): (&[u8], u16) = if self.room_commitment.is_some() {
            if suite_bound {
                (SUITE_ROOM_TRANSCRIPT_DOMAIN, 2)
            } else {
                (ROOM_TRANSCRIPT_DOMAIN, 1)
            }
        } else if suite_bound {
            (SUITE_TRANSCRIPT_DOMAIN, 3)
        } else if self.video_profile() == 0 {
            (TRANSCRIPT_DOMAIN, 1)
        } else {
            (VIDEO_TRANSCRIPT_DOMAIN, 2)
        };
        let mut bytes = Vec::with_capacity(domain.len() + 4 + 16 + 8 + 32 + 2 + 16 * 2 + 32 * 6);
        bytes.extend_from_slice(domain);
        bytes.extend_from_slice(&version.to_be_bytes());
        if suite_bound {
            bytes.extend_from_slice(&self.cipher_suite.to_be_bytes());
        }
        bytes.extend_from_slice(&self.call_id);
        bytes.extend_from_slice(&self.membership_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.relay_nonce);
        bytes.extend_from_slice(&self.media_profile.to_be_bytes());
        bytes.extend_from_slice(&self.initiator_device_id);
        bytes.extend_from_slice(&self.responder_device_id);
        bytes.extend_from_slice(&self.initiator_signing_fingerprint);
        bytes.extend_from_slice(&self.responder_signing_fingerprint);
        bytes.extend_from_slice(&self.initiator_layer1_public);
        bytes.extend_from_slice(&self.initiator_layer2_public);
        bytes.extend_from_slice(&self.responder_layer1_public);
        bytes.extend_from_slice(&self.responder_layer2_public);
        if let Some(commitment) = self.room_commitment {
            bytes.extend_from_slice(&commitment);
        }
        bytes
    }

    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.canonical_bytes()).into()
    }

    pub fn call_id(&self) -> &[u8; 16] {
        &self.call_id
    }

    pub fn membership_epoch(&self) -> u64 {
        self.membership_epoch
    }

    pub fn relay_nonce(&self) -> &[u8; 32] {
        &self.relay_nonce
    }

    /// The packed transcript profile: low byte audio, high byte video (0 = audio only).
    pub fn media_profile(&self) -> u16 {
        self.media_profile
    }

    /// The negotiated call cipher suite ID bound to this transcript.
    pub fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }

    /// The audio profile this pair actually derives media keys for.
    pub fn audio_profile(&self) -> u16 {
        crate::call_profile::call_audio_profile_from_transcript(self.media_profile)
    }

    /// The video profile this pair negotiates, or 0 for an audio-only pair.
    pub fn video_profile(&self) -> u16 {
        crate::call_profile::call_video_profile_from_transcript(self.media_profile)
    }

    pub fn initiator_device_id(&self) -> &[u8; 16] {
        &self.initiator_device_id
    }

    pub fn responder_device_id(&self) -> &[u8; 16] {
        &self.responder_device_id
    }

    pub fn public_keys(&self, role: CallHandshakeRole) -> (&[u8; 32], &[u8; 32]) {
        match role {
            CallHandshakeRole::Initiator => {
                (&self.initiator_layer1_public, &self.initiator_layer2_public)
            }
            CallHandshakeRole::Responder => {
                (&self.responder_layer1_public, &self.responder_layer2_public)
            }
        }
    }

    pub fn signing_fingerprint(&self, role: CallHandshakeRole) -> &[u8; 32] {
        match role {
            CallHandshakeRole::Initiator => &self.initiator_signing_fingerprint,
            CallHandshakeRole::Responder => &self.responder_signing_fingerprint,
        }
    }

    /// Verify both signatures over the complete identical transcript. The
    /// caller must independently ensure these P-256 keys are the currently
    /// authenticated/pinned signing keys for the named devices.
    pub fn verify_signatures(
        &self,
        initiator_signing_public_sec1: &[u8],
        initiator_signature_der: &[u8],
        responder_signing_public_sec1: &[u8],
        responder_signature_der: &[u8],
    ) -> Result<(), CallHandshakeError> {
        self.validate()?;
        verify_signature(
            initiator_signing_public_sec1,
            &self.initiator_signing_fingerprint,
            &self.canonical_bytes(),
            initiator_signature_der,
        )?;
        verify_signature(
            responder_signing_public_sec1,
            &self.responder_signing_fingerprint,
            &self.canonical_bytes(),
            responder_signature_der,
        )?;
        Ok(())
    }
}

/// One endpoint's fresh ephemeral X25519 pair for each independent app layer.
/// The caller must create the two private values independently with a platform
/// CSPRNG. Private bytes are zeroized when this value is dropped.
pub struct CallEphemeralKeys {
    layer1_private: Zeroizing<[u8; 32]>,
    layer2_private: Zeroizing<[u8; 32]>,
    layer1_public: [u8; 32],
    layer2_public: [u8; 32],
}

impl CallEphemeralKeys {
    pub fn from_private_bytes(
        layer1_private: [u8; 32],
        layer2_private: [u8; 32],
    ) -> Result<Self, CallHandshakeError> {
        let layer1_private = Zeroizing::new(layer1_private);
        let layer2_private = Zeroizing::new(layer2_private);
        if is_zero(&layer1_private[..])
            || is_zero(&layer2_private[..])
            || layer1_private[..] == layer2_private[..]
        {
            return Err(CallHandshakeError::InvalidInput);
        }
        let basepoint = [9_u8; 32];
        let layer1_public = x25519(*layer1_private, basepoint);
        let layer2_public = x25519(*layer2_private, basepoint);
        if is_zero(&layer1_public) || is_zero(&layer2_public) || layer1_public == layer2_public {
            return Err(CallHandshakeError::KeyAgreementFailed);
        }
        Ok(Self {
            layer1_private,
            layer2_private,
            layer1_public,
            layer2_public,
        })
    }

    pub fn public_keys(&self) -> (&[u8; 32], &[u8; 32]) {
        (&self.layer1_public, &self.layer2_public)
    }

    /// Complete endpoint agreement only after both transcript signatures have
    /// been verified. `local_device_id` must be the exact endpoint identity in
    /// this transcript; the returned confirmation must be sent and verified
    /// before publishing media.
    #[allow(clippy::too_many_arguments)]
    pub fn establish(
        &self,
        role: CallHandshakeRole,
        local_device_id: &[u8; 16],
        transcript: &CallHandshakeTranscript,
        initiator_signing_public_sec1: &[u8],
        initiator_signature_der: &[u8],
        responder_signing_public_sec1: &[u8],
        responder_signature_der: &[u8],
    ) -> Result<EstablishedCallHandshake, CallHandshakeError> {
        transcript.validate()?;
        let expected_local_id = match role {
            CallHandshakeRole::Initiator => &transcript.initiator_device_id,
            CallHandshakeRole::Responder => &transcript.responder_device_id,
        };
        if local_device_id != expected_local_id {
            return Err(CallHandshakeError::IdentityMismatch);
        }
        let (local_layer1, local_layer2) = transcript.public_keys(role);
        if local_layer1 != &self.layer1_public || local_layer2 != &self.layer2_public {
            return Err(CallHandshakeError::IdentityMismatch);
        }
        transcript.verify_signatures(
            initiator_signing_public_sec1,
            initiator_signature_der,
            responder_signing_public_sec1,
            responder_signature_der,
        )?;

        let (peer_layer1, peer_layer2) = transcript.public_keys(role.peer());
        let mut shared_layer1 = Zeroizing::new(x25519(*self.layer1_private, *peer_layer1));
        let mut shared_layer2 = Zeroizing::new(x25519(*self.layer2_private, *peer_layer2));
        if is_zero(&shared_layer1[..])
            || is_zero(&shared_layer2[..])
            || shared_layer1[..] == shared_layer2[..]
        {
            return Err(CallHandshakeError::KeyAgreementFailed);
        }
        let transcript_hash = transcript.hash();
        let media_keys = derive_call_layer_secrets_for_suite(
            transcript.cipher_suite,
            &shared_layer1,
            &shared_layer2,
            &transcript.call_id,
            transcript.membership_epoch,
            &transcript_hash,
            &transcript.relay_nonce,
        )?;
        let confirmation_layer1 =
            derive_confirmation_key(&shared_layer1, &transcript_hash, CONFIRM_LAYER1)?;
        let confirmation_layer2 =
            derive_confirmation_key(&shared_layer2, &transcript_hash, CONFIRM_LAYER2)?;
        shared_layer1.zeroize();
        shared_layer2.zeroize();
        Ok(EstablishedCallHandshake {
            media_keys,
            confirmation_layer1,
            confirmation_layer2,
            transcript_hash,
            call_id: transcript.call_id,
            membership_epoch: transcript.membership_epoch,
            room_commitment: transcript.room_commitment,
            initiator_device_id: transcript.initiator_device_id,
            responder_device_id: transcript.responder_device_id,
            signing_fingerprints: [
                transcript.initiator_signing_fingerprint,
                transcript.responder_signing_fingerprint,
            ],
            media_profile: transcript.media_profile,
            cipher_suite: transcript.cipher_suite,
            local_role: role,
            peer_confirmed: false,
            media_claims: std::sync::Mutex::new(0),
            room_key_claims: std::sync::Mutex::new(0),
        })
    }
}

/// Endpoint-only established keys. Do not serialize or send media keys to the
/// relay. Confirm the peer's possession of both independently-derived secrets
/// before creating a bound media sender/receiver inside the shared core.
pub struct EstablishedCallHandshake {
    media_keys: CallLayerSecrets,
    confirmation_layer1: Zeroizing<[u8; 32]>,
    confirmation_layer2: Zeroizing<[u8; 32]>,
    transcript_hash: [u8; 32],
    call_id: [u8; 16],
    membership_epoch: u64,
    room_commitment: Option<[u8; 32]>,
    initiator_device_id: [u8; 16],
    responder_device_id: [u8; 16],
    signing_fingerprints: [[u8; 32]; 2],
    media_profile: u16,
    cipher_suite: u16,
    local_role: CallHandshakeRole,
    peer_confirmed: bool,
    media_claims: std::sync::Mutex<u8>,
    room_key_claims: std::sync::Mutex<u8>,
}

impl EstablishedCallHandshake {
    /// The negotiated call cipher suite ID confirmed by this handshake.
    pub fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }
    fn room_pair(
        &self,
        epoch: u64,
        commitment: &[u8; 32],
    ) -> Result<([u8; 16], [u8; 16]), CallHandshakeError> {
        if !self.peer_confirmed {
            return Err(CallHandshakeError::KeyConfirmationRequired);
        }
        if epoch != self.membership_epoch || self.room_commitment.as_ref() != Some(commitment) {
            return Err(CallHandshakeError::InvalidInput);
        }
        Ok(match self.local_role {
            CallHandshakeRole::Initiator => (self.initiator_device_id, self.responder_device_id),
            CallHandshakeRole::Responder => (self.responder_device_id, self.initiator_device_id),
        })
    }

    pub(crate) fn matches_room_pair(
        &self,
        call: &[u8; 16],
        epoch: u64,
        commitment: &[u8; 32],
        local: &crate::call_room_candidate::RoomMember,
        peer: &crate::call_room_candidate::RoomMember,
    ) -> bool {
        let local_index = match self.local_role {
            CallHandshakeRole::Initiator => 0,
            CallHandshakeRole::Responder => 1,
        };
        self.call_id == *call
            && self.room_pair(epoch, commitment) == Ok((local.device, peer.device))
            && self.signing_fingerprints[local_index] == local.signing_fingerprint
            && self.signing_fingerprints[1 - local_index] == peer.signing_fingerprint
    }

    /// Wrap local sender secrets using a confirmed pair for this exact epoch.
    /// The room coordinator must authorize both devices against the agreed roster,
    /// supply fresh CSPRNG nonces and sign the enclosing control before relaying it.
    pub fn seal_room_sender_keys(
        &self,
        keys: &crate::call_room_keys::RoomSenderKeys,
        epoch: u64,
        roster_digest: &[u8; 32],
        nonce1: [u8; 12],
        nonce2: [u8; 12],
    ) -> Result<Vec<u8>, CallHandshakeError> {
        let (local, peer) = self.room_pair(epoch, roster_digest)?;
        let mut claims = self
            .room_key_claims
            .lock()
            .map_err(|_| CallHandshakeError::MediaSessionFailed)?;
        if *claims & 1 != 0 {
            return Err(CallHandshakeError::MediaSessionAlreadyCreated);
        }
        let envelope = crate::call_room_keys::seal_sender_keys_for_suite(
            self.cipher_suite,
            keys,
            &self.call_id,
            epoch,
            roster_digest,
            &local,
            &peer,
            self.media_keys.layer1(),
            self.media_keys.layer2(),
            nonce1,
            nonce2,
        )
        .map_err(|_| CallHandshakeError::MediaSessionFailed)?;
        *claims |= 1;
        Ok(envelope)
    }

    /// Open an authenticated peer's envelope only after the enclosing control,
    /// its roster and its current epoch have been verified by the coordinator.
    pub fn open_room_sender_keys(
        &self,
        envelope: &[u8],
        epoch: u64,
        roster_digest: &[u8; 32],
    ) -> Result<crate::call_room_keys::RoomSenderKeys, CallHandshakeError> {
        let (local, peer) = self.room_pair(epoch, roster_digest)?;
        let mut claims = self
            .room_key_claims
            .lock()
            .map_err(|_| CallHandshakeError::MediaSessionFailed)?;
        if *claims & 2 != 0 {
            return Err(CallHandshakeError::MediaSessionAlreadyCreated);
        }
        let keys = crate::call_room_keys::open_sender_keys_for_suite(
            self.cipher_suite,
            envelope,
            &self.call_id,
            epoch,
            roster_digest,
            &peer,
            &local,
            self.media_keys.layer1(),
            self.media_keys.layer2(),
        )
        .map_err(|_| CallHandshakeError::MediaSessionFailed)?;
        *claims |= 2;
        Ok(keys)
    }
    /// Construct media state inside the shared core only after both independent
    /// peer key-confirmation layers verify. Raw media keys never cross FFI.
    pub fn create_media_session(
        &self,
        sender_device_id: [u8; 16],
        recipient_device_id: [u8; 16],
        direction: u8,
        media_kind: u8,
    ) -> Result<crate::call_media::CallMediaSession, CallHandshakeError> {
        if !self.peer_confirmed {
            return Err(CallHandshakeError::KeyConfirmationRequired);
        }
        if self.room_commitment.is_some() {
            return Err(CallHandshakeError::InvalidInput);
        }
        let expected_pair = match direction {
            0 => (self.initiator_device_id, self.responder_device_id),
            1 => (self.responder_device_id, self.initiator_device_id),
            _ => return Err(CallHandshakeError::InvalidInput),
        };
        if (sender_device_id, recipient_device_id) != expected_pair {
            return Err(CallHandshakeError::IdentityMismatch);
        }
        let media_kind = crate::call_media::MediaKind::try_from(media_kind)
            .map_err(|_| CallHandshakeError::InvalidInput)?;
        let claim_bit = 1_u8 << (direction * 2 + media_kind as u8 - 1);
        let mut claims = self
            .media_claims
            .lock()
            .map_err(|_| CallHandshakeError::MediaSessionFailed)?;
        if *claims & claim_bit != 0 {
            return Err(CallHandshakeError::MediaSessionAlreadyCreated);
        }
        // Audio and video are separate codec domains in one packed transcript profile.
        // A pair with no negotiated video profile refuses to create a video session rather
        // than deriving one under an audio codec label.
        let codec_profile = match media_kind {
            crate::call_media::MediaKind::Audio => {
                crate::call_profile::call_audio_profile_from_transcript(self.media_profile)
            }
            crate::call_media::MediaKind::Video => {
                crate::call_profile::call_video_profile_from_transcript(self.media_profile)
            }
        };
        if codec_profile == 0 {
            return Err(CallHandshakeError::InvalidInput);
        }
        let session = crate::call_media::CallMediaSession::new_for_suite(
            self.cipher_suite,
            self.media_keys.layer1(),
            self.media_keys.layer2(),
            crate::call_media::CallMediaContext {
                call_id: self.call_id,
                sender_device_id,
                recipient_device_id,
                direction,
                media_kind,
                codec_profile,
            },
        )
        .map_err(|_| CallHandshakeError::MediaSessionFailed)?;
        *claims |= claim_bit;
        Ok(session)
    }

    pub fn make_key_confirmation(&self) -> CallKeyConfirmation {
        let first = confirmation_tag(
            &self.confirmation_layer1,
            &self.transcript_hash,
            self.local_role,
        );
        let second = confirmation_tag(
            &self.confirmation_layer2,
            &self.transcript_hash,
            self.local_role,
        );
        let mut tag = [0_u8; 64];
        tag[..32].copy_from_slice(&first);
        tag[32..].copy_from_slice(&second);
        CallKeyConfirmation(tag)
    }

    /// Verify both independent layers in constant time. One tag is required per
    /// app-E2EE layer; failure on either layer rejects the handshake.
    pub fn verify_peer_key_confirmation(&mut self, confirmation: &CallKeyConfirmation) -> bool {
        let role = self.local_role.peer();
        let layer1_valid = verify_confirmation_tag(
            &self.confirmation_layer1,
            &self.transcript_hash,
            role,
            &confirmation.0[..32],
        );
        let layer2_valid = verify_confirmation_tag(
            &self.confirmation_layer2,
            &self.transcript_hash,
            role,
            &confirmation.0[32..],
        );
        let valid = layer1_valid & layer2_valid;
        if valid {
            self.peer_confirmed = true;
        }
        valid
    }
}

/// Public key-confirmation tags. They reveal no key material and are bound to
/// the complete call transcript, role, and separate layer labels.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CallKeyConfirmation([u8; 64]);

impl CallKeyConfirmation {
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub fn from_bytes(bytes: [u8; 64]) -> Result<Self, CallHandshakeError> {
        if is_zero(&bytes[..32]) || is_zero(&bytes[32..]) {
            return Err(CallHandshakeError::InvalidInput);
        }
        Ok(Self(bytes))
    }
}

fn validate_signing_key(public_sec1: &[u8]) -> Result<VerifyingKey, CallHandshakeError> {
    if public_sec1.len() != 65 || public_sec1[0] != 4 {
        return Err(CallHandshakeError::InvalidInput);
    }
    VerifyingKey::from_sec1_bytes(public_sec1).map_err(|_| CallHandshakeError::InvalidInput)
}

fn verify_signature(
    public_sec1: &[u8],
    expected_fingerprint: &[u8; 32],
    message: &[u8],
    signature_der: &[u8],
) -> Result<(), CallHandshakeError> {
    if signature_der.len() < SIGNATURE_MIN_BYTES || signature_der.len() > SIGNATURE_MAX_BYTES {
        return Err(CallHandshakeError::InvalidSignature);
    }
    let actual_fingerprint: [u8; 32] = Sha256::digest(public_sec1).into();
    if &actual_fingerprint != expected_fingerprint {
        return Err(CallHandshakeError::IdentityMismatch);
    }
    let key =
        validate_signing_key(public_sec1).map_err(|_| CallHandshakeError::InvalidSignature)?;
    let signature =
        Signature::from_der(signature_der).map_err(|_| CallHandshakeError::InvalidSignature)?;
    key.verify(message, &signature)
        .map_err(|_| CallHandshakeError::InvalidSignature)
}

fn derive_confirmation_key(
    shared_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
    label: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CallHandshakeError> {
    let mut output = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(transcript_hash), shared_secret)
        .expand(label, &mut *output)
        .map_err(|_| CallHandshakeError::KeyAgreementFailed)?;
    Ok(output)
}

fn confirmation_tag(
    key: &[u8; 32],
    transcript_hash: &[u8; 32],
    role: CallHandshakeRole,
) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    mac.update(CONFIRM_DOMAIN);
    mac.update(transcript_hash);
    mac.update(role.confirmation_label());
    mac.finalize().into_bytes().into()
}

fn verify_confirmation_tag(
    key: &[u8; 32],
    transcript_hash: &[u8; 32],
    role: CallHandshakeRole,
    tag: &[u8],
) -> bool {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    mac.update(CONFIRM_DOMAIN);
    mac.update(transcript_hash);
    mac.update(role.confirmation_label());
    mac.verify_slice(tag).is_ok()
}

fn is_zero(value: &[u8]) -> bool {
    value.iter().all(|byte| *byte == 0)
}

unsafe fn ffi_read_array<const N: usize>(ptr: *const u8) -> Option<[u8; N]> {
    if ptr.is_null() {
        return None;
    }
    let mut output = [0_u8; N];
    output.copy_from_slice(unsafe { core::slice::from_raw_parts(ptr, N) });
    Some(output)
}

unsafe fn ffi_read_bytes(ptr: *const u8, len: usize, max: usize) -> Option<Vec<u8>> {
    if ptr.is_null() || len < SIGNATURE_MIN_BYTES || len > max {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(ptr, len) }.to_vec())
}

fn ffi_ranges_overlap(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let (a_start, b_start) = (a as usize, b as usize);
    let (Some(a_end), Some(b_end)) = (a_start.checked_add(a_len), b_start.checked_add(b_len))
    else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Construct a canonical two-party transcript from fixed-size wire fields.
/// Return null if any pointer or protocol field is invalid.
/// # Safety
/// All input pointers must be readable for their documented fixed byte lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_transcript_new(
    call_id: *const u8,
    membership_epoch: u64,
    relay_nonce: *const u8,
    media_profile: u16,
    initiator_device_id: *const u8,
    initiator_layer1_public: *const u8,
    initiator_layer2_public: *const u8,
    initiator_signing_public_sec1: *const u8,
    responder_device_id: *const u8,
    responder_layer1_public: *const u8,
    responder_layer2_public: *const u8,
    responder_signing_public_sec1: *const u8,
) -> *mut CallHandshakeTranscript {
    let (
        Some(call_id),
        Some(relay_nonce),
        Some(initiator_device_id),
        Some(initiator_layer1_public),
        Some(initiator_layer2_public),
        Some(initiator_signing_public_sec1),
        Some(responder_device_id),
        Some(responder_layer1_public),
        Some(responder_layer2_public),
        Some(responder_signing_public_sec1),
    ) = (
        unsafe { ffi_read_array::<16>(call_id) },
        unsafe { ffi_read_array::<32>(relay_nonce) },
        unsafe { ffi_read_array::<16>(initiator_device_id) },
        unsafe { ffi_read_array::<32>(initiator_layer1_public) },
        unsafe { ffi_read_array::<32>(initiator_layer2_public) },
        unsafe { ffi_read_array::<65>(initiator_signing_public_sec1) },
        unsafe { ffi_read_array::<16>(responder_device_id) },
        unsafe { ffi_read_array::<32>(responder_layer1_public) },
        unsafe { ffi_read_array::<32>(responder_layer2_public) },
        unsafe { ffi_read_array::<65>(responder_signing_public_sec1) },
    )
    else {
        return core::ptr::null_mut();
    };
    match CallHandshakeTranscript::new(
        call_id,
        membership_epoch,
        relay_nonce,
        media_profile,
        initiator_device_id,
        initiator_layer1_public,
        initiator_layer2_public,
        &initiator_signing_public_sec1,
        responder_device_id,
        responder_layer1_public,
        responder_layer2_public,
        &responder_signing_public_sec1,
    ) {
        Ok(transcript) => Box::into_raw(Box::new(transcript)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Construct a canonical room-scoped pairwise transcript bound to the staged
/// candidate epoch commitment. Required for `serein_core_call_room_wrap_for` and
/// `serein_core_call_room_install_from`. Return null if any input is invalid.
/// # Safety
/// All input pointers must be readable for their documented fixed byte lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_transcript_for_room(
    call_id: *const u8,
    membership_epoch: u64,
    relay_nonce: *const u8,
    media_profile: u16,
    room_commitment: *const u8,
    initiator_device_id: *const u8,
    initiator_layer1_public: *const u8,
    initiator_layer2_public: *const u8,
    initiator_signing_public_sec1: *const u8,
    responder_device_id: *const u8,
    responder_layer1_public: *const u8,
    responder_layer2_public: *const u8,
    responder_signing_public_sec1: *const u8,
) -> *mut CallHandshakeTranscript {
    let (
        Some(call_id),
        Some(relay_nonce),
        Some(room_commitment),
        Some(initiator_device_id),
        Some(initiator_layer1_public),
        Some(initiator_layer2_public),
        Some(initiator_signing_public_sec1),
        Some(responder_device_id),
        Some(responder_layer1_public),
        Some(responder_layer2_public),
        Some(responder_signing_public_sec1),
    ) = (
        unsafe { ffi_read_array::<16>(call_id) },
        unsafe { ffi_read_array::<32>(relay_nonce) },
        unsafe { ffi_read_array::<32>(room_commitment) },
        unsafe { ffi_read_array::<16>(initiator_device_id) },
        unsafe { ffi_read_array::<32>(initiator_layer1_public) },
        unsafe { ffi_read_array::<32>(initiator_layer2_public) },
        unsafe { ffi_read_array::<65>(initiator_signing_public_sec1) },
        unsafe { ffi_read_array::<16>(responder_device_id) },
        unsafe { ffi_read_array::<32>(responder_layer1_public) },
        unsafe { ffi_read_array::<32>(responder_layer2_public) },
        unsafe { ffi_read_array::<65>(responder_signing_public_sec1) },
    )
    else {
        return core::ptr::null_mut();
    };
    match CallHandshakeTranscript::new(
        call_id,
        membership_epoch,
        relay_nonce,
        media_profile,
        initiator_device_id,
        initiator_layer1_public,
        initiator_layer2_public,
        &initiator_signing_public_sec1,
        responder_device_id,
        responder_layer1_public,
        responder_layer2_public,
        &responder_signing_public_sec1,
    )
    .and_then(|transcript| transcript.for_room(room_commitment))
    {
        Ok(transcript) => Box::into_raw(Box::new(transcript)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Construct a canonical two-party transcript bound to an explicit, implemented
/// call cipher suite. Return null for reserved or unknown suites.
/// # Safety
/// All input pointers must be readable for their documented fixed byte lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_transcript_new_with_suite(
    call_id: *const u8,
    membership_epoch: u64,
    relay_nonce: *const u8,
    media_profile: u16,
    cipher_suite: u16,
    initiator_device_id: *const u8,
    initiator_layer1_public: *const u8,
    initiator_layer2_public: *const u8,
    initiator_signing_public_sec1: *const u8,
    responder_device_id: *const u8,
    responder_layer1_public: *const u8,
    responder_layer2_public: *const u8,
    responder_signing_public_sec1: *const u8,
) -> *mut CallHandshakeTranscript {
    let (
        Some(call_id),
        Some(relay_nonce),
        Some(initiator_device_id),
        Some(initiator_layer1_public),
        Some(initiator_layer2_public),
        Some(initiator_signing_public_sec1),
        Some(responder_device_id),
        Some(responder_layer1_public),
        Some(responder_layer2_public),
        Some(responder_signing_public_sec1),
    ) = (
        unsafe { ffi_read_array::<16>(call_id) },
        unsafe { ffi_read_array::<32>(relay_nonce) },
        unsafe { ffi_read_array::<16>(initiator_device_id) },
        unsafe { ffi_read_array::<32>(initiator_layer1_public) },
        unsafe { ffi_read_array::<32>(initiator_layer2_public) },
        unsafe { ffi_read_array::<65>(initiator_signing_public_sec1) },
        unsafe { ffi_read_array::<16>(responder_device_id) },
        unsafe { ffi_read_array::<32>(responder_layer1_public) },
        unsafe { ffi_read_array::<32>(responder_layer2_public) },
        unsafe { ffi_read_array::<65>(responder_signing_public_sec1) },
    )
    else {
        return core::ptr::null_mut();
    };
    match CallHandshakeTranscript::new_with_suite(
        call_id,
        membership_epoch,
        relay_nonce,
        media_profile,
        cipher_suite,
        initiator_device_id,
        initiator_layer1_public,
        initiator_layer2_public,
        &initiator_signing_public_sec1,
        responder_device_id,
        responder_layer1_public,
        responder_layer2_public,
        &responder_signing_public_sec1,
    ) {
        Ok(transcript) => Box::into_raw(Box::new(transcript)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Construct a canonical room-scoped pairwise transcript bound to an explicit,
/// implemented call cipher suite and staged candidate epoch commitment.
/// # Safety
/// All input pointers must be readable for their documented fixed byte lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_transcript_for_room_with_suite(
    call_id: *const u8,
    membership_epoch: u64,
    relay_nonce: *const u8,
    media_profile: u16,
    cipher_suite: u16,
    room_commitment: *const u8,
    initiator_device_id: *const u8,
    initiator_layer1_public: *const u8,
    initiator_layer2_public: *const u8,
    initiator_signing_public_sec1: *const u8,
    responder_device_id: *const u8,
    responder_layer1_public: *const u8,
    responder_layer2_public: *const u8,
    responder_signing_public_sec1: *const u8,
) -> *mut CallHandshakeTranscript {
    let (
        Some(call_id),
        Some(relay_nonce),
        Some(room_commitment),
        Some(initiator_device_id),
        Some(initiator_layer1_public),
        Some(initiator_layer2_public),
        Some(initiator_signing_public_sec1),
        Some(responder_device_id),
        Some(responder_layer1_public),
        Some(responder_layer2_public),
        Some(responder_signing_public_sec1),
    ) = (
        unsafe { ffi_read_array::<16>(call_id) },
        unsafe { ffi_read_array::<32>(relay_nonce) },
        unsafe { ffi_read_array::<32>(room_commitment) },
        unsafe { ffi_read_array::<16>(initiator_device_id) },
        unsafe { ffi_read_array::<32>(initiator_layer1_public) },
        unsafe { ffi_read_array::<32>(initiator_layer2_public) },
        unsafe { ffi_read_array::<65>(initiator_signing_public_sec1) },
        unsafe { ffi_read_array::<16>(responder_device_id) },
        unsafe { ffi_read_array::<32>(responder_layer1_public) },
        unsafe { ffi_read_array::<32>(responder_layer2_public) },
        unsafe { ffi_read_array::<65>(responder_signing_public_sec1) },
    )
    else {
        return core::ptr::null_mut();
    };
    match CallHandshakeTranscript::new_with_suite(
        call_id,
        membership_epoch,
        relay_nonce,
        media_profile,
        cipher_suite,
        initiator_device_id,
        initiator_layer1_public,
        initiator_layer2_public,
        &initiator_signing_public_sec1,
        responder_device_id,
        responder_layer1_public,
        responder_layer2_public,
        &responder_signing_public_sec1,
    )
    .and_then(|transcript| transcript.for_room(room_commitment))
    {
        Ok(transcript) => Box::into_raw(Box::new(transcript)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Return the cipher suite ID bound to a transcript handle, or zero if null.
/// # Safety
/// A non-null pointer must be a live transcript handle returned by this library.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_transcript_suite(
    handle: *const CallHandshakeTranscript,
) -> u16 {
    if handle.is_null() {
        return 0;
    }
    unsafe { &*handle }.cipher_suite()
}

/// Return the cipher suite ID confirmed by an established handshake, or zero if null.
/// # Safety
/// A non-null pointer must be a live handshake handle returned by this library.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_suite(
    handle: *const EstablishedCallHandshake,
) -> u16 {
    if handle.is_null() {
        return 0;
    }
    unsafe { &*handle }.cipher_suite()
}

/// Return the canonical transcript byte length, or zero for a null handle.
/// # Safety
/// A non-null pointer must be a live transcript handle returned by this library.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_transcript_len(
    handle: *const CallHandshakeTranscript,
) -> usize {
    if handle.is_null() {
        return 0;
    }
    unsafe { &*handle }.canonical_bytes().len()
}

/// Copy canonical transcript bytes. Returns bytes written, or a negative value
/// for invalid pointers, overlapping ranges, or insufficient output capacity.
/// # Safety
/// `handle` must be live; `output` must be writable for `capacity` bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_transcript_copy(
    handle: *const CallHandshakeTranscript,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if handle.is_null() || output.is_null() {
        return -1;
    }
    let bytes = unsafe { &*handle }.canonical_bytes();
    if bytes.len() > capacity
        || ffi_ranges_overlap(
            handle.cast(),
            core::mem::size_of::<CallHandshakeTranscript>(),
            output,
            bytes.len(),
        )
    {
        return -2;
    }
    unsafe { core::slice::from_raw_parts_mut(output, bytes.len()) }.copy_from_slice(&bytes);
    bytes.len() as isize
}

/// Destroy a transcript handle.
/// # Safety
/// A non-null pointer must be a live handle returned by this library.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_transcript_free(
    handle: *mut CallHandshakeTranscript,
) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Create endpoint ephemeral X25519 key material from two independent platform
/// CSPRNG outputs. The private inputs are copied into zeroizing Rust storage.
/// # Safety
/// Both private pointers must be readable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_ephemeral_new(
    layer1_private: *const u8,
    layer2_private: *const u8,
) -> *mut CallEphemeralKeys {
    let (Some(layer1_private), Some(layer2_private)) =
        (unsafe { ffi_read_array::<32>(layer1_private) }, unsafe {
            ffi_read_array::<32>(layer2_private)
        })
    else {
        return core::ptr::null_mut();
    };
    match CallEphemeralKeys::from_private_bytes(layer1_private, layer2_private) {
        Ok(keys) => Box::into_raw(Box::new(keys)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Copy this endpoint's two public ephemeral key shares into disjoint buffers.
/// Returns one on success and zero on invalid/overlapping pointers.
/// # Safety
/// `handle` must be live and outputs writable for 32 bytes each.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_ephemeral_public(
    handle: *const CallEphemeralKeys,
    layer1_out: *mut u8,
    layer2_out: *mut u8,
) -> i32 {
    if handle.is_null()
        || layer1_out.is_null()
        || layer2_out.is_null()
        || ffi_ranges_overlap(layer1_out, 32, layer2_out, 32)
        || ffi_ranges_overlap(
            handle.cast(),
            core::mem::size_of::<CallEphemeralKeys>(),
            layer1_out,
            32,
        )
        || ffi_ranges_overlap(
            handle.cast(),
            core::mem::size_of::<CallEphemeralKeys>(),
            layer2_out,
            32,
        )
    {
        return 0;
    }
    let (layer1, layer2) = unsafe { &*handle }.public_keys();
    unsafe { core::slice::from_raw_parts_mut(layer1_out, 32) }.copy_from_slice(layer1);
    unsafe { core::slice::from_raw_parts_mut(layer2_out, 32) }.copy_from_slice(layer2);
    1
}

/// Destroy endpoint ephemeral private key material.
/// # Safety
/// A non-null pointer must be a live handle returned by this library.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_ephemeral_free(handle: *mut CallEphemeralKeys) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Verify both signatures and create endpoint-only shared/key-confirmation
/// state. Role is 0 for initiator or 1 for responder. Return null on any error.
/// # Safety
/// Handles must be live; fixed-size pointers must be readable for 16/65 bytes;
/// signature buffers must be readable for their supplied lengths (8..=72).
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_establish(
    ephemeral: *const CallEphemeralKeys,
    transcript: *const CallHandshakeTranscript,
    role: u8,
    local_device_id: *const u8,
    initiator_signing_public_sec1: *const u8,
    initiator_signature_der: *const u8,
    initiator_signature_len: usize,
    responder_signing_public_sec1: *const u8,
    responder_signature_der: *const u8,
    responder_signature_len: usize,
) -> *mut EstablishedCallHandshake {
    if ephemeral.is_null() || transcript.is_null() || role > 1 {
        return core::ptr::null_mut();
    }
    let (
        Some(local_device_id),
        Some(initiator_signing_public_sec1),
        Some(responder_signing_public_sec1),
        Some(initiator_signature_der),
        Some(responder_signature_der),
    ) = (
        unsafe { ffi_read_array::<16>(local_device_id) },
        unsafe { ffi_read_array::<65>(initiator_signing_public_sec1) },
        unsafe { ffi_read_array::<65>(responder_signing_public_sec1) },
        unsafe {
            ffi_read_bytes(
                initiator_signature_der,
                initiator_signature_len,
                SIGNATURE_MAX_BYTES,
            )
        },
        unsafe {
            ffi_read_bytes(
                responder_signature_der,
                responder_signature_len,
                SIGNATURE_MAX_BYTES,
            )
        },
    )
    else {
        return core::ptr::null_mut();
    };
    let role = if role == 0 {
        CallHandshakeRole::Initiator
    } else {
        CallHandshakeRole::Responder
    };
    match unsafe { &*ephemeral }.establish(
        role,
        &local_device_id,
        unsafe { &*transcript },
        &initiator_signing_public_sec1,
        &initiator_signature_der,
        &responder_signing_public_sec1,
        &responder_signature_der,
    ) {
        Ok(established) => Box::into_raw(Box::new(established)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Produce this endpoint's 64-byte two-layer key confirmation.
/// # Safety
/// `handle` must be live and `output` writable for 64 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_make_confirmation(
    handle: *const EstablishedCallHandshake,
    output: *mut u8,
) -> i32 {
    if handle.is_null()
        || output.is_null()
        || ffi_ranges_overlap(
            handle.cast(),
            core::mem::size_of::<EstablishedCallHandshake>(),
            output,
            64,
        )
    {
        return 0;
    }
    let confirmation = unsafe { &*handle }.make_key_confirmation();
    unsafe { core::slice::from_raw_parts_mut(output, 64) }.copy_from_slice(confirmation.as_bytes());
    1
}

/// Verify peer confirmation and atomically authorize access to media keys.
/// Returns one on valid two-layer confirmation, zero otherwise.
/// # Safety
/// `handle` must be a live mutable handle and `confirmation` readable for 64 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_verify_confirmation(
    handle: *mut EstablishedCallHandshake,
    confirmation: *const u8,
) -> i32 {
    if handle.is_null()
        || confirmation.is_null()
        || ffi_ranges_overlap(
            handle.cast(),
            core::mem::size_of::<EstablishedCallHandshake>(),
            confirmation,
            64,
        )
    {
        return 0;
    }
    let bytes: [u8; 64] = unsafe { core::slice::from_raw_parts(confirmation, 64) }
        .try_into()
        .expect("fixed-length confirmation");
    let Ok(confirmation) = CallKeyConfirmation::from_bytes(bytes) else {
        return 0;
    };
    i32::from(unsafe { &mut *handle }.verify_peer_key_confirmation(&confirmation))
}

/// Build the bound media session inside Rust after peer confirmation. Raw call
/// keys never leave shared-core memory through this API.
/// # Safety
/// `handle` must be live; device IDs must be readable for 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_media_session_new(
    handle: *const EstablishedCallHandshake,
    sender_device_id: *const u8,
    recipient_device_id: *const u8,
    direction: u8,
    media_kind: u8,
) -> *mut crate::call_media::SereinCallMediaSession {
    if handle.is_null() {
        return core::ptr::null_mut();
    }
    let (Some(sender_device_id), Some(recipient_device_id)) =
        (unsafe { ffi_read_array::<16>(sender_device_id) }, unsafe {
            ffi_read_array::<16>(recipient_device_id)
        })
    else {
        return core::ptr::null_mut();
    };
    match unsafe { &*handle }.create_media_session(
        sender_device_id,
        recipient_device_id,
        direction,
        media_kind,
    ) {
        Ok(session) => Box::into_raw(Box::new(
            crate::call_media::SereinCallMediaSession::from_session(session),
        )),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Destroy endpoint-only handshake state and zeroize secret material.
/// # Safety
/// A non-null pointer must be a live handle returned by this library.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_handshake_free(handle: *mut EstablishedCallHandshake) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    struct Fixture {
        transcript: CallHandshakeTranscript,
        initiator_keys: CallEphemeralKeys,
        responder_keys: CallEphemeralKeys,
        initiator_public: [u8; 65],
        responder_public: [u8; 65],
        initiator_signature: Vec<u8>,
        responder_signature: Vec<u8>,
    }

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
    }

    fn fixture() -> Fixture {
        fixture_with_profile(1)
    }

    fn fixture_with_profile(media_profile: u16) -> Fixture {
        let initiator_signing = signing_key(0x31);
        let responder_signing = signing_key(0x52);
        let initiator_public: [u8; 65] = initiator_signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap();
        let responder_public: [u8; 65] = responder_signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap();
        let initiator_keys = CallEphemeralKeys::from_private_bytes([0x11; 32], [0x22; 32]).unwrap();
        let responder_keys = CallEphemeralKeys::from_private_bytes([0x33; 32], [0x44; 32]).unwrap();
        let (i1, i2) = initiator_keys.public_keys();
        let (r1, r2) = responder_keys.public_keys();
        let transcript = CallHandshakeTranscript::new(
            [0x01; 16],
            1,
            [0x02; 32],
            media_profile,
            [0x03; 16],
            *i1,
            *i2,
            &initiator_public,
            [0x04; 16],
            *r1,
            *r2,
            &responder_public,
        )
        .unwrap();
        let bytes = transcript.canonical_bytes();
        let initiator_signature: p256::ecdsa::DerSignature = initiator_signing.sign(&bytes);
        let responder_signature: p256::ecdsa::DerSignature = responder_signing.sign(&bytes);
        Fixture {
            transcript,
            initiator_keys,
            responder_keys,
            initiator_public,
            responder_public,
            initiator_signature: initiator_signature.as_bytes().to_vec(),
            responder_signature: responder_signature.as_bytes().to_vec(),
        }
    }

    fn establish_both(f: &Fixture) -> (EstablishedCallHandshake, EstablishedCallHandshake) {
        let initiator = f
            .initiator_keys
            .establish(
                CallHandshakeRole::Initiator,
                f.transcript.initiator_device_id(),
                &f.transcript,
                &f.initiator_public,
                &f.initiator_signature,
                &f.responder_public,
                &f.responder_signature,
            )
            .unwrap();
        let responder = f
            .responder_keys
            .establish(
                CallHandshakeRole::Responder,
                f.transcript.responder_device_id(),
                &f.transcript,
                &f.initiator_public,
                &f.initiator_signature,
                &f.responder_public,
                &f.responder_signature,
            )
            .unwrap();
        (initiator, responder)
    }

    #[test]
    fn both_endpoints_verify_signed_transcript_and_derive_matching_independent_media_keys() {
        let f = fixture();
        let (mut initiator, mut responder) = establish_both(&f);
        assert_eq!(
            initiator
                .create_media_session([0x03; 16], [0x04; 16], 0, 1)
                .err(),
            Some(CallHandshakeError::KeyConfirmationRequired)
        );
        let initiator_confirm = initiator.make_key_confirmation();
        let responder_confirm = responder.make_key_confirmation();
        assert!(initiator.verify_peer_key_confirmation(&responder_confirm));
        assert!(responder.verify_peer_key_confirmation(&initiator_confirm));
        assert_eq!(
            initiator
                .create_media_session([0x99; 16], [0x04; 16], 0, 1)
                .err(),
            Some(CallHandshakeError::IdentityMismatch)
        );
        let mut sender = initiator
            .create_media_session([0x03; 16], [0x04; 16], 0, 1)
            .unwrap();
        assert_eq!(
            initiator
                .create_media_session([0x03; 16], [0x04; 16], 0, 1)
                .err(),
            Some(CallHandshakeError::MediaSessionAlreadyCreated)
        );
        let mut receiver = responder
            .create_media_session([0x03; 16], [0x04; 16], 0, 1)
            .unwrap();
        let wire = sender.encrypt(b"authenticated setup gates media").unwrap();
        assert_eq!(
            receiver.decrypt(&wire).unwrap(),
            b"authenticated setup gates media"
        );
        assert_ne!(initiator.media_keys.layer1(), initiator.media_keys.layer2());
    }

    #[test]
    fn sender_key_envelopes_require_confirmed_room_pair_and_exact_commitment() {
        use crate::call_room_keys::RoomSenderKeys;
        let keys = RoomSenderKeys::from_bytes([0x81; 32], [0x82; 32]).unwrap();
        let commitment = [0x91; 32];
        let (_, legacy, _) = confirmed(1);
        assert_eq!(
            legacy
                .seal_room_sender_keys(&keys, 1, &commitment, [1; 12], [2; 12])
                .err(),
            Some(CallHandshakeError::InvalidInput)
        );
        let mut f = fixture();
        f.transcript = f.transcript.for_room(commitment).unwrap();
        let canonical = f.transcript.canonical_bytes();
        assert!(canonical.starts_with(ROOM_TRANSCRIPT_DOMAIN));
        assert!(canonical.ends_with(&commitment));
        let a: Signature = signing_key(0x31).sign(&canonical);
        let b: Signature = signing_key(0x52).sign(&canonical);
        f.initiator_signature = a.to_der().as_bytes().to_vec();
        f.responder_signature = b.to_der().as_bytes().to_vec();
        let (mut initiator, mut responder) = establish_both(&f);
        let seal = |handshake: &EstablishedCallHandshake, epoch, digest: &[u8; 32]| {
            handshake.seal_room_sender_keys(&keys, epoch, digest, [1; 12], [2; 12])
        };
        assert_eq!(
            seal(&initiator, 1, &commitment).err(),
            Some(CallHandshakeError::KeyConfirmationRequired)
        );
        let first = initiator.make_key_confirmation();
        let second = responder.make_key_confirmation();
        assert!(initiator.verify_peer_key_confirmation(&second));
        let envelope = seal(&initiator, 1, &commitment).unwrap();
        assert_eq!(
            responder
                .open_room_sender_keys(&envelope, 1, &commitment)
                .err(),
            Some(CallHandshakeError::KeyConfirmationRequired)
        );
        assert!(responder.verify_peer_key_confirmation(&first));
        assert!(responder
            .open_room_sender_keys(&envelope, 1, &commitment)
            .unwrap()
            .same_as(&keys));
        assert!(initiator
            .open_room_sender_keys(&envelope, 1, &commitment)
            .is_err());
        assert!(responder
            .open_room_sender_keys(&envelope, 2, &commitment)
            .is_err());
        assert!(responder
            .open_room_sender_keys(&envelope, 1, &[0x92; 32])
            .is_err());
        assert_eq!(
            seal(&initiator, 1, &commitment).err(),
            Some(CallHandshakeError::MediaSessionAlreadyCreated)
        );
        assert_eq!(
            responder
                .open_room_sender_keys(&envelope, 1, &commitment)
                .err(),
            Some(CallHandshakeError::MediaSessionAlreadyCreated)
        );
        assert!(seal(&initiator, 2, &commitment).is_err());
        assert!(initiator
            .create_media_session([0x03; 16], [0x04; 16], 0, 1)
            .is_err());
    }

    fn confirmed(profile: u16) -> (Fixture, EstablishedCallHandshake, EstablishedCallHandshake) {
        let f = fixture_with_profile(profile);
        let (mut initiator, mut responder) = establish_both(&f);
        let a = initiator.make_key_confirmation();
        let b = responder.make_key_confirmation();
        assert!(initiator.verify_peer_key_confirmation(&b));
        assert!(responder.verify_peer_key_confirmation(&a));
        (f, initiator, responder)
    }

    #[test]
    fn packed_video_profile_versions_the_transcript_and_gates_video_sessions() {
        let version_at = TRANSCRIPT_DOMAIN.len();
        let (audio_only, initiator, _) = confirmed(1);
        assert_eq!(
            &audio_only.transcript.canonical_bytes()[version_at..version_at + 2],
            &[0, 1]
        );
        assert_eq!(audio_only.transcript.video_profile(), 0);
        assert_eq!(
            initiator
                .create_media_session([0x03; 16], [0x04; 16], 0, 2)
                .err(),
            Some(CallHandshakeError::InvalidInput)
        );

        let packed = crate::call_profile::pack_call_media_profiles(2, 2).unwrap();
        let (video, initiator, responder) = confirmed(packed);
        let canonical = video.transcript.canonical_bytes();
        assert!(canonical.starts_with(VIDEO_TRANSCRIPT_DOMAIN));
        assert_eq!(&canonical[VIDEO_TRANSCRIPT_DOMAIN.len()..][..2], &[0, 2]);
        assert_eq!(
            (
                video.transcript.audio_profile(),
                video.transcript.video_profile()
            ),
            (2, 2)
        );
        assert_ne!(
            video.transcript.hash(),
            fixture_with_profile(2).transcript.hash()
        );
        let mut sender = initiator
            .create_media_session([0x03; 16], [0x04; 16], 0, 2)
            .unwrap();
        let mut receiver = responder
            .create_media_session([0x03; 16], [0x04; 16], 0, 2)
            .unwrap();
        assert_eq!(sender.context().codec_profile, 2);
        assert_eq!(receiver.context().codec_profile, 2);
        let wire = sender.encrypt(b"opaque video payload").unwrap();
        assert_eq!(receiver.decrypt(&wire).unwrap(), b"opaque video payload");

        let vp8_pcm = crate::call_profile::pack_call_media_profiles(2, 1).unwrap();
        let (vp8, initiator, _) = confirmed(vp8_pcm);
        let audio = initiator
            .create_media_session([0x03; 16], [0x04; 16], 0, 1)
            .unwrap();
        let video_session = initiator
            .create_media_session([0x03; 16], [0x04; 16], 0, 2)
            .unwrap();
        assert_eq!(audio.context().codec_profile, 2);
        assert_eq!(video_session.context().codec_profile, 1);
        assert_ne!(vp8.transcript.hash(), video.transcript.hash());
        assert_eq!(
            vp8.transcript.verify_signatures(
                &video.initiator_public,
                &video.initiator_signature,
                &video.responder_public,
                &video.responder_signature,
            ),
            Err(CallHandshakeError::InvalidSignature)
        );

        // Non-canonical packed values are rejected before any signature is made.
        let k = CallEphemeralKeys::from_private_bytes([0x11; 32], [0x22; 32]).unwrap();
        let r = CallEphemeralKeys::from_private_bytes([0x33; 32], [0x44; 32]).unwrap();
        for bad in [0, 3, 0x0300, 0x0301, 0x0100] {
            assert!(
                CallHandshakeTranscript::new(
                    [0x01; 16],
                    1,
                    [0x02; 32],
                    bad,
                    [0x03; 16],
                    *k.public_keys().0,
                    *k.public_keys().1,
                    &video.initiator_public,
                    [0x04; 16],
                    *r.public_keys().0,
                    *r.public_keys().1,
                    &video.responder_public,
                )
                .is_err(),
                "profile {bad:#06x}"
            );
        }
    }

    #[test]
    fn key_confirmation_is_two_layer_role_and_transcript_bound() {
        let f = fixture();
        let (mut initiator, mut responder) = establish_both(&f);
        let initiator_confirm = initiator.make_key_confirmation();
        let responder_confirm = responder.make_key_confirmation();
        assert!(initiator.verify_peer_key_confirmation(&responder_confirm));
        assert!(responder.verify_peer_key_confirmation(&initiator_confirm));
        assert!(!initiator.verify_peer_key_confirmation(&initiator_confirm));
        let mut corrupted = *responder_confirm.as_bytes();
        corrupted[47] ^= 1;
        let corrupted = CallKeyConfirmation::from_bytes(corrupted).unwrap();
        assert!(!initiator.verify_peer_key_confirmation(&corrupted));
    }

    #[test]
    fn signature_tampering_and_signer_substitution_fail_closed() {
        let f = fixture();
        let mut signature = f.responder_signature.clone();
        let last = signature.len() - 1;
        signature[last] ^= 1;
        assert_eq!(
            f.transcript.verify_signatures(
                &f.initiator_public,
                &f.initiator_signature,
                &f.responder_public,
                &signature
            ),
            Err(CallHandshakeError::InvalidSignature),
        );
        let attacker = signing_key(0x63);
        let attacker_public = attacker.verifying_key().to_encoded_point(false);
        assert_eq!(
            f.transcript.verify_signatures(
                &f.initiator_public,
                &f.initiator_signature,
                attacker_public.as_bytes(),
                &f.responder_signature
            ),
            Err(CallHandshakeError::IdentityMismatch),
        );
    }

    #[test]
    fn local_device_and_ephemeral_pair_must_match_the_signed_transcript() {
        let f = fixture();
        assert_eq!(
            f.initiator_keys
                .establish(
                    CallHandshakeRole::Initiator,
                    f.transcript.responder_device_id(),
                    &f.transcript,
                    &f.initiator_public,
                    &f.initiator_signature,
                    &f.responder_public,
                    &f.responder_signature
                )
                .err(),
            Some(CallHandshakeError::IdentityMismatch),
        );
        let substituted = CallEphemeralKeys::from_private_bytes([0x65; 32], [0x76; 32]).unwrap();
        assert_eq!(
            substituted
                .establish(
                    CallHandshakeRole::Initiator,
                    f.transcript.initiator_device_id(),
                    &f.transcript,
                    &f.initiator_public,
                    &f.initiator_signature,
                    &f.responder_public,
                    &f.responder_signature
                )
                .err(),
            Some(CallHandshakeError::IdentityMismatch),
        );
    }

    #[test]
    fn c_abi_handshake_gates_media_session_creation_on_both_key_confirmations() {
        let f = fixture();
        let init_private1 = *f.initiator_keys.layer1_private;
        let init_private2 = *f.initiator_keys.layer2_private;
        let resp_private1 = *f.responder_keys.layer1_private;
        let resp_private2 = *f.responder_keys.layer2_private;
        let transcript = unsafe {
            serein_core_call_handshake_transcript_new(
                f.transcript.call_id.as_ptr(),
                f.transcript.membership_epoch,
                f.transcript.relay_nonce.as_ptr(),
                f.transcript.media_profile,
                f.transcript.initiator_device_id.as_ptr(),
                f.transcript.initiator_layer1_public.as_ptr(),
                f.transcript.initiator_layer2_public.as_ptr(),
                f.initiator_public.as_ptr(),
                f.transcript.responder_device_id.as_ptr(),
                f.transcript.responder_layer1_public.as_ptr(),
                f.transcript.responder_layer2_public.as_ptr(),
                f.responder_public.as_ptr(),
            )
        };
        assert!(!transcript.is_null());
        let transcript_len = unsafe { serein_core_call_handshake_transcript_len(transcript) };
        assert_eq!(transcript_len, f.transcript.canonical_bytes().len());
        let mut transcript_bytes = vec![0; transcript_len];
        assert_eq!(
            unsafe {
                serein_core_call_handshake_transcript_copy(
                    transcript,
                    transcript_bytes.as_mut_ptr(),
                    transcript_bytes.len(),
                )
            },
            transcript_len as isize
        );
        assert_eq!(transcript_bytes, f.transcript.canonical_bytes());
        assert_eq!(
            unsafe {
                serein_core_call_handshake_transcript_copy(
                    transcript,
                    transcript_bytes.as_mut_ptr(),
                    1,
                )
            },
            -2
        );

        let initiator_ephemeral = unsafe {
            serein_core_call_handshake_ephemeral_new(init_private1.as_ptr(), init_private2.as_ptr())
        };
        let responder_ephemeral = unsafe {
            serein_core_call_handshake_ephemeral_new(resp_private1.as_ptr(), resp_private2.as_ptr())
        };
        assert!(!initiator_ephemeral.is_null() && !responder_ephemeral.is_null());
        let initiator = unsafe {
            serein_core_call_handshake_establish(
                initiator_ephemeral,
                transcript,
                0,
                f.transcript.initiator_device_id.as_ptr(),
                f.initiator_public.as_ptr(),
                f.initiator_signature.as_ptr(),
                f.initiator_signature.len(),
                f.responder_public.as_ptr(),
                f.responder_signature.as_ptr(),
                f.responder_signature.len(),
            )
        };
        let responder = unsafe {
            serein_core_call_handshake_establish(
                responder_ephemeral,
                transcript,
                1,
                f.transcript.responder_device_id.as_ptr(),
                f.initiator_public.as_ptr(),
                f.initiator_signature.as_ptr(),
                f.initiator_signature.len(),
                f.responder_public.as_ptr(),
                f.responder_signature.as_ptr(),
                f.responder_signature.len(),
            )
        };
        assert!(!initiator.is_null() && !responder.is_null());
        assert!(unsafe {
            serein_core_call_handshake_media_session_new(
                initiator,
                f.transcript.initiator_device_id.as_ptr(),
                f.transcript.responder_device_id.as_ptr(),
                0,
                crate::call_media::MediaKind::Audio as u8,
            )
        }
        .is_null());
        let mut initiator_confirm = [0; 64];
        let mut responder_confirm = [0; 64];
        assert_eq!(
            unsafe {
                serein_core_call_handshake_make_confirmation(
                    initiator,
                    initiator_confirm.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_handshake_make_confirmation(
                    responder,
                    responder_confirm.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_handshake_verify_confirmation(
                    initiator,
                    responder_confirm.as_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_handshake_verify_confirmation(
                    responder,
                    initiator_confirm.as_ptr(),
                )
            },
            1
        );
        let initiator_media = unsafe {
            serein_core_call_handshake_media_session_new(
                initiator,
                f.transcript.initiator_device_id.as_ptr(),
                f.transcript.responder_device_id.as_ptr(),
                0,
                crate::call_media::MediaKind::Audio as u8,
            )
        };
        let responder_media = unsafe {
            serein_core_call_handshake_media_session_new(
                responder,
                f.transcript.initiator_device_id.as_ptr(),
                f.transcript.responder_device_id.as_ptr(),
                0,
                crate::call_media::MediaKind::Audio as u8,
            )
        };
        assert!(!initiator_media.is_null() && !responder_media.is_null());
        let frame = b"C ABI confirmed call media";
        let mut wire = vec![0; frame.len() + crate::call_media::CALL_MEDIA_HEADER_LEN + 32];
        let wire_len = unsafe {
            crate::call_media::serein_core_call_media_encrypt(
                initiator_media,
                frame.as_ptr(),
                frame.len(),
                wire.as_mut_ptr(),
                wire.len(),
            )
        };
        assert!(wire_len > 0);
        let mut plaintext = vec![0; frame.len()];
        let clear_len = unsafe {
            crate::call_media::serein_core_call_media_decrypt(
                responder_media,
                wire.as_ptr(),
                wire_len as usize,
                plaintext.as_mut_ptr(),
                plaintext.len(),
            )
        };
        assert_eq!(clear_len, frame.len() as isize);
        assert_eq!(&plaintext, frame);
        unsafe {
            crate::call_media::serein_core_call_media_free(initiator_media);
            crate::call_media::serein_core_call_media_free(responder_media);
        }
        unsafe {
            serein_core_call_handshake_free(initiator);
            serein_core_call_handshake_free(responder);
            serein_core_call_handshake_ephemeral_free(initiator_ephemeral);
            serein_core_call_handshake_ephemeral_free(responder_ephemeral);
            serein_core_call_handshake_transcript_free(transcript);
        }
    }

    #[test]
    fn rejects_zero_reused_invalid_and_cross_role_ephemeral_public_keys() {
        assert_eq!(
            CallEphemeralKeys::from_private_bytes([0; 32], [0x11; 32]).err(),
            Some(CallHandshakeError::InvalidInput)
        );
        assert_eq!(
            CallEphemeralKeys::from_private_bytes([0x11; 32], [0x11; 32]).err(),
            Some(CallHandshakeError::InvalidInput)
        );
        let f = fixture();
        let (i1, i2) = f.initiator_keys.public_keys();
        let (r1, _) = f.responder_keys.public_keys();
        assert_eq!(
            CallHandshakeTranscript::new(
                [0x01; 16],
                1,
                [0x02; 32],
                1,
                [0x03; 16],
                *i1,
                *i2,
                &f.initiator_public,
                [0x04; 16],
                *r1,
                [0x55; 32],
                &f.initiator_public,
            )
            .err(),
            Some(CallHandshakeError::InvalidInput)
        );
        assert_eq!(
            CallHandshakeTranscript::new(
                [0x01; 16],
                1,
                [0x02; 32],
                1,
                [0x03; 16],
                *i1,
                *i2,
                &f.initiator_public,
                [0x04; 16],
                *r1,
                *i1,
                &f.responder_public
            )
            .err(),
            Some(CallHandshakeError::InvalidInput)
        );
        assert_eq!(
            CallHandshakeTranscript::new(
                [0; 16],
                1,
                [0x02; 32],
                1,
                [0x03; 16],
                *i1,
                *i2,
                &f.initiator_public,
                [0x04; 16],
                *r1,
                *i2,
                &f.responder_public
            )
            .err(),
            Some(CallHandshakeError::InvalidInput)
        );
    }

    #[test]
    fn transcript_suite_binding_separates_v1_and_v2_and_rejects_unknown_suites() {
        let f = fixture();
        let (i1, i2) = f.initiator_keys.public_keys();
        let (r1, r2) = f.responder_keys.public_keys();
        let legacy = CallHandshakeTranscript::new(
            [0x01; 16],
            1,
            [0x02; 32],
            1,
            [0x03; 16],
            *i1,
            *i2,
            &f.initiator_public,
            [0x04; 16],
            *r1,
            *r2,
            &f.responder_public,
        )
        .unwrap();
        let explicit_v1 = CallHandshakeTranscript::new_with_suite(
            [0x01; 16],
            1,
            [0x02; 32],
            1,
            CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            [0x03; 16],
            *i1,
            *i2,
            &f.initiator_public,
            [0x04; 16],
            *r1,
            *r2,
            &f.responder_public,
        )
        .unwrap();
        let suite_v2 = CallHandshakeTranscript::new_with_suite(
            [0x01; 16],
            1,
            [0x02; 32],
            1,
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            [0x03; 16],
            *i1,
            *i2,
            &f.initiator_public,
            [0x04; 16],
            *r1,
            *r2,
            &f.responder_public,
        )
        .unwrap();
        assert_eq!(legacy.cipher_suite(), CALL_SUITE_LEGACY_V1_AES256GCM_DUAL);
        assert_eq!(explicit_v1.canonical_bytes(), legacy.canonical_bytes());
        assert!(legacy.canonical_bytes().starts_with(TRANSCRIPT_DOMAIN));
        assert_eq!(
            suite_v2.cipher_suite(),
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305
        );
        assert!(suite_v2.canonical_bytes().starts_with(SUITE_TRANSCRIPT_DOMAIN));
        assert_ne!(suite_v2.canonical_bytes(), legacy.canonical_bytes());

        // Unknown suite IDs must fail closed.
        assert_eq!(
            CallHandshakeTranscript::new_with_suite(
                [0x01; 16],
                1,
                [0x02; 32],
                1,
                99,
                [0x03; 16],
                *i1,
                *i2,
                &f.initiator_public,
                [0x04; 16],
                *r1,
                *r2,
                &f.responder_public,
            )
            .err(),
            Some(CallHandshakeError::UnsupportedSuite)
        );
    }

    #[test]
    fn ffi_suite_constructors_accept_v1_and_v2_and_reject_unknown_suites() {
        let f = fixture();
        let (i1, i2) = f.initiator_keys.public_keys();
        let (r1, r2) = f.responder_keys.public_keys();
        let call = [0x01_u8; 16];
        let nonce = [0x02_u8; 32];
        let init_id = [0x03_u8; 16];
        let resp_id = [0x04_u8; 16];
        let room = [0x09_u8; 32];

        for accepted in [
            CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
        ] {
            let ok = unsafe {
                serein_core_call_handshake_transcript_new_with_suite(
                    call.as_ptr(),
                    1,
                    nonce.as_ptr(),
                    1,
                    accepted,
                    init_id.as_ptr(),
                    i1.as_ptr(),
                    i2.as_ptr(),
                    f.initiator_public.as_ptr(),
                    resp_id.as_ptr(),
                    r1.as_ptr(),
                    r2.as_ptr(),
                    f.responder_public.as_ptr(),
                )
            };
            assert!(!ok.is_null());
            assert_eq!(
                unsafe { serein_core_call_handshake_transcript_suite(ok) },
                accepted
            );
            unsafe { serein_core_call_handshake_transcript_free(ok) };

            let room_ok = unsafe {
                serein_core_call_handshake_transcript_for_room_with_suite(
                    call.as_ptr(),
                    1,
                    nonce.as_ptr(),
                    1,
                    accepted,
                    room.as_ptr(),
                    init_id.as_ptr(),
                    i1.as_ptr(),
                    i2.as_ptr(),
                    f.initiator_public.as_ptr(),
                    resp_id.as_ptr(),
                    r1.as_ptr(),
                    r2.as_ptr(),
                    f.responder_public.as_ptr(),
                )
            };
            assert!(!room_ok.is_null());
            assert_eq!(
                unsafe { serein_core_call_handshake_transcript_suite(room_ok) },
                accepted
            );
            unsafe { serein_core_call_handshake_transcript_free(room_ok) };
        }

        let two_party = unsafe {
            serein_core_call_handshake_transcript_new_with_suite(
                call.as_ptr(),
                1,
                nonce.as_ptr(),
                1,
                99,
                init_id.as_ptr(),
                i1.as_ptr(),
                i2.as_ptr(),
                f.initiator_public.as_ptr(),
                resp_id.as_ptr(),
                r1.as_ptr(),
                r2.as_ptr(),
                f.responder_public.as_ptr(),
            )
        };
        assert!(two_party.is_null());
        let room_handle = unsafe {
            serein_core_call_handshake_transcript_for_room_with_suite(
                call.as_ptr(),
                1,
                nonce.as_ptr(),
                1,
                99,
                room.as_ptr(),
                init_id.as_ptr(),
                i1.as_ptr(),
                i2.as_ptr(),
                f.initiator_public.as_ptr(),
                resp_id.as_ptr(),
                r1.as_ptr(),
                r2.as_ptr(),
                f.responder_public.as_ptr(),
            )
        };
        assert!(room_handle.is_null());
    }
}
