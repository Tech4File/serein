//! Group media framing for endpoint **sender keys**.
//!
//! One sender encrypts each already-encoded frame once with its own two epoch layer
//! keys, signs it with its pinned P-256 device key, and the hub forwards that single
//! ciphertext to every member. Every member holds the sender's two symmetric keys, so
//! the signature is what makes a frame attributable: it proves the frame came from the
//! device that owns the sender keys for this epoch, not from another member replaying
//! or forging one.
//!
//! The group frame header is deliberately different from the 1:1 `SCMF` header: it has
//! no recipient field, and instead binds the epoch and the roster digest so traffic
//! from a different membership can never be accepted as current. The header is
//! authenticated as AEAD associated data inside both layers and again by the outer
//! signature.
//!
//! This is a primitive. It does not implement hub fan-out, epoch commit barriers,
//! signaling or client runtime integration.

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use p256::ecdsa::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

use crate::call_media::{CallMediaError, ReplayWindow};
use crate::call_room_keys::{sign_group_frame, verify_group_frame, RoomKeyError, RoomSenderKeys};

/// Version byte of the group frame header.
pub const ROOM_FRAME_HEADER_VERSION: u8 = 1;
/// Group-frame header version for suite v2 (AES-256-GCM + ChaCha20-Poly1305).
/// Accepted only by suite v2 room sessions; rejected with
/// [`RoomMediaError::UnsupportedSuite`] by legacy suite v1 sessions.
pub const ROOM_FRAME_HEADER_SUITE_V2_VERSION: u8 = 2;
/// Fixed header: version, kind, profile, call, epoch, roster, sender, sequence, length.
pub const ROOM_FRAME_HEADER_BYTES: usize = 1 + 1 + 2 + 16 + 8 + 32 + 16 + 8 + 4;
/// AES-GCM tag per layer.
pub const ROOM_FRAME_TAG_BYTES: usize = 16;
/// Absolute video plaintext cap; audio has its own smaller bound.
pub const ROOM_FRAME_MAX_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024
    - ROOM_FRAME_HEADER_BYTES
    - 2 * ROOM_FRAME_TAG_BYTES
    - crate::call_room_keys::ROOM_FRAME_PREFIX_BYTES
    - crate::call_room_keys::ROOM_SIGNATURE_MAX_BYTES;

const SENDER_LAYER1: &[u8] = b"Serein/call-room-media/v1/sender-layer1\0";
const SENDER_LAYER2: &[u8] = b"Serein/call-room-media/v1/sender-layer2\0";
const V2_SENDER_LAYER1: &[u8] = b"Serein/call-room-media/v2/sender-layer1-aes256gcm\0";
const V2_SENDER_LAYER2: &[u8] = b"Serein/call-room-media/v2/sender-layer2-chacha20poly1305\0";
const LAYER1_AAD: &[u8] = b"Serein/call-room-frame/v1/layer1\0";
const LAYER2_AAD: &[u8] = b"Serein/call-room-frame/v1/layer2\0";
const V2_LAYER1_AAD: &[u8] = b"Serein/call-room-frame/v2/layer1-aes256gcm\0";
const V2_LAYER2_AAD: &[u8] = b"Serein/call-room-frame/v2/layer2-chacha20poly1305\0";

fn room_header_version(suite_id: u16) -> u8 {
    if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
        ROOM_FRAME_HEADER_SUITE_V2_VERSION
    } else {
        ROOM_FRAME_HEADER_VERSION
    }
}

fn room_layer_labels(suite_id: u16) -> (&'static [u8], &'static [u8]) {
    if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
        (V2_SENDER_LAYER1, V2_SENDER_LAYER2)
    } else {
        (SENDER_LAYER1, SENDER_LAYER2)
    }
}

fn room_aad_labels(suite_id: u16) -> (&'static [u8], &'static [u8]) {
    if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
        (V2_LAYER1_AAD, V2_LAYER2_AAD)
    } else {
        (LAYER1_AAD, LAYER2_AAD)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoomMediaError {
    /// The call, epoch, roster, sender, kind or profile is unusable.
    InvalidContext,
    /// The encrypted frame is truncated, mislabelled, or outside buffer bounds.
    InvalidFrame,
    /// The frame belongs to another call, epoch, roster, sender, kind or profile.
    WrongRoomContext,
    /// A layer tag failed to verify.
    AuthenticationFailed,
    /// The frame was replayed or is older than the bounded replay window.
    ReplayOrTooOld,
    /// The frame plaintext exceeds the negotiated bound.
    FrameTooLarge,
    /// The sender's signature did not verify against its pinned device key.
    InvalidSignature,
    /// Sequence space for this sender key is exhausted.
    SequenceExhausted,
    /// Frame or runtime requests an unsupported or unimplemented call cipher suite.
    UnsupportedSuite,
}

impl core::fmt::Display for RoomMediaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidContext => f.write_str("invalid call-room media context"),
            Self::InvalidFrame => f.write_str("invalid call-room media frame"),
            Self::WrongRoomContext => f.write_str("call-room media frame belongs to another room"),
            Self::AuthenticationFailed => f.write_str("call-room media authentication failed"),
            Self::ReplayOrTooOld => f.write_str("call-room media frame is replayed or too old"),
            Self::FrameTooLarge => f.write_str("call-room media frame exceeds its bound"),
            Self::InvalidSignature => f.write_str("call-room media sender signature failed"),
            Self::SequenceExhausted => f.write_str("call-room media sequence space exhausted"),
            Self::UnsupportedSuite => {
                f.write_str("unsupported or unimplemented call-room cipher suite")
            }
        }
    }
}

impl std::error::Error for RoomMediaError {}

impl From<RoomKeyError> for RoomMediaError {
    fn from(error: RoomKeyError) -> Self {
        match error {
            RoomKeyError::InvalidSignature => Self::InvalidSignature,
            RoomKeyError::InvalidInput => Self::InvalidContext,
            RoomKeyError::UnsupportedSuite => Self::UnsupportedSuite,
            _ => Self::InvalidFrame,
        }
    }
}

/// Immutable description of one sender's media in one room epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoomMediaContext {
    pub call_id: [u8; 16],
    pub membership_epoch: u64,
    pub roster_digest: [u8; 32],
    pub sender_device_id: [u8; 16],
    /// 1 = audio, 2 = video; matches [`crate::call_media::MediaKind`].
    pub media_kind: u8,
    pub codec_profile: u16,
}

impl RoomMediaContext {
    fn validate(self) -> Result<Self, RoomMediaError> {
        if is_zero(&self.call_id)
            || self.membership_epoch == 0
            || is_zero(&self.roster_digest)
            || is_zero(&self.sender_device_id)
            || !matches!(self.media_kind, 1 | 2)
            || !matches!(self.codec_profile, 1 | 2)
        {
            return Err(RoomMediaError::InvalidContext);
        }
        Ok(self)
    }

    /// Bytes authenticated inside the group frame header.
    fn header(
        &self,
        header_version: u8,
        sequence: u64,
        plaintext_len: usize,
    ) -> [u8; ROOM_FRAME_HEADER_BYTES] {
        let mut out = [0_u8; ROOM_FRAME_HEADER_BYTES];
        out[0] = header_version;
        out[1] = self.media_kind;
        out[2..4].copy_from_slice(&self.codec_profile.to_be_bytes());
        out[4..20].copy_from_slice(&self.call_id);
        out[20..28].copy_from_slice(&self.membership_epoch.to_be_bytes());
        out[28..60].copy_from_slice(&self.roster_digest);
        out[60..76].copy_from_slice(&self.sender_device_id);
        out[76..84].copy_from_slice(&sequence.to_be_bytes());
        out[84..88].copy_from_slice(&(plaintext_len as u32).to_be_bytes());
        out
    }
}

struct RoomLayerKey {
    key: Zeroizing<[u8; 32]>,
    nonce_prefix: [u8; 4],
}

fn derive_layer(
    secret: &[u8; 32],
    context: &RoomMediaContext,
    label: &[u8],
) -> Result<RoomLayerKey, RoomMediaError> {
    let hkdf = Hkdf::<Sha256>::new(Some(&context.roster_digest), secret);
    let mut info = Vec::with_capacity(label.len() + 16 + 8 + 32 + 16 + 1 + 2);
    info.extend_from_slice(label);
    info.extend_from_slice(&context.call_id);
    info.extend_from_slice(&context.membership_epoch.to_be_bytes());
    info.extend_from_slice(&context.sender_device_id);
    info.push(context.media_kind);
    info.extend_from_slice(&context.codec_profile.to_be_bytes());
    let mut material = Zeroizing::new([0_u8; 36]);
    hkdf.expand(&info, material.as_mut())
        .map_err(|_| RoomMediaError::InvalidContext)?;
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&material[..32]);
    let mut nonce_prefix = [0_u8; 4];
    nonce_prefix.copy_from_slice(&material[32..]);
    Ok(RoomLayerKey { key, nonce_prefix })
}

fn nonce(key: &RoomLayerKey, sequence: u64) -> [u8; 12] {
    let mut out = [0_u8; 12];
    out[..4].copy_from_slice(&key.nonce_prefix);
    out[4..].copy_from_slice(&sequence.to_be_bytes());
    out
}

fn aad(label: &[u8], header: &[u8; ROOM_FRAME_HEADER_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + header.len());
    out.extend_from_slice(label);
    out.extend_from_slice(header);
    out
}

fn max_plaintext(kind: u8) -> usize {
    if kind == 1 {
        crate::call_media::CALL_MEDIA_MAX_AUDIO_FRAME_BYTES
    } else {
        ROOM_FRAME_MAX_PLAINTEXT_BYTES
    }
}

/// Sending side for one media kind in one room epoch.
pub struct RoomMediaSender {
    suite: u16,
    context: RoomMediaContext,
    layer1: RoomLayerKey,
    layer2: RoomLayerKey,
    next_sequence: u64,
}

impl RoomMediaSender {
    pub fn new(keys: &RoomSenderKeys, context: RoomMediaContext) -> Result<Self, RoomMediaError> {
        Self::new_for_suite(
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            keys,
            context,
        )
    }

    pub fn new_for_suite(
        suite_id: u16,
        keys: &RoomSenderKeys,
        context: RoomMediaContext,
    ) -> Result<Self, RoomMediaError> {
        crate::call_suite::require_implemented(suite_id)
            .map_err(|_| RoomMediaError::UnsupportedSuite)?;
        let context = context.validate()?;
        let (layer1_label, layer2_label) = room_layer_labels(suite_id);
        let layer1 = derive_layer(keys.layer1(), &context, layer1_label)?;
        let layer2 = derive_layer(keys.layer2(), &context, layer2_label)?;
        if !keys.claim_sender_track(context.media_kind, context.codec_profile) {
            return Err(RoomMediaError::InvalidContext);
        }
        Ok(Self {
            suite: suite_id,
            context,
            layer1,
            layer2,
            next_sequence: 0,
        })
    }

    pub fn suite(&self) -> u16 {
        self.suite
    }

    pub fn context(&self) -> RoomMediaContext {
        self.context
    }

    /// Next sequence owned by this live sender. Not proof of epoch readiness.
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Encrypt once and sign once. The returned bytes are the only payload a hub
    /// should forward, unchanged, to every authorized member.
    pub fn seal(
        &mut self,
        plaintext: &[u8],
        signing_key: &SigningKey,
    ) -> Result<Vec<u8>, RoomMediaError> {
        if plaintext.is_empty() || plaintext.len() > max_plaintext(self.context.media_kind) {
            return Err(RoomMediaError::FrameTooLarge);
        }
        let sequence = self.next_sequence;
        // Burn the nonce before encryption. An abandoned or failed send must
        // never allow a later plaintext to reuse the same key and sequence.
        self.next_sequence = sequence
            .checked_add(1)
            .ok_or(RoomMediaError::SequenceExhausted)?;
        let header = self
            .context
            .header(room_header_version(self.suite), sequence, plaintext.len());
        let (layer1_label, layer2_label) = room_aad_labels(self.suite);
        let layer1_aad = aad(layer1_label, &header);
        let layer2_aad = aad(layer2_label, &header);
        let inner = Zeroizing::new(
            Aes256Gcm::new_from_slice(&self.layer1.key[..])
                .map_err(|_| RoomMediaError::InvalidContext)?
                .encrypt(
                    &nonce(&self.layer1, sequence).into(),
                    Payload {
                        msg: plaintext,
                        aad: &layer1_aad,
                    },
                )
                .map_err(|_| RoomMediaError::AuthenticationFailed)?,
        );
        let outer_nonce = nonce(&self.layer2, sequence);
        let outer = if self.suite == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
            ChaCha20Poly1305::new_from_slice(&self.layer2.key[..])
                .map_err(|_| RoomMediaError::InvalidContext)?
                .encrypt(
                    &outer_nonce.into(),
                    Payload {
                        msg: &inner[..],
                        aad: &layer2_aad,
                    },
                )
                .map_err(|_| RoomMediaError::AuthenticationFailed)?
        } else {
            Aes256Gcm::new_from_slice(&self.layer2.key[..])
                .map_err(|_| RoomMediaError::InvalidContext)?
                .encrypt(
                    &outer_nonce.into(),
                    Payload {
                        msg: &inner[..],
                        aad: &layer2_aad,
                    },
                )
                .map_err(|_| RoomMediaError::AuthenticationFailed)?
        };
        let mut frame = Vec::with_capacity(ROOM_FRAME_HEADER_BYTES + outer.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&outer);
        let signed = sign_group_frame(
            signing_key,
            &self.context.call_id,
            self.context.membership_epoch,
            &self.context.roster_digest,
            &self.context.sender_device_id,
            self.context.media_kind,
            self.context.codec_profile,
            sequence,
            &frame,
        )?;
        Ok(signed)
    }

    /// Sealed but unsigned group frame plus the exact canonical signing bytes
    /// the platform device key must sign (SHA-256 ECDSA, DER output). Used by
    /// FFI bindings where raw signing keys never enter shared-core memory.
    /// The sequence is consumed: a failed or abandoned signature permanently
    /// retires that sequence value.
    pub fn seal_for_external_signature(
        &mut self,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), RoomMediaError> {
        if plaintext.is_empty() || plaintext.len() > max_plaintext(self.context.media_kind) {
            return Err(RoomMediaError::FrameTooLarge);
        }
        let sequence = self.next_sequence;
        self.next_sequence = sequence
            .checked_add(1)
            .ok_or(RoomMediaError::SequenceExhausted)?;
        let header = self
            .context
            .header(room_header_version(self.suite), sequence, plaintext.len());
        let (layer1_label, layer2_label) = room_aad_labels(self.suite);
        let layer1_aad = aad(layer1_label, &header);
        let layer2_aad = aad(layer2_label, &header);
        let inner = Zeroizing::new(
            Aes256Gcm::new_from_slice(&self.layer1.key[..])
                .map_err(|_| RoomMediaError::InvalidContext)?
                .encrypt(
                    &nonce(&self.layer1, sequence).into(),
                    Payload {
                        msg: plaintext,
                        aad: &layer1_aad,
                    },
                )
                .map_err(|_| RoomMediaError::AuthenticationFailed)?,
        );
        let outer_nonce = nonce(&self.layer2, sequence);
        let outer = if self.suite == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
            ChaCha20Poly1305::new_from_slice(&self.layer2.key[..])
                .map_err(|_| RoomMediaError::InvalidContext)?
                .encrypt(
                    &outer_nonce.into(),
                    Payload {
                        msg: &inner[..],
                        aad: &layer2_aad,
                    },
                )
                .map_err(|_| RoomMediaError::AuthenticationFailed)?
        } else {
            Aes256Gcm::new_from_slice(&self.layer2.key[..])
                .map_err(|_| RoomMediaError::InvalidContext)?
                .encrypt(
                    &outer_nonce.into(),
                    Payload {
                        msg: &inner[..],
                        aad: &layer2_aad,
                    },
                )
                .map_err(|_| RoomMediaError::AuthenticationFailed)?
        };
        let mut frame = Vec::with_capacity(ROOM_FRAME_HEADER_BYTES + outer.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&outer);
        let signing_bytes = crate::call_room_keys::group_frame_signing_bytes(
            &self.context.call_id,
            self.context.membership_epoch,
            &self.context.roster_digest,
            &self.context.sender_device_id,
            self.context.media_kind,
            self.context.codec_profile,
            sequence,
            &frame,
        )?;
        Ok((frame, signing_bytes))
    }
}

/// Prefix one sealed room frame with the platform-produced DER P-256 device
/// signature over the exact signing bytes from `seal_for_external_signature`.
pub fn attach_room_frame_signature(
    frame: &[u8],
    signature_der: &[u8],
) -> Result<Vec<u8>, RoomMediaError> {
    use crate::call_room_keys::{
        ROOM_FRAME_PREFIX_BYTES, ROOM_FRAME_VERSION, ROOM_SIGNATURE_MAX_BYTES,
        ROOM_SIGNATURE_MIN_BYTES,
    };
    if frame.len() <= ROOM_FRAME_HEADER_BYTES + 2 * ROOM_FRAME_TAG_BYTES
        || frame.len() > crate::call_room_keys::ROOM_MAX_SIGNED_BYTES
        || (frame[0] != ROOM_FRAME_HEADER_VERSION && frame[0] != ROOM_FRAME_HEADER_SUITE_V2_VERSION)
    {
        return Err(RoomMediaError::InvalidFrame);
    }
    if signature_der.len() < ROOM_SIGNATURE_MIN_BYTES
        || signature_der.len() > ROOM_SIGNATURE_MAX_BYTES
    {
        return Err(RoomMediaError::InvalidSignature);
    }
    // DER structure sanity: outer SEQUENCE, two INTEGER parts. The receiver's
    // signature verification remains authoritative; this only rejects noise.
    if signature_der[0] != 0x30 || usize::from(signature_der[1]) != signature_der.len() - 2 {
        return Err(RoomMediaError::InvalidSignature);
    }
    let mut out = Vec::with_capacity(ROOM_FRAME_PREFIX_BYTES + signature_der.len() + frame.len());
    out.push(ROOM_FRAME_VERSION);
    out.push(signature_der.len() as u8);
    out.extend_from_slice(signature_der);
    out.extend_from_slice(frame);
    Ok(out)
}

/// Attach a platform-produced DER P-256 signature after verifying it against
/// the pinned local device signing key. This catches a wrong key or corrupted
/// signing bytes before the frame is ever published.
pub fn attach_room_frame_signature_verified(
    frame: &[u8],
    signature_der: &[u8],
    sender_signing_public_sec1: &[u8],
) -> Result<Vec<u8>, RoomMediaError> {
    use crate::call_room_keys::{
        group_frame_signing_bytes, ROOM_FRAME_PREFIX_BYTES, ROOM_FRAME_VERSION,
        ROOM_SIGNATURE_MAX_BYTES, ROOM_SIGNATURE_MIN_BYTES,
    };
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    if frame.len() <= ROOM_FRAME_HEADER_BYTES + 2 * ROOM_FRAME_TAG_BYTES
        || frame.len() > crate::call_room_keys::ROOM_MAX_SIGNED_BYTES
        || (frame[0] != ROOM_FRAME_HEADER_VERSION && frame[0] != ROOM_FRAME_HEADER_SUITE_V2_VERSION)
        || !matches!(frame[1], 1 | 2)
        || sender_signing_public_sec1.len() != 65
        || sender_signing_public_sec1[0] != 4
    {
        return Err(RoomMediaError::InvalidFrame);
    }
    if signature_der.len() < ROOM_SIGNATURE_MIN_BYTES
        || signature_der.len() > ROOM_SIGNATURE_MAX_BYTES
    {
        return Err(RoomMediaError::InvalidSignature);
    }
    let profile = u16::from_be_bytes([frame[2], frame[3]]);
    if !matches!(profile, 1 | 2) {
        return Err(RoomMediaError::InvalidFrame);
    }
    let call_id: [u8; 16] = frame[4..20]
        .try_into()
        .map_err(|_| RoomMediaError::InvalidFrame)?;
    let epoch = u64::from_be_bytes(
        frame[20..28]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?,
    );
    let roster_digest: [u8; 32] = frame[28..60]
        .try_into()
        .map_err(|_| RoomMediaError::InvalidFrame)?;
    let sender_device: [u8; 16] = frame[60..76]
        .try_into()
        .map_err(|_| RoomMediaError::InvalidFrame)?;
    let sequence = u64::from_be_bytes(
        frame[76..84]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?,
    );
    let plaintext_len = u32::from_be_bytes(
        frame[84..88]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?,
    ) as usize;
    if frame.len() != ROOM_FRAME_HEADER_BYTES + plaintext_len + 2 * ROOM_FRAME_TAG_BYTES {
        return Err(RoomMediaError::InvalidFrame);
    }
    let signing_bytes = group_frame_signing_bytes(
        &call_id,
        epoch,
        &roster_digest,
        &sender_device,
        frame[1],
        profile,
        sequence,
        frame,
    )?;
    let verifying = VerifyingKey::from_sec1_bytes(sender_signing_public_sec1)
        .map_err(|_| RoomMediaError::InvalidSignature)?;
    let signature =
        Signature::from_der(signature_der).map_err(|_| RoomMediaError::InvalidSignature)?;
    verifying
        .verify(&signing_bytes, &signature)
        .map_err(|_| RoomMediaError::InvalidSignature)?;
    let mut out = Vec::with_capacity(ROOM_FRAME_PREFIX_BYTES + signature_der.len() + frame.len());
    out.push(ROOM_FRAME_VERSION);
    out.push(signature_der.len() as u8);
    out.extend_from_slice(signature_der);
    out.extend_from_slice(frame);
    Ok(out)
}

/// Receiving side for one remote sender in one room epoch.
pub struct RoomMediaReceiver {
    suite: u16,
    context: RoomMediaContext,
    layer1: RoomLayerKey,
    layer2: RoomLayerKey,
    replay: ReplayWindow,
}

impl RoomMediaReceiver {
    pub fn new(keys: &RoomSenderKeys, context: RoomMediaContext) -> Result<Self, RoomMediaError> {
        Self::new_for_suite(
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            keys,
            context,
        )
    }

    pub fn new_for_suite(
        suite_id: u16,
        keys: &RoomSenderKeys,
        context: RoomMediaContext,
    ) -> Result<Self, RoomMediaError> {
        crate::call_suite::require_implemented(suite_id)
            .map_err(|_| RoomMediaError::UnsupportedSuite)?;
        let context = context.validate()?;
        let (layer1_label, layer2_label) = room_layer_labels(suite_id);
        Ok(Self {
            suite: suite_id,
            context,
            layer1: derive_layer(keys.layer1(), &context, layer1_label)?,
            layer2: derive_layer(keys.layer2(), &context, layer2_label)?,
            replay: ReplayWindow::default(),
        })
    }

    pub fn suite(&self) -> u16 {
        self.suite
    }

    pub fn context(&self) -> RoomMediaContext {
        self.context
    }

    /// Verify the sender's device signature, then both AEAD layers, then commit the
    /// replay window. A frame from another epoch, roster, sender, kind, suite or
    /// profile is rejected even if it decrypts, because the header is authenticated.
    ///
    /// `sender_signing_public_sec1` must be the **pinned** SEC1 key for the claimed
    /// sender device, never a key read out of the packet.
    pub fn open(
        &mut self,
        signed: &[u8],
        sender_signing_public_sec1: &[u8],
    ) -> Result<Vec<u8>, RoomMediaError> {
        // Parse the untrusted header for bounds, suite version and replay preflight only.
        // The signature authenticates it before either AEAD layer is opened.
        let parsed = parse_unsigned(signed)?;
        if parsed.header_version != room_header_version(self.suite) {
            return Err(RoomMediaError::UnsupportedSuite);
        }
        if parsed.context != self.context {
            return Err(RoomMediaError::WrongRoomContext);
        }
        let plaintext_len = parsed.plaintext_len;
        if plaintext_len > max_plaintext(self.context.media_kind) {
            return Err(RoomMediaError::FrameTooLarge);
        }
        self.replay.preflight(parsed.sequence)?;
        let verified = verify_group_frame(
            sender_signing_public_sec1,
            signed,
            &self.context.call_id,
            self.context.membership_epoch,
            &self.context.roster_digest,
            &self.context.sender_device_id,
            self.context.media_kind,
            self.context.codec_profile,
            parsed.sequence,
        )?;
        let encoded_header: &[u8; ROOM_FRAME_HEADER_BYTES] = verified[..ROOM_FRAME_HEADER_BYTES]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?;
        if verified.len() != ROOM_FRAME_HEADER_BYTES + plaintext_len + 2 * ROOM_FRAME_TAG_BYTES {
            return Err(RoomMediaError::InvalidFrame);
        }
        let (layer1_label, layer2_label) = room_aad_labels(self.suite);
        let layer1_aad = aad(layer1_label, encoded_header);
        let layer2_aad = aad(layer2_label, encoded_header);
        let outer_nonce = nonce(&self.layer2, parsed.sequence);
        let inner = Zeroizing::new(
            if self.suite == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
                ChaCha20Poly1305::new_from_slice(&self.layer2.key[..])
                    .map_err(|_| RoomMediaError::AuthenticationFailed)?
                    .decrypt(
                        &outer_nonce.into(),
                        Payload {
                            msg: &verified[ROOM_FRAME_HEADER_BYTES..],
                            aad: &layer2_aad,
                        },
                    )
                    .map_err(|_| RoomMediaError::AuthenticationFailed)?
            } else {
                Aes256Gcm::new_from_slice(&self.layer2.key[..])
                    .map_err(|_| RoomMediaError::AuthenticationFailed)?
                    .decrypt(
                        &outer_nonce.into(),
                        Payload {
                            msg: &verified[ROOM_FRAME_HEADER_BYTES..],
                            aad: &layer2_aad,
                        },
                    )
                    .map_err(|_| RoomMediaError::AuthenticationFailed)?
            },
        );
        if inner.len() != plaintext_len + ROOM_FRAME_TAG_BYTES {
            return Err(RoomMediaError::InvalidFrame);
        }
        let plaintext = Zeroizing::new(
            Aes256Gcm::new_from_slice(&self.layer1.key[..])
                .map_err(|_| RoomMediaError::AuthenticationFailed)?
                .decrypt(
                    &nonce(&self.layer1, parsed.sequence).into(),
                    Payload {
                        msg: &inner[..],
                        aad: &layer1_aad,
                    },
                )
                .map_err(|_| RoomMediaError::AuthenticationFailed)?,
        );
        if plaintext.len() != plaintext_len {
            return Err(RoomMediaError::InvalidFrame);
        }
        self.replay.commit(parsed.sequence);
        Ok(plaintext.to_vec())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoomEpochError {
    /// The call id, epoch or roster is unusable.
    InvalidContext,
    /// The candidate is not newer than the active epoch.
    EpochNotAdvancing,
    /// The candidate does not name our current epoch and commitment as its predecessor.
    WrongPredecessor,
    /// The frame names the current epoch but a different commitment.
    WrongCommitment,
    /// The frame names a retired epoch.
    StaleEpoch,
    /// The frame names an epoch this member has not reached yet.
    FutureEpoch,
}

impl core::fmt::Display for RoomEpochError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidContext => f.write_str("invalid call-room epoch context"),
            Self::EpochNotAdvancing => f.write_str("call-room epoch must advance"),
            Self::WrongPredecessor => {
                f.write_str("call-room commit does not extend the current epoch")
            }
            Self::WrongCommitment => f.write_str("call-room frame has the wrong epoch commitment"),
            Self::StaleEpoch => f.write_str("call-room frame is from a retired epoch"),
            Self::FutureEpoch => f.write_str("call-room frame is from an epoch not yet reached"),
        }
    }
}

impl std::error::Error for RoomEpochError {}

/// Strict receiver-side epoch fence, not a membership authorization mechanism.
/// The caller must verify the signed commit and membership and revoke the old
/// sender/receiver handles. No network frame from a retired epoch may be opened.
pub struct RoomEpochWindow {
    call_id: [u8; 16],
    current_epoch: u64,
    current_roster_digest: [u8; 32],
}

impl RoomEpochWindow {
    pub fn new(
        call_id: [u8; 16],
        epoch: u64,
        roster_digest: [u8; 32],
    ) -> Result<Self, RoomEpochError> {
        if is_zero(&call_id) || epoch == 0 || is_zero(&roster_digest) {
            return Err(RoomEpochError::InvalidContext);
        }
        Ok(Self {
            call_id,
            current_epoch: epoch,
            current_roster_digest: roster_digest,
        })
    }

    pub fn call_id(&self) -> &[u8; 16] {
        &self.call_id
    }

    pub fn epoch(&self) -> u64 {
        self.current_epoch
    }

    pub fn roster_digest(&self) -> &[u8; 32] {
        &self.current_roster_digest
    }

    pub fn message_context(
        &self,
        media_kind: u8,
        codec_profile: u16,
        sender_device_id: [u8; 16],
    ) -> RoomMediaContext {
        RoomMediaContext {
            call_id: self.call_id,
            membership_epoch: self.current_epoch,
            roster_digest: self.current_roster_digest,
            sender_device_id,
            media_kind,
            codec_profile,
        }
    }

    /// Install an externally verified commit that extends the current tip.
    /// Numbers consumed by rejected candidates may be skipped; committed ancestors
    /// may not. The membership protocol is responsible for proving that distinction.
    pub fn commit(
        &mut self,
        predecessor_epoch: u64,
        predecessor_commitment: &[u8; 32],
        next_epoch: u64,
        next_commitment: [u8; 32],
    ) -> Result<(), RoomEpochError> {
        if predecessor_epoch != self.current_epoch
            || predecessor_commitment != &self.current_roster_digest
        {
            return Err(RoomEpochError::WrongPredecessor);
        }
        if next_epoch <= self.current_epoch {
            return Err(RoomEpochError::EpochNotAdvancing);
        }
        if is_zero(&next_commitment) || &next_commitment == predecessor_commitment {
            return Err(RoomEpochError::InvalidContext);
        }
        self.current_epoch = next_epoch;
        self.current_roster_digest = next_commitment;
        Ok(())
    }

    /// Check an incoming frame's epoch before reassembly/open. Authorization,
    /// sender authentication and replay checks remain separate requirements.
    pub fn classify(&self, epoch: u64, commitment: &[u8; 32]) -> Result<(), RoomEpochError> {
        match epoch.cmp(&self.current_epoch) {
            core::cmp::Ordering::Less => Err(RoomEpochError::StaleEpoch),
            core::cmp::Ordering::Greater => Err(RoomEpochError::FutureEpoch),
            core::cmp::Ordering::Equal if commitment != &self.current_roster_digest => {
                Err(RoomEpochError::WrongCommitment)
            }
            core::cmp::Ordering::Equal => Ok(()),
        }
    }
}

/// Exact account/device identity resolved through the endpoint's pin policy.
/// Never populate this from a server-provided key without checking that pin.
#[derive(Clone, Copy)]
pub struct PinnedRoomMember {
    pub member: crate::call_room_candidate::RoomMember,
    pub signing_key: [u8; 65],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoomRuntimeError {
    InvalidCandidate,
    WrongPair,
    DuplicateKey,
    NotReady,
    InvalidProof,
    TrackNotAuthorized,
    Media(RoomMediaError),
}

impl From<RoomMediaError> for RoomRuntimeError {
    fn from(error: RoomMediaError) -> Self {
        Self::Media(error)
    }
}

type TrackId = ([u8; 16], u8, u16);

struct StagedRoomMedia {
    tip: crate::call_room_candidate::RoomEpochTip,
    roster: Vec<PinnedRoomMember>,
    routes: Vec<crate::call_room_candidate::RoomTrackRoute>,
    local_keys: RoomSenderKeys,
    sent_to: BTreeSet<[u8; 16]>,
    remote_keys: BTreeMap<[u8; 16], RoomSenderKeys>,
}

struct ActiveRoomMedia {
    signing_keys: BTreeMap<[u8; 16], [u8; 65]>,
    senders: BTreeMap<TrackId, RoomMediaSender>,
    receivers: BTreeMap<TrackId, RoomMediaReceiver>,
}

/// Endpoint-owned room media state. Membership authorization, stage expiry and
/// the hub commit barrier are caller responsibilities. This state never treats
/// the hub's roster or a key envelope by itself as authorization to cut over.
/// The bootstrap tip must already be authenticated out of band by the caller.
/// Keep this handle through transport recovery so sequences are not reset.
pub struct RoomMediaRuntime {
    suite: u16,
    window: RoomEpochWindow,
    local: [u8; 16],
    last_staged_epoch: u64,
    staged: Option<StagedRoomMedia>,
    active: Option<ActiveRoomMedia>,
}

impl RoomMediaRuntime {
    pub fn new(
        call: [u8; 16],
        local: [u8; 16],
        tip: crate::call_room_candidate::RoomEpochTip,
    ) -> Result<Self, RoomRuntimeError> {
        Self::new_for_suite(
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            call,
            local,
            tip,
        )
    }

    /// Construct a room runtime bound to an explicit, implemented call cipher suite.
    /// Reserved suite `2` and unknown suite IDs fail closed.
    pub fn new_for_suite(
        suite_id: u16,
        call: [u8; 16],
        local: [u8; 16],
        tip: crate::call_room_candidate::RoomEpochTip,
    ) -> Result<Self, RoomRuntimeError> {
        crate::call_suite::require_implemented(suite_id)
            .map_err(|_| RoomRuntimeError::Media(RoomMediaError::UnsupportedSuite))?;
        if local == [0; 16] {
            return Err(RoomRuntimeError::InvalidCandidate);
        }
        let window = RoomEpochWindow::new(call, tip.epoch, tip.commitment)
            .map_err(|_| RoomRuntimeError::InvalidCandidate)?;
        Ok(Self {
            suite: suite_id,
            window,
            local,
            last_staged_epoch: tip.epoch,
            staged: None,
            active: None,
        })
    }

    /// Negotiated call cipher suite ID active for this room runtime.
    pub fn cipher_suite(&self) -> u16 {
        self.suite
    }

    pub fn tip(&self) -> crate::call_room_candidate::RoomEpochTip {
        crate::call_room_candidate::RoomEpochTip {
            epoch: self.window.epoch(),
            commitment: *self.window.roster_digest(),
        }
    }

    /// Start at most one stage. `roster` must be the already authorized successor
    /// roster. Abandoning a stage does not make its number reusable.
    pub fn stage(
        &mut self,
        predecessor: crate::call_room_candidate::RoomEpochTip,
        epoch: u64,
        roster: Vec<PinnedRoomMember>,
        routes: Vec<crate::call_room_candidate::RoomTrackRoute>,
        local_keys: RoomSenderKeys,
    ) -> Result<crate::call_room_candidate::RoomEpochTip, RoomRuntimeError> {
        use crate::call_room_candidate::room_candidate_commitment;
        let invalid = RoomRuntimeError::InvalidCandidate;
        if self.staged.is_some()
            || epoch <= self.last_staged_epoch
            || !(2..=crate::call_room_keys::ROOM_MAX_DEVICES).contains(&roster.len())
            || !roster.iter().any(|p| p.member.device == self.local)
            || roster.iter().any(|p| {
                let fingerprint: [u8; 32] = Sha256::digest(p.signing_key).into();
                p.signing_key[0] != 4
                    || p.member.signing_fingerprint != fingerprint
                    || VerifyingKey::from_sec1_bytes(&p.signing_key).is_err()
            })
        {
            return Err(invalid);
        }
        let members: Vec<_> = roster.iter().map(|p| p.member).collect();
        let commitment = room_candidate_commitment(
            *self.window.call_id(),
            self.tip(),
            predecessor,
            epoch,
            &members,
            &routes,
        )
        .map_err(|_| invalid)?;
        // Exactly one audio profile per directed pair; at most one video profile
        // per directed pair. Profile/capability selection belongs to the caller.
        for sender in &members {
            for receiver in members.iter().filter(|m| m.device != sender.device) {
                let count = |kind| {
                    routes
                        .iter()
                        .filter(|route| {
                            route.kind == kind
                                && route.sender == sender.device
                                && route.recipients.contains(&receiver.device)
                        })
                        .count()
                };
                if count(1) != 1 || count(2) > 1 {
                    return Err(invalid);
                }
            }
        }
        let tip = crate::call_room_candidate::RoomEpochTip { epoch, commitment };
        self.last_staged_epoch = epoch;
        self.staged = Some(StagedRoomMedia {
            tip,
            roster,
            routes,
            local_keys,
            sent_to: BTreeSet::new(),
            remote_keys: BTreeMap::new(),
        });
        Ok(tip)
    }

    fn stage_pair(
        &mut self,
        peer: [u8; 16],
        pair: &crate::call_handshake::EstablishedCallHandshake,
    ) -> Result<&mut StagedRoomMedia, RoomRuntimeError> {
        let stage = self.staged.as_mut().ok_or(RoomRuntimeError::NotReady)?;
        let member = |device| {
            stage
                .roster
                .iter()
                .find(|p| p.member.device == device)
                .map(|p| &p.member)
        };
        let (Some(local), Some(remote)) = (member(self.local), member(peer)) else {
            return Err(RoomRuntimeError::WrongPair);
        };
        if peer == self.local
            || pair.cipher_suite() != self.suite
            || !pair.matches_room_pair(
                self.window.call_id(),
                stage.tip.epoch,
                &stage.tip.commitment,
                local,
                remote,
            )
        {
            return Err(RoomRuntimeError::WrongPair);
        }
        Ok(stage)
    }

    /// Caller must send the returned envelope in a signed, exact-route control.
    /// Retain the resulting wire message for retransmission instead of sealing again.
    pub fn wrap_for(
        &mut self,
        peer: [u8; 16],
        pair: &crate::call_handshake::EstablishedCallHandshake,
        nonce1: [u8; 12],
        nonce2: [u8; 12],
    ) -> Result<Vec<u8>, RoomRuntimeError> {
        let stage = self.stage_pair(peer, pair)?;
        if stage.sent_to.contains(&peer) {
            return Err(RoomRuntimeError::DuplicateKey);
        }
        let wire = pair
            .seal_room_sender_keys(
                &stage.local_keys,
                stage.tip.epoch,
                &stage.tip.commitment,
                nonce1,
                nonce2,
            )
            .map_err(|_| RoomRuntimeError::WrongPair)?;
        stage.sent_to.insert(peer);
        Ok(wire)
    }

    /// Accept only after checking the enclosing signed control and replay fence.
    pub fn install_from(
        &mut self,
        peer: [u8; 16],
        pair: &crate::call_handshake::EstablishedCallHandshake,
        envelope: &[u8],
    ) -> Result<(), RoomRuntimeError> {
        let stage = self.stage_pair(peer, pair)?;
        if stage.remote_keys.contains_key(&peer) {
            return Err(RoomRuntimeError::DuplicateKey);
        }
        let keys = pair
            .open_room_sender_keys(envelope, stage.tip.epoch, &stage.tip.commitment)
            .map_err(|_| RoomRuntimeError::WrongPair)?;
        stage.remote_keys.insert(peer, keys);
        Ok(())
    }

    /// This attests to key installation, not decoded media or Connected.
    pub fn ready_signing_bytes(&self) -> Result<Vec<u8>, RoomRuntimeError> {
        let stage = self.ready_stage()?;
        Ok(crate::call_room_candidate::room_ready_signing_bytes(
            &stage.tip.commitment,
            &self.local,
        ))
    }

    fn ready_stage(&self) -> Result<&StagedRoomMedia, RoomRuntimeError> {
        self.staged
            .as_ref()
            .filter(|stage| {
                stage.remote_keys.len() + 1 == stage.roster.len()
                    && stage.sent_to.len() + 1 == stage.roster.len()
            })
            .ok_or(RoomRuntimeError::NotReady)
    }

    pub fn abort(&mut self, tip: crate::call_room_candidate::RoomEpochTip) -> bool {
        if !self.staged.as_ref().is_some_and(|stage| stage.tip == tip) {
            return false;
        }
        self.staged = None;
        true
    }

    /// Install only on an authorized commit for this exact stage and a full set
    /// of signatures. Supplied signatures are paired with locally pinned keys.
    pub fn commit(
        &mut self,
        tip: crate::call_room_candidate::RoomEpochTip,
        signatures: &[([u8; 16], [u8; 64])],
    ) -> Result<(), RoomRuntimeError> {
        use crate::call_room_candidate::{verify_room_ready_proofs, RoomReadyProof};
        let stage = self.ready_stage()?;
        if tip != stage.tip || signatures.len() != stage.roster.len() {
            return Err(RoomRuntimeError::InvalidProof);
        }
        let proofs = signatures
            .iter()
            .map(|(device, signature)| {
                let pinned = stage
                    .roster
                    .iter()
                    .find(|p| &p.member.device == device)
                    .ok_or(RoomRuntimeError::InvalidProof)?;
                Ok(RoomReadyProof {
                    device: *device,
                    pinned_signing_key: &pinned.signing_key,
                    signature,
                })
            })
            .collect::<Result<Vec<_>, RoomRuntimeError>>()?;
        let members: Vec<_> = stage.roster.iter().map(|p| p.member).collect();
        let prior = self.tip();
        let call = *self.window.call_id();
        let verified = verify_room_ready_proofs(
            call,
            prior,
            prior,
            tip.epoch,
            &members,
            &stage.routes,
            &proofs,
        )
        .map_err(|_| RoomRuntimeError::InvalidProof)?;
        if verified != tip.commitment {
            return Err(RoomRuntimeError::InvalidProof);
        }
        // Consume the stage once. Failed construction cannot reset a sender's
        // one-shot track claims. The previous active epoch remains intact.
        let stage = self.staged.take().ok_or(RoomRuntimeError::NotReady)?;
        let mut next = ActiveRoomMedia {
            signing_keys: BTreeMap::new(),
            senders: BTreeMap::new(),
            receivers: BTreeMap::new(),
        };
        for p in &stage.roster {
            next.signing_keys.insert(p.member.device, p.signing_key);
        }
        for route in &stage.routes {
            let key = (route.sender, route.kind, route.profile);
            let context = RoomMediaContext {
                call_id: call,
                membership_epoch: tip.epoch,
                roster_digest: tip.commitment,
                sender_device_id: route.sender,
                media_kind: route.kind,
                codec_profile: route.profile,
            };
            if route.sender == self.local {
                next.senders.insert(
                    key,
                    RoomMediaSender::new_for_suite(self.suite, &stage.local_keys, context)?,
                );
            } else if route.recipients.contains(&self.local) {
                let keys = stage
                    .remote_keys
                    .get(&route.sender)
                    .ok_or(RoomRuntimeError::NotReady)?;
                next.receivers.insert(
                    key,
                    RoomMediaReceiver::new_for_suite(self.suite, keys, context)?,
                );
            }
        }
        self.window
            .commit(prior.epoch, &prior.commitment, tip.epoch, tip.commitment)
            .map_err(|_| RoomRuntimeError::InvalidCandidate)?;
        self.active = Some(next);
        Ok(())
    }

    pub fn seal(
        &mut self,
        kind: u8,
        profile: u16,
        frame: &[u8],
        signer: &SigningKey,
    ) -> Result<Vec<u8>, RoomRuntimeError> {
        let active = self.active.as_mut().ok_or(RoomRuntimeError::NotReady)?;
        if active
            .signing_keys
            .get(&self.local)
            .map(|key| key.as_slice())
            != Some(signer.verifying_key().to_encoded_point(false).as_bytes())
        {
            return Err(RoomRuntimeError::TrackNotAuthorized);
        }
        Ok(active
            .senders
            .get_mut(&(self.local, kind, profile))
            .ok_or(RoomRuntimeError::TrackNotAuthorized)?
            .seal(frame, signer)?)
    }

    /// Seal for a platform-held device signing key. Returns `(sealed_frame,
    /// signing_bytes)`. The caller signs `signing_bytes` with the pinned local
    /// device key and passes the DER signature to [`self::attach_signed_frame`].
    /// Only the local device's authorized sender track may be used.
    pub fn seal_for_external_signature(
        &mut self,
        kind: u8,
        profile: u16,
        frame: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), RoomRuntimeError> {
        let active = self.active.as_mut().ok_or(RoomRuntimeError::NotReady)?;
        let (sealed, signing) = active
            .senders
            .get_mut(&(self.local, kind, profile))
            .ok_or(RoomRuntimeError::TrackNotAuthorized)?
            .seal_for_external_signature(frame)?;
        Ok((sealed, signing))
    }

    /// Attach a platform-produced DER signature to a sealed frame, verifying
    /// it against the local pinned device key for this epoch.
    pub fn attach_signed_frame(
        &self,
        sealed_frame: &[u8],
        signature_der: &[u8],
    ) -> Result<Vec<u8>, RoomRuntimeError> {
        let active = self.active.as_ref().ok_or(RoomRuntimeError::NotReady)?;
        let pinned = active
            .signing_keys
            .get(&self.local)
            .ok_or(RoomRuntimeError::TrackNotAuthorized)?;
        Ok(attach_room_frame_signature_verified(
            sealed_frame,
            signature_der,
            pinned,
        )?)
    }

    /// Open a received room frame for one authorized remote sender without
    /// exposing the runtime's epoch window to the caller.
    pub fn open_from_sender(
        &mut self,
        media_kind: u8,
        codec_profile: u16,
        sender_device_id: [u8; 16],
        frame: &[u8],
    ) -> Result<Vec<u8>, RoomRuntimeError> {
        let expected = self
            .window
            .message_context(media_kind, codec_profile, sender_device_id);
        self.open(expected, frame)
    }

    /// `expected` must come from the authorized subscription, not an untrusted
    /// payload or a publisher-chosen alias. No stale or staged media is delivered.
    pub fn open(
        &mut self,
        expected: RoomMediaContext,
        frame: &[u8],
    ) -> Result<Vec<u8>, RoomRuntimeError> {
        if expected.call_id != *self.window.call_id()
            || self
                .window
                .classify(expected.membership_epoch, &expected.roster_digest)
                .is_err()
        {
            return Err(RoomRuntimeError::TrackNotAuthorized);
        }
        let active = self.active.as_mut().ok_or(RoomRuntimeError::NotReady)?;
        let key = active
            .signing_keys
            .get(&expected.sender_device_id)
            .ok_or(RoomRuntimeError::TrackNotAuthorized)?;
        let track = (
            expected.sender_device_id,
            expected.media_kind,
            expected.codec_profile,
        );
        Ok(active
            .receivers
            .get_mut(&track)
            .ok_or(RoomRuntimeError::TrackNotAuthorized)?
            .open(frame, key)?)
    }
}

/// Validate the public prefix of one signed room media frame and return its
/// authenticated room context and sequence. The hub uses this to route opaque
/// group frames without seeing keys or plaintext; receivers still verify the
/// signature and both AEAD layers before decrypting.
pub fn parse_room_frame_header(signed: &[u8]) -> Result<(RoomMediaContext, u64), RoomMediaError> {
    let parsed = parse_unsigned(signed)?;
    Ok((parsed.context, parsed.sequence))
}

struct ParsedFrame {
    header_version: u8,
    context: RoomMediaContext,
    sequence: u64,
    plaintext_len: usize,
}

fn parse_unsigned(signed: &[u8]) -> Result<ParsedFrame, RoomMediaError> {
    use crate::call_room_keys::{
        ROOM_FRAME_PREFIX_BYTES, ROOM_FRAME_VERSION, ROOM_SIGNATURE_MAX_BYTES,
        ROOM_SIGNATURE_MIN_BYTES,
    };
    if signed.len() < ROOM_FRAME_PREFIX_BYTES + ROOM_SIGNATURE_MIN_BYTES + ROOM_FRAME_HEADER_BYTES {
        return Err(RoomMediaError::InvalidFrame);
    }
    if signed[0] == crate::call_room_keys::ROOM_FRAME_SUITE_V2_VERSION {
        return Err(RoomMediaError::UnsupportedSuite);
    }
    if signed[0] != ROOM_FRAME_VERSION {
        return Err(RoomMediaError::InvalidFrame);
    }
    let signature_len = signed[1] as usize;
    let frame_start = ROOM_FRAME_PREFIX_BYTES + signature_len;
    if !(ROOM_SIGNATURE_MIN_BYTES..=ROOM_SIGNATURE_MAX_BYTES).contains(&signature_len)
        || signed.len() <= frame_start + ROOM_FRAME_HEADER_BYTES + 2 * ROOM_FRAME_TAG_BYTES
    {
        return Err(RoomMediaError::InvalidFrame);
    }
    let header = &signed[frame_start..frame_start + ROOM_FRAME_HEADER_BYTES];
    let header_version = header[0];
    if (header_version != ROOM_FRAME_HEADER_VERSION
        && header_version != ROOM_FRAME_HEADER_SUITE_V2_VERSION)
        || !matches!(header[1], 1 | 2)
    {
        return Err(RoomMediaError::InvalidFrame);
    }
    let context = RoomMediaContext {
        media_kind: header[1],
        codec_profile: u16::from_be_bytes([header[2], header[3]]),
        call_id: header[4..20]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?,
        membership_epoch: u64::from_be_bytes(
            header[20..28]
                .try_into()
                .map_err(|_| RoomMediaError::InvalidFrame)?,
        ),
        roster_digest: header[28..60]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?,
        sender_device_id: header[60..76]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?,
    }
    .validate()?;
    let sequence = u64::from_be_bytes(
        header[76..84]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?,
    );
    let plaintext_len = u32::from_be_bytes(
        header[84..88]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?,
    ) as usize;
    if plaintext_len
        != signed.len() - frame_start - ROOM_FRAME_HEADER_BYTES - 2 * ROOM_FRAME_TAG_BYTES
    {
        return Err(RoomMediaError::InvalidFrame);
    }
    Ok(ParsedFrame {
        header_version,
        context,
        sequence,
        plaintext_len,
    })
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

impl From<CallMediaError> for RoomMediaError {
    fn from(error: CallMediaError) -> Self {
        match error {
            CallMediaError::ReplayOrTooOld => Self::ReplayOrTooOld,
            CallMediaError::FrameTooLarge => Self::FrameTooLarge,
            CallMediaError::SequenceExhausted => Self::SequenceExhausted,
            CallMediaError::AuthenticationFailed => Self::AuthenticationFailed,
            CallMediaError::WrongCallOrTrack => Self::WrongRoomContext,
            _ => Self::InvalidFrame,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call_room_keys::{room_roster_digest, RoomRosterEntry};
    use p256::ecdsa::SigningKey;

    const CALL_A: [u8; 16] = [0x21; 16];
    const SENDER: [u8; 16] = [0x31; 16];
    const OTHER: [u8; 16] = [0x33; 16];

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
    }

    fn public_sec1(key: &SigningKey) -> Vec<u8> {
        key.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    fn roster_digest() -> [u8; 32] {
        room_roster_digest(&[
            RoomRosterEntry::new(SENDER, [0x51; 32]).unwrap(),
            RoomRosterEntry::new(OTHER, [0x52; 32]).unwrap(),
        ])
        .unwrap()
    }

    fn context(kind: u8, profile: u16) -> RoomMediaContext {
        RoomMediaContext {
            call_id: CALL_A,
            membership_epoch: 5,
            roster_digest: roster_digest(),
            sender_device_id: SENDER,
            media_kind: kind,
            codec_profile: profile,
        }
    }

    fn keys(seed: u8) -> RoomSenderKeys {
        RoomSenderKeys::from_bytes([seed; 32], [seed.wrapping_add(1); 32]).unwrap()
    }

    #[test]
    fn a_member_receives_a_frame_the_sender_encrypted_once() {
        let keys = keys(0x11);
        let signer = signing_key(0x61);
        let mut sender = RoomMediaSender::new(&keys, context(1, 1)).unwrap();
        let mut receiver = RoomMediaReceiver::new(&keys, context(1, 1)).unwrap();
        let mut second_receiver = RoomMediaReceiver::new(&keys, context(1, 1)).unwrap();
        let signed = sender.seal(b"opus-frame-1", &signer).unwrap();
        assert_eq!(sender.next_sequence(), 1);
        let public = public_sec1(&signer);
        assert_eq!(receiver.open(&signed, &public).unwrap(), b"opus-frame-1");
        assert_eq!(
            second_receiver.open(&signed, &public).unwrap(),
            b"opus-frame-1"
        );
    }

    #[test]
    fn group_audio_and_video_require_both_existing_media_keys() {
        // This checks the current AES-GCM/AES-GCM implementation; it does not
        // claim the required two distinct encryption types are implemented.
        let sender_keys = keys(0x11);
        let signer = signing_key(0x61);
        let public = public_sec1(&signer);
        for (kind, profile) in [(1, 1), (2, 1)] {
            let ctx = context(kind, profile);
            let mut sender = RoomMediaSender::new(&sender_keys, ctx).unwrap();
            let frame = sender.seal(b"encoded media", &signer).unwrap();
            let wrong_inner =
                RoomSenderKeys::from_bytes([0x33; 32], *sender_keys.layer2()).unwrap();
            let wrong_outer =
                RoomSenderKeys::from_bytes(*sender_keys.layer1(), [0x44; 32]).unwrap();
            for keys in [&wrong_inner, &wrong_outer] {
                let mut receiver = RoomMediaReceiver::new(keys, ctx).unwrap();
                assert!(matches!(
                    receiver.open(&frame, &public),
                    Err(RoomMediaError::AuthenticationFailed)
                ));
            }
            let mut receiver = RoomMediaReceiver::new(&sender_keys, ctx).unwrap();
            assert_eq!(receiver.open(&frame, &public).unwrap(), b"encoded media");
            assert!(matches!(
                receiver.open(&frame, &public),
                Err(RoomMediaError::ReplayOrTooOld)
            ));
        }
    }

    #[test]
    fn a_frame_is_rejected_in_another_room_epoch_or_membership() {
        let keys = keys(0x12);
        let signer = signing_key(0x62);
        let public = public_sec1(&signer);
        let mut sender = RoomMediaSender::new(&keys, context(1, 1)).unwrap();
        let signed = sender.seal(&[0x41; 64], &signer).unwrap();
        let open = |context: RoomMediaContext| {
            RoomMediaReceiver::new(&keys, context)
                .and_then(|mut receiver| receiver.open(&signed, &public))
                .is_ok()
        };
        assert!(open(context(1, 1)));
        let mut other_call = context(1, 1);
        other_call.call_id = [0x22; 16];
        assert!(!open(other_call));
        let mut other_epoch = context(1, 1);
        other_epoch.membership_epoch = 6;
        assert!(!open(other_epoch));
        let mut other_roster = context(1, 1);
        other_roster.roster_digest = [0x99; 32];
        assert!(!open(other_roster));
        let mut other_sender = context(1, 1);
        other_sender.sender_device_id = OTHER;
        assert!(!open(other_sender));
        assert!(!open(context(2, 1)), "a video frame is not audio");
        assert!(!open(context(1, 2)), "a profile change is not accepted");
    }

    #[test]
    fn forged_or_replayed_frames_never_reach_plaintext() {
        let keys = keys(0x13);
        let signer = signing_key(0x63);
        let attacker = signing_key(0x64);
        let public = public_sec1(&signer);
        let mut sender = RoomMediaSender::new(&keys, context(1, 1)).unwrap();
        let mut receiver = RoomMediaReceiver::new(&keys, context(1, 1)).unwrap();
        let signed = sender.seal(&[0x42; 40], &signer).unwrap();
        // A member that holds the symmetric keys but not this sender's device key
        // cannot produce a frame that verifies as this sender.
        let copied_keys = RoomSenderKeys::from_bytes(*keys.layer1(), *keys.layer2()).unwrap();
        let mut own_sender = RoomMediaSender::new(&copied_keys, context(1, 1)).unwrap();
        let forged_signed = own_sender.seal(&[0x43; 40], &attacker).unwrap();
        assert!(matches!(
            receiver.open(&forged_signed, &public),
            Err(RoomMediaError::InvalidSignature)
        ));
        let last = signed.len() - 1;
        let mut damaged = signed.clone();
        damaged[last] ^= 0x01;
        assert!(matches!(
            receiver.open(&damaged, &public),
            Err(RoomMediaError::AuthenticationFailed | RoomMediaError::InvalidSignature)
        ));
        assert_eq!(receiver.open(&signed, &public).unwrap(), &[0x42; 40][..]);
        assert!(matches!(
            receiver.open(&signed, &public),
            Err(RoomMediaError::ReplayOrTooOld)
        ));
    }

    #[test]
    fn an_abandoned_sender_instance_cannot_reuse_a_sequence_under_the_same_keys() {
        let keys = keys(0x14);
        let signer = signing_key(0x65);
        let public = public_sec1(&signer);
        let mut sender = RoomMediaSender::new(&keys, context(2, 2)).unwrap();
        let first = sender.seal(&[0x51; 100], &signer).unwrap();
        drop(sender);
        assert!(matches!(
            RoomMediaSender::new(&keys, context(2, 2)),
            Err(RoomMediaError::InvalidContext)
        ));
        let mut receiver = RoomMediaReceiver::new(&keys, context(2, 2)).unwrap();
        assert!(receiver.open(&first, &public).is_ok());
        assert!(matches!(
            receiver.open(&first, &public),
            Err(RoomMediaError::ReplayOrTooOld)
        ));
    }

    #[test]
    fn fresh_epoch_secrets_exclude_the_previous_recipient() {
        let old = keys(0x17);
        let fresh = keys(0x29);
        let signer = signing_key(0x69);
        let public = public_sec1(&signer);
        let prior_context = context(1, 1);
        let next_context = RoomMediaContext {
            membership_epoch: 6,
            roster_digest: [0x99; 32],
            ..prior_context
        };
        let prior = RoomMediaSender::new(&old, prior_context)
            .unwrap()
            .seal(b"old", &signer)
            .unwrap();
        let next = RoomMediaSender::new(&fresh, next_context)
            .unwrap()
            .seal(b"new", &signer)
            .unwrap();
        // Even knowing the next public context does not let an excluded member open it.
        assert_eq!(
            RoomMediaReceiver::new(&old, next_context)
                .unwrap()
                .open(&next, &public),
            Err(RoomMediaError::AuthenticationFailed)
        );
        assert_eq!(
            RoomMediaReceiver::new(&fresh, prior_context)
                .unwrap()
                .open(&prior, &public),
            Err(RoomMediaError::AuthenticationFailed)
        );
        assert_eq!(
            RoomMediaReceiver::new(&fresh, next_context)
                .unwrap()
                .open(&next, &public)
                .unwrap(),
            b"new"
        );
    }

    fn window(epoch: u64, roster: [u8; 32]) -> RoomEpochWindow {
        RoomEpochWindow::new(CALL_A, epoch, roster).unwrap()
    }

    #[test]
    fn staging_does_not_accept_future_media_and_commit_immediately_retires_old_media() {
        let old = roster_digest();
        let new = [0x77; 32];
        let mut epochs = window(5, old);
        assert_eq!(epochs.classify(5, &old), Ok(()));
        assert_eq!(epochs.classify(6, &new), Err(RoomEpochError::FutureEpoch));
        assert_eq!(epochs.commit(5, &old, 6, new), Ok(()));
        assert_eq!(epochs.classify(6, &new), Ok(()));
        assert_eq!(epochs.classify(5, &old), Err(RoomEpochError::StaleEpoch));
        assert_eq!(
            epochs.classify(6, &old),
            Err(RoomEpochError::WrongCommitment)
        );
    }

    #[test]
    fn a_newer_candidate_may_skip_aborted_numbers_but_cannot_replace_the_committed_tip() {
        let old = roster_digest();
        let new = [0x78; 32];
        let mut epochs = window(5, old);
        assert_eq!(
            epochs.commit(5, &old, 5, new),
            Err(RoomEpochError::EpochNotAdvancing)
        );
        assert_eq!(
            epochs.commit(5, &[0x99; 32], 7, new),
            Err(RoomEpochError::WrongPredecessor)
        );
        assert_eq!(
            epochs.commit(5, &old, 7, old),
            Err(RoomEpochError::InvalidContext)
        );
        assert_eq!(epochs.epoch(), 5);
        assert_eq!(epochs.commit(5, &old, 7, new), Ok(()));
        assert_eq!(
            epochs.commit(5, &old, 8, [0x79; 32]),
            Err(RoomEpochError::WrongPredecessor)
        );
        assert_eq!(
            epochs.classify(6, &[0x76; 32]),
            Err(RoomEpochError::StaleEpoch)
        );
        assert_eq!(epochs.classify(7, &new), Ok(()));
    }

    mod runtime {
        use super::super::*;
        use crate::call_handshake::{
            CallEphemeralKeys, CallHandshakeRole, CallHandshakeTranscript, EstablishedCallHandshake,
        };
        use crate::call_room_candidate::{RoomEpochTip, RoomMember, RoomTrackRoute};
        use p256::ecdsa::{signature::Signer, Signature};

        const CALL: [u8; 16] = [0x41; 16];
        const BOOT: RoomEpochTip = RoomEpochTip {
            epoch: 2,
            commitment: [0x42; 32],
        };

        struct Person {
            key: SigningKey,
            pinned: PinnedRoomMember,
        }

        fn person(seed: u8) -> Person {
            let key = SigningKey::from_slice(&[seed; 32]).unwrap();
            let signing_key: [u8; 65] = key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .try_into()
                .unwrap();
            let member = RoomMember {
                account: [seed; 16],
                device: [seed.wrapping_add(0x10); 16],
                signing_fingerprint: Sha256::digest(signing_key).into(),
            };
            Person {
                key,
                pinned: PinnedRoomMember {
                    member,
                    signing_key,
                },
            }
        }

        /// One audio route (Opus profile 1) and one video route (H.264 profile 2)
        /// from every member to every other member.
        fn routes(people: &[&Person]) -> Vec<RoomTrackRoute> {
            let mut routes = Vec::new();
            for sender in people {
                let recipients = people
                    .iter()
                    .filter(|p| p.pinned.member.device != sender.pinned.member.device)
                    .map(|p| p.pinned.member.device)
                    .collect::<Vec<_>>();
                for (kind, profile) in [(1, 1), (2, 2)] {
                    routes.push(RoomTrackRoute {
                        sender: sender.pinned.member.device,
                        kind,
                        profile,
                        recipients: recipients.clone(),
                    });
                }
            }
            routes
        }

        fn sender_keys(seed: u8) -> RoomSenderKeys {
            RoomSenderKeys::from_bytes([seed; 32], [seed.wrapping_add(1); 32]).unwrap()
        }

        /// A genuine pairwise endpoint handshake bound to the candidate commitment.
        fn pair(
            a: &Person,
            b: &Person,
            epoch: u64,
            commitment: [u8; 32],
            seed: u8,
        ) -> (EstablishedCallHandshake, EstablishedCallHandshake) {
            // Distinguish fixtures in an interior byte, independent of scalar clamping.
            let private = |slot| {
                let mut bytes = [seed; 32];
                bytes[16] = slot;
                bytes
            };
            let ea = CallEphemeralKeys::from_private_bytes(private(1), private(2)).unwrap();
            let eb = CallEphemeralKeys::from_private_bytes(private(3), private(4)).unwrap();
            let (a1, a2) = ea.public_keys();
            let (b1, b2) = eb.public_keys();
            let transcript = CallHandshakeTranscript::new(
                CALL,
                epoch,
                [9; 32],
                1,
                a.pinned.member.device,
                *a1,
                *a2,
                &a.pinned.signing_key,
                b.pinned.member.device,
                *b1,
                *b2,
                &b.pinned.signing_key,
            )
            .unwrap()
            .for_room(commitment)
            .unwrap();
            let sa: Signature = a.key.sign(&transcript.canonical_bytes());
            let sb: Signature = b.key.sign(&transcript.canonical_bytes());
            let (da, db) = (
                sa.to_der().as_bytes().to_vec(),
                sb.to_der().as_bytes().to_vec(),
            );
            let mut ha = ea
                .establish(
                    CallHandshakeRole::Initiator,
                    &a.pinned.member.device,
                    &transcript,
                    &a.pinned.signing_key,
                    &da,
                    &b.pinned.signing_key,
                    &db,
                )
                .unwrap();
            let mut hb = eb
                .establish(
                    CallHandshakeRole::Responder,
                    &b.pinned.member.device,
                    &transcript,
                    &a.pinned.signing_key,
                    &da,
                    &b.pinned.signing_key,
                    &db,
                )
                .unwrap();
            let (ca, cb) = (ha.make_key_confirmation(), hb.make_key_confirmation());
            assert!(ha.verify_peer_key_confirmation(&cb));
            assert!(hb.verify_peer_key_confirmation(&ca));
            (ha, hb)
        }

        fn context(tip: RoomEpochTip, sender: &Person, kind: u8, profile: u16) -> RoomMediaContext {
            RoomMediaContext {
                call_id: CALL,
                membership_epoch: tip.epoch,
                roster_digest: tip.commitment,
                sender_device_id: sender.pinned.member.device,
                media_kind: kind,
                codec_profile: profile,
            }
        }

        #[test]
        fn a_live_pair_grows_to_three_members_with_attributed_group_audio_and_video() {
            let (alice, bob, carol) = (person(1), person(2), person(3));
            let people = [&alice, &bob, &carol];
            let roster = people.iter().map(|p| p.pinned).collect::<Vec<_>>();
            let mut runtimes = people
                .iter()
                .map(|p| RoomMediaRuntime::new(CALL, p.pinned.member.device, BOOT).unwrap())
                .collect::<Vec<_>>();
            let mut tip = None;
            for (index, runtime) in runtimes.iter_mut().enumerate() {
                let staged = runtime
                    .stage(
                        BOOT,
                        3,
                        roster.clone(),
                        routes(&people),
                        sender_keys(0x50 + index as u8 * 2),
                    )
                    .unwrap();
                assert!(
                    tip.is_none_or(|known| known == staged),
                    "every member derives the same candidate"
                );
                tip = Some(staged);
            }
            let tip = tip.unwrap();
            // Media remains on the previous epoch until the full exchange and commit.
            assert_eq!(
                runtimes[0].ready_signing_bytes(),
                Err(RoomRuntimeError::NotReady)
            );
            for (i, j, seed) in [(0, 1, 0x61), (0, 2, 0x71), (1, 2, 0x81)] {
                let (hi, hj) = pair(people[i], people[j], tip.epoch, tip.commitment, seed);
                let (di, dj) = (
                    people[i].pinned.member.device,
                    people[j].pinned.member.device,
                );
                let to_j = runtimes[i]
                    .wrap_for(dj, &hi, [seed; 12], [seed.wrapping_add(1); 12])
                    .unwrap();
                assert_eq!(
                    runtimes[i].wrap_for(dj, &hi, [3; 12], [4; 12]),
                    Err(RoomRuntimeError::DuplicateKey)
                );
                runtimes[j].install_from(di, &hj, &to_j).unwrap();
                let to_i = runtimes[j]
                    .wrap_for(
                        di,
                        &hj,
                        [seed.wrapping_add(2); 12],
                        [seed.wrapping_add(3); 12],
                    )
                    .unwrap();
                runtimes[i].install_from(dj, &hi, &to_i).unwrap();
            }
            let signatures = people
                .iter()
                .zip(&runtimes)
                .map(|(p, runtime)| {
                    let signature: Signature = p.key.sign(&runtime.ready_signing_bytes().unwrap());
                    (p.pinned.member.device, signature.to_bytes().into())
                })
                .collect::<Vec<([u8; 16], [u8; 64])>>();
            assert_eq!(
                runtimes[0].commit(tip, &signatures[..2]),
                Err(RoomRuntimeError::InvalidProof)
            );
            for runtime in &mut runtimes {
                runtime.commit(tip, &signatures).unwrap();
            }
            assert!(runtimes.iter().all(|runtime| runtime.tip() == tip));

            let audio = runtimes[0].seal(1, 1, b"alice-opus", &alice.key).unwrap();
            let video = runtimes[2]
                .seal(2, 2, b"carol-h264-au", &carol.key)
                .unwrap();
            assert_eq!(
                runtimes[1]
                    .open(context(tip, &alice, 1, 1), &audio)
                    .unwrap(),
                b"alice-opus"
            );
            assert_eq!(
                runtimes[2]
                    .open(context(tip, &alice, 1, 1), &audio)
                    .unwrap(),
                b"alice-opus"
            );
            assert_eq!(
                runtimes[0]
                    .open(context(tip, &carol, 2, 2), &video)
                    .unwrap(),
                b"carol-h264-au"
            );
            assert_eq!(
                runtimes[1]
                    .open(context(tip, &carol, 2, 2), &video)
                    .unwrap(),
                b"carol-h264-au"
            );
            // A frame is attributed by the authorized subscription, not by relay aliases.
            assert!(runtimes[1]
                .open(context(tip, &carol, 1, 1), &audio)
                .is_err());
            assert_eq!(
                runtimes[1].open(context(tip, &alice, 1, 1), &audio),
                Err(RoomRuntimeError::Media(RoomMediaError::ReplayOrTooOld))
            );
            assert_eq!(
                runtimes[1].open(context(BOOT, &alice, 1, 1), &audio),
                Err(RoomRuntimeError::TrackNotAuthorized)
            );
            assert_eq!(
                runtimes[0].seal(1, 1, b"forged", &bob.key),
                Err(RoomRuntimeError::TrackNotAuthorized)
            );
            assert_eq!(
                runtimes[0].seal(2, 1, b"no-route", &alice.key),
                Err(RoomRuntimeError::TrackNotAuthorized)
            );
        }

        #[test]
        fn a_stage_cannot_fork_reuse_an_abandoned_epoch_or_take_another_pairs_keys() {
            let (alice, bob, carol) = (person(4), person(5), person(6));
            let two = [&alice, &bob];
            let mut runtime =
                RoomMediaRuntime::new(CALL, alice.pinned.member.device, BOOT).unwrap();
            let fork = RoomEpochTip {
                commitment: [0x99; 32],
                ..BOOT
            };
            let roster = two.iter().map(|p| p.pinned).collect::<Vec<_>>();
            assert!(runtime
                .stage(fork, 3, roster.clone(), routes(&two), sender_keys(0x20))
                .is_err());
            let mut missing_audio = routes(&two);
            missing_audio
                .retain(|route| route.kind != 1 || route.sender != alice.pinned.member.device);
            assert!(runtime
                .stage(BOOT, 3, roster.clone(), missing_audio, sender_keys(0x22))
                .is_err());
            let tip = runtime
                .stage(BOOT, 3, roster.clone(), routes(&two), sender_keys(0x24))
                .unwrap();
            assert!(
                runtime
                    .stage(BOOT, 4, roster.clone(), routes(&two), sender_keys(0x26))
                    .is_err(),
                "one stage at a time"
            );
            let (foreign, _) = pair(&carol, &bob, tip.epoch, tip.commitment, 0x31);
            assert_eq!(
                runtime.wrap_for(bob.pinned.member.device, &foreign, [1; 12], [2; 12]),
                Err(RoomRuntimeError::WrongPair)
            );
            assert!(runtime.abort(tip));
            assert!(
                runtime
                    .stage(BOOT, 3, roster.clone(), routes(&two), sender_keys(0x28))
                    .is_err(),
                "abandoned numbers stay retired"
            );
            assert!(runtime
                .stage(BOOT, 4, roster, routes(&two), sender_keys(0x2a))
                .is_ok());
            assert_eq!(runtime.tip(), BOOT, "staging never moves the active epoch");
        }
    }

    #[test]
    fn malformed_and_oversized_frames_are_refused() {
        let room_keys = keys(0x15);
        let signer = signing_key(0x66);
        let public = public_sec1(&signer);
        let mut sender = RoomMediaSender::new(&room_keys, context(1, 1)).unwrap();
        assert!(matches!(
            sender.seal(&vec![0_u8; ROOM_FRAME_MAX_PLAINTEXT_BYTES + 1], &signer),
            Err(RoomMediaError::FrameTooLarge)
        ));
        let signed = sender.seal(&[0x60; 32], &signer).unwrap();
        let mut receiver = RoomMediaReceiver::new(&room_keys, context(1, 1)).unwrap();
        for cut in [0, 1, 2, 9, ROOM_FRAME_HEADER_BYTES] {
            if cut < signed.len() {
                assert!(receiver.open(&signed[..cut], &public).is_err(), "cut {cut}");
            }
        }
        let mut wrong_version = signed.clone();
        wrong_version[0] = 0xEE;
        assert!(matches!(
            receiver.open(&wrong_version, &public),
            Err(RoomMediaError::InvalidFrame)
        ));
        let mut v2_envelope = signed.clone();
        v2_envelope[0] = crate::call_room_keys::ROOM_FRAME_SUITE_V2_VERSION;
        assert!(matches!(
            receiver.open(&v2_envelope, &public),
            Err(RoomMediaError::UnsupportedSuite)
        ));
        // Valid v1 frame still opens because unsupported-suite rejection leaves replay state intact.
        assert_eq!(receiver.open(&signed, &public).unwrap(), [0x60; 32]);
        let v2_runtime = RoomMediaRuntime::new_for_suite(
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            [0x11; 16],
            [0x22; 16],
            crate::call_room_candidate::RoomEpochTip {
                epoch: 1,
                commitment: [0x33; 32],
            },
        )
        .unwrap();
        assert_eq!(
            v2_runtime.cipher_suite(),
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305
        );
        // Suite 2 sender/receiver round-trip with strict v1/v2 frame isolation.
        let mut v2_sender = RoomMediaSender::new_for_suite(
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            &keys(0x25),
            context(1, 1),
        )
        .unwrap();
        let mut v2_receiver = RoomMediaReceiver::new_for_suite(
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            &keys(0x25),
            context(1, 1),
        )
        .unwrap();
        let v2_signed = v2_sender.seal(&[0x60; 32], &signer).unwrap();
        assert_eq!(
            v2_receiver.open(&signed, &public),
            Err(RoomMediaError::UnsupportedSuite)
        );
        assert_eq!(
            receiver.open(&v2_signed, &public),
            Err(RoomMediaError::UnsupportedSuite)
        );
        assert_eq!(v2_receiver.open(&v2_signed, &public).unwrap(), [0x60; 32]);
        assert!(matches!(
            RoomMediaRuntime::new_for_suite(
                99,
                [0x11; 16],
                [0x22; 16],
                crate::call_room_candidate::RoomEpochTip {
                    epoch: 1,
                    commitment: [0x33; 32],
                },
            ),
            Err(RoomRuntimeError::Media(RoomMediaError::UnsupportedSuite))
        ));
        assert!(matches!(
            RoomMediaReceiver::new(
                &room_keys,
                RoomMediaContext {
                    membership_epoch: 0,
                    ..context(1, 1)
                }
            ),
            Err(RoomMediaError::InvalidContext)
        ));
        assert!(matches!(
            RoomMediaReceiver::new(
                &room_keys,
                RoomMediaContext {
                    media_kind: 3,
                    ..context(1, 1)
                }
            ),
            Err(RoomMediaError::InvalidContext)
        ));
    }
}
