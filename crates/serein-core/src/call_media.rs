//! Two-layer, call-scoped media-frame encryption primitives.
//!
//! This module encrypts/decrypts already encoded audio/video frames. It does NOT
//! establish or authenticate the two independent call secrets, implement QUIC or
//! MOQT, capture/play media, negotiate codecs, or provide PQC. Until a reviewed
//! call handshake supplies independent secrets and a real transport is integrated,
//! this is a protocol primitive only, not a callable product feature.
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::digest::KeyInit as HmacKeyInit;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{slice, sync::Mutex};
use zeroize::{Zeroize, Zeroizing};

pub const CALL_MEDIA_VERSION: u8 = 1;
/// Wire version for suite v2 (AES-256-GCM + ChaCha20-Poly1305).
/// Accepted only by suite v2 sessions; rejected with [`CallMediaError::UnsupportedSuite`]
/// by legacy suite v1 sessions and never silently reinterpreted across suites.
pub const CALL_MEDIA_SUITE_V2_VERSION: u8 = 2;
pub const CALL_MEDIA_HEADER_LEN: usize = 69;
pub const CALL_MEDIA_TAG_BYTES: usize = 16;
pub const CALL_MEDIA_MAX_AUDIO_FRAME_BYTES: usize = 64 * 1024;
pub const CALL_MEDIA_MAX_VIDEO_FRAME_BYTES: usize =
    2 * 1024 * 1024 - CALL_MEDIA_HEADER_LEN - 2 * CALL_MEDIA_TAG_BYTES;
pub const CALL_MEDIA_REPLAY_WINDOW: u64 = 64;
const MAGIC: &[u8; 4] = b"SCMF";
const LAYER1_INFO: &[u8] = b"Serein/call-media/v1/layer1\0";
const LAYER2_INFO: &[u8] = b"Serein/call-media/v1/layer2\0";
const V2_LAYER1_INFO: &[u8] = b"Serein/call-media/v2/layer1-aes256gcm\0";
const V2_LAYER2_INFO: &[u8] = b"Serein/call-media/v2/layer2-chacha20poly1305\0";
const REJOIN_LABEL: &[u8] = b"Serein/call-media/v1/rejoin\0";
const REJOIN_KEY_LABEL: &[u8] = b"Serein/call-media/v1/rejoin-key\0";
const LAYER1_AAD: &[u8] = b"Serein/call-frame/v1/layer1\0";
const LAYER2_AAD: &[u8] = b"Serein/call-frame/v1/layer2\0";
const V2_LAYER1_AAD: &[u8] = b"Serein/call-frame/v2/layer1-aes256gcm\0";
const V2_LAYER2_AAD: &[u8] = b"Serein/call-frame/v2/layer2-chacha20poly1305\0";

fn suite_frame_version(suite_id: u16) -> u8 {
    if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
        CALL_MEDIA_SUITE_V2_VERSION
    } else {
        CALL_MEDIA_VERSION
    }
}

fn suite_layer_labels(suite_id: u16) -> (&'static [u8], &'static [u8]) {
    if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
        (V2_LAYER1_INFO, V2_LAYER2_INFO)
    } else {
        (LAYER1_INFO, LAYER2_INFO)
    }
}

fn suite_aad_labels(suite_id: u16) -> (&'static [u8], &'static [u8]) {
    if suite_id == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
        (V2_LAYER1_AAD, V2_LAYER2_AAD)
    } else {
        (LAYER1_AAD, LAYER2_AAD)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MediaKind {
    Audio = 1,
    Video = 2,
}

impl TryFrom<u8> for MediaKind {
    type Error = CallMediaError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Audio),
            2 => Ok(Self::Video),
            _ => Err(CallMediaError::InvalidContext),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallMediaContext {
    pub call_id: [u8; 16],
    pub sender_device_id: [u8; 16],
    pub recipient_device_id: [u8; 16],
    pub direction: u8,
    pub media_kind: MediaKind,
    /// Negotiated profile identifier; this module does not implement codecs.
    pub codec_profile: u16,
}

impl CallMediaContext {
    fn validate(self) -> Result<Self, CallMediaError> {
        if self.call_id.iter().all(|byte| *byte == 0)
            || self.sender_device_id.iter().all(|byte| *byte == 0)
            || self.recipient_device_id.iter().all(|byte| *byte == 0)
            || self.sender_device_id == self.recipient_device_id
            || self.direction > 1
            || self.codec_profile == 0
        {
            return Err(CallMediaError::InvalidContext);
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallMediaError {
    InvalidContext,
    InvalidSecrets,
    UnsupportedSuite,
    KdfFailure,
    InvalidFrame,
    WrongCallOrTrack,
    FrameTooLarge,
    SequenceExhausted,
    ReplayOrTooOld,
    AuthenticationFailed,
    EncryptionFailed,
    OutputTooSmall,
}

struct LayerKey {
    key: [u8; 32],
    nonce_prefix: [u8; 4],
}

impl Drop for LayerKey {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce_prefix.zeroize();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FrameHeader {
    frame_version: u8,
    context: CallMediaContext,
    sequence: u64,
    plaintext_len: u32,
}

impl FrameHeader {
    fn encode(self) -> [u8; CALL_MEDIA_HEADER_LEN] {
        let mut out = [0u8; CALL_MEDIA_HEADER_LEN];
        out[..4].copy_from_slice(MAGIC);
        out[4] = self.frame_version;
        out[5] = self.context.media_kind as u8;
        out[6] = self.context.direction;
        out[7..9].copy_from_slice(&self.context.codec_profile.to_be_bytes());
        out[9..25].copy_from_slice(&self.context.call_id);
        out[25..41].copy_from_slice(&self.context.sender_device_id);
        out[41..57].copy_from_slice(&self.context.recipient_device_id);
        out[57..65].copy_from_slice(&self.sequence.to_be_bytes());
        out[65..69].copy_from_slice(&self.plaintext_len.to_be_bytes());
        out
    }

    fn decode(input: &[u8]) -> Result<Self, CallMediaError> {
        if input.len() < CALL_MEDIA_HEADER_LEN || &input[..4] != MAGIC {
            return Err(CallMediaError::InvalidFrame);
        }
        let frame_version = input[4];
        if frame_version != CALL_MEDIA_VERSION && frame_version != CALL_MEDIA_SUITE_V2_VERSION {
            return Err(CallMediaError::InvalidFrame);
        }
        let media_kind = MediaKind::try_from(input[5])?;
        let context = CallMediaContext {
            media_kind,
            direction: input[6],
            codec_profile: u16::from_be_bytes(
                input[7..9]
                    .try_into()
                    .map_err(|_| CallMediaError::InvalidFrame)?,
            ),
            call_id: input[9..25]
                .try_into()
                .map_err(|_| CallMediaError::InvalidFrame)?,
            sender_device_id: input[25..41]
                .try_into()
                .map_err(|_| CallMediaError::InvalidFrame)?,
            recipient_device_id: input[41..57]
                .try_into()
                .map_err(|_| CallMediaError::InvalidFrame)?,
        }
        .validate()?;
        let sequence = u64::from_be_bytes(
            input[57..65]
                .try_into()
                .map_err(|_| CallMediaError::InvalidFrame)?,
        );
        let plaintext_len = u32::from_be_bytes(
            input[65..69]
                .try_into()
                .map_err(|_| CallMediaError::InvalidFrame)?,
        );
        if plaintext_len as usize > max_frame_len(media_kind) {
            return Err(CallMediaError::FrameTooLarge);
        }
        Ok(Self {
            frame_version,
            context,
            sequence,
            plaintext_len,
        })
    }
}

fn max_frame_len(kind: MediaKind) -> usize {
    match kind {
        MediaKind::Audio => CALL_MEDIA_MAX_AUDIO_FRAME_BYTES,
        MediaKind::Video => CALL_MEDIA_MAX_VIDEO_FRAME_BYTES,
    }
}

fn derive_layer(
    secret: &[u8; 32],
    context: CallMediaContext,
    label: &[u8],
) -> Result<LayerKey, CallMediaError> {
    let hkdf = Hkdf::<Sha256>::new(Some(&context.call_id), secret);
    let mut info = Vec::with_capacity(label.len() + 16 + 16 + 1 + 1 + 2);
    info.extend_from_slice(label);
    info.extend_from_slice(&context.sender_device_id);
    info.extend_from_slice(&context.recipient_device_id);
    info.push(context.direction);
    info.push(context.media_kind as u8);
    info.extend_from_slice(&context.codec_profile.to_be_bytes());
    let mut material = Zeroizing::new([0u8; 36]);
    hkdf.expand(&info, material.as_mut())
        .map_err(|_| CallMediaError::KdfFailure)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&material[..32]);
    let mut nonce_prefix = [0u8; 4];
    nonce_prefix.copy_from_slice(&material[32..]);
    info.zeroize();
    Ok(LayerKey { key, nonce_prefix })
}

fn nonce(key: &LayerKey, sequence: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&key.nonce_prefix);
    out[4..].copy_from_slice(&sequence.to_be_bytes());
    out
}

fn aad(label: &[u8], header: &[u8; CALL_MEDIA_HEADER_LEN]) -> Vec<u8> {
    let mut result = Vec::with_capacity(label.len() + header.len());
    result.extend_from_slice(label);
    result.extend_from_slice(header);
    result
}

#[derive(Default)]
pub(crate) struct ReplayWindow {
    highest: Option<u64>,
    bitmap: u64,
}

impl ReplayWindow {
    pub(crate) fn preflight(&self, sequence: u64) -> Result<(), CallMediaError> {
        let Some(highest) = self.highest else {
            return Ok(());
        };
        if sequence > highest {
            return Ok(());
        }
        let distance = highest - sequence;
        if distance >= CALL_MEDIA_REPLAY_WINDOW || self.bitmap & (1u64 << distance) != 0 {
            return Err(CallMediaError::ReplayOrTooOld);
        }
        Ok(())
    }

    pub(crate) fn commit(&mut self, sequence: u64) {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.bitmap = 1;
            }
            Some(highest) if sequence > highest => {
                let shift = sequence - highest;
                self.bitmap = if shift >= CALL_MEDIA_REPLAY_WINDOW {
                    1
                } else {
                    (self.bitmap << shift) | 1
                };
                self.highest = Some(sequence);
            }
            Some(highest) => self.bitmap |= 1u64 << (highest - sequence),
        }
    }
}

/// Canonical, domain-separated encoding of a media context, used by the rejoin
/// proof so a tag can never be replayed into another call, direction, media
/// kind, codec profile, or device pair.
fn rejoin_context_bytes(context: &CallMediaContext, frame_version: u8) -> [u8; 53] {
    let mut out = [0u8; 53];
    out[..16].copy_from_slice(&context.call_id);
    out[16..32].copy_from_slice(&context.sender_device_id);
    out[32..48].copy_from_slice(&context.recipient_device_id);
    out[48] = context.direction;
    out[49] = context.media_kind as u8;
    out[50..52].copy_from_slice(&context.codec_profile.to_be_bytes());
    out[52] = frame_version;
    out
}

/// A sender or receiver's single direction/track state. Construct one instance
/// per call ID, direction, media kind, codec profile, and device pair.
pub struct CallMediaSession {
    suite: u16,
    context: CallMediaContext,
    layer1: LayerKey,
    layer2: LayerKey,
    next_sequence: u64,
    replay: ReplayWindow,
}

impl CallMediaSession {
    pub fn new(
        layer1_secret: &[u8; 32],
        layer2_secret: &[u8; 32],
        context: CallMediaContext,
    ) -> Result<Self, CallMediaError> {
        let context = context.validate()?;
        if layer1_secret.iter().all(|byte| *byte == 0)
            || layer2_secret.iter().all(|byte| *byte == 0)
            || layer1_secret == layer2_secret
        {
            return Err(CallMediaError::InvalidSecrets);
        }
        Ok(Self {
            suite: crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            context,
            layer1: derive_layer(layer1_secret, context, LAYER1_INFO)?,
            layer2: derive_layer(layer2_secret, context, LAYER2_INFO)?,
            next_sequence: 0,
            replay: ReplayWindow::default(),
        })
    }

    /// Construct a media session for an explicit, implemented call cipher suite.
    ///
    /// - Suite `1` (`CALL_SUITE_LEGACY_V1_AES256GCM_DUAL`): AES-256-GCM + AES-256-GCM (`SCMF` v1).
    /// - Suite `2` (`CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305`): AES-256-GCM + ChaCha20-Poly1305 (`SCMF` v2).
    ///
    /// Unknown suite IDs fail closed with [`CallMediaError::UnsupportedSuite`].
    pub fn new_for_suite(
        suite_id: u16,
        layer1_secret: &[u8; 32],
        layer2_secret: &[u8; 32],
        context: CallMediaContext,
    ) -> Result<Self, CallMediaError> {
        crate::call_suite::require_implemented(suite_id)
            .map_err(|_| CallMediaError::UnsupportedSuite)?;
        let context = context.validate()?;
        if layer1_secret.iter().all(|byte| *byte == 0)
            || layer2_secret.iter().all(|byte| *byte == 0)
            || layer1_secret == layer2_secret
        {
            return Err(CallMediaError::InvalidSecrets);
        }
        let (layer1_label, layer2_label) = suite_layer_labels(suite_id);
        Ok(Self {
            suite: suite_id,
            context,
            layer1: derive_layer(layer1_secret, context, layer1_label)?,
            layer2: derive_layer(layer2_secret, context, layer2_label)?,
            next_sequence: 0,
            replay: ReplayWindow::default(),
        })
    }

    /// Negotiated call cipher suite ID owning this session.
    pub fn suite(&self) -> u16 {
        self.suite
    }

    /// Encrypt one compressed/encoded frame. The returned bytes are immutable;
    /// retransmissions must resend these exact bytes, never re-encrypt a sequence.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CallMediaError> {
        if plaintext.len() > max_frame_len(self.context.media_kind)
            || plaintext.len() > u32::MAX as usize
        {
            return Err(CallMediaError::FrameTooLarge);
        }
        let sequence = self.next_sequence;
        // Reserve the nonce before either encryption layer. If a later layer
        // fails, retrying must not reuse the inner layer's key and nonce.
        self.next_sequence = sequence
            .checked_add(1)
            .ok_or(CallMediaError::SequenceExhausted)?;
        let header = FrameHeader {
            frame_version: suite_frame_version(self.suite),
            context: self.context,
            sequence,
            plaintext_len: plaintext.len() as u32,
        }
        .encode();
        let (layer1_label, layer2_label) = suite_aad_labels(self.suite);
        let layer1_aad = aad(layer1_label, &header);
        let layer2_aad = aad(layer2_label, &header);
        let layer1_cipher = Aes256Gcm::new_from_slice(&self.layer1.key)
            .map_err(|_| CallMediaError::EncryptionFailed)?
            .encrypt(
                &nonce(&self.layer1, sequence).into(),
                Payload {
                    msg: plaintext,
                    aad: &layer1_aad,
                },
            )
            .map_err(|_| CallMediaError::EncryptionFailed)?;
        let mut layer1_cipher = Zeroizing::new(layer1_cipher);
        let layer2_nonce = nonce(&self.layer2, sequence);
        let layer2_cipher =
            if self.suite == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
                ChaCha20Poly1305::new_from_slice(&self.layer2.key)
                    .map_err(|_| CallMediaError::EncryptionFailed)?
                    .encrypt(
                        &layer2_nonce.into(),
                        Payload {
                            msg: &layer1_cipher,
                            aad: &layer2_aad,
                        },
                    )
                    .map_err(|_| CallMediaError::EncryptionFailed)?
            } else {
                Aes256Gcm::new_from_slice(&self.layer2.key)
                    .map_err(|_| CallMediaError::EncryptionFailed)?
                    .encrypt(
                        &layer2_nonce.into(),
                        Payload {
                            msg: &layer1_cipher,
                            aad: &layer2_aad,
                        },
                    )
                    .map_err(|_| CallMediaError::EncryptionFailed)?
            };
        layer1_cipher.zeroize();
        let mut output = Vec::with_capacity(CALL_MEDIA_HEADER_LEN + layer2_cipher.len());
        output.extend_from_slice(&header);
        output.extend_from_slice(&layer2_cipher);
        Ok(output)
    }

    /// Authenticate the outer layer first, then the inner layer. Replay state is
    /// committed only after both tags and the expected call/track context verify.
    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>, CallMediaError> {
        if frame.len() < CALL_MEDIA_HEADER_LEN + 2 * CALL_MEDIA_TAG_BYTES
            || frame.len()
                > CALL_MEDIA_HEADER_LEN
                    + max_frame_len(self.context.media_kind)
                    + 2 * CALL_MEDIA_TAG_BYTES
        {
            return Err(CallMediaError::InvalidFrame);
        }
        let header = FrameHeader::decode(frame)?;
        if header.frame_version != suite_frame_version(self.suite) {
            return Err(CallMediaError::UnsupportedSuite);
        }
        if header.context != self.context {
            return Err(CallMediaError::WrongCallOrTrack);
        }
        let expected_len = header.plaintext_len as usize;
        if frame.len() != CALL_MEDIA_HEADER_LEN + expected_len + 2 * CALL_MEDIA_TAG_BYTES {
            return Err(CallMediaError::InvalidFrame);
        }
        self.replay.preflight(header.sequence)?;
        let encoded_header: &[u8; CALL_MEDIA_HEADER_LEN] = frame[..CALL_MEDIA_HEADER_LEN]
            .try_into()
            .map_err(|_| CallMediaError::InvalidFrame)?;
        let (layer1_label, layer2_label) = suite_aad_labels(self.suite);
        let layer1_aad = aad(layer1_label, encoded_header);
        let layer2_aad = aad(layer2_label, encoded_header);
        let layer2_nonce = nonce(&self.layer2, header.sequence);
        let mut layer1_cipher = Zeroizing::new(
            if self.suite == crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 {
                ChaCha20Poly1305::new_from_slice(&self.layer2.key)
                    .map_err(|_| CallMediaError::AuthenticationFailed)?
                    .decrypt(
                        &layer2_nonce.into(),
                        Payload {
                            msg: &frame[CALL_MEDIA_HEADER_LEN..],
                            aad: &layer2_aad,
                        },
                    )
                    .map_err(|_| CallMediaError::AuthenticationFailed)?
            } else {
                Aes256Gcm::new_from_slice(&self.layer2.key)
                    .map_err(|_| CallMediaError::AuthenticationFailed)?
                    .decrypt(
                        &layer2_nonce.into(),
                        Payload {
                            msg: &frame[CALL_MEDIA_HEADER_LEN..],
                            aad: &layer2_aad,
                        },
                    )
                    .map_err(|_| CallMediaError::AuthenticationFailed)?
            },
        );
        if layer1_cipher.len() != expected_len + CALL_MEDIA_TAG_BYTES {
            layer1_cipher.zeroize();
            return Err(CallMediaError::InvalidFrame);
        }
        let plaintext = Aes256Gcm::new_from_slice(&self.layer1.key)
            .map_err(|_| CallMediaError::AuthenticationFailed)?
            .decrypt(
                &nonce(&self.layer1, header.sequence).into(),
                Payload {
                    msg: &layer1_cipher,
                    aad: &layer1_aad,
                },
            )
            .map_err(|_| CallMediaError::AuthenticationFailed)?;
        layer1_cipher.zeroize();
        if plaintext.len() != expected_len {
            return Err(CallMediaError::InvalidFrame);
        }
        self.replay.commit(header.sequence);
        Ok(plaintext)
    }

    pub fn context(&self) -> CallMediaContext {
        self.context
    }

    /// Reconnect ("rejoin") proof for this direction/track.
    ///
    /// The shared core derives it from both endpoint media keys, so a peer can
    /// only produce a matching tag while it still holds the same pair of call
    /// keys. The tag is bound to the full media context and to a caller-supplied
    /// fresh nonce, which makes it useless as a recorded token in any other call,
    /// direction, media kind, profile, or reconnect attempt.
    ///
    /// Clients verify a peer tag with the matching peer-side session (same
    /// context) before letting the call lifecycle leave `Reconnecting`.
    pub fn rejoin_tag(&self, nonce: &[u8; 32]) -> Result<[u8; 32], CallMediaError> {
        let mac = self.rejoin_mac(nonce)?;
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&mac.finalize().into_bytes());
        Ok(tag)
    }

    /// Verify a peer reconnect proof against this session's own derived key.
    ///
    /// This is the only place a rejoin tag is compared. The comparison is a
    /// constant-time HMAC verification performed in shared core, so no client
    /// (WebAssembly, JNI, or Swift) can introduce a timing leak or a weaker
    /// string comparison of its own.
    pub fn verify_rejoin_tag(
        &self,
        nonce: &[u8; 32],
        peer_tag: &[u8; 32],
    ) -> Result<bool, CallMediaError> {
        let mac = self.rejoin_mac(nonce)?;
        Ok(mac.verify_slice(peer_tag).is_ok())
    }

    fn rejoin_mac(&self, nonce: &[u8; 32]) -> Result<Hmac<Sha256>, CallMediaError> {
        if nonce.iter().all(|byte| *byte == 0) {
            return Err(CallMediaError::InvalidSecrets);
        }
        let mut subkey = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&self.layer2.key)
            .map_err(|_| CallMediaError::EncryptionFailed)?;
        subkey.update(REJOIN_KEY_LABEL);
        subkey.update(&self.layer1.key);
        let derived = subkey.finalize().into_bytes();
        let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&derived)
            .map_err(|_| CallMediaError::EncryptionFailed)?;
        mac.update(REJOIN_LABEL);
        mac.update(&rejoin_context_bytes(
            &self.context,
            suite_frame_version(self.suite),
        ));
        mac.update(nonce);
        Ok(mac)
    }
}

/// Compute the reconnect rejoin proof for a media session.
///
/// Returns 1 on success, -1 for a null/invalid argument, -2 if the session lock is
/// poisoned, and -3 if the nonce is all-zero. The 32-byte tag is written to
/// `output`; callers must compare it in constant time against the peer tag.
///
/// # Safety
/// `handle` must be live, `nonce` must reference 32 readable bytes, and `output`
/// must reference 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_media_rejoin_tag(
    handle: *mut SereinCallMediaSession,
    nonce: *const u8,
    output: *mut u8,
) -> i32 {
    if handle.is_null() || nonce.is_null() || output.is_null() {
        return -1;
    }
    let session = unsafe { &*handle };
    let session = match session.0.lock() {
        Ok(value) => value,
        Err(_) => return -2,
    };
    let nonce_bytes: [u8; 32] = unsafe { std::ptr::read(nonce as *const [u8; 32]) };
    match session.rejoin_tag(&nonce_bytes) {
        Ok(tag) => {
            unsafe { std::ptr::copy_nonoverlapping(tag.as_ptr(), output, 32) };
            1
        }
        Err(CallMediaError::InvalidSecrets) => -3,
        Err(_) => -2,
    }
}

/// Verify a peer reconnect rejoin proof against this session's derived key.
///
/// Returns 1 when the tag matches, 0 when it does not, -1 for a null argument,
/// -2 if the session lock is poisoned, and -3 for an all-zero nonce. The comparison happens here in constant time so every client shares one
/// verification path.
///
/// # Safety
/// `handle` must be live, and `nonce` and `peer_tag` must each reference 32
/// readable bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_media_verify_rejoin(
    handle: *mut SereinCallMediaSession,
    nonce: *const u8,
    peer_tag: *const u8,
) -> i32 {
    if handle.is_null() || nonce.is_null() || peer_tag.is_null() {
        return -1;
    }
    let session = unsafe { &*handle };
    let session = match session.0.lock() {
        Ok(value) => value,
        Err(_) => return -2,
    };
    let nonce_bytes: [u8; 32] = unsafe { core::slice::from_raw_parts(nonce, 32) }
        .try_into()
        .expect("fixed-length rejoin nonce");
    let peer_bytes: [u8; 32] = unsafe { core::slice::from_raw_parts(peer_tag, 32) }
        .try_into()
        .expect("fixed-length rejoin tag");
    match session.verify_rejoin_tag(&nonce_bytes, &peer_bytes) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(CallMediaError::InvalidSecrets) => -3,
        Err(_) => -2,
    }
}

/// Opaque synchronized handle shared by the C, JNI, Swift, and WebAssembly APIs.
pub struct SereinCallMediaSession(Mutex<CallMediaSession>);

impl SereinCallMediaSession {
    pub(crate) fn from_session(session: CallMediaSession) -> Self {
        Self(Mutex::new(session))
    }
}

/// Encrypt into caller-owned output. Returns wire bytes written, or a negative error.
/// # Safety
/// Handle must be live; input/output buffers must be valid and non-overlapping.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_media_encrypt(
    handle: *mut SereinCallMediaSession,
    plaintext: *const u8,
    plaintext_len: usize,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if handle.is_null() || output.is_null() || (plaintext_len > 0 && plaintext.is_null()) {
        return -1;
    }
    let session = unsafe { &*handle };
    let mut session = match session.0.lock() {
        Ok(v) => v,
        Err(_) => return -2,
    };
    if plaintext_len > max_frame_len(session.context.media_kind) {
        return -3;
    }
    let required_capacity = match CALL_MEDIA_HEADER_LEN
        .checked_add(plaintext_len)
        .and_then(|value| value.checked_add(32))
    {
        Some(value) => value,
        None => return -3,
    };
    if output_capacity < required_capacity {
        return -5;
    }
    let clear: &[u8] = if plaintext_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(plaintext, plaintext_len) }
    };
    let frame = match session.encrypt(clear) {
        Ok(value) => value,
        Err(CallMediaError::SequenceExhausted) => return -4,
        Err(_) => return -2,
    };
    if output_capacity < frame.len() {
        return -5;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(frame.as_ptr(), output, frame.len());
    }
    frame.len() as isize
}

/// Decrypt a complete frame into caller-owned output. State changes only on success.
/// # Safety
/// Handle must be live; input/output buffers must be valid and non-overlapping.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_media_decrypt(
    handle: *mut SereinCallMediaSession,
    frame: *const u8,
    frame_len: usize,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if handle.is_null() || frame.is_null() || (output_capacity > 0 && output.is_null()) {
        return -1;
    }
    let session = unsafe { &*handle };
    let mut session = match session.0.lock() {
        Ok(v) => v,
        Err(_) => return -2,
    };
    let max_len = max_frame_len(session.context.media_kind);
    if !(CALL_MEDIA_HEADER_LEN + 32..=CALL_MEDIA_HEADER_LEN + max_len + 32).contains(&frame_len) {
        return -3;
    }
    let wire = unsafe { slice::from_raw_parts(frame, frame_len) };
    let header = match FrameHeader::decode(&wire[..CALL_MEDIA_HEADER_LEN]) {
        Ok(value) => value,
        Err(CallMediaError::UnsupportedSuite) => return -8,
        Err(_) => return -3,
    };
    if header.frame_version != suite_frame_version(session.suite) {
        return -8;
    }
    if header.context != session.context {
        return -5;
    }
    if header.plaintext_len as usize > output_capacity {
        return -7;
    }
    let plaintext = match session.decrypt(wire) {
        Ok(value) => Zeroizing::new(value),
        Err(CallMediaError::ReplayOrTooOld) => return -4,
        Err(CallMediaError::WrongCallOrTrack) => return -5,
        Err(CallMediaError::UnsupportedSuite) => return -8,
        Err(CallMediaError::FrameTooLarge | CallMediaError::InvalidFrame) => return -3,
        Err(_) => return -6,
    };
    if plaintext.len() > output_capacity {
        return -7;
    }
    if !plaintext.is_empty() {
        unsafe {
            std::ptr::copy_nonoverlapping(plaintext.as_ptr(), output, plaintext.len());
        }
    }
    plaintext.len() as isize
}

/// Return the call cipher suite ID owning this media session, or `0` on null/poisoned handle.
/// # Safety
/// A non-null handle must be live.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_media_suite(handle: *const SereinCallMediaSession) -> u16 {
    if handle.is_null() {
        return 0;
    }
    match unsafe { &*handle }.0.lock() {
        Ok(session) => session.suite(),
        Err(_) => 0,
    }
}

/// # Safety
/// A non-null handle must be a live value returned by the confirmed-handshake media-session constructor.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_media_free(handle: *mut SereinCallMediaSession) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(kind: MediaKind) -> CallMediaContext {
        CallMediaContext {
            call_id: [1; 16],
            sender_device_id: [2; 16],
            recipient_device_id: [3; 16],
            direction: 0,
            media_kind: kind,
            codec_profile: if kind == MediaKind::Audio { 1 } else { 0x101 },
        }
    }
    fn secrets() -> ([u8; 32], [u8; 32]) {
        ([0x11; 32], [0x22; 32])
    }
    fn pair(kind: MediaKind) -> (CallMediaSession, CallMediaSession) {
        let (layer1, layer2) = secrets();
        let sender = CallMediaSession::new(&layer1, &layer2, context(kind)).unwrap();
        let mut receiver_context = context(kind);
        receiver_context.direction = 0;
        let receiver = CallMediaSession::new(&layer1, &layer2, receiver_context).unwrap();
        (sender, receiver)
    }

    #[test]
    fn audio_and_video_frames_round_trip_in_two_independent_layers() {
        for (kind, payload) in [
            (MediaKind::Audio, vec![0x61; 128]),
            (MediaKind::Video, vec![0x76; 64 * 1024]),
        ] {
            let (mut sender, mut receiver) = pair(kind);
            let frame = sender.encrypt(&payload).unwrap();
            assert_eq!(frame.len(), CALL_MEDIA_HEADER_LEN + payload.len() + 32);
            assert_eq!(&frame[..4], MAGIC);
            assert_eq!(receiver.decrypt(&frame).unwrap(), payload);
        }
    }

    #[test]
    fn sender_sequences_advance_and_exhaust_without_wrapping() {
        let (mut sender, mut receiver) = pair(MediaKind::Audio);
        let first = sender.encrypt(b"first").unwrap();
        let second = sender.encrypt(b"second").unwrap();
        assert_eq!(FrameHeader::decode(&first).unwrap().sequence, 0);
        assert_eq!(FrameHeader::decode(&second).unwrap().sequence, 1);
        assert_eq!(receiver.decrypt(&first).unwrap(), b"first");
        assert_eq!(receiver.decrypt(&second).unwrap(), b"second");
        sender.next_sequence = u64::MAX;
        assert_eq!(
            sender.encrypt(b"exhausted"),
            Err(CallMediaError::SequenceExhausted)
        );
        assert_eq!(sender.next_sequence, u64::MAX);
    }

    #[test]
    fn both_existing_media_layers_are_required_for_audio_and_video_round_trip() {
        // Functional coverage of the existing v1 format only: both layers use
        // AES-GCM and do not meet the separate-types product requirement.
        for kind in [MediaKind::Audio, MediaKind::Video] {
            let (layer1, layer2) = secrets();
            let mut sender = CallMediaSession::new(&layer1, &layer2, context(kind)).unwrap();
            let frame = sender.encrypt(b"encoded test frame").unwrap();
            let mut wrong_inner =
                CallMediaSession::new(&[0x33; 32], &layer2, context(kind)).unwrap();
            let mut wrong_outer =
                CallMediaSession::new(&layer1, &[0x44; 32], context(kind)).unwrap();
            for receiver in [&mut wrong_inner, &mut wrong_outer] {
                assert_eq!(
                    receiver.decrypt(&frame),
                    Err(CallMediaError::AuthenticationFailed)
                );
            }
            let mut receiver = CallMediaSession::new(&layer1, &layer2, context(kind)).unwrap();
            assert_eq!(receiver.decrypt(&frame).unwrap(), b"encoded test frame");
            assert_eq!(
                receiver.decrypt(&frame),
                Err(CallMediaError::ReplayOrTooOld)
            );
        }
    }

    #[test]
    fn rejoin_tags_match_only_for_the_same_context_and_nonce() {
        let nonce = [0x5a; 32];
        let (sender, receiver) = pair(MediaKind::Audio);
        // Both endpoints construct identical sessions for a given direction, so a
        // rejoin tag proves the peer still holds the same pair of call keys.
        assert_eq!(
            sender.rejoin_tag(&nonce).unwrap(),
            receiver.rejoin_tag(&nonce).unwrap()
        );

        // A different nonce (another reconnect attempt) yields a different tag.
        let other_nonce = [0x5b; 32];
        assert_ne!(
            sender.rejoin_tag(&nonce).unwrap(),
            sender.rejoin_tag(&other_nonce).unwrap()
        );

        // A different direction is a different context, so the tag cannot be
        // replayed from the opposite direction's session.
        let (layer1, layer2) = secrets();
        let mut opposite_context = context(MediaKind::Audio);
        opposite_context.direction = 1;
        let opposite = CallMediaSession::new(&layer1, &layer2, opposite_context).unwrap();
        assert_ne!(
            sender.rejoin_tag(&nonce).unwrap(),
            opposite.rejoin_tag(&nonce).unwrap()
        );

        // A different codec profile is also a different context.
        let mut pcm_context = context(MediaKind::Audio);
        pcm_context.codec_profile = 2;
        let pcm = CallMediaSession::new(&layer1, &layer2, pcm_context).unwrap();
        assert_ne!(
            sender.rejoin_tag(&nonce).unwrap(),
            pcm.rejoin_tag(&nonce).unwrap()
        );

        // A different call is a different context.
        let mut other_call_context = context(MediaKind::Audio);
        other_call_context.call_id = [9; 16];
        let other_call = CallMediaSession::new(&layer1, &layer2, other_call_context).unwrap();
        assert_ne!(
            sender.rejoin_tag(&nonce).unwrap(),
            other_call.rejoin_tag(&nonce).unwrap()
        );
    }

    #[test]
    fn rejoin_tag_rejects_a_zero_nonce_and_foreign_key_material() {
        let (sender, _) = pair(MediaKind::Audio);
        assert!(sender.rejoin_tag(&[0; 32]).is_err());
        let mut same_context = context(MediaKind::Audio);
        same_context.call_id = [1; 16];
        let foreign = CallMediaSession::new(&[0x33; 32], &[0x44; 32], same_context).unwrap();
        assert_ne!(
            sender.rejoin_tag(&[7; 32]).unwrap(),
            foreign.rejoin_tag(&[7; 32]).unwrap()
        );
    }

    #[test]
    fn rejoin_verification_accepts_only_the_peer_side_of_the_same_context() {
        let (sender, receiver) = pair(MediaKind::Audio);
        let nonce = [0x5a; 32];
        let sender_tag = sender.rejoin_tag(&nonce).unwrap();
        let receiver_tag = receiver.rejoin_tag(&nonce).unwrap();
        // Each endpoint accepts the peer's tag for the same attempt nonce.
        assert!(sender.verify_rejoin_tag(&nonce, &receiver_tag).unwrap());
        assert!(receiver.verify_rejoin_tag(&nonce, &sender_tag).unwrap());
        // A tag from another reconnect attempt does not verify.
        let other_nonce = [0x5b; 32];
        let stale = sender.rejoin_tag(&other_nonce).unwrap();
        assert!(!sender.verify_rejoin_tag(&nonce, &stale).unwrap());
        // A single flipped bit is rejected.
        let mut tampered = sender_tag;
        tampered[31] ^= 0x01;
        assert!(!sender.verify_rejoin_tag(&nonce, &tampered).unwrap());
        // A zero nonce is refused instead of verified.
        assert!(sender.verify_rejoin_tag(&[0; 32], &sender_tag).is_err());
    }

    #[test]
    fn rejoin_verification_ffi_reports_match_mismatch_and_errors() {
        let (layer1, layer2) = secrets();
        let session = SereinCallMediaSession::from_session(
            CallMediaSession::new(&layer1, &layer2, context(MediaKind::Audio)).unwrap(),
        );
        let handle = &session as *const SereinCallMediaSession as *mut SereinCallMediaSession;
        let nonce = [0x11; 32];
        let tag = session.0.lock().unwrap().rejoin_tag(&nonce).unwrap();
        assert_eq!(
            unsafe { serein_core_call_media_verify_rejoin(handle, nonce.as_ptr(), tag.as_ptr()) },
            1
        );
        let mut wrong = tag;
        wrong[0] ^= 0xff;
        assert_eq!(
            unsafe { serein_core_call_media_verify_rejoin(handle, nonce.as_ptr(), wrong.as_ptr()) },
            0
        );
        let zero = [0u8; 32];
        assert_eq!(
            unsafe { serein_core_call_media_verify_rejoin(handle, zero.as_ptr(), tag.as_ptr()) },
            -3
        );
        assert_eq!(
            unsafe {
                serein_core_call_media_verify_rejoin(
                    std::ptr::null_mut(),
                    nonce.as_ptr(),
                    tag.as_ptr(),
                )
            },
            -1
        );
        assert_eq!(
            unsafe {
                serein_core_call_media_verify_rejoin(handle, nonce.as_ptr(), std::ptr::null())
            },
            -1
        );
    }

    #[test]
    fn rejoin_ffi_writes_a_tag_and_rejects_invalid_arguments() {
        let (layer1, layer2) = secrets();
        let session = SereinCallMediaSession::from_session(
            CallMediaSession::new(&layer1, &layer2, context(MediaKind::Audio)).unwrap(),
        );
        let handle = &session as *const SereinCallMediaSession as *mut SereinCallMediaSession;
        let nonce = [0x11; 32];
        let mut tag = [0u8; 32];
        assert_eq!(
            unsafe { serein_core_call_media_rejoin_tag(handle, nonce.as_ptr(), tag.as_mut_ptr()) },
            1
        );
        assert_eq!(tag, session.0.lock().unwrap().rejoin_tag(&nonce).unwrap());
        let zero = [0u8; 32];
        assert_eq!(
            unsafe { serein_core_call_media_rejoin_tag(handle, zero.as_ptr(), tag.as_mut_ptr()) },
            -3
        );
        assert_eq!(
            unsafe {
                serein_core_call_media_rejoin_tag(
                    std::ptr::null_mut(),
                    nonce.as_ptr(),
                    tag.as_mut_ptr(),
                )
            },
            -1
        );
        assert_eq!(
            unsafe {
                serein_core_call_media_rejoin_tag(handle, nonce.as_ptr(), std::ptr::null_mut())
            },
            -1
        );
    }

    #[test]
    fn tampering_and_wrong_context_fail_closed() {
        let (mut sender, mut receiver) = pair(MediaKind::Video);
        let mut frame = sender.encrypt(b"encoded-frame").unwrap();
        frame[CALL_MEDIA_HEADER_LEN + 5] ^= 1;
        assert_eq!(
            receiver.decrypt(&frame),
            Err(CallMediaError::AuthenticationFailed)
        );
        let mut altered = sender.encrypt(b"another-frame").unwrap();
        altered[9] ^= 1;
        assert_eq!(
            receiver.decrypt(&altered),
            Err(CallMediaError::WrongCallOrTrack)
        );
        let mut altered_codec = sender.encrypt(b"third-frame").unwrap();
        altered_codec[8] ^= 1;
        assert_eq!(
            receiver.decrypt(&altered_codec),
            Err(CallMediaError::WrongCallOrTrack)
        );
    }

    #[test]
    fn replay_window_allows_bounded_reordering_once_and_rejects_duplicates() {
        let (mut sender, mut receiver) = pair(MediaKind::Audio);
        let frames: Vec<_> = (0..8).map(|n| sender.encrypt(&[n]).unwrap()).collect();
        assert_eq!(receiver.decrypt(&frames[5]).unwrap(), [5]);
        assert_eq!(receiver.decrypt(&frames[2]).unwrap(), [2]);
        assert_eq!(
            receiver.decrypt(&frames[5]),
            Err(CallMediaError::ReplayOrTooOld)
        );
        assert_eq!(receiver.decrypt(&frames[0]).unwrap(), [0]);
    }

    #[test]
    fn failed_authentication_does_not_consume_sequence() {
        let (mut sender, mut receiver) = pair(MediaKind::Audio);
        let mut forged = sender.encrypt(b"x").unwrap();
        forged[CALL_MEDIA_HEADER_LEN] ^= 0x80;
        assert_eq!(
            receiver.decrypt(&forged),
            Err(CallMediaError::AuthenticationFailed)
        );
        let valid = sender.encrypt(b"y").unwrap();
        assert_eq!(receiver.decrypt(&valid).unwrap(), b"y");
    }

    #[test]
    fn media_types_calls_directions_and_layer_secrets_are_domain_separated() {
        let (layer1, layer2) = secrets();
        let mut audio = CallMediaSession::new(&layer1, &layer2, context(MediaKind::Audio)).unwrap();
        let mut video = CallMediaSession::new(&layer1, &layer2, context(MediaKind::Video)).unwrap();
        let audio_frame = audio.encrypt(b"same").unwrap();
        let video_frame = video.encrypt(b"same").unwrap();
        assert_ne!(audio_frame, video_frame);
        assert_eq!(
            CallMediaSession::new(&layer1, &layer1, context(MediaKind::Audio)).err(),
            Some(CallMediaError::InvalidSecrets)
        );
        assert_eq!(
            CallMediaSession::new(&[0; 32], &layer2, context(MediaKind::Audio)).err(),
            Some(CallMediaError::InvalidSecrets)
        );
    }

    #[test]
    fn strict_context_and_size_bounds_are_enforced() {
        let (layer1, layer2) = secrets();
        let mut bad_context = context(MediaKind::Audio);
        bad_context.direction = 2;
        assert!(CallMediaSession::new(&layer1, &layer2, bad_context).is_err());
        let mut audio = CallMediaSession::new(&layer1, &layer2, context(MediaKind::Audio)).unwrap();
        assert_eq!(
            audio.encrypt(&vec![0; CALL_MEDIA_MAX_AUDIO_FRAME_BYTES + 1]),
            Err(CallMediaError::FrameTooLarge)
        );
        let (mut sender, mut receiver) = pair(MediaKind::Audio);
        let mut frame = sender.encrypt(b"x").unwrap();
        frame[4] = 0xff;
        assert_eq!(receiver.decrypt(&frame), Err(CallMediaError::InvalidFrame));
    }

    #[test]
    fn call_and_device_contexts_change_keys_and_prevent_cross_call_decrypt() {
        let (layer1, layer2) = secrets();
        let mut sender =
            CallMediaSession::new(&layer1, &layer2, context(MediaKind::Audio)).unwrap();
        let frame = sender.encrypt(b"frame").unwrap();
        let mut other_call = context(MediaKind::Audio);
        other_call.call_id = [9; 16];
        let mut receiver = CallMediaSession::new(&layer1, &layer2, other_call).unwrap();
        assert_eq!(
            receiver.decrypt(&frame),
            Err(CallMediaError::WrongCallOrTrack)
        );
    }

    #[test]
    fn c_abi_capacity_errors_do_not_consume_sender_or_receiver_state() {
        let (layer1, layer2) = secrets();
        let ctx = context(MediaKind::Audio);
        let sender_session = CallMediaSession::new(&layer1, &layer2, ctx).unwrap();
        let receiver_session = CallMediaSession::new(&layer1, &layer2, ctx).unwrap();
        let sender = Box::into_raw(Box::new(SereinCallMediaSession::from_session(
            sender_session,
        )));
        let receiver = Box::into_raw(Box::new(SereinCallMediaSession::from_session(
            receiver_session,
        )));
        let clear = *b"abc";
        let mut undersized = [0u8; CALL_MEDIA_HEADER_LEN + 32 + 2];
        assert_eq!(
            unsafe {
                serein_core_call_media_encrypt(
                    sender,
                    clear.as_ptr(),
                    clear.len(),
                    undersized.as_mut_ptr(),
                    undersized.len(),
                )
            },
            -5
        );
        let mut wire = [0u8; CALL_MEDIA_HEADER_LEN + 32 + 3];
        assert_eq!(
            unsafe {
                serein_core_call_media_encrypt(
                    sender,
                    clear.as_ptr(),
                    clear.len(),
                    wire.as_mut_ptr(),
                    wire.len(),
                )
            },
            wire.len() as isize
        );
        assert_eq!(&wire[57..65], &[0; 8]);
        let mut too_small = [0u8; 2];
        assert_eq!(
            unsafe {
                serein_core_call_media_decrypt(
                    receiver,
                    wire.as_ptr(),
                    wire.len(),
                    too_small.as_mut_ptr(),
                    too_small.len(),
                )
            },
            -7
        );
        let mut plaintext = [0u8; 3];
        assert_eq!(
            unsafe {
                serein_core_call_media_decrypt(
                    receiver,
                    wire.as_ptr(),
                    wire.len(),
                    plaintext.as_mut_ptr(),
                    plaintext.len(),
                )
            },
            3
        );
        assert_eq!(&plaintext, b"abc");
        assert_eq!(
            unsafe { serein_core_call_media_suite(sender) },
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL
        );
        // A v2 frame header must never be silently reinterpreted as a v1 frame.
        let mut v2_wire = wire;
        v2_wire[4] = CALL_MEDIA_SUITE_V2_VERSION;
        assert_eq!(
            unsafe {
                serein_core_call_media_decrypt(
                    receiver,
                    v2_wire.as_ptr(),
                    v2_wire.len(),
                    plaintext.as_mut_ptr(),
                    plaintext.len(),
                )
            },
            -8
        );
        unsafe {
            serein_core_call_media_free(sender);
            serein_core_call_media_free(receiver);
        }
    }

    #[test]
    fn interop_vector_scmf_v1_header_and_suite_boundaries() {
        // Cross-platform SCMF v1 test vector inputs (shared with Web/Android/iOS specs).
        let (layer1, layer2) = secrets();
        let ctx = context(MediaKind::Audio);
        let mut sender = CallMediaSession::new_for_suite(
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            &layer1,
            &layer2,
            ctx,
        )
        .unwrap();
        let mut receiver = CallMediaSession::new_for_suite(
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL,
            &layer1,
            &layer2,
            ctx,
        )
        .unwrap();
        assert_eq!(
            sender.suite(),
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL
        );
        let payload = b"SEREIN-INTEROP-AUDIO-FRAME-V1";
        let wire = sender.encrypt(payload).unwrap();
        // Fixed SCMF v1 header layout check:
        // [0..4]="SCMF", [4]=version(1), [5]=kind(1), [6]=dir(0), [7..9]=profile_be(1),
        // [9..25]=call_id, [25..41]=sender_id, [41..57]=recipient_id,
        // [57..65]=sequence_be(0), [65..69]=plaintext_len_be(29).
        assert_eq!(&wire[..4], b"SCMF");
        assert_eq!(wire[4], CALL_MEDIA_VERSION);
        assert_eq!(wire[5], MediaKind::Audio as u8);
        assert_eq!(wire[6], 0);
        assert_eq!(u16::from_be_bytes([wire[7], wire[8]]), 1);
        assert_eq!(&wire[9..25], &ctx.call_id);
        assert_eq!(&wire[25..41], &ctx.sender_device_id);
        assert_eq!(&wire[41..57], &ctx.recipient_device_id);
        assert_eq!(u64::from_be_bytes(wire[57..65].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_be_bytes(wire[65..69].try_into().unwrap()),
            payload.len() as u32
        );
        assert_eq!(
            wire.len(),
            CALL_MEDIA_HEADER_LEN + payload.len() + 2 * CALL_MEDIA_TAG_BYTES
        );
        // Reserved/other-suite frame version rejected distinctly (never reinterpreted as v1).
        let mut v2_frame = wire.clone();
        v2_frame[4] = CALL_MEDIA_SUITE_V2_VERSION;
        assert_eq!(receiver.decrypt(&v2_frame), Err(CallMediaError::UnsupportedSuite));
        // Unknown frame version rejected as invalid.
        let mut unknown_frame = wire.clone();
        unknown_frame[4] = 99;
        assert_eq!(receiver.decrypt(&unknown_frame), Err(CallMediaError::InvalidFrame));
        // Original valid v1 frame still decrypts cleanly because replay state was untouched.
        assert_eq!(receiver.decrypt(&wire).unwrap(), payload);

        // Suite 2 (AES-256-GCM inner + ChaCha20-Poly1305 outer) round-trip and strict isolation.
        let mut v2_sender = CallMediaSession::new_for_suite(
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            &layer1,
            &layer2,
            ctx,
        )
        .unwrap();
        let mut v2_receiver = CallMediaSession::new_for_suite(
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            &layer1,
            &layer2,
            ctx,
        )
        .unwrap();
        assert_eq!(
            v2_sender.suite(),
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305
        );
        let v2_wire = v2_sender.encrypt(payload).unwrap();
        assert_eq!(v2_wire[4], CALL_MEDIA_SUITE_V2_VERSION);
        assert_ne!(v2_wire[CALL_MEDIA_HEADER_LEN..], wire[CALL_MEDIA_HEADER_LEN..]);
        // A suite 2 session must reject a v1 frame, and a suite 1 session rejects a v2 frame.
        assert_eq!(v2_receiver.decrypt(&wire), Err(CallMediaError::UnsupportedSuite));
        assert_eq!(v2_receiver.decrypt(&v2_wire).unwrap(), payload);
        // Rejoin tags are domain-separated by suite frame version.
        let nonce = [0x9A; 32];
        assert_ne!(
            v2_sender.rejoin_tag(&nonce).unwrap(),
            sender.rejoin_tag(&nonce).unwrap()
        );
        // Unknown suite IDs still fail closed.
        assert!(matches!(
            CallMediaSession::new_for_suite(99, &layer1, &layer2, ctx),
            Err(CallMediaError::UnsupportedSuite)
        ));
    }

    #[test]
    fn suite_v2_audio_and_video_round_trip_with_distinct_aead_layers() {
        let (layer1, layer2) = secrets();
        for (kind, payload) in [
            (MediaKind::Audio, vec![0x42; 160]),
            (MediaKind::Video, vec![0x76; 32 * 1024]),
        ] {
            let ctx = context(kind);
            let mut sender = CallMediaSession::new_for_suite(
                crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
                &layer1,
                &layer2,
                ctx,
            )
            .unwrap();
            let mut receiver = CallMediaSession::new_for_suite(
                crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
                &layer1,
                &layer2,
                ctx,
            )
            .unwrap();
            let wire = sender.encrypt(&payload).unwrap();
            assert_eq!(wire[4], CALL_MEDIA_SUITE_V2_VERSION);
            // Test corruption before consuming this sequence in the receiver.
            let mut tampered = wire.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert_eq!(
                receiver.decrypt(&tampered),
                Err(CallMediaError::AuthenticationFailed)
            );
            assert_eq!(receiver.decrypt(&wire).unwrap(), payload);
        }
    }
}
