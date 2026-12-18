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
use hkdf::Hkdf;
use p256::ecdsa::SigningKey;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::call_media::{CallMediaError, ReplayWindow};
use crate::call_room_keys::{
    sign_group_frame, verify_group_frame, RoomKeyError, RoomSenderKeys,
};

/// Version byte of the group frame header.
pub const ROOM_FRAME_HEADER_VERSION: u8 = 1;
/// Fixed header: version, kind, profile, call, epoch, roster, sender, sequence, length.
pub const ROOM_FRAME_HEADER_BYTES: usize = 1 + 1 + 2 + 16 + 8 + 32 + 16 + 8 + 4;
/// AES-GCM tag per layer.
pub const ROOM_FRAME_TAG_BYTES: usize = 16;
/// Absolute video plaintext cap; audio has its own smaller bound.
pub const ROOM_FRAME_MAX_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024
    - ROOM_FRAME_HEADER_BYTES - 2 * ROOM_FRAME_TAG_BYTES
    - crate::call_room_keys::ROOM_FRAME_PREFIX_BYTES - crate::call_room_keys::ROOM_SIGNATURE_MAX_BYTES;

const SENDER_LAYER1: &[u8] = b"Serein/call-room-media/v1/sender-layer1\0";
const SENDER_LAYER2: &[u8] = b"Serein/call-room-media/v1/sender-layer2\0";
const LAYER1_AAD: &[u8] = b"Serein/call-room-frame/v1/layer1\0";
const LAYER2_AAD: &[u8] = b"Serein/call-room-frame/v1/layer2\0";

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
        }
    }
}

impl std::error::Error for RoomMediaError {}

impl From<RoomKeyError> for RoomMediaError {
    fn from(error: RoomKeyError) -> Self {
        match error {
            RoomKeyError::InvalidSignature => Self::InvalidSignature,
            RoomKeyError::InvalidInput => Self::InvalidContext,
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
    fn header(&self, sequence: u64, plaintext_len: usize) -> [u8; ROOM_FRAME_HEADER_BYTES] {
        let mut out = [0_u8; ROOM_FRAME_HEADER_BYTES];
        out[0] = ROOM_FRAME_HEADER_VERSION;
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
    Ok(RoomLayerKey {
        key,
        nonce_prefix,
    })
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
    if kind == 1 { crate::call_media::CALL_MEDIA_MAX_AUDIO_FRAME_BYTES } else { ROOM_FRAME_MAX_PLAINTEXT_BYTES }
}

/// Sending side for one media kind in one room epoch.
pub struct RoomMediaSender {
    context: RoomMediaContext,
    layer1: RoomLayerKey,
    layer2: RoomLayerKey,
    next_sequence: u64,
}

impl RoomMediaSender {
    pub fn new(
        keys: &RoomSenderKeys,
        context: RoomMediaContext,
    ) -> Result<Self, RoomMediaError> {
        let context = context.validate()?;
        let layer1 = derive_layer(keys.layer1(), &context, SENDER_LAYER1)?;
        let layer2 = derive_layer(keys.layer2(), &context, SENDER_LAYER2)?;
        if !keys.claim_sender_track(context.media_kind, context.codec_profile) {
            return Err(RoomMediaError::InvalidContext);
        }
        Ok(Self { context, layer1, layer2, next_sequence: 0 })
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
    pub fn seal(&mut self, plaintext: &[u8], signing_key: &SigningKey) -> Result<Vec<u8>, RoomMediaError> {
        if plaintext.is_empty() || plaintext.len() > max_plaintext(self.context.media_kind) {
            return Err(RoomMediaError::FrameTooLarge);
        }
        let sequence = self.next_sequence;
        // Burn the nonce before encryption. An abandoned or failed send must
        // never allow a later plaintext to reuse the same key and sequence.
        self.next_sequence = sequence.checked_add(1).ok_or(RoomMediaError::SequenceExhausted)?;
        let header = self.context.header(sequence, plaintext.len());
        let layer1_aad = aad(LAYER1_AAD, &header);
        let layer2_aad = aad(LAYER2_AAD, &header);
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
        let outer = Aes256Gcm::new_from_slice(&self.layer2.key[..])
            .map_err(|_| RoomMediaError::InvalidContext)?
            .encrypt(
                &nonce(&self.layer2, sequence).into(),
                Payload {
                    msg: &inner[..],
                    aad: &layer2_aad,
                },
            )
            .map_err(|_| RoomMediaError::AuthenticationFailed)?;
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
}

/// Receiving side for one remote sender in one room epoch.
pub struct RoomMediaReceiver {
    context: RoomMediaContext,
    layer1: RoomLayerKey,
    layer2: RoomLayerKey,
    replay: ReplayWindow,
}

impl RoomMediaReceiver {
    pub fn new(
        keys: &RoomSenderKeys,
        context: RoomMediaContext,
    ) -> Result<Self, RoomMediaError> {
        let context = context.validate()?;
        Ok(Self {
            context,
            layer1: derive_layer(keys.layer1(), &context, SENDER_LAYER1)?,
            layer2: derive_layer(keys.layer2(), &context, SENDER_LAYER2)?,
            replay: ReplayWindow::default(),
        })
    }

    pub fn context(&self) -> RoomMediaContext {
        self.context
    }

    /// Verify the sender's device signature, then both AEAD layers, then commit the
    /// replay window. A frame from another epoch, roster, sender, kind or profile is
    /// rejected even if it decrypts, because the header is authenticated.
    ///
    /// `sender_signing_public_sec1` must be the **pinned** SEC1 key for the claimed
    /// sender device, never a key read out of the packet.
    pub fn open(
        &mut self,
        signed: &[u8],
        sender_signing_public_sec1: &[u8],
    ) -> Result<Vec<u8>, RoomMediaError> {
        // Parse the untrusted header for bounds and replay preflight only. The
        // signature authenticates it before either AEAD layer is opened.
        let parsed = parse_unsigned(signed)?;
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
        let encoded_header: &[u8; ROOM_FRAME_HEADER_BYTES] = verified
            [..ROOM_FRAME_HEADER_BYTES]
            .try_into()
            .map_err(|_| RoomMediaError::InvalidFrame)?;
        if verified.len()
            != ROOM_FRAME_HEADER_BYTES + plaintext_len + 2 * ROOM_FRAME_TAG_BYTES
        {
            return Err(RoomMediaError::InvalidFrame);
        }
        let layer1_aad = aad(LAYER1_AAD, encoded_header);
        let layer2_aad = aad(LAYER2_AAD, encoded_header);
        let inner = Zeroizing::new(
            Aes256Gcm::new_from_slice(&self.layer2.key[..])
                .map_err(|_| RoomMediaError::AuthenticationFailed)?
                .decrypt(
                    &nonce(&self.layer2, parsed.sequence).into(),
                    Payload {
                        msg: &verified[ROOM_FRAME_HEADER_BYTES..],
                        aad: &layer2_aad,
                    },
                )
                .map_err(|_| RoomMediaError::AuthenticationFailed)?,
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
            Self::WrongPredecessor => f.write_str("call-room commit does not extend the current epoch"),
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

    pub fn message_context(&self, media_kind: u8, codec_profile: u16, sender_device_id: [u8; 16]) -> RoomMediaContext {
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
        if predecessor_epoch != self.current_epoch || predecessor_commitment != &self.current_roster_digest {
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
            core::cmp::Ordering::Equal if commitment != &self.current_roster_digest => Err(RoomEpochError::WrongCommitment),
            core::cmp::Ordering::Equal => Ok(()),
        }
    }
}

struct ParsedFrame {
    context: RoomMediaContext,
    sequence: u64,
    plaintext_len: usize,
}

fn parse_unsigned(signed: &[u8]) -> Result<ParsedFrame, RoomMediaError> {
    use crate::call_room_keys::{ROOM_FRAME_PREFIX_BYTES, ROOM_FRAME_VERSION, ROOM_SIGNATURE_MAX_BYTES, ROOM_SIGNATURE_MIN_BYTES};
    if signed.len() < ROOM_FRAME_PREFIX_BYTES + ROOM_SIGNATURE_MIN_BYTES + ROOM_FRAME_HEADER_BYTES
        || signed[0] != ROOM_FRAME_VERSION
    {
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
    if header[0] != ROOM_FRAME_HEADER_VERSION || !matches!(header[1], 1 | 2) {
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
    if plaintext_len != signed.len() - frame_start - ROOM_FRAME_HEADER_BYTES - 2 * ROOM_FRAME_TAG_BYTES {
        return Err(RoomMediaError::InvalidFrame);
    }
    Ok(ParsedFrame { context, sequence, plaintext_len })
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
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        key.verifying_key().to_encoded_point(false).as_bytes().to_vec()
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
        assert_eq!(second_receiver.open(&signed, &public).unwrap(), b"opus-frame-1");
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
        assert!(matches!(RoomMediaSender::new(&keys, context(2, 2)), Err(RoomMediaError::InvalidContext)));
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
        let next_context = RoomMediaContext { membership_epoch: 6, roster_digest: [0x99; 32], ..prior_context };
        let prior = RoomMediaSender::new(&old, prior_context).unwrap().seal(b"old", &signer).unwrap();
        let next = RoomMediaSender::new(&fresh, next_context).unwrap().seal(b"new", &signer).unwrap();
        // Even knowing the next public context does not let an excluded member open it.
        assert_eq!(RoomMediaReceiver::new(&old, next_context).unwrap().open(&next, &public),
            Err(RoomMediaError::AuthenticationFailed));
        assert_eq!(RoomMediaReceiver::new(&fresh, prior_context).unwrap().open(&prior, &public),
            Err(RoomMediaError::AuthenticationFailed));
        assert_eq!(RoomMediaReceiver::new(&fresh, next_context).unwrap().open(&next, &public).unwrap(), b"new");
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
        assert_eq!(epochs.classify(6, &old), Err(RoomEpochError::WrongCommitment));
    }

    #[test]
    fn a_newer_candidate_may_skip_aborted_numbers_but_cannot_replace_the_committed_tip() {
        let old = roster_digest();
        let new = [0x78; 32];
        let mut epochs = window(5, old);
        assert_eq!(epochs.commit(5, &old, 5, new), Err(RoomEpochError::EpochNotAdvancing));
        assert_eq!(epochs.commit(5, &[0x99; 32], 7, new), Err(RoomEpochError::WrongPredecessor));
        assert_eq!(epochs.commit(5, &old, 7, old), Err(RoomEpochError::InvalidContext));
        assert_eq!(epochs.epoch(), 5);
        assert_eq!(epochs.commit(5, &old, 7, new), Ok(()));
        assert_eq!(epochs.commit(5, &old, 8, [0x79; 32]), Err(RoomEpochError::WrongPredecessor));
        assert_eq!(epochs.classify(6, &[0x76; 32]), Err(RoomEpochError::StaleEpoch));
        assert_eq!(epochs.classify(7, &new), Ok(()));
    }

    #[test]
    fn malformed_and_oversized_frames_are_refused() {
        let keys = keys(0x15);
        let signer = signing_key(0x66);
        let public = public_sec1(&signer);
        let mut sender = RoomMediaSender::new(&keys, context(1, 1)).unwrap();
        assert!(matches!(
            sender.seal(&vec![0_u8; ROOM_FRAME_MAX_PLAINTEXT_BYTES + 1], &signer),
            Err(RoomMediaError::FrameTooLarge)
        ));
        let signed = sender.seal(&[0x60; 32], &signer).unwrap();
        let mut receiver = RoomMediaReceiver::new(&keys, context(1, 1)).unwrap();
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
        assert!(matches!(
            RoomMediaReceiver::new(&keys, RoomMediaContext { membership_epoch: 0, ..context(1, 1) }),
            Err(RoomMediaError::InvalidContext)
        ));
        assert!(matches!(
            RoomMediaReceiver::new(&keys, RoomMediaContext { media_kind: 3, ..context(1, 1) }),
            Err(RoomMediaError::InvalidContext)
        ));
    }
}
