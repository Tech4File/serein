//! Signed, endpoint-verifiable call-control envelopes and in-memory replay guard.
//!
//! The relay can route the opaque encoded envelope but cannot authenticate a
//! device identity by itself. A receiver must obtain the signing key through
//! its authenticated/pinned device-directory policy and pass that exact key
//! and fingerprint here. The nonce guard is session-local and must be dropped
//! when the call or membership epoch ends. This module is a shared primitive;
//! product call-controller and transport integration must be verified in the application source; this primitive alone does not establish a working call.

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const DOMAIN: &[u8] = b"Serein/call-control/signed-envelope/v1\0";
const VERSION: u16 = 1;
const MIN_SIGNATURE_BYTES: usize = 8;
const MAX_SIGNATURE_BYTES: usize = 72;
pub const MAX_CALL_CONTROL_BODY_BYTES: usize = 64 * 1024;
pub const MAX_CALL_CONTROL_REPLAY_NONCES: usize = 4096;

/// Stable v1 signed-wire kind numbers shared by all three client bindings.
/// CreateCall body v1 is `[version=1, mode=1|2, target_count, sorted UUIDs]`;
/// AcceptCall, DeclineCall, LeaveCall, and EndCall carry the one-byte body `[1]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CallControlKind {
    KeyShare = 1,
    KeyConfirmation = 2,
    RekeyShare = 3,
    CreateCall = 4,
    AcceptCall = 5,
    DeclineCall = 6,
    LeaveCall = 7,
    EndCall = 8,
    /// Reconnect proof relayed between the two joined endpoint devices while the
    /// shared call lifecycle is in its bounded `Reconnecting` window. The body is
    /// `[version, phase=1, nonce32, tag32]`; the tag is the endpoint-only rejoin
    /// proof derived from both call layers. The hub relays it opaquely and never
    /// learns a media key.
    RejoinProof = 9,
    /// Add one authorized contact to a call that is already live. The body is
    /// `[version=1, target_user_id 16]`; the recipient device field names the
    /// first device the hub will ring, and the hub resolves every authorized
    /// device itself. Adding a member never changes the membership epoch on its
    /// own — the epoch advances when the new member completes authenticated setup.
    AddMember = 10,
    /// Mutual media-readiness handshake between the two joined endpoint devices.
    /// Phase 1 is a declaration (`codec_mask`, sample rate, frame size, nonce) and
    /// phase 2 is the signed proof that the sender decoded at least one frame of the
    /// chosen codec from the peer and echoed the peer's declaration nonce. Both
    /// proofs must be accepted before either side may report the call as connected;
    /// see `media_readiness`. The body is an ordinary v1 setup body, so it inherits
    /// the envelope's call/epoch/device/nonce binding and the pinned-key signature.
    MediaReady = 11,
    /// A joined device asks another joined device for a video keyframe.
    ///
    /// This is the one message video needs that audio does not: a receiver that started
    /// mid-GOP, or whose decoder lost its reference frames, must be able to ask for an
    /// independently decodable frame. The body is `[version, phase=1, profile, reason]`;
    /// the hub relays the signed envelope opaquely and never sees video data. Relaying is
    /// only allowed between joined devices of the same call, in the same epoch.
    KeyframeRequest = 12,
}

pub const CALL_SETUP_BODY_VERSION: u8 = 1;
pub const CALL_SETUP_PUBLIC_SHARES_PHASE: u8 = 1;
pub const CALL_SETUP_TRANSCRIPT_SIGNATURE_PHASE: u8 = 2;
pub const CALL_SETUP_CONFIRMATION_PHASE: u8 = 1;
pub const CALL_REJOIN_PROOF_PHASE: u8 = 1;
/// Payload type tag for a rejoin proof: `[0x52, nonce32, tag32]`. The leading
/// tag makes the payload structurally distinct from a two-layer public share
/// body (exactly 64 bytes), so no code path can confuse the two by length.
pub const CALL_REJOIN_PROOF_TAG: u8 = 0x52;
/// Version byte for the add-member control body.
pub const CALL_ADD_MEMBER_BODY_VERSION: u8 = 1;
/// Exact length of an add-member body: version byte plus one UUID.
pub const CALL_ADD_MEMBER_BODY_BYTES: usize = 1 + 16;
/// Phase numbers for the mutual media-readiness handshake.
pub const CALL_MEDIA_READY_DECLARE_PHASE: u8 = 1;
pub const CALL_MEDIA_READY_PROOF_PHASE: u8 = 2;
/// Exact declare payload length: profile(1) zero(1) rate(4) frame(2) nonce(32).
pub const CALL_MEDIA_READY_DECLARE_BYTES: usize = 40;
/// Exact proof payload length: profile(1) zero(1) decoded(4) peer_nonce(32) nonce(32).
pub const CALL_MEDIA_READY_PROOF_BYTES: usize = 70;
/// Video keyframe request: one joined device asks another for an independently
/// decodable frame. Phase 1 is the only phase; the payload is `profile, reason`.
pub const CALL_KEYFRAME_REQUEST_PHASE: u8 = 1;
/// Exact payload length: profile(1) reason(1).
pub const CALL_KEYFRAME_REQUEST_BYTES: usize = 2;
/// Why a keyframe was requested. These mirror the receiver gate's demand codes so a
/// sender can tell "the stream is starting" from "the decoder just died".
pub const KEYFRAME_REASON_FIRST_FRAME: u8 = 1;
pub const KEYFRAME_REASON_AFTER_FAILURE: u8 = 2;
pub const KEYFRAME_REASON_PERIODIC_REFRESH: u8 = 3;
/// A local request (the user or the capture path asked), not a peer demand.
pub const KEYFRAME_REASON_MANUAL: u8 = 4;

/// A video profile number is valid only if the shared video plane defines it. Keeping
/// this check here means a keyframe request can never name a profile no decoder has.
pub fn keyframe_profile_is_valid(profile: u8) -> bool {
    crate::video_plane::VideoProfile::from_wire(profile).is_some()
}

/// A reason code is valid only if it is one the gate can actually produce, or the
/// explicit manual value.
pub fn keyframe_reason_is_valid(reason: u8) -> bool {
    matches!(
        reason,
        KEYFRAME_REASON_FIRST_FRAME
            | KEYFRAME_REASON_AFTER_FAILURE
            | KEYFRAME_REASON_PERIODIC_REFRESH
            | KEYFRAME_REASON_MANUAL
    )
}

/// Build the canonical two-byte keyframe request payload.
pub fn encode_keyframe_request(
    profile: u8,
    reason: u8,
) -> Result<[u8; CALL_KEYFRAME_REQUEST_BYTES], CallControlError> {
    if !keyframe_profile_is_valid(profile) || !keyframe_reason_is_valid(reason) {
        return Err(CallControlError::InvalidInput);
    }
    Ok([profile, reason])
}

/// Parse a keyframe request payload, rejecting anything non-canonical.
pub fn decode_keyframe_request(payload: &[u8]) -> Result<(u8, u8), CallControlError> {
    match payload {
        [profile, reason]
            if keyframe_profile_is_valid(*profile) && keyframe_reason_is_valid(*reason) =>
        {
            Ok((*profile, *reason))
        }
        _ => Err(CallControlError::InvalidInput),
    }
}

/// The audio profile both endpoints already selected from the authenticated
/// directory rows (`crate::call_profile`) — the readiness handshake *asserts* this
/// choice, it never renegotiates it. A disagreement fails the call closed instead of
/// letting two mechanisms pick different codecs.
/// Canonical sample rate for a profile number, or 0 for an unknown profile.
pub fn profile_rate(profile: u8) -> u32 {
    match u16::from(profile) {
        crate::call_profile::CALL_AUDIO_PROFILE_OPUS => 48_000,
        crate::call_profile::CALL_AUDIO_PROFILE_PCM16 => {
            crate::call_profile::CALL_PCM16_SAMPLE_RATE
        }
        _ => 0,
    }
}

/// Canonical frame size for a profile number, or 0 for an unknown profile. Opus
/// packets are variable length, so its frame size is only checked as a range.
pub fn profile_frame(profile: u8) -> u16 {
    match u16::from(profile) {
        crate::call_profile::CALL_AUDIO_PROFILE_OPUS => 960,
        crate::call_profile::CALL_AUDIO_PROFILE_PCM16 => {
            crate::call_profile::CALL_PCM16_FRAME_BYTES as u16
        }
        _ => 0,
    }
}

pub fn media_profile_is_valid(profile: u8, sample_rate: u32, frame_bytes: u16) -> bool {
    match u16::from(profile) {
        crate::call_profile::CALL_AUDIO_PROFILE_OPUS => {
            sample_rate == 48_000 && (160..=1_920).contains(&frame_bytes)
        }
        crate::call_profile::CALL_AUDIO_PROFILE_PCM16 => {
            sample_rate == crate::call_profile::CALL_PCM16_SAMPLE_RATE
                && u32::from(frame_bytes) == crate::call_profile::CALL_PCM16_FRAME_BYTES
        }
        _ => false,
    }
}

/// Encode the add-member body: the contact to invite into the live call.
pub fn encode_add_member_body(target_user_id: [u8; 16]) -> [u8; CALL_ADD_MEMBER_BODY_BYTES] {
    let mut body = [0_u8; CALL_ADD_MEMBER_BODY_BYTES];
    body[0] = CALL_ADD_MEMBER_BODY_VERSION;
    body[1..].copy_from_slice(&target_user_id);
    body
}

/// Decode an add-member body. Rejects wrong versions, wrong lengths and a nil
/// user id, so a malformed control can never name an invalid target.
pub fn decode_add_member_body(body: &[u8]) -> Option<[u8; 16]> {
    if body.len() != CALL_ADD_MEMBER_BODY_BYTES || body[0] != CALL_ADD_MEMBER_BODY_VERSION {
        return None;
    }
    let mut user = [0_u8; 16];
    user.copy_from_slice(&body[1..]);
    (!user.iter().all(|byte| *byte == 0)).then_some(user)
}

/// Versioned endpoint setup body carried inside a SignedCallControl envelope.
/// Public shares are two independent 32-byte X25519 points. Transcript
/// signatures cover the complete shared CallHandshakeTranscript. Confirmation
/// bytes are the opaque 64-byte result from the two-layer shared-core handshake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallSetupBody {
    PublicShares {
        layer1: [u8; 32],
        layer2: [u8; 32],
    },
    /// Phase-one public shares with a nonzero video mask in the signed envelope.
    VideoPublicShares {
        layer1: [u8; 32],
        layer2: [u8; 32],
        video_capabilities: u8,
    },
    TranscriptSignature {
        transcript_hash: [u8; 32],
        signature_der: Vec<u8>,
    },
    KeyConfirmation([u8; 64]),
    /// One reconnect attempt from one endpoint: the fresh attempt nonce and the
    /// peer-derived proof tag that only the holder of both call layers can make.
    RejoinProof {
        nonce: [u8; 32],
        tag: [u8; 32],
    },
    /// Ask the peer for one independently decodable video frame. The reason is carried
    /// so a sender can prioritise a decoder recovery over a routine refresh.
    KeyframeRequest {
        profile: u8,
        reason: u8,
    },
    /// The profile this endpoint is actually running, plus a fresh per-attempt nonce.
    MediaReadinessDeclare {
        profile: u8,
        sample_rate: u32,
        frame_bytes: u16,
        nonce: [u8; 32],
    },
    /// "I decoded at least `decoded_frames` frames from you": echoes the peer's
    /// declaration nonce and carries the sender's own declaration nonce.
    MediaReadinessProof {
        profile: u8,
        decoded_frames: u32,
        peer_nonce: [u8; 32],
        nonce: [u8; 32],
    },
}

impl CallSetupBody {
    pub fn encode(&self) -> Result<(CallControlKind, u8, Vec<u8>), CallControlError> {
        match self {
            Self::PublicShares { layer1, layer2 }
                if *layer1 != [0; 32] && *layer2 != [0; 32] && layer1 != layer2 =>
            {
                let mut payload = Vec::with_capacity(64);
                payload.extend_from_slice(layer1);
                payload.extend_from_slice(layer2);
                Ok((
                    CallControlKind::KeyShare,
                    CALL_SETUP_PUBLIC_SHARES_PHASE,
                    payload,
                ))
            }
            Self::VideoPublicShares {
                layer1,
                layer2,
                video_capabilities,
            } if *layer1 != [0; 32]
                && *layer2 != [0; 32]
                && layer1 != layer2
                && *video_capabilities != 0
                && *video_capabilities
                    & !(crate::call_profile::CALL_VIDEO_CAP_VP8
                        | crate::call_profile::CALL_VIDEO_CAP_H264_BASELINE_AVCC)
                    == 0 =>
            {
                let mut payload = Vec::with_capacity(65);
                payload.extend_from_slice(layer1);
                payload.extend_from_slice(layer2);
                payload.push(*video_capabilities);
                Ok((
                    CallControlKind::KeyShare,
                    CALL_SETUP_PUBLIC_SHARES_PHASE,
                    payload,
                ))
            }
            Self::TranscriptSignature {
                transcript_hash,
                signature_der,
            } if *transcript_hash != [0; 32]
                && (MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&signature_der.len())
                && Signature::from_der(signature_der).is_ok() =>
            {
                let mut payload = Vec::with_capacity(32 + signature_der.len());
                payload.extend_from_slice(transcript_hash);
                payload.extend_from_slice(signature_der);
                Ok((
                    CallControlKind::KeyShare,
                    CALL_SETUP_TRANSCRIPT_SIGNATURE_PHASE,
                    payload,
                ))
            }
            Self::KeyConfirmation(tags)
                if tags[..32].iter().any(|byte| *byte != 0)
                    && tags[32..].iter().any(|byte| *byte != 0) =>
            {
                Ok((
                    CallControlKind::KeyConfirmation,
                    CALL_SETUP_CONFIRMATION_PHASE,
                    tags.to_vec(),
                ))
            }
            Self::RejoinProof { nonce, tag }
                if nonce.iter().any(|byte| *byte != 0) && tag.iter().any(|byte| *byte != 0) =>
            {
                let mut payload = Vec::with_capacity(65);
                payload.push(CALL_REJOIN_PROOF_TAG);
                payload.extend_from_slice(nonce);
                payload.extend_from_slice(tag);
                Ok((
                    CallControlKind::RejoinProof,
                    CALL_REJOIN_PROOF_PHASE,
                    payload,
                ))
            }
            Self::MediaReadinessDeclare {
                profile,
                sample_rate,
                frame_bytes,
                nonce,
            } if media_profile_is_valid(*profile, *sample_rate, *frame_bytes)
                && nonce.iter().any(|byte| *byte != 0) =>
            {
                let mut payload = Vec::with_capacity(CALL_MEDIA_READY_DECLARE_BYTES);
                payload.push(*profile);
                payload.push(0);
                payload.extend_from_slice(&sample_rate.to_be_bytes());
                payload.extend_from_slice(&frame_bytes.to_be_bytes());
                payload.extend_from_slice(nonce);
                Ok((
                    CallControlKind::MediaReady,
                    CALL_MEDIA_READY_DECLARE_PHASE,
                    payload,
                ))
            }
            Self::MediaReadinessProof {
                profile,
                decoded_frames,
                peer_nonce,
                nonce,
            } if media_profile_is_valid(
                *profile,
                profile_rate(*profile),
                profile_frame(*profile),
            ) && *decoded_frames > 0
                && peer_nonce.iter().any(|byte| *byte != 0)
                && nonce.iter().any(|byte| *byte != 0)
                && peer_nonce != nonce =>
            {
                let mut payload = Vec::with_capacity(CALL_MEDIA_READY_PROOF_BYTES);
                payload.push(*profile);
                payload.push(0);
                payload.extend_from_slice(&decoded_frames.to_be_bytes());
                payload.extend_from_slice(peer_nonce);
                payload.extend_from_slice(nonce);
                Ok((
                    CallControlKind::MediaReady,
                    CALL_MEDIA_READY_PROOF_PHASE,
                    payload,
                ))
            }
            Self::KeyframeRequest { profile, reason }
                if keyframe_profile_is_valid(*profile) && keyframe_reason_is_valid(*reason) =>
            {
                Ok((
                    CallControlKind::KeyframeRequest,
                    CALL_KEYFRAME_REQUEST_PHASE,
                    vec![*profile, *reason],
                ))
            }
            _ => Err(CallControlError::InvalidInput),
        }
    }

    pub fn decode(
        kind: CallControlKind,
        phase: u8,
        payload: &[u8],
    ) -> Result<Self, CallControlError> {
        match (kind, phase) {
            (CallControlKind::KeyShare, CALL_SETUP_PUBLIC_SHARES_PHASE)
                if matches!(payload.len(), 64 | 65) =>
            {
                let layer1: [u8; 32] = payload[..32]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                let layer2: [u8; 32] = payload[32..64]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                if layer1 == [0; 32] || layer2 == [0; 32] || layer1 == layer2 {
                    return Err(CallControlError::InvalidInput);
                }
                match payload.get(64).copied() {
                    None => Ok(Self::PublicShares { layer1, layer2 }),
                    Some(video_capabilities)
                        if video_capabilities != 0
                            && video_capabilities
                                & !(crate::call_profile::CALL_VIDEO_CAP_VP8
                                    | crate::call_profile::CALL_VIDEO_CAP_H264_BASELINE_AVCC)
                                == 0 =>
                    {
                        Ok(Self::VideoPublicShares {
                            layer1,
                            layer2,
                            video_capabilities,
                        })
                    }
                    _ => Err(CallControlError::InvalidInput),
                }
            }
            (CallControlKind::KeyShare, CALL_SETUP_TRANSCRIPT_SIGNATURE_PHASE)
                if (32 + MIN_SIGNATURE_BYTES..=32 + MAX_SIGNATURE_BYTES)
                    .contains(&payload.len()) =>
            {
                let transcript_hash = payload[..32]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                let signature_der = payload[32..].to_vec();
                if transcript_hash == [0; 32] || Signature::from_der(&signature_der).is_err() {
                    return Err(CallControlError::InvalidInput);
                }
                Ok(Self::TranscriptSignature {
                    transcript_hash,
                    signature_der,
                })
            }
            (CallControlKind::KeyConfirmation, CALL_SETUP_CONFIRMATION_PHASE)
                if payload.len() == 64 =>
            {
                let tags: [u8; 64] = payload
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                if tags[..32].iter().all(|byte| *byte == 0)
                    || tags[32..].iter().all(|byte| *byte == 0)
                {
                    return Err(CallControlError::InvalidInput);
                }
                Ok(Self::KeyConfirmation(tags))
            }
            (CallControlKind::RejoinProof, CALL_REJOIN_PROOF_PHASE)
                if payload.len() == 65 && payload[0] == CALL_REJOIN_PROOF_TAG =>
            {
                let nonce: [u8; 32] = payload[1..33]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                let tag: [u8; 32] = payload[33..]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                if nonce.iter().all(|byte| *byte == 0) || tag.iter().all(|byte| *byte == 0) {
                    return Err(CallControlError::InvalidInput);
                }
                Ok(Self::RejoinProof { nonce, tag })
            }
            (CallControlKind::MediaReady, CALL_MEDIA_READY_DECLARE_PHASE)
                if payload.len() == CALL_MEDIA_READY_DECLARE_BYTES =>
            {
                let profile = payload[0];
                let sample_rate =
                    u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
                let frame_bytes = u16::from_be_bytes([payload[6], payload[7]]);
                let nonce: [u8; 32] = payload[8..40]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                if payload[1] != 0
                    || !media_profile_is_valid(profile, sample_rate, frame_bytes)
                    || nonce.iter().all(|byte| *byte == 0)
                {
                    return Err(CallControlError::InvalidInput);
                }
                Ok(Self::MediaReadinessDeclare {
                    profile,
                    sample_rate,
                    frame_bytes,
                    nonce,
                })
            }
            (CallControlKind::MediaReady, CALL_MEDIA_READY_PROOF_PHASE)
                if payload.len() == CALL_MEDIA_READY_PROOF_BYTES =>
            {
                let profile = payload[0];
                let decoded_frames =
                    u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
                let peer_nonce: [u8; 32] = payload[6..38]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                let nonce: [u8; 32] = payload[38..70]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                if payload[1] != 0
                    || !media_profile_is_valid(
                        profile,
                        profile_rate(profile),
                        profile_frame(profile),
                    )
                    || decoded_frames == 0
                    || peer_nonce.iter().all(|byte| *byte == 0)
                    || nonce.iter().all(|byte| *byte == 0)
                    || peer_nonce == nonce
                {
                    return Err(CallControlError::InvalidInput);
                }
                Ok(Self::MediaReadinessProof {
                    profile,
                    decoded_frames,
                    peer_nonce,
                    nonce,
                })
            }
            (CallControlKind::KeyframeRequest, CALL_KEYFRAME_REQUEST_PHASE)
                if payload.len() == CALL_KEYFRAME_REQUEST_BYTES =>
            {
                let (profile, reason) = decode_keyframe_request(payload)?;
                Ok(Self::KeyframeRequest { profile, reason })
            }
            _ => Err(CallControlError::InvalidInput),
        }
    }
}

pub fn encode_call_setup_body(message: &CallSetupBody) -> Result<Vec<u8>, CallControlError> {
    let (_, phase, payload) = message.encode()?;
    let mut body = Vec::with_capacity(payload.len() + 2);
    body.push(CALL_SETUP_BODY_VERSION);
    body.push(phase);
    body.extend_from_slice(&payload);
    Ok(body)
}

pub fn decode_call_setup_body(
    kind: CallControlKind,
    body: &[u8],
) -> Result<(u8, CallSetupBody), CallControlError> {
    if body.len() < 3 || body[0] != CALL_SETUP_BODY_VERSION {
        return Err(CallControlError::InvalidInput);
    }
    let phase = body[1];
    let message = CallSetupBody::decode(kind, phase, &body[2..])?;
    let (_, canonical_phase, canonical_payload) = message.encode()?;
    if canonical_phase != phase || canonical_payload != body[2..] {
        return Err(CallControlError::InvalidInput);
    }
    Ok((phase, message))
}

impl TryFrom<u8> for CallControlKind {
    type Error = CallControlError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::KeyShare),
            2 => Ok(Self::KeyConfirmation),
            3 => Ok(Self::RekeyShare),
            4 => Ok(Self::CreateCall),
            5 => Ok(Self::AcceptCall),
            6 => Ok(Self::DeclineCall),
            7 => Ok(Self::LeaveCall),
            8 => Ok(Self::EndCall),
            9 => Ok(Self::RejoinProof),
            10 => Ok(Self::AddMember),
            11 => Ok(Self::MediaReady),
            12 => Ok(Self::KeyframeRequest),
            _ => Err(CallControlError::InvalidInput),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallControlError {
    InvalidInput,
    InvalidSignature,
    IdentityMismatch,
    ContextMismatch,
    Replay,
    Capacity,
}

impl core::fmt::Display for CallControlError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "invalid call-control envelope",
            Self::InvalidSignature => "call-control signature is invalid",
            Self::IdentityMismatch => "call-control sender identity does not match its pinned key",
            Self::ContextMismatch => {
                "call-control envelope belongs to another call or membership epoch"
            }
            Self::Replay => "call-control nonce was already accepted",
            Self::Capacity => "call-control replay window is full",
        })
    }
}

impl std::error::Error for CallControlError {}

/// Canonical signed message. Signatures cover the complete routing and
/// membership context as well as the body; changing any field invalidates it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedCallControl {
    kind: CallControlKind,
    call_id: [u8; 16],
    membership_epoch: u64,
    sender_device_id: [u8; 16],
    recipient_device_id: [u8; 16],
    nonce: [u8; 32],
    body: Vec<u8>,
    signature_der: Vec<u8>,
}

impl SignedCallControl {
    #[allow(clippy::too_many_arguments)]
    pub fn signing_bytes(
        kind: CallControlKind,
        call_id: [u8; 16],
        membership_epoch: u64,
        sender_device_id: [u8; 16],
        recipient_device_id: [u8; 16],
        nonce: [u8; 32],
        body: &[u8],
    ) -> Result<Vec<u8>, CallControlError> {
        validate_fields(
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            nonce,
            body,
        )?;
        let mut bytes =
            Vec::with_capacity(DOMAIN.len() + 2 + 1 + 16 + 8 + 16 + 16 + 32 + 4 + body.len());
        bytes.extend_from_slice(DOMAIN);
        bytes.extend_from_slice(&VERSION.to_be_bytes());
        bytes.push(kind as u8);
        bytes.extend_from_slice(&call_id);
        bytes.extend_from_slice(&membership_epoch.to_be_bytes());
        bytes.extend_from_slice(&sender_device_id);
        bytes.extend_from_slice(&recipient_device_id);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
        bytes.extend_from_slice(body);
        Ok(bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_signed_parts(
        kind: CallControlKind,
        call_id: [u8; 16],
        membership_epoch: u64,
        sender_device_id: [u8; 16],
        recipient_device_id: [u8; 16],
        nonce: [u8; 32],
        body: Vec<u8>,
        signature_der: Vec<u8>,
    ) -> Result<Self, CallControlError> {
        Self::signing_bytes(
            kind,
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            nonce,
            &body,
        )?;
        if !(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&signature_der.len()) {
            return Err(CallControlError::InvalidInput);
        }
        Ok(Self {
            kind,
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            nonce,
            body,
            signature_der,
        })
    }

    pub fn decode(wire: &[u8]) -> Result<Self, CallControlError> {
        let fixed = DOMAIN.len() + 2 + 1 + 16 + 8 + 16 + 16 + 32 + 4;
        if wire.len() < fixed + 1 || !wire.starts_with(DOMAIN) {
            return Err(CallControlError::InvalidInput);
        }
        let mut cursor = DOMAIN.len();
        let version = read_u16(wire, &mut cursor)?;
        if version != VERSION {
            return Err(CallControlError::InvalidInput);
        }
        let kind = CallControlKind::try_from(read_u8(wire, &mut cursor)?)?;
        let call_id = read_array::<16>(wire, &mut cursor)?;
        let membership_epoch = read_u64(wire, &mut cursor)?;
        let sender_device_id = read_array::<16>(wire, &mut cursor)?;
        let recipient_device_id = read_array::<16>(wire, &mut cursor)?;
        let nonce = read_array::<32>(wire, &mut cursor)?;
        let body_len = read_u32(wire, &mut cursor)? as usize;
        if body_len == 0 || body_len > MAX_CALL_CONTROL_BODY_BYTES {
            return Err(CallControlError::InvalidInput);
        }
        let body_end = cursor
            .checked_add(body_len)
            .ok_or(CallControlError::InvalidInput)?;
        if body_end >= wire.len() {
            return Err(CallControlError::InvalidInput);
        }
        let body = wire[cursor..body_end].to_vec();
        cursor = body_end;
        let signature_len = read_u8(wire, &mut cursor)? as usize;
        if !(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&signature_len)
            || cursor.checked_add(signature_len) != Some(wire.len())
        {
            return Err(CallControlError::InvalidInput);
        }
        let signature_der = wire[cursor..].to_vec();
        Self::from_signed_parts(
            kind,
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            nonce,
            body,
            signature_der,
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>, CallControlError> {
        let mut wire = Self::signing_bytes(
            self.kind,
            self.call_id,
            self.membership_epoch,
            self.sender_device_id,
            self.recipient_device_id,
            self.nonce,
            &self.body,
        )?;
        wire.push(self.signature_der.len() as u8);
        wire.extend_from_slice(&self.signature_der);
        Ok(wire)
    }

    pub fn verify_signature(
        &self,
        sender_signing_public_sec1: &[u8],
        expected_signing_fingerprint: &[u8; 32],
    ) -> Result<(), CallControlError> {
        if sender_signing_public_sec1.len() != 65 || sender_signing_public_sec1[0] != 4 {
            return Err(CallControlError::InvalidSignature);
        }
        let actual_fingerprint: [u8; 32] = Sha256::digest(sender_signing_public_sec1).into();
        if &actual_fingerprint != expected_signing_fingerprint {
            return Err(CallControlError::IdentityMismatch);
        }
        let key = VerifyingKey::from_sec1_bytes(sender_signing_public_sec1)
            .map_err(|_| CallControlError::InvalidSignature)?;
        let signature = Signature::from_der(&self.signature_der)
            .map_err(|_| CallControlError::InvalidSignature)?;
        key.verify(&self.canonical_signed_bytes()?, &signature)
            .map_err(|_| CallControlError::InvalidSignature)
    }

    pub fn kind(&self) -> CallControlKind {
        self.kind
    }
    pub fn call_id(&self) -> &[u8; 16] {
        &self.call_id
    }
    pub fn membership_epoch(&self) -> u64 {
        self.membership_epoch
    }
    pub fn sender_device_id(&self) -> &[u8; 16] {
        &self.sender_device_id
    }
    pub fn recipient_device_id(&self) -> &[u8; 16] {
        &self.recipient_device_id
    }
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    fn canonical_signed_bytes(&self) -> Result<Vec<u8>, CallControlError> {
        Self::signing_bytes(
            self.kind,
            self.call_id,
            self.membership_epoch,
            self.sender_device_id,
            self.recipient_device_id,
            self.nonce,
            &self.body,
        )
    }
}

/// Per-call, per-epoch duplicate/replay guard. Construct a new guard for each
/// authorized membership epoch and drop it when that session is torn down.
pub struct CallControlReplayGuard {
    call_id: [u8; 16],
    membership_epoch: u64,
    local_device_id: [u8; 16],
    peer_device_id: [u8; 16],
    nonces: HashSet<[u8; 32]>,
}

impl CallControlReplayGuard {
    pub fn new(
        call_id: [u8; 16],
        membership_epoch: u64,
        local_device_id: [u8; 16],
        peer_device_id: [u8; 16],
    ) -> Result<Self, CallControlError> {
        if call_id == [0; 16]
            || membership_epoch == 0
            || local_device_id == [0; 16]
            || peer_device_id == [0; 16]
            || local_device_id == peer_device_id
        {
            return Err(CallControlError::InvalidInput);
        }
        Ok(Self {
            call_id,
            membership_epoch,
            local_device_id,
            peer_device_id,
            nonces: HashSet::new(),
        })
    }

    /// Verifies exact call/epoch/device context, the pinned sender-key
    /// fingerprint, signature and one-time nonce before allowing processing.
    /// A failed check never consumes a nonce.
    pub fn verify_and_accept(
        &mut self,
        envelope: &SignedCallControl,
        sender_signing_public_sec1: &[u8],
        expected_signing_fingerprint: &[u8; 32],
    ) -> Result<(), CallControlError> {
        if envelope.call_id != self.call_id
            || envelope.membership_epoch != self.membership_epoch
            || envelope.sender_device_id != self.peer_device_id
            || envelope.recipient_device_id != self.local_device_id
        {
            return Err(CallControlError::ContextMismatch);
        }
        envelope.verify_signature(sender_signing_public_sec1, expected_signing_fingerprint)?;
        if self.nonces.contains(&envelope.nonce) {
            return Err(CallControlError::Replay);
        }
        if self.nonces.len() >= MAX_CALL_CONTROL_REPLAY_NONCES {
            return Err(CallControlError::Capacity);
        }
        self.nonces.insert(envelope.nonce);
        Ok(())
    }
}

fn validate_fields(
    call_id: [u8; 16],
    membership_epoch: u64,
    sender_device_id: [u8; 16],
    recipient_device_id: [u8; 16],
    nonce: [u8; 32],
    body: &[u8],
) -> Result<(), CallControlError> {
    if call_id == [0; 16]
        || membership_epoch == 0
        || sender_device_id == [0; 16]
        || recipient_device_id == [0; 16]
        || sender_device_id == recipient_device_id
        || nonce == [0; 32]
        || body.is_empty()
        || body.len() > MAX_CALL_CONTROL_BODY_BYTES
    {
        return Err(CallControlError::InvalidInput);
    }
    Ok(())
}

fn read_u8(wire: &[u8], cursor: &mut usize) -> Result<u8, CallControlError> {
    let value = *wire.get(*cursor).ok_or(CallControlError::InvalidInput)?;
    *cursor += 1;
    Ok(value)
}
fn read_u16(wire: &[u8], cursor: &mut usize) -> Result<u16, CallControlError> {
    let bytes = read_array::<2>(wire, cursor)?;
    Ok(u16::from_be_bytes(bytes))
}
fn read_u32(wire: &[u8], cursor: &mut usize) -> Result<u32, CallControlError> {
    let bytes = read_array::<4>(wire, cursor)?;
    Ok(u32::from_be_bytes(bytes))
}
fn read_u64(wire: &[u8], cursor: &mut usize) -> Result<u64, CallControlError> {
    let bytes = read_array::<8>(wire, cursor)?;
    Ok(u64::from_be_bytes(bytes))
}
fn read_array<const N: usize>(
    wire: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], CallControlError> {
    let end = (*cursor)
        .checked_add(N)
        .ok_or(CallControlError::InvalidInput)?;
    let bytes = wire
        .get(*cursor..end)
        .ok_or(CallControlError::InvalidInput)?
        .try_into()
        .map_err(|_| CallControlError::InvalidInput)?;
    *cursor = end;
    Ok(bytes)
}

/// Encode a v1 setup body. `payload` excludes the two-byte body version/phase
/// header; the shared codec validates the kind/phase-specific exact layout.
/// Returns encoded bytes, zero for insufficient output capacity, negative on invalid input.
/// # Safety
/// Payload/output pointers must be valid for their documented lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_setup_body_encode(
    kind: u8,
    phase: u8,
    payload: *const u8,
    payload_len: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let Some(kind) = CallControlKind::try_from(kind).ok() else {
        return -1;
    };
    if payload.is_null() || payload_len == 0 || payload_len > 104 {
        return -1;
    }
    let payload = unsafe { core::slice::from_raw_parts(payload, payload_len) };
    let Ok(message) = CallSetupBody::decode(kind, phase, payload) else {
        return -1;
    };
    let Ok(body) = encode_call_setup_body(&message) else {
        return -1;
    };
    copy_ffi_output(&body, output, capacity)
}

/// Decode a v1 setup body to its phase and canonical phase payload.
/// # Safety
/// Body, phase output and payload output ranges must be valid.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_setup_body_decode(
    kind: u8,
    body: *const u8,
    body_len: usize,
    phase_out: *mut u8,
    payload_out: *mut u8,
    capacity: usize,
) -> isize {
    let Some(kind) = CallControlKind::try_from(kind).ok() else {
        return -1;
    };
    if body.is_null() || phase_out.is_null() || !(3..=110).contains(&body_len) {
        return -1;
    }
    let body = unsafe { core::slice::from_raw_parts(body, body_len) };
    let Ok((phase, message)) = decode_call_setup_body(kind, body) else {
        return -1;
    };
    let Ok((_, canonical_phase, payload)) = message.encode() else {
        return -1;
    };
    if phase != canonical_phase {
        return -1;
    }
    let written = copy_ffi_output(&payload, payload_out, capacity);
    if written > 0 {
        unsafe {
            *phase_out = phase;
        }
    }
    written
}

/// Create canonical bytes for endpoint signing. The caller signs these bytes with
/// its platform-held device key; private keys never enter this API.
/// Returns written bytes, zero for insufficient output capacity, negative for invalid input.
/// # Safety
/// Fixed pointers must reference the documented sizes; body/output ranges must be valid.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_signing_bytes(
    kind: u8,
    call_id: *const u8,
    epoch: u64,
    sender: *const u8,
    recipient: *const u8,
    nonce: *const u8,
    body: *const u8,
    body_len: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let (Some(kind), Some(call_id), Some(sender), Some(recipient), Some(nonce)) = (
        CallControlKind::try_from(kind).ok(),
        unsafe { read_ffi_array::<16>(call_id) },
        unsafe { read_ffi_array::<16>(sender) },
        unsafe { read_ffi_array::<16>(recipient) },
        unsafe { read_ffi_array::<32>(nonce) },
    ) else {
        return -1;
    };
    if body.is_null() || body_len == 0 || body_len > MAX_CALL_CONTROL_BODY_BYTES {
        return -1;
    }
    let body = unsafe { core::slice::from_raw_parts(body, body_len) };
    let Ok(bytes) =
        SignedCallControl::signing_bytes(kind, call_id, epoch, sender, recipient, nonce, body)
    else {
        return -1;
    };
    copy_ffi_output(&bytes, output, capacity)
}

/// Assemble a canonical signed envelope after platform signing.
/// # Safety
/// Input/output pointers must be valid for their documented lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_encode(
    kind: u8,
    call_id: *const u8,
    epoch: u64,
    sender: *const u8,
    recipient: *const u8,
    nonce: *const u8,
    body: *const u8,
    body_len: usize,
    signature: *const u8,
    signature_len: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let (Some(kind), Some(call_id), Some(sender), Some(recipient), Some(nonce)) = (
        CallControlKind::try_from(kind).ok(),
        unsafe { read_ffi_array::<16>(call_id) },
        unsafe { read_ffi_array::<16>(sender) },
        unsafe { read_ffi_array::<16>(recipient) },
        unsafe { read_ffi_array::<32>(nonce) },
    ) else {
        return -1;
    };
    if body.is_null()
        || body_len == 0
        || body_len > MAX_CALL_CONTROL_BODY_BYTES
        || signature.is_null()
        || !(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&signature_len)
    {
        return -1;
    }
    let body = unsafe { core::slice::from_raw_parts(body, body_len) }.to_vec();
    let signature = unsafe { core::slice::from_raw_parts(signature, signature_len) }.to_vec();
    let Ok(envelope) = SignedCallControl::from_signed_parts(
        kind, call_id, epoch, sender, recipient, nonce, body, signature,
    ) else {
        return -1;
    };
    match envelope.encode() {
        Ok(wire) => copy_ffi_output(&wire, output, capacity),
        Err(_) => -1,
    }
}

/// Decode one canonical signed envelope into an opaque handle.
/// # Safety
/// `wire` must be readable for `wire_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_decode(
    wire: *const u8,
    wire_len: usize,
) -> *mut SignedCallControl {
    if wire.is_null() || wire_len > MAX_CALL_CONTROL_BODY_BYTES + 256 {
        return core::ptr::null_mut();
    }
    match SignedCallControl::decode(unsafe { core::slice::from_raw_parts(wire, wire_len) }) {
        Ok(value) => Box::into_raw(Box::new(value)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Copy envelope metadata into caller-owned buffers. Returns one on success.
/// # Safety
/// Handle and output buffers must be live and disjoint.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_metadata(
    handle: *const SignedCallControl,
    kind_out: *mut u8,
    call_id_out: *mut u8,
    epoch_out: *mut u64,
    sender_out: *mut u8,
    recipient_out: *mut u8,
    nonce_out: *mut u8,
) -> i32 {
    if handle.is_null()
        || kind_out.is_null()
        || call_id_out.is_null()
        || epoch_out.is_null()
        || sender_out.is_null()
        || recipient_out.is_null()
        || nonce_out.is_null()
    {
        return 0;
    }
    let value = unsafe { &*handle };
    unsafe {
        *kind_out = value.kind as u8;
        *epoch_out = value.membership_epoch;
        core::ptr::copy_nonoverlapping(value.call_id.as_ptr(), call_id_out, 16);
        core::ptr::copy_nonoverlapping(value.sender_device_id.as_ptr(), sender_out, 16);
        core::ptr::copy_nonoverlapping(value.recipient_device_id.as_ptr(), recipient_out, 16);
        core::ptr::copy_nonoverlapping(value.nonce.as_ptr(), nonce_out, 32);
    }
    1
}

/// Return the control body length, or zero for a null handle.
///
/// # Safety
/// A non-null `handle` must point to a live, initialized `SignedCallControl` that
/// is not mutated or freed during this call.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_body_len(
    handle: *const SignedCallControl,
) -> usize {
    if handle.is_null() {
        return 0;
    }
    unsafe { &*handle }.body.len()
}

/// Copy the opaque control body. Returns bytes written, negative on failure.
/// # Safety
/// Handle must be live and output must be writable for capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_body_copy(
    handle: *const SignedCallControl,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if handle.is_null() || output.is_null() {
        return -1;
    }
    copy_ffi_output(unsafe { &*handle }.body(), output, capacity)
}

/// Release a decoded control envelope.
///
/// # Safety
/// A non-null `handle` must be a live pointer returned by
/// `serein_core_call_control_decode`. It must not be in use or used after this call.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_free(handle: *mut SignedCallControl) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Create a bounded replay guard for one exact live call/epoch and peer pair.
/// # Safety
/// Fixed input arrays must be readable for 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_replay_guard_new(
    call_id: *const u8,
    epoch: u64,
    local_device: *const u8,
    peer_device: *const u8,
) -> *mut CallControlReplayGuard {
    let (Some(call), Some(local), Some(peer)) = (
        unsafe { read_ffi_array::<16>(call_id) },
        unsafe { read_ffi_array::<16>(local_device) },
        unsafe { read_ffi_array::<16>(peer_device) },
    ) else {
        return core::ptr::null_mut();
    };
    match CallControlReplayGuard::new(call, epoch, local, peer) {
        Ok(value) => Box::into_raw(Box::new(value)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Verify envelope context, pinned-key fingerprint, signature and nonce exactly once.
/// Result: 1 accepted; -1 bad arguments; -2 context mismatch; -3 identity mismatch;
/// -4 signature invalid; -5 replay; -6 guard capacity; -7 malformed envelope.
/// # Safety
/// Handles must be live, public key readable for 65 bytes, fingerprint for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_replay_guard_verify(
    guard: *mut CallControlReplayGuard,
    envelope: *const SignedCallControl,
    public_key: *const u8,
    fingerprint: *const u8,
) -> i32 {
    if guard.is_null() || envelope.is_null() || public_key.is_null() || fingerprint.is_null() {
        return -1;
    }
    let public = unsafe { core::slice::from_raw_parts(public_key, 65) };
    let fingerprint: &[u8; 32] =
        match unsafe { core::slice::from_raw_parts(fingerprint, 32) }.try_into() {
            Ok(v) => v,
            Err(_) => return -1,
        };
    match unsafe { &mut *guard }.verify_and_accept(unsafe { &*envelope }, public, fingerprint) {
        Ok(()) => 1,
        Err(CallControlError::ContextMismatch) => -2,
        Err(CallControlError::IdentityMismatch) => -3,
        Err(CallControlError::InvalidSignature) => -4,
        Err(CallControlError::Replay) => -5,
        Err(CallControlError::Capacity) => -6,
        Err(CallControlError::InvalidInput) => -7,
    }
}

/// Release a call control replay guard.
///
/// # Safety
/// A non-null `guard` must be a live pointer returned by
/// `serein_core_call_control_replay_guard_new`. It must not be in use or used after this call.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_replay_guard_free(
    guard: *mut CallControlReplayGuard,
) {
    if !guard.is_null() {
        drop(unsafe { Box::from_raw(guard) });
    }
}

unsafe fn read_ffi_array<const N: usize>(ptr: *const u8) -> Option<[u8; N]> {
    if ptr.is_null() {
        return None;
    }
    unsafe { core::slice::from_raw_parts(ptr, N) }
        .try_into()
        .ok()
}

pub(crate) fn copy_ffi_output(bytes: &[u8], output: *mut u8, capacity: usize) -> isize {
    if output.is_null() {
        return -1;
    }
    if bytes.len() > capacity {
        return 0;
    }
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    bytes.len() as isize
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, DerSignature, SigningKey};

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
    }

    fn signed_fixture(nonce: [u8; 32]) -> (SignedCallControl, Vec<u8>, [u8; 32]) {
        let key = signing_key(0x31);
        let public = key.verifying_key().to_encoded_point(false);
        let signing_bytes = SignedCallControl::signing_bytes(
            CallControlKind::KeyShare,
            [1; 16],
            7,
            [2; 16],
            [3; 16],
            nonce,
            b"public key share bytes",
        )
        .unwrap();
        let signature: DerSignature = key.sign(&signing_bytes);
        let envelope = SignedCallControl::from_signed_parts(
            CallControlKind::KeyShare,
            [1; 16],
            7,
            [2; 16],
            [3; 16],
            nonce,
            b"public key share bytes".to_vec(),
            signature.as_bytes().to_vec(),
        )
        .unwrap();
        let fingerprint = Sha256::digest(public.as_bytes()).into();
        (envelope, public.as_bytes().to_vec(), fingerprint)
    }

    #[test]
    fn add_member_body_is_exact_and_rejects_nil_targets() {
        let user = [0x11_u8; 16];
        let body = encode_add_member_body(user);
        assert_eq!(body.len(), CALL_ADD_MEMBER_BODY_BYTES);
        assert_eq!(body[0], CALL_ADD_MEMBER_BODY_VERSION);
        assert_eq!(decode_add_member_body(&body), Some(user));
        assert_eq!(decode_add_member_body(&[]), None);
        assert_eq!(decode_add_member_body(&body[..16]), None);
        let mut longer = body.to_vec();
        longer.push(0);
        assert_eq!(decode_add_member_body(&longer), None);
        let mut wrong_version = body;
        wrong_version[0] = 2;
        assert_eq!(decode_add_member_body(&wrong_version), None);
        // A nil user id can never name an invitee.
        let nil_body = encode_add_member_body([0_u8; 16]);
        assert_eq!(decode_add_member_body(&nil_body), None);
        assert_eq!(CallControlKind::AddMember as u8, 10);
    }

    #[test]
    fn signed_envelope_round_trips_and_nonce_is_accepted_once() {
        let (envelope, public, fingerprint) = signed_fixture([9; 32]);
        let encoded = envelope.encode().unwrap();
        let decoded = SignedCallControl::decode(&encoded).unwrap();
        assert_eq!(decoded, envelope);
        let mut guard = CallControlReplayGuard::new([1; 16], 7, [3; 16], [2; 16]).unwrap();
        guard
            .verify_and_accept(&decoded, &public, &fingerprint)
            .unwrap();
        assert_eq!(
            guard.verify_and_accept(&decoded, &public, &fingerprint),
            Err(CallControlError::Replay)
        );
    }

    #[test]
    fn ffi_signing_encode_decode_and_replay_guard_round_trip() {
        let (envelope, public, fingerprint) = signed_fixture([9; 32]);
        let body = envelope.body();
        let mut signing = vec![0; DOMAIN.len() + 2 + 1 + 16 + 8 + 16 + 16 + 32 + 4 + body.len()];
        let written = unsafe {
            serein_core_call_control_signing_bytes(
                envelope.kind as u8,
                envelope.call_id.as_ptr(),
                envelope.membership_epoch,
                envelope.sender_device_id.as_ptr(),
                envelope.recipient_device_id.as_ptr(),
                envelope.nonce.as_ptr(),
                body.as_ptr(),
                body.len(),
                signing.as_mut_ptr(),
                signing.len(),
            )
        };
        assert_eq!(written as usize, signing.len());
        assert_eq!(
            signing,
            SignedCallControl::signing_bytes(
                envelope.kind,
                envelope.call_id,
                envelope.membership_epoch,
                envelope.sender_device_id,
                envelope.recipient_device_id,
                envelope.nonce,
                body,
            )
            .unwrap()
        );
        let wire = envelope.encode().unwrap();
        let decoded = unsafe { serein_core_call_control_decode(wire.as_ptr(), wire.len()) };
        assert!(!decoded.is_null());
        let mut guard = unsafe {
            serein_core_call_control_replay_guard_new(
                envelope.call_id.as_ptr(),
                envelope.membership_epoch,
                envelope.recipient_device_id.as_ptr(),
                envelope.sender_device_id.as_ptr(),
            )
        };
        assert!(!guard.is_null());
        assert_eq!(
            unsafe {
                serein_core_call_control_replay_guard_verify(
                    guard,
                    decoded,
                    public.as_ptr(),
                    fingerprint.as_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_control_replay_guard_verify(
                    guard,
                    decoded,
                    public.as_ptr(),
                    fingerprint.as_ptr(),
                )
            },
            -5
        );
        let mut kind = 0;
        let mut call = [0; 16];
        let mut epoch = 0;
        let mut sender = [0; 16];
        let mut recipient = [0; 16];
        let mut nonce = [0; 32];
        assert_eq!(
            unsafe {
                serein_core_call_control_metadata(
                    decoded,
                    &mut kind,
                    call.as_mut_ptr(),
                    &mut epoch,
                    sender.as_mut_ptr(),
                    recipient.as_mut_ptr(),
                    nonce.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(kind, 1);
        assert_eq!(call, envelope.call_id);
        assert_eq!(epoch, 7);
        assert_eq!(sender, envelope.sender_device_id);
        assert_eq!(recipient, envelope.recipient_device_id);
        assert_eq!(nonce, envelope.nonce);
        let mut copied = vec![0; body.len()];
        assert_eq!(
            unsafe {
                serein_core_call_control_body_copy(decoded, copied.as_mut_ptr(), copied.len())
            } as usize,
            body.len()
        );
        assert_eq!(copied, body);
        unsafe {
            serein_core_call_control_free(decoded);
            serein_core_call_control_replay_guard_free(guard);
        }
        guard = core::ptr::null_mut();
        assert!(guard.is_null());
    }

    #[test]
    fn signature_binds_call_epoch_sender_recipient_nonce_and_body() {
        let (envelope, public, fingerprint) = signed_fixture([9; 32]);
        envelope.verify_signature(&public, &fingerprint).unwrap();
        let mut wire = envelope.encode().unwrap();
        let body_offset = DOMAIN.len() + 2 + 1 + 16 + 8 + 16 + 16 + 32 + 4;
        wire[body_offset] ^= 1;
        let changed = SignedCallControl::decode(&wire).unwrap();
        assert_eq!(
            changed.verify_signature(&public, &fingerprint),
            Err(CallControlError::InvalidSignature)
        );
        let wrong_fingerprint = [0x77; 32];
        assert_eq!(
            envelope.verify_signature(&public, &wrong_fingerprint),
            Err(CallControlError::IdentityMismatch)
        );
        assert_eq!(
            envelope.verify_signature(&[1; 65], &fingerprint),
            Err(CallControlError::InvalidSignature)
        );
    }

    #[test]
    fn replay_guard_rejects_wrong_context_without_consuming_valid_nonce() {
        let (envelope, public, fingerprint) = signed_fixture([9; 32]);
        let mut wrong_guard = CallControlReplayGuard::new([1; 16], 8, [3; 16], [2; 16]).unwrap();
        assert_eq!(
            wrong_guard.verify_and_accept(&envelope, &public, &fingerprint),
            Err(CallControlError::ContextMismatch)
        );
        let mut guard = CallControlReplayGuard::new([1; 16], 7, [3; 16], [2; 16]).unwrap();
        let wrong_key = signing_key(0x52);
        let wrong_public = wrong_key.verifying_key().to_encoded_point(false);
        let wrong_fingerprint = Sha256::digest(wrong_public.as_bytes()).into();
        assert_eq!(
            guard.verify_and_accept(&envelope, wrong_public.as_bytes(), &wrong_fingerprint),
            Err(CallControlError::InvalidSignature)
        );
        guard
            .verify_and_accept(&envelope, &public, &fingerprint)
            .unwrap();
    }

    #[test]
    fn signed_call_lifecycle_kinds_round_trip_with_shared_wire_values() {
        let kinds = [
            CallControlKind::CreateCall,
            CallControlKind::AcceptCall,
            CallControlKind::DeclineCall,
            CallControlKind::LeaveCall,
            CallControlKind::EndCall,
        ];
        for (index, kind) in kinds.into_iter().enumerate() {
            let envelope = SignedCallControl::from_signed_parts(
                kind,
                [1; 16],
                1,
                [2; 16],
                [3; 16],
                [index as u8 + 1; 32],
                vec![1],
                vec![0x30; 8],
            )
            .unwrap();
            assert_eq!(
                SignedCallControl::decode(&envelope.encode().unwrap()),
                Ok(envelope)
            );
        }
    }

    #[test]
    fn rejoin_proof_kind_and_body_round_trip_with_stable_wire_numbers() {
        // The wire number is shared with the hub, the Web client, JNI, and Swift.
        assert_eq!(
            CallControlKind::try_from(9),
            Ok(CallControlKind::RejoinProof)
        );
        assert_eq!(CallControlKind::RejoinProof as u8, 9);
        // Every declared kind must decode. Kind 10 is AddMember and kind 11 is the
        // media-readiness handshake; before this rule was fixed, `try_from(10)`
        // returned InvalidInput, so an add-member envelope could be signed but never
        // decoded and the hub's AddMember arm was unreachable.
        assert_eq!(
            CallControlKind::try_from(10),
            Ok(CallControlKind::AddMember)
        );
        assert_eq!(CallControlKind::AddMember as u8, 10);
        assert_eq!(
            CallControlKind::try_from(11),
            Ok(CallControlKind::MediaReady)
        );
        assert_eq!(CallControlKind::MediaReady as u8, 11);
        assert_eq!(
            CallControlKind::try_from(12),
            Ok(CallControlKind::KeyframeRequest)
        );
        assert_eq!(CallControlKind::KeyframeRequest as u8, 12);
        // 13 is the next free number, and an undefined kind must stay undecodable.
        assert_eq!(
            CallControlKind::try_from(13),
            Err(CallControlError::InvalidInput)
        );

        let proof = CallSetupBody::RejoinProof {
            nonce: [7; 32],
            tag: [9; 32],
        };
        let body = encode_call_setup_body(&proof).unwrap();
        assert_eq!(body.len(), 67);
        assert_eq!(body[0], CALL_SETUP_BODY_VERSION);
        assert_eq!(body[1], CALL_REJOIN_PROOF_PHASE);
        assert_eq!(body[2], CALL_REJOIN_PROOF_TAG);
        assert_eq!(body[3..35], [7; 32]);
        assert_eq!(body[35..67], [9; 32]);
        assert_eq!(
            decode_call_setup_body(CallControlKind::RejoinProof, &body),
            Ok((CALL_REJOIN_PROOF_PHASE, proof))
        );
        // The payload type tag keeps the shape unambiguous in both directions:
        // a proof never decodes as a public share body and vice versa, so even a
        // path that ignored the signed kind could not treat one as the other.
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyShare, &body),
            Err(CallControlError::InvalidInput)
        );
        let share_body = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: [1; 32],
            layer2: [2; 32],
        })
        .unwrap();
        assert_eq!(
            decode_call_setup_body(CallControlKind::RejoinProof, &share_body),
            Err(CallControlError::InvalidInput)
        );
        // A body whose type tag was flipped is rejected.
        let mut flipped = body.clone();
        flipped[2] = 0x53;
        assert_eq!(
            decode_call_setup_body(CallControlKind::RejoinProof, &flipped),
            Err(CallControlError::InvalidInput)
        );
    }

    #[test]
    fn media_readiness_bodies_round_trip_and_reject_bad_shapes() {
        let declare = CallSetupBody::MediaReadinessDeclare {
            profile: 1,
            sample_rate: 48_000,
            frame_bytes: 960,
            nonce: [5; 32],
        };
        let body = encode_call_setup_body(&declare).unwrap();
        assert_eq!(body.len(), 2 + CALL_MEDIA_READY_DECLARE_BYTES);
        assert_eq!(body[0], CALL_SETUP_BODY_VERSION);
        assert_eq!(body[1], CALL_MEDIA_READY_DECLARE_PHASE);
        assert_eq!(body[2], 1, "profile");
        assert_eq!(body[3], 0, "reserved byte stays zero");
        assert_eq!(
            decode_call_setup_body(CallControlKind::MediaReady, &body),
            Ok((CALL_MEDIA_READY_DECLARE_PHASE, declare.clone()))
        );

        let proof = CallSetupBody::MediaReadinessProof {
            profile: 1,
            decoded_frames: 3,
            peer_nonce: [6; 32],
            nonce: [7; 32],
        };
        let body = encode_call_setup_body(&proof).unwrap();
        assert_eq!(body.len(), 2 + CALL_MEDIA_READY_PROOF_BYTES);
        assert_eq!(body[1], CALL_MEDIA_READY_PROOF_PHASE);
        assert_eq!(
            decode_call_setup_body(CallControlKind::MediaReady, &body),
            Ok((CALL_MEDIA_READY_PROOF_PHASE, proof.clone()))
        );

        // Profile/frame disagreements, zero nonces, zero frames and a non-zero
        // reserved byte are all unrepresentable.
        for bad in [
            CallSetupBody::MediaReadinessDeclare {
                profile: 2,
                sample_rate: 48_000,
                frame_bytes: 640,
                nonce: [5; 32],
            },
            CallSetupBody::MediaReadinessDeclare {
                profile: 1,
                sample_rate: 48_000,
                frame_bytes: 960,
                nonce: [0; 32],
            },
            CallSetupBody::MediaReadinessDeclare {
                profile: 3,
                sample_rate: 48_000,
                frame_bytes: 960,
                nonce: [5; 32],
            },
        ] {
            assert!(encode_call_setup_body(&bad).is_err(), "{bad:?}");
        }
        for bad in [
            CallSetupBody::MediaReadinessProof {
                profile: 1,
                decoded_frames: 0,
                peer_nonce: [6; 32],
                nonce: [7; 32],
            },
            CallSetupBody::MediaReadinessProof {
                profile: 1,
                decoded_frames: 3,
                peer_nonce: [6; 32],
                nonce: [6; 32],
            },
        ] {
            assert!(encode_call_setup_body(&bad).is_err(), "{bad:?}");
        }

        let mut canonical = encode_call_setup_body(&proof).unwrap();
        assert!(decode_call_setup_body(CallControlKind::MediaReady, &canonical).is_ok());
        canonical[3] = 1; // body = [version, phase, profile, reserved, ...]
        assert!(decode_call_setup_body(CallControlKind::MediaReady, &canonical).is_err());
        // A readiness body never decodes under another kind.
        assert!(decode_call_setup_body(CallControlKind::KeyShare, &canonical).is_err());
    }

    #[test]
    fn rejoin_proof_rejects_zero_material_and_non_canonical_shapes() {
        assert_eq!(
            encode_call_setup_body(&CallSetupBody::RejoinProof {
                nonce: [0; 32],
                tag: [1; 32],
            }),
            Err(CallControlError::InvalidInput)
        );
        assert_eq!(
            encode_call_setup_body(&CallSetupBody::RejoinProof {
                nonce: [1; 32],
                tag: [0; 32],
            }),
            Err(CallControlError::InvalidInput)
        );
        let mut body = encode_call_setup_body(&CallSetupBody::RejoinProof {
            nonce: [3; 32],
            tag: [4; 32],
        })
        .unwrap();
        // Truncated, extended, and wrong-phase bodies all fail closed.
        assert_eq!(
            decode_call_setup_body(CallControlKind::RejoinProof, &body[..66]),
            Err(CallControlError::InvalidInput)
        );
        body.push(0);
        assert_eq!(
            decode_call_setup_body(CallControlKind::RejoinProof, &body),
            Err(CallControlError::InvalidInput)
        );
        let mut wrong_phase = body[..67].to_vec();
        wrong_phase[1] = 2;
        assert_eq!(
            decode_call_setup_body(CallControlKind::RejoinProof, &wrong_phase),
            Err(CallControlError::InvalidInput)
        );
        let mut zeroed = body[..67].to_vec();
        zeroed[3..35].fill(0);
        assert_eq!(
            decode_call_setup_body(CallControlKind::RejoinProof, &zeroed),
            Err(CallControlError::InvalidInput)
        );
    }

    #[test]
    fn shared_setup_body_codec_round_trips_all_phases_and_rejects_bad_shapes() {
        let share = CallSetupBody::PublicShares {
            layer1: [1; 32],
            layer2: [2; 32],
        };
        let video_share = CallSetupBody::VideoPublicShares {
            layer1: [1; 32],
            layer2: [2; 32],
            video_capabilities: crate::call_profile::CALL_VIDEO_CAP_H264_BASELINE_AVCC,
        };
        let video_share_body = encode_call_setup_body(&video_share).unwrap();
        assert_eq!(video_share_body.len(), 67);
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyShare, &video_share_body),
            Ok((1, video_share))
        );
        assert!(CallSetupBody::decode(CallControlKind::KeyShare, 1, &[1; 65]).is_err());
        let invalid_mask = [1; 64].into_iter().chain([4]).collect::<Vec<_>>();
        assert!(CallSetupBody::decode(CallControlKind::KeyShare, 1, &invalid_mask).is_err());
        let share_body = encode_call_setup_body(&share).unwrap();
        assert_eq!(&share_body[..2], &[1, CALL_SETUP_PUBLIC_SHARES_PHASE]);
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyShare, &share_body),
            Ok((1, share.clone()))
        );

        let signer = signing_key(0x62);
        let signature: Signature = signer.sign(b"Serein transcript fixture");
        let transcript_signature = CallSetupBody::TranscriptSignature {
            transcript_hash: [3; 32],
            signature_der: signature.to_der().as_bytes().to_vec(),
        };
        let transcript_body = encode_call_setup_body(&transcript_signature).unwrap();
        assert_eq!(
            &transcript_body[..2],
            &[1, CALL_SETUP_TRANSCRIPT_SIGNATURE_PHASE]
        );
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyShare, &transcript_body),
            Ok((2, transcript_signature.clone()))
        );

        let confirmation =
            CallSetupBody::KeyConfirmation([[4; 32], [5; 32]].concat().try_into().unwrap());
        let confirmation_body = encode_call_setup_body(&confirmation).unwrap();
        assert_eq!(&confirmation_body[..2], &[1, CALL_SETUP_CONFIRMATION_PHASE]);
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyConfirmation, &confirmation_body),
            Ok((1, confirmation))
        );

        let mut bad_version = confirmation_body.clone();
        bad_version[0] = 2;
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyConfirmation, &bad_version),
            Err(CallControlError::InvalidInput)
        );
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyShare, &[1, 1]),
            Err(CallControlError::InvalidInput)
        );
        assert!(CallSetupBody::decode(CallControlKind::KeyShare, 2, &[3; 64]).is_err());

        let (_, phase, payload) = share.encode().unwrap();
        let mut encoded = [0_u8; 110];
        let written = unsafe {
            serein_core_call_setup_body_encode(
                1,
                phase,
                payload.as_ptr(),
                payload.len(),
                encoded.as_mut_ptr(),
                encoded.len(),
            )
        };
        assert_eq!(&encoded[..written as usize], share_body);
        let mut decoded_phase = 0;
        let mut decoded_payload = [0_u8; 104];
        let decoded = unsafe {
            serein_core_call_setup_body_decode(
                1,
                encoded.as_ptr(),
                written as usize,
                &mut decoded_phase,
                decoded_payload.as_mut_ptr(),
                decoded_payload.len(),
            )
        };
        assert_eq!(decoded_phase, 1);
        assert_eq!(&decoded_payload[..decoded as usize], payload);
    }

    #[test]
    fn decoder_rejects_trailing_data_unknown_version_kind_and_oversized_body() {
        let (envelope, _, _) = signed_fixture([9; 32]);
        let wire = envelope.encode().unwrap();
        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(
            SignedCallControl::decode(&trailing),
            Err(CallControlError::InvalidInput)
        );
        let mut bad_version = wire.clone();
        bad_version[DOMAIN.len() + 1] = 2;
        assert_eq!(
            SignedCallControl::decode(&bad_version),
            Err(CallControlError::InvalidInput)
        );
        let mut bad_kind = wire.clone();
        bad_kind[DOMAIN.len() + 2] = 0xff;
        assert_eq!(
            SignedCallControl::decode(&bad_kind),
            Err(CallControlError::InvalidInput)
        );
        assert_eq!(
            SignedCallControl::signing_bytes(
                CallControlKind::KeyShare,
                [1; 16],
                7,
                [2; 16],
                [3; 16],
                [9; 32],
                &vec![0; MAX_CALL_CONTROL_BODY_BYTES + 1],
            ),
            Err(CallControlError::InvalidInput)
        );
    }

    #[test]
    fn keyframe_requests_round_trip_and_reject_non_canonical_payloads() {
        assert_eq!(
            CallControlKind::try_from(12),
            Ok(CallControlKind::KeyframeRequest)
        );
        assert_eq!(CallControlKind::KeyframeRequest as u8, 12);
        assert_eq!(
            encode_keyframe_request(1, KEYFRAME_REASON_AFTER_FAILURE),
            Ok([1, 2])
        );
        assert_eq!(decode_keyframe_request(&[1, 2]), Ok((1, 2)));
        assert_eq!(
            encode_keyframe_request(2, KEYFRAME_REASON_FIRST_FRAME),
            Ok([2, 1])
        );
        assert_eq!(decode_keyframe_request(&[2, 4]), Ok((2, 4)));
        // Every reason the gate can produce is expressible.
        for reason in [
            KEYFRAME_REASON_FIRST_FRAME,
            KEYFRAME_REASON_AFTER_FAILURE,
            KEYFRAME_REASON_PERIODIC_REFRESH,
            KEYFRAME_REASON_MANUAL,
        ] {
            assert_eq!(decode_keyframe_request(&[1, reason]), Ok((1, reason)));
        }
        // An unknown profile, an unknown reason, a short body and a long body all fail.
        assert_eq!(
            encode_keyframe_request(9, KEYFRAME_REASON_MANUAL),
            Err(CallControlError::InvalidInput)
        );
        assert_eq!(
            encode_keyframe_request(1, 0),
            Err(CallControlError::InvalidInput)
        );
        for body in [
            &[][..],
            &[1][..],
            &[1, 1, 1][..],
            &[3, 1][..],
            &[9, 1][..],
            &[1, 0][..],
            &[1, 5][..],
        ] {
            assert_eq!(
                decode_keyframe_request(body),
                Err(CallControlError::InvalidInput),
                "payload {body:?} must not parse"
            );
        }
    }

    #[test]
    fn a_keyframe_request_is_a_canonical_setup_body() {
        let body = encode_call_setup_body(&CallSetupBody::KeyframeRequest {
            profile: 1,
            reason: KEYFRAME_REASON_PERIODIC_REFRESH,
        })
        .unwrap();
        assert_eq!(body[0], CALL_SETUP_BODY_VERSION);
        assert_eq!(body[1], CALL_KEYFRAME_REQUEST_PHASE);
        assert_eq!(&body[2..], &[1, 3]);
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyframeRequest, &body),
            Ok((
                CALL_KEYFRAME_REQUEST_PHASE,
                CallSetupBody::KeyframeRequest {
                    profile: 1,
                    reason: 3
                }
            ))
        );
        // The same body under a different kind is a different message and must fail.
        assert!(decode_call_setup_body(CallControlKind::MediaReady, &body).is_err());
        // A non-canonical body (extra trailing byte) must fail even for the right kind.
        let mut padded = body.clone();
        padded.push(0);
        assert!(decode_call_setup_body(CallControlKind::KeyframeRequest, &padded).is_err());
    }
}
