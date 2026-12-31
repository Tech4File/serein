//! Mutual media readiness: both endpoints must prove they can carry the call's
//! media before either one may report it as connected.
//!
//! The rule that shipped before this module was one-sided: an endpoint declared
//! "my capture is running and I played a frame" and then called the call connected,
//! even though nothing showed the peer could decode what we send. This state machine
//! replaces that with a two-message, two-sided handshake carried inside the already
//! signed call-control envelopes (`CallControlKind::MediaReady`):
//!
//! 1. **Declare** — each side states the audio profile it is actually running (the
//!    profile `crate::call_profile` already selected from the authenticated
//!    directory rows), its sample rate and frame size, plus a fresh 32-byte nonce.
//!    The handshake asserts that choice; it never renegotiates, so the stack cannot
//!    end up with two disagreeing codec decisions.
//! 2. **Proof** — each side states that it decoded at least one frame of that
//!    profile from the peer, echoing the peer's declaration nonce and carrying its
//!    own.
//!
//! `mutual()` holds only when every fact is present: a declaration was sent, the
//! peer's declaration arrived with the same profile, the local encoder started *and*
//! the local decoder is configured, our proof was sent, and the peer's proof arrived
//! echoing our nonce for that profile. Duplicates, replays, wrong-nonce echoes,
//! profile disagreements and out-of-order proofs are errors.
//!
//! Honest limit, stated so it is never overclaimed: a peer proof is a signed
//! assertion that the peer decoded at least one of our frames. It is attributable
//! (the envelope signature is checked against the pinned device key) and bound to
//! the call, membership epoch, both device ids and the relayed envelope nonce, but
//! it cannot prove the audio was audible to a human on the far end.
use crate::call_control::{
    media_profile_is_valid, profile_frame, profile_rate, CallControlKind, CallSetupBody,
    CALL_MEDIA_READY_DECLARE_PHASE, CALL_MEDIA_READY_PROOF_PHASE,
};
use crate::call_profile::{CALL_AUDIO_PROFILE_OPUS, CALL_AUDIO_PROFILE_PCM16};

/// Status bit: local encoder started and decoder configured.
pub const STATUS_LOCAL_READY: u8 = 1;
/// Status bit: the peer's signed proof was accepted.
pub const STATUS_PEER_PROVEN: u8 = 2;
/// Status bit: every condition for reporting the call as connected holds.
pub const STATUS_MUTUAL_READY: u8 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaReadinessError {
    InvalidInput,
    ProfileMismatch,
    OutOfOrder,
    DuplicateMessage,
    PeerNonceMismatch,
    NotReady,
    Failed,
}

impl core::fmt::Display for MediaReadinessError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid media-readiness input",
            Self::ProfileMismatch => "the endpoints are running different audio profiles",
            Self::OutOfOrder => "media-readiness message arrived out of order",
            Self::DuplicateMessage => "duplicate media-readiness message",
            Self::PeerNonceMismatch => "media-readiness proof echoed the wrong nonce",
            Self::NotReady => "media-readiness preconditions are not met",
            Self::Failed => "media readiness already failed for this call",
        })
    }
}

impl std::error::Error for MediaReadinessError {}

#[derive(Clone, Copy, Debug)]
struct PeerDeclare {
    profile: u8,
    nonce: [u8; 32],
}

/// The profile name used by capability reporting and UI.
pub fn profile_name(profile: u8) -> Option<&'static str> {
    match u16::from(profile) {
        CALL_AUDIO_PROFILE_OPUS => Some("opus_48k"),
        CALL_AUDIO_PROFILE_PCM16 => Some("pcm16_16k"),
        _ => None,
    }
}

/// One endpoint's mutual media-readiness state for one call attempt.
#[derive(Clone, Copy, Debug)]
pub struct MediaReadiness {
    profile: u8,
    sample_rate: u32,
    frame_bytes: u16,
    nonce: [u8; 32],
    peer: Option<PeerDeclare>,
    local_encoder: bool,
    local_decoder: bool,
    proof_sent: bool,
    peer_proof_frames: Option<u32>,
    failed: bool,
}

impl MediaReadiness {
    /// Start a fresh readiness attempt for the profile this endpoint is running.
    /// `nonce` must be 32 fresh random bytes; it binds the peer's proof to this
    /// attempt. Pass the sample rate and frame size actually in use so the
    /// declaration describes real media rather than an intention.
    pub fn new(
        profile: u8,
        sample_rate: u32,
        frame_bytes: u16,
        nonce: [u8; 32],
    ) -> Result<Self, MediaReadinessError> {
        let readiness = Self {
            profile,
            sample_rate,
            frame_bytes,
            nonce,
            peer: None,
            local_encoder: false,
            local_decoder: false,
            proof_sent: false,
            peer_proof_frames: None,
            failed: false,
        };
        // Reuse the canonical body validator so no second set of bounds can drift.
        readiness.declare_body()?;
        Ok(readiness)
    }

    /// The declaration this endpoint must send.
    pub fn declare_body(&self) -> Result<CallSetupBody, MediaReadinessError> {
        let body = CallSetupBody::MediaReadinessDeclare {
            profile: self.profile,
            sample_rate: self.sample_rate,
            frame_bytes: self.frame_bytes,
            nonce: self.nonce,
        };
        body.encode()
            .map(|_| body)
            .map_err(|_| MediaReadinessError::InvalidInput)
    }

    /// Our declaration nonce, which the peer's proof must echo.
    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    /// The profile both sides agreed on (they must be identical), once declared.
    pub fn profile(&self) -> Option<u8> {
        self.peer.map(|peer| peer.profile)
    }

    /// Frames the peer said it decoded from us.
    pub fn peer_decoded_frames(&self) -> Option<u32> {
        self.peer_proof_frames
    }

    /// Accept a peer declare or proof body. Anything else is refused, so a setup
    /// message cannot be smuggled through the readiness path.
    pub fn on_body(&mut self, body: &CallSetupBody) -> Result<(), MediaReadinessError> {
        if self.failed {
            return Err(MediaReadinessError::Failed);
        }
        match body {
            CallSetupBody::MediaReadinessDeclare { profile, nonce, .. } => {
                if self.peer.is_some() {
                    return Err(MediaReadinessError::DuplicateMessage);
                }
                if *profile != self.profile {
                    // Fails closed exactly like the profile rule in key confirmation.
                    self.failed = true;
                    return Err(MediaReadinessError::ProfileMismatch);
                }
                self.peer = Some(PeerDeclare {
                    profile: *profile,
                    nonce: *nonce,
                });
                Ok(())
            }
            CallSetupBody::MediaReadinessProof {
                profile,
                decoded_frames,
                peer_nonce,
                nonce,
            } => {
                let Some(peer) = self.peer else {
                    // A proof cannot precede the declaration it refers to.
                    self.failed = true;
                    return Err(MediaReadinessError::OutOfOrder);
                };
                if self.peer_proof_frames.is_some() {
                    return Err(MediaReadinessError::DuplicateMessage);
                }
                if *peer_nonce != self.nonce || *nonce != peer.nonce {
                    return Err(MediaReadinessError::PeerNonceMismatch);
                }
                if *profile != self.profile {
                    return Err(MediaReadinessError::ProfileMismatch);
                }
                if *decoded_frames == 0 {
                    return Err(MediaReadinessError::InvalidInput);
                }
                self.peer_proof_frames = Some(*decoded_frames);
                Ok(())
            }
            _ => Err(MediaReadinessError::InvalidInput),
        }
    }

    /// Record what the local media plane has actually achieved. The caller must only
    /// pass `decoder_ready` after configuring a decoder for the declared profile.
    pub fn note_local_ready(&mut self, encoder_started: bool, decoder_ready: bool) {
        // Readiness evidence is cumulative: losing it mid-call is a media failure the
        // lifecycle handles, not a reason to rewind the handshake.
        self.local_encoder |= encoder_started;
        self.local_decoder |= decoder_ready;
    }

    /// True when every local precondition for producing a proof is met.
    pub fn can_send_proof(&self) -> bool {
        !self.failed
            && self.peer.is_some()
            && self.local_encoder
            && self.local_decoder
            && !self.proof_sent
    }

    /// Build the proof to send once the local encoder and decoder are live and at
    /// least one inbound frame of the declared profile has decoded.
    pub fn proof_body(
        &mut self,
        decoded_frames: u32,
    ) -> Result<CallSetupBody, MediaReadinessError> {
        if !self.can_send_proof() {
            return Err(if self.failed {
                MediaReadinessError::Failed
            } else {
                MediaReadinessError::NotReady
            });
        }
        if decoded_frames == 0 {
            return Err(MediaReadinessError::InvalidInput);
        }
        let peer = self.peer.ok_or(MediaReadinessError::OutOfOrder)?;
        let body = CallSetupBody::MediaReadinessProof {
            profile: self.profile,
            decoded_frames,
            peer_nonce: peer.nonce,
            nonce: self.nonce,
        };
        body.encode()
            .map_err(|_| MediaReadinessError::InvalidInput)?;
        self.proof_sent = true;
        Ok(body)
    }

    /// True only when both sides hold every proof described in the module docs.
    pub fn mutual(&self) -> bool {
        !self.failed
            && self.peer.is_some()
            && self.local_encoder
            && self.local_decoder
            && self.proof_sent
            && self.peer_proof_frames.is_some_and(|frames| frames > 0)
    }

    /// Bit flags for the FFI layer and status reporting.
    pub fn status(&self) -> u8 {
        let mut status = 0;
        if self.local_encoder && self.local_decoder {
            status |= STATUS_LOCAL_READY;
        }
        if self.peer_proof_frames.is_some() {
            status |= STATUS_PEER_PROVEN;
        }
        if self.mutual() {
            status |= STATUS_MUTUAL_READY;
        }
        status
    }

    /// True once the attempt can never succeed (profile disagreement or ordering abuse).
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Kind/phase pairs this module owns, for callers that route by kind.
    pub fn control_kind() -> CallControlKind {
        CallControlKind::MediaReady
    }
    pub fn declare_phase() -> u8 {
        CALL_MEDIA_READY_DECLARE_PHASE
    }
    pub fn proof_phase() -> u8 {
        CALL_MEDIA_READY_PROOF_PHASE
    }

    /// Canonical rate/frame for a profile number, re-exported so bindings can build a
    /// declaration without repeating the constants.
    pub fn canonical_media(profile: u8) -> Option<(u32, u16)> {
        let rate = profile_rate(profile);
        let frame = profile_frame(profile);
        media_profile_is_valid(profile, rate, frame).then_some((rate, frame))
    }
}

/// Opaque handle for one readiness attempt. It holds public profile data, two
/// nonces and status flags — never media keys or plaintext.
pub struct SereinMediaReadiness(MediaReadiness);

fn status_flag(result: Result<(), MediaReadinessError>) -> i32 {
    match result {
        Ok(()) => 1,
        Err(MediaReadinessError::InvalidInput) => -1,
        Err(MediaReadinessError::ProfileMismatch) => -2,
        Err(MediaReadinessError::OutOfOrder) => -3,
        Err(MediaReadinessError::DuplicateMessage) => -4,
        Err(MediaReadinessError::PeerNonceMismatch) => -5,
        Err(MediaReadinessError::NotReady) => -6,
        Err(MediaReadinessError::Failed) => -7,
    }
}

/// Create a readiness attempt for the profile this endpoint runs.
/// # Safety
/// `nonce_ptr` must point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_media_readiness_new(
    profile: u8,
    sample_rate: u32,
    frame_bytes: u16,
    nonce_ptr: *const u8,
) -> *mut SereinMediaReadiness {
    if nonce_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let nonce: [u8; 32] = match (unsafe { core::slice::from_raw_parts(nonce_ptr, 32) }).try_into() {
        Ok(nonce) => nonce,
        Err(_) => return core::ptr::null_mut(),
    };
    match MediaReadiness::new(profile, sample_rate, frame_bytes, nonce) {
        Ok(readiness) => Box::into_raw(Box::new(SereinMediaReadiness(readiness))),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Release a readiness attempt.
/// # Safety
/// `handle` must come from `serein_core_media_readiness_new` and not be reused.
#[no_mangle]
pub unsafe extern "C" fn serein_core_media_readiness_free(handle: *mut SereinMediaReadiness) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Write an encoded setup body, but keep the *reason* a body could not be produced:
/// a binding must be able to tell "not ready yet" from "the call has failed".
fn write_body(
    body: Result<CallSetupBody, MediaReadinessError>,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let body = match body {
        Ok(body) => body,
        Err(error) => return isize::from(status_flag(Err(error)) as i16),
    };
    let Ok(encoded) = crate::call_control::encode_call_setup_body(&body) else {
        return -1;
    };
    crate::call_control::copy_ffi_output(&encoded, output, capacity)
}

/// Write the declaration body (version, phase, payload) to send. Returns its
/// length, 0 when the buffer is too small, or a negative status.
/// # Safety
/// `handle` must be live and `output` valid for `capacity` bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_media_readiness_declare_body(
    handle: *const SereinMediaReadiness,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let Some(handle) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    write_body(handle.0.declare_body(), output, capacity)
}

/// Record local media evidence: `encoder_started` and `decoder_ready` are 0/1.
/// # Safety
/// `handle` must be live and uniquely borrowed.
#[no_mangle]
pub unsafe extern "C" fn serein_core_media_readiness_local_ready(
    handle: *mut SereinMediaReadiness,
    encoder_started: u8,
    decoder_ready: u8,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    handle
        .0
        .note_local_ready(encoder_started == 1, decoder_ready == 1);
    1
}

/// Accept a peer declare or proof payload (the body *without* the two-byte
/// version/phase header is not accepted: pass `phase` and the payload exactly as
/// `serein_core_call_setup_body_decode` returns them).
/// # Safety
/// `handle` must be live and `payload` valid for `payload_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_media_readiness_accept(
    handle: *mut SereinMediaReadiness,
    phase: u8,
    payload: *const u8,
    payload_len: usize,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    if payload.is_null() || payload_len == 0 || payload_len > 200 {
        return -1;
    }
    let payload = unsafe { core::slice::from_raw_parts(payload, payload_len) };
    match CallSetupBody::decode(CallControlKind::MediaReady, phase, payload) {
        Ok(body) => status_flag(handle.0.on_body(&body)),
        Err(_) => -1,
    }
}

/// Write the proof body to send once `note_local_ready(true, true)` and at least one
/// decoded inbound frame are true. Returns its length, 0 when the buffer is too
/// small, or a negative status.
/// # Safety
/// `handle` must be live and uniquely borrowed; `output` valid for `capacity` bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_media_readiness_proof_body(
    handle: *mut SereinMediaReadiness,
    decoded_frames: u32,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    write_body(handle.0.proof_body(decoded_frames), output, capacity)
}

/// Status bits: 1 local ready, 2 peer proven, 4 mutual ready. Negative on a null
/// handle.
/// # Safety
/// `handle` must reference a live readiness attempt.
#[no_mangle]
pub unsafe extern "C" fn serein_core_media_readiness_status(
    handle: *const SereinMediaReadiness,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    i32::from(handle.0.status())
}

/// The declaration nonce, so a binding can log or compare it. Returns 32, 0 when
/// the buffer is too small, or -1 on a null handle.
/// # Safety
/// `handle` must be live and `output` valid for `capacity` bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_media_readiness_nonce(
    handle: *const SereinMediaReadiness,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let Some(handle) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    crate::call_control::copy_ffi_output(&handle.0.nonce(), output, capacity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    /// Both endpoints of a call running the same profile, as `call_profile` requires.
    fn pair() -> (MediaReadiness, MediaReadiness) {
        let a = MediaReadiness::new(CALL_AUDIO_PROFILE_OPUS as u8, 48_000, 960, nonce(1)).unwrap();
        let b = MediaReadiness::new(CALL_AUDIO_PROFILE_OPUS as u8, 48_000, 960, nonce(2)).unwrap();
        (a, b)
    }

    #[test]
    fn both_proofs_are_required_before_the_call_is_mutually_ready() {
        let (mut a, mut b) = pair();
        a.on_body(&b.declare_body().unwrap()).unwrap();
        b.on_body(&a.declare_body().unwrap()).unwrap();
        assert_eq!(a.profile(), Some(CALL_AUDIO_PROFILE_OPUS as u8));
        assert!(!a.mutual(), "nothing is ready before local media is live");

        // Local media is only ready once the encoder runs and the decoder exists.
        a.note_local_ready(true, false);
        assert!(
            !a.can_send_proof(),
            "an encoder alone cannot claim readiness"
        );
        a.note_local_ready(true, true);
        b.note_local_ready(true, true);

        let a_proof = a.proof_body(4).unwrap();
        let b_proof = b.proof_body(1).unwrap();
        assert!(!a.mutual(), "our own proof proves nothing about the peer");
        a.on_body(&b_proof).unwrap();
        b.on_body(&a_proof).unwrap();
        assert!(a.mutual());
        assert!(b.mutual());
        assert_eq!(a.peer_decoded_frames(), Some(1));
        assert_eq!(b.peer_decoded_frames(), Some(4));
        assert_eq!(
            a.status(),
            STATUS_LOCAL_READY | STATUS_PEER_PROVEN | STATUS_MUTUAL_READY
        );
    }

    #[test]
    fn a_proof_cannot_be_replayed_or_reordered() {
        let (mut a, mut b) = pair();
        a.on_body(&b.declare_body().unwrap()).unwrap();
        b.on_body(&a.declare_body().unwrap()).unwrap();
        a.note_local_ready(true, true);
        b.note_local_ready(true, true);
        let _a_proof = a.proof_body(2).unwrap();
        let b_proof = b.proof_body(2).unwrap();

        // A proof before the declaration it refers to is refused and fails the attempt.
        let mut early =
            MediaReadiness::new(CALL_AUDIO_PROFILE_OPUS as u8, 48_000, 960, nonce(9)).unwrap();
        assert_eq!(
            early.on_body(&b_proof),
            Err(MediaReadinessError::OutOfOrder)
        );
        assert!(
            early.failed(),
            "an ordering violation is fatal for the attempt"
        );
        assert_eq!(
            early.on_body(&b.declare_body().unwrap()),
            Err(MediaReadinessError::Failed)
        );
        assert!(!early.mutual());

        a.on_body(&b_proof).unwrap();
        assert_eq!(
            a.on_body(&b_proof),
            Err(MediaReadinessError::DuplicateMessage)
        );
        assert_eq!(
            a.on_body(&b.declare_body().unwrap()),
            Err(MediaReadinessError::DuplicateMessage)
        );
        // Our own proof is single-shot: a second call cannot claim new frames.
        assert_eq!(a.proof_body(9), Err(MediaReadinessError::NotReady));
        // The peer's proof still cannot be swapped for a different one after acceptance.
        assert_ne!(a.peer_decoded_frames(), Some(9));
    }

    #[test]
    fn a_proof_must_echo_our_nonce_and_the_peers_own_nonce() {
        let (mut a, mut b) = pair();
        a.on_body(&b.declare_body().unwrap()).unwrap();
        b.on_body(&a.declare_body().unwrap()).unwrap();
        a.note_local_ready(true, true);
        b.note_local_ready(true, true);

        // Proof echoing some other attempt's nonce.
        let forged = CallSetupBody::MediaReadinessProof {
            profile: CALL_AUDIO_PROFILE_OPUS as u8,
            decoded_frames: 1,
            peer_nonce: nonce(7),
            nonce: nonce(2),
        };
        assert_eq!(
            a.on_body(&forged),
            Err(MediaReadinessError::PeerNonceMismatch)
        );
        // Proof whose own nonce is not the one this peer declared.
        let swapped = CallSetupBody::MediaReadinessProof {
            profile: CALL_AUDIO_PROFILE_OPUS as u8,
            decoded_frames: 1,
            peer_nonce: nonce(1),
            nonce: nonce(8),
        };
        assert_eq!(
            a.on_body(&swapped),
            Err(MediaReadinessError::PeerNonceMismatch)
        );
        // A well-formed proof still works afterwards: those failures are not fatal.
        assert!(a.on_body(&b.proof_body(3).unwrap()).is_ok());
    }

    #[test]
    fn a_profile_disagreement_fails_the_call_closed() {
        let mut a =
            MediaReadiness::new(CALL_AUDIO_PROFILE_OPUS as u8, 48_000, 960, nonce(1)).unwrap();
        let b = MediaReadiness::new(CALL_AUDIO_PROFILE_PCM16 as u8, 16_000, 640, nonce(2)).unwrap();
        assert_eq!(
            a.on_body(&b.declare_body().unwrap()),
            Err(MediaReadinessError::ProfileMismatch)
        );
        assert!(a.failed());
        assert!(!a.mutual(), "a failed attempt can never become ready");
        // The same profile on both sides is the only accepted case.
        let (mut c, mut d) = pair();
        assert!(c.on_body(&d.declare_body().unwrap()).is_ok());
        assert!(d.on_body(&c.declare_body().unwrap()).is_ok());
    }

    #[test]
    fn declarations_are_validated_before_they_leave_or_are_accepted() {
        assert_eq!(
            MediaReadiness::new(9, 48_000, 960, nonce(1)).map(|_| ()),
            Err(MediaReadinessError::InvalidInput)
        );
        // Opus is 48 kHz only; PCM16 is exactly 16 kHz / 640-byte frames.
        assert_eq!(
            MediaReadiness::new(CALL_AUDIO_PROFILE_OPUS as u8, 16_000, 960, nonce(1)).map(|_| ()),
            Err(MediaReadinessError::InvalidInput)
        );
        assert_eq!(
            MediaReadiness::new(CALL_AUDIO_PROFILE_PCM16 as u8, 16_000, 320, nonce(1)).map(|_| ()),
            Err(MediaReadinessError::InvalidInput)
        );
        assert_eq!(
            MediaReadiness::new(CALL_AUDIO_PROFILE_OPUS as u8, 48_000, 960, [0; 32]).map(|_| ()),
            Err(MediaReadinessError::InvalidInput)
        );
        assert_eq!(
            MediaReadiness::new(CALL_AUDIO_PROFILE_PCM16 as u8, 16_000, 640, nonce(1)).map(|_| ()),
            Ok(())
        );
        assert_eq!(
            MediaReadiness::canonical_media(CALL_AUDIO_PROFILE_PCM16 as u8),
            Some((16_000, 640))
        );
        assert_eq!(
            profile_name(CALL_AUDIO_PROFILE_OPUS as u8),
            Some("opus_48k")
        );
        assert_eq!(profile_name(7), None);

        // A readiness object refuses a body of another kind outright.
        let mut readiness =
            MediaReadiness::new(CALL_AUDIO_PROFILE_OPUS as u8, 48_000, 960, nonce(1)).unwrap();
        let key_share = CallSetupBody::PublicShares {
            layer1: [3; 32],
            layer2: [4; 32],
        };
        assert_eq!(
            readiness.on_body(&key_share),
            Err(MediaReadinessError::InvalidInput)
        );
        // A zero-frame claim is not a proof.
        readiness.note_local_ready(true, true);
        let (mut c, d) = pair();
        c.on_body(&d.declare_body().unwrap()).unwrap();
        c.note_local_ready(true, true);
        assert_eq!(c.proof_body(0), Err(MediaReadinessError::InvalidInput));
    }

    #[test]
    fn the_c_abi_carries_a_complete_two_sided_handshake() {
        // Everything below goes through the exported C surface, so a binding that
        // only ever calls the ABI (Web, JNI, Swift) is what is being tested.
        let a_nonce = [0x11_u8; 32];
        let b_nonce = [0x22_u8; 32];
        // SAFETY: the nonce pointers are valid for 32 bytes and handles stay owned here.
        unsafe {
            let a = serein_core_media_readiness_new(1, 48_000, 960, a_nonce.as_ptr());
            let b = serein_core_media_readiness_new(1, 48_000, 960, b_nonce.as_ptr());
            assert!(!a.is_null() && !b.is_null());

            let mut body = vec![0_u8; 256];
            let a_declare =
                serein_core_media_readiness_declare_body(a, body.as_mut_ptr(), body.len());
            assert!(a_declare > 0);
            let a_declare = body[..a_declare as usize].to_vec();
            let b_declare =
                serein_core_media_readiness_declare_body(b, body.as_mut_ptr(), body.len());
            assert!(b_declare > 0);
            let b_declare = body[..b_declare as usize].to_vec();

            // Bodies arrive as (phase, payload) pairs, exactly as the setup-body FFI
            // decoder returns them.
            assert_eq!(
                serein_core_media_readiness_accept(
                    a,
                    a_declare[1],
                    b_declare[2..].as_ptr(),
                    b_declare.len() - 2
                ),
                1
            );
            assert_eq!(
                serein_core_media_readiness_accept(
                    b,
                    b_declare[1],
                    a_declare[2..].as_ptr(),
                    a_declare.len() - 2
                ),
                1
            );
            // Encoding a proof before local media is live is refused.
            let mut proof = vec![0_u8; 256];
            assert_eq!(
                serein_core_media_readiness_proof_body(a, 2, proof.as_mut_ptr(), proof.len()),
                -6
            );
            assert_eq!(serein_core_media_readiness_local_ready(a, 1, 0), 1);
            assert_eq!(
                serein_core_media_readiness_proof_body(a, 2, proof.as_mut_ptr(), proof.len()),
                -6
            );
            assert_eq!(serein_core_media_readiness_local_ready(a, 1, 1), 1);
            assert_eq!(serein_core_media_readiness_local_ready(b, 1, 1), 1);
            assert_eq!(
                serein_core_media_readiness_status(a),
                STATUS_LOCAL_READY as i32
            );

            let a_proof =
                serein_core_media_readiness_proof_body(a, 2, proof.as_mut_ptr(), proof.len());
            assert!(a_proof > 0);
            let a_proof = proof[..a_proof as usize].to_vec();
            let b_proof =
                serein_core_media_readiness_proof_body(b, 5, proof.as_mut_ptr(), proof.len());
            assert!(b_proof > 0);
            let b_proof = proof[..b_proof as usize].to_vec();

            assert_eq!(
                serein_core_media_readiness_status(a),
                STATUS_LOCAL_READY as i32
            );
            assert_eq!(
                serein_core_media_readiness_accept(
                    a,
                    a_proof[1],
                    b_proof[2..].as_ptr(),
                    b_proof.len() - 2
                ),
                1
            );
            assert_eq!(
                serein_core_media_readiness_accept(
                    b,
                    b_proof[1],
                    a_proof[2..].as_ptr(),
                    a_proof.len() - 2
                ),
                1
            );
            let mutual =
                STATUS_LOCAL_READY as i32 | STATUS_PEER_PROVEN as i32 | STATUS_MUTUAL_READY as i32;
            assert_eq!(serein_core_media_readiness_status(a), mutual);
            assert_eq!(serein_core_media_readiness_status(b), mutual);

            // A replayed proof and a truncated payload are both refused.
            assert_eq!(
                serein_core_media_readiness_accept(
                    a,
                    a_proof[1],
                    b_proof[2..].as_ptr(),
                    b_proof.len() - 2
                ),
                -4
            );
            assert_eq!(
                serein_core_media_readiness_accept(a, a_proof[1], b_proof.as_ptr(), 3),
                -1
            );

            serein_core_media_readiness_free(a);
            serein_core_media_readiness_free(b);
            serein_core_media_readiness_free(core::ptr::null_mut());
        }
    }
}
