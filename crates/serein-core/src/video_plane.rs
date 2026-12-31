//! Video frame plane: canonical framing and decoder-side keyframe gating.
//!
//! Video is the one media kind this build does not claim to carry. The web client does have a
//! WebCodecs VP8 encode/decode path wired through this module's gate, and it has never run
//! against a camera, a peer or a device — so "pixels can be framed and gated here" is a fact,
//! and "video calls work" is not. The two decisions that every video path must get right
//! belong to the shared core, not to a client:
//!
//! 1. **Canonical framing.** A video frame is `version(1) || profile(1) || flags(1) ||
//!    payload`, with bit 0 of `flags` meaning "keyframe". The header travels *inside*
//!    the authenticated, doubly-encrypted media object, so a relay can never flip the
//!    keyframe bit or relabel a frame into another profile without the receiver
//!    noticing. Both ends of a call must agree on this layout or they cannot talk.
//! 2. **No decoding mid-GOP.** A compressed video stream is only decodable from a
//!    keyframe. A receiver that starts on a delta frame produces garbage, and a
//!    receiver that silently drops everything after a decode error never recovers.
//!    `VideoReceiveState` therefore refuses to accept delta frames until a keyframe
//!    arrives, forgets that state on a decode failure (demanding a fresh keyframe),
//!    and asks for one when the delta run gets long enough that recovery would hurt.
//!
//! Nothing here encodes or decodes pixels. It is the part of video that can be
//! specified, enforced and tested without a codec, and it is deliberately the first
//! thing built so a client codec path (WebCodecs and friends) has a fixed contract to
//! plug into.
/// Bump only with a protocol change; part of every frame header.
pub const VIDEO_FRAME_VERSION: u8 = 1;
/// Header length in bytes: version, profile, flags.
pub const VIDEO_FRAME_HEADER_BYTES: usize = 3;
/// Maximum bounded H.264 AVCC access unit, including four-byte NAL lengths.
pub const MAX_H264_ACCESS_UNIT_BYTES: usize = 64 * 1024;
/// Maximum number of NAL units accepted in one access unit.
pub const MAX_H264_NAL_UNITS: usize = 256;
/// Largest payload a single frame may carry (the media object limit is the real cap;
/// this keeps video frames well inside it so one frame can never starve control).
pub const MAX_VIDEO_FRAME_BYTES: usize = 96 * 1024;
/// Flag bit: this frame is a keyframe (independently decodable).
pub const VIDEO_FLAG_KEYFRAME: u8 = 1;
/// After this many consecutive delta frames the receiver asks for a keyframe: long
/// enough to be efficient, short enough that a joining or recovering peer recovers
/// quickly.
pub const MAX_DELTA_RUN: u32 = 120;

/// Codec profiles are negotiated per authenticated endpoint pair and appear in
/// encrypted video frame headers. These IDs are deliberately protocol-specific.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VideoProfile {
    /// VP8 640x480 at 15 fps; retained for Web-to-Web calls.
    Vp8_640x480_15 = 1,
    /// H.264 constrained baseline, AVCC, 640x480 at 15 fps; native cross-platform profile.
    H264ConstrainedBaselineAvcc = 2,
}

impl VideoProfile {
    pub fn from_wire(value: u8) -> Option<Self> {
        match value {
            x if x == Self::Vp8_640x480_15 as u8 => Some(Self::Vp8_640x480_15),
            x if x == Self::H264ConstrainedBaselineAvcc as u8 => {
                Some(Self::H264ConstrainedBaselineAvcc)
            }
            _ => None,
        }
    }
    pub fn width(self) -> u16 {
        match self {
            Self::Vp8_640x480_15 | Self::H264ConstrainedBaselineAvcc => 640,
        }
    }
    pub fn height(self) -> u16 {
        match self {
            Self::Vp8_640x480_15 | Self::H264ConstrainedBaselineAvcc => 480,
        }
    }
    pub fn frames_per_second(self) -> u8 {
        match self {
            Self::Vp8_640x480_15 | Self::H264ConstrainedBaselineAvcc => 15,
        }
    }
    /// Sanity bound for a keyframe of this profile. A keyframe this large is a bug in
    /// the encoder, not a frame worth relaying.
    pub fn peak_keyframe_bytes(self) -> usize {
        match self {
            Self::Vp8_640x480_15 => 64 * 1024,
            Self::H264ConstrainedBaselineAvcc => MAX_H264_ACCESS_UNIT_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VideoPlaneError {
    /// Version, profile or flag bits are not what this build produces.
    InvalidHeader,
    /// Payload empty, or larger than a frame may be.
    InvalidLength,
    /// The profile is not one this build knows.
    UnknownProfile,
    /// A keyframe exceeded the profile's peak size.
    KeyframeTooLarge,
    /// A delta frame arrived before any keyframe was accepted.
    AwaitingKeyframe,
    /// The receiver hit a decode failure and must see a keyframe again.
    NeedsKeyframe,
    /// The receiver is already past `MAX_DELTA_RUN`; a keyframe is owed.
    KeyframeOverdue,
}

impl VideoProfile {
    pub const fn is_h264(self) -> bool {
        matches!(self, Self::H264ConstrainedBaselineAvcc)
    }
}

impl VideoPlaneError {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidHeader => "video frame header is not canonical",
            Self::InvalidLength => "video frame payload length is out of bounds",
            Self::UnknownProfile => "video profile is not supported",
            Self::KeyframeTooLarge => "video keyframe exceeds the profile's peak size",
            Self::AwaitingKeyframe => "video frame arrived before the first keyframe",
            Self::NeedsKeyframe => "video decoder needs a fresh keyframe",
            Self::KeyframeOverdue => "video frame rate requires a keyframe now",
        }
    }
}

/// Encode a frame (header + payload) for encryption. The caller encrypts the result;
/// the header must never travel in the clear, or a relay could relabel frames.
pub fn encode_video_frame(
    profile: VideoProfile,
    keyframe: bool,
    payload: &[u8],
) -> Result<Vec<u8>, VideoPlaneError> {
    if payload.is_empty() || payload.len() > MAX_VIDEO_FRAME_BYTES {
        return Err(VideoPlaneError::InvalidLength);
    }
    if keyframe && payload.len() > profile.peak_keyframe_bytes() {
        return Err(VideoPlaneError::KeyframeTooLarge);
    }
    // H.264 is wire-normalized before encryption. Native Annex-B output must be
    // converted to AVCC at the codec edge; malformed access units never reach peers.
    if profile.is_h264() {
        validate_h264_avcc_access_unit(payload, keyframe)?;
    }
    let mut out = Vec::with_capacity(VIDEO_FRAME_HEADER_BYTES + payload.len());
    out.push(VIDEO_FRAME_VERSION);
    out.push(profile as u8);
    out.push(if keyframe { VIDEO_FLAG_KEYFRAME } else { 0 });
    out.extend_from_slice(payload);
    Ok(out)
}

/// A decoded frame header plus a borrowed view of its payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VideoFrameRef<'a> {
    pub profile: VideoProfile,
    pub keyframe: bool,
    pub payload: &'a [u8],
}

/// Only the leading header fields are inspected, so only a bounded RBSP prefix is unescaped.
const H264_RBSP_PREFIX_BYTES: usize = 64;

/// Exp-Golomb reader over a bounded, emulation-prevention-stripped RBSP prefix.
struct RbspBits {
    bytes: [u8; H264_RBSP_PREFIX_BYTES],
    len: usize,
    bit: usize,
}

impl RbspBits {
    fn new(ebsp: &[u8]) -> Option<Self> {
        let mut bytes = [0_u8; H264_RBSP_PREFIX_BYTES];
        let mut len = 0;
        let mut zeros = 0_u8;
        for (index, &byte) in ebsp.iter().enumerate() {
            if len == bytes.len() {
                break;
            }
            if zeros >= 2 && byte == 3 {
                if *ebsp.get(index + 1)? > 3 {
                    return None;
                }
                zeros = 0;
                continue;
            }
            // 0x000000, 0x000001 and 0x000002 cannot occur inside a NAL payload.
            if zeros >= 2 && byte < 3 {
                return None;
            }
            bytes[len] = byte;
            len += 1;
            zeros = if byte == 0 {
                zeros.saturating_add(1)
            } else {
                0
            };
        }
        (len > 0).then_some(Self { bytes, len, bit: 0 })
    }

    fn read_bit(&mut self) -> Option<u32> {
        if self.bit >= self.len * 8 {
            return None;
        }
        let bit = (self.bytes[self.bit / 8] >> (7 - self.bit % 8)) & 1;
        self.bit += 1;
        Some(u32::from(bit))
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut leading_zeroes = 0_u32;
        while self.read_bit()? == 0 {
            leading_zeroes += 1;
            if leading_zeroes > 31 {
                return None;
            }
        }
        let mut suffix = 0_u32;
        for _ in 0..leading_zeroes {
            suffix = (suffix << 1) | self.read_bit()?;
        }
        ((1_u32 << leading_zeroes) - 1).checked_add(suffix)
    }
}

/// `(first_mb_in_slice, slice_type % 5)` from a slice header.
fn parse_h264_slice_start(payload: &[u8]) -> Option<(u32, u32)> {
    let mut bits = RbspBits::new(payload)?;
    let first_mb = bits.read_ue()?;
    let slice_type = bits.read_ue()?;
    (slice_type <= 9).then_some((first_mb, slice_type % 5))
}

/// Check the constrained-baseline SPS subset this profile negotiates: 640x480 progressive,
/// at most one reference frame, no cropping, and POC type 0 or 2.
fn h264_sps_matches_profile(profile: VideoProfile, sps: &[u8]) -> bool {
    // profile_idc 66 is Baseline; constraint_set1 (0x40) marks constrained baseline.
    if sps.len() < 5 || sps[1] != 66 || (sps[2] & 0x43) != 0x40 {
        return false;
    }
    let Some(mut bits) = RbspBits::new(&sps[4..]) else {
        return false;
    };
    let mut parse = || -> Option<bool> {
        if bits.read_ue()? > 31 || bits.read_ue()? > 12 {
            return Some(false);
        }
        match bits.read_ue()? {
            0 => {
                if bits.read_ue()? > 12 {
                    return Some(false);
                }
            }
            2 => {}
            _ => return Some(false),
        }
        if bits.read_ue()? > 1 {
            return Some(false);
        }
        let _gaps_allowed = bits.read_bit()?;
        let width = bits.read_ue()?.checked_add(1)?.checked_mul(16)?;
        let height = bits.read_ue()?.checked_add(1)?.checked_mul(16)?;
        if bits.read_bit()? != 1 {
            return Some(false);
        }
        let _direct_8x8_inference = bits.read_bit()?;
        if bits.read_bit()? == 1 {
            for _ in 0..4 {
                if bits.read_ue()? != 0 {
                    return Some(false);
                }
            }
        }
        Some(width == u32::from(profile.width()) && height == u32::from(profile.height()))
    };
    parse().unwrap_or(false)
}

/// Parse a baseline H.264 AVCC access unit without allocating. This validates framing,
/// NAL policy, the SPS dimensions/reference subset and slice-header types; it is not a
/// full PPS/slice-data decoder, so codec implementations must still reject unsupported
/// syntax. IDRs carry SPS then PPS before the IDR slice; deltas cannot reconfigure.
pub fn validate_h264_avcc_access_unit(
    access_unit: &[u8],
    keyframe: bool,
) -> Result<(), VideoPlaneError> {
    if access_unit.is_empty() || access_unit.len() > MAX_H264_ACCESS_UNIT_BYTES {
        return Err(VideoPlaneError::InvalidLength);
    }
    let mut offset = 0usize;
    let mut count = 0usize;
    let mut saw_sps = false;
    let mut saw_pps = false;
    let mut saw_idr = false;
    let mut saw_delta = false;
    let mut previous_first_mb = None;
    let max_macroblocks = 40 * 30;
    while offset < access_unit.len() {
        if access_unit.len().saturating_sub(offset) < 4 || count >= MAX_H264_NAL_UNITS {
            return Err(VideoPlaneError::InvalidHeader);
        }
        let size = u32::from_be_bytes(access_unit[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let end = offset
            .checked_add(size)
            .ok_or(VideoPlaneError::InvalidLength)?;
        if size == 0 || end > access_unit.len() {
            return Err(VideoPlaneError::InvalidLength);
        }
        let nal = &access_unit[offset..end];
        let header = nal[0];
        let nal_type = header & 0x1f;
        if nal.len() < 2
            || header & 0x80 != 0
            || !(1..=12).contains(&nal_type)
            || (matches!(nal_type, 5 | 7 | 8) && header & 0x60 == 0)
            || (matches!(nal_type, 6 | 9 | 12) && header & 0x60 != 0)
        {
            return Err(VideoPlaneError::InvalidHeader);
        }
        match nal_type {
            1 | 5 => {
                // Constrained baseline permits I and P slices only; IDR slices must be I.
                let (first_mb, slice_type) =
                    parse_h264_slice_start(&nal[1..]).ok_or(VideoPlaneError::InvalidHeader)?;
                let allowed_slice = if nal_type == 5 {
                    slice_type == 2
                } else {
                    matches!(slice_type, 0 | 2)
                };
                if !allowed_slice
                    || first_mb >= max_macroblocks
                    || previous_first_mb.map_or(first_mb != 0, |previous| first_mb <= previous)
                {
                    return Err(VideoPlaneError::InvalidHeader);
                }
                previous_first_mb = Some(first_mb);
                if nal_type == 1 {
                    if keyframe {
                        return Err(VideoPlaneError::InvalidHeader);
                    }
                    saw_delta = true;
                } else {
                    if !keyframe || !saw_sps || !saw_pps {
                        return Err(VideoPlaneError::InvalidHeader);
                    }
                    saw_idr = true;
                }
            }
            7 => {
                if !keyframe
                    || saw_sps
                    || !h264_sps_matches_profile(VideoProfile::H264ConstrainedBaselineAvcc, nal)
                {
                    return Err(VideoPlaneError::InvalidHeader);
                }
                saw_sps = true;
            }
            8 => {
                if !keyframe || !saw_sps || saw_pps {
                    return Err(VideoPlaneError::InvalidHeader);
                }
                saw_pps = true;
            }
            // AUD must lead the access unit; SEI and filler may precede the primary slice.
            9 if count == 0 => {}
            6 | 12 if !saw_idr && !saw_delta => {}
            _ => return Err(VideoPlaneError::InvalidHeader),
        }
        count += 1;
        offset = end;
    }
    if count == 0
        || (keyframe && (!saw_sps || !saw_pps || !saw_idr || saw_delta))
        || (!keyframe && (saw_idr || saw_sps || saw_pps || !saw_delta))
    {
        return Err(VideoPlaneError::InvalidHeader);
    }
    Ok(())
}

/// Split a received frame into its header and payload, rejecting anything this build
/// would never have produced. H.264 additionally enforces canonical AVCC AU boundaries.
pub fn decode_video_frame(frame: &[u8]) -> Result<VideoFrameRef<'_>, VideoPlaneError> {
    if frame.len() <= VIDEO_FRAME_HEADER_BYTES {
        return Err(VideoPlaneError::InvalidLength);
    }
    if frame[0] != VIDEO_FRAME_VERSION {
        return Err(VideoPlaneError::InvalidHeader);
    }
    let profile = VideoProfile::from_wire(frame[1]).ok_or(VideoPlaneError::UnknownProfile)?;
    let flags = frame[2];
    if flags & !VIDEO_FLAG_KEYFRAME != 0 {
        return Err(VideoPlaneError::InvalidHeader);
    }
    let payload = &frame[VIDEO_FRAME_HEADER_BYTES..];
    if payload.len() > MAX_VIDEO_FRAME_BYTES {
        return Err(VideoPlaneError::InvalidLength);
    }
    if profile.is_h264() {
        validate_h264_avcc_access_unit(payload, flags & VIDEO_FLAG_KEYFRAME != 0)?;
    }
    Ok(VideoFrameRef {
        profile,
        keyframe: flags & VIDEO_FLAG_KEYFRAME != 0,
        payload,
    })
}

/// Why a receiver is not currently able to show frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyframeDemand {
    /// Everything needed is present; delta frames are accepted.
    None,
    /// No keyframe seen yet (fresh receiver, or the call reconnected).
    FirstKeyframe,
    /// A decode failure was reported; the decoder cannot continue from deltas.
    AfterFailure,
    /// The delta run reached `MAX_DELTA_RUN`, so recovery is getting expensive.
    PeriodicRefresh,
}

/// Receiver-side gate: enforces that a decoder never starts mid-GOP and never runs an
/// unbounded delta run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VideoReceiveState {
    profile: VideoProfile,
    /// True once a keyframe was accepted and no failure has happened since.
    synchronized: bool,
    /// Delta frames accepted since the last keyframe.
    delta_run: u32,
    /// Frames accepted (keyframes included).
    accepted: u64,
    /// Frames refused because the receiver was not synchronized.
    refused: u64,
    /// Keyframes accepted.
    keyframes: u64,
}

impl VideoReceiveState {
    pub fn new(profile: VideoProfile) -> Self {
        Self {
            profile,
            synchronized: false,
            delta_run: 0,
            accepted: 0,
            refused: 0,
            keyframes: 0,
        }
    }

    pub fn profile(&self) -> VideoProfile {
        self.profile
    }
    pub fn synchronized(&self) -> bool {
        self.synchronized
    }
    pub fn accepted(&self) -> u64 {
        self.accepted
    }
    pub fn refused(&self) -> u64 {
        self.refused
    }
    pub fn keyframes(&self) -> u64 {
        self.keyframes
    }

    /// What the receiver currently needs from the sender, if anything.
    pub fn demand(&self) -> KeyframeDemand {
        if !self.synchronized {
            return if self.keyframes == 0 {
                KeyframeDemand::FirstKeyframe
            } else {
                KeyframeDemand::AfterFailure
            };
        }
        if self.delta_run >= MAX_DELTA_RUN {
            return KeyframeDemand::PeriodicRefresh;
        }
        KeyframeDemand::None
    }

    /// Accept one frame already validated by `decode_video_frame`. Returns `Ok(true)`
    /// when it may be fed to the decoder, or `Ok(false)` when awaiting a keyframe.
    pub fn accept(&mut self, frame: &VideoFrameRef<'_>) -> Result<bool, VideoPlaneError> {
        if frame.profile != self.profile {
            return Err(VideoPlaneError::UnknownProfile);
        }
        if frame.keyframe {
            self.synchronized = true;
            self.delta_run = 0;
            self.keyframes = self.keyframes.saturating_add(1);
            self.accepted = self.accepted.saturating_add(1);
            return Ok(true);
        }
        if !self.synchronized {
            self.refused = self.refused.saturating_add(1);
            return Ok(false);
        }
        self.delta_run = self.delta_run.saturating_add(1);
        self.accepted = self.accepted.saturating_add(1);
        Ok(true)
    }

    /// The decoder failed on the last frame, so every following delta frame is garbage.
    pub fn note_decode_failure(&mut self) {
        self.synchronized = false;
        self.delta_run = 0;
    }

    /// A reconnect or a track restart invalidates the decoder's reference frames.
    pub fn reset(&mut self) {
        self.synchronized = false;
        self.delta_run = 0;
    }
}

/// Convenience for callers that only have bytes: decode, then gate.
pub fn receive(state: &mut VideoReceiveState, frame: &[u8]) -> Result<bool, VideoPlaneError> {
    let decoded = decode_video_frame(frame)?;
    state.accept(&decoded)
}

/// Status bits reported across the C ABI.
pub const VIDEO_STATUS_SYNCHRONIZED: u8 = 1;
pub const VIDEO_STATUS_WANTS_KEYFRAME: u8 = 2;

/// Opaque receiver handle for bindings. Holds only counters and flags: no pixels, no
/// keys, no reference to a decoder.
pub struct SereinVideoReceive(VideoReceiveState);

fn plane_status(result: Result<bool, VideoPlaneError>) -> i32 {
    match result {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(VideoPlaneError::InvalidHeader)
        | Err(VideoPlaneError::InvalidLength)
        | Err(VideoPlaneError::KeyframeTooLarge) => -1,
        Err(VideoPlaneError::UnknownProfile) => -2,
        Err(VideoPlaneError::AwaitingKeyframe) => -3,
        Err(VideoPlaneError::NeedsKeyframe) => -4,
        Err(VideoPlaneError::KeyframeOverdue) => -5,
    }
}

/// Create a receiver for `profile`. Returns null for an unknown profile.
#[no_mangle]
pub extern "C" fn serein_core_video_receive_new(profile: u8) -> *mut SereinVideoReceive {
    match VideoProfile::from_wire(profile) {
        Some(profile) => Box::into_raw(Box::new(SereinVideoReceive(VideoReceiveState::new(
            profile,
        )))),
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// `handle` must come from `serein_core_video_receive_new` and not be reused.
#[no_mangle]
pub unsafe extern "C" fn serein_core_video_receive_free(handle: *mut SereinVideoReceive) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Encode a frame header plus payload. Returns the encoded length, 0 when the output
/// buffer is too small, or a negative error.
/// # Safety
/// `payload` must be readable for `payload_len` bytes and `output` writable for
/// `capacity` bytes; the two must not overlap.
#[no_mangle]
pub unsafe extern "C" fn serein_core_video_frame_encode(
    profile: u8,
    keyframe: u8,
    payload: *const u8,
    payload_len: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if payload.is_null() || output.is_null() || payload_len == 0 || keyframe > 1 {
        return -1;
    }
    let Some(profile) = VideoProfile::from_wire(profile) else {
        return -2;
    };
    let payload = unsafe { core::slice::from_raw_parts(payload, payload_len) };
    match encode_video_frame(profile, keyframe != 0, payload) {
        Ok(encoded) => crate::call_control::copy_ffi_output(&encoded, output, capacity),
        Err(VideoPlaneError::UnknownProfile) => -2,
        Err(VideoPlaneError::KeyframeTooLarge) => -6,
        Err(_) => -1,
    }
}

/// Decode a frame and feed it to `handle`. Both out-parameters receive the payload
/// length and the keyframe flag. Payload is copied only when accepted.
/// Returns 1 accepted, 0 dropped, or a negative error. A missing/short output
/// buffer returns -7 and reports the required length without advancing the gate.
/// # Safety
/// `handle` must be live; `frame` readable for `frame_len` bytes. Outputs must be
/// writable for their respective sizes and must not overlap each other or the input.
#[no_mangle]
pub unsafe extern "C" fn serein_core_video_receive_accept(
    handle: *mut SereinVideoReceive,
    frame: *const u8,
    frame_len: usize,
    payload_len_out: *mut usize,
    keyframe_out: *mut u8,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    if handle.is_null() || frame.is_null() || payload_len_out.is_null() || keyframe_out.is_null() {
        return -1;
    }
    let handle = unsafe { &mut *handle };
    let frame = unsafe { core::slice::from_raw_parts(frame, frame_len) };
    let decoded = match decode_video_frame(frame) {
        Ok(decoded) => decoded,
        Err(error) => return plane_status(Err(error)),
    };
    unsafe {
        *payload_len_out = decoded.payload.len();
        *keyframe_out = u8::from(decoded.keyframe);
    }
    if output.is_null() || decoded.payload.len() > capacity {
        return -7;
    }
    let status = plane_status(handle.0.accept(&decoded));
    if status == 1 {
        unsafe {
            core::ptr::copy_nonoverlapping(decoded.payload.as_ptr(), output, decoded.payload.len());
        }
    } else {
        unsafe {
            *payload_len_out = 0;
        }
    }
    status
}

/// Report a decoder failure so the receiver demands a fresh keyframe.
/// # Safety
/// `handle` must be live.
#[no_mangle]
pub unsafe extern "C" fn serein_core_video_receive_note_failure(
    handle: *mut SereinVideoReceive,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    unsafe { &mut *handle }.0.note_decode_failure();
    1
}

/// Status bits: 1 synchronized, 2 wants a keyframe now.
/// # Safety
/// `handle` must be live.
#[no_mangle]
pub unsafe extern "C" fn serein_core_video_receive_status(
    handle: *const SereinVideoReceive,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let state = unsafe { &*handle }.0;
    let mut status = 0_i32;
    if state.synchronized() {
        status |= i32::from(VIDEO_STATUS_SYNCHRONIZED);
    }
    if state.demand() != KeyframeDemand::None {
        status |= i32::from(VIDEO_STATUS_WANTS_KEYFRAME);
    }
    status
}

/// Why the receiver wants a keyframe, as a wire code: `0` none, `1` first keyframe,
/// `2` after a decode failure, `3` periodic refresh. `-1` for a null handle.
///
/// A sender needs the *reason*, not just the fact: a first keyframe is expected at call
/// start, a post-failure keyframe is urgent, and a periodic refresh can wait for the next
/// natural keyframe opportunity. Collapsing them into one "wants keyframe" bit loses that.
/// # Safety
/// `handle` must be live or null.
#[no_mangle]
pub unsafe extern "C" fn serein_core_video_receive_demand(
    handle: *const SereinVideoReceive,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let state = unsafe { &*handle }.0;
    match state.demand() {
        KeyframeDemand::None => 0,
        KeyframeDemand::FirstKeyframe => 1,
        KeyframeDemand::AfterFailure => 2,
        KeyframeDemand::PeriodicRefresh => 3,
    }
}

/// Counters: accepted, refused, keyframes. Writes three values; returns 1 on success.
/// # Safety
/// `handle` must be live and `out` valid for three `u64`s.
#[no_mangle]
pub unsafe extern "C" fn serein_core_video_receive_counters(
    handle: *const SereinVideoReceive,
    out: *mut u64,
) -> i32 {
    if handle.is_null() || out.is_null() {
        return -1;
    }
    let state = unsafe { &*handle }.0;
    unsafe {
        *out = state.accepted();
        *out.add(1) = state.refused();
        *out.add(2) = state.keyframes();
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(keyframe: bool, len: usize) -> Vec<u8> {
        encode_video_frame(VideoProfile::Vp8_640x480_15, keyframe, &vec![7u8; len]).unwrap()
    }

    #[test]
    fn frames_round_trip_with_a_canonical_header() {
        let encoded = frame(true, 32);
        assert_eq!(encoded[0], VIDEO_FRAME_VERSION);
        assert_eq!(encoded[1], VideoProfile::Vp8_640x480_15 as u8);
        assert_eq!(encoded[2], VIDEO_FLAG_KEYFRAME);
        let decoded = decode_video_frame(&encoded).unwrap();
        assert!(decoded.keyframe);
        assert_eq!(decoded.payload.len(), 32);
        assert_eq!(decoded.payload, vec![7u8; 32]);
        assert_eq!(decoded.profile.frames_per_second(), 15);
        assert_eq!(
            (decoded.profile.width(), decoded.profile.height()),
            (640, 480)
        );
    }

    #[test]
    fn malformed_headers_are_rejected() {
        let mut bad_version = frame(false, 8);
        bad_version[0] = 2;
        assert_eq!(
            decode_video_frame(&bad_version),
            Err(VideoPlaneError::InvalidHeader)
        );
        let mut bad_profile = frame(false, 8);
        bad_profile[1] = 9;
        assert_eq!(
            decode_video_frame(&bad_profile),
            Err(VideoPlaneError::UnknownProfile)
        );
        let mut bad_flags = frame(false, 8);
        bad_flags[2] = 0b1000_0000;
        assert_eq!(
            decode_video_frame(&bad_flags),
            Err(VideoPlaneError::InvalidHeader)
        );
        assert_eq!(
            decode_video_frame(&[VIDEO_FRAME_VERSION, 1, 0]),
            Err(VideoPlaneError::InvalidLength)
        );
        assert_eq!(decode_video_frame(&[]), Err(VideoPlaneError::InvalidLength));
    }

    #[test]
    fn the_demand_code_says_why_a_keyframe_is_needed() {
        let ptr = serein_core_video_receive_new(VideoProfile::Vp8_640x480_15 as u8);
        assert!(!ptr.is_null());
        unsafe {
            // A fresh receiver wants its first keyframe.
            assert_eq!(serein_core_video_receive_demand(ptr), 1);
            let key = frame(true, 16);
            let delta = frame(false, 16);
            let mut payload_len = 0_usize;
            let mut keyframe = 0_u8;
            let mut out = vec![0_u8; 16];
            assert_eq!(
                serein_core_video_receive_accept(
                    ptr,
                    key.as_ptr(),
                    key.len(),
                    &mut payload_len,
                    &mut keyframe,
                    out.as_mut_ptr(),
                    out.len()
                ),
                1
            );
            assert_eq!(serein_core_video_receive_demand(ptr), 0);
            assert_eq!(serein_core_video_receive_note_failure(ptr), 1);
            assert_eq!(serein_core_video_receive_demand(ptr), 2);
            // A keyframe clears the failure demand and re-synchronises.
            assert_eq!(
                serein_core_video_receive_accept(
                    ptr,
                    key.as_ptr(),
                    key.len(),
                    &mut payload_len,
                    &mut keyframe,
                    out.as_mut_ptr(),
                    out.len()
                ),
                1
            );
            // A long delta run asks for a periodic refresh.
            for _ in 0..MAX_DELTA_RUN {
                assert_eq!(
                    serein_core_video_receive_accept(
                        ptr,
                        delta.as_ptr(),
                        delta.len(),
                        &mut payload_len,
                        &mut keyframe,
                        out.as_mut_ptr(),
                        out.len()
                    ),
                    1
                );
            }
            assert_eq!(serein_core_video_receive_demand(ptr), 3);
            assert_eq!(serein_core_video_receive_demand(std::ptr::null()), -1);
            serein_core_video_receive_free(ptr);
        }
    }

    #[test]
    fn empty_and_oversized_payloads_are_refused() {
        assert_eq!(
            encode_video_frame(VideoProfile::Vp8_640x480_15, true, &[]),
            Err(VideoPlaneError::InvalidLength)
        );
        assert_eq!(
            encode_video_frame(
                VideoProfile::Vp8_640x480_15,
                false,
                &vec![0; MAX_VIDEO_FRAME_BYTES + 1]
            ),
            Err(VideoPlaneError::InvalidLength)
        );
        // A keyframe above the profile's peak is a bug, not a frame to relay.
        assert_eq!(
            encode_video_frame(
                VideoProfile::Vp8_640x480_15,
                true,
                &vec![0; VideoProfile::Vp8_640x480_15.peak_keyframe_bytes() + 1]
            ),
            Err(VideoPlaneError::KeyframeTooLarge)
        );
        // The same size is fine for a delta frame.
        assert!(encode_video_frame(
            VideoProfile::Vp8_640x480_15,
            false,
            &vec![0; VideoProfile::Vp8_640x480_15.peak_keyframe_bytes() + 1]
        )
        .is_ok());
    }

    #[test]
    fn a_receiver_refuses_to_start_mid_gop() {
        let mut state = VideoReceiveState::new(VideoProfile::Vp8_640x480_15);
        assert_eq!(state.demand(), KeyframeDemand::FirstKeyframe);
        let delta = frame(false, 16);
        assert_eq!(receive(&mut state, &delta), Ok(false));
        assert_eq!(state.accepted(), 0);
        assert_eq!(state.refused(), 1);
        assert_eq!(state.demand(), KeyframeDemand::FirstKeyframe);
        // The keyframe unlocks the stream.
        assert_eq!(receive(&mut state, &frame(true, 64)), Ok(true));
        assert!(state.synchronized());
        assert_eq!(state.demand(), KeyframeDemand::None);
        assert_eq!(receive(&mut state, &delta), Ok(true));
        assert_eq!(state.keyframes(), 1);
        assert_eq!(state.accepted(), 2);
    }

    #[test]
    fn a_decode_failure_forces_a_fresh_keyframe() {
        let mut state = VideoReceiveState::new(VideoProfile::Vp8_640x480_15);
        assert!(receive(&mut state, &frame(true, 64)).unwrap());
        assert!(receive(&mut state, &frame(false, 16)).unwrap());
        state.note_decode_failure();
        assert!(!state.synchronized());
        assert_eq!(state.demand(), KeyframeDemand::AfterFailure);
        assert_eq!(receive(&mut state, &frame(false, 16)), Ok(false));
        assert_eq!(receive(&mut state, &frame(true, 64)), Ok(true));
        assert_eq!(state.demand(), KeyframeDemand::None);
    }

    #[test]
    fn a_long_delta_run_demands_a_keyframe_and_a_keyframe_clears_it() {
        let mut state = VideoReceiveState::new(VideoProfile::Vp8_640x480_15);
        assert!(receive(&mut state, &frame(true, 64)).unwrap());
        let delta = frame(false, 16);
        for _ in 0..MAX_DELTA_RUN - 1 {
            assert_eq!(receive(&mut state, &delta), Ok(true));
        }
        assert_eq!(state.demand(), KeyframeDemand::None);
        assert_eq!(receive(&mut state, &delta), Ok(true));
        assert_eq!(state.demand(), KeyframeDemand::PeriodicRefresh);
        assert!(receive(&mut state, &frame(true, 64)).unwrap());
        assert_eq!(state.demand(), KeyframeDemand::None);
    }

    #[test]
    fn a_frame_in_another_profile_is_an_error_not_a_drop() {
        let mut state = VideoReceiveState::new(VideoProfile::Vp8_640x480_15);
        // A well-formed frame of a profile this build does not run.
        let mut other = frame(true, 64);
        other[1] = 7;
        assert_eq!(
            receive(&mut state, &other),
            Err(VideoPlaneError::UnknownProfile)
        );
    }

    #[test]
    fn a_reset_returns_the_receiver_to_awaiting_a_keyframe() {
        let mut state = VideoReceiveState::new(VideoProfile::Vp8_640x480_15);
        assert!(receive(&mut state, &frame(true, 64)).unwrap());
        state.reset();
        assert_eq!(state.demand(), KeyframeDemand::AfterFailure);
        assert_eq!(receive(&mut state, &frame(false, 16)), Ok(false));
    }

    fn avcc(nals: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for nal in nals {
            out.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            out.extend_from_slice(nal);
        }
        out
    }
    // Synthetic NALs exercise structural validation only; not decoder fixtures.
    // seq_id 0, frame_num 4 bits, POC type 2, one reference, 40x30 macroblocks.
    fn sps(width_mbs: u32, references: u32) -> Vec<u8> {
        fn ue(bits: &mut Vec<bool>, value: u32) {
            let count = 32 - (value + 1).leading_zeros();
            for _ in 1..count {
                bits.push(false);
            }
            for index in (0..count).rev() {
                bits.push((value + 1) & (1 << index) != 0);
            }
        }
        let mut bits = Vec::new();
        ue(&mut bits, 0); // seq_parameter_set_id
        ue(&mut bits, 0); // log2_max_frame_num_minus4
        ue(&mut bits, 2); // pic_order_cnt_type
        ue(&mut bits, references);
        bits.push(false); // gaps_in_frame_num_value_allowed_flag
        ue(&mut bits, width_mbs - 1);
        ue(&mut bits, 30 - 1);
        bits.extend([true, false, false, false, true]); // progressive, no crop/VUI, stop bit
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let mut payload = vec![0x67, 66, 0xC0, 30];
        for byte in bits.chunks(8) {
            payload.push(
                byte.iter()
                    .fold(0, |value, &bit| (value << 1) | u8::from(bit)),
            );
        }
        payload
    }
    const PPS: &[u8] = &[0x68, 0xCE];
    const IDR: &[u8] = &[0x65, 0x88];
    const DELTA: &[u8] = &[0x41, 0x9A];
    const SEI: &[u8] = &[0x06, 0x05];

    #[test]
    fn h264_avcc_keyframes_and_deltas_round_trip_through_the_gate() {
        let h264 = VideoProfile::H264ConstrainedBaselineAvcc;
        assert_eq!(h264 as u8, 2);
        assert_eq!(VideoProfile::from_wire(2), Some(h264));
        assert_eq!(
            (h264.width(), h264.height(), h264.frames_per_second()),
            (640, 480, 15)
        );
        let valid_sps = sps(40, 1);
        assert_eq!(
            valid_sps,
            &[0x67, 66, 0xC0, 30, 0xDA, 0x02, 0x80, 0xF4, 0x40]
        );
        let key = encode_video_frame(h264, true, &avcc(&[valid_sps.as_slice(), PPS, IDR])).unwrap();
        let delta = encode_video_frame(h264, false, &avcc(&[DELTA])).unwrap();
        let mut state = VideoReceiveState::new(h264);
        assert_eq!(receive(&mut state, &delta), Ok(false));
        assert_eq!(receive(&mut state, &key), Ok(true));
        assert_eq!(receive(&mut state, &delta), Ok(true));
        state.note_decode_failure();
        assert_eq!(state.demand(), KeyframeDemand::AfterFailure);
        assert_eq!(receive(&mut state, &delta), Ok(false));
        assert_eq!(receive(&mut state, &key), Ok(true));
        // AUD first and SEI before the primary slice are allowed.
        assert!(validate_h264_avcc_access_unit(
            &avcc(&[&[0x09, 0xF0], &[0x06, 0x05], DELTA]),
            false
        )
        .is_ok());
    }

    #[test]
    fn h264_policy_rejects_malformed_or_reconfiguring_access_units() {
        let bad = |au: Vec<u8>, key: bool| validate_h264_avcc_access_unit(&au, key).is_err();
        // Annex-B start code instead of a length prefix.
        assert!(bad(vec![0, 0, 0, 1, 0x65, 0x88], true));
        // Truncated length, zero length, and length overrunning the unit.
        assert!(bad(vec![0, 0, 2], false));
        assert!(bad(vec![0, 0, 0, 0], false));
        assert!(bad(vec![0, 0, 0, 9, 0x41, 0x9A], false));
        // Forbidden-zero bit and reserved NAL types.
        assert!(bad(avcc(&[&[0xC1, 0x9A]]), false));
        assert!(bad(avcc(&[&[0x58, 0x00]]), false));
        // Keyframe ordering, duplicates, missing parts, and mixed slices.
        let valid_sps = sps(40, 1);
        assert!(bad(avcc(&[PPS, valid_sps.as_slice(), IDR]), true));
        assert!(bad(avcc(&[valid_sps.as_slice(), IDR]), true));
        assert!(bad(
            avcc(&[valid_sps.as_slice(), valid_sps.as_slice(), PPS, IDR]),
            true
        ));
        assert!(bad(avcc(&[valid_sps.as_slice(), PPS, PPS, IDR]), true));
        assert!(bad(avcc(&[valid_sps.as_slice(), PPS, IDR, DELTA]), true));
        // Non-baseline profile_idc, unconstrained flags, wrong dimensions, and too many references.
        assert!(bad(
            avcc(&[
                &[0x67, 77, 0x40, 30, 0xDA, 0x02, 0x80, 0xF4, 0x40],
                PPS,
                IDR
            ]),
            true
        ));
        assert!(bad(
            avcc(&[
                &[0x67, 66, 0x00, 30, 0xDA, 0x02, 0x80, 0xF4, 0x40],
                PPS,
                IDR
            ]),
            true
        ));
        assert!(bad(avcc(&[&sps(20, 1), PPS, IDR]), true));
        assert!(bad(avcc(&[&sps(40, 2), PPS, IDR]), true));
        // A B slice and an IDR labelled as P are rejected.
        assert!(bad(avcc(&[&[0x41, 0xA6]]), false));
        assert!(bad(avcc(&[valid_sps.as_slice(), PPS, &[0x65, 0x9A]]), true));
        // Deltas may not carry IDR or decoder configuration; flags must match content.
        assert!(bad(avcc(&[valid_sps.as_slice(), PPS, IDR]), false));
        assert!(bad(avcc(&[PPS, DELTA]), false));
        assert!(bad(avcc(&[DELTA]), true));
        // SEI after the slice and AUD not first.
        assert!(bad(avcc(&[DELTA, &[0x06, 0x05]]), false));
        assert!(bad(avcc(&[DELTA, &[0x09, 0xF0]]), false));
        // Access-unit byte and NAL-count bounds.
        assert!(bad(vec![0; MAX_H264_ACCESS_UNIT_BYTES + 1], false));
        let mut many: Vec<&[u8]> = vec![SEI; MAX_H264_NAL_UNITS - 1];
        many.push(DELTA);
        assert!(!bad(avcc(&many), false));
        many.insert(0, SEI);
        assert!(bad(avcc(&many), false));
        // A relayed frame with a valid header but a bad AU is refused on decode too.
        let mut wire = vec![VIDEO_FRAME_VERSION, 2, 0];
        wire.extend_from_slice(&avcc(&[IDR]));
        assert_eq!(
            decode_video_frame(&wire),
            Err(VideoPlaneError::InvalidHeader)
        );
    }

    #[test]
    fn video_frames_are_distinct_from_audio_media_objects() {
        // The relay keys media per kind: a video frame must never be accepted as audio
        // or vice versa, which is why the kind is part of every media route.
        assert_eq!(crate::call_media::MediaKind::Video as u8, 2);
        assert_eq!(crate::call_media::MediaKind::Audio as u8, 1);
    }
}
