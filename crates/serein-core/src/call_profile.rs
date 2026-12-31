//! Negotiated call audio profile selection.
//!
//! This rule lives in the shared core because every client build consumes the
//! same bundle (WebAssembly for the browser, the JNI static library for Android,
//! and the static library behind the Swift bridge for iOS). Both call endpoints
//! derive the profile from the same authenticated directory rows, so no extra
//! negotiation message is required and a disagreement fails closed during key
//! confirmation instead of producing silence or noise.
//!
//! The core never encodes or decodes audio; it only owns the choice.

/// Opus 48 kHz mono, one 20 ms packet per media frame.
pub const CALL_AUDIO_PROFILE_OPUS: u16 = 1;
/// Raw little-endian PCM16 at 16 kHz mono, 320-sample (640-byte) frames.
/// Apple's platform audio stack cannot encode Opus, so any call that involves an
/// iOS client uses this profile.
pub const CALL_AUDIO_PROFILE_PCM16: u16 = 2;

/// Platform identifiers exchanged by clients (never a free-form string).
pub const CALL_PLATFORM_UNKNOWN: u8 = 0;
pub const CALL_PLATFORM_WEB: u8 = 1;
pub const CALL_PLATFORM_ANDROID: u8 = 2;
pub const CALL_PLATFORM_IOS: u8 = 3;

/// VP8 640x480@15, retained only for Web-to-Web.
pub const CALL_VIDEO_PROFILE_VP8_640X480_15: u16 = 1;
/// H.264 constrained baseline AVCC 640x480@15 for native cross-platform pairs.
pub const CALL_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15: u16 = 2;

/// PCM16 framing constants so every client frames identically.
pub const CALL_PCM16_SAMPLE_RATE: u32 = 16_000;
pub const CALL_PCM16_FRAME_SAMPLES: u32 = 320;
pub const CALL_PCM16_FRAME_BYTES: u32 = 640;

/// Video capability bits exchanged by authenticated clients. These identify
/// codec support only; capture permission and hardware availability are checked
/// separately before a camera is opened.
pub const CALL_VIDEO_CAP_VP8: u8 = 1 << 0;
pub const CALL_VIDEO_CAP_H264_BASELINE_AVCC: u8 = 1 << 1;

/// Pack an audio profile and optional video profile into the existing transcript
/// profile field. Low byte is audio; high byte is video (zero means audio-only).
pub const fn pack_call_media_profiles(audio: u16, video: u16) -> Option<u16> {
    if (audio == CALL_AUDIO_PROFILE_OPUS || audio == CALL_AUDIO_PROFILE_PCM16)
        && (video == 0
            || video == CALL_VIDEO_PROFILE_VP8_640X480_15
            || video == CALL_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15)
    {
        Some((video << 8) | audio)
    } else {
        None
    }
}

pub const fn call_media_profiles_supported(packed: u16) -> bool {
    let audio = packed & 0xff;
    let video = packed >> 8;
    (audio == CALL_AUDIO_PROFILE_OPUS || audio == CALL_AUDIO_PROFILE_PCM16)
        && (video == 0
            || video == CALL_VIDEO_PROFILE_VP8_640X480_15
            || video == CALL_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15)
}

pub const fn call_audio_profile_from_transcript(packed: u16) -> u16 {
    if packed > 0xff {
        packed & 0xff
    } else {
        packed
    }
}

pub const fn call_video_profile_from_transcript(packed: u16) -> u16 {
    packed >> 8
}

/// Deterministic pairwise video choice. VP8 is only selected for Web-Web;
/// other pairs require the shared H.264 constrained-baseline profile.
pub fn call_video_profile_for_pair(
    local_platform: u8,
    peer_platform: u8,
    local_capabilities: u8,
    peer_capabilities: u8,
) -> u16 {
    if local_platform == CALL_PLATFORM_WEB
        && peer_platform == CALL_PLATFORM_WEB
        && local_capabilities & CALL_VIDEO_CAP_VP8 != 0
        && peer_capabilities & CALL_VIDEO_CAP_VP8 != 0
    {
        CALL_VIDEO_PROFILE_VP8_640X480_15
    } else if local_capabilities & CALL_VIDEO_CAP_H264_BASELINE_AVCC != 0
        && peer_capabilities & CALL_VIDEO_CAP_H264_BASELINE_AVCC != 0
    {
        CALL_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15
    } else {
        0
    }
}

pub fn platform_from_name(name: &str) -> u8 {
    match name.trim().to_ascii_lowercase().as_str() {
        "web" | "browser" => CALL_PLATFORM_WEB,
        "android" => CALL_PLATFORM_ANDROID,
        "ios" | "ipados" => CALL_PLATFORM_IOS,
        _ => CALL_PLATFORM_UNKNOWN,
    }
}

/// Deterministic profile selection for a two-endpoint call.
///
/// Unknown platforms fall back to Opus, which is the profile both non-Apple
/// clients can encode; an iOS endpoint always forces PCM16.
pub fn call_audio_profile_for_platforms(local: u8, peer: u8) -> u16 {
    if local == CALL_PLATFORM_IOS || peer == CALL_PLATFORM_IOS {
        CALL_AUDIO_PROFILE_PCM16
    } else {
        CALL_AUDIO_PROFILE_OPUS
    }
}

/// `1` when the profile is supported by this shared-core version.
pub fn call_audio_profile_supported(profile: u16) -> bool {
    profile == CALL_AUDIO_PROFILE_OPUS || profile == CALL_AUDIO_PROFILE_PCM16
}

/// Deterministically pack the audio profile and optional video profile into the
/// transcript's single profile field. Legacy audio-only production stays byte-compatible.
#[no_mangle]
pub extern "C" fn serein_core_call_media_profiles(
    local_platform: u8,
    peer_platform: u8,
    local_video_capabilities: u8,
    peer_video_capabilities: u8,
) -> u16 {
    let local = if local_platform > CALL_PLATFORM_IOS {
        CALL_PLATFORM_UNKNOWN
    } else {
        local_platform
    };
    let peer = if peer_platform > CALL_PLATFORM_IOS {
        CALL_PLATFORM_UNKNOWN
    } else {
        peer_platform
    };
    let audio = call_audio_profile_for_platforms(local, peer);
    let video = call_video_profile_for_pair(
        local,
        peer,
        local_video_capabilities,
        peer_video_capabilities,
    );
    pack_call_media_profiles(audio, video).unwrap_or(audio)
}

/// Audio profile from a canonical packed transcript profile; 0 when invalid.
#[no_mangle]
pub extern "C" fn serein_core_call_media_audio_profile(packed: u16) -> u16 {
    if call_media_profiles_supported(packed) {
        call_audio_profile_from_transcript(packed)
    } else {
        0
    }
}

/// Video profile from a canonical packed transcript profile; 0 for audio-only or invalid.
#[no_mangle]
pub extern "C" fn serein_core_call_media_video_profile(packed: u16) -> u16 {
    if call_media_profiles_supported(packed) {
        call_video_profile_from_transcript(packed)
    } else {
        0
    }
}

/// Profile selection for the C ABI. Returns the profile (1 or 2) and never
/// fails, because both endpoints must reach the same answer; invalid platform
/// bytes are treated as "unknown".
#[no_mangle]
pub extern "C" fn serein_core_call_audio_profile(local_platform: u8, peer_platform: u8) -> i32 {
    let local = if local_platform > CALL_PLATFORM_IOS {
        CALL_PLATFORM_UNKNOWN
    } else {
        local_platform
    };
    let peer = if peer_platform > CALL_PLATFORM_IOS {
        CALL_PLATFORM_UNKNOWN
    } else {
        peer_platform
    };
    call_audio_profile_for_platforms(local, peer) as i32
}

/// PCM16 frame size in bytes for the negotiated profile, or 0 for Opus.
#[no_mangle]
pub extern "C" fn serein_core_call_audio_frame_bytes(profile: u16) -> u32 {
    if profile == CALL_AUDIO_PROFILE_PCM16 {
        CALL_PCM16_FRAME_BYTES
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_media_profiles_are_canonical_and_round_trip() {
        for audio in [CALL_AUDIO_PROFILE_OPUS, CALL_AUDIO_PROFILE_PCM16] {
            for video in [
                0,
                CALL_VIDEO_PROFILE_VP8_640X480_15,
                CALL_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15,
            ] {
                let packed = pack_call_media_profiles(audio, video).unwrap();
                assert!(call_media_profiles_supported(packed));
                assert_eq!(call_audio_profile_from_transcript(packed), audio);
                assert_eq!(call_video_profile_from_transcript(packed), video);
            }
        }
        assert!(!call_media_profiles_supported(0));
        assert!(!call_media_profiles_supported(0x0301));
        assert_eq!(pack_call_media_profiles(3, 0), None);
    }

    #[test]
    fn video_profile_selection_is_symmetric_and_prefers_vp8_only_for_web_pairs() {
        let vp8 = CALL_VIDEO_CAP_VP8;
        let h264 = CALL_VIDEO_CAP_H264_BASELINE_AVCC;
        assert_eq!(
            call_video_profile_for_pair(
                CALL_PLATFORM_WEB,
                CALL_PLATFORM_WEB,
                vp8 | h264,
                vp8 | h264
            ),
            1
        );
        assert_eq!(
            call_video_profile_for_pair(CALL_PLATFORM_WEB, CALL_PLATFORM_ANDROID, vp8 | h264, h264),
            2
        );
        assert_eq!(
            call_video_profile_for_pair(CALL_PLATFORM_IOS, CALL_PLATFORM_ANDROID, h264, h264),
            2
        );
        assert_eq!(
            call_video_profile_for_pair(CALL_PLATFORM_WEB, CALL_PLATFORM_IOS, vp8, 0),
            0
        );
        for (a, b, ac, bc) in [(1, 1, 3, 3), (1, 2, 3, 2), (2, 3, 2, 2), (3, 2, 2, 2)] {
            assert_eq!(
                call_video_profile_for_pair(a, b, ac, bc),
                call_video_profile_for_pair(b, a, bc, ac)
            );
        }
    }

    #[test]
    fn ios_endpoint_on_either_side_forces_pcm16() {
        assert_eq!(
            call_audio_profile_for_platforms(CALL_PLATFORM_IOS, CALL_PLATFORM_ANDROID),
            CALL_AUDIO_PROFILE_PCM16
        );
        assert_eq!(
            call_audio_profile_for_platforms(CALL_PLATFORM_WEB, CALL_PLATFORM_IOS),
            CALL_AUDIO_PROFILE_PCM16
        );
        assert_eq!(
            call_audio_profile_for_platforms(CALL_PLATFORM_IOS, CALL_PLATFORM_IOS),
            CALL_AUDIO_PROFILE_PCM16
        );
    }

    #[test]
    fn web_and_android_endpoints_keep_opus() {
        assert_eq!(
            call_audio_profile_for_platforms(CALL_PLATFORM_WEB, CALL_PLATFORM_ANDROID),
            CALL_AUDIO_PROFILE_OPUS
        );
        assert_eq!(
            call_audio_profile_for_platforms(CALL_PLATFORM_ANDROID, CALL_PLATFORM_ANDROID),
            CALL_AUDIO_PROFILE_OPUS
        );
        // Unknown platforms never silently downgrade a call to PCM16.
        assert_eq!(
            call_audio_profile_for_platforms(CALL_PLATFORM_UNKNOWN, CALL_PLATFORM_UNKNOWN),
            CALL_AUDIO_PROFILE_OPUS
        );
    }

    #[test]
    fn rule_is_symmetric_so_both_endpoints_agree() {
        let platforms = [
            CALL_PLATFORM_UNKNOWN,
            CALL_PLATFORM_WEB,
            CALL_PLATFORM_ANDROID,
            CALL_PLATFORM_IOS,
        ];
        for local in platforms {
            for peer in platforms {
                assert_eq!(
                    call_audio_profile_for_platforms(local, peer),
                    call_audio_profile_for_platforms(peer, local),
                    "profile selection must be symmetric for {local}/{peer}"
                );
            }
        }
    }

    #[test]
    fn platform_names_map_to_stable_codes() {
        assert_eq!(platform_from_name("web"), CALL_PLATFORM_WEB);
        assert_eq!(platform_from_name(" Android "), CALL_PLATFORM_ANDROID);
        assert_eq!(platform_from_name("iOS"), CALL_PLATFORM_IOS);
        assert_eq!(platform_from_name("ipados"), CALL_PLATFORM_IOS);
        assert_eq!(platform_from_name("toaster"), CALL_PLATFORM_UNKNOWN);
        assert_eq!(platform_from_name(""), CALL_PLATFORM_UNKNOWN);
    }

    #[test]
    fn ffi_entry_point_clamps_out_of_range_platforms() {
        assert_eq!(
            serein_core_call_audio_profile(CALL_PLATFORM_IOS, 200),
            CALL_AUDIO_PROFILE_PCM16 as i32
        );
        assert_eq!(
            serein_core_call_audio_profile(200, CALL_PLATFORM_WEB),
            CALL_AUDIO_PROFILE_OPUS as i32
        );
        assert_eq!(
            serein_core_call_audio_frame_bytes(CALL_AUDIO_PROFILE_PCM16),
            CALL_PCM16_FRAME_BYTES
        );
        assert_eq!(
            serein_core_call_audio_frame_bytes(CALL_AUDIO_PROFILE_OPUS),
            0
        );
        assert!(call_audio_profile_supported(CALL_AUDIO_PROFILE_PCM16));
        assert!(!call_audio_profile_supported(99));
    }

    #[test]
    fn ffi_media_profile_selector_packs_and_unpacks_canonically() {
        let both = CALL_VIDEO_CAP_VP8 | CALL_VIDEO_CAP_H264_BASELINE_AVCC;
        assert_eq!(
            serein_core_call_media_profiles(CALL_PLATFORM_WEB, CALL_PLATFORM_WEB, both, both),
            0x0101
        );
        assert_eq!(
            serein_core_call_media_profiles(
                CALL_PLATFORM_WEB,
                CALL_PLATFORM_IOS,
                both,
                CALL_VIDEO_CAP_H264_BASELINE_AVCC
            ),
            0x0202
        );
        assert_eq!(
            serein_core_call_media_profiles(CALL_PLATFORM_ANDROID, CALL_PLATFORM_ANDROID, 2, 2),
            0x0201
        );
        // No shared codec stays the legacy audio-only value.
        assert_eq!(
            serein_core_call_media_profiles(CALL_PLATFORM_ANDROID, CALL_PLATFORM_IOS, 0, 2),
            2
        );
        assert_eq!(
            serein_core_call_media_profiles(200, 201, both, both),
            0x0201
        );
        assert_eq!(serein_core_call_media_audio_profile(0x0202), 2);
        assert_eq!(serein_core_call_media_video_profile(0x0202), 2);
        assert_eq!(serein_core_call_media_video_profile(1), 0);
        assert_eq!(serein_core_call_media_audio_profile(0x0301), 0);
        assert_eq!(serein_core_call_media_video_profile(0x0301), 0);
    }
}
