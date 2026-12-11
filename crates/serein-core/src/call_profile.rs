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

/// PCM16 framing constants so every client frames identically.
pub const CALL_PCM16_SAMPLE_RATE: u32 = 16_000;
pub const CALL_PCM16_FRAME_SAMPLES: u32 = 320;
pub const CALL_PCM16_FRAME_BYTES: u32 = 640;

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

/// Profile selection for the C ABI. Returns the profile (1 or 2) and never
/// fails, because both endpoints must reach the same answer; invalid platform
/// bytes are treated as "unknown".
#[no_mangle]
pub extern "C" fn serein_core_call_audio_profile(local_platform: u8, peer_platform: u8) -> i32 {
    let local = if local_platform > CALL_PLATFORM_IOS { CALL_PLATFORM_UNKNOWN } else { local_platform };
    let peer = if peer_platform > CALL_PLATFORM_IOS { CALL_PLATFORM_UNKNOWN } else { peer_platform };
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
    fn ios_endpoint_on_either_side_forces_pcm16() {
        assert_eq!(call_audio_profile_for_platforms(CALL_PLATFORM_IOS, CALL_PLATFORM_ANDROID), CALL_AUDIO_PROFILE_PCM16);
        assert_eq!(call_audio_profile_for_platforms(CALL_PLATFORM_WEB, CALL_PLATFORM_IOS), CALL_AUDIO_PROFILE_PCM16);
        assert_eq!(call_audio_profile_for_platforms(CALL_PLATFORM_IOS, CALL_PLATFORM_IOS), CALL_AUDIO_PROFILE_PCM16);
    }

    #[test]
    fn web_and_android_endpoints_keep_opus() {
        assert_eq!(call_audio_profile_for_platforms(CALL_PLATFORM_WEB, CALL_PLATFORM_ANDROID), CALL_AUDIO_PROFILE_OPUS);
        assert_eq!(call_audio_profile_for_platforms(CALL_PLATFORM_ANDROID, CALL_PLATFORM_ANDROID), CALL_AUDIO_PROFILE_OPUS);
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
        assert_eq!(serein_core_call_audio_profile(CALL_PLATFORM_IOS, 200), CALL_AUDIO_PROFILE_PCM16 as i32);
        assert_eq!(serein_core_call_audio_profile(200, CALL_PLATFORM_WEB), CALL_AUDIO_PROFILE_OPUS as i32);
        assert_eq!(serein_core_call_audio_frame_bytes(CALL_AUDIO_PROFILE_PCM16), CALL_PCM16_FRAME_BYTES);
        assert_eq!(serein_core_call_audio_frame_bytes(CALL_AUDIO_PROFILE_OPUS), 0);
        assert!(call_audio_profile_supported(CALL_AUDIO_PROFILE_PCM16));
        assert!(!call_audio_profile_supported(99));
    }
}
