package io.serein.chat;

/**
 * Deterministic call audio profile rule shared by every Serein client.
 *
 * <p>Profile 1 is Opus, 48 kHz mono, one 20 ms packet per media frame.
 * Profile 2 is raw little-endian PCM16 at 16 kHz mono in 320-sample (20 ms)
 * frames of 640 clear bytes, because Apple's platform audio stack cannot
 * encode Opus. Both endpoints derive the same value from authenticated
 * directory rows (each device's published {@code platform}), so no extra
 * negotiation message is needed and a mismatch can only come from stale
 * directory data — which fails closed during key confirmation.
 */
final class SereinCallAudioProfile {
    static final int OPUS = 1;
    static final int PCM16 = 2;
    static final int PCM16_SAMPLE_RATE = 16_000;
    static final int PCM16_FRAME_SAMPLES = 320;
    static final int PCM16_FRAME_BYTES = 640;

    private SereinCallAudioProfile() { }

    /**
     * The canonical rule lives in the shared Rust core
     * ({@code serein_core_call_audio_profile}); this method only maps platform
     * names to the core's stable platform codes so every client build derives the
     * same answer from the same bundle.
     */
    static int negotiate(String localPlatform, String peerPlatform) {
        try {
            return SereinCoreNative.callAudioProfile(platformCode(localPlatform), platformCode(peerPlatform));
        } catch (RuntimeException coreUnavailable) {
            // Only reachable if the bundled core is missing the export; keep the
            // documented rule rather than silently changing the negotiated profile.
            return isIos(localPlatform) || isIos(peerPlatform) ? PCM16 : OPUS;
        }
    }

    static int platformCode(String platform) {
        String value = platform == null ? "" : platform.trim().toLowerCase(java.util.Locale.ROOT);
        if ("ios".equals(value) || "ipados".equals(value)) return 3;
        if ("android".equals(value)) return 2;
        if ("web".equals(value) || "browser".equals(value)) return 1;
        return 0;
    }

    private static boolean isIos(String platform) {
        return platform != null && "ios".equalsIgnoreCase(platform.trim());
    }

    static String describe(int profile) {
        if (profile == PCM16) return "raw PCM16 16 kHz mono";
        if (profile == OPUS) return "Opus 48 kHz mono";
        return "unknown audio profile " + profile;
    }
}
