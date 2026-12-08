(function (global) {
  'use strict';

  /**
   * Call audio profile registry.
   *
   * Profile 1 — Opus, 48 kHz mono, one 20 ms packet per media frame. Encoded by
   *   WebCodecs in the browser and by MediaCodec on Android.
   * Profile 2 — raw PCM16 little-endian, 16 kHz mono, 320-sample (20 ms) frames
   *   of 640 clear bytes. This is the only profile an iOS client can produce,
   *   because Apple's platform audio stack cannot encode Opus.
   *
   * The profile is bound into the two-endpoint handshake transcript, so both
   * endpoints must choose the same value or key confirmation fails closed. The
   * rule below is deterministic and derived only from authenticated directory
   * data (each device's platform, published by the server for the account's own
   * devices and for contacts), which means no extra negotiation message is
   * required and a mismatch can only come from stale directory data.
   */
  const PROFILES = Object.freeze({ OPUS: 1, PCM16: 2 });

  const PCM16 = Object.freeze({
    profile: PROFILES.PCM16,
    sampleRate: 16_000,
    frameSamples: 320,
    frameBytes: 640,
    maxEncodedBytes: 4 * 640,
  });

  const OPUS = Object.freeze({
    profile: PROFILES.OPUS,
    sampleRate: 48_000,
    mime: 'opus',
    bitrate: 32_000,
  });

  function normalizePlatform(value) {
    return typeof value === 'string' ? value.trim().toLowerCase() : '';
  }

  /**
   * Any call that involves an Apple client uses PCM16; everything else keeps
   * Opus. Both endpoints compute this from the same directory rows.
   */
  function negotiateAudioProfile({ localPlatform, peerPlatforms } = {}) {
    const local = normalizePlatform(localPlatform);
    const peers = Array.isArray(peerPlatforms)
      ? peerPlatforms.map(normalizePlatform).filter(Boolean)
      : [];
    if (local === 'ios' || peers.includes('ios')) return PROFILES.PCM16;
    return PROFILES.OPUS;
  }

  /** True when this browser can run the requested profile locally. */
  function browserSupports(profile, capabilities = {}) {
    if (profile === PROFILES.PCM16) {
      return !!(capabilities.audioWorklet && capabilities.getUserMedia);
    }
    if (profile === PROFILES.OPUS) {
      return !!(capabilities.audioWorklet && capabilities.getUserMedia
        && capabilities.audioEncoder && capabilities.audioDecoder);
    }
    return false;
  }

  global.SereinCallProfile = Object.freeze({
    profiles: PROFILES,
    pcm16: PCM16,
    opus: OPUS,
    negotiateAudioProfile,
    browserSupports,
  });
})(globalThis);
