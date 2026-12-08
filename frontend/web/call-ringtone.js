(function (global) {
  'use strict';

  const MAX_RING_MS = 120_000;
  const PATTERN_MS = 3_000;
  const VIBRATION_PATTERN = [0, 800, 600];

  /**
   * Bounded browser incoming-call ringtone.
   *
   * Rules enforced here:
   * - nothing is ever played without an AudioContext that is actually running,
   *   so autoplay policy and permission decisions are respected rather than
   *   bypassed;
   * - the ring is capped at the product's 120-second ring window and stops on
   *   its own, so a missed invitation can never ring forever;
   * - every failure path (unsupported, blocked, interrupted) degrades silently
   *   to a visual-only incoming call instead of throwing.
   *
   * A browser has no access to the operating system's ringtone, so this module is
   * the Web fallback. On Android and iOS the OS owns ringing (RingtoneManager and
   * CallKit); the Web client mirrors the call behaviour as closely as the
   * platform allows, including the device vibration pattern when the browser
   * exposes the Vibration API.
   */
  function createCallRingtone({ createAudioContext, vibrate, maxRingMs = MAX_RING_MS, patternMs = PATTERN_MS } = {}) {
    if (typeof createAudioContext !== 'function') throw new TypeError('An AudioContext factory is required.');
    if (!Number.isInteger(maxRingMs) || maxRingMs < 1 || maxRingMs > MAX_RING_MS)
      throw new RangeError('Ring duration must be a positive bound up to 120 seconds.');
    if (!Number.isInteger(patternMs) || patternMs < 200 || patternMs > 10_000)
      throw new RangeError('Ring pattern length is out of bounds.');

    let context = null;
    let cycleTimer = null;
    let deadlineTimer = null;
    let active = false;
    let audible = false;
    let lastReason = null;
    let closed = false;
    let vibrating = false;

    function startVibration() {
      const driver = vibrate ?? (typeof global.navigator?.vibrate === 'function'
        ? pattern => global.navigator.vibrate(pattern) : null);
      if (typeof driver !== 'function') return false;
      try {
        vibrating = driver(VIBRATION_PATTERN) !== false;
      } catch {
        vibrating = false;
      }
      return vibrating;
    }

    function stopVibration() {
      if (!vibrating) return;
      vibrating = false;
      const driver = vibrate ?? (typeof global.navigator?.vibrate === 'function'
        ? pattern => global.navigator.vibrate(pattern) : null);
      if (typeof driver !== 'function') return;
      try { driver(0); } catch { /* vibration is best effort */ }
    }

    function ensureContext() {
      if (context) return context;
      try {
        context = createAudioContext();
      } catch {
        context = null;
      }
      return context;
    }

    function scheduleCycle() {
      if (!active || !context) return;
      const start = context.currentTime + 0.05;
      const tones = [
        { at: 0.0, duration: 0.4, frequency: 480 },
        { at: 0.6, duration: 0.4, frequency: 620 },
      ];
      for (const tone of tones) {
        try {
          const oscillator = context.createOscillator();
          const gain = context.createGain();
          oscillator.type = 'sine';
          oscillator.frequency.setValueAtTime(tone.frequency, start + tone.at);
          gain.gain.setValueAtTime(0, start + tone.at);
          gain.gain.linearRampToValueAtTime(0.08, start + tone.at + 0.03);
          gain.gain.setValueAtTime(0.08, start + tone.at + tone.duration - 0.05);
          gain.gain.linearRampToValueAtTime(0, start + tone.at + tone.duration);
          oscillator.connect(gain);
          gain.connect(context.destination);
          oscillator.start(start + tone.at);
          oscillator.stop(start + tone.at + tone.duration + 0.02);
        } catch {
          /* a failing tone must never break the call flow */
        }
      }
    }

    /** @returns {Promise<{audible: boolean, reason?: string}>} */
    async function start() {
      if (closed) return { audible: false, reason: 'closed' };
      if (active) return { audible, reason: lastReason ?? undefined };
      startVibration();
      const ctx = ensureContext();
      if (!ctx) { lastReason = 'unsupported'; return { audible: false, reason: lastReason }; }
      if (typeof ctx.resume === 'function' && ctx.state === 'suspended') {
        try { await ctx.resume(); } catch { /* fall through to the state check */ }
      }
      if (ctx.state !== 'running') { lastReason = 'blocked'; return { audible: false, reason: lastReason }; }
      active = true;
      audible = true;
      lastReason = null;
      scheduleCycle();
      cycleTimer = global.setInterval(scheduleCycle, patternMs);
      deadlineTimer = global.setTimeout(() => { stop('deadline'); }, maxRingMs);
      return { audible: true };
    }

    function stop(reason = 'stopped') {
      stopVibration();
      if (cycleTimer !== null) { global.clearInterval(cycleTimer); cycleTimer = null; }
      if (deadlineTimer !== null) { global.clearTimeout(deadlineTimer); deadlineTimer = null; }
      const wasActive = active;
      active = false;
      audible = false;
      if (wasActive) lastReason = reason;
      return wasActive;
    }

    async function dispose() {
      if (closed) return;
      stop('disposed');
      closed = true;
      const ctx = context;
      context = null;
      if (ctx && typeof ctx.close === 'function') { try { await ctx.close(); } catch { /* ignore */ } }
    }

    return Object.freeze({
      start,
      stop,
      dispose,
      get ringing() { return active; },
      get vibrating() { return vibrating; },
      get audible() { return audible; },
      get reason() { return lastReason; },
      get maxRingMs() { return maxRingMs; },
    });
  }

  global.SereinCallRingtone = Object.freeze({ create: createCallRingtone, maxRingMs: MAX_RING_MS,
    vibrationPattern: VIBRATION_PATTERN });
})(globalThis);
