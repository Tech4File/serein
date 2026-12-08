/*
 * SereinSpeakerTracker — who is talking, as far as this device can honestly tell.
 *
 * A browser (or a phone) can only measure the audio it actually has: every inbound stream it
 * decoded, plus its own microphone. There is no server-authoritative speaker here — the hub
 * carries media and never inspects it — so this is a *local hint for the layout*, not a fact.
 * The consequences are documented in docs/CALL_STAGE_LAYOUT_AND_SPEAKER.md: two participants can
 * legitimately disagree about who is speaking, and the UI must never use this to decide anything
 * but tile order and the speaking ring.
 *
 * The algorithm is the well-tried one ("exponential smoothing + hysteresis"): raw RMS is noisy,
 * so it is smoothed with an EMA; a challenger only takes over after a minimum time between
 * switches and only when it is clearly louder; a short hold bridges the gaps between sentences so
 * the grid does not flip back and forth on every breath. It is deliberately *not* the full
 * Volfin/Cohen three-time-scale binomial detector that Jitsi and mediasoup use — that one needs
 * beacons from every participant at a fixed cadence and is only worth its complexity once the
 * transport carries audio levels. When it does, the thresholds here are the tuning surface.
 *
 * Everything is clock-injected and pure with respect to time, so the behaviour is testable
 * frame by frame without sleeping.
 */
(function (global) {
  'use strict';

  var DEFAULTS = Object.freeze({
    alpha: 0.3,             // EMA weight of a new sample
    speakingThreshold: 0.06, // smoothed RMS above which a participant counts as speaking
    silenceHoldMs: 500,      // keep the current speaker while they pause this long
    minSwitchMs: 1000,       // never change speaker faster than this
    switchMargin: 0.02,      // a challenger must be this much louder, not merely louder
    staleMs: 1500            // no samples for this long: treat the participant as silent
  });

  function clampLevel(value) {
    var level = Number(value);
    if (!isFinite(level) || level <= 0) return 0;
    if (level >= 1) return 1;
    return level;
  }

  /**
   * Root-mean-square of a frame of float samples in [-1, 1], clipped to [0, 1].
   * Used for both microphone capture and decoded playback; silence must read as exactly 0.
   */
  function rms(samples) {
    if (!samples || typeof samples.length !== 'number' || samples.length === 0) return 0;
    var total = 0;
    for (var i = 0; i < samples.length; i += 1) {
      var sample = Number(samples[i]);
      if (!isFinite(sample)) continue;
      total += sample * sample;
    }
    var value = Math.sqrt(total / samples.length);
    return value >= 1 ? 1 : value;
  }

  function createTracker(options) {
    var opts = options || {};
    var config = {};
    Object.keys(DEFAULTS).forEach(function (key) {
      var value = Number(opts[key]);
      config[key] = isFinite(value) && value >= 0 ? value : DEFAULTS[key];
    });
    // A zero alpha would freeze the signal and a zero margin would defeat the hysteresis.
    if (config.alpha <= 0) config.alpha = DEFAULTS.alpha;
    if (config.alpha > 1) config.alpha = 1;

    var order = [];        // join order: the stable tie-break for everything below
    var smoothed = {};     // id -> EMA level
    var lastSampleAt = {}; // id -> ms
    var silentSince = {};  // id -> ms when the EMA last sat below the threshold
    var dominantId = null;
    var lastSwitchAt = -Infinity;

    function joinAt(participantId) {
      order.push(participantId);
    }

    function ensure(participantId) {
      var id = String(participantId);
      if (order.indexOf(id) === -1) joinAt(id);
      if (smoothed[id] === undefined) {
        smoothed[id] = 0;
        lastSampleAt[id] = null;
        silentSince[id] = null;
      }
      return id;
    }

    function remove(participantId) {
      var id = String(participantId);
      var index = order.indexOf(id);
      if (index !== -1) order.splice(index, 1);
      delete smoothed[id];
      delete lastSampleAt[id];
      delete silentSince[id];
      if (dominantId === id) dominantId = null;
      return dominantId;
    }

    /** One level observation. `nowMs` is the caller's clock; nothing here reads a wall clock. */
    function record(participantId, level, nowMs) {
      var id = ensure(participantId);
      var now = Number(nowMs);
      if (!isFinite(now)) return smoothed[id];
      var next = config.alpha * clampLevel(level) + (1 - config.alpha) * smoothed[id];
      smoothed[id] = next;
      lastSampleAt[id] = now;
      if (next >= config.speakingThreshold) silentSince[id] = null;
      else if (silentSince[id] === null) silentSince[id] = now;
      return next;
    }

    function silentFor(id, now) {
      if (silentSince[id] === null || silentSince[id] === undefined) return 0;
      return Math.max(0, now - silentSince[id]);
    }

    /** Snapshot ordered loudest-first, ties broken by join order (never by object key order). */
    function ranked(nowMs) {
      var now = Number(nowMs);
      var rows = order.map(function (id, index) {
        var at = lastSampleAt[id];
        var fresh = at !== null && at !== undefined && isFinite(now) ? now - at <= config.staleMs : false;
        var score = fresh ? smoothed[id] : 0;
        return {
          id: id,
          score: score,
          joinIndex: index,
          speaking: fresh && score >= config.speakingThreshold,
          silentMs: fresh ? silentFor(id, now) : config.silenceHoldMs
        };
      });
      rows.sort(function (a, b) {
        if (b.score !== a.score) return b.score - a.score;
        return a.joinIndex - b.joinIndex;
      });
      return rows;
    }

    /**
     * Advance the model to `nowMs` and return the view the layout needs.
     * dominantId is sticky: it survives silence (so the grid holds still), it only moves to a
     * challenger that is clearly louder once the minimum switch interval has elapsed.
     */
    function tick(nowMs) {
      var now = Number(nowMs);
      var rows = ranked(now);
      var byId = {};
      rows.forEach(function (row) { byId[row.id] = row; });
      var leader = rows.length && rows[0].speaking ? rows[0] : null;
      var changed = false;

      if (dominantId !== null && byId[dominantId] === undefined) dominantId = null;

      if (dominantId === null) {
        if (leader) {
          dominantId = leader.id;
          lastSwitchAt = now;
          changed = true;
        }
      } else if (leader && leader.id !== dominantId) {
        var incumbent = byId[dominantId];
        var settled = now - lastSwitchAt >= config.minSwitchMs;
        var incumbentQuiet = !incumbent || !incumbent.speaking || incumbent.silentMs >= config.silenceHoldMs;
        var clearlyLouder = !incumbent || leader.score >= incumbent.score + config.switchMargin;
        if (settled && (clearlyLouder || incumbentQuiet)) {
          dominantId = leader.id;
          lastSwitchAt = now;
          changed = true;
        }
      }

      var current = dominantId !== null ? byId[dominantId] : null;
      return {
        dominantId: dominantId,
        speakingId: leader ? leader.id : null,
        dominantSpeaking: !!(current && current.speaking),
        ranked: rows,
        changed: changed,
        config: config
      };
    }

    function reset(nowMs) {
      order.forEach(function (id) {
        smoothed[id] = 0;
        lastSampleAt[id] = null;
        silentSince[id] = null;
      });
      dominantId = null;
      lastSwitchAt = isFinite(Number(nowMs)) ? Number(nowMs) : -Infinity;
    }

    return Object.freeze({
      record: record,
      tick: tick,
      ranked: ranked,
      remove: remove,
      reset: reset,
      get dominantId() { return dominantId; },
      get config() { return config; }
    });
  }

  global.SereinSpeakerTracker = Object.freeze({
    rms: rms,
    createTracker: createTracker,
    DEFAULTS: DEFAULTS
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
