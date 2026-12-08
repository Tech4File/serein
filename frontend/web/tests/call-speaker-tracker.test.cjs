'use strict';
// 0.5.88-dev — who is talking, and why the grid must not twitch.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..', '..');
const SOURCE = path.join(__dirname, '..', 'call-speaker-tracker.js');

function load() {
  const sandbox = { globalThis: {}, console };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync(SOURCE, 'utf8'), sandbox, { filename: SOURCE });
  return sandbox.SereinSpeakerTracker;
}

const Tracker = load();

function feed(tracker, id, level, fromMs, toMs, stepMs) {
  const step = stepMs || 100;
  for (let t = fromMs; t <= toMs; t += step) tracker.record(id, level, t);
}

test('rms reads silence as zero and a steady tone as its amplitude', () => {
  assert.equal(Tracker.rms(new Float32Array(480)), 0);
  const tone = new Float32Array(480).fill(0.5);
  assert.ok(Math.abs(Tracker.rms(tone) - 0.5) < 1e-6);
  // A clipped/NaN sample must not poison the average for the whole frame.
  const dirty = new Float32Array([0.5, NaN, -0.5, 0.5]);
  const value = Tracker.rms(dirty);
  assert.ok(value >= 0 && value <= 1 && Number.isFinite(value));
  assert.equal(Tracker.rms([]), 0);
  assert.equal(Tracker.rms(null), 0);
});

test('the smoother only believes sustained speech, not a single loud frame', () => {
  const tracker = Tracker.createTracker();
  tracker.record('bob', 1, 0);
  assert.ok(Math.abs(tracker.tick(0).ranked[0].score - 0.3) < 1e-9, 'first sample is weighted by alpha');
  // The smoothed level decays by (1 - alpha) per silent frame, so it takes a few frames of
  // silence — not one — before a lone loud frame stops counting as speech.
  tracker.record('bob', 0, 100);
  assert.ok(tracker.tick(100).ranked[0].speaking, 'one silent frame is not enough to clear the EMA');
  feed(tracker, 'bob', 0, 100, 600);
  const view = tracker.tick(600);
  assert.equal(view.speakingId, null);
});

test('a challenger cannot steal the speaker inside the minimum switch window', () => {
  const tracker = Tracker.createTracker();
  feed(tracker, 'alice', 0.6, 0, 400);
  assert.equal(tracker.tick(400).dominantId, 'alice');
  // Bob is louder, but only 200 ms after Alice took the floor.
  feed(tracker, 'bob', 1, 400, 600);
  assert.equal(tracker.tick(600).dominantId, 'alice');
  // Alice took the floor at 400 ms, so Bob cannot take it before 1400 ms even while louder.
  feed(tracker, 'bob', 1, 700, 1200);
  assert.equal(tracker.tick(1200).dominantId, 'alice');
  feed(tracker, 'bob', 1, 1300, 1500);
  assert.equal(tracker.tick(1500).dominantId, 'bob');
});

test('the hold bridges a pause instead of flip-flopping the grid', () => {
  const tracker = Tracker.createTracker();
  feed(tracker, 'alice', 0.6, 0, 1200);
  assert.equal(tracker.tick(1200).dominantId, 'alice');
  // Alice pauses. A 300 ms gap must not hand the room to Bob.
  tracker.record('alice', 0, 1300);
  feed(tracker, 'bob', 0.9, 1300, 1500);
  assert.equal(tracker.tick(1500).dominantId, 'alice');
  // After the hold and the switch window, Bob is the speaker.
  feed(tracker, 'bob', 0.9, 1600, 2400);
  assert.equal(tracker.tick(2400).dominantId, 'bob');
});

test('background noise never changes the dominant speaker', () => {
  const tracker = Tracker.createTracker();
  feed(tracker, 'alice', 0.5, 0, 1000);
  const first = tracker.tick(1000).dominantId;
  assert.equal(first, 'alice');
  let changes = 0;
  let previous = first;
  for (let t = 1000; t <= 12000; t += 50) {
    // Two quiet participants trading tiny float values, like a noisy room.
    tracker.record('bob', 0.02 + (t % 300) / 10000, t);
    tracker.record('carol', 0.01 + (t % 190) / 10000, t);
    const view = tracker.tick(t);
    if (view.dominantId !== previous) { changes += 1; previous = view.dominantId; }
  }
  assert.equal(changes, 0, 'the layout must not twitch on noise');
});

test('ranking is loudest first and falls back to join order', () => {
  const tracker = Tracker.createTracker();
  tracker.record('zoe', 0, 0);
  tracker.record('bob', 0, 0);
  tracker.record('amy', 0, 0);
  feed(tracker, 'bob', 0.8, 100, 500);
  const view = tracker.tick(500);
  assert.equal(view.ranked[0].id, 'bob');
  assert.equal(view.ranked[0].speaking, true);
  // Silent participants tie at zero and keep the order they joined in.
  assert.deepEqual(view.ranked.slice(1).map(row => row.id), ['zoe', 'amy']);
});

test('a participant who leaves cannot stay dominant', () => {
  const tracker = Tracker.createTracker();
  feed(tracker, 'alice', 0.7, 0, 600);
  feed(tracker, 'bob', 0.2, 0, 600);
  tracker.tick(600);
  assert.equal(tracker.dominantId, 'alice');
  tracker.remove('alice');
  const view = tracker.tick(700);
  assert.notEqual(view.dominantId, 'alice');
  assert.equal(view.ranked.some(row => row.id === 'alice'), false);
});

test('stale samples decay to silence rather than freezing the last speaker', () => {
  const tracker = Tracker.createTracker();
  feed(tracker, 'alice', 0.7, 0, 500);
  tracker.tick(500);
  const later = tracker.tick(20000);
  assert.equal(later.ranked[0].speaking, false);
  assert.equal(later.speakingId, null);
});

test('the thresholds are a documented, tunable surface', () => {
  assert.deepEqual(Object.keys(Tracker.DEFAULTS).sort(),
    ['alpha', 'minSwitchMs', 'silenceHoldMs', 'speakingThreshold', 'staleMs', 'switchMargin']);
  const custom = Tracker.createTracker({ alpha: 0.5, minSwitchMs: 0, silenceHoldMs: 0 });
  assert.equal(custom.config.alpha, 0.5);
  // A zero alpha would freeze the tracker; it is replaced by the documented default.
  assert.equal(Tracker.createTracker({ alpha: 0 }).config.alpha, Tracker.DEFAULTS.alpha);
});
