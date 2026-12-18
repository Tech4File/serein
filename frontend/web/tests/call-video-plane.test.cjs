'use strict';
// The video plane, driven through the real WASM shared core.
//
// Video pixels do not exist in this build, but the rules every future video path must
// obey do, and they live in the shared core rather than in a client: a frame has one
// canonical header, and a receiver refuses to decode before its first keyframe instead
// of showing garbage. These tests exercise the exported bundle exactly as the browser
// does, so a broken export is caught here rather than on a device.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const root = path.resolve(__dirname, '../../..');

function loadCore() {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const script = fs.readFileSync(path.join(root, 'frontend/web/core-bridge.js'), 'utf8');
  const sandbox = {
    window: {}, crypto: webcrypto,
    document: { currentScript: { src: 'https://serein.test/core-bridge.js' } },
    location: { href: 'https://serein.test/core-bridge.js', origin: 'https://serein.test' },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL, performance, console,
  };
  vm.runInNewContext(script, sandbox, { filename: 'core-bridge.js' });
  return sandbox.window.SereinCore;
}

/** Load the thin web module on top of a live core, exactly as index.html does. */
function loadPlane(core) {
  const script = fs.readFileSync(path.join(root, 'frontend/web/video-plane.js'), 'utf8');
  const sandbox = { window: { SereinCore: core }, Uint8Array, Object, RangeError, TypeError, Error };
  vm.runInNewContext(script, sandbox, { filename: 'video-plane.js' });
  return sandbox.window.SereinVideoPlane;
}

/** The counters live in another VM realm, so copy them into a plain object. */
function countersOf(receiver) {
  const value = receiver.counters;
  return { accepted: value.accepted, refused: value.refused, keyframes: value.keyframes };
}

/** Build a frame the way the sender would: version, profile, flags, payload. */
function frame({ keyframe = false, payload = [1, 2, 3, 4], version = 1, profile = 1, flags } = {}) {
  return Uint8Array.from([version, profile, flags === undefined ? (keyframe ? 1 : 0) : flags, ...payload]);
}

test('the receiver refuses to decode before its first keyframe', async () => {
  const core = await loadCore();
  const receiver = await core.createVideoReceiver({ profile: 1 });
  try {
    assert.equal(receiver.synchronized, false);
    assert.equal(receiver.wantsKeyframe, true);

    const delta = receiver.accept(frame({ keyframe: false }));
    assert.equal(delta.accepted, false, 'a delta frame before any keyframe must be dropped, not decoded');
    assert.equal(delta.keyframe, false);
    assert.deepEqual(Array.from(delta.payload), [1, 2, 3, 4], 'the payload is still handed back for inspection');
    assert.deepEqual(countersOf(receiver), { accepted: 0, refused: 1, keyframes: 0 });

    const key = receiver.accept(frame({ keyframe: true, payload: [9, 9] }));
    assert.equal(key.accepted, true);
    assert.equal(key.keyframe, true);
    assert.equal(receiver.synchronized, true);
    assert.equal(receiver.wantsKeyframe, false);

    const afterKey = receiver.accept(frame({ keyframe: false }));
    assert.equal(afterKey.accepted, true);
    assert.deepEqual(countersOf(receiver), { accepted: 2, refused: 1, keyframes: 1 });
  } finally { receiver.close(); }
});

test('a decode failure makes the core demand a fresh keyframe', async () => {
  const core = await loadCore();
  const receiver = await core.createVideoReceiver();
  try {
    assert.equal(receiver.accept(frame({ keyframe: true })).accepted, true);
    receiver.noteDecodeFailure();
    assert.equal(receiver.synchronized, false);
    assert.equal(receiver.wantsKeyframe, true);
    // Every delta frame is dropped until a keyframe restarts the stream.
    assert.equal(receiver.accept(frame({ keyframe: false })).accepted, false);
    assert.equal(receiver.accept(frame({ keyframe: true })).accepted, true);
    assert.equal(receiver.synchronized, true);
  } finally { receiver.close(); }
});

test('non-canonical frames are rejected instead of quietly accepted', async () => {
  const core = await loadCore();
  const receiver = await core.createVideoReceiver();
  try {
    // Wrong version.
    assert.throws(() => receiver.accept(frame({ version: 2 })), /video plane/i);
    // Unknown profile.
    assert.throws(() => receiver.accept(frame({ profile: 9 })), /video plane/i);
    // Unknown flag bits (only bit 0 is defined).
    assert.throws(() => receiver.accept(frame({ flags: 0b1000_0000 })), /video plane/i);
    // Header with no payload at all.
    assert.throws(() => receiver.accept(Uint8Array.from([1, 1, 0])), /video plane/i);
    // Nothing was accepted by any of the failures.
    assert.deepEqual(countersOf(receiver), { accepted: 0, refused: 0, keyframes: 0 });
  } finally { receiver.close(); }
});

test('a closed receiver or a foreign profile is refused up front', async () => {
  const core = await loadCore();
  await assert.rejects(() => core.createVideoReceiver({ profile: 3 }), /unsupported video profile/i);
  const receiver = await core.createVideoReceiver();
  receiver.close();
  assert.throws(() => receiver.accept(frame({ keyframe: true })), /closed/i);
  assert.throws(() => receiver.counters, /closed/i);
});

test('framing is canonical and survives a round trip through the gate', async () => {
  const core = await loadCore();
  const plane = loadPlane(core);
  const receiver = await plane.createReceiver({ core });
  try {
    const key = await plane.framePayload({ core, payload: Uint8Array.from([7, 7, 7]), keyframe: true });
    assert.deepEqual(Array.from(key.slice(0, 3)), [1, 1, 1], 'version, profile, keyframe flag');
    assert.deepEqual({ ...plane.describeFrame(key) }, { version: 1, profile: 1, keyframe: true, payloadBytes: 3 });

    const delta = await plane.framePayload({ core, payload: Uint8Array.from([8, 8]) });
    assert.deepEqual({ ...plane.describeFrame(delta) }, { version: 1, profile: 1, keyframe: false, payloadBytes: 2 });
    assert.equal(receiver.accept(delta).accepted, false, 'a delta before the keyframe is dropped');

    const gated = receiver.accept(key);
    assert.equal(gated.accepted, true);
    assert.deepEqual(Array.from(gated.payload), [7, 7, 7], 'the payload comes back byte-for-byte');
    assert.equal(receiver.accept(delta).accepted, true);

    // A payload that cannot fit the profile's frame budget is refused, not truncated.
    await assert.rejects(() => plane.framePayload({ core, payload: new Uint8Array(96 * 1024 + 1) }),
      /out of bounds/i);
    await assert.rejects(() => plane.framePayload({ core, payload: new Uint8Array(0) }), /payload/i);
  } finally { receiver.close(); }
});

test('the module states video is unavailable instead of implying a call', async () => {
  const core = await loadCore();
  const plane = loadPlane(core);
  const status = plane.availability();
  assert.equal(status.available, false);
  assert.equal(status.label, 'VIDEO UNAVAILABLE — FRAME PLANE ONLY');
  assert.equal(status.receiveGate, 'available');
  assert.equal(status.pixelEncoding, 'webcodecs_source_only_unverified_in_call_video_session');
  assert.equal(status.videoTransport, 'unavailable_no_media_transport');
  assert.equal(status.capabilities.video_media,
    'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio');
  assert.equal(status.capabilities.video_web_codec,
    'webcodecs_vp8_encode_decode_behind_shared_gate_unverified_hardware');
  assert.equal(status.capabilities.video_frame_plane,
    'shared_core_framing_and_keyframe_gate_no_capture_no_encode_no_transport');
  assert.equal(plane.PROFILE.name, 'vp8-640x480-15');
  assert.equal(plane.FRAME.maxDeltaRun, 120);
  // A foreign profile is refused rather than silently substituted.
  await assert.rejects(() => plane.createReceiver({ core, profile: 3 }), /unsupported video profile/i);
  // The module never renders anything on its own.
  assert.equal(Object.keys(plane).includes('render'), false);
});
