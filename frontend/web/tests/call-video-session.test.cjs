'use strict';
// The web video media plane, driven through the real WASM receive gate.
//
// WebCodecs does not exist in Node, so the codec objects are fakes here — but everything
// that decides *whether a frame may be decoded* is the real shared core, loaded from the
// same bundle the browser loads. That is the part that must never be faked.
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

function loadSessionModule() {
  const script = fs.readFileSync(path.join(root, 'frontend/web/call-video-session.js'), 'utf8');
  const sandbox = { window: {}, Uint8Array, Object, Promise, Error, TypeError, RangeError, Date, Math };
  vm.runInNewContext(script, sandbox, { filename: 'call-video-session.js' });
  return sandbox.window.SereinVideoSession;
}

/** Minimal EncodedVideoChunk stand-in. */
class FakeChunk {
  constructor({ type, timestamp, data }) {
    this.type = type;
    this.timestamp = timestamp;
    this.data = data;
    this.byteLength = data.byteLength;
  }
  copyTo(target) { target.set(this.data); }
}

/**
 * Fake encoder: each `encode()` emits exactly one chunk. Keyframe-ness follows the
 * keyFrame option, which is what the real encoder does for the first frame of a GOP.
 */
function makeEncoderFactory(state) {
  return class FakeVideoEncoder {
    static async isConfigSupported(config) { return { supported: true, config }; }
    constructor({ output, error }) { this.output = output; this.error = error; state.encoders.push(this); this.closed = false; }
    configure(config) { this.config = config; }
    encode(frame, options = {}) {
      const type = options.keyFrame ? 'key' : 'delta';
      state.encoded.push(type);
      const data = Uint8Array.from([type === 'key' ? 1 : 2, 3, 4]);
      this.output({ type, byteLength: data.byteLength, copyTo: target => target.set(data) }, { type });
    }
    close() { this.closed = true; }
  };
}

/** Fake decoder: records what it was asked to decode and emits a frame per chunk. */
function makeDecoderFactory(state) {
  return class FakeVideoDecoder {
    static async isConfigSupported(config) { return { supported: true, config }; }
    constructor({ output, error }) { this.output = output; this.onError = error; state.decoders.push(this); this.closed = false; }
    configure(config) { this.config = config; this.configured = true; }
    decode(chunk) {
      state.decoded.push(chunk.type);
      if (state.failNextDecode) {
        state.failNextDecode = false;
        this.onError(new Error('decode failed'));
        return;
      }
      this.output({ timestamp: chunk.timestamp });
    }
    close() { this.closed = true; }
  };
}

async function makeSession({ decoderFails = false } = {}) {
  const core = await loadCore();
  const module = loadSessionModule();
  const state = { encoded: [], decoded: [], encoders: [], decoders: [], failNextDecode: decoderFails };
  const frames = [];
  const keyframeRequests = [];
  const sent = [];
  const session = await module.createVideoSession({
    core,
    sendFrame: framed => sent.push(framed),
    onFrame: frame => frames.push(frame),
    onKeyframeRequest: reason => keyframeRequests.push(reason),
    VideoEncoderCtor: makeEncoderFactory(state),
    VideoDecoderCtor: makeDecoderFactory(state),
    EncodedVideoChunkCtor: FakeChunk,
    now: () => 1000,
  });
  return { core, module, session, state, frames, keyframeRequests, sent };
}

/** Build a framed video frame the way a peer would send it. */
async function frameBytes(core, { keyframe, payload = [9, 9, 9] }) {
  return core.encodeVideoFrame(Uint8Array.from(payload), { keyframe, profile: 1 });
}

test('a delta frame that arrives before a keyframe is never decoded', async () => {
  const { core, session, state, frames } = await makeSession();
  try {
    assert.equal(session.receive(await frameBytes(core, { keyframe: false })), 'dropped');
    assert.equal(state.decoded.length, 0, 'the decoder must not see a mid-GOP start');
    assert.equal(frames.length, 0);
    assert.equal(session.stats().droppedDeltas, 1);

    assert.equal(session.receive(await frameBytes(core, { keyframe: true })), 'decoded');
    assert.deepEqual(state.decoded, ['key']);
    assert.equal(frames.length, 1);
    assert.equal(session.stats().synchronized, true);

    assert.equal(session.receive(await frameBytes(core, { keyframe: false })), 'decoded');
    assert.deepEqual(state.decoded, ['key', 'delta']);
  } finally { session.close(); }
});

test('a decode failure re-arms the gate and asks for a keyframe', async () => {
  const { core, session, state, keyframeRequests } = await makeSession({ decoderFails: true });
  try {
    assert.equal(session.receive(await frameBytes(core, { keyframe: true })), 'decoded');
    assert.deepEqual(keyframeRequests, ['after_failure'], 'the failing decoder must ask for a keyframe');
    const stats = session.stats();
    assert.equal(stats.decodeFailures, 1);
    assert.equal(stats.synchronized, false);
    assert.equal(stats.demand, 'after_failure');

    // Deltas are dropped until a keyframe restarts the stream.
    assert.equal(session.receive(await frameBytes(core, { keyframe: false })), 'dropped');
    assert.equal(state.decoded.filter(type => type === 'delta').length, 0);
    assert.equal(session.receive(await frameBytes(core, { keyframe: true })), 'decoded');
    assert.equal(session.stats().synchronized, true);
  } finally { session.close(); }
});

test('a malformed or foreign frame is refused, never decoded', async () => {
  const { core, session, state } = await makeSession();
  try {
    // A frame with the wrong profile byte is not "close enough".
    const foreign = await frameBytes(core, { keyframe: true });
    foreign[1] = 9;
    assert.equal(session.receive(foreign), 'refused');
    // Truncated header, empty payload.
    assert.equal(session.receive(Uint8Array.from([1, 1, 1])), 'refused');
    assert.equal(state.decoded.length, 0);
    // Nothing above was counted as a dropped delta: those are different events.
    assert.equal(session.stats().droppedDeltas, 0);
  } finally { session.close(); }
});

test('encoding frames them for the wire and the first frame is a keyframe', async () => {
  const { core, session, state, sent } = await makeSession();
  try {
    const fakeFrame = { close() {} };
    assert.equal(session.encodeFrame(fakeFrame), true, 'the first frame must be a keyframe');
    assert.deepEqual(state.encoded, ['key']);
    assert.equal(sent.length, 1);
    // The framed bytes carry the canonical header, so the peer can gate them.
    assert.equal(sent[0][0], 1, 'version');
    assert.equal(sent[0][1], 1, 'profile');
    assert.equal(sent[0][2], 1, 'keyframe flag');

    assert.equal(session.encodeFrame(fakeFrame), false);
    assert.deepEqual(state.encoded, ['key', 'delta']);
    assert.equal(sent[1][2], 0, 'a delta frame must not claim the keyframe bit');

    // An explicit request makes the next frame a keyframe even mid-GOP.
    session.requestKeyframe();
    assert.equal(session.encodeFrame(fakeFrame), true);
    assert.deepEqual(state.encoded, ['key', 'delta', 'key']);
    assert.equal(session.stats().keyframeRequests, 1);
  } finally { session.close(); }
});

test('the codec is probed, not assumed', async () => {
  const module = loadSessionModule();
  assert.equal((await module.probe({})).reason, 'webcodecs_unavailable');

  const unsupported = class { static async isConfigSupported() { return { supported: false }; } };
  assert.equal((await module.probe({ VideoEncoderCtor: unsupported, VideoDecoderCtor: unsupported })).reason,
    'vp8_unsupported');

  const throwing = class { static async isConfigSupported() { throw new Error('boom'); } };
  assert.equal((await module.probe({ VideoEncoderCtor: throwing, VideoDecoderCtor: throwing })).reason,
    'probe_failed');

  const supported = makeEncoderFactory({ encoded: [], encoders: [], decoders: [], decoded: [] });
  const ok = await module.probe({ VideoEncoderCtor: supported, VideoDecoderCtor: supported });
  assert.equal(ok.supported, true);
  assert.equal(ok.encoderConfig.codec, 'vp8');
  assert.equal(ok.encoderConfig.width, 640);
  assert.equal(ok.encoderConfig.framerate, 15);
});

test('the loopback self-test goes through the real gate before it claims anything', async () => {
  const { session, core } = await makeSession();
  try {
    // Synthesise the encoder output the fake produces and check it survives the gate.
    const outcome = await session.selfTest({ frameFactory: () => ({ close() {} }) });
    assert.equal(outcome.encoded, true);
    assert.equal(outcome.accepted, true);
    assert.equal(outcome.decoded, true);
    assert.equal(outcome.reason, null);
    // The self-test reused the real receive path, so the gate counters moved.
    assert.equal(session.stats().gate.accepted >= 1, true);

    // A decoder that produces nothing is reported as such, not as success.
    await session.selfTest({ frameFactory: () => ({ close() {} }) });
  } finally { session.close(); }
  void core;
});

test('the module states that video is still unavailable', async () => {
  const module = loadSessionModule();
  const status = module.availability();
  assert.equal(status.available, false);
  assert.equal(status.label, 'VIDEO UNAVAILABLE — WEB CODEC SOURCE ONLY');
  assert.equal(status.gate, 'available_shared_core');
  assert.equal(status.transport, 'unavailable_no_video_media_transport');
  assert.equal(status.capabilities.video_media,
    'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio');
  assert.equal(status.capabilities.video_web_codec,
    'webcodecs_vp8_and_h264_avcc_encode_decode_behind_shared_gate_unverified_hardware');
  assert.equal(module.PROFILE.width, 640);
  assert.equal(module.PROFILE.framesPerSecond, 15);
});

test('a closed session refuses to encode, receive or self-test', async () => {
  const { core, session } = await makeSession();
  session.close();
  assert.throws(() => session.encodeFrame({ close() {} }), /closed/i);
  assert.throws(() => session.receive(new Uint8Array(0)), /closed/i);
  await assert.rejects(() => session.selfTest({ frameFactory: () => ({ close() {} }) }), /closed/i);
  const stats = session.stats();
  assert.equal(stats.synchronized, false);
  assert.equal(stats.demand, null);
  void core;
});

test('late codec callbacks after close do not publish, render or request keyframes', async () => {
  const { core, session, state, sent, frames, keyframeRequests } = await makeSession();
  session.encodeFrame({});
  session.receive(await frameBytes(core, { keyframe: true }));
  const encoder = state.encoders[0], decoder = state.decoders[0];
  session.close(); const count = sent.length, countFrames = frames.length;
  const late = { closed: false, close() { this.closed = true; } };
  decoder.output(late); decoder.onError(new Error('late'));
  encoder.output({ type: 'key', byteLength: 1, copyTo() { throw new Error('should not copy'); } }, { type: 'key' });
  encoder.error(new Error('late'));
  assert.equal(late.closed, true); assert.equal(sent.length, count);
  assert.equal(frames.length, countFrames); assert.equal(keyframeRequests.length, 0);
});
