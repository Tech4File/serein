'use strict';
// The whole web video call, two endpoints looped through each other.
//
// A captures a frame → shared-core framing → sealed media object → packets → B reassembles,
// opens, gates with the real WASM receive gate, decodes and renders. Then B loses its decoder,
// which must produce a signed kind-12 demand that A honours by re-keying.
//
// The camera, canvas and codecs are fakes (Node has none). Everything that decides whether a
// frame may exist — framing, keyframe gate, ordering, demand vocabulary — is the real modules
// and the real shared core.
const test = require('node:test');
const fixture = require('./video-fixture.cjs');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const root = path.resolve(__dirname, '../../..');
const read = name => fs.readFileSync(path.join(root, `frontend/web/${name}`), 'utf8');

const CALL_ID = '123e4567-e89b-42d3-a456-426614174000';
/// The two endpoints publish under distinct device identities, as two real devices would.
const DEVICE_A = '123e4567-e89b-42d3-a456-4266141740b1';
const DEVICE_B = '123e4567-e89b-42d3-a456-4266141740b2';
const SENDERS = {
  a: '123e4567-e89b-42d3-a456-42661417400a',
  b: '123e4567-e89b-42d3-a456-42661417400b',
};
const b64 = bytes => Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/**
 * One delivered video object: the relay's 46-byte `SRMO` track header, then the sealed fragment.
 *
 * The receiving page never sees the publisher's alias — the relay stamps its own — so a page
 * that attributed objects by alias would drop every one of these.
 */
function relayedVideoObject(fragment, { callId = CALL_ID, epoch = 3, sender = 'a', mediaKind = 2, alias = 41 } = {}) {
  return { object: fixture.object(fragment, { callId, sender: SENDERS[sender], epoch, mediaKind }), alias };
}

function loadCore() {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const script = read('core-bridge.js');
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

/** Load several modules into one shared window, the way index.html does. */
function loadPage(modules, extra = {}) {
  const win = { performance, atob: value => Buffer.from(value, 'base64').toString('binary'), ...extra };
  const sandbox = {
    window: win, Uint8Array, DataView, ArrayBuffer, Object, JSON, Promise, Error, TypeError,
    RangeError, Date, Math, BigInt, Number, Array, performance, atob: win.atob,
    Btoa: undefined, ...extra,
  };
  for (const name of modules) vm.runInNewContext(read(name), sandbox, { filename: name });
  return win;
}

class FakeChunk {
  constructor({ type, timestamp, data }) { this.type = type; this.timestamp = timestamp; this.data = data; this.byteLength = data.byteLength; }
  copyTo(target) { target.set(this.data); }
}

function makeCodecs(state) {
  const encoderQueue = { size: 0 };
  const Encoder = class {
    static async isConfigSupported(config) { return { supported: true, config }; }
    constructor({ output }) { this.output = output; state.encoders += 1; }
    get encodeQueueSize() { return encoderQueue.size; }
    configure() {}
    encode(frame, options = {}) {
      const type = options.keyFrame ? 'key' : 'delta';
      state.encoded.push(type);
      // WebCodecs is asynchronous; emit on a microtask so callers cannot rely on ordering.
      Promise.resolve().then(() => {
        const data = Uint8Array.from([type === 'key' ? 1 : 2, 7, 7]);
        this.output({ type, byteLength: data.byteLength, copyTo: target => target.set(data) }, { type });
      });
    }
    close() {}
  };
  const Decoder = class {
    static async isConfigSupported(config) { return { supported: true, config }; }
    constructor({ output, error }) { this.output = output; this.onError = error; state.decoders += 1; }
    configure() {}
    decode(chunk) {
      state.decoded.push(chunk.type);
      if (state.failNextDecode) {
        state.failNextDecode = false;
        this.onError(new Error('decoder lost its reference frames'));
        return;
      }
      this.output({ displayWidth: 640, displayHeight: 480, closed: false, close() { this.closed = true; } });
    }
    close() {}
  };
  return { Encoder, Decoder };
}

/** Reversible stand-in for the sealed media handle, plus the session-side framing call. */
const sealer = () => ({
  encryptEncodedFrame: clear => Uint8Array.from(clear, byte => byte ^ 0x5a),
  frameEncodedObjects: async (encrypted, objectId) => fixture.split(encrypted, objectId),
});
const opener = () => ({ decryptEncodedFrame: bytes => Uint8Array.from(bytes, byte => byte ^ 0x5a) });

const reassembler = fixture.reassembler;

/** A pair of endpoints joined by a transport that really moves the packets. */
async function makePair({ membershipEpoch = 3, localFrames = null } = {}) {
  const core = await loadCore();
  const win = loadPage(['call-video-session.js', 'call-video-media.js', 'call-video-call.js']);
  const { SereinVideoCall } = win;

  const state = { encoded: [], decoded: [], encoders: 0, decoders: 0, failNextDecode: false };
  const { Encoder, Decoder } = makeCodecs(state);

  const endpoints = { a: null, b: null };
  const sent = [];
  const demandsAtoB = [];

  const transportFor = who => ({
    async sendMediaPacket(packet) {
      sent.push({ who, ...packet });
      // Deliver synchronously into the other endpoint, as a real transport eventually would.
      // The relay stamps a track header naming the media kind, call and epoch, and assigns its
      // own subscriber alias — 41 here, never the publisher's 2.
      const peer = who === 'a' ? endpoints.b : endpoints.a;
      const sender = who === 'a' ? 'a' : 'b';
      peer?.receiveObject({
        kind: 'object',
        track_alias: 41,
        group_id: packet.groupId,
        object_id: packet.objectId,
        payload_b64: b64(relayedVideoObject(packet.payload, { sender }).object),
      });
    },
  });

  const handshakeFor = role => ({
    mediaReady: true,
    mediaSession(direction, mediaKind) {
      assert.equal(mediaKind, 2, 'video sessions are kind 2');
      return direction === (role === 'a' ? 0 : 1) ? sealer() : opener();
    },
  });

  const capturedFrames = [];
  const emitCapturedFrame = {};
  let captureIndex = 0;
  const captureFactory = {
    probe: () => ({ supported: true, reason: null, missing: [] }),
    createVideoCapture: async ({ onFrame }) => {
      const who = captureIndex++ === 0 ? 'a' : 'b';
      const emit = () => {
        const frame = { displayWidth: 640, displayHeight: 480, closes: 0, close() { this.closes += 1; } };
        capturedFrames.push(frame);
        onFrame(frame, { done() {} });
      };
      emitCapturedFrame[who] = emit;
      return {
        start: async () => emit(),
        stop() {},
        stats: () => ({ captured: 1, delivered: 1, droppedForBackpressure: 0, trackEnded: false }),
      };
    },
  };

  const rendered = { a: [], b: [] };
  const rendererFactoryFor = who => ({
    probe: () => ({ supported: true, reason: null, missing: [] }),
    createVideoRenderer: () => ({
      draw(frame) {
        rendered[who].push({ width: frame.displayWidth, height: frame.displayHeight });
        try { frame.close?.(); } catch { /* fake */ }
        return true;
      },
      clear() {},
      stats: () => ({ drawn: rendered[who].length }),
      close() {},
    }),
  });

  const options = who => ({
    core,
    handshake: handshakeFor(who),
    transport: transportFor(who),
    reassembler: reassembler(),
    membershipEpoch,
    initiator: who === 'a',
    callId: CALL_ID,
    localDeviceId: who === 'a' ? DEVICE_A : DEVICE_B,
    sendControl: async body => { if (who === 'a') demandsAtoB.push(body); },
    VideoEncoderCtor: Encoder,
    VideoDecoderCtor: Decoder,
    EncodedVideoChunkCtor: FakeChunk,
    captureFactory,
    onLocalFrame: who === 'a' && localFrames ? frame => localFrames.push({ width: frame.displayWidth, closes: frame.closes }) : null,
    rendererFactory: rendererFactoryFor(who),
    now: () => 1000,
  });

  endpoints.a = await SereinVideoCall.startVideoCall(options('a'));
  endpoints.b = await SereinVideoCall.startVideoCall(options('b'));
  return { core, win, endpoints, state, sent, demandsAtoB, rendered, capturedFrames, emitCapturedFrame };
}

const settle = () => new Promise(resolve => setTimeout(resolve, 5));

test('a captured frame crosses to the other endpoint and is rendered there', async () => {
  const { endpoints, state, sent, rendered } = await makePair();
  try {
    await endpoints.a.start();
    await settle();
    assert.deepEqual(state.encoded, ['key'], 'the first frame of a stream is a keyframe');
    assert.ok(sent.length >= 2, 'the frame was sealed and packetized');
    assert.equal(sent[0].wedge ?? sent[0].trackAlias, 2);
    assert.deepEqual(state.decoded, ['key'], 'the peer decoded through the real gate');
    assert.deepEqual(rendered.b, [{ width: 640, height: 480 }], 'and the frame reached the renderer');
    assert.deepEqual(rendered.a, [], 'the sender does not render its own frame');
  } finally { endpoints.a.stop(); endpoints.b.stop(); }
});

test('local preview receives the captured frame before it is released, not the decoded peer frame', async () => {
  const localFrames = [];
  const { endpoints, capturedFrames, rendered } = await makePair({ localFrames });
  try {
    await endpoints.a.start(); await settle();
    assert.deepEqual(localFrames, [{ width: 640, closes: 0 }]);
    assert.equal(capturedFrames[0].closes, 1);
    assert.equal(rendered.b.length, 1);
    assert.equal(rendered.a.length, 0);
  } finally { endpoints.a.stop(); endpoints.b.stop(); }
});

test('a decode failure on one side produces a demand the other side honours', async () => {
  const { endpoints, state, demandsAtoB, rendered, emitCapturedFrame } = await makePair();
  try {
    await endpoints.a.start();
    await settle();
    assert.equal(state.decoded.length, 1);

    // B loses its reference frames: its decoder errors, so its session asks A for a keyframe.
    state.failNextDecode = true;
    emitCapturedFrame.a(); // Capture emits again; start() intentionally stays idempotent.
    await settle();
    assert.equal(endpoints.b.stats().session.decodeFailures, 1, 'B noticed the failure');
    // B's demand goes out through the signed control sender it was given; in this harness
    // only A's sender is recorded, so read B's channel counters instead.
    assert.equal(endpoints.b.stats().channel.keyframeRequestsSent, 1);
    assert.equal(endpoints.b.stats().channel.lastKeyframeReason, 2, 'reason 2 is "after failure"');

    // A honours it: the demand arrives as the two payload bytes the hub relays.
    assert.equal(endpoints.a.receiveControl({ kind: 'keyframe_request', payload: Uint8Array.from([1, 2]) }), true);
    assert.equal(endpoints.a.stats().session.peerDemandsHonoured, 1);
    assert.equal(demandsAtoB.length, 0, 'honouring a demand never sends one back');
  } finally { endpoints.a.stop(); endpoints.b.stop(); }
});

test('the call refuses to start without a confirmed handshake or real browser support', async () => {
  const core = await loadCore();
  const win = loadPage(['call-video-session.js', 'call-video-media.js', 'call-video-call.js']);
  const base = {
    core,
    transport: { async sendMediaPacket() {} },
    reassembler: reassembler(),
    membershipEpoch: 1,
    callId: CALL_ID,
    localDeviceId: DEVICE_A,
    sendControl: async () => {},
    VideoEncoderCtor: function () {},
    VideoDecoderCtor: function () {},
    EncodedVideoChunkCtor: FakeChunk,
  };
  // The handshake gate is the first and hardest rule: media before both confirmations is a
  // protocol error, not a race to be tolerated.
  await assert.rejects(
    () => win.SereinVideoCall.startVideoCall({
      ...base,
      handshake: { mediaReady: false, mediaSession() { throw new Error('gated'); } },
      captureFactory: { probe: () => ({ supported: true }), createVideoCapture: async () => ({}) },
      rendererFactory: { probe: () => ({ supported: true }), createVideoRenderer: () => ({}) },
    }),
    /confirmations must pass/i,
  );
  // A browser that cannot capture must say so before touching a camera.
  await assert.rejects(
    () => win.SereinVideoCall.startVideoCall({
      ...base,
      handshake: { mediaReady: true, mediaSession: () => sealer() },
      captureFactory: { probe: () => ({ supported: false, reason: 'secure_context_missing_getUserMedia' }), createVideoCapture: async () => ({}) },
      rendererFactory: { probe: () => ({ supported: true }), createVideoRenderer: () => ({}) },
    }),
    /secure_context_missing_getUserMedia/,
  );
  // And one that cannot render must not start a camera it can never show.
  await assert.rejects(
    () => win.SereinVideoCall.startVideoCall({
      ...base,
      handshake: { mediaReady: true, mediaSession: () => sealer() },
      captureFactory: { probe: () => ({ supported: true }), createVideoCapture: async () => ({}) },
      rendererFactory: { probe: () => ({ supported: false, reason: 'no_2d_context' }), createVideoRenderer: () => ({}) },
    }),
    /no_2d_context/,
  );
});

test('the call module states honestly that video is still unavailable', async () => {
  const win = loadPage(['call-video-call.js']);
  const status = win.SereinVideoCall.availability();
  assert.equal(status.available, false);
  assert.equal(status.label, 'VIDEO UNAVAILABLE — PIPELINE WIRED, UNVERIFIED HARDWARE');
  assert.match(status.reason, /no camera, encoder or renderer has run on real hardware/);
  assert.equal(status.capabilities.video_capture, 'webcam_mediastreamtrackprocessor_source_only_unverified');
  assert.equal(status.capabilities.video_render, 'canvas_2d_source_only_unverified');
  assert.equal(win.SereinVideoCall.VIDEO_MEDIA_KIND, 2);
});

function makeFailureHarness({ failPeer = 0, failCapture = false, failPrepare = false } = {}) {
  const state = { renderers: [], channels: [], sessions: [], captureStops: 0, captureStarts: 0 };
  const win = loadPage(['call-video-call.js']);
  win.SereinVideoMediaChannel = { async createVideoMediaChannel() {
    const channel = { closed: false, prepare: async () => { if (failPrepare) throw new Error('authorization failed'); },
      setSending() {}, publish: async () => true, handleTrackEvent() {}, stats: () => ({}), close() { this.closed = true; } };
    state.channels.push(channel); return channel;
  } };
  win.SereinVideoSession = { async createVideoSession() {
    if (failPeer && state.channels.length === failPeer) throw new Error('peer session failed');
    const session = { closed: false, stats: () => ({ encodeQueueSize: 0 }), close() { this.closed = true; } };
    state.sessions.push(session); return session;
  } };
  const rendererFactory = { probe: () => ({ supported: true }), createVideoRenderer() {
    const renderer = { closed: false, close() { this.closed = true; }, stats: () => ({}) };
    state.renderers.push(renderer); return renderer;
  } };
  const captureFactory = { probe: () => ({ supported: true }), async createVideoCapture() {
    if (failCapture) throw new Error('capture factory failed');
    return { async start() { state.captureStarts++; }, stop() { state.captureStops++; }, stats: () => ({}) };
  } };
  const transport = { async sendMediaPacket() {} };
  const opts = {
    core: { frameVideoPayload() {} }, handshake: { mediaReady: true, mediaSession: () => ({}) },
    membershipEpoch: 1, callId: CALL_ID, localDeviceId: DEVICE_A, sendControl: async () => {},
    VideoEncoderCtor: function() {}, VideoDecoderCtor: function() {}, captureFactory, rendererFactory,
    peers: [{ id: DEVICE_B, transport, reassembler: { push() {} } },
      { id: '123e4567-e89b-42d3-a456-4266141740b3', transport, reassembler: { push() {} } }],
  };
  return { win, opts, state };
}

test('video room construction rolls back all prior peer resources when a later peer fails', async () => {
  const { win, opts, state } = makeFailureHarness({ failPeer: 2 });
  await assert.rejects(win.SereinVideoCall.startGroupVideoCall(opts), /peer session failed/);
  assert.equal(state.renderers.length, 2); assert.ok(state.renderers.every(x => x.closed));
  assert.equal(state.channels.length, 2); assert.ok(state.channels.every(x => x.closed));
  assert.equal(state.sessions.length, 1); assert.equal(state.sessions[0].closed, true);
});

test('video room construction rolls back all peer resources when capture factory fails', async () => {
  const { win, opts, state } = makeFailureHarness({ failCapture: true });
  await assert.rejects(win.SereinVideoCall.startGroupVideoCall(opts), /capture factory failed/);
  assert.ok(state.renderers.every(x => x.closed)); assert.ok(state.channels.every(x => x.closed));
  assert.ok(state.sessions.every(x => x.closed));
});

test('failed room authorization tears down all resources without opening the camera', async () => {
  const { win, opts, state } = makeFailureHarness({ failPrepare: true });
  const room = await win.SereinVideoCall.startGroupVideoCall(opts);
  await assert.rejects(room.start(), /authorization failed/);
  assert.equal(state.captureStarts, 0); assert.equal(state.captureStops, 1);
  assert.ok(state.renderers.every(x => x.closed)); assert.ok(state.channels.every(x => x.closed));
  assert.ok(state.sessions.every(x => x.closed)); assert.equal(room.stats().closed, true);
});

test('single video setup rolls back its renderer when link creation fails', async () => {
  const { win, opts, state } = makeFailureHarness({ failPeer: 1 });
  await assert.rejects(win.SereinVideoCall.startVideoCall({ ...opts, ...opts.peers[0], initiator: true,
    peerDeviceId: DEVICE_B }), /peer session failed/);
  assert.equal(state.renderers[0].closed, true); assert.equal(state.channels[0].closed, true);
});

test('startVideoCall forwards requestKeyframe through createPeerLink and stops after close', async () => {
  const reasons = [];
  const win = loadPage(['call-video-call.js']);
  win.SereinVideoMediaChannel = { async createVideoMediaChannel() {
    return {
      prepare: async () => true,
      setSending() {},
      publish: async () => true,
      handleTrackEvent() {},
      requestKeyframe: async reason => { reasons.push(reason); return true; },
      stats: () => ({}),
      close() {},
    };
  } };
  win.SereinVideoSession = { async createVideoSession() {
    return { stats: () => ({ encodeQueueSize: 0 }), close() {} };
  } };
  const rendererFactory = { probe: () => ({ supported: true }), createVideoRenderer: () => ({ close() {}, stats: () => ({}) }) };
  const captureFactory = { probe: () => ({ supported: true }), async createVideoCapture() {
    return { async start() {}, stop() {}, stats: () => ({}) };
  } };
  const call = await win.SereinVideoCall.startVideoCall({
    core: { frameVideoPayload() {} },
    handshake: { mediaReady: true, mediaSession: () => ({}) },
    transport: { async sendMediaPacket() {} },
    reassembler: { push() {} },
    membershipEpoch: 1, callId: CALL_ID, localDeviceId: DEVICE_A, peerDeviceId: DEVICE_B,
    initiator: true, sendControl: async () => {},
    VideoEncoderCtor: function() {}, VideoDecoderCtor: function() {},
    captureFactory, rendererFactory,
  });
  assert.equal(await call.requestKeyframe(2), true);
  assert.deepEqual(reasons, [2]);
  call.stop();
  assert.equal(await call.requestKeyframe(2), false);
  assert.deepEqual(reasons, [2]);
});
