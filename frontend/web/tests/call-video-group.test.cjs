'use strict';
// 0.5.85-dev — a video room: one camera, N-1 peers.
//
// This is the media half of "add person" in a live call. The camera and codecs are fakes, but the
// framing, sealing, packet transport, receive gate and demand path are the real modules and the
// real WASM core, exactly as in the 1:1 loopback test.
//
// What these tests pin:
//   * one capture really fans out, and each peer's encoder gets its own copy of the frame;
//   * a peer that fails does not take the room down with it;
//   * a peer whose encoder is behind is skipped for that frame, and it is counted, per peer;
//   * a room refuses duplicate ids, too many peers, and peers with no transport;
//   * frames are closed on every path, including the ones nobody took.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const root = path.resolve(__dirname, '../../..');
const read = name => fs.readFileSync(path.join(root, `frontend/web/${name}`), 'utf8');

function loadCore() {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const sandbox = {
    window: {}, crypto: webcrypto,
    document: { currentScript: { src: 'https://serein.test/core-bridge.js' } },
    location: { href: 'https://serein.test/core-bridge.js', origin: 'https://serein.test' },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL, performance, console,
  };
  vm.runInNewContext(read('core-bridge.js'), sandbox, { filename: 'core-bridge.js' });
  return sandbox.window.SereinCore;
}

function loadPage(modules) {
  const win = { performance, atob: value => Buffer.from(value, 'base64').toString('binary') };
  const sandbox = {
    window: win, Uint8Array, DataView, ArrayBuffer, Object, JSON, Promise, Error, TypeError,
    RangeError, Date, Math, BigInt, Number, Array, performance, atob: win.atob,
  };
  for (const name of modules) vm.runInNewContext(read(name), sandbox, { filename: name });
  return win;
}

class FakeChunk {
  constructor({ type, timestamp, data }) { this.type = type; this.timestamp = timestamp; this.data = data; this.byteLength = data.byteLength; }
  copyTo(target) { target.set(this.data); }
}

function makeCodecs(state) {
  let encoderIndex = 0;
  const Encoder = class {
    static async isConfigSupported(config) { return { supported: true, config }; }
    constructor({ output }) { this.output = output; this.index = encoderIndex++; }
    get encodeQueueSize() { return state.encoderQueueSize; }
    configure() {}
    encode(frame, options = {}) {
      if (state.failEncode || (typeof state.failEncoderIndex === 'number' && this.index === state.failEncoderIndex)) {
        throw new Error('encoder refused the frame');
      }
      const type = options.keyFrame ? 'key' : 'delta';
      state.encoded.push(type);
      Promise.resolve().then(() => {
        const data = Uint8Array.from([type === 'key' ? 1 : 2, 7, 7]);
        this.output({ type, byteLength: data.byteLength, copyTo: target => target.set(data) }, { type });
      });
    }
    close() {}
  };
  const Decoder = class {
    static async isConfigSupported(config) { return { supported: true, config }; }
    constructor({ output }) { this.output = output; }
    configure() {}
    decode(chunk) {
      state.decoded.push(chunk.type);
      this.output({ displayWidth: 640, displayHeight: 480, close() {} });
    }
    close() {}
  };
  return { Encoder, Decoder };
}

/// The session-side framing call the channel requires: packetize, then name the track. Two
/// objects per frame, so reassembly is genuinely exercised.
const sealer = () => ({
  encryptEncodedFrame: clear => Uint8Array.from(clear, byte => byte ^ 0x5a),
  frameEncodedObjects: async (encrypted, objectId) => {
    const half = Math.ceil(encrypted.length / 2);
    return [
      { objectId, payload: encrypted.slice(0, half) },
      { objectId: objectId + 1, payload: encrypted.slice(half) },
    ];
  },
});
const opener = () => ({ decryptEncodedFrame: bytes => Uint8Array.from(bytes, byte => byte ^ 0x5a) });

const reassembler = () => {
  const pending = new Map();
  return {
    push({ objectId, payload }) {
      const first = Math.floor((objectId - 1) / 2);
      const parts = pending.get(first) || [];
      parts.push(Uint8Array.from(payload));
      pending.set(first, parts);
      if (parts.length < 2) return null;
      pending.delete(first);
      const merged = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
      let offset = 0;
      for (const part of parts) { merged.set(part, offset); offset += part.length; }
      return merged;
    },
    close() { pending.clear(); },
  };
};

/** A frame that records how many times it was cloned and closed — the leak check. */
function makeFrame() {
  const frame = {
    displayWidth: 640,
    displayHeight: 480,
    closes: 0,
    clones: 0,
    close() { this.closes += 1; },
    clone() {
      frame.clones += 1;
      return makeFrame();
    },
  };
  return frame;
}

function captureFactory(frames) {
  return {
    probe: () => ({ supported: true, reason: null, missing: [] }),
    createVideoCapture: async ({ onFrame }) => ({
      start: async () => {
        for (const frame of frames) onFrame(frame, { done() {} });
        return true;
      },
      stop() {},
      stats: () => ({ captured: frames.length, delivered: frames.length, droppedForBackpressure: 0, trackEnded: false }),
    }),
  };
}

function rendererFactory(sink) {
  return {
    probe: () => ({ supported: true, reason: null, missing: [] }),
    createVideoRenderer: () => ({
      draw(frame) {
        sink.push({ width: frame.displayWidth, height: frame.displayHeight });
        try { frame.close?.(); } catch { /* fake */ }
        return true;
      },
      clear() {},
      stats: () => ({ drawn: sink.length }),
      close() {},
    }),
  };
}

const CALL_ID = '123e4567-e89b-42d3-a456-426614174000';
/// Distinct publishing devices: the public track header on every object names its sender.
const ROOM_DEVICE = '123e4567-e89b-42d3-a456-4266141740a0';
const PEER_DEVICE_A = '123e4567-e89b-42d3-a456-4266141740a1';
const PEER_DEVICE_B = '123e4567-e89b-42d3-a456-4266141740a2';
const ROOM_SENDERS = {
  room: '123e4567-e89b-42d3-a456-42661417400a',
  b: '123e4567-e89b-42d3-a456-42661417400b',
  c: '123e4567-e89b-42d3-a456-42661417400c',
  d: '123e4567-e89b-42d3-a456-42661417400d',
};
const b64 = bytes => Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/**
 * One delivered video object: the relay's 46-byte `SRMO` track header, then the sealed fragment.
 *
 * The relay stamps its own subscriber alias (91 here) and each peer's stream is attributed by
 * the call identity and media kind in the header — the publisher's alias never arrives.
 */
function relayedRoomObject(fragment, { sender, mediaKind = 2, callId = CALL_ID, epoch = 5 } = {}) {
  const hex = value => value.replace(/-/g, '').match(/../g).map(pair => parseInt(pair, 16));
  const header = new Uint8Array(46);
  header.set([0x53, 0x52, 0x4d, 0x4f, 1, mediaKind], 0);
  header.set(hex(callId), 6);
  new DataView(header.buffer).setBigUint64(22, BigInt(epoch), false);
  header.set(hex(ROOM_SENDERS[sender] || sender), 30);
  const object = new Uint8Array(header.length + fragment.length);
  object.set(header, 0);
  object.set(fragment, header.length);
  return object;
}

/**
 * One caller room with N peers. Each peer is a real endpoint (its own session, channel and
 * receive gate) joined to the room through a transport that moves the real packets.
 */
async function makeRoom({ peerCount = 2, encoderQueueSize = 0, failEncode = false, failEncoderIndex = null, frames = 1 } = {}) {
  const core = await loadCore();
  const win = loadPage(['call-video-session.js', 'call-video-media.js', 'call-video-call.js']);
  const { SereinVideoCall } = win;

  const ids = ['b', 'c', 'd'].slice(0, peerCount);
  const peerState = { encoded: [], decoded: [], encoderQueueSize: 0, failEncode: false };
  const peerCodecs = makeCodecs(peerState);
  const state = { encoded: [], decoded: [], encoderQueueSize, failEncode, failEncoderIndex };
  const { Encoder, Decoder } = makeCodecs(state);

  const peerEndpoints = {};
  const peerRendered = {};
  const sent = [];

  const roomHandshake = {
    mediaReady: true,
    mediaSession(direction, mediaKind) {
      assert.equal(mediaKind, 2, 'video sessions are kind 2');
      return direction === 0 ? sealer() : opener();
    },
  };

  const peerHandshake = {
    mediaReady: true,
    mediaSession(direction, mediaKind) {
      assert.equal(mediaKind, 2, 'video sessions are kind 2');
      return direction === 1 ? sealer() : opener();
    },
  };

  const roomTransportFor = id => ({
    async sendMediaPacket(packet) {
      sent.push({ id, ...packet });
      peerEndpoints[id]?.receiveObject({
        kind: 'object',
        track_alias: 91,
        group_id: packet.groupId,
        object_id: packet.objectId,
        payload_b64: b64(relayedRoomObject(packet.payload, { sender: 'room' })),
      });
    },
  });

  const peerTransportFor = id => ({
    async sendMediaPacket(packet) {
      room.receiveObject(id, {
        kind: 'object',
        track_alias: 91,
        group_id: packet.groupId,
        object_id: packet.objectId,
        payload_b64: b64(relayedRoomObject(packet.payload, { sender: id })),
      });
    },
  });

  // Peer endpoints first, so the room has somewhere to deliver into.
  for (const id of ids) {
    peerRendered[id] = [];
    peerEndpoints[id] = await SereinVideoCall.startVideoCall({
      core,
      handshake: peerHandshake,
      transport: peerTransportFor(id),
      reassembler: reassembler(),
      membershipEpoch: 5,
      initiator: false,
      callId: CALL_ID,
      localDeviceId: id === ids[0] ? PEER_DEVICE_A : PEER_DEVICE_B,
      sendControl: async () => {},
      VideoEncoderCtor: peerCodecs.Encoder,
      VideoDecoderCtor: peerCodecs.Decoder,
      EncodedVideoChunkCtor: FakeChunk,
      captureFactory: captureFactory([]),
      rendererFactory: rendererFactory(peerRendered[id]),
      now: () => 1000,
    });
  }

  const capturedFrames = Array.from({ length: frames }, () => makeFrame());
  const peers = ids.map((id, index) => ({
    id,
    // Each link publishes under its own sender identity, as two real devices would.
    localDeviceId: index === 0 ? PEER_DEVICE_A : PEER_DEVICE_B,
    peerDeviceId: ROOM_SENDERS[id],
    transport: roomTransportFor(id),
    reassembler: reassembler(),
    mount: null,
  }));

  let room = null;
  const create = SereinVideoCall.startGroupVideoCall({
    core,
    handshake: roomHandshake,
    peers,
    membershipEpoch: 5,
    callId: CALL_ID,
    localDeviceId: ROOM_DEVICE,
    sendControl: async () => {},
    VideoEncoderCtor: Encoder,
    VideoDecoderCtor: Decoder,
    EncodedVideoChunkCtor: FakeChunk,
    captureFactory: captureFactory(capturedFrames),
    rendererFactory: rendererFactory([]),
    now: () => 1000,
  });
  room = await create;

  return { core, win, SereinVideoCall, room, peerEndpoints, peerRendered, state, sent, capturedFrames, ids, peers };
}

const settle = () => new Promise(resolve => setTimeout(resolve, 5));

test('one camera fans out to every peer and each peer decodes the frame', async () => {
  const { room, peerRendered, state, sent, capturedFrames } = await makeRoom({ peerCount: 2 });
  try {
    await room.start();
    await settle();

    assert.equal(state.encoded.length, 2, 'each peer encoded its own copy');
    assert.deepEqual(state.encoded, ['key', 'key'], 'both copies are keyframes');
    assert.ok(sent.length >= 4, 'each peer received its own packet pair');
    assert.deepEqual(peerRendered.b, [{ width: 640, height: 480 }]);
    assert.deepEqual(peerRendered.c, [{ width: 640, height: 480 }]);

    const stats = room.stats();
    assert.deepEqual([...stats.peerIds], ['b', 'c']);
    assert.equal(stats.peerCount, 2);
    assert.equal(stats.totals.encoded, 2);
    assert.equal(stats.totals.failedPeers, 0);
    assert.equal(capturedFrames[0].clones, 0, 'WebCodecs clones internally, so the caller must not clone');
    assert.equal(capturedFrames[0].closes, 1, 'the caller releases the original frame');
  } finally {
    room.stop();
  }
});

test('a peer whose encoder fails is isolated and the rest of the room keeps running', async () => {
  const { room, peerRendered, state } = await makeRoom({ peerCount: 2, failEncoderIndex: 0 });
  try {
    await room.start();
    await settle();
    const stats = room.stats();
    assert.equal(stats.totals.failedPeers, 1, 'only the failing peer is marked failed');
    assert.equal(stats.totals.encoded, 1, 'the healthy peer still encodes');
    assert.equal(stats.peers.find(peer => peer.id === 'b').failed, true);
    assert.match(stats.peers.find(peer => peer.id === 'b').lastError, /encoder refused/);
    assert.equal(stats.peers.find(peer => peer.id === 'c').failed, false);
    assert.deepEqual(peerRendered.c, [{ width: 640, height: 480 }], 'the healthy peer still renders');
    assert.deepEqual(state.encoded, ['key'], 'only the healthy peer encoded');
  } finally {
    room.stop();
  }
});

test('a peer whose encoder is behind is skipped for that frame and counted', async () => {
  // The first frame is always accepted: the encoder does not exist until the first encode, so
  // there is nothing queued yet. The second frame is the one that finds the queue full.
  const { room, state, capturedFrames } = await makeRoom({ peerCount: 2, encoderQueueSize: 2, frames: 2 });
  try {
    await room.start();
    await settle();
    const stats = room.stats();
    assert.deepEqual(state.encoded, ['key', 'key'], 'only the first frame reached the encoders');
    assert.equal(stats.totals.droppedForEncoder, 2, 'the second frame was dropped for both peers');
    assert.ok(stats.peers.every(peer => peer.droppedForEncoder === 1));
    assert.ok(capturedFrames[1].closes >= 1, 'a frame nobody took is still closed');
  } finally {
    room.stop();
  }
});

test('a room refuses duplicates, too many peers, and a peer with no transport', async () => {
  const { SereinVideoCall, core, peers } = await makeRoom({ peerCount: 1 });
  const base = {
    core,
    handshake: { mediaReady: true, mediaSession: () => sealer() },
    membershipEpoch: 5,
    callId: CALL_ID,
    sendControl: async () => {},
    VideoEncoderCtor: function () {},
    VideoDecoderCtor: function () {},
  };
  await assert.rejects(
    () => SereinVideoCall.startGroupVideoCall({ ...base, peers: [peers[0], peers[0]] }),
    /was added twice/
  );
  await assert.rejects(
    () => SereinVideoCall.startGroupVideoCall({ ...base, peers: [] }),
    /at least one peer/
  );
  await assert.rejects(
    () => SereinVideoCall.startGroupVideoCall({
      ...base,
      peers: Array.from({ length: SereinVideoCall.MAX_ROOM_PEERS + 1 }, (_, index) => ({
        id: `p${index}`, transport: { sendMediaPacket() {} }, reassembler: { push() {} },
      })),
    }),
    /limited to 8 peers/
  );
  await assert.rejects(
    () => SereinVideoCall.startGroupVideoCall({ ...base, peers: [{ id: 'x', reassembler: { push() {} } }] }),
    /no media transport/
  );
  await assert.rejects(
    () => SereinVideoCall.startGroupVideoCall({
      ...base,
      handshake: { mediaReady: false, mediaSession: () => searer() },
      peers: [peers[0]],
    }),
    /key confirmations must pass/
  );

  function searer() { return sealer(); }
});

test('stopping a room closes every peer link and the camera', async () => {
  const { room, peerRendered } = await makeRoom({ peerCount: 2 });
  await room.start();
  await settle();
  assert.equal(room.stats().closed, false);
  room.stop();
  const stats = room.stats();
  assert.equal(stats.closed, true);
  assert.equal(room.receiveObject('b', { kind: 'object' }), false, 'a closed room accepts nothing');
  assert.equal(room.receiveControl('b', { kind: 'keyframe_request' }), false);
  assert.equal(room.receiveObject('nobody', { kind: 'object' }), false);
  assert.equal(peerRendered.b.length, 1, 'the peer that already drew keeps its frame');
  room.stop();
});

test('the room keeps its capability honest', async () => {
  const { SereinVideoCall } = await makeRoom({ peerCount: 1 });
  const availability = SereinVideoCall.availability();
  assert.equal(availability.available, false);
  assert.equal(availability.label, 'VIDEO UNAVAILABLE — PIPELINE WIRED, UNVERIFIED HARDWARE');
  assert.equal(SereinVideoCall.MAX_ROOM_PEERS, 8);
  assert.equal(SereinVideoCall.MAX_IN_FLIGHT_ENCODES, 2);
  assert.equal(typeof SereinVideoCall.startGroupVideoCall, 'function');
});

test('a frame is released even when the only encoder throws', async () => {
  // Regression: the original frame used to leak when the first candidate encoder failed, because
  // ownership was marked as transferred before the encode call instead of after it.
  const { room, capturedFrames } = await makeRoom({ peerCount: 1, failEncode: true });
  try {
    await room.start();
    await settle();
    assert.equal(room.stats().totals.failedPeers, 1);
    assert.equal(capturedFrames[0].closes, 1, 'the refused frame was closed exactly once');
  } finally {
    room.stop();
  }
});

test('a peer id the room does not know is refused, so inbound cannot be steered', async () => {
  const { room } = await makeRoom({ peerCount: 2 });
  try {
    await room.start();
    await settle();
    assert.equal(room.receiveObject('mallory', { kind: 'object' }), false);
    assert.equal(room.receiveControl('mallory', { kind: 'keyframe_request' }), false);
    assert.equal(room.receiveObject('__proto__', { kind: 'object' }), false);
    assert.equal(room.receiveControl('constructor', { kind: 'keyframe_request' }), false);
  } finally {
    room.stop();
  }
});
