'use strict';
// The web video media channel, wired end to end through the real WASM gate:
// encode → seal → packetize → reassemble → open → gate → decode.
//
// The codecs are fakes (Node has no WebCodecs) and the sealer is a reversible stand-in
// (a real call uses the two-layer media handle), but the framing, the receive gate and
// the packet accounting are the shared core, loaded from the same bundle the browser
// loads.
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

function loadModule(name) {
  const script = fs.readFileSync(path.join(root, `frontend/web/${name}`), 'utf8');
  const atob = value => Buffer.from(value, 'base64').toString('binary');
  // The module binds `window` as its global, so everything it reaches for must live on
  // that object as well as in the sandbox.
  const win = { atob, performance };
  const sandbox = {
    window: win, Uint8Array, DataView, ArrayBuffer, Object, JSON, Promise, Error, TypeError,
    RangeError, Date, Math, BigInt, Number, Array, atob, performance,
  };
  vm.runInNewContext(script, sandbox, { filename: name });
  return win;
}

class FakeChunk {
  constructor({ type, timestamp, data }) {
    this.type = type;
    this.timestamp = timestamp;
    this.data = data;
    this.byteLength = data.byteLength;
  }
  copyTo(target) { target.set(this.data); }
}

function makeEncoderFactory(state) {
  return class FakeVideoEncoder {
    static async isConfigSupported(config) { return { supported: true, config }; }
    constructor({ output }) { this.output = output; }
    configure(config) { this.config = config; }
    encode(frame, options = {}) {
      const type = options.keyFrame ? 'key' : 'delta';
      state.encoded.push(type);
      const data = Uint8Array.from([type === 'key' ? 1 : 2, 3, 4]);
      this.output({ type, byteLength: data.byteLength, copyTo: target => target.set(data) }, { type });
    }
    close() {}
  };
}

function makeDecoderFactory(state) {
  return class FakeVideoDecoder {
    static async isConfigSupported(config) { return { supported: true, config }; }
    constructor({ output, error }) { this.output = output; this.onError = error; }
    configure() { this.configured = true; }
    decode(chunk) {
      state.decoded.push(chunk.type);
      if (state.failNextDecode) {
        state.failNextDecode = false;
        this.onError(new Error('decode failed'));
        return;
      }
      this.output({ timestamp: chunk.timestamp });
    }
    close() {}
  };
}

/** Reversible stand-in for the two-layer media handle; records the plaintext it saw. */
function makeSealer() {
  const clearTexts = [], frameMetadata = [];
  return {
    clearTexts, frameMetadata,
    encryptEncodedFrame(clear) {
      clearTexts.push(Uint8Array.from(clear));
      return Uint8Array.from(clear, byte => byte ^ 0x5a);
    },
    /**
     * The session-side framing call the channel now requires. It packetizes and stamps the public
     * track header, exactly as the shared core does, so the payload measured here is the object
     * the relay authorizes.
     */
    async frameEncodedObjects(encrypted, nextObjectId, metadata) {
      frameMetadata.push(metadata);
      // Two packets per frame, so reassembly is genuinely exercised.
      const half = Math.ceil(encrypted.length / 2);
      return [
        { objectId: nextObjectId, payload: encrypted.slice(0, half) },
        { objectId: nextObjectId + 1, payload: encrypted.slice(half) },
      ];
    },
  };
}

function makeOpener() {
  return { decryptEncodedFrame(ciphertext) { return Uint8Array.from(ciphertext, byte => byte ^ 0x5a); } };
}

/** Reassembler stand-in mirroring the shared one: null until the last fragment. */
function makeReassembler() {
  const pending = new Map();
  return {
    push({ objectId, payload }) {
      const first = objectId % 2 === 0 ? objectId : objectId - 1;
      const entry = pending.get(first) || [];
      entry.push(Uint8Array.from(payload));
      pending.set(first, entry);
      if (entry.length < 2) return null;
      pending.delete(first);
      const merged = new Uint8Array(entry.reduce((sum, part) => sum + part.length, 0));
      let offset = 0;
      for (const part of entry) { merged.set(part, offset); offset += part.length; }
      return merged;
    },
    close() { pending.clear(); },
  };
}

const CALL_ID = '123e4567-e89b-42d3-a456-426614174000';
/// The publishing device, which the public track header must name.
const DEVICE_ID = '123e4567-e89b-42d3-a456-426614174001';

/**
 * A delivered object exactly as the relay stamps it: the 46-byte `SRMO` track header followed
 * by one sealed fragment. The alias is the relay's own (9 here) — never the publisher's 2 — so
 * a channel that trusted the alias would drop this object.
 */
function relayedObject(fragment, { mediaKind = 2, callId = CALL_ID, epoch = 7, alias = 9 } = {}) {
  const hex = value => value.replace(/-/g, '').match(/../g).map(pair => parseInt(pair, 16));
  const header = new Uint8Array(46);
  header.set([0x53, 0x52, 0x4d, 0x4f, 1, mediaKind], 0);
  header.set(hex(callId), 6);
  new DataView(header.buffer).setBigUint64(22, BigInt(epoch), false);
  header.set(hex('123e4567-e89b-42d3-a456-426614174002'), 30);
  const object = new Uint8Array(header.length + fragment.length);
  object.set(header, 0);
  object.set(fragment, header.length);
  return { object, alias };
}

const b64 = bytes => Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function setup({ decoderFails = false } = {}) {
  const core = await loadCore();
  const sessionModule = loadModule('call-video-session.js').SereinVideoSession;
  const channelModule = loadModule('call-video-media.js').SereinVideoMediaChannel;
  const state = { encoded: [], decoded: [], failNextDecode: decoderFails };
  const frames = [];
  const keyframeControls = [];
  const sent = [];
  const sealer = makeSealer();
  let session = null;
  const channel = await channelModule.createVideoMediaChannel({
    core,
    // The session is created just below; the channel only needs to be able to hand it
    // frames, never to own it.
    // Late-bound proxy: the channel may only be built before the session exists, but it
    // must reach every part of it the channel is allowed to use.
    session: {
      receive: bytes => session.receive(bytes),
      acceptKeyframeDemand: reason => session.acceptKeyframeDemand(reason),
      stats: () => session.stats(),
    },
    transport: { async sendMediaPacket(packet) { sent.push(packet); } },
    seal: sealer,
    open: makeOpener(),
    reassembler: makeReassembler(),
    membershipEpoch: 7,
    callId: CALL_ID,
    localDeviceId: DEVICE_ID,
    sendControl: async body => { keyframeControls.push(body); },
    nextObjectId: 2,
    now: () => 10,
  });
  session = await sessionModule.createVideoSession({
    core,
    sendFrame: framed => channel.publish(framed),
    onFrame: frame => frames.push(frame),
    onKeyframeRequest: reason => channel.requestKeyframe(reason),
    VideoEncoderCtor: makeEncoderFactory(state),
    VideoDecoderCtor: makeDecoderFactory(state),
    EncodedVideoChunkCtor: FakeChunk,
    now: () => 10,
  });
  return { core, channel, channelModule, session, state, frames, keyframeControls, sent, sealer };
}

/** Seal one framed video frame exactly the way a peer's sender would. */
function sealForWire(sealer, framed, { objectId = 2, timestamp = 0n, duration = 66_666, version = 1 } = {}) {
  const clear = new Uint8Array(13 + framed.length);
  const view = new DataView(clear.buffer);
  view.setBigUint64(0, timestamp, false);
  view.setUint32(8, duration, false);
  clear[12] = version;
  clear.set(framed, 13);
  const encrypted = sealer.encryptEncodedFrame(clear), half = Math.ceil(encrypted.length / 2);
  return [
    { objectId, payload: encrypted.slice(0, half) },
    { objectId: objectId + 1, payload: encrypted.slice(half) },
  ];
}

function post(channel, packets, { alias = 9, groupId = 7, mediaKind = 2, callId = CALL_ID } = {}) {
  return Promise.all(packets.map(packet => {
    const { object } = relayedObject(packet.payload, { mediaKind, callId, epoch: groupId, alias });
    return channel.receiveObject({
      kind: 'object', track_alias: alias, group_id: groupId,
      object_id: packet.objectId, payload_b64: b64(object),
    });
  }));
}

const frameBytes = (core, { keyframe, payload = [9, 9, 9] }) =>
  core.encodeVideoFrame(Uint8Array.from(payload), { keyframe, profile: 1 });

test('an encoded frame is sealed, packetized and published on the video track', async () => {
  const { session, sealer, sent } = await setup();
  try {
    assert.equal(session.encodeFrame({ close() {} }), true, 'the first frame is a keyframe');
    // Framing is asynchronous now (packetize, then stamp the public track header), so the
    // assertion waits for the transport rather than for a fixed number of ticks.
    for (let tick = 0; tick < 200 && sent.length < 1; tick += 1)
      await new Promise(resolve => setImmediate(resolve));
    // The sealer saw the clear header: timestamp(8) | duration(4) | version(1).
    assert.equal(sealer.clearTexts.length, 1);
    const clear = sealer.clearTexts[0];
    assert.equal(clear[12], 1, 'clear header version');
    assert.equal(clear[13], 1, 'framed version');
    assert.equal(clear[14], 1, 'profile');
    assert.ok(sealer.frameMetadata.length >= 1, 'the session framed the sealed bytes itself');
    assert.equal(sealer.frameMetadata[0].callId.length, 16, 'framing names the call');
    assert.equal(sealer.frameMetadata[0].senderDeviceId.length, 16, 'framing names this device');
    assert.ok(sent.length >= 1, 'the frame reached the transport');
    for (const packet of sent) {
      assert.equal(packet.trackAlias, 2, 'video uses alias 2, never the audio alias 1');
      assert.equal(packet.groupId, 7, 'the group is the membership epoch');
      assert.ok(packet.objectId >= 2);
      assert.ok(packet.payload.length > 0);
    }
  } finally { await session.close?.(); }
});

test('an inbound frame reaches the decoder only after the shared gate accepts it', async () => {
  const { core, channel, state, frames, sealer } = await setup();
  try {
    const delta = await frameBytes(core, { keyframe: false });
    const key = await frameBytes(core, { keyframe: true });

    await post(channel, sealForWire(sealer, delta, { objectId: 2 }));
    assert.equal(state.decoded.length, 0, 'a delta before a keyframe must never be decoded');
    assert.equal(frames.length, 0);

    await post(channel, sealForWire(sealer, key, { objectId: 4 }));
    assert.deepEqual(state.decoded, ['key']);
    assert.equal(frames.length, 1);
    assert.equal(channel.stats().opened, 2, 'one completed object per frame, both opened');
  } finally { channel.close(); }
});

test('a decode failure asks the peer for a keyframe over signed control', async () => {
  const { core, channel, session, keyframeControls, state } = await setup({ decoderFails: true });
  try {
    session.receive(await frameBytes(core, { keyframe: true }));
    assert.equal(state.failNextDecode, false);
    assert.equal(keyframeControls.length, 1);
    assert.deepEqual({ ...keyframeControls[0] }, { profile: 1, reason: 2 }, 'reason 2 is "after failure"');
    assert.equal(channel.stats().keyframeRequestsSent, 1);
    assert.equal(channel.stats().lastKeyframeReason, 2);

    // A manual request is a distinct reason on the same wire message.
    await channel.requestKeyframe('manual');
    assert.deepEqual({ ...keyframeControls[1] }, { profile: 1, reason: 4 });
  } finally { channel.close(); }
});

test('objects from another track or epoch are ignored, and a bad header is refused', async () => {
  const { core, channel, state, sealer } = await setup();
  try {
    const key = await frameBytes(core, { keyframe: true });
    const packets = sealForWire(sealer, key, { objectId: 2 });
    const audioObject = relayedObject(packets[0].payload, { mediaKind: 1 }).object;
    const foreignCall = relayedObject(packets[0].payload, { callId: '123e4567-e89b-42d3-a456-4266141740ff' }).object;
    const payload = b64(packets[0].payload);

    assert.equal(await channel.receiveObject({ kind: 'object', track_alias: 9, group_id: 7, object_id: 2, payload_b64: b64(audioObject) }), false,
      'an audio object declaring this call is still not video');
    assert.equal(await channel.receiveObject({ kind: 'object', track_alias: 9, group_id: 7, object_id: 2, payload_b64: b64(foreignCall) }), false,
      'another call\'s video object is refused');
    assert.equal(await channel.receiveObject({ kind: 'object', track_alias: 9, group_id: 6, object_id: 2, payload_b64: b64(relayedObject(packets[0].payload, { epoch: 6 }).object) }), false,
      'other epoch');
    assert.equal(await channel.receiveObject({ kind: 'control', track_alias: 9, group_id: 7, object_id: 2, payload_b64: payload }), false);
    assert.equal(await channel.receiveObject({ kind: 'object', track_alias: 9, group_id: 7, object_id: -1, payload_b64: payload }), false);
    assert.equal(await channel.receiveObject(null), false);
    await assert.rejects(channel.receiveObject({ kind: 'object', track_alias: 9, group_id: 7, object_id: 2, payload_b64: payload }),
      /header|media object/i, 'an object with no declared track is refused, not guessed at');
    assert.equal(channel.stats().refused, 2, 'the audio object and the foreign call\'s object are counted as refused');
    assert.equal(channel.stats().opened, 0, 'nothing was opened, so nothing reached the decoder');
    assert.equal(state.decoded.length, 0);

    // A frame whose clear header names an unknown version opens but is refused.
    const refusedBefore = channel.stats().refused;
    await post(channel, sealForWire(sealer, key, { objectId: 8, version: 9 }));
    assert.equal(channel.stats().refused, refusedBefore + 1, 'the reassembled frame with a bad header is refused');
    assert.equal(state.decoded.length, 0, 'and nothing reached the decoder');
  } finally { channel.close(); }
});

test('a fragmented frame is not opened until its last fragment arrives', async () => {
  const { core, channel, state, sealer } = await setup();
  try {
    const key = await frameBytes(core, { keyframe: true });
    const packets = sealForWire(sealer, key, { objectId: 2 });
    const first = relayedObject(packets[0].payload).object, second = relayedObject(packets[1].payload).object;
    await channel.receiveObject({ kind: 'object', track_alias: 9, group_id: 7, object_id: 2, payload_b64: b64(first) });
    assert.equal(state.decoded.length, 0, 'half a frame must not be decoded');
    assert.equal(channel.stats().fragmentsIgnored, 1);
    assert.equal(channel.stats().opened, 0);
    await channel.receiveObject({ kind: 'object', track_alias: 9, group_id: 7, object_id: 3, payload_b64: b64(second) });
    assert.deepEqual(state.decoded, ['key']);
    assert.equal(channel.stats().opened, 1);
  } finally { channel.close(); }
});

test('the channel refuses unbounded frames and refuses to work once closed', async () => {
  const { channel } = await setup();
  assert.throws(() => channel.publish(Uint8Array.from([1, 1, 1])), /framed envelope/i);
  assert.throws(() => channel.publish(Uint8Array.from([1, 1, 1, 1]), { durationUs: 999_999 }), /duration/i);
  await assert.rejects(() => channel.requestKeyframe(9), /reason/i);
  await assert.rejects(() => channel.requestKeyframe(0), /reason/i);
  channel.close();
  assert.throws(() => channel.publish(Uint8Array.from([1, 1, 1, 1])), /closed/i);
  await assert.rejects(() => channel.receiveObject({ kind: 'object' }), /closed/i);
});

test('the channel states plainly that video is still unavailable', () => {
  const { SereinVideoMediaChannel } = loadModule('call-video-media.js');
  const status = SereinVideoMediaChannel.availability();
  assert.equal(status.available, false);
  assert.equal(status.label, 'VIDEO UNAVAILABLE — SEALED WIRING ONLY');
  assert.equal(status.capabilities.video_media_transport, 'sealed_media_object_wiring_source_only_unverified');
  assert.equal(status.capabilities.video_keyframe_request,
    'signed_control_kind_12_validated_at_every_hop_and_honoured_by_a_local_rekey');
  assert.equal(SereinVideoMediaChannel.VIDEO_TRACK_ALIAS, 2);
  assert.equal(SereinVideoMediaChannel.CLEAR_HEADER_BYTES, 13);
  assert.equal(SereinVideoMediaChannel.REASONS.after_failure, 2);
});

test('a peer keyframe demand makes the next encoded frame a keyframe and is never echoed', async () => {
  const { channel, session, state, keyframeControls, sent } = await setup();
  try {
    assert.equal(session.stats().peerDemandsHonoured, 0);
    // A demand arrives as the two payload bytes the hub relays.
    assert.equal(channel.receiveControl({ kind: 'keyframe_request', payload: Uint8Array.from([1, 2]) }), true);
    assert.equal(session.stats().peerDemandsHonoured, 1);
    assert.equal(session.stats().lastPeerDemand, 2);
    assert.equal(channel.stats().demandsHonoured, 1);
    assert.equal(channel.stats().lastDemandReason, 2);

    // Honouring a demand must not send one: that would be a request loop between two
    // recovering endpoints.
    assert.equal(keyframeControls.length, 0, 'a peer demand is never answered with a demand');

    // The next frame we encode is a keyframe, without any local request having happened.
    assert.equal(session.encodeFrame({ close() {} }), true);
    assert.deepEqual(state.encoded, ['key']);
    // Publication is chained; let it run before inspecting the transport.
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.equal(sent.length >= 1, true, 'the honoured keyframe is actually published');
    assert.equal(channel.stats().keyframeRequestsSent, 0);
  } finally { await session.close?.(); }
});

test('a malformed or foreign control is refused rather than honoured', async () => {
  const { channel, session } = await setup();
  try {
    for (const control of [
      null,
      { kind: 'media_ready', payload: Uint8Array.from([1, 2]) },
      { kind: 'keyframe_request', payload: Uint8Array.from([1]) },
      { kind: 'keyframe_request', payload: Uint8Array.from([1, 2, 3]) },
      { kind: 'keyframe_request', payload: Uint8Array.from([2, 2]) },
      { kind: 'keyframe_request', payload: Uint8Array.from([1, 0]) },
      { kind: 'keyframe_request', payload: Uint8Array.from([1, 9]) },
      { kind: 'keyframe_request', payload: 'not-bytes' },
    ]) {
      assert.equal(channel.receiveControl(control), false, JSON.stringify(control));
    }
    assert.equal(session.stats().peerDemandsHonoured, 0);
    // `null` and a foreign kind are "not ours"; only malformed demands are refusals.
    assert.equal(channel.stats().controlsRefused, 6);
  } finally { await session.close?.(); }
});

test('a demand with no local encoder is refused, not silently counted as honoured', async () => {
  const { core, channelModule } = await setup();
  const channel = await channelModule.createVideoMediaChannel({
    core,
    transport: { async sendMediaPacket() {} },
    seal: makeSealer(),
    open: makeOpener(),
    reassembler: makeReassembler(),
    membershipEpoch: 7,
    callId: CALL_ID,
    localDeviceId: DEVICE_ID,
    sendControl: async () => {},
    now: () => 10,
  });
  try {
    assert.equal(channel.receiveControl({ kind: 'keyframe_request', payload: Uint8Array.from([1, 1]) }), false);
    assert.equal(channel.stats().demandsHonoured, 0);
    assert.equal(channel.stats().controlsRefused, 1);
  } finally { channel.close(); }
});
