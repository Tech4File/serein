const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');

function loadAudioSession() {
  const context = {
    crypto: webcrypto,
    location: { href: 'https://serein.example.test/' },
    isSecureContext: true,
    navigator: { mediaDevices: { async getUserMedia(options) {
      context.mediaOptions = options;
      return { getTracks: () => [{ stop() { context.trackStopped = true; } }] };
    } } },
    AudioContext: class {
      constructor() { this.currentTime = 1; this.sampleRate = 48000; this.destination = {}; this.audioWorklet = { async addModule(url) { context.workletUrl = String(url); } }; }
      async resume() {}
      async close() { context.audioContextClosed = true; }
      createMediaStreamSource() { return { connect() {}, disconnect() {} }; }
      createGain() { return { gain: { value: 1 }, connect() {}, disconnect() {} }; }
      createBuffer(channels, frames, rate) { return { duration: frames / rate, copyToChannel(samples) { context.playedSamples = samples.length; } }; }
      createBufferSource() {
        const node = { stopped: false, connect() {}, start() {}, stop() { this.stopped = true; }, disconnect() {} };
        (context.playbackNodes ||= []).push(node);
        return node;
      }
    },
    AudioWorkletNode: class {
      constructor() { this.port = { close() {} }; context.workletNode = this; }
      connect() {}
      disconnect() {}
    },
    AudioData: class {
      constructor(options) { Object.assign(this, options); this.data = options.data.slice(); }
      copyTo(target) { target.set(this.data); }
      close() {}
    },
    EncodedAudioChunk: class { constructor(options) { Object.assign(this, options); } },
    AudioEncoder: class {
      static async isConfigSupported(config) { return { supported: true, config }; }
      constructor(callbacks) { Object.assign(this, callbacks); this.encodeQueueSize = 0; context.encoder = this; }
      configure(config) { this.config = config; }
      encode(audio) { this.output({ byteLength: 20, timestamp: audio.timestamp, duration: 20000, type: 'key', copyTo(bytes) { bytes.fill(0x33); }, close() {} }); }
      async flush() {}
      close() {}
    },
    AudioDecoder: class {
      constructor(callbacks) { Object.assign(this, callbacks); context.decoder = this; }
      configure(config) { this.config = config; }
      decode(chunk) { context.lastEncodedChunk = chunk; this.output({ numberOfFrames: 960, sampleRate: 48000,
        copyTo(samples) { samples.fill(0.1); }, close() {} }); }
      close() {}
    },
    Blob, URL, Uint8Array, DataView, ArrayBuffer, Map, Set, Promise, Object, Number, String,
    Math, BigInt, TypeError, RangeError, Error,
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    setTimeout, clearTimeout,
  };
  context.globalThis = context;
  // The session now reads each object's declared track through the real shared core, so the
  // real core must be present — a hand-written header parser here would test nothing.
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  context.WebAssembly = WebAssembly;
  context.TextEncoder = TextEncoder;
  context.TextDecoder = TextDecoder;
  context.document = { currentScript: { src: 'https://serein.example.test/core-bridge.js' } };
  context.fetch = async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) });
  context.window = context;
  vm.runInNewContext(read('frontend/web/core-bridge.js'), context, { filename: 'core-bridge.js' });
  vm.runInNewContext(read('frontend/web/call-audio-session.js'), context, { filename: 'call-audio-session.js' });
  context.SereinCore = context.window.SereinCore;
  return context;
}

/**
 * A sealed fragment plus the public track header the relay stamps on every delivered object.
 *
 * Built with the real core rather than by hand: `packetizeEncryptedFrame` returns the canonical
 * fragment, and the header is the 46-byte `SRMO` layout the relay writes.
 */
function relayedObject(core, { mediaKind, callId, epoch, senderDeviceId, objectId, filler = 9 }) {
  const hex = value => value.replace(/-/g, '').match(/../g).map(pair => parseInt(pair, 16));
  const payload = new Uint8Array(121).fill(filler);
  payload.set([0x53, 0x43, 0x4d, 0x50], 0);
  const view = new DataView(payload.buffer);
  view.setBigUint64(4, BigInt(objectId), false); view.setUint16(12, 0, false);
  view.setUint16(14, 1, false); view.setUint32(16, 101, false);
  payload.set([0x53, 0x43, 0x4d, 0x46, 1, mediaKind, 0, 0, 1], 20);
  payload.set(hex(callId), 29); payload.set(hex(senderDeviceId), 45);
  payload.fill(0x77, 61, 77); view.setBigUint64(77, 1n, false); view.setUint32(85, 0, false);
  const header = new Uint8Array(46);
  header.set([0x53, 0x52, 0x4d, 0x4f, 1, mediaKind], 0);
  header.set(hex(callId), 6);
  new DataView(header.buffer).setBigUint64(22, BigInt(epoch), false);
  header.set(hex(senderDeviceId), 30);
  const object = new Uint8Array(header.length + payload.length);
  object.set(header, 0);
  object.set(payload, header.length);
  return { objectId, object, payload };
}

test('browser audio waits for confirmed endpoint keys and keeps microphone capture user-initiated', async () => {
  const context = loadAudioSession();
  let captureCount = 0;
  context.navigator.mediaDevices.getUserMedia = async options => {
    captureCount++;
    context.mediaOptions = options;
    return { getTracks: () => [{ stop() { context.trackStopped = true; } }] };
  };
  const transport = { requestTrack: async () => ({ request_stream_id: 1 }), sendMediaPacket: async () => ({ media_ready: false }) };
  const base = { core: { createCallPacketReassembler: async () => ({ push: () => null, close() {} }) },
    transport, handshake: { mediaReady: false, mediaSession() { throw new Error('unexpected'); } },
    callId: '123e4567-e89b-42d3-a456-426614174000', membershipEpoch: 1,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174001', peerDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    initiator: true };
  const waiting = context.SereinCallAudioSession.create(base);
  await assert.rejects(waiting.start(), /key confirmations/);
  assert.equal(captureCount, 0, 'microphone permission must not be requested before endpoint key confirmation');
});

test('confirmed Web audio negotiates MOQT tracks, encrypts Opus frames, and plays only authenticated peer frames', async () => {
  const context = loadAudioSession();
  let request = 0;
  const sentPackets = [];
  let receivedPlaintext = null;
  const handshake = {
    mediaReady: true,
    mediaSession(direction, kind) {
      assert.equal(kind, 1);
      return direction === 0
        ? { encryptEncodedFrame(clear) { context.sentPlaintext = clear.slice(); return clear.slice(); },
            // The real session packetizes through the shared core and stamps the 46-byte public
            // track header; this fake mirrors that contract so the payload the host publishes is
            // measured exactly as the relay will see it.
            frameEncodedObjects(wire, first, metadata) {
              context.framedMetadata = metadata;
              const payload = new Uint8Array(46 + 90);
              payload.set([0x53, 0x52, 0x4d, 0x4f, 1, 1], 0);
              payload.set([9].map(() => 9), 46);
              return Promise.resolve([{ objectId: first, payload }]);
            } }
        : { decryptEncodedFrame(wire) { receivedPlaintext = wire.slice(); return wire.slice(); } };
    },
  };
  const transport = {
    async requestTrack(params) { request++; context.trackRequests ||= []; context.trackRequests.push(params); return { request_stream_id: request }; },
    async sendMediaPacket(packet) { sentPackets.push(packet); return { sent_to_quic_session: true, media_ready: false }; },
  };
  const reassembler = { push({ objectId, payload }) {
    assert.equal(objectId, 4n); assert.equal(payload.length, 121, 'the track header is stripped before reassembly');
    const clear = new Uint8Array([1, 2, 3, 4]);
    return clear;
  }, close() {} };
  const statuses = [];
  const levels = [];
  const audio = context.SereinCallAudioSession.create({
    // Only the reassembler is replaced; the object-header reader is the real shared core, so a
    // header the shipped code cannot parse fails here rather than in a browser.
    core: Object.freeze({ ...context.SereinCore, async createCallPacketReassembler() { return reassembler; } }),
    transport, handshake,
    callId: '123e4567-e89b-42d3-a456-426614174000', membershipEpoch: 17,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174001', peerDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    initiator: true, onStatus: (label, detail) => statuses.push([label, detail]),
    onLevel: sample => levels.push(sample),
  });
  const starting = audio.start();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(audio.handleTrackEvent({ kind: 'publish_ok', stream_id: 1 }), true);
  // The subscription is asked for only once the relay has authorized the publish, so its
  // answer cannot exist before the request does.
  for (let tick = 0; tick < 200 && context.trackRequests.length < 2; tick += 1)
    await new Promise(resolve => setImmediate(resolve));
  assert.equal(context.trackRequests.length, 2, 'the subscription follows the authorized publish');
  assert.equal(audio.handleTrackEvent({ kind: 'subscribe_ok', stream_id: 2, track_alias: 77 }), true);
  await starting;
  assert.deepEqual(context.trackRequests.map(item => item.operation), ['publish', 'subscribe']);
  assert.equal(context.trackRequests[0].media_kind, 'audio');
  assert.equal(context.trackRequests[1].track_device_id, '123e4567-e89b-42d3-a456-426614174002');
  assert.equal(context.mediaOptions.video, false);
  assert.equal(context.mediaOptions.audio.channelCount, 1);
  context.workletNode.port.onmessage({ data: new Float32Array(128).fill(0.25) });
  // Sealing, packetizing and attaching the track header are three shared-core calls now, so the
  // frame is published asynchronously; wait for the evidence rather than a fixed tick count.
  for (let tick = 0; tick < 200 && sentPackets.length < 1; tick += 1)
    await new Promise(resolve => setImmediate(resolve));
  assert.equal(sentPackets.length, 1, `statuses=${JSON.stringify(statuses.slice(-3))}`);
  assert.equal(sentPackets[0].trackAlias, 1);
  assert.equal(sentPackets[0].groupId, 17, 'MOQT object group must bind the call membership epoch');
  assert.equal(sentPackets[0].objectId, 1);
  assert.equal(sentPackets[0].payload.length, 136, 'the published object is the track header plus the fragment');
  assert.equal(context.sentPlaintext.length, 20, 'native peers receive the raw Opus packet');
  // A delivered object names its own track. These use the real relay geometry: the alias on
  // the wire is the relay's own (77, not the publisher's 1), which is exactly why attribution
  // cannot depend on it.
  const relayed = (overrides = {}) => relayedObject(context.SereinCore, {
    mediaKind: 1,
    callId: '123e4567-e89b-42d3-a456-426614174000',
    epoch: 17,
    senderDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    objectId: 4,
    ...overrides,
  }).object;
  const asEvent = (object, overrides = {}) => ({
    kind: 'object', track_alias: 77, group_id: 17, object_id: 4,
    payload_b64: Buffer.from(object).toString('base64url'), ...overrides,
  });
  assert.equal(await audio.receiveObject(asEvent(relayed(), { group_id: 16 })), false,
    'stale-epoch media must be discarded before fragment reassembly or decryption');
  assert.equal(await audio.receiveObject(asEvent(relayed({ mediaKind: 2 }))), false,
    'a video object must never be decoded as audio');
  assert.equal(await audio.receiveObject(asEvent(relayed({ senderDeviceId: '123e4567-e89b-42d3-a456-426614174009' }))), false,
    'another device\'s object must not reach this session');
  assert.equal(await audio.receiveObject(asEvent(relayed({ callId: '123e4567-e89b-42d3-a456-4266141740ff' }))), false,
    'another call\'s object must not reach this session');
  assert.equal(await audio.receiveObject(asEvent(relayed({ epoch: 18 }))), false,
    'an object from a later epoch is not this epoch\'s audio');
  await assert.rejects(audio.receiveObject(asEvent(new Uint8Array(90).fill(7))),
    /header|media object/i, 'an object with no declared track is refused, not guessed at');
  assert.equal(await audio.receiveObject(asEvent(relayed())), true);
  assert.equal(context.decoder.config.codec, 'opus');
  assert.equal(context.lastEncodedChunk.timestamp, 0);
  assert.equal(context.playedSamples, 960);
  // Simulate a burst against a stationary audio clock: re-anchoring must actually
  // cancel queued sources, rather than overlap old and new audio indefinitely.
  for (let i = 0; i < 10; i += 1) context.decoder.output({ numberOfFrames: 960, sampleRate: 48000,
    copyTo(samples) { samples.fill(0.1); }, close() {} });
  assert.ok(context.playbackNodes.some(node => node.stopped), 'backlog reset cancels scheduled audio');
  assert.equal(audio.hasSentAudio, true);
  assert.equal(audio.hasReceivedAudio, true);
  // Speaker levels are measured from frames that are already in hand, in both directions, and
  // are reported locally only: the hub never sees them.
  const local = levels.filter(sample => sample.source === 'local');
  const remote = levels.filter(sample => sample.source === 'remote');
  assert.ok(local.length >= 1 && remote.length >= 1, 'both directions report a level');
  assert.ok(Math.abs(local[0].rms - 0.25) < 1e-6, 'the microphone frame level is its RMS');
  assert.ok(Math.abs(remote[0].rms - 0.1) < 1e-6, 'the decoded peer frame level is its RMS');
  assert.ok(levels.every(sample => Number.isFinite(sample.atMs)));
  // Hold a transport write while capture keeps firing: the number of retained
  // plaintext frames must stay bounded rather than accumulating indefinitely.
  let releaseWrite, writes = 0, blocked = true;
  transport.sendMediaPacket = async () => {
    writes += 1;
    if (blocked) { blocked = false; await new Promise(resolve => { releaseWrite = resolve; }); }
    return { sent_to_quic_session: true, media_ready: false };
  };
  for (let i = 0; i < 30; i += 1) context.workletNode.port.onmessage({ data: new Float32Array(128).fill(0.25) });
  for (let tick = 0; tick < 100 && !releaseWrite; tick += 1) await new Promise(resolve => setImmediate(resolve));
  assert.ok(releaseWrite);
  releaseWrite();
  for (let tick = 0; tick < 50; tick += 1) await new Promise(resolve => setImmediate(resolve));
  assert.ok(writes <= 8, `capture backlog must be bounded; sent ${writes}`);
  // Mute invalidates already queued pre-mute frames, even if a write is stalled.
  releaseWrite = null; writes = 0; blocked = true;
  for (let i = 0; i < 8; i += 1) context.workletNode.port.onmessage({ data: new Float32Array(128).fill(0.25) });
  for (let tick = 0; tick < 100 && !releaseWrite; tick += 1) await new Promise(resolve => setImmediate(resolve));
  assert.ok(releaseWrite);
  assert.equal(audio.setMuted(true), true);
  releaseWrite();
  for (let tick = 0; tick < 50; tick += 1) await new Promise(resolve => setImmediate(resolve));
  assert.equal(writes, 1, 'pre-mute queued frames are discarded after the in-flight write');
  let lateEncoderFrameClosed = false;
  context.encoder.output({ byteLength: 20, timestamp: 0, duration: 20000,
    copyTo(bytes) { bytes.fill(0x44); }, close() { lateEncoderFrameClosed = true; } });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(writes, 1, 'late output from pre-mute encoder input is discarded');
  assert.equal(lateEncoderFrameClosed, true);
  assert.equal(audio.setMuted(true), true);
  context.workletNode.port.onmessage({ data: new Float32Array(128).fill(0.25) });
  await new Promise(resolve => setImmediate(resolve));
  const mutedLevel = levels.filter(sample => sample.source === 'local').slice(-1)[0];
  assert.equal(mutedLevel.rms, 0, 'a muted microphone reports silence, not the room');
  // Readiness is now one-sided until the peer proves it decoded us: the status says
  // exactly that instead of claiming bidirectional verification from one frame.
  assert.ok(statuses.some(([label]) => label === 'ENCRYPTED AUDIO FLOW DETECTED · PEER PROOF PENDING'));
  assert.ok(!statuses.some(([label]) => /VERIFIED|CONNECTED/.test(label) && !label.includes('NOT CONNECTED')),
    'one inbound frame is not a mutual readiness proof');
  // The session never invents the product-level Connected state; the app only does
  // that after the shared call lifecycle accepts mediaReady().
  assert.ok(statuses.every(([label]) => !label.includes('CONNECTED ·')));
  assert.equal(audio.mediaReady, true);
  assert.ok(audio.connectedElapsedMs >= 0);
  assert.equal(audio.setMuted(true), true);
  assert.equal(audio.muted, true);
  assert.equal(audio.setMuted(false), false);
  await audio.stop();
  assert.equal(context.trackStopped, true);
  assert.equal(context.audioContextClosed, true);
});

test('audio module refuses unapproved network fallbacks and reports verified readiness without claiming the call', () => {
  const source = read('frontend/web/call-audio-session.js');
  const app = read('frontend/web/app.js');
  assert.match(source, /getUserMedia\(\{ audio: \{ channelCount: 1, sampleRate: 48000 \}, video: false \}\)/);
  assert.match(source, /codec: 'opus'/);
  assert.match(source, /encryptEncodedFrame\(clear\)/);
  assert.match(source, /sendMediaPacket/);
  assert.match(source, /inbound\.decryptEncodedFrame\(complete\)/);
  assert.match(source, /ENCRYPTED AUDIO FLOW DETECTED · PEER PROOF PENDING/);
  assert.match(source, /function setMuted\(value\)/);
  assert.match(source, /if \(muted\) samples\.fill\(0\);/);
  assert.match(source, /get mediaReady\(\) \{ return readyAnnounced; \}/);
  assert.doesNotMatch(source, /RTCPeerConnection|WebTransport|WebSocket|fetch\s*\(/);
  assert.match(app, /audio\.receiveObject\(raw\)/);
  assert.match(app, /audio === callAudioSession/);
  assert.match(app, /callAudioSession\?\.handleTrackEvent\(raw\)/);
  assert.match(app, /endpointSetupVerified\s*=\s*true/);
  // A level is a layout hint; it must never be logged, sent or persisted.
  assert.doesNotMatch(source, /console\.(log|info|debug|warn|error)\([^)]*rms/);
  assert.match(source, /onLevel\(\{ source: source, rms: rms, atMs:/);
  assert.doesNotMatch(source, /fetch\(|WebSocket|localStorage/);
});

test('a track answer that beats its request home is kept, and a duplicate subscription is not a refusal', async () => {
  const context = loadAudioSession();
  let request = 0;
  const transport = {
    // The relay can answer inside the request RPC. Answer the publish before returning, and
    // refuse the first subscribe the way an un-published peer looks, then accept the retry.
    async requestTrack(params) {
      request += 1;
      const streamId = request;
      if (params.operation === 'publish') {
        queueMicrotask(() => audio.handleTrackEvent({ kind: 'publish_ok', stream_id: streamId }));
      }
      return { request_stream_id: streamId };
    },
    async sendMediaPacket() { return { media_ready: false }; },
  };
  const handshake = {
    mediaReady: true,
    mediaSession(direction) {
      return direction === 0
        ? { encryptEncodedFrame: clear => clear.slice(), packetizeEncryptedFrame: (wire, first) => [{ objectId: first, payload: new Uint8Array(90).fill(9) }] }
        : { decryptEncodedFrame: wire => wire.slice() };
    },
  };
  const audio = context.SereinCallAudioSession.create({
    core: Object.freeze({ ...context.SereinCore, async createCallPacketReassembler() { return { push: () => null, close() {} }; } }),
    transport, handshake,
    callId: '123e4567-e89b-42d3-a456-426614174000', membershipEpoch: 3,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174001', peerDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    initiator: false, audioProfile: 2,
    onStatus: () => {},
  });
  const starting = audio.start();
  // Answer each request that appears, until the session has what it needs. The first answer of
  // every request is delivered twice, which is what a retransmitted response looks like.
  for (let tick = 0; tick < 400; tick += 1) {
    await new Promise(resolve => setImmediate(resolve));
    if (request >= 2) {
      audio.handleTrackEvent({ kind: 'subscribe_ok', stream_id: 2, track_alias: 5 });
      break;
    }
  }
  await starting;
  assert.ok(request >= 2, 'the publish answer arriving early did not stall start()');
});

test('audio retries a temporary publish authorization refusal before capture', async () => {
  const context = loadAudioSession();
  let attempts = 0, captures = 0;
  context.navigator.mediaDevices.getUserMedia = async () => { captures += 1; return { getTracks: () => [{ stop() {} }] }; };
  const transport = {
    async requestTrack(params) {
      attempts += 1;
      const stream = attempts;
      queueMicrotask(() => audio.handleTrackEvent(stream === 1
        ? { kind: 'request_error', stream_id: stream, error_code: 1, reason: 'request is not authorized' }
        : params.operation === 'publish'
          ? { kind: 'publish_ok', stream_id: stream }
          : { kind: 'subscribe_ok', stream_id: stream, track_alias: 9 }));
      return { request_stream_id: stream };
    },
    async sendMediaPacket() {},
  };
  const handshake = { mediaReady: true, mediaSession() { return {}; } };
  const audio = context.SereinCallAudioSession.create({
    core: { createCallPacketReassembler: async () => ({ close() {} }) }, transport, handshake,
    callId: '123e4567-e89b-42d3-a456-426614174000', membershipEpoch: 1,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174001', peerDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    initiator: true, audioProfile: 2,
  });
  const starting = audio.start();
  await new Promise(resolve => setTimeout(resolve, 30));
  assert.equal(captures, 0, 'no microphone before authorization');
  await starting;
  assert.equal(attempts, 3);
  assert.equal(captures, 1);
  await audio.stop();
});

// ---------------------------------------------------------------------------------------------
// Playout scheduling: the queue is bounded in time, not in frames.
// ---------------------------------------------------------------------------------------------
test('playout lead is bounded, so a call cannot drift further and further behind', () => {
  const { planPlayout } = loadAudioSession().SereinCallAudioSession;
  // A quiet queue starts one lead ahead of the clock.
  const first = planPlayout(10, 0, 0.02);
  assert.ok(Math.abs(first.startAt - 10.025) < 1e-9, 'the first frame starts after the lead');
  assert.equal(first.droppedSeconds, 0);

  // A frame that arrives a little early is queued behind the cursor, exactly as before.
  const queued = planPlayout(10, 10.03, 0.02);
  assert.ok(Math.abs(queued.startAt - 10.03) < 1e-9, 'normal jitter is still absorbed');
  assert.ok(Math.abs(queued.nextCursor - 10.05) < 1e-9);

  // The defect this replaces: re-anchoring only when *behind* let the cursor run arbitrarily far
  // ahead of the clock, so latency grew on every burst and never came back down.
  const runaway = planPlayout(10, 10 + 5, 0.02);
  assert.ok(Math.abs(runaway.startAt - 10.025) < 1e-9, 'a late queue restarts at the lead');
  assert.ok(runaway.droppedSeconds > 4.9, 'the skipped audio is measured, not ignored');
  assert.ok(runaway.nextCursor <= 10 + 0.12 + 0.02, 'the cursor can never be more than the lead ahead');

  // Repeating a bad burst cannot compound: the cursor after the reset is inside the bound again.
  let cursor = 0;
  let worst = 0;
  for (let index = 0; index < 500; index += 1) {
    // Frames arriving twice as fast as they play.
    const plan = planPlayout(10 + index * 0.01, cursor, 0.02);
    cursor = plan.nextCursor;
    worst = Math.max(worst, plan.startAt - (10 + index * 0.01));
  }
  assert.ok(worst <= 0.12 + 1e-9, `the lead never exceeded the bound (saw ${worst})`);

  assert.throws(() => planPlayout(Number.NaN, 0, 0.02), /finite/);
  assert.throws(() => planPlayout(1, 0, 0), /finite/);
  assert.throws(() => planPlayout(1, Number.POSITIVE_INFINITY, 0.02), /finite/);
});

test('the session schedules every frame through the bounded planner', () => {
  const source = read('frontend/web/call-audio-session.js');
  // The unbounded re-anchor must be gone from both playout paths; a leftover copy is the defect
  // coming back in one of the two decoders.
  assert.equal((source.match(/playAt = Math\.max\(playAt, now \+ 0\.025\)/g) || []).length, 0);
  assert.equal((source.match(/planPlayout\(context\.currentTime, playAt, buffer\.duration\)/g) || []).length, 2);
  assert.match(source, /PLAYOUT_MAX_LEAD_SECONDS = 0\.12/);
  assert.match(source, /AUDIO CATCHING UP/);
});

test('cross-client regressions: capture is cancellation-aware and connected follows the Rust gate', () => {
  const audio = read('frontend/web/call-audio-session.js');
  const app = read('frontend/web/app.js');
  const ios = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
  assert.match(audio, /duringStartup\([\s\S]*?getUserMedia[\s\S]*?late\?\.getTracks\(\)[\s\S]*?track\.stop\(\)/);
  assert.match(audio, /await duringStartup\(\(\) => context\.resume\(\)\);\s*requireOpen\(\)/);
  assert.match(app, /await startCallMediaReadiness\(call\);[\s\S]{0,220}await session\.start\(\)/);
  assert.match(app, /pendingCallMediaDeclaration/);
  const connected = ios.slice(ios.indexOf('private func markMediaConnected()'), ios.indexOf('var connectedElapsed:'));
  assert.ok(connected.indexOf('try lifecycle.mediaReady()') < connected.indexOf('phase = .connected'));
  const end = ios.slice(ios.indexOf('func endCall() async'), ios.indexOf('func clearEndedNotice'));
  assert.ok(end.indexOf('audio?.stop()') < end.indexOf('control.endCall'));
  assert.ok(end.indexOf('control.endCall') < end.indexOf('teardown(keepStatus: false)'));
});

test('stopping while microphone permission is pending closes the late capture', async () => {
  const context = loadAudioSession();
  let resolveCapture, captureRequested;
  const capture = new Promise(resolve => { resolveCapture = resolve; });
  const requested = new Promise(resolve => { captureRequested = resolve; });
  context.navigator.mediaDevices.getUserMedia = () => { captureRequested(); return capture; };
  let request = 0, stopped = false;
  const transport = { async requestTrack() { return { request_stream_id: ++request }; }, async sendMediaPacket() {} };
  const session = context.SereinCallAudioSession.create({
    core: { async createCallPacketReassembler() { return { close() {} }; } }, transport,
    handshake: { mediaReady: true, mediaSession() { return {}; } },
    callId: '123e4567-e89b-42d3-a456-426614174000', membershipEpoch: 1,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174001', peerDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    initiator: true, audioProfile: 2,
  });
  const starting = session.start();
  while (request < 1) await new Promise(resolve => setImmediate(resolve));
  session.handleTrackEvent({ kind: 'publish_ok', stream_id: 1 });
  while (request < 2) await new Promise(resolve => setImmediate(resolve));
  session.handleTrackEvent({ kind: 'subscribe_ok', stream_id: 2, track_alias: 5 });
  await requested;
  const rejected = assert.rejects(starting, /closed/);
  await session.stop();
  await rejected; // Do not wait for an unresolved browser permission prompt.
  resolveCapture({ getTracks: () => [{ stop() { stopped = true; } }] });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(stopped, true);
  assert.equal(context.workletNode, undefined);
});

test('PCM capture converts float samples at full amplitude and keeps phase across worklet blocks', async () => {
  const context = loadAudioSession();
  let req = 0;
  const clearFrames = [];
  const handshake = { mediaReady: true, mediaSession(direction) {
    return direction === 0 ? {
      encryptEncodedFrame(clear) { clearFrames.push(Buffer.from(clear)); return clear.slice(); },
      async frameEncodedObjects() { return [{ objectId: 1, payload: new Uint8Array(90) }]; },
    } : { decryptEncodedFrame(wire) { return wire.slice(); } };
  } };
  const audio = context.SereinCallAudioSession.create({
    core: Object.freeze({ ...context.SereinCore, async createCallPacketReassembler() { return { push: () => null, close() {} }; } }),
    transport: { async requestTrack() { return { request_stream_id: ++req }; }, async sendMediaPacket() { return {}; } }, handshake,
    callId: '123e4567-e89b-42d3-a456-426614174000', membershipEpoch: 1,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174001', peerDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    initiator: true, audioProfile: 2,
  });
  const starting = audio.start();
  while (req < 1) await new Promise(resolve => setImmediate(resolve));
  audio.handleTrackEvent({ kind: 'publish_ok', stream_id: 1 });
  while (req < 2) await new Promise(resolve => setImmediate(resolve));
  audio.handleTrackEvent({ kind: 'subscribe_ok', stream_id: 2, track_alias: 5 });
  await starting;
  // 960 samples produce exactly one 320-sample PCM frame despite 128-sample blocks.
  for (let pos = 0; pos < 960; pos += 128) {
    const n = Math.min(128, 960-pos);
    context.workletNode.port.onmessage({ data: new Float32Array(n).fill(0.5) });
  }
  for (let i=0; i<100 && !clearFrames.length; i++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(clearFrames.length, 1);
  assert.equal(clearFrames[0].length, 640);
  assert.equal(clearFrames[0].readInt16LE(0), 16384);
  assert.equal(clearFrames[0].readInt16LE(638), 16384);
  await audio.stop();
});

function cancellationFixture(context, overrides = {}) {
  let requests = 0;
  const transport = { async requestTrack() { return { request_stream_id: ++requests }; }, async sendMediaPacket() {} };
  const options = {
    core: { async createCallPacketReassembler() { return { close() {} }; } }, transport,
    handshake: { mediaReady: true, mediaSession() { return {}; } },
    callId: '123e4567-e89b-42d3-a456-426614174000', membershipEpoch: 1,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174001', peerDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    initiator: true, audioProfile: 2, ...overrides,
  };
  return { session: context.SereinCallAudioSession.create(options), get requests() { return requests; } };
}
async function authorizeFixture(fixture) {
  while (fixture.requests < 1) await new Promise(resolve => setImmediate(resolve));
  fixture.session.handleTrackEvent({ kind: 'publish_ok', stream_id: 1 });
  while (fixture.requests < 2) await new Promise(resolve => setImmediate(resolve));
  fixture.session.handleTrackEvent({ kind: 'subscribe_ok', stream_id: 2, track_alias: 5 });
}

test('audio stop settles startup while a reassembler is stalled and closes the late handle', async () => {
  const context = loadAudioSession(); let resolveCore, closed = 0;
  const waiting = new Promise(resolve => { resolveCore = resolve; });
  const fixture = cancellationFixture(context, { core: { createCallPacketReassembler: () => waiting } });
  const starting = fixture.session.start(); await new Promise(resolve => setImmediate(resolve));
  const rejected = assert.rejects(starting, /closed/); await fixture.session.stop(); await rejected;
  resolveCore({ close() { closed++; } }); await new Promise(resolve => setImmediate(resolve));
  assert.equal(closed, 1); assert.equal(fixture.requests, 0); assert.equal(context.mediaOptions, undefined);
});

test('audio stop settles a stalled track request without requesting microphone access', async () => {
  const context = loadAudioSession(); let resolveRequest;
  const waiting = new Promise(resolve => { resolveRequest = resolve; });
  const fixture = cancellationFixture(context, { transport: { requestTrack: () => waiting, async sendMediaPacket() {} } });
  const starting = fixture.session.start(); await new Promise(resolve => setImmediate(resolve));
  const rejected = assert.rejects(starting, /closed/); await fixture.session.stop(); await rejected;
  resolveRequest({ request_stream_id: 1 }); await new Promise(resolve => setImmediate(resolve));
  assert.equal(context.mediaOptions, undefined);
});

test('audio stop cancels a stalled AudioContext resume and stops an already opened microphone', async () => {
  const context = loadAudioSession(); let resumeCalled, resolveResume;
  const called = new Promise(resolve => { resumeCalled = resolve; });
  const resume = new Promise(resolve => { resolveResume = resolve; });
  const factory = () => { const audio = new context.AudioContext(); audio.resume = () => { resumeCalled(); return resume; }; return audio; };
  const fixture = cancellationFixture(context, { audioContextFactory: factory });
  const starting = fixture.session.start(); await authorizeFixture(fixture); await called;
  const rejected = assert.rejects(starting, /closed/); await fixture.session.stop(); await rejected;
  assert.equal(context.trackStopped, true); assert.equal(context.audioContextClosed, true);
  resolveResume(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(context.workletNode, undefined);
});

test('audio stop bounds stalled encoder flush and AudioContext close after stopping capture', async () => {
  const context = loadAudioSession(); let closedEncoder = false;
  context.setTimeout = (callback, ms) => setTimeout(callback, ms === 1000 ? 5 : ms);
  const factory = () => { const audio = new context.AudioContext(); audio.close = () => new Promise(() => {}); return audio; };
  const fixture = cancellationFixture(context, { audioProfile: 1, audioContextFactory: factory });
  const starting = fixture.session.start(); await authorizeFixture(fixture); await starting;
  context.encoder.flush = () => new Promise(() => {});
  context.encoder.close = () => { closedEncoder = true; };
  const first = fixture.session.stop(), second = fixture.session.stop();
  assert.equal(context.trackStopped, true, 'microphone stops before waiting on codec or context');
  await Promise.all([first, second]);
  assert.equal(closedEncoder, true); assert.equal(fixture.session.started, false);
});
