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
      createBufferSource() { return { connect() {}, start() {}, disconnect() {} }; }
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
  vm.runInNewContext(read('frontend/web/call-audio-session.js'), context, { filename: 'call-audio-session.js' });
  return context;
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
            packetizeEncryptedFrame(wire, first) { return [{ objectId: first, payload: new Uint8Array(90).fill(9) }]; } }
        : { decryptEncodedFrame(wire) { receivedPlaintext = wire.slice(); return wire.slice(); } };
    },
  };
  const transport = {
    async requestTrack(params) { request++; context.trackRequests ||= []; context.trackRequests.push(params); return { request_stream_id: request }; },
    async sendMediaPacket(packet) { sentPackets.push(packet); return { sent_to_quic_session: true, media_ready: false }; },
  };
  const reassembler = { push({ objectId, payload }) {
    assert.equal(objectId, 4n); assert.equal(payload.length, 90);
    const clear = new Uint8Array(17);
    new DataView(clear.buffer).setBigUint64(0, 40000n, false);
    new DataView(clear.buffer).setUint32(8, 20000, false);
    clear[12] = 1; clear.set([1, 2, 3, 4], 13);
    return clear;
  }, close() {} };
  const statuses = [];
  const audio = context.SereinCallAudioSession.create({
    core: { async createCallPacketReassembler() { return reassembler; } }, transport, handshake,
    callId: '123e4567-e89b-42d3-a456-426614174000', membershipEpoch: 17,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174001', peerDeviceId: '123e4567-e89b-42d3-a456-426614174002',
    initiator: true, onStatus: (label, detail) => statuses.push([label, detail]),
  });
  const starting = audio.start();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(audio.handleTrackEvent({ kind: 'publish_ok', stream_id: 1 }), true);
  assert.equal(audio.handleTrackEvent({ kind: 'subscribe_ok', stream_id: 2, track_alias: 77 }), true);
  await starting;
  assert.deepEqual(context.trackRequests.map(item => item.operation), ['publish', 'subscribe']);
  assert.equal(context.trackRequests[0].media_kind, 'audio');
  assert.equal(context.trackRequests[1].track_device_id, '123e4567-e89b-42d3-a456-426614174002');
  assert.equal(context.mediaOptions.video, false);
  assert.equal(context.mediaOptions.audio.channelCount, 1);
  context.workletNode.port.onmessage({ data: new Float32Array(128).fill(0.25) });
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(sentPackets.length, 1);
  assert.equal(sentPackets[0].trackAlias, 1);
  assert.equal(sentPackets[0].groupId, 17, 'MOQT object group must bind the call membership epoch');
  assert.equal(sentPackets[0].objectId, 1);
  assert.equal(sentPackets[0].payload.length, 90);
  assert.equal(context.sentPlaintext[12], 1);
  const remotePayload = Buffer.alloc(90, 5).toString('base64url');
  assert.equal(audio.receiveObject({ kind: 'object', track_alias: 77, group_id: 16, object_id: 4, payload_b64: remotePayload }), false,
    'stale-epoch media must be discarded before fragment reassembly or decryption');
  assert.equal(audio.receiveObject({ kind: 'object', track_alias: 77, group_id: 17, object_id: 4, payload_b64: remotePayload }), true);
  assert.equal(context.decoder.config.codec, 'opus');
  assert.equal(context.lastEncodedChunk.timestamp, 40000);
  assert.equal(context.playedSamples, 960);
  assert.equal(audio.hasSentAudio, true);
  assert.equal(audio.hasReceivedAudio, true);
  assert.ok(statuses.some(([label]) => label === 'ENCRYPTED AUDIO FLOW VERIFIED · NOT CONNECTED'));
  assert.ok(statuses.every(([label]) => !label.includes('CONNECTED ·')));
  await audio.stop();
  assert.equal(context.trackStopped, true);
  assert.equal(context.audioContextClosed, true);
});

test('audio module refuses unapproved network fallbacks and clearly leaves video and mutual media readiness incomplete', () => {
  const source = read('frontend/web/call-audio-session.js');
  const app = read('frontend/web/app.js');
  assert.match(source, /getUserMedia\(\{ audio: \{ channelCount: 1, sampleRate: 48000 \}, video: false \}\)/);
  assert.match(source, /codec: 'opus'/);
  assert.match(source, /encryptEncodedFrame\(clear\)/);
  assert.match(source, /sendMediaPacket/);
  assert.match(source, /inbound\.decryptEncodedFrame\(complete\)/);
  assert.match(source, /ENCRYPTED AUDIO FLOW VERIFIED · NOT CONNECTED/);
  assert.doesNotMatch(source, /RTCPeerConnection|WebTransport|WebSocket|fetch\s*\(/);
  assert.match(app, /callAudioSession\?\.receiveObject\(raw\)/);
  assert.match(app, /callAudioSession\?\.handleTrackEvent\(raw\)/);
  assert.match(app, /endpointSetupVerified=true/);
});
