'use strict';

// Functional interoperability tests for Web <-> native H.264 Constrained Baseline AVCC
// (videoProfile = 2) framing, avcC record handling, capability probing, and mixed group negotiation.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');

function loadSession() {
  const script = fs.readFileSync(path.join(root, 'frontend/web/call-video-session.js'), 'utf8');
  const sandbox = {
    window: {}, Uint8Array, ArrayBuffer, DataView, Object, Promise, Error,
    TypeError, RangeError, Date, Math, Number, Array,
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(script, sandbox, { filename: 'call-video-session.js' });
  return sandbox.SereinVideoSession;
}

function loadRoomSession() {
  const script = fs.readFileSync(path.join(root, 'frontend/web/call-room-session.js'), 'utf8');
  const sandbox = {
    Uint8Array, ArrayBuffer, DataView, Object, JSON, Promise, Error,
    TypeError, RangeError, Date, Math, BigInt, Number, Array, Set, Map, String, console,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(script, sandbox, { filename: 'call-room-session.js' });
  return sandbox.SereinCallRoomSession;
}

function avccNal(nal) {
  const out = new Uint8Array(4 + nal.length);
  out[0] = (nal.length >>> 24) & 0xff;
  out[1] = (nal.length >>> 16) & 0xff;
  out[2] = (nal.length >>> 8) & 0xff;
  out[3] = nal.length & 0xff;
  out.set(nal, 4);
  return out;
}

function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

// Synthetic Constrained Baseline Level 3.1 SPS/PPS and slice payloads.
const SPS = Uint8Array.from([0x67, 0x42, 0xe0, 0x1f, 0x96, 0x54, 0x05, 0x01, 0xec, 0x80]);
const PPS = Uint8Array.from([0x68, 0xce, 0x38, 0x80]);
const IDR_SLICE = Uint8Array.from([0x65, 0xb8, 0x04, 0x00, 0x11, 0x22]);
const DELTA_SLICE = Uint8Array.from([0x41, 0x9a, 0x22, 0x00, 0x33]);

function makeStubCore() {
  let synced = false;
  let keyframes = 0;
  let accepted = 0;
  let refused = 0;
  let failed = false;
  return {
    frameVideoPayload(payload, { keyframe, profile }) {
      const out = new Uint8Array(3 + payload.length);
      out[0] = 1;
      out[1] = profile;
      out[2] = keyframe ? 1 : 0;
      out.set(payload, 3);
      return out;
    },
    async createVideoReceiver({ profile }) {
      return {
        get synchronized() { return synced; },
        get demand() { return !synced ? (keyframes === 0 ? 'first_keyframe' : 'after_failure') : null; },
        get counters() { return { accepted, refused, keyframes }; },
        accept(frame) {
          if (frame.length < 4 || frame[0] !== 1 || frame[1] !== profile) {
            refused += 1;
            throw new Error('bad header');
          }
          const keyframe = (frame[2] & 1) === 1;
          if (!keyframe && !synced) {
            refused += 1;
            return { accepted: false, keyframe: false, payload: new Uint8Array(0) };
          }
          if (keyframe) { synced = true; keyframes += 1; failed = false; }
          accepted += 1;
          return { accepted: true, keyframe, payload: frame.slice(3) };
        },
        noteDecodeFailure() { synced = false; failed = true; },
        close() {},
      };
    },
  };
}

test('avcC description record round-trips SPS, PPS, and 4-byte lengthSize', () => {
  const Video = loadSession();
  const avcC = Video.buildAvccDescription(SPS, PPS);
  assert.equal(avcC[0], 1);
  assert.equal(avcC[1], 0x42);
  assert.equal(avcC[2], 0xe0);
  assert.equal(avcC[3], 0x1f);
  assert.equal((avcC[4] & 0x03) + 1, 4);

  const parsed = Video.parseAvccDescription(avcC);
  assert.ok(parsed);
  assert.equal(parsed.lengthSize, 4);
  assert.deepEqual(parsed.sps, SPS);
  assert.deepEqual(parsed.pps, PPS);

  // Rejects non-4-byte length size and truncated records.
  const badLen = avcC.slice();
  badLen[4] = 0xfe;
  assert.equal(Video.parseAvccDescription(badLen), null);
  assert.equal(Video.parseAvccDescription(avcC.slice(0, 5)), null);
});

test('normalizeH264KeyframePayload attaches SPS/PPS from avcC identically to native AVCC', () => {
  const Video = loadSession();
  const avcC = Video.buildAvccDescription(SPS, PPS);
  const rawChunk = avccNal(IDR_SLICE);
  const normalized = Video.normalizeH264KeyframePayload(rawChunk, avcC);
  assert.ok(normalized);
  const nals = Video.splitAvccNals(normalized);
  assert.equal(nals.length, 3);
  assert.deepEqual(nals[0], SPS);
  assert.deepEqual(nals[1], PPS);
  assert.deepEqual(nals[2], IDR_SLICE);

  const delta = Video.normalizeH264DeltaPayload(concatBytes(avccNal(SPS), avccNal(PPS), avccNal(DELTA_SLICE)));
  assert.ok(delta);
  const deltaNals = Video.splitAvccNals(delta);
  assert.equal(deltaNals.length, 1);
  assert.deepEqual(deltaNals[0], DELTA_SLICE);
});

test('probeCapabilities selects H.264 AVCC (2), falls back to VP8 (1), or audio-only (0)', async () => {
  const Video = loadSession();
  const makeCtor = (accept) => class {
    static async isConfigSupported(config) {
      return { supported: accept(config), config };
    }
  };
  const both = await Video.probeCapabilities({
    VideoEncoderCtor: makeCtor(() => true),
    VideoDecoderCtor: makeCtor(() => true),
  });
  assert.equal(both.capabilities, 3);
  assert.equal(both.preferredProfile, 2);

  const vp8Only = await Video.probeCapabilities({
    VideoEncoderCtor: makeCtor(cfg => cfg.codec === 'vp8'),
    VideoDecoderCtor: makeCtor(cfg => cfg.codec === 'vp8'),
  });
  assert.equal(vp8Only.capabilities, 1);
  assert.equal(vp8Only.preferredProfile, 1);

  const none = await Video.probeCapabilities({
    VideoEncoderCtor: makeCtor(() => false),
    VideoDecoderCtor: makeCtor(() => false),
  });
  assert.equal(none.capabilities, 0);
  assert.equal(none.preferredProfile, 0);
});

test('Web H.264 AVCC session encodes with avcC metadata and decodes native keyframe/delta', async () => {
  const Video = loadSession();
  const avcC = Video.buildAvccDescription(SPS, PPS);
  const encoderConfigs = [];
  const decoderConfigs = [];
  const decodedChunks = [];
  const framedSent = [];
  const outputFrames = [];

  class FakeChunk {
    constructor({ type, timestamp, data }) {
      this.type = type;
      this.timestamp = timestamp;
      this.data = data;
      this.byteLength = data.byteLength;
    }
    copyTo(target) { target.set(this.data); }
  }
  class FakeEncoder {
    constructor({ output }) { this.output = output; this.encodeQueueSize = 0; }
    configure(cfg) { encoderConfigs.push(cfg); }
    encode(_frame, { keyFrame }) {
      const data = keyFrame ? avccNal(IDR_SLICE) : avccNal(DELTA_SLICE);
      this.output(
        { type: keyFrame ? 'key' : 'delta', byteLength: data.length, copyTo: t => t.set(data) },
        keyFrame ? { type: 'key', decoderConfig: { description: avcC } } : { type: 'delta' },
      );
    }
    close() {}
  }
  class FakeDecoder {
    constructor({ output }) { this.output = output; this.decodeQueueSize = 0; }
    configure(cfg) { decoderConfigs.push(cfg); }
    decode(chunk) { decodedChunks.push(chunk); this.output({ timestamp: chunk.timestamp }); }
    close() {}
  }

  const session = await Video.createVideoSession({
    core: makeStubCore(),
    profile: 2,
    sendFrame: bytes => framedSent.push(bytes),
    onFrame: frame => outputFrames.push(frame),
    VideoEncoderCtor: FakeEncoder,
    VideoDecoderCtor: FakeDecoder,
    EncodedVideoChunkCtor: FakeChunk,
    now: () => 1234,
  });

  try {
    session.encodeFrame({}, { forceKeyframe: true });
    session.encodeFrame({}, { forceKeyframe: false });
    assert.equal(encoderConfigs[0].codec, 'avc1.42E01F');
    assert.deepEqual(encoderConfigs[0].avc, { format: 'avc' });
    assert.equal(encoderConfigs[0].latencyMode, 'realtime');
    assert.equal(framedSent.length, 2);
    assert.equal(framedSent[0][1], 2);
    assert.equal(framedSent[0][2], 1);
    assert.equal(framedSent[1][2], 0);

    // Delta before keyframe is dropped before touching the decoder.
    assert.equal(session.receive(framedSent[1]), 'dropped');
    assert.equal(decodedChunks.length, 0);

    // Keyframe configures VideoDecoder with synthesized avcC and feeds picture NALs.
    assert.equal(session.receive(framedSent[0]), 'decoded');
    assert.equal(decoderConfigs.length, 1);
    assert.equal(decoderConfigs[0].codec, 'avc1.42e01f');
    assert.deepEqual(decoderConfigs[0].description, avcC);
    assert.equal(decodedChunks[0].type, 'key');
    assert.deepEqual(Video.splitAvccNals(decodedChunks[0].data), [IDR_SLICE]);

    // Subsequent delta decodes cleanly without reconfiguring.
    assert.equal(session.receive(framedSent[1]), 'decoded');
    assert.equal(decoderConfigs.length, 1);
    assert.equal(decodedChunks[1].type, 'delta');
    assert.equal(outputFrames.length, 2);
  } finally {
    session.close();
  }
});

test('mixed Web + Android + iOS group selects H.264 AVCC (2) when all advertise capability bit 2', () => {
  const Room = loadRoomSession();
  assert.equal(Room.chooseVideoProfile([
    { platform: 1, videoCapabilities: 3 },
    { platform: 2, videoCapabilities: 2 },
    { platform: 3, videoCapabilities: 2 },
  ], 2), 2);
  // If any participant lacks H.264, mixed room falls back cleanly to audio-only (0).
  assert.equal(Room.chooseVideoProfile([
    { platform: 1, videoCapabilities: 1 },
    { platform: 2, videoCapabilities: 2 },
  ], 2), 0);
  // Web-only without H.264 falls back to VP8 (1).
  assert.equal(Room.chooseVideoProfile([
    { platform: 1, videoCapabilities: 1 },
    { platform: 1, videoCapabilities: 3 },
  ], 2), 1);
});
