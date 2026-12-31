'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');

const WEB_DIR = path.resolve(__dirname, '..');

function loadCoordinator() {
  const source = fs.readFileSync(path.join(WEB_DIR, 'call-handshake-coordinator.js'), 'utf8');
  const context = {
    crypto: crypto.webcrypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    DataView,
    Number,
    RangeError,
    TypeError,
    Error,
    Map,
    Object,
    BigInt,
  };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(source, context, { filename: 'call-handshake-coordinator.js' });
  return context.SereinCallHandshakeCoordinator;
}

function makeFakeCore({ onTranscript } = {}) {
  return {
    async callMediaProfiles({ localVideoCapabilities = 0, peerVideoCapabilities = 0 }) {
      const video = localVideoCapabilities & peerVideoCapabilities ? 1 : 0;
      const audio = 1;
      return Object.freeze({ packed: audio | (video << 8), audio, video });
    },
    async createCallEphemeralKeys() {
      const layer1 = new Uint8Array(32).fill(0x11);
      const layer2 = new Uint8Array(32).fill(0x22);
      return {
        publicKeys: { layer1, layer2 },
        establish() {
          return {
            makeKeyConfirmation: () => new Uint8Array(64).fill(0x44),
            verifyPeerKeyConfirmation: (value) => value.length === 64,
            createMediaSession: () => ({ close() {} }),
            close() {},
          };
        },
        close() {},
      };
    },
    async createCallHandshakeTranscript(params) {
      if (onTranscript) onTranscript(params);
      return {
        canonicalBytes: () => new Uint8Array([1, 2, 3, params.cipherSuite]),
        close() {},
      };
    },
    async encodeCallSetupBody({ payload }) {
      return payload.slice();
    },
    async callControlSigningBytes({ body }) {
      return body.slice();
    },
    async encodeSignedCallControl({ body }) {
      return body.slice();
    },
  };
}

function makeFakeDeviceCrypto() {
  return {
    signingPublicKeySec1: (jwk) => new Uint8Array(65).fill(jwk.tag),
    signCallHandshakeTranscript: async () => new Uint8Array(64).fill(0x33),
  };
}

const CALL_ID = '11111111-1111-4111-8111-111111111111';
const LOCAL_ID = '22222222-2222-4222-8222-222222222222';
const PEER_ID = '33333333-3333-4333-8333-333333333333';

test('handshake coordinator defaults to suite 2 (AES-256-GCM + ChaCha20-Poly1305)', async () => {
  const Coordinator = loadCoordinator();
  let capturedSuite = null;
  const sent = [];
  const coordinator = Coordinator.create({
    core: makeFakeCore({ onTranscript: (params) => { capturedSuite = params.cipherSuite; } }),
    deviceCrypto: makeFakeDeviceCrypto(),
    callId: CALL_ID,
    membershipEpoch: 1,
    relayNonce: new Uint8Array(32).fill(0x55),
    mediaMode: 1,
    initiator: true,
    localDeviceId: LOCAL_ID,
    peerDeviceId: PEER_ID,
    mediaProfile: 1,
    localSigningKeyPair: { privateKey: {}, publicJwk: { tag: 0x04 } },
    peerSigningPublicJwk: { tag: 0x05 },
    sendControl: async (wire) => { sent.push(wire); },
  });

  assert.equal(coordinator.cipherSuite, 2);
  await coordinator.begin();
  assert.equal(sent.length, 1);

  const peerShares = new Uint8Array(64);
  peerShares.fill(0x66, 0, 32);
  peerShares.fill(0x77, 32, 64);
  const res = await coordinator.accept({
    kind: 'key_share',
    phase: 1,
    callId: CALL_ID,
    membershipEpoch: 1,
    senderDeviceId: PEER_ID,
    recipientDeviceId: LOCAL_ID,
    payload: peerShares,
  });
  assert.equal(res.mediaReady, false);
  assert.equal(capturedSuite, 2);
  coordinator.close();
});

test('handshake coordinator allows explicit legacy suite 1 and fails closed on unknown suite IDs', async () => {
  const Coordinator = loadCoordinator();
  let capturedSuite = null;
  const legacy = Coordinator.create({
    core: makeFakeCore({ onTranscript: (params) => { capturedSuite = params.cipherSuite; } }),
    deviceCrypto: makeFakeDeviceCrypto(),
    callId: CALL_ID,
    membershipEpoch: 1,
    relayNonce: new Uint8Array(32).fill(0x55),
    mediaMode: 1,
    initiator: true,
    localDeviceId: LOCAL_ID,
    peerDeviceId: PEER_ID,
    mediaProfile: 1,
    cipherSuite: 1,
    localSigningKeyPair: { privateKey: {}, publicJwk: { tag: 0x04 } },
    peerSigningPublicJwk: { tag: 0x05 },
    sendControl: async () => {},
  });
  assert.equal(legacy.cipherSuite, 1);
  await legacy.begin();
  const peerShares = new Uint8Array(64).fill(0x66);
  await legacy.accept({
    kind: 'key_share',
    phase: 1,
    callId: CALL_ID,
    membershipEpoch: 1,
    senderDeviceId: PEER_ID,
    recipientDeviceId: LOCAL_ID,
    payload: peerShares,
  });
  assert.equal(capturedSuite, 1);
  legacy.close();

  for (const badSuite of [0, 3, 99, '2', null]) {
    assert.throws(() => Coordinator.create({
      core: makeFakeCore(),
      deviceCrypto: makeFakeDeviceCrypto(),
      callId: CALL_ID,
      membershipEpoch: 1,
      relayNonce: new Uint8Array(32).fill(0x55),
      mediaMode: 1,
      initiator: true,
      localDeviceId: LOCAL_ID,
      peerDeviceId: PEER_ID,
      mediaProfile: 1,
      cipherSuite: badSuite,
      localSigningKeyPair: { privateKey: {}, publicJwk: { tag: 0x04 } },
      peerSigningPublicJwk: { tag: 0x05 },
      sendControl: async () => {},
    }));
  }
});

test('handshake coordinator refuses media session before mutual key confirmation', async () => {
  const Coordinator = loadCoordinator();
  const coordinator = Coordinator.create({
    core: makeFakeCore(),
    deviceCrypto: makeFakeDeviceCrypto(),
    callId: CALL_ID,
    membershipEpoch: 1,
    relayNonce: new Uint8Array(32).fill(0x55),
    mediaMode: 1,
    initiator: true,
    localDeviceId: LOCAL_ID,
    peerDeviceId: PEER_ID,
    mediaProfile: 1,
    cipherSuite: 2,
    localSigningKeyPair: { privateKey: {}, publicJwk: { tag: 0x04 } },
    peerSigningPublicJwk: { tag: 0x05 },
    sendControl: async () => {},
  });
  assert.equal(coordinator.mediaReady, false);
  assert.throws(() => coordinator.mediaSession(0, 1));
  coordinator.close();
});

test('security.js source snapshot reports suite 2 AES-256-GCM + ChaCha20-Poly1305', () => {
  const source = fs.readFileSync(path.join(WEB_DIR, 'security.js'), 'utf8');
  assert.match(source, /call_media_suite_active:\s*'v2_aes256gcm_chacha20poly1305'/);
  assert.match(source, /call_media_distinct_algorithms:\s*true/);
  assert.match(source, /prefer_v2_aes256gcm_chacha20poly1305_legacy_v1_explicit_only_fail_closed_on_mismatch/);
});
