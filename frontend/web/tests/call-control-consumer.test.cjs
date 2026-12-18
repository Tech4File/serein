const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, '../call-control-consumer.js'), 'utf8');
const sandbox = { atob: value => Buffer.from(value, 'base64').toString('binary'), btoa: value => Buffer.from(value, 'binary').toString('base64'), Uint8Array, Map, Object, String, Number, TypeError, RangeError, Error, globalThis: null };
sandbox.globalThis = sandbox;
vm.runInNewContext(source, sandbox, { filename: 'call-control-consumer.js' });
const create = sandbox.SereinCallControlConsumer.create;

const callId = '123e4567-e89b-42d3-a456-426614174000';
const localDevice = '123e4567-e89b-42d3-a456-426614174001';
const peerDevice = '123e4567-e89b-42d3-a456-426614174002';
const peerUser = '123e4567-e89b-42d3-a456-426614174003';
const controlPayload = Buffer.from([1, 2, 3, 4]).toString('base64url');

function phaseOneShare() {
  return Uint8Array.from({ length: 64 }, (_, i) => (i < 32 ? 0x31 : 0x72));
}

function fixture({ pinned = true, verifiedOverride = {}, body = controlPayload, payload = phaseOneShare() } = {}) {
  const calls = { guard: [], decoded: [], delivered: [], closed: 0 };
  const verified = {
    kind: 'key_share',
    callId: uuid(callId),
    membershipEpoch: 1,
    senderDeviceId: uuid(peerDevice),
    recipientDeviceId: uuid(localDevice),
    body: Uint8Array.from([7, 8, 9]),
    ...verifiedOverride,
  };
  const core = {
    async createCallControlReplayGuard(context) {
      calls.guard.push(context);
      return {
        verifyAndAccept(wire, publicKey, fingerprint) {
          calls.wire = { wire, publicKey, fingerprint };
          return verified;
        },
        close() { calls.closed++; },
      };
    },
    async decodeCallSetupBody(input) {
      calls.decoded.push(input);
      return { phase: 1, payload };
    },
  };
  const consumer = create({
    core,
    localDeviceId: localDevice,
    resolvePinnedDevice: async () => pinned ? {
      userId: peerUser,
      deviceId: peerDevice,
      signingPublicSec1: Uint8Array.from({ length: 65 }, (_, i) => i),
      signingFingerprint: Uint8Array.from({ length: 32 }, (_, i) => i),
      trust: 'pinned',
    } : null,
    onControl: async message => calls.delivered.push(message),
  });
  const event = {
    kind: 'control', call_id: callId, membership_epoch: 1,
    sender_user_id: peerUser, sender_device_id: peerDevice,
    control_payload_b64: body,
  };
  return { calls, consumer, event };
}

function uuid(value) {
  return Uint8Array.from(value.replaceAll('-', '').match(/../g), pair => Number.parseInt(pair, 16));
}

test('consumer verifies pinned identity and signed envelope before delivering typed setup body', async () => {
  const { calls, consumer, event } = fixture();
  assert.equal(await consumer.consume(event), true);
  assert.equal(calls.guard.length, 1);
  assert.equal(calls.wire.wire.length, 4);
  assert.equal(calls.decoded[0].kind, 'key_share');
  assert.equal(calls.delivered[0].phase, 1);
  assert.equal(calls.delivered[0].senderDeviceId, peerDevice);
  assert.equal(calls.delivered[0].recipientDeviceId, localDevice);
  await consumer.close();
  assert.equal(calls.closed, 1);
});

test('consumer ignores non-control lifecycle events and rejects unpinned peers', async () => {
  const { calls, consumer, event } = fixture({ pinned: false });
  assert.equal(await consumer.consume({ kind: 'invite' }), false);
  await assert.rejects(consumer.consume(event), /pinned device identity/);
  assert.equal(calls.guard.length, 0);
  consumer.close();
});

test('consumer rejects routed-context mismatch and malformed payloads before callback', async () => {
  const mismatch = fixture({ verifiedOverride: { senderDeviceId: uuid(localDevice) } });
  await assert.rejects(mismatch.consumer.consume(mismatch.event), /does not match the routed event context/);
  assert.equal(mismatch.calls.delivered.length, 0);
  mismatch.consumer.close();

  const malformed = fixture({ body: 'not!base64' });
  await assert.rejects(malformed.consumer.consume(malformed.event), /canonical base64url/);
  assert.equal(malformed.calls.delivered.length, 0);
  malformed.consumer.close();
});

test('phase-one key shares allow the legacy lengths and only known nonzero capability bits', async () => {
  const shares = phaseOneShare();
  for (const mask of [1, 2, 3]) {
    const { calls, consumer, event } = fixture({ payload: Uint8Array.of(...shares, mask) });
    try {
      assert.equal(await consumer.consume(event), true);
      assert.equal(calls.delivered.length, 1);
    } finally { consumer.close(); }
  }
  for (const payload of [shares.subarray(0, 63), Uint8Array.of(...shares, 0),
    Uint8Array.of(...shares, 4), Uint8Array.of(...shares, 3, 0)]) {
    const { calls, consumer, event } = fixture({ payload });
    try {
      await assert.rejects(consumer.consume(event), /Unsupported call video capability record/);
      assert.equal(calls.delivered.length, 0);
    } finally { consumer.close(); }
  }
});

test('concurrent messages share one replay guard for a call direction', async () => {
  const calls = { created: 0, delivered: 0, accepted: false };
  const core = {
    async createCallControlReplayGuard() {
      calls.created++;
      await new Promise(resolve => setTimeout(resolve, 5));
      return {
        verifyAndAccept() {
          if (calls.accepted) throw new Error('Call-control nonce replay rejected.');
          calls.accepted = true;
          return { kind: 'key_share', callId: uuid(callId), membershipEpoch: 1,
            senderDeviceId: uuid(peerDevice), recipientDeviceId: uuid(localDevice),
            body: phaseOneShare() };
        },
        close() {},
      };
    },
    async decodeCallSetupBody({ body }) { return { phase: 1, payload: body }; },
  };
  const consumer = create({ core, localDeviceId: localDevice,
    resolvePinnedDevice: async () => ({ userId: peerUser, deviceId: peerDevice,
      signingPublicSec1: new Uint8Array(65), signingFingerprint: new Uint8Array(32), trust: 'pinned' }),
    onControl: async message => { if (message.kind !== 'rejected') calls.delivered++; },
  });
  const event = { kind: 'control', call_id: callId, membership_epoch: 1,
    sender_user_id: peerUser, sender_device_id: peerDevice, control_payload_b64: controlPayload };
  const results = await Promise.allSettled([consumer.consume(event), consumer.consume(event)]);
  assert.equal(calls.created, 1);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(calls.delivered, 1);
  consumer.close();
});

test('consumer refuses unsupported setup phases and closed consumers', async () => {
  const { calls, consumer, event } = fixture();
  calls.decoded.push();
  const core = {
    async createCallControlReplayGuard() { return { verifyAndAccept: () => ({ kind: 'key_confirmation', callId: uuid(callId), membershipEpoch: 1, senderDeviceId: uuid(peerDevice), recipientDeviceId: uuid(localDevice), body: Uint8Array.of(1) }), close() {} }; },
    async decodeCallSetupBody() { return { phase: 9, payload: Uint8Array.of(1) }; },
  };
  const bad = create({ core, localDeviceId: localDevice, resolvePinnedDevice: async () => ({
    userId: peerUser, deviceId: peerDevice, signingPublicSec1: new Uint8Array(65), signingFingerprint: new Uint8Array(32), trust: 'pinned',
  }), onControl() {} });
  await assert.rejects(bad.consume(event), /Unsupported call key-confirmation phase/);
  bad.close();
  await assert.rejects(bad.consume(event), /consumer is closed/);
  consumer.close();
});
