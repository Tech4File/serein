const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../call-session-control.js'), 'utf8');
const CALLER = '123e4567-e89b-42d3-a456-426614174000';
const INVITEE = '523e4567-e89b-42d3-a456-426614174000';
const LOCAL_DEVICE = '223e4567-e89b-42d3-a456-426614174001';
const REMOTE_DEVICE_B = '323e4567-e89b-42d3-a456-426614174002';
const REMOTE_DEVICE_A = '323e4567-e89b-42d3-a456-426614174001';
const CALL_ID = '423e4567-e89b-42d3-a456-426614174003';

function harness() {
  const sent = [];
  const signed = [];
  const context = {
    Uint8Array, TextDecoder, JSON, Object, Array, String, Number, TypeError, RangeError, Error,
    Set, Map,
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    crypto: { randomUUID: () => CALL_ID, getRandomValues(bytes) { bytes.fill(9); return bytes; } },
  };
  context.globalThis = context;
  vm.runInNewContext(source, context, { filename: 'call-session-control.js' });
  const core = {
    async callControlSigningBytes(input) {
      signed.push({ ...input, callId: input.callId.slice(), senderDeviceId: input.senderDeviceId.slice(), recipientDeviceId: input.recipientDeviceId.slice(), nonce: input.nonce.slice(), body: input.body.slice() });
      return Uint8Array.from([1, 2, 3, ...input.body]);
    },
    async encodeSignedCallControl(input) {
      signed[signed.length - 1].signatureDer = input.signatureDer.slice();
      return Uint8Array.from([0x53, input.kind === 'create_call' ? 4 : input.kind === 'accept_call' ? 5 : 6]);
    },
  };
  const deviceCrypto = { async signCallHandshakeTranscript(key, bytes) { assert.equal(key, 'signing-private-key'); assert.ok(bytes.length > 3); return Uint8Array.from([0x30, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]); } };
  const transport = { async sendCallControl(value) { sent.push(value); } };
  const client = context.SereinCallSessionControl.create({ core, deviceCrypto, signingPrivateKey: 'signing-private-key', localDeviceId: LOCAL_DEVICE, transport });
  return { client, sent, signed, context };
}

function eventWire(event) {
  return Buffer.from(JSON.stringify(event)).toString('base64url');
}

test('one-to-one call creation signs the target and canonical QUIC control envelope', async () => {
  const { client, sent, signed } = harness();
  const callId = await client.createOneToOne({ callId: CALL_ID, recipientUserId: CALLER, recipientDeviceIds: [REMOTE_DEVICE_B, REMOTE_DEVICE_A], mediaMode: 1 });
  assert.equal(callId, CALL_ID);
  assert.equal(sent.length, 1);
  assert.equal(signed.length, 1);
  assert.equal(signed[0].kind, 'create_call');
  assert.equal(signed[0].membershipEpoch, 1);
  assert.equal(Buffer.from(signed[0].recipientDeviceId).toString('hex'), REMOTE_DEVICE_A.replaceAll('-', ''));
  assert.equal(signed[0].body[0], 1);
  assert.equal(signed[0].body[1], 1);
  assert.equal(signed[0].body[2], 1);
  assert.equal(Buffer.from(signed[0].body.slice(3)).toString('hex'), CALLER.replaceAll('-', ''));
  assert.ok(signed[0].nonce.every(byte => byte === 9));
  client.close();
});

test('incoming answer and decline controls bind to the exact inviter device and call epoch', async () => {
  const { client, sent, signed } = harness();
  const invite = { kind: 'invite', call_id: CALL_ID, caller_user_id: CALLER, caller_device_id: REMOTE_DEVICE_A, membership_epoch: 1, media_mode: 'audio' };
  await client.answerInvite(invite);
  await client.declineInvite(invite);
  assert.equal(signed.length, 2);
  assert.deepEqual(signed.map(item => item.kind), ['accept_call', 'decline_call']);
  for (const message of signed) {
    assert.equal(message.membershipEpoch, 1);
    assert.equal(Buffer.from(message.recipientDeviceId).toString('hex'), REMOTE_DEVICE_A.replaceAll('-', ''));
    assert.deepEqual(Array.from(message.body), [1]);
  }
  await client.leaveCall({ callId: CALL_ID, membershipEpoch: 2, recipientDeviceId: REMOTE_DEVICE_A });
  assert.equal(signed[2].kind, 'leave_call');
  assert.equal(signed[2].membershipEpoch, 2);
  assert.equal(sent.length, 3);
  await client.sendSignedControlWire(Uint8Array.from([9, 8, 7]));
  assert.equal(sent[3], Buffer.from([9, 8, 7]).toString('base64url'));
  client.close();
  await assert.rejects(client.answerInvite(invite), /closed/);
});

test('server call events are size-bounded, exact-type and schema validated before routing to UI', () => {
  const { client } = harness();
  const invite = { kind: 'invite', call_id: CALL_ID, caller_user_id: CALLER, caller_device_id: REMOTE_DEVICE_A, media_mode: 'video', membership_epoch: 1, relay_nonce_b64: 'A'.repeat(43), participants: [{ user_id: CALLER, device_id: REMOTE_DEVICE_A, joined: true }, { user_id: INVITEE, device_id: null, joined: false }] };
  const parsed = client.decodeHubEvent({ kind: 'control', message_type: 0x3f02, body_b64: eventWire(invite) });
  assert.equal(parsed.call_id, CALL_ID);
  assert.equal(client.decodeHubEvent({ kind: 'control', message_type: 1, body_b64: eventWire(invite) }), null);
  assert.equal(client.decodeHubEvent({ kind: 'object', message_type: 0x3f02, body_b64: eventWire(invite) }), null);
  assert.throws(() => client.decodeHubEvent({ kind: 'control', message_type: 0x3f02, body_b64: eventWire({ ...invite, membership_epoch: 0 }) }), /schema/);
  assert.throws(() => client.decodeHubEvent({ kind: 'control', message_type: 0x3f02, body_b64: eventWire({ ...invite, participants: [] }) }), /schema/);
  assert.throws(() => client.decodeHubEvent({ kind: 'control', message_type: 0x3f02, body_b64: eventWire({ ...invite, participants: [invite.participants[0], invite.participants[0]] }) }), /roster/);
  client.close();
});

test('call creation rejects group expansion, malformed IDs, self-targeting, and duplicate devices', async () => {
  const { client } = harness();
  await assert.rejects(client.createOneToOne({ recipientUserId: CALLER, recipientDeviceIds: [REMOTE_DEVICE_A, REMOTE_DEVICE_A], mediaMode: 1 }), /duplicated/);
  await assert.rejects(client.createOneToOne({ recipientUserId: CALLER, recipientDeviceIds: [LOCAL_DEVICE], mediaMode: 1 }), /includes this device/);
  await assert.rejects(client.createOneToOne({ recipientUserId: CALLER, recipientDeviceIds: [REMOTE_DEVICE_A], mediaMode: 3 }), /audio or video/);
  await assert.rejects(client.createOneToOne({ recipientUserId: CALLER, recipientDeviceIds: [], mediaMode: 1 }), /eligible recipient/);
  client.close();
});

test('Web QUIC call setup authenticates pinned peers and runs both endpoint key-confirmation layers', () => {
  const app = fs.readFileSync(path.resolve(__dirname, '../app.js'), 'utf8');
  assert.match(app, /SereinCallControlConsumer\.create\(/);
  assert.match(app, /SereinCallHandshakeCoordinator\.create\(/);
  // Require the same captured consumer after the active-call guard. Whitespace accepts LF or CRLF.
  assert.match(app, /const (\w+)\s*=\s*callControlConsumer;\s*if\s*\(!\1\s*\|\|\s*activeCallState\?\.callId\s*!==\s*event\.call_id\s*\|\|\s*activeCallState\.ending\)\s*continue;\s*const \w+\s*=\s*activeCallState;\s*try\s*\{\s*await \1\.consume\(event\)/);
  assert.match(app, /peer\.signingTrusted/);
  assert.match(app, /signingPublicSec1,\s*signingFingerprint/);
  assert.match(app, /sendSignedControlWire\(wire\)/);
  assert.match(app, /ENDPOINT KEYS VERIFIED · WAITING FOR HUB/);
  assert.match(app, /participant_joined/);
  assert.doesNotMatch(app, /mediaReady\(\).*Connected/);
});

test('losing invite devices stop ringing when the hub reports the winning answer device', () => {
  const app = fs.readFileSync(path.resolve(__dirname, '../app.js'), 'utf8');
  assert.match(app, /incomingCallState\s*&&\s*event\.call_id\s*===\s*incomingCallState\.call_id/);
  assert.match(app, /event\.kind\s*===\s*'participant_connecting'/);
  assert.match(app, /claimed\?\.device_id\s*&&\s*claimed\.device_id\s*!==\s*state\.device\?\.id/);
  assert.match(app, /This invitation was answered on another device\. Ringing stopped here\./);
});

test('Web app no longer presents the transport-only diagnostic or demo call controls', () => {
  const root = path.resolve(__dirname, '../../..');
  const html = fs.readFileSync(path.join(root, 'frontend/web/index.html'), 'utf8');
  const app = fs.readFileSync(path.join(root, 'frontend/web/app.js'), 'utf8');
  assert.doesNotMatch(html, /Test authenticated QUIC session|callTransportTest/);
  assert.doesNotMatch(app, /runCallTransportTest|callTransportTest/);
});

test('Android call actions send signed invitation and answer controls without claiming media readiness', () => {
  const root = path.resolve(__dirname, '../../..');
  const activity = fs.readFileSync(path.join(root, 'apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java'), 'utf8');
  assert.doesNotMatch(activity, /CALL PREVIEW|showCallReadinessScreen|minimizedCallPreviewMode|Return to preview/);
  const control = fs.readFileSync(path.join(root, 'apps/android/app/src/main/java/io/serein/chat/SereinCallSessionControl.java'), 'utf8');
  const controller = fs.readFileSync(path.join(root, 'apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java'), 'utf8');
  assert.match(activity, /callController\.createOneToOne\(mode\)/);
  assert.match(activity, /callController\.answerInvite\(invite,video\)/);
  assert.match(activity, /callController\.declineInvite\(invite\)/);
  assert.match(activity, /Endpoint-authenticated two-layer key setup|Endpoint setup and .*media are not ready/);
  assert.match(control, /SereinCoreNative\.callControlSigningBytes/);
  assert.match(control, /SereinCoreNative\.encodeSignedCallControl/);
  assert.match(control, /transport\.sendCallControl\(wire\)/);
  assert.match(controller, /SereinCallNativeTransport\.connect/);
  assert.match(controller, /current\.poll\(10\)/);
  assert.match(controller, /new SereinCallControlConsumer\(localDevice, engine\.callIdentityResolver\(\)\)/);
  assert.match(controller, /new SereinCallHandshakeCoordinator\(/);
  assert.match(controller, /currentConsumer\.consume\(event\)/);
  assert.match(controller, /handshake\.start\(\)/);
  assert.match(controller, /current\.accept\(verified\)/);
  assert.match(controller, /Arrays\.fill\(verified\.payload, \(byte\) 0\)/);
  assert.match(activity, /Both endpoint key layers are confirmed/);
  assert.match(activity, /requestPermissions\(new String\[\]\{android\.Manifest\.permission\.RECORD_AUDIO\}/);
  assert.match(activity, /NOT CONNECTED/);
});

test('iOS call actions are wired to the real QUIC/MOQT coordinator or explicitly unavailable, never a preview screen', () => {
  const root = path.resolve(__dirname, '../../..');
  const product = fs.readFileSync(path.join(root, 'apps/ios/SereinChat/SereinProductView.swift'), 'utf8');
  assert.doesNotMatch(product, /CALL PREVIEW|SereinCallReadinessView|SereinCallMode|minimizedCallPreview|Audio preview|Video preview/);
  assert.match(product, /calls\.openOutgoingPreview\(mediaMode: 1\)/);
  assert.match(product, /SereinCallOverlay\(calls: calls\)/);
  assert.match(product, /calls\.openOutgoingPreview\(mediaMode: 2\)/);
});

test('an invite is answered with the intent this build can actually carry', async () => {
  const { client, signed } = harness();
  const invited = (mediaMode) => ({
    kind: 'invite', call_id: CALL_ID, caller_user_id: CALLER, caller_device_id: REMOTE_DEVICE_A,
    membership_epoch: 1, media_mode: mediaMode, participants: [], relay_nonce_b64: 'A'.repeat(43),
  });
  // Audio request: accept as requested (intent 1).
  await client.answerInvite(invited('audio'));
  assert.equal(signed.at(-1).kind, 'accept_call');
  assert.deepEqual(Array.from(signed.at(-1).body), [1]);
  // Video request: this build has no video path, so it answers audio-only (intent 2)
  // instead of keeping a video label over an audio stream.
  await client.answerInvite(invited('video'));
  assert.deepEqual(Array.from(signed.at(-1).body), [2]);
  // A build that really has video may still accept as requested.
  await client.answerInvite(invited('video'), { video: true });
  assert.deepEqual(Array.from(signed.at(-1).body), [1]);
});
