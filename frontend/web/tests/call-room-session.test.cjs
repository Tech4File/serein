'use strict';
// Regression tests for SereinCallRoomSession and calling safeguards.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const root = path.resolve(__dirname, '../../..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

function loadRoomSession() {
  const sandbox = {
    crypto: webcrypto,
    Uint8Array, DataView, ArrayBuffer, Object, JSON, Promise, Error, TypeError,
    RangeError, Date, Math, BigInt, Number, Array, Set, Map, String, console,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(read('frontend/web/call-room-session.js'), sandbox, { filename: 'call-room-session.js' });
  return sandbox.SereinCallRoomSession;
}

const CALL_ID = '11111111-1111-4111-8111-111111111111';
const USER_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const USER_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const DEV_A = '00000000-0000-4000-8000-00000000000a';
const DEV_B = '00000000-0000-4000-8000-00000000000b';
const DEV_C = '00000000-0000-4000-8000-00000000000c';

test('missing or stale room WASM exports fail closed', () => {
  const Room = loadRoomSession();
  assert.throws(() => Room.create({
    core: { roomCallAvailable: false },
    deviceCrypto: {},
    callId: CALL_ID,
    localAccountId: USER_A,
    localDeviceId: DEV_A,
    localSigningKeyPair: {},
    resolvePinnedDevice: async () => null,
    sendRoomControl: async () => {},
    sendPairControl: async () => {},
  }), /WASM core/);
});

test('audio and video profiles match symmetric cross-platform rules', () => {
  const Room = loadRoomSession();
  assert.equal(Room.chooseAudioProfile([{ platform: 1 }, { platform: 2 }]), 1, 'Web+Android use Opus');
  assert.equal(Room.chooseAudioProfile([{ platform: 1 }, { platform: 3 }]), 2, 'any iOS forces PCM16');
  assert.equal(Room.chooseAudioProfile([{ platform: 2 }, { platform: 3 }]), 2, 'Android+iOS force PCM16');
  assert.equal(Room.chooseVideoProfile([{ platform: 1 }, { platform: 1 }], 2), 1, 'Web-only uses VP8');
  assert.equal(Room.chooseVideoProfile([{ platform: 2 }, { platform: 3 }], 2), 2, 'native-only uses H.264');
  assert.equal(Room.chooseVideoProfile([{ platform: 1 }, { platform: 2 }], 2), 0, 'Web+Android downgrades video to audio-only');
  assert.equal(Room.chooseVideoProfile([{ platform: 1 }, { platform: 1 }], 1), 0, 'audio mode carries no video');
});

test('deterministic leader selects smallest device UUID regardless of input order', () => {
  const Room = loadRoomSession();
  const leader1 = Room.leaderDeviceId([{ deviceId: DEV_C }, { deviceId: DEV_A }, { deviceId: DEV_B }]);
  const leader2 = Room.leaderDeviceId([{ deviceId: DEV_B }, { deviceId: DEV_C }, { deviceId: DEV_A }]);
  assert.equal(leader1, DEV_A);
  assert.equal(leader2, DEV_A);
});

test('room session enforces predecessor envelope epoch vs target handshake epoch and uses exact named core options', () => {
  const src = read('frontend/web/call-room-session.js');
  assert.match(src, /envelopeMembershipEpoch\s*:\s*(?:stage\.|current\.)?predecessorEpoch/);
  assert.match(src, /stage\(\{\s*candidateBody/);
  assert.match(src, /wrapFor\(\{\s*peerDeviceId/);
  assert.match(src, /installFrom\(\{\s*peerDeviceId/);
  assert.match(src, /commit\(\{\s*epoch/);
  assert.match(src, /abort\(\{\s*epoch/);
  assert.match(src, /sealForSignature\(\{\s*mediaKind/);
  assert.match(src, /attachSignature\(\{\s*sealedFrame/);
  assert.doesNotMatch(src, /RTCPeerConnection|WebSocket|localStorage|sessionStorage|indexedDB/);
});

test('abortStage clears staged epoch without dropping active committed room state', () => {
  const src = read('frontend/web/call-room-session.js');
  const abortBody = src.match(/function abortStage\([\s\S]*?\n    \}/);
  assert.ok(abortBody, 'abortStage exists');
  assert.match(abortBody[0], /if \(stage && runtime\)[\s\S]*?runtime\.abort/);
  assert.match(abortBody[0], /clearStage\(\)/);
  assert.doesNotMatch(abortBody[0], /activeTip\s*=\s*null/);
});

test('Web calling fixes for ring nonces, video validation, wire timestamp, and security copy stay in place', () => {
  const sw = read('frontend/web/serein-sw.js');
  const webPush = read('frontend/web/web-push.js');
  const coreBridge = read('frontend/web/core-bridge.js');
  const videoMedia = read('frontend/web/call-video-media.js');
  const videoSession = read('frontend/web/call-video-session.js');
  const app = read('frontend/web/app.js');
  const security = read('frontend/web/security.html');

  assert.match(sw, /forgetNonce/);
  assert.match(webPush, /forgetRingNonce/);
  assert.match(coreBridge, /frameRoomEncodedObjects/);
  assert.match(coreBridge, /decodeRoomMediaObject/);
  assert.match(coreBridge, /createRoomPacketReassembler/);
  assert.match(videoMedia, /Number\(timestamp\)/);
  assert.match(videoSession, /function receive\(bytes,\s*wireTimestampUs/);
  assert.match(app, /'reconnecting'/);
  assert.match(app, /callSecurityLabel/);
  assert.doesNotMatch(security, /no calling companion exists|video is not implemented/i);
});

test('a committed room epoch does not fabricate mutual media or Connected', () => {
  const app = read('frontend/web/app.js');
  const start = app.indexOf('async function onRoomCommitted(');
  const end = app.indexOf('function sameSigningJwk(', start);
  assert.ok(start >= 0 && end > start);
  const body = app.slice(start, end);
  assert.match(body, /GROUP KEYS COMMITTED · MEDIA UNCONFIRMED/);
  assert.doesNotMatch(body, /confirmMutualMedia\(|lifecycle\.mediaReady\(|CONNECTED · GROUP ROOM/);
  assert.match(app, /if \(callRoomSession\?\.committed\) return 'connecting'/);
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java');
  const begin = android.indexOf('private void onRoomCommitted(');
  const finish = android.indexOf('private void startRoomAudio(', begin);
  assert.ok(begin >= 0 && finish > begin);
  assert.doesNotMatch(android.slice(begin, finish), /confirmMutualMedia\(|callLifecycle\.mediaReady\(/);
  assert.match(android.slice(begin, finish), /media connectivity is not yet confirmed/);
});

test('iOS room setup never turns local send and one received frame into group readiness', () => {
  const coordinator = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
  const commit = coordinator.slice(coordinator.indexOf('private func handleRoomCommitted('), coordinator.indexOf('private func startRoomAudioTracks('));
  assert.match(commit, /phase = \.connecting/);
  assert.match(commit, /mediaConnected = false/);
  const observed = coordinator.slice(coordinator.indexOf('private func announceRoomConnectedIfReady()'), coordinator.indexOf('private func stopRoomAudio()', coordinator.indexOf('private func announceRoomConnectedIfReady()')));
  assert.match(observed, /peer receipt and group-wide readiness are not confirmed/);
  assert.doesNotMatch(observed, /phase = \.connected|mediaConnected = true/);
  const view = read('apps/ios/SereinChat/SereinCallView.swift');
  assert.match(view, /calls\.phase == \.connected \|\| calls\.groupAudioActive/);
  assert.match(coordinator, /else if groupAudioActive\s*\{\s*muted = value/);
});


test('iOS resumes only the current committed room after audio interruption', () => {
  const source = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
  const activated = source.slice(source.indexOf('func audioSessionActivated()'), source.indexOf('func audioSessionDeactivated()'));
  assert.match(activated, /if let room = activeRoomCommit, isGroupCall/);
  assert.match(activated, /if !roomAudioStarted \{ startRoomAudioTracks\(room\) \}/);
  const pairwise = source.slice(source.indexOf('private func startAudioIfPossible()'), source.indexOf('private func beginMediaReadiness()'));
  assert.match(pairwise, /guard !isGroupCall, activeRoomCommit == nil/);
  assert.match(source, /roomTrackGeneration == trackGeneration/);
  assert.match(source, /roomTrackGeneration == captureGeneration/);
  assert.match(source, /activeRoomCommit = nil/);
});
