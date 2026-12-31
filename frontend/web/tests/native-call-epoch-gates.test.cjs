'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = name => fs.readFileSync(path.join(root, name), 'utf8');
const android = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java');
const androidUi = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
const ios = read('apps/ios/SereinChat/SereinCallCoordinator.swift');

test('Android retains early hub membership without advertising authenticated media', () => {
  assert.match(android, /if \(handshake == null \|\| callLifecycle == null\) \{[\s\S]*?pendingJoinedEpoch = joinedEpoch/);
  assert.match(android, /startHandshakeLocked\(event\);[\s\S]*?applyJoinedEpochLocked\(pendingJoinedEpoch, pendingJoinedEvent\)/);
  assert.match(android, /joinedEpoch <= activeMembershipEpoch/);
  assert.match(android, /joinedEpoch != activeMembershipEpoch \+ 1/);
  assert.match(android, /joined != 2 \|\| !local \|\| !peer/);
  assert.match(android, /!hubMemberJoined \|\| !endpointKeysConfirmed \|\| endpointReadyNotified/);
  assert.match(android, /pendingJoinedEpoch = 0; pendingJoinedEvent = null; hubMemberJoined = false/);
});
test('iOS binds a join to the active call and advances the media epoch before capture', () => {
  assert.match(ios, /case "participant_joined":[\s\S]*?guard event.callID == callID/);
  assert.match(ios, /event.membershipEpoch > membershipEpoch/);
  assert.match(ios, /if handshake == nil \|\| lifecycle == nil \{[\s\S]*?pendingJoinedEvent = event/);
  assert.match(ios, /applyJoinedEpoch\(joined\)/);
  assert.match(ios, /epoch - membershipEpoch == 1/);
  assert.match(ios, /joined\.count == 2,[\s\S]*?\$0\.deviceID == localDeviceID[\s\S]*?\$0\.deviceID == peerDeviceID/);
  assert.match(ios, /verifyMembershipEpoch\(expected: epoch, peer: epoch\)[\s\S]*?membershipEpoch = epoch[\s\S]*?hubMemberJoined = true/);
  assert.match(ios, /guard !isGroupCall, activeRoomCommit == nil,\s*keysConfirmed, hubMemberJoined, audio == nil/);
});
test('Android video requires a verified native profile and an explicit camera grant', () => {
  assert.match(android, /mediaMode != 2 \|\| !nativeVideoAvailable \|\| !cameraGranted\(\)/,
    'the controller refuses video without a verified profile and camera permission');
  assert.match(android, /BuildConfig\.DEBUG && SereinAndroidVideoCodec\.isSupported\(this\.context\)/,
    'release advertisement stays disabled until device validation');
  assert.match(android, /requireMicrophonePermission\(\);/,
    'no call starts or answers without an explicit microphone grant');
  const start = androidUi.match(/private void continueAndroidStart\(int mode\)\{([\s\S]*?)\n    \}/);
  const answer = androidUi.match(/private void answerAndroidInvite\(JSONObject invite,boolean withVideo\)\{([\s\S]*?)\n    \}/);
  assert.ok(start && answer, 'explicit start and answer handlers exist');
  for (const body of [start[1], answer[1]]) {
    assert.match(body, /checkSelfPermission\(android\.Manifest\.permission\.CAMERA\)[\s\S]*?requestPermissions\(new String\[\]\{android\.Manifest\.permission\.CAMERA\},REQUEST_CALL_CAMERA_PERMISSION\)/);
  }
  assert.match(android, /startVideoLocked\(\)[\s\S]*?handshake\.videoProfile\(\)/,
    'video starts only from the confirmed profile, never from the requested mode');
  assert.match(androidUi, /Connected: encrypted [\s\S]{0,100}cancelAndroidCallDeadline\(activeControlCallId\)/);
});
