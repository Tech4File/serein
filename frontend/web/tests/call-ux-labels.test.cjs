const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

const iosView = read('apps/ios/SereinChat/SereinCallView.swift');
const iosCoordinator = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
const androidActivity = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
const webApp = read('frontend/web/app.js');

test('the caller escalates Calling… → Ringing… only when the hub delivered the invite', () => {
  // iOS: "Ringing…" is gated on the hub's own delivered event, never on the local send.
  assert.match(iosView, /case \.preparing: return "Calling…"/);
  assert.match(iosView, /case \.dialing: return calls\.inviteDelivered \? "Ringing…" : "Calling…"/);
  assert.match(iosCoordinator, /case "calling":[\s\S]{0,200}inviteDelivered = true/);
  assert.match(iosCoordinator, /@Published private\(set\) var inviteDelivered = false/);

  // Android: the "calling" ack is the delivery proof, so it must say so.
  assert.match(androidActivity, /case "calling": setCallStatus\("Ringing\\u2026 the hub authorized this call and delivered the invitation to the pinned recipient device\./);
  assert.doesNotMatch(androidActivity, /recipient delivery is not yet confirmed/);

  // Web: the local send says CALLING, the hub ack promotes it to RINGING.
  assert.match(webApp, /status:\s*'CALLING · REQUEST SENT'/);
  assert.match(webApp, /setActiveCallStatus\('RINGING · INVITE DELIVERED'/);
  assert.doesNotMatch(webApp, /CALLING · INVITE QUEUED/);
});

test('Connecting…, Connected and Reconnecting… stay distinct on every client', () => {
  // iOS has a real reconnecting phase that is busy but is not Connected.
  assert.match(iosView, /case \.connecting: return "Connecting…"/);
  assert.match(iosView, /case \.reconnecting: return "Reconnecting…"/);
  assert.match(iosView, /case \.connected: return "Connected"/);
  assert.match(iosCoordinator, /case reconnecting[\s\S]{0,220}case connected/);
  assert.match(iosCoordinator, /case \.preparing, \.dialing, \.ringing, \.connecting, \.reconnecting, \.connected: return true/);

  // Android: the connected timer only starts from verified bidirectional media.
  assert.match(androidActivity, /if\(!callMediaConnected\|\|callDurationRunnable!=null\)return;/);
  assert.match(androidActivity, /encrypted audio verified in both directions/);

  // Web: the same three states are separate rendered statuses.
  assert.match(webApp, /'CONNECTING · ENDPOINT KEY SETUP'/);
  assert.match(webApp, /'CONNECTED · ENCRYPTED AUDIO BOTH WAYS'/);
  assert.match(webApp, /'RECONNECTING · MEDIA PAUSED'/);
  assert.match(webApp, /'RECONNECTING · PROVING CALL KEYS'/);
});

test('an accepted call never advertises unimplemented media as pending work', () => {
  assert.doesNotMatch(androidActivity, /Answer accepted by the hub; connecting for endpoint setup\. Audio\/video is not implemented\./);
  assert.match(androidActivity, /Answer accepted by the hub\. Connecting\\u2026 endpoint setup is running; Connected appears only after encrypted audio is verified in both directions\./);
  // Native video is real source now, but it must stay gated and cannot claim Connected from a mode.
  assert.match(androidActivity, /nativeVideoAvailable\(\)/, 'Android video gating must be explicit');
  assert.match(iosCoordinator, /nativeVideoAvailable/, 'iOS video gating must be explicit');
  assert.doesNotMatch(androidActivity, /Android video capture\/playback is not implemented/);
  assert.match(iosCoordinator, /guard mediaMode == 1 \|\| \(mediaMode == 2 && Self\.nativeVideoAvailable\)/);
  // The browser H.264 codec is a separate unfinished milestone and must say so.
  assert.match(webApp, /const vp8\s*=\s*call\.mediaMode\s*===\s*2\s*&&\s*localPlatform\s*===\s*1\s*&&\s*peerPlatform\s*===\s*1\s*\?\s*1\s*:\s*0;/);
  assert.match(webApp, /if\s*\(call\.videoProfile\s*!==\s*1\)\s*return\s*\{\s*started:\s*false,/);
});
