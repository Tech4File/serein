'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

test('Web exposes a real decoded-video PiP control, not a second media path', () => {
  const html = read('frontend/web/index.html');
  const app = read('frontend/web/app.js');
  assert.match(html, /id="callPreviewPip"/);
  assert.match(app, /document\.pictureInPictureEnabled === true/);
  assert.match(app, /canvas\.captureStream\(15\)/);
  assert.match(app, /await video\.requestPictureInPicture\(\)/);
  assert.match(app, /context\.drawImage\(remote, 0, 0, canvas\.width, canvas\.height\)/);
  assert.match(app, /output\.stream\.getTracks\(\)\.forEach\(track => track\.stop\(\)\)/);
  assert.match(app, /await stopCallPip\(\);/);
  assert.match(app, /if \(callPipOutput\) \{ await stopCallPip\(\); return; \}/);
  const stopVideo = app.match(/function stopCallVideoPlane\(\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(stopVideo, 'the video teardown exists');
  assert.match(stopVideo[1], /void stopCallPip\(\)/, 'video teardown also stops the PiP stream');
  assert.equal((app.match(/\$\('callPreviewEnd'\)\.addEventListener\('click'/g) || []).length, 1);
  assert.doesNotMatch(app, /setCallAudioOutput\(/, 'a removed speaker API must not leave broken wiring');
});

test('iOS gates PiP and audio on real system readiness, and has audio/VoIP modes', () => {
  const video = read('apps/ios/SereinChat/SereinCallVideoMedia.swift');
  const coordinator = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
  const ringer = read('apps/ios/SereinChat/SereinCallKitRinger.swift');
  const project = read('apps/ios/SereinChat.xcodeproj/project.pbxproj');
  assert.match(video, /canStartPictureInPictureAutomaticallyFromInline = false/);
  assert.match(video, /guard !closed, !pipStarting, visible, let pip, pip\.isPictureInPicturePossible/);
  assert.match(video, /renderingAllowed \|\| pipStarting \|\| pip\?\.isPictureInPictureActive == true/);
  assert.match(video, /guard authorized, acceptsRemoteVideo, let remoteAlias/);
  assert.match(video, /pipStarting = true\s+pip\.startPictureInPicture\(\)/);
  assert.match(video, /pictureInPictureControllerDidStopPictureInPicture[\s\S]*?finishPictureInPictureTransition\(controller\)/);
  assert.match(video, /failedToStartPictureInPictureWithError[\s\S]*?finishPictureInPictureTransition\(controller\)/);
  assert.match(video, /self\.pip === controller else \{ return \}\s+self\.pipStarting = false\s+if !self\.acceptsRemoteVideo \{ self\.hideRemote\(\) \}/);
  assert.match(video, /AVSampleBufferDisplayLayer/);
  assert.match(video, /AVPictureInPictureController\.ContentSource\(sampleBufferDisplayLayer/);
  assert.match(ringer, /action\.isMuted/);
  assert.match(ringer, /audioSessionActivated\(\)/);
  assert.match(coordinator, /guard audioSessionActive else/);
  assert.match(coordinator, /stopVideo\(\)/);
  assert.doesNotMatch(video, /setActive\(/);
  assert.doesNotMatch(read('apps/ios/SereinChat/SereinCallAudioMedia.swift'), /setActive\(/);
  assert.match(ringer, /configuration\.supportsVideo = SereinCallCoordinator\.nativeVideoAvailable/);
  assert.match(project, /INFOPLIST_KEY_UIBackgroundModes = "audio voip"/);
  assert.match(project, /A10000000000000000000033 \/\* SereinCore\.xcframework in Frameworks \*\/,\);/);
});

test('Android notification/PiP return paths carry only contact navigation context', () => {
  const service = read('apps/android/app/src/main/java/io/serein/chat/SereinCallForegroundService.java');
  const main = read('apps/android/app/src/main/java/io/serein/chat/MainActivity.java');
  const activity = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  const manifest = read('apps/android/app/src/main/AndroidManifest.xml');
  assert.match(service, /return_to_call_user_id/);
  assert.doesNotMatch(service, /putExtra\("(key|secret|media|epoch|call_id)/i);
  assert.match(main, /private void returnToCallConversation\(\)/);
  assert.match(activity, /protected void onNewIntent\(Intent intent\)/);
  assert.match(activity, /A notification is only navigation, never authority to answer or revive a call\./);
  assert.match(manifest, /foregroundServiceType="microphone\|camera"/);
  assert.match(manifest, /supportsPictureInPicture="true"/);
  assert.match(manifest, /launchMode="singleTop"/);
});
