const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');
const androidDir = 'apps/android/app/src/main/java/io/serein/chat';
const iosDir = 'apps/ios/SereinChat';

test('Android rings with the operating system ringtone, not a bundled or synthesised tone', () => {
  const ringer = read(`${androidDir}/SereinCallRinger.java`);
  assert.match(ringer, /RingtoneManager\.getDefaultUri\(RingtoneManager\.TYPE_RINGTONE\)/);
  assert.match(ringer, /candidate\.setAudioAttributes/);
  assert.match(ringer, /AudioAttributes\.USAGE_NOTIFICATION_RINGTONE/);
  assert.match(ringer, /candidate\.setLooping\(true\)/);
  assert.match(ringer, /candidate\.play\(\)/);
  // The OS owns volume and ringer mode: silent never rings, vibrate-only only vibrates.
  assert.match(ringer, /manager\.getRingerMode\(\)/);
  assert.match(ringer, /AudioManager\.RINGER_MODE_NORMAL/);
  assert.match(ringer, /AudioManager\.RINGER_MODE_SILENT/);
  assert.match(ringer, /VibrationEffect\.createWaveform\(VIBRATION_PATTERN, 0\)/);
  assert.match(ringer, /VibratorManager/);
  // No audio asset and no tone synthesis in the Android ringer.
  assert.doesNotMatch(ringer, /MediaPlayer|ToneGenerator|createOscillator|res\/raw|R\.raw\./);
});

test('Android presents the invite as a call: full-screen, CATEGORY_CALL, bounded, cancellable', () => {
  const ringer = read(`${androidDir}/SereinCallRinger.java`);
  const manifest = read('apps/android/app/src/main/AndroidManifest.xml');
  assert.match(ringer, /NotificationManager\.IMPORTANCE_HIGH/);
  // A silent channel is required: RingtoneManager already produces the ringtone.
  assert.match(ringer, /channel\.setSound\(null, null\)/);
  assert.match(ringer, /setCategory\(Notification\.CATEGORY_CALL\)/);
  assert.match(ringer, /setFullScreenIntent\(pending, true\)/);
  assert.match(ringer, /setOngoing\(true\)/);
  assert.match(ringer, /setTimeoutAfter\(MAX_RING_MS\)/);
  assert.match(ringer, /MAX_RING_MS = 120_000L/);
  assert.match(ringer, /handler\.postDelayed\(deadline, MAX_RING_MS\)/);
  assert.match(ringer, /manager\.cancel\(CALL_NOTIFICATION_ID\)/);
  assert.match(ringer, /SereinNotifications\.permissionGranted\(context\)/);
  assert.match(manifest, /android\.permission\.VIBRATE/);
  assert.match(manifest, /android\.permission\.USE_FULL_SCREEN_INTENT/);
});

test('Android stops ringing on every terminal call path', () => {
  const activity = read(`${androidDir}/SereinConversationActivity.java`);
  assert.match(activity, /private SereinCallRinger callRinger;/);
  assert.match(activity, /private void startIncomingCallRing\(\)[\s\S]*?callRinger\.start\(contact\.optString\("display_name","contact"\),videoInvite\)/);
  assert.match(activity, /SereinUi\.showStyledDialog\(incomingCallDialog,true\);\n\s*startIncomingCallRing\(\);/);
  assert.match(activity, /stopIncomingCallRing\("answered"\)/);
  assert.match(activity, /stopIncomingCallRing\("declined"\)/);
  assert.match(activity, /stopIncomingCallRing\("answered_elsewhere"\)/);
  assert.match(activity, /stopIncomingCallRing\("ring_deadline"\)/);
  assert.match(activity, /stopIncomingCallRing\("teardown"\)/);
  assert.match(activity, /stopIncomingCallRing\("activity_destroyed"\)/);
});

test('iOS rings through CallKit so the OS supplies ringtone, vibration, and call UI', () => {
  const ringer = read(`${iosDir}/SereinCallKitRinger.swift`);
  assert.match(ringer, /import CallKit/);
  assert.match(ringer, /CXProviderConfiguration/);
  assert.match(ringer, /configuration\.supportsVideo = SereinCallCoordinator\.nativeVideoAvailable/);
  assert.match(ringer, /configuration\.includesCallsInRecents = false/);
  assert.match(ringer, /provider\.setDelegate\(self, queue: \.main\)/);
  assert.match(ringer, /provider\.reportNewIncomingCall\(with: callID, update: update\)/);
  assert.match(ringer, /func provider\(_ provider: CXProvider, perform action: CXAnswerCallAction\)/);
  assert.match(ringer, /action\.fulfill\(\)/);
  assert.match(ringer, /func provider\(_ provider: CXProvider, perform action: CXStartCallAction\)/);
  assert.match(ringer, /func provider\(_ provider: CXProvider, perform action: CXAnswerCallAction\)/);
  assert.match(ringer, /func provider\(_ provider: CXProvider, perform action: CXEndCallAction\)/);
  assert.match(ringer, /provider\.reportCall\(with: callID, endedAt: Date\(\), reason: reason\)/);
  // iOS owns the sound: no bundled ringtone, no synthesised tone, no audio playback here.
  assert.doesNotMatch(ringer, /AudioServicesPlaySystemSound|AVAudioPlayer|SystemSoundID|\.caf|\.wav/);
});

test('the iOS coordinator reports invites to CallKit and never invents call state from it', () => {
  const coordinator = read(`${iosDir}/SereinCallCoordinator.swift`);
  const pbxproj = read('apps/ios/SereinChat.xcodeproj/project.pbxproj');
  assert.match(coordinator, /let wakeUpID = SereinWakeUpRouter\.shared\.takeReportedCallID\(for: event\.callID\)[\s\S]{0,240}SereinCallKitRinger\.activeCoordinator = self[\s\S]{0,160}SereinCallKitRinger\.shared\.reportIncoming\(callID: event\.callID, callerName: peerName, hasVideo: videoInvite,\s*\n\s*replacingWakeUpID: wakeUpID,/);
  assert.match(coordinator, /onAnswer: \{ \[weak self\] in\n\s*Task \{ @MainActor in await self\?\.acceptIncomingFromCallKit\(\) \}/);
  assert.match(coordinator, /onDecline: \{ \[weak self\] in\n\s*Task \{ @MainActor in\n\s*guard let self else \{ return \}\n\s*if self\.phase == \.ringing \{ await self\.declineIncoming\(\) \}\n\s*else \{ await self\.endCall\(\) \}/);
  assert.match(coordinator, /private func markMediaConnected\(\)[\s\S]*?SereinCallKitRinger\.shared\.markConnected\(\)/);
  assert.match(coordinator, /private func teardown\(keepStatus: Bool\) \{[\s\S]*?SereinCallKitRinger\.shared\.stop\(reason: \.remoteEnded\)/);
  assert.match(pbxproj, /SereinCallKitRinger\.swift in Sources/);
  assert.match(pbxproj, /path = SereinCallKitRinger\.swift/);
});

test('the Web client mirrors call behaviour with the vibration API and documents OS ownership', () => {
  const ringtone = read('frontend/web/call-ringtone.js');
  assert.match(ringtone, /const VIBRATION_PATTERN = \[0, 800, 600\];/);
  assert.match(ringtone, /global\.navigator\.vibrate/);
  assert.match(ringtone, /get vibrating\(\) \{ return vibrating; \}/);
  assert.match(ringtone, /stopVibration\(\);/);
  assert.match(ringtone, /Android and iOS the OS owns ringing \(RingtoneManager and\s*\n?\s*\* CallKit\)/);
  assert.match(ringtone, /vibrationPattern: VIBRATION_PATTERN/);
  // The web fallback stays bounded and permission-respecting.
  assert.match(ringtone, /ctx\.state !== 'running'/);
  assert.match(ringtone, /maxRingMs/);
});

test('no client ships a bundled ringtone asset', () => {
  const audioExtensions = /\.(caf|wav|mp3|m4a|ogg|opus|aac)$/i;
  const offenders = [];
  const walk = directory => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'build') continue;
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (audioExtensions.test(entry.name)) offenders.push(path.relative(root, full));
    }
  };
  walk(path.join(root, 'apps'));
  walk(path.join(root, 'frontend'));
  assert.deepEqual(offenders, []);
});
