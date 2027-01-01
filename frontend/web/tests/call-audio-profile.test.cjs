const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

function loadProfile(sandbox = {}) {
  const context = vm.createContext({ ...sandbox });
  vm.runInContext(read('frontend/web/call-profile.js'), context);
  return context;
}

test('the audio profile rule sends any call involving an iOS client to the PCM16 profile', () => {
  const sandbox = loadProfile({ console });
  const { negotiateAudioProfile, profiles } = sandbox.SereinCallProfile;
  assert.equal(profiles.OPUS, 1);
  assert.equal(profiles.PCM16, 2);
  // local side is iOS
  assert.equal(negotiateAudioProfile({ localPlatform: 'ios', peerPlatforms: ['android'] }), 2);
  assert.equal(negotiateAudioProfile({ localPlatform: 'iOS ', peerPlatforms: [] }), 2);
  // peer side is iOS
  assert.equal(negotiateAudioProfile({ localPlatform: 'web', peerPlatforms: ['ios'] }), 2);
  assert.equal(negotiateAudioProfile({ localPlatform: 'android', peerPlatforms: ['web', 'ios'] }), 2);
});

test('web and Android endpoints keep the Opus profile when no Apple client is involved', () => {
  const sandbox = loadProfile({ console });
  const { negotiateAudioProfile } = sandbox.SereinCallProfile;
  assert.equal(negotiateAudioProfile({ localPlatform: 'web', peerPlatforms: ['android'] }), 1);
  assert.equal(negotiateAudioProfile({ localPlatform: 'android', peerPlatforms: ['web'] }), 1);
  assert.equal(negotiateAudioProfile({ localPlatform: 'web', peerPlatforms: [] }), 1);
  assert.equal(negotiateAudioProfile(), 1);
  assert.equal(negotiateAudioProfile({ localPlatform: '', peerPlatforms: [null, undefined, 42] }), 1);
});

test('the PCM16 profile keeps one 20 ms frame inside a single MOQT media object', () => {
  const sandbox = loadProfile({ console });
  const pcm = sandbox.SereinCallProfile.pcm16;
  assert.equal(pcm.sampleRate, 16_000);
  assert.equal(pcm.frameSamples, 320);
  assert.equal(pcm.frameBytes, 640);
  assert.equal(pcm.frameSamples / pcm.sampleRate, 0.02);
  assert.equal(pcm.frameSamples * 2, pcm.frameBytes);
  // Raw PCM frame must fit the encrypted fragment payload budget
  // of one MOQT object (900 B object - 20 B packet header - 69 B SCMF header).
  assert.ok(pcm.frameBytes + 128 <= 811, 'one PCM frame and overhead fit inside a single media object');
});

test('browser capability gating matches the negotiated profile', () => {
  const sandbox = loadProfile({ console });
  const { browserSupports, profiles } = sandbox.SereinCallProfile;
  assert.equal(browserSupports(profiles.PCM16, { audioWorklet: true, getUserMedia: true }), true);
  assert.equal(browserSupports(profiles.PCM16, { audioWorklet: true, getUserMedia: true, audioEncoder: true }), true);
  assert.equal(browserSupports(profiles.PCM16, { audioWorklet: true }), false);
  assert.equal(browserSupports(profiles.OPUS, { audioWorklet: true, getUserMedia: true, audioEncoder: true, audioDecoder: true }), true);
  assert.equal(browserSupports(profiles.OPUS, { audioWorklet: true, getUserMedia: true }), false);
  assert.equal(browserSupports(99, { audioWorklet: true, getUserMedia: true }), false);
});

test('Web audio session implements the PCM16 branch and only requires WebCodecs for Opus', () => {
  const session = read('frontend/web/call-audio-session.js');
  assert.match(session, /const PCM16_PROFILE = 2;/);
  assert.match(session, /const PCM16_SAMPLE_RATE = 16_000;/);
  assert.match(session, /const PCM16_FRAME_BYTES = 640;/);
  assert.match(session, /audioProfile = 1/);
  assert.match(session, /function queuePcmCapture\(input\)/);
  assert.match(session, /function sendPcmFrame\(frame\)/);
  assert.match(session, /function playPcm16\(bytes\)/);
  assert.match(session, /playPcm16\(clear\);/);
  assert.match(session, /audioProfile === PCM16_PROFILE \? false : !opusReady/);
  assert.match(session, /\[1, 2\]\.includes\(audioProfile\)/);
});

test('the Web client carries the negotiated profile into the handshake and the audio session', () => {
  const app = read('frontend/web/app.js');
  const handshake = read('frontend/web/call-handshake-coordinator.js');
  const html = read('frontend/web/index.html');
  assert.match(app, /peer\s*=\s*await resolvePinnedCallDevice\(peerUserId,\s*peerDeviceId\)/);
  assert.match(app, /peerPlatform\s*=\s*platformCodeFor\(peer\.platform\)/);
  assert.match(app, /await window\.SereinCore\.callMediaProfiles\(\{\s*localPlatform,\s*peerPlatform,/);
  assert.match(app, /mediaProfile:\s*profiles\.packed,\s*localVideoCapabilities:\s*localVideoCaps,\s*localPlatform,\s*peerPlatform/);
  assert.match(app, /call\.audioProfile\s*=\s*handshake\.audioProfile;\s*call\.videoProfile\s*=\s*handshake\.videoProfile;/);
  assert.equal((app.match(/const audioProfile\s*=\s*callHandshakeCoordinator\.audioProfile;/g) || []).length, 2);
  assert.match(app, /peerCallPlatforms\.set\(String\(device\.id\),\s*devicePlatform\)/);
  assert.doesNotMatch(handshake, /mediaProfile: 1/);
  assert.match(handshake, /relayNonce:\s*nonce,\s*mediaProfile,/);
  assert.match(handshake, /A negotiated call media profile is required\./);
  const profileIndex = html.indexOf('call-profile.js');
  assert.ok(profileIndex > 0, 'call-profile.js must be served');
  assert.ok(profileIndex < html.indexOf('call-audio-session.js'), 'call-profile.js must load before the audio session');
});

test('Android and iOS bind the same negotiated profile into the handshake transcript', () => {
  const androidRule = read('apps/android/app/src/main/java/io/serein/chat/SereinCallAudioProfile.java');
  const androidHandshake = read('apps/android/app/src/main/java/io/serein/chat/SereinCallHandshakeCoordinator.java');
  const androidController = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java');
  const androidMedia = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaSession.java');
  const iosEngine = read('apps/ios/SereinChat/SereinChatEngine.swift');
  const iosHandshake = read('apps/ios/SereinChat/SereinCallHandshakeCoordinator.swift');
  const iosMedia = read('apps/ios/SereinChat/SereinCallAudioMedia.swift');
  assert.match(androidRule, /static final int PCM16 = 2;/);
  assert.match(androidRule, /isIos\(localPlatform\) \|\| isIos\(peerPlatform\) \? PCM16 : OPUS/);
  assert.match(androidHandshake, /int mediaProfile, boolean initiator/);
  assert.match(androidHandshake, /relayNonce, mediaProfile,/);
  assert.doesNotMatch(androidHandshake, /relayNonce, 1,/);
  assert.match(androidController, /int packedProfile = SereinCoreNative\.callMediaProfiles\(/);
  assert.match(androidController, /activeMediaProfile = SereinCoreNative\.callMediaAudioProfile\(packedProfile\)/);
  assert.match(androidController, /activeMembershipEpoch, activeMediaProfile,\s*nextAudioObjectId, callLifecycle/);
  assert.match(androidMedia, /if \(audioProfile == SereinCallAudioProfile\.PCM16\) \{ runPcmMedia\(\); return; \}/);
  assert.match(androidMedia, /private void runPcmMedia\(\)/);
  assert.match(androidMedia, /SereinCallAudioProfile\.PCM16_FRAME_BYTES \* 4/);
  assert.match(iosEngine, /static func negotiatedAudioProfile\(localPlatform: String, peerPlatforms: \[String\]\) -> UInt16/);
  // iOS also delegates the decision to the bundled core.
  assert.match(iosEngine, /SereinCoreBridge\.callAudioProfile\(localPlatform: local, peerPlatform: local\)/);
  assert.match(iosEngine, /case "ios", "ipados": return SereinCoreBridge\.CallPlatform\.ios\.rawValue/);
  assert.match(iosHandshake, /mediaProfile: mediaProfile,/);
  assert.doesNotMatch(iosHandshake, /mediaProfile: 1,/);
  assert.match(iosMedia, /static let audioProfile: UInt16 = 2/);
  assert.match(iosMedia, /static let frameBytes: Int = 640/);
  assert.match(iosMedia, /AVAudioEngine/);
  assert.match(iosMedia, /guard session\.recordPermission\s*==\s*\.granted else/);
  const coordinator = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
  assert.match(coordinator, /AVAudioSession\.sharedInstance\(\)\.requestRecordPermission/);
});

test('iOS decodes the peer device platform from the authenticated key directory', () => {
  const api = read('apps/ios/SereinChat/SereinAPI.swift');
  const engine = read('apps/ios/SereinChat/SereinChatEngine.swift');
  const backend = read('backend/src/main.rs');
  assert.match(api, /var platform: String\?/);
  assert.match(engine, /platform: \(entry\["platform"\] as\? String\) \?\? ""/);
  assert.match(engine, /let platform: String/);
  assert.match(backend, /d\.platform/);
});
