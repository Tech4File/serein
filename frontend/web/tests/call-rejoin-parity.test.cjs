const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

const web = read('frontend/web/call-rejoin.js');
const webApp = read('frontend/web/app.js');
const android = read('apps/android/app/src/main/java/io/serein/chat/SereinCallRejoinDriver.java');
const androidNative = read('apps/android/app/src/main/java/io/serein/chat/SereinCoreNative.java');
const ios = read('apps/ios/SereinChat/SereinCallRejoinDriver.swift');
const iosBridge = read('apps/ios/SereinChat/SereinCoreBridge.swift');
const coreControl = read('crates/serein-core/src/call_control.rs');
const hub = read('backend/src/call_hub.rs');
const apiMain = read('backend/src/main.rs');

test('the rejoin control kind and its body tag are one shared protocol constant', () => {
  // Core owns the wire numbers and the payload shape.
  assert.match(coreControl, /RejoinProof = 9,/);
  assert.match(coreControl, /pub const CALL_REJOIN_PROOF_TAG: u8 = 0x52;/);
  assert.match(coreControl, /9 => Ok\(Self::RejoinProof\),/);
  // Web, Android and iOS all use kind 9 and the 0x52 tag.
  assert.match(web, /const BODY_TAG = 0x52;/);
  assert.match(read('frontend/web/call-session-control.js'), /rejoin_proof: 9/);
  assert.match(read('frontend/web/core-bridge.js'), /rejoin_proof: 9/);
  assert.match(android, /static final int KIND_REJOIN_PROOF = 9;/);
  assert.match(android, /static final byte BODY_TAG = 0x52;/);
  assert.match(ios, /static let controlKindRejoinProof: UInt8 = 9/);
  assert.match(ios, /static let bodyTag: UInt8 = 0x52/);
  // Every client's setup-body codec admits kind 9 and enforces the tagged shape.
  assert.match(androidNative, /kind == 1 \|\| kind == 2 \|\| kind == 9/);
  assert.match(androidNative, /payload\.length != 65 \|\| \(payload\[0\] & 0xff\) != 0x52/);
  assert.match(iosBridge, /kind == 1 \|\| kind == 2 \|\| kind == 9/);
  assert.match(iosBridge, /payload\.count != 65 \|\| payload\.first != 0x52/);
});

test('all three clients resume through the shared core, never through their own crypto', () => {
  // Each driver derives with the outbound session, verifies with the inbound one,
  // and only then asks the shared lifecycle to leave Reconnecting.
  assert.match(web, /await outbound\.rejoinTag\(state\.nonce\)/);
  assert.match(web, /await inbound\.verifyRejoin\(peerNonce, peerTag\)/);
  assert.doesNotMatch(web, /lifecycle\.resumeConnected\(\)/);
  assert.match(webApp, /lifecycle\.resumeConnected\(\)/);

  assert.match(android, /outbound\.rejoinTag\(nonce\)/);
  assert.match(android, /inbound\.verifyRejoin\(nonce, peerTag\)/);
  assert.match(android, /lifecycle\.resumeConnected\(\)/);

  assert.match(ios, /try outbound\.rejoinTag\(nonce: nonce\)/);
  assert.match(ios, /try inbound\.verifyRejoin\(nonce: nonce, peerTag: peerTag\)/);
  assert.doesNotMatch(ios, /try lifecycle\.resumeConnected\(\)/);

  // No client computes a MAC or compares tags itself.
  for (const [name, source] of [['web', web], ['android', android], ['ios', ios]]) {
    assert.ok(!/createHmac|MessageDigest\.isEqual|CryptoKit\.HMAC|HMAC<SHA256>/.test(source),
      `${name} driver must not implement the proof itself`);
  }
});

test('every client bounds the attempt and fails closed to a truthful end', () => {
  assert.match(web, /const DEFAULT_TIMEOUT_MS = 20_000;/);
  assert.match(web, /state\.phase = 'expired';/);
  assert.match(android, /timeoutMs/, 'Android takes an explicit reconnect window');
  assert.match(android, /expire\("the peer did not prove possession of the call keys inside the reconnect window"\)/);
  assert.match(ios, /timeout: TimeInterval = 20/);
  assert.match(ios, /expire\("the peer did not prove possession of the call keys inside the reconnect window"\)/);
  // A media restart failure after resume ends the call rather than showing silence.
  assert.match(web, /audio could not be restored after reconnect/);
  assert.match(android, /audio could not be restored after reconnect/);
  assert.match(ios, /audio could not be restored after reconnect/);
  // Web ends through the shared lifecycle with the documented reason.
  assert.match(webApp, /endFailedCallReconnect\(\)/);
  assert.match(webApp, /releaseCallLifecycle\('reconnect_expired'\)/);
});

test('the backend relays a proof only between joined devices and never in setup', () => {
  assert.match(hub, /pub fn relay_verified_rejoin_proof\(/);
  assert.match(hub, /if envelope\.kind\(\) != CallControlKind::RejoinProof/);
  assert.match(hub, /envelope\.membership_epoch\(\) != route\.membership_epoch/);
  assert.match(hub, /self\.relay_verified_control\(/);
  // Setup-stage relay cannot accept a proof.
  assert.match(hub, /CallSetupBody::RejoinProof \{ \.\. \} => return Err\(HubError::InvalidInput\)/);
  // The QUIC dispatch sends proofs down the joined-call path only.
  // The joined-call arm now also carries the mutual media-readiness kind, and both
  // are reachable because `CallControlKind::try_from` decodes every declared kind.
  assert.match(apiMain, /\| CallControlKind::RejoinProof/);
  assert.match(apiMain, /\| CallControlKind::MediaReady/);
  assert.match(apiMain, /\| CallControlKind::KeyframeRequest => \{/);
  assert.match(apiMain, /decode_call_setup_body\(CallControlKind::MediaReady, envelope\.body\(\)\)/);
  assert.match(apiMain, /relay_verified_rejoin_proof\(/);
  // A proof is never accepted through the prejoin fallback.
  assert.match(apiMain, /CallControlKind::KeyShare \| CallControlKind::KeyConfirmation\n            \)/);
});

test('the pure-Java Android call classes are compile-checked in CI-style gates', () => {
  const gate = read('scripts/test_android_java_syntax.sh');
  assert.match(gate, /SereinCoreNative\.java/);
  assert.match(gate, /SereinCallRejoinDriver\.java/);
  assert.match(gate, /-Werror/);
  // The new iOS driver is part of the Xcode target, not orphaned source.
  const project = read('apps/ios/SereinChat.xcodeproj/project.pbxproj');
  assert.match(project, /SereinCallRejoinDriver\.swift in Sources/);
  assert.match(project, /path = SereinCallRejoinDriver\.swift;/);
});

test('every client routes the verified peer proof into its own reconnect window', () => {
  const androidConsumer = read('apps/android/app/src/main/java/io/serein/chat/SereinCallControlConsumer.java');
  const androidWindow = read('apps/android/app/src/main/java/io/serein/chat/SereinCallReconnectWindow.java');
  const androidMedia = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaController.java');
  const androidController = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java');
  const iosConsumer = read('apps/ios/SereinChat/SereinCallControlConsumer.swift');
  const iosControl = read('apps/ios/SereinChat/SereinCallSessionControl.swift');
  const iosCoordinator = read('apps/ios/SereinChat/SereinCallCoordinator.swift');

  // Android: the pinned consumer accepts kind 9, the controller owns the window and
  // routes the proof into it.
  assert.match(androidConsumer, /envelope\.kind != 9/);
  assert.match(androidConsumer, /SereinCallRejoinDriver\.PAYLOAD_BYTES/);
  assert.match(androidController, /if \(verified\.kind == SereinCallRejoinDriver\.KIND_REJOIN_PROOF\) \{/);
  assert.match(androidController, /SereinCallReconnectWindow window = reconnectWindow;\s*byte\[\] payload = verified\.payload;/);
  assert.match(androidController, /window\.handlePeerProof\(payload\)/);
  assert.match(androidWindow, /boolean handlePeerProof\(byte\[\] payload\)/);
  // The media controller no longer owns a timer: it only reports the loss.
  assert.match(androidMedia, /listener\.onTransportClosed\("the authenticated QUIC\/MOQT call session closed: "/);
  assert.doesNotMatch(androidMedia, /private final SereinCallReconnectWindow/);
  assert.doesNotMatch(androidMedia, /ProofSender|rejoinProofSender/);

  // iOS: same three links.
  assert.match(iosConsumer, /envelope\.kind == 9 && setup\.phase == 1/);
  assert.match(iosConsumer, /SereinCallRejoinDriver\.payloadBytes/);
  assert.match(iosControl, /func sendRejoinProof\(callID: UUID/);
  // 4..11: the guard must cover the whole kind space, not just the kinds that existed
  // when rejoin was written (10 add_member and 11 media_ready were unreachable before).
  assert.match(iosControl, /\(4\.\.\.12\)\.contains\(kind\)/);
  assert.match(iosCoordinator, /if verified\.kind == SereinCallRejoinDriver\.controlKindRejoinProof \{/);
  assert.match(iosCoordinator, /acceptRejoinProof\(payload: verified\.payload\)/);
});

test('a reconnecting call is only resumed after the transport and audio are really back', () => {
  const app = webApp;
  const androidController = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java');
  const androidWindow = read('apps/android/app/src/main/java/io/serein/chat/SereinCallReconnectWindow.java');
  const androidMedia = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaController.java');
  const iosCoordinator = read('apps/ios/SereinChat/SereinCallCoordinator.swift');

  // Android ordering: pause → rebuild session → relay proof → reattach audio → resume.
  assert.match(androidController, /private SereinCallReconnectWindow openReconnectWindow\(String reason\)/);
  assert.match(androidController, /if \(audio != null\) \{\s*nextAudioObjectId = Math\.max\(nextAudioObjectId, audio\.nextObjectId\(\)\);\s*audio\.closeWithoutEndingCall\(\);\s*\}/);
  assert.match(androidMedia, /void closeWithoutEndingCall\(\) \{\s*if \(!closed\.compareAndSet\(false, true\)\) return;\s*media\.close\(\);/);
  assert.match(androidController, /private void rebuildTransportForReconnect\(SereinCallReconnectWindow window\)/);
  assert.match(androidController, /replacement = SereinCallConnectionAwait\.await\(\s*SereinCallNativeTransport\.connect\(context, api, engine\.localDeviceId\(\)\), 30, TimeUnit\.SECONDS\)/);
  assert.match(androidController, /if \(!window\.transportReady\(outboundAudioHandle, inboundAudioHandle\)\)/);
  assert.match(androidController, /private void startReconnectAudio\(\)/);
  assert.match(androidController, /new SereinAndroidCallMediaController\(context, requireTransport\(\),\s*outboundAudioHandle, inboundAudioHandle, activeCallId,/);
  assert.match(androidController, /private void resumeAfterReconnect\(\) \{\s*SereinCallReconnectWindow window = reconnectWindow;\s*if \(window == null\) return;\s*if \(!window\.completeResume\(\)\) return;/);
  // The shared lifecycle resumes only inside completeResume, after media is ready.
  assert.match(androidWindow, /boolean completeResume\(\) \{/);
  assert.match(androidWindow, /lifecycle\.resumeConnected\(\);/);
  assert.match(androidWindow, /private void resumeVerified\(\) throws Exception \{\s*listener\.onReconnectVerified\(\);/);
  // The poll loop must not tear the call down while reconnect owns recovery.
  assert.match(androidController, /if \(current != transport \|\| reconnectWindow != null\) return;[\s\S]*?handleCallTransportLoss\(safeMessage\(failure\)\);[\s\S]*?if \(reconnectWindow != null\) return;/);

  // Survivor reconnect: when the remote peer's transport drops while this device's
  // session stays alive, media pauses, the lifecycle enters reconnect, and the same
  // signed proof exchange starts over the existing control session — no socket rebuild.
  assert.match(androidController, /if \("participant_reconnecting"\.equals\(kind\) \|\| "participant_reconnected"\.equals\(kind\)\) \{\s*handlePeerReconnectEvent\(eventCallId, "participant_reconnected"\.equals\(kind\)\);/);
  assert.match(androidController, /private void handlePeerReconnectEvent\(UUID eventCallId, boolean returned\)/);
  assert.match(androidController, /if \(!window\.transportReady\(outbound, inbound\)\)/);
  assert.match(app, /event\.kind === 'participant_reconnecting'[\s\S]{0,3000}startCallRejoinProof\(call, callSessionControl\)/);
  assert.match(app, /if \(callRejoinSession && \['sending-proof', 'awaiting-peer', 'resuming'\]\.includes\(callRejoinSession\.phase\)\) return true;/);
  assert.match(iosCoordinator, /case "participant_reconnecting":\s*if phase == \.connected, event\.callID == callID \{\s*beginPeerReconnectGrace\(\)/);
  assert.match(iosCoordinator, /private func beginPeerReconnectGrace\(\)/);
  assert.match(iosCoordinator, /private func startPeerReconnectProof\(\)/);
  assert.match(iosCoordinator, /if rejoinDriver == nil \{ startPeerReconnectProof\(\) \}/);

  // iOS ordering mirrors it, and the timer continues instead of restarting.
  assert.match(iosCoordinator, /private func reaestablishSession\(generation callGeneration: Int\) async/);
  assert.match(iosCoordinator, /sessionControl = nil\s*controller\?\.close\(\)\s*controller = nil/);
  assert.match(iosCoordinator, /let replacement = makeController\(api: api\)\s*try await replacement\.connectAndWait\(\)/);
  assert.match(iosCoordinator, /private func restartAudioAfterReconnect\(controller: SereinCallConnectionController\) throws/);
  assert.match(iosCoordinator, /private func completeReconnectResume\(lifecycle: SereinCoreBridge\.CallLifecycle\)/);
  assert.match(iosCoordinator, /try lifecycle\.resumeConnected\(\)/);
  assert.match(iosCoordinator, /connectedAt = Date\(\)\.addingTimeInterval\(-pausedElapsed\)/);
  assert.match(iosCoordinator, /pausedElapsed = connectedElapsed \?\? pausedElapsed/);
});
