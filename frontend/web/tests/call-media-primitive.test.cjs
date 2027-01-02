const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

test('call-media sessions are gated by the shared handshake and are not exposed as a raw-secret Web API', () => {
  const core = read('crates/serein-core/src/call_media.rs');
  const header = read('crates/serein-core/include/serein_core.h');
  const web = read('frontend/web/core-bridge.js');
  const androidJava = read('apps/android/app/src/main/java/io/serein/chat/SereinCoreNative.java');
  const androidJni = read('apps/android/app/src/main/cpp/serein_core_jni.c');
  const ios = read('apps/ios/SereinChat/SereinCoreBridge.swift');
  const webUi = read('frontend/web/app.js') + read('frontend/web/index.html');
  const webCss = read('frontend/web/style.css');
  const androidUi = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  const iosUi = read('apps/ios/SereinChat/SereinProductView.swift');
  assert.match(core, /Serein\/call-media\/v1\/layer1/);
  assert.match(core, /Serein\/call-media\/v1\/layer2/);
  assert.match(core, /Serein\/call-frame\/v1\/layer1/);
  assert.match(core, /Serein\/call-frame\/v1\/layer2/);
  assert.match(core, /CALL_MEDIA_REPLAY_WINDOW: u64 = 64/);
  assert.match(core, /MediaKind::Audio/);
  assert.match(core, /MediaKind::Video/);
  assert.match(webUi, /openCallReadiness\(1\)/);
  assert.match(webUi, /openCallReadiness\(2\)/);
  assert.doesNotMatch(web, /createCallMediaSession/);
  assert.match(web, /createMediaSession\(\{ senderDeviceId, recipientDeviceId, direction, mediaKind \}\)/);
  assert.doesNotMatch(webUi, /runCallMediaSelfTest|Test local encryption/);
  assert.doesNotMatch(androidUi, /showCallReadinessScreen|CALL PREVIEW|minimizedCallPreviewMode/);
  assert.match(androidUi, /audioCallButton\.setEnabled\(enabled\)/);
  assert.match(androidUi, /videoCallButton\.setEnabled\(enabled&&videoAvailable\)/);
  assert.match(androidUi, /nativeVideoAvailable\(\)/);
  assert.match(androidUi, /callController\.startConfirmedAudio\(\)/);
  assert.match(androidUi, /Both endpoint key layers are confirmed/);
  assert.match(androidUi, /NOT CONNECTED/);
  assert.match(read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaSession.java'), /AudioRecord/);
  assert.match(read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaSession.java'), /MediaCodec/);
  assert.match(read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaSession.java'), /decryptEncodedFrame/);
  assert.doesNotMatch(iosUi, /SereinCallReadinessView|CALL PREVIEW|minimizedCallPreview/);
  assert.match(iosUi, /calls\.openOutgoingPreview\(mediaMode: 1\)/);
  assert.match(iosUi, /calls\.openOutgoingPreview\(mediaMode: 2\)/);
  assert.doesNotMatch(androidUi, /Running the local shared-core test|Test local encryption|createCallMedia\(/);
  assert.doesNotMatch(iosUi, /runLocalTest|Test local encryption|createCallMediaSession\(layer1Secret/);
  assert.doesNotMatch(androidJni, /nativeNewCallMedia|serein_core_call_media_new/);
  assert.doesNotMatch(header, /serein_core_call_media_new/);
  assert.match(header, /serein_core_call_handshake_media_session_new/);
  assert.match(header, /serein_core_call_packetize/);
  assert.match(header, /serein_core_call_packet_reassembler_push/);
  assert.match(web, /packetizeEncryptedFrame\(wireValue, firstObjectId\)/);
  assert.match(web, /async createCallPacketReassembler\(\)/);
  assert.match(web, /recordView\.getBigUint64\(offset, false\)/);
  assert.match(web, /objectId, BigInt\(monotonicMs\)/);
  assert.match(androidJava, /final long objectId/);
  assert.match(ios, /let objectID: UInt64/);
  assert.doesNotMatch(iosUi, /testPassed|runLocalTest|Test local encryption/);
  for (const [source, label] of [[header, 'C ABI'], [web, 'Web/WASM'], [androidJava, 'Android Java/JNI'], [androidJni, 'Android JNI'], [ios, 'iOS Swift/C']]) {
    assert.match(source, /call_media_(new|encrypt|decrypt|free)|CallMedia(Session|Handle)|createCallMediaSession|createCallMedia/i, `${label} must expose the low-level call-media primitive`);
  }
});

test('native mobile QUIC/MOQT clients expose bounded canonical call-track and encrypted-object transport', () => {
  const header = read('crates/serein-core/include/serein_core.h');
  const rust = read('crates/serein-call-client/src/lib.rs');
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinCallNativeTransport.java');
  const jni = read('apps/android/app/src/main/cpp/serein_core_jni.c');
  const ios = read('apps/ios/SereinChat/SereinCallNativeTransport.swift');
  assert.match(header, /serein_call_client_send_track_request/);
  assert.match(header, /serein_call_client_send_media_object/);
  assert.match(header, /serein_call_client_clear_call_tracks/);
  assert.match(rust, /CallTrack::new\(call_id, membership_epoch, track_device, kind\)/);
  assert.match(rust, /published_aliases: HashMap<u64, TrackBinding>/);
  assert.match(rust, /subscribed_aliases: HashMap<u64, TrackBinding>/);
  assert.match(rust, /fragment_matches_binding/);
  assert.match(rust, /MAX_MEDIA_OBJECT_PAYLOAD_BYTES/);
  assert.match(rust, /ObjectReplayWindow/);
  assert.match(rust, /published_last_object_ids/);
  assert.match(rust, /received_object_replay/);
  assert.match(rust, /outgoing_media_object_id_not_increasing/);
  assert.match(android, /requestTrack\(/);
  assert.match(android, /sendMediaObject\(/);
  assert.match(android, /nativeClearCallTracks/);
  assert.match(jni, /Java_io_serein_chat_SereinCallNativeTransport_nativeSendTrackRequest/);
  assert.match(jni, /Java_io_serein_chat_SereinCallNativeTransport_nativeSendMediaObject/);
  assert.match(ios, /func requestTrack\(/);
  assert.match(ios, /func sendMediaObject\(/);
  assert.match(ios, /func clearCallTracks\(/);
});

test('browser media capture starts only after pinned endpoint confirmation and does not imply mutual readiness', () => {
  const readme = read('README.md');
  const androidManifest = read('apps/android/app/src/main/AndroidManifest.xml');
  const iosProject = read('apps/ios/SereinChat.xcodeproj/project.pbxproj');
  const webUi = read('frontend/web/app.js') + read('frontend/web/index.html');
  const webCss = read('frontend/web/style.css');
  const webAudio = read('frontend/web/call-audio-session.js');
  assert.match(readme, /Calling:\*\* Under active development/);
  assert.match(readme, /not a verified live cross-platform feature/);
  assert.match(androidManifest, /android\.permission\.RECORD_AUDIO/);
  // The camera is a video-call requirement declared without being required at install time;
  // an audio call never requests it (see call-permissions.test.cjs for the full table).
  assert.match(androidManifest, /android\.permission\.CAMERA/);
  assert.match(androidManifest, /android\.hardware\.camera" android:required="false"/);
  assert.match(read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java'), /requestPermissions\(new String\[\]\{android\.Manifest\.permission\.RECORD_AUDIO\}/);
  assert.match(iosProject, /INFOPLIST_KEY_NSCameraUsageDescription/);
  // iOS captures call audio only, so it declares the microphone purpose and the
  // audio background mode, exactly like Android declares RECORD_AUDIO.
  assert.match(iosProject, /INFOPLIST_KEY_NSMicrophoneUsageDescription/);
  assert.match(iosProject, /INFOPLIST_KEY_UIBackgroundModes = "audio voip"/);
  assert.match(webUi, /id="profileAudio"[^>]*aria-label="Audio call"/);
  assert.match(webUi, /id="profileVideo"[^>]*aria-label="Video call"/);
  assert.match(webUi, /id="callReadinessDialog"/);
  assert.match(webUi, /id="callPreviewAudio"[^>]*aria-pressed="true"/);
  assert.match(webUi, /id="callPreviewVideo"[^>]*aria-pressed="false"/);
  assert.match(webUi, /setCallPreviewMode\(2\)/);
  assert.match(webUi, /call-preview-badge/);
  assert.match(webUi, /id="callPreviewMute"[^>]*disabled/);
  // The call surface is a stage with a docked control row, not a preview card.
  assert.match(webUi, /class="call-stage-dock"/);
  assert.match(webUi, /id="callPreviewEnd" class="call-stage-end"/);
  assert.match(webUi, /Calls use authenticated WebTransport over QUIC\/MOQT/);
  assert.match(webUi, /Starting encrypted audio/);
  assert.match(webAudio, /getUserMedia\(\{ audio: \{ channelCount: 1, sampleRate: 48000 \}, video: false \}\)/);
  assert.match(webAudio, /handshake\.mediaReady/);
  assert.match(webAudio, /ENCRYPTED AUDIO FLOW DETECTED · PEER PROOF PENDING/);
  assert.match(webCss, /\.call-stage-pill\[aria-pressed="true"\]/);
  assert.match(webCss, /\.call-stage-dock-button:disabled/);
  assert.match(webCss, /@media\(max-width:520px\)\{#callReadinessDialog\.call-preview-dialog/);
  assert.match(webCss, /call-preview-dialog button:focus-visible/);
  assert.doesNotMatch(webUi, /runCallMediaSelfTest|Test local encryption/);
  assert.match(webUi, /async function startRoomMediaPlane\(call, snapshot\)[\s\S]*?session\?\.committed[\s\S]*?getUserMedia\s*\(/);
});

test('signed call-control APIs have matching C, WASM, JNI, and Swift surfaces', () => {
  const header = read('crates/serein-core/include/serein_core.h');
  const wasm = read('frontend/web/core-bridge.js');
  const java = read('apps/android/app/src/main/java/io/serein/chat/SereinCoreNative.java');
  const jni = read('apps/android/app/src/main/cpp/serein_core_jni.c');
  const swift = read('apps/ios/SereinChat/SereinCoreBridge.swift');
  const androidTest = read('apps/android/app/src/androidTest/java/io/serein/chat/SereinCoreLinkTest.java');
  for (const symbol of ['call_setup_body_encode', 'call_setup_body_decode', 'call_control_signing_bytes', 'call_control_encode', 'call_control_decode',
    'call_control_metadata', 'call_control_body_copy', 'call_control_replay_guard_new', 'call_control_replay_guard_verify'])
    assert.ok(header.includes(`serein_core_${symbol}`) && wasm.includes(`serein_core_${symbol}`) && swift.includes(`serein_core_${symbol}`), `${symbol} must exist in shared C, Web, and Swift APIs`);
  for (const method of ['nativeCallControlSigningBytes', 'nativeEncodeCallControl', 'nativeNewCallControlGuard', 'nativeVerifyCallControl', 'nativeFreeCallControlGuard']) {
    assert.match(java, new RegExp(`\\b${method}\\s*\\(`));
    assert.match(jni, new RegExp(`Java_io_serein_chat_SereinCoreNative_${method}\\s*\\(`));
  }
  assert.match(java, /encodeCallSetupBody\(int kind, int phase, byte\[\] payload\)/);
  assert.match(java, /decodeCallSetupBody\(int kind, byte\[\] body\)/);
  for (const method of ['encodeCallPublicShares', 'encodeCallTranscriptSignature', 'encodeCallKeyConfirmation']) {
    assert.match(wasm, new RegExp(`async ${method}|${method}\\(`));
    assert.match(java, new RegExp(`${method}\\(`));
    assert.match(swift, new RegExp(`${method}\\(`));
  }
  assert.match(java, /MessageDigest\.getInstance\("SHA-256"\)/);
  assert.match(swift, /SHA256\.hash\(data: canonicalTranscript\)/);
  assert.match(swift, /static func encodeCallSetupBody\(kind: UInt8, phase: UInt8, payload: Data\)/);
  assert.match(swift, /static func decodeCallSetupBody\(kind: UInt8, body: Data\)/);
  assert.match(androidTest, /testSignedCallControlJniVerifiesPinContextAndReplay/);
  assert.match(java, /CallControlEnvelope verifyAndAccept/);
  assert.match(swift, /final class CallControlReplayGuard/);
  assert.match(wasm, /async createCallControlReplayGuard/);
});

test('WASM two-party handshake verifies transcript signatures, confirms both layers, and keeps media keys inside Rust', async () => {
  const script = read('frontend/web/core-bridge.js');
  const deviceCrypto = read('frontend/web/device-crypto.js');
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const { webcrypto } = require('node:crypto');
  const sandbox = {
    window: {}, crypto: webcrypto,
    document: { currentScript: { src: 'https://serein.test/core-bridge.js' } },
    location: { href: 'https://serein.test/core-bridge.js', origin: 'https://serein.test' },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL,
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    console,
  };
  vm.runInNewContext(deviceCrypto, sandbox, { filename: 'device-crypto.js' });
  vm.runInNewContext(script, sandbox, { filename: 'core-bridge.js' });
  const core = sandbox.window.SereinCore, device = sandbox.window.SereinDeviceCrypto;
  assert.equal(await core.ready, true);
  const initiator = await core.createCallEphemeralKeys();
  const responder = await core.createCallEphemeralKeys();
  const initiatorShareBody = await core.encodeCallPublicShares(initiator);
  const responderShareBody = await core.encodeCallPublicShares(responder);
  const decodedInitiatorShares = await core.decodeCallSetupBody({ kind: 'key_share', body: initiatorShareBody });
  const decodedResponderShares = await core.decodeCallSetupBody({ kind: 'key_share', body: responderShareBody });
  assert.equal(decodedInitiatorShares.phase, 1); assert.equal(decodedResponderShares.phase, 1);
  assert.deepEqual(Array.from(decodedInitiatorShares.payload.slice(0, 32)), Array.from(initiator.publicKeys.layer1));
  assert.deepEqual(Array.from(decodedResponderShares.payload.slice(32)), Array.from(responder.publicKeys.layer2));
  const initiatorSigning = await device.generateSigningKeyPair();
  const responderSigning = await device.generateSigningKeyPair();
  const initiatorSigner = device.signingPublicKeySec1(initiatorSigning.publicJwk);
  const responderSigner = device.signingPublicKeySec1(responderSigning.publicJwk);
  const random = length => webcrypto.getRandomValues(new Uint8Array(length));
  const initiatorId = random(16), responderId = random(16);
  const transcript = await core.createCallHandshakeTranscript({
    // Packed Opus audio + VP8 video: this test creates both media kinds.
    callId: random(16), membershipEpoch: 1, relayNonce: random(32), mediaProfile: 0x0101,
    initiatorDeviceId: initiatorId,
    initiatorLayer1Public: initiator.publicKeys.layer1, initiatorLayer2Public: initiator.publicKeys.layer2,
    initiatorSigningPublicSec1: initiatorSigner,
    responderDeviceId: responderId,
    responderLayer1Public: responder.publicKeys.layer1, responderLayer2Public: responder.publicKeys.layer2,
    responderSigningPublicSec1: responderSigner,
  });
  assert.equal(transcript.cipherSuite(), 2);
  const room = await core.createCallRoomRuntime({ callId: random(16), localDeviceId: initiatorId, epoch: 1, commitment: random(32), cipherSuite: 2 });
  assert.equal(room.cipherSuite(), 2);
  room.close();
  assert.throws(() => room.cipherSuite(), /closed/i);
  const canonical = transcript.canonicalBytes();
  const initiatorSignature = await device.signCallHandshakeTranscript(initiatorSigning.privateKey, canonical);
  const responderSignature = await device.signCallHandshakeTranscript(responderSigning.privateKey, canonical);
  const initiatorTranscriptBody = await core.encodeCallTranscriptSignature({ canonicalTranscript: canonical, signatureDer: initiatorSignature });
  const responderTranscriptBody = await core.encodeCallTranscriptSignature({ canonicalTranscript: canonical, signatureDer: responderSignature });
  const decodedInitiatorSignature = await core.decodeCallSetupBody({ kind: 'key_share', body: initiatorTranscriptBody });
  const decodedResponderSignature = await core.decodeCallSetupBody({ kind: 'key_share', body: responderTranscriptBody });
  const transcriptHash = new Uint8Array(await webcrypto.subtle.digest('SHA-256', canonical));
  assert.equal(decodedInitiatorSignature.phase, 2); assert.equal(decodedResponderSignature.phase, 2);
  assert.deepEqual(Array.from(decodedInitiatorSignature.payload.slice(0, 32)), Array.from(transcriptHash));
  assert.deepEqual(Array.from(decodedResponderSignature.payload.slice(32)), Array.from(responderSignature));
  const signatureSet = {
    initiatorSigningPublicSec1: initiatorSigner, initiatorSignatureDer: initiatorSignature,
    responderSigningPublicSec1: responderSigner, responderSignatureDer: responderSignature,
  };
  const tamperedSignature = initiatorSignature.slice();
  tamperedSignature[tamperedSignature.length - 1] ^= 1;
  assert.throws(() => initiator.establish({
    transcript, role: 0, localDeviceId: initiatorId,
    ...signatureSet, initiatorSignatureDer: tamperedSignature
  }), /signed call transcript/i);
  tamperedSignature.fill(0);
  assert.throws(() => initiator.establish({ transcript, role: 0, localDeviceId: responderId, ...signatureSet }), /signed call transcript/i);
  const initiatorState = initiator.establish({ transcript, role: 0, localDeviceId: initiatorId, ...signatureSet });
  const responderState = responder.establish({ transcript, role: 1, localDeviceId: responderId, ...signatureSet });
  assert.equal(initiatorState.cipherSuite(), 2);
  assert.equal(responderState.cipherSuite(), 2);
  assert.throws(() => initiatorState.createMediaSession({ senderDeviceId: initiatorId, recipientDeviceId: responderId, direction: 0, mediaKind: 1 }), /confirm/i);
  const initiatorConfirmation = initiatorState.makeKeyConfirmation();
  const responderConfirmation = responderState.makeKeyConfirmation();
  const confirmationBody = await core.encodeCallKeyConfirmation(initiatorState);
  const decodedConfirmation = await core.decodeCallSetupBody({ kind: 'key_confirmation', body: confirmationBody });
  assert.equal(decodedConfirmation.phase, 1);
  assert.deepEqual(Array.from(decodedConfirmation.payload), Array.from(initiatorConfirmation));
  assert.equal(initiatorState.verifyPeerKeyConfirmation(responderConfirmation), true);
  assert.equal(responderState.verifyPeerKeyConfirmation(initiatorConfirmation), true);
  assert.equal(initiatorState.verifyPeerKeyConfirmation(initiatorConfirmation), false);
  assert.throws(() => initiatorState.createMediaSession({ senderDeviceId: random(16), recipientDeviceId: responderId, direction: 0, mediaKind: 1 }), /device direction/i);

  const pairs = [
    { mediaKind: 1, direction: 0, sender: initiator, receiver: responder, senderId: initiatorId, recipientId: responderId },
    { mediaKind: 2, direction: 0, sender: initiator, receiver: responder, senderId: initiatorId, recipientId: responderId },
    { mediaKind: 1, direction: 1, sender: responder, receiver: initiator, senderId: responderId, recipientId: initiatorId },
  ];
  const sessions = [];
  try {
    for (const pair of pairs) {
      const senderState = pair.sender === initiator ? initiatorState : responderState;
      const receiverState = pair.receiver === initiator ? initiatorState : responderState;
      const context = { senderDeviceId: pair.senderId, recipientDeviceId: pair.recipientId, direction: pair.direction, mediaKind: pair.mediaKind };
      const sender = senderState.createMediaSession(context), receiver = receiverState.createMediaSession(context);
      assert.equal(sender.cipherSuite(), 2);
      assert.equal(receiver.cipherSuite(), 2);
      sessions.push(sender, receiver);
      const clear = new Uint8Array(pair.mediaKind === 1 ? 256 : 2048).fill(pair.mediaKind === 1 ? 0x41 : 0x52);
      const wire = sender.encryptEncodedFrame(clear);
      assert.deepEqual(receiver.decryptEncodedFrame(wire), clear);
    }
    assert.throws(() => initiatorState.createMediaSession({ senderDeviceId: initiatorId, recipientDeviceId: responderId, direction: 0, mediaKind: 1 }), /created|session/i);
  } finally {
    for (const session of sessions) session.close();
    initiatorState.close(); responderState.close(); transcript.close(); initiator.close(); responder.close();
    canonical.fill(0); initiatorSignature.fill(0); responderSignature.fill(0);
  }
});

test('WASM signed call-control API signs canonical bytes and enforces exact context, pinned identity, and replay', async () => {
  const script = read('frontend/web/core-bridge.js'), deviceCrypto = read('frontend/web/device-crypto.js');
  const consumerScript = read('frontend/web/call-control-consumer.js');
  const coordinatorScript = read('frontend/web/call-handshake-coordinator.js');
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const { webcrypto } = require('node:crypto');
  const sandbox = {
    window: {}, crypto: webcrypto,
    document: { currentScript: { src: 'https://serein.test/core-bridge.js' } },
    location: { href: 'https://serein.test/core-bridge.js', origin: 'https://serein.test' },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL,
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    btoa: value => Buffer.from(value, 'binary').toString('base64'), console,
  };
  vm.runInNewContext(deviceCrypto, sandbox, { filename: 'device-crypto.js' });
  vm.runInNewContext(script, sandbox, { filename: 'core-bridge.js' });
  vm.runInNewContext(consumerScript, sandbox, { filename: 'call-control-consumer.js' });
  const core = sandbox.window.SereinCore, device = sandbox.window.SereinDeviceCrypto;
  assert.match(coordinatorScript, /verifyPeerKeyConfirmation|verifyPeerKey/);
  assert.match(coordinatorScript, /createMediaSession/);
  assert.equal(await core.ready, true);
  const random = length => webcrypto.getRandomValues(new Uint8Array(length));
  const callId = random(16), sender = random(16), recipient = random(16), nonce = random(32);
  const publicShares = new Uint8Array(64).fill(0x31); publicShares.fill(0x72, 32);
  const body = await core.encodeCallSetupBody({ kind: 'key_share', phase: 1, payload: publicShares });
  const decodedSetupBody = await core.decodeCallSetupBody({ kind: 'key_share', body });
  assert.equal(decodedSetupBody.phase, 1);
  assert.deepEqual(Array.from(decodedSetupBody.payload), Array.from(publicShares));
  await assert.rejects(core.encodeCallSetupBody({ kind: 'key_share', phase: 9, payload: publicShares }), /encoding failed/i);
  const signer = await device.generateSigningKeyPair(), publicKey = device.signingPublicKeySec1(signer.publicJwk);
  const context = {
    kind: 'key_share', callId, membershipEpoch: 9, senderDeviceId: sender,
    recipientDeviceId: recipient, nonce, body
  };
  const signingBytes = await core.callControlSigningBytes(context);
  const signatureDer = await device.signCallHandshakeTranscript(signer.privateKey, signingBytes);
  const wire = await core.encodeSignedCallControl({ ...context, signatureDer });
  const fingerprint = new Uint8Array(await webcrypto.subtle.digest('SHA-256', publicKey));
  const wrongContext = await core.createCallControlReplayGuard({ callId, membershipEpoch: 8, localDeviceId: recipient, peerDeviceId: sender });
  assert.throws(() => wrongContext.verifyAndAccept(wire, publicKey, fingerprint), /context mismatch/i);
  wrongContext.close();
  const guard = await core.createCallControlReplayGuard({ callId, membershipEpoch: 9, localDeviceId: recipient, peerDeviceId: sender });
  const accepted = guard.verifyAndAccept(wire, publicKey, fingerprint);
  assert.equal(accepted.kind, 'key_share'); assert.equal(accepted.membershipEpoch, 9);
  assert.deepEqual(Array.from(accepted.callId), Array.from(callId));
  assert.deepEqual(Array.from(accepted.senderDeviceId), Array.from(sender));
  assert.deepEqual(Array.from(accepted.recipientDeviceId), Array.from(recipient));
  assert.deepEqual(Array.from(accepted.nonce), Array.from(nonce)); assert.deepEqual(Array.from(accepted.body), Array.from(body));
  assert.throws(() => guard.verifyAndAccept(wire, publicKey, fingerprint), /replay/i);
  const wrongFingerprint = fingerprint.slice(); wrongFingerprint[0] ^= 1;
  const freshGuard = await core.createCallControlReplayGuard({ callId, membershipEpoch: 9, localDeviceId: recipient, peerDeviceId: sender });
  assert.throws(() => freshGuard.verifyAndAccept(wire, publicKey, wrongFingerprint), /fingerprint/i);
  const callText = '11111111-1111-4111-8111-111111111111';
  const senderText = '22222222-2222-4222-8222-222222222222';
  const recipientText = '33333333-3333-4333-8333-333333333333';
  const userText = '44444444-4444-4444-8444-444444444444';
  const uuidArray = value => Uint8Array.from(value.replaceAll('-', '').match(/../g), pair => Number.parseInt(pair, 16));
  const routedContext = {
    kind: 'key_share', callId: uuidArray(callText), membershipEpoch: 9,
    senderDeviceId: uuidArray(senderText), recipientDeviceId: uuidArray(recipientText), nonce: random(32), body
  };
  const routedSignature = await device.signCallHandshakeTranscript(signer.privateKey,
    await core.callControlSigningBytes(routedContext));
  const routedWire = await core.encodeSignedCallControl({ ...routedContext, signatureDer: routedSignature });
  const delivered = [];
  const consumer = sandbox.SereinCallControlConsumer.create({
    core, localDeviceId: recipientText,
    resolvePinnedDevice: async (userId, deviceId) => userId === userText && deviceId === senderText ? ({
      userId, deviceId, signingPublicSec1: publicKey, signingFingerprint: fingerprint, trust: 'pinned',
    }) : null,
    onControl: message => delivered.push(message),
  });
  const routedEvent = {
    kind: 'control', call_id: callText, membership_epoch: 9,
    sender_user_id: userText, sender_device_id: senderText,
    control_payload_b64: device.encodeBase64Url(routedWire)
  };
  assert.equal(await consumer.consume(routedEvent), true);
  assert.equal(delivered.length, 1);
  assert.equal(delivered[0].phase, 1);
  assert.deepEqual(Array.from(delivered[0].payload), Array.from(publicShares));
  await assert.rejects(consumer.consume(routedEvent), /replay/i);
  await consumer.close();
  guard.close(); freshGuard.close();
});

test('two Web endpoints complete routed signed setup, confirm both layers, and create usable test media sessions', async () => {
  const { webcrypto } = require('node:crypto');
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const sandbox = {
    window: {}, crypto: webcrypto,
    document: { currentScript: { src: 'https://serein.test/core-bridge.js' } },
    location: { href: 'https://serein.test/core-bridge.js', origin: 'https://serein.test' },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL,
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    btoa: value => Buffer.from(value, 'binary').toString('base64'), console,
  };
  vm.runInNewContext(read('frontend/web/device-crypto.js'), sandbox, { filename: 'device-crypto.js' });
  vm.runInNewContext(read('frontend/web/core-bridge.js'), sandbox, { filename: 'core-bridge.js' });
  vm.runInNewContext(read('frontend/web/call-control-consumer.js'), sandbox, { filename: 'call-control-consumer.js' });
  vm.runInNewContext(read('frontend/web/call-handshake-coordinator.js'), sandbox, { filename: 'call-handshake-coordinator.js' });
  const core = sandbox.window.SereinCore, device = sandbox.window.SereinDeviceCrypto;
  assert.equal(await core.ready, true);
  const callId = '123e4567-e89b-42d3-a456-426614174010';
  const userA = '123e4567-e89b-42d3-a456-426614174011';
  const userB = '123e4567-e89b-42d3-a456-426614174012';
  const deviceA = '123e4567-e89b-42d3-a456-426614174013';
  const deviceB = '123e4567-e89b-42d3-a456-426614174014';
  const keyA = await device.generateSigningKeyPair(), keyB = await device.generateSigningKeyPair();
  const secA = device.signingPublicKeySec1(keyA.publicJwk), secB = device.signingPublicKeySec1(keyB.publicJwk);
  const pinA = new Uint8Array(await webcrypto.subtle.digest('SHA-256', secA));
  const pinB = new Uint8Array(await webcrypto.subtle.digest('SHA-256', secB));
  const relayNonce = webcrypto.getRandomValues(new Uint8Array(32));
  const outA = [], outB = [], sentWires = [];
  const a = sandbox.SereinCallHandshakeCoordinator.create({
    core, deviceCrypto: device,
    callId, membershipEpoch: 1, relayNonce, mediaMode: 1, mediaProfile: 2, initiator: true,
    localPlatform: 1, peerPlatform: 3,
    localDeviceId: deviceA, peerDeviceId: deviceB, localSigningKeyPair: keyA,
    peerSigningPublicJwk: keyB.publicJwk, sendControl: wire => { outA.push(wire.slice()); sentWires.push(wire); },
  });
  const b = sandbox.SereinCallHandshakeCoordinator.create({
    core, deviceCrypto: device,
    callId, membershipEpoch: 1, relayNonce, mediaMode: 1, mediaProfile: 2, initiator: false,
    localPlatform: 3, peerPlatform: 1,
    localDeviceId: deviceB, peerDeviceId: deviceA, localSigningKeyPair: keyB,
    peerSigningPublicJwk: keyA.publicJwk, sendControl: wire => { outB.push(wire.slice()); sentWires.push(wire); },
  });
  const inboxA = [], inboxB = [];
  const consumerA = sandbox.SereinCallControlConsumer.create({
    core, localDeviceId: deviceA,
    resolvePinnedDevice: async (user, id) => user === userB && id === deviceB ? ({
      userId: userB, deviceId: deviceB,
      signingPublicSec1: secB, signingFingerprint: pinB, trust: 'pinned'
    }) : null,
    onControl: message => inboxA.push(message),
  });
  const consumerB = sandbox.SereinCallControlConsumer.create({
    core, localDeviceId: deviceB,
    resolvePinnedDevice: async (user, id) => user === userA && id === deviceA ? ({
      userId: userA, deviceId: deviceA,
      signingPublicSec1: secA, signingFingerprint: pinA, trust: 'pinned'
    }) : null,
    onControl: message => inboxB.push(message),
  });
  const event = (wire, fromA) => ({
    kind: 'control', call_id: callId, membership_epoch: 1,
    sender_user_id: fromA ? userA : userB, sender_device_id: fromA ? deviceA : deviceB,
    control_payload_b64: device.encodeBase64Url(wire)
  });
  try {
    const shareA = await a.begin(), shareB = await b.begin();
    await consumerB.consume(event(shareA, true));
    const signatureB = await b.accept(inboxB.shift());
    await consumerA.consume(event(shareB, false));
    const signatureA = await a.accept(inboxA.shift());
    assert.equal(signatureA.mediaReady, false); assert.equal(signatureB.mediaReady, false);
    await consumerB.consume(event(signatureA.outboundControl, true));
    const confirmationB = await b.accept(inboxB.shift());
    await consumerA.consume(event(signatureB.outboundControl, false));
    const confirmationA = await a.accept(inboxA.shift());
    assert.ok(confirmationA.outboundControl); assert.ok(confirmationB.outboundControl);
    assert.throws(() => a.mediaSession(0, 1), /confirmed|confirmation|gated/i);
    assert.throws(() => b.mediaSession(0, 1), /confirmed|confirmation|gated/i);
    await consumerB.consume(event(confirmationA.outboundControl, true));
    const readyB = await b.accept(inboxB.shift());
    await consumerA.consume(event(confirmationB.outboundControl, false));
    const readyA = await a.accept(inboxA.shift());
    assert.equal(readyA.mediaReady, true); assert.equal(readyB.mediaReady, true);
    assert.equal(a.mediaReady, true); assert.equal(b.mediaReady, true);
    const sender = a.mediaSession(0, 1), receiver = b.mediaSession(0, 1);
    const encodedAudio = new Uint8Array(320).fill(0x4d);
    const encrypted = sender.encryptEncodedFrame(encodedAudio);
    assert.deepEqual(Array.from(receiver.decryptEncodedFrame(encrypted)), Array.from(encodedAudio));
    assert.throws(() => receiver.decryptEncodedFrame(encrypted), /replay|outside/i);
  } finally {
    await consumerA.close(); await consumerB.close(); a.close(); b.close();
    for (const message of [...outA, ...outB, ...sentWires]) message.fill(0);
    pinA.fill(0); pinB.fill(0); secA.fill(0); secB.fill(0); relayNonce.fill(0);
  }
});

test('signed public shares carry video capabilities and the packed pair profile is checked', async () => {
  const { webcrypto } = require('node:crypto');
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const sandbox = {
    window: {}, crypto: webcrypto,
    document: { currentScript: { src: 'https://serein.test/core-bridge.js' } },
    location: { href: 'https://serein.test/core-bridge.js', origin: 'https://serein.test' },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL,
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    btoa: value => Buffer.from(value, 'binary').toString('base64'), console,
  };
  vm.runInNewContext(read('frontend/web/device-crypto.js'), sandbox, { filename: 'device-crypto.js' });
  vm.runInNewContext(read('frontend/web/core-bridge.js'), sandbox, { filename: 'core-bridge.js' });
  vm.runInNewContext(read('frontend/web/call-handshake-coordinator.js'), sandbox, { filename: 'call-handshake-coordinator.js' });
  const core = sandbox.window.SereinCore, device = sandbox.window.SereinDeviceCrypto;
  assert.equal(await core.ready, true);
  assert.deepEqual({
    ...(await core.callMediaProfiles({
      localPlatform: 1, peerPlatform: 1,
      localVideoCapabilities: 1, peerVideoCapabilities: 1
    }))
  }, { packed: 0x0101, audio: 1, video: 1 });
  assert.deepEqual({
    ...(await core.callMediaProfiles({
      localPlatform: 1, peerPlatform: 3,
      localVideoCapabilities: 1, peerVideoCapabilities: 0
    }))
  }, { packed: 2, audio: 2, video: 0 });
  const ephemeral = await core.createCallEphemeralKeys();
  try {
    const body = await core.encodeCallPublicShares(ephemeral, 1);
    const decoded = await core.decodeCallSetupBody({ kind: 'key_share', body });
    assert.equal(decoded.payload.length, 65);
    assert.equal(decoded.payload[64], 1);
    for (const mask of [0, 4]) {
      const invalid = decoded.payload.slice(); invalid[64] = mask;
      await assert.rejects(core.encodeCallSetupBody({ kind: 'key_share', phase: 1, payload: invalid }), /known capability byte/i);
      const malformedBody = body.slice(); malformedBody[malformedBody.length - 1] = mask;
      await assert.rejects(core.decodeCallSetupBody({ kind: 'key_share', body: malformedBody }), /decoding failed/i);
    }
  } finally { ephemeral.close?.(); }

  const keyA = await device.generateSigningKeyPair(), keyB = await device.generateSigningKeyPair();
  const coordinator = sandbox.SereinCallHandshakeCoordinator.create({
    core, deviceCrypto: device,
    callId: '123e4567-e89b-42d3-a456-426614174020', membershipEpoch: 1,
    relayNonce: webcrypto.getRandomValues(new Uint8Array(32)), mediaMode: 2, mediaProfile: 0x0101,
    localVideoCapabilities: 1, localPlatform: 1, peerPlatform: 1, initiator: true,
    localDeviceId: '123e4567-e89b-42d3-a456-426614174021', peerDeviceId: '123e4567-e89b-42d3-a456-426614174022',
    localSigningKeyPair: keyA, peerSigningPublicJwk: keyB.publicJwk, sendControl: async () => { },
  });
  const peerShares = new Uint8Array(64).fill(0x31); peerShares.fill(0x72, 32);
  try {
    await coordinator.begin();
    const accepted = await coordinator.accept({
      callId: '123e4567-e89b-42d3-a456-426614174020', membershipEpoch: 1,
      senderDeviceId: '123e4567-e89b-42d3-a456-426614174022', recipientDeviceId: '123e4567-e89b-42d3-a456-426614174021',
      kind: 'key_share', phase: 1, payload: peerShares
    });
    assert.ok(accepted.outboundControl, 'the peer can sign an audio-only response');
    assert.equal(coordinator.videoProfile, 0);
    assert.equal(coordinator.audioProfile, 1);
    assert.throws(() => coordinator.mediaSession(0, 2), /gated|not negotiated/i);
  } finally { coordinator.close(); }
});

test('Android JNI and iOS Swift expose the same handshake-gated opaque media path without raw call-key constructors', () => {
  const java = read('apps/android/app/src/main/java/io/serein/chat/SereinCoreNative.java');
  const jni = read('apps/android/app/src/main/cpp/serein_core_jni.c');
  const androidCrypto = read('apps/android/app/src/main/java/io/serein/chat/SereinDeviceCrypto.java');
  const swift = read('apps/ios/SereinChat/SereinCoreBridge.swift');
  const iosCrypto = read('apps/ios/SereinChat/SereinDeviceCrypto.swift');
  const androidInstrumentedTest = read('apps/android/app/src/androidTest/java/io/serein/chat/SereinCoreLinkTest.java');
  const androidCallConsumer = read('apps/android/app/src/main/java/io/serein/chat/SereinCallControlConsumer.java');
  const androidHandshakeCoordinator = read('apps/android/app/src/main/java/io/serein/chat/SereinCallHandshakeCoordinator.java');
  const iosCallConsumer = read('apps/ios/SereinChat/SereinCallControlConsumer.swift');
  const iosHandshakeCoordinator = read('apps/ios/SereinChat/SereinCallHandshakeCoordinator.swift');
  const iosProject = read('apps/ios/SereinChat.xcodeproj/project.pbxproj');
  const nativeMethods = [...java.matchAll(/native\s+[\w<>\[\]]+\s+(native\w+)\s*\(/g)].map(match => match[1]);
  for (const method of nativeMethods) assert.match(jni, new RegExp(`Java_io_serein_chat_SereinCoreNative_${method}\\s*\\(`), `JNI implementation missing ${method}`);
  for (const method of ['nativeCreateCallTranscript', 'nativeCopyCallTranscript', 'nativeCreateCallEphemeral',
    'nativeEstablishCallHandshake', 'nativeMakeCallConfirmation', 'nativeVerifyCallConfirmation',
    'nativeCreateConfirmedCallMedia', 'nativeFreeCallHandshake']) assert.ok(nativeMethods.includes(method), `${method} must be declared`);
  assert.match(androidCrypto, /secureRandomBytes\(byte\[\] output\)/);
  assert.match(androidCrypto, /signCallHandshakeTranscript\(PrivateKey signingPrivate, byte\[\] canonicalTranscript\)/);
  assert.match(androidCrypto, /signingPublicSec1\(KeyPair pair\)/);
  assert.match(java, /createMediaSession\(byte\[\] senderDeviceId, byte\[\] recipientDeviceId, int direction, int mediaKind\)/);
  assert.doesNotMatch(java, /createCallMedia\(byte\[\] layer1Secret/);
  for (const name of ['serein_core_call_handshake_transcript_new', 'serein_core_call_handshake_ephemeral_new',
    'serein_core_call_handshake_establish', 'serein_core_call_handshake_make_confirmation',
    'serein_core_call_handshake_verify_confirmation', 'serein_core_call_handshake_media_session_new']) assert.ok(swift.includes(name), `Swift bridge missing ${name}`);
  assert.match(swift, /SecRandomCopyBytes\(kSecRandomDefault/);
  assert.match(iosCrypto, /signCallHandshakeTranscript\(_ key: P256\.Signing\.PrivateKey, canonicalTranscript: Data\)/);
  assert.match(iosCrypto, /signingPublicSEC1\(_ key: P256\.Signing\.PrivateKey\)/);
  assert.doesNotMatch(swift, /createCallMediaSession\(layer1Secret/);
  assert.match(androidInstrumentedTest, /testCallHandshakeJniGatesMediaWithoutExportingSecrets/);
  assert.match(androidInstrumentedTest, /testCallHandshakeCoordinatorExchangesSignedControlsAndGatesEncryptedMedia/);
  assert.match(androidInstrumentedTest, /verifyPeerKeyConfirmation/);
  assert.match(androidInstrumentedTest, /createMediaSession\(initiatorId, responderId, 0, 1\)/);
  assert.match(androidCallConsumer, /createCallControlReplayGuard/);
  assert.match(androidCallConsumer, /verifyAndAccept/);
  assert.match(androidCallConsumer, /pinned device identity/);
  assert.match(androidHandshakeCoordinator, /signControl\(KEY_SHARE, body\)/);
  assert.match(androidHandshakeCoordinator, /verifyPeerKeyConfirmation/);
  assert.match(androidHandshakeCoordinator, /createMediaSessions\(\)/);
  assert.match(iosCallConsumer, /CallControlReplayGuard/);
  assert.match(iosCallConsumer, /verifyAndAccept/);
  assert.match(iosCallConsumer, /decodeCallSetupBody/);
  assert.match(iosHandshakeCoordinator, /verifyPeerKeyConfirmation/);
  assert.match(iosHandshakeCoordinator, /createMediaSessions/);
  assert.match(iosProject, /SereinCallControlConsumer\.swift in Sources/);
  assert.match(iosProject, /SereinCallHandshakeCoordinator\.swift in Sources/);
});


test('Android routes confirmed audio through its single QUIC/MOQT poll pump while unsupported video stays disabled', () => {
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  const ios = read('apps/ios/SereinChat/SereinProductView.swift');
  assert.doesNotMatch(android, /CALL PREVIEW|showCallReadinessScreen|minimizedCallPreviewMode|Return to preview/);
  assert.match(android, /SereinAndroidCallController/);
  assert.match(android, /callController\.createOneToOne\(mode\)/);
  assert.match(android, /callController\.answerInvite\(invite,video\)/);
  assert.match(android, /callController\.declineInvite\(invite\)/);
  const callControl = read('apps/android/app/src/main/java/io/serein/chat/SereinCallSessionControl.java');
  const callController = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java');
  assert.match(callControl, /transport\.sendCallControl\(wire\)/);
  assert.match(callControl, /decodeHubEvent/);
  assert.match(callController, /SereinCallNativeTransport\.connect/);
  assert.match(callController, /current\.poll\(10\)/);
  assert.match(callController, /audio\.handleTransportEvent\(raw\)/);
  assert.match(callController, /startConfirmedAudio\(\)/);
  assert.match(android, /requestPermissions\(new String\[\]\{android\.Manifest\.permission\.RECORD_AUDIO\}/);
  assert.match(android, /nativeVideoAvailable/, 'Android video must be gated by the verified profile');
  assert.match(android, /NOT CONNECTED/);
  assert.doesNotMatch(ios, /CALL PREVIEW|SereinCallReadinessView|SereinCallMode|minimizedCallPreview|Audio preview|Video preview/);
  assert.match(ios, /calls\.openOutgoingPreview\(mediaMode: 1\)/);
  assert.match(ios, /calls\.openOutgoingPreview\(mediaMode: 2\)/);
  assert.doesNotMatch(android + ios, /Call connected|Connected · 00:/);
});

test('iOS QUIC connection controller owns one bounded event pump but never claims call/media readiness', () => {
  const controller = fs.readFileSync(path.join(root, 'apps/ios/SereinChat/SereinCallConnectionController.swift'), 'utf8');
  const transport = fs.readFileSync(path.join(root, 'apps/ios/SereinChat/SereinCallNativeTransport.swift'), 'utf8');
  const project = fs.readFileSync(path.join(root, 'apps/ios/SereinChat.xcodeproj/project.pbxproj'), 'utf8');
  assert.match(controller, /api\.quicCallClientConfig\(\)/);
  assert.match(controller, /Task\.detached\(priority: \.userInitiated\)/);
  assert.match(controller, /poll\(timeoutMilliseconds: 10\)/);
  assert.match(controller, /guard transport === source, state == \.transportReady/);
  assert.match(controller, /pollFailed\("The call event batch exceeded the safe limit\.", from: source\)/);
  assert.match(controller, /boundedEventBatch\.count <= 128 \* 1024/);
  assert.match(controller, /state == \.transportReady/);
  assert.doesNotMatch(controller, /\.connected|mediaReady\s*=\s*true|call_connected\s*=\s*true/);
  assert.match(transport, /value\["call_connected"\] as\? Bool == false/);
  assert.match(transport, /value\["media_ready"\] as\? Bool == false/);
  assert.match(project, /SereinCallConnectionController\.swift in Sources/);
});

test('iOS has a registered bounded signed call-session control adapter, but it cannot claim media readiness', () => {
  const session = read('apps/ios/SereinChat/SereinCallSessionControl.swift');
  const connection = read('apps/ios/SereinChat/SereinCallConnectionController.swift');
  const project = read('apps/ios/SereinChat.xcodeproj/project.pbxproj');
  assert.match(session, /createOneToOne\(callID: UUID, recipientUserID: UUID, recipientDeviceIDs: \[UUID\], mediaMode: UInt8\)/);
  assert.match(session, /callControlSigningBytes/);
  assert.match(session, /encodeSignedCallControl/);
  assert.match(session, /transport\.sendSignedCallControl\(wire\)/);
  assert.match(session, /decodeCanonicalBase64URL/);
  assert.match(session, /static func decodeHubEvent/);
  assert.match(session, /struct SereinCallHubEvent/);
  assert.match(session, /static let knownKinds: Set<String> = \[/);
  assert.match(session, /func sendSetupControl\(_ wire: Data\)/);
  assert.match(session, /func answerInvite\(_ event: SereinCallHubEvent,\s*acceptVideo: Bool = false\) throws/);
  assert.match(session, /func answerInvite/);
  assert.match(session, /func declineInvite/);
  assert.match(session, /func endCall/);
  assert.doesNotMatch(session, /mediaReady\s*=\s*true|Connected/);
  assert.match(connection, /func sendSignedCallControl\(_ wire: Data\) async throws/);
  assert.match(connection, /func requestTrack\(/);
  assert.match(connection, /func sendMediaObject\(/);
  assert.match(project, /SereinCallSessionControl\.swift in Sources/);
});

test('iOS call coordinator drives the signed lifecycle and only reports Connected after verified bidirectional media', () => {
  const coordinator = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
  const view = read('apps/ios/SereinChat/SereinCallView.swift');
  const project = read('apps/ios/SereinChat.xcodeproj/project.pbxproj');
  assert.match(project, /SereinCallCoordinator\.swift in Sources/);
  assert.match(project, /SereinCallView\.swift in Sources/);
  assert.match(coordinator, /SereinCallControlConsumer\(localDeviceID:/);
  assert.match(coordinator, /SereinCallHandshakeCoordinator\(/);
  assert.match(coordinator, /resolvePinnedCallDevice/);
  assert.match(coordinator, /decodeHubEvent/);
  assert.match(coordinator, /ringDeadlineSeconds: UInt64 = 120/);
  assert.match(coordinator, /setupDeadlineSeconds: UInt64 = 60/);
  assert.match(coordinator, /confirmLayer1\(\)/);
  assert.match(coordinator, /confirmLayer2\(\)/);
  assert.match(coordinator, /SereinCallAudioMedia\(/);
  const iosAudio = read('apps/ios/SereinChat/SereinCallAudioMedia.swift');
  assert.match(iosAudio, /guard sentAny, receivedAny, publishReady, subscribeReady, !readinessReported, !closed else \{ return \}/);
  assert.match(iosAudio, /guard started, !closed, publishReady, subscribeReady, !engineStarted else \{ return \}/);
  assert.match(iosAudio, /readinessReported = true/);
  assert.match(coordinator, /guard lifecycle\.mutualMediaReady else/);
  assert.match(coordinator, /try lifecycle\.mediaReady\(\)/);
  assert.doesNotMatch(coordinator, /try\? lifecycle\?\.mediaReady\(\)/);
  assert.match(coordinator, /case connected/);
  assert.match(view, /calls\.mediaConnected \? "Encrypted audio verified in both directions"/);
  assert.match(view, /calls\.toggleMute\(\)/);
  assert.match(view, /calls\.toggleSpeaker\(\)/);
  assert.match(view, /calls\.connectedElapsed/);
});

test('iOS resolvePinnedCallDevice only returns locally pinned peer signers', () => {
  const engine = read('apps/ios/SereinChat/SereinChatEngine.swift');
  assert.match(engine, /func resolvePinnedCallDevice\(userID: UUID, deviceID: UUID\) throws -> SereinPinnedCallDevice\?/);
  assert.match(engine, /previousSigningPublicKey\(userID: contact\.user_id, deviceID: peer\.id\)/);
  assert.match(engine, /isPinned: true/);
  assert.match(engine, /guard userID\.uuidString\.lowercased\(\) == contact\.user_id\.lowercased\(\)/);
  assert.match(engine, /var callEligiblePeerDeviceIDs/);
});

test('iOS QUIC call configuration is bound to the pinned HTTPS identity and a short-lived device ticket', () => {
  const api = read('apps/ios/SereinChat/SereinAPI.swift');
  assert.match(api, /func quicCallClientConfig\(\) async throws -> Data/);
  assert.match(api, /request\("\/api\/v1\/quic\/session-ticket", method: "POST"/);
  assert.match(api, /expires_in_seconds[\s\S]{0,120}\(1\.\.\.30\)/);
  assert.match(api, /configuration\.httpCookieStorage = nil; configuration\.httpShouldSetCookies = false; configuration\.urlCredentialStorage = nil/);
  assert.match(api, /SereinServerIdentityStore\.load\(origin: origin\)/);
  assert.match(api, /SereinCoreBridge\.updateServerIdentity\(certificate: certificate, currentPin: pin\)/);
  assert.match(api, /SecRandomCopyBytes\(kSecRandomDefault, 32/);
  assert.match(api, /verifyServerIdentityProof\(certificate: certificate, challenge: challenge, signature: signature\)/);
  assert.match(api, /initial_destination_cid_b64/);
  assert.match(api, /session_token/);
  assert.match(read('apps/ios/SereinChat/SereinProductView.swift'), /calls\.openOutgoingPreview\(mediaMode:\s*1\)/);
});

test('Android audio lifecycle is permission-gated, bounded, and reports connected only after bidirectional playback', () => {
  const activity = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  const controller = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java');
  const adapter = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaController.java');
  const media = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaSession.java');
  const handshake = read('apps/android/app/src/main/java/io/serein/chat/SereinCallHandshakeCoordinator.java');
  assert.match(activity, /onEndpointKeysConfirmed\(UUID callId,int mediaMode\)/);
  assert.match(activity, /startConfirmedAndroidAudio\(callId\)/);
  assert.match(controller, /callLifecycle\.confirmLayer1\(\)/);
  assert.match(controller, /callLifecycle\.confirmLayer2\(\)/);
  assert.match(controller, /hubMemberJoined \|\| !endpointKeysConfirmed/);
  assert.match(controller, /callLifecycle\.verifyMembershipEpoch\(joinedEpoch, joinedEpoch\)/);
  assert.match(controller, /activeCallId, localDevice, activePeerDeviceId, activeMembershipEpoch,\s*activeMediaProfile/);
  assert.match(controller, /callLifecycle\.mediaReady\(\)/);
  assert.match(controller, /handshake\.localOutboundMediaSession\(1\)/);
  assert.match(controller, /handshake\.localInboundMediaSession\(1\)/);
  assert.match(controller, /current\.poll\(10\)/);
  assert.match(controller, /audio\.handleTransportEvent\(raw\)/);
  assert.match(controller, /callLifecycle\.mediaReady\(\)/);
  assert.match(media, /SAMPLE_RATE = 48_000/);
  assert.match(media, /SAMPLES_PER_PACKET = 960/);
  assert.match(media, /MAX_OPUS_PACKET_BYTES = 1275/);
  assert.match(media, /INCOMING_OBJECT_CAPACITY = 32/);
  assert.match(media, /membershipEpoch\)/);
  assert.match(media, /AudioRecord\.READ_BLOCKING/);
  assert.match(media, /MediaCodec\.createByCodecName/);
  assert.match(media, /outbound\.encryptEncodedFrame\(opus\)/);
  assert.match(media, /inbound\.decryptEncodedFrame\(complete\)/);
  assert.match(media, /speaker\.write\(/);
  assert.match(media, /outboundMediaObserved && inboundPlaybackObserved/);
  assert.match(media, /listener\.onBidirectionalMediaReady\(\)/);
  assert.match(handshake, /localOutboundMediaSession/);
  assert.match(handshake, /localInboundMediaSession/);
  assert.doesNotMatch(controller + adapter + media, /WebRTC|WebSocket|WebTransport/);
});

test('Android group capture retains mute controls without claiming connected and 1:1 route state is restored', () => {
  const activity = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  const controller = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java');
  const adapter = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaController.java');
  const media = read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallMediaSession.java');
  const manifest = read('apps/android/app/src/main/AndroidManifest.xml');
  assert.match(activity, /text\.startsWith\("Connected: encrypted "\)/);
  assert.match(activity, /boolean visible=\(callMediaConnected\|\|callGroupAudioActive\)&&activeControlCallId!=null/);
  assert.match(activity, /onGroupAudioState\(UUID callId,long epoch,boolean captureStarted,String message\)/);
  assert.match(activity, /pauseCallDurationTicker\(\);callReconnecting=false;callGroupAudioActive=captureStarted/);
  assert.match(controller, /captureStarted && !roomAudioRunning/);
  assert.match(controller, /roomCaptureGeneration == captureGeneration/);
  assert.match(controller, /Microphone read failed/);
  assert.match(activity, /speakerCallButton\.setEnabled\(callMediaConnected\)/);
  assert.match(controller, /private volatile boolean lastMutedState/);
  assert.match(controller, /if \(lastMutedState\) Arrays\.fill\(buf, \(byte\) 0\)/);
  assert.match(activity, /callActionRow\.setVisibility\(visible\?View\.VISIBLE:View\.GONE\)/);
  assert.match(activity, /muteCallButton\.setOnClickListener\(v->toggleCallMute\(\)\)/);
  assert.match(activity, /speakerCallButton\.setOnClickListener\(v->toggleCallSpeakerphone\(\)\)/);
  assert.match(controller, /current\.setMuted\(muted\)/);
  assert.match(controller, /current\.setSpeakerphoneEnabled\(enabled\)/);
  assert.match(adapter, /media\.setMuted\(muted\)/);
  assert.match(adapter, /media\.setSpeakerphoneEnabled\(enabled\)/);
  assert.match(media, /if \(muted\) Arrays\.fill\(pcm, \(byte\) 0\)/);
  assert.match(media, /manager\.setSpeakerphoneOn\(value\)/);
  assert.match(media, /manager\.setSpeakerphoneOn\(savedSpeakerState\)/);
  assert.match(manifest, /android\.permission\.MODIFY_AUDIO_SETTINGS/);
});
