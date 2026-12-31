const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');
const androidDir = 'apps/android/app/src/main/java/io/serein/chat';
const iosDir = 'apps/ios/SereinChat';

test('the Web call flow is gated by the shared core call lifecycle', () => {
  const app = read('frontend/web/app.js');
  assert.match(app, /let callLifecycle\s*=\s*null;/);
  assert.match(app, /async function ensureCallLifecycle\(callId\)[\s\S]*?window\.SereinCore\.createCallLifecycle\(\{\s*callId:\s*callBytes,\s*localDeviceId:\s*localBytes\s*\}\)/);
  // call bytes are zeroed after the core copies them
  assert.match(app, /finally\s*\{\s*callBytes\.fill\(0\);\s*localBytes\.fill\(0\);\s*\}/);
  // every setup gate is claimed only from verified evidence
  assert.match(app, /callLifecycleGate\(lifecycle\s*=>\s*lifecycle\.inviteDelivered\(callPeerDeviceId\(activeCallState\)\)\)/);
  assert.match(app, /if\s*\(lifecycle\.phase === 'creating' \|\| lifecycle\.phase === 'ringing'\) lifecycle\.inviteDelivered\(winner\);\s*if\s*\(activeCallState\?\.isCaller\s*&&\s*lifecycle\.phase\s*===\s*'ringing'\)\s*lifecycle\.answerWon\(winner\);/);
  assert.match(app, /!call\.invitedDeviceIds\.includes\(peerDeviceId\)/);
  assert.match(app, /callLifecycleGate\(lifecycle\s*=>\s*lifecycle\.peerIdentityVerified\(\)\)/);
  assert.match(app, /callLifecycleGate\(lifecycle\s*=>\s*lifecycle\.verifyMembershipEpoch\(epoch,\s*epoch\)\)/);
  assert.match(app, /callLifecycleGate\(lifecycle\s*=>\s*lifecycle\.confirmLayer1\(\)\)/);
  assert.match(app, /callLifecycleGate\(lifecycle\s*=>\s*lifecycle\.confirmLayer2\(\)\)/);
  // Connected requires mediaReady() AND the core reporting phase === 'connected'
  assert.match(app, /function markWebCallConnected\(\)[\s\S]*?lifecycle\.resumeConnected\(\)[\s\S]*?lifecycle\.mediaReady\(\)[\s\S]*?if\s*\(callLifecycle\.phase\s*!==\s*'connected'\)\s*\{/);
  assert.match(app, /setActiveCallStatus\('CONNECTED · MUTUAL MEDIA READINESS PROVEN'/);
  // every teardown path ends and frees the lifecycle
  assert.match(app, /function releaseCallLifecycle\(reason\)[\s\S]*?lifecycle\.end\(reason\)[\s\S]*?lifecycle\.close\(\)/);
  assert.match(app, /async function finishActiveCall\(label, detail, reason = 'remote_end'\)[\s\S]*?releaseCallLifecycle\(reason\)/);
  assert.match(app, /releaseCallLifecycle\('media_failed'\)/);
  assert.match(app, /releaseCallLifecycle\('local_end'\)/);
  assert.match(app, /releaseCallLifecycle\('reconnect_expired'\)/);
});

test('Web records ring timeout and can end locally without a call transport', () => {
  const app = read('frontend/web/app.js');
  const deadlines = app.slice(app.indexOf('const callDeadlines'), app.indexOf('let incomingRingtone'));
  assert.match(deadlines, /releaseCallLifecycle\('ring_timeout'\)/);
  assert.doesNotMatch(deadlines, /releaseCallLifecycle\('ring_deadline'\)/);
  const end = app.slice(app.indexOf('async function endCallControl'), app.indexOf('async function answerIncomingCall'));
  assert.match(end, /if \(!callSessionControl\) \{\s*await finishActiveCall\([^\n]+, 'local_end'\);\s*return;\s*\}\s*call\.ending = true;/);
});

test('the Web call UI shows a live duration and real mute, with the OS owning speaker routing', () => {
  const app = read('frontend/web/app.js');
  const html = read('frontend/web/index.html');
  assert.match(html, /id="callPreviewTime" class="call-stage-timer">Not connected<\/p>/);
  assert.match(html, /id="callPreviewMute"[^>]*aria-pressed="false"[^>]*disabled/);
  assert.match(html, /id="callPreviewSpeaker"[^>]*aria-disabled="true"/);
  assert.match(app, /function formatCallDuration\(ms\)/);
  assert.match(app, /const elapsed\s*=\s*callLifecycle\?\.connectedElapsedMs;/);
  assert.match(app, /callDurationTimer\s*=\s*setInterval\(paint,\s*1000\)/);
  assert.match(app, /function stopCallDuration\(\)/);
  assert.match(app, /async function toggleCallMute\(\)[\s\S]*?callMuted\s*=\s*callAudioSession\?\.started\s*\?\s*callAudioSession\.setMuted\(!callMuted\)\s*:\s*!callMuted;[\s\S]*?refreshWebCallControls\(\);/);
  assert.match(app, /\$\('callPreviewMute'\)\.addEventListener\('click',\s*\(\)\s*=>\s*\{\s*void toggleCallMute\(\);\s*\}\);/);
  // The browser cannot pick a call output device; the control says so.
  assert.match(app, /speaker\.title\s*=\s*'A browser cannot route call audio to a specific output device; use the operating system volume\/output picker\.'/);
  // No fake "connected" copy is left in the surface.
  assert.doesNotMatch(html, /opt-in test path/);
});

test('Web mute publishes encrypted silence instead of leaking microphone audio', () => {
  const session = read('frontend/web/call-audio-session.js');
  assert.match(session, /function setMuted\(value\) \{/);
  assert.match(session, /if \(muted\) samples\.fill\(0\);/);
  assert.match(session, /if \(muted\) samples\?\.fill\(0\);\s*\n\s*noteLevel\('local', muted \? 0 : levelOf\(samples\)\);\s*\n\s*queuePcmCapture\(samples\);/);
  assert.match(session, /onReady = \(\) => \{\}/);
  assert.match(session, /get mediaReady\(\) \{ return readyAnnounced; \}/);
  assert.match(session, /get connectedElapsedMs\(\)/);
});

test('all three clients bound transport loss with the shared reconnect handling', () => {
  const app = read('frontend/web/app.js');
  const ios = read(`${iosDir}/SereinCallCoordinator.swift`);
  const android = read(`${androidDir}/SereinAndroidCallController.java`);
  const androidWindow = read(`${androidDir}/SereinCallReconnectWindow.java`);
  // Web: a connected call keeps its confirmed endpoint handshake so both sides can
  // prove the call keys, then the shared reconnect driver must resume it.
  assert.match(app, /const canResume\s*=\s*!!call\s*&&\s*!call\.ending\s*&&\s*callLifecycle\?\.phase\s*===\s*'connected'\s*&&\s*!!callHandshakeCoordinator\?\.mediaReady;/);
  assert.match(app, /if\s*\(canResume\s*&&\s*callLifecycleGate\(lifecycle\s*=>\s*lifecycle\.beginReconnect\(\)\)\)/);
  assert.match(app, /void attempt\.acceptPeerProof\(payload\)/, 'key verification must not block the poll loop that delivers track replies');
  assert.match(app, /setActiveCallStatus\('RECONNECTING · MEDIA PAUSED'/);
  assert.match(app, /\},\s*20000\);/);
  assert.match(app, /void attemptCallResume\(\);/);
  assert.match(app, /sendProof:\s*body\s*=>\s*control\.sendRejoinProof\(\{\s*callId:\s*call\.callId,\s*membershipEpoch:\s*call\.membershipEpoch\s*\|\|\s*1,\s*recipientDeviceId:\s*callPeerDeviceId\(call\),\s*body\s*\}\)/);
  assert.match(app, /onVerified:\s*async\s*\(\)\s*=>\s*\{[\s\S]*?await restartCallAudioAfterReconnect\(call\)/);
  assert.match(app, /if\s*\(message\?\.kind\s*===\s*'rejoin_proof'\)/);
  assert.match(app, /endFailedCallReconnect\(\);/);
  assert.match(app, /releaseCallLifecycle\('reconnect_expired'\)/);
  // iOS: the deadline starts at the loss and the session is rebuilt in phases.
  assert.match(ios, /private static let reconnectGraceSeconds: UInt64 = 20/);
  assert.match(ios, /private func beginReconnectGrace\(message: String\)[\s\S]*?try lifecycle\.beginReconnect\(\)/);
  assert.match(ios, /startDeadline\(seconds: Self\.reconnectGraceSeconds/);
  // Android: one shared window owns the deadline and the proof exchange.
  assert.match(androidWindow, /static final long GRACE_MILLIS = 20_000L/);
  assert.match(androidWindow, /if \(lifecycle\.phase\(\) != PHASE_CONNECTED\) return false;\s*lifecycle\.beginReconnect\(\);/);
  assert.match(androidWindow, /current\.expire\("the peer did not prove possession of the call keys inside the reconnect window"\)/);
  assert.match(android, /SereinCallReconnectWindow fresh = new SereinCallReconnectWindow\(lifecycle, reconnectListener\(\), reconnectScheduler\);/);
  // None of them may claim Connected during the grace window.
  assert.doesNotMatch(app, /RECONNECTING[\s\S]{0,120}CONNECTED · ENCRYPTED AUDIO BOTH WAYS/);
});

test('Android shows a live connected duration only while media is verified', () => {
  const activity = read(`${androidDir}/SereinConversationActivity.java`);
  assert.match(activity, /private void startCallDurationTicker\(\)\{\n\s*if\(!callMediaConnected\|\|callDurationRunnable!=null\)return;/);
  assert.match(activity, /"Connected · %02d:%02d · encrypted audio verified in both directions\."/);
  assert.match(activity, /handler\.postDelayed\(callDurationRunnable,1000\)/);
  assert.match(activity, /private void stopCallDurationTicker\(\)/);
  assert.match(activity, /callMediaConnected=true;[\s\S]{0,120}startCallDurationTicker\(\);/);
  assert.match(activity, /stopCallDurationTicker\(\);\n\s*stopIncomingCallRing\("teardown"\);/);
});

test('iOS keeps duration, mute and speaker controls bound to verified media', () => {
  const ios = read(`${iosDir}/SereinCallCoordinator.swift`);
  const view = read(`${iosDir}/SereinCallView.swift`);
  assert.match(ios, /var connectedElapsed: TimeInterval\? \{\n\s*guard phase == \.connected, let connectedAt else \{ return nil \}/);
  assert.match(ios, /func toggleMute\(\)[\s\S]*?audio\.setMuted\(!audio\.isMuted\)/);
  assert.match(ios, /func toggleSpeaker\(\)[\s\S]*?audio\.setSpeakerEnabled\(!audio\.isSpeakerEnabled\)/);
  assert.match(view, /if let elapsed = calls\.connectedElapsed \{/);
  assert.match(view, /calls\.toggleMute\(\)/);
  assert.match(view, /calls\.toggleSpeaker\(\)/);
});

test('the Android connected timer pauses across a reconnect and resumes where it stopped', () => {
  const activity = read(`${androidDir}/SereinConversationActivity.java`);
  assert.match(activity, /private void pauseCallDurationTicker\(\)\{/);
  assert.match(activity, /if\(text\.startsWith\("RECONNECTING"\)\)\{pauseCallDurationTicker\(\);/);
  assert.match(activity, /else if\(text\.startsWith\("RECONNECTED ·"\)\)\{callReconnecting=false;callMediaConnected=true;startCallDurationTicker\(\);/);
  assert.match(activity, /if\(callConnectedAtMs==0\)callConnectedAtMs=System\.currentTimeMillis\(\)-callPausedElapsedMs;/);
  assert.match(activity, /callDurationRunnable=null;callConnectedAtMs=0;callPausedElapsedMs=0;callReconnecting=false;/);
  // The UI still never claims Connected unless encrypted audio is verified.
  assert.doesNotMatch(activity, /callReconnecting=true;callMediaConnected=true/);
});

test('both sides of a call resolve the peer device, not their own', () => {
  const app = read('frontend/web/app.js');
  // `recipientDeviceId` is the contact the caller dialled — the callee's own device on the
  // callee. Addressing rejoin, media readiness or hang-up with it from the callee side sends
  // the request to itself and the call can never resume.
  assert.match(
    app,
    /function callPeerDeviceId\(call\)\s*\{[\s\S]*?if\s*\(call\.isCaller\)\s*return call\.recipientDeviceId\s*\|\|\s*null;[\s\S]*?return call\.callerDeviceId\s*\|\|\s*null;[\s\S]*?\}/
  );
  // The callee learns the caller's device from the signed invitation and keeps it.
  assert.match(app, /if\s*\(call\.isCaller\)\s*call\.recipientDeviceId\s*=\s*peerDeviceId;\s*else call\.callerDeviceId\s*=\s*peerDeviceId;/);
  assert.match(app, /callerDeviceId:\s*invite\.caller_device_id,\s*isCaller:\s*false/);
  // No outbound pairwise control may bypass the accessor.
  const offenders = app
    .split('\n')
    .filter(line => /recipientDeviceId:\s*call\.recipientDeviceId/.test(line));
  assert.deepStrictEqual(offenders, [], 'every pairwise control must use callPeerDeviceId(call)');
});
