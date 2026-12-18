const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');
const root = path.resolve(__dirname, '../../..');
const appSource = fs.readFileSync(path.join(root, 'frontend/web/app.js'), 'utf8');
const htmlSource = fs.readFileSync(path.join(root, 'frontend/web/index.html'), 'utf8');

test('C ABI, Android/JNI, and iOS wrappers expose the same volatile lifecycle contract', () => {
  const header = fs.readFileSync(path.join(root, 'crates/serein-core/include/serein_core.h'), 'utf8');
  const java = fs.readFileSync(path.join(root, 'apps/android/app/src/main/java/io/serein/chat/SereinCoreNative.java'), 'utf8');
  const jni = fs.readFileSync(path.join(root, 'apps/android/app/src/main/cpp/serein_core_jni.c'), 'utf8');
  const swift = fs.readFileSync(path.join(root, 'apps/ios/SereinChat/SereinCoreBridge.swift'), 'utf8');
  for (const symbol of ['new', 'phase', 'invite_delivered', 'answer_won', 'peer_identity_verified', 'epoch_verified',
    'layer1_confirmed', 'layer2_confirmed', 'media_ready', 'begin_reconnect', 'end', 'connected_elapsed_ms', 'free'])
    assert.match(header, new RegExp(`serein_core_call_lifecycle_${symbol}`));
  for (const method of ['nativeNewCallLifecycle', 'nativeCallLifecyclePhase', 'nativeCallLifecycleDevice', 'nativeCallLifecycleTransition', 'nativeFreeCallLifecycle']) {
    assert.match(java, new RegExp(`\\b${method}\\s*\\(`));
    assert.match(jni, new RegExp(`Java_io_serein_chat_SereinCoreNative_${method}\\s*\\(`));
  }
  assert.match(java, /System\.nanoTime\(\)/);
  assert.match(swift, /final class CallLifecycle/);
  assert.match(swift, /ProcessInfo\.processInfo\.systemUptime/);
  assert.match(swift, /serein_core_call_lifecycle_media_ready/);
  assert.match(swift, /serein_core_call_lifecycle_end/);
});

test('minimized Web call survives chat switches and can return to its original conversation', () => {
  assert.match(appSource, /async function openContact\(contact\)\s*\{\s*if\s*\(callPreviewState\s*&&\s*callPreviewState\.contactId\s*!==\s*contact\.id\)\s*\{\s*if\s*\(activeCallState\s*&&\s*callPreviewState\.callId\s*===\s*activeCallState\.callId\)\s*minimizeCallReadiness\(\)/);
  assert.match(appSource, /const active\s*=\s*!!callPreviewState\?\.minimized\s*&&\s*!!activeCallState/);
  assert.match(appSource, /async function resumeCallReadiness\(\)[\s\S]*?await openContact\(contact\)/);
  assert.match(appSource, /function leaveConversation\(\)\s*\{\s*if\s*\(activeCallState\s*&&\s*callPreviewState\?\.callId\s*===\s*activeCallState\.callId\)\s*\{\s*toast\(/);
  assert.match(appSource, /function dismissMinimizedCall\(\)\s*\{\s*if\s*\(activeCallState\s*&&\s*callPreviewState\?\.callId\s*===\s*activeCallState\.callId\)\s*\{\s*void endCallControl\(\)/);
  assert.ok(appSource.includes('Local audio has been stopped; retry hub teardown.'),
    'failed signed teardown must stop local browser audio before allowing the user to retry');
  assert.ok(htmlSource.indexOf('id="callPreviewMinimized"') < htmlSource.indexOf('id="conversation"'),
    'the minimized-call strip must remain outside the conversation panel so it can survive chat navigation');
  assert.match(htmlSource, /id="callPreviewMiniBadge"/);
  assert.match(htmlSource, /id="callPreviewMiniDetail"/);
});

test('WASM lifecycle adapter exposes fail-closed phases, reconnect timing, and immediate end', async () => {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const script = fs.readFileSync(path.join(root, 'frontend/web/core-bridge.js'), 'utf8');
  const sandbox = {
    window: {}, crypto: webcrypto,
    document: { currentScript: { src: 'https://serein.test/core-bridge.js' } },
    location: { href: 'https://serein.test/core-bridge.js', origin: 'https://serein.test' },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL, performance, console,
  };
  vm.runInNewContext(script, sandbox, { filename: 'core-bridge.js' });
  const core = sandbox.window.SereinCore;
  assert.equal(await core.ready, true);
  const id = value => new Uint8Array(16).fill(value);
  const lifecycle = await core.createCallLifecycle({ callId: id(1), localDeviceId: id(2) });
  assert.equal(lifecycle.phase, 'creating');
  assert.equal(lifecycle.connectedElapsedMs, null);
  lifecycle.inviteDelivered(id(3));
  assert.equal(lifecycle.phase, 'ringing');
  assert.throws(() => lifecycle.answerWon(id(4)), /uninvited device/);
  lifecycle.answerWon(id(3));
  assert.equal(lifecycle.phase, 'connecting');
  assert.throws(() => lifecycle.mediaReady(), /readiness is incomplete/);
  lifecycle.peerIdentityVerified();
  lifecycle.verifyMembershipEpoch(8, 8);
  lifecycle.confirmLayer1();
  lifecycle.confirmLayer2();
  // Both key layers are confirmed, but local media alone can no longer claim
  // Connected: the peer's signed mutual readiness proof is a separate gate.
  assert.equal(lifecycle.mutualMediaReady, false);
  assert.throws(() => lifecycle.mediaReady(), /readiness is incomplete/);
  lifecycle.confirmMutualMedia();
  assert.equal(lifecycle.mutualMediaReady, true);
  lifecycle.mediaReady();
  assert.equal(lifecycle.phase, 'connected');
  assert.ok(lifecycle.connectedElapsedMs >= 0);
  lifecycle.beginReconnect();
  assert.equal(lifecycle.phase, 'reconnecting');
  assert.equal(lifecycle.connectedElapsedMs, null);
  lifecycle.end('local_end');
  assert.equal(lifecycle.phase, 'ended');
  lifecycle.close();
  assert.throws(() => lifecycle.phase, /closed/);
});
