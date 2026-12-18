const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'call-deadlines.js'), 'utf8');
const app = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const android = fs.readFileSync(path.resolve(root, '../../apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java'), 'utf8');
const androidController = fs.readFileSync(path.resolve(root, '../../apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java'), 'utf8');
const androidGradle = fs.readFileSync(path.resolve(root, '../../apps/android/app/build.gradle'), 'utf8');
const androidNativeBuild = fs.readFileSync(path.resolve(root, '../../scripts/build_native_core.sh'), 'utf8');

function harness() {
  let next = 1;
  const timers = new Map();
  const expired = [];
  const context = { Object, TypeError, Error, Promise,
    setTimeout(callback, delay) { const id = next++; timers.set(id, { callback, delay }); return id; },
    clearTimeout(id) { timers.delete(id); },
  };
  context.globalThis = context;
  vm.runInNewContext(source, context, { filename: 'call-deadlines.js' });
  const manager = context.SereinCallDeadlines.create({ onExpire: event => expired.push(event),
    setTimer: context.setTimeout, clearTimer: context.clearTimeout });
  return { context, manager, timers, expired, run(id) { const timer = timers.get(id); assert.ok(timer); timers.delete(id); timer.callback(); } };
}

test('call deadlines enforce 120-second ringing and 60-second post-answer setup windows', () => {
  const { manager, timers, expired, run } = harness();
  assert.equal(manager.arm('call-a', 'ringing'), true);
  const ringId = [...timers.keys()][0];
  assert.equal(timers.get(ringId).delay, 120_000);
  assert.equal(manager.arm('call-a', 'ringing'), false, 'duplicate lifecycle events must not extend ringing');
  assert.equal(timers.size, 1);
  assert.equal(manager.arm('call-a', 'setup'), true);
  assert.equal(timers.has(ringId), false, 'answering replaces the ringing deadline');
  const setupId = [...timers.keys()][0];
  assert.equal(timers.get(setupId).delay, 60_000);
  assert.equal(manager.active.phase, 'setup');
  run(setupId);
  return Promise.resolve().then(() => {
    assert.equal(expired.length, 1);
    assert.equal(expired[0].callId, 'call-a');
    assert.equal(expired[0].phase, 'setup');
    assert.equal(manager.active, null);
  });
});

test('cancellation, call replacement, and close make stale timer callbacks inert', async () => {
  const { manager, timers, expired, run } = harness();
  manager.arm('call-old', 'ringing');
  const old = [...timers.keys()][0];
  const staleCallback = timers.get(old).callback;
  manager.arm('call-new', 'setup');
  const current = [...timers.keys()][0];
  assert.equal(timers.has(old), false);
  staleCallback(); // Simulate a timer callback already queued when replaced.
  await Promise.resolve();
  assert.deepEqual(expired, []);
  assert.equal(manager.cancel('call-old'), false);
  assert.equal(manager.cancel('call-new'), true);
  assert.equal(timers.has(current), false);
  manager.arm('call-final', 'ringing');
  const final = [...timers.keys()][0];
  manager.close();
  assert.equal(manager.active, null);
  assert.equal(timers.has(final), false);
  assert.throws(() => manager.arm('call-final', 'setup'), /closed/);
  assert.deepEqual(expired, []);
});

test('Android foreground call UI enforces the same ring/setup windows and tears down through the hub', () => {
  assert.match(android, /handler\.postDelayed\(callDeadlineRunnable,phase==1\?120_000L:60_000L\)/);
  assert.match(android, /armAndroidCallDeadline\(UUID\.fromString\(event\.getString\("call_id"\)\),1\)/);
  assert.match(android, /armAndroidCallDeadline\(activeControlCallId,2\)/);
  assert.match(android, /Connected: encrypted [\s\S]{0,100}cancelAndroidCallDeadline\(activeControlCallId\)/);
  assert.match(android, /callController\.declineInvite\(expiredInvite\)/);
  assert.match(android, /activeControlCallIsCaller\)callController\.endCall\(callId,activeControlMembershipEpoch,activeControlPeerDeviceId\)/);
  assert.match(android, /else callController\.leaveCall\(callId,activeControlMembershipEpoch,activeControlPeerDeviceId\)/);
  assert.match(android, /cancelAndroidCallDeadline\(null\);stopCallDurationTicker\(\);stopIncomingCallRing\("activity_destroyed"\);if\(incomingCallDialog/);
  assert.match(android, /private void leaveConversationSafely\(\)[\s\S]*?endAndroidCallControl\(true\)/);
  // Back always routes through leaveConversationSafely(), after clearing any
  // selection or emoji panel so an accidental back never drops a live call.
  assert.match(android, /onBackPressed\(\)\{[\s\S]{0,200}leaveConversationSafely\(\);\}/);
  assert.equal(android.match(/public void onBackPressed/g).length, 1);
  assert.match(android, /callController\.stopActiveCallLocally\(\)/);
  assert.match(android, /videoCallButton\.setEnabled\(enabled\s*&&\s*videoAvailable\)/);
  assert.doesNotMatch(android, /videoCallButton\.setEnabled\(enabled\)/);
  assert.doesNotMatch(android, /CALL CONNECTED[^\n]*deadline/i);
});

test('custom Android Rust QUIC/MOQT build covers the declared API floor and four Android ABIs', () => {
  assert.match(androidGradle, /compileSdk 35/);
  assert.match(androidGradle, /minSdk 28/);
  assert.match(androidGradle, /targetSdk 35/);
  assert.match(androidGradle, /abiFilters 'arm64-v8a', 'armeabi-v7a', 'x86', 'x86_64'/);
  assert.match(androidGradle, /build_native_core\.sh', 'android'/);
  assert.match(androidNativeBuild, /API=28/);
  for (const target of ['aarch64-linux-android', 'armv7-linux-androideabi', 'i686-linux-android', 'x86_64-linux-android'])
    assert.ok(androidNativeBuild.includes(target), `missing Rust cross-build target: ${target}`);
  assert.match(androidNativeBuild, /rustup target list --installed/);
});

test('Web call UI arms and clears local deadlines without treating expiry as Connected', () => {
  assert.match(html, /call-deadlines\.js/);
  assert.match(app, /callDeadlines\?\.arm\(event\.call_id,\s*'ringing'\)/);
  assert.match(app, /callDeadlines\?\.arm\(event\.call_id,\s*'setup'\)/);
  assert.match(app, /callDeadlines\?\.arm\(invite\.call_id,\s*'setup'\)/);
  assert.match(app, /callDeadlines\?\.cancel\(event\.call_id\)/);
  assert.match(app, /Authenticated endpoint setup did not complete within 60 seconds/);
  assert.match(app, /120-second ring deadline/);
  assert.doesNotMatch(app, /CALL EXPIRED[^\n]*Connected/);
});
