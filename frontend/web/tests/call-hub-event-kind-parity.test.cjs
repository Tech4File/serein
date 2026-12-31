'use strict';
// Cross-client parity for hub call events, plus a syntax gate for shipped assets.
//
// The hub emits a fixed set of event kinds. Each client keeps its own allowlist of
// kinds it will accept, and those lists had silently drifted: five kinds the server
// really sends (participant_invited, participant_reconnecting, participant_reconnected,
// seat_taken, security_ended) were dropped by the web bridge, the iOS bridge and the
// Android bridge. A dropped `security_ended` is the worst case — the hub destroys the
// room and every client keeps running on it — so the lists are pinned to the Rust enum
// here and every kind must have a handler, not merely be allowed through.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..', '..', '..');
const read = (...segments) => fs.readFileSync(path.join(root, ...segments), 'utf8');

const hub = read('backend', 'src', 'call_hub.rs');
const webBridge = read('frontend', 'web', 'call-session-control.js');
const webApp = read('frontend', 'web', 'app.js');
const iosBridge = read('apps', 'ios', 'SereinChat', 'SereinCallSessionControl.swift');
const iosCoordinator = read('apps', 'ios', 'SereinChat', 'SereinCallCoordinator.swift');
const androidBridge = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinCallSessionControl.java');
const androidActivity = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinConversationActivity.java');
const androidController = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinAndroidCallController.java');

const snake = name => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();

function serverEventKinds() {
  const body = hub.slice(hub.indexOf('pub enum EventKind {'), hub.indexOf('pub struct CallEvent {'));
  const kinds = [];
  for (const line of body.split('\n')) {
    const match = /^\s{4}([A-Z][A-Za-z0-9]*),\s*$/.exec(line);
    if (match) kinds.push(snake(match[1]));
  }
  return kinds;
}

const kinds = serverEventKinds();

test('the server enum parses and keeps the kinds the clients depend on', () => {
  assert.ok(kinds.length >= 13, `parsed only ${kinds.length} event kinds from the hub enum`);
  for (const required of ['invite', 'control', 'participant_connecting', 'participant_joined', 'seat_taken', 'security_ended', 'ended', 'expired']) {
    assert.ok(kinds.includes(required), `the hub enum no longer declares ${required}`);
  }
});

test('every hub event kind is accepted by the web, iOS and Android bridges', () => {
  for (const kind of kinds) {
    assert.ok(webBridge.includes(`'${kind}'`), `web bridge drops the ${kind} event`);
    assert.ok(iosBridge.includes(`"${kind}"`), `iOS bridge drops the ${kind} event`);
    assert.ok(androidBridge.includes(`"${kind}"`), `Android bridge drops the ${kind} event`);
  }
});

test('every hub event kind has an explicit handler on every client', () => {
  // Web: each kind is either handled in app.js or reachable through the control
  // path (control bodies are consumed by the control consumer, not by the app).
  const webHandled = [...webApp.matchAll(/event\.kind\s*===\s*'([a-z_]+)'/g)].map(match => match[1]);
  const webSwitch = [...webApp.matchAll(/case '([a-z_]+)':/g)].map(match => match[1]);
  for (const kind of kinds) {
    if (kind === 'control') continue;
    assert.ok(webHandled.includes(kind) || webSwitch.includes(kind),
      `app.js never handles the ${kind} event`);
  }
  // iOS: the coordinator switch must name every kind.
  for (const kind of kinds) {
    assert.ok(iosCoordinator.includes(`case "${kind}":`), `iOS coordinator never handles the ${kind} event`);
  }
  // Android: every kind must appear as a case or an equals() branch.
  for (const kind of kinds) {
    if (kind === 'control') continue;
    assert.ok(androidActivity.includes(`case "${kind}"`) || androidActivity.includes(`"${kind}".equals(kind)`),
      `Android activity never handles the ${kind} event`);
  }
});

test('a security teardown and a lost seat are acted on, not merely listed', () => {
  assert.match(webApp, /event\.kind\s*===\s*'security_ended'[\s\S]{0,900}finishActiveCall\('CALL ENDED FOR SECURITY'/);
  assert.match(webApp, /event\.kind\s*===\s*'seat_taken'[\s\S]{0,900}stopIncomingRingtone\('answered_elsewhere'\)/);
  assert.match(androidActivity, /"security_ended"\.equals\(kind\)/);
  assert.match(androidActivity, /"seat_taken"\.equals\(kind\)/);
  assert.match(androidController, /"security_ended"\.equals\(kind\)[\s\S]{0,300}failEndpointSetup/);
  assert.match(iosCoordinator, /case "security_ended":[\s\S]{0,300}finishUnexpected/);
  assert.match(iosCoordinator, /case "seat_taken":[\s\S]{0,200}finishUnexpected/);
});

test('every client can actually send every call-control kind', () => {
  // Same narrowing class as the setup/signing guards: each client also keeps its own
  // transport-level kind guard, and both of these once stopped at 9 — so add_member (10),
  // media readiness (11) and video keyframe requests (12) could never be sent from
  // Android or iOS at all. The bound must track the shared core's kind space.
  assert.match(androidBridge, /kind == 3 \|\| \(kind >= 4 && kind <= 12\)/);
  assert.doesNotMatch(androidBridge, /kind < 4 \|\| kind > 11/);
  assert.match(iosBridge, /\(4\.\.\.12\)\.contains\(kind\)/);
  assert.doesNotMatch(iosBridge, /\(4\.\.\.11\)\.contains\(kind\)/);
});

test('video is negotiated explicitly and never silently downgraded', () => {
  const negotiation = read('crates', 'serein-core', 'src', 'media_negotiation.rs');
  assert.match(negotiation, /pub const ACCEPT_AUDIO_ONLY: u8 = 2;/);
  assert.match(negotiation, /pub struct NegotiatedMode \{/);
  // The hub changes the call mode before any event is built, so both sides see audio,
  // but a late audio-only answerer must not downgrade an established group video path.
  assert.match(hub, /if audio_only \{[\s\S]{0,1200}if downgrade_mode \{\s*call\.mode = MediaMode::Audio;/);
  assert.match(hub, /\.filter\(\|member\| member\.joined_device\.is_some\(\)\)[\s\S]{0,60}\.count\(\)\s*<\s*2/);
  // The dispatcher decodes the intent with the shared core, not with a local rule.
  assert.match(read('backend', 'src', 'main.rs'), /media_negotiation::parse_accept_intent/);
  // Every client states its real capability when answering.
  assert.match(webBridge, /event\.media_mode === 'video' && !video \? 2 : 1/);
  assert.match(androidBridge, /kind == 5 && !video && "video"\.equals\(event\.optString\("media_mode"\)\)\s*\? ACCEPT_AUDIO_ONLY : ACCEPT_AS_REQUESTED/);
  assert.match(iosBridge, /event\.mediaMode == "video" && !acceptVideo \? 2 : 1/);
});

test('account exclusivity events are acted on by every client', () => {
  // One active call per account: a refusal or a withdrawal must clear the UI state
  // that claimed a call was being set up, on every platform.
  assert.match(webApp, /event\.kind\s*===\s*'call_refused'[\s\S]{0,900}finishActiveCall\('CALL NOT PLACED'/);
  assert.match(webApp, /event\.kind\s*===\s*'invite_withdrawn'[\s\S]{0,900}stopIncomingRingtone\('invite_withdrawn'\)/);
  assert.match(iosCoordinator, /case "call_refused":[\s\S]{0,800}finishUnexpected/);
  assert.match(iosCoordinator, /case "invite_withdrawn":[\s\S]{0,400}finishUnexpected/);
  assert.match(androidActivity, /"invite_withdrawn"\.equals\(kind\)/);
  assert.match(androidActivity, /"call_refused"\.equals\(kind\)/);
  assert.match(androidActivity, /case "invite_withdrawn":\s*if\(callController!=null\)callController\.stopActiveCallLocally\(\);\s*finishAndroidCallControl/);
});

test('every shipped frontend script parses', () => {
  const webDir = path.join(root, 'frontend', 'web');
  const files = [];
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js')) files.push(full);
    }
  };
  walk(webDir);
  assert.ok(files.length > 10, 'the frontend ships its scripts');
  const broken = [];
  for (const file of files) {
    try {
      execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
    } catch (error) {
      broken.push(`${path.relative(root, file)}: ${String(error.stderr || error.message).split('\n')[0]}`);
    }
  }
  assert.deepEqual(broken, [], 'shipped scripts must parse before they are served');
});
