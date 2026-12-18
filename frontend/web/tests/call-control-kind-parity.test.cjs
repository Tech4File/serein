'use strict';
// Cross-platform parity for call-control kinds.
//
// Every platform build re-declares the same numeric kind space, and each one used to
// narrow its own guards: the JNI and the Swift bridge only accepted kinds 1-8 for
// signing/encoding, so rejoin proofs (9), membership changes (10) and mutual media
// readiness (11) could never be signed off-device. Nothing failed until a real call
// needed those kinds. This test pins the whole kind space on all four implementations.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..', '..', '..');
const read = (...segments) => fs.readFileSync(path.join(root, ...segments), 'utf8');
const header = read('crates', 'serein-core', 'include', 'serein_core.h');
const bridge = read('frontend', 'web', 'core-bridge.js');
const sessionControl = read('frontend', 'web', 'call-session-control.js');
const jni = read('apps', 'android', 'app', 'src', 'main', 'cpp', 'serein_core_jni.c');
const java = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinCoreNative.java');
const swift = read('apps', 'ios', 'SereinChat', 'SereinCoreBridge.swift');

const KINDS = {
  key_share: 1, key_confirmation: 2, rekey_share: 3, create_call: 4, accept_call: 5,
  decline_call: 6, leave_call: 7, end_call: 8, rejoin_proof: 9, add_member: 10, media_ready: 11,
  keyframe_request: 12,
};

test('the C header publishes the complete kind space', () => {
  for (const [name, value] of Object.entries(KINDS)) {
    const define = new RegExp(`#define SEREIN_CALL_CONTROL_${name.toUpperCase()}\\s+${value}\\b`);
    assert.match(header, define, `header lost the ${name} kind`);
  }
});

test('the web layer maps every kind name it ships', () => {
  // The signed-envelope bridge owns the whole kind space.
  const fullMap = Object.entries(KINDS).every(([name, value]) => bridge.includes(`${name}: ${value}`));
  assert.ok(fullMap, 'the bridge envelope kind map must cover kinds 1-12');
  // Session control drives the call operations (4-12) only; the handshake kinds are
  // driven by the handshake coordinator and never travel through this path.
  for (const [name, value] of Object.entries(KINDS)) {
    if (value < 4) continue;
    assert.ok(sessionControl.includes(`${name}: ${value}`), `session control is missing ${name} (${value})`);
  }
});

test('the setup-body allowlist accepts rejoin proofs and readiness on every platform', () => {
  // Android Java + JNI, iOS Swift.
  assert.match(java, /isSetupKind\(int kind\) \{ return kind == 1 \|\| kind == 2 \|\| kind == 9 \|\| kind == 11 \|\| kind == 12; \}/);
  assert.match(swift, /isCallSetupKind\(_ kind: UInt8\) -> Bool \{ kind == 1 \|\| kind == 2 \|\| kind == 9 \|\| kind == 11 \|\| kind == 12 \}/);
  assert.match(jni, /if \(kind < 1 \|\| kind > 12 \|\| phase < 1 \|\| phase > 255\)/);
  assert.match(jni, /if \(kind < 1 \|\| kind > 12\) return NULL;/);
});

test('signed control envelopes are accepted up to the highest kind off-device', () => {
  // Android: the Java validators and the JNI gates must not stop at 8.
  assert.doesNotMatch(java, /kind < 1 \|\| kind > 8/, 'Java still narrows signed call control to 8 kinds');
  assert.doesNotMatch(java, /kind<1\|\|kind>8/, 'Java envelope decoder still narrows to 8 kinds');
  assert.match(java, /if \(kind < 1 \|\| kind > 12 \|\| callId == null/);
  assert.doesNotMatch(jni, /kind<1\|\|kind>8/, 'JNI still narrows signing/encoding to 8 kinds');
  assert.equal((jni.match(/if\(kind<1\|\|kind>12\|\|epoch<=0\)/g) || []).length, 2,
    'both JNI signing-bytes and encode gates must accept kinds 1-12');
  // iOS: signing bytes and the signed envelope allow every kind the core knows.
  assert.match(swift, /guard \(1\.\.\.12\)\.contains\(kind\), callID\.count == 16, membershipEpoch > 0,/);
  assert.doesNotMatch(swift, /\(1\.\.\.8\)\.contains\(kind\)/, 'Swift still narrows signed call control to 8 kinds');
});

test('audio readiness and keyframe controls remain distinct', () => {
  assert.match(header, /#define SEREIN_CALL_CONTROL_MEDIA_READY\s+11\b/);
  assert.match(header, /#define SEREIN_CALL_CONTROL_KEYFRAME_REQUEST\s+12\b/);
  assert.match(sessionControl, /media_ready: 11/);
  assert.match(sessionControl, /keyframe_request: 12/);
});

test('the QUIC companion reports media facts instead of deciding readiness', () => {
  const companion = read('crates', 'serein-call-client', 'src', 'lib.rs');
  assert.match(companion, /"media_readiness_authority": "client_shared_core"/);
  assert.match(companion, /"published_objects": client_handle\.published_objects/);
  assert.match(companion, /"received_objects": client_handle\.received_objects/);
  // The transport may not claim a connected call or ready media on its own.
  const app = read('frontend', 'web', 'app.js');
  assert.match(app, /result\.media_ready\s*!==\s*false\s*\|\|\s*result\.connected_call\s*!==\s*false/);
  assert.match(app, /batch\.media_ready\s*!==\s*false/);
  // ...and a decoded frame with zero received objects is treated as a broken pipeline.
  assert.match(app, /callDecodedInboundFrames\s*>\s*0\s*&&\s*callCompanionReceivedObjects\s*===\s*0/);
});
