'use strict';
// 0.5.87-dev — cross-cutting invariants, checked against the source itself.
//
// Unit tests prove a module does what it says. These prove the *codebase* keeps the promises the
// product makes: media is sealed before it leaves, capabilities stay honest everywhere at once,
// nothing logs a frame or a key, and every buffer that carries peer data is bounded.
//
// They are deliberately source-level assertions. When someone adds a third media path or a new
// capability map, one of these fails instead of the promise quietly rotting.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');
const readWeb = name => read(`frontend/web/${name}`);

const MEDIA_SENDERS = ['frontend/web/call-audio-session.js', 'frontend/web/call-video-media.js'];

test('every media path seals a frame before it sends one', () => {
  for (const relative of MEDIA_SENDERS) {
    const source = read(relative);
    const sealAt = source.indexOf('encryptEncodedFrame(');
    // Start from the publish implementation: the docblocks above it mention the transport call.
    const sendAt = source.indexOf('sendMediaPacket(', source.indexOf('function publish'));
    assert.ok(sealAt > -1, `${relative} must seal frames`);
    assert.ok(sendAt > -1, `${relative} must send frames`);
    assert.ok(sealAt < sendAt, `${relative} must seal before it sends`);
    // Packetization and the public track header are one session-side call now, so a frame can
    // never reach the relay as a bare fragment with no track it can be authorized by.
    assert.match(source, /frameEncodedObjects\(/, `${relative} must frame the ciphertext, never the plaintext`);
    assert.match(source, /\.fill\(0\)/, `${relative} must wipe plaintext buffers after use`);
  }
});

test('no call media module logs frames, keys or plaintext', () => {
  const modules = [
    'frontend/web/call-audio-session.js',
    'frontend/web/call-video-session.js',
    'frontend/web/call-video-media.js',
    'frontend/web/call-video-call.js',
    'frontend/web/call-video-capture.js',
    'frontend/web/call-video-render.js',
    'frontend/web/call-group-rekey.js',
  ].filter(relative => fs.existsSync(path.join(root, relative)));
  for (const relative of modules) {
    const source = read(relative);
    assert.ok(!/console\.(log|debug|info|warn)\(/.test(source), `${relative} must not log`);
    assert.ok(!/\bprintStackTrace\b/.test(source), `${relative} must not print stack traces`);
  }
});

test('the video capability is declared unavailable in every place that declares it', () => {
  // One capability, one string. The backend defines the contract; every client copy must match
  // it exactly, or a client comparing what the server says with what it believes sees a mismatch.
  const canonical = 'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio';
  const declarations = [
    ['backend/src/main.rs', canonical],
    ['frontend/web/video-plane.js', canonical],
    ['frontend/web/security.js', canonical],
    ['frontend/web/call-video-session.js', canonical],
    ['frontend/web/call-video-call.js', canonical],
    ['frontend/web/video-selftest.js', canonical],
  ];
  for (const [relative, capability] of declarations) {
    assert.ok(read(relative).includes(capability), `${relative} must declare the honest video capability`);
  }
  // 0.5.81 introduced a second spelling; it must not come back.
  for (const name of ['call-video-call.js', 'video-selftest.js', 'video-plane.js', 'security.js']) {
    assert.ok(!readWeb(name).includes('web_pipeline_source_only'),
      `${name} must not invent a second spelling of the same capability`);
  }
  // A capability flip must never be smuggled in as a literal true.
  const videoModules = ['frontend/web/call-video-call.js', 'frontend/web/video-selftest.js', 'frontend/web/call-video-stage.js'];
  for (const relative of videoModules) {
    const source = readWeb(path.basename(relative));
    assert.match(source, /available: false/, `${relative} must report available: false`);
    assert.ok(!/available: true/.test(source), `${relative} must not claim video works`);
  }
});

test('the add person path requires an active authenticated call and room support', () => {
  const addPerson = readWeb('call-add-person.js');
  assert.match(addPerson, /EXPERIMENTAL — STAGED ROOM WIRING UNVERIFIED LIVE/);
  assert.match(addPerson, /Nobody has been invited/);
  const app = readWeb('app.js');
  assert.match(app, /callLifecycle\?\.phase === 'connected' && !activeCallState\.ending[\s\S]*?SereinCore\?\.roomCallAvailable/);
  assert.match(app, /if \(!who \|\| who\.deleted \|\| who\.blocked \|\| who\.historyOnly\)/);
  assert.match(app, /if \(!devices\.length\)/);
  assert.match(app, /GROUP KEYS COMMITTED · MEDIA UNCONFIRMED/);
});

test('peer-supplied buffers stay bounded', () => {
  const media = readWeb('call-video-media.js');
  assert.match(media, /MAX_PACKETS_PER_FRAME/);
  assert.match(media, /MAX_FRAME_DURATION_US/);
  const audio = readWeb('call-audio-session.js');
  assert.match(audio, /packet count is invalid/, 'audio must refuse an out-of-range packet count');
  assert.match(audio, /outside the audio bound/, 'audio must refuse an out-of-range frame length');
  const rekey = read('crates/serein-core/src/call_group_rekey.rs');
  assert.match(rekey, /SEALED_ENVELOPE_BYTES: usize = 1 \+ 8 \+ 2 \* SEALED_LAYER_BYTES/,
    'the rekey envelope is fixed size, not caller-sized');
  assert.match(rekey, /EpochNotAdvancing/, 'a membership epoch can never move backwards');
});

test('the reconnect and lifecycle paths have one owner', () => {
  const lifecycle = read('crates/serein-core/src/call_lifecycle.rs');
  assert.match(lifecycle, /Reconnecting/);
  const app = readWeb('app.js');
  // A second reconnect driver would race the lifecycle one and double-schedule.
  // A second reconnect *driver* would race the lifecycle one and double-schedule. References are
  // fine; two definitions are not.
  const definitions = (app.match(/function scheduleReconnect\(/g) || []).length;
  assert.equal(definitions, 1, 'exactly one reconnect driver');
});

test('the self-test harness never claims a pass it did not earn', () => {
  const selftest = readWeb('video-selftest.js');
  assert.match(selftest, /verdict = failed > 0 \? 'fail'/);
  assert.match(selftest, /does not flip video_media/);
  for (const step of ['capture_probe', 'render_probe', 'codec_probe', 'camera_open', 'encode_decode', 'draw_frame']) {
    assert.ok(selftest.includes(`id: '${step}'`), `step ${step} must exist`);
  }
});
