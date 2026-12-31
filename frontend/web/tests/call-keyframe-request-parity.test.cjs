'use strict';
// Kind 12 — `KeyframeRequest` — exists in exactly one place, and every layer has to agree
// on that number. A mismatch does not fail loudly: the hub simply denies the control, and
// a video call silently never recovers from a lost reference frame. So pin the number in
// every layer that spells it out.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

test('the shared core owns kind 12 and its canonical two-byte body', () => {
  const source = read('crates/serein-core/src/call_control.rs');
  assert.match(source, /KeyframeRequest = 12,/);
  assert.match(source, /12 => Ok\(Self::KeyframeRequest\)/);
  assert.match(source, /CALL_KEYFRAME_REQUEST_PHASE: u8 = 1;/);
  assert.match(source, /CALL_KEYFRAME_REQUEST_BYTES: usize = 2;/);
  // Kind 11 must still be the audio readiness handshake; the two must never merge.
  assert.match(source, /MediaReady = 11,/);
  // The profile and reason vocabularies are shared, not re-invented per layer.
  for (const reason of [
    'KEYFRAME_REASON_FIRST_FRAME: u8 = 1',
    'KEYFRAME_REASON_AFTER_FAILURE: u8 = 2',
    'KEYFRAME_REASON_PERIODIC_REFRESH: u8 = 3',
    'KEYFRAME_REASON_MANUAL: u8 = 4',
  ]) assert.ok(source.includes(reason), `${reason} must stay declared`);
});

test('the API dispatcher relays kind 12 only after validating its body', () => {
  const source = read('backend/src/main.rs');
  assert.match(source, /\| CallControlKind::KeyframeRequest => \{/,
    'kind 12 must use the joined-device relay arm');
  assert.match(source, /decode_call_setup_body\(CallControlKind::KeyframeRequest, envelope\.body\(\)\)/,
    'the dispatcher still refuses a non-canonical body');
  assert.match(source, /relay_verified_keyframe_request\(/,
    'a keyframe demand must use the event relay, not the content-deduplicating one');
  assert.match(source, /"video_keyframe_request":\s*\n\s*"signed_control_kind_12_validated_at_every_hop_and_honoured_by_a_local_rekey"/);
  assert.match(source, /"video_media_transport":\s*\n\s*"sealed_media_object_wiring_source_only_unverified"/);
});

test('the hub relays a keyframe demand as an event, not as deduplicated state', () => {
  const source = read('backend/src/call_hub.rs');
  // A repeated demand is the correct behaviour, so content deduplication must not apply
  // to it. The event relay is the only path that may carry kind 12.
  assert.match(source, /pub fn relay_verified_keyframe_request\(/);
  assert.match(source, /JoinedControlPolicy::KeyframeDemand/);
  assert.match(source, /JoinedControlPolicy::SignedContentDedup/);
  assert.match(source, /MAX_KEYFRAME_REQUESTS_PER_SENDER_SECOND: u32 = 8;/);
  // The event relay validates the envelope and the canonical body itself, so it does not
  // depend on the dispatcher having checked either.
  assert.match(source, /if envelope\.kind\(\) != CallControlKind::KeyframeRequest/);
  assert.match(source, /decode_call_setup_body\(CallControlKind::KeyframeRequest, envelope\.body\(\)\)/);
  // And a demand is never accepted as setup material.
  const prejoin = source.slice(source.indexOf('pub fn relay_verified_prejoin_control'));
  const guard = prejoin.slice(0, prejoin.indexOf('CallControlKind::KeyConfirmation'));
  assert.doesNotMatch(guard, /KeyframeRequest/);
});

test('the web client accepts, validates and honours a keyframe demand', () => {
  const consumer = read('frontend/web/call-control-consumer.js');
  assert.match(consumer, /'media_ready', 'keyframe_request'\]/,
    'the consumer whitelist must include the kind or the demand is rejected in transit');
  assert.match(consumer, /setup\.payload\.length !== 2/);
  assert.match(consumer, /\[1, 2\]\.includes\(setup\.payload\[0\]\)/);
  assert.match(consumer, /Unsupported keyframe demand shape/);

  const app = read('frontend/web/app.js');
  const verifiedSetup = app.match(/async function handleVerifiedCallSetupControl\(message\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(verifiedSetup, 'the verified control handler exists');
  assert.match(verifiedSetup[1], /message\?\.kind\s*===\s*'keyframe_request'/,
    'the verified control handler must route the demand rather than pass it to the handshake');
  assert.match(verifiedSetup[1], /callVideoMediaChannel\?\.receiveControl\(message\)/);
  assert.match(app, /let callVideoMediaChannel\s*=\s*null;/);

  const session = read('frontend/web/call-video-session.js');
  assert.match(session, /function acceptKeyframeDemand\(reason\)/);
  assert.match(session, /acceptKeyframeDemand,/);
  // Honouring a demand must not fire the outbound request callback.
  const body = session.slice(session.indexOf('function acceptKeyframeDemand'));
  assert.doesNotMatch(body.slice(0, body.indexOf('function buildDecoder')), /onKeyframeRequest/);

  const channel = read('frontend/web/call-video-media.js');
  assert.match(channel, /function receiveControl\(control\)/);
  assert.match(channel, /session\.acceptKeyframeDemand\(reason\)/);
});

test('the web bridge and session control both spell kind 12', () => {
  const bridge = read('frontend/web/core-bridge.js');
  assert.match(bridge, /keyframe_request: 12/);
  assert.match(bridge, /12: 'keyframe_request'/);

  // The session control both spells the kind and exports the sender that uses it.
  const source = read('frontend/web/call-session-control.js');
  assert.match(source, /keyframe_request: 12/);
  assert.match(source, /async function requestVideoKeyframe\(/);
  assert.match(source, /core\.encodeCallSetupBody\(\{ kind: 'keyframe_request', phase: 1, payload \}\)/);
  assert.match(source, /\bsend\('keyframe_request', \{ callId, membershipEpoch, recipientDeviceId, body \}\)/);
  assert.match(source, /^\s+requestVideoKeyframe,$/m, 'the sender must be exported, not merely defined');
  const sandbox = {
    window: { atob: value => Buffer.from(value, 'base64').toString('binary') },
    Uint8Array, Object, Promise, Error, TypeError, RangeError, JSON, Number, String,
    Array, Date, Math, atob, TextEncoder, URL,
  };
  vm.runInNewContext(source, sandbox, { filename: 'call-session-control.js' });
  // This module binds the real `globalThis`, not `window`, so it lands on the sandbox.
  const control = sandbox.SereinCallSessionControl;
  assert.equal(typeof control.create, 'function', 'the control is a per-call factory');
  assert.equal(typeof control.decodeHubEvent, 'function');
});

test('the video media channel is loaded by the page with the current version', () => {
  const html = read('frontend/web/index.html');
  const version = read('VERSION').trim();
  const tags = html.match(/<script src="call-video-media\.js\?v=([^"]+)"><\/script>/g) || [];
  assert.equal(tags.length, 1, 'exactly one cache-busted video media tag');
  assert.ok(tags[0].includes(`?v=${version}`), 'the tag must carry the current version');
  assert.ok(html.includes(`call-video-session.js?v=${version}`), 'and sit beside the codec module');
});

test('the video channel reports honestly that it is not yet available', () => {
  const atob = value => Buffer.from(value, 'base64').toString('binary');
  const win = { atob, performance };
  const sandbox = {
    window: win, Uint8Array, DataView, ArrayBuffer, Object, JSON, Promise, Error, TypeError,
    RangeError, Date, Math, BigInt, Number, Array, atob, performance,
  };
  vm.runInNewContext(read('frontend/web/call-video-media.js'), sandbox, { filename: 'call-video-media.js' });
  const status = win.SereinVideoMediaChannel.availability();
  assert.equal(status.available, false);
  assert.equal(status.reason.includes('no real transport, capture or renderer'), true);
  assert.deepEqual(Object.keys(status.capabilities).sort(),
    ['video_keyframe_request', 'video_media_transport', 'video_object_attribution', 'video_track_authorization']);
  // And the frame plane exposes the same two strings, so the UI and the channel agree.
  const plane = read('frontend/web/video-plane.js');
  assert.ok(plane.includes(status.capabilities.video_media_transport));
  assert.ok(plane.includes('signed_control_kind_12_validated_at_every_hop_and_honoured_by_a_local_rekey'));
});

test('both mobile clients widen their signed-control guard to kind 12', () => {
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinCallSessionControl.java');
  assert.match(android, /kind == 3 \|\| \(kind >= 4 && kind <= 12\)/,
    'Android must not reject a kind the shared core defines');
  const ios = read('apps/ios/SereinChat/SereinCallSessionControl.swift');
  assert.match(ios, /\(4\.\.\.12\)\.contains\(kind\)/,
    'iOS must accept the same kind space');
  // And neither may accept kind 13, which the core does not define yet.
  assert.doesNotMatch(android, /kind > 13/);
  assert.doesNotMatch(ios, /\(4\.\.\.13\)/);
});
