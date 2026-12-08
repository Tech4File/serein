'use strict';
// Why the stage shows a video grid — and when it is not allowed to.
//
// The stage used to answer "is video available?" with a literal `false` in app.js. That is
// honest but blind: it cannot become true when video starts working, and it cannot explain
// why it is false. `call-media-evidence.js` replaces it with counters that only decoded peer
// frames can move, and this test pins the properties that make the claim trustworthy:
//   - audio traffic never makes video look available,
//   - received-but-undecoded video never makes it available either,
//   - availability expires, so a stalled decoder drops back to the audio layout,
//   - the stage state in app.js is derived from evidence, not from a constant.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');

function load() {
  const context = { Object, RangeError, TypeError, String, Number, Date, console };
  context.globalThis = context;
  vm.runInNewContext(
    fs.readFileSync(path.join(root, 'frontend/web/call-media-evidence.js'), 'utf8'),
    context,
  );
  return context;
}

function clocked() {
  let current = 1_000;
  const api = load().SereinCallMediaEvidence;
  const evidence = api.create({ now: () => current });
  return {
    api, evidence,
    advance(ms) { current += ms; },
    get now() { return current; },
  };
}

test('only a decoded peer video frame makes video available', () => {
  const { api, evidence } = clocked();
  assert.equal(evidence.snapshot().videoAvailable, false);
  assert.equal(evidence.snapshot().videoReason, 'no video media has been received');

  // A busy audio call is not evidence of video.
  for (let index = 0; index < 200; index += 1) evidence.noteObject(api.MEDIA_KIND_AUDIO);
  for (let index = 0; index < 200; index += 1) evidence.noteDecodedFrame(api.MEDIA_KIND_AUDIO);
  let state = evidence.snapshot();
  assert.equal(state.audioAvailable, true);
  assert.equal(state.videoAvailable, false, 'audio traffic must never imply video');

  // Video objects that arrive but never decode are the exact case a byte counter gets wrong.
  for (let index = 0; index < 12; index += 1) evidence.noteObject(api.MEDIA_KIND_VIDEO);
  state = evidence.snapshot();
  assert.equal(state.videoObjects, 12);
  assert.equal(state.videoAvailable, false);
  assert.equal(state.videoReason, 'video objects arrived but none decoded');

  // One decoded frame is the evidence.
  evidence.noteDecodedFrame(api.MEDIA_KIND_VIDEO);
  state = evidence.snapshot();
  assert.equal(state.videoAvailable, true);
  assert.equal(state.videoReason, null);
  assert.equal(state.videoDecoded, 1);
});

test('the video claim expires instead of outliving the frames that earned it', () => {
  const { api, evidence, advance } = clocked();
  evidence.noteDecodedFrame(api.MEDIA_KIND_VIDEO);
  assert.equal(evidence.snapshot().videoAvailable, true);
  advance(api.STALE_AFTER_MS - 1);
  assert.equal(evidence.snapshot().videoAvailable, true, 'still inside the window');
  advance(1);
  const stale = evidence.snapshot();
  assert.equal(stale.videoAvailable, false, 'silence ends the claim');
  assert.equal(stale.videoDecoded, 1, 'the history is kept; only the claim ends');

  // A fresh decoded frame restores it without resetting the counters.
  evidence.noteDecodedFrame(api.MEDIA_KIND_VIDEO);
  assert.equal(evidence.snapshot().videoAvailable, true);
  assert.equal(evidence.snapshot().videoDecoded, 2);
});

test('a blocked reason explains the absence and never grants availability', () => {
  const { api, evidence } = clocked();
  evidence.noteVideoBlocked('VP8 decoder rejected the keyframe');
  assert.equal(evidence.snapshot().videoAvailable, false);
  assert.equal(evidence.snapshot().videoReason, 'VP8 decoder rejected the keyframe');
  // Even with plenty of video objects, a recorded block stands until a frame decodes.
  evidence.noteObject(api.MEDIA_KIND_VIDEO);
  assert.equal(evidence.snapshot().videoReason, 'VP8 decoder rejected the keyframe');
  evidence.noteDecodedFrame(api.MEDIA_KIND_VIDEO);
  assert.equal(evidence.snapshot().videoReason, null, 'a decoded frame clears the block');
});

test('an unknown media kind is refused instead of being counted as audio', () => {
  const { evidence } = clocked();
  assert.throws(() => evidence.noteObject(0), RangeError);
  assert.throws(() => evidence.noteObject(3), RangeError);
  assert.throws(() => evidence.noteDecodedFrame('video'), RangeError);
  assert.equal(evidence.snapshot().audioObjects, 0);
  assert.equal(evidence.snapshot().videoObjects, 0);
});

test('reset clears every counter and the claim', () => {
  const { api, evidence } = clocked();
  evidence.noteObject(api.MEDIA_KIND_AUDIO);
  evidence.noteDecodedFrame(api.MEDIA_KIND_VIDEO);
  assert.equal(evidence.snapshot().videoAvailable, true);
  evidence.reset();
  const state = evidence.snapshot();
  assert.deepEqual(
    [state.audioObjects, state.videoObjects, state.audioDecoded, state.videoDecoded],
    [0, 0, 0, 0],
  );
  assert.equal(state.videoAvailable, false);
});

test('the call stage derives its video claim from evidence, not from a constant', () => {
  const app = fs.readFileSync(path.join(root, 'frontend/web/app.js'), 'utf8');
  assert.ok(
    !/videoAvailable\s*:\s*(?:false|true)\b/.test(app),
    'app.js must not answer "is video available?" with a literal',
  );
  assert.match(app, /videoAvailable\s*:\s*callStageVideoEvidence\(\)\.videoAvailable/);
  // The evidence module has to be loaded before app.js uses it.
  const html = fs.readFileSync(path.join(root, 'frontend/web/index.html'), 'utf8');
  assert.ok(
    html.indexOf('call-media-evidence.js') > 0
      && html.indexOf('call-media-evidence.js') < html.indexOf('app.js'),
    'call-media-evidence.js must load before app.js',
  );
});

test('sending video never claims the peer video works', () => {
  const { api, evidence } = clocked();
  // A page that encodes and publishes but decodes nothing: the ordinary case when our peer
  // has no camera. The local self-view may say "sending"; the stage may not claim video.
  for (let index = 0; index < 30; index += 1) evidence.noteSentFrame(api.MEDIA_KIND_VIDEO);
  const state = evidence.snapshot();
  assert.equal(state.videoSent, 30);
  assert.equal(state.videoSending, true);
  assert.equal(state.videoAvailable, false, 'outbound video is not inbound evidence');
  assert.equal(state.videoDecoded, 0);

  // Both directions can be true at once, and each expires on its own.
  evidence.noteDecodedFrame(api.MEDIA_KIND_VIDEO);
  assert.equal(evidence.snapshot().videoAvailable, true);
  assert.equal(evidence.snapshot().videoSending, true);
});

test('audio frames are never counted as sent video', () => {
  const { api, evidence } = clocked();
  evidence.noteSentFrame(api.MEDIA_KIND_AUDIO);
  const state = evidence.snapshot();
  assert.equal(state.videoSent, 0);
  assert.equal(state.videoSending, false);
});
