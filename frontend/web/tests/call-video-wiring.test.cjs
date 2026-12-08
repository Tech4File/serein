'use strict';
// 0.5.98-dev — the video plane is reachable from the page.
//
// The 0.5.82-dev audit found the web video modules complete and unreachable: `app.js` declared
// `callVideoMediaChannel` and never assigned it, so the camera control answered with a toast and
// the receive path handed every video object to a null. Code that exists but cannot be reached is
// not a feature, so these tests hold the page to the wiring rather than to the modules:
//
//   1. the camera control constructs the pipeline instead of apologising;
//   2. nothing is opened before the endpoint keys are confirmed;
//   3. an audio-only call is refused with a reason, not a crash;
//   4. a second press stops it, and call teardown stops it too;
//   5. decoded peer frames and captured local frames go to two different canvases;
//   6. the self-test can run without a camera, and says which frames it used.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = name => fs.readFileSync(path.join(root, `frontend/web/${name}`), 'utf8');

/** The page source, with the exact functions under test extracted by name. */
function source(name) {
  return read(name);
}

test('the camera control constructs the video plane instead of refusing it', () => {
  const app = source('app.js');
  // The old behaviour: a toast and nothing else. It must be gone, not merely wrapped.
  assert.equal(
    /toast\('Camera control is wired but unverified in this build/.test(app),
    false,
    'the placeholder toast is still the whole camera control',
  );
  assert.match(app, /async function startCallVideoPlane\(/);
  assert.match(app, /window\.SereinVideoCall/);
  assert.match(app, /Video\.startVideoCall\(\{/, 'the pipeline must be constructed, not described');
  // The channel is assigned, which is precisely what was missing.
  assert.match(app, /callVideoMediaChannel=channel;/);
});

test('no camera is opened before both endpoint key confirmations verify', () => {
  const app = source('app.js');
  const fn = app.slice(app.indexOf('async function startCallVideoPlane('));
  const body = fn.slice(0, fn.indexOf('\n  }\n'));
  const guard = body.indexOf('callHandshakeCoordinator?.mediaReady');
  const open = body.indexOf('Video.startVideoCall');
  assert.ok(guard > -1, 'the media-ready guard must be present');
  assert.ok(guard < open, 'the guard must run before the pipeline is constructed');
  assert.match(body, /if\(!callHandshakeCoordinator\?\.mediaReady/);
});

test('an audio-only call is refused with its own reason rather than a crash', () => {
  const app = source('app.js');
  const fn = app.slice(app.indexOf('async function startCallVideoPlane('));
  const body = fn.slice(0, fn.indexOf('\n  }\n'));
  // Kind 2 only exists when the handshake negotiated video; asking is how that is discovered.
  assert.match(body, /mediaSession\(0,MEDIA_KIND_VIDEO\)/);
  assert.match(body, /did not negotiate video/);
  // And the refusal is reported, never thrown at the stage.
  assert.match(body, /return \{started:false,reason:/);
});

test('a second press stops the plane and call teardown stops it too', () => {
  const app = source('app.js');
  assert.match(app, /if\(callVideoMediaChannel\)\{stopCallVideoPlane\(\);/);
  assert.match(app, /function stopCallVideoPlane\(/);
  const teardown = app.slice(app.indexOf('async function closeCallSession(){'));
  assert.match(teardown.slice(0, 200), /stopCallVideoPlane\(\)/, 'closing the call must close the camera');
  const end = app.slice(app.indexOf('async function endCallControl(){'));
  assert.match(end.slice(0, 120), /stopCallVideoPlane\(\)/, 'ending the call must close the camera');
  const stage = app.slice(app.indexOf('function destroyCallVideoStage(){'));
  assert.match(stage.slice(0, 120), /stopCallVideoPlane\(\)/, 'losing the stage must not leak a camera');
});

test('peer frames and local frames are drawn to different surfaces', () => {
  const app = source('app.js');
  const html = read('index.html');
  // Two canvases, two owners: decoded peer frames render into the remote canvas, captured frames
  // into the local preview. One surface would make "whose face is that" a guess.
  assert.match(html, /id="callVideoRemoteCanvas"/);
  assert.match(html, /id="callVideoLocalCanvas"/);
  assert.match(app, /canvas:remoteCanvas\|\|null/);
  assert.match(app, /onFrame:drawLocal/);
  // The local preview is a canvas, never a <video> fed from the camera stream: that would be a
  // second, unencrypted path to the same pixels.
  assert.equal(/callVideoLocal[\s\S]{0,200}<video/.test(html), false);
});

test('the remote tile stays hidden until a peer frame really decoded', () => {
  const html = read('index.html');
  assert.match(html, /id="callVideoRemoteTile" class="call-video-remote-tile" hidden/);
  const app = source('app.js');
  assert.match(app, /Number\(detail\.drawn\)>0/);
  assert.match(app, /remoteTile\.hidden=false/);
});

test('the stage keeps its video canvases when its tile grid re-renders', () => {
  const html = read('index.html');
  // The stage renderer clears its root on every render, so the canvases live in siblings.
  assert.match(html, /id="callVideoStageTiles"/);
  const app = source('app.js');
  assert.match(app, /root:\$\('callVideoStageTiles'\)\|\|mount/);
  // A live camera keeps the stage visible even when the last state render only knew audio.
  assert.match(app, /callReadinessMode===2\|\|callStageParticipants\(\)\.length>2\|\|!!callVideoMediaChannel/);
});

test('the self-test can run on a device with no camera and labels those frames', () => {
  const capture = source('call-video-capture.js');
  assert.match(capture, /async function createPatternSource\(/);
  assert.match(capture, /createPatternSource,/);
  const selftest = source('video-selftest.js');
  assert.match(selftest, /if \(env\.patternCanvas\)/);
  assert.match(selftest, /no camera was opened/);
  // The report records where the frames came from, because a pattern pass is not camera evidence.
  assert.match(selftest, /source: env\.patternCanvas \? 'canvas_pattern' : 'camera'/);
  const page = read('selftest.html');
  assert.match(page, /Run without a camera/);
  assert.match(page, /livePath\b/);
});

test('a device that cannot capture is told which piece is missing', () => {
  const selftest = source('video-selftest.js');
  const fn = selftest.slice(selftest.indexOf('livePath: function (env) {'));
  assert.match(fn, /missing\.push\('video_encoder'\)/);
  assert.match(fn, /missing\.push\('video_decoder'\)/);
  assert.match(fn, /'missing: ' \+ missing\.join\(', '\)/);
});
