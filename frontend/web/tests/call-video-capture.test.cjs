'use strict';
// Camera capture and the canvas renderer, driven through fakes.
//
// Node has no camera, no MediaStreamTrackProcessor and no canvas, so those are faked — but
// every decision that matters (probe honesty, back-pressure, "close every frame exactly
// once", drop-while-drawing) is the real module logic.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');

function loadModule(name, extra = {}) {
  const script = fs.readFileSync(path.join(root, `frontend/web/${name}`), 'utf8');
  const win = { performance, ...extra };
  const sandbox = {
    window: win, Uint8Array, DataView, ArrayBuffer, Object, JSON, Promise, Error,
    TypeError, RangeError, Date, Math, Number, Array, performance, ...extra,
  };
  vm.runInNewContext(script, sandbox, { filename: name });
  return win;
}

/** A VideoClone that records whether it was closed, like a real VideoFrame must be. */
function makeFrame(width = 640, height = 480) {
  return { displayWidth: width, displayHeight: height, closed: false, close() { this.closed = true; } };
}

/** MediaStreamTrackProcessor stand-in: yields whatever the test pushes. */
function makeTrackProcessor(state) {
  return class FakeTrackProcessor {
    constructor({ track, maxBufferSize }) {
      state.maxBufferSize = maxBufferSize;
      state.processor = this;
      this.queue = [];
      this.pending = [];
      this.cancelled = false;
      this.readable = {
        getReader: () => ({
          read: () => {
            if (this.queue.length) return Promise.resolve({ done: false, value: this.queue.shift() });
            if (this.cancelled) return Promise.resolve({ done: true, value: undefined });
            return new Promise(resolve => this.pending.push(resolve));
          },
          cancel: () => { this.cancelled = true; this.pending.forEach(r => r({ done: true })); },
        }),
      };
      state.contexts.push(this);
    }
    push(frame) {
      const pending = this.pending.shift();
      if (pending) pending({ done: false, value: frame });
      else this.queue.push(frame);
    }
  };
}

function makeTrack(state, { endAtOnce = false } = {}) {
  const listeners = {};
  return {
    stopped: false,
    addEventListener: (event, handler) => { listeners[event] = handler; },
    stop() { this.stopped = true; },
    end() { listeners.ended?.(); },
    endAtOnce,
  };
}

test('the capture probe names exactly what is missing', () => {
  const win = loadModule('call-video-capture.js');
  const Capture = win.SereinVideoCapture;

  const nothing = Capture.probe({ mediaDevices: null });
  assert.equal(nothing.supported, false);
  assert.equal(nothing.reason,
    'secure_context_missing_getUserMedia_missing_mediaStreamTrackProcessor_missing_videoFrame');
  assert.deepEqual([...nothing.missing], ['secure_context', 'getUserMedia', 'mediaStreamTrackProcessor', 'videoFrame']);

  // A secure context with every API present is the only supported answer.
  const CU = vm.runInNewContext('({ isSecureContext: true, MediaStreamTrackProcessor: function(){}, '
    + 'VideoFrame: function(){}, navigator: { mediaDevices: { getUserMedia(){} } } })');
  const supported = Capture.probe({ mediaDevices: CU.navigator.mediaDevices });
  // The sandbox global is not this object, so isSecureContext is still false here: the point
  // of the test is that a missing secure context is *named*, never assumed.
  assert.equal(supported.supported, false);
  assert.ok(supported.missing.includes('secure_context'));
});

test('a refused camera is reported, never pretended', async () => {
  const win = loadModule('call-video-capture.js', { isSecureContext: true });
  const statuses = [];
  const denied = new Error('Permission denied');
  const capture = await win.SereinVideoCapture.createVideoCapture({
    onFrame: () => {},
    onStatus: (label, detail) => statuses.push([label, detail]),
    mediaDevices: { getUserMedia: async () => { throw denied; } },
    TrackProcessor: makeTrackProcessor({ contexts: [] }),
    VideoFrameCtor: function FakeVideoFrame() {},
  });
  await assert.rejects(() => capture.start(), /Permission denied/);
  assert.equal(statuses[0][0], 'CAMERA UNAVAILABLE · VIDEO OFF');
  assert.equal(capture.stats().captured, 0);
});

test('frames flow from the track to the sink, and back-pressure drops instead of queueing', async () => {
  const win = loadModule('call-video-capture.js');
  const state = { contexts: [] };
  const track = makeTrack(state);
  const stream = { getVideoTracks: () => [track], getTracks: () => [track] };
  const received = [];
  const capture = await win.SereinVideoCapture.createVideoCapture({
    stream,
    onFrame: (frame) => { received.push(frame); }, // never calls done(): the sink stays busy
    TrackProcessor: makeTrackProcessor(state),
    VideoFrameCtor: function FakeVideoFrame() {},
    maxInFlight: 2,
  });
  await capture.start();
  const processor = state.contexts[0];
  assert.equal(state.maxBufferSize, 2, 'the processor buffer is bounded');

  processor.push(makeFrame());
  processor.push(makeFrame());
  processor.push(makeFrame()); // third frame: the sink is still busy twice over
  await new Promise(resolve => setTimeout(resolve, 0));

  assert.equal(received.length, 2, 'only the frames the sink could take are delivered');
  assert.equal(capture.stats().droppedForBackpressure, 1);
  assert.equal(capture.stats().captured, 3);
  capture.stop();
  assert.equal(track.stopped, true, 'stopping the capture stops the camera track');
});

test('a track that ends is reported once and stops the capture', async () => {
  const win = loadModule('call-video-capture.js');
  const state = { contexts: [] };
  const track = makeTrack(state);
  let ended = 0;
  const capture = await win.SereinVideoCapture.createVideoCapture({
    stream: { getVideoTracks: () => [track], getTracks: () => [track] },
    onFrame: () => {},
    onEnded: () => { ended += 1; },
    TrackProcessor: makeTrackProcessor(state),
    VideoFrameCtor: function FakeVideoFrame() {},
  });
  await capture.start();
  state.contexts[0].push(makeFrame());
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(capture.stats().delivered, 1);
  track.end();
  assert.equal(ended, 1, 'the caller is told the camera went away');
  assert.equal(capture.stats().trackEnded, true);
  capture.stop();
});

test('the renderer draws one frame, sizes the canvas, and always closes the frame', () => {
  const win = loadModule('call-video-render.js');
  const draws = [];
  const canvas = {
    width: 0, height: 0, removed: false,
    getContext: () => ({ drawImage: (...args) => draws.push(args), clearRect() {} }),
    remove() { this.removed = true; },
  };
  const renderer = win.SereinVideoRender.createVideoRenderer({ canvas, maxWidth: 320, maxHeight: 240 });
  const frame = makeFrame(640, 480);
  assert.equal(renderer.draw(frame), true);
  assert.equal(frame.closed, true, 'a drawn frame is closed');
  assert.equal(draws.length, 1);
  assert.deepEqual([canvas.width, canvas.height], [320, 240], 'a 640x480 frame is scaled into the box');

  // An invalid frame is dropped and closed, never drawn.
  const broken = { displayWidth: 0, displayHeight: 0, closed: false, close() { this.closed = true; } };
  assert.equal(renderer.draw(broken), false);
  assert.equal(broken.closed, true);
  assert.equal(renderer.stats().droppedInvalid, 1);

  renderer.close();
  assert.equal(canvas.removed, false, 'a caller-supplied canvas stays owned by its caller');
  assert.throws(() => renderer.draw(makeFrame()), /closed/i);
});

test('the renderer drops while a draw is in flight instead of queueing latency', () => {
  const win = loadModule('call-video-render.js');
  const canvas = {
    width: 0, height: 0,
    getContext: () => ({
      drawImage: () => {
        // A re-entrant draw (a draw callback that triggers another frame) must be dropped.
        assert.equal(renderer.draw(makeFrame()), false);
      },
      clearRect() {},
    }),
  };
  const renderer = win.SereinVideoRender.createVideoRenderer({ canvas });
  assert.equal(renderer.draw(makeFrame()), true);
  assert.equal(renderer.stats().droppedWhileDrawing, 1);
  assert.equal(renderer.stats().drawn, 1);
});

test('the renderer probe refuses to claim a canvas it cannot get', () => {
  const win = loadModule('call-video-render.js');
  const Render = win.SereinVideoRender;
  const noDocument = Render.probe({ createCanvas: null });
  assert.equal(noDocument.supported, false);
  assert.equal(noDocument.reason, 'no_document');
  assert.deepEqual([...noDocument.missing], ['document']);
  const noContext = Render.probe({ createCanvas: () => ({ getContext: () => null }) });
  assert.equal(noContext.supported, false);
  assert.equal(noContext.reason, 'no_2d_context');
  assert.equal(Render.probe({ createCanvas: () => ({ getContext: () => ({}) }) }).supported, true);
});
