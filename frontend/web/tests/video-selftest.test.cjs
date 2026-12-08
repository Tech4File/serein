'use strict';
// 0.5.83-dev — the hardware self-test harness.
//
// The harness exists so a human can produce evidence instead of an assumption. These tests use
// fakes to prove the harness reports the right thing in each case: a pass only when every step
// really ran, a block when a probe says no, a failure when a step throws, and never a capability
// flip no matter how well the run went.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = path.join(__dirname, '..', 'video-selftest.js');

function load() {
  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    Date,
    JSON,
    Promise,
    isFinite,
    module: { exports: {} },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(SOURCE, 'utf8'), sandbox, { filename: 'video-selftest.js' });
  assert.ok(sandbox.SereinVideoSelfTest, 'the self-test module registered itself');
  return sandbox.SereinVideoSelfTest;
}

/* ------------------------------------------------------------------ fakes */

function fakeCaptureApi(options = {}) {
  const state = { started: false, stopped: false, requested: false };
  return {
    state,
    probe() {
      return options.probe || { supported: true, reason: null, missing: [] };
    },
    createVideoCapture(config) {
      state.requested = true;
      return {
        start() {
          state.started = true;
          if (options.startError) return Promise.reject(options.startError);
          const frame = { id: 'frame-1', close() { frame.closed = true; } };
          config.onFrame(frame);
          return Promise.resolve();
        },
        stop() { state.stopped = true; },
        stats() { return { captured: 1 }; }
      };
    }
  };
}

function fakeRenderApi(options = {}) {
  const state = { drawn: 0, closed: false };
  return {
    state,
    probe() {
      return options.probe || { supported: true, reason: null, missing: [] };
    },
    createVideoRenderer() {
      return {
        draw(frame) {
          if (options.drawError) throw options.drawError;
          if (!frame) throw new Error('draw called without a frame');
          state.drawn += 1;
        },
        close() { state.closed = true; },
        stats() { return { drawn: state.drawn, closed: state.closed }; }
      };
    }
  };
}

function fakeSessionApi(options = {}) {
  const state = { encoded: 0, received: [], closed: 0 };
  return {
    state,
    probe() {
      return options.probe || { supported: true, reason: null };
    },
    createVideoSession(config) {
      const gate = options.gate || 'decoded';
      const session = {
        encodeFrame(frame, settings) {
          if (options.encodeError) throw options.encodeError;
          state.encoded += 1;
          assert.equal(settings.forceKeyframe, true, 'the harness always asks for a keyframe');
          config.sendFrame(new Uint8Array([1, 7, 7, frame ? 1 : 0]));
          return true;
        },
        receive(bytes) {
          if (options.hangDecode) return 'decoded'; // stats().decoded never rises
          state.received.push(bytes);
          if (gate === 'decoded') {
            config.onFrame({ id: 'decoded-1' });
            return 'decoded';
          }
          return gate;
        },
        stats() { return { decoded: gate === 'decoded' && !options.hangDecode ? 1 : 0 }; },
        close() { state.closed += 1; }
      };
      return options.asyncFactory ? Promise.resolve(session) : session;
    }
  };
}

function harness(overrides = {}) {
  const capture = overrides.capture || fakeCaptureApi(overrides.captureOptions);
  const render = overrides.render || fakeRenderApi(overrides.renderOptions);
  const session = overrides.session || fakeSessionApi(overrides.sessionOptions);
  return {
    env: {
      captureApi: capture,
      renderApi: render,
      sessionApi: session,
      core: overrides.core === undefined ? {} : overrides.core,
      VideoEncoderCtor: function () {},
      VideoDecoderCtor: function () {},
      EncodedVideoChunkCtor: function () {},
      document: { createElement() { return {}; } },
      mediaDevices: { getUserMedia() {} },
      TrackProcessor: function () {},
      VideoFrameCtor: function () {}
    },
    capture,
    render,
    session
  };
}

/* ------------------------------------------------------------------ tests */

test('a fully working page passes all six steps in order', async () => {
  const selftest = load();
  const { env, capture, session, render } = harness();
  const report = await selftest.run({ env, stepTimeoutMs: 200 });

  assert.equal(report.verdict, 'pass');
  assert.deepEqual(report.steps.map((step) => step.id),
    ['capture_probe', 'render_probe', 'codec_probe', 'camera_open', 'encode_decode', 'draw_frame']);
  assert.ok(report.steps.every((step) => step.status === 'pass'), 'every step passed');
  assert.equal(capture.state.started, true);
  assert.equal(capture.state.stopped, true, 'the camera is always released');
  assert.equal(session.state.encoded, 1);
  assert.equal(session.state.received.length, 1);
  assert.equal(session.state.closed, 1, 'sessions are closed');
  assert.equal(render.state.drawn, 1);
  assert.equal(render.state.closed, true);
  assert.match(report.steps[4].detail, /\d+ bytes sealed, 1 frame decoded/);
  assert.ok(report.duration_ms >= 0);
});

test('a missing camera API blocks the run before any permission prompt', async () => {
  const selftest = load();
  const { env, capture } = harness({
    captureOptions: { probe: { supported: false, reason: 'mediaDevices_missing', missing: ['getUserMedia'] } }
  });
  const report = await selftest.run({ env, stepTimeoutMs: 200 });

  assert.equal(report.verdict, 'fail');
  assert.equal(report.steps[0].status, 'fail');
  assert.match(report.steps[0].detail, /missing: getUserMedia/);
  assert.equal(report.steps[1].status, 'skipped');
  assert.equal(report.steps[1].detail, 'not reached');
  assert.equal(capture.state.requested, false, 'no camera was ever requested');
  assert.equal(report.probes.capture.supported, false);
});

test('a refused camera fails at camera_open and never claims later steps', async () => {
  const selftest = load();
  const refusal = Object.assign(new Error('Permission denied'), { name: 'NotAllowedError' });
  const { env, render } = harness({ captureOptions: { startError: refusal } });
  const report = await selftest.run({ env, stepTimeoutMs: 200 });

  assert.equal(report.verdict, 'fail');
  assert.equal(report.steps[3].status, 'fail');
  assert.match(report.steps[3].detail, /NotAllowedError: Permission denied/);
  assert.equal(report.steps[4].status, 'skipped');
  assert.equal(report.steps[5].status, 'skipped');
  assert.equal(render.state.drawn, 0, 'nothing was drawn');
});

test('a gate that drops the keyframe fails the round trip instead of passing it', async () => {
  const selftest = load();
  const { env, render } = harness({ sessionOptions: { gate: 'dropped' } });
  const report = await selftest.run({ env, stepTimeoutMs: 200 });

  assert.equal(report.verdict, 'fail');
  assert.equal(report.steps[4].status, 'fail');
  assert.match(report.steps[4].detail, /gate dropped the keyframe/);
  assert.equal(report.steps[5].status, 'skipped');
  assert.equal(render.state.drawn, 0);
});

test('a decoder that never delivers a frame is a failure, not a pass', async () => {
  const selftest = load();
  const { env } = harness({ sessionOptions: { hangDecode: true } });
  const report = await selftest.run({ env, stepTimeoutMs: 120 });

  assert.equal(report.verdict, 'fail');
  assert.equal(report.steps[4].status, 'fail');
  assert.match(report.steps[4].detail, /timed out/);
});

test('a missing shared core fails the round trip with the reason', async () => {
  const selftest = load();
  const { env } = harness({ core: null });
  const report = await selftest.run({ env, stepTimeoutMs: 200 });

  assert.equal(report.verdict, 'fail');
  assert.equal(report.steps[4].status, 'fail');
  assert.match(report.steps[4].detail, /shared core is not loaded/);
});

test('no run, however good, flips the capability', async () => {
  const selftest = load();
  const before = selftest.availability();
  assert.equal(before.available, false);
  assert.equal(before.label, 'VIDEO UNAVAILABLE — PIPELINE WIRED, UNVERIFIED HARDWARE');
  assert.match(before.video_media, /^unavailable_no_verified_video_call_web_codec/);
  assert.match(before.evidence_needed, /intent 1/);

  const { env } = harness();
  const report = await selftest.run({ env, stepTimeoutMs: 200 });
  assert.equal(report.verdict, 'pass');
  assert.deepEqual(report.availability, before, 'a passing run changes nothing');
  assert.equal(selftest.availability().available, false);
});

test('the report is copy-pasteable: JSON round trip and a one-line summary', async () => {
  const selftest = load();
  const { env } = harness();
  const report = await selftest.run({ env, stepTimeoutMs: 200 });
  const parsed = JSON.parse(selftest.toJson(report));
  assert.equal(parsed.verdict, 'pass');
  assert.equal(parsed.steps.length, 6);
  assert.ok(parsed.started_at && parsed.finished_at);
  assert.equal(parsed.limits.length, 3);
  assert.match(selftest.summaryLine(parsed),
    /^video self-test pass \(6 pass, 0 fail, 0 skipped, \d+ ms\)$/);
  assert.equal(selftest.summaryLine(null), 'no report');
});

test('the harness page loads the real modules and states what a pass does not mean', () => {
  const page = fs.readFileSync(path.join(__dirname, '..', 'selftest.html'), 'utf8');
  for (const asset of ['core-bridge.js', 'call-video-session.js', 'call-video-capture.js',
    'call-video-render.js', 'video-selftest.js']) {
    assert.ok(page.includes(asset), asset + ' is loaded');
  }
  assert.match(page, /does not flip video_media/);
  assert.match(page, /SereinVideoSelfTest\.run\(/);
  assert.ok(!/https?:\/\//.test(page.replace(/https?:\/\/www\.w3\.org[^"']*/g, '')),
    'the page makes no external requests');
});
