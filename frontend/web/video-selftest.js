/*
 * SereinVideoSelfTest — turn "unverified" into evidence.
 *
 * The video plane cannot honestly flip `video_media` until one real frame has gone through the
 * real pipeline on real hardware. This module is that run, made repeatable: six steps, in order,
 * stopping at the first one that cannot start, reporting exactly which step failed and why.
 *
 *   1 capture_probe    getUserMedia + MediaStreamTrackProcessor + VideoFrame present?
 *   2 render_probe     a 2D canvas available?
 *   3 codec_probe      WebCodecs video encoder/decoder with VP8 present?
 *   4 camera_open      does a real frame arrive from the camera?
 *   5 encode_decode    does that frame seal, gate, decode and come back via onFrame?
 *   6 draw_frame       does the renderer put the returned frame on screen?
 *
 * A pass is evidence for a human, never a capability flip: `availability()` keeps reporting
 * `available: false` no matter how this run went, because one device passing does not mean a
 * peer can interoperate with it.
 */
(function (global) {
  'use strict';

  var STEPS = [
    { id: 'capture_probe', label: 'Camera API probe' },
    { id: 'render_probe', label: 'Canvas render probe' },
    { id: 'codec_probe', label: 'WebCodecs VP8 probe' },
    { id: 'camera_open', label: 'Camera frame arrives' },
    { id: 'encode_decode', label: 'Encode, seal, gate and decode that frame' },
    { id: 'draw_frame', label: 'Renderer draws the returned frame' }
  ];

  function text(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function errorText(error) {
    if (!error) return 'unknown error';
    var name = text(error.name);
    var message = text(error.message) || text(error);
    return name && message.indexOf(name) !== 0 ? name + ': ' + message : message || 'unknown error';
  }

  function withTimeout(promise, ms, label) {
    if (!isFinite(ms) || ms <= 0) return Promise.resolve(promise);
    return new Promise(function (resolve, reject) {
      var timer = setTimeout(function () {
        reject(new Error((label || 'step') + ' timed out after ' + ms + ' ms'));
      }, ms);
      Promise.resolve(promise).then(function (value) {
        clearTimeout(timer);
        resolve(value);
      }, function (error) {
        clearTimeout(timer);
        reject(error);
      });
    });
  }

  // Polls with its own deadline: a leaked poll loop keeps a browser tab (or a test process)
  // awake forever, which is exactly the kind of bug a timeout test is supposed to catch.
  function waitFor(predicate, ms, label) {
    return new Promise(function (resolve, reject) {
      var started = Date.now();
      (function poll() {
        if (predicate()) return resolve(true);
        if (isFinite(ms) && ms > 0 && Date.now() - started >= ms) {
          return reject(new Error((label || 'wait') + ' timed out after ' + ms + ' ms'));
        }
        setTimeout(poll, 16);
      })();
    });
  }

  function resolveEnv(options) {
    var opts = options || {};
    var env = opts.env || {};
    return {
      captureApi: env.captureApi || global.SereinVideoCapture || null,
      renderApi: env.renderApi || global.SereinVideoRender || null,
      sessionApi: env.sessionApi || global.SereinVideoSession || null,
      core: env.core || (global.window && global.window.SereinCore) || global.SereinCore || null,
      document: env.document || global.document || null,
      mediaDevices: env.mediaDevices || (global.navigator && global.navigator.mediaDevices) || null,
      patternCanvas: env.patternCanvas || null,
      TrackProcessor: env.TrackProcessor || global.MediaStreamTrackProcessor || null,
      VideoFrameCtor: env.VideoFrameCtor || global.VideoFrame || null,
      VideoEncoderCtor: env.VideoEncoderCtor || global.VideoEncoder || null,
      VideoDecoderCtor: env.VideoDecoderCtor || global.VideoDecoder || null,
      EncodedVideoChunkCtor: env.EncodedVideoChunkCtor || global.EncodedVideoChunk || null,
      createCanvas: env.createCanvas || null,
      mount: env.mount || null,
      now: typeof opts.now === 'function' ? opts.now : function () { return Date.now(); },
      stepTimeoutMs: opts.stepTimeoutMs === undefined ? 8000 : opts.stepTimeoutMs,
      log: typeof opts.log === 'function' ? opts.log : function () {}
    };
  }

  /** Run the six steps. Always resolves with a report; never throws. */
  async function run(options) {
    var env = resolveEnv(options);
    var startedAt = env.now();
    var steps = STEPS.map(function (step) {
      return { id: step.id, label: step.label, status: 'skipped', detail: 'not reached', ms: 0 };
    });
    var byId = {};
    steps.forEach(function (step) { byId[step.id] = step; });
    var cleanup = [];
    var blocked = false;

    function mark(id, status, detail, startedMs) {
      var step = byId[id];
      step.status = status;
      step.detail = detail;
      step.ms = Math.max(0, env.now() - startedMs);
      env.log(id + ': ' + status + ' — ' + detail);
    }

    async function step(id, body) {
      if (blocked) return null;
      var started = env.now();
      try {
        var value = await withTimeout(Promise.resolve().then(body), env.stepTimeoutMs, id);
        mark(id, 'pass', text(value && value.detail) || 'ok', started);
        return value || {};
      } catch (error) {
        mark(id, 'fail', errorText(error), started);
        blocked = true;
        return null;
      }
    }

    function requireApi(api, name) {
      if (!api) throw new Error(name + ' is not loaded on this page');
      return api;
    }

    // 1 — camera API surface. Nothing is requested from the user here.
    var captureProbe = null;
    await step('capture_probe', function () {
      var api = requireApi(env.captureApi, 'SereinVideoCapture');
      captureProbe = api.probe({
        mediaDevices: env.mediaDevices,
        TrackProcessor: env.TrackProcessor,
        VideoFrameCtor: env.VideoFrameCtor,
        requireCamera: true
      });
      if (!captureProbe.supported) throw new Error('missing: ' + captureProbe.missing.join(', '));
      return { detail: 'camera APIs present' };
    });

    // 2 — renderer surface.
    var renderProbe = null;
    await step('render_probe', function () {
      var api = requireApi(env.renderApi, 'SereinVideoRender');
      renderProbe = api.probe({ createCanvas: env.createCanvas || undefined });
      if (!renderProbe.supported) throw new Error(renderProbe.reason || 'canvas unavailable');
      return { detail: 'canvas 2D available' };
    });

    // 3 — codec surface, before touching the camera.
    var codecProbe = null;
    await step('codec_probe', async function () {
      var api = requireApi(env.sessionApi, 'SereinVideoSession');
      if (typeof api.probe !== 'function') throw new Error('SereinVideoSession.probe is missing');
      codecProbe = await api.probe({
        VideoEncoderCtor: env.VideoEncoderCtor,
        VideoDecoderCtor: env.VideoDecoderCtor,
        EncodedVideoChunkCtor: env.EncodedVideoChunkCtor
      });
      if (!codecProbe || !codecProbe.supported) throw new Error((codecProbe && codecProbe.reason) || 'webcodecs unavailable');
      return { detail: codecProbe.profile === 2 ? 'H.264 AVCC encode + decode available' : 'VP8 encode + decode available' };
    });

    // 4 — one real frame from the camera.
    var firstFrame = null;
    var capture = null;
    await step('camera_open', function () {
      if (env.patternCanvas) {
        // No camera on this device (or none wanted): one genuine `VideoFrame` is painted from a
        // canvas instead. The label says so, because "a frame arrived" is not "a camera works".
        capture = env.captureApi.createPatternSource({
          createCanvas: function () { return env.patternCanvas; },
          VideoFrameCtor: env.VideoFrameCtor,
          onFrame: function (frame) {
            if (!firstFrame) firstFrame = frame;
            else if (typeof frame.close === 'function') frame.close();
          },
        });
        cleanup.push(function () { return capture.stop(); });
        capture.start();
        return waitFor(function () { return !!firstFrame; }, env.stepTimeoutMs, 'pattern frame')
          .then(function () { return { detail: 'frame produced from a canvas pattern — no camera was opened' }; });
      }
      capture = env.captureApi.createVideoCapture({
        mediaDevices: env.mediaDevices,
        TrackProcessor: env.TrackProcessor,
        VideoFrameCtor: env.VideoFrameCtor,
        maxInFlight: 2,
        onFrame: function (frame) {
          if (!firstFrame) firstFrame = frame;
          else if (typeof frame.close === 'function') frame.close();
        },
        onEnded: function () { env.log('camera track ended'); }
      });
      cleanup.push(function () { return capture.stop(); });
      return capture.start().then(function () {
        return waitFor(function () { return !!firstFrame; }, env.stepTimeoutMs, 'camera frame')
          .then(function () { return { detail: 'frame received' }; });
      });
    });

    // 5 — the real round trip: encode from the camera frame, seal it, feed it back through the
    //     gate to a second session's decoder, and take the decoded frame from `onFrame`.
    var decodedFrame = null;
    await step('encode_decode', function () {
      if (!firstFrame) throw new Error('no camera frame to encode');
      if (!env.core) throw new Error('the shared core is not loaded on this page');
      var framed = [];
      var sender = env.sessionApi.createVideoSession({
        core: env.core,
        sendFrame: function (bytes) { framed.push(bytes); },
        onFrame: function (frame) { if (!decodedFrame) decodedFrame = frame; },
        VideoEncoderCtor: env.VideoEncoderCtor,
        VideoDecoderCtor: env.VideoDecoderCtor,
        EncodedVideoChunkCtor: env.EncodedVideoChunkCtor
      });
      cleanup.push(function () { if (typeof sender.then === 'function') return; return sender.close(); });
      return Promise.resolve(sender).then(function (session) {
        session.encodeFrame(firstFrame, { forceKeyframe: true });
        if (typeof firstFrame.close === 'function') firstFrame.close();
        firstFrame = null;
        return waitFor(function () { return framed.length > 0; }, env.stepTimeoutMs, 'encoder output');
      }).then(function () {
        var inbound = sender;
        return Promise.resolve(inbound).then(function (session) {
          var outcome = session.receive(framed[0]);
          if (outcome === 'refused') throw new Error('the shared core refused the frame it just sealed');
          if (outcome === 'dropped') throw new Error('the gate dropped the keyframe it just made');
          return waitFor(function () { return session.stats().decoded > 0; }, env.stepTimeoutMs, 'decoder output');
        });
      }).then(function () {
        var stats = Promise.resolve(sender).then(function (session) { return session.stats(); });
        return stats.then(function (value) {
          if (!decodedFrame) throw new Error('the decoder counted a frame but delivered none');
          return { detail: framed[0].length + ' bytes sealed, ' + value.decoded + ' frame decoded' };
        });
      });
    });

    // 6 — put that decoded frame on screen.
    await step('draw_frame', function () {
      if (!decodedFrame) throw new Error('no decoded frame to draw');
      var renderer = env.renderApi.createVideoRenderer({
        document: env.document,
        mount: env.mount || undefined,
        createCanvas: env.createCanvas || undefined
      });
      cleanup.push(function () { return renderer.close && renderer.close(); });
      renderer.draw(decodedFrame);
      var stats = typeof renderer.stats === 'function' ? renderer.stats() : null;
      if (stats && stats.drawn === 0) throw new Error('the renderer drew nothing');
      return { detail: 'frame drawn' };
    });

    var finishedAt = env.now();
    var passed = steps.filter(function (step) { return step.status === 'pass'; }).length;
    var failed = steps.filter(function (step) { return step.status === 'fail'; }).length;
    var verdict = failed > 0 ? 'fail' : (passed === STEPS.length ? 'pass' : 'blocked');
    var report = {
      tool: 'serein-video-selftest',
      started_at: new Date(startedAt).toISOString(),
      finished_at: new Date(finishedAt).toISOString(),
      duration_ms: Math.max(0, finishedAt - startedAt),
      verdict: verdict,
      steps: steps,
      probes: { capture: captureProbe, render: renderProbe, codec: codecProbe },
      // Where the frames came from changes what a pass means, so it is part of the record.
      source: env.patternCanvas ? 'canvas_pattern' : 'camera',
      availability: api.availability(),
      limits: [
        'A pass proves one frame moved camera → encode → seal → gate → decode → draw on this device.',
        'It does not prove a peer can interoperate, and it does not flip video_media.',
        'Nothing is uploaded; this report stays in the page until you copy it.'
      ]
    };

    for (var i = 0; i < cleanup.length; i += 1) {
      try { await cleanup[i](); } catch (error) { report.cleanup_warning = errorText(error); }
    }
    return report;
  }

  function toJson(report) {
    return JSON.stringify(report || {}, null, 2);
  }

  /** One line a human can paste into a report. */
  function summaryLine(report) {
    if (!report) return 'no report';
    var counts = { pass: 0, fail: 0, skipped: 0 };
    (report.steps || []).forEach(function (step) {
      counts[step.status] = (counts[step.status] || 0) + 1;
    });
    return 'video self-test ' + report.verdict + ' (' + counts.pass + ' pass, ' + counts.fail +
      ' fail, ' + counts.skipped + ' skipped, ' + report.duration_ms + ' ms)';
  }

  var api = {
    STEPS: STEPS,
    run: run,
    toJson: toJson,
    summaryLine: summaryLine,
    /** Unchanged by any run: evidence is not a capability flip. */
    /**
     * What this browser would have to have for a live call to carry video, and whether it has it.
     *
     * Separate from a self-test run: this is the gate `SereinVideoCall.startVideoCall()` applies
     * before it opens a camera, so a person who presses the camera button can be told which of
     * the three things is missing instead of a bare "unavailable".
     */
    livePath: function (env) {
      var Capture = (env && env.captureApi) || global.SereinVideoCapture;
      var Render = (env && env.renderApi) || global.SereinVideoRender;
      var missing = [];
      var capture = Capture && typeof Capture.probe === 'function' ? Capture.probe() : { supported: false, reason: 'capture module not loaded' };
      var render = Render && typeof Render.probe === 'function' ? Render.probe() : { supported: false, reason: 'render module not loaded' };
      var encoder = typeof ((env && env.VideoEncoderCtor) || global.VideoEncoder) === 'function';
      var decoder = typeof ((env && env.VideoDecoderCtor) || global.VideoDecoder) === 'function';
      if (!capture.supported) missing.push(capture.reason || 'camera');
      if (!render.supported) missing.push(render.reason || 'canvas');
      if (!encoder) missing.push('video_encoder');
      if (!decoder) missing.push('video_decoder');
      return {
        supported: missing.length === 0,
        missing: missing,
        label: missing.length === 0 ? 'VIDEO PATH AVAILABLE ON THIS DEVICE' : 'VIDEO PATH BLOCKED ON THIS DEVICE',
        reason: missing.length === 0 ? null : 'missing: ' + missing.join(', '),
      };
    },
    availability: function () {
      return {
        available: false,
        label: 'VIDEO UNAVAILABLE — PIPELINE WIRED, UNVERIFIED HARDWARE',
        video_media: 'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio',
        evidence_needed: 'a self-test pass on real hardware, a peer answering intent 1, and that downgrade path exercised'
      };
    }
  };

  global.SereinVideoSelfTest = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
