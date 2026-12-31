(function (global) {
  'use strict';

  /**
   * Camera capture for the web video path.
   *
   * This is the first module that asks for a camera. It is deliberately small: it owns one
   * `MediaStreamTrack` and turns it into `VideoFrame` objects, and it says plainly when it
   * cannot.
   *
   * The ordering invariant is inherited, not repeated: a captured frame goes to
   * `session.encodeFrame()`, which frames it in the shared core and only then hands it to the
   * sealed media object. Capture never touches the transport.
   *
   * Nothing here is verified: no camera has been opened in this workspace, and
   * `call-video-call.js` still reports video as unavailable because of that.
   */

  const PROFILE = Object.freeze({ id: 1, width: 640, height: 480, framesPerSecond: 15 });

  /** What the browser would have to provide for capture to be possible at all. */
  function probe({
    mediaDevices = global.navigator?.mediaDevices,
    TrackProcessor = global.MediaStreamTrackProcessor,
    VideoFrameCtor = global.VideoFrame,
    requireCamera = true,
  } = {}) {
    // A caller-supplied stream is not a camera permission; `requireCamera: false` checks the
    // processing path only, which is what a test or a screen-share style source needs.
    const secure = Boolean(global.isSecureContext) || !requireCamera;
    const api = {
      getUserMedia: !requireCamera || typeof mediaDevices?.getUserMedia === 'function',
      mediaStreamTrackProcessor: typeof TrackProcessor === 'function',
      videoFrame: typeof VideoFrameCtor === 'function',
    };
    const missing = Object.entries(api)
      .filter(([, present]) => !present)
      .map(([name]) => name);
    if (!secure) missing.unshift('secure_context');
    return Object.freeze({
      supported: missing.length === 0,
      reason: missing.length === 0 ? null : missing.join('_missing_'),
      missing: Object.freeze(missing),
      profile: PROFILE,
    });
  }

  const CAMERA_CONSTRAINTS = Object.freeze({
    video: Object.freeze({
      width: Object.freeze({ ideal: PROFILE.width }),
      height: Object.freeze({ ideal: PROFILE.height }),
      frameRate: Object.freeze({ ideal: PROFILE.framesPerSecond, max: PROFILE.framesPerSecond }),
      facingMode: 'user',
    }),
    audio: false,
  });

  /**
   * Open the camera and stream frames to `onFrame`.
   *
   * `onFrame(frame)` is called with a `VideoFrame` the caller owns: it must hand the frame to
   * the encoder and let it close, or close it itself. Dropping frames is normal — a slow
   * encoder must show up as a counter, not as a growing queue of camera frames pinning memory.
   */
  /**
   * A frame source with no camera: a canvas that paints one moving pattern and is read with
   * `new VideoFrameCtor(canvas, { timestamp })`.
   *
   * This is what makes a video self-test possible on a device with no webcam, and on a headless
   * browser — the frames are real `VideoFrame` objects, so the encoder, the shared core, the
   * seal and the gate all see exactly what a camera frame would be. It is *not* a substitute
   * for camera evidence: it proves the pipeline, never that a camera works.
   */
  async function createPatternSource({
    profile = PROFILE,
    VideoFrameCtor = global.VideoFrame,
    createCanvas = null,
    framesPerSecond = profile.framesPerSecond,
    now,
    onFrame,
    signal = null,
  } = {}) {
    if (typeof VideoFrameCtor !== 'function') throw new TypeError('VideoFrame is required for the pattern source.');
    if (typeof onFrame !== 'function') throw new TypeError('A frame sink is required.');
    const factory = createCanvas
      || (typeof global.document?.createElement === 'function' ? () => global.document.createElement('canvas') : null);
    if (!factory) throw new Error('A canvas is required for the pattern source.');
    const canvas = factory();
    canvas.width = profile.width;
    canvas.height = profile.height;
    const context = canvas.getContext?.('2d');
    if (!context) throw new Error('The pattern source needs a 2D canvas context.');
    const time = typeof now === 'function' ? now : () => global.performance?.now?.() ?? Date.now();
    const startedAt = time();
    let running = false;
    let timer = null;
    let frames = 0;
    let stopped = false;

    function paint() {
      // A bar that moves with time: a static frame can be encoded as a single keyframe and would
      // hide an ordering bug that only shows up between frames.
      const offset = (frames * 7) % canvas.width;
      context.fillStyle = '#0d1915';
      context.fillRect(0, 0, canvas.width, canvas.height);
      context.fillStyle = '#37d39a';
      context.fillRect(offset, 0, Math.max(8, canvas.width / 8), canvas.height);
    }

    function emit() {
      if (!running) return;
      paint();
      frames += 1;
      let frame = null;
      try {
        frame = new VideoFrameCtor(canvas, { timestamp: Math.round((time() - startedAt) * 1000) });
        onFrame(frame);
      } catch (error) {
        try { frame?.close?.(); } catch { /* already closed */ }
        if (signal && typeof signal.reportError === 'function') signal.reportError(error);
        running = false;
        return;
      }
      timer = global.setTimeout(emit, Math.max(1, Math.round(1000 / framesPerSecond)));
    }

    return Object.freeze({
      kind: 'pattern',
      stats: () => ({ frames, running }),
      start() {
        if (stopped) throw new Error('The pattern source was stopped.');
        if (running) return false;
        running = true;
        emit();
        return true;
      },
      stop() {
        running = false;
        stopped = true;
        if (timer !== null) { global.clearTimeout(timer); timer = null; }
      },
    });
  }

  async function createVideoCapture({
    onFrame,
    onStatus = () => {},
    onEnded = () => {},
    profile = PROFILE,
    mediaDevices = global.navigator?.mediaDevices,
    TrackProcessor = global.MediaStreamTrackProcessor,
    VideoFrameCtor = global.VideoFrame,
    stream: providedStream = null,
    maxInFlight = 2,
    now,
  } = {}) {
    if (typeof onFrame !== 'function') throw new TypeError('A frame sink is required.');
    if (profile !== PROFILE && profile?.id !== PROFILE.id)
      throw new RangeError('Only the VP8 640x480@15 capture profile is defined.');
    if (!Number.isInteger(maxInFlight) || maxInFlight < 1 || maxInFlight > 8)
      throw new RangeError('Capture back-pressure must allow between 1 and 8 frames in flight.');

    const time = typeof now === 'function' ? now : () => global.performance?.now?.() ?? Date.now();
    let stream = providedStream;
    let reader = null;
    let track = null;
    let closed = false;
    let starting = null;
    let cancelStart = null;
    let endedListener = null;
    let inFlight = 0;
    const stats = {
      captured: 0,
      delivered: 0,
      droppedForBackpressure: 0,
      trackEnded: false,
      startedAt: null,
      lastFrameAt: null,
    };

    function ensureOpen() {
      if (closed) throw new Error('The video capture is closed.');
    }

    function stopStream(opened) {
      try { for (const item of opened?.getTracks?.() || []) { try { item.stop(); } catch {} } } catch {}
    }
    function reportEnded() {
      if (closed || stats.trackEnded) return;
      stats.trackEnded = true;
      stop();
      onEnded();
    }
    function start() {
      try { ensureOpen(); } catch (error) { return Promise.reject(error); }
      if (reader) return Promise.resolve();
      if (starting) return starting;
      const task = (async () => {
        const support = probe({ mediaDevices, TrackProcessor, VideoFrameCtor, requireCamera: !providedStream });
        if (!support.supported) throw new Error(`This browser cannot capture video: ${support.reason}.`);
        if (!stream) {
          const cancellation = new Promise((_, reject) => {
            cancelStart = () => reject(new Error('The video capture is closed.'));
          });
          const opening = Promise.resolve().then(() => { ensureOpen(); return mediaDevices.getUserMedia(CAMERA_CONSTRAINTS); })
            .then(opened => {
              if (closed) { stopStream(opened); throw new Error('The video capture is closed.'); }
              return opened;
            });
          try {
            const opened = await Promise.race([opening, cancellation]);
            if (closed) { stopStream(opened); ensureOpen(); }
            stream = opened;
          } catch (error) {
            if (!closed) onStatus('CAMERA UNAVAILABLE · VIDEO OFF', error?.message || 'Camera permission was not granted.');
            throw error;
          } finally { cancelStart = null; }
        }
        try {
          track = stream.getVideoTracks?.()[0] || null;
          if (!track) throw new Error('The camera stream has no video track.');
          if (track.readyState === 'ended') throw new Error('The camera track has already ended.');
          endedListener = () => reportEnded();
          track.addEventListener?.('ended', endedListener);
          const processor = new TrackProcessor({ track, maxBufferSize: maxInFlight });
          reader = processor.readable.getReader();
          stats.startedAt = time();
          void pump();
        } catch (error) {
          stop();
          throw error;
        }
      })();
      starting = task;
      task.catch(() => {}).finally(() => { if (starting === task) starting = null; });
      return task;
    }

    async function pump() {
      while (!closed && reader) {
        let result;
        try {
          result = await reader.read();
        } catch (error) {
          if (!closed) {
            onStatus('CAMERA READ FAILED · VIDEO OFF', error?.message || 'The camera stream failed.');
            reportEnded();
          }
          return;
        }
        if (closed) { closeFrame(result.value); return; }
        if (result.done) {
          reportEnded();
          return;
        }
        const frame = result.value;
        stats.captured += 1;
        if (inFlight >= maxInFlight) {
          // The encoder is behind. Dropping the newest frame keeps latency bounded and lets
          // the encode path catch up; queueing frames would only move the lag into memory.
          stats.droppedForBackpressure += 1;
          closeFrame(frame);
          continue;
        }
        inFlight += 1;
        stats.delivered += 1;
        stats.lastFrameAt = time();
        let completed = false;
        try {
          // `onFrame` must not await anything: a WebCodecs output callback cannot either, and
          // mixing the two would make back-pressure meaningless.
          onFrame(frame, {
            done: () => {
              if (completed) return;
              completed = true;
              inFlight = Math.max(0, inFlight - 1);
            },
          });
        } catch (error) {
          if (!completed) inFlight = Math.max(0, inFlight - 1);
          closeFrame(frame);
          onStatus('VIDEO ENCODE FAILED · VIDEO OFF', error?.message || 'The capture sink failed.');
        }
      }
    }

    function setEnabled(enabled) {
      if (closed || !track || track.readyState === 'ended') return false;
      track.enabled = !!enabled;
      return true;
    }

    function closeFrame(frame) {
      try { frame?.close?.(); } catch { /* already closed */ }
    }

    function stop() {
      if (closed) return;
      closed = true;
      cancelStart?.();
      try { Promise.resolve(reader?.cancel?.()).catch(() => {}); } catch { /* already cancelled */ }
      reader = null;
      try { track?.removeEventListener?.('ended', endedListener); } catch {}
      const ownedTrack = track;
      track = null;
      let tracks = [];
      try { tracks = stream?.getTracks?.() ?? []; } catch {}
      for (const t of new Set([...tracks, ...(ownedTrack ? [ownedTrack] : [])])) {
        try { t.stop?.(); } catch { /* already stopped */ }
      }
      stream = null;
    }

    function snapshot() {
      return Object.freeze({
        ...stats,
        active: !closed && reader !== null && !stats.trackEnded,
        inFlight,
        profile: PROFILE,
      });
    }

    return Object.freeze({ start, stop, stats: snapshot, setEnabled });
  }

  global.SereinVideoCapture = Object.freeze({
    PROFILE, CAMERA_CONSTRAINTS, probe, createVideoCapture, createPatternSource,
  });
})(typeof window === 'undefined' ? globalThis : window);
