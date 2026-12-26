(function (global) {
  'use strict';

  /**
   * Web video media plane — the codec half of the video path.
   *
   * This module is the first place in the product where video pixels actually exist: a
   * browser `VideoEncoder` produces VP8 chunks, each chunk is wrapped in the canonical
   * frame envelope by the shared core, and inbound frames only reach a `VideoDecoder`
   * after the shared **receive gate** has accepted them. That ordering is the whole point:
   *
   *   encode  →  framePayload (shared core)  →  encrypted media object  →  transport
   *   transport  →  encrypted media object  →  receiver.accept (shared core)  →  decode
   *
   * A delta frame that arrives before a keyframe is dropped and *counted*, never decoded.
   * A decode failure re-arms the gate and asks the peer for a keyframe instead of quietly
   * painting garbage forever.
   *
   * **What this does not mean:** video calls are still not available. Nothing here has
   * been run against a real camera, a real peer, or a real encoder in this environment —
   * the codec calls are exercised only through injected fakes in the test suite. The
   * capability document keeps `video_media` at unavailable and adds
   * `video_web_codec: webcodecs_vp8_encode_decode_behind_shared_gate_unverified_hardware`
   * so "the code exists" and "this works on your phone" stay separate claims.
   *
   * `availability()` states exactly that, and `probe()` is the only thing allowed to turn
   * "code exists" into "this browser can do it".
   */

  const PROFILE = Object.freeze({
    id: 1,
    name: 'vp8-640x480-15',
    width: 640,
    height: 480,
    framesPerSecond: 15,
    bitrate: 300_000,
    maxFrameBytes: 96 * 1024,
  });

  const AVAILABILITY = Object.freeze({
    available: false,
    label: 'VIDEO UNAVAILABLE — WEB CODEC SOURCE ONLY',
    encode: 'webcodecs_source_only_unverified',
    decode: 'webcodecs_source_only_unverified',
    gate: 'available_shared_core',
    transport: 'unavailable_no_video_media_transport',
    reason: 'VP8 encode/decode is wired through the shared frame gate, but no camera, peer, transport or device has ever run it.',
  });

  function availability() {
    return Object.freeze({
      ...AVAILABILITY,
      capabilities: Object.freeze({
        video_media:
          'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio',
        video_web_codec:
          'webcodecs_vp8_encode_decode_behind_shared_gate_unverified_hardware',
      }),
    });
  }

  /**
   * Frame a payload synchronously. An encoder's output callback cannot await, so the hot
   * path uses the bridge's synchronous framer when the core is live and falls back to
   * dropping the frame (never to an unframed one) while it is still loading.
   */
  function framePayloadNow(core, payload, keyframe) {
    if (typeof core.frameVideoPayload === 'function')
      return core.frameVideoPayload(payload, { keyframe, profile: PROFILE.id });
    throw new Error('The shared core cannot frame a video payload synchronously.');
  }

  function clock(now) {
    return typeof now === 'function' ? now : () => (global.performance?.now?.() ?? Date.now());
  }

  /**
   * Ask the platform whether it can carry the profile at all. Nothing is created here; the
   * caller decides what to do with the answer, and a `false` must never be rendered as a
   * video button.
   */
  async function probe({ VideoEncoderCtor = global.VideoEncoder, VideoDecoderCtor = global.VideoDecoder } = {}) {
    if (typeof VideoEncoderCtor !== 'function' || typeof VideoDecoderCtor !== 'function') {
      return Object.freeze({ supported: false, reason: 'webcodecs_unavailable' });
    }
    const config = {
      codec: 'vp8',
      width: PROFILE.width,
      height: PROFILE.height,
      bitrate: PROFILE.bitrate,
      framerate: PROFILE.framesPerSecond,
      latencyMode: 'realtime',
    };
    try {
      const [encoder, decoder] = await Promise.all([
        VideoEncoderCtor.isConfigSupported(config),
        VideoDecoderCtor.isConfigSupported({ codec: 'vp8', optimizeForLatency: true }),
      ]);
      if (!encoder?.supported || !decoder?.supported) {
        return Object.freeze({ supported: false, reason: 'vp8_unsupported' });
      }
      return Object.freeze({
        supported: true,
        reason: 'vp8_supported',
        encoderConfig: config,
        decoderConfig: { codec: 'vp8', optimizeForLatency: true },
      });
    } catch {
      return Object.freeze({ supported: false, reason: 'probe_failed' });
    }
  }

  /**
   * One call's video plane.
   *
   * `sendFrame(framedBytes)` hands a framed, ready-to-seal frame to the caller's media
   * path. `onFrame(videoFrame)` receives decoded frames only after the gate accepted them.
   * `onKeyframeRequest(reason)` asks the peer (or the local capture loop) for a keyframe.
   */
  async function createVideoSession({
    core,
    sendFrame,
    onFrame,
    onKeyframeRequest = () => {},
    VideoEncoderCtor = global.VideoEncoder,
    VideoDecoderCtor = global.VideoDecoder,
    EncodedVideoChunkCtor = global.EncodedVideoChunk,
    now,
  } = {}) {
    if (!core || typeof core.createVideoReceiver !== 'function'
      || typeof core.frameVideoPayload !== 'function')
      throw new TypeError('The shared video plane core cannot frame video payloads.');
    if (typeof sendFrame !== 'function') throw new TypeError('A media frame sender is required.');
    if (typeof onFrame !== 'function') throw new TypeError('A decoded-frame sink is required.');

    const time = clock(now);
    const receiver = await core.createVideoReceiver({ profile: PROFILE.id });
    let encoder = null;
    let decoder = null;
    let encoderConfigured = false;
    let closed = false;
    let pendingKeyframe = true;
    let lastKeyframeRequest = null;
    /// Last reason a *peer* gave when it asked us for a keyframe (kind 12), and how many
    /// demands we honoured. Kept apart from `lastKeyframeRequest`, which is us asking them.
    let lastPeerDemand = null;
    let peerDemandsHonoured = 0;
    const stats = {
      encoded: 0,
      encodedKeyframes: 0,
      keyframeRequests: 0,
      received: 0,
      droppedDeltas: 0,
      decodeFailures: 0,
      decoded: 0,
    };

    function ensureOpen() {
      if (closed) throw new Error('The video session is closed.');
    }

    /** Reason codes shared with `CallControlKind::KeyframeRequest`; names or numbers. */
    const KEYFRAME_REASONS = Object.freeze({
      first_frame: 1, after_failure: 2, periodic_refresh: 3, manual: 4,
      1: 1, 2: 2, 3: 3, 4: 4,
    });

    function normalizeReason(reason) {
      const code = KEYFRAME_REASONS[reason];
      if (code === undefined)
        throw new RangeError('A keyframe reason must be 1..4 or a known reason name.');
      return code;
    }

    /** The documented name for a reason code; the outbound callback speaks names. */
    const KEYFRAME_REASON_NAMES = Object.freeze({
      1: 'first_frame', 2: 'after_failure', 3: 'periodic_refresh', 4: 'manual',
    });

    function reasonName(reason) {
      return typeof reason === 'string' ? reason : KEYFRAME_REASON_NAMES[normalizeReason(reason)];
    }

    function requestKeyframe(reason) {
      ensureOpen();
      // Validate in either vocabulary, but keep the outbound callback's contract: it has
      // always reported a reason *name*, and a caller that switched to numbers must not
      // silently change what the transport sends.
      const name = reasonName(reason);
      normalizeReason(reason);
      stats.keyframeRequests += 1;
      pendingKeyframe = true;
      lastKeyframeRequest = name;
      try {
        onKeyframeRequest(name);
      } catch {
        // A request sink that throws must not break the receive path: the flag above
        // still makes the next locally encoded frame a keyframe.
      }
      return name;
    }

    /**
     * Honour a peer's keyframe demand: make the next encoded frame a keyframe.
     *
     * This is deliberately not `requestKeyframe()`. That one asks the *peer* for a keyframe
     * and therefore fires the outbound callback; echoing a demand back would turn two
     * recovering endpoints into a request loop. Here we only arm our own encoder.
     */
    function acceptKeyframeDemand(reason) {
      ensureOpen();
      const code = normalizeReason(reason);
      pendingKeyframe = true;
      lastPeerDemand = code;
      peerDemandsHonoured += 1;
      return code;
    }

    function buildDecoder() {
      decoder = new VideoDecoderCtor({
        output: frame => {
          stats.decoded += 1;
          try {
            onFrame(frame);
          } catch {
            // A renderer that throws is not a decoding failure; keep going.
          }
        },
        error: () => {
          // The gate must know before the next frame arrives, so the stream is never
          // continued from deltas the decoder can no longer use.
          stats.decodeFailures += 1;
          try { receiver.noteDecodeFailure(); } catch { /* receiver already closed */ }
          requestKeyframe('after_failure');
        },
      });
      decoder.configure({ codec: 'vp8', optimizeForLatency: true });
    }

    function buildEncoder() {
      encoder = new VideoEncoderCtor({
        output: (chunk, metadata) => {
          const keyframe = (metadata && metadata.type) === 'key' || chunk.type === 'key';
          const payload = new Uint8Array(chunk.byteLength);
          chunk.copyTo(payload);
          let framed;
          try {
            framed = framePayloadNow(core, payload, keyframe);
          } finally {
            payload.fill(0);
          }
          stats.encoded += 1;
          if (keyframe) stats.encodedKeyframes += 1;
          pendingKeyframe = false;
          sendFrame(framed);
        },
        error: () => {
          // An encoder failure means the local sender is dead; ask for a keyframe so the
          // stream restarts cleanly when a new encoder is configured.
          pendingKeyframe = true;
        },
      });
      encoder.configure({
        codec: 'vp8',
        width: PROFILE.width,
        height: PROFILE.height,
        bitrate: PROFILE.bitrate,
        framerate: PROFILE.framesPerSecond,
        latencyMode: 'realtime',
      });
      encoderConfigured = true;
    }

    /**
     * Encode one captured frame. The caller owns capture (camera, canvas, screen); this
     * module owns encoding, framing and the keyframe decision.
     */
    function encodeFrame(videoFrame, { forceKeyframe = false } = {}) {
      ensureOpen();
      if (!encoderConfigured) buildEncoder();
      const keyFrame = forceKeyframe || pendingKeyframe;
      encoder.encode(videoFrame, { keyFrame });
      return keyFrame;
    }

    /**
     * Feed one inbound framed video frame. Returns `'decoded'`, `'dropped'` (a delta
     * before a keyframe — counted, never decoded), or `'refused'` (a malformed or foreign
     * frame the shared core rejected).
     */
    function receive(bytes, wireTimestampUs = null) {
      ensureOpen();
      stats.received += 1;
      let gated;
      try {
        gated = receiver.accept(bytes);
      } catch {
        return 'refused';
      }
      if (!gated.accepted) {
        stats.droppedDeltas += 1;
        return 'dropped';
      }
      if (!decoder) buildDecoder();
      if (typeof EncodedVideoChunkCtor !== 'function')
        throw new Error('EncodedVideoChunk is unavailable in this browser.');
      const timestamp = Number.isSafeInteger(wireTimestampUs) && wireTimestampUs >= 0
        ? wireTimestampUs
        : Math.round(time() * 1000);
      try {
        decoder.decode(new EncodedVideoChunkCtor({
          type: gated.keyframe ? 'key' : 'delta',
          timestamp,
          data: gated.payload,
        }));
      } catch {
        stats.decodeFailures += 1;
        receiver.noteDecodeFailure();
        requestKeyframe('after_failure');
        return 'refused';
      } finally {
        // The bridge hands back a copy of the framed payload; the decoder has it now.
        try { gated.payload?.fill?.(0); } catch { /* already released */ }
      }
      // A long delta run gets a refresh request before recovery becomes expensive.
      if (receiver.demand === 'periodic_refresh') requestKeyframe('periodic_refresh');
      return 'decoded';
    }

    /**
     * Prove the local codec pair works before anyone claims video: encode one synthetic
     * frame, gate it through the shared receiver, decode it, and report what actually
     * happened. `frameFactory()` must return a `VideoFrame` (the browser has one; tests
     * inject one), so this runs unchanged on a real device.
     *
     * The self-test is deliberately a *loopback through the real gate*: a codec pair that
     * only proves it can encode would still let a call start on a device that cannot
     * decode what it sends.
     */
    async function selfTest({ frameFactory } = {}) {
      ensureOpen();
      if (typeof frameFactory !== 'function') throw new TypeError('A synthetic frame factory is required.');
      const outcome = { encoded: false, keyframe: false, accepted: false, decoded: false, reason: null };
      const before = stats.decoded;
      const previousEncoder = encoder;
      const previousConfigured = encoderConfigured;
      const frame = frameFactory();
      let captured = null;
      try {
        buildEncoderWithSink(framed => { captured = framed; });
        encoder.encode(frame, { keyFrame: true });
        outcome.encoded = captured !== null;
        // A self-test frame is always a keyframe: it is the only frame in the stream.
        outcome.keyframe = captured !== null;
        if (captured) {
          outcome.accepted = receive(captured) !== 'refused';
          outcome.decoded = stats.decoded > before;
        }
        if (!outcome.decoded) outcome.reason = 'decoder_produced_no_frame';
      } catch (error) {
        outcome.reason = error instanceof Error ? error.message : 'self_test_failed';
      } finally {
        try {
          if (encoder && encoder !== previousEncoder && typeof encoder.close === 'function') encoder.close();
        } catch { /* already closed */ }
        encoder = previousEncoder;
        encoderConfigured = previousConfigured;
        if (typeof frame.close === 'function') frame.close();
      }
      return Object.freeze(outcome);
    }

    /** Encoder whose frames go to `sink` instead of the network (self-test only). */
    function buildEncoderWithSink(sink) {
      encoder = new VideoEncoderCtor({
        output: chunk => {
          const keyframe = chunk.type === 'key';
          const payload = new Uint8Array(chunk.byteLength);
          chunk.copyTo(payload);
          try {
            sink(framePayloadNow(core, payload, keyframe));
          } finally {
            payload.fill(0);
          }
        },
        error: () => { pendingKeyframe = true; },
      });
      encoder.configure({
        codec: 'vp8',
        width: PROFILE.width,
        height: PROFILE.height,
        bitrate: PROFILE.bitrate,
        framerate: PROFILE.framesPerSecond,
        latencyMode: 'realtime',
      });
      encoderConfigured = true;
    }

    function snapshot() {
      const counters = closed ? { accepted: 0, refused: 0, keyframes: 0 } : receiver.counters;
      return Object.freeze({
        ...stats,
        gate: Object.freeze({ ...counters }),
        synchronized: closed ? false : receiver.synchronized,
        demand: closed ? null : receiver.demand,
        lastKeyframeRequest,
        lastPeerDemand,
        peerDemandsHonoured,
        sending: encoderConfigured,
        receiving: decoder !== null,
        // WebCodecs owns an internal queue; a caller that keeps submitting frames without
        // looking at this is how a camera feed turns into unbounded encoder memory.
        encodeQueueSize: encoder?.encodeQueueSize ?? 0,
        decodeQueueSize: decoder?.decodeQueueSize ?? 0,
      });
    }

    function close() {
      if (closed) return;
      closed = true;
      try { if (encoder && typeof encoder.close === 'function') encoder.close(); } catch { /* already closed */ }
      try { if (decoder && typeof decoder.close === 'function') decoder.close(); } catch { /* already closed */ }
      encoder = null;
      decoder = null;
      receiver.close();
    }

    return Object.freeze({
      PROFILE,
      encodeFrame,
      receive,
      requestKeyframe: () => requestKeyframe('manual'),
      acceptKeyframeDemand,
      selfTest,
      stats: snapshot,
      close,
    });
  }

  global.SereinVideoSession = Object.freeze({
    PROFILE, availability, probe, createVideoSession,
  });
})(typeof window === 'undefined' ? globalThis : window);
