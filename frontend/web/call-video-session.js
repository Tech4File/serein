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

  const VP8_PROFILE = Object.freeze({
    id: 1,
    name: 'vp8-640x480-15',
    codec: 'vp8',
    width: 640,
    height: 480,
    framesPerSecond: 15,
    bitrate: 220_000,
    maxFrameBytes: 96 * 1024,
    keyframeInterval: 45,
  });

  const H264_PROFILE = Object.freeze({
    id: 2,
    name: 'h264-constrained-baseline-avcc-640x480-15',
    codec: 'avc1.42E01F',
    width: 640,
    height: 480,
    framesPerSecond: 15,
    bitrate: 220_000,
    maxFrameBytes: 64 * 1024,
    keyframeInterval: 45,
  });

  const PROFILES = Object.freeze({
    1: VP8_PROFILE,
    2: H264_PROFILE,
  });

  const PROFILE = VP8_PROFILE;
  const MAX_H264_NAL_UNITS = 256;

  const AVAILABILITY = Object.freeze({
    available: false,
    label: 'VIDEO UNAVAILABLE — WEB CODEC SOURCE ONLY',
    encode: 'webcodecs_source_only_unverified',
    decode: 'webcodecs_source_only_unverified',
    gate: 'available_shared_core',
    transport: 'unavailable_no_video_media_transport',
    reason: 'WebCodecs VP8 (profile 1) and H.264 AVCC (profile 2) are wired through the shared frame gate, but no camera, peer, transport or device has ever run them here.',
  });

  function availability() {
    return Object.freeze({
      ...AVAILABILITY,
      capabilities: Object.freeze({
        video_media:
          'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio',
        video_web_codec:
          'webcodecs_vp8_and_h264_avcc_encode_decode_behind_shared_gate_unverified_hardware',
      }),
    });
  }

  function profileById(profileId = 1) {
    const selected = PROFILES[profileId];
    if (!selected) throw new RangeError(`Unsupported video profile: ${profileId}.`);
    return selected;
  }

  function toUint8(value) {
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    return null;
  }

  /**
   * Parse an ISO/IEC 14496-15 AVCDecoderConfigurationRecord (`avcC`) delivered by
   * WebCodecs `metadata.decoderConfig.description`. Extracts the first SPS (NAL 7)
   * and first PPS (NAL 8) and requires 4-byte length prefixes (`lengthSize === 4`).
   */
  function parseAvccDescription(input) {
    const bytes = toUint8(input);
    if (!bytes || bytes.length < 7 || bytes[0] !== 1) return null;
    const lengthSize = (bytes[4] & 0x03) + 1;
    if (lengthSize !== 4) return null;
    let offset = 5;
    const spsCount = bytes[offset++] & 0x1f;
    let sps = null;
    for (let i = 0; i < spsCount; i += 1) {
      if (offset + 2 > bytes.length) return null;
      const len = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2;
      if (len === 0 || offset + len > bytes.length) return null;
      const nal = bytes.slice(offset, offset + len);
      offset += len;
      if (!sps && (nal[0] & 0x1f) === 7) sps = nal;
    }
    if (offset >= bytes.length) return null;
    const ppsCount = bytes[offset++];
    let pps = null;
    for (let i = 0; i < ppsCount; i += 1) {
      if (offset + 2 > bytes.length) return null;
      const len = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2;
      if (len === 0 || offset + len > bytes.length) return null;
      const nal = bytes.slice(offset, offset + len);
      offset += len;
      if (!pps && (nal[0] & 0x1f) === 8) pps = nal;
    }
    if (!sps || !pps) return null;
    return Object.freeze({ sps, pps, lengthSize });
  }

  /**
   * Build a canonical AVCDecoderConfigurationRecord (`avcC`) from one SPS and one PPS
   * so browser `VideoDecoder` accepts incoming native Android/iOS H.264 AVCC keyframes.
   */
  function buildAvccDescription(spsInput, ppsInput) {
    const sps = toUint8(spsInput);
    const pps = toUint8(ppsInput);
    if (!sps || sps.length < 4 || sps.length > 0xffff || (sps[0] & 0x1f) !== 7)
      throw new RangeError('Invalid H.264 SPS for avcC record.');
    if (!pps || pps.length < 1 || pps.length > 0xffff || (pps[0] & 0x1f) !== 8)
      throw new RangeError('Invalid H.264 PPS for avcC record.');
    const out = new Uint8Array(11 + sps.length + pps.length);
    out[0] = 1;           // configurationVersion
    out[1] = sps[1];      // AVCProfileIndication
    out[2] = sps[2];      // profile_compatibility
    out[3] = sps[3];      // AVCLevelIndication
    out[4] = 0xff;        // reserved (6 bits) | lengthSizeMinusOne (3 => 4-byte lengths)
    out[5] = 0xe1;        // reserved (3 bits) | numOfSequenceParameterSets (1)
    out[6] = (sps.length >>> 8) & 0xff;
    out[7] = sps.length & 0xff;
    out.set(sps, 8);
    const ppsAt = 8 + sps.length;
    out[ppsAt] = 1;       // numOfPictureParameterSets (1)
    out[ppsAt + 1] = (pps.length >>> 8) & 0xff;
    out[ppsAt + 2] = pps.length & 0xff;
    out.set(pps, ppsAt + 3);
    return out;
  }

  /** Split a 4-byte big-endian length-prefixed AVCC access unit into raw NAL slices. */
  function splitAvccNals(input) {
    const bytes = toUint8(input);
    if (!bytes || !bytes.length) throw new RangeError('Empty AVCC access unit.');
    const nals = [];
    let offset = 0;
    while (offset < bytes.length) {
      if (bytes.length - offset < 5 || nals.length >= MAX_H264_NAL_UNITS)
        throw new RangeError('Malformed AVCC NAL length header.');
      const len = ((bytes[offset] << 24) >>> 0)
        + (bytes[offset + 1] << 16)
        + (bytes[offset + 2] << 8)
        + bytes[offset + 3];
      offset += 4;
      if (len === 0 || len > bytes.length - offset || (bytes[offset] & 0x80) !== 0)
        throw new RangeError('Malformed AVCC NAL unit bounds.');
      nals.push(bytes.subarray(offset, offset + len));
      offset += len;
    }
    return nals;
  }

  function packAvccNals(nals, maxBytes = H264_PROFILE.maxFrameBytes) {
    let total = 0;
    for (const nal of nals) {
      if (!nal.length) continue;
      total += 4 + nal.length;
      if (total > maxBytes) return null;
    }
    if (total === 0) return null;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const nal of nals) {
      if (!nal.length) continue;
      out[offset] = (nal.length >>> 24) & 0xff;
      out[offset + 1] = (nal.length >>> 16) & 0xff;
      out[offset + 2] = (nal.length >>> 8) & 0xff;
      out[offset + 3] = nal.length & 0xff;
      out.set(nal, offset + 4);
      offset += 4 + nal.length;
    }
    return out;
  }

  /**
   * Normalize a WebCodecs H.264 AVCC keyframe into the exact wire layout enforced by
   * `video_plane.rs` and iOS `SereinCallVideoCodec.swift`: `[len][SPS][len][PPS][len][IDR...]`.
   */
  function normalizeH264KeyframePayload(chunkBytes, avcCBytes) {
    const nals = splitAvccNals(chunkBytes);
    let sps = null;
    let pps = null;
    const slices = [];
    for (const nal of nals) {
      const type = nal[0] & 0x1f;
      if (type === 7 && !sps) sps = nal;
      else if (type === 8 && !pps) pps = nal;
      else if (type === 5) slices.push(nal);
    }
    if ((!sps || !pps) && avcCBytes) {
      const parsed = parseAvccDescription(avcCBytes);
      if (parsed) {
        if (!sps) sps = parsed.sps;
        if (!pps) pps = parsed.pps;
      }
    }
    if (!sps || !pps || !slices.length) return null;
    return packAvccNals([sps, pps, ...slices], H264_PROFILE.maxFrameBytes);
  }

  /** Normalize an H.264 AVCC delta frame (non-IDR slices only; no SPS/PPS/IDR). */
  function normalizeH264DeltaPayload(chunkBytes) {
    const nals = splitAvccNals(chunkBytes);
    const slices = [];
    for (const nal of nals) {
      const type = nal[0] & 0x1f;
      if (type === 1) slices.push(nal);
    }
    if (!slices.length) return null;
    return packAvccNals(slices, H264_PROFILE.maxFrameBytes);
  }

  /**
   * Parse an incoming canonical H.264 AVCC access unit for WebCodecs `VideoDecoder`.
   * On keyframes, synthesizes the `avcC` description record and derives `avc1.XXYYZZ`.
   */
  function extractH264DecoderInput(accessUnitBytes, keyframe) {
    const nals = splitAvccNals(accessUnitBytes);
    let sps = null;
    let pps = null;
    const pictureNals = [];
    for (const nal of nals) {
      const type = nal[0] & 0x1f;
      if (type === 7) sps = nal;
      else if (type === 8) pps = nal;
      else if (type === 1 || type === 5 || type === 6 || type === 9 || type === 12) pictureNals.push(nal);
    }
    const pictureData = packAvccNals(pictureNals, H264_PROFILE.maxFrameBytes);
    if (!pictureData) return null;
    if (!keyframe) return { sps: null, pps: null, avcC: null, codec: null, pictureData };
    if (!sps || !pps || sps.length < 4) return null;
    const avcC = buildAvccDescription(sps, pps);
    const hexByte = value => value.toString(16).padStart(2, '0');
    const codec = `avc1.${hexByte(sps[1])}${hexByte(sps[2])}${hexByte(sps[3])}`;
    return { sps, pps, avcC, codec, pictureData };
  }

  function bytesEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  /**
   * Frame a payload synchronously. An encoder's output callback cannot await, so the hot
   * path uses the bridge's synchronous framer when the core is live and falls back to
   * dropping the frame (never to an unframed one) while it is still loading.
   */
  function framePayloadNow(core, payload, keyframe, profileId = PROFILE.id) {
    if (typeof core.frameVideoPayload === 'function')
      return core.frameVideoPayload(payload, { keyframe, profile: profileId });
    throw new Error('The shared core cannot frame a video payload synchronously.');
  }

  function clock(now) {
    return typeof now === 'function' ? now : () => (global.performance?.now?.() ?? Date.now());
  }

  /**
   * Ask the platform whether it can carry a video profile (`1` VP8 or `2` H.264 AVCC).
   * Nothing is created here; a `false` must fall back cleanly instead of showing video.
   */
  async function probe({
    profile = PROFILE.id,
    VideoEncoderCtor = global.VideoEncoder,
    VideoDecoderCtor = global.VideoDecoder,
  } = {}) {
    if (typeof VideoEncoderCtor !== 'function' || typeof VideoDecoderCtor !== 'function') {
      return Object.freeze({ supported: false, profile, reason: 'webcodecs_unavailable' });
    }
    const spec = profileById(profile);
    const isH264 = spec.id === 2;
    const encoderConfig = isH264
      ? {
        codec: spec.codec,
        avc: { format: 'avc' },
        width: spec.width,
        height: spec.height,
        bitrate: spec.bitrate,
        framerate: spec.framesPerSecond,
        latencyMode: 'realtime',
      }
      : {
        codec: spec.codec,
        width: spec.width,
        height: spec.height,
        bitrate: spec.bitrate,
        framerate: spec.framesPerSecond,
        latencyMode: 'realtime',
      };
    const decoderConfig = isH264
      ? { codec: spec.codec, optimizeForLatency: true }
      : { codec: spec.codec, optimizeForLatency: true };
    try {
      const [encoder, decoder] = await Promise.all([
        VideoEncoderCtor.isConfigSupported(encoderConfig),
        VideoDecoderCtor.isConfigSupported(decoderConfig),
      ]);
      if (!encoder?.supported || !decoder?.supported) {
        return Object.freeze({
          supported: false,
          profile: spec.id,
          reason: isH264 ? 'h264_avcc_unsupported' : 'vp8_unsupported',
        });
      }
      return Object.freeze({
        supported: true,
        profile: spec.id,
        reason: isH264 ? 'h264_avcc_supported' : 'vp8_supported',
        encoderConfig,
        decoderConfig,
      });
    } catch {
      return Object.freeze({ supported: false, profile: spec.id, reason: 'probe_failed' });
    }
  }

  /**
   * Probe both codecs and return the exact shared-core capability mask:
   * bit 0 (`1`) = VP8, bit 1 (`2`) = H.264 Constrained Baseline AVCC.
   */
  async function probeCapabilities({
    VideoEncoderCtor = global.VideoEncoder,
    VideoDecoderCtor = global.VideoDecoder,
  } = {}) {
    const [vp8, h264] = await Promise.all([
      probe({ profile: 1, VideoEncoderCtor, VideoDecoderCtor }),
      probe({ profile: 2, VideoEncoderCtor, VideoDecoderCtor }),
    ]);
    const capabilities = (vp8.supported ? 1 : 0) | (h264.supported ? 2 : 0);
    const preferredProfile = h264.supported ? 2 : (vp8.supported ? 1 : 0);
    return Object.freeze({ capabilities, preferredProfile, vp8, h264 });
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
    profile = PROFILE.id,
    sendFrame,
    onFrame,
    onKeyframeRequest = () => {},
    VideoEncoderCtor = global.VideoEncoder,
    VideoDecoderCtor = global.VideoDecoder,
    EncodedVideoChunkCtor = global.EncodedVideoChunk,
    now,
  } = {}) {
    const activeProfile = profileById(profile);
    const isH264 = activeProfile.id === 2;
    if (!core || typeof core.createVideoReceiver !== 'function'
      || typeof core.frameVideoPayload !== 'function')
      throw new TypeError('The shared video plane core cannot frame video payloads.');
    if (typeof sendFrame !== 'function') throw new TypeError('A media frame sender is required.');
    if (typeof onFrame !== 'function') throw new TypeError('A decoded-frame sink is required.');

    const time = clock(now);
    const receiver = await core.createVideoReceiver({ profile: activeProfile.id });
    let encoder = null;
    let decoder = null;
    let encoderConfigured = false;
    let decoderConfigured = false;
    let cachedAvcc = null;
    let activeDecoderAvcc = null;
    let framesSinceKeyframe = activeProfile.keyframeInterval;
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

    function buildDecoder(h264Init = null) {
      if (decoder && isH264 && h264Init && !bytesEqual(activeDecoderAvcc, h264Init.avcC)) {
        try { if (typeof decoder.close === 'function') decoder.close(); } catch { /* already closed */ }
        decoder = null;
        decoderConfigured = false;
      }
      if (!decoder) {
        decoder = new VideoDecoderCtor({
          output: frame => {
            if (closed) { try { frame.close?.(); } catch {} return; }
            stats.decoded += 1;
            try {
              onFrame(frame);
            } catch {
              try { frame.close?.(); } catch {}
              // A renderer that throws is not a decoding failure; keep going.
            }
          },
          error: () => {
            if (closed) return;
            // The gate must know before the next frame arrives, so the stream is never
            // continued from deltas the decoder can no longer use.
            stats.decodeFailures += 1;
            decoderConfigured = false;
            try { receiver.noteDecodeFailure(); } catch { /* receiver already closed */ }
            requestKeyframe('after_failure');
          },
        });
      }
      if (isH264) {
        if (!h264Init?.avcC) return false;
        decoder.configure({
          codec: h264Init.codec || activeProfile.codec,
          description: h264Init.avcC,
          optimizeForLatency: true,
        });
        activeDecoderAvcc = h264Init.avcC.slice();
        decoderConfigured = true;
        return true;
      }
      decoder.configure({ codec: activeProfile.codec, optimizeForLatency: true });
      decoderConfigured = true;
      return true;
    }

    function buildEncoderConfig() {
      const config = {
        codec: activeProfile.codec,
        width: activeProfile.width,
        height: activeProfile.height,
        bitrate: activeProfile.bitrate,
        framerate: activeProfile.framesPerSecond,
        latencyMode: 'realtime',
      };
      if (isH264) config.avc = { format: 'avc' };
      return config;
    }

    function buildEncoder() {
      encoder = new VideoEncoderCtor({
        output: (chunk, metadata) => {
          if (closed) return;
          const keyframe = (metadata && metadata.type) === 'key' || chunk.type === 'key';
          const raw = new Uint8Array(chunk.byteLength);
          chunk.copyTo(raw);
          let payload = raw;
          let framed = null;
          try {
            if (isH264) {
              const desc = toUint8(metadata?.decoderConfig?.description);
              if (desc && desc.length >= 7) cachedAvcc = desc.slice();
              payload = keyframe
                ? normalizeH264KeyframePayload(raw, desc || cachedAvcc)
                : normalizeH264DeltaPayload(raw);
              if (!payload || payload.length > activeProfile.maxFrameBytes) {
                if (!keyframe) pendingKeyframe = true;
                return;
              }
            }
            framed = framePayloadNow(core, payload, keyframe, activeProfile.id);
          } finally {
            raw.fill(0);
            if (payload && payload !== raw) payload.fill(0);
          }
          stats.encoded += 1;
          if (keyframe) {
            stats.encodedKeyframes += 1;
            framesSinceKeyframe = 0;
            pendingKeyframe = false;
          } else {
            framesSinceKeyframe += 1;
          }
          sendFrame(framed);
        },
        error: error => {
          if (closed) return;
          if (typeof global.console?.warn === 'function') global.console.warn('Video encoder error:', error?.message || error);
          // An encoder failure means the local sender is dead; ask for a keyframe so the
          // stream restarts cleanly when a new encoder is configured.
          pendingKeyframe = true;
        },
      });
      encoder.configure(buildEncoderConfig());
      encoderConfigured = true;
    }

    /**
     * Encode one captured frame. The caller owns capture (camera, canvas, screen); this
     * module owns encoding, framing and the keyframe decision.
     */
    function encodeFrame(videoFrame, { forceKeyframe = false } = {}) {
      ensureOpen();
      if (!encoderConfigured) buildEncoder();
      const periodic = framesSinceKeyframe >= activeProfile.keyframeInterval;
      const keyFrame = forceKeyframe || pendingKeyframe || periodic;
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
      if (typeof EncodedVideoChunkCtor !== 'function')
        throw new Error('EncodedVideoChunk is unavailable in this browser.');
      let chunkData = gated.payload;
      try {
        if (isH264) {
          const parsed = extractH264DecoderInput(gated.payload, gated.keyframe);
          if (!parsed) {
            stats.decodeFailures += 1;
            receiver.noteDecodeFailure();
            requestKeyframe('after_failure');
            return 'refused';
          }
          chunkData = parsed.pictureData;
          if (gated.keyframe) {
            if (!buildDecoder(parsed)) return 'refused';
          } else if (!decoder || !decoderConfigured) {
            stats.droppedDeltas += 1;
            requestKeyframe('after_failure');
            return 'dropped';
          }
        } else if (!decoder || !decoderConfigured) {
          if (!gated.keyframe) {
            stats.droppedDeltas += 1;
            requestKeyframe('after_failure');
            return 'dropped';
          }
          buildDecoder();
        }
        if (decoder && typeof decoder.decodeQueueSize === 'number' && decoder.decodeQueueSize > 8) {
          stats.decodeFailures += 1;
          decoderConfigured = false;
          try { receiver.noteDecodeFailure(); } catch { /* receiver already closed */ }
          requestKeyframe('after_failure');
          return 'dropped';
        }
        const timestamp = Number.isSafeInteger(wireTimestampUs) && wireTimestampUs >= 0
          ? wireTimestampUs
          : Math.round(time() * 1000);
        decoder.decode(new EncodedVideoChunkCtor({
          type: gated.keyframe ? 'key' : 'delta',
          timestamp,
          data: chunkData,
        }));
      } catch {
        stats.decodeFailures += 1;
        decoderConfigured = false;
        receiver.noteDecodeFailure();
        requestKeyframe('after_failure');
        return 'refused';
      } finally {
        // The bridge hands back a copy of the framed payload; the decoder has it now.
        try { gated.payload?.fill?.(0); } catch { /* already released */ }
        try { if (chunkData && chunkData !== gated.payload) chunkData.fill(0); } catch { /* already released */ }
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
        output: (chunk, metadata) => {
          const keyframe = (metadata && metadata.type) === 'key' || chunk.type === 'key';
          const raw = new Uint8Array(chunk.byteLength);
          chunk.copyTo(raw);
          let payload = raw;
          try {
            if (isH264) {
              const desc = toUint8(metadata?.decoderConfig?.description);
              if (desc && desc.length >= 7) cachedAvcc = desc.slice();
              payload = keyframe
                ? normalizeH264KeyframePayload(raw, desc || cachedAvcc)
                : normalizeH264DeltaPayload(raw);
              if (!payload || payload.length > activeProfile.maxFrameBytes) return;
            }
            sink(framePayloadNow(core, payload, keyframe, activeProfile.id));
          } finally {
            raw.fill(0);
            if (payload && payload !== raw) payload.fill(0);
          }
        },
        error: () => { pendingKeyframe = true; },
      });
      encoder.configure(buildEncoderConfig());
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
      PROFILE: activeProfile,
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
    PROFILE,
    PROFILES,
    availability,
    probe,
    probeCapabilities,
    parseAvccDescription,
    buildAvccDescription,
    splitAvccNals,
    normalizeH264KeyframePayload,
    normalizeH264DeltaPayload,
    extractH264DecoderInput,
    createVideoSession,
  });
})(typeof window === 'undefined' ? globalThis : window);
