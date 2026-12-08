(function (global) {
  'use strict';

  /**
   * Video plane surface — framing and keyframe gating only.
   *
   * **Video calls are still unavailable in this build.** There is no camera capture, no
   * encoder, no video transport and no rendering path. What does exist is the part that
   * has to be identical everywhere before any of those can be added, and it lives in the
   * shared Rust core so every platform obeys the same bytes and the same rules:
   *
   *   - one canonical frame header, `version | profile | flags`, carried *inside* the
   *     encrypted media object so a relay can never flip the keyframe bit or relabel the
   *     profile of a frame it cannot read;
   *   - one receiver gate that drops delta frames until a keyframe has been accepted,
   *     demands a fresh keyframe after a decode failure, and asks for a periodic refresh
   *     before a delta run gets long enough to poison a decoder.
   *
   * The reason this file is honest about the gap: if a client ever renders a "video"
   * button on the strength of the frame plane existing, users get a dead button. The UI
   * must keep reading `capabilities.video_media`, which the server still reports as
   * unavailable until a real call has carried video between two devices. A codec path now
   * exists in source (`call-video-session.js`) and that is a different, smaller claim.
   */

  const PROFILE = Object.freeze({
    id: 1,
    name: 'vp8-640x480-15',
    width: 640,
    height: 480,
    framesPerSecond: 15,
    maxKeyframeBytes: 64 * 1024,
  });

  const FRAME = Object.freeze({
    version: 1,
    headerBytes: 3,
    maxBytes: 96 * 1024,
    keyframeFlag: 1,
    maxDeltaRun: 120,
  });

  /**
   * The single availability statement for video in this build. `receiveGate` is real
   * code that runs; everything below it is a named absence, kept here rather than in
   * prose so a UI can render it and a test can pin it.
   */
  const AVAILABILITY = Object.freeze({
    available: false,
    profile: PROFILE.name,
    receiveGate: 'available',
    frameFraming: 'available',
    cameraCapture: 'unavailable_no_capture_pipeline',
    pixelEncoding: 'webcodecs_source_only_unverified_in_call_video_session',
    videoTransport: 'unavailable_no_media_transport',
    rendering: 'unavailable_no_renderer',
    reason: 'Frame framing and keyframe gating exist; capture, encode, transport and rendering do not.',
  });

  function requireCore(core) {
    if (!core || typeof core.createVideoReceiver !== 'function' || typeof core.encodeVideoFrame !== 'function')
      throw new TypeError('The shared video plane core is unavailable.');
    return core;
  }

  /**
   * A receiver that a future decoder will sit on top of. The gate is the whole value:
   * `accept()` returns `accepted: false` for a delta frame that arrives before a
   * keyframe, so the caller drops it instead of decoding a partial picture.
   */
  async function createReceiver({ core, profile = PROFILE.id } = {}) {
    const shared = requireCore(core);
    if (profile !== PROFILE.id) throw new RangeError('Only the VP8 640x480@15 video profile is defined.');
    return shared.createVideoReceiver({ profile });
  }

  /** Frame an already-encoded payload. This builds headers; it does not encode pixels. */
  function framePayload({ core, payload, keyframe = false, profile = PROFILE.id } = {}) {
    const shared = requireCore(core);
    if (typeof keyframe !== 'boolean') throw new TypeError('keyframe must be a boolean.');
    return shared.encodeVideoFrame(payload, { keyframe, profile });
  }

  /** Read a frame header without trusting it: the core validates version, profile and flags. */
  function describeFrame(frame) {
    if (!(frame instanceof Uint8Array) || frame.length < FRAME.headerBytes)
      throw new TypeError('A video frame is a header plus a payload.');
    return Object.freeze({
      version: frame[0],
      profile: frame[1],
      keyframe: (frame[2] & FRAME.keyframeFlag) !== 0,
      payloadBytes: frame.length - FRAME.headerBytes,
    });
  }

  /** The honest video status a UI or capability test should render. */
  function availability() {
    return Object.freeze({
      ...AVAILABILITY,
      label: 'VIDEO UNAVAILABLE — FRAME PLANE ONLY',
      capabilities: Object.freeze({
        video_media: 'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio',
        video_web_codec: 'webcodecs_vp8_encode_decode_behind_shared_gate_unverified_hardware',
        video_frame_plane: 'shared_core_framing_and_keyframe_gate_no_capture_no_encode_no_transport',
        video_media_transport: 'sealed_media_object_wiring_source_only_unverified',
        video_capture: 'webcam_mediastreamtrackprocessor_source_only_unverified',
        video_render: 'canvas_2d_source_only_unverified',
        video_pipeline:
          'capture_encode_seal_transport_gate_decode_render_wired_unverified_hardware',
        video_stage: 'one_to_one_and_group_layouts_wired_source_only_unverified_media',
        video_keyframe_request:
          'signed_control_kind_12_validated_at_every_hop_and_honoured_by_a_local_rekey',
      }),
    });
  }

  global.SereinVideoPlane = Object.freeze({
    PROFILE, FRAME, availability, createReceiver, framePayload, describeFrame,
  });
})(typeof window === 'undefined' ? globalThis : window);
