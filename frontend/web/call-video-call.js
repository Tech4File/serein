(function (global) {
  'use strict';

  /**
   * The web video call, wired end to end.
   *
   *     camera → VideoFrame → session.encodeFrame (shared-core framing)
   *            → channel.publish (sealed media object) → transport
   *     transport → channel.receiveObject → session.receive (shared-core gate) → decoder
   *            → renderer.draw
   *
   * Every piece already existed and is tested on its own; this module is the wiring that was
   * missing, and it is written so a loopback test can drive two of them against each other
   * through a real (fake-in-test) transport and the real receive gate.
   *
   * Three rules this module refuses to break:
   *
   * 1. **Nothing starts before both endpoint key confirmations.** The sealed media handles come
   *    from `handshake.mediaSession(direction, 2)`, which throws until `mediaReady`.
   * 2. **A device that cannot capture or render says so and starts nothing.** No camera means no
   *    video, not a black rectangle over an audio call.
   * 3. **Video stays reported as unavailable.** The pipeline exists; no camera, encoder or
   *    renderer has run on real hardware in this workspace, and `availability()` keeps saying
   *    exactly that.
   */

  const VIDEO_MEDIA_KIND = 2;
  // A call identity is a UUID; the object header carries its 16 wire bytes.
  const CALL_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const MAX_IN_FLIGHT_ENCODES = 2;
  /** Bounded on purpose: a browser fanning out to more than this needs a different design. */
  const MAX_ROOM_PEERS = 8;

  function availability() {
    return Object.freeze({
      available: false,
      label: 'VIDEO UNAVAILABLE — PIPELINE WIRED, UNVERIFIED HARDWARE',
      reason:
        'Capture, framing, sealing, transport, gating and rendering are all wired and tested with fakes, but no camera, encoder or renderer has run on real hardware and no call has carried a frame between two real devices.',
      capabilities: Object.freeze({
        video_media:
          'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio',
        video_capture: 'webcam_mediastreamtrackprocessor_source_only_unverified',
        video_render: 'canvas_2d_source_only_unverified',
      }),
    });
  }

  /**
   * Start a video call on an already-negotiated, already-confirmed handshake.
   *
   * Everything external is injected so this can be driven in tests: `transport`,
   * `reassembler`, `sendControl`, the codec constructors, the capture factory and the
   * renderer. In a real page they are the browser and the call session's own objects.
   */
  async function startVideoCall({
    core,
    handshake,
    transport,
    reassembler,
    membershipEpoch,
    initiator,
    callId,
    localDeviceId,
    peerDeviceId,
    profile = 1,
    sendControl,
    mount = null,
    canvas = null,
    VideoEncoderCtor = global.VideoEncoder,
    VideoDecoderCtor = global.VideoDecoder,
    EncodedVideoChunkCtor = global.EncodedVideoChunk,
    captureFactory = null,
    rendererFactory = null,
    onStatus = () => {},
    onFrame = null,
    onLocalFrame = null,
    onSentFrame = () => {},
    onDecodedFrame = () => {},
    startCameraOff = false,
    now,
  } = {}) {
    const optsStartCameraOff = !!startCameraOff;
    if (!core || typeof core.frameVideoPayload !== 'function')
      throw new TypeError('The shared video plane core is required.');
    if (!handshake || typeof handshake.mediaSession !== 'function')
      throw new TypeError('A confirmed call handshake is required.');
    if (!transport || typeof transport.sendMediaPacket !== 'function')
      throw new TypeError('A media transport is required.');
    if (!reassembler || typeof reassembler.push !== 'function')
      throw new TypeError('The shared packet reassembler is required.');
    if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1)
      throw new RangeError('A call membership epoch is required.');
    // Inbound video is attributed by the track header each object declares, so the call
    // identity is required here rather than inferred from whichever alias happens to arrive.
    if (typeof callId !== 'string' || !CALL_ID_PATTERN.test(callId))
      throw new TypeError('A video call requires the call identity its objects must declare.');
    if (typeof sendControl !== 'function') throw new TypeError('A signed control sender is required.');
    if (typeof VideoEncoderCtor !== 'function' || typeof VideoDecoderCtor !== 'function')
      throw new TypeError('WebCodecs encode and decode are required for video.');
    if (!handshake.mediaReady)
      throw new Error('Both endpoint key confirmations must pass before video starts.');

    const Capture = captureFactory || global.SereinVideoCapture;
    const Render = rendererFactory || global.SereinVideoRender;
    if (!Capture || !Render) throw new TypeError('The video capture and render modules are required.');

    // Report the browser's real capability before asking for a camera: a probe that fails
    // must not open the camera at all.
    const captureProbe = Capture.probe();
    const renderProbe = Render.probe();
    if (!captureProbe.supported)
      throw new Error(`Video is unavailable on this browser: ${captureProbe.reason}.`);
    if (!renderProbe.supported)
      throw new Error(`Video is unavailable on this browser: ${renderProbe.reason}.`);

    const Session = global.SereinVideoSession;
    const Channel = global.SereinVideoMediaChannel;
    if (!Session || !Channel) throw new TypeError('The video session and media channel must be loaded.');

    let closed = false;
    let droppedForError = 0;
    const stats = { encoded: 0, droppedForEncoder: 0 };
    const renderer = Render.createVideoRenderer({
      mount, canvas, onStatus,
      onDrawn: snapshot => onStatus?.(null, snapshot),
    });

    let link;
    try {
      link = await createPeerLink({
      core, handshake, transport, reassembler, membershipEpoch, callId, localDeviceId,
      peerDeviceId, profile, initiator, sendControl, onSentFrame,
      VideoEncoderCtor, VideoDecoderCtor, EncodedVideoChunkCtor, onStatus, now,
      onFrame: frame => {
        // Evidence is counted for every frame that really decoded, before either sink.
        try { onDecodedFrame(); } catch { /* a counter must not stop media */ }
        // A decoded frame goes to the renderer, or to the caller if it asked for frames.
        if (typeof onFrame === 'function') {
          try {
            onFrame(frame);
            try { frame.close?.(); } catch { /* already closed */ }
            return;
          } catch (error) {
            onStatus('VIDEO FRAME SINK FAILED · VIDEO OFF', error?.message);
          }
        }
        renderer.draw(frame);
      },
      });
    } catch (error) {
      renderer.close();
      throw error;
    }

    let capture;
    let starting;
    let captureStarted = false;
    let cameraEnabled = !optsStartCameraOff;
    try {
      capture = await Capture.createVideoCapture({
      onStatus,
      maxInFlight: MAX_IN_FLIGHT_ENCODES,
      now,
      onFrame: (frame, { done }) => {
        // The encoder owns a queue; if it is behind, drop the newest frame rather than grow
        // memory. This is the same decision the capture path makes, at the layer that can
        // actually see it.
        if (closed || !cameraEnabled || link.queueSize() >= MAX_IN_FLIGHT_ENCODES) {
          stats.droppedForEncoder += 1;
          done();
          try { frame.close(); } catch { /* already closed */ }
          return;
        }
        try {
          if (typeof onLocalFrame === 'function') {
            try { onLocalFrame(frame); } catch { /* preview must not stop media */ }
          }
          link.encode(frame);
          stats.encoded += 1;
        } catch (error) {
          droppedForError += 1;
          onStatus('VIDEO ENCODE FAILED · VIDEO OFF', error?.message || 'Encoding failed.');
        } finally {
          // VideoEncoder.encode clones the frame; release our original on both
          // success and failure, after the synchronous preview and submission.
          try { frame.close?.(); } catch { /* already closed */ }
          done();
        }
      },
      onEnded: () => {
        cameraEnabled = false;
        onStatus('CAMERA ENDED · VIDEO OFF', 'The local camera track ended; receiving video can continue.');
      },
      });
    } catch (error) {
      link.close();
      renderer.close();
      throw error;
    }

    async function start() {
      if (closed) throw new Error('The video call is closed.');
      if (!starting) starting = (async () => {
        try {
          await link.prepare();
          if (closed) throw new Error('The video call is closed.');
          if (cameraEnabled) {
            await capture.start();
            captureStarted = true;
            if (closed) throw new Error('The video call is closed.');
          } else {
            link.setSending(false);
          }
          return true;
        } catch (error) { stop(); throw error; }
      })();
      return starting;
    }

    async function setCameraEnabled(enabled) {
      if (closed) return false;
      const want = !!enabled;
      if (want && !captureStarted) {
        try {
          await capture.start();
          if (closed) return false;
          captureStarted = true;
          cameraEnabled = true;
          link.setSending(true);
          return true;
        } catch {
          return false;
        }
      }
      if (!capture.setEnabled?.(want)) return false;
      cameraEnabled = want;
      link.setSending(cameraEnabled);
      return true;
    }

    /** Feed one inbound media object from the transport into the channel. */
    function receiveObject(event) {
      if (closed) return false;
      return link.receiveObject(event);
    }

    /** Feed one verified in-call control (a peer keyframe demand) into the channel. */
    function receiveControl(control) {
      if (closed) return false;
      return link.receiveControl(control);
    }

    function handleTrackEvent(event) {
      return !closed && link.handleTrackEvent(event);
    }

    function snapshot() {
      return Object.freeze({
        callId,
        membershipEpoch,
        trackRole: link.trackRole,
        closed,
        pipeline: Object.freeze({ ...stats, droppedForError }),
        capture: capture.stats(),
        session: link.sessionStats(),
        channel: link.channelStats(),
        renderer: renderer.stats(),
      });
    }

    function stop() {
      if (closed) return;
      closed = true;
      try { capture.stop(); } catch { /* already stopped */ }
      try { link.close(); } catch { /* already closed */ }
      try { renderer.close(); } catch { /* already closed */ }
    }

    return Object.freeze({ start, receiveObject, receiveControl, requestKeyframe: reason => (closed ? Promise.resolve(false) : link.requestKeyframe(reason)), stats: snapshot, stop,
      handleTrackEvent, setCameraEnabled,
      get cameraEnabled() { return cameraEnabled && !closed; } });
  }

  /**
   * One peer's media link: a sealed kind-2 channel and the session that feeds it.
   *
   * Extracted so a 1:1 call and a room are built the same way — the room owns one camera and
   * N-1 of these, instead of N cameras.
   */
  async function createPeerLink({
    core,
    handshake,
    transport,
    reassembler,
    membershipEpoch,
    callId,
    localDeviceId,
    peerDeviceId,
    profile = 1,
    initiator,
    sendControl,
    onSentFrame = () => {},
    VideoEncoderCtor,
    VideoDecoderCtor,
    EncodedVideoChunkCtor,
    onFrame,
    onStatus = () => {},
    now,
  }) {
    const Session = global.SereinVideoSession;
    const Channel = global.SereinVideoMediaChannel;
    if (!Session || !Channel) throw new TypeError('The video session and media channel must be loaded.');

    if (![1, 2].includes(profile)) throw new RangeError('The negotiated video profile is invalid.');
    const trackRole = initiator ? 0 : 1;
    // These throw until the handshake is media-ready, and only a video-mode call creates the
    // kind-2 sessions at all — which is exactly the gate we want here.
    const seal = handshake.mediaSession(trackRole, VIDEO_MEDIA_KIND);
    const open = handshake.mediaSession(1 - trackRole, VIDEO_MEDIA_KIND);

    let closed = false;
    let session = null;
    let sending = true;
    let lastPublishDropRecoveryAt = 0;
    const linkNow = typeof now === 'function' ? now : () => (global.performance?.now?.() ?? Date.now());

    const channel = await Channel.createVideoMediaChannel({
      core,
      profile,
      session: {
        // Late-bound: the channel is built before the session, and must reach it through this
        // shim so the session can never be replaced underneath a live channel.
        receive: bytes => session.receive(bytes),
        acceptKeyframeDemand: reason => session.acceptKeyframeDemand(reason),
        stats: () => session.stats(),
      },
      transport,
      seal,
      open,
      reassembler,
      membershipEpoch,
      callId,
      localDeviceId,
      peerDeviceId,
      sendControl,
      onFrame: frame => onFrame(frame),
      onStatus,
      now,
    });

    try {
      session = await Session.createVideoSession({
      core,
      profile,
      sendFrame: framed => {
        if (!sending || closed) return;
        void channel.publish(framed).then(sent => {
          if (closed || !sending) return;
          if (sent) {
            onSentFrame();
          } else {
            const at = linkNow();
            if (at - lastPublishDropRecoveryAt >= 1500) {
              lastPublishDropRecoveryAt = at;
              session.acceptKeyframeDemand('after_failure');
            }
          }
        }).catch(() => {});
      },
      onFrame: frame => onFrame(frame),
      // A decode failure inside the session asks the peer for a keyframe over kind 12.
      onKeyframeRequest: reason => channel.requestKeyframe(reason),
      VideoEncoderCtor,
      VideoDecoderCtor,
      EncodedVideoChunkCtor,
      now,
      });
    } catch (error) {
      channel.close();
      throw error;
    }

    return Object.freeze({
      trackRole,
      prepare: channel.prepare,
      handleTrackEvent: channel.handleTrackEvent,
      setSending(enabled) {
        sending = enabled;
        channel.setSending(enabled);
        if (enabled) {
          lastPublishDropRecoveryAt = 0;
          session.acceptKeyframeDemand('manual');
        }
      },
      encode: frame => session.encodeFrame(frame),
      queueSize: () => session.stats().encodeQueueSize,
      receiveObject: event => (closed ? false : channel.receiveObject(event)),
      receiveControl: control => (closed ? false : channel.receiveControl(control)),
      requestKeyframe: reason => (closed ? Promise.resolve(false) : channel.requestKeyframe(reason)),
      sessionStats: () => session.stats(),
      channelStats: () => channel.stats(),
      close: () => {
        if (closed) return;
        closed = true;
        try { session.close(); } catch { /* already closed */ }
        try { channel.close(); } catch { /* already closed */ }
      },
    });
  }

  /**
   * A video room: one camera, N-1 peer links, one renderer per peer.
   *
   * This is the media half of "add person" in a live call. It deliberately does not decide
   * *who* is in the room or distribute keys — that is the membership/rekey path — it only fans
   * one capture out to the peers it is given, and keeps one slow peer from starving the rest.
   */
  async function startGroupVideoCall({
    core,
    handshake,
    peers = [],
    membershipEpoch,
    callId,
    localDeviceId,
    sendControl,
    captureFactory = null,
    rendererFactory = null,
    VideoEncoderCtor = global.VideoEncoder,
    VideoDecoderCtor = global.VideoDecoder,
    EncodedVideoChunkCtor = global.EncodedVideoChunk,
    onStatus = () => {},
    startCameraOff = false,
    now,
  } = {}) {
    const optsStartCameraOff = !!startCameraOff;
    if (!core || typeof core.frameVideoPayload !== 'function')
      throw new TypeError('The shared video plane core is required.');
    if (!handshake || typeof handshake.mediaSession !== 'function')
      throw new TypeError('A confirmed call handshake is required.');
    if (!handshake.mediaReady)
      throw new Error('Both endpoint key confirmations must pass before video starts.');
    if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1)
      throw new RangeError('A call membership epoch is required.');
    // Every peer link attributes inbound objects by the track header they declare, so the room
    // needs the call identity it hands to all of them.
    if (typeof callId !== 'string' || !CALL_ID_PATTERN.test(callId))
      throw new TypeError('A video room requires the call identity its objects must declare.');
    if (typeof sendControl !== 'function') throw new TypeError('A signed control sender is required.');
    if (typeof VideoEncoderCtor !== 'function' || typeof VideoDecoderCtor !== 'function')
      throw new TypeError('WebCodecs encode and decode are required for video.');
    if (!Array.isArray(peers) || peers.length < 1)
      throw new TypeError('A room needs at least one peer.');
    if (peers.length > MAX_ROOM_PEERS)
      throw new RangeError(`A room is limited to ${MAX_ROOM_PEERS} peers in this build.`);

    const seen = new Set();
    for (const peer of peers) {
      const id = String(peer?.id ?? '');
      if (!id) throw new TypeError('Every peer needs an id.');
      if (seen.has(id)) throw new Error(`Peer ${id} was added twice.`);
      seen.add(id);
      if (!peer.transport || typeof peer.transport.sendMediaPacket !== 'function')
        throw new TypeError(`Peer ${id} has no media transport.`);
      if (!peer.reassembler || typeof peer.reassembler.push !== 'function')
        throw new TypeError(`Peer ${id} has no packet reassembler.`);
    }

    const Capture = captureFactory || global.SereinVideoCapture;
    const Render = rendererFactory || global.SereinVideoRender;
    if (!Capture || !Render) throw new TypeError('The video capture and render modules are required.');
    const captureProbe = Capture.probe();
    const renderProbe = Render.probe();
    if (!captureProbe.supported)
      throw new Error(`Video is unavailable on this browser: ${captureProbe.reason}.`);
    if (!renderProbe.supported)
      throw new Error(`Video is unavailable on this browser: ${renderProbe.reason}.`);

    let closed = false;
    const entries = [];
    let pendingRenderer = null;
    try {
      for (const peer of peers) {
        const id = String(peer.id);
        const renderer = Render.createVideoRenderer({
          mount: peer.mount ?? null,
          canvas: peer.canvas ?? null,
          onStatus,
          onDrawn: snapshot => onStatus?.(id, snapshot),
        });
        pendingRenderer = renderer;
        const link = await createPeerLink({
          core, handshake, transport: peer.transport, reassembler: peer.reassembler,
          membershipEpoch, callId, localDeviceId,
          peerDeviceId: peer.peerDeviceId || id,
          // Each peer link publishes under its own sender identity when the room supplies one;
          // otherwise every link would claim to be the same device on the wire.
          ...(peer.localDeviceId ? { localDeviceId: peer.localDeviceId } : {}),
          profile: peer.profile ?? 1,
          initiator: peer.initiator !== false,
          sendControl: ({ profile = 1, reason }) => sendControl(id, { profile, reason }),
          VideoEncoderCtor, VideoDecoderCtor, EncodedVideoChunkCtor, onStatus, now,
          onFrame: frame => {
            if (typeof peer.onFrame === 'function') {
              try {
                peer.onFrame(frame);
                try { frame.close?.(); } catch { /* already closed */ }
                return;
              } catch (error) {
                onStatus('VIDEO FRAME SINK FAILED · VIDEO OFF', error?.message);
              }
            }
            renderer.draw(frame);
          },
        });
        entries.push({
          id,
          link,
          renderer,
          encoded: 0,
          droppedForEncoder: 0,
          failed: false,
          lastError: null,
        });
        pendingRenderer = null;
      }

      /** WebCodecs clones each submitted frame internally; retain our source until
       * every peer has been offered it, then release it exactly once. */
      function fanOut(frame, done) {
        try {
          for (const entry of entries) {
            if (closed || entry.failed) continue;
            if (entry.link.queueSize() >= MAX_IN_FLIGHT_ENCODES) {
              entry.droppedForEncoder += 1;
              continue;
            }
            try {
              entry.link.encode(frame);
              entry.encoded += 1;
            } catch (error) {
              entry.failed = true;
              entry.lastError = error?.message || 'encode failed';
            }
          }
        } finally {
          try { frame.close?.(); } catch { /* already closed */ }
          done();
        }
      }

      const capture = await Capture.createVideoCapture({
        onStatus,
        maxInFlight: MAX_IN_FLIGHT_ENCODES,
        now,
        onFrame: (frame, { done }) => fanOut(frame, done),
        onEnded: () => onStatus('CAMERA ENDED · VIDEO OFF', 'The camera track ended; the room is not carrying video.'),
      });

      let starting = null;
      function start() {
        if (closed) return Promise.reject(new Error('The video room is closed.'));
        if (!starting) starting = (async () => {
          try {
            await Promise.all(entries.map(entry => entry.link.prepare()));
            if (closed) throw new Error('The video room was closed during track authorization.');
            await capture.start();
            if (closed) throw new Error('The video room was closed during camera startup.');
            onStatus(null, 'VIDEO STARTED · UNVERIFIED');
            return true;
          } catch (error) { stop(); throw error; }
        })();
        return starting;
      }

      function receiveObject(peerId, event) {
        const entry = entries.find(item => item.id === String(peerId));
        if (!entry || closed) return false;
        return entry.link.receiveObject(event);
      }

      function receiveControl(peerId, control) {
        const entry = entries.find(item => item.id === String(peerId));
        if (!entry || closed) return false;
        return entry.link.receiveControl(control);
      }

      function snapshot() {
        const totals = { encoded: 0, droppedForEncoder: 0, failedPeers: 0 };
        const peersView = entries.map(entry => {
          totals.encoded += entry.encoded;
          totals.droppedForEncoder += entry.droppedForEncoder;
          if (entry.failed) totals.failedPeers += 1;
          return Object.freeze({
            id: entry.id,
            failed: entry.failed,
            lastError: entry.lastError,
            encoded: entry.encoded,
            droppedForEncoder: entry.droppedForEncoder,
            session: entry.link.sessionStats(),
            channel: entry.link.channelStats(),
            renderer: entry.renderer.stats(),
          });
        });
        return Object.freeze({
          peerCount: entries.length,
          peerIds: Object.freeze(entries.map(entry => entry.id)),
          membershipEpoch,
          closed,
          totals: Object.freeze(totals),
          capture: capture.stats(),
          peers: Object.freeze(peersView),
        });
      }

      function stop() {
        if (closed) return;
        closed = true;
        try { capture.stop(); } catch { /* already stopped */ }
        for (const entry of entries) {
          try { entry.link.close(); } catch { /* already closed */ }
          try { entry.renderer.close(); } catch { /* already closed */ }
        }
      }

      return Object.freeze({ start, receiveObject, receiveControl, stats: snapshot, stop });
    } catch (error) {
      try { pendingRenderer?.close(); } catch {}
      for (const entry of entries) {
        try { entry.link.close(); } catch {}
        try { entry.renderer.close(); } catch {}
      }
      throw error;
    }
  }

  global.SereinVideoCall = Object.freeze({
    VIDEO_MEDIA_KIND,
    MAX_IN_FLIGHT_ENCODES,
    MAX_ROOM_PEERS,
    availability,
    startVideoCall,
    startGroupVideoCall,
  });
})(typeof window === 'undefined' ? globalThis : window);
