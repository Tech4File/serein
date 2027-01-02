(function (global) {
  'use strict';

  /**
   * Video media channel — the sealed transport wiring for the web video path.
   *
   * `call-video-session.js` owns codecs and the shared gate. This module owns the other
   * half: getting a framed video frame into the existing encrypted media object, and
   * getting it out again, plus the one video-specific control message a call needs.
   *
   *   publish:  framed video bytes
   *               → clear[timestamp(8) | duration(4) | version(1) | framed]
   *               → outbound.encryptEncodedFrame  (two authenticated layers)
   *               → outbound.frameEncodedObjects  (packetize + public track header)
   *               → transport.sendMediaPacket({ trackAlias: 2, groupId: epoch, objectId })
   *
   *   receive:  object event → reassembler → inbound.decryptEncodedFrame
   *               → validate header → session.receive(framed) → shared gate → decoder
   *
   * Two rules are inherited, not reinvented:
   *
   * 1. The canonical frame header lives **inside** the encrypted payload. Nothing about a
   *    frame — not even "this is a keyframe" — is visible to the relay.
   * 2. A delta frame is never decoded before a keyframe; the gate decides that, and this
   *    module never bypasses it.
   *
   * With a live transport (`requestTrack` present) the channel first asks the relay to
   * authorize one publish and one subscribe video track, and publishes nothing before
   * `publish_ok`. Inbound objects must name this call, epoch and the pinned peer device.
   * Real-device interoperability is still unverified.
   */

  /** MOQT track alias for video; audio uses 1 (see `call-audio-session.js`). */
  const VIDEO_TRACK_ALIAS = 2;
  /// The media-kind byte the shared core defines for video; an audio object is never decoded here.
  const MEDIA_KIND_VIDEO = 2;
  /** timestamp(8) | duration(4) | version(1). */
  const CLEAR_HEADER_BYTES = 13;
  const CLEAR_VERSION = 1;
  const MAX_FRAME_DURATION_US = 200_000;
  const MAX_PACKETS_PER_FRAME = 300;
  /** How long one MOQT track answer may take before the attempt is reported as failed. */
  const TRACK_RESPONSE_TIMEOUT_MS = 15_000;
  /** The relay authorizes a track only after the peer has joined, so refusal #1 is retried. */
  const TRACK_RETRY_WINDOW_MS = 20_000;
  const TRACK_RETRY_INTERVAL_MS = 250;
  /**
   * Reason codes shared with `CallControlKind::KeyframeRequest`. The session reports
   * names, the wire carries numbers, and both spellings are accepted here so the two
   * halves cannot drift apart.
   */
  const REASONS = Object.freeze({
    first_frame: 1, after_failure: 2, periodic_refresh: 3, manual: 4,
    1: 1, 2: 2, 3: 3, 4: 4,
  });

  const AVAILABILITY = Object.freeze({
    available: false,
    label: 'VIDEO UNAVAILABLE — SEALED WIRING ONLY',
    wiring: 'source_only_unverified',
    transport: 'unavailable_no_verified_video_media_transport',
    keyframeRequest: 'signed_control_kind_12_shared_core_validated',
    reason: 'Frames can be sealed, packetized, reassembled and gated in tests, but no real transport, capture or renderer has run.',
  });

  function availability() {
    return Object.freeze({
      ...AVAILABILITY,
      capabilities: Object.freeze({
        video_media_transport: 'sealed_media_object_wiring_source_only_unverified',
        video_keyframe_request:
          'signed_control_kind_12_validated_at_every_hop_and_honoured_by_a_local_rekey',
        video_track_authorization:
          'moqt_publish_and_subscribe_authorized_before_camera_or_video_object',
        video_object_attribution:
          'srmo_header_kind_call_epoch_and_pinned_peer_required',
      }),
    });
  }

  function requireFunction(value, name) {
    if (typeof value !== 'function') throw new TypeError(`${name} is required.`);
    return value;
  }

  /**
   * Create the video channel for one call.
   *
   * `core` is the WASM bridge, `seal`/`open` are the call's two-layer media handles from
   * the handshake (the same objects audio uses), `reassembler` is the shared packet
   * reassembler, and `sendControl` signs and sends a keyframe request (kind 12).
   */
  /** uuid text -> its 16 bytes, the form the shared core takes. */
  function uuidBytes(value) {
    const hex = String(value || '').replace(/-/g, '');
    if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw new TypeError('A canonical call and device identifier is required.');
    return Uint8Array.from(hex.match(/../g).map(pair => parseInt(pair, 16)));
  }

  async function createVideoMediaChannel({
    core,
    session,
    profile = 1,
    transport,
    seal,
    open,
    reassembler,
    membershipEpoch,
    callId,
    localDeviceId,
    peerDeviceId,
    trackAlias = VIDEO_TRACK_ALIAS,
    remoteTrackAlias = VIDEO_TRACK_ALIAS,
    sendControl,
    onFrame,
    onStatus = () => {},
    nextObjectId = 1,
    now,
  } = {}) {
    if (![1, 2].includes(profile)) throw new RangeError('A negotiated video profile is required.');
    if (!transport || typeof transport.sendMediaPacket !== 'function')
      throw new TypeError('A media transport is required.');
    // The application always passes the pinned peer and requires live track requests.
    // Injected loopback transports have no request API or relay.
    const live = typeof transport.requestTrack === 'function';
    if (!seal || typeof seal.encryptEncodedFrame !== 'function' || typeof seal.frameEncodedObjects !== 'function')
      throw new TypeError('The outbound media sealer is required.');
    if (!open || typeof open.decryptEncodedFrame !== 'function')
      throw new TypeError('The inbound media opener is required.');
    if (!reassembler || typeof reassembler.push !== 'function')
      throw new TypeError('The shared packet reassembler is required.');
    if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1)
      throw new RangeError('A call membership epoch is required.');
    if (!Number.isInteger(trackAlias) || trackAlias < 1 || !Number.isInteger(remoteTrackAlias) || remoteTrackAlias < 1)
      throw new RangeError('Media track aliases must be positive integers.');
    if (live && (typeof peerDeviceId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(peerDeviceId)))
      throw new TypeError('A video media channel requires the peer device whose track it subscribes to.');
    if (peerDeviceId === localDeviceId)
      throw new TypeError('A video media channel cannot subscribe to its own track.');
    if (typeof callId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(callId))
      throw new TypeError('A video media channel requires the call identity its objects must declare.');
    if (!core || typeof core.decodeCallMediaObject !== 'function')
      throw new TypeError('The shared core object-header reader is required to attribute inbound video.');
    if (session !== undefined && (!session || typeof session.receive !== 'function'))
      throw new TypeError('A video session must expose receive().');

    const time = typeof now === 'function' ? now : () => (global.performance?.now?.() ?? Date.now());
    const expectedCallId = uuidBytes(callId), callIdBytes = expectedCallId;
    // The public track header names this endpoint as the sender, exactly as the sealed frame's
    // own route header does, so the relay's cross-check and the peer's attribution agree.
    const localDeviceIdBytes = uuidBytes(localDeviceId);
    const peerDeviceIdBytes = live ? uuidBytes(peerDeviceId) : null;
    function localBytes() { return localDeviceIdBytes; }
    function sameBytes(a, b) {
      if (!a || !b || a.length !== b.length) return false;
      for (let index = 0; index < a.length; index += 1) if (a[index] !== b[index]) return false;
      return true;
    }
    let closed = false;
    const closeWaiters = new Set();
    let objectId = nextObjectId;
    let txTimestamp = 0;
    let sendChain = Promise.resolve();
    const pendingFrames = new Set();
    let sending = true;
    let sendGeneration = 0;
    let lastKeyframeRequestAt = -Infinity;
    let lastCompletedFrameAt = time();
    // Track authorization, mirroring the audio session: the relay only relays objects on a
    // track it authorized for this device, so publishing before `publish_ok` would be dropped
    // without a word. Both directions are requested before a camera is opened.
    let publishStreamId = null;
    let subscribeStreamId = null;
    let publishReady = !live;
    let subscribeReady = !live;
    let prepared = null;
    const responses = new Map();
    /// A track answer that arrived before its request RPC returned, keyed by request stream.
    const earlyTrackEvents = new Map();
    const stats = {
      published: 0,
      publishedKeyframes: 0,
      publishFailures: 0,
      trackRequests: 0,
      trackRetries: 0,
      objectsSeen: 0,
      fragmentsIgnored: 0,
      opened: 0,
      refused: 0,
      keyframeRequestsSent: 0,
      lastKeyframeReason: null,
      demandsHonoured: 0,
      lastDemandReason: null,
      controlsRefused: 0,
    };

    function ensureOpen() {
      if (closed) throw new Error('The video media channel is closed.');
    }
    async function untilClosed(operation) {
      ensureOpen();
      let cancel;
      const cancellation = new Promise((_, reject) => {
        cancel = () => reject(new Error('The video media channel is closed.'));
        closeWaiters.add(cancel);
      });
      try {
        const result = await Promise.race([Promise.resolve().then(() => { ensureOpen(); return operation(); }), cancellation]);
        ensureOpen();
        return result;
      } finally { closeWaiters.delete(cancel); }
    }
    function responseWaiter() {
      let resolve, reject;
      const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
      const timer = global.setTimeout(
        () => reject(new Error('MOQT video track request timed out.')),
        TRACK_RESPONSE_TIMEOUT_MS,
      );
      return { promise: promise.finally(() => global.clearTimeout(timer)), resolve, reject };
    }
    /**
     * Ask the relay to authorize one video track.
     *
     * `publish` names this device and the alias this channel stamps on its own objects;
     * `subscribe` names the peer and lets the relay pick the alias it will deliver under.
     * Nothing local is captured or sealed until both answers are `ok`.
     */
    let nextRequestId = 0;
    async function requestTrack(operation, deviceId, alias) {
      const result = await untilClosed(() => transport.requestTrack({
        request_id: nextRequestId++,
        operation,
        call_id: callId,
        membership_epoch: membershipEpoch,
        track_device_id: deviceId,
        media_kind: 'video',
        ...(alias === null || alias === undefined ? {} : { track_alias: alias }),
      }));
      ensureOpen();
      if (!Number.isSafeInteger(result?.request_stream_id) || result.request_stream_id < 0)
        throw new Error('MOQT video track request did not return a valid stream identifier.');
      const streamId = result.request_stream_id;
      if (responses.has(streamId)) throw new Error('MOQT video response stream is already pending.');
      if (operation === 'publish') publishStreamId = streamId;
      else subscribeStreamId = streamId;
      const waiter = responseWaiter();
      responses.set(streamId, waiter);
      waiter.promise.catch(() => {}).finally(() => {
        if (responses.get(streamId) === waiter) responses.delete(streamId);
      });
      // A fast relay can answer before its own request RPC has even returned.
      const early = earlyTrackEvents.get(streamId);
      if (early) handleTrackEvent(early);
      stats.trackRequests += 1;
      return { streamId, response: waiter.promise };
    }
    /** One `publish_ok` / `subscribe_ok` / `request_error` routed from the page poll loop. */
    function handleTrackEvent(event) {
      if (closed || !live || !event || !['publish_ok', 'subscribe_ok', 'request_error'].includes(event.kind)) return false;
      if (!Number.isSafeInteger(event.stream_id) || event.stream_id < 0) return false;
      const waiter = responses.get(event.stream_id);
      if (!waiter) {
        if (earlyTrackEvents.size < 32) earlyTrackEvents.set(event.stream_id, event);
        return false;
      }
      responses.delete(event.stream_id);
      earlyTrackEvents.delete(event.stream_id);
      if (event.kind === 'request_error') {
        waiter.reject(Object.assign(
          new Error(`MOQT video track request was denied (${event.error_code ?? 'unknown'}): ${event.reason || 'no reason given'}.`),
          { code: event.error_code, reason: event.reason || '' }));
      } else if (event.kind === 'publish_ok' && event.stream_id === publishStreamId) {
        publishReady = true;
        waiter.resolve(event);
      } else if (event.kind === 'subscribe_ok' && event.stream_id === subscribeStreamId
        && Number.isSafeInteger(event.track_alias) && event.track_alias > 0) {
        remoteTrackAlias = event.track_alias;
        subscribeReady = true;
        waiter.resolve(event);
      } else {
        waiter.reject(new Error('MOQT returned a mismatched video track response.'));
      }
      return true;
    }
    /** Retry only the relay's generic authorization refusal while admission races. */
    async function authorizeTrackWithRetry(operation, deviceId, alias) {
      const deadline = Date.now() + TRACK_RETRY_WINDOW_MS;
      let last = null;
      for (;;) {
        try {
          const request = await requestTrack(operation, deviceId, alias);
          await request.response;
          return request;
        } catch (error) {
          last = error;
          // HTTP/3 stream failures and capacity errors are terminal. Only the
          // track-authorization refusal (code 1) can race the peer joining.
          if (closed || error.code !== 1 || Date.now() + TRACK_RETRY_INTERVAL_MS > deadline) break;
          stats.trackRetries += 1;
          onStatus('WAITING FOR VIDEO TRACK AUTHORIZATION · VIDEO OFF',
            'The relay has not authorized this video track yet; setup will retry briefly without opening the camera.');
          await untilClosed(() => new Promise(resolve => global.setTimeout(resolve, TRACK_RETRY_INTERVAL_MS)));
        }
      }
      throw last || new Error('MOQT video track could not be authorized.');
    }
    /**
     * Authorize both directions exactly once. Safe to await repeatedly: the same promise is
     * returned, so a double start cannot open the camera twice or re-request a track.
     */
    function prepare() {
      if (closed) return Promise.reject(new Error('The video media channel is closed.'));
      if (!live) return Promise.resolve(true);
      if (prepared) return prepared;
      prepared = (async () => {
        const [publish, subscribe] = await Promise.all([
          authorizeTrackWithRetry('publish', localDeviceId, trackAlias),
          authorizeTrackWithRetry('subscribe', peerDeviceId, null),
        ]);
        ensureOpen();
        onStatus('VIDEO TRACKS AUTHORIZED · CAMERA NOT OPENED',
          'The relay authorized one encrypted video track in each direction. No camera has been requested yet.');
        return true;
      })();
      return prepared;
    }

    /** Seal one framed video frame and publish it as a media object. */
    function publish(framed, { durationUs = Math.round(1000 * 1000 / 15) } = {}) {
      ensureOpen();
      if (!(framed instanceof Uint8Array) || framed.length < 4)
        throw new TypeError('A published video frame is a framed envelope.');
      if (!Number.isSafeInteger(durationUs) || durationUs < 1 || durationUs > MAX_FRAME_DURATION_US)
        throw new RangeError('A video frame duration is outside the bound.');
      // Capture starts only after authorization, so an unready channel publishes nothing.
      if (!sending || !publishReady || pendingFrames.size >= 2) return Promise.resolve(false);
      const generation = sendGeneration;
      const keyframe = (framed[2] & 1) === 1;
      const timestamp = txTimestamp;
      txTimestamp += durationUs;
      const copy = framed.slice();
      pendingFrames.add(copy);
      sendChain = sendChain.then(async () => {
        let clear, encrypted, packets;
        try {
          if (closed || generation !== sendGeneration) return false;
          clear = new Uint8Array(CLEAR_HEADER_BYTES + copy.length);
          const view = new DataView(clear.buffer);
          view.setBigUint64(0, BigInt(timestamp), false);
          view.setUint32(8, durationUs, false);
          clear[12] = CLEAR_VERSION;
          clear.set(copy, CLEAR_HEADER_BYTES);
          encrypted = seal.encryptEncodedFrame(clear);
          // Same framing path as audio: the ratchet session attaches the public track header the
          // relay authorized, so a video object is never published with a bare fragment.
          packets = await seal.frameEncodedObjects(encrypted, live ? BigInt(objectId) : objectId, {
            callId: callIdBytes, membershipEpoch, senderDeviceId: localBytes(),
          });
          if (!packets.length || packets.length > MAX_PACKETS_PER_FRAME)
            throw new Error('Encrypted video frame packet count is invalid.');
          objectId += packets.length;
          for (const packet of packets) {
            if (closed || generation !== sendGeneration) return false;
            const id = Number(packet.objectId);
            if (!Number.isSafeInteger(id) || id < 1) throw new Error('Invalid video object sequence.');
            const sent = await transport.sendMediaPacket({
              trackAlias, groupId: membershipEpoch, objectId: id, payload: packet.payload,
            });
            if (sent === false) return false;
          }
          stats.published += 1;
          if (keyframe) stats.publishedKeyframes += 1;
          return true;
        } catch (error) {
          stats.publishFailures += 1;
          if (!closed) onStatus('VIDEO TRANSPORT FAILED · VIDEO OFF',
            error instanceof Error ? error.message : 'Encrypted video publication failed.');
          return false;
        } finally {
          copy.fill(0);
          pendingFrames.delete(copy);
          clear?.fill(0);
          encrypted?.fill(0);
          for (const packet of packets || []) packet.payload.fill(0);
        }
      });
      return sendChain;
    }

    /**
     * Take one inbound media object. Returns `true` when it was consumed (including
     * fragments that are still incomplete), `false` when it does not belong to this
     * channel. Frames that fail the gate or the canonical check are counted, not decoded.
     */
    async function receiveObject(event) {
      ensureOpen();
      if (!subscribeReady || !event || event.kind !== 'object') return false;
      if (!Number.isSafeInteger(event.group_id) || event.group_id !== membershipEpoch) return false;
      if (!Number.isSafeInteger(event.object_id) || event.object_id < 0) return false;
      stats.objectsSeen += 1;
      // Attribution comes from the object's own declared track header, never from the MOQT
      // alias: the relay allocates the subscriber alias, so the alias this channel publishes
      // under (`trackAlias`) is not the alias its peer's media arrives on. A video object is
      // recognised by its declared media kind and call identity, which also keeps the peer's
      // audio out of the video pipeline.
      if (!expectedCallId || typeof core?.decodeCallMediaObject !== 'function') {
        stats.refused += 1;
        return false;
      }
      const declared = await core.decodeCallMediaObject(decodeBase64Url(event.payload_b64));
      const packet = declared.fragment;
      try {
        if (closed || declared.mediaKind !== MEDIA_KIND_VIDEO || !sameBytes(declared.callId, expectedCallId)
          || (live && (declared.membershipEpoch !== BigInt(membershipEpoch)
            || !sameBytes(declared.senderDeviceId, peerDeviceIdBytes)))) {
          stats.refused += 1;
          return false;
        }
        const complete = reassembler.push({ objectId: live ? BigInt(event.object_id) : event.object_id, payload: packet });
        if (!complete) {
          stats.fragmentsIgnored += 1;
          if (live && time() - lastCompletedFrameAt > 1500) {
            void requestKeyframe('after_failure').catch(() => {});
          }
          return true;
        }
        lastCompletedFrameAt = time();
        let clear;
        try {
          clear = open.decryptEncodedFrame(complete);
          if (clear.length < CLEAR_HEADER_BYTES + 4) { stats.refused += 1; return true; }
          const view = new DataView(clear.buffer, clear.byteOffset, clear.byteLength);
          const timestamp = view.getBigUint64(0, false);
          const duration = view.getUint32(8, false);
          if (timestamp > BigInt(Number.MAX_SAFE_INTEGER) || duration < 1
            || duration > MAX_FRAME_DURATION_US || clear[12] !== CLEAR_VERSION) {
            stats.refused += 1;
            return true;
          }
          stats.opened += 1;
          const framed = clear.slice(CLEAR_HEADER_BYTES);
          try {
            if (session) session.receive(framed, Number(timestamp));
            else if (typeof onFrame === 'function') onFrame(framed, Number(timestamp));
          } finally {
            framed.fill(0);
          }
          return true;
        } finally {
          complete.fill(0);
          clear?.fill(0);
        }
      } finally {
        packet.fill(0);
      }
    }

    /**
     * Ask the peer for a keyframe. `reason` mirrors the shared gate's demand codes:
     * 1 first frame, 2 after failure, 3 periodic refresh, 4 manual.
     */
    async function requestKeyframe(reason) {
      ensureOpen();
      const code = REASONS[reason];
      if (code === undefined) throw new RangeError('A keyframe reason must be 1..4 or a known reason name.');
      requireFunction(sendControl, 'A signed control sender');
      const at = time();
      if (live && at - lastKeyframeRequestAt < 1000) return false;
      lastKeyframeRequestAt = at;
      stats.keyframeRequestsSent += 1;
      stats.lastKeyframeReason = code;
      await sendControl({ profile, reason: code });
      return true;
    }

    /**
     * Take one verified in-call control addressed to this device.
     *
     * Only a keyframe demand is meaningful to the video channel; anything else is not ours
     * and returns `false` so a caller can keep routing it. A demand is validated here as
     * well as in the dispatcher and the hub: the receiver of a demand is about to spend a
     * keyframe (a whole frame of bandwidth), so it checks the pair itself rather than
     * trusting that three earlier layers agreed.
     */
    function receiveControl(control) {
      ensureOpen();
      if (!control || control.kind !== 'keyframe_request') return false;
      const payload = control.payload;
      // Not `instanceof Uint8Array`: the payload may cross a realm boundary (worker, vm).
      if (live && control.senderDeviceId !== peerDeviceId) {
        stats.controlsRefused += 1;
        return false;
      }
      if (!payload || !ArrayBuffer.isView(payload) || payload.length !== 2) {
        stats.controlsRefused += 1;
        return false;
      }
      const requestedProfile = payload[0];
      const reason = payload[1];
      if (requestedProfile !== profile || !Number.isInteger(reason) || reason < 1 || reason > 4) {
        stats.controlsRefused += 1;
        return false;
      }
      if (!session || typeof session.acceptKeyframeDemand !== 'function') {
        // No local encoder to re-key: count it rather than pretending it was honoured.
        stats.controlsRefused += 1;
        return false;
      }
      session.acceptKeyframeDemand(reason);
      stats.demandsHonoured += 1;
      stats.lastDemandReason = reason;
      return true;
    }

    function snapshot() {
      return Object.freeze({
        ...stats,
        trackAlias,
        remoteTrackAlias,
        membershipEpoch,
        nextObjectId: objectId,
        session: session && typeof session.stats === 'function' ? session.stats() : null,
        at: time(),
      });
    }

    function close() {
      if (closed) return;
      closed = true;
      for (const cancel of closeWaiters) cancel();
      closeWaiters.clear();
      for (const waiter of responses.values()) waiter.reject(new Error('Video media channel closed.'));
      responses.clear();
      earlyTrackEvents.clear();
      for (const frame of pendingFrames) frame.fill(0);
      pendingFrames.clear();
      try { reassembler.close?.(); } catch { /* already closed */ }
    }

    return Object.freeze({
      prepare, handleTrackEvent, publish, receiveObject, requestKeyframe, receiveControl,
      setSending(enabled) {
        if (sending === enabled) return;
        sending = enabled;
        sendGeneration += 1;
        for (const frame of pendingFrames) frame.fill(0);
      },
      stats: snapshot, close,
    });
  }

  function decodeBase64Url(value) {
    if (typeof value !== 'string' || !value) throw new TypeError('A media object payload is required.');
    // 46-byte SRMO header + 900-byte fragment, base64url-encoded.
    if (value.length > Math.ceil(946 * 4 / 3)) throw new RangeError('A media object payload is outside the bound.');
    const binary = global.atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  }

  global.SereinVideoMediaChannel = Object.freeze({
    VIDEO_TRACK_ALIAS, MEDIA_KIND_VIDEO, CLEAR_HEADER_BYTES, CLEAR_VERSION, REASONS, availability, createVideoMediaChannel,
  });
})(typeof window === 'undefined' ? globalThis : window);
