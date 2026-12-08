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
   * Video calls remain unavailable in this build: nothing here has been run against a
   * real transport, and there is no capture or renderer. What it does prove is that the
   * wiring exists and is testable — encode → seal → packetize → reassemble → open → gate
   * → decode, in one function you can call in a test.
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
    transport,
    seal,
    open,
    reassembler,
    membershipEpoch,
    callId,
    localDeviceId,
    trackAlias = VIDEO_TRACK_ALIAS,
    remoteTrackAlias = VIDEO_TRACK_ALIAS,
    sendControl,
    onFrame,
    onStatus = () => {},
    nextObjectId = 1,
    now,
  } = {}) {
    if (!transport || typeof transport.sendMediaPacket !== 'function')
      throw new TypeError('A media transport is required.');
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
    function localBytes() { return localDeviceIdBytes; }
    function sameBytes(a, b) {
      if (!a || !b || a.length !== b.length) return false;
      for (let index = 0; index < a.length; index += 1) if (a[index] !== b[index]) return false;
      return true;
    }
    let closed = false;
    let objectId = nextObjectId;
    let txTimestamp = 0;
    let sendChain = Promise.resolve();
    const stats = {
      published: 0,
      publishedKeyframes: 0,
      publishFailures: 0,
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

    /** Seal one framed video frame and publish it as a media object. */
    function publish(framed, { durationUs = Math.round(1000 * 1000 / 15) } = {}) {
      ensureOpen();
      if (!(framed instanceof Uint8Array) || framed.length < 4)
        throw new TypeError('A published video frame is a framed envelope.');
      if (!Number.isSafeInteger(durationUs) || durationUs < 1 || durationUs > MAX_FRAME_DURATION_US)
        throw new RangeError('A video frame duration is outside the bound.');
      const keyframe = (framed[2] & 1) === 1;
      const timestamp = txTimestamp;
      txTimestamp += durationUs;
      const copy = framed.slice();
      sendChain = sendChain.then(async () => {
        if (closed) { copy.fill(0); return; }
        let clear, encrypted, packets;
        try {
          clear = new Uint8Array(CLEAR_HEADER_BYTES + copy.length);
          const view = new DataView(clear.buffer);
          view.setBigUint64(0, BigInt(timestamp), false);
          view.setUint32(8, durationUs, false);
          clear[12] = CLEAR_VERSION;
          clear.set(copy, CLEAR_HEADER_BYTES);
          encrypted = seal.encryptEncodedFrame(clear);
          // Same framing path as audio: the ratchet session attaches the public track header the
          // relay authorized, so a video object is never published with a bare fragment.
          packets = await seal.frameEncodedObjects(encrypted, objectId, {
            callId: callIdBytes, membershipEpoch, senderDeviceId: localBytes(),
          });
          if (!packets.length || packets.length > MAX_PACKETS_PER_FRAME)
            throw new Error('Encrypted video frame packet count is invalid.');
          objectId += packets.length;
          for (const packet of packets) {
            await transport.sendMediaPacket({
              trackAlias,
              groupId: membershipEpoch,
              objectId: packet.objectId,
              payload: packet.payload,
            });
            packet.payload.fill(0);
          }
          stats.published += 1;
          if (keyframe) stats.publishedKeyframes += 1;
        } catch (error) {
          stats.publishFailures += 1;
          onStatus('VIDEO TRANSPORT FAILED · NOT CONNECTED',
            error instanceof Error ? error.message : 'Encrypted video publication failed.');
        } finally {
          copy.fill(0);
          clear?.fill(0);
          encrypted?.fill(0);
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
      if (!event || event.kind !== 'object') return false;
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
      if (declared.mediaKind !== MEDIA_KIND_VIDEO || !sameBytes(declared.callId, expectedCallId)) {
        stats.refused += 1;
        return false;
      }
      const packet = declared.fragment;
      try {
        const complete = reassembler.push({ objectId: event.object_id, payload: packet });
        if (!complete) { stats.fragmentsIgnored += 1; return true; }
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
            if (session) session.receive(framed);
            else if (typeof onFrame === 'function') onFrame(framed);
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
      stats.keyframeRequestsSent += 1;
      stats.lastKeyframeReason = code;
      await sendControl({ profile: 1, reason: code });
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
      if (!payload || !ArrayBuffer.isView(payload) || payload.length !== 2) {
        stats.controlsRefused += 1;
        return false;
      }
      const profile = payload[0];
      const reason = payload[1];
      if (profile !== 1 || !Number.isInteger(reason) || reason < 1 || reason > 4) {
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
      try { reassembler.close?.(); } catch { /* already closed */ }
    }

    return Object.freeze({
      publish, receiveObject, requestKeyframe, receiveControl, stats: snapshot, close,
    });
  }

  function decodeBase64Url(value) {
    if (typeof value !== 'string' || !value) throw new TypeError('A media object payload is required.');
    if (value.length > 3_000_000) throw new RangeError('A media object payload is outside the bound.');
    const binary = global.atob(value.replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  }

  global.SereinVideoMediaChannel = Object.freeze({
    VIDEO_TRACK_ALIAS, MEDIA_KIND_VIDEO, CLEAR_HEADER_BYTES, CLEAR_VERSION, REASONS, availability, createVideoMediaChannel,
  });
})(typeof window === 'undefined' ? globalThis : window);
