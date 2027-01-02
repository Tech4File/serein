(function (global) {
  'use strict';

  const TRACK_ALIAS = 1;
  const AUDIO_KIND = 1;
  const PCM16_PROFILE = 2;
  const PCM16_SAMPLE_RATE = 16_000;
  const PCM16_FRAME_BYTES = 640;
  const BASE64URL = /^[A-Za-z0-9_-]+$/;
  /// Either endpoint's roster admission can race track setup. Refusals are
  /// retried briefly, without ever bypassing the hub authorization gate.
  const TRACK_RETRY_WINDOW_MS = 6000;
  const TRACK_RETRY_INTERVAL_MS = 150;
  /// Scheduling lead for the first frame of a burst, in seconds of AudioContext time.
  const PLAYOUT_LEAD_SECONDS = 0.025;
  /// How far ahead of the audio clock playout may be scheduled.
  ///
  /// Jitter buffers absorb arrival jitter; they must not absorb arrival *rate*. Re-anchoring only
  /// when the queue is behind (the previous behaviour) means a burst — or a sender whose clock
  /// runs slightly fast — adds latency on every frame and never gives it back, so a call that has
  /// been up for a minute is a call that is a second behind. Capping the lead turns that into a
  /// bounded delay: excess audio is dropped on purpose instead of accumulating forever.
  const PLAYOUT_MAX_LEAD_SECONDS = 0.12;
  /// How many frames in a row may be skipped before the client says so. A single skipped frame is
  /// normal jitter; a run means the receiver is persistently behind and the user should know that
  /// the audio is degraded rather than silently late.
  const PLAYOUT_DROP_NOTICE_RUN = 25;
  // Network stalls must not retain unbounded captured plaintext or build seconds of latency.
  const MAX_PENDING_SEND_FRAMES = 8;

  /**
   * Where one frame should be scheduled, given the audio clock and the playout cursor.
   *
   * Pure on purpose: the whole bounded-lead rule is one decision, and it is tested without an
   * AudioContext. `cursor` is the time the queue had reached; `now` is `context.currentTime`.
   */
  function planPlayout(now, cursor, duration) {
    if (!Number.isFinite(now) || !Number.isFinite(cursor) || !Number.isFinite(duration) || duration <= 0) {
      throw new RangeError('playout needs a finite clock, cursor and frame duration.');
    }
    const earliest = now + PLAYOUT_LEAD_SECONDS;
    const scheduled = Math.max(cursor, earliest);
    if (scheduled > now + PLAYOUT_MAX_LEAD_SECONDS) {
      // The queue is further ahead than the lead allows: restart from the lead. This is the one
      // place latency is given back, and it costs exactly the queued audio it discards.
      return { startAt: earliest, nextCursor: earliest + duration, droppedSeconds: scheduled - earliest };
    }
    return { startAt: scheduled, nextCursor: scheduled + duration, droppedSeconds: 0 };
  }

  function randomSafeId() {
    const bytes = global.crypto.getRandomValues(new Uint32Array(2));
    const value = (bytes[0] & 0x1fffff) * 0x100000000 + bytes[1];
    return Math.max(1, value);
  }

  /**
   * Level of one decoded or captured frame, 0..1 (RMS).
   *
   * This is the only place the app can honestly measure who is talking: the samples are already
   * in hand here, in both directions, and nothing leaves the device. The hub never inspects media,
   * so a "speaker" derived from this is a local hint for tile order only — see
   * docs/CALL_STAGE_LAYOUT_AND_SPEAKER.md.
   */
  function levelOf(samples, length) {
    const count = Number.isSafeInteger(length) ? length : (samples ? samples.length : 0);
    if (!count) return 0;
    let total = 0;
    for (let index = 0; index < count; index += 1) {
      const sample = samples[index];
      if (!Number.isFinite(sample)) continue;
      total += sample * sample;
    }
    const value = Math.sqrt(total / count);
    return value >= 1 ? 1 : value;
  }

  function decodeBase64Url(value) {
    if (typeof value !== 'string' || !value || !BASE64URL.test(value) || value.length % 4 === 1)
      throw new TypeError('MOQT audio packet is not canonical base64url.');
    const binary = global.atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4));
    const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
    let canonical = '';
    for (let offset = 0; offset < bytes.length; offset += 0x8000)
      canonical += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + 0x8000, bytes.length)));
    canonical = global.btoa(canonical).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    if (canonical !== value) { bytes.fill(0); throw new TypeError('MOQT audio packet is not canonical base64url.'); }
    return bytes;
  }

  function createCallAudioSession({ core, transport, handshake, callId, membershipEpoch,
    localDeviceId, peerDeviceId, initiator, audioProfile = 1, onStatus = () => {}, onReady = () => {},
    audioContextFactory = options => new global.AudioContext(options),
    onLocalMediaReady = () => {}, onInboundFrameDecoded = () => {},
    onLevel = null }) {
    if (!core || typeof core.createCallPacketReassembler !== 'function' || !transport
      || typeof transport.requestTrack !== 'function' || typeof transport.sendMediaPacket !== 'function'
      || !handshake || typeof handshake.mediaSession !== 'function'
      || typeof callId !== 'string' || !Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1
      || typeof localDeviceId !== 'string' || typeof peerDeviceId !== 'string' || localDeviceId === peerDeviceId
      || typeof initiator !== 'boolean' || ![1, 2].includes(audioProfile))
      throw new TypeError('Authenticated call audio prerequisites are unavailable.');

    let closed = false;
    let stopping = null;
    const startupWaiters = new Set();
    let started = false;
    let stream = null;
    let context = null;
    let source = null;
    let tap = null;
    let mutedGain = null;
    let encoder = null;
    let decoder = null;
    let reassembler = null;
    let outbound = null;
    let inbound = null;
    let nextObjectId = 1n;
    let txTimestamp = 0;
    let rxTimestamp = 0;
    let playAt = 0;
    let publishStreamId = null;
    let subscribeStreamId = null;
    let publishReady = false;
    let subscribeReady = false;
    // Observed only: the relay allocates the subscriber alias, and attribution uses the
    // object's own declared track header. Kept for diagnostics and for the track-response
    // sanity check below, never for deciding whether an object belongs to this session.
    let remoteTrackAlias = null;
    let firstFrameSent = false;
    let firstFrameReceived = false;
    let pcmOut = null;
    let pcmDownsampleOffset = 0;
    let pcmPlayed = 0;
    let muted = false;
    let readyAnnounced = false;
    let sentStatusAnnounced = false;
    let readyStatusAnnounced = false;
    // Mutual media readiness evidence: a live encoder+decoder pair and frames that
    // really decoded from the peer. `announceActive` alone is only one direction.
    let localMediaReadyAnnounced = false;
    let decodedInboundFrames = 0;
    let connectedAt = null;
    let sendChain = Promise.resolve();
    let pendingSendFrames = 0;
    let captureGeneration = 0;
    let invalidatedBeforeTimestamp = 0;
    const pendingPlaintext = new Set();
    const scheduledPlayback = new Set();
    const responses = new Map();
    /// A track answer that arrived before its request RPC returned, keyed by request stream.
    const earlyTrackEvents = new Map();

    function requireOpen() { if (closed) throw new Error('Call audio session is closed.'); }
    async function duringStartup(operation, releaseLate) {
      requireOpen();
      let onStop;
      const cancellation = new Promise((_, reject) => {
        onStop = () => reject(new Error('Call audio session is closed.'));
        startupWaiters.add(onStop);
      });
      const pending = Promise.resolve().then(() => { requireOpen(); return operation(); }).then(value => {
        if (closed) {
          try { releaseLate?.(value); } catch { /* already closed */ }
          throw new Error('Call audio session is closed.');
        }
        return value;
      });
      try {
        const value = await Promise.race([pending, cancellation]);
        if (closed) {
          try { releaseLate?.(value); } catch { /* already closed */ }
          throw new Error('Call audio session is closed.');
        }
        return value;
      } finally { startupWaiters.delete(onStop); }
    }
    async function settleWithin(operation, milliseconds) {
      let timer;
      try {
        await Promise.race([Promise.resolve().then(operation), new Promise(resolve => {
          timer = global.setTimeout(resolve, milliseconds);
        })]);
      } catch { /* cleanup is best-effort */ }
      finally { global.clearTimeout(timer); }
    }
    // UUID text -> the 16 wire bytes the object header carries. Both are validated UUIDs above.
    function uuidBytes(value) {
      const hex = value.replace(/-/g, '');
      const bytes = new Uint8Array(16);
      for (let index = 0; index < 16; index += 1) bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
      return bytes;
    }
    const callIdBytes = uuidBytes(callId), peerDeviceIdBytes = uuidBytes(peerDeviceId);
    // The object header names this endpoint as the sender: the same 16 bytes the frame's own
    // sealed route header carries, so the relay's cross-check and the peer's attribution agree.
    const localDeviceIdBytes = uuidBytes(localDeviceId);
    function localBytes() { return localDeviceIdBytes; }

    function sameBytes(a, b) {
      if (!a || !b || a.length !== b.length) return false;
      for (let index = 0; index < a.length; index += 1) if (a[index] !== b[index]) return false;
      return true;
    }
    function responseWaiter() {
      let resolve, reject;
      const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
      const timer = global.setTimeout(() => reject(new Error('MOQT audio track request timed out.')), 15000);
      return { promise: promise.finally(() => global.clearTimeout(timer)), resolve, reject };
    }
    async function requestTrack(operation, deviceId, alias) {
      const result = await transport.requestTrack({
        operation,
        request_id: randomSafeId(),
        call_id: callId,
        membership_epoch: membershipEpoch,
        track_device_id: deviceId,
        media_kind: 'audio',
        ...(alias == null ? {} : { track_alias: alias }),
      });
      requireOpen();
      if (!Number.isSafeInteger(result?.request_stream_id) || result.request_stream_id < 0)
        throw new Error('MOQT audio track request did not return a valid stream identifier.');
      const waiter = responseWaiter();
      // The relay can answer a track request before its own request RPC has even returned, and
      // the event poll runs independently of this await. An answer that arrives early is kept
      // here and replayed the moment its stream is known, so a fast server is never a lost answer.
      const early = earlyTrackEvents.get(result.request_stream_id);
      const settle = () => {
        const event = earlyTrackEvents.get(result.request_stream_id);
        if (!event) return;
        earlyTrackEvents.delete(result.request_stream_id);
        handleTrackEvent(event);
      };
      waiter.promise.catch(error => {
        // The relay names why a track request failed; a caller retries or reports that reason,
        // never a generic denial.
        if (typeof onStatus === 'function' && !closed) onStatus('AUDIO TRACK NOT AUTHORIZED · NOT CONNECTED', error.message);
      });
      // The stream identifier must be known before a buffered answer is replayed, because the
      // answer's handler decides which track the response belongs to from exactly these fields.
      if (operation === 'publish') publishStreamId = result.request_stream_id;
      else subscribeStreamId = result.request_stream_id;
      responses.set(result.request_stream_id, waiter);
      waiter.promise.catch(() => {}).finally(() => {
        if (responses.get(result.request_stream_id) === waiter) responses.delete(result.request_stream_id);
      });
      if (early) settle();
      return { streamId: result.request_stream_id, response: waiter.promise };
    }
    function handleTrackEvent(event) {
      if (!event || !['publish_ok', 'subscribe_ok', 'request_error'].includes(event.kind)) return false;
      const waiter = responses.get(event.stream_id);
      if (!waiter) {
        // No waiter yet: hold one early answer per stream instead of dropping it.
        if (earlyTrackEvents.size < 32) earlyTrackEvents.set(event.stream_id, event);
        return false;
      }
      responses.delete(event.stream_id);
      if (event.kind === 'request_error')
        waiter.reject(Object.assign(
          new Error(`MOQT audio track request was denied (${event.error_code ?? 'unknown'}): ${event.reason || 'no reason given'}.`),
          { code: event.error_code, reason: event.reason || '' }));
      else if (event.kind === 'publish_ok' && event.stream_id === publishStreamId) {
        publishReady = true; waiter.resolve(event);
      } else if (event.kind === 'subscribe_ok' && event.stream_id === subscribeStreamId
        && Number.isSafeInteger(event.track_alias) && event.track_alias > 0) {
        // A valid subscription response; the alias itself is informational (see above).
        remoteTrackAlias = event.track_alias; subscribeReady = true; waiter.resolve(event);
      } else waiter.reject(new Error('MOQT returned a mismatched audio track response.'));
      return true;
    }
    function noteLevel(source, rms) {
      if (typeof onLevel !== 'function') return;
      try {
        onLevel({ source: source, rms: rms, atMs: typeof global.performance?.now === 'function' ? global.performance.now() : Date.now() });
      } catch (error) {
        // A layout hint must never be able to break media.
      }
    }

    function noteLocalMediaReady() {
      if (localMediaReadyAnnounced) return;
      localMediaReadyAnnounced = true;
      try { onLocalMediaReady(); } catch { /* the caller reports its own status */ }
    }
    function noteInboundDecoded() {
      decodedInboundFrames += 1;
      // The first decoded frame is the evidence a readiness proof needs; further
      // frames are left to the getter so the UI is not woken 50 times a second.
      if (decodedInboundFrames === 1) {
        try { onInboundFrameDecoded(decodedInboundFrames); } catch { /* ditto */ }
      }
    }
    function announceActive() {
      if (firstFrameSent && firstFrameReceived && publishReady && subscribeReady) {
        if (!readyAnnounced) {
          readyAnnounced = true;
          connectedAt = Date.now();
          try { onReady(); } catch { /* caller owns readiness; audio must still stop explicitly */ }
        }
        if (!readyStatusAnnounced) {
          readyStatusAnnounced = true;
          onStatus('ENCRYPTED AUDIO FLOW DETECTED · PEER PROOF PENDING', 'Audio is encrypted and published, and inbound frames authenticate and decode. This side is ready; the call is shown as Connected only after the peer\'s signed proof that it decoded our audio also arrives.');
        }
      }
      else if (firstFrameSent && !sentStatusAnnounced) {
        sentStatusAnnounced = true;
        onStatus('ENCRYPTED AUDIO SENDING · NOT CONNECTED', 'Microphone audio is encoded and encrypted before QUIC/MOQT publication. Remote media has not yet been confirmed.');
      }
    }
    /** 48 kHz float capture -> 16 kHz little-endian PCM16 -> 640-byte frames. */
    function queuePcmCapture(input) {
      if (!input || !input.length) return;
      // AudioWorklet supplies floats in [-1, 1], not signed 16-bit integers.
      // Carry the 3:1 resampling phase across 128-sample worklet blocks.
      const target = Math.max(0, Math.ceil((input.length - pcmDownsampleOffset) / 3));
      if (target < 1) { pcmDownsampleOffset -= input.length; return; }
      const bytes = new Uint8Array(target * 2);
      let source = pcmDownsampleOffset;
      for (let index = 0; index < target; index += 1, source += 3) {
        // Simple 3-tap box average before 3:1 decimation reduces high-frequency aliasing.
        let sum = 0;
        let taps = 0;
        for (let k = 0; k < 3 && source + k < input.length; k += 1) {
          const s = input[source + k];
          sum += Number.isFinite(s) ? s : 0;
          taps += 1;
        }
        const sample = Math.max(-1, Math.min(1, taps ? sum / taps : 0));
        const value = Math.max(-32768, Math.min(32767, Math.round(sample * 32767)));
        bytes[index * 2] = value & 0xff;
        bytes[index * 2 + 1] = (value >> 8) & 0xff;
      }
      pcmDownsampleOffset = source - input.length;
      const merged = new Uint8Array(pcmOut.length + bytes.length);
      merged.set(pcmOut, 0);
      merged.set(bytes, pcmOut.length);
      let offset = 0;
      while (merged.length - offset >= PCM16_FRAME_BYTES) {
        const frame = merged.slice(offset, offset + PCM16_FRAME_BYTES);
        offset += PCM16_FRAME_BYTES;
        sendPcmFrame(frame);
      }
      pcmOut = merged.slice(offset);
      bytes.fill(0);
      merged.fill(0);
    }
    /**
     * Packetize one sealed frame and attach the public call-track header to every object.
     *
     * The relay authorizes an object by the track header inside its payload, and the far
     * endpoint attributes it the same way, so both steps belong to the shared core. The
     * object id is allocated here once, from a single per-session counter, so a fragmented
     * frame's parts stay contiguous and unique even when a send is skipped.
     */
    async function frameObjects(encrypted) {
      // Framing belongs to the ratchet session that sealed the frame: it holds the media kind,
      // and the header must name the same track the relay authorized for that session.
      if (typeof outbound?.frameEncodedObjects !== 'function')
        throw new Error('This browser build cannot frame call media objects; the shared core is out of date.');
      const firstObjectId = nextObjectId;
      const objects = await outbound.frameEncodedObjects(encrypted, firstObjectId, {
        callId: callIdBytes, membershipEpoch, senderDeviceId: localBytes(),
      });
      if (!objects.length) throw new Error('Encrypted audio frame produced no MOQT objects.');
      nextObjectId += BigInt(objects.length);
      return objects;
    }
    function sendPcmFrame(frame) {
      if (closed || !outbound || pendingSendFrames >= MAX_PENDING_SEND_FRAMES) { frame.fill(0); return; }
      pendingSendFrames += 1;
      pendingPlaintext.add(frame);
      const generation = captureGeneration;
      const duration = Math.round(PCM16_FRAME_BYTES / 2 * 1_000_000 / PCM16_SAMPLE_RATE);
      txTimestamp += duration;
      sendChain = sendChain.then(async () => {
        let clear, encrypted, packets;
        try {
          if (closed || generation !== captureGeneration) return;
          // The shared cross-client audio payload is raw PCM16, not a Web-only header.
          clear = frame.slice(); pendingPlaintext.add(clear);
          encrypted = outbound.encryptEncodedFrame(clear);
          packets = await frameObjects(encrypted);
          if (!packets.length || packets.length > 4) throw new Error('Encrypted PCM frame packet count is invalid.');
          for (const packet of packets) {
            if (closed || generation !== captureGeneration) return;
            if (packet.objectId > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('MOQT audio object sequence exceeded the safe local counter.');
            const sent = await transport.sendMediaPacket({ trackAlias: TRACK_ALIAS, groupId: membershipEpoch,
              objectId: Number(packet.objectId), payload: packet.payload });
            if (sent === false) return; // The browser dropped this frame under backpressure.
            packet.payload.fill(0);
          }
          firstFrameSent = true;
          announceActive();
        } finally {
          frame.fill(0); pendingPlaintext.delete(frame); clear?.fill(0); if (clear) pendingPlaintext.delete(clear); encrypted?.fill(0);
          for (const packet of packets || []) packet.payload.fill(0);
          pendingSendFrames -= 1;
        }
      }).catch(error => { if (!closed) onStatus('AUDIO TRANSPORT FAILED · NOT CONNECTED', error.message || 'Encrypted MOQT audio publication failed.'); });
    }
    // A skipped run is reported once, as a status line, not as an error: the call keeps working
    // and the listener is told the audio is being cut rather than being left to wonder why the
    // peer sounds late.
    let playoutDropRun = 0;
    let playoutDropNoticeAt = 0;
    function notePlayoutDrop(droppedSeconds) {
      if (!(droppedSeconds > 0)) {
        if (playoutDropRun > 0) playoutDropRun = 0;
        return;
      }
      playoutDropRun += 1;
      if (playoutDropRun === PLAYOUT_DROP_NOTICE_RUN) {
        onStatus('AUDIO CATCHING UP · SOME REMOTE AUDIO WAS SKIPPED',
          'Incoming audio arrived faster than it could be played, so a bounded amount was dropped to keep the delay fixed.');
      }
    }
    function playPcm16(bytes) {
      const frames = Math.floor(bytes.length / 2);
      if (frames < 1 || bytes.length > PCM16_FRAME_BYTES * 4) throw new RangeError('Encrypted PCM frame length is outside the audio bound.');
      const samples = new Float32Array(frames);
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      for (let index = 0; index < frames; index += 1) samples[index] = view.getInt16(index * 2, true) / 32768;
      const buffer = context.createBuffer(1, frames, PCM16_SAMPLE_RATE);
      buffer.copyToChannel(samples, 0);
      noteLevel('remote', levelOf(samples, frames));
      samples.fill(0);
      const node = context.createBufferSource();
      node.buffer = buffer;
      node.connect(context.destination);
      const plan = planPlayout(context.currentTime, playAt, buffer.duration);
      playAt = plan.nextCursor;
      notePlayoutDrop(plan.droppedSeconds);
      if (plan.droppedSeconds > 0) {
        // Re-anchoring without cancelling already-scheduled sources would play
        // old and new frames simultaneously rather than shedding the backlog.
        for (const previous of scheduledPlayback) {
          try { previous.stop(); } catch {}
          try { previous.disconnect(); } catch {}
        }
        scheduledPlayback.clear();
      }
      scheduledPlayback.add(node);
      node.onended = () => { scheduledPlayback.delete(node); try { node.disconnect(); } catch {} };
      try { node.start(plan.startAt); } catch (error) { scheduledPlayback.delete(node); throw error; }
      pcmPlayed += 1;
      noteInboundDecoded();
      firstFrameReceived = true;
      announceActive();
    }
    function playAudio(data) {
      const frames = data.numberOfFrames;
      const sampleRate = data.sampleRate;
      if (!Number.isInteger(frames) || frames < 1 || frames > 5760 || sampleRate !== 48000) throw new RangeError('Decoded Opus frame duration is outside the audio bound.');
      const samples = new Float32Array(frames);
      try { data.copyTo(samples, { planeIndex: 0, format: 'f32-planar' }); }
      finally { data.close(); }
      const buffer = context.createBuffer(1, frames, sampleRate);
      buffer.copyToChannel(samples, 0);
      noteLevel('remote', levelOf(samples, frames));
      samples.fill(0);
      const node = context.createBufferSource();
      node.buffer = buffer;
      node.connect(context.destination);
      const plan = planPlayout(context.currentTime, playAt, buffer.duration);
      playAt = plan.nextCursor;
      notePlayoutDrop(plan.droppedSeconds);
      if (plan.droppedSeconds > 0) {
        // Re-anchoring without cancelling already-scheduled sources would play
        // old and new frames simultaneously rather than shedding the backlog.
        for (const previous of scheduledPlayback) {
          try { previous.stop(); } catch {}
          try { previous.disconnect(); } catch {}
        }
        scheduledPlayback.clear();
      }
      scheduledPlayback.add(node);
      node.onended = () => { scheduledPlayback.delete(node); try { node.disconnect(); } catch {} };
      try { node.start(plan.startAt); } catch (error) { scheduledPlayback.delete(node); throw error; }
      noteInboundDecoded();
      firstFrameReceived = true;
      announceActive();
    }
    function queueEncryptedFrame(frame) {
      if (!frame) return;
      if (closed || !outbound || pendingSendFrames >= MAX_PENDING_SEND_FRAMES) { if (typeof frame.close === 'function') frame.close(); return; }
      pendingSendFrames += 1;
      const encoded = new Uint8Array(frame.byteLength);
      const generation = captureGeneration;
      pendingPlaintext.add(encoded);
      let timestamp, duration;
      try {
        frame.copyTo(encoded);
        timestamp = frame.timestamp;
        duration = frame.duration || 20000;
      } catch (error) {
        encoded.fill(0); pendingPlaintext.delete(encoded); pendingSendFrames -= 1; throw error;
      } finally { if (typeof frame.close === 'function') frame.close(); }
      // An encoder may emit pre-mute input after the mute toggle. Its timestamp
      // identifies that older capture even though output arrives later.
      if (timestamp < invalidatedBeforeTimestamp) {
        encoded.fill(0); pendingPlaintext.delete(encoded); pendingSendFrames -= 1; return;
      }
      sendChain = sendChain.then(async () => {
        let clear, encrypted, packets;
        try {
          if (closed || generation !== captureGeneration) return;
          if (!Number.isSafeInteger(timestamp) || timestamp < 0 || !Number.isSafeInteger(duration) || duration < 1 || duration > 120000)
            throw new Error('Opus encoder returned invalid frame timing.');
          // Native decoders consume the raw Opus packet; timing is local metadata.
          clear = encoded.slice(); pendingPlaintext.add(clear);
          encrypted = outbound.encryptEncodedFrame(clear);
          packets = await frameObjects(encrypted);
          if (!packets.length || packets.length > 300) throw new Error('Encrypted audio frame packet count is invalid.');
          for (const packet of packets) {
            if (closed || generation !== captureGeneration) return;
            if (packet.objectId > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('MOQT audio object sequence exceeded the safe local counter.');
            const sent = await transport.sendMediaPacket({ trackAlias: TRACK_ALIAS, groupId: membershipEpoch,
              objectId: Number(packet.objectId), payload: packet.payload });
            if (sent === false) return;
            packet.payload.fill(0);
          }
          firstFrameSent = true;
          announceActive();
        } finally {
          encoded.fill(0); pendingPlaintext.delete(encoded); clear?.fill(0); if (clear) pendingPlaintext.delete(clear); encrypted?.fill(0);
          for (const packet of packets || []) packet.payload.fill(0);
          pendingSendFrames -= 1;
        }
      }).catch(error => { if (!closed) onStatus('AUDIO TRANSPORT FAILED · NOT CONNECTED', error.message || 'Encrypted MOQT audio publication failed.'); });
    }
    /**
     * Handle one delivered media object.
     *
     * Attribution comes from the object's own declared track header, never from the MOQT track
     * alias: the relay allocates the subscriber alias, so the alias the publisher stamped on
     * its datagram is not what arrives here — and the `subscribe_ok` that *would* name it can
     * legitimately arrive after the first objects. Comparing the declared call id, membership
     * epoch, sending device and media kind picks out this call's audio exactly, and refuses
     * anything else (another call, the peer's video, a stale epoch) instead of decoding it.
     */
    async function receiveObject(event) {
      if (!started || closed || (audioProfile !== PCM16_PROFILE && !decoder) || !reassembler || !inbound
        || !event || event.kind !== 'object') return false;
      if (!Number.isSafeInteger(event.object_id) || event.object_id < 0 || !Number.isSafeInteger(event.group_id) || event.group_id < 0)
        throw new TypeError('MOQT audio object identifiers are malformed.');
      if (event.group_id !== membershipEpoch) return false;
      const object = decodeBase64Url(event.payload_b64);
      const declared = await core.decodeCallMediaObject(object);
      if (declared.mediaKind !== AUDIO_KIND || !sameBytes(declared.senderDeviceId, peerDeviceIdBytes)
        || declared.membershipEpoch !== BigInt(membershipEpoch) || !sameBytes(declared.callId, callIdBytes))
        return false;
      const packet = declared.fragment;
      try {
        const complete = reassembler.push({ objectId: BigInt(event.object_id), payload: packet });
        if (!complete) return true;
        let clear;
        try {
          clear = inbound.decryptEncodedFrame(complete);
          if (audioProfile === PCM16_PROFILE) {
            if (clear.length < 2 || clear.length % 2 || clear.length > PCM16_FRAME_BYTES * 4)
              throw new Error('Decrypted PCM audio frame is invalid.');
            playPcm16(clear);
          } else {
            if (clear.length < 1 || clear.length > 1275) throw new Error('Decrypted Opus packet is invalid.');
            const timestamp = rxTimestamp;
            const duration = 20000;
            rxTimestamp += duration;
            decoder.decode(new global.EncodedAudioChunk({ type: 'key', timestamp, duration, data: clear }));
          }
        } finally { complete.fill(0); clear?.fill(0); }
      } finally { packet.fill(0); }
      return true;
    }

    /** Retry only the hub's generic authorization refusal while admission races.
     *  The hub performs the full identity/roster/epoch checks on every attempt. */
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
          if (closed || error.code !== 1 || Date.now() + TRACK_RETRY_INTERVAL_MS > deadline) break;
          onStatus('WAITING FOR AUDIO TRACK AUTHORIZATION · NOT CONNECTED',
            'The hub has not authorized the track yet; setup will retry briefly without sending audio.');
          await new Promise(resolve => global.setTimeout(resolve, TRACK_RETRY_INTERVAL_MS));
        }
      }
      throw last || new Error('MOQT audio track could not be authorized.');
    }

    async function start() {
      requireOpen();
      if (started) return;
      const opusReady = typeof global.AudioEncoder === 'function' && typeof global.AudioDecoder === 'function'
        && typeof global.AudioData === 'function' && typeof global.EncodedAudioChunk === 'function';
      if (!global.isSecureContext || !global.navigator?.mediaDevices?.getUserMedia
        || typeof global.AudioWorkletNode !== 'function'
        || (audioProfile === PCM16_PROFILE ? false : !opusReady))
        throw new Error(audioProfile === PCM16_PROFILE
          ? 'This browser lacks secure-context microphone capture or AudioWorklet support for the PCM profile.'
          : 'This browser lacks secure-context microphone capture, AudioWorklet, or WebCodecs Opus support.');
      if (!handshake.mediaReady) throw new Error('Both endpoint key confirmations must pass before audio starts.');
      started = true;
      onStatus('REQUESTING MICROPHONE · NOT CONNECTED', 'Microphone access is requested only after authenticated endpoint key confirmation.');
      try {
        const trackRole = initiator ? 0 : 1;
        outbound = handshake.mediaSession(trackRole, AUDIO_KIND);
        inbound = handshake.mediaSession(1 - trackRole, AUDIO_KIND);
        const nextReassembler = await duringStartup(() => core.createCallPacketReassembler(), late => late?.close());
        reassembler = nextReassembler;
        // Both operations wait for explicit authorization; no capture before both.
        const publish = await duringStartup(() => authorizeTrackWithRetry('publish', localDeviceId, TRACK_ALIAS));
        requireOpen();
        publishStreamId = publish.streamId;
        await publish.response;
        requireOpen();
        const subscribe = await duringStartup(() => authorizeTrackWithRetry('subscribe', peerDeviceId, null));
        requireOpen();
        subscribeStreamId = subscribe.streamId;
        await subscribe.response;
        requireOpen();
        const nextStream = await duringStartup(
          () => global.navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, sampleRate: 48000 }, video: false }),
          late => { for (const track of late?.getTracks() || []) { try { track.stop(); } catch {} } });
        stream = nextStream;
        context = audioContextFactory({ sampleRate: 48000 });
        if (context.sampleRate !== 48000) throw new Error('This browser cannot provide a 48 kHz audio clock for the selected Opus profile.');
        await duringStartup(() => context.resume());
        requireOpen();
        await duringStartup(() => context.audioWorklet.addModule(new URL('call-audio-worklet.js', global.location.href)));
        requireOpen();
        source = context.createMediaStreamSource(stream);
        tap = new global.AudioWorkletNode(context, 'serein-audio-tap', { numberOfInputs: 1, numberOfOutputs: 1, channelCount: 1, channelCountMode: 'explicit', outputChannelCount: [1] });
        mutedGain = context.createGain(); mutedGain.gain.value = 0;
        source.connect(tap); tap.connect(mutedGain); mutedGain.connect(context.destination);
        if (audioProfile === PCM16_PROFILE) {
          pcmOut = new Uint8Array(0);
          tap.port.onmessage = event => {
            const samples = event.data;
            if (closed) { samples?.fill(0); return; }
            try {
              if (muted) samples?.fill(0);
              noteLevel('local', muted ? 0 : levelOf(samples));
              queuePcmCapture(samples);
            } finally { samples?.fill(0); }
          };
          // No separate encoder/decoder in the PCM profile: framing is the encoder
          // and AudioBufferSource playback is the decoder.
          noteLocalMediaReady();
        } else {
          const support = await duringStartup(() => global.AudioEncoder.isConfigSupported({ codec: 'opus', sampleRate: 48000, numberOfChannels: 1, bitrate: 32000 }));
          requireOpen();
          if (!support?.supported) throw new Error('This browser does not provide the required 48 kHz mono Opus encoder.');
          encoder = new global.AudioEncoder({ output: queueEncryptedFrame, error: error => onStatus('AUDIO ENCODER FAILED · NOT CONNECTED', error.message || 'Opus encoder failed.') });
          encoder.configure(support.config);
          decoder = new global.AudioDecoder({ output: playAudio, error: error => onStatus('AUDIO DECODER FAILED · NOT CONNECTED', error.message || 'Opus decoder failed.') });
          decoder.configure({ codec: 'opus', sampleRate: 48000, numberOfChannels: 1 });
          noteLocalMediaReady();
          tap.port.onmessage = event => {
            const samples = event.data;
            if (closed || !encoder || encoder.encodeQueueSize > 8) { samples?.fill(0); return; }
            if (muted) samples.fill(0);
            noteLevel('local', muted ? 0 : levelOf(samples));
            const audio = new global.AudioData({ format: 'f32', sampleRate: 48000, numberOfFrames: samples.length,
              numberOfChannels: 1, timestamp: txTimestamp, data: samples });
            txTimestamp += Math.round(samples.length * 1_000_000 / 48000);
            samples.fill(0);
            try { encoder.encode(audio); } finally { audio.close(); }
          };
        }
        onStatus('ENCRYPTED AUDIO STARTING · NOT CONNECTED', 'Microphone capture is active; waiting for initial encrypted audio packets. Video starts only after mutual audio readiness when negotiated.');
      } catch (error) {
        await stop();
        throw error;
      }
    }

    /** Mute sends silence frames: peer readiness stays valid and no audio leaks. */
    function setMuted(value) {
      if (closed) throw new Error('Call audio session is closed.');
      const next = !!value;
      if (muted !== next) {
        captureGeneration += 1;
        invalidatedBeforeTimestamp = txTimestamp;
        for (const bytes of pendingPlaintext) bytes.fill(0);
        if (pcmOut) { pcmOut.fill(0); pcmOut = new Uint8Array(0); pcmDownsampleOffset = 0; }
      }
      muted = next;
      return muted;
    }

    async function stop() {
      if (stopping) return stopping;
      if (closed) return;
      closed = true; started = false; captureGeneration += 1;
      for (const reject of startupWaiters) reject();
      startupWaiters.clear();
      for (const bytes of pendingPlaintext) bytes.fill(0);
      pendingPlaintext.clear();
      pcmOut?.fill(0);
      for (const waiter of responses.values()) waiter.reject(new Error('Call audio session closed.'));
      responses.clear();
      try { tap?.port.close(); tap?.disconnect(); } catch {}
      try { source?.disconnect(); mutedGain?.disconnect(); } catch {}
      try { for (const track of stream?.getTracks() || []) { try { track.stop(); } catch {} } } catch {}
      const closingEncoder = encoder, closingContext = context;
      try { decoder?.close(); } catch {}
      try { reassembler?.close(); } catch {}
      for (const node of scheduledPlayback) { try { node.stop(); } catch {} try { node.disconnect(); } catch {} }
      scheduledPlayback.clear();
      stopping = (async () => {
        // Browser codec, transport and AudioContext shutdown can each stall.
        // Stop capture first, then bound them concurrently rather than trapping hang-up.
        await Promise.all([
          (async () => { await settleWithin(() => closingEncoder?.flush(), 1000); try { closingEncoder?.close(); } catch {} })(),
          settleWithin(() => sendChain, 1000),
          settleWithin(() => closingContext?.close(), 1000),
        ]);
        stream = null; context = null; source = null; tap = null; mutedGain = null;
        encoder = null; decoder = null; reassembler = null; outbound = null; inbound = null;
        pcmOut = null; pcmPlayed = 0; muted = false; connectedAt = null;
      })();
      return stopping;
    }

    return Object.freeze({ start, stop, setMuted, handleTrackEvent, receiveObject,
      get started() { return started && !closed; },
      get hasSentAudio() { return firstFrameSent; },
      get hasReceivedAudio() { return firstFrameReceived; },
      get audioProfile() { return audioProfile; },
      get pcmFramesPlayed() { return pcmPlayed; },
      get muted() { return muted; },
      get mediaReady() { return readyAnnounced; },
      /** Local capture/playback evidence for the mutual readiness handshake. */
      get localMediaReady() { return localMediaReadyAnnounced; },
      get decodedInboundFrames() { return decodedInboundFrames; },
      /** The profile this session is really running, as declared to the peer. */
      get mediaProfile() {
        return audioProfile === PCM16_PROFILE
          ? Object.freeze({ profile: PCM16_PROFILE, sampleRate: PCM16_SAMPLE_RATE, frameBytes: PCM16_FRAME_BYTES })
          : Object.freeze({ profile: 1, sampleRate: 48_000, frameBytes: 960 });
      },
      get connectedElapsedMs() { return connectedAt === null ? null : Date.now() - connectedAt; },
    });
  }

  global.SereinCallAudioSession = Object.freeze({
    create: createCallAudioSession,
    planPlayout,
    PLAYOUT_LEAD_SECONDS,
    PLAYOUT_MAX_LEAD_SECONDS,
  });
})(globalThis);
