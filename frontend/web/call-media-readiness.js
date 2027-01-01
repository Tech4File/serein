(function (global) {
  'use strict';

  /**
   * Mutual media readiness driver for one call attempt.
   *
   * The shared Rust core (`media_readiness`) owns the state machine and validates
   * every body; this module only moves the two messages over the already-signed
   * call-control channel and decides when the local media plane has earned the right
   * to send its proof:
   *
   *   1. `begin()` sends our declaration (profile, sample rate, frame size, nonce).
   *   2. The peer's declaration is accepted and must name the same profile.
   *   3. Once the local encoder and decoder are live *and* at least one inbound frame
   *      decoded, we send the proof that echoes the peer's declaration nonce.
   *   4. The peer's proof must echo our nonce and claim at least one decoded frame.
   *
   * Only then does `mutual` become true and `onMutual()` fire. Nothing here invents
   * readiness: every fact comes from the shared core or from the live audio session.
   */
  function createCallMediaReadiness({ core, callId, membershipEpoch, recipientDeviceId, mediaProfile,
    sendBody, onStatus = () => {}, onMutual = () => {}, onError = () => {}, cryptoProvider = global.crypto }) {
    if (!core || typeof core.createMediaReadiness !== 'function')
      throw new TypeError('The shared media-readiness core is unavailable.');
    if (typeof sendBody !== 'function') throw new TypeError('A signed call-control sender is required.');
    if (typeof cryptoProvider?.getRandomValues !== 'function') throw new TypeError('Secure randomness is required.');
    if (!mediaProfile || ![1, 2].includes(mediaProfile.profile)
      || !Number.isSafeInteger(mediaProfile.sampleRate) || !Number.isSafeInteger(mediaProfile.frameBytes))
      throw new TypeError('The negotiated media profile is required.');

    let attempt = null;
    let starting = null;
    let closed = false;
    let peerDeclared = null;
    let pendingPeerControl = null;
    let proofSent = false;
    let proofDelivered = false;
    let mutual = false;
    let decodedFrames = 0;
    let encoderStarted = false;
    let decoderReady = false;

    function localReady() { return encoderStarted && decoderReady; }

    /// The shared core hands back complete v1 setup bodies (`version, phase,
    /// payload`), so they are sent exactly as produced — never re-encoded here.
    async function send(body) {
      if (!(body instanceof Uint8Array) || body.length < 3)
        throw new TypeError('A media-readiness body must be a versioned setup body.');
      try { return await sendBody(body); }
      finally { body.fill(0); }
    }

    async function flushProof() {
      if (closed || !attempt || !peerDeclared || proofSent || !localReady() || decodedFrames < 1) return false;
      const frames = decodedFrames;
      const body = attempt.proofBody(frames);
      // Mark before the await: a proof is single-shot in the core, and a concurrent
      // caller must not try to build a second one.
      proofSent = true;
      await send(body);
      if (closed) return false;
      proofDelivered = true;
      onStatus('PEER READINESS PROOF SENT',
        `Our side decoded ${frames} inbound frame(s) and proved it to the peer over the signed control channel.`);
      return true;
    }

    function checkMutual() {
      if (closed || mutual || !attempt || !proofDelivered || !attempt.mutual) return false;
      mutual = true;
      onStatus('MUTUAL MEDIA READINESS PROVEN',
        'Both endpoints declared the same audio profile and both proved they decoded the other side\'s audio.');
      try { onMutual(Object.freeze({ decodedFrames, peerDecodedFrames: null })); } catch { /* caller reports */ }
      return true;
    }

    async function acceptPeer({ phase, payload }) {
      if (closed) return false;
      if (!attempt) {
        if (pendingPeerControl || phase !== 1) throw new Error('Unexpected or duplicate early media readiness control.');
        pendingPeerControl = { phase, payload: payload.slice() };
        return false;
      }
      attempt.accept(phase, payload);
      if (phase === 1) {
        peerDeclared = true;
        onStatus('PEER READINESS DECLARED', 'The peer declared the same audio profile. Local media evidence decides when our proof is sent.');
      }
      await flushProof();
      checkMutual();
      return true;
    }

    /** Send our declaration. Safe to call twice: the second call is a no-op. */
    async function begin() {
      if (closed) throw new Error('Media readiness attempt is closed.');
      if (attempt) return attempt;
      if (starting) return starting;
      starting = (async () => {
        const nonce = cryptoProvider.getRandomValues(new Uint8Array(32));
        try {
          const created = await core.createMediaReadiness({
            profile: mediaProfile.profile,
            sampleRate: mediaProfile.sampleRate,
            frameBytes: mediaProfile.frameBytes,
            nonce,
          });
          if (closed) { created.close(); throw new Error('Media readiness attempt is closed.'); }
          attempt = created;
          // Media callbacks may arrive while the asynchronous core handle is being
          // created. Replay the observed local state into that handle before a
          // queued peer declaration can cause proofBody() to be requested.
          if (localReady()) attempt.noteLocalReady(encoderStarted, decoderReady);
        } finally { nonce.fill(0); }
        await send(attempt.declareBody());
        if (closed) throw new Error('Media readiness attempt is closed.');
        onStatus('MEDIA READINESS DECLARATION SENT',
          'Declared the audio profile this endpoint is running; waiting for the peer\'s declaration and proof.');
        if (pendingPeerControl) {
          const queued = pendingPeerControl;
          pendingPeerControl = null;
          try { await acceptPeer(queued); } finally { queued.payload.fill(0); }
        }
        return attempt;
      })();
      try { return await starting; } finally { starting = null; }
    }

    /** Local media evidence from the live audio session. */
    function noteLocalMedia({ encoderStarted: encoder, decoderReady: decoder }) {
      if (closed) return false;
      encoderStarted = encoderStarted || !!encoder;
      decoderReady = decoderReady || !!decoder;
      if (!attempt || !localReady()) return false;
      attempt.noteLocalReady(encoderStarted, decoderReady);
      void flushProof().then(checkMutual).catch(error => { if (!closed) onError(error); });
      return true;
    }

    /** One inbound frame really decoded and played. */
    function noteInboundFrameDecoded(count = 1) {
      if (closed) return false;
      if (!Number.isSafeInteger(count) || count < 1) throw new RangeError('Decoded frame count is invalid.');
      decodedFrames = Math.max(decodedFrames, count);
      if (!attempt || !localReady()) return false;
      void flushProof().then(checkMutual).catch(error => { if (!closed) onError(error); });
      return true;
    }

    return Object.freeze({
      begin,
      acceptPeer,
      noteLocalMedia,
      noteInboundFrameDecoded,
      /** Re-check and fire `onMutual()` if every proof is already held. */
      confirm: () => checkMutual(),
      get mutual() { return mutual; },
      get localReady() { return localReady(); },
      get decodedFrames() { return decodedFrames; },
      get proofSent() { return proofSent; },
      get callerDeviceId() { return recipientDeviceId; },
      get membershipEpoch() { return membershipEpoch; },
      get callId() { return callId; },
      close() {
        if (closed) return;
        closed = true;
        pendingPeerControl?.payload.fill(0);
        pendingPeerControl = null;
        try { attempt?.close(); } catch { /* ignore */ }
        attempt = null;
      },
    });
  }

  global.SereinCallMediaReadiness = Object.freeze({ create: createCallMediaReadiness });
})(globalThis);
