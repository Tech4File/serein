/**
 * Serein reconnect ("rejoin") driver — Web client side.
 *
 * The proof itself (tag generation and constant-time verification) lives in the
 * shared Rust core bundle; this module only drives one bounded reconnect attempt:
 *
 *   1. derive a fresh 32-byte attempt nonce,
 *   2. ask the core for our proof tag from the *outbound* media session,
 *   3. send kind 9 (rejoin_proof) with body [0x52, nonce32, tag32] over the
 *      authenticated call-control channel,
 *   4. wait for the peer's proof and verify it inside the core against the
 *      *inbound* media session for the same call/direction/kind/profile,
 *   5. only when our proof was sent AND the peer's proof verified, tell the shared
 *      call lifecycle to leave `Reconnecting`.
 *
 * Nothing else may transition the call back to Connected. Every failure path
 * resolves to `expired` so the caller can end the call truthfully.
 */
(function (global) {
  'use strict';

  const NONCE_BYTES = 32;
  const TAG_BYTES = 32;
  const BODY_TAG = 0x52;
  const BODY_BYTES = 1 + NONCE_BYTES + TAG_BYTES;
  const DEFAULT_TIMEOUT_MS = 20_000;

  function randomNonce(cryptoProvider) {
    const nonce = cryptoProvider.getRandomValues(new Uint8Array(NONCE_BYTES));
    if (nonce.every(byte => byte === 0)) throw new Error('Secure randomness produced an unusable reconnect nonce.');
    return nonce;
  }

  /**
   * @param {object} options
   * @param {object} options.core           shared-core bridge (rejoinTag/verifyRejoin/encodeRejoinProofBody)
   * @param {object} options.outbound       local media session for our sending direction
   * @param {object} options.inbound        local media session for the peer's sending direction
   * @param {function} options.sendProof    async (body) => void — signs+relays kind 9
   * @param {object} options.lifecycle      shared-core call lifecycle handle
   * @param {function} [options.onVerified] async () => void — restart audio after resume
   * @param {function} [options.onExpired]  async (reason) => void
   * @param {function} [options.onStatus]   (label, detail) => void
   */
  function createCallRejoin(options) {
    const {
      core, outbound, inbound, sendProof, lifecycle,
      timeoutMs = DEFAULT_TIMEOUT_MS,
      cryptoProvider = global.crypto,
      setTimer = global.setTimeout,
      clearTimer = global.clearTimeout,
      onVerified, onExpired, onStatus,
    } = options || {};
    if (!core || typeof core.encodeRejoinProofBody !== 'function')
      throw new TypeError('The shared core rejoin-proof body encoder is required.');
    // The proof itself is computed by the shared core media sessions: our
    // outbound session proves our keys, our inbound session verifies the peer.
    if (!outbound || typeof outbound.rejoinTag !== 'function')
      throw new TypeError('The outbound shared-core media session is required for a reconnect proof.');
    if (!inbound || typeof inbound.verifyRejoin !== 'function')
      throw new TypeError('The inbound shared-core media session is required to verify a peer proof.');
    if (typeof sendProof !== 'function') throw new TypeError('A rejoin proof sender is required.');
    if (!lifecycle || typeof lifecycle.resumeConnected !== 'function')
      throw new TypeError('The shared call lifecycle is required for reconnect resume.');
    if (!cryptoProvider?.getRandomValues) throw new TypeError('Secure randomness is required for reconnect attempts.');

    const state = { phase: 'idle', timer: 0, nonce: null, proofSent: false, peerVerified: false };
    let closed = false;

    function report(label, detail) { try { onStatus?.(label, detail); } catch { /* status is advisory */ } }
    function clearDeadline() { if (state.timer) { clearTimer(state.timer); state.timer = 0; } }

    function wipeLocalProof() {
      state.nonce?.fill(0);
      state.nonce = null;
    }

    async function expire(reason) {
      if (state.phase === 'expired' || state.phase === 'verified' || state.phase === 'cancelled') return false;
      state.phase = 'expired';
      clearDeadline();
      wipeLocalProof();
      report('RECONNECT FAILED', reason);
      try { await onExpired?.(reason); } catch { /* caller owns teardown */ }
      return true;
    }

    async function complete() {
      if (closed || state.phase !== 'awaiting-peer') return false;
      state.phase = 'resuming';
      clearDeadline();
      wipeLocalProof();
      // Peer key proof alone is not media readiness. The caller re-arms its
      // authenticated gates, restarts media, and resumes only after mutual proof.
      try { await onVerified?.(); } catch (error) {
        // Media could not be restored. Cancellation of a superseded attempt must
        // not end the replacement window or overwrite its status.
        if (!closed && state.phase === 'resuming')
          await expire(`audio could not be restored after reconnect: ${error?.message || 'media failure'}`);
        return false;
      }
      if (closed || state.phase !== 'resuming') return false;
      state.phase = 'verified';
      report('RECONNECT VERIFIED · AUDIO PENDING',
        'The peer proved the retained call keys; renewed signed media readiness is still required.');
      return true;
    }

    async function begin() {
      if (closed) throw new Error('Reconnect attempt is closed.');
      if (state.phase !== 'idle') throw new Error('A reconnect attempt is already in progress.');
      state.phase = 'sending-proof';
      state.timer = setTimer(() => { void expire('the peer did not prove possession of the call keys inside the reconnect window'); }, timeoutMs);
      state.nonce = randomNonce(cryptoProvider);
      let tag, body;
      try {
        tag = await outbound.rejoinTag(state.nonce);
        if (closed || state.phase !== 'sending-proof') return false;
        if (tag?.length !== TAG_BYTES) throw new Error('Shared core returned a malformed rejoin proof tag.');
        body = await core.encodeRejoinProofBody({ nonce: state.nonce, tag });
        if (closed || state.phase !== 'sending-proof') return false;
        if (body?.length !== BODY_BYTES + 2 || body[2] !== BODY_TAG)
          throw new Error('Shared core returned a malformed rejoin proof body.');
        report('RECONNECTING · PROVING CALL KEYS',
          'The authenticated transport dropped. This device is proving to the peer that it still holds both call key layers.');
        await sendProof(body);
        if (closed || state.phase !== 'sending-proof') return false;
        state.proofSent = true;
        state.phase = 'awaiting-peer';
        if (state.peerVerified) await complete();
        return !closed && state.phase !== 'expired' && state.phase !== 'cancelled';
      } catch (error) {
        clearDeadline();
        throw error;
      } finally {
        tag?.fill(0);
        body?.fill(0);
        wipeLocalProof();
      }
    }

    /**
     * Accept a verified peer proof (already signature/replay-checked by the call
     * control consumer). `payload` is the 65-byte `[0x52, nonce32, tag32]` body.
     */
    async function acceptPeerProof(payloadValue) {
      if (closed) throw new Error('Reconnect attempt is closed.');
      if (state.phase !== 'awaiting-peer' && state.phase !== 'sending-proof') return false;
      if (state.peerVerified) return false;
      const payload = payloadValue instanceof Uint8Array ? payloadValue : new Uint8Array(payloadValue || []);
      if (payload.length !== BODY_BYTES || payload[0] !== BODY_TAG)
        throw new Error('Peer reconnect proof has an invalid shape.');
      const peerNonce = payload.slice(1, 1 + NONCE_BYTES);
      const peerTag = payload.slice(1 + NONCE_BYTES);
      let matches = false;
      try {
        matches = await inbound.verifyRejoin(peerNonce, peerTag);
      } finally {
        peerNonce.fill(0);
        peerTag.fill(0);
      }
      if (closed || (state.phase !== 'awaiting-peer' && state.phase !== 'sending-proof')) return false;
      if (!matches) {
        await expire('the peer could not prove possession of the same call key layers');
        return false;
      }
      state.peerVerified = true;
      return state.proofSent ? complete() : true;
    }

    function cancel() {
      if (closed) return false;
      clearDeadline();
      wipeLocalProof();
      state.phase = 'cancelled';
      return true;
    }

    function close() { cancel(); closed = true; }

    return Object.freeze({
      begin,
      acceptPeerProof,
      cancel,
      close,
      resume: () => complete(),
      get phase() { return state.phase; },
      get proofSent() { return state.proofSent; },
      get peerVerified() { return state.peerVerified; },
    });
  }

  global.SereinCallRejoin = Object.freeze({ createCallRejoin, DEFAULT_TIMEOUT_MS, BODY_TAG, BODY_BYTES });
})(typeof globalThis !== 'undefined' ? globalThis : this);
