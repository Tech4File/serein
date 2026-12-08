(function (global) {
  'use strict';

  const KEY_SHARE = 1;
  const KEY_CONFIRMATION = 2;

  function asBytes(value, size, name) {
    if (!(value instanceof Uint8Array) || (size != null && value.length !== size))
      throw new TypeError(`${name} must be a Uint8Array${size == null ? '' : ` of ${size} bytes`}.`);
    return value.slice();
  }
  function uuidBytes(value, name) {
    if (typeof value !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value))
      throw new TypeError(`${name} must be a canonical UUID.`);
    return Uint8Array.from(value.replaceAll('-', '').match(/../g), pair => Number.parseInt(pair, 16));
  }
  function equal(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function wipe(...values) { for (const value of values) if (value instanceof Uint8Array) value.fill(0); }

  function createCallHandshakeCoordinator({ core, deviceCrypto, callId, membershipEpoch, relayNonce,
    mediaMode, initiator, localDeviceId, peerDeviceId, mediaProfile, localSigningKeyPair,
    peerSigningPublicJwk, sendControl }) {
    if (!core || !deviceCrypto || typeof sendControl !== 'function') throw new TypeError('Shared core, device crypto, and QUIC/MOQT control sender are required.');
    if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1 || ![1, 2].includes(mediaMode)) throw new RangeError('Call epoch or media mode is invalid.');
    if (!Number.isInteger(mediaProfile) || mediaProfile < 1 || mediaProfile > 65535)
      throw new TypeError('A negotiated call media profile is required.');
    if (typeof initiator !== 'boolean' || !localSigningKeyPair?.privateKey || !localSigningKeyPair?.publicJwk || !peerSigningPublicJwk)
      throw new TypeError('Endpoint role and pinned local/peer signing identities are required.');
    const call = uuidBytes(callId, 'Call ID'), local = uuidBytes(localDeviceId, 'Local device ID'), peer = uuidBytes(peerDeviceId, 'Peer device ID');
    if (equal(local, peer)) throw new TypeError('Call endpoints must be distinct devices.');
    const nonce = asBytes(relayNonce, 32, 'Relay nonce');
    if (nonce.every(byte => byte === 0)) throw new TypeError('Call relay nonce cannot be zero.');
    const localSigner = deviceCrypto.signingPublicKeySec1(localSigningKeyPair.publicJwk);
    const peerSigner = deviceCrypto.signingPublicKeySec1(peerSigningPublicJwk);
    const sessions = new Map();
    let ephemeral = null, transcript = null, established = null;
    let localLayer1 = null, localLayer2 = null, peerLayer1 = null, peerLayer2 = null;
    let localSignature = null, peerSignature = null;
    let signatureSent = false, confirmationSent = false, mediaReady = false, closed = false;

    function ensureOpen() { if (closed) throw new Error('Call handshake coordinator is closed.'); }
    async function ensureTranscript() {
      if (transcript) return transcript;
      if (!localLayer1 || !localLayer2 || !peerLayer1 || !peerLayer2) throw new Error('Both endpoint key shares are required.');
      transcript = await core.createCallHandshakeTranscript({
        callId: call, membershipEpoch, relayNonce: nonce, mediaProfile,
        initiatorDeviceId: initiator ? local : peer,
        initiatorLayer1Public: initiator ? localLayer1 : peerLayer1,
        initiatorLayer2Public: initiator ? localLayer2 : peerLayer2,
        initiatorSigningPublicSec1: initiator ? localSigner : peerSigner,
        responderDeviceId: initiator ? peer : local,
        responderLayer1Public: initiator ? peerLayer1 : localLayer1,
        responderLayer2Public: initiator ? peerLayer2 : localLayer2,
        responderSigningPublicSec1: initiator ? peerSigner : localSigner,
      });
      return transcript;
    }
    async function signControl(kind, body) {
      const controlNonce = global.crypto.getRandomValues(new Uint8Array(32));
      try {
        const context = { kind, callId: call, membershipEpoch, senderDeviceId: local,
          recipientDeviceId: peer, nonce: controlNonce, body };
        const signingBytes = await core.callControlSigningBytes(context);
        let signature;
        try {
          signature = await deviceCrypto.signCallHandshakeTranscript(localSigningKeyPair.privateKey, signingBytes);
          return await core.encodeSignedCallControl({ ...context, signatureDer: signature });
        } finally { wipe(signingBytes, signature); }
      } finally { wipe(controlNonce); }
    }
    async function sendSetup(kind, phase, payload) {
      const body = await core.encodeCallSetupBody({ kind, phase, payload });
      try {
        const wire = await signControl(kind, body);
        await sendControl(wire);
        return wire;
      } finally { wipe(body); }
    }
    async function begin() {
      ensureOpen();
      if (ephemeral) throw new Error('Call setup already started.');
      ephemeral = await core.createCallEphemeralKeys();
      localLayer1 = asBytes(ephemeral.publicKeys.layer1, 32, 'Layer 1 public share');
      localLayer2 = asBytes(ephemeral.publicKeys.layer2, 32, 'Layer 2 public share');
      const publicShares = new Uint8Array(64); publicShares.set(localLayer1); publicShares.set(localLayer2, 32);
      try { return await sendSetup(KEY_SHARE, 1, publicShares); }
      finally { wipe(publicShares); }
    }
    async function accept(control) {
      ensureOpen();
      try {
        if (!control || control.callId !== callId || control.membershipEpoch !== membershipEpoch
          || control.senderDeviceId.toLowerCase() !== peerDeviceId.toLowerCase()
          || control.recipientDeviceId.toLowerCase() !== localDeviceId.toLowerCase())
          throw new Error('Authenticated setup control does not match this endpoint.');
        if (control.kind === 'key_share' && control.phase === 1) {
          if (peerLayer1 || control.payload.length !== 64) throw new Error('Duplicate or malformed peer public shares.');
          peerLayer1 = control.payload.slice(0, 32); peerLayer2 = control.payload.slice(32, 64);
          await ensureTranscript();
          let outboundControl = null;
          if (!signatureSent) {
            const canonical = transcript.canonicalBytes();
            try { localSignature = await deviceCrypto.signCallHandshakeTranscript(localSigningKeyPair.privateKey, canonical); }
            finally { wipe(canonical); }
            const canonicalForHash = transcript.canonicalBytes();
            const hash = new Uint8Array(await global.crypto.subtle.digest('SHA-256', canonicalForHash));
            wipe(canonicalForHash);
            const signaturePayload = new Uint8Array(hash.length + localSignature.length);
            signaturePayload.set(hash); signaturePayload.set(localSignature, hash.length);
            signatureSent = true;
            try { outboundControl = await sendSetup(KEY_SHARE, 2, signaturePayload); }
            finally { wipe(hash, signaturePayload); }
          }
          return Object.freeze({ outboundControl, mediaReady: false });
        }
        if (control.kind === 'key_share' && control.phase === 2) {
          if (!ephemeral || !peerLayer1 || control.payload.length < 40 || control.payload.length > 104)
            throw new Error('Peer transcript signature arrived before both shares.');
          await ensureTranscript();
          const canonical = transcript.canonicalBytes();
          const expectedHash = new Uint8Array(await global.crypto.subtle.digest('SHA-256', canonical));
          wipe(canonical);
          const receivedHash = control.payload.slice(0, 32);
          const transcriptMatches = equal(expectedHash, receivedHash);
          wipe(expectedHash, receivedHash);
          if (!transcriptMatches) throw new Error('Peer signed a different call transcript.');
          if (peerSignature) throw new Error('Duplicate peer transcript signature.');
          peerSignature = control.payload.slice(32);
          if (!localSignature) throw new Error('Local transcript signature is missing.');
          established = ephemeral.establish({ transcript, role: initiator ? 0 : 1,
            localDeviceId: local,
            initiatorSigningPublicSec1: initiator ? localSigner : peerSigner,
            initiatorSignatureDer: initiator ? localSignature : peerSignature,
            responderSigningPublicSec1: initiator ? peerSigner : localSigner,
            responderSignatureDer: initiator ? peerSignature : localSignature,
          });
          const confirmation = established.makeKeyConfirmation();
          try {
            confirmationSent = true;
            const outboundControl = await sendSetup(KEY_CONFIRMATION, 1, confirmation);
            return Object.freeze({ outboundControl, mediaReady: false });
          } finally { wipe(confirmation); }
        }
        if (control.kind === 'key_confirmation' && control.phase === 1) {
          if (!established || !confirmationSent || control.payload.length !== 64) throw new Error('Peer key confirmation arrived before signed setup.');
          if (!established.verifyPeerKeyConfirmation(control.payload)) throw new Error('Peer failed independent two-layer key confirmation.');
          createMediaSessions();
          mediaReady = true;
          return Object.freeze({ outboundControl: null, mediaReady: true });
        }
        throw new Error('Unsupported call setup phase.');
      } catch (error) {
        close();
        throw error;
      }
    }
    function createMediaSessions() {
      const kinds = mediaMode === 1 ? [1] : [1, 2];
      const initiatorId = initiator ? local : peer;
      const responderId = initiator ? peer : local;
      try {
        for (let direction = 0; direction <= 1; direction++) {
          for (const mediaKind of kinds) {
            const senderDeviceId = direction === 0 ? initiatorId : responderId;
            const recipientDeviceId = direction === 0 ? responderId : initiatorId;
            sessions.set(`${direction}/${mediaKind}`, established.createMediaSession({
              senderDeviceId, recipientDeviceId, direction, mediaKind,
            }));
          }
        }
      } catch (error) {
        for (const session of sessions.values()) session.close();
        sessions.clear();
        throw error;
      }
    }
    function mediaSession(direction, mediaKind) {
      ensureOpen();
      if (!mediaReady) throw new Error('Media remains gated until both endpoint confirmations verify.');
      const result = sessions.get(`${direction}/${mediaKind}`);
      if (!result) throw new RangeError('Requested media direction or kind was not negotiated.');
      return result;
    }
    function close() {
      if (closed) return;
      closed = true; mediaReady = false;
      for (const session of sessions.values()) session.close();
      sessions.clear(); established?.close?.(); transcript?.close?.(); ephemeral?.close?.();
      wipe(nonce, call, local, peer, localSigner, peerSigner, localLayer1, localLayer2,
        peerLayer1, peerLayer2, localSignature, peerSignature);
    }

    return Object.freeze({ begin, accept, mediaSession, get mediaReady() { return !closed && mediaReady; }, close });
  }

  global.SereinCallHandshakeCoordinator = Object.freeze({ create: createCallHandshakeCoordinator });
})(globalThis);
