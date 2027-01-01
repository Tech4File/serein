(function (global) {
  'use strict';

  const KEY_SHARE = 1;
  const KEY_CONFIRMATION = 2;
  const CALL_SUITE_LEGACY_V1_AES256GCM_DUAL = 1;
  const CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 = 2;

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

  function createCallHandshakeCoordinator({ core, deviceCrypto, callId, membershipEpoch, envelopeMembershipEpoch = membershipEpoch, relayNonce,
    mediaMode, initiator, localDeviceId, peerDeviceId, mediaProfile, cipherSuite = CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
    localVideoCapabilities = 0, localPlatform = 0, peerPlatform = 0, roomCommitment = null, localSigningKeyPair,
    peerSigningPublicJwk, sendControl }) {
    if (!core || !deviceCrypto || typeof sendControl !== 'function') throw new TypeError('Shared core, device crypto, and QUIC/MOQT control sender are required.');
    if (!Number.isInteger(cipherSuite)
      || (cipherSuite !== CALL_SUITE_LEGACY_V1_AES256GCM_DUAL
        && cipherSuite !== CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305))
      throw new RangeError('Requested call cipher suite is unknown or unsupported in this build.');
    if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1 || !Number.isSafeInteger(envelopeMembershipEpoch) || envelopeMembershipEpoch < 1 || ![1, 2].includes(mediaMode)) throw new RangeError('Call epoch or media mode is invalid.');
    if (!Number.isInteger(mediaProfile) || mediaProfile < 1 || mediaProfile > 65535
      || (mediaMode === 1 && (mediaProfile >>> 8) !== 0))
      throw new TypeError('A negotiated call media profile is required.');
    if (typeof initiator !== 'boolean' || !localSigningKeyPair?.privateKey || !localSigningKeyPair?.publicJwk || !peerSigningPublicJwk)
      throw new TypeError('Endpoint role and pinned local/peer signing identities are required.');
    if (typeof core.callMediaProfiles !== 'function') throw new Error('The shared pair profile selector is required.');
    if (roomCommitment !== null && (!(roomCommitment instanceof Uint8Array) || roomCommitment.length !== 32 || roomCommitment.every(byte => byte === 0)))
      throw new TypeError('Room handshake commitment must be a nonzero 32-byte Uint8Array.');
    if (!Number.isInteger(localVideoCapabilities) || localVideoCapabilities < 0 || localVideoCapabilities > 3
      || (mediaMode === 1 && localVideoCapabilities !== 0)
      || !Number.isInteger(localPlatform) || localPlatform < 0 || localPlatform > 3
      || !Number.isInteger(peerPlatform) || peerPlatform < 0 || peerPlatform > 3)
      throw new RangeError('Call endpoint capabilities are invalid.');
    const call = uuidBytes(callId, 'Call ID'), local = uuidBytes(localDeviceId, 'Local device ID'), peer = uuidBytes(peerDeviceId, 'Peer device ID');
    if (equal(local, peer)) throw new TypeError('Call endpoints must be distinct devices.');
    const nonce = asBytes(relayNonce, 32, 'Relay nonce');
    if (nonce.every(byte => byte === 0)) throw new TypeError('Call relay nonce cannot be zero.');
    const commitment = roomCommitment ? roomCommitment.slice() : null;
    const localSigner = deviceCrypto.signingPublicKeySec1(localSigningKeyPair.publicJwk);
    const peerSigner = deviceCrypto.signingPublicKeySec1(peerSigningPublicJwk);
    const sessions = new Map();
    let ephemeral = null, transcript = null, established = null;
    // The offer's provisional profile is replaced by the pair's signed intersection
    // before the transcript is constructed. A video offer can therefore become audio-only.
    // `mediaProfile` is reassigned only after the peer's signed capability mask is read.
    let localLayer1 = null, localLayer2 = null, peerLayer1 = null, peerLayer2 = null;
    let peerVideoCapabilities = 0;
    let localSignature = null, peerSignature = null;
    let signatureSent = false, confirmationSent = false, mediaReady = false, closed = false;

    function ensureOpen() { if (closed) throw new Error('Call handshake coordinator is closed.'); }
    async function ensureTranscript() {
      if (transcript) return transcript;
      if (!localLayer1 || !localLayer2 || !peerLayer1 || !peerLayer2) throw new Error('Both endpoint key shares are required.');
      transcript = await core.createCallHandshakeTranscript({
        callId: call, membershipEpoch, relayNonce: nonce, mediaProfile, cipherSuite,
        ...(commitment ? { roomCommitment: commitment } : {}),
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
        const context = { kind, callId: call, membershipEpoch: envelopeMembershipEpoch, senderDeviceId: local,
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
      const publicShares = new Uint8Array(localVideoCapabilities ? 65 : 64);
      publicShares.set(localLayer1); publicShares.set(localLayer2, 32);
      if (localVideoCapabilities) publicShares[64] = localVideoCapabilities;
      try { return await sendSetup(KEY_SHARE, 1, publicShares); }
      finally { wipe(publicShares); }
    }
    async function accept(control) {
      ensureOpen();
      try {
        if (!control || control.callId !== callId || control.membershipEpoch !== envelopeMembershipEpoch
          || control.senderDeviceId.toLowerCase() !== peerDeviceId.toLowerCase()
          || control.recipientDeviceId.toLowerCase() !== localDeviceId.toLowerCase())
          throw new Error('Authenticated setup control does not match this endpoint.');
        if (control.kind === 'key_share' && control.phase === 1) {
          if (peerLayer1 || ![64, 65].includes(control.payload.length)) throw new Error('Duplicate or malformed peer public shares.');
          peerVideoCapabilities = control.payload.length === 65 ? control.payload[64] : 0;
          if (control.payload.length === 65 && (peerVideoCapabilities < 1 || peerVideoCapabilities > 3))
            throw new Error('Peer advertised invalid video capabilities.');
          const negotiated = await core.callMediaProfiles({ localPlatform, peerPlatform,
            localVideoCapabilities, peerVideoCapabilities: mediaMode === 2 ? peerVideoCapabilities : 0 });
          if (![1, 2].includes(negotiated.audio) || ![0, 1, 2].includes(negotiated.video)
            || negotiated.packed !== (negotiated.audio | (negotiated.video << 8))
            || (mediaMode === 1 && negotiated.video !== 0)) throw new Error('Invalid negotiated call media profile.');
          peerLayer1 = control.payload.slice(0, 32); peerLayer2 = control.payload.slice(32, 64);
          mediaProfile = negotiated.packed;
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
          if (!commitment) createMediaSessions();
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
      const kinds = (mediaProfile >>> 8) !== 0 ? [1, 2] : [1];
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
      wipe(nonce, call, local, peer, commitment, localSigner, peerSigner, localLayer1, localLayer2,
        peerLayer1, peerLayer2, localSignature, peerSignature);
    }

    return Object.freeze({ begin, accept, mediaSession,
      get establishedHandshake() { return !closed && mediaReady ? established : null; },
      get mediaReady() { return !closed && mediaReady; },
      get cipherSuite() { return cipherSuite; },
      get peerVideoCapabilities() { return peerVideoCapabilities; },
      get audioProfile() { return mediaProfile & 255; },
      get videoProfile() { return mediaProfile >>> 8; }, close });
  }

  global.SereinCallHandshakeCoordinator = Object.freeze({ create: createCallHandshakeCoordinator });
})(globalThis);
