/*
 * SereinCallRoomSession — client-side staged sender-key group call coordinator.
 *
 * Drives the exact shared-core room protocol across 2->3->N (up to 8 devices):
 *   1. Candidate (RekeyShare phase 1): deterministic smallest-joined-device leader
 *      freezes the authorized successor roster + per-sender codec routes.
 *   2. Pairwise room handshakes (KeyShare / KeyConfirmation bound via
 *      `CallHandshakeTranscript::for_room(stage.commitment)`).
 *   3. KeyEnvelope (RekeyShare phase 2): wraps local fresh CSPRNG sender keys per peer.
 *   4. Ready (RekeyShare phase 3): P-256 fixed r||s signature over `ready_signing_bytes`.
 *   5. Commit (RekeyShare phase 4): commits once all roster proofs exist; promotes
 *      senders/receivers to the new epoch and clears old replay state.
 *
 * All raw sender keys and pairwise secrets remain inside the shared WASM core.
 * No call keys, rooms, invitations, or media are persisted.
 */
(function (global) {
  'use strict';

  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const PHASE_CANDIDATE = 1;
  const PHASE_KEY_ENVELOPE = 2;
  const PHASE_READY = 3;
  const PHASE_COMMIT = 4;

  function uuidBytes(value, label = 'UUID') {
    if (typeof value !== 'string' || !UUID_RE.test(value))
      throw new TypeError(`${label} must be a canonical UUID.`);
    return Uint8Array.from(value.replaceAll('-', '').match(/../g), pair => Number.parseInt(pair, 16));
  }

  function uuidFromBytes(bytes) {
    const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function hex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  }

  function sameBytes(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function leaderDeviceId(joinedMembers) {
    return [...joinedMembers]
      .map(member => String(member.deviceId).toLowerCase())
      .sort()[0] || null;
  }

  function chooseAudioProfile(rosterWithPlatforms) {
    // Symmetric rule matching shared core: any iOS endpoint forces PCM16 (2), else Opus (1).
    return rosterWithPlatforms.some(entry => entry.platform === 3) ? 2 : 1;
  }

  function chooseVideoProfile(rosterWithPlatforms, mediaMode) {
    if (mediaMode !== 2) return 0;
    const hasCaps = rosterWithPlatforms.every(entry => Number.isInteger(entry.videoCapabilities));
    if (hasCaps) {
      // Shared H.264 Constrained Baseline AVCC (2) enables mixed Web + Android + iOS rooms.
      if (rosterWithPlatforms.every(entry => (entry.videoCapabilities & 2) !== 0)) return 2;
      if (rosterWithPlatforms.every(entry => entry.platform === 1 && (entry.videoCapabilities & 1) !== 0)) return 1;
      return 0;
    }
    // Without explicit probed capability masks, keep safe legacy defaults: never assume an
    // unprobed browser supports H.264 AVCC.
    if (rosterWithPlatforms.every(entry => entry.platform === 1)) return 1;
    if (rosterWithPlatforms.every(entry => entry.platform === 2 || entry.platform === 3)) return 2;
    return 0;
  }

  function buildCanonicalRoutes(rosterWithPlatforms, mediaMode) {
    const audioProfile = chooseAudioProfile(rosterWithPlatforms);
    const videoProfile = chooseVideoProfile(rosterWithPlatforms, mediaMode);
    const routes = [];
    for (const sender of rosterWithPlatforms) {
      const recipients = rosterWithPlatforms
        .filter(peer => peer.deviceId.toLowerCase() !== sender.deviceId.toLowerCase())
        .map(peer => uuidBytes(peer.deviceId, 'route recipient device ID'));
      if (!recipients.length) continue;
      routes.push({
        senderDeviceId: uuidBytes(sender.deviceId, 'route sender device ID'),
        mediaKind: 1,
        codecProfile: audioProfile,
        recipients,
      });
      if (videoProfile !== 0) {
        routes.push({
          senderDeviceId: uuidBytes(sender.deviceId, 'route sender device ID'),
          mediaKind: 2,
          codecProfile: videoProfile,
          recipients: recipients.map(bytes => bytes.slice()),
        });
      }
    }
    return { audioProfile, videoProfile, routes };
  }

  function createCallRoomSession({
    core,
    deviceCrypto,
    callId,
    localAccountId,
    localDeviceId,
    localSigningKeyPair,
    localPlatform = 1,
    cipherSuite = 2,
    resolvePinnedDevice,
    sendRoomControl,
    sendPairControl,
    onCommitted = () => {},
    onStatus = () => {},
    onError = () => {},
    cryptoProvider = global.crypto,
  }) {
    if (!core?.roomCallAvailable) throw new Error('Updated shared WASM core is required for group room sessions.');
    if (!deviceCrypto || typeof resolvePinnedDevice !== 'function'
      || typeof sendRoomControl !== 'function' || typeof sendPairControl !== 'function')
      throw new TypeError('Room session dependencies are required.');
    if (!Number.isInteger(cipherSuite) || (cipherSuite !== 1 && cipherSuite !== 2))
      throw new RangeError('Room session cipher suite must be 1 or 2.');
    const callBytes = uuidBytes(callId, 'call ID');
    const localDeviceBytes = uuidBytes(localDeviceId, 'local device ID');
    const localId = localDeviceId.toLowerCase();

    let runtime = null;
    let activeTip = null; // { epoch: number, commitment: Uint8Array }
    let activeRoster = [];
    let activeRoutes = [];
    let activeAudioProfile = 1;
    let activeVideoProfile = 0;
    let stage = null;
    let closed = false;
    let localReadySent = false;
    let commitSent = false;
    const reassemblers = new Map();
    const nextObjectIds = new Map();
    const pendingEnvelopes = new Map();
    const pendingReadies = new Map();
    const pendingPairControls = new Map();
    const earlyCandidateQueue = [];

    function requireOpen() { if (closed) throw new Error('Call room session is closed.'); }

    async function ensureRuntime(epoch, commitment) {
      if (runtime) return runtime;
      runtime = await core.createCallRoomRuntime({
        callId: callBytes,
        localDeviceId: localDeviceBytes,
        epoch,
        commitment,
        cipherSuite,
      });
      activeTip = { epoch, commitment: commitment.slice() };
      return runtime;
    }

    function clearStage() {
      if (!stage) return;
      for (const pair of stage.pairs.values()) { try { pair.close(); } catch {} }
      stage.pairs.clear();
      for (const entry of pendingEnvelopes.values()) {
        if (entry instanceof Uint8Array) entry.fill(0);
        else if (entry && entry.sealed) { entry.sealed.fill(0); entry.commitment?.fill(0); }
      }
      pendingEnvelopes.clear();
      for (const entry of pendingReadies.values()) {
        if (entry instanceof Uint8Array) entry.fill(0);
        else if (entry && entry.signatureFixed) { entry.signatureFixed.fill(0); entry.commitment?.fill(0); }
      }
      pendingReadies.clear();
      pendingPairControls.clear();
      localReadySent = false;
      commitSent = false;
      stage = null;
    }

    async function startPairHandshakes(relayNonce) {
      const current = stage;
      if (!current) return;
      for (const member of current.roster) {
        const peerId = member.deviceId.toLowerCase();
        if (peerId === localId) continue;
        const initiator = localId < peerId;
        const audioProfile = current.audioProfile;
        const pairProfiles = await core.callMediaProfiles({
          localPlatform,
          peerPlatform: member.platform || 0,
          localVideoCapabilities: 0,
          peerVideoCapabilities: 0,
        });
        const mediaProfile = audioProfile | 0; // room-pair handshake only wraps sender keys
        const coordinator = global.SereinCallHandshakeCoordinator.create({
          core,
          deviceCrypto,
          callId,
          // Inner transcript binds targetEpoch + roomCommitment; outer SignedCallControl
          // envelope carries predecessorEpoch because call_hub routes on active call.epoch.
          membershipEpoch: current.targetEpoch,
          envelopeMembershipEpoch: current.predecessorEpoch,
          relayNonce,
          mediaMode: 1,
          mediaProfile: mediaProfile || pairProfiles.audio,
          cipherSuite,
          localVideoCapabilities: 0,
          localPlatform,
          peerPlatform: member.platform || 0,
          roomCommitment: current.commitment,
          initiator,
          localDeviceId,
          peerDeviceId: member.deviceId,
          localSigningKeyPair,
          peerSigningPublicJwk: member.signingPublicJwk,
          sendControl: wire => sendPairControl(member.deviceId, wire),
        });
        current.pairs.set(peerId, coordinator);
        await coordinator.begin();
        const buffered = pendingPairControls.get(peerId) || [];
        pendingPairControls.delete(peerId);
        for (const item of buffered) await acceptPairControl(item);
      }
    }

    async function maybeSendKeyEnvelope(peerId) {
      const current = stage;
      if (!current || !runtime || current.sentTo.has(peerId)) return;
      const pair = current.pairs.get(peerId);
      const established = pair?.establishedHandshake;
      if (!established) return;
      const nonce1 = cryptoProvider.getRandomValues(new Uint8Array(12));
      const nonce2 = cryptoProvider.getRandomValues(new Uint8Array(12));
      let sealed, body;
      try {
        sealed = runtime.wrapFor({
          peerDeviceId: uuidBytes(peerId, 'peer device ID'),
          pair: established,
          nonce1,
          nonce2,
        });
        body = await core.encodeRoomKeyEnvelope({
          targetEpoch: current.targetEpoch,
          commitment: current.commitment,
          senderDeviceId: localDeviceBytes,
          sealedEnvelope: sealed,
        });
        current.sentTo.add(peerId);
        await sendRoomControl({
          callId,
          membershipEpoch: current.predecessorEpoch,
          recipientDeviceId: peerId,
          body,
        });
      } finally {
        nonce1.fill(0); nonce2.fill(0); sealed?.fill(0); body?.fill(0);
      }
    }

    async function maybeInstallPendingEnvelope(peerId) {
      const current = stage;
      if (!current || !runtime || current.installedFrom.has(peerId)) return;
      const pending = pendingEnvelopes.get(peerId);
      const pair = current.pairs.get(peerId);
      const established = pair?.establishedHandshake;
      if (!(pending instanceof Uint8Array) || !established) return;
      pendingEnvelopes.delete(peerId);
      try {
        runtime.installFrom({
          peerDeviceId: uuidBytes(peerId, 'peer device ID'),
          pair: established,
          envelope: pending,
        });
        current.installedFrom.add(peerId);
      } finally {
        pending.fill(0);
      }
    }

    async function maybeSendReady() {
      const current = stage;
      if (!current || !runtime || localReadySent) return;
      const expectedPeers = current.roster.length - 1;
      if (current.sentTo.size < expectedPeers || current.installedFrom.size < expectedPeers) return;
      localReadySent = true;
      const signingBytes = runtime.readySigningBytes();
      let der, fixed, body;
      try {
        der = await deviceCrypto.signCallHandshakeTranscript(localSigningKeyPair.privateKey, signingBytes);
        fixed = await core.roomP256FixedSignature(der);
        current.readies.set(localId, fixed.slice());
        body = await core.encodeRoomReady({
          targetEpoch: current.targetEpoch,
          commitment: current.commitment,
          signatureFixed: fixed,
        });
        for (const member of current.roster) {
          const peerId = member.deviceId.toLowerCase();
          if (peerId === localId) continue;
          await sendRoomControl({
            callId,
            membershipEpoch: current.predecessorEpoch,
            recipientDeviceId: peerId,
            body,
          });
        }
        await maybeCommit();
      } finally {
        signingBytes.fill(0); der?.fill(0); fixed?.fill(0); body?.fill(0);
      }
    }

    async function applyPendingReadies() {
      const current = stage;
      if (!current) return;
      for (const [peerId, entry] of pendingReadies.entries()) {
        if (entry instanceof Uint8Array) {
          current.readies.set(peerId, entry);
        } else if (entry && entry.signatureFixed) {
          if (entry.envelopeEpoch === current.predecessorEpoch
            && entry.targetEpoch === current.targetEpoch
            && sameBytes(entry.commitment, current.commitment)) {
            entry.commitment.fill(0);
            current.readies.set(peerId, entry.signatureFixed);
          } else {
            entry.signatureFixed.fill(0);
            entry.commitment.fill(0);
          }
        }
      }
      pendingReadies.clear();
      await maybeCommit();
    }

    function buildProofList(current) {
      return current.roster.map(member => ({
        deviceId: uuidBytes(member.deviceId, 'proof device ID'),
        signatureFixed: current.readies.get(member.deviceId.toLowerCase()),
      }));
    }

    async function commitCurrentStage() {
      const current = stage;
      if (!current || !runtime) return false;
      if (current.readies.size !== current.roster.length) return false;
      const proofs = buildProofList(current);
      runtime.commit({
        epoch: current.targetEpoch,
        commitment: current.commitment,
        proofs,
      });
      activeTip = { epoch: current.targetEpoch, commitment: current.commitment.slice() };
      activeRoster = current.roster.map(m => Object.freeze({ ...m }));
      activeRoutes = current.routes.slice();
      activeAudioProfile = current.audioProfile;
      activeVideoProfile = current.videoProfile;
      for (const r of reassemblers.values()) { try { r.close(); } catch {} }
      reassemblers.clear();
      nextObjectIds.clear();
      const snapshot = Object.freeze({
        epoch: activeTip.epoch,
        commitment: activeTip.commitment.slice(),
        roster: activeRoster,
        routes: activeRoutes,
        audioProfile: activeAudioProfile,
        videoProfile: activeVideoProfile,
      });
      clearStage();
      onCommitted(snapshot);
      return true;
    }

    async function maybeCommit() {
      const current = stage;
      if (!current || commitSent || current.readies.size !== current.roster.length) return;
      const leader = leaderDeviceId(current.joinedBefore);
      if (leader !== localId) return;
      commitSent = true;
      const body = await core.encodeRoomCommit({
        predecessorEpoch: current.predecessorEpoch,
        predecessorCommitment: current.predecessorCommitment,
        targetEpoch: current.targetEpoch,
        targetCommitment: current.commitment,
      });
      try {
        for (const member of current.roster) {
          const peerId = member.deviceId.toLowerCase();
          if (peerId === localId) continue;
          await sendRoomControl({
            callId,
            membershipEpoch: current.predecessorEpoch,
            recipientDeviceId: peerId,
            body,
          });
        }
        await commitCurrentStage();
      } finally {
        body.fill(0);
      }
    }

    async function resolveRosterPins(members) {
      const resolved = [];
      for (const member of members) {
        const userId = String(member.userId);
        const deviceId = String(member.deviceId);
        if (deviceId.toLowerCase() === localId) {
          const sec1 = deviceCrypto.signingPublicKeySec1(localSigningKeyPair.publicJwk);
          const fp = new Uint8Array(await global.crypto.subtle.digest('SHA-256', sec1));
          resolved.push({
            userId,
            deviceId,
            accountBytes: uuidBytes(localAccountId, 'local account ID'),
            deviceBytes: localDeviceBytes.slice(),
            signingPublicSec1: sec1,
            signingFingerprint: fp,
            signingPublicJwk: localSigningKeyPair.publicJwk,
            platform: localPlatform,
            ...(Number.isInteger(member.videoCapabilities) ? { videoCapabilities: member.videoCapabilities } : {}),
          });
        } else {
          const pinned = await resolvePinnedDevice(userId, deviceId);
          resolved.push({
            userId,
            deviceId,
            accountBytes: uuidBytes(userId, 'roster account ID'),
            deviceBytes: uuidBytes(deviceId, 'roster device ID'),
            signingPublicSec1: pinned.signingPublicSec1,
            signingFingerprint: pinned.signingFingerprint,
            signingPublicJwk: pinned.signingPublicJwk,
            platform: member.platform || 0,
            ...(Number.isInteger(member.videoCapabilities) ? { videoCapabilities: member.videoCapabilities } : {}),
          });
        }
      }
      return resolved;
    }

    async function stageLocalCandidate({ candidateBody, predecessorEpoch, predecessorCommitment, targetEpoch, rosterResolved, routes, audioProfile, videoProfile, joinedBefore, relayNonce }) {
      const rt = await ensureRuntime(predecessorEpoch, predecessorCommitment);
      const layer1 = cryptoProvider.getRandomValues(new Uint8Array(32));
      const layer2 = cryptoProvider.getRandomValues(new Uint8Array(32));
      try {
        const staged = rt.stage({
          candidateBody,
          pins: rosterResolved.map(m => ({ deviceId: m.deviceBytes, signingPublicSec1: m.signingPublicSec1 })),
          localLayer1: layer1,
          localLayer2: layer2,
        });
        stage = {
          predecessorEpoch,
          predecessorCommitment: predecessorCommitment.slice(),
          targetEpoch: Number(staged.epoch),
          commitment: staged.commitment.slice(),
          roster: rosterResolved,
          routes,
          audioProfile,
          videoProfile,
          joinedBefore,
          relayNonce: relayNonce.slice(),
          pairs: new Map(),
          sentTo: new Set(),
          installedFrom: new Set(),
          readies: new Map(),
        };
        return staged;
      } finally {
        layer1.fill(0); layer2.fill(0);
      }
    }

    async function proposeCandidate({ currentEpoch, joinedMembers, acceptedMembers, mediaMode = 1, relayNonce }) {
      requireOpen();
      if (stage) return false;
      const joinedList = joinedMembers.map(m => ({
        userId: m.userId,
        deviceId: m.deviceId,
        platform: m.platform || 0,
        ...(Number.isInteger(m.videoCapabilities) ? { videoCapabilities: m.videoCapabilities } : {}),
      }));
      if (leaderDeviceId(joinedList) !== localId) return false;
      const allMembers = [...joinedList, ...acceptedMembers.map(m => ({
        userId: m.userId,
        deviceId: m.deviceId,
        platform: m.platform || 0,
        ...(Number.isInteger(m.videoCapabilities) ? { videoCapabilities: m.videoCapabilities } : {}),
      }))];
      const rosterResolved = await resolveRosterPins(allMembers);
      let predecessorCommitment;
      if (activeTip && activeTip.epoch === currentEpoch) {
        predecessorCommitment = activeTip.commitment;
      } else {
        const joinedResolved = await resolveRosterPins(joinedList);
        predecessorCommitment = await core.callRoomBootstrapCommitment({
          callId: callBytes,
          epoch: currentEpoch,
          roster: joinedResolved.map(m => ({
            accountId: m.accountBytes,
            deviceId: m.deviceBytes,
            signingFingerprint: m.signingFingerprint,
          })),
        });
      }
      const targetEpoch = currentEpoch + 1;
      const { audioProfile, videoProfile, routes } = buildCanonicalRoutes(rosterResolved, mediaMode);
      const body = await core.encodeRoomCandidate({
        predecessorEpoch: currentEpoch,
        predecessorCommitment,
        targetEpoch,
        roster: rosterResolved.map(m => ({
          accountId: m.accountBytes,
          deviceId: m.deviceBytes,
          signingFingerprint: m.signingFingerprint,
        })),
        routes,
      });
      try {
        await stageLocalCandidate({
          candidateBody: body,
          predecessorEpoch: currentEpoch,
          predecessorCommitment,
          targetEpoch,
          rosterResolved,
          routes,
          audioProfile,
          videoProfile,
          joinedBefore: joinedList,
          relayNonce,
        });
        onStatus('UPGRADING ROOM · STAGING KEYS', `Preparing encrypted room epoch ${targetEpoch} for ${rosterResolved.length} participants.`);
        for (const member of rosterResolved) {
          const peerId = member.deviceId.toLowerCase();
          if (peerId === localId) continue;
          await sendRoomControl({
            callId,
            membershipEpoch: currentEpoch,
            recipientDeviceId: peerId,
            body,
          });
        }
        await startPairHandshakes(relayNonce);
        return true;
      } finally {
        body.fill(0);
      }
    }

    async function handleRoomControl({ phase, payload, senderDeviceId, membershipEpoch, relayNonce, joinedBefore = [] }) {
      requireOpen();
      const peerId = String(senderDeviceId).toLowerCase();
      if (phase === PHASE_CANDIDATE) {
        const decoded = await core.decodeRoomCandidate(payload);
        if (Number(decoded.predecessorEpoch) !== membershipEpoch)
          throw new Error('Room candidate envelope epoch does not match predecessor epoch.');
        if (stage && stage.targetEpoch === Number(decoded.targetEpoch)) return;
        const members = [];
        for (const entry of decoded.roster) {
          const userId = uuidFromBytes(entry.accountId);
          const deviceId = uuidFromBytes(entry.deviceId);
          const known = joinedBefore.find(m => m.deviceId.toLowerCase() === deviceId.toLowerCase());
          const platform = known?.platform || 0;
          members.push({
            userId,
            deviceId,
            platform,
            ...(Number.isInteger(known?.videoCapabilities) ? { videoCapabilities: known.videoCapabilities } : {}),
          });
        }
        const rosterResolved = await resolveRosterPins(members);
        for (const entry of decoded.roster) {
          const id = uuidFromBytes(entry.deviceId).toLowerCase();
          const local = rosterResolved.find(m => m.deviceId.toLowerCase() === id);
          if (!local || !sameBytes(local.signingFingerprint, entry.signingFingerprint))
            throw new Error('Room candidate signing fingerprint does not match locally pinned identity.');
        }
        const audioRoute = decoded.routes.find(r => r.mediaKind === 1);
        const videoRoute = decoded.routes.find(r => r.mediaKind === 2);
        await stageLocalCandidate({
          candidateBody: payload,
          predecessorEpoch: Number(decoded.predecessorEpoch),
          predecessorCommitment: decoded.predecessorCommitment,
          targetEpoch: Number(decoded.targetEpoch),
          rosterResolved,
          routes: decoded.routes,
          audioProfile: audioRoute ? audioRoute.codecProfile : 1,
          videoProfile: videoRoute ? videoRoute.codecProfile : 0,
          joinedBefore,
          relayNonce,
        });
        // Discard any early envelopes buffered for a different epoch or commitment.
        if (stage) {
          for (const [envPeer, entry] of pendingEnvelopes.entries()) {
            if (entry && typeof entry === 'object' && !(entry instanceof Uint8Array)) {
              if (entry.envelopeEpoch === stage.predecessorEpoch
                && entry.targetEpoch === stage.targetEpoch
                && sameBytes(entry.commitment, stage.commitment)) {
                pendingEnvelopes.set(envPeer, entry.sealed);
              } else {
                entry.sealed.fill(0);
                entry.commitment.fill(0);
                pendingEnvelopes.delete(envPeer);
              }
            }
          }
        }
        await startPairHandshakes(relayNonce);
        await applyPendingReadies();
        return;
      }
      if (phase === PHASE_KEY_ENVELOPE) {
        if (payload.length !== 58 + 177)
          throw new Error('Room key envelope has an invalid wire length.');
        const inspected = await core.decodeRoomKeyEnvelope(payload);
        if (uuidFromBytes(inspected.senderDeviceId).toLowerCase() !== peerId)
          throw new Error('Room key envelope sender mismatch.');
        const sealed = payload.slice(58, 58 + 177);
        if (!stage) {
          if (pendingEnvelopes.size < 8 || pendingEnvelopes.has(peerId)) {
            pendingEnvelopes.set(peerId, {
              envelopeEpoch: membershipEpoch,
              targetEpoch: Number(inspected.targetEpoch),
              commitment: inspected.commitment.slice(),
              sealed,
            });
          } else {
            sealed.fill(0);
          }
          return;
        }
        if (membershipEpoch !== stage.predecessorEpoch
          || Number(inspected.targetEpoch) !== stage.targetEpoch
          || !sameBytes(inspected.commitment, stage.commitment)) {
          sealed.fill(0);
          throw new Error('Room key envelope does not match the staged candidate.');
        }
        pendingEnvelopes.set(peerId, sealed);
        await maybeInstallPendingEnvelope(peerId);
        await maybeSendReady();
        return;
      }
      if (phase === PHASE_READY) {
        const inspected = await core.decodeRoomReady(payload);
        if (!stage) {
          if (pendingReadies.size < 8 || pendingReadies.has(peerId)) {
            pendingReadies.set(peerId, {
              envelopeEpoch: membershipEpoch,
              targetEpoch: Number(inspected.targetEpoch),
              commitment: inspected.commitment.slice(),
              signatureFixed: inspected.signatureFixed.slice(),
            });
          }
          return;
        }
        if (membershipEpoch !== stage.predecessorEpoch)
          throw new Error('Room readiness envelope epoch does not match predecessor epoch.');
        if (Number(inspected.targetEpoch) !== stage.targetEpoch || !sameBytes(inspected.commitment, stage.commitment))
          throw new Error('Room readiness proof does not match the staged candidate.');
        stage.readies.set(peerId, inspected.signatureFixed.slice());
        await maybeCommit();
        return;
      }
      if (phase === PHASE_COMMIT) {
        const inspected = await core.decodeRoomCommit(payload);
        if (!stage) {
          if (activeTip && activeTip.epoch === Number(inspected.targetEpoch)
            && sameBytes(activeTip.commitment, inspected.targetCommitment)) return;
          throw new Error('Room commit arrived without a matching staged candidate.');
        }
        if (Number(inspected.predecessorEpoch) !== stage.predecessorEpoch
          || !sameBytes(inspected.predecessorCommitment, stage.predecessorCommitment)
          || Number(inspected.targetEpoch) !== stage.targetEpoch
          || !sameBytes(inspected.targetCommitment, stage.commitment))
          throw new Error('Room commit does not match the staged candidate.');
        if (membershipEpoch !== stage.predecessorEpoch)
          throw new Error('Room commit envelope epoch does not match predecessor epoch.');
        await commitCurrentStage();
      }
    }

    async function acceptPairControl(control) {
      requireOpen();
      if (!control || String(control.callId).toLowerCase() !== callId.toLowerCase())
        throw new Error('Room pair control does not match this call.');
      const peerId = String(control.senderDeviceId).toLowerCase();
      if (!stage) {
        const list = pendingPairControls.get(peerId) || [];
        if (list.length < 8) { list.push(control); pendingPairControls.set(peerId, list); }
        return false;
      }
      const pair = stage.pairs.get(peerId);
      if (!pair) return false;
      const result = await pair.accept(control);
      if (result.mediaReady) {
        await maybeSendKeyEnvelope(peerId);
        await maybeInstallPendingEnvelope(peerId);
        await maybeSendReady();
      }
      return result.mediaReady;
    }

    async function sealAndSendMedia({ mediaKind, codecProfile, plaintext, trackAlias, sendPacket }) {
      requireOpen();
      if (!runtime || !activeTip) throw new Error('Room media runtime is not active.');
      const { sealedFrame, signingBytes } = runtime.sealForSignature({
        mediaKind,
        codecProfile,
        frame: plaintext,
      });
      let der, signed;
      try {
        der = await deviceCrypto.signCallHandshakeTranscript(localSigningKeyPair.privateKey, signingBytes);
        signed = runtime.attachSignature({ sealedFrame, signatureDer: der });
        const key = `${mediaKind}/${codecProfile}`;
        const firstObjectId = nextObjectIds.get(key) || 1;
        const objects = core.frameRoomEncodedObjects(signed, {
          firstObjectId,
          mediaKind,
          codecProfile,
          callId: callBytes,
          epoch: activeTip.epoch,
          senderDeviceId: localDeviceBytes,
        });
        nextObjectIds.set(key, firstObjectId + objects.length);
        let sent = 0;
        for (const obj of objects) {
          const ok = await sendPacket({
            trackAlias,
            groupId: activeTip.epoch,
            objectId: Number(obj.objectId),
            payload: obj.payload,
          });
          if (ok) sent += 1;
        }
        return sent;
      } finally {
        sealedFrame.fill(0); signingBytes.fill(0); der?.fill(0); signed?.fill(0);
      }
    }

    async function receiveMediaObject({ objectId, payload }) {
      requireOpen();
      if (!runtime || !activeTip) return null;
      const decoded = core.decodeRoomMediaObject(payload);
      if (!sameBytes(decoded.callId, callBytes) || Number(decoded.membershipEpoch) !== activeTip.epoch)
        return null;
      const senderId = uuidFromBytes(decoded.senderDeviceId).toLowerCase();
      if (senderId === localId) return null;
      const key = `${senderId}/${decoded.mediaKind}/${decoded.codecProfile}`;
      let reassembler = reassemblers.get(key);
      if (!reassembler) {
        reassembler = await core.createRoomPacketReassembler();
        reassemblers.set(key, reassembler);
      }
      const complete = reassembler.push({ objectId, payload: decoded.fragment });
      if (!complete) return null;
      const plaintext = runtime.open({
        mediaKind: decoded.mediaKind,
        codecProfile: decoded.codecProfile,
        senderDeviceId: decoded.senderDeviceId,
        frame: complete,
      });
      complete.fill(0);
      return Object.freeze({
        senderDeviceId: senderId,
        mediaKind: decoded.mediaKind,
        codecProfile: decoded.codecProfile,
        plaintext,
      });
    }

    function abortStage() {
      if (stage && runtime) {
        try { runtime.abort({ epoch: stage.targetEpoch, commitment: stage.commitment }); } catch {}
      }
      clearStage();
    }

    function close() {
      if (closed) return;
      closed = true;
      clearStage();
      for (const r of reassemblers.values()) { try { r.close(); } catch {} }
      reassemblers.clear();
      nextObjectIds.clear();
      try { runtime?.close(); } catch {}
      runtime = null;
      activeTip = null;
      activeRoster = [];
      activeRoutes = [];
      callBytes.fill(0);
      localDeviceBytes.fill(0);
      void earlyCandidateQueue.splice(0);
    }

    return Object.freeze({
      proposeCandidate,
      handleRoomControl,
      acceptPairControl,
      sealAndSendMedia,
      receiveMediaObject,
      abortStage,
      close,
      get committed() { return !!activeTip && activeRoster.length >= 2; },
      get epoch() { return activeTip ? activeTip.epoch : 0; },
      get roster() { return activeRoster; },
      get routes() { return activeRoutes; },
      get audioProfile() { return activeAudioProfile; },
      get videoProfile() { return activeVideoProfile; },
      get staging() { return !!stage; },
      get stagedEpoch() { return stage ? stage.targetEpoch : 0; },
    });
  }

  const api = Object.freeze({ create: createCallRoomSession, chooseAudioProfile, chooseVideoProfile, leaderDeviceId });
  global.SereinCallRoomSession = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
