(function (global) {
  'use strict';

  const MAX_WIRE_BYTES = 65_536;
  const MAX_REPLAY_GUARDS = 64;
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

  function uuidBytes(value, label) {
    if (typeof value !== 'string' || !UUID_RE.test(value)) throw new TypeError(`${label} must be a canonical UUID.`);
    const hex = value.replaceAll('-', '');
    return Uint8Array.from(hex.match(/../g), pair => Number.parseInt(pair, 16));
  }

  function decodeBase64Url(value) {
    if (typeof value !== 'string' || value.length === 0 || value.length > Math.ceil(MAX_WIRE_BYTES * 4 / 3)
      || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
      throw new TypeError('Call-control event payload is not canonical base64url.');
    }
    const standard = value.replaceAll('-', '+').replaceAll('_', '/');
    const binary = global.atob(standard + '='.repeat((4 - standard.length % 4) % 4));
    const bytes = Uint8Array.from(binary, char => char.charCodeAt(0));
    if (!bytes.length || bytes.length > MAX_WIRE_BYTES) throw new RangeError('Call-control event payload exceeds its wire limit.');
    const canonical = global.btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    if (canonical !== value) throw new TypeError('Call-control event payload is not canonical base64url.');
    return bytes;
  }

  function cacheKey(callId, epoch, peerDeviceId) {
    return `${callId}/${epoch}/${peerDeviceId}`;
  }

  function createCallControlConsumer({ core, localDeviceId, resolvePinnedDevice, onControl, transport }) {
    if (!core || typeof core.createCallControlReplayGuard !== 'function' || typeof core.decodeCallSetupBody !== 'function')
      throw new TypeError('Serein shared-core call-control APIs are required.');
    if (typeof resolvePinnedDevice !== 'function' || typeof onControl !== 'function')
      throw new TypeError('Pinned identity resolver and control callback are required.');
    const localId = uuidBytes(localDeviceId, 'Local device ID');
    const guards = new Map();
    let disposed = false;
    let unsubscribe = null;

    async function consume(event) {
      if (disposed) throw new Error('Call-control consumer is closed.');
      if (!event || event.kind !== 'control' || typeof event.control_payload_b64 !== 'string') return false;
      if (!Number.isSafeInteger(event.membership_epoch) || event.membership_epoch < 1)
        throw new TypeError('Call-control event has an invalid membership epoch.');
      const callId = uuidBytes(event.call_id, 'Call ID');
      const sender = uuidBytes(event.sender_device_id, 'Sender device ID');
      if (sender.every((byte, index) => byte === localId[index])) throw new Error('A call-control event cannot be accepted as a peer message from this device.');
      if (typeof event.sender_user_id !== 'string' || !UUID_RE.test(event.sender_user_id))
        throw new TypeError('Call-control event has no canonical sender account ID.');

      const peer = await resolvePinnedDevice(event.sender_user_id, event.sender_device_id);
      if (!peer || peer.deviceId?.toLowerCase() !== event.sender_device_id.toLowerCase()
        || peer.userId?.toLowerCase() !== event.sender_user_id.toLowerCase()
        || !(peer.signingPublicSec1 instanceof Uint8Array) || peer.signingPublicSec1.length !== 65
        || !(peer.signingFingerprint instanceof Uint8Array) || peer.signingFingerprint.length !== 32
        || peer.trust !== 'pinned') {
        throw new Error('Call-control sender does not match a locally pinned device identity.');
      }

      const key = cacheKey(event.call_id, event.membership_epoch, event.sender_device_id);
      let guardPromise = guards.get(key);
      if (!guardPromise) {
        if (guards.size >= MAX_REPLAY_GUARDS) throw new Error('Call-control replay-guard capacity is exhausted.');
        guardPromise = core.createCallControlReplayGuard({
          callId, membershipEpoch: event.membership_epoch, localDeviceId: localId, peerDeviceId: sender,
        }).then(guard => {
          if (disposed) { guard.close?.(); throw new Error('Call-control consumer was closed during identity lookup.'); }
          return guard;
        });
        guards.set(key, guardPromise);
      }
      let guard;
      try { guard = await guardPromise; }
      catch (error) { if (guards.get(key) === guardPromise) guards.delete(key); throw error; }
      if (disposed || guards.get(key) !== guardPromise) throw new Error('Call-control context expired before verification.');
      const wire = decodeBase64Url(event.control_payload_b64);
      const verified = guard.verifyAndAccept(wire, peer.signingPublicSec1, peer.signingFingerprint);
      if (verified.callId.some((byte, index) => byte !== callId[index])
        || verified.membershipEpoch !== event.membership_epoch
        || verified.senderDeviceId.some((byte, index) => byte !== sender[index])
        || verified.recipientDeviceId.some((byte, index) => byte !== localId[index])) {
        throw new Error('Signed call-control envelope does not match the routed event context.');
      }
      if (!['key_share', 'key_confirmation', 'rekey_share', 'rejoin_proof', 'media_ready', 'keyframe_request'].includes(verified.kind))
        throw new Error('Unexpected call-control kind in setup event.');
      if (verified.kind === 'rekey_share') {
        if (!verified.body || verified.body.length < 2 || verified.body.length > 8192
          || verified.body[0] !== 1 || ![1, 2, 3, 4].includes(verified.body[1]))
          throw new Error('Unsupported room-control version, phase, or size.');
        await onControl(Object.freeze({
          callId: event.call_id,
          membershipEpoch: event.membership_epoch,
          senderUserId: event.sender_user_id,
          senderDeviceId: event.sender_device_id,
          recipientDeviceId: localDeviceId,
          kind: verified.kind,
          phase: verified.body[1],
          payload: verified.body.slice(),
        }));
        return true;
      }
      if (verified.kind === 'media_ready' && (!Number.isInteger(verified.body?.[1])
        || ![1, 2].includes(verified.body[1]) || verified.body.length > 200))
        throw new Error('Media-readiness control has an invalid phase or size.');
      const setup = await core.decodeCallSetupBody({ kind: verified.kind, body: verified.body });
      if (verified.kind === 'key_share' && setup.phase !== 1 && setup.phase !== 2)
        throw new Error('Unsupported call key-share phase.');
      if (verified.kind === 'key_confirmation' && setup.phase !== 1)
        throw new Error('Unsupported call key-confirmation phase.');
      if (verified.kind === 'rejoin_proof'
        && (setup.phase !== 1 || setup.payload.length !== 65 || setup.payload[0] !== 0x52))
        throw new Error('Unsupported reconnect proof shape.');
      // A keyframe demand is two bytes: a profile the shared video plane defines and a
      // reason the receive gate can actually produce. Anything else is refused here so a
      // peer cannot make this device re-key on demand with an arbitrary payload.
      if (verified.kind === 'key_share' && setup.phase === 1
        && (setup.payload.length !== 64 && setup.payload.length !== 65
          || setup.payload.length === 65 && (!setup.payload[64] || (setup.payload[64] & ~3))))
        throw new Error('Unsupported call video capability record.');
      if (verified.kind === 'keyframe_request'
        && (setup.phase !== 1 || setup.payload.length !== 2
          || ![1, 2].includes(setup.payload[0]) || ![1, 2, 3, 4].includes(setup.payload[1])))
        throw new Error('Unsupported keyframe demand shape.');
      const accepted = Object.freeze({
        callId: event.call_id,
        membershipEpoch: event.membership_epoch,
        senderUserId: event.sender_user_id,
        senderDeviceId: event.sender_device_id,
        recipientDeviceId: localDeviceId,
        kind: verified.kind,
        phase: setup.phase,
        payload: setup.payload,
      });
      await onControl(accepted);
      return true;
    }

    if (transport) {
      if (typeof transport.onCallEvent !== 'function') throw new TypeError('Call transport must expose onCallEvent().');
      unsubscribe = transport.onCallEvent(event => {
        consume(event).catch(error => {
          if (!disposed) Promise.resolve(onControl(Object.freeze({ kind: 'rejected', reason: String(error?.message || 'Call control rejected.') }))).catch(() => {});
        });
      });
    }

    function forgetCall(callIdValue) {
      const canonical = String(callIdValue || '').toLowerCase();
      if (!UUID_RE.test(canonical)) throw new TypeError('Call ID must be a canonical UUID.');
      for (const [key, guardPromise] of guards) {
        if (key.startsWith(`${canonical}/`)) {
          Promise.resolve(guardPromise).then(guard => guard.close?.()).catch(() => {});
          guards.delete(key);
        }
      }
    }

    return Object.freeze({
      consume,
      forgetCall,
      close() {
        if (disposed) return Promise.resolve();
        disposed = true;
        if (typeof unsubscribe === 'function') unsubscribe();
        const closing = [...guards.values()].map(guardPromise => Promise.resolve(guardPromise).then(guard => guard.close?.()));
        guards.clear();
        return Promise.allSettled(closing);
      },
    });
  }

  global.SereinCallControlConsumer = Object.freeze({ create: createCallControlConsumer });
})(globalThis);
