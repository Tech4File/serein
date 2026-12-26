(function (global) {
  'use strict';

  const CALL_EVENT_TYPE = 0x3f02;
  const MAX_EVENT_BYTES = 65_536;
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const KIND = Object.freeze({ create_call: 4, accept_call: 5, decline_call: 6, leave_call: 7, end_call: 8, rejoin_proof: 9, add_member: 10, media_ready: 11, keyframe_request: 12 });

  function uuidBytes(value, label) {
    if (typeof value !== 'string' || !UUID_RE.test(value)) throw new TypeError(`${label} must be a canonical UUID.`);
    return Uint8Array.from(value.replaceAll('-', '').match(/../g), part => Number.parseInt(part, 16));
  }

  function base64Url(bytes) {
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + 0x8000, bytes.length)));
    }
    return global.btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  }

  function decodeBase64Url(value, maximum) {
    if (typeof value !== 'string' || !value.length || value.length > Math.ceil(maximum * 4 / 3)
      || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) throw new TypeError('Call event payload is not canonical base64url.');
    const binary = global.atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4));
    if (!binary.length || binary.length > maximum) throw new RangeError('Call event payload exceeds its wire limit.');
    const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
    if (base64Url(bytes) !== value) throw new TypeError('Call event payload is not canonical base64url.');
    return bytes;
  }

  // Every kind the hub can emit. This used to be an inline list that drifted: five
  // kinds the server actually sends (participant_invited, participant_reconnecting,
  // participant_reconnected, seat_taken, security_ended) were dropped here, so a
  // security teardown never reached the client. tests/call-hub-event-kind-parity
  // pins this set to the server's EventKind enum.
  const HUB_EVENT_KINDS = new Set([
    'invite',
    'calling',
    'control',
    'declined',
    'participant_connecting',
    'participant_joined',
    'setup_failed',
    'participant_left',
    'participant_invited',
    'participant_reconnecting',
    'participant_reconnected',
    'seat_taken',
    'invite_withdrawn',
    'call_refused',
    'security_ended',
    'ended',
    'expired',
  ]);

  function decodeHubEvent(event) {
    if (!event || event.kind !== 'control' || event.message_type !== CALL_EVENT_TYPE || typeof event.body_b64 !== 'string') return null;
    const bytes = decodeBase64Url(event.body_b64, MAX_EVENT_BYTES);
    try {
      const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
      if (!value || typeof value !== 'object' || Array.isArray(value)
        || !UUID_RE.test(value.call_id || '') || !UUID_RE.test(value.caller_user_id || '')
        || !UUID_RE.test(value.caller_device_id || '') || !Number.isSafeInteger(value.membership_epoch)
        || value.membership_epoch < 1 || !['audio', 'video'].includes(value.media_mode)
        || !HUB_EVENT_KINDS.has(value.kind)
        || !Array.isArray(value.participants) || value.participants.length < 1 || value.participants.length > 32
        || typeof value.relay_nonce_b64 !== 'string' || value.relay_nonce_b64.length !== 43) {
        throw new TypeError('Authenticated call event has an invalid schema.');
      }
      const participantUsers = new Set();
      for (const participant of value.participants) {
        if (!participant || typeof participant !== 'object' || Array.isArray(participant)
          || !UUID_RE.test(participant.user_id || '')
          || (participant.device_id !== null && !UUID_RE.test(participant.device_id || ''))
          || typeof participant.joined !== 'boolean' || participantUsers.has(participant.user_id)) {
          throw new TypeError('Authenticated call event has an invalid participant roster.');
        }
        participantUsers.add(participant.user_id);
      }
      const relayNonce = decodeBase64Url(value.relay_nonce_b64, 32);
      if (relayNonce.length !== 32) throw new TypeError('Authenticated call event nonce is invalid.');
      relayNonce.fill(0);
      if (value.kind === 'control') {
        if (!UUID_RE.test(value.sender_user_id || '') || !UUID_RE.test(value.sender_device_id || '')
          || typeof value.control_payload_b64 !== 'string') throw new TypeError('Authenticated relayed control event has an invalid schema.');
        const payload = decodeBase64Url(value.control_payload_b64, MAX_EVENT_BYTES);
        payload.fill(0);
      }
      return Object.freeze(value);
    } finally { bytes.fill(0); }
  }

  function createCallSessionControl({ core, deviceCrypto, signingPrivateKey, localDeviceId, transport, cryptoProvider = global.crypto }) {
    if (!core || typeof core.callControlSigningBytes !== 'function' || typeof core.encodeSignedCallControl !== 'function'
      || !deviceCrypto || typeof deviceCrypto.signCallHandshakeTranscript !== 'function'
      || !signingPrivateKey || !transport || typeof transport.sendCallControl !== 'function'
      || !cryptoProvider?.getRandomValues) throw new TypeError('Shared call-control core, device signer, QUIC transport, and secure randomness are required.');
    const localDevice = uuidBytes(localDeviceId, 'Local device ID');
    let closed = false;

    function requireOpen() { if (closed) throw new Error('Call session control is closed.'); }
    async function send(kind, { callId, membershipEpoch = 1, recipientDeviceId, body }) {
      requireOpen();
      if (!Object.hasOwn(KIND, kind)) throw new TypeError('Unsupported call-control operation.');
      const call = uuidBytes(callId, 'Call ID');
      const recipient = uuidBytes(recipientDeviceId, 'Recipient device ID');
      if (recipient.every((byte, index) => byte === localDevice[index])) throw new TypeError('A call-control route must target another device.');
      if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1) throw new RangeError('Call membership epoch is invalid.');
      if (!(body instanceof Uint8Array) || !body.length || body.length > 65_536) throw new TypeError('Call-control body is invalid.');
      const nonce = cryptoProvider.getRandomValues(new Uint8Array(32));
      let signingBytes, signature, wire;
      try {
        const context = { kind, callId: call, membershipEpoch, senderDeviceId: localDevice,
          recipientDeviceId: recipient, nonce, body };
        signingBytes = await core.callControlSigningBytes(context);
        signature = await deviceCrypto.signCallHandshakeTranscript(signingPrivateKey, signingBytes);
        wire = await core.encodeSignedCallControl({ ...context, signatureDer: signature });
        requireOpen();
        await transport.sendCallControl(base64Url(wire));
        return true;
      } finally {
        nonce.fill(0);
        signingBytes?.fill(0);
        signature?.fill(0);
        wire?.fill(0);
        call.fill(0);
        recipient.fill(0);
      }
    }

    async function createOneToOne({ callId = global.crypto.randomUUID(), recipientUserId, recipientDeviceIds, mediaMode }) {
      requireOpen();
      if (![1, 2].includes(mediaMode)) throw new RangeError('Call media mode must be audio or video.');
      const recipientUser = uuidBytes(recipientUserId, 'Recipient account ID');
      if (!Array.isArray(recipientDeviceIds) || !recipientDeviceIds.length || recipientDeviceIds.length > 32) throw new RangeError('No eligible recipient device is available.');
      const targets = [...new Set(recipientDeviceIds.map((id, index) => {
        uuidBytes(id, `Recipient device ${index + 1}`);
        return id.toLowerCase();
      }))].sort();
      if (targets.length !== recipientDeviceIds.length || targets.includes(localDeviceId.toLowerCase())) throw new TypeError('Recipient device list is duplicated or includes this device.');
      const recipientDevice = uuidBytes(targets[0], 'Recipient device ID');
      const call = uuidBytes(callId, 'Call ID');
      const body = new Uint8Array(19);
      body[0] = 1;
      body[1] = mediaMode;
      body[2] = 1;
      body.set(recipientUser, 3);
      try {
        await send('create_call', { callId, recipientDeviceId: targets[0], membershipEpoch: 1, body });
        return callId;
      } finally { recipientUser.fill(0); recipientDevice.fill(0); call.fill(0); body.fill(0); }
    }

    /**
     * Answer an invite, stating what this device can actually carry.
     *
     * Only a client that can run the negotiated video profile should answer a video
     * invitation as requested. An audio-only answer sends intent 2 explicitly; this
     * changes the call mode, not the QUIC/MOQT transport.
     */
    async function answerInvite(event, { video = false } = {}) {
      requireOpen();
      if (!event || event.kind !== 'invite' || !UUID_RE.test(event.call_id || '') || !UUID_RE.test(event.caller_device_id || '')) throw new TypeError('Incoming invite context is invalid.');
      const intent = event.media_mode === 'video' && !video ? 2 : 1;
      return send('accept_call', { callId: event.call_id, membershipEpoch: event.membership_epoch, recipientDeviceId: event.caller_device_id, body: new Uint8Array([intent]) });
    }
    async function declineInvite(event) {
      requireOpen();
      if (!event || event.kind !== 'invite' || !UUID_RE.test(event.call_id || '') || !UUID_RE.test(event.caller_device_id || '')) throw new TypeError('Incoming invite context is invalid.');
      return send('decline_call', { callId: event.call_id, membershipEpoch: event.membership_epoch, recipientDeviceId: event.caller_device_id, body: new Uint8Array([1]) });
    }
    async function endCall({ callId, membershipEpoch = 1, recipientDeviceId }) {
      return send('end_call', { callId, membershipEpoch, recipientDeviceId, body: new Uint8Array([1]) });
    }
    async function leaveCall({ callId, membershipEpoch = 1, recipientDeviceId }) {
      return send('leave_call', { callId, membershipEpoch, recipientDeviceId, body: new Uint8Array([1]) });
    }
    /** Send one mutual media-readiness body (declare or proof) as a signed
     *  control envelope over the authenticated QUIC/MOQT session. */
    async function sendRejoinProof(context) {
      return send('rejoin_proof', context);
    }
    /** Invite one accepted contact into an already established call using the signed AddMember body. */
    async function addMember({ callId, membershipEpoch, targetUserId, recipientDeviceId }) {
      requireOpen();
      const target = uuidBytes(targetUserId, 'Target account ID');
      const body = new Uint8Array(17);
      body[0] = 1;
      body.set(target, 1);
      try {
        return await send('add_member', { callId, membershipEpoch, recipientDeviceId, body });
      } finally { target.fill(0); body.fill(0); }
    }
    /** Send one canonical room-control body (Candidate/KeyEnvelope/Ready/Commit) inside RekeyShare. */
    async function sendRoomControl({ callId, membershipEpoch, recipientDeviceId, body }) {
      requireOpen();
      if (!(body instanceof Uint8Array) || body.length < 2 || body.length > 8192
        || body[0] !== 1 || ![1, 2, 3, 4].includes(body[1]))
        throw new TypeError('A canonical version-1 room-control body is required.');
      return send('rekey_share', { callId, membershipEpoch, recipientDeviceId, body });
    }
    async function sendMediaReadiness({ callId, membershipEpoch = 1, recipientDeviceId, body }) {
      requireOpen();
      if (!(body instanceof Uint8Array) || body.length < 3 || body.length > 200)
        throw new TypeError('A media-readiness body must be a versioned setup body within its bound.');
      return send('media_ready', { callId, membershipEpoch, recipientDeviceId, body });
    }
    /**
     * Ask the peer for one video keyframe. The body is the canonical two bytes
     * `profile | reason`; the shared core validates both on the way out and the hub
     * validates them again before relaying, so a malformed request never reaches a
     * decoder and never wastes a round trip.
     */
    async function requestVideoKeyframe({ callId, membershipEpoch = 1, recipientDeviceId, profile = 1, reason = 1 }) {
      requireOpen();
      if (![1, 2].includes(profile)) throw new RangeError('Unsupported video profile.');
      // The video session reports a reason *name*; the wire carries the number.
      const code = typeof reason === 'string'
        ? ({ first_frame: 1, after_failure: 2, periodic_refresh: 3, manual: 4 })[reason]
        : reason;
      if (![1, 2, 3, 4].includes(code)) throw new RangeError('A keyframe reason must be 1 (first), 2 (after failure), 3 (refresh) or 4 (manual).');
      const payload = new Uint8Array([profile, code]);
      let body;
      try {
        // A keyframe demand is a phase-1 call-setup body; the hub and the peer decode the exact
        // versioned bytes, so a bare two-byte payload would be refused at every hop.
        body = await core.encodeCallSetupBody({ kind: 'keyframe_request', phase: 1, payload });
        return await send('keyframe_request', { callId, membershipEpoch, recipientDeviceId, body });
      } finally { payload.fill(0); body?.fill(0); }
    }
    async function sendSignedControlWire(wire) {
      requireOpen();
      if (!(wire instanceof Uint8Array) || !wire.length || wire.length > 45 * 1024)
        throw new TypeError('Signed call setup control exceeds its wire bound.');
      await transport.sendCallControl(base64Url(wire));
      return true;
    }

    return Object.freeze({
      createOneToOne,
      answerInvite,
      declineInvite,
      endCall,
      leaveCall,
      addMember,
      sendRoomControl,
      sendSignedControlWire,
      sendMediaReadiness,
      sendRejoinProof,
      requestVideoKeyframe,
      decodeHubEvent,
      close() { closed = true; localDevice.fill(0); },
    });
  }

  global.SereinCallSessionControl = Object.freeze({ create: createCallSessionControl, decodeHubEvent, eventType: CALL_EVENT_TYPE });
})(globalThis);
