/* First-party Rust/WASM bridge. Ratchet operations fail closed when the shared core is unavailable. */
(() => {
  'use strict';
  const encoder = new TextEncoder();
  // Every media object the relay delivers is `track header || sealed fragment`. The core owns
  // both the format and its validation; this mirror exists only so the page can read the
  // declared track before handing the fragment to the WASM reassembler.
  const MEDIA_OBJECT_HEADER_BYTES = 46;
  const MEDIA_OBJECT_MAGIC = [0x53, 0x52, 0x4d, 0x4f]; // "SRMO"
  const MEDIA_OBJECT_VERSION = 1;
  const MEDIA_KIND_AUDIO = 1;
  const MEDIA_KIND_VIDEO = 2;
  const MAX_RATCHET_PLAINTEXT_BYTES = 32768;
  const MAX_RATCHET_AAD_BYTES = 4096;
  const fallbackUsername = value => /^[a-z0-9_.-]{3,32}$/.test(String(value || ''));
  let exports = null;
  const handshakeTranscriptHandles = new WeakMap();
  const handshakeEphemeralHandles = new WeakMap();
  const handshakeEstablishedHandles = new WeakMap();

  function callString(name, value) {
    if (!exports) return fallbackUsername(value);
    const bytes = encoder.encode(String(value || ''));
    const ptr = exports.serein_core_alloc(bytes.length);
    if (!ptr) return false;
    try {
      new Uint8Array(exports.memory.buffer, ptr, bytes.length).set(bytes);
      return exports[name](ptr, bytes.length) === 1;
    } finally { exports.serein_core_dealloc(ptr, bytes.length); }
  }

  let readyResolved = false;
  const ready = (async () => {
    try {
      const script = document.currentScript;
      const wasmUrl = new URL('serein_core.wasm', script ? script.src : location.href);
      const response = await fetch(wasmUrl, { credentials: 'same-origin', cache: 'no-cache' });
      if (!response.ok) return false;
      const bytes = await response.arrayBuffer();
      const result = await WebAssembly.instantiate(bytes, {});
      exports = result.instance.exports;
      const required = [
        'memory', 'serein_core_validate_username', 'serein_core_registration_password_requirements',
        'serein_core_max_message_characters', 'serein_core_message_warning_characters',
        'serein_core_message_character_count', 'serein_core_alloc', 'serein_core_dealloc',
        'serein_core_ratchet_derive_chains', 'serein_core_ratchet_root_step', 'serein_core_ratchet_new',
        'serein_core_ratchet_restore', 'serein_core_ratchet_free', 'serein_core_ratchet_snapshot_len',
        'serein_core_ratchet_snapshot', 'serein_core_ratchet_encrypt', 'serein_core_ratchet_decrypt',
        'serein_core_double_ratchet_public_from_private', 'serein_core_double_ratchet_new_initiator',
        'serein_core_double_ratchet_new_responder', 'serein_core_double_ratchet_free',
        'serein_core_double_ratchet_snapshot_len', 'serein_core_double_ratchet_snapshot',
        'serein_core_double_ratchet_restore', 'serein_core_double_ratchet_encrypt',
        'serein_core_double_ratchet_decrypt',
        'serein_core_call_handshake_transcript_new', 'serein_core_call_handshake_transcript_len',
        'serein_core_call_handshake_transcript_copy', 'serein_core_call_handshake_transcript_free',
        'serein_core_call_handshake_ephemeral_new', 'serein_core_call_handshake_ephemeral_public',
        'serein_core_call_handshake_ephemeral_free', 'serein_core_call_handshake_establish',
        'serein_core_call_handshake_make_confirmation', 'serein_core_call_handshake_verify_confirmation',
        'serein_core_call_handshake_media_session_new', 'serein_core_call_handshake_free',
        'serein_core_call_media_encrypt',
        'serein_core_call_media_decrypt', 'serein_core_call_media_free',
        'serein_core_call_control_signing_bytes', 'serein_core_call_control_encode',
        'serein_core_call_control_decode', 'serein_core_call_control_metadata',
        'serein_core_call_control_body_len', 'serein_core_call_control_body_copy',
        'serein_core_call_setup_body_encode', 'serein_core_call_setup_body_decode',
        'serein_core_call_control_free', 'serein_core_call_control_replay_guard_new',
        'serein_core_call_control_replay_guard_verify', 'serein_core_call_control_replay_guard_free',
        'serein_core_call_lifecycle_new', 'serein_core_call_lifecycle_free', 'serein_core_call_lifecycle_phase',
        'serein_core_call_lifecycle_invite_delivered', 'serein_core_call_lifecycle_answer_won',
        'serein_core_call_lifecycle_peer_identity_verified', 'serein_core_call_lifecycle_epoch_verified',
        'serein_core_call_lifecycle_layer1_confirmed', 'serein_core_call_lifecycle_layer2_confirmed',
        'serein_core_call_lifecycle_media_ready', 'serein_core_call_lifecycle_begin_reconnect',
        'serein_core_call_lifecycle_resume_connected',
        'serein_core_call_lifecycle_mutual_media_confirmed',
        'serein_core_call_lifecycle_mutual_media_ready',
        'serein_core_media_readiness_new', 'serein_core_media_readiness_free',
        'serein_core_media_readiness_declare_body', 'serein_core_media_readiness_proof_body',
        'serein_core_media_readiness_local_ready', 'serein_core_media_readiness_accept',
        'serein_core_media_readiness_status', 'serein_core_media_readiness_nonce',
        'serein_core_call_media_rejoin_tag',
        'serein_core_call_media_verify_rejoin',
        'serein_core_call_audio_profile', 'serein_core_call_audio_frame_bytes',
        'serein_core_call_media_profiles', 'serein_core_call_media_audio_profile',
        'serein_core_call_media_video_profile', 'serein_core_video_frame_encode',
        'serein_core_video_receive_new', 'serein_core_video_receive_free',
        'serein_core_video_receive_accept', 'serein_core_video_receive_note_failure',
        'serein_core_video_receive_status', 'serein_core_video_receive_demand',
        'serein_core_video_receive_counters',
        'serein_core_call_packetize', 'serein_core_call_media_objects_encode',
        'serein_core_call_lifecycle_end', 'serein_core_call_lifecycle_connected_elapsed_ms',
        'serein_server_identity_bootstrap', 'serein_server_identity_update', 'serein_server_identity_verify_proof',
      ];
      if (required.some(name => !exports[name])) { exports = null; return false; }
      return true;
    } catch (error) {
      console.info('Rust/WASM core not present; local development validation fallback active.', error);
      return false;
    }
  })();

  function requireWasmRatchet() {
    if (!exports) throw new Error('The shared ratchet core is unavailable; encrypted sending is disabled.');
  }
  function requireRoomCore() {
    requireWasmRatchet();
    const requiredRoom = [
      'serein_core_call_handshake_transcript_for_room',
      'serein_core_call_room_new',
      'serein_core_call_room_stage',
      'serein_core_call_room_wrap_for',
      'serein_core_call_room_install_from',
      'serein_core_call_room_ready_signing_bytes',
      'serein_core_call_room_commit',
      'serein_core_call_room_seal_for_signature',
      'serein_core_call_room_attach_signature',
      'serein_core_call_room_open',
      'serein_core_call_room_candidate_inspect',
      'serein_core_call_room_packetize',
      'serein_core_call_room_media_objects_encode',
      'serein_core_call_room_media_object_extract',
      'serein_core_call_room_packet_reassembler_new',
      'serein_core_call_room_packet_reassembler_push',
      'serein_core_call_room_packet_reassembler_free',
    ];
    if (!requiredRoom.every(name => typeof exports[name] === 'function'))
      throw new Error('Updated shared WASM core is required for grouped sender-key calls.');
  }
  function alloc(length) {
    if (!length) return 0;
    const ptr = exports.serein_core_alloc(length) >>> 0;
    if (!ptr) throw new Error('Shared crypto memory allocation failed.');
    return ptr;
  }
  function release(ptr, length) { if (ptr && length) exports.serein_core_dealloc(ptr, length); }
  function wipe(ptr, length) { if (ptr && length) new Uint8Array(exports.memory.buffer, ptr, length).fill(0); }
  function write(ptr, bytes) { if (bytes.length) new Uint8Array(exports.memory.buffer, ptr, bytes.length).set(bytes); }
  function copy(ptr, length) { return new Uint8Array(exports.memory.buffer, ptr, length).slice(); }
  function monotonicMilliseconds() {
    const now = globalThis.performance?.now?.();
    if (!Number.isFinite(now) || now < 0) throw new Error('A monotonic platform clock is required for call lifecycle timing.');
    return BigInt(Math.floor(now));
  }
  function bytes(value, name, expectedLength) {
    if (!(value instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array.`);
    if (expectedLength !== undefined && value.length !== expectedLength) throw new RangeError(`${name} must be ${expectedLength} bytes.`);
    return value;
  }
  // Media callbacks (an encoder's output handler, a packet handler) cannot await. This
  // flag lets a hot path frame a payload synchronously once the module is live, and fall
  // back to the async wrapper before that.
  ready.then(() => { readyResolved = true; }, () => { readyResolved = false; });

  function ffiError(code) {
    const messages = {
      '-2': 'Ratchet state or cryptographic input was invalid.', '-3': 'Ratchet header or message size was invalid.',
      '-4': 'Ratchet session, direction, replay, or message ordering was invalid.',
      '-5': 'Message authentication failed.', '-6': 'Ratchet counter or KDF failed.',
      '-7': 'Message gap exceeded the skipped-key limit.',
    };
    return new Error(messages[String(code)] || `Ratchet core failed (${code}).`);
  }
  function checkedLength(value, label) {
    if (value < 0) throw ffiError(value);
    return value;
  }

  /**
   * Packetize one already-sealed frame and attach the public track header to every fragment.
   *
   * Kept beside `wrapCallMedia` rather than on the published core surface: it composes exactly the
   * two shared-core steps a ratchet session owns, and a host should reach it through that session
   * rather than be able to stamp a track header on an arbitrary frame.
   */
  /** The raw `u64 id || u16 length || fragment` record stream the shared encoder consumes. */
  function packetizeFrameRecords(wireValue, firstObjectId) {
    requireWasmRatchet();
    if (typeof exports.serein_core_call_packetize !== 'function') throw new Error('Updated shared WASM core is required for call-frame packetization.');
    const wire = bytes(wireValue, 'encrypted call frame');
    // A sealed frame is a 20-byte packet header, a 69-byte SCMF header and a non-empty body.
    if (wire.length < 90 || wire.length > 2 * 1024 * 1024) throw new RangeError('Encrypted call frame exceeds its packetization bound.');
    if (typeof firstObjectId !== 'bigint' || firstObjectId < 0n || firstObjectId > 0xffffffffffffffffn)
      throw new RangeError('First call media object ID must be an unsigned 64-bit BigInt.');
    const objectId = firstObjectId;
    // Each record is u64 object_id (8) + u16 length (2) + SCMP header (20) + SCMF header (69)
    // + fragment body (<= 811 bytes) = 99 + chunk_len bytes per fragment.
    const bodyLength = Math.max(1, wire.length - 69);
    const count = Math.ceil(bodyLength / 811);
    const capacity = bodyLength + count * 99 + 64;
    const inputPtr = alloc(wire.length), outputPtr = alloc(capacity);
    try {
      write(inputPtr, wire);
      const written = exports.serein_core_call_packetize(inputPtr, wire.length, objectId, outputPtr, capacity);
      if (written < 0) throw new Error(`Call frame packetization failed (${written}).`);
      const records = copy(outputPtr, written);
      // The core's record framing is validated here, once, so neither consumer can misread it.
      if (records.length < 10) throw new Error('Shared core returned a truncated packet record.');
      return records;
    } finally { wipe(inputPtr, wire.length); release(inputPtr, wire.length); release(outputPtr, capacity); }
  }

  /** The same packetization, parsed into the objects a host publishes. */
  function packetizeEncryptedFrame(wireValue, firstObjectId) {
    const records = packetizeFrameRecords(wireValue, firstObjectId);
    const view = new DataView(records.buffer, records.byteOffset, records.byteLength);
    const packets = [];
    let offset = 0;
    while (offset < records.length) {
      if (offset + 10 > records.length) throw new Error('Shared core returned a truncated packet record.');
      const objectId = view.getBigUint64(offset, false); offset += 8;
      const length = (records[offset] << 8) | records[offset + 1]; offset += 2;
      if (length < 90 || length > 900 || offset + length > records.length)
        throw new Error('Shared core returned an invalid packet record.');
      packets.push(Object.freeze({ objectId, payload: records.slice(offset, offset + length) }));
      offset += length;
    }
    return packets;
  }

  async function encodeCallMediaObjects({ records, mediaKind, callId: callValue, membershipEpoch, senderDeviceId: senderValue }) {
  await ready;
  if (!exports) throw new Error('The shared ratchet core is unavailable; call media framing is disabled.');
  if (typeof exports.serein_core_call_media_objects_encode !== 'function')
    throw new Error('Updated shared WASM core is required for call media-object encoding.');
  const packetRecords = bytes(records, 'call packet records');
  if (!packetRecords.length || packetRecords.length > 1 << 20) throw new RangeError('Call packet records exceed their bound.');
  if (mediaKind !== MEDIA_KIND_AUDIO && mediaKind !== MEDIA_KIND_VIDEO) throw new RangeError('Call media kind is invalid.');
  const callId = bytes(callValue, 'call ID', 16), sender = bytes(senderValue, 'sender device ID', 16);
  if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1 || membershipEpoch > Number.MAX_SAFE_INTEGER)
    throw new RangeError('Call membership epoch must be a positive safe integer.');
  // Header plus fragment per record: 46 bytes of SRMO header per record (each record >= 100 bytes).
  const capacity = packetRecords.length + Math.ceil(packetRecords.length / 99) * 46 + 64;
  const inputPtr = alloc(packetRecords.length), callPtr = alloc(16), senderPtr = alloc(16), outputPtr = alloc(capacity);
  try {
    write(inputPtr, packetRecords); write(callPtr, callId); write(senderPtr, sender);
    const written = exports.serein_core_call_media_objects_encode(
      inputPtr, packetRecords.length, mediaKind, callPtr, BigInt(membershipEpoch), senderPtr, outputPtr, capacity);
    if (written < 0) throw new Error(`Call media-object encoding failed (${written}).`);
    const encoded = copy(outputPtr, written), objects = [];
    const recordView = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
    let offset = 0;
    while (offset < encoded.length) {
      if (offset + 10 > encoded.length) throw new Error('Shared core returned a truncated object record.');
      const objectId = recordView.getBigUint64(offset, false); offset += 8;
      const length = (encoded[offset] << 8) | encoded[offset + 1]; offset += 2;
      if (length < 46 + 90 || length > 46 + 900 || offset + length > encoded.length)
        throw new Error('Shared core returned an invalid call media object.');
      objects.push(Object.freeze({ objectId, payload: encoded.slice(offset, offset + length) })); offset += length;
    }
    return objects;
  } finally {
    wipe(inputPtr, packetRecords.length); wipe(callPtr, 16); wipe(senderPtr, 16);
    release(inputPtr, packetRecords.length); release(callPtr, 16); release(senderPtr, 16); release(outputPtr, capacity);
  }
    }

  async function frameCallMediaObjects(wireValue, firstObjectId, metadata) {
    await ready;
    if (!exports) throw new Error('The shared ratchet core is unavailable; call media framing is disabled.');
    if (typeof exports.serein_core_call_packetize !== 'function'
      || typeof exports.serein_core_call_media_objects_encode !== 'function')
      throw new Error('Updated shared WASM core is required for call media framing.');
    return encodeCallMediaObjects({
      // The shared encoder takes the raw record stream, so packetization is asked for the bytes
      // it produced rather than for a parsed object list.
      records: packetizeFrameRecords(wireValue, firstObjectId),
      mediaKind: metadata.mediaKind, callId: metadata.callId,
      membershipEpoch: metadata.membershipEpoch, senderDeviceId: metadata.senderDeviceId,
    });
  }

  function encodeRoomRosterBlock(roster) {
    if (!Array.isArray(roster) || roster.length < 2 || roster.length > 8)
      throw new RangeError('Room roster must contain 2 to 8 pinned devices.');
    const block = new Uint8Array(1 + roster.length * (16 + 16 + 32));
    block[0] = roster.length;
    let cursor = 1;
    for (const member of roster) {
      const account = bytes(member.accountId, 'roster account ID', 16);
      const device = bytes(member.deviceId, 'roster device ID', 16);
      const fingerprint = bytes(member.signingFingerprint, 'roster signing fingerprint', 32);
      block.set(account, cursor); cursor += 16;
      block.set(device, cursor); cursor += 16;
      block.set(fingerprint, cursor); cursor += 32;
    }
    return block;
  }

  function encodeRoomRouteBlock(routes) {
    if (!Array.isArray(routes) || routes.length < 1 || routes.length > 32)
      throw new RangeError('Room routes must contain 1 to 32 entries.');
    let size = 1;
    for (const route of routes) {
      if (!Array.isArray(route.recipients) || route.recipients.length < 1 || route.recipients.length > 7)
        throw new RangeError('Each room route must name 1 to 7 recipients.');
      size += 16 + 1 + 2 + 1 + route.recipients.length * 16;
    }
    const block = new Uint8Array(size);
    let cursor = 1;
    block[0] = routes.length;
    for (const route of routes) {
      block.set(bytes(route.senderDeviceId, 'route sender device ID', 16), cursor); cursor += 16;
      if (![1, 2].includes(route.mediaKind)) throw new RangeError('Route media kind is invalid.');
      if (![1, 2].includes(route.codecProfile)) throw new RangeError('Route codec profile is invalid.');
      block[cursor++] = route.mediaKind;
      block[cursor++] = (route.codecProfile >> 8) & 0xff;
      block[cursor++] = route.codecProfile & 0xff;
      block[cursor++] = route.recipients.length;
      for (const recipient of route.recipients) {
        block.set(bytes(recipient, 'route recipient device ID', 16), cursor); cursor += 16;
      }
    }
    return block;
  }

  function wrapRoomMediaRuntime(rawHandle) {
    let handle = rawHandle >>> 0;
    function open() { if (!handle) throw new Error('Room media runtime is closed.'); requireRoomCore(); }
    const api = Object.freeze({
      cipherSuite() { open(); return exports.serein_core_call_room_suite(handle); },
      tip() {
        open();
        const epochPtr = alloc(8), commitmentPtr = alloc(32);
        try {
          if (exports.serein_core_call_room_tip(handle, epochPtr, commitmentPtr) !== 1)
            throw new Error('Room epoch tip could not be read.');
          return Object.freeze({
            epoch: new DataView(exports.memory.buffer, epochPtr, 8).getBigUint64(0, true),
            commitment: copy(commitmentPtr, 32),
          });
        } finally { wipe(epochPtr, 8); wipe(commitmentPtr, 32); release(epochPtr, 8); release(commitmentPtr, 32); }
      },
      stage({ candidateBody, pins, localLayer1, localLayer2 }) {
        open();
        const body = bytes(candidateBody, 'room candidate body');
        const rosterBlock = encodeRoomPinsBlock(pins);
        const layer1 = bytes(localLayer1, 'local room layer 1', 32);
        const layer2 = bytes(localLayer2, 'local room layer 2', 32);
        const values = [body, rosterBlock, layer1, layer2];
        const pointers = values.map(value => alloc(value.length));
        const epochOut = alloc(8), commitmentOut = alloc(32);
        try {
          values.forEach((value, index) => write(pointers[index], value));
          const status = exports.serein_core_call_room_stage(handle, pointers[0], body.length,
            pointers[1], rosterBlock.length, pointers[2], pointers[3], epochOut, commitmentOut);
          if (status !== 1) throw roomError('stage', status);
          return Object.freeze({
            epoch: new DataView(exports.memory.buffer, epochOut, 8).getBigUint64(0, true),
            commitment: copy(commitmentOut, 32),
          });
        } finally {
          values.forEach((value, index) => { wipe(pointers[index], value.length); release(pointers[index], value.length); });
          wipe(epochOut, 8); wipe(commitmentOut, 32); release(epochOut, 8); release(commitmentOut, 32);
        }
      },
      wrapFor({ peerDeviceId, pair, nonce1, nonce2 }) {
        open();
        const peer = bytes(peerDeviceId, 'peer device ID', 16);
        const pairHandle = handshakeEstablishedHandles.get(pair)?.();
        if (!pairHandle) throw new TypeError('A live confirmed room pair handshake is required.');
        const n1 = bytes(nonce1, 'room wrap nonce 1', 12), n2 = bytes(nonce2, 'room wrap nonce 2', 12);
        const peerPtr = alloc(16), nonce1Ptr = alloc(12), nonce2Ptr = alloc(12), outPtr = alloc(177);
        try {
          write(peerPtr, peer); write(nonce1Ptr, n1); write(nonce2Ptr, n2);
          const written = exports.serein_core_call_room_wrap_for(handle, peerPtr, pairHandle,
            nonce1Ptr, nonce2Ptr, outPtr, 177);
          if (written !== 177) throw roomError('wrap', written);
          return copy(outPtr, 177);
        } finally {
          wipe(peerPtr, 16); wipe(nonce1Ptr, 12); wipe(nonce2Ptr, 12); wipe(outPtr, 177);
          release(peerPtr, 16); release(nonce1Ptr, 12); release(nonce2Ptr, 12); release(outPtr, 177);
        }
      },
      installFrom({ peerDeviceId, pair, envelope: envelopeValue }) {
        open();
        const peer = bytes(peerDeviceId, 'peer device ID', 16);
        const pairHandle = handshakeEstablishedHandles.get(pair)?.();
        if (!pairHandle) throw new TypeError('A live confirmed room pair handshake is required.');
        const envelope = bytes(envelopeValue, 'room key envelope', 177);
        const peerPtr = alloc(16), envPtr = alloc(177);
        try {
          write(peerPtr, peer); write(envPtr, envelope);
          const status = exports.serein_core_call_room_install_from(handle, peerPtr, pairHandle, envPtr, 177);
          if (status !== 1) throw roomError('installFrom', status);
        } finally { wipe(peerPtr, 16); wipe(envPtr, 177); release(peerPtr, 16); release(envPtr, 177); }
      },
      readySigningBytes() {
        open();
        const outPtr = alloc(256);
        try {
          const written = exports.serein_core_call_room_ready_signing_bytes(handle, outPtr, 256);
          if (written <= 0) throw roomError('readySigningBytes', written);
          return copy(outPtr, written);
        } finally { wipe(outPtr, 256); release(outPtr, 256); }
      },
      abort({ epoch, commitment: commitmentValue }) {
        open();
        const commitment = bytes(commitmentValue, 'room commitment', 32);
        const commitPtr = alloc(32);
        try {
          write(commitPtr, commitment);
          return exports.serein_core_call_room_abort(handle, BigInt(epoch), commitPtr) === 1;
        } finally { wipe(commitPtr, 32); release(commitPtr, 32); }
      },
      commit({ epoch, commitment: commitmentValue, proofs }) {
        open();
        const commitment = bytes(commitmentValue, 'room commitment', 32);
        const block = encodeRoomProofBlock(proofs);
        const commitPtr = alloc(32), blockPtr = alloc(block.length);
        try {
          write(commitPtr, commitment); write(blockPtr, block);
          const status = exports.serein_core_call_room_commit(handle, BigInt(epoch), commitPtr, blockPtr, block.length);
          if (status !== 1) throw roomError('commit', status);
        } finally { wipe(commitPtr, 32); wipe(blockPtr, block.length); release(commitPtr, 32); release(blockPtr, block.length); }
      },
      sealForSignature({ mediaKind, codecProfile, frame }) {
        open();
        if (![1, 2].includes(mediaKind) || ![1, 2].includes(codecProfile)) throw new RangeError('Room media kind or profile is invalid.');
        const plaintext = bytes(frame, 'encoded room media frame');
        const sealedCapacity = plaintext.length + 88 + 32, signingCapacity = 146;
        const inputPtr = alloc(plaintext.length), sealedPtr = alloc(sealedCapacity), signingPtr = alloc(signingCapacity);
        try {
          write(inputPtr, plaintext);
          const written = exports.serein_core_call_room_seal_for_signature(handle, mediaKind, codecProfile,
            inputPtr, plaintext.length, sealedPtr, sealedCapacity, signingPtr, signingCapacity);
          if (written <= 0) throw roomError('sealForSignature', written);
          return Object.freeze({ sealedFrame: copy(sealedPtr, written), signingBytes: copy(signingPtr, signingCapacity) });
        } finally {
          wipe(inputPtr, plaintext.length); wipe(sealedPtr, sealedCapacity); wipe(signingPtr, signingCapacity);
          release(inputPtr, plaintext.length); release(sealedPtr, sealedCapacity); release(signingPtr, signingCapacity);
        }
      },
      attachSignature({ sealedFrame, signatureDer }) {
        open();
        const sealed = bytes(sealedFrame, 'sealed room frame');
        const signature = bytes(signatureDer, 'room signature DER');
        const sealedPtr = alloc(sealed.length), signaturePtr = alloc(signature.length);
        const outputCapacity = sealed.length + signature.length + 2, outputPtr = alloc(outputCapacity);
        try {
          write(sealedPtr, sealed); write(signaturePtr, signature);
          const written = exports.serein_core_call_room_attach_signature(handle, sealedPtr, sealed.length,
            signaturePtr, signature.length, outputPtr, outputCapacity);
          if (written <= 0) throw roomError('attachSignature', written);
          return copy(outputPtr, written);
        } finally {
          wipe(sealedPtr, sealed.length); wipe(signaturePtr, signature.length); wipe(outputPtr, outputCapacity);
          release(sealedPtr, sealed.length); release(signaturePtr, signature.length); release(outputPtr, outputCapacity);
        }
      },
      open({ mediaKind, codecProfile, senderDeviceId, frame }) {
        open();
        if (![1, 2].includes(mediaKind) || ![1, 2].includes(codecProfile)) throw new RangeError('Room media kind or profile is invalid.');
        const sender = bytes(senderDeviceId, 'sender device ID', 16);
        const signed = bytes(frame, 'signed room media frame');
        if (signed.length < 2 + 88 + 32) throw new RangeError('Signed room media frame is truncated.');
        const signatureLen = signed[1];
        if (signatureLen < 8 || signatureLen > 72) throw new RangeError('Room frame signature length is invalid.');
        const headerStart = 2 + signatureLen;
        if (headerStart + 88 > signed.length) throw new RangeError('Room media frame header is truncated.');
        const declared = new DataView(signed.buffer, signed.byteOffset + headerStart + 84, 4).getUint32(0, false);
        if (declared > 2 * 1024 * 1024) throw new RangeError('Room media frame plaintext exceeds bounds.');
        const senderPtr = alloc(16), framePtr = alloc(signed.length);
        const outPtr = alloc(declared), capacity = declared;
        try {
          write(senderPtr, sender); write(framePtr, signed);
          const written = exports.serein_core_call_room_open(handle, mediaKind, codecProfile, senderPtr,
            framePtr, signed.length, outPtr, capacity);
          if (written < 0) throw roomError('open', written);
          return copy(outPtr, written);
        } finally {
          wipe(senderPtr, 16); wipe(framePtr, signed.length);
          release(senderPtr, 16); release(framePtr, signed.length); release(outPtr, capacity);
        }
      },
      close() { if (handle) { exports.serein_core_call_room_free(handle); handle = 0; } },
    });
    return api;
  }

  function encodeRoomPinsBlock(pins) {
    if (!Array.isArray(pins) || pins.length < 2 || pins.length > 8)
      throw new RangeError('Room pins must contain 2 to 8 entries.');
    const block = new Uint8Array(1 + pins.length * (16 + 65));
    block[0] = pins.length;
    let cursor = 1;
    for (const pin of pins) {
      block.set(bytes(pin.deviceId, 'pin device ID', 16), cursor); cursor += 16;
      block.set(bytes(pin.signingPublicSec1, 'pin signing public key', 65), cursor); cursor += 65;
    }
    return block;
  }

  function encodeRoomProofBlock(proofs) {
    if (!Array.isArray(proofs) || proofs.length < 2 || proofs.length > 8)
      throw new RangeError('Room proofs must contain 2 to 8 entries.');
    const block = new Uint8Array(1 + proofs.length * (16 + 64));
    block[0] = proofs.length;
    let cursor = 1;
    for (const proof of proofs) {
      block.set(bytes(proof.deviceId, 'proof device ID', 16), cursor); cursor += 16;
      block.set(bytes(proof.signatureFixed, 'fixed proof signature', 64), cursor); cursor += 64;
    }
    return block;
  }

  function roomError(operation, code) {
    const names = { '-1': 'invalid argument', '-2': 'not ready', '-3': 'malformed input',
      '-4': 'wrong pair or duplicate key', '-5': 'invalid candidate or proof', '-6': 'track not authorized',
      '-7': 'media context or authentication failed', '-8': 'output too small', '-9': 'replayed frame',
      '-10': 'invalid signature', '-11': 'sequence exhausted',
      '-12': 'unsupported or unimplemented call cipher suite' };
    return new Error(`Room ${operation} failed (${code}: ${names[String(code)] || 'unknown'}).`);
  }

  function wrapCallMedia(rawHandle, mediaKind) {
    let handle = rawHandle >>> 0;
    const maxPlaintext = mediaKind === 1 ? 64 * 1024 : 2 * 1024 * 1024 - 69 - 32;
    function open() { if (!handle) throw new Error('Call media handle is closed.'); requireWasmRatchet(); }
    return Object.freeze({
      cipherSuite() { open(); return exports.serein_core_call_media_suite(handle); },
      encryptEncodedFrame(frameValue) {
        open();
        const frame = bytes(frameValue, 'encoded media frame');
        if (frame.length > maxPlaintext) throw new RangeError('Encoded call frame exceeds its media-kind limit.');
        const outputCapacity = frame.length + 69 + 32;
        const inputPtr = alloc(frame.length), outputPtr = alloc(outputCapacity);
        try {
          write(inputPtr, frame);
          const written = exports.serein_core_call_media_encrypt(handle, inputPtr, frame.length, outputPtr, outputCapacity);
          const length = checkedLength(written, 'call media encrypt');
          return copy(outputPtr, length);
        } finally {
          wipe(inputPtr, frame.length); release(inputPtr, frame.length); release(outputPtr, outputCapacity);
        }
      },
      rejoinTag(nonceValue) {
        open();
        const nonce = bytes(nonceValue, 'rejoin nonce', 32);
        if (nonce.every(byte => byte === 0)) throw new RangeError('Rejoin nonce cannot be zero.');
        const noncePtr = alloc(32), outputPtr = alloc(32);
        try {
          write(noncePtr, nonce);
          const status = exports.serein_core_call_media_rejoin_tag(handle, noncePtr, outputPtr);
          if (status !== 1) throw new Error(`Call media rejoin proof failed (${status}).`);
          return copy(outputPtr, 32);
        } finally {
          wipe(noncePtr, 32); release(noncePtr, 32); wipe(outputPtr, 32); release(outputPtr, 32);
        }
      },
      verifyRejoin(nonceValue, peerTagValue) {
        open();
        if (typeof exports.serein_core_call_media_verify_rejoin !== 'function')
          throw new Error('Updated shared WASM core is required for reconnect proof verification.');
        const nonce = bytes(nonceValue, 'rejoin nonce', 32);
        if (nonce.every(byte => byte === 0)) throw new RangeError('Rejoin nonce cannot be zero.');
        const peerTag = bytes(peerTagValue, 'peer rejoin tag', 32);
        const noncePtr = alloc(32), tagPtr = alloc(32);
        try {
          write(noncePtr, nonce); write(tagPtr, peerTag);
          const status = exports.serein_core_call_media_verify_rejoin(handle, noncePtr, tagPtr);
          if (status === 1) return true;
          if (status === 0) return false;
          throw new Error(`Reconnect proof verification failed (${status}).`);
        } finally {
          wipe(noncePtr, 32); release(noncePtr, 32);
          wipe(tagPtr, 32); release(tagPtr, 32);
        }
      },
      /**
       * Split one sealed frame into the MOQT objects to publish.
       *
       * The object ids continue from `firstObjectId`, one per fragment, and each payload is the
       * exact fragment the relay reassembles — the public track header is attached separately by
       * `encodeCallMediaObjects`, so framing is one call (`frameEncodedObjects`).
       */
      packetizeEncodedFrame(wireValue, firstObjectId) { return packetizeEncryptedFrame(wireValue, firstObjectId); },
      /**
       * Packetize one sealed frame and stamp the relay's public track header on every fragment.
       *
       * This is the single way a host turns an encrypted frame into publishable objects: the
       * header is validated by the shared core against the exact track the relay authorized.
       */
      frameEncodedObjects(wireValue, firstObjectId, metadata) {
        return frameCallMediaObjects(wireValue, firstObjectId, {
          mediaKind, ...(metadata || {}),
        });
      },
      decryptEncodedFrame(wireValue) {
        open();
        const wire = bytes(wireValue, 'encrypted call frame');
        if (wire.length < 69 + 32 || wire.length > maxPlaintext + 69 + 32) throw new RangeError('Encrypted call frame exceeds its media-kind limit.');
        const declared = new DataView(wire.buffer, wire.byteOffset, wire.byteLength).getUint32(65, false);
        if (declared > maxPlaintext || wire.length !== declared + 69 + 32) throw new RangeError('Encrypted call frame framing is invalid.');
        const inputPtr = alloc(wire.length), outputCapacity = Math.max(1, declared), outputPtr = alloc(outputCapacity);
        try {
          write(inputPtr, wire);
          const written = exports.serein_core_call_media_decrypt(handle, inputPtr, wire.length, outputPtr, declared);
          if (written < 0) {
            const callErrors = { '-1': 'Call media decrypt input was invalid.', '-2': 'Call media state is unavailable.',
              '-3': 'Call media frame is malformed or exceeds its bound.', '-4': 'Call media frame replayed or arrived outside the replay window.',
              '-5': 'Call ID, track, device, or direction did not match this session.',
              '-6': 'Call media authentication failed.', '-7': 'Call media output buffer is too small.',
              '-8': 'Call media frame cipher suite does not match this session.' };
            throw new Error(callErrors[String(written)] || `Call media decrypt failed (${written}).`);
          }
          return copy(outputPtr, written);
        } finally {
          wipe(outputPtr, outputCapacity); release(inputPtr, wire.length); release(outputPtr, outputCapacity);
        }
      },
      close() {
        if (handle) { exports.serein_core_call_media_free(handle); handle = 0; }
      },
    });
  }

  function wrapHandshakeTranscript(rawHandle) {
    let handle = rawHandle >>> 0;
    const api = Object.freeze({
      cipherSuite() {
        if (!handle) throw new Error('Call transcript handle is closed.');
        return exports.serein_core_call_handshake_transcript_suite(handle);
      },
      canonicalBytes() {
        if (!handle) throw new Error('Call transcript handle is closed.');
        const length = exports.serein_core_call_handshake_transcript_len(handle) >>> 0;
        if (length < 200 || length > 4096) throw new Error('Rust core returned an invalid call transcript size.');
        const outputPtr = alloc(length);
        try {
          const written = exports.serein_core_call_handshake_transcript_copy(handle, outputPtr, length);
          if (written !== length) throw new Error(`Call transcript copy failed (${written}).`);
          return copy(outputPtr, length);
        } finally { wipe(outputPtr, length); release(outputPtr, length); }
      },
      close() {
        if (handle) { exports.serein_core_call_handshake_transcript_free(handle); handle = 0; }
      },
    });
    handshakeTranscriptHandles.set(api, () => handle);
    return api;
  }

  function wrapEstablishedCallHandshake(rawHandle) {
    let handle = rawHandle >>> 0;
    let peerConfirmed = false;
    const api = Object.freeze({
      cipherSuite() {
        if (!handle) throw new Error('Call handshake handle is closed.');
        return exports.serein_core_call_handshake_suite(handle);
      },
      makeKeyConfirmation() {
        if (!handle) throw new Error('Call handshake handle is closed.');
        const outputPtr = alloc(64);
        try {
          if (exports.serein_core_call_handshake_make_confirmation(handle, outputPtr) !== 1) throw new Error('Call key confirmation could not be created.');
          return copy(outputPtr, 64);
        } finally { wipe(outputPtr, 64); release(outputPtr, 64); }
      },
      verifyPeerKeyConfirmation(value) {
        if (!handle) throw new Error('Call handshake handle is closed.');
        const confirmation = bytes(value, 'two-layer peer key confirmation', 64), ptr = alloc(64);
        try {
          write(ptr, confirmation);
          const verified = exports.serein_core_call_handshake_verify_confirmation(handle, ptr) === 1;
          if (verified) peerConfirmed = true;
          return verified;
        } finally { wipe(ptr, 64); release(ptr, 64); }
      },
      createMediaSession({ senderDeviceId, recipientDeviceId, direction, mediaKind }) {
        if (!handle) throw new Error('Call handshake handle is closed.');
        if (!peerConfirmed) throw new Error('Both peer key-confirmation layers must verify before media starts.');
        const sender = bytes(senderDeviceId, 'media sender device ID', 16);
        const recipient = bytes(recipientDeviceId, 'media recipient device ID', 16);
        if ((direction !== 0 && direction !== 1) || (mediaKind !== 1 && mediaKind !== 2)) throw new RangeError('Call media direction or kind is invalid.');
        const senderPtr = alloc(16), recipientPtr = alloc(16);
        try {
          write(senderPtr, sender); write(recipientPtr, recipient);
          const mediaHandle = exports.serein_core_call_handshake_media_session_new(handle, senderPtr, recipientPtr, direction, mediaKind);
          if (!mediaHandle) throw new Error('Confirmed call media session could not be created for this exact device direction.');
          return wrapCallMedia(mediaHandle, mediaKind);
        } finally { wipe(senderPtr, 16); wipe(recipientPtr, 16); release(senderPtr, 16); release(recipientPtr, 16); }
      },
      close() {
        if (handle) { exports.serein_core_call_handshake_free(handle); handle = 0; peerConfirmed = false; }
      },
    });
    handshakeEstablishedHandles.set(api, () => handle);
    return api;
  }

  function wrapCallEphemeralKeys(rawHandle, layer1Public, layer2Public) {
    let handle = rawHandle >>> 0;
    const api = Object.freeze({
      publicKeys: Object.freeze({ layer1: layer1Public, layer2: layer2Public }),
      establish({ transcript, role, localDeviceId, initiatorSigningPublicSec1, initiatorSignatureDer,
        responderSigningPublicSec1, responderSignatureDer }) {
        if (!handle) throw new Error('Call ephemeral-key handle is closed.');
        const transcriptHandle = handshakeTranscriptHandles.get(transcript)?.();
        if (!transcriptHandle) throw new TypeError('A live shared-core call transcript is required.');
        if (role !== 0 && role !== 1) throw new RangeError('Call handshake role must be initiator (0) or responder (1).');
        const localId = bytes(localDeviceId, 'local device ID', 16);
        const initiatorKey = bytes(initiatorSigningPublicSec1, 'initiator P-256 signing key', 65);
        const initiatorSignature = bytes(initiatorSignatureDer, 'initiator transcript signature');
        const responderKey = bytes(responderSigningPublicSec1, 'responder P-256 signing key', 65);
        const responderSignature = bytes(responderSignatureDer, 'responder transcript signature');
        for (const signature of [initiatorSignature, responderSignature]) if (signature.length < 8 || signature.length > 72) throw new RangeError('P-256 transcript signature must be canonical DER (8–72 bytes).');
        const values = [localId, initiatorKey, initiatorSignature, responderKey, responderSignature];
        const pointers = values.map(value => alloc(value.length));
        try {
          values.forEach((value, index) => write(pointers[index], value));
          const established = exports.serein_core_call_handshake_establish(
            handle, transcriptHandle, role, pointers[0], pointers[1], pointers[2], initiatorSignature.length,
            pointers[3], pointers[4], responderSignature.length);
          if (!established) throw new Error('Signed call transcript, endpoint identity, or ephemeral-key agreement was rejected.');
          return wrapEstablishedCallHandshake(established);
        } finally {
          values.forEach((value, index) => { wipe(pointers[index], value.length); release(pointers[index], value.length); });
        }
      },
      close() {
        if (handle) { exports.serein_core_call_handshake_ephemeral_free(handle); handle = 0; }
      },
    });
    handshakeEphemeralHandles.set(api, () => handle);
    return api;
  }

  function wrapRatchet(rawHandle) {
    let handle = rawHandle >>> 0;
    function open() { if (!handle) throw new Error('Ratchet handle is closed.'); requireWasmRatchet(); }
    return Object.freeze({
      encrypt(nonceValue, plaintextValue, aadValue = new Uint8Array()) {
        open();
        const nonce = bytes(nonceValue, 'nonce', 12);
        const plaintext = bytes(plaintextValue, 'plaintext');
        const aad = bytes(aadValue, 'AAD');
        if (plaintext.length > MAX_RATCHET_PLAINTEXT_BYTES || aad.length > MAX_RATCHET_AAD_BYTES) throw new RangeError('Ratchet plaintext or AAD exceeds the shared-core limit.');
        const headerCapacity = 22, ciphertextCapacity = plaintext.length + 16;
        const noncePtr = alloc(nonce.length), plainPtr = alloc(plaintext.length), aadPtr = alloc(aad.length);
        const headerPtr = alloc(headerCapacity), cipherPtr = alloc(ciphertextCapacity);
        try {
          write(noncePtr, nonce); write(plainPtr, plaintext); write(aadPtr, aad);
          const written = exports.serein_core_ratchet_encrypt(handle, noncePtr, plainPtr, plaintext.length, aadPtr, aad.length,
            headerPtr, headerCapacity, cipherPtr, ciphertextCapacity);
          const ciphertextLength = checkedLength(written, 'encrypt');
          return { header: copy(headerPtr, headerCapacity), ciphertext: copy(cipherPtr, ciphertextLength), nonce: nonce.slice() };
        } finally {
          wipe(plainPtr, plaintext.length); wipe(aadPtr, aad.length);
          release(noncePtr, nonce.length); release(plainPtr, plaintext.length); release(aadPtr, aad.length);
          release(headerPtr, headerCapacity); release(cipherPtr, ciphertextCapacity);
        }
      },
      decrypt(headerValue, nonceValue, ciphertextValue, aadValue = new Uint8Array()) {
        open();
        const header = bytes(headerValue, 'header', 22), nonce = bytes(nonceValue, 'nonce', 12);
        const ciphertext = bytes(ciphertextValue, 'ciphertext'), aad = bytes(aadValue, 'AAD');
        if (ciphertext.length < 16 || ciphertext.length > MAX_RATCHET_PLAINTEXT_BYTES + 16 || aad.length > MAX_RATCHET_AAD_BYTES) throw new RangeError('Ciphertext or AAD exceeds the shared-core limit.');
        const plaintextCapacity = ciphertext.length - 16, outputCapacity = Math.max(1, plaintextCapacity);
        const headerPtr = alloc(header.length), noncePtr = alloc(nonce.length), cipherPtr = alloc(ciphertext.length);
        const aadPtr = alloc(aad.length), plainPtr = alloc(outputCapacity);
        try {
          write(headerPtr, header); write(noncePtr, nonce); write(cipherPtr, ciphertext); write(aadPtr, aad);
          const written = exports.serein_core_ratchet_decrypt(handle, headerPtr, noncePtr, cipherPtr, ciphertext.length,
            aadPtr, aad.length, plainPtr, plaintextCapacity);
          const plaintextLength = checkedLength(written, 'decrypt');
          return copy(plainPtr, plaintextLength);
        } finally {
          wipe(aadPtr, aad.length); wipe(plainPtr, outputCapacity);
          release(headerPtr, header.length); release(noncePtr, nonce.length); release(cipherPtr, ciphertext.length);
          release(aadPtr, aad.length); release(plainPtr, outputCapacity);
        }
      },
      snapshot() {
        // Raw ratchet secret state: encrypt/authenticate with the existing local store before persistence.
        open();
        const length = exports.serein_core_ratchet_snapshot_len(handle) >>> 0;
        if (length < 96 || length > 96 + 2000 * 36) throw new Error('Ratchet core returned an invalid snapshot size.');
        const ptr = alloc(length);
        try {
          const written = exports.serein_core_ratchet_snapshot(handle, ptr, length);
          if (written !== length) throw ffiError(written);
          return copy(ptr, length);
        } finally { wipe(ptr, length); release(ptr, length); }
      },
      close() {
        if (handle) { exports.serein_core_ratchet_free(handle); handle = 0; }
      },
    });
  }

  function wrapDoubleRatchet(rawHandle) {
    let handle = rawHandle >>> 0;
    function open() {
      if (!handle) throw new Error('Double Ratchet handle is closed.');
      requireWasmRatchet();
    }
    return Object.freeze({
      encrypt(nonceValue, plaintextValue, aadValue = new Uint8Array(), newLocalDhPrivateValue = null) {
        open();
        const nonce = bytes(nonceValue, 'nonce', 12);
        const plaintext = bytes(plaintextValue, 'plaintext');
        const aad = bytes(aadValue, 'AAD');
        if (plaintext.length > MAX_RATCHET_PLAINTEXT_BYTES || aad.length > MAX_RATCHET_AAD_BYTES) throw new RangeError('Double Ratchet plaintext or AAD exceeds the shared-core limit.');
        const newPrivate = newLocalDhPrivateValue === null ? null : bytes(newLocalDhPrivateValue, 'new local DH private key', 32);
        const headerCapacity = 58, ciphertextCapacity = plaintext.length + 16;
        const noncePtr = alloc(12), plainPtr = alloc(plaintext.length), aadPtr = alloc(aad.length);
        const privatePtr = newPrivate ? alloc(32) : 0;
        const headerPtr = alloc(headerCapacity), cipherPtr = alloc(ciphertextCapacity);
        try {
          write(noncePtr, nonce); write(plainPtr, plaintext); write(aadPtr, aad);
          if (newPrivate) write(privatePtr, newPrivate);
          const written = exports.serein_core_double_ratchet_encrypt(handle, noncePtr, plainPtr, plaintext.length,
            aadPtr, aad.length, privatePtr, headerPtr, headerCapacity, cipherPtr, ciphertextCapacity);
          const ciphertextLength = checkedLength(written, 'double ratchet encrypt');
          return { header: copy(headerPtr, headerCapacity), ciphertext: copy(cipherPtr, ciphertextLength), nonce: nonce.slice() };
        } finally {
          wipe(plainPtr, plaintext.length); wipe(aadPtr, aad.length); wipe(privatePtr, newPrivate ? 32 : 0);
          release(noncePtr, 12); release(plainPtr, plaintext.length); release(aadPtr, aad.length);
          release(privatePtr, newPrivate ? 32 : 0); release(headerPtr, headerCapacity); release(cipherPtr, ciphertextCapacity);
        }
      },
      decrypt(headerValue, nonceValue, ciphertextValue, aadValue, newLocalDhPrivateValue) {
        open();
        const header = bytes(headerValue, 'header', 58), nonce = bytes(nonceValue, 'nonce', 12);
        const ciphertext = bytes(ciphertextValue, 'ciphertext'), aad = bytes(aadValue, 'AAD');
        const newPrivate = bytes(newLocalDhPrivateValue, 'fresh local DH private key', 32);
        if (ciphertext.length < 16 || ciphertext.length > MAX_RATCHET_PLAINTEXT_BYTES + 16 || aad.length > MAX_RATCHET_AAD_BYTES) throw new RangeError('Ciphertext or AAD exceeds the shared-core limit.');
        const plaintextCapacity = ciphertext.length - 16, outputCapacity = Math.max(1, plaintextCapacity);
        const headerPtr = alloc(header.length), noncePtr = alloc(nonce.length), cipherPtr = alloc(ciphertext.length);
        const aadPtr = alloc(aad.length), privatePtr = alloc(32), plaintextPtr = alloc(outputCapacity);
        try {
          write(headerPtr, header); write(noncePtr, nonce); write(cipherPtr, ciphertext);
          write(aadPtr, aad); write(privatePtr, newPrivate);
          const written = exports.serein_core_double_ratchet_decrypt(handle, headerPtr, noncePtr, cipherPtr,
            ciphertext.length, aadPtr, aad.length, privatePtr, plaintextPtr, plaintextCapacity);
          const plaintextLength = checkedLength(written, 'double ratchet decrypt');
          return copy(plaintextPtr, plaintextLength);
        } finally {
          wipe(aadPtr, aad.length); wipe(privatePtr, 32); wipe(plaintextPtr, outputCapacity);
          release(headerPtr, header.length); release(noncePtr, nonce.length); release(cipherPtr, ciphertext.length);
          release(aadPtr, aad.length); release(privatePtr, 32); release(plaintextPtr, outputCapacity);
        }
      },
      snapshot() {
        open();
        const length = exports.serein_core_double_ratchet_snapshot_len(handle) >>> 0;
        if (length < 230 || length > 230 + 2000 * 68) throw new Error('Double Ratchet returned an invalid snapshot size.');
        const ptr = alloc(length);
        try {
          const written = exports.serein_core_double_ratchet_snapshot(handle, ptr, length);
          if (written !== length) throw ffiError(written);
          return copy(ptr, length);
        } finally { wipe(ptr, length); release(ptr, length); }
      },
      close() {
        if (handle) { exports.serein_core_double_ratchet_free(handle); handle = 0; }
      },
    });
  }

  window.SereinCore = {
    ready,
    /**
     * Packetize one sealed frame and stamp the public track header on every fragment.
     *
     * Exposed for hosts and tests that already hold sealed bytes; a live call reaches the same
     * function through its media session's `frameEncodedObjects`, which supplies the media kind
     * of the session that produced the frame. Both paths run the same shared-core validation.
     */
    frameCallMediaObjects,
    /**
     * Add the public call-track header to each already-framed MOQT object.
     *
     * The relay refuses an object whose payload does not carry the track header it
     * authorized, and the subscriber can only attribute an object by that header — the
     * MOQT alias is allocated by whoever publishes the subscription. The shared core owns
     * both the header layout and its validation, so this is the only place it is applied.
     */
    get wasmActive() { return exports !== null; },
    get maxMessageCharacters() { return exports ? exports.serein_core_max_message_characters() : 4000; },
    get messageWarningCharacters() { return exports ? exports.serein_core_message_warning_characters() : 3600; },
    messageCharacterCount(value) {
      const text = String(value || '');
      if (!exports) return Array.from(text).length;
      const input = encoder.encode(text);
      if (!input.length) return 0;
      const ptr = exports.serein_core_alloc(input.length);
      if (!ptr) return Array.from(text).length;
      try {
        new Uint8Array(exports.memory.buffer, ptr, input.length).set(input);
        const count = exports.serein_core_message_character_count(ptr, input.length);
        return count < 0 || count === 0xffffffff ? Array.from(text).length : count;
      } finally { exports.serein_core_dealloc(ptr, input.length); }
    },
    validUsername(value) { return callString('serein_core_validate_username', String(value || '').trim().toLowerCase()); },
    /**
     * Read the public track header the relay stamped on one delivered media object.
     *
     * Returns `{ mediaKind, callId, membershipEpoch, senderDeviceId, fragment }` — the four
     * values a receiver already holds (call id, epoch, peer device id, media kind) plus the
     * sealed fragment with the header removed. Anything that is not exactly one canonical
     * header plus a bounded fragment throws instead of being guessed at, so a receiver can
     * attribute an object to a track before any track response has arrived (the relay picks
     * the subscriber alias, so the publisher's own alias is never what the peer sees).
     */
    async decodeCallMediaObject(objectValue) {
      await ready; requireWasmRatchet();
      const object = bytes(objectValue, 'call media object');
      if (object.length <= MEDIA_OBJECT_HEADER_BYTES || object.length > 900 + MEDIA_OBJECT_HEADER_BYTES)
        throw new RangeError('Call media object size is invalid.');
      for (let index = 0; index < 4; index += 1)
        if (object[index] !== MEDIA_OBJECT_MAGIC[index]) throw new Error('Call media object header is missing.');
      if (object[4] !== MEDIA_OBJECT_VERSION) throw new Error('Call media object version is not supported.');
      const mediaKind = object[5];
      if (mediaKind !== MEDIA_KIND_AUDIO && mediaKind !== MEDIA_KIND_VIDEO) throw new Error('Call media object declares an unknown media kind.');
      const view = new DataView(object.buffer, object.byteOffset, object.byteLength);
      const epoch = view.getBigUint64(22, false);
      if (epoch === 0n) throw new Error('Call media object declares an invalid membership epoch.');
      const callId = object.slice(6, 22), senderDeviceId = object.slice(30, 46);
      if (callId.every(byte => byte === 0) || senderDeviceId.every(byte => byte === 0)) throw new Error('Call media object declares an invalid track identity.');
      // Both audio and video use the exact Rust track/fragment validator shared with native clients.
      const objectPtr = alloc(object.length), callPtr = alloc(16), senderPtr = alloc(16), outputPtr = alloc(900);
      try {
        write(objectPtr, object); write(callPtr, callId); write(senderPtr, senderDeviceId);
        const n = exports.serein_core_call_media_object_extract(objectPtr, object.length, mediaKind,
          callPtr, epoch, senderPtr, outputPtr, 900);
        if (n <= 0 || n > 900) throw new Error('Call media object header or fragment is invalid.');
        const fragment = copy(outputPtr, n);
        return Object.freeze({ mediaKind, callId, membershipEpoch: epoch, senderDeviceId, fragment });
      } finally {
        release(objectPtr, object.length); release(callPtr, 16); release(senderPtr, 16);
        wipe(outputPtr, 900); release(outputPtr, 900);
      }
    },
    async createCallPacketReassembler() {
      await ready; requireWasmRatchet();
      if (typeof exports.serein_core_call_packet_reassembler_new !== 'function') throw new Error('Updated shared WASM core is required for call-packet reassembly.');
      let handle = exports.serein_core_call_packet_reassembler_new() >>> 0;
      if (!handle) throw new Error('Call packet reassembler allocation failed.');
      return Object.freeze({
        push(objectValue, monotonicMs = Math.floor(globalThis.performance.now())) {
          if (!handle) throw new Error('Call packet reassembler is closed.');
          if (!objectValue || typeof objectValue !== 'object') throw new TypeError('A MOQT call object with objectId and payload is required.');
          const { objectId } = objectValue;
          if (typeof objectId !== 'bigint' || objectId < 0n || objectId > 0xffffffffffffffffn) throw new RangeError('MOQT call object ID must be an unsigned 64-bit BigInt.');
          const packet = bytes(objectValue.payload, 'call object packet');
          if (packet.length < 90 || packet.length > 900) throw new RangeError('Call object packet size is invalid.');
          if (!Number.isSafeInteger(monotonicMs) || monotonicMs < 0) throw new RangeError('A monotonic millisecond timestamp is required.');
          const packetView = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
          const isFragment = packet[0] === 0x53 && packet[1] === 0x43 && packet[2] === 0x4d && packet[3] === 0x50;
          if (!isFragment) throw new RangeError('SCMP-wrapped call objects are required.');
          const declared = packetView.getUint32(16, false);
          if (declared < 101 || declared > 2 * 1024 * 1024)
            throw new RangeError('Declared call frame length is invalid.');
          const inputPtr = alloc(packet.length), outputCapacity = declared, outputPtr = alloc(outputCapacity);
          try {
            write(inputPtr, packet);
            const written = exports.serein_core_call_packet_reassembler_push(handle, inputPtr, packet.length, objectId, BigInt(monotonicMs), outputPtr, outputCapacity);
            if (written < 0) throw new Error(`Call packet reassembly failed (${written}).`);
            return written === 0 ? null : copy(outputPtr, written);
          } finally { wipe(outputPtr, outputCapacity); release(inputPtr, packet.length); release(outputPtr, outputCapacity); }
        },
        close() { if (handle) { exports.serein_core_call_packet_reassembler_free(handle); handle = 0; } },
      });
    },
    async serverIdentityBootstrap(certificateValue) {
      await ready; requireWasmRatchet();
      const certificate = bytes(certificateValue, 'server identity certificate');
      if (certificate.length < 160 || certificate.length > 232) throw new RangeError('Server identity certificate length is invalid.');
      const certPtr = alloc(certificate.length), pinPtr = alloc(94);
      try {
        write(certPtr, certificate);
        if (exports.serein_server_identity_bootstrap(certPtr, certificate.length, pinPtr, 94) !== 1)
          throw new Error('Server identity certificate is invalid or unauthenticated. Bootstrap requires platform-validated HTTPS.');
        return copy(pinPtr, 94);
      } finally { wipe(pinPtr, 94); release(certPtr, certificate.length); release(pinPtr, 94); }
    },
    async serverIdentityUpdate(certificateValue, pinValue) {
      await ready; requireWasmRatchet();
      const certificate = bytes(certificateValue, 'server identity certificate');
      const pin = bytes(pinValue, 'existing server identity pin', 94).slice();
      if (certificate.length < 160 || certificate.length > 232) throw new RangeError('Server identity certificate length is invalid.');
      const certPtr = alloc(certificate.length), pinPtr = alloc(94);
      try {
        write(certPtr, certificate); write(pinPtr, pin);
        if (exports.serein_server_identity_update(certPtr, certificate.length, pinPtr, 94) !== 1)
          throw new Error('Server identity update failed recovery-key, server-ID, or generation checks.');
        return copy(pinPtr, 94);
      } finally { pin.fill(0); wipe(pinPtr, 94); release(certPtr, certificate.length); release(pinPtr, 94); }
    },
    async serverIdentityVerifyProof(certificateValue, challengeValue, signatureValue) {
      await ready; requireWasmRatchet();
      const certificate = bytes(certificateValue, 'server identity certificate');
      const challenge = bytes(challengeValue, 'fresh server identity challenge');
      const signature = bytes(signatureValue, 'server identity proof signature');
      if (certificate.length < 160 || certificate.length > 232 || challenge.length < 16 || challenge.length > 64 || signature.length < 8 || signature.length > 72)
        throw new RangeError('Server identity proof inputs exceed protocol bounds.');
      const values = [certificate, challenge, signature], pointers = values.map(value => alloc(value.length));
      try {
        values.forEach((value, i) => write(pointers[i], value));
        if (exports.serein_server_identity_verify_proof(pointers[0], certificate.length, pointers[1], challenge.length, pointers[2], signature.length) !== 1)
          throw new Error('Server identity possession proof is invalid.');
        return true;
      } finally { values.forEach((value, i) => { wipe(pointers[i], value.length); release(pointers[i], value.length); }); }
    },
    get webCallAvailable() {
      return ['serein_web_call_new', 'serein_web_call_step', 'serein_web_call_free']
        .every(name => typeof exports?.[name] === 'function') && this.webTransportBindingAvailable;
    },
    get roomCallAvailable() {
      return [
        'serein_core_call_handshake_transcript_for_room',
        'serein_core_call_room_new',
        'serein_core_call_room_stage',
        'serein_core_call_room_wrap_for',
        'serein_core_call_room_install_from',
        'serein_core_call_room_ready_signing_bytes',
        'serein_core_call_room_commit',
        'serein_core_call_room_seal_for_signature',
        'serein_core_call_room_attach_signature',
        'serein_core_call_room_open',
        'serein_core_call_room_candidate_inspect',
        'serein_core_call_room_packetize',
        'serein_core_call_room_media_objects_encode',
        'serein_core_call_room_media_object_extract',
        'serein_core_call_room_packet_reassembler_new',
        'serein_core_call_room_packet_reassembler_push',
        'serein_core_call_room_packet_reassembler_free',
      ].every(name => typeof exports?.[name] === 'function');
    },
    /** One browser MoQT session in shared Rust. JS only moves bytes between it and WebTransport. */
    async createWebCallSession(deviceIdBytes) {
      await ready;
      if (!this.webCallAvailable) throw new Error('This browser build does not contain the shared WebTransport call session.');
      const device = bytes(deviceIdBytes, 'local device ID', 16);
      const devicePtr = alloc(16);
      let handle = 0;
      try { write(devicePtr, device); handle = exports.serein_web_call_new(devicePtr) >>> 0; }
      finally { release(devicePtr, 16); }
      if (!handle) throw new Error('The shared WebTransport call session could not be created.');
      const CAPACITY = 112 * 1024;
      const decoder = new TextDecoder('utf-8', { fatal: true });
      function close() { if (handle) { exports.serein_web_call_free(handle); handle = 0; } }
      function step(op, input, a = 0n, b = 0n, c = 0n) {
        if (!handle) throw new Error('The WebTransport call session is closed.');
        const value = bytes(input, 'WebTransport call input');
        if (!value.length || value.length > 45 * 1024) throw new RangeError('WebTransport call input is outside its bound.');
        let inPtr = 0, outPtr = 0;
        try {
          inPtr = alloc(value.length);
          outPtr = alloc(CAPACITY);
          write(inPtr, value);
          const written = exports.serein_web_call_step(handle, op, BigInt(a), BigInt(b), BigInt(c), inPtr, value.length, outPtr, CAPACITY);
          // -2 is a lossy media object the shared core refused; every other refusal is terminal.
          if (written === -2) return null;
          if (written < 0) { close(); throw new Error('The shared call session rejected WebTransport input.'); }
          return copy(outPtr, written);
        } finally { wipe(inPtr, value.length); wipe(outPtr, CAPACITY); release(inPtr, value.length); release(outPtr, CAPACITY); }
      }
      const json = (op, input, a, b, c) => {
        const out = step(op, input, a, b, c);
        if (!out) return null;
        try { return JSON.parse(decoder.decode(out)); } finally { out.fill(0); }
      };
      return Object.freeze({
        setup: ticketBytes => step(1, ticketBytes),
        receiveControl: chunk => json(2, chunk),
        control: wire => step(3, wire),
        request: params => json(4, encoder.encode(JSON.stringify(params))),
        response: (streamId, wire) => json(5, wire, BigInt(streamId)),
        object: ({ trackAlias, groupId, objectId, payload }) => step(6, payload, BigInt(trackAlias), BigInt(groupId), BigInt(objectId)),
        receiveObject: wire => json(7, wire),
        clear: callIdBytes => { step(8, bytes(callIdBytes, 'call ID', 16)); },
        close,
      });
    },
    get webTransportBindingAvailable() {
      return typeof exports?.serein_server_identity_verify_webtransport_binding === 'function';
    },
    async serverIdentityVerifyWebTransportBinding({ certificate, pin, origin, authority, path, certificateHash, notBefore, notAfter, challenge, signature }) {
      await ready;
      if (!this.webTransportBindingAvailable) throw new Error('Shared WebTransport binding verifier is unavailable.');
      if (![notBefore, notAfter].every(n => Number.isSafeInteger(n) && n > 0) ||
          typeof origin !== 'string' || origin.length > 2048 ||
          typeof authority !== 'string' || authority.length > 260 ||
          typeof path !== 'string' || path.length > 256)
        throw new Error('Invalid signed WebTransport endpoint fields.');
      const input = [bytes(certificate, 'server identity certificate'), bytes(pin, 'server identity pin', 94),
        encoder.encode(origin), encoder.encode(authority), encoder.encode(path), bytes(certificateHash, 'TLS leaf digest', 32),
        bytes(challenge, 'WebTransport binding challenge', 32), bytes(signature, 'binding signature')];
      if (input[0].length < 160 || input[0].length > 232 || input[7].length < 8 || input[7].length > 72)
        throw new Error('Invalid WebTransport binding proof size.');
      const ptr = [];
      try {
        for (const value of input) { const p = alloc(value.length); ptr.push(p); write(p, value); }
        const now = BigInt(Math.floor(Date.now() / 1000));
        if (exports.serein_server_identity_verify_webtransport_binding(
          ptr[0], input[0].length, ptr[1], 94, ptr[2], input[2].length, ptr[3], input[3].length,
          ptr[4], input[4].length, ptr[5], BigInt(notBefore), BigInt(notAfter), now,
          ptr[6], 32, ptr[7], input[7].length) !== 1)
          throw new Error('WebTransport endpoint failed pinned identity, signature, or validity checks.');
        return true;
      } finally { ptr.forEach((p, i) => { wipe(p, input[i].length); release(p, input[i].length); }); }
    },
    registrationPasswordRequirements(value) {
      if (!exports) return null;
      const input = encoder.encode(String(value || ''));
      const ptr = input.length ? exports.serein_core_alloc(input.length) : 0;
      if (input.length && !ptr) return null;
      try {
        if (input.length) new Uint8Array(exports.memory.buffer, ptr, input.length).set(input);
        const mask = exports.serein_core_registration_password_requirements(ptr, input.length);
        return { length: !!(mask & 1), upper: !!(mask & 2), lower: !!(mask & 4), digit: !!(mask & 8), bytes: !!(mask & 16) };
      } finally { if (ptr) exports.serein_core_dealloc(ptr, input.length); }
    },
    async createCallEphemeralKeys() {
      await ready; requireWasmRatchet();
      if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== 'function') throw new Error('A secure Web Crypto random source is required for call setup.');
      const entropy = globalThis.crypto.getRandomValues(new Uint8Array(64));
      const private1 = entropy.slice(0, 32), private2 = entropy.slice(32);
      const private1Ptr = alloc(32), private2Ptr = alloc(32), public1Ptr = alloc(32), public2Ptr = alloc(32);
      let handle = 0;
      try {
        write(private1Ptr, private1); write(private2Ptr, private2);
        handle = exports.serein_core_call_handshake_ephemeral_new(private1Ptr, private2Ptr) >>> 0;
        if (!handle) throw new Error('Fresh independent call ephemeral keys were rejected.');
        if (exports.serein_core_call_handshake_ephemeral_public(handle, public1Ptr, public2Ptr) !== 1) throw new Error('Call ephemeral public keys could not be read.');
        const wrapped = wrapCallEphemeralKeys(handle, copy(public1Ptr, 32), copy(public2Ptr, 32));
        handle = 0;
        return wrapped;
      } finally {
        entropy.fill(0); private1.fill(0); private2.fill(0);
        wipe(private1Ptr, 32); wipe(private2Ptr, 32);
        release(private1Ptr, 32); release(private2Ptr, 32); release(public1Ptr, 32); release(public2Ptr, 32);
        if (handle) exports.serein_core_call_handshake_ephemeral_free(handle);
      }
    },
    async createCallHandshakeTranscript({ callId: callValue, membershipEpoch, relayNonce: nonceValue,
      mediaProfile, cipherSuite = 2, roomCommitment: roomCommitmentValue = null,
      initiatorDeviceId: initiatorIdValue, initiatorLayer1Public: initiatorLayer1Value,
      initiatorLayer2Public: initiatorLayer2Value, initiatorSigningPublicSec1: initiatorSignerValue,
      responderDeviceId: responderIdValue, responderLayer1Public: responderLayer1Value,
      responderLayer2Public: responderLayer2Value, responderSigningPublicSec1: responderSignerValue }) {
      await ready; requireWasmRatchet();
      if (!Number.isInteger(cipherSuite) || (cipherSuite !== 1 && cipherSuite !== 2))
        throw new Error('Requested call cipher suite is unsupported or unknown.');
      if (cipherSuite === 2 && !this.callSuiteExportsAvailable)
        throw new Error('Rebuild frontend/web/serein_core.wasm to use suite 2 (AES-256-GCM + ChaCha20-Poly1305).');
      const callId = bytes(callValue, 'call ID', 16), nonce = bytes(nonceValue, 'public relay nonce', 32);
      const roomCommitment = roomCommitmentValue ? bytes(roomCommitmentValue, 'room commitment', 32) : null;
      const initiatorId = bytes(initiatorIdValue, 'initiator device ID', 16);
      const initiatorLayer1 = bytes(initiatorLayer1Value, 'initiator Layer 1 ephemeral key', 32);
      const initiatorLayer2 = bytes(initiatorLayer2Value, 'initiator Layer 2 ephemeral key', 32);
      const initiatorSigner = bytes(initiatorSignerValue, 'initiator P-256 signing key', 65);
      const responderId = bytes(responderIdValue, 'responder device ID', 16);
      const responderLayer1 = bytes(responderLayer1Value, 'responder Layer 1 ephemeral key', 32);
      const responderLayer2 = bytes(responderLayer2Value, 'responder Layer 2 ephemeral key', 32);
      const responderSigner = bytes(responderSignerValue, 'responder P-256 signing key', 65);
      if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1) throw new RangeError('Call membership epoch must be a positive safe integer.');
      if (!Number.isInteger(mediaProfile) || mediaProfile < 1 || mediaProfile > 65535) throw new RangeError('Call media profile must be a nonzero uint16.');
      if (roomCommitment && typeof exports.serein_core_call_handshake_transcript_for_room !== 'function')
        throw new Error('Updated shared WASM core is required for room-bound call handshakes.');
      const values = [callId, nonce, initiatorId, initiatorLayer1, initiatorLayer2, initiatorSigner,
        responderId, responderLayer1, responderLayer2, responderSigner];
      if (roomCommitment) values.push(roomCommitment);
      const pointers = values.map(value => alloc(value.length));
      try {
        values.forEach((value, index) => write(pointers[index], value));
        const useSuiteForRoom = roomCommitment && typeof exports.serein_core_call_handshake_transcript_for_room_with_suite === 'function';
        const useSuitePair = !roomCommitment && typeof exports.serein_core_call_handshake_transcript_new_with_suite === 'function';
        const handle = roomCommitment
          ? (useSuiteForRoom
            ? exports.serein_core_call_handshake_transcript_for_room_with_suite(
              pointers[0], BigInt(membershipEpoch), pointers[1], mediaProfile, cipherSuite, pointers[10],
              pointers[2], pointers[3], pointers[4], pointers[5],
              pointers[6], pointers[7], pointers[8], pointers[9])
            : exports.serein_core_call_handshake_transcript_for_room(
              pointers[0], BigInt(membershipEpoch), pointers[1], mediaProfile, pointers[10],
              pointers[2], pointers[3], pointers[4], pointers[5],
              pointers[6], pointers[7], pointers[8], pointers[9]))
          : (useSuitePair
            ? exports.serein_core_call_handshake_transcript_new_with_suite(
              pointers[0], BigInt(membershipEpoch), pointers[1], mediaProfile, cipherSuite,
              pointers[2], pointers[3], pointers[4], pointers[5],
              pointers[6], pointers[7], pointers[8], pointers[9])
            : exports.serein_core_call_handshake_transcript_new(
              pointers[0], BigInt(membershipEpoch), pointers[1], mediaProfile,
              pointers[2], pointers[3], pointers[4], pointers[5],
              pointers[6], pointers[7], pointers[8], pointers[9]));
        if (!handle) throw new Error('Call transcript fields, device keys, or ephemeral shares were invalid.');
        return wrapHandshakeTranscript(handle);
      } finally { values.forEach((value, index) => { wipe(pointers[index], value.length); release(pointers[index], value.length); }); }
    },
    async encodeCallPublicShares(ephemeralKeys, videoCapabilities = 0) {
      await ready; requireWasmRatchet();
      if (!ephemeralKeys || !ephemeralKeys.publicKeys) throw new TypeError('Live shared-core call ephemeral keys are required.');
      if (!Number.isInteger(videoCapabilities) || videoCapabilities < 0 || videoCapabilities > 3)
        throw new RangeError('Video capability mask is invalid.');
      const layer1 = bytes(ephemeralKeys.publicKeys.layer1, 'Layer 1 public share', 32);
      const layer2 = bytes(ephemeralKeys.publicKeys.layer2, 'Layer 2 public share', 32);
      const payload = new Uint8Array(videoCapabilities ? 65 : 64); payload.set(layer1); payload.set(layer2, 32);
      if (videoCapabilities) payload[64] = videoCapabilities;
      try { return await window.SereinCore.encodeCallSetupBody({ kind: 'key_share', phase: 1, payload }); }
      finally { payload.fill(0); }
    },
    async encodeCallTranscriptSignature({ canonicalTranscript: transcriptValue, signatureDer: signatureValue }) {
      await ready; requireWasmRatchet();
      const transcript = bytes(transcriptValue, 'canonical call transcript');
      const signature = bytes(signatureValue, 'DER transcript signature');
      if (!transcript.length || transcript.length > 4096 || signature.length < 8 || signature.length > 72) throw new RangeError('Call transcript/signature exceeds protocol bounds.');
      const hash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', transcript));
      const payload = new Uint8Array(hash.length + signature.length); payload.set(hash); payload.set(signature, hash.length);
      try { return await window.SereinCore.encodeCallSetupBody({ kind: 'key_share', phase: 2, payload }); }
      finally { hash.fill(0); payload.fill(0); }
    },
    async encodeCallKeyConfirmation(establishedHandshake) {
      if (!establishedHandshake || typeof establishedHandshake.makeKeyConfirmation !== 'function') throw new TypeError('Live established call handshake is required.');
      const confirmation = establishedHandshake.makeKeyConfirmation();
      try { return await window.SereinCore.encodeCallSetupBody({ kind: 'key_confirmation', phase: 1, payload: confirmation }); }
      finally { confirmation.fill(0); }
    },
    /** Build the canonical rejoin-proof body the shared core expects: kind 9,
     *  phase 1, payload `[0x52, nonce32, tag32]`. The core validates and
     *  canonicalises it, so no client can invent a different layout. */
    async encodeRejoinProofBody({ nonce: nonceValue, tag: tagValue }) {
      const nonce = bytes(nonceValue, 'rejoin nonce', 32);
      const tag = bytes(tagValue, 'rejoin proof tag', 32);
      if (nonce.every(byte => byte === 0)) throw new RangeError('Rejoin nonce cannot be zero.');
      if (tag.every(byte => byte === 0)) throw new RangeError('Rejoin proof tag cannot be zero.');
      const payload = new Uint8Array(65);
      payload[0] = 0x52;
      payload.set(nonce, 1);
      payload.set(tag, 33);
      try { return await window.SereinCore.encodeCallSetupBody({ kind: 'rejoin_proof', phase: 1, payload }); }
      finally { payload.fill(0); }
    },
    async encodeCallSetupBody({ kind, phase, payload: payloadValue }) {
      await ready; requireWasmRatchet();
      const kindValue = ({ key_share: 1, key_confirmation: 2, rejoin_proof: 9, media_ready: 11, keyframe_request: 12 })[kind] || kind;
      if (![1, 2, 9, 11, 12].includes(kindValue) || !Number.isInteger(phase) || phase < 1 || phase > 255) throw new RangeError('Call setup kind or phase is invalid.');
      const payload = bytes(payloadValue, 'call setup phase payload');
      if (!payload.length || payload.length > 104) throw new RangeError('Call setup phase payload exceeds protocol bounds.');
      if (kindValue === 1 && phase === 1
        && (![64, 65].includes(payload.length)
          || payload.length === 65 && (!payload[64] || (payload[64] & ~3))))
        throw new RangeError('Public-share body must contain two shares and a nonzero, known capability byte.');
      if (kindValue === 9 && (phase !== 1 || payload.length !== 65 || payload[0] !== 0x52))
        throw new RangeError('Rejoin proof body must be phase 1 with a 0x52-tagged 65-byte payload.');
      const inputPtr = alloc(payload.length), outputPtr = alloc(payload.length + 2);
      try {
        write(inputPtr, payload);
        const n = exports.serein_core_call_setup_body_encode(kindValue, phase, inputPtr, payload.length, outputPtr, payload.length + 2);
        if (n <= 0) throw new Error(`Shared call setup body encoding failed (${n}).`);
        return copy(outputPtr, n);
      } finally { wipe(inputPtr, payload.length); release(inputPtr, payload.length); wipe(outputPtr, payload.length + 2); release(outputPtr, payload.length + 2); }
    },
    async decodeCallSetupBody({ kind, body: bodyValue }) {
      await ready; requireWasmRatchet();
      const kindValue = ({ key_share: 1, key_confirmation: 2, rejoin_proof: 9, media_ready: 11, keyframe_request: 12 })[kind] || kind;
      if (![1, 2, 9, 11, 12].includes(kindValue)) throw new RangeError('Call setup kind is invalid.');
      const body = bytes(bodyValue, 'versioned call setup body');
      if (body.length < 3 || body.length > 110) throw new RangeError('Call setup body size is invalid.');
      const bodyPtr = alloc(body.length), phasePtr = alloc(1), payloadPtr = alloc(104);
      try {
        write(bodyPtr, body);
        const n = exports.serein_core_call_setup_body_decode(kindValue, bodyPtr, body.length, phasePtr, payloadPtr, 104);
        if (n <= 0) throw new Error(`Shared call setup body decoding failed (${n}).`);
        return Object.freeze({ phase: new Uint8Array(exports.memory.buffer, phasePtr, 1)[0], payload: copy(payloadPtr, n) });
      } finally { wipe(bodyPtr, body.length); release(bodyPtr, body.length); wipe(phasePtr, 1); release(phasePtr, 1); wipe(payloadPtr, 104); release(payloadPtr, 104); }
    },
    /** Shared-core call cipher-suite metadata and negotiation helpers.
     *  Suite 2 (AES-256-GCM + ChaCha20-Poly1305) is preferred whenever both peers
     *  support it and the rebuilt WASM exposes suite exports. Suite 1 (dual
     *  AES-256-GCM) remains strictly for explicit legacy v1 compatibility. */
    get callSuiteExportsAvailable() {
      return typeof exports?.serein_core_call_suite_supported_mask === 'function'
        && typeof exports?.serein_core_call_suite_is_implemented === 'function'
        && typeof exports?.serein_core_call_suite_distinct_algorithms === 'function'
        && typeof exports?.serein_core_call_suite_negotiate === 'function';
    },
    async callSuiteInfo() {
      await ready; requireWasmRatchet();
      if (!this.callSuiteExportsAvailable) {
        return Object.freeze({
          available: false,
          supportedMask: 1,
          knownMask: 3,
          activeSuite: 1,
          distinctAlgorithms: false,
          v2Implemented: false,
          migrationPolicy: 'prefer_v2_aes256gcm_chacha20poly1305_legacy_v1_explicit_only_fail_closed_on_mismatch',
          note: 'Rebuild frontend/web/serein_core.wasm to enable suite 2 (AES-256-GCM + ChaCha20-Poly1305).',
        });
      }
      const supportedMask = exports.serein_core_call_suite_supported_mask();
      const knownMask = exports.serein_core_call_suite_known_mask();
      const v2Implemented = exports.serein_core_call_suite_is_implemented(2) === 1;
      const activeSuite = v2Implemented ? 2 : 1;
      return Object.freeze({
        available: true,
        supportedMask,
        knownMask,
        activeSuite,
        distinctAlgorithms: exports.serein_core_call_suite_distinct_algorithms(activeSuite) === 1,
        v2Implemented,
        migrationPolicy: 'prefer_v2_aes256gcm_chacha20poly1305_legacy_v1_explicit_only_fail_closed_on_mismatch',
      });
    },
    async negotiateCallSuite({ localMask = 3, peerMask = 3 } = {}) {
      await ready; requireWasmRatchet();
      if (!Number.isInteger(localMask) || localMask < 0 || localMask > 0xffff
        || !Number.isInteger(peerMask) || peerMask < 0 || peerMask > 0xffff)
        throw new RangeError('Call cipher-suite masks must be 16-bit integers.');
      if (!this.callSuiteExportsAvailable) {
        // Strict fail-closed fallback on an older prebuilt WASM (only suite 1 exists inside it).
        if (localMask === 0 || peerMask === 0) throw new Error('Call cipher-suite mask cannot be empty.');
        if ((localMask & ~3) !== 0 || (peerMask & ~3) !== 0) throw new Error('Unknown call cipher suite bit.');
        const mutual = localMask & peerMask;
        if (mutual === 0) throw new Error('No mutually supported call cipher suite.');
        if ((mutual & 1) === 0) throw new Error('Rebuild frontend/web/serein_core.wasm to use suite 2 (AES-256-GCM + ChaCha20-Poly1305).');
        return 1;
      }
      const result = exports.serein_core_call_suite_negotiate(localMask, peerMask);
      if (result > 0) return result;
      const messages = {
        '-1': 'Call cipher-suite mask cannot be empty.',
        '-2': 'Unknown call cipher suite bit.',
        '-3': 'Requested call cipher suite is reserved but not implemented in this build.',
        '-4': 'No mutually supported call cipher suite.',
      };
      throw new Error(messages[String(result)] || `Call cipher-suite negotiation failed (${result}).`);
    },
    /** Shared-core call audio profile selection (1 = Opus, 2 = PCM16). */
    async callAudioProfile({ localPlatform = 0, peerPlatform = 0 } = {}) {
      await ready;
      const clamp = value => (Number.isInteger(value) && value >= 0 && value <= 3 ? value : 0);
      return exports.serein_core_call_audio_profile(clamp(localPlatform), clamp(peerPlatform));
    },
    /** Select profiles for the exact authenticated device pair. Zero masks disable video. */
    async callMediaProfiles({ localPlatform = 0, peerPlatform = 0,
      localVideoCapabilities = 0, peerVideoCapabilities = 0 } = {}) {
      await ready; requireWasmRatchet();
      const inputs = [localPlatform, peerPlatform, localVideoCapabilities, peerVideoCapabilities];
      if (!inputs.every(value => Number.isInteger(value) && value >= 0 && value <= 255))
        throw new RangeError('Call platform and capability values must be bytes.');
      const packed = exports.serein_core_call_media_profiles(...inputs);
      const audio = exports.serein_core_call_media_audio_profile(packed);
      return Object.freeze({ packed, audio, video: exports.serein_core_call_media_video_profile(packed) });
    },
    /** PCM16 frame size for the profile (0 for Opus). */
    async callAudioFrameBytes(profile) {
      await ready;
      if (!Number.isInteger(profile) || profile < 0 || profile > 0xffff) throw new RangeError('Call audio profile is out of range.');
      return exports.serein_core_call_audio_frame_bytes(profile);
    },
    async createCallLifecycle({ callId: callValue, localDeviceId: localValue }) {
      await ready; requireWasmRatchet();
      const callId = bytes(callValue, 'call ID', 16), local = bytes(localValue, 'local device ID', 16);
      const callPtr = alloc(16), localPtr = alloc(16);
      write(callPtr, callId); write(localPtr, local);
      let handle;
      try { handle = exports.serein_core_call_lifecycle_new(callPtr, localPtr) >>> 0; }
      finally { wipe(callPtr, 16); wipe(localPtr, 16); release(callPtr, 16); release(localPtr, 16); }
      if (!handle) throw new Error('Shared call lifecycle rejected its identifiers.');
      let open = true;
      const phaseNames = ['creating', 'ringing', 'connecting', 'connected', 'reconnecting', 'ended'];
      const reasonCodes = { local_end: 1, remote_end: 2, declined: 3, ring_timeout: 4, setup_timeout: 5, authorization_failed: 6, media_failed: 7, reconnect_expired: 8 };
      function ensureOpen() { if (!open) throw new Error('Call lifecycle is closed.'); }
      function status(code, operation) {
        if (code === 1) return true;
        const labels = { '-1': 'invalid input', '-2': 'invalid state transition', '-3': 'answer came from an uninvited device', '-4': 'authenticated setup or media readiness is incomplete', '-5': 'bounded invite capacity was exceeded' };
        throw new Error(`${operation}: ${labels[String(code)] || `shared core error ${code}`}.`);
      }
      function withDevice(deviceValue, operation) {
        ensureOpen(); const device = bytes(deviceValue, 'device ID', 16), ptr = alloc(16);
        try { write(ptr, device); status(exports[operation](handle, ptr), operation); }
        finally { wipe(ptr, 16); release(ptr, 16); }
      }
      return Object.freeze({
        get phase() { ensureOpen(); const value = exports.serein_core_call_lifecycle_phase(handle); if (value < 0 || value > 5) throw new Error('Shared call lifecycle returned an invalid phase.'); return phaseNames[value]; },
        get connectedElapsedMs() { ensureOpen(); const value = exports.serein_core_call_lifecycle_connected_elapsed_ms(handle, monotonicMilliseconds()); return value < 0n ? null : Number(value); },
        inviteDelivered(deviceId) { withDevice(deviceId, 'serein_core_call_lifecycle_invite_delivered'); },
        answerWon(deviceId) { withDevice(deviceId, 'serein_core_call_lifecycle_answer_won'); },
        peerIdentityVerified() { ensureOpen(); status(exports.serein_core_call_lifecycle_peer_identity_verified(handle), 'Peer identity gate'); },
        verifyMembershipEpoch(expected, peer) {
          ensureOpen(); if (!Number.isSafeInteger(expected) || expected < 1 || !Number.isSafeInteger(peer) || peer < 1) throw new RangeError('Membership epochs must be positive safe integers.');
          status(exports.serein_core_call_lifecycle_epoch_verified(handle, BigInt(expected), BigInt(peer)), 'Membership epoch gate');
        },
        confirmLayer1() { ensureOpen(); status(exports.serein_core_call_lifecycle_layer1_confirmed(handle), 'Layer 1 confirmation'); },
        confirmLayer2() { ensureOpen(); status(exports.serein_core_call_lifecycle_layer2_confirmed(handle), 'Layer 2 confirmation'); },
        confirmMutualMedia() { ensureOpen(); status(exports.serein_core_call_lifecycle_mutual_media_confirmed(handle), 'Mutual media readiness'); },
        get mutualMediaReady() { ensureOpen(); return exports.serein_core_call_lifecycle_mutual_media_ready(handle) === 1; },
        mediaReady() { ensureOpen(); status(exports.serein_core_call_lifecycle_media_ready(handle, monotonicMilliseconds()), 'Media readiness'); },
        beginReconnect() { ensureOpen(); status(exports.serein_core_call_lifecycle_begin_reconnect(handle, monotonicMilliseconds()), 'Reconnect'); },
        resumeConnected() { ensureOpen(); status(exports.serein_core_call_lifecycle_resume_connected(handle, monotonicMilliseconds()), 'Reconnect resume'); },
        end(reason = 'local_end') { ensureOpen(); const code = reasonCodes[reason]; if (!code) throw new RangeError('Call end reason is invalid.'); status(exports.serein_core_call_lifecycle_end(handle, code, monotonicMilliseconds()), 'End call'); },
        close() { if (open) { exports.serein_core_call_lifecycle_free(handle); handle = 0; open = false; } },
      });
    },
    /** One mutual media-readiness attempt (see `media_readiness` in the shared core).
     *  Both endpoints must declare the profile they run and then prove they decoded
     *  at least one of the peer's frames before either side may report Connected. */
    async createMediaReadiness({ profile, sampleRate, frameBytes, nonce: nonceValue }) {
      await ready; requireWasmRatchet();
      if (!Number.isInteger(profile) || profile < 1 || profile > 2) throw new RangeError('Call audio profile must be 1 (Opus) or 2 (PCM16).');
      if (!Number.isInteger(sampleRate) || sampleRate <= 0 || sampleRate > 192_000) throw new RangeError('Sample rate is out of range.');
      if (!Number.isInteger(frameBytes) || frameBytes <= 0 || frameBytes > 4096) throw new RangeError('Frame size is out of range.');
      const nonce = bytes(nonceValue, 'media readiness nonce', 32);
      if (nonce.every(byte => byte === 0)) throw new RangeError('Media readiness nonce cannot be zero.');
      const noncePtr = alloc(32);
      let handle;
      try { write(noncePtr, nonce); handle = exports.serein_core_media_readiness_new(profile, sampleRate, frameBytes, noncePtr) >>> 0; }
      finally { wipe(noncePtr, 32); release(noncePtr, 32); }
      if (!handle) throw new Error('Shared media readiness rejected its profile or nonce.');
      let open = true;
      function ensureOpen() { if (!open) throw new Error('Media readiness attempt is closed.'); }
      const failureLabels = {
        '-1': 'invalid media-readiness input', '-2': 'the endpoints are running different audio profiles',
        '-3': 'a media-readiness message arrived out of order', '-4': 'duplicate media-readiness message',
        '-5': 'a media-readiness proof echoed the wrong nonce', '-6': 'media readiness is not ready yet',
        '-7': 'media readiness already failed for this call',
      };
      function status(code) {
        if (code > 0) return code;
        throw new Error(`Media readiness: ${failureLabels[String(code)] || `shared core error ${code}`}.`);
      }
      function body(operation, ...args) {
        ensureOpen();
        const capacity = 128, ptr = alloc(capacity);
        try {
          const n = exports[operation](handle, ...args, ptr, capacity);
          if (n === 0) throw new Error('Media readiness body exceeded its fixed buffer.');
          if (n < 0) status(Number(n));
          return copy(ptr, n);
        } finally { wipe(ptr, capacity); release(ptr, capacity); }
      }
      return Object.freeze({
        get status() { ensureOpen(); return exports.serein_core_media_readiness_status(handle); },
        get localReady() { ensureOpen(); return (exports.serein_core_media_readiness_status(handle) & 1) !== 0; },
        get peerProven() { ensureOpen(); return (exports.serein_core_media_readiness_status(handle) & 2) !== 0; },
        get mutual() { ensureOpen(); return (exports.serein_core_media_readiness_status(handle) & 4) !== 0; },
        declareBody() { return body('serein_core_media_readiness_declare_body'); },
        proofBody(decodedFrames) {
          if (!Number.isInteger(decodedFrames) || decodedFrames < 1 || decodedFrames > 0xffffffff) throw new RangeError('A readiness proof needs at least one decoded frame.');
          return body('serein_core_media_readiness_proof_body', decodedFrames);
        },
        noteLocalReady(encoderStarted, decoderReady) {
          ensureOpen();
          status(exports.serein_core_media_readiness_local_ready(handle, encoderStarted ? 1 : 0, decoderReady ? 1 : 0));
          return true;
        },
        /** Accept the peer's declare (phase 1) or proof (phase 2) phase payload. */
        accept(phase, payload) {
          ensureOpen();
          if (!Number.isInteger(phase) || (phase !== 1 && phase !== 2)) throw new RangeError('Media readiness phase must be 1 or 2.');
          const data = bytes(payload, 'media readiness payload');
          if (!data.length || data.length > 200) throw new RangeError('Media readiness payload is out of bounds.');
          const ptr = alloc(data.length);
          try { write(ptr, data); status(exports.serein_core_media_readiness_accept(handle, phase, ptr, data.length)); return true; }
          finally { wipe(ptr, data.length); release(ptr, data.length); }
        },
        nonce() { ensureOpen(); const ptr = alloc(32); try { const n = exports.serein_core_media_readiness_nonce(handle, ptr, 32); if (n !== 32) throw new Error('Media readiness nonce copy failed.'); return copy(ptr, 32); } finally { wipe(ptr, 32); release(ptr, 32); } },
        close() { if (open) { exports.serein_core_media_readiness_free(handle); handle = 0; open = false; } },
      });
    },
    /**
     * Receiver-side gate for the video plane. It refuses delta frames until a keyframe
     * has been accepted, so a decoder can never be fed a mid-GOP stream, and it asks
     * for a keyframe after a decode failure or a long delta run. No pixels, keys or
     * codec state live here: the shared core owns the rule.
     */
    async createVideoReceiver({ profile = 1 } = {}) {
      await ready; requireWasmRatchet();
      if (![1, 2].includes(profile)) throw new RangeError('Unsupported video profile.');
      let handle = exports.serein_core_video_receive_new(profile) >>> 0;
      if (!handle) throw new Error('Shared video plane rejected its profile.');
      let open = true;
      function ensureOpen() { if (!open) throw new Error('Video receiver is closed.'); }
      const failureLabels = {
        '-1': 'video frame header or length is not canonical', '-2': 'video profile is not supported',
        '-3': 'video frame arrived before the first keyframe', '-4': 'the video decoder needs a fresh keyframe',
        '-5': 'the video delta run requires a keyframe now',
      };
      function abort(code) {
        throw new Error(`Video plane: ${failureLabels[String(code)] || `shared core error ${code}`}.`);
      }
      return Object.freeze({
        get synchronized() { ensureOpen(); return (exports.serein_core_video_receive_status(handle) & 1) !== 0; },
        get wantsKeyframe() { ensureOpen(); return (exports.serein_core_video_receive_status(handle) & 2) !== 0; },
        /**
         * Why a keyframe is needed, or `null`: `first_keyframe` at call start,
         * `after_failure` when the decoder lost its reference frames, `periodic_refresh`
         * when the delta run got long. A sender treats the middle one as urgent.
         */
        get demand() {
          ensureOpen();
          return ({ 0: null, 1: 'first_keyframe', 2: 'after_failure', 3: 'periodic_refresh' })[
            Number(exports.serein_core_video_receive_demand(handle))] ?? null;
        },
        get counters() {
          ensureOpen();
          const ptr = alloc(24);
          try {
            if (exports.serein_core_video_receive_counters(handle, ptr) !== 1) throw new Error('Video counters are unavailable.');
            const view = new DataView(exports.memory.buffer);
            const read = offset => Number(view.getBigUint64(ptr + offset, true));
            return Object.freeze({ accepted: read(0), refused: read(8), keyframes: read(16) });
          } finally { release(ptr, 24); }
        },
        /**
         * Decode one frame and gate it. Returns `{ accepted, keyframe, payload }`:
         * `accepted === false` means the frame was a delta frame that arrived before a
         * keyframe and must be dropped rather than decoded.
         */
        accept(frameValue) {
          ensureOpen();
          const frame = bytes(frameValue, 'video frame');
          if (!frame.length || frame.length > 96 * 1024 + 3) throw new RangeError('Video frame is out of bounds.');
          const framePtr = alloc(frame.length), outPtr = alloc(frame.length);
          const lengthPtr = alloc(8), keyframePtr = alloc(1);
          try {
            write(framePtr, frame);
            const code = exports.serein_core_video_receive_accept(handle, framePtr, frame.length,
              lengthPtr, keyframePtr, outPtr, frame.length);
            if (code < 0) abort(code);
            const payloadLength = Number(new DataView(exports.memory.buffer).getUint32(lengthPtr, true));
            const keyframe = new Uint8Array(exports.memory.buffer, keyframePtr, 1)[0] === 1;
            const payload = payloadLength ? copy(outPtr, payloadLength) : new Uint8Array(0);
            return Object.freeze({ accepted: code === 1, keyframe, payload });
          } finally {
            wipe(framePtr, frame.length); release(framePtr, frame.length);
            wipe(outPtr, frame.length); release(outPtr, frame.length);
            release(lengthPtr, 8); release(keyframePtr, 1);
          }
        },
        noteDecodeFailure() {
          ensureOpen();
          if (exports.serein_core_video_receive_note_failure(handle) !== 1) throw new Error('Video receiver rejected the failure report.');
          return true;
        },
        close() { if (open) { exports.serein_core_video_receive_free(handle); handle = 0; open = false; } },
      });
    },
    /**
     * Wrap an already-encoded payload in the canonical video frame header. This frames
     * a buffer; it does not encode pixels. Together with `createVideoReceiver` it is the
     * only video surface this build has — no encoder, no transport, no rendering.
     */
    /**
     * Synchronous framing for hot paths that cannot await (an encoder output callback).
     * Throws until the WASM core is live; `encodeVideoFrame` is the async wrapper for
     * startup code.
     */
    frameVideoPayload(payloadValue, { keyframe = false, profile = 1 } = {}) {
      if (!readyResolved) throw new Error('The shared core is still loading; frame video payloads after ready.');
      requireWasmRatchet();
      if (![1, 2].includes(profile)) throw new RangeError('Unsupported video profile.');
      const payload = bytes(payloadValue, 'video payload');
      if (!payload.length) throw new RangeError('A video frame needs a payload.');
      if (payload.length + 3 > 96 * 1024 + 3) throw new RangeError('Video frame is out of bounds.');
      const capacity = payload.length + 3;
      const payloadPtr = alloc(payload.length), outPtr = alloc(capacity);
      try {
        write(payloadPtr, payload);
        const written = Number(exports.serein_core_video_frame_encode(profile, keyframe ? 1 : 0,
          payloadPtr, payload.length, outPtr, capacity));
        if (written < 0) throw new Error(`Video plane: cannot frame this payload (shared core error ${written}).`);
        return copy(outPtr, written);
      } finally {
        wipe(payloadPtr, payload.length); release(payloadPtr, payload.length);
        release(outPtr, capacity);
      }
    },

    async encodeVideoFrame(payloadValue, { keyframe = false, profile = 1 } = {}) {
      await ready; requireWasmRatchet();
      return this.frameVideoPayload(payloadValue, { keyframe, profile });
    },
    /** Create one volatile room media runtime at an already authenticated epoch tip. */
    async createCallRoomRuntime({ callId: callValue, localDeviceId: localValue, epoch, commitment: commitmentValue, cipherSuite = 2 }) {
      await ready; requireRoomCore();
      if (!Number.isInteger(cipherSuite) || (cipherSuite !== 1 && cipherSuite !== 2))
        throw new RangeError('Room call cipher suite must be 1 or 2.');
      const hasSuiteCtor = typeof exports.serein_core_call_room_new_with_suite === 'function';
      if (cipherSuite === 2 && !hasSuiteCtor)
        throw new Error('Rebuild frontend/web/serein_core.wasm to use suite 2 (AES-256-GCM + ChaCha20-Poly1305) in group rooms.');
      const callId = bytes(callValue, 'call ID', 16), local = bytes(localValue, 'local device ID', 16);
      const commitment = bytes(commitmentValue, 'room epoch commitment', 32);
      if (!Number.isSafeInteger(epoch) || epoch < 1) throw new RangeError('Room epoch must be a positive safe integer.');
      const callPtr = alloc(16), localPtr = alloc(16), commitPtr = alloc(32);
      try {
        write(callPtr, callId); write(localPtr, local); write(commitPtr, commitment);
        const handle = (hasSuiteCtor
          ? exports.serein_core_call_room_new_with_suite(callPtr, localPtr, BigInt(epoch), commitPtr, cipherSuite)
          : exports.serein_core_call_room_new(callPtr, localPtr, BigInt(epoch), commitPtr)) >>> 0;
        if (!handle) throw new Error('Shared core rejected the room runtime identity, epoch tip, or cipher suite.');
        return wrapRoomMediaRuntime(handle);
      } finally {
        wipe(callPtr, 16); wipe(localPtr, 16); wipe(commitPtr, 32);
        release(callPtr, 16); release(localPtr, 16); release(commitPtr, 32);
      }
    },
    /** Derive the deterministic room bootstrap commitment over a pinned roster. */
    async callRoomBootstrapCommitment({ callId: callValue, epoch, roster }) {
      await ready; requireRoomCore();
      const callId = bytes(callValue, 'call ID', 16);
      if (!Number.isSafeInteger(epoch) || epoch < 1) throw new RangeError('Room epoch must be a positive safe integer.');
      const block = encodeRoomRosterBlock(roster);
      const callPtr = alloc(16), blockPtr = alloc(block.length), outPtr = alloc(32);
      try {
        write(callPtr, callId); write(blockPtr, block);
        const status = exports.serein_core_call_room_bootstrap_commitment(callPtr, BigInt(epoch), blockPtr, block.length, outPtr);
        if (status !== 1) throw new Error(`Room bootstrap commitment failed (${status}).`);
        return copy(outPtr, 32);
      } finally {
        wipe(callPtr, 16); wipe(blockPtr, block.length); wipe(outPtr, 32);
        release(callPtr, 16); release(blockPtr, block.length); release(outPtr, 32);
      }
    },
    /** Build a canonical room-candidate control body (version/phase + sorted roster/routes). */
    async encodeRoomCandidate({ predecessorEpoch, predecessorCommitment: predecessorValue, targetEpoch, roster, routes }) {
      await ready; requireRoomCore();
      if (!Number.isSafeInteger(predecessorEpoch) || predecessorEpoch < 1
        || !Number.isSafeInteger(targetEpoch) || targetEpoch <= predecessorEpoch)
        throw new RangeError('Room candidate epochs are invalid.');
      const predecessorCommitment = bytes(predecessorValue, 'predecessor commitment', 32);
      const rosterBlock = encodeRoomRosterBlock(roster), routeBlock = encodeRoomRouteBlock(routes);
      const values = [predecessorCommitment, rosterBlock, routeBlock];
      const pointers = values.map(value => alloc(value.length));
      const capacity = 8192, outPtr = alloc(capacity);
      try {
        values.forEach((value, index) => write(pointers[index], value));
        const n = exports.serein_core_call_room_candidate_encode(BigInt(predecessorEpoch), pointers[0],
          BigInt(targetEpoch), pointers[1], rosterBlock.length, pointers[2], routeBlock.length, outPtr, capacity);
        if (n <= 0) throw new Error(`Room candidate encoding failed (${n}).`);
        return copy(outPtr, n);
      } finally {
        values.forEach((value, index) => { wipe(pointers[index], value.length); release(pointers[index], value.length); });
        wipe(outPtr, capacity); release(outPtr, capacity);
      }
    },
    async encodeRoomKeyEnvelope({ targetEpoch, commitment: commitmentValue, senderDeviceId, sealedEnvelope }) {
      await ready; requireRoomCore();
      if (!Number.isSafeInteger(targetEpoch) || targetEpoch < 1) throw new RangeError('Room target epoch is invalid.');
      const commitment = bytes(commitmentValue, 'room commitment', 32);
      const sender = bytes(senderDeviceId, 'sender device ID', 16);
      const envelope = bytes(sealedEnvelope, 'sealed sender-key envelope', 177);
      const capacity = 256, outPtr = alloc(capacity);
      const commitPtr = alloc(32), senderPtr = alloc(16), envPtr = alloc(177);
      try {
        write(commitPtr, commitment); write(senderPtr, sender); write(envPtr, envelope);
        const written = exports.serein_core_call_room_key_envelope_encode(BigInt(targetEpoch),
          commitPtr, senderPtr, envPtr, outPtr, capacity);
        if (written <= 0) throw new Error(`Room key-envelope encoding failed (${written}).`);
        return copy(outPtr, written);
      } finally {
        wipe(commitPtr, 32); wipe(senderPtr, 16); wipe(envPtr, 177); wipe(outPtr, capacity);
        release(commitPtr, 32); release(senderPtr, 16); release(envPtr, 177); release(outPtr, capacity);
      }
    },
    async encodeRoomReady({ targetEpoch, commitment: commitmentValue, signatureFixed }) {
      await ready; requireRoomCore();
      if (!Number.isSafeInteger(targetEpoch) || targetEpoch < 1) throw new RangeError('Room target epoch is invalid.');
      const commitment = bytes(commitmentValue, 'room commitment', 32);
      const signature = bytes(signatureFixed, 'fixed room readiness signature', 64);
      const commitPtr = alloc(32), sigPtr = alloc(64), outPtr = alloc(256);
      try {
        write(commitPtr, commitment); write(sigPtr, signature);
        const written = exports.serein_core_call_room_ready_encode(BigInt(targetEpoch), commitPtr, sigPtr, outPtr, 256);
        if (written <= 0) throw new Error(`Room readiness encoding failed (${written}).`);
        return copy(outPtr, written);
      } finally {
        wipe(commitPtr, 32); wipe(sigPtr, 64); wipe(outPtr, 256);
        release(commitPtr, 32); release(sigPtr, 64); release(outPtr, 256);
      }
    },
    async encodeRoomCommit({ predecessorEpoch, predecessorCommitment: predecessorValue, targetEpoch, targetCommitment: targetValue }) {
      await ready; requireRoomCore();
      if (!Number.isSafeInteger(predecessorEpoch) || predecessorEpoch < 1
        || !Number.isSafeInteger(targetEpoch) || targetEpoch <= predecessorEpoch)
        throw new RangeError('Room commit epochs are invalid.');
      const predecessor = bytes(predecessorValue, 'predecessor commitment', 32);
      const target = bytes(targetValue, 'target commitment', 32);
      const predecessorPtr = alloc(32), targetPtr = alloc(32), outPtr = alloc(128);
      try {
        write(predecessorPtr, predecessor); write(targetPtr, target);
        const written = exports.serein_core_call_room_commit_encode(BigInt(predecessorEpoch), predecessorPtr,
          BigInt(targetEpoch), targetPtr, outPtr, 128);
        if (written <= 0) throw new Error(`Room commit encoding failed (${written}).`);
        return copy(outPtr, written);
      } finally {
        wipe(predecessorPtr, 32); wipe(targetPtr, 32); wipe(outPtr, 128);
        release(predecessorPtr, 32); release(targetPtr, 32); release(outPtr, 128);
      }
    },
    async roomControlPhase(bodyValue) {
      await ready; requireRoomCore();
      const body = bytes(bodyValue, 'room-control body');
      if (!body.length || body.length > 8192) throw new RangeError('Room-control body exceeds bounds.');
      const bodyPtr = alloc(body.length);
      try {
        write(bodyPtr, body);
        return exports.serein_core_call_room_control_phase(bodyPtr, body.length);
      } finally { wipe(bodyPtr, body.length); release(bodyPtr, body.length); }
    },
    async decodeRoomCandidate(bodyValue) {
      await ready; requireRoomCore();
      const body = bytes(bodyValue, 'room-candidate body');
      if (!body.length || body.length > 8192) throw new RangeError('Room candidate body exceeds bounds.');
      const bodyPtr = alloc(body.length);
      const targetEpochPtr = alloc(8), predecessorEpochPtr = alloc(8), predecessorCommitmentPtr = alloc(32);
      const rosterCountPtr = alloc(1), routeCountPtr = alloc(1);
      try {
        write(bodyPtr, body);
        const status = exports.serein_core_call_room_candidate_inspect(bodyPtr, body.length,
          targetEpochPtr, predecessorEpochPtr, predecessorCommitmentPtr, rosterCountPtr, routeCountPtr);
        if (status !== 1) throw new Error(`Room candidate body is invalid (${status}).`);
        const targetEpoch = new DataView(exports.memory.buffer, targetEpochPtr, 8).getBigUint64(0, true);
        const predecessorEpoch = new DataView(exports.memory.buffer, predecessorEpochPtr, 8).getBigUint64(0, true);
        const predecessorCommitment = copy(predecessorCommitmentPtr, 32);
        const rosterCount = new Uint8Array(exports.memory.buffer, rosterCountPtr, 1)[0];
        const routeCount = new Uint8Array(exports.memory.buffer, routeCountPtr, 1)[0];
        const roster = [], routes = [];
        const accountPtr = alloc(16), devicePtr = alloc(16), fingerprintPtr = alloc(32);
        try {
          for (let index = 0; index < rosterCount; index += 1) {
            if (exports.serein_core_call_room_candidate_roster_copy(bodyPtr, body.length, index,
              accountPtr, devicePtr, fingerprintPtr) !== 1) throw new Error('Room roster entry could not be read.');
            roster.push(Object.freeze({ accountId: copy(accountPtr, 16), deviceId: copy(devicePtr, 16),
              signingFingerprint: copy(fingerprintPtr, 32) }));
          }
        } finally { release(accountPtr, 16); release(devicePtr, 16); release(fingerprintPtr, 32); }
        const senderPtr = alloc(16), kindPtr = alloc(1), profilePtr = alloc(2), recipientsCountPtr = alloc(1);
        const recipientPtr = alloc(16);
        try {
          for (let routeIndex = 0; routeIndex < routeCount; routeIndex += 1) {
            if (exports.serein_core_call_room_candidate_route_meta(bodyPtr, body.length, routeIndex,
              senderPtr, kindPtr, profilePtr, recipientsCountPtr) !== 1) throw new Error('Room route metadata could not be read.');
            const kind = new Uint8Array(exports.memory.buffer, kindPtr, 1)[0];
            const profile = new DataView(exports.memory.buffer, profilePtr, 2).getUint16(0, true);
            const recipientCount = new Uint8Array(exports.memory.buffer, recipientsCountPtr, 1)[0];
            const recipients = [];
            for (let recipientIndex = 0; recipientIndex < recipientCount; recipientIndex += 1) {
              if (exports.serein_core_call_room_candidate_route_recipient_copy(bodyPtr, body.length,
                routeIndex, recipientIndex, recipientPtr) !== 1) throw new Error('Room route recipient could not be read.');
              recipients.push(copy(recipientPtr, 16));
            }
            routes.push(Object.freeze({ senderDeviceId: copy(senderPtr, 16), mediaKind: kind,
              codecProfile: profile, recipients }));
          }
        } finally { release(senderPtr, 16); release(kindPtr, 1); release(profilePtr, 2); release(recipientsCountPtr, 1); release(recipientPtr, 16); }
        return Object.freeze({ targetEpoch, predecessorEpoch, predecessorCommitment,
          roster, routes });
      } finally {
        wipe(bodyPtr, body.length); release(bodyPtr, body.length);
        release(targetEpochPtr, 8); release(predecessorEpochPtr, 8); release(predecessorCommitmentPtr, 32);
        release(rosterCountPtr, 1); release(routeCountPtr, 1);
      }
    },
    async decodeRoomKeyEnvelope(bodyValue) {
      await ready; requireRoomCore();
      const body = bytes(bodyValue, 'room key-envelope body');
      if (!body.length || body.length > 8192) throw new RangeError('Room key-envelope body exceeds bounds.');
      const bodyPtr = alloc(body.length), epochPtr = alloc(8), commitPtr = alloc(32), senderPtr = alloc(16);
      try {
        write(bodyPtr, body);
        const status = exports.serein_core_call_room_key_envelope_inspect(bodyPtr, body.length,
          epochPtr, commitPtr, senderPtr);
        if (status !== 1) throw new Error(`Room key-envelope body is invalid (${status}).`);
        return Object.freeze({
          targetEpoch: new DataView(exports.memory.buffer, epochPtr, 8).getBigUint64(0, true),
          commitment: copy(commitPtr, 32), senderDeviceId: copy(senderPtr, 16),
        });
      } finally {
        wipe(bodyPtr, body.length); wipe(epochPtr, 8); wipe(commitPtr, 32); wipe(senderPtr, 16);
        release(bodyPtr, body.length); release(epochPtr, 8); release(commitPtr, 32); release(senderPtr, 16);
      }
    },
    async decodeRoomReady(bodyValue) {
      await ready; requireRoomCore();
      const body = bytes(bodyValue, 'room ready body');
      if (!body.length || body.length > 8192) throw new RangeError('Room ready body exceeds bounds.');
      const bodyPtr = alloc(body.length), epochPtr = alloc(8), commitPtr = alloc(32), sigPtr = alloc(64);
      try {
        write(bodyPtr, body);
        const status = exports.serein_core_call_room_ready_inspect(bodyPtr, body.length,
          epochPtr, commitPtr, sigPtr);
        if (status !== 1) throw new Error(`Room ready body is invalid (${status}).`);
        return Object.freeze({
          targetEpoch: new DataView(exports.memory.buffer, epochPtr, 8).getBigUint64(0, true),
          commitment: copy(commitPtr, 32), signatureFixed: copy(sigPtr, 64),
        });
      } finally {
        wipe(bodyPtr, body.length); wipe(epochPtr, 8); wipe(commitPtr, 32); wipe(sigPtr, 64);
        release(bodyPtr, body.length); release(epochPtr, 8); release(commitPtr, 32); release(sigPtr, 64);
      }
    },
    async decodeRoomCommit(bodyValue) {
      await ready; requireRoomCore();
      const body = bytes(bodyValue, 'room commit body');
      if (!body.length || body.length > 8192) throw new RangeError('Room commit body exceeds bounds.');
      const bodyPtr = alloc(body.length), predEpochPtr = alloc(8), predCommitPtr = alloc(32);
      const targetEpochPtr = alloc(8), targetCommitPtr = alloc(32);
      try {
        write(bodyPtr, body);
        const status = exports.serein_core_call_room_commit_inspect(bodyPtr, body.length,
          predEpochPtr, predCommitPtr, targetEpochPtr, targetCommitPtr);
        if (status !== 1) throw new Error(`Room commit body is invalid (${status}).`);
        return Object.freeze({
          predecessorEpoch: new DataView(exports.memory.buffer, predEpochPtr, 8).getBigUint64(0, true),
          predecessorCommitment: copy(predCommitPtr, 32),
          targetEpoch: new DataView(exports.memory.buffer, targetEpochPtr, 8).getBigUint64(0, true),
          targetCommitment: copy(targetCommitPtr, 32),
        });
      } finally {
        wipe(bodyPtr, body.length); wipe(predEpochPtr, 8); wipe(predCommitPtr, 32);
        wipe(targetEpochPtr, 8); wipe(targetCommitPtr, 32);
        release(bodyPtr, body.length); release(predEpochPtr, 8); release(predCommitPtr, 32);
        release(targetEpochPtr, 8); release(targetCommitPtr, 32);
      }
    },
    /** Convert a platform DER P-256 signature to fixed 64-byte r||s for room readiness. */
    async roomP256FixedSignature(signatureDerValue) {
      await ready; requireRoomCore();
      const der = bytes(signatureDerValue, 'P-256 DER signature');
      if (der.length < 8 || der.length > 72) throw new RangeError('P-256 DER signature length is invalid.');
      const derPtr = alloc(der.length), outPtr = alloc(64);
      try {
        write(derPtr, der);
        const status = exports.serein_core_call_room_p256_fixed_signature(derPtr, der.length, outPtr);
        if (status !== 1) throw new Error(`P-256 fixed signature conversion failed (${status}).`);
        return copy(outPtr, 64);
      } finally {
        wipe(derPtr, der.length); wipe(outPtr, 64);
        release(derPtr, der.length); release(outPtr, 64);
      }
    },
    /** Frame one signed sender-key room frame into SRGM relay objects. */
    frameRoomEncodedObjects(signedFrameValue, { firstObjectId, mediaKind, codecProfile, callId: callValue, epoch, senderDeviceId: senderValue }) {
      requireRoomCore();
      const signed = bytes(signedFrameValue, 'signed room frame');
      const callId = bytes(callValue, 'call ID', 16);
      const sender = bytes(senderValue, 'sender device ID', 16);
      const firstId = BigInt(firstObjectId);
      const membershipEpoch = BigInt(epoch);
      const maxRecords = Math.max(2048, signed.length + Math.ceil(signed.length / 500) * 200);
      const framePtr = alloc(signed.length), recordsPtr = alloc(maxRecords);
      let recordsLen = 0;
      try {
        write(framePtr, signed);
        recordsLen = exports.serein_core_call_room_packetize(framePtr, signed.length, firstId, recordsPtr, maxRecords);
        if (recordsLen <= 0) throw roomError('packetize', recordsLen);
        const maxOut = recordsLen + Math.ceil(recordsLen / 500) * 64 + 64;
        const callPtr = alloc(16), senderPtr = alloc(16), outPtr = alloc(maxOut);
        try {
          write(callPtr, callId); write(senderPtr, sender);
          const outLen = exports.serein_core_call_room_media_objects_encode(
            recordsPtr, recordsLen, mediaKind, codecProfile, callPtr, membershipEpoch, senderPtr, outPtr, maxOut);
          if (outLen <= 0) throw roomError('objects_encode', outLen);
          const encoded = copy(outPtr, outLen);
          const view = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
          const objects = [];
          for (let at = 0; at < encoded.length;) {
            const objectId = view.getBigUint64(at, false);
            const len = view.getUint16(at + 8, false);
            objects.push({ objectId, payload: encoded.slice(at + 10, at + 10 + len) });
            at += 10 + len;
          }
          return objects;
        } finally {
          wipe(callPtr, 16); wipe(senderPtr, 16); wipe(outPtr, maxOut);
          release(callPtr, 16); release(senderPtr, 16); release(outPtr, maxOut);
        }
      } finally {
        wipe(framePtr, signed.length); wipe(recordsPtr, maxRecords);
        release(framePtr, signed.length); release(recordsPtr, maxRecords);
      }
    },
    /** Validate and extract an inbound SRGM room object against its authorized track. */
    decodeRoomMediaObject(objectValue) {
      requireRoomCore();
      const object = bytes(objectValue, 'room media object');
      if (object.length <= 48 || object.length > 948) throw new RangeError('Room media object exceeds protocol bounds.');
      if (object[0] !== 0x53 || object[1] !== 0x52 || object[2] !== 0x47 || object[3] !== 0x4d || object[4] !== 1)
        throw new Error('Room media object header magic or version is invalid.');
      const view = new DataView(object.buffer, object.byteOffset, object.byteLength);
      const mediaKind = object[5];
      const callId = object.slice(6, 22);
      const membershipEpoch = view.getBigUint64(22, false);
      const senderDeviceId = object.slice(30, 46);
      const codecProfile = view.getUint16(46, false);
      const objectPtr = alloc(object.length), callPtr = alloc(16), senderPtr = alloc(16), outPtr = alloc(900);
      try {
        write(objectPtr, object); write(callPtr, callId); write(senderPtr, senderDeviceId);
        const n = exports.serein_core_call_room_media_object_extract(
          objectPtr, object.length, mediaKind, codecProfile, callPtr, membershipEpoch, senderPtr, outPtr, 900);
        if (n <= 0 || n > 900) throw roomError('object_extract', n);
        return Object.freeze({ mediaKind, codecProfile, callId, membershipEpoch, senderDeviceId, fragment: copy(outPtr, n) });
      } finally {
        wipe(objectPtr, object.length); wipe(callPtr, 16); wipe(senderPtr, 16); wipe(outPtr, 900);
        release(objectPtr, object.length); release(callPtr, 16); release(senderPtr, 16); release(outPtr, 900);
      }
    },
    async createRoomPacketReassembler() {
      await ready; requireRoomCore();
      let handle = exports.serein_core_call_room_packet_reassembler_new() >>> 0;
      if (!handle) throw new Error('Shared room packet reassembler could not be allocated.');
      let open = true;
      return Object.freeze({
        push({ objectId, payload }) {
          if (!open || !handle) throw new Error('Room packet reassembler is closed.');
          const packet = bytes(payload, 'room packet fragment');
          if (!packet.length || packet.length > 900) throw new RangeError('Room packet fragment exceeds bounds.');
          const pktPtr = alloc(packet.length), capacity = 2 * 1024 * 1024;
          const outPtr = alloc(capacity);
          try {
            write(pktPtr, packet);
            const n = exports.serein_core_call_room_packet_reassembler_push(
              handle, pktPtr, packet.length, BigInt(objectId), monotonicMilliseconds(), outPtr, capacity);
            if (n === 0) return null;
            if (n < 0) throw roomError('reassemble', n);
            return copy(outPtr, n);
          } finally {
            wipe(pktPtr, packet.length); release(pktPtr, packet.length);
            wipe(outPtr, capacity); release(outPtr, capacity);
          }
        },
        close() {
          if (open && handle) { exports.serein_core_call_room_packet_reassembler_free(handle); handle = 0; open = false; }
        },
      });
    },
    async callControlSigningBytes({ kind, callId: callValue, membershipEpoch, senderDeviceId: senderValue,
      recipientDeviceId: recipientValue, nonce: nonceValue, body: bodyValue }) {
      await ready; requireWasmRatchet();
      const kindValue = ({ key_share: 1, key_confirmation: 2, rekey_share: 3, create_call: 4, accept_call: 5, decline_call: 6, leave_call: 7, end_call: 8, rejoin_proof: 9, add_member: 10, media_ready: 11, keyframe_request: 12 })[kind] || kind;
      if (![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].includes(kindValue)) throw new RangeError('Call-control kind is not supported by this protocol version.');
      if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1) throw new RangeError('Membership epoch must be a positive safe integer.');
      const callId = bytes(callValue, 'call ID', 16), sender = bytes(senderValue, 'sender device ID', 16);
      const recipient = bytes(recipientValue, 'recipient device ID', 16), nonce = bytes(nonceValue, 'control nonce', 32);
      const body = bytes(bodyValue, 'call-control body');
      if (!body.length || body.length > 65536) throw new RangeError('Call-control body must be 1 to 65536 bytes.');
      const values = [callId, sender, recipient, nonce, body], pointers = values.map(value => alloc(value.length));
      const capacity = 160 + body.length, outputPtr = alloc(capacity);
      try {
        values.forEach((value, i) => write(pointers[i], value));
        const n = exports.serein_core_call_control_signing_bytes(kindValue, pointers[0], BigInt(membershipEpoch),
          pointers[1], pointers[2], pointers[3], pointers[4], body.length, outputPtr, capacity);
        if (n <= 0) throw new Error(`Call-control canonical signing bytes failed (${n}).`);
        return copy(outputPtr, n);
      } finally { values.forEach((value, i) => { wipe(pointers[i], value.length); release(pointers[i], value.length); }); wipe(outputPtr, capacity); release(outputPtr, capacity); }
    },
    async encodeSignedCallControl({ kind, callId: callValue, membershipEpoch, senderDeviceId: senderValue,
      recipientDeviceId: recipientValue, nonce: nonceValue, body: bodyValue, signatureDer: signatureValue }) {
      await ready; requireWasmRatchet();
      const kindValue = ({ key_share: 1, key_confirmation: 2, rekey_share: 3, create_call: 4, accept_call: 5, decline_call: 6, leave_call: 7, end_call: 8, rejoin_proof: 9, add_member: 10, media_ready: 11, keyframe_request: 12 })[kind] || kind;
      if (![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].includes(kindValue) || !Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1) throw new RangeError('Call-control type or membership epoch is invalid.');
      const callId = bytes(callValue, 'call ID', 16), sender = bytes(senderValue, 'sender device ID', 16);
      const recipient = bytes(recipientValue, 'recipient device ID', 16), nonce = bytes(nonceValue, 'control nonce', 32);
      const body = bytes(bodyValue, 'call-control body'), signature = bytes(signatureValue, 'P-256 DER signature');
      if (!body.length || body.length > 65536 || signature.length < 8 || signature.length > 72) throw new RangeError('Call-control body or signature exceeds protocol bounds.');
      const values = [callId, sender, recipient, nonce, body, signature], pointers = values.map(value => alloc(value.length));
      const capacity = 256 + body.length, outputPtr = alloc(capacity);
      try {
        values.forEach((value, i) => write(pointers[i], value));
        const n = exports.serein_core_call_control_encode(kindValue, pointers[0], BigInt(membershipEpoch),
          pointers[1], pointers[2], pointers[3], pointers[4], body.length, pointers[5], signature.length, outputPtr, capacity);
        if (n <= 0) throw new Error(`Signed call-control envelope encoding failed (${n}).`);
        return copy(outputPtr, n);
      } finally { values.forEach((value, i) => { wipe(pointers[i], value.length); release(pointers[i], value.length); }); wipe(outputPtr, capacity); release(outputPtr, capacity); }
    },
    async createCallControlReplayGuard({ callId: callValue, membershipEpoch, localDeviceId: localValue, peerDeviceId: peerValue }) {
      await ready; requireWasmRatchet();
      if (!Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1) throw new RangeError('Membership epoch must be a positive safe integer.');
      const callId = bytes(callValue, 'call ID', 16), local = bytes(localValue, 'local device ID', 16), peer = bytes(peerValue, 'peer device ID', 16);
      const values = [callId, local, peer], pointers = values.map(value => alloc(value.length));
      try {
        values.forEach((value, i) => write(pointers[i], value));
        const handle = exports.serein_core_call_control_replay_guard_new(pointers[0], BigInt(membershipEpoch), pointers[1], pointers[2]) >>> 0;
        if (!handle) throw new Error('Call-control replay guard context was invalid.');
        let open = true;
        return Object.freeze({
          verifyAndAccept(wireValue, senderSigningPublicSec1Value, pinnedFingerprintValue) {
            if (!open) throw new Error('Call-control replay guard is closed.');
            const wire = bytes(wireValue, 'signed call-control envelope');
            const publicKey = bytes(senderSigningPublicSec1Value, 'pinned sender signing key', 65);
            const fingerprint = bytes(pinnedFingerprintValue, 'pinned signing-key fingerprint', 32);
            const wirePtr = alloc(wire.length), keyPtr = alloc(65), fpPtr = alloc(32);
            try {
              write(wirePtr, wire); write(keyPtr, publicKey); write(fpPtr, fingerprint);
              const envelope = exports.serein_core_call_control_decode(wirePtr, wire.length) >>> 0;
              if (!envelope) throw new Error('Signed call-control envelope is malformed.');
              try {
                const status = exports.serein_core_call_control_replay_guard_verify(handle, envelope, keyPtr, fpPtr);
                if (status !== 1) throw new Error(({ '-2': 'Call-control call/epoch/device context mismatch.', '-3': 'Pinned call-control signing key fingerprint mismatch.', '-4': 'Call-control signature verification failed.', '-5': 'Call-control nonce replay rejected.', '-6': 'Call-control replay guard is full.' })[String(status)] || `Call-control verification failed (${status}).`);
                const kindPtr = alloc(1), callPtr = alloc(16), epochPtr = alloc(8), senderPtr = alloc(16), recipientPtr = alloc(16), noncePtr = alloc(32);
                try {
                  const ok = exports.serein_core_call_control_metadata(envelope, kindPtr, callPtr, epochPtr, senderPtr, recipientPtr, noncePtr);
                  if (ok !== 1) throw new Error('Verified call-control metadata could not be read.');
                  const epochView = new DataView(exports.memory.buffer, epochPtr, 8);
                  const epoch = Number(epochView.getBigUint64(0, true));
                  const bodyLength = exports.serein_core_call_control_body_len(envelope) >>> 0;
                  if (!bodyLength || bodyLength > 65536) throw new Error('Verified call-control body size was invalid.');
                  const bodyPtr = alloc(bodyLength);
                  try {
                    if (exports.serein_core_call_control_body_copy(envelope, bodyPtr, bodyLength) !== bodyLength) throw new Error('Verified call-control body could not be copied.');
                    return Object.freeze({ kind: ({ 1: 'key_share', 2: 'key_confirmation', 3: 'rekey_share', 4: 'create_call', 5: 'accept_call', 6: 'decline_call', 7: 'leave_call', 8: 'end_call', 9: 'rejoin_proof', 10: 'add_member', 11: 'media_ready', 12: 'keyframe_request' })[new Uint8Array(exports.memory.buffer, kindPtr, 1)[0]],
                      callId: copy(callPtr, 16), membershipEpoch: epoch, senderDeviceId: copy(senderPtr, 16),
                      recipientDeviceId: copy(recipientPtr, 16), nonce: copy(noncePtr, 32), body: copy(bodyPtr, bodyLength) });
                  } finally { wipe(bodyPtr, bodyLength); release(bodyPtr, bodyLength); }
                } finally { [kindPtr, callPtr, epochPtr, senderPtr, recipientPtr, noncePtr].forEach((ptr, i) => { const sizes = [1,16,8,16,16,32]; wipe(ptr, sizes[i]); release(ptr, sizes[i]); }); }
              } finally { exports.serein_core_call_control_free(envelope); }
            } finally { wipe(wirePtr, wire.length); wipe(keyPtr, 65); wipe(fpPtr, 32); release(wirePtr, wire.length); release(keyPtr, 65); release(fpPtr, 32); }
          },
          close() { if (open) { exports.serein_core_call_control_replay_guard_free(handle); open = false; } },
        });
      } finally { values.forEach((value, i) => { wipe(pointers[i], value.length); release(pointers[i], value.length); }); }
    },
    async deriveRatchetChains(bootstrapValue, sessionValue, initiatorDirection = 0) {
      await ready; requireWasmRatchet();
      const bootstrap = bytes(bootstrapValue, 'bootstrap secret', 32), session = bytes(sessionValue, 'session id', 16);
      if (initiatorDirection !== 0 && initiatorDirection !== 1) throw new RangeError('Initiator direction must be 0 or 1.');
      const bootstrapPtr = alloc(32), sessionPtr = alloc(16), outputPtr = alloc(64);
      try {
        write(bootstrapPtr, bootstrap); write(sessionPtr, session);
        const status = exports.serein_core_ratchet_derive_chains(bootstrapPtr, sessionPtr, initiatorDirection, outputPtr);
        if (status !== 1) throw new Error('Directional ratchet seed derivation failed.');
        const output = copy(outputPtr, 64);
        return { initiatorToResponder: output.slice(0, 32), responderToInitiator: output.slice(32, 64) };
      } finally { wipe(bootstrapPtr, 32); wipe(outputPtr, 64); release(bootstrapPtr, 32); release(sessionPtr, 16); release(outputPtr, 64); }
    },
    async deriveRatchetRootStep(rootValue, dhValue) {
      await ready; requireWasmRatchet();
      const root = bytes(rootValue, 'root key', 32), dh = bytes(dhValue, 'DH output', 32);
      const rootPtr = alloc(32), dhPtr = alloc(32), outputPtr = alloc(64);
      try {
        write(rootPtr, root); write(dhPtr, dh);
        const status = exports.serein_core_ratchet_root_step(rootPtr, dhPtr, outputPtr);
        if (status !== 1) throw new Error('Ratchet root step rejected a non-contributory DH result or invalid root.');
        const output = copy(outputPtr, 64);
        return { rootKey: output.slice(0, 32), chainKey: output.slice(32, 64) };
      } finally { wipe(rootPtr, 32); wipe(dhPtr, 32); wipe(outputPtr, 64); release(rootPtr, 32); release(dhPtr, 32); release(outputPtr, 64); }
    },
    async createRatchet({ sessionId, sendDirection, sendChainKey, receiveChainKey }) {
      await ready; requireWasmRatchet();
      const session = bytes(sessionId, 'session id', 16), send = bytes(sendChainKey, 'sending chain key', 32), receive = bytes(receiveChainKey, 'receiving chain key', 32);
      if (sendDirection !== 0 && sendDirection !== 1) throw new RangeError('Sending direction must be 0 or 1.');
      const sessionPtr = alloc(16), sendPtr = alloc(32), receivePtr = alloc(32);
      try {
        write(sessionPtr, session); write(sendPtr, send); write(receivePtr, receive);
        const handle = exports.serein_core_ratchet_new(sessionPtr, sendDirection, sendPtr, receivePtr);
        if (!handle) throw new Error('Ratchet state initialization failed.');
        return wrapRatchet(handle);
      } finally { wipe(sendPtr, 32); wipe(receivePtr, 32); release(sessionPtr, 16); release(sendPtr, 32); release(receivePtr, 32); }
    },
    async restoreRatchet(snapshotValue) {
      await ready; requireWasmRatchet();
      const snapshot = bytes(snapshotValue, 'authenticated local ratchet snapshot');
      if (snapshot.length < 96 || snapshot.length > 96 + 1000 * 36) throw new RangeError('Ratchet snapshot size exceeded its bound.');
      const ptr = alloc(snapshot.length);
      try {
        write(ptr, snapshot);
        const handle = exports.serein_core_ratchet_restore(ptr, snapshot.length);
        if (!handle) throw new Error('Ratchet snapshot was malformed or exceeded bounds.');
        return wrapRatchet(handle);
      } finally { wipe(ptr, snapshot.length); release(ptr, snapshot.length); }
    },
    async doubleRatchetPublicFromPrivate(privateValue) {
      await ready; requireWasmRatchet();
      const privateKey = bytes(privateValue, 'X25519 private key', 32);
      const privatePtr = alloc(32), publicPtr = alloc(32);
      try {
        write(privatePtr, privateKey);
        const status = exports.serein_core_double_ratchet_public_from_private(privatePtr, publicPtr);
        if (status !== 1) throw new Error('X25519 private key was invalid.');
        return copy(publicPtr, 32);
      } finally { wipe(privatePtr, 32); release(privatePtr, 32); release(publicPtr, 32); }
    },
    async createDoubleRatchetInitiator({ sessionId, sendDirection, bootstrapSecret, localDhPrivate, remoteDhPublic }) {
      return createDoubleRatchet('initiator', { sessionId, sendDirection, bootstrapSecret, localDhPrivate, remoteDhPublic });
    },
    async createDoubleRatchetResponder({ sessionId, sendDirection, bootstrapSecret, localDhPrivate, remoteDhPublic }) {
      return createDoubleRatchet('responder', { sessionId, sendDirection, bootstrapSecret, localDhPrivate, remoteDhPublic });
    },
    async restoreDoubleRatchet(snapshotValue) {
      await ready; requireWasmRatchet();
      const snapshot = bytes(snapshotValue, 'authenticated local Double Ratchet snapshot');
      if (snapshot.length < 230 || snapshot.length > 230 + 2000 * 68) throw new RangeError('Double Ratchet snapshot size exceeded its bound.');
      const ptr = alloc(snapshot.length);
      try {
        write(ptr, snapshot);
        const handle = exports.serein_core_double_ratchet_restore(ptr, snapshot.length);
        if (!handle) throw new Error('Double Ratchet snapshot was malformed or exceeded bounds.');
        return wrapDoubleRatchet(handle);
      } finally { wipe(ptr, snapshot.length); release(ptr, snapshot.length); }
    },
  };

  async function createDoubleRatchet(role, { sessionId, sendDirection, bootstrapSecret, localDhPrivate, remoteDhPublic }) {
    await ready; requireWasmRatchet();
    const session = bytes(sessionId, 'session id', 16), bootstrap = bytes(bootstrapSecret, 'bootstrap secret', 32);
    const localPrivate = bytes(localDhPrivate, 'local X25519 private key', 32), remotePublic = bytes(remoteDhPublic, 'remote X25519 public key', 32);
    if (sendDirection !== 0 && sendDirection !== 1) throw new RangeError('Sending direction must be 0 or 1.');
    const sessionPtr = alloc(16), bootstrapPtr = alloc(32), localPtr = alloc(32), remotePtr = alloc(32);
    try {
      write(sessionPtr, session); write(bootstrapPtr, bootstrap); write(localPtr, localPrivate); write(remotePtr, remotePublic);
      const functionName = role === 'initiator'
        ? 'serein_core_double_ratchet_new_initiator'
        : 'serein_core_double_ratchet_new_responder';
      const handle = exports[functionName](sessionPtr, sendDirection, bootstrapPtr, localPtr, remotePtr);
      if (!handle) throw new Error('Double Ratchet initialization failed.');
      return wrapDoubleRatchet(handle);
    } finally {
      wipe(bootstrapPtr, 32); wipe(localPtr, 32);
      release(sessionPtr, 16); release(bootstrapPtr, 32); release(localPtr, 32); release(remotePtr, 32);
    }
  }
})();
