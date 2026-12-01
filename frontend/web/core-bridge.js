/* First-party Rust/WASM bridge. Ratchet operations fail closed when the shared core is unavailable. */
(() => {
  'use strict';
  const encoder = new TextEncoder();
  const MAX_RATCHET_PLAINTEXT_BYTES = 32768;
  const MAX_RATCHET_AAD_BYTES = 4096;
  const fallbackUsername = value => /^[a-z0-9_.-]{3,32}$/.test(String(value || ''));
  let exports = null;
  const handshakeTranscriptHandles = new WeakMap();
  const handshakeEphemeralHandles = new WeakMap();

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

  function wrapCallMedia(rawHandle, mediaKind) {
    let handle = rawHandle >>> 0;
    const maxPlaintext = mediaKind === 1 ? 64 * 1024 : 2 * 1024 * 1024 - 69 - 32;
    function open() { if (!handle) throw new Error('Call media handle is closed.'); requireWasmRatchet(); }
    return Object.freeze({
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
      packetizeEncryptedFrame(wireValue, firstObjectId) {
        open();
        if (typeof exports.serein_core_call_packetize !== 'function') throw new Error('Updated shared WASM core is required for call-frame packetization.');
        const wire = bytes(wireValue, 'encrypted call frame');
        if (wire.length < 101 || wire.length > 2 * 1024 * 1024) throw new RangeError('Encrypted call frame exceeds its packetization bound.');
        if (typeof firstObjectId !== 'bigint' || firstObjectId < 0n || firstObjectId > 0xffffffffffffffffn)
          throw new RangeError('First call media object ID must be an unsigned 64-bit BigInt.');
        const objectId = firstObjectId;
        const bodyLength = wire.length - 69;
        const count = Math.ceil(bodyLength / 811);
        const capacity = bodyLength + count * 99;
        const inputPtr = alloc(wire.length), outputPtr = alloc(capacity);
        try {
          write(inputPtr, wire);
          const written = exports.serein_core_call_packetize(inputPtr, wire.length, objectId, outputPtr, capacity);
          if (written < 0) throw new Error(`Call frame packetization failed (${written}).`);
          const records = copy(outputPtr, written), packets = [];
          const recordView = new DataView(records.buffer, records.byteOffset, records.byteLength);
          let offset = 0;
          while (offset < records.length) {
            if (offset + 10 > records.length) throw new Error('Shared core returned a truncated packet record.');
            const objectId = recordView.getBigUint64(offset, false); offset += 8;
            const length = (records[offset] << 8) | records[offset + 1]; offset += 2;
            if (length < 90 || length > 900 || offset + length > records.length) throw new Error('Shared core returned an invalid packet record.');
            packets.push(Object.freeze({ objectId, payload: records.slice(offset, offset + length) })); offset += length;
          }
          return packets;
        } finally { wipe(inputPtr, wire.length); release(inputPtr, wire.length); release(outputPtr, capacity); }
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
              '-6': 'Call media authentication failed.', '-7': 'Call media output buffer is too small.' };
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
    return Object.freeze({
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
      mediaProfile, initiatorDeviceId: initiatorIdValue, initiatorLayer1Public: initiatorLayer1Value,
      initiatorLayer2Public: initiatorLayer2Value, initiatorSigningPublicSec1: initiatorSignerValue,
      responderDeviceId: responderIdValue, responderLayer1Public: responderLayer1Value,
      responderLayer2Public: responderLayer2Value, responderSigningPublicSec1: responderSignerValue }) {
      await ready; requireWasmRatchet();
      const callId = bytes(callValue, 'call ID', 16), nonce = bytes(nonceValue, 'public relay nonce', 32);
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
      const values = [callId, nonce, initiatorId, initiatorLayer1, initiatorLayer2, initiatorSigner,
        responderId, responderLayer1, responderLayer2, responderSigner];
      const pointers = values.map(value => alloc(value.length));
      try {
        values.forEach((value, index) => write(pointers[index], value));
        const handle = exports.serein_core_call_handshake_transcript_new(
          pointers[0], BigInt(membershipEpoch), pointers[1], mediaProfile,
          pointers[2], pointers[3], pointers[4], pointers[5],
          pointers[6], pointers[7], pointers[8], pointers[9]);
        if (!handle) throw new Error('Call transcript fields, device keys, or ephemeral shares were invalid.');
        return wrapHandshakeTranscript(handle);
      } finally { values.forEach((value, index) => { wipe(pointers[index], value.length); release(pointers[index], value.length); }); }
    },
    async encodeCallPublicShares(ephemeralKeys) {
      if (!ephemeralKeys || !ephemeralKeys.publicKeys) throw new TypeError('Live shared-core call ephemeral keys are required.');
      const layer1 = bytes(ephemeralKeys.publicKeys.layer1, 'Layer 1 public share', 32);
      const layer2 = bytes(ephemeralKeys.publicKeys.layer2, 'Layer 2 public share', 32);
      const payload = new Uint8Array(64); payload.set(layer1); payload.set(layer2, 32);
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
    async encodeCallSetupBody({ kind, phase, payload: payloadValue }) {
      await ready; requireWasmRatchet();
      const kindValue = ({ key_share: 1, key_confirmation: 2 })[kind] || kind;
      if (![1, 2].includes(kindValue) || !Number.isInteger(phase) || phase < 1 || phase > 255) throw new RangeError('Call setup kind or phase is invalid.');
      const payload = bytes(payloadValue, 'call setup phase payload');
      if (!payload.length || payload.length > 104) throw new RangeError('Call setup phase payload exceeds protocol bounds.');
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
      const kindValue = ({ key_share: 1, key_confirmation: 2 })[kind] || kind;
      if (![1, 2].includes(kindValue)) throw new RangeError('Call setup kind is invalid.');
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
        get connectedElapsedMs() { ensureOpen(); const value = exports.serein_core_call_lifecycle_connected_elapsed_ms(handle, monotonicMilliseconds()); return value < 0 ? null : value; },
        inviteDelivered(deviceId) { withDevice(deviceId, 'serein_core_call_lifecycle_invite_delivered'); },
        answerWon(deviceId) { withDevice(deviceId, 'serein_core_call_lifecycle_answer_won'); },
        peerIdentityVerified() { ensureOpen(); status(exports.serein_core_call_lifecycle_peer_identity_verified(handle), 'Peer identity gate'); },
        verifyMembershipEpoch(expected, peer) {
          ensureOpen(); if (!Number.isSafeInteger(expected) || expected < 1 || !Number.isSafeInteger(peer) || peer < 1) throw new RangeError('Membership epochs must be positive safe integers.');
          status(exports.serein_core_call_lifecycle_epoch_verified(handle, BigInt(expected), BigInt(peer)), 'Membership epoch gate');
        },
        confirmLayer1() { ensureOpen(); status(exports.serein_core_call_lifecycle_layer1_confirmed(handle), 'Layer 1 confirmation'); },
        confirmLayer2() { ensureOpen(); status(exports.serein_core_call_lifecycle_layer2_confirmed(handle), 'Layer 2 confirmation'); },
        mediaReady() { ensureOpen(); status(exports.serein_core_call_lifecycle_media_ready(handle, monotonicMilliseconds()), 'Media readiness'); },
        beginReconnect() { ensureOpen(); status(exports.serein_core_call_lifecycle_begin_reconnect(handle, monotonicMilliseconds()), 'Reconnect'); },
        end(reason = 'local_end') { ensureOpen(); const code = reasonCodes[reason]; if (!code) throw new RangeError('Call end reason is invalid.'); status(exports.serein_core_call_lifecycle_end(handle, code, monotonicMilliseconds()), 'End call'); },
        close() { if (open) { exports.serein_core_call_lifecycle_free(handle); handle = 0; open = false; } },
      });
    },
    async callControlSigningBytes({ kind, callId: callValue, membershipEpoch, senderDeviceId: senderValue,
      recipientDeviceId: recipientValue, nonce: nonceValue, body: bodyValue }) {
      await ready; requireWasmRatchet();
      const kindValue = ({ key_share: 1, key_confirmation: 2, rekey_share: 3, create_call: 4, accept_call: 5, decline_call: 6, leave_call: 7, end_call: 8 })[kind] || kind;
      if (![1, 2, 3, 4, 5, 6, 7, 8].includes(kindValue)) throw new RangeError('Call-control kind is not supported by this protocol version.');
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
      const kindValue = ({ key_share: 1, key_confirmation: 2, rekey_share: 3, create_call: 4, accept_call: 5, decline_call: 6, leave_call: 7, end_call: 8 })[kind] || kind;
      if (![1, 2, 3, 4, 5, 6, 7, 8].includes(kindValue) || !Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1) throw new RangeError('Call-control type or membership epoch is invalid.');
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
                    return Object.freeze({ kind: ({ 1: 'key_share', 2: 'key_confirmation', 3: 'rekey_share' })[new Uint8Array(exports.memory.buffer, kindPtr, 1)[0]],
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
