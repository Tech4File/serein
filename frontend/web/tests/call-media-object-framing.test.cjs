'use strict';
// The one place a call frame becomes publishable.
//
// A media object is only authorized by the relay when its payload declares the exact call,
// epoch, sender and media kind the relay authorized; the peer attributes it the same way. That
// header used to be stamped by nothing at all — the page published bare fragments, the relay
// refused every one of them, and both ends sat at "NOT CONNECTED" while every unit test passed.
//
// This test pins the contract with the real shared core:
//   packetize → one fragment per object (≤900 bytes)
//   frame     → every fragment gains the 46-byte SRMO header (≤946 bytes)
//   ids       → contiguous from the requested first id, never renumbered behind the caller's back
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const root = path.resolve(__dirname, '../../..');
const CALL_ID = '123e4567-e89b-42d3-a456-426614174000';
const DEVICE_ID = '123e4567-e89b-42d3-a456-426614174001';
const hex = value => Uint8Array.from(value.replace(/-/g, '').match(/../g).map(pair => parseInt(pair, 16)));

/** The real bridge over the real WASM core, with nothing stubbed. */
async function loadCore() {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const context = {
    crypto: webcrypto, WebAssembly, TextEncoder, TextDecoder,
    Uint8Array, DataView, ArrayBuffer, Map, Set, Promise, Object, Number, String, Math, BigInt,
    TypeError, RangeError, Error, JSON, console, URL,
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    document: { currentScript: { src: 'https://serein.example.test/core-bridge.js' } },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    setTimeout, clearTimeout,
  };
  context.globalThis = context;
  context.window = context;
  vm.runInNewContext(fs.readFileSync(path.join(root, 'frontend/web/core-bridge.js'), 'utf8'), context,
    { filename: 'core-bridge.js' });
  await context.SereinCore.ready;
  return context.SereinCore;
}

/**
 * A sealed frame with the exact SCMF layout the shared core validates:
 * magic(4) | version(1) | media kind(1) | frame type(1) | reserved(2) |
 * call id(16) | sender id(16) | receiver id(16) | sequence(8) | plaintext length(4) | ciphertext+tag.
 *
 * The ids differ from each other and from the reserved bytes, because the core refuses a header
 * whose call, sender and receiver are nil, equal, or still zeroed.
 */
function sealedFrame(plaintextLength, { mediaKind = 1 } = {}) {
  const frame = new Uint8Array(69 + (plaintextLength + 32));
  frame.set([0x53, 0x43, 0x4d, 0x46], 0); // "SCMF"
  frame[4] = 1; frame[5] = mediaKind; frame[6] = 1;
  frame[7] = 0; frame[8] = 1;
  frame.set(hex(CALL_ID), 9);
  frame.set(hex(DEVICE_ID), 25);
  frame.set(hex('123e4567-e89b-42d3-a456-426614174002'), 41);
  new DataView(frame.buffer).setBigUint64(57, 3n, false);
  new DataView(frame.buffer).setUint32(65, plaintextLength, false);
  for (let index = 69; index < frame.length; index += 1) frame[index] = index & 0xff;
  return frame;
}

/**
 * The published framing entry point is the media session's `frameEncodedObjects`, because the
 * header must name the same track the session's own key material was authorized for. The session
 * is reached through a handle whose only non-core member is the framing call itself.
 */
function framingCore(core) {
  return {
    decodeCallMediaObject: payload => core.decodeCallMediaObject(payload),
    frameEncodedObjects: (wire, firstObjectId, metadata) => core.frameCallMediaObjects(wire, firstObjectId, metadata),
  };
}

test('one sealed frame frames into objects that each carry the public track header', async () => {
  const framed = framingCore(await loadCore());
  const frame = sealedFrame(500);
  const objects = await framed.frameEncodedObjects(frame, 7n, {
    mediaKind: 1, callId: hex(CALL_ID), membershipEpoch: 9, senderDeviceId: hex(DEVICE_ID),
  });
  assert.ok(objects.length >= 1);
  let expectedId = 7n;
  for (const object of objects) {
    assert.equal(String(object.objectId) === String(expectedId), true,
      'object ids are contiguous from the caller\'s first id');
    expectedId += 1n;
    assert.ok(object.payload.length <= 946, 'an object is at most 46 bytes of header plus 900 of fragment');
    assert.ok(object.payload.length >= 46 + 90);
    assert.equal(object.payload.subarray(0, 4).join(','), '83,82,77,79', 'SRMO magic');
    assert.equal(object.payload[4], 1, 'header version');
    assert.equal(object.payload[5], 1, 'audio media kind');
    assert.equal(object.payload.subarray(6, 22).join(','), hex(CALL_ID).join(','),
      'the call is named in every object');
    assert.equal(String(new DataView(object.payload.buffer, object.payload.byteOffset).getBigUint64(22, false)),
      '9', 'the membership epoch is the object group');
    assert.equal(object.payload.subarray(30, 46).join(','), hex(DEVICE_ID).join(','),
      'the sender is named in every object');
  }
  // The shared core reads back exactly what it wrote: the header is not merely well-formed.
  const first = await framed.decodeCallMediaObject(objects[0].payload);
  assert.equal(first.mediaKind, 1);
  assert.equal(String(first.membershipEpoch), '9');
  assert.equal(first.callId.join(','), hex(CALL_ID).join(','));
  assert.equal(first.senderDeviceId.join(','), hex(DEVICE_ID).join(','));
  assert.equal(first.fragment.length, objects[0].payload.length - 46, 'the reader returns the fragment alone');
});

test('a frame that needs several fragments keeps them in one contiguous id range', async () => {
  const core = framingCore(await loadCore());
  // 2 500 bytes of ciphertext exceeds 2 x 811, so the frame really is split into four objects
  // (the 20-byte packet header and 69-byte SCMF header sit at the front of every fragment).
  const objects = await core.frameEncodedObjects(sealedFrame(2_500, { mediaKind: 2 }), 100n, {
    mediaKind: 2, callId: hex(CALL_ID), membershipEpoch: 4, senderDeviceId: hex(DEVICE_ID),
  });
  assert.equal(objects.length, 4, 'the fragment count follows the packet size, not a guess');
  // Values built inside the VM realm are not reference-equal to this realm's literals, so every
  // comparison crosses realms as primitives.
  assert.equal(objects.map(object => String(object.objectId)).join(','), '100,101,102,103');
  assert.ok(objects.every(object => object.payload[5] === 2), 'video is framed as video');
  // Each fragment object declares the whole fragment, so reassembly is a plain concatenation.
  const fragments = objects.map(object => object.payload.length - 46);
  assert.ok(fragments.every(length => length > 0 && length <= 900));
});

test('framing refuses what the relay would refuse, instead of publishing it', async () => {
  const core = framingCore(await loadCore());
  const metadata = { mediaKind: 1, callId: hex(CALL_ID), membershipEpoch: 1, senderDeviceId: hex(DEVICE_ID) };
  await assert.rejects(core.frameEncodedObjects(sealedFrame(400), 1n, { ...metadata, mediaKind: 5 }),
    /kind/i, 'an undefined media kind is refused before anything is published');
  await assert.rejects(core.frameEncodedObjects(new Uint8Array(20), 1n, metadata),
    /packetization bound/i, 'a frame too short to be sealed is refused');
  await assert.rejects(core.frameEncodedObjects(sealedFrame(400), -1n, metadata),
    /unsigned 64-bit/i, 'an object id outside the 64-bit space is refused');
  await assert.rejects(core.frameEncodedObjects(sealedFrame(400), 1n, { ...metadata, callId: new Uint8Array(15) }),
    /call ID/i, 'a short call id is refused');
});

test('the audio and video senders both publish through this one framing path', () => {
  for (const relative of ['frontend/web/call-audio-session.js', 'frontend/web/call-video-media.js']) {
    const source = fs.readFileSync(path.join(root, relative), 'utf8');
    assert.match(source, /frameEncodedObjects\(/, `${relative} must frame through the sealed session`);
    assert.ok(!/packetizeEncryptedFrame\(/.test(source),
      `${relative} must not build its own objects: a bare fragment is refused by the relay`);
  }
});
