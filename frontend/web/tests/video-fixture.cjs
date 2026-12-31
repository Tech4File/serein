'use strict';
// Test-only transport fixture. Payloads are reversible stand-ins, NOT encryption.
// Build canonical SRMO/SCMP/SCMF geometry so the real WASM validator is exercised.
const MAX_CHUNK = 811;
const uuid = value => Uint8Array.from(value.replace(/-/g, '').match(/../g), x => parseInt(x, 16));
function split(bytes, firstId) {
  const half = Math.ceil(bytes.length / 2);
  return [bytes.slice(0, half), bytes.slice(half)].map((part, index) => {
    if (part.length > MAX_CHUNK - 2) throw new RangeError('test payload too large');
    const payload = new Uint8Array(9 + part.length);
    payload[0] = index;
    new DataView(payload.buffer).setBigUint64(1, BigInt(firstId));
    payload.set(part, 9);
    return { objectId: Number(firstId) + index, payload };
  });
}
function object(marked, { callId, sender, epoch, mediaKind = 2 }) {
  const index = marked[0], first = new DataView(marked.buffer, marked.byteOffset, marked.byteLength).getBigUint64(1);
  if (index > 1 || marked.length < 9 || marked.length - 9 > MAX_CHUNK - 2) throw new Error('bad test fragment');
  // The fixture's fixed-length filler keeps both fragments full-size and canonical;
  // the test reassembler uses the embedded length and does not model cryptography.
  const out = new Uint8Array(46 + 20 + 69 + MAX_CHUNK), view = new DataView(out.buffer);
  out.set([83,82,77,79,1,mediaKind]); out.set(uuid(callId), 6); view.setBigUint64(22, BigInt(epoch)); out.set(uuid(sender), 30);
  const p = 46; out.set([83,67,77,80], p); view.setBigUint64(p + 4, first); view.setUint16(p + 12, index); view.setUint16(p + 14, 2); view.setUint32(p + 16, 69 + 2 * MAX_CHUNK);
  const h = p + 20; out.set([83,67,77,70,1,2,0,0,1], h); out.set(uuid(callId), h + 9); out.set(uuid(sender), h + 25);
  const recipient = uuid('123e4567-e89b-42d3-a456-42661417fffe');
  if (recipient.every((v, i) => v === uuid(sender)[i])) recipient[15] ^= 1;
  out.set(recipient, h + 41); view.setBigUint64(h + 57, first); view.setUint32(h + 65, 2 * MAX_CHUNK - 32);
  view.setUint16(h + 69, marked.length - 9); out.set(marked.subarray(9), h + 71);
  return out;
}
function reassembler() {
  const pending = new Map();
  return {
    push({ objectId, payload }) {
      const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      const first = view.getBigUint64(4), index = view.getUint16(12);
      if (BigInt(objectId) !== first + BigInt(index)) throw new Error('object id does not match fragment');
      const length = view.getUint16(89);
      if (length > MAX_CHUNK - 2) throw new Error('test fragment length invalid');
      const parts = pending.get(first) || [null, null];
      parts[index] = payload.slice(91, 91 + length); pending.set(first, parts);
      if (!parts[0] || !parts[1]) return null;
      pending.delete(first);
      const result = new Uint8Array(parts[0].length + parts[1].length);
      result.set(parts[0]); result.set(parts[1], parts[0].length);
      return result;
    },
    close() { pending.clear(); },
  };
}
module.exports = { split, object, reassembler };
