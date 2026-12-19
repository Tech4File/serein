const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');
const rejoinSource = read('frontend/web/call-rejoin.js');
const coreSource = read('crates/serein-core/src/call_media.rs');

function loadDriver() {
  const context = vm.createContext({ console, Uint8Array, setTimeout, clearTimeout });
  context.crypto = require('node:crypto').webcrypto;
  vm.runInContext(rejoinSource, context);
  return context.SereinCallRejoin;
}

/**
 * Deterministic stand-in for the shared-core media session pair. The real
 * implementation derives both tags inside the WASM bundle (covered by the Rust
 * suite and the FFI smoke test); here we model only the two-session contract so
 * the driver's ordering, gating, and teardown can be tested exactly.
 */
function fakeSessions({ agree = true } = {}) {
  const tag = nonce => `tag:${nonce.join(',')}:${agree ? 'match' : 'mismatch'}`;
  const outbound = { rejoinTag: async nonce => new TextEncoder().encode(tag(nonce).padEnd(32, '.').slice(0, 32)) };
  const inbound = {
    verifyRejoin: async (nonce, peerTag) => {
      const expected = new TextEncoder().encode(tag(nonce).padEnd(32, '.').slice(0, 32));
      return expected.length === peerTag.length && expected.every((byte, index) => byte === peerTag[index]);
    },
  };
  return { outbound, inbound, tag };
}

function fakeLifecycle() {
  const calls = [];
  return {
    calls,
    resumeConnected() { calls.push('resumeConnected'); },
  };
}

function fakeCore() {
  return {
    async encodeRejoinProofBody({ nonce, tag }) {
      const body = new Uint8Array(67);
      body[0] = 1;
      body[1] = 1;
      body[2] = 0x52;
      body.set(nonce, 3);
      body.set(tag, 35);
      return body;
    },
  };
}

function peerPayloadFor(nonceLike) {
  // Build the payload the peer would send for a given nonce, using the same
  // fake tag function the sessions above use.
  const text = `tag:${nonceLike.join(',')}:match`;
  const bytes = new TextEncoder().encode(text.padEnd(32, '.').slice(0, 32));
  const payload = new Uint8Array(65);
  payload[0] = 0x52;
  payload.set(nonceLike, 1);
  payload.set(bytes, 33);
  return payload;
}

test('a reconnect attempt sends a phase-1 0x52-tagged proof and resumes only after the peer proof verifies', async () => {
  const { createCallRejoin } = loadDriver();
  const { outbound, inbound } = fakeSessions();
  const lifecycle = fakeLifecycle();
  const sent = [];
  const statuses = [];
  let verified = 0;
  const session = createCallRejoin({
    core: fakeCore(), outbound, inbound, lifecycle,
    sendProof: async body => { sent.push(Uint8Array.from(body)); },
    onVerified: async () => { verified += 1; },
    onStatus: (label, detail) => statuses.push(`${label} | ${detail}`),
  });

  assert.equal(session.phase, 'idle');
  await session.begin();
  assert.equal(session.phase, 'awaiting-peer');
  assert.equal(sent.length, 1);
  const body = sent[0];
  assert.deepEqual([body[0], body[1], body[2]], [1, 1, 0x52]);
  assert.equal(body.length, 67);
  // Nothing may be resumed before the peer proves possession of the keys.
  assert.deepEqual(lifecycle.calls, []);

  const peerNonce = new Uint8Array(32).fill(9);
  const payload = peerPayloadFor(peerNonce);
  assert.equal(await session.acceptPeerProof(payload), true);
  assert.equal(session.phase, 'verified');
  assert.deepEqual(lifecycle.calls, [], 'key proof alone must not resume before mutual media proof');
  assert.equal(verified, 1);
  assert.ok(statuses.some(entry => entry.startsWith('RECONNECT VERIFIED')));
});

test('a peer proof that does not match the call keys ends the attempt instead of resuming', async () => {
  const { createCallRejoin } = loadDriver();
  const { outbound, inbound } = fakeSessions({ agree: true });
  const lifecycle = fakeLifecycle();
  const expired = [];
  const session = createCallRejoin({
    core: fakeCore(), outbound, inbound, lifecycle,
    sendProof: async () => {},
    onExpired: async reason => { expired.push(reason); },
  });
  await session.begin();
  // A structurally valid payload whose tag does not match this call's keys.
  const payload = peerPayloadFor(new Uint8Array(32).fill(4));
  payload[33] ^= 0xff;
  assert.equal(await session.acceptPeerProof(payload), false);
  assert.equal(session.phase, 'expired');
  assert.deepEqual(lifecycle.calls, []);
  assert.equal(expired.length, 1);
  assert.match(expired[0], /could not prove/i);
  // Once expired, a later valid-looking proof cannot resurrect the call.
  assert.equal(await session.acceptPeerProof(peerPayloadFor(new Uint8Array(32).fill(5))), false);
  assert.deepEqual(lifecycle.calls, []);
});

test('an unproven reconnect expires at the deadline and never resumes', async () => {
  const { createCallRejoin } = loadDriver();
  const { outbound, inbound } = fakeSessions();
  const lifecycle = fakeLifecycle();
  const expired = [];
  let fire;
  const session = createCallRejoin({
    core: fakeCore(), outbound, inbound, lifecycle,
    sendProof: async () => {},
    setTimer: handler => { fire = handler; return 1; },
    clearTimer: () => {},
    onExpired: async reason => { expired.push(reason); },
  });
  await session.begin();
  fire();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(session.phase, 'expired');
  assert.match(expired[0], /did not prove/i);
  assert.deepEqual(lifecycle.calls, []);
});

test('a failing proof send or media restart cannot leave the call looking connected', async () => {
  const { createCallRejoin } = loadDriver();
  const { outbound, inbound } = fakeSessions();
  const lifecycle = fakeLifecycle();
  const failed = createCallRejoin({
    core: fakeCore(), outbound, inbound, lifecycle,
    sendProof: async () => { throw new Error('control channel is closed'); },
  });
  await assert.rejects(() => failed.begin(), /control channel is closed/);
  assert.deepEqual(lifecycle.calls, []);

  const expired = [];
  const restartFails = createCallRejoin({
    core: fakeCore(), outbound, inbound, lifecycle,
    sendProof: async () => {},
    onVerified: async () => { throw new Error('microphone unavailable'); },
    onExpired: async reason => { expired.push(reason); },
  });
  await restartFails.begin();
  assert.equal(await restartFails.acceptPeerProof(peerPayloadFor(new Uint8Array(32).fill(6))), false);
  // The lifecycle never resumes when media restart fails.
  assert.equal(restartFails.phase, 'expired');
  assert.match(expired[0], /audio could not be restored/);
});

test('a valid peer proof arriving during the local send waits for that send', async () => {
  const { createCallRejoin } = loadDriver();
  const { outbound, inbound } = fakeSessions();
  let startedSend, finishSend;
  const sending = new Promise(resolve => { startedSend = resolve; });
  const written = new Promise(resolve => { finishSend = resolve; });
  let restarted = false;
  const session = createCallRejoin({
    core: fakeCore(), outbound, inbound, lifecycle: fakeLifecycle(),
    sendProof: async () => { startedSend(); await written; },
    onVerified: async () => { restarted = true; },
  });
  const beginning = session.begin();
  await sending;
  assert.equal(await session.acceptPeerProof(peerPayloadFor(new Uint8Array(32).fill(9))), true);
  assert.equal(restarted, false);
  finishSend();
  assert.equal(await beginning, true);
  assert.equal(restarted, true);
  assert.equal(session.phase, 'verified');
});

test('closing during asynchronous audio restart does not report a verified reconnect', async () => {
  const { createCallRejoin } = loadDriver();
  const { outbound, inbound } = fakeSessions();
  const statuses = [];
  let beginRestart, finishRestart;
  const restarting = new Promise(resolve => { beginRestart = resolve; });
  const ready = new Promise(resolve => { finishRestart = resolve; });
  const session = createCallRejoin({
    core: fakeCore(), outbound, inbound, lifecycle: fakeLifecycle(),
    sendProof: async () => {}, onStatus: label => statuses.push(label),
    onVerified: async () => { beginRestart(); await ready; },
  });
  await session.begin();
  const accepting = session.acceptPeerProof(peerPayloadFor(new Uint8Array(32).fill(9)));
  await restarting;
  session.close();
  finishRestart();
  assert.equal(await accepting, false);
  assert.equal(session.phase, 'cancelled');
  assert.ok(!statuses.some(label => label.startsWith('RECONNECT VERIFIED')));
});

test('malformed proofs and malformed core output are rejected, not coerced', async () => {
  const { createCallRejoin } = loadDriver();
  const { outbound, inbound } = fakeSessions();
  const lifecycle = fakeLifecycle();
  const session = createCallRejoin({
    core: fakeCore(), outbound, inbound, lifecycle,
    sendProof: async () => {},
    setTimer: () => 1, clearTimer: () => {},
  });
  await session.begin();
  await assert.rejects(() => session.acceptPeerProof(new Uint8Array(64)), /invalid shape/);
  const wrongTag = new Uint8Array(65);
  wrongTag.set(new Uint8Array(32).fill(1), 1);
  await assert.rejects(() => session.acceptPeerProof(wrongTag), /invalid shape/);

  const badCore = {
    async encodeRejoinProofBody() {
      const body = new Uint8Array(67);
      body[2] = 0x11; // wrong body tag
      return body;
    },
  };
  const bad = createCallRejoin({
    core: badCore, outbound, inbound, lifecycle,
    sendProof: async () => {},
    setTimer: () => 1, clearTimer: () => {},
  });
  await assert.rejects(() => bad.begin(), /malformed rejoin proof body/);
  assert.deepEqual(lifecycle.calls, []);
});

test('the driver keeps proof generation and verification in the shared core', () => {
  // The tag and its constant-time check come from the bundle, never from JS.
  assert.match(coreSource, /pub fn rejoin_tag\(/);
  assert.match(coreSource, /pub fn verify_rejoin_tag\(/);
  assert.match(coreSource, /mac\.verify_slice\(peer_tag\)/);
  const driver = read('frontend/web/call-rejoin.js');
  assert.ok(!/createHmac|subtle\.sign|subtle\.digest/.test(driver), 'the driver must not compute MACs itself');
  assert.match(driver, /await outbound\.rejoinTag\(state\.nonce\)/);
  assert.match(driver, /await inbound\.verifyRejoin\(peerNonce, peerTag\)/);
  assert.doesNotMatch(driver, /lifecycle\.resumeConnected\(\)/);
  // The wire kind is the shared 9 and the body tag is shared with the core.
  assert.match(read('frontend/web/call-session-control.js'), /rejoin_proof: 9/);
  assert.match(read('frontend/web/call-control-consumer.js'), /'rejoin_proof'/);
  assert.match(read('crates/serein-core/src/call_control.rs'), /pub const CALL_REJOIN_PROOF_TAG: u8 = 0x52;/);
});
