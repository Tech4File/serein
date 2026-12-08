'use strict';
// The claim half of push ringing: a wake-up nonce is exchanged for the call that is
// ringing. There is no wake-up path in this build, so these tests pin both the contract
// and the fact that the module never claims otherwise.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');

function loadModule() {
  const script = fs.readFileSync(path.join(root, 'frontend/web/call-ring-push.js'), 'utf8');
  const sandbox = {
    window: {},
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    Uint8Array, Object, JSON, Error, TypeError, RangeError, Promise,
  };
  vm.runInNewContext(script, sandbox, { filename: 'call-ring-push.js' });
  return sandbox.window.SereinRingPush;
}

/** 16 bytes, URL-safe base64 without padding, as the server mints them. */
const NONCE = Buffer.from(Array.from({ length: 16 }, (_, index) => index + 1))
  .toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function fakeFetch({ status = 200, body = { call_id: '11111111-1111-1111-1111-111111111111', media_mode: 'audio' } } = {}) {
  const calls = [];
  const impl = async (url, options) => {
    calls.push({ url, options });
    return { ok: status >= 200 && status < 300, status, json: async () => body };
  };
  return { impl, calls };
}

test('a wake-up nonce is exchanged for the call that is ringing', async () => {
  const push = loadModule();
  const { impl, calls } = fakeFetch();
  const claimed = await push.claimRing({ nonce: NONCE, fetchImpl: impl });
  assert.equal(claimed.callId, '11111111-1111-1111-1111-111111111111');
  assert.equal(claimed.mediaMode, 'audio');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/v1/push/ring/claim');
  assert.equal(calls[0].options.method, 'POST');
  assert.equal(calls[0].options.credentials, 'include');
  assert.equal(calls[0].options.cache, 'no-store');
  // Only the nonce is sent: no call id, no account, nothing else to leak.
  assert.deepEqual(Object.keys(JSON.parse(calls[0].options.body)), ['nonce']);
});

test('a downgraded call is never claimed as video', async () => {
  const push = loadModule();
  const { impl } = fakeFetch({ body: { call_id: 'c', media_mode: 'video' } });
  assert.equal((await push.claimRing({ nonce: NONCE, fetchImpl: impl })).mediaMode, 'video');
  // Anything that is not the exact string "video" is audio, never an optimistic guess.
  for (const media_mode of [undefined, null, 'Video', 'VIDEO', 1, {}]) {
    const fake = fakeFetch({ body: { call_id: 'c', media_mode } });
    assert.equal((await push.claimRing({ nonce: NONCE, fetchImpl: fake.impl })).mediaMode, 'audio');
  }
});

test('a rejected claim says why instead of pretending a call exists', async () => {
  const push = loadModule();
  await assert.rejects(
    () => push.claimRing({ nonce: NONCE, fetchImpl: fakeFetch({ status: 404 }).impl }),
    /no ringing invitation/i,
  );
  await assert.rejects(
    () => push.claimRing({ nonce: NONCE, fetchImpl: fakeFetch({ status: 400 }).impl }),
    /not a valid ring nonce/i,
  );
  await assert.rejects(
    () => push.claimRing({ nonce: NONCE, fetchImpl: fakeFetch({ status: 503 }).impl }),
    /could not resolve/i,
  );
  await assert.rejects(
    () => push.claimRing({ nonce: NONCE, fetchImpl: fakeFetch({ body: {} }).impl }),
    /no call/i,
  );
  await assert.rejects(
    () => push.claimRing({ nonce: NONCE, fetchImpl: async () => { throw new Error('offline'); } }),
    /could not reach/i,
  );
});

test('a malformed nonce never reaches the network', async () => {
  const push = loadModule();
  const { impl, calls } = fakeFetch();
  for (const nonce of ['', 'short', 'x'.repeat(200), Buffer.alloc(15).toString('base64'), '!!!not-base64!!!']) {
    await assert.rejects(() => push.claimRing({ nonce, fetchImpl: impl }), /nonce/i);
  }
  // All-zero is the "generator failed" case and must never be a capability.
  const zero = Buffer.alloc(16).toString('base64');
  await assert.rejects(() => push.claimRing({ nonce: zero, fetchImpl: impl }), /zero/i);
  assert.equal(calls.length, 0);
});

test('the module states the exact window a wake-up reaches this device in', () => {
  const push = loadModule();
  const status = push.availability();
  // Still false, deliberately: a browser is reachable while its worker lives and never
  // after it dies, so "available" would be a promise the platform cannot keep.
  assert.equal(status.available, false);
  assert.equal(status.label, 'WAKE-UPS WHILE THE TAB OR ITS WORKER IS ALIVE');
  assert.equal(status.wakeUp, 'only_while_the_tab_or_its_worker_is_alive',
    'the same sentence the server publishes for calls.web_push.wake_when');
  assert.equal(status.claim, 'available');
  assert.equal(status.registration, 'web_push_js',
    'registration is web-push.js\' job; this module never opens a subscription');
  assert.equal(status.capabilities.push_ring_delivery, 'server_reported',
    'delivery state is the server\'s to state, not the page\'s to invent');
  assert.equal(
    status.capabilities.push_ringing,
    'server_decided_suppression_shared_core_nonce_only_payload_no_identifiers',
  );
  assert.equal(push.RING_PUSH_BYTES, 18);
  // Still no registration helper here. The subscription is web-push.js's, gated on the
  // server's published key; this module only redeems a nonce.
  assert.equal(Object.keys(push).includes('register'), false);
  assert.equal(Object.keys(push).includes('subscribe'), false);
});
