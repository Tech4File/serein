'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { performance } = require('node:perf_hooks');
const { TextEncoder } = require('node:util');

const script = fs.readFileSync(path.join(__dirname, '../web-call-transport.js'), 'utf8');
const DEVICE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const tick = () => new Promise(resolve => setImmediate(resolve));
function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function harness(overrides = {}) {
  const calls = { identity: 0, core: 0, open: 0, ticket: 0, setup: 0, rustClosed: 0, ioClosed: 0, streamClosed: 0 };
  const endpoint = { url: 'https://relay.example/serein/calls/v1', certificateHash: new Uint8Array(32), expiresAt: Math.floor(Date.now() / 1000) + 60 };
  const rust = {
    close() { calls.rustClosed++; },
    setup() { calls.setup++; return new Uint8Array([1]); },
    receiveControl() { return { events: [], authenticated: true }; },
  };
  const stream = { async write() {}, async close() { calls.streamClosed++; } };
  const io = { async openUnidirectional() { return stream; }, close() { calls.ioClosed++; } };
  const context = {
    URL, Uint8Array, TextEncoder, AbortController, Error, setTimeout, clearTimeout, performance,
    btoa, atob, isSecureContext: true, location: { protocol: 'https:' }, WebTransport() {},
    SereinServerIdentity: { async verifyWebTransportEndpoint() { calls.identity++; return endpoint; } },
    SereinCore: { webCallAvailable: true, async createWebCallSession() { calls.core++; return rust; } },
    SereinWebTransportIO: { async open(options) { calls.open++; calls.ioOptions = options; return io; } },
    ...overrides,
  };
  vm.runInNewContext(script, context);
  const apiRequest = async (url, options) => {
    calls.ticket++; calls.ticketOptions = options;
    return { ticket: 'A'.repeat(43), device_id: DEVICE, expires_in_seconds: 20 };
  };
  return { context, calls, endpoint, rust, stream, io, apiRequest };
}
async function begin(h, apiRequest = h.apiRequest) {
  const transport = await h.context.SereinWebCallTransport.create();
  const result = transport.connectFromWebSession({ serverOrigin: 'https://api.example', deviceId: DEVICE, apiRequest });
  return { transport, result };
}

test('cancelling stalled identity verification settles promptly and never opens transport or requests a ticket', async () => {
  const waiting = deferred(), h = harness();
  h.context.SereinServerIdentity.verifyWebTransportEndpoint = () => { h.calls.identity++; return waiting.promise; };
  const { transport, result } = await begin(h); await tick();
  const rejected = assert.rejects(result, /cancelled/);
  await transport.close(); await rejected;
  waiting.resolve(h.endpoint); await tick();
  assert.equal(h.calls.core, 0); assert.equal(h.calls.open, 0); assert.equal(h.calls.ticket, 0);
});

test('late shared-core session is closed after cancellation, without opening a network session', async () => {
  const waiting = deferred(), h = harness();
  h.context.SereinCore.createWebCallSession = () => { h.calls.core++; return waiting.promise; };
  const { transport, result } = await begin(h); await tick();
  const rejected = assert.rejects(result, /cancelled/); await transport.close(); await rejected;
  waiting.resolve(h.rust); await tick();
  assert.equal(h.calls.rustClosed, 1); assert.equal(h.calls.open, 0); assert.equal(h.calls.ticket, 0);
});

test('late browser session and stream are each closed if admission was cancelled while opening them', async () => {
  for (const stage of ['io', 'stream']) {
    const waiting = deferred(), h = harness();
    if (stage === 'io') h.context.SereinWebTransportIO.open = () => waiting.promise;
    else h.io.openUnidirectional = () => waiting.promise;
    const { transport, result } = await begin(h); await tick();
    const rejected = assert.rejects(result, /cancelled/); await transport.close(); await rejected;
    waiting.resolve(stage === 'io' ? h.io : h.stream); await tick();
    assert.equal(h.calls.rustClosed, 1);
    assert.equal(h.calls.ioClosed, 1);
    assert.equal(h.calls.streamClosed, stage === 'stream' ? 1 : 0);
    assert.equal(h.calls.ticket, 0);
  }
});

test('cancelling a ticket request aborts its signal and never sends a late ticket to the session', async () => {
  const waiting = deferred(), h = harness();
  const request = (url, options) => { h.calls.ticket++; h.calls.ticketOptions = options; return waiting.promise; };
  const { transport, result } = await begin(h, request); await tick();
  assert.equal(h.calls.ticket, 1); assert.equal(h.calls.ticketOptions.signal.aborted, false);
  const rejected = assert.rejects(result, /cancelled/); await transport.close(); await rejected;
  assert.equal(h.calls.ticketOptions.signal.aborted, true);
  waiting.resolve({ ticket: 'A'.repeat(43), device_id: DEVICE, expires_in_seconds: 20 }); await tick();
  assert.equal(h.calls.setup, 0); assert.equal(h.calls.rustClosed, 1); assert.equal(h.calls.ioClosed, 1);
});

test('admission timeout covers stalled endpoint verification and reports one failure', async () => {
  const waiting = deferred(); let fireTimeout;
  const h = harness({ setTimeout(fn, ms) { if (ms === 14000) { fireTimeout = fn; return 7; } return setTimeout(fn, ms); }, clearTimeout() {} });
  h.context.SereinServerIdentity.verifyWebTransportEndpoint = () => waiting.promise;
  const { transport, result } = await begin(h); const errors = []; transport.onFailure(error => errors.push(error.message));
  await tick(); const rejected = assert.rejects(result, /admission timed out/); fireTimeout(); await rejected;
  waiting.resolve(h.endpoint); await tick();
  assert.deepEqual(errors, ['WebTransport admission timed out.']);
  assert.equal(h.calls.core, 0); assert.equal(h.calls.ticket, 0);
});

test('successful mocked admission needs authenticated control and never claims call media is ready', async () => {
  const h = harness(); let receive;
  h.stream.write = async () => {
    let first = true;
    receive = h.calls.ioOptions.onIncomingUnidirectional;
    receive({ read: async () => first ? (first = false, new Uint8Array([1])) : new Promise(() => {}), close: async () => {} });
  };
  const { transport, result } = await begin(h);
  const state = await result;
  assert.equal(h.calls.ticket, 1); assert.equal(h.calls.setup, 1);
  assert.equal(state.quic_moq_session_ready, true);
  assert.equal(state.connected_call, false); assert.equal(state.media_ready, false);
  await transport.close(); assert.equal(h.calls.rustClosed, 1); assert.equal(h.calls.ioClosed, 1);
});

test('cancelling while setup write is stalled settles admission and does not mark media ready', async () => {
  const h = harness(), waiting = deferred();
  h.stream.write = () => waiting.promise;
  const { transport, result } = await begin(h); await tick();
  assert.equal(h.calls.setup, 1);
  const rejected = assert.rejects(result, /cancelled/); await transport.close(); await rejected;
  waiting.resolve(); await tick();
  assert.equal(h.calls.rustClosed, 1); assert.equal(h.calls.ioClosed, 1);
});

test('cancellation frees the Rust session even if the browser adapter close throws', async () => {
  const h = harness(), waiting = deferred();
  h.io.close = () => { h.calls.ioClosed++; throw new Error('browser close failed'); };
  const { transport, result } = await begin(h, () => waiting.promise); await tick();
  const rejected = assert.rejects(result, /cancelled/); await transport.close(); await rejected;
  assert.equal(h.calls.ioClosed, 1); assert.equal(h.calls.rustClosed, 1);
  waiting.resolve({ ticket: 'A'.repeat(43), device_id: DEVICE, expires_in_seconds: 20 }); await tick();
});

test('a malformed authenticated control chunk is wiped and closes the session', async () => {
  const h = harness(), received = new Uint8Array([7, 8]); const failures = [];
  h.rust.receiveControl = () => { throw new Error('bad control'); };
  h.stream.write = async () => {
    h.calls.ioOptions.onIncomingUnidirectional({ read: async () => received, close: async () => {} });
    await tick();
  };
  const { transport, result } = await begin(h); transport.onFailure(error => failures.push(error.message));
  await assert.rejects(result, /bad control|closed/);
  assert.deepEqual([...received], [0, 0]);
  assert.deepEqual(failures, ['bad control']);
  assert.equal(h.calls.rustClosed, 1); assert.equal(h.calls.ioClosed, 1);
});

test('synchronous cancellation prevents even a scheduled identity lookup from starting', async () => {
  const h = harness();
  const transport = await h.context.SereinWebCallTransport.create();
  const result = transport.connectFromWebSession({ serverOrigin: 'https://api.example', deviceId: DEVICE, apiRequest: h.apiRequest });
  const rejected = assert.rejects(result, /cancelled/);
  await transport.close(); await rejected; await tick();
  assert.equal(h.calls.identity, 0); assert.equal(h.calls.ticket, 0);
});

async function connectMock(h) {
  h.stream.write = async () => {
    let first = true;
    h.calls.ioOptions.onIncomingUnidirectional({ read: async () => first ? (first = false, new Uint8Array([1])) : new Promise(() => {}), close: async () => {} });
  };
  const pair = await begin(h); await pair.result; return pair.transport;
}

test('authenticated track response produces an event and releases its response buffer', async () => {
  const h = harness(); const packet = new Uint8Array([3, 4]); let read = 0, response;
  h.rust.request = () => ({ request_stream_id: 1, wire_b64: 'AQ' });
  h.rust.response = (id, bytes) => { response = [...bytes]; return { kind: 'track-ready', id }; };
  h.io.openBidirectional = async () => ({
    write: async () => {}, finishWrite: async () => {}, close: async () => {},
    read: async () => read++ === 0 ? packet : null,
  });
  const transport = await connectMock(h);
  assert.equal((await transport.requestTrack({})).request_stream_id, 1);
  await tick();
  const batch = await transport.poll(0);
  assert.equal(batch.events.length, 1); assert.equal(batch.events[0].kind, 'track-ready');
  assert.deepEqual(response, [3, 4]); assert.deepEqual([...packet], [0, 0]);
  assert.equal(batch.call_connected, false); assert.equal(batch.media_ready, false);
  await transport.close();
});

test('a stalled track-open deadline closes the session and disposes a late stream', async () => {
  let fireTrack, cleared = 0; const waiting = deferred();
  const h = harness({ setTimeout(fn, ms) { if (ms === 15000) { fireTrack = fn; return 77; } return setTimeout(fn, ms); },
    clearTimeout(id) { if (id === 77) cleared++; else clearTimeout(id); } });
  h.rust.request = () => ({ request_stream_id: 1, wire_b64: 'AQ' });
  h.io.openBidirectional = () => waiting.promise;
  const transport = await connectMock(h); const failures = []; transport.onFailure(error => failures.push(error.message));
  const opening = transport.requestTrack({}); await tick();
  const rejected = assert.rejects(opening, /track request timed out/); fireTrack(); await rejected;
  waiting.resolve(h.stream); await tick();
  assert.deepEqual(failures, ['WebTransport track request timed out.']);
  assert.equal(h.calls.streamClosed, 1); assert.equal(h.calls.rustClosed, 1); assert.equal(h.calls.ioClosed, 1);
  assert.ok(cleared >= 1);
});

test('a stalled track response deadline closes instead of exhausting stream slots indefinitely', async () => {
  let fireTrack; const waiting = deferred();
  const h = harness({ setTimeout(fn, ms) { if (ms === 15000) { fireTrack = fn; return 77; } return setTimeout(fn, ms); },
    clearTimeout(id) { if (id !== 77) clearTimeout(id); } });
  h.rust.request = () => ({ request_stream_id: 1, wire_b64: 'AQ' });
  h.io.openBidirectional = async () => ({ write: async () => {}, finishWrite: async () => {},
    read: () => waiting.promise, close: async () => { h.calls.streamClosed++; } });
  const transport = await connectMock(h); const failures = []; transport.onFailure(error => failures.push(error.message));
  await transport.requestTrack({}); await tick(); fireTrack(); await tick();
  await assert.rejects(transport.poll(0), /closed/);
  assert.equal(h.calls.streamClosed, 1); assert.deepEqual(failures, ['WebTransport track request timed out.']);
  const late = new Uint8Array([8]); waiting.resolve(late); await tick(); assert.deepEqual([...late], [0]);
});

test('duplicate logical track IDs fail closed and cancel an earlier blocked opening', async () => {
  const waiting = deferred(), h = harness();
  h.rust.request = () => ({ request_stream_id: 1, wire_b64: 'AQ' });
  h.io.openBidirectional = () => waiting.promise;
  const transport = await connectMock(h), first = transport.requestTrack({}); await tick();
  const rejected = assert.rejects(first, /duplicated/);
  await assert.rejects(transport.requestTrack({}), /duplicated/); await rejected;
  waiting.resolve(h.stream); await tick();
  assert.equal(h.calls.streamClosed, 1); assert.equal(h.calls.rustClosed, 1);
});

test('closing a session settles a blocked control write and wipes its framed copy', async () => {
  const h = harness(), waiting = deferred(); let pendingBytes;
  h.rust.control = () => new Uint8Array([2, 3]);
  const transport = await connectMock(h);
  h.stream.write = bytes => { pendingBytes = bytes; return waiting.promise; };
  const writing = transport.sendCallControl('AQ'); await tick();
  const rejected = assert.rejects(writing, /cancelled/); await transport.close(); await rejected;
  await tick(); assert.deepEqual([...pendingBytes], [0, 0]);
  waiting.resolve();
});

test('closing a session settles a blocked media send', async () => {
  const h = harness(), waiting = deferred(); let wire;
  h.rust.object = () => (wire = new Uint8Array([5, 6]));
  h.io.writeDatagram = () => waiting.promise;
  const transport = await connectMock(h);
  const writing = transport.sendMediaPacket({ trackAlias: 1, groupId: 1, objectId: 1, payload: new Uint8Array([9]) });
  await tick(); const rejected = assert.rejects(writing, /cancelled/); await transport.close(); await rejected;
  assert.deepEqual([...wire], [0, 0]); waiting.resolve(true);
});

test('an oversized track response wipes the offending chunk and fails closed', async () => {
  const h = harness(), oversized = new Uint8Array(8193).fill(9); const failures = [];
  h.rust.request = () => ({ request_stream_id: 1, wire_b64: 'AQ' });
  h.io.openBidirectional = async () => ({ write: async () => {}, finishWrite: async () => {},
    read: async () => oversized, close: async () => {} });
  const transport = await connectMock(h); transport.onFailure(error => failures.push(error.message));
  await transport.requestTrack({}); await tick();
  assert.ok(oversized.every(value => value === 0));
  assert.match(failures[0], /exceeded its limit/);
  await assert.rejects(transport.poll(0), /closed/);
});
