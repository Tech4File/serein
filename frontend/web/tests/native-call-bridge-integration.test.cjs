'use strict';
// The four browser-to-native pieces, wired to each other in one process.
//
// Every existing test checked one piece with the others faked, so a protocol mismatch
// *between* two of them was invisible: `content.js` posted `{ type: RESPONSE_TYPE, ...message }`
// and the extension's own `type: 'response'` overwrote the envelope type, so the page
// adapter dropped 100% of replies and every call-control request timed out. Each module's
// own suite passed while no request could ever complete.
//
// This test runs the real files against each other:
//
//   native-call-transport.js  --window.postMessage-->  content.js
//   content.js  --port-->  background.js  --connectNative-->  native host
//
// The native host below is a fake that mirrors the Rust companion's documented response
// shapes; what is under test is the envelope plumbing between the real modules.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const ORIGIN = 'https://chat.example.test';
const DEVICE = '123e4567-e89b-42d3-a456-426614174000';
const RESPONSE_TYPE = 'serein-call-companion-response-v1';
const REQUEST_TYPE = 'serein-call-companion-request-v1';

/** A chrome runtime port: any number of listeners, and every one of them is called. */
function makePort() {
  const messageListeners = [];
  const disconnectListeners = [];
  const port = {
    onMessage: { addListener(listener) { messageListeners.push(listener); } },
    onDisconnect: { addListener(listener) { disconnectListeners.push(listener); } },
    /** Deliver a message to this end's listeners. */
    emit(message) { for (const listener of messageListeners) listener(message); },
    /** Send a message; the harness decides where it lands. */
    postMessage(message) { port.deliverTo?.(message); },
    disconnect() { for (const listener of disconnectListeners) listener(); },
    listenerCount: () => messageListeners.length,
  };
  return port;
}

const NATIVE_PIN = 'A'.repeat(126);

/** A native host that answers exactly like `serein_call_companion.rs` documents. */
function fakeNativeHost(state) {
  const inbox = [];
  const handlers = {
    hello: () => ({ protocol_version: 1, native_host: 'serein-call-companion', call_transport_ready: false, media_ready: false, call_connected: false }),
    // The real companion always answers with the 126-character pin it authenticated; a
    // shorter placeholder would pass a sloppier page adapter than the shipped one.
    connect: () => ({ quic_moq_session_ready: true, media_ready: false, connected_call: false, server_identity_pin_b64: NATIVE_PIN }),
    send_call_control: () => ({ sent_to_quic_session: true, call_connected: false }),
    request_track: params => ({ request_stream_id: 4, track_alias: params.track_alias ?? null, awaiting_server_authorization: true, media_ready: false, call_connected: false }),
    send_media_object: () => ({ sent_to_quic_session: true, media_ready: false }),
    send_media_packet: () => ({ sent_to_quic_session: true, media_ready: false }),
    poll: () => ({ events: state.drainEvents(), dropped_media_objects: 0, received_objects: state.drainObjects(), media_ready: false, call_connected: false }),
    close: () => ({ closed: true, call_connected: false }),
  };
  const port = makePort();
  port.deliverTo = request => {
    inbox.push(request);
    setImmediate(() => {
      const handler = handlers[request.method];
      port.emit(handler
        ? { version: 1, id: request.id, ok: true, result: handler(request.params || {}), error: null }
        : { version: 1, id: request.id, ok: false, result: null, error: 'unsupported_method' });
    });
  };
  return { port, inbox };
}

function boot({ approved = true } = {}) {
  const events = [];
  let objects = 0;
  const state = {
    queue: [],
    pushEvent(event) { events.push(event); },
    queueEvent() { this.queue.push({ kind: 'control', message_type: 1, body_b64: 'AAAA' }); },
    drainEvents() { const out = this.queue; this.queue = []; return out; },
    drainObjects() { const n = objects; objects = 0; return n; },
    noteObjects(n) { objects += n; },
  };
  const host = fakeNativeHost(state);

  // --- page world ---------------------------------------------------------------
  const pageListeners = new Map();
  const pageWindow = {
    top: null,
    addEventListener(type, callback) { pageListeners.set(type, callback); },
    removeEventListener(type) { pageListeners.delete(type); },
    postMessage(data, targetOrigin) {
      assert.equal(targetOrigin, ORIGIN, 'the adapter must always name its own origin');
      // The browser delivers a page-posted frame to the content script's window listener.
      setImmediate(() => contentListeners.get('message')?.({ source: contentWindow, origin: ORIGIN, data }));
    },
  };
  pageWindow.top = pageWindow;

  // --- content-script world -----------------------------------------------------
  const contentListeners = new Map();
  const contentToPage = [];
  const contentWindow = {
    addEventListener(type, callback) { contentListeners.set(type, callback); },
    postMessage(data, targetOrigin) {
      contentToPage.push({ data, targetOrigin });
      setImmediate(() => pageListeners.get('message')?.({ source: pageWindow, origin: targetOrigin, data }));
    },
  };
  const contentPort = makePort();
  const chromeForContent = { runtime: { connect({ name }) { assert.equal(name, 'serein-call-page-v1'); return contentPort; } } };
  const contentContext = { chrome: chromeForContent, window: contentWindow, location: { origin: ORIGIN }, Set, Object, String, RegExp, Array };
  contentContext.globalThis = contentContext;
  vm.runInNewContext(read('apps/web-call-companion/content.js'), contentContext, { filename: 'content.js' });

  // --- extension worker world ---------------------------------------------------
  const connectListeners = [];
  const workerPort = makePort();
  const chromeForWorker = {
    runtime: {
      onConnect: { addListener(listener) { connectListeners.push(listener); } },
      connectNative(name) { assert.equal(name, 'com.serein.call_companion'); return host.port; },
      lastError: null,
    },
    permissions: { async contains({ origins }) { return approved && origins[0] === `${ORIGIN}/*`; } },
    storage: { local: { async get() { return { allowedSereinOrigins: approved ? [ORIGIN] : [] }; } } },
  };
  const workerContext = { chrome: chromeForWorker, URL, Set, Map, Promise, Array, String, Error, RegExp, console };
  workerContext.globalThis = workerContext;
  vm.runInNewContext(read('apps/web-call-companion/background.js'), workerContext, { filename: 'background.js' });

  // The browser joins the two ends: content.postMessage → worker listeners, and back.
  contentPort.deliverTo = message => setImmediate(() => workerPort.emit(message));
  workerPort.deliverTo = message => setImmediate(() => contentPort.emit(message));
  workerPort.name = 'serein-call-page-v1';
  workerPort.sender = { url: `${ORIGIN}/app` };
  connectListeners[0](workerPort);

  // --- page adapter -------------------------------------------------------------
  const adapterContext = {
    window: pageWindow,
    location: { protocol: 'https:', origin: ORIGIN },
    URL,
    crypto: { getRandomValues(bytes) { bytes.set(Array.from(bytes, (_, index) => (index * 31 + 7) % 256)); return bytes; } },
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    Uint8Array, Map, Set, Promise, Object, Error, TypeError, RangeError, String, JSON,
    setTimeout, clearTimeout,
  };
  adapterContext.globalThis = adapterContext;
  vm.runInNewContext(read('frontend/web/native-call-transport.js'), adapterContext, { filename: 'native-call-transport.js' });

  return {
    state, host, contentToPage,
    transport: adapterContext.SereinNativeCallTransport.create({ timeoutMs: 4000 }),
    /** Feed a message into the isolated world as if the page had posted it. */
    deliverToContent(data, origin = ORIGIN) {
      contentListeners.get('message')?.({ source: contentWindow, origin, data });
    },
  };
}

const settle = () => new Promise(resolve => setTimeout(resolve, 25));

test('the page adapter, content script and extension worker really complete a request', async () => {
  const harness = boot();
  try {
    // Before the envelope fix every one of these rejected with `native_call_request_timeout`.
    const hello = await harness.transport.request('hello');
    assert.equal(hello.protocol_version, 1);
    assert.equal(hello.call_connected, false);
    assert.equal(hello.media_ready, false);

    const adopted = [];
    const connected = await harness.transport.connectAuthenticated({
      origin: ORIGIN,
      deviceId: DEVICE,
      obtainTicket: async () => ({ ticket: 'A'.repeat(43), quic_port: 8443, device_id: DEVICE, expires_in_seconds: 30 }),
      createIdentityHandoff: async () => ({ certificateB64: 'Y2VydA', pinB64: NATIVE_PIN, proofChallengeB64: 'Y2hhbGxlbmdl', proofSignatureB64: 'c2ln' }),
      adoptIdentity: async (origin, evidence) => { adopted.push([origin, evidence]); return { adopted: true }; },
    });
    assert.equal(connected.quic_moq_session_ready, true);
    assert.equal(connected.connected_call, false, 'a QUIC session is never a connected call');
    // The pin the companion authenticated must reach the page's single trust owner.
    assert.equal(connected.server_identity_pin_b64, NATIVE_PIN);
    assert.deepEqual(JSON.parse(JSON.stringify(adopted)), [[ORIGIN, { certificateB64: 'Y2VydA', pinB64: NATIVE_PIN }]]);

    harness.state.queueEvent();
    const batch = await harness.transport.poll(50);
    assert.equal(batch.call_connected, false);
    assert.equal(batch.media_ready, false);
    assert.ok(Number.isInteger(batch.received_objects), 'the page needs an honest inbound object count');
    assert.equal(batch.events.length, 1);

    const sent = await harness.transport.sendMediaPacket({ trackAlias: 1, groupId: 2, objectId: 7, payload: new Uint8Array(96).fill(3) });
    assert.equal(sent.sent_to_quic_session, true);

    await harness.transport.close();
    assert.deepEqual(harness.host.inbox.map(request => request.method), [
      'hello', 'connect', 'poll', 'send_media_packet', 'close',
    ], 'every page request reaches the native host exactly once');
  } finally { harness.transport.dispose(); }
});

test('the page-facing envelope type cannot be overwritten by a relayed field', async () => {
  const harness = boot();
  try {
    await harness.transport.request('hello');
    assert.ok(harness.contentToPage.length > 0);
    for (const message of harness.contentToPage) {
      assert.equal(message.data.type, RESPONSE_TYPE);
      assert.equal(message.targetOrigin, ORIGIN);
    }
  } finally { harness.transport.dispose(); }
});

test('an unapproved origin stops the bridge before any native request is made', async () => {
  const harness = boot({ approved: false });
  try {
    await assert.rejects(harness.transport.request('hello'),
      /site_origin_not_approved|native_bridge_unavailable|bridge_disconnected|timeout/);
    assert.equal(harness.host.inbox.length, 0, 'origin refusal must happen before the native host is started');
  } finally { harness.transport.dispose(); }
});

test('a page on another origin cannot drive the bridge', async () => {
  const harness = boot();
  try {
    harness.deliverToContent({ type: REQUEST_TYPE, id: 'forgedforged1', method: 'connect' }, 'https://evil.test');
    await settle();
    assert.equal(harness.host.inbox.length, 0, 'a foreign-origin frame must not reach the native host');

    // The genuine, same-origin path still works after the refusal.
    const hello = await harness.transport.request('hello');
    assert.equal(hello.protocol_version, 1);
  } finally { harness.transport.dispose(); }
});

test('a reply with an unknown or already-settled id never settles a live request', async () => {
  const harness = boot();
  try {
    const pending = harness.transport.request('hello');
    await settle();
    const requestId = harness.host.inbox[0].id;
    // A forged reply for an id the page never issued must be dropped, not answered.
    harness.deliverToContent({ type: RESPONSE_TYPE, id: 'notissuedbypage', ok: true, result: { forged: true } });
    const hello = await pending;
    assert.equal(hello.forged, undefined, 'a reply for an unissued id is ignored');
    assert.equal(requestId.length >= 12, true);
  } finally { harness.transport.dispose(); }
});
