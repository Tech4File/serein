const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const manifest = JSON.parse(read('apps/web-call-companion/manifest.json'));
const popup = read('apps/web-call-companion/popup.js');
const background = read('apps/web-call-companion/background.js');
const content = read('apps/web-call-companion/content.js');
const adapter = read('frontend/web/native-call-transport.js');
const webApp = read('frontend/web/app.js');
const webHtml = read('frontend/web/index.html');

function loadAdapter(protocol = 'https:', origin = 'https://chat.example.test') {
  const listeners = new Map();
  const sent = [];
  const fakeWindow = {
    top: null,
    addEventListener(type, callback) { listeners.set(type, callback); },
    removeEventListener(type) { listeners.delete(type); },
    postMessage(data, targetOrigin) { sent.push({ data, targetOrigin }); },
  };
  fakeWindow.top = fakeWindow;
  const context = {
    window: fakeWindow,
    location: { protocol, origin },
    URL,
    crypto: { getRandomValues(bytes) { bytes.fill(7); return bytes; } },
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    Uint8Array,
    Map,
    Set,
    Promise,
    Object,
    Error,
    TypeError,
    RangeError,
    String,
    JSON,
    setTimeout,
    clearTimeout,
  };
  context.globalThis = context;
  vm.runInNewContext(adapter, context, { filename: 'native-call-transport.js' });
  return { transportApi: context.SereinNativeCallTransport, fakeWindow, listeners, sent };
}

function dispatchResponse(harness, id, body) {
  harness.listeners.get('message')({
    source: harness.fakeWindow,
    origin: 'https://chat.example.test',
    data: { type: 'serein-call-companion-response-v1', id, version: 1, ok: true, result: body },
  });
}

async function loadBackground({ approved = true } = {}) {
  const runtimeConnectListeners = [];
  const nativeMessages = [];
  const pageMessages = [];
  const pageDisconnectListeners = [];
  const nativeDisconnectListeners = [];
  const nativeMessageListeners = [];
  const pagePort = {
    name: 'serein-call-page-v1',
    sender: { url: 'https://chat.example.test/conversation/one' },
    onMessage: { addListener(listener) { this.listener = listener; } },
    onDisconnect: { addListener(listener) { pageDisconnectListeners.push(listener); } },
    postMessage(message) { pageMessages.push(message); },
    disconnect() { for (const listener of pageDisconnectListeners) listener(); },
  };
  const nativePort = {
    onMessage: { addListener(listener) { nativeMessageListeners.push(listener); } },
    onDisconnect: { addListener(listener) { nativeDisconnectListeners.push(listener); } },
    postMessage(message) { nativeMessages.push(message); },
    disconnect() { for (const listener of nativeDisconnectListeners) listener(); },
  };
  const chrome = {
    runtime: {
      onConnect: { addListener(listener) { runtimeConnectListeners.push(listener); } },
      connectNative() { return nativePort; },
      lastError: null,
    },
    permissions: { async contains({ origins }) { return approved && origins[0] === 'https://chat.example.test/*'; } },
    storage: { local: { async get() { return { allowedSereinOrigins: approved ? ['https://chat.example.test'] : [] }; } } },
  };
  const context = { chrome, URL, Set, Map, Promise, Array, String, Error, RegExp, console };
  context.globalThis = context;
  vm.runInNewContext(background, context, { filename: 'background.js' });
  runtimeConnectListeners[0](pagePort);
  await new Promise(resolve => setImmediate(resolve));
  return { pagePort, nativePort, nativeMessages, pageMessages, nativeMessageListeners };
}

test('extension scopes site injection to a user-approved exact HTTPS origin and no web fallback', () => {
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.background.service_worker, 'background.js');
  assert.deepEqual(manifest.optional_host_permissions, ['https://*/*']);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  assert.match(popup, /permissions, 'request', \{ origins: \[\`\$\{origin\}\/\*\`\] \}/);
  assert.match(popup, /registerContentScripts/);
  assert.match(background, /allowedSereinOrigins\.includes\(canonical\)/);
  assert.match(background, /MAX_PENDING = 32/);
  assert.match(content, /event\.source !== window \|\| event\.origin !== pageOrigin/);
  assert.match(content, /new Set\(\['hello', 'connect', 'send_call_control', 'request_track', 'send_media_object', 'send_media_packet', 'poll', 'close'\]\)/);
  assert.doesNotMatch(`${popup}\n${background}\n${content}`, /fetch\s*\(|XMLHttpRequest|WebSocket|WebTransport|RTCPeerConnection|sendBeacon/);
});

test('extension rejects unapproved origins and forwards only bounded allowlisted requests', async () => {
  const denied = await loadBackground({ approved: false });
  assert.equal(denied.pageMessages[0].reason, 'site_origin_not_approved');
  assert.equal(denied.nativeMessages.length, 0);

  const allowed = await loadBackground();
  assert.equal(allowed.pageMessages[0].type, 'ready');
  assert.equal(allowed.pageMessages[0].protocol, 1);
  allowed.pagePort.onMessage.listener({ type: 'request', id: 'abcdefghijklmnopQRST', method: 'connect', params: { origin: 'https://chat.example.test' } });
  assert.equal(allowed.nativeMessages.length, 1);
  assert.equal(allowed.nativeMessages[0].method, 'connect');
  allowed.nativeMessageListeners[0]({ version: 1, id: 'abcdefghijklmnopQRST', ok: true, result: { call_transport_ready: true } });
  assert.equal(allowed.pageMessages[1].type, 'response');
  assert.equal(allowed.pageMessages[1].id, 'abcdefghijklmnopQRST');
  assert.equal(allowed.pageMessages[1].ok, true);
  assert.equal(allowed.pageMessages[1].result.call_transport_ready, true);
  allowed.pagePort.onMessage.listener({ type: 'request', id: 'abcdefghijklmnopQRST2', method: 'fetch', params: {} });
  assert.equal(allowed.nativeMessages.length, 1, 'unknown methods must not reach native host');
});

test('web adapter binds messages to its own HTTPS origin and waits for extension readiness', async () => {
  const harness = loadAdapter();
  const transport = harness.transportApi.create({ timeoutMs: 1000 });
  const pending = transport.request('hello');
  const nativeRequests = () => harness.sent.filter(item => item.data.action !== 'bridge_ready');
  assert.equal(nativeRequests().length, 0, 'requests must wait until the extension port is ready');
  harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://evil.test', data: { type: 'serein-call-companion-response-v1', event: 'ready' } });
  assert.equal(transport.ready, false, 'foreign-origin readiness must be ignored');
  harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://chat.example.test', data: { type: 'serein-call-companion-response-v1', event: 'ready', protocol: 1 } });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(nativeRequests().length, 1);
  const request = nativeRequests()[0].data;
  assert.equal(harness.sent[0].targetOrigin, 'https://chat.example.test');
  assert.equal(request.method, 'hello');
  dispatchResponse(harness, request.id, { call_transport_ready: false });
  assert.deepEqual(await pending, { call_transport_ready: false });
  assert.equal(transport.ready, true);
  transport.dispose();
});

test('web adapter refuses false call/media readiness and bounds poll requests', async () => {
  const harness = loadAdapter();
  const transport = harness.transportApi.create({ timeoutMs: 1000 });
  harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://chat.example.test', data: { type: 'serein-call-companion-response-v1', event: 'ready' } });
  const connect = transport.connect({ origin: 'https://chat.example.test' });
  await new Promise(resolve => setImmediate(resolve));
  const connectRequest = harness.sent.find(item => item.data.method === 'connect').data;
  dispatchResponse(harness, connectRequest.id, { quic_moq_session_ready: true, connected_call: false, media_ready: false });
  const result = await connect;
  assert.equal(result.quic_moq_session_ready, true);
  await assert.rejects(transport.poll(501), /between zero and 500/);
  const activeClose = transport.close();
  await new Promise(resolve => setImmediate(resolve));
  dispatchResponse(harness, harness.sent.at(-1).data.id, { closed: true, call_connected: false });
  await activeClose;
  assert.equal(transport.ready, false);
});

test('web adapter builds a fresh identity-verified QUIC session handoff from a one-use device-bound ticket', async () => {
  const harness = loadAdapter();
  const transport = harness.transportApi.create({ timeoutMs: 1000 });
  harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://chat.example.test', data: { type: 'serein-call-companion-response-v1', event: 'ready' } });
  let issuedAt = '', identityOrigin = '';
  const adopted = [];
  const session = transport.connectFromWebSession({
    serverOrigin: 'https://api.example.test',
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    apiRequest: async (path, options) => {
      issuedAt = `${path}:${options.method}:${options.body}`;
      return { ticket: 'A'.repeat(43), expires_in_seconds: 30, quic_port: 8443, device_id: '123e4567-e89b-42d3-a456-426614174000' };
    },
    identityProvider: {
      createNativeCallIdentityHandoff: async origin => {
        identityOrigin = origin;
        return { certificateB64: 'Y2VydA', pinB64: 'cGlu', proofChallengeB64: 'Y2hhbGxlbmdl', proofSignatureB64: 'c2ln' };
      },
      adoptVerifiedPin: async (origin, evidence) => { adopted.push([origin, evidence]); return { adopted: true }; },
    },
  });
  await new Promise(resolve => setImmediate(resolve));
  const request = harness.sent.find(item => item.data.method === 'connect').data;
  assert.equal(issuedAt, '/api/v1/quic/session-ticket:POST:{}');
  assert.equal(identityOrigin, 'https://api.example.test');
  assert.equal(request.params.origin, 'https://api.example.test');
  assert.equal(request.params.quic_port, 8443);
  assert.equal(request.params.session_token, 'A'.repeat(43));
  assert.equal(request.params.identity_certificate_b64, 'Y2VydA');
  assert.equal(request.params.identity_pin_b64, 'cGlu');
  assert.equal(request.params.identity_proof_challenge_b64, 'Y2hhbGxlbmdl');
  assert.equal(request.params.identity_proof_signature_b64, 'c2ln');
  const reportedPin = 'A'.repeat(126);
  dispatchResponse(harness, request.id, {
    quic_moq_session_ready: true, connected_call: false, media_ready: false, server_identity_pin_b64: reportedPin,
  });
  const connected = await session;
  assert.equal(connected.connected_call, false);
  assert.equal(connected.server_identity_pin_b64, reportedPin, 'the companion-accepted pin is returned, never invented');
  // The adapter runs inside a vm realm, so structural comparison is intentional here.
  assert.deepEqual(JSON.parse(JSON.stringify(adopted)), [['https://api.example.test', { certificateB64: 'Y2VydA', pinB64: reportedPin }]],
    'the page adopts the pin the companion actually authenticated through its single pin owner');
  transport.dispose();
});

test('a tunnel-published relay is forwarded as a destination and never allowed to change the verified origin', async () => {
  const harness = loadAdapter();
  const transport = harness.transportApi.create({ timeoutMs: 1000 });
  harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://chat.example.test', data: { type: 'serein-call-companion-response-v1', event: 'ready' } });
  let identityOrigin = '';
  const session = transport.connectFromWebSession({
    serverOrigin: 'https://api.example.test',
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    apiRequest: async () => ({
      ticket: 'A'.repeat(43), expires_in_seconds: 30, quic_port: 41234,
      quic_host: 'quiet-lake.playit.gg', quic_relay_tunnelled: true,
      device_id: '123e4567-e89b-42d3-a456-426614174000',
    }),
    identityProvider: {
      createNativeCallIdentityHandoff: async origin => {
        identityOrigin = origin;
        return { certificateB64: 'Y2VydA', pinB64: 'cGlu', proofChallengeB64: 'Y2hhbGxlbmdl', proofSignatureB64: 'c2ln' };
      },
      adoptVerifiedPin: async () => ({ adopted: true }),
    },
  });
  await new Promise(resolve => setImmediate(resolve));
  const request = harness.sent.find(item => item.data.method === 'connect').data;
  // The destination is the tunnel, on the tunnel's own port...
  assert.equal(request.params.quic_host, 'quiet-lake.playit.gg');
  assert.equal(request.params.quic_port, 41234);
  // ...while the verified name and the pin handoff remain the origin's. A tunnel may move the
  // transport; it may never become the thing the client trusts.
  assert.equal(request.params.origin, 'https://api.example.test');
  assert.equal(identityOrigin, 'https://api.example.test');
  dispatchResponse(harness, request.id, {
    quic_moq_session_ready: true, connected_call: false, media_ready: false,
    server_identity_pin_b64: 'A'.repeat(126), relay_redirected: true,
    relay_host: 'quiet-lake.playit.gg', relay_endpoint: 'quiet-lake.playit.gg:41234',
  });
  const connected = await session;
  assert.equal(connected.relay_redirected, true);
  transport.dispose();
});

test('a malformed relay host refuses the session rather than dialling a repaired destination', async () => {
  for (const bad of ['evil host', 'a/b', '[::1]:1', 'x'.repeat(254), 'host@evil', 'q?x']) {
    const harness = loadAdapter();
    const transport = harness.transportApi.create({ timeoutMs: 1000 });
    harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://chat.example.test', data: { type: 'serein-call-companion-response-v1', event: 'ready' } });
    await assert.rejects(
      () => transport.connectFromWebSession({
        serverOrigin: 'https://api.example.test',
        deviceId: '123e4567-e89b-42d3-a456-426614174000',
        apiRequest: async () => ({
          ticket: 'A'.repeat(43), expires_in_seconds: 30, quic_port: 41234, quic_host: bad,
          device_id: '123e4567-e89b-42d3-a456-426614174000',
        }),
        identityProvider: {
          createNativeCallIdentityHandoff: async () => ({ certificateB64: 'Y2VydA', pinB64: 'cGlu', proofChallengeB64: 'Y2hhbGxlbmdl', proofSignatureB64: 'c2ln' }),
          adoptVerifiedPin: async () => ({ adopted: true }),
        },
      }),
      undefined,
      `relay host ${JSON.stringify(bad)} must be refused, not repaired`,
    );
    assert.equal(harness.sent.some(item => item.data.method === 'connect'), false,
      `no connect must be attempted for ${JSON.stringify(bad)}`);
    transport.dispose();
  }
});

test('a session whose identity pin the page cannot adopt is closed instead of left half-trusted', async () => {
  const harness = loadAdapter();
  const transport = harness.transportApi.create({ timeoutMs: 1000 });
  harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://chat.example.test', data: { type: 'serein-call-companion-response-v1', event: 'ready' } });
  const session = transport.connectFromWebSession({
    serverOrigin: 'https://api.example.test',
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    apiRequest: async () => ({ ticket: 'A'.repeat(43), expires_in_seconds: 30, quic_port: 8443, device_id: '123e4567-e89b-42d3-a456-426614174000' }),
    identityProvider: {
      createNativeCallIdentityHandoff: async () => ({ certificateB64: 'Y2VydA', pinB64: 'cGlu', proofChallengeB64: 'Y2hhbGxlbmdl', proofSignatureB64: 'c2ln' }),
      adoptVerifiedPin: async () => { throw new Error('The native companion pinned a different server identity than this page; refusing to split origin trust.'); },
    },
  });
  await new Promise(resolve => setImmediate(resolve));
  const request = harness.sent.find(item => item.data.method === 'connect').data;
  dispatchResponse(harness, request.id, { quic_moq_session_ready: true, connected_call: false, media_ready: false, server_identity_pin_b64: 'B'.repeat(126) });
  await assert.rejects(session, /refusing to split origin trust/);
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(harness.sent.some(item => item.data.method === 'close'), 'a rejected pin must close the native session');
  transport.dispose();
});

test('a companion that hides its pin, or an identity service without adoption, is refused', async () => {
  const harness = loadAdapter();
  const transport = harness.transportApi.create({ timeoutMs: 1000 });
  harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://chat.example.test', data: { type: 'serein-call-companion-response-v1', event: 'ready' } });
  const base = {
    serverOrigin: 'https://api.example.test',
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    apiRequest: async () => ({ ticket: 'A'.repeat(43), expires_in_seconds: 30, quic_port: 8443, device_id: '123e4567-e89b-42d3-a456-426614174000' }),
    identityProvider: {
      createNativeCallIdentityHandoff: async () => ({ certificateB64: 'Y2VydA', pinB64: 'cGlu', proofChallengeB64: 'Y2hhbGxlbmdl', proofSignatureB64: 'c2ln' }),
      adoptVerifiedPin: async () => ({ adopted: true }),
    },
  };
  await assert.rejects(
    transport.connectFromWebSession({ ...base, identityProvider: { createNativeCallIdentityHandoff: base.identityProvider.createNativeCallIdentityHandoff } }),
    /single-owner server-identity service/);
  const session = transport.connectFromWebSession(base);
  await new Promise(resolve => setImmediate(resolve));
  const request = harness.sent.find(item => item.data.method === 'connect').data;
  dispatchResponse(harness, request.id, { quic_moq_session_ready: true, connected_call: false, media_ready: false });
  await assert.rejects(session, /did not report the server identity pin/);
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(harness.sent.some(item => item.data.method === 'close'));
  transport.dispose();
});

test('call actions use QUIC control and never expose a transport-only test or pretend media controls work', () => {
  assert.doesNotMatch(webHtml, /Test authenticated QUIC session|callTransportTest/);
  assert.match(webHtml, /id="callStartControl" class="call-stage-answer"[^>]*>Start call/);
  assert.match(webHtml, /id="callIncomingDialog"/);
  assert.match(webHtml, /id="callAnswerIncoming"/);
  assert.match(webHtml, /id="callDeclineIncoming"/);
  assert.match(webApp, /createOneToOne\(\{callId,recipientUserId:contact\.id/);
  assert.match(webApp, /apiRequest:api,identityProvider:window\.SereinServerIdentity/);
  assert.match(webApp, /participant_connecting/);
  assert.match(webHtml, /id="callPreviewMute"[^>]*disabled/);
  assert.match(webHtml, /Browser audio is opt-in and gated by the shared call lifecycle/);
  assert.match(webHtml, /“Enable encrypted audio” requests microphone permission and starts real media/);
  assert.match(webApp, /Enable encrypted audio/);
});

test('web adapter refuses insecure contexts and unsupported methods', async () => {
  const insecure = loadAdapter('http:', 'http://chat.example.test');
  assert.throws(() => insecure.transportApi.create(), /top-level HTTPS/);
  const harness = loadAdapter();
  const transport = harness.transportApi.create({ timeoutMs: 1000 });
  await assert.rejects(transport.request('fetch'), /Unsupported native call companion method/);
  transport.dispose();
});

test('Web audio transport sends bounded structured MOQT media packets over the approved companion only', async () => {
  const harness = loadAdapter();
  const transport = harness.transportApi.create({ timeoutMs: 1000 });
  harness.listeners.get('message')({ source: harness.fakeWindow, origin: 'https://chat.example.test',
    data: { type: 'serein-call-companion-response-v1', event: 'ready', protocol: 1 } });
  const sending = transport.sendMediaPacket({ trackAlias: 1, groupId: 1, objectId: 42, payload: new Uint8Array(90).fill(7) });
  await new Promise(resolve => setImmediate(resolve));
  const request = harness.sent.find(item => item.data.method === 'send_media_packet')?.data;
  assert.equal(request.method, 'send_media_packet');
  assert.equal(JSON.stringify(request.params), JSON.stringify({ track_alias: 1, group_id: 1, object_id: 42,
    payload_b64: Buffer.from(new Uint8Array(90).fill(7)).toString('base64url') }));
  dispatchResponse(harness, request.id, { sent_to_quic_session: true, media_ready: false });
  assert.deepEqual(await sending, { sent_to_quic_session: true, media_ready: false });
  await assert.rejects(transport.sendMediaPacket({ trackAlias: 0, groupId: 1, objectId: 1, payload: new Uint8Array(90) }), /invalid/i);
  await assert.rejects(transport.sendMediaPacket({ trackAlias: 1, groupId: 1, objectId: 1, payload: new Uint8Array(89) }), /invalid/i);
  transport.dispose();
});
