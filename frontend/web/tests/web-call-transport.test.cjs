const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '../../..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
function load(extras) { const context = { ...extras }; vm.runInNewContext(read('frontend/web/web-call-transport.js'), context); return context.SereinWebCallTransport; }
test('WebTransport stays closed when the deployed WASM lacks the shared session or binding verifier', async () => {
  let calls = 0;
  const api = load({ isSecureContext: true, location: { protocol: 'https:' }, WebTransport: function () { calls++; }, SereinCore: {} });
  assert.equal(api.availability().ready, false);
  assert.match(api.availability().reason, /regenerate and deploy the WASM core/);
  await assert.rejects(api.create(), /WASM core/);
  assert.equal(calls, 0, 'no network or ticket is sent by a stale bundle');
});
test('unsupported browser and insecure contexts report distinct actionable failures', () => {
  assert.match(load({ isSecureContext: false }).availability().reason, /HTTPS/);
  assert.match(load({ isSecureContext: true, location: { protocol: 'https:' } }).availability().reason, /does not support WebTransport/);
});
test('ticket is requested only after the pinned endpoint binding verifies, and never in a URL', () => {
  const source = read('frontend/web/web-call-transport.js');
  const connect = source.split('async function connectFromWebSession')[1];
  assert.ok(connect.indexOf('verifyWebTransportEndpoint') < connect.indexOf("'/api/v1/quic/session-ticket'"));
  assert.ok(connect.indexOf('SereinWebTransportIO.open') < connect.indexOf("'/api/v1/quic/session-ticket'"));
  assert.match(connect, /certificateHashes: \[endpoint\.certificateHash\]/);
  assert.doesNotMatch(connect, /url: .*ticket/);
  assert.match(source, /call_connected: false, media_ready: false/);
  assert.doesNotMatch(source, /WebSocket|RTCPeerConnection|fetch\(/);
});
test('device authentication precedes microphone prompts', () => {
  const app = read('frontend/web/app.js');
  for (const handler of ['startCallControl', 'answerIncomingCall']) {
    const body = app.match(new RegExp(`async function ${handler}\\([^\\n]*\\)\\s*\\{([\\s\\S]*?)\\n  \\}`));
    assert.ok(body, `${handler} exists`);
    const transport = body[1].indexOf('await ensureCallSession()');
    const capture = body[1].indexOf('requestCallMicrophone(');
    assert.ok(transport >= 0 && capture > transport, `${handler} opens QUIC before microphone access`);
  }
});
test('app uses browser transport and checks availability before requesting capture', () => {
  const app = read('frontend/web/app.js'), html = read('frontend/web/index.html');
  const start = app.match(/async function startCallControl\(\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(start, 'the outgoing request handler exists');
  const availability = start[1].indexOf('transportAvailability?.ready');
  const capture = start[1].indexOf('requestCallMicrophone(');
  assert.ok(availability >= 0 && capture > availability, 'check transport availability before microphone access');
  assert.match(html, /web-call-transport\.js/);
  assert.doesNotMatch(html, /native-call-transport\.js/);
  assert.doesNotMatch(app, /SereinNativeCallTransport/);
  assert.match(app, /Encryption begins after answer/);
});
test('hub join cannot alone claim peer keys verified or enable audio', () => {
  const app = read('frontend/web/app.js');
  const gate = app.match(/function promoteWebEndpointReadiness\(\)\s*\{([\s\S]*?)\r?\n  \}/);
  assert.ok(gate, 'the endpoint readiness gate is declared');
  assert.match(gate[1], /!call\.hubMemberJoined/);
  assert.match(gate[1], /callHandshakeCallId\s*!==\s*call\.callId/);
  assert.match(gate[1], /!callHandshakeCoordinator\?\.mediaReady/);
  const refusal = gate[1].indexOf('return false');
  const ready = gate[1].search(/call\.endpointSetupVerified\s*=\s*true/);
  assert.ok(refusal >= 0 && ready > refusal, 'refuse incomplete readiness before promoting the call');
  assert.equal((app.match(/promoteWebEndpointReadiness\(\)/g) || []).length, 3, 'gate is called after each independently ordered event');
});

test('room namespace routing, group session script, video answer, and pagehide cleanup are wired', () => {
  const app = read('frontend/web/app.js');
  const html = read('frontend/web/index.html');
  assert.match(html, /call-room-session\.js\?v=/);
  assert.match(app, /namespace === 'rooms'/);
  assert.match(app, /callAnswerIncomingVideo/);
  assert.match(app, /pagehide/);
  assert.match(app, /stopRoomMediaPlane/);
});
