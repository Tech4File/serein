const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const manifest = JSON.parse(read('apps/web-call-companion/manifest.json'));
const popup = read('apps/web-call-companion/popup.html');
const bridge = read('apps/web-call-companion/popup.js');
const nativeHost = read('backend/src/bin/serein_call_companion.rs');

test('Web call companion bootstrap uses only explicit local native-messaging permission', () => {
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ['nativeMessaging', 'storage', 'scripting', 'activeTab']);
  assert.deepEqual(manifest.optional_host_permissions, ['https://*/*']);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  assert.equal(manifest.background.service_worker, 'background.js');
  assert.match(manifest.browser_specific_settings.gecko.id, /@/);
  assert.ok(bridge.includes('connectNative(NATIVE_HOST)'));
  assert.doesNotMatch(`${popup}\n${bridge}`, /fetch\s*\(|XMLHttpRequest|WebSocket|WebTransport|RTCPeerConnection|navigator\.sendBeacon/);
});

test('native companion owns QUIC/MOQT session transport but never claims call/media readiness', () => {
  assert.match(popup, /does not place a call/);
  assert.match(bridge, /each approved HTTPS page opens its own authenticated QUIC\/MOQT session/);
  assert.ok(nativeHost.includes('connect_with_platform_tls'));
  assert.ok(nativeHost.includes('verify_server_proof'));
  assert.ok(nativeHost.includes('send_call_control'));
  assert.ok(nativeHost.includes('send_request(track_request, true)'));
  assert.ok(nativeHost.includes('"connected_call": false'));
  assert.ok(nativeHost.includes('"media_ready": false'));
  assert.ok(nativeHost.includes('unknown_commands_fields_and_ambiguous_ids'));
  assert.ok(nativeHost.includes('MAX_MESSAGE_BYTES: usize = 16 * 1024'));
  assert.doesNotMatch(nativeHost, /(?:new\s+WebSocket|new\s+WebTransport|new\s+RTCPeerConnection|TcpStream::connect|TcpListener::bind)/);
});
