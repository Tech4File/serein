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
  // The committed public key fixes the unpacked extension ID, which is the only way one
  // native-host manifest can be correct on more than one machine.
  assert.match(manifest.key, /^[A-Za-z0-9+/]+$/, 'the extension key must be unpadded base64');
  // The popup must surface the live extension ID: that is how an operator notices a host
  // registered for a different extension than the one installed.
  assert.match(popup, /id="extensionId"/);
  assert.match(bridge, /runtime\?\.id/);
  assert.equal(typeof manifest.version, 'string');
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

const crypto = require('node:crypto');
const identity = JSON.parse(read('apps/web-call-companion/extension-identity.json'));

test('the committed extension key derives the documented ID, independently of the Rust installer', () => {
  // Third independent implementation of Chromium's rule (the Rust installer and
  // scripts/sync_extension_identity.py are the other two). If the three ever disagree, the
  // installed native host would name an origin the browser never loads.
  const spki = Buffer.from(manifest.key.replace(/=+$/, ''), 'base64');
  const digest = crypto.createHash('sha256').update(spki).digest().subarray(0, 16);
  const derived = Array.from(digest).flatMap(byte => [byte >> 4, byte & 0x0f])
    .map(nibble => 'abcdefghijklmnop'[nibble]).join('');
  assert.equal(derived, identity.chrome_extension_id);
  assert.match(derived, /^[a-p]{32}$/);
  assert.equal(identity.native_host_name, 'com.serein.call_companion');
  assert.equal(identity.firefox_extension_id, manifest.browser_specific_settings.gecko.id);
  // Nothing that could sign a CRX may live in the extension package.
  for (const name of fs.readdirSync(path.join(root, 'apps/web-call-companion'))) {
    assert.doesNotMatch(name, /\.(pem|p12|pfx|key)$/i, `${name} must not ship in the extension`);
  }
  const identityRecord = JSON.parse(read('apps/web-call-companion/extension-identity.json'));
  // Only public material: the record may describe the private key's absence, but no field
  // may carry key material other than the public SPKI.
  assert.deepEqual(Object.keys(identityRecord).sort(), [
    'chrome_extension_id', 'domain', 'firefox_extension_id', 'native_host_name', 'note',
    'seed_sha256', 'spki_der_b64',
  ]);
  assert.equal(Buffer.from(identityRecord.spki_der_b64, 'base64').length, 91, 'P-256 SPKI is 91 bytes');
});
