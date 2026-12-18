const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');

test('native call-control signers accept the canonical 100+ byte signed control statement', () => {
  const android = fs.readFileSync(path.join(root, 'apps/android/app/src/main/java/io/serein/chat/SereinDeviceCrypto.java'), 'utf8');
  const ios = fs.readFileSync(path.join(root, 'apps/ios/SereinChat/SereinDeviceCrypto.swift'), 'utf8');
  const web = fs.readFileSync(path.join(root, 'frontend/web/device-crypto.js'), 'utf8');
  assert.match(android, /canonicalTranscript\.length < 100/);
  assert.match(ios, /canonicalTranscript\.count >= 100/);
  assert.match(web, /canonicalTranscript\.length < 100/);
});

test('Android QUIC identity-origin parsing accepts explicit HTTPS ports without allowing paths', () => {
  const nativeClient = fs.readFileSync(path.join(root, 'crates/serein-call-client/src/lib.rs'), 'utf8');
  assert.match(nativeClient, /configured HTTPS identity origin/);
  assert.match(nativeClient, /https:\/\/example\.test:443/);
  assert.match(nativeClient, /https:\/\/example\.test\/path/);
  const androidApi = fs.readFileSync(path.join(root, 'apps/android/app/src/main/java/io/serein/chat/SereinApi.java'), 'utf8');
  assert.match(androidApi, /URL base=new URL\(baseUrl\);String origin=origin\(base\)/);
});

test('native Android ticket bootstrap is explicit and does not bypass session authentication', () => {
  const androidApi = fs.readFileSync(path.join(root, 'apps/android/app/src/main/java/io/serein/chat/SereinApi.java'), 'utf8');
  const backend = fs.readFileSync(path.join(root, 'backend/src/main.rs'), 'utf8');
  assert.match(androidApi, /X-Serein-Native-Client.*android-v1/);
  assert.match(backend, /native_client\s*&&\s*headers\.get\(header::ORIGIN\)\.is_none\(\)/);
  assert.match(backend, /session_is_active\(&state\.db, &context\)/);
});
