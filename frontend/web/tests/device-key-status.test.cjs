const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { appFunction } = require('./helpers/formatted-source.cjs');

const app = fs.readFileSync(path.resolve(__dirname, '..', 'app.js'), 'utf8');
const crypto = fs.readFileSync(path.resolve(__dirname, '..', 'device-crypto.js'), 'utf8');

test('missing recipient keys are reported against the specific recipient device, not the current browser', () => {
  assert.match(app, /missingDevices\.push\(\{\s*deviceId:\s*device\.id,\s*deviceName:\s*device\.name\s*\|\|\s*'Device'\s*\}\)/);
  assert.match(app, /peer-key-missing/);
  assert.match(app, /This signed-in device has not published both encryption-key layers yet/);
});

test('fingerprint trust remains local and scoped to the exact contact-device pair', () => {
  assert.match(app, /trusted-peer:\$\{contact\.id\}:\$\{device\.id\}/);
  assert.match(app, /localMetaKey\(name\).*state\.device\.id/);
  const derive = appFunction(app, 'deriveCandidateConversationKeys');
  assert.match(derive, /storedVersion\s*=\s*trust\?\.ratchetVersion\s*==\s*null\s*\?\s*2\s*:\s*Number\(trust\.ratchetVersion\)/);
  assert.match(derive, /const ratchetVersion\s*=\s*entry\.ratchet_version\s*==\s*null\s*\?\s*2\s*:\s*Number\(entry\.ratchet_version\)/);
  assert.match(derive, /source:\s*'app-first-use'/);
  assert.match(derive, /deriveLayer2ConversationKey\(state\.deviceKeyPair\.layer2PrivateKey,\s*state\.user\.id,\s*state\.device\.id,\s*contact\.id,\s*device\.id,\s*entry\.layer2_public_key\)/);
});

test('only public JWK coordinates are sent to the public-key directory', () => {
  const enroll = appFunction(app, 'ensureDeviceKeyEnrollment');
  const registration = enroll.match(/const reply\s*=\s*await api\('\/api\/v1\/device-key',[\s\S]*?\);\s*\r?\n/);
  assert.ok(registration, 'the enrollment request exists');
  assert.match(registration[0], /public_key:\s*publicKey,\s*layer2_public_key:\s*layer2PublicKey/);
  assert.doesNotMatch(registration[0], /privateKey/i);
  assert.match(crypto, /pair\.privateKey\.extractable\s*\|\|\s*publicJwk\.d/);
});
