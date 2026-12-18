const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const read = file => fs.readFileSync(path.join(__dirname, file), 'utf8');
const app = read('../app.js');
const deviceCrypto = read('../device-crypto.js');
const backend = read('../../../backend/src/main.rs');

test('web v3 messages use a canonical conversation AAD in both directions and atomically persist ratchet snapshots', () => {
  assert.match(app, /function ratchetConversationId\(firstUserId,\s*secondUserId\)\s*\{\s*return\s+\[firstUserId,\s*secondUserId\]\.map\(String\)\.sort\(\)\.join\(':'\);\s*\}/);
  assert.match(app, /conversationId:\s*ratchetConversationId\(state\.user\.id,\s*contact\.id\)/);
  const enroll = app.slice(app.indexOf('async function ensureDeviceKeyEnrollment()'), app.indexOf('async function deriveCandidateConversationKeys('));
  assert.match(enroll, /await window\.SereinCore\.ready/);
  assert.match(enroll, /ratchet_version:\s*3/);
  assert.doesNotMatch(enroll, /ratchet_version:\s*window\.SereinCore\?\.wasmActive\s*\?\s*3\s*:\s*2/);
  assert.match(app, /peer\.ratchetVersion\s*>=\s*3/);
  assert.match(app, /crypto_version:\s*3,\s*iv:\s*encrypted\.iv,\s*ciphertext:\s*encrypted\.ciphertext/);
  assert.match(app, /await commitRatchetMessage\(contact\.id,\s*id,\s*\{\s*text,\s*sender:\s*state\.name,\s*mine:\s*true,\s*envelopes,\s*attachment,\s*retryOf:\s*retry\?\.retryOf\s*\|\|\s*null\s*\},\s*'pending',\s*createdAt,\s*states\)/);
});

test('file payloads use a content-key layer and a separate per-device Layer 2 manifest envelope', () => {
  assert.match(deviceCrypto, /encryptTransferManifestLayer2/);
  assert.match(deviceCrypto, /decryptTransferManifestLayer2/);
  assert.match(app, /crypto_version:\s*2,\s*iv:\s*envelope\.iv,\s*ciphertext:\s*envelope\.ciphertext/);
  assert.match(app, /crypto_version:\s*1,\s*iv:\s*envelope\.iv,\s*ciphertext:\s*envelope\.ciphertext/);
  assert.match(app, /transfer\.manifest_crypto_version\s*===\s*2/);
  assert.match(backend, /crypto_version SMALLINT NOT NULL DEFAULT 1/);
});
