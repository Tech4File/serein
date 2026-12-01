const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');

test('server identity trust operations are exported by the rebuilt shared WASM core and fail closed on invalid input', async () => {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const api = instance.exports;
  for (const name of ['serein_server_identity_bootstrap', 'serein_server_identity_update', 'serein_server_identity_verify_proof']) assert.equal(typeof api[name], 'function', `${name} export`);
  assert.equal(api.serein_server_identity_bootstrap(0, 0, 0, 94), 0);
  assert.equal(api.serein_server_identity_update(0, 0, 0, 94), 0);
  assert.equal(api.serein_server_identity_verify_proof(0, 0, 0, 32, 0, 64), 0);
});

test('Web API and transfer requests require validated, pinned server identity before sending', () => {
  const app = read('frontend/web/app.js');
  assert.match(app, /await window\.SereinServerIdentity\.verifyOrigin\(url\.origin\)/);
  assert.match(app, /await window\.SereinServerIdentity\.verifyOrigin\(origin\)/);
  const identity = read('frontend/web/server-identity.js');
  assert.match(identity, /parsed\.protocol !== 'https:'/);
  assert.match(identity, /SereinCore\.serverIdentityBootstrap/);
  assert.match(identity, /SereinCore\.serverIdentityUpdate/);
  assert.match(identity, /SereinCore\.serverIdentityVerifyProof/);
  assert.match(identity, /additionalData: encoder\.encode\(origin\)/);
  assert.doesNotMatch(identity, /localStorage/);
});

test('native clients use the shared verifier and OS-backed pin storage', () => {
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinApi.java');
  const androidStore = read('apps/android/app/src/main/java/io/serein/chat/SereinServerIdentityStore.java');
  assert.match(android, /verifyServerIdentity\(origin\(url\)\)/);
  assert.match(androidStore, /AndroidKeyStore/);
  assert.match(androidStore, /AES\/GCM\/NoPadding/);
  const ios = read('apps/ios/SereinChat/SereinAPI.swift');
  assert.match(ios, /verifyServerIdentity\(normalizedServerOrigin\(apiBase\)\)/);
  assert.match(ios, /kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly/);
  assert.match(ios, /verifyServerIdentityProof/);
});
