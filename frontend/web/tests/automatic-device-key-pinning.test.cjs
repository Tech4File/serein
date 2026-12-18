const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');

test('all three clients check both key layers and automatically pin a first-seen combined fingerprint locally', () => {
  const web = read('frontend/web/app.js');
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinChatEngine.java');
  const ios = read('apps/ios/SereinChat/SereinChatEngine.swift');
  assert.match(web, /fingerprintDeviceKeyBundle\(entry\.public_key,\s*entry\.layer2_public_key\)/);
  assert.match(web, /const firstSeen\s*=\s*!trust/);
  assert.match(web, /source:\s*'app-first-use'/);
  assert.match(android, /fingerprintBundle\(jwk,layer2Jwk\)/);
  assert.match(android, /boolean firstSeen=trustedFingerprint\.isEmpty\(\);[\s\S]*?if\(firstSeen\)\{local\.trustDeviceIdentity\(contactId,id,fingerprint,ratchetVersion,keyEpoch,signingJwk\)/);
  assert.match(ios, /fingerprintBundle\(layer1: jwk, layer2: layer2JWK\)/);
  assert.match(ios, /let firstSeen = old\.isEmpty/);
  assert.match(ios, /try local\?\.trust\(userID:contact\.user_id,deviceID:target\.id,fingerprint:fingerprint/);
});

test('fingerprint changes and capability downgrades block send/decrypt, while same-key upgrades are adopted automatically', () => {
  const web = read('frontend/web/app.js');
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinChatEngine.java');
  const ios = read('apps/ios/SereinChat/SereinChatEngine.swift');
  assert.match(web, /const capabilityAccepted\s*=\s*\[2,\s*3\]\.includes\(previousRatchetVersion\)\s*&&\s*ratchetVersion\s*>=\s*previousRatchetVersion/);
  assert.match(web, /previousFingerprint\s*===\s*fingerprint\s*&&\s*capabilityAccepted/);
  assert.match(web, /else if\s*\(trusted\)\s*\{\s*trust\s*=\s*\{\s*\.\.\.trust,\s*fingerprint,\s*ratchetVersion/);
  assert.match(web, /Changed key · sending blocked/);
  assert.match(android, /boolean capabilityAccepted=\(pinnedVersion==2\|\|pinnedVersion==3\)&&ratchetVersion>=pinnedVersion/);
  assert.match(android, /sameFingerprint&&capabilityAccepted&&signerMatches&&legacyBootstrapAccepted/);
  assert.match(android, /else if\(trustedBundle\)\{local\.trustDeviceIdentity\(contactId,id,fingerprint,ratchetVersion/);
  assert.match(ios, /capabilityAccepted=\(2\.\.\.3\)\.contains\(oldVersion\)&&ratchetVersion>=oldVersion/);
  assert.match(ios, /let trustedBundle=firstSeen\|\|\(sameFingerprint&&capabilityAccepted/);
  assert.match(ios, /else if trustedBundle/);
});

test('clients and server reject unsupported key algorithms, ratchet capabilities, and invalid P-256 points', () => {
  const web = read('frontend/web/app.js');
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinChatEngine.java');
  const ios = read('apps/ios/SereinChat/SereinChatEngine.swift');
  const backend = read('backend/src/main.rs');
  assert.match(web, /entry\.algorithm\s*!==\s*'ECDH-P256'/);
  assert.match(web, /if\s*\(!\[2,\s*3\]\.includes\(ratchetVersion\)\)/);
  assert.match(web, /peer\.ratchetVersion\s*!==\s*3\s*\|\|\s*!window\.SereinCore\?\.wasmActive/);
  assert.match(android, /if\(ratchetVersion!=2&&ratchetVersion!=3\)/);
  assert.match(ios, /guard ratchetVersion == 2 \|\| ratchetVersion == 3/);
  assert.match(backend, /parse_p256_public_jwk\s*\(\s*layer1\s*\)\s*\?\s*;\s*parse_p256_public_jwk\s*\(\s*layer2\s*\)\s*\?/);
  assert.match(backend, /device_key_bundle_fingerprint_rejects_off_curve_points/);
});

test('product copy does not misrepresent first-use pinning as independent identity authentication', () => {
  const html = read('frontend/web/index.html');
  const security = read('frontend/web/security.html');
  const ios = read('apps/ios/SereinChat/SereinProductView.swift');
  assert.match(html, /not independent proof of a contact.s identity/);
  assert.match(security, /not independent identity proof/);
  assert.match(ios, /not independent identity proof if the key directory is compromised/);
  assert.doesNotMatch(html, /I compared this fingerprint/);
  assert.doesNotMatch(ios, /I compared this fingerprint/);
});
