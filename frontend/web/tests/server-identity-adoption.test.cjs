'use strict';
// Server-identity pin ownership between the page and the native call companion.
//
// Two processes can evaluate the Serein server identity: the browser page (through the
// shared WASM core) and the native companion (through the same Rust core, because it is
// the process that actually speaks QUIC). Until this increment the companion's verdict
// was thrown away — `connect_session` computed an updated pin and only echoed it — so the
// two stores could drift apart with nothing noticing. Drift there is not cosmetic: the
// page and the companion would each trust a different server identity for the same
// origin, which is precisely the split that origin pinning exists to prevent.
//
// These tests drive the shipping `server-identity.js` with the real `core-bridge.js` and
// the real `serein_core.wasm` (no stubbed crypto), plus an in-memory IndexedDB. The
// certificates are real, recovery-signed fixtures from
// `scripts/generate_server_identity_fixture.py` (non-secret test keys).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');
const vectors = JSON.parse(read('frontend/web/tests/fixtures/server-identity-vectors.json'));
const ORIGIN = 'https://api.example.test';

function decodeB64url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(base64 + '='.repeat((4 - (base64.length % 4)) % 4), 'base64');
}

// A small, honest IndexedDB: one object store, async callbacks on the microtask queue,
// no behaviour the page does not use. It is here because the pin store is IndexedDB, and
// faking the store would test the fake instead of the store.
function createIndexedDb() {
  const databases = new Map();
  function database(name) {
    if (!databases.has(name)) databases.set(name, { stores: new Map(), version: 0 });
    const state = databases.get(name);
    if (!state.stores.has('pins')) state.stores.set('pins', new Map());
    return state;
  }
  const later = fn => setImmediate(fn);
  // IndexedDB fires `onsuccess` unless the request itself failed; the handle is returned
  // before the callback runs, exactly like the real API, so callers assign after creating.
  function request(result, { failed = false } = {}) {
    const handle = { result: failed ? undefined : result, error: null, onsuccess: null, onerror: null };
    later(() => (failed ? handle.onerror?.({ target: handle }) : handle.onsuccess?.({ target: handle })));
    return handle;
  }
  return {
    open(name) {
      const state = database(name);
      const handle = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      later(() => {
        const db = {
          objectStoreNames: { contains: store => state.stores.has(store) },
          createObjectStore(store) { state.stores.set(store, new Map()); return {}; },
          transaction(store) {
            const data = state.stores.get(store);
            return {
              objectStore() {
                return {
                  get(key) { return request(data.has(key) ? data.get(key) : undefined); },
                  add(value, key) {
                    if (data.has(key)) {
                      const handle = request(undefined, { failed: true });
                      setImmediate(() => { handle.error = new Error('ConstraintError'); });
                      return handle;
                    }
                    data.set(key, value);
                    return request(key);
                  },
                  put(value, key) { data.set(key, value); return request(key); },
                  getAllKeys() { return request([...data.keys()]); },
                };
              },
              oncomplete: null, onerror: null, onabort: null,
              ...{ get complete() { return true; } },
              __later: undefined,
            };
          },
          close() {},
        };
        // Route the transaction completion callbacks through the same microtask queue the
        // page's `write()` awaits.
        const realTransaction = db.transaction;
        db.transaction = store => {
          const handle = realTransaction(store);
          setImmediate(() => handle.oncomplete?.());
          return handle;
        };
        handle.result = db;
        // Upgrade only on first open, like a real database: every later open must see the
        // pins written by the previous one, or nothing would ever persist.
        if (!state.opened) {
          state.opened = true;
          state.stores.delete('pins');
          handle.onupgradeneeded?.({ target: { result: db } });
          if (!state.stores.has('pins')) state.stores.set('pins', new Map());
        }
        handle.onsuccess?.({ target: handle });
      });
      return handle;
    },
  };
}

function loadPage() {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const fetchCalls = [];
  // In a browser `window === globalThis`; the sandbox must mirror that or scripts that use
  // one through the other would fail here and nowhere else.
  const sandbox = {
    self: null,
    crypto: {
      getRandomValues: array => webcrypto.getRandomValues(array),
      subtle: webcrypto.subtle,
    },
    indexedDB: createIndexedDb(),
    document: { currentScript: { src: 'https://chat.example.test/core-bridge.js' } },
    location: { href: 'https://chat.example.test/core-bridge.js', origin: 'https://chat.example.test' },
    fetch: async url => {
      // Only the shared WASM module is fetched: pin adoption is a local computation and
      // must never depend on the network answering a second time.
      fetchCalls.push(String(url));
      if (String(url).endsWith('serein_core.wasm')) {
        return { ok: true, status: 200, headers: { get: () => null }, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) };
      }
      throw new Error(`unexpected network request in a local trust test: ${url}`);
    },
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL,
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    setTimeout, clearTimeout, console, structuredClone,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(read('frontend/web/core-bridge.js'), sandbox, { filename: 'core-bridge.js' });
  vm.runInContext(read('frontend/web/server-identity.js'), sandbox, { filename: 'server-identity.js' });
  return { sandbox, identity: sandbox.window.SereinServerIdentity, core: sandbox.window.SereinCore, wasm, fetchCalls };
}

test('the committed identity fixtures are current and structurally sound', () => {
  assert.equal(vectors.domain, 'Serein/server-identity-certificate/v1\0');
  for (const [name, entry] of Object.entries(vectors.certificates)) {
    const certificate = decodeB64url(entry.certificate_b64);
    assert.equal(certificate.subarray(0, 4).toString('binary'), 'SRID', `${name} magic`);
    assert.equal(certificate[4], 1, `${name} version`);
    assert.equal(certificate.subarray(5, 21).toString('hex'), entry.server_id_hex, `${name} server id`);
    assert.equal(Number(certificate.readBigUInt64BE(21)), entry.generation, `${name} generation`);
    assert.equal(certificate[29], 4, `${name} identity key is an uncompressed P-256 point`);
    assert.equal(certificate[94], 4, `${name} recovery key is an uncompressed P-256 point`);
    assert.equal(certificate[159], certificate.length - 160, `${name} signature length is exact`);
    assert.equal(certificate[159] >= 64 && certificate[159] <= 72, true, `${name} DER length is bounded`);
    const pin = decodeB64url(entry.pin_b64);
    assert.equal(pin.length, 94, `${name} pin is 94 bytes`);
    assert.equal(pin.subarray(0, 4).toString('binary'), 'SRIP', `${name} pin magic`);
    assert.equal(pin.subarray(5, 21).toString('hex'), entry.server_id_hex, `${name} pin server id`);
    assert.deepEqual(pin.subarray(29), certificate.subarray(94, 159), `${name} pin carries the recovery key`);
  }
  // The fixtures must disagree where the tests need disagreement.
  const generation1 = vectors.certificates.generation_1, generation2 = vectors.certificates.generation_2;
  assert.notEqual(generation1.certificate_b64, generation2.certificate_b64);
  // The stored pin records the accepted generation, so a generation bump *does* change it;
  // that is what lets `verify_update` refuse a rollback to an older certificate.
  assert.notEqual(generation1.pin_b64, generation2.pin_b64, 'the pin tracks the accepted generation');
  assert.deepEqual(decodeB64url(generation1.pin_b64).subarray(29), decodeB64url(generation2.pin_b64).subarray(29),
    'both generations keep the same recovery anchor');
  assert.notEqual(generation1.pin_b64, vectors.certificates.alien_server.pin_b64, 'another server has another pin');
  assert.equal(decodeB64url(vectors.malformed.short_pin_b64).length, 93);
});

test('a malformed or foreign pin is refused by the page without touching its store', async () => {
  const { identity, core } = loadPage();
  assert.equal(await core.ready, true);
  const certificate = vectors.certificates.generation_1.certificate_b64;
  const cases = [
    [vectors.malformed.short_pin_b64, /malformed server identity pin/],
    [vectors.malformed.wrong_magic_pin_b64, /malformed server identity pin/],
    [vectors.certificates.alien_server.pin_b64, /different server identity|pin_mismatch_or_rollback|refusing/i],
    [vectors.malformed.wrong_recovery_pin_b64, /different server identity|pin_mismatch_or_rollback|refusing/i],
    [vectors.malformed.future_generation_pin_b64, /different server identity|pin_mismatch_or_rollback|refusing/i],
    ['not base64url at all', /encoding is invalid|not canonical/],
  ];
  for (const [pinB64, expected] of cases) {
    await assert.rejects(identity.adoptVerifiedPin(ORIGIN, { certificateB64: certificate, pinB64 }), expected, `pin ${pinB64.slice(0, 12)}`);
  }
  await assert.rejects(identity.adoptVerifiedPin('http://api.example.test', { certificateB64: certificate, pinB64: vectors.certificates.generation_1.pin_b64 }), /HTTPS origin/);
  await assert.rejects(identity.adoptVerifiedPin('https://api.example.test/calls', { certificateB64: certificate, pinB64: vectors.certificates.generation_1.pin_b64 }), /exact server origin/);
  await assert.rejects(identity.adoptVerifiedPin(ORIGIN, { certificateB64: vectors.certificates.generation_1.pin_b64, pinB64: vectors.certificates.generation_1.pin_b64 }), /certificate is malformed/);
  await assert.rejects(identity.adoptVerifiedPin(ORIGIN, {}), /encoding is invalid|not canonical/);
});

test('the page adopts exactly the pin it derives itself, and refuses to adopt a different one', async () => {
  const { identity, core } = loadPage();
  assert.equal(await core.ready, true);
  const entry = vectors.certificates.generation_1;
  // The page derives the pin from the certificate through the shared core, exactly as the
  // companion does. Adoption succeeds only because they agree.
  const derived = await core.serverIdentityBootstrap(decodeB64url(entry.certificate_b64));
  const derivedPin = Buffer.from(derived).toString('base64url');
  assert.equal(derivedPin, entry.pin_b64, 'the shared core and the fixture generator agree on the pin');
  const adopted = await identity.adoptVerifiedPin(ORIGIN, { certificateB64: entry.certificate_b64, pinB64: entry.pin_b64 });
  assert.equal(adopted.adopted, true);
  assert.equal(adopted.generation, '1');
  assert.equal(adopted.serverId, Buffer.from(entry.server_id_hex, 'hex').toString('base64url'));

  // A pin belonging to another server must never be adopted, even though it is well formed.
  await assert.rejects(identity.adoptVerifiedPin(ORIGIN, {
    certificateB64: entry.certificate_b64, pinB64: vectors.certificates.alien_server.pin_b64,
  }), /different server identity|pin_mismatch_or_rollback|refusing/i, 'a foreign pin must not replace the stored one');
});

test('adoption is idempotent, accepts a newer generation, and refuses a rollback', async () => {
  const { identity, core } = loadPage();
  assert.equal(await core.ready, true);
  const generation1 = vectors.certificates.generation_1;
  const generation2 = vectors.certificates.generation_2;
  const first = await identity.adoptVerifiedPin(ORIGIN, { certificateB64: generation1.certificate_b64, pinB64: generation1.pin_b64 });
  assert.equal(first.generation, '1');
  const again = await identity.adoptVerifiedPin(ORIGIN, { certificateB64: generation1.certificate_b64, pinB64: generation1.pin_b64 });
  assert.equal(again.adopted, true, 're-adopting the same pin is a no-op, not an error');
  // A newer certificate signed by the same recovery key advances the stored pin.
  const newer = await identity.adoptVerifiedPin(ORIGIN, { certificateB64: generation2.certificate_b64, pinB64: generation2.pin_b64 });
  assert.equal(newer.generation, '2', 'the stored pin must advance with the certificate it accepted');
  // ... and the older certificate can never be accepted again for this origin.
  await assert.rejects(identity.adoptVerifiedPin(ORIGIN, {
    certificateB64: generation1.certificate_b64, pinB64: generation1.pin_b64,
  }), /different server identity|rollback|generation checks/i, 'a stale certificate must not move trust backwards');
});

test('the single-owner wiring is in place in the shipped sources, and nothing re-implements it', () => {
  const identity = read('frontend/web/server-identity.js');
  const transport = read('frontend/web/native-call-transport.js');
  const app = read('frontend/web/app.js');
  const content = read('apps/web-call-companion/content.js');
  // One pin store, one evaluator.
  assert.equal((identity.match(/await pinsForServer\(db, key,/g) || []).length, 1, 'only trustedPin may evaluate stored pins');
  assert.equal((identity.match(/function pinsForServer\(/g) || []).length, 1, 'exactly one pin evaluator exists');
  assert.match(identity, /globalThis\.SereinServerIdentity = Object\.freeze\(\{ verifyOrigin, createNativeCallIdentityHandoff, adoptVerifiedPin, verifyWebTransportEndpoint \}\)/);
  // The page must not trust the companion's pin without re-deriving it through the core.
  assert.match(transport, /identityProvider\?\.adoptVerifiedPin !== 'function'/);
  assert.match(transport, /\^\[A-Za-z0-9_-\]\{126\}\$/);
  assert.match(transport, /did not report the server identity pin/);
  // A rejected adoption closes the native session; a half-trusted socket is never kept.
  assert.match(transport, /a rejected pin must never leave a live socket|await this\.close\(\)\.catch\(\(\) => \{\}\);/);
  // The live call path goes through that adapter with the identity service attached.
  assert.match(app, /connectFromWebSession\(\{\s*serverOrigin,\s*deviceId:\s*state\.device\.id,\s*apiRequest:\s*api,\s*identityProvider:\s*window\.SereinServerIdentity\s*\}\)/);
  // The bridge may not silently strip the field the page needs to verify.
  assert.doesNotMatch(content, /result\s*[:=]\s*\{\s*(quic_moq_session_ready|media_ready|connected_call)/,
    'the content script must forward the companion result verbatim, pin included');
});
