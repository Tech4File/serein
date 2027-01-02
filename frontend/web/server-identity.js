/* Browser server-identity bootstrap and monotonic pin store. HTTPS is authenticated by the browser. */
(() => {
  'use strict';
  const DB_NAME = 'serein-server-identity-v1';
  const STORE = 'pins';
  const encoder = new TextEncoder();
  const b64url = bytes => {
    let binary = '';
    for (const value of bytes) binary += String.fromCharCode(value);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  };
  function decodeB64url(value, limit) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > limit * 2) throw new Error('Server identity response encoding is invalid.');
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    const bytes = Uint8Array.from(atob(base64 + '='.repeat((4 - base64.length % 4) % 4)), c => c.charCodeAt(0));
    if (bytes.length > limit || b64url(bytes) !== value) throw new Error('Server identity response encoding is not canonical.');
    return bytes;
  }
  function openDb() {
    if (!globalThis.indexedDB || !globalThis.crypto?.subtle) throw new Error('Secure browser storage is unavailable; server identity cannot be pinned.');
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => { if (!request.result.objectStoreNames.contains(STORE)) request.result.createObjectStore(STORE); };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(new Error('Could not open protected server identity storage.'));
      request.onblocked = () => reject(new Error('Server identity storage is busy in another tab.'));
    });
  }
  async function read(db, key) {
    return new Promise((resolve, reject) => {
      const request = db.transaction(STORE, 'readonly').objectStore(STORE).get(key);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(new Error('Could not read protected server identity storage.'));
    });
  }
  async function write(db, key, value) {
    return new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE, 'readwrite');
      transaction.objectStore(STORE).put(value, key);
      transaction.oncomplete = resolve;
      transaction.onerror = transaction.onabort = () => reject(new Error('Could not update protected server identity storage.'));
    });
  }
  async function getKey(db) {
    let key = await read(db, 'nonextractable-aes-key-v1');
    if (key) return key;
    const generated = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    try {
      await new Promise((resolve, reject) => {
        const transaction = db.transaction(STORE, 'readwrite');
        transaction.objectStore(STORE).add(generated, 'nonextractable-aes-key-v1');
        transaction.oncomplete = resolve;
        transaction.onerror = transaction.onabort = () => reject(new Error('Server identity key initialization raced another tab.'));
      });
      return generated;
    } catch {
      key = await read(db, 'nonextractable-aes-key-v1');
      if (key) return key;
      throw new Error('Could not initialize protected server identity storage.');
    }
  }
  async function readPin(db, key, origin) {
    const record = await read(db, `pin:${origin}`);
    if (!record) return null;
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: record.iv, additionalData: encoder.encode(origin), tagLength: 128 }, key, record.ciphertext));
    } catch { throw new Error('Stored server identity pin failed authentication; refusing to reset trust.'); }
  }
  async function savePin(db, key, origin, pin) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(origin), tagLength: 128 }, key, pin);
    await write(db, `pin:${origin}`, { iv, ciphertext });
  }
  async function pinsForServer(db, key, serverId) {
    const names = await new Promise((resolve, reject) => {
      const request = db.transaction(STORE, 'readonly').objectStore(STORE).getAllKeys();
      request.onsuccess = () => resolve(request.result.filter(name => typeof name === 'string' && name.startsWith('pin:')));
      request.onerror = () => reject(new Error('Could not enumerate protected server identity pins.'));
    });
    const matches = [];
    for (const name of names) {
      const origin = name.slice(4), pin = await readPin(db, key, origin);
      if (pin && pin.length === 94 && pin[0] === 0x53 && pin[1] === 0x52 && pin[2] === 0x49 && pin[3] === 0x50 && pin[4] === 1 && pin.slice(5, 21).every((b, i) => b === serverId[i])) matches.push({ pin, generation: new DataView(pin.buffer, pin.byteOffset, pin.byteLength).getBigUint64(21, false) });
    }
    matches.sort((a, b) => a.generation > b.generation ? -1 : a.generation < b.generation ? 1 : 0);
    return matches[0]?.pin || null;
  }
  async function requestJson(url, method, body) {
    const response = await fetch(url, { method, cache: 'no-store', credentials: 'omit', redirect: 'error', headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
    const declared = Number(response.headers.get('Content-Length') || 0);
    if (declared > 4096) throw new Error('Server identity response exceeds its size limit.');
    let raw;
    if (response.body?.getReader) {
      const reader = response.body.getReader(), chunks = []; let size = 0;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.length;
          if (size > 4096) { await reader.cancel(); throw new Error('Server identity response exceeds its size limit.'); }
          chunks.push(value);
        }
      } finally { reader.releaseLock(); }
      raw = new Uint8Array(size); let offset = 0;
      for (const chunk of chunks) { raw.set(chunk, offset); offset += chunk.length; }
    } else {
      raw = new Uint8Array(await response.arrayBuffer());
      if (raw.length > 4096) throw new Error('Server identity response exceeds its size limit.');
    }
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(raw); } catch { throw new Error('Server identity response is not valid UTF-8.'); }
    let value;
    try { value = JSON.parse(text); } catch { throw new Error(`Server identity endpoint returned invalid JSON (HTTP ${response.status}).`); }
    if (!response.ok || !value || typeof value !== 'object') {
      const detail = typeof value?.error === 'string' && value.error.trim() ? `: ${value.error.trim().slice(0, 160)}` : '';
      throw new Error(`Server identity endpoint failed (HTTP ${response.status})${detail}.`);
    }
    return value;
  }
  const verifiedAt = new Map();
  const inFlight = new Map();
  async function verifyOrigin(origin) {
    const cached = verifiedAt.get(origin);
    if (cached && Date.now() - cached < 30_000) return Object.freeze({ cached: true });
    if (inFlight.has(origin)) return inFlight.get(origin);
    const task = verifyOriginFresh(origin);
    inFlight.set(origin, task);
    try { return await task; }
    finally { if (inFlight.get(origin) === task) inFlight.delete(origin); }
  }
  // The one canonical pin evaluation. `currentPin` is what this browser already trusts
  // for the origin, or the highest generation it holds for the same server id (an origin
  // move must not re-bootstrap trust). The shared WASM core applies the monotonic rules;
  // a rollback or wrong-server certificate throws instead of resetting trust.
  async function trustedPin(db, key, origin, certificate) {
    const originPin = await readPin(db, key, origin);
    const currentPin = originPin || await pinsForServer(db, key, certificate.slice(5, 21));
    const pin = currentPin
      ? await SereinCore.serverIdentityUpdate(certificate, currentPin)
      : await SereinCore.serverIdentityBootstrap(certificate);
    if (!(pin instanceof Uint8Array) || pin.length !== 94) throw new Error('Shared server identity verifier returned a malformed pin.');
    return { currentPin, pin };
  }

  async function verifyOriginFresh(origin) {
    const parsed = new URL(origin);
    if (parsed.protocol !== 'https:' || parsed.origin !== origin) throw new Error('Server identity bootstrap requires a platform-validated HTTPS origin.');
    await globalThis.SereinCore.ready;
    if (!globalThis.SereinCore.wasmActive) throw new Error('Shared server identity verifier is unavailable.');
    const endpoint = new URL('/.well-known/serein/server-identity', origin);
    const document = await requestJson(endpoint, 'GET');
    const certificate = decodeB64url(document.certificate, 232);
    if (certificate.length < 160 || certificate[0] !== 0x53 || certificate[1] !== 0x52 || certificate[2] !== 0x49 || certificate[3] !== 0x44 || certificate[4] !== 1) throw new Error('Server identity certificate is malformed.');
    const db = await openDb();
    try {
      const key = await getKey(db);
      const { currentPin, pin } = await trustedPin(db, key, origin, certificate);
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      const proof = await requestJson(endpoint, 'POST', { challenge: b64url(challenge) });
      if (proof.server_id !== document.server_id || proof.challenge !== b64url(challenge)) throw new Error('Server identity proof is bound to a different server or challenge.');
      const signature = decodeB64url(proof.signature, 72);
      await SereinCore.serverIdentityVerifyProof(certificate, challenge, signature);
      await savePin(db, key, origin, pin);
      verifiedAt.set(origin, Date.now());
      return Object.freeze({
        serverId: document.server_id,
        generation: new DataView(pin.buffer, pin.byteOffset, pin.byteLength).getBigUint64(21, false).toString(),
        certificateB64: b64url(certificate),
        pinB64: b64url(pin),
        proofChallengeB64: b64url(challenge),
        proofSignatureB64: b64url(signature),
      });
    } finally { db.close(); }
  }
  async function createNativeCallIdentityHandoff(origin) {
    if (typeof origin !== 'string' || new URL(origin).origin !== origin)
      throw new Error('Native call identity handoff requires an exact server origin.');
    return verifyOriginFresh(origin);
  }
  // Single owner of origin trust. The native companion evaluates the pin too (it must: it
  // is the process that speaks QUIC), so the page adopts the companion's *verified* pin
  // rather than keeping a second, independently-evolved copy. The companion's answer is
  // never trusted: it must be byte-identical to the pin this browser derives through the
  // same shared WASM core, otherwise the hand-off is refused and trust is not touched.
  async function adoptVerifiedPin(origin, { certificateB64, pinB64 } = {}) {
    if (typeof origin !== 'string' || new URL(origin).origin !== origin)
      throw new Error('Server identity adoption requires an exact server origin.');
    // Trust may only be recorded for an origin the browser itself authenticated over TLS.
    if (new URL(origin).protocol !== 'https:')
      throw new Error('Server identity adoption requires a platform-validated HTTPS origin.');
    const certificate = decodeB64url(certificateB64, 232);
    if (certificate.length < 160 || certificate[0] !== 0x53 || certificate[1] !== 0x52 || certificate[2] !== 0x49 || certificate[3] !== 0x44 || certificate[4] !== 1)
      throw new Error('Server identity certificate is malformed.');
    const companionPin = decodeB64url(pinB64, 94);
    if (companionPin.length !== 94 || companionPin[0] !== 0x53 || companionPin[1] !== 0x52 || companionPin[2] !== 0x49 || companionPin[3] !== 0x50 || companionPin[4] !== 1)
      throw new Error('The native companion reported a malformed server identity pin.');
    await globalThis.SereinCore.ready;
    if (!globalThis.SereinCore.wasmActive) throw new Error('Shared server identity verifier is unavailable.');
    const db = await openDb();
    try {
      const key = await getKey(db);
      const { currentPin, pin } = await trustedPin(db, key, origin, certificate);
      if (pin.length !== companionPin.length || pin.some((byte, index) => byte !== companionPin[index]))
        throw new Error('The native companion pinned a different server identity than this page; refusing to split origin trust.');
      if (!currentPin || currentPin.length !== pin.length || currentPin.some((byte, index) => byte !== pin[index]))
        await savePin(db, key, origin, pin);
      verifiedAt.set(origin, Date.now());
      return Object.freeze({ serverId: b64url(certificate.slice(5, 21)), generation: new DataView(pin.buffer, pin.byteOffset, pin.byteLength).getBigUint64(21, false).toString(), adopted: true });
    } finally { db.close(); }
  }
  async function verifyWebTransportEndpoint(origin) {
    await globalThis.SereinCore.ready;
    if (!globalThis.SereinCore.webTransportBindingAvailable)
      throw new Error('The WebTransport identity verifier is missing from this browser build.');
    if (!globalThis.isSecureContext || globalThis.location.protocol !== 'https:')
      throw new Error('Browser calling requires an HTTPS page.');
    const identity = await verifyOriginFresh(origin);
    const certificate = decodeB64url(identity.certificateB64, 232);
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const challengeB64 = b64url(challenge);
    const binding = await requestJson(new URL('/.well-known/serein/webtransport-binding', origin), 'POST', { challenge: challengeB64 });
    if (binding.challenge !== challengeB64 || binding.origin !== globalThis.location.origin || binding.protocol !== 'moqt-22'
      || typeof binding.authority !== 'string' || typeof binding.path !== 'string')
      throw new Error('The signed call endpoint does not match this page, protocol, or challenge.');
    const exact = `https://${binding.authority}${binding.path}`;
    const endpoint = new URL(exact);
    // Reject normalization that could change :authority or :path on the wire.
    if (binding.url !== exact || endpoint.href !== exact || endpoint.host !== binding.authority
      || endpoint.pathname !== binding.path || endpoint.username || endpoint.password || endpoint.search || endpoint.hash)
      throw new Error('The signed WebTransport URL is not canonical.');
    const certificateHash = decodeB64url(binding.certificate_sha256, 32);
    const signature = decodeB64url(binding.signature, 72);
    const db = await openDb();
    try {
      const stored = await readPin(db, await getKey(db), origin);
      if (!stored) throw new Error('No server identity pin is available for browser calling.');
      await SereinCore.serverIdentityVerifyWebTransportBinding({ certificate, pin: stored,
        origin: binding.origin, authority: binding.authority, path: binding.path, certificateHash,
        notBefore: binding.not_before, notAfter: binding.not_after, challenge, signature });
    } finally { db.close(); }
    return Object.freeze({ url: endpoint.href, certificateHash, expiresAt: binding.not_after });
  }
  globalThis.SereinServerIdentity = Object.freeze({ verifyOrigin, createNativeCallIdentityHandoff, adoptVerifiedPin, verifyWebTransportEndpoint });
})();
