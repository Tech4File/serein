/**
 * Two-endpoint live call E2E: the real browser modules against the real companion.
 *
 * What runs here, unmodified from the shipped source:
 *
 *   call-session-control.js   signed control envelopes (create/accept/end)
 *   call-control-consumer.js  inbound envelope verification and dispatch
 *   call-handshake-coordinator.js  endpoint key shares and both confirmations
 *   call-audio-session.js     the media session itself (PCM16 profile: no WebCodecs)
 *   call-media-readiness.js   the mutual declare/proof exchange
 *   call-lifecycle.js         the single lifecycle gate
 *   core-bridge.js + serein_core.wasm  every sign/verify/frame/crypto primitive
 *
 * What is substituted, and only this:
 *
 *   - `ws` is not available in Node, so the page's `window.postMessage` bridge is replaced
 *     by a direct call into the same companion request shapes. The companion is the real
 *     Rust binary started by the harness, over real Native Messaging framing.
 *   - Node has no AudioContext/worklet, so capture and playback are a synthetic 48 kHz
 *     source and a frame sink. Every byte between them is the real shared core.
 *
 * Nothing about a call, a key or a frame is faked: the two devices are real database rows
 * with real P-256 keys, the relay is the real API binary over real UDP/QUIC, and the
 * encrypted frames cross a real TLS 1.3 MOQT connection.
 *
 * Usage: node e2e_live_call.cjs /path/to/e2e-accounts.json
 *
 *   The accounts file comes from scripts/qa/provision_two_accounts.py. See CODESPACES.md
 *   ("Call relay (QUIC/MOQT) in a Codespace") for the full sequence, including which
 *   environment variables to set when the defaults do not describe your container.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { spawn } = require('node:child_process');
const { execFileSync } = require('node:child_process');
const { webcrypto } = require('node:crypto');

// Everything below is environment-driven so the same proof runs in this workspace and in a
// GitHub Codespace. The defaults describe the original development container; nothing about
// the protocol or the assertions changes when they are overridden.
//   SEREIN_ROOT       repository root (holds target/ and frontend/web)
//   SEREIN_COMPANION  the built native companion binary
//   DATABASE_URL      the stack's PostgreSQL
//   SEREIN_ORIGIN     the origin the Web client is served from (goes into signed envelopes)
//
// The API must also trust that origin (ALLOWED_WEB_ORIGINS). start.sh sets it; if you run the
// API by hand add SEREIN_ORIGIN to ALLOWED_WEB_ORIGINS or the first ticket comes back
// "request origin is not allowed" and no call can begin.
const ROOT = process.env.SEREIN_ROOT || path.resolve(__dirname, '../..');
const WEB = path.join(ROOT, 'frontend/web');
const COMPANION = process.env.SEREIN_COMPANION
  || path.join(ROOT, 'target/debug/serein_call_companion');
const DB_URL = process.env.DATABASE_URL || 'postgres://postgres@127.0.0.1:55433/serein';
const ORIGIN = process.env.SEREIN_ORIGIN || 'https://localhost:8080';

for (const [name, value] of [['SEREIN_ROOT', ROOT], ['companion', COMPANION]]) {
  const stat = (() => { try { return fs.statSync(value); } catch { return null; } })();
  if (!stat) {
    console.error(`e2e_live_call: ${name} does not exist at ${value}`);
    console.error('Set SEREIN_ROOT / SEREIN_COMPANION, and build with: cargo build --bins');
    process.exit(2);
  }
}
if (!fs.existsSync(path.join(WEB, 'call-audio-session.js'))) {
  console.error(`e2e_live_call: no Web call modules under ${WEB}`);
  console.error('Set SEREIN_ROOT to the repository root that holds frontend/web');
  process.exit(2);
}

const accounts = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const [SELF, PEER] = accounts.accounts;

const read = name => fs.readFileSync(path.join(WEB, name), 'utf8');
const failures = [];
const check = (label, ok, detail = '') => {
  console.log(`${ok ? '  PASS  ' : '  FAIL  '}${label}${detail ? ` -> ${detail}` : ''}`);
  if (!ok) failures.push(label);
};
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/** The real Rust companion, over real 4-byte-length-prefixed Native Messaging. */
class Companion {
  constructor(deviceId) {
    this.deviceId = deviceId;
    this.process = spawn(COMPANION, [], { stdio: ['pipe', 'pipe', 'pipe'] });
    this.buffer = Buffer.alloc(0);
    this.pending = [];
    this.seq = 0;
    this.process.stderr.on('data', chunk => {
      if (process.env.E2E_DEBUG) process.stdout.write(chunk);
    });
    this.process.stdout.on('data', chunk => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      for (;;) {
        if (this.buffer.length < 4) return;
        const length = this.buffer.readUInt32LE(0);
        if (this.buffer.length < 4 + length) return;
        const body = JSON.parse(this.buffer.subarray(4, 4 + length).toString('utf8'));
        this.buffer = this.buffer.subarray(4 + length);
        const waiter = this.pending.shift();
        if (waiter) waiter(body);
      }
    });
  }

  request(method, params) {
    const id = `e2e-${this.deviceId.slice(0, 8)}-${++this.seq}`;
    const body = Buffer.from(JSON.stringify({ version: 1, id, method, ...(params ? { params } : {}) }));
    const frame = Buffer.alloc(4 + body.length);
    frame.writeUInt32LE(body.length, 0);
    body.copy(frame, 4);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`${method}: companion timed out`)), 20000);
      this.pending.push(reply => { clearTimeout(timer); resolve(reply); });
      this.process.stdin.write(frame);
    });
  }

  async connect() {
    // The ticket is fetched first because it carries the relay endpoint the server wants this
    // client to dial. A harness that drops that field always dials the origin, which works
    // whenever the relay happens to be on the origin host and therefore proves nothing at all
    // about a tunnelled deployment - the exact trap this test exists to avoid.
    const ticket = ticketFor(this.deviceId);
    const reply = await this.request('connect', {
      origin: ORIGIN,
      // Forward the ticket's own port, not a constant. The browser does the same; a harness
      // that hard-codes the port silently keeps dialling the origin and reports a tunnel it
      // never used.
      quic_port: ticket.quic_port || 9443,
      quic_host: ticket.quic_host || undefined,
      device_id: this.deviceId,
      session_token: ticket.ticket,
      identity_certificate_b64: accounts.deviceCertificateB64,
      identity_pin_b64: accounts.pinB64,
      identity_proof_challenge_b64: accounts.proofChallengeB64,
      identity_proof_signature_b64: accounts.proofSignatureB64,
      timeout_ms: 10000,
    });
    if (!reply.ok) throw new Error(`connect refused: ${reply.error}`);
    return reply.result;
  }

  async poll(timeoutMs = 200) {
    const reply = await this.request('poll', { timeout_ms: timeoutMs });
    if (!reply.ok) throw new Error(`poll refused: ${reply.error}`);
    return reply.result;
  }

  close() { try { this.process.stdin.end(); } catch { /* already closed */ } }
  kill() { try { this.process.kill('SIGKILL'); } catch { /* already gone */ } }
}

/**
 * Fetch a fresh one-use ticket for one endpoint straight from the API.
 *
 * The ticket route is origin-gated exactly as the browser sees it, so this sends the same
 * `Origin` the page has and carries the endpoint's own session cookie. Nothing here is
 * privileged: it is the same two requests a tab makes.
 */
const lastTicketByDevice = new Map();

function ticketFor(deviceId) {
  const session = sessions.get(deviceId);
  if (!session?.cookie) throw new Error(`no authenticated session for ${deviceId}`);
  const body = JSON.parse(execFileSync('curl', ['-s', '-X', 'POST',
    'http://127.0.0.1:8080/api/v1/quic/session-ticket',
    '-H', 'Content-Type: application/json', '-H', `Origin: ${ORIGIN}`,
    // The browser sends the page's own Host, and the ticket's "is this tunnelled?" answer is
    // derived from it. Sending 127.0.0.1 here would make a redirected deployment report itself
    // as direct, which is precisely the kind of quiet mismatch that hides a real problem.
    '-H', `Host: ${new URL(ORIGIN).host}`,
    '-H', `Cookie: ${session.cookie}`, '-d', '{}'], { encoding: 'utf8' }) || '{}');
  if (!body.ticket) throw new Error(`no ticket for ${deviceId}: ${JSON.stringify(body)}`);
  // Keep the whole response: the advertised relay endpoint is part of what has to be verified,
  // and a caller that only ever reads `ticket` cannot notice the server telling it to dial
  // somewhere else.
  lastTicketByDevice.set(deviceId, body);
  return body;
}

/** The most recent ticket response for a device, including the advertised relay endpoint. */
function lastTicketFor(deviceId) {
  return lastTicketByDevice.get(deviceId) || {};
}

/** Replace the provisioned placeholder signing keys with the ones this harness holds. */
function installSigningKeys(jwks) {
  for (const [deviceId, jwk] of Object.entries(jwks)) {
    execFileSync('psql', [DB_URL, '-q', '-c',
      `UPDATE device_public_keys SET signing_public_key='${JSON.stringify(jwk)}' WHERE device_id='${deviceId}'`]);
  }
}

/** The two endpoints' live auth sessions, established by the real sign-in flow. */
const sessions = new Map();

function signIn(account) {
  const jar = path.join('/tmp', `e2e-cookies-${account.username}.txt`);
  const base = ['-s', '-c', jar, '-b', jar, '-H', 'Content-Type: application/json', '-H', `Origin: ${ORIGIN}`];
  const sql = statement => execFileSync('psql', [DB_URL, '-tAq', '-c', statement], { encoding: 'utf8' }).trim();
  sql(`DELETE FROM email_verification_challenges WHERE user_id=(SELECT id FROM accounts WHERE username='${account.username}')`);
  execFileSync('curl', [...base, '-X', 'POST', 'http://127.0.0.1:8080/api/v1/auth/login',
    '-d', JSON.stringify({ identity: account.username, password: 'Serein-Test-1' })]);
  const code = JSON.parse(execFileSync('curl', ['-s', `https://localhost:8443/code/${encodeURIComponent(`${account.username}@serein.test`)}`,
    '--cacert', '/tmp/ca/ca.crt'], { encoding: 'utf8' })).code;
  const body = execFileSync('curl', [...base, '-X', 'POST', 'http://127.0.0.1:8080/api/v1/auth/verify-login',
    '-d', JSON.stringify({ identity: account.username, password: 'Serein-Test-1', code,
      device_id: account.deviceId, device_name: `${account.username} e2e`, device_platform: 'web' })], { encoding: 'utf8' });
  const signedInDevice = JSON.parse(body || '{}')?.account?.device?.id;
  if (signedInDevice && signedInDevice !== account.deviceId)
    throw new Error(`sign-in landed on ${signedInDevice}, not the keyed device ${account.deviceId}`);
  // http.cookiejar/curl mark the session cookie HttpOnly, so the `#HttpOnly_` prefix must come off
  // when it is replayed as a request header.
  const cookies = fs.readFileSync(jar, 'utf8').split('\n')
    .filter(line => line && !line.startsWith('# ') && line.includes('\t'))
    .map(line => {
      const parts = line.replace(/^#HttpOnly_/, '').split('\t');
      return `${parts[5]}=${parts[6]}`;
    }).join('; ');
  if (!cookies) throw new Error(`sign-in produced no session cookie: ${body}`);
  sessions.set(account.deviceId, { cookie: cookies });
  return { signedIn: true, deviceId: account.deviceId };
}

/** One endpoint: the page's modules, exactly as the browser loads them. */
/**
 * Import one endpoint's private signing key into the WebCrypto shape the page uses.
 *
 * The key never leaves this process: it is generated for a disposable QA database, and the
 * page module receives only the `CryptoKey` handle it would receive from IndexedDB.
 */
async function loadSigningKey(account) {
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  // Only the public JWK may ever leave this process into the device-key row: the relay
  // verifies signatures with it, and a private scalar in a database is the one thing the
  // device-key table must never hold.
  const jwk = await webcrypto.subtle.exportKey('jwk', pair.publicKey);
  return { jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, key: pair.privateKey };
}

async function makeEndpoint(account) {
  const wasm = fs.readFileSync(path.join(WEB, 'serein_core.wasm'));
  const sandbox = {
    window: {}, crypto: webcrypto, console,
    document: { currentScript: { src: `${ORIGIN}/core-bridge.js` } },
    location: { href: `${ORIGIN}/`, origin: ORIGIN },
    isSecureContext: true,
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, Uint16Array, DataView, ArrayBuffer, TextEncoder, TextDecoder,
    URL, performance, Promise, Map, Set, Object, Array, Number, String, Math, BigInt,
    JSON, Date, Error, TypeError, RangeError, setTimeout, clearTimeout, setInterval, clearInterval,
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    postMessage() {},
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  // The lifecycle is a shared-core object, not a page module: it comes from the WASM core.
  for (const name of ['core-bridge.js', 'device-crypto.js', 'call-session-control.js',
    'call-control-consumer.js', 'call-handshake-coordinator.js', 'call-audio-session.js',
    'call-media-readiness.js']) {
    vm.runInNewContext(read(name), sandbox, { filename: name });
  }
  const core = sandbox.SereinCore;
  return { account, sandbox, core };
}

const uuidBytes = value => Uint8Array.from(Buffer.from(value.replaceAll('-', ''), 'hex'));
const sandboxCall = endpoint => endpoint.sandbox;
const relayNonceOf = event => {
  const nonce = event?.relay_nonce_b64;
  return typeof nonce === 'string' && nonce.length === 43 ? Uint8Array.from(Buffer.from(nonce, 'base64url')) : null;
};
const summarize = world => ({
  alpha: world.alpha.events.map(event => event.kind),
  bravo: world.bravo.events.map(event => event.kind),
  alphaStatus: world.alpha.statuses.slice(-6).map(status => `${status.label}: ${status.detail}`),
  bravoStatus: world.bravo.statuses.slice(-6).map(status => `${status.label}: ${status.detail}`),
  alphaVerified: world.alpha.verified?.map(control => control.kind),
  bravoVerified: world.bravo.verified?.map(control => control.kind),
});

/**
 * Dispatch one endpoint's inbound traffic, exactly as `pollCallSession` does in app.js.
 *
 * Control envelopes that carry `control_payload_b64` are verified by the real consumer and
 * handed to the same three destinations the page uses: the key handshake, the readiness
 * driver, and the rejoin proof. Media objects go to the audio session, which attributes them
 * from the object's own declared track header.
 */
function dispatch(endpoint, events, receivedObjects = 0) {
  endpoint.receivedObjects += receivedObjects;
  for (const raw of events) {
    if (raw?.kind === 'object') {
      // Serialised per endpoint: a decoded frame is the evidence the readiness proof cites,
      // and the audio session's own receive path must not interleave with itself.
      endpoint.objectChain = endpoint.objectChain
        .then(() => endpoint.audio?.receiveObject(raw))
        .catch(error => { endpoint.receiveError = error; });
      continue;
    }
    if (['publish_ok', 'subscribe_ok', 'request_error'].includes(raw?.kind)) {
      // Keep the verdict too: a request the audio session does not own is still answered by the
      // relay, and the answer is the only proof of authorization.
      if (!endpoint.trackAnswers) endpoint.trackAnswers = new Map();
      endpoint.trackAnswers.set(raw.stream_id, raw);
      endpoint.audio?.handleTrackEvent(raw);
      continue;
    }
    const event = endpoint.control.decodeHubEvent(raw);
    if (!event) continue;
    if (event.kind === 'control') {
      if (!event.control_payload_b64) continue;
      // Same chain as the page: a signed envelope is verified and applied in arrival order,
      // so a key share can never overtake the one it depends on.
      endpoint.controlChain = endpoint.controlChain
        .then(async () => {
          const verified = await endpoint.consumeControl(event);
          if (!verified) return;
          if (verified.kind === 'key_share' || verified.kind === 'key_confirmation') {
            const result = await endpoint.handshake.accept(verified);
            if (result?.mediaReady) endpoint.handshakeDone = true;
          } else if (verified.kind === 'media_ready') {
            await endpoint.readiness?.acceptPeer({ phase: verified.phase, payload: verified.payload });
          }
        })
        .catch(error => {
          endpoint.controlError = error;
          endpoint.statuses.push({ label: 'CONTROL REJECTED', detail: error.message });
          if (process.env.E2E_DEBUG) console.log(`  .. ${endpoint.label} control: ${error.message}`);
        });
      continue;
    }
    endpoint.events.push(event);
    if (event.kind === 'invite') endpoint.invite = event;
    if (event.kind === 'participant_joined') endpoint.joined = event;
  }
}

/**
 * One endpoint's long-lived poll loop — the same loop app.js runs.
 *
 * It has to be a loop and not a helper the test awaits: the audio session waits for its
 * track responses *inside* `start()`, and those responses only arrive on `poll`, so a test
 * that awaited a request without polling would deadlock the way a page with no poll loop
 * would.
 */
async function pumpLoop(world, labels) {
  const endpoints = labels.map(label => world[label]);
  const workers = endpoints.map(async endpoint => {
    while (!endpoint.stopped) {
      let batch;
      try { batch = await endpoint.companion.poll(100); } catch (error) {
        if (!endpoint.pollError) {
          endpoint.pollError = `${new Date().toISOString()} ${error.message}`;
          if (process.env.E2E_DEBUG) console.log(`  .. ${endpoint.label} poll died: ${error.message}`);
        }
        await sleep(100);
        continue;
      }
      try { dispatch(endpoint, batch.events, batch.received_objects || 0); } catch (error) {
        endpoint.dispatchError = error;
        endpoint.statuses.push({ label: 'DISPATCH FAILED', detail: error.message });
      }
    }
  });
  return Promise.all(workers);
}

/** Wait for a state the running loops are supposed to reach. */
async function until(done, timeoutMs, what) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (done()) return true;
    await sleep(25);
  }
  if (process.env.E2E_DEBUG) console.log(`  .. timed out waiting for ${what}`);
  return done();
}

/** A synthetic 48 kHz microphone: Node has no AudioWorklet, so capture is generated here. */
function syntheticCapture(framesPerTick = 480, hz = 440) {
  let phase = 0;
  return function next() {
    const samples = new Float32Array(framesPerTick);
    for (let index = 0; index < framesPerTick; index += 1) {
      samples[index] = 0.25 * Math.sin(2 * Math.PI * hz * (phase / 48000));
      phase += 1;
    }
    return samples;
  };
}

/** The browser audio graph, reduced to what the audio session actually touches. */
function audioEnvironment(sandbox, who, capture) {
  const played = [];
  const env = {
    isSecureContext: true,
    navigator: { mediaDevices: { async getUserMedia() { return { getTracks: () => [{ stop() {} }] }; } } },
    AudioContext: class {
      constructor() {
        this.currentTime = 1;
        this.sampleRate = 48000;
        this.destination = {};
        this.audioWorklet = { async addModule() {} };
      }
      async resume() {}
      async close() {}
      createMediaStreamSource() { return { connect() {}, disconnect() {} }; }
      createGain() { return { gain: { value: 1 }, connect() {}, disconnect() {} }; }
      createBuffer(channels, frames, rate) {
        const buffer = { duration: frames / rate, samples: null,
          copyToChannel(samples) { buffer.samples = samples.slice(); } };
        return buffer;
      }
      createBufferSource() {
        const node = { buffer: null, connect() {}, disconnect() {}, start() { if (node.buffer?.samples) played.push(node.buffer.samples.length); } };
        return node;
      }
    },
    AudioWorkletNode: class {
      constructor() {
        this.port = { onmessage: null, close() {} };
        const tick = () => {
          if (env.stopped) return;
          try { this.port.onmessage?.({ data: capture() }); } catch (error) { env.captureError = error; }
          setTimeout(tick, 10);
        };
        setTimeout(tick, 10);
      }
      connect() {}
      disconnect() {}
    },
  };
  Object.assign(sandbox, env);
  return { played, env, get stop() { return played; } };
}

/**
 * One endpoint of the live call: its page modules, its companion, its event loop.
 *
 * The loop is the same shape as `pollCallSession` in app.js — control envelopes go to the
 * control consumer, hub events to the call state, media objects to the audio session, and
 * track responses to the audio session — because that wiring is what is being proven.
 */
function createEndpoint({ label, account, modules, signingKey, companion, call }) {
  const sandbox = modules.sandbox;
  const control = sandbox.SereinCallSessionControl.create({
    core: modules.core, deviceCrypto: sandbox.SereinDeviceCrypto, signingPrivateKey: signingKey.key,
    localDeviceId: account.deviceId,
    transport: { sendCallControl: async wire => {
      const reply = await companion.request('send_call_control', { wire_b64: wire });
      if (!reply.ok) throw new Error(reply.error);
      return reply.result;
    } },
  });
  const events = [];
  const statuses = [];
  // One real consumer per endpoint: it verifies the pinned sender's signature, the route,
  // the epoch and the replay guard, then hands the verified setup control back here.
  let consumer = null;
  const verified = [];
  /**
   * The real `call-control-consumer` needs a pinned identity resolver; the page gets one from
   * its local device directory. Here the peer's public signing key is the pin.
   */
  async function consumeControl(event) {
    const peer = state[`peer_${event.sender_device_id}`];
    return null;
  }
  const state = {
    label, account, modules, sandbox, core: modules.core, companion, call, control, signingKey,
    makeConsumer(resolvePeer) {
      consumer = sandbox.SereinCallControlConsumer.create({
        core: modules.core, localDeviceId: account.deviceId,
        resolvePinnedDevice: resolvePeer,
        onControl: async control => { verified.push(control); },
      });
      return consumer;
    },
    async consumeControl(event) {
      const before = verified.length;
      await consumer.consume(event);
      return verified.length > before ? verified[verified.length - 1] : null;
    },
    objectChain: Promise.resolve(), controlChain: Promise.resolve(),
    events, statuses, get verified() { return verified; }, peerDeviceId: null, peerUserId: null, callId: null, epoch: 1,
    handshake: null, readiness: null, audio: null, capture: null,
    lifecycle: null, lifecyclePhase: () => null, connected: false, receivedObjects: 0,
    invite: null, joined: null, closed: false,
  };
  return state;
}

async function main() {
  const a = await makeEndpoint(SELF);
  const b = await makeEndpoint(PEER);
  // The signing key the relay will verify must be the one the database holds as this device's
  // key, so it is generated first and written into the QA rows before sign-in.
  const signingA = await loadSigningKey(SELF);
  const signingB = await loadSigningKey(PEER);
  installSigningKeys({ [SELF.deviceId]: signingA.jwk, [PEER.deviceId]: signingB.jwk });
  const sessionA = signIn(SELF);
  const sessionB = signIn(PEER);
  check('both endpoints hold a real browser-style auth session', sessionA.signedIn && sessionB.signedIn,
    `${sessionA.deviceId.slice(0, 8)} / ${sessionB.deviceId.slice(0, 8)}`);

  const companionA = new Companion(SELF.deviceId);
  const companionB = new Companion(PEER.deviceId);
  const callId = webcrypto.randomUUID();
  const call = { callId, mediaMode: 1, mediaProfile: 2, epoch: 1 };
  const alpha = createEndpoint({ label: 'alpha', account: SELF, modules: a, signingKey: signingA, companion: companionA, call });
  const bravo = createEndpoint({ label: 'bravo', account: PEER, modules: b, signingKey: signingB, companion: companionB, call });
  alpha.isCaller = true; bravo.isCaller = false;
  alpha.peerDeviceId = PEER.deviceId; alpha.peerUserId = PEER.userId;
  bravo.peerDeviceId = SELF.deviceId; bravo.peerUserId = SELF.userId;
  const world = { alpha, bravo, call };
  // Pinned identities: the peer's signing key is the pin the consumer verifies against.
  const sec1Of = jwk => endpoint => {
    const bytes = endpoint.sandbox.SereinDeviceCrypto.signingPublicKeySec1(jwk);
    const fingerprint = new Uint8Array();
    return bytes;
  };
  const pinFor = async (who, peer) => {
    const sec1 = who.sandbox.SereinDeviceCrypto.signingPublicKeySec1(peer.signingKey.jwk);
    const fingerprint = new Uint8Array(await webcrypto.subtle.digest('SHA-256', sec1));
    return Object.freeze({
      userId: peer.account.userId, deviceId: peer.account.deviceId,
      signingPublicSec1: sec1, signingPublicJwk: peer.signingKey.jwk,
      signingFingerprint: fingerprint, trust: 'pinned',
    });
  };
  alpha.makeConsumer(async () => pinFor(alpha, bravo));
  bravo.makeConsumer(async () => pinFor(bravo, alpha));

  let loops = Promise.resolve();
  try {
    const connectA = await companionA.connect();
    const connectB = await companionB.connect();

    check('both devices authenticate a real QUIC/MOQT session', connectA.quic_moq_session_ready && connectB.quic_moq_session_ready,
      `${connectA.quic_moq_session_ready}/${connectB.quic_moq_session_ready}`);
    check('neither session claims media', connectA.media_ready === false && connectB.media_ready === false);
    // A tunnel is proved only if the client dialled what the ticket advertised *and* kept
    // verifying the origin's name while doing it. A run that merely happened to have the relay
    // on the origin host would pass every other check here and prove nothing about tunnelling.
    const ticketA = lastTicketFor(companionA.deviceId);
    const advertised = ticketA.quic_host ? `${ticketA.quic_host}:${ticketA.quic_port}` : null;
    if (process.env.E2E_DEBUG) {
      console.log(`  .. ticket advertised ${advertised || '(nothing)'}; tunnelled=${ticketA.quic_relay_tunnelled}; companion relay_endpoint=${connectA.relay_endpoint || '(none)'}`);
    }
    if (advertised) {
      const redirected = connectA.relay_redirected === true;
      check('the companion dialled the relay endpoint the ticket advertised, not the origin',
        redirected && connectA.relay_endpoint === advertised,
        `advertised ${advertised}, companion ${connectA.relay_endpoint || 'stayed on the origin'} (redirected=${redirected})`);
      check('the redirect moved the transport only: the session is still verified against the origin',
        connectA.server_identity_pin_b64 === accounts.pinB64 && connectA.quic_moq_session_ready === true,
        `pin matches origin pin, session ready over the tunnelled path`);
    }
    check('the companion reports the origin pin the page derived',
      connectA.server_identity_pin_b64 === accounts.pinB64 && connectB.server_identity_pin_b64 === accounts.pinB64);

    // Both poll loops run for the whole scenario, exactly like the page's pollCallSession.
    loops = pumpLoop(world, ['alpha', 'bravo']);
    for (const endpoint of [alpha, bravo]) {
      endpoint.lifecycle = await endpoint.core.createCallLifecycle({
        callId: uuidBytes(endpoint.call.callId), localDeviceId: uuidBytes(endpoint.account.deviceId),
      });
    }

    // ---- the caller places the call over its live session ----
    await alpha.control.createOneToOne({ callId, recipientUserId: PEER.userId,
      recipientDeviceIds: [PEER.deviceId], mediaMode: 1 });
    const gotInvite = await until(() => bravo.invite, 8000, 'invitation');
    check('the callee receives the signed invitation over QUIC/MOQT', !!bravo.invite,
      bravo.invite ? `invite call ${callId.slice(0, 8)} epoch ${bravo.invite.membership_epoch}` : 'none');

    // ---- the callee answers as audio-only intent 1 (it is an audio call) ----
    await bravo.control.answerInvite(bravo.invite, { video: false });
    // `participant_connecting` is the hub telling both endpoints that the answer won its
    // seat; that is exactly where app.js starts the endpoint key handshake.
    await until(() => alpha.events.some(e => e.kind === 'participant_connecting')
      && bravo.events.some(e => e.kind === 'participant_connecting'), 10000, 'answer win');
    const connecting = alpha.events.find(e => e.kind === 'participant_connecting')
      || bravo.events.find(e => e.kind === 'participant_connecting');
    check('the hub accepts the first answer and moves the call to its media epoch', !!connecting,
      connecting ? `${connecting.kind} epoch ${connecting.membership_epoch} mode ${connecting.media_mode}` : `events ${JSON.stringify(summarize(world))}`);
    if (!connecting) throw new Error('the call never reached its connecting state');
    call.epoch = connecting.membership_epoch;
    for (const endpoint of [alpha, bravo]) endpoint.epoch = connecting.membership_epoch;

    // ---- both endpoints run the real endpoint key handshake over signed control ----
    const relayNonce = relayNonceOf(connecting) || relayNonceOf(bravo.invite);
    check('the hub published a 32-byte call relay nonce both endpoints will bind',
      relayNonce instanceof Uint8Array && relayNonce.length === 32);
    for (const endpoint of [alpha, bravo]) {
      const peer = endpoint === alpha ? bravo : alpha;
      endpoint.handshake = endpoint.sandbox.SereinCallHandshakeCoordinator.create({
        core: endpoint.core, deviceCrypto: endpoint.sandbox.SereinDeviceCrypto,
        callId, membershipEpoch: endpoint.epoch,
        relayNonce, mediaMode: 1, mediaProfile: call.mediaProfile,
        initiator: !!endpoint.isCaller,
        localDeviceId: endpoint.account.deviceId, peerDeviceId: peer.account.deviceId,
        localSigningKeyPair: { privateKey: endpoint.signingKey.key, publicJwk: endpoint.signingKey.jwk },
        peerSigningPublicJwk: peer.signingKey.jwk,
        sendControl: wire => endpoint.control.sendSignedControlWire(wire),
      });
    }
    // Both endpoints begin their own key share, exactly as app.js does on
    // `participant_connecting`; the responder cannot build the transcript without its own
    // two ephemeral shares, so both must be published before either accepts the peer's.
    await Promise.all([alpha.handshake.begin(), bravo.handshake.begin()]);
    await until(() => alpha.handshake.mediaReady && bravo.handshake.mediaReady
      && alpha.joined && bravo.joined, 25000, 'endpoint key setup');
    check('both endpoints complete the two-layer key handshake and confirmations',
      alpha.handshake.mediaReady && bravo.handshake.mediaReady,
      `alpha mediaReady=${alpha.handshake.mediaReady} bravo mediaReady=${bravo.handshake.mediaReady}`);
    if (!alpha.handshake.mediaReady || !bravo.handshake.mediaReady)
      throw new Error(`endpoint key setup did not complete: ${JSON.stringify(summarize(world))}`);
    const joinedEvent = alpha.joined || bravo.joined;
    check('the hub moves the room to joined once both endpoint confirmations verify', !!joinedEvent,
      joinedEvent ? `${joinedEvent.kind} epoch ${joinedEvent.membership_epoch}` : JSON.stringify(summarize(world)));
    if (joinedEvent) {
      call.epoch = joinedEvent.membership_epoch;
      for (const endpoint of [alpha, bravo]) endpoint.epoch = joinedEvent.membership_epoch;
    }

    // ---- the page lifecycle gates the answer the way app.js does ----
    alpha.lifecycle.inviteDelivered(uuidBytes(PEER.deviceId));
    alpha.lifecycle.answerWon(uuidBytes(PEER.deviceId));
    bravo.lifecycle.inviteDelivered(uuidBytes(SELF.deviceId));
    bravo.lifecycle.answerWon(uuidBytes(SELF.deviceId));
    for (const endpoint of [alpha, bravo]) {
      endpoint.lifecycle.peerIdentityVerified();
      endpoint.lifecycle.verifyMembershipEpoch(endpoint.epoch, endpoint.epoch);
      endpoint.lifecycle.confirmLayer1();
      endpoint.lifecycle.confirmLayer2();
    }
    check('the shared call lifecycle accepts the verified endpoint setup', alpha.lifecycle.phase === 'connecting',
      `alpha phase ${alpha.lifecycle.phase}, bravo phase ${bravo.lifecycle.phase}`);

    // ---- encrypted audio: real capture, real frames, real MOQT objects ----
    for (const endpoint of [alpha, bravo]) {
      const environment = audioEnvironment(endpoint.sandbox, endpoint.label, syntheticCapture());
      endpoint.capture = environment;
      endpoint.audio = endpoint.sandbox.SereinCallAudioSession.create({
        core: endpoint.core,
        transport: {
          requestTrack: params => endpoint.companion.request('request_track', params).then(reply => {
            if (process.env.E2E_DEBUG) console.log(`  .. ${endpoint.label} track ${params.operation} alias=${params.track_alias} ok=${reply.ok} ${reply.error || ''}`);
            if (!reply.ok) throw new Error(reply.error);
            return reply.result;
          }),
          sendMediaPacket: packet => { endpoint.sentPackets = (endpoint.sentPackets || 0) + 1; return endpoint.companion.request('send_media_packet', {
            track_alias: packet.trackAlias, group_id: packet.groupId, object_id: packet.objectId,
            payload_b64: Buffer.from(packet.payload).toString('base64url'),
          }).then(reply => { if (!reply.ok) { endpoint.sendError = reply.error; throw new Error(reply.error); } return reply.result; }); },
        },
        handshake: endpoint.handshake,
        callId, membershipEpoch: endpoint.epoch,
        localDeviceId: endpoint.account.deviceId, peerDeviceId: endpoint.peerDeviceId,
        initiator: !!endpoint.isCaller, audioProfile: call.mediaProfile,
        onStatus: (label, detail) => endpoint.statuses.push({ label, detail }),
        // Readiness is created later in the flow; these callbacks latch the evidence so it is
        // replayed to readiness once that exists, exactly as the page does.
        onLocalMediaReady: () => {
          endpoint.localMediaReady = true;
          endpoint.readiness?.noteLocalMedia({ encoderStarted: true, decoderReady: true });
        },
        onInboundFrameDecoded: frames => {
          endpoint.decodedFrames = frames;
          endpoint.readiness?.noteInboundFrameDecoded(frames);
        },
        onReady: () => { endpoint.audioReady = true; },
      });
    }
    // Both sides start together, exactly as two tabs would: each publishes, then subscribes
    // with the bounded retry, so neither blocks the other's publish.
    await Promise.all([alpha.audio.start(), bravo.audio.start()]);
    check('both endpoints open encrypted audio tracks over their own QUIC/MOQT session',
      alpha.audio.started && bravo.audio.started,
      `alpha send=${alpha.sentPackets || 0} recv=${alpha.receivedObjects} `
      + `bravo send=${bravo.sentPackets || 0} recv=${bravo.receivedObjects}`);

    for (const endpoint of [alpha, bravo]) {
      const peer = endpoint === alpha ? bravo : alpha;
      // The page wires these three callbacks when it starts the audio session: local capture
      // evidence, the first decoded inbound frame, and mutual proof. The harness must wire the
      // same ones or readiness can never be earned.
      endpoint.readiness = endpoint.sandbox.SereinCallMediaReadiness.create({
        core: endpoint.core, callId, membershipEpoch: endpoint.epoch,
        recipientDeviceId: peer.account.deviceId, mediaProfile: endpoint.audio.mediaProfile,
        sendBody: body => endpoint.control.sendMediaReadiness({ callId, membershipEpoch: endpoint.epoch,
          recipientDeviceId: peer.account.deviceId, body }),
        onStatus: (label, detail) => endpoint.statuses.push({ label, detail }),
        onMutual: () => { endpoint.mutual = true; },
      });
    }
    await Promise.all([alpha.readiness.begin(), bravo.readiness.begin()]);
    for (const endpoint of [alpha, bravo]) {
      if (endpoint.localMediaReady) endpoint.readiness.noteLocalMedia({ encoderStarted: true, decoderReady: true });
      if (endpoint.decodedFrames > 0) endpoint.readiness.noteInboundFrameDecoded(endpoint.decodedFrames);
    }
    await until(() => alpha.mutual && bravo.mutual, 30000, 'mutual media readiness');
    if (process.env.E2E_DEBUG) console.log('DEBUG-media ' + JSON.stringify([alpha, bravo].map(endpoint => ({
      label: endpoint.label, mutual: !!endpoint.mutual,
      localReady: endpoint.readiness.localReady, decoded: endpoint.audio.decodedInboundFrames,
      proof: endpoint.readiness.proofSent,
      statuses: endpoint.statuses.slice(-6).map(entry => entry.label),
      controlError: String(endpoint.controlError || ''),
    }))));
    check('both endpoints prove mutual media readiness from decoded peer frames',
      !!alpha.mutual && !!bravo.mutual,
      `alpha decoded=${alpha.decodedFrames ?? 0} bravo decoded=${bravo.decodedFrames ?? 0} objects=${alpha.receivedObjects}/${bravo.receivedObjects}`);

    // ---- Connected is claimed only where the page claims it: inside onMutual ----
    let connectedError = null;
    for (const endpoint of [alpha, bravo]) {
      if (!endpoint.mutual) { connectedError = `${endpoint.label}: readiness never became mutual`; continue; }
    }
    for (const endpoint of [alpha, bravo]) {
      if (!endpoint.mutual) continue;
      try {
        endpoint.lifecycle.confirmMutualMedia();
        endpoint.lifecycle.mediaReady();
      } catch (error) { connectedError = `${endpoint.label}: ${error.message}`; }
    }
    check('the shared lifecycle reaches Connected only after mutual media evidence',
      !connectedError && alpha.lifecycle.phase === 'connected' && bravo.lifecycle.phase === 'connected',
      connectedError || `alpha ${alpha.lifecycle.phase}, bravo ${bravo.lifecycle.phase}`);
    check('the lifecycle refuses Connected when the media proof is absent',
      !alpha.mutual ? true : await (async () => {
        const probe = await alpha.core.createCallLifecycle({ callId: uuidBytes(callId), localDeviceId: uuidBytes(SELF.deviceId) });
        try {
          probe.inviteDelivered(uuidBytes(PEER.deviceId)); probe.answerWon(uuidBytes(PEER.deviceId));
          probe.peerIdentityVerified(); probe.verifyMembershipEpoch(call.epoch, call.epoch);
          probe.confirmLayer1(); probe.confirmLayer2();
          try { probe.mediaReady(); return false; } catch { return true; }
        } finally { probe.close(); }
      })(), 'mediaReady without mutual proof is refused');

    check('inbound audio really decoded on both ends (readiness was earned, not declared)',
      (alpha.decodedFrames || 0) > 0 && (bravo.decodedFrames || 0) > 0,
      `alpha ${alpha.decodedFrames ?? 0} frame(s), bravo ${bravo.decodedFrames ?? 0} frame(s)`);

    // ---- the hub enforces the roster gate: video is refused on an audio call ----
    if (process.env.E2E_DEBUG) console.log('DEBUG-status ' + JSON.stringify({
      alpha: alpha.statuses.slice(-8), bravo: bravo.statuses.slice(-8),
      alphaPoll: String(alpha.pollError || ''), bravoPoll: String(bravo.pollError || ''),
      alphaSend: String(alpha.sendError || ''), bravoSend: String(bravo.sendError || ''),
      alphaRecv: String(alpha.receiveError || ''), bravoRecv: String(bravo.receiveError || ''),
      alphaControl: String(alpha.controlError || ''), bravoControl: String(bravo.controlError || ''),
      sent: [alpha.sentPackets || 0, bravo.sentPackets || 0],
    }));
    if (process.env.E2E_DEBUG) console.log('DEBUG-audio ' + JSON.stringify({
      alpha: { captureError: String(alpha.capture?.env.captureError || ''), statuses: alpha.statuses.slice(-6) },
      bravo: { captureError: String(bravo.capture?.env.captureError || ''), statuses: bravo.statuses.slice(-6) },
    }));
    const videoAttempt = await bravo.companion.request('request_track', {
      operation: 'publish', request_id: 987654, call_id: callId, membership_epoch: call.epoch,
      track_device_id: PEER.deviceId, media_kind: 'video', track_alias: 7,
    });
    // A track request is answered by the relay's MOQT response, not by the send: the verdict is
    // the awaited response, and "accepted" would only mean the request bytes left the socket.
    // The relay's verdict arrives as a request-error event on the endpoint's poll, keyed by the
    // request stream the companion reported.
    let videoVerdict = videoAttempt.ok ? 'accepted' : videoAttempt.error;
    const videoStream = videoAttempt.ok ? videoAttempt.result.request_stream_id : null;
    if (videoAttempt.ok) {
      await until(() => bravo.trackAnswers.has(videoStream), 6000, 'video track verdict')
        .catch(() => {});
      const answer = bravo.trackAnswers.get(videoStream);
      if (answer) videoVerdict = `denied (${answer.error_code}): ${answer.reason}`;
    }
    check('the relay refuses a video track on an audio-only call',
      videoAttempt.ok === true && /denied/.test(videoVerdict),
      videoVerdict);

    // ---- teardown: the caller ends the call over the live session ----
    // Retried like the page does: the end is a signed control envelope and one datagram may be
    // lost, so the peer's own receipt is what is asserted, not that the sender returned.
    // The end travels over a live MOQT session and may cross a UDP tunnel, which adds a hop and
    // the occasional dropped datagram. Retry against a deadline rather than a fixed attempt count:
    // a fixed count makes the check fail on a busy or tunnelled path for a reason that has
    // nothing to do with the hub, which is exactly how a green suite turns into a false alarm.
    let endRefusal = null;
    const endDeadline = Date.now() + 15000;
    let attempts = 0;
    while (Date.now() < endDeadline) {
      attempts += 1;
      try {
        await alpha.control.endCall({ callId, membershipEpoch: call.epoch, recipientDeviceId: PEER.deviceId });
      } catch (error) { endRefusal = error.message; }
      if (await until(() => bravo.events.some(e => e.kind === 'ended' || e.kind === 'participant_left'), 2500, 'call end')
        .then(() => true).catch(() => false)) break;
    }
    if (process.env.E2E_DEBUG) console.log(`  .. end delivered after ${attempts} attempt(s)`);
    if (process.env.E2E_DEBUG && endRefusal) console.log(`  .. end call error: ${endRefusal}`);
    check('the hub delivers the signed end to the peer over QUIC/MOQT',
      bravo.events.some(e => e.kind === 'ended' || e.kind === 'participant_left'),
      JSON.stringify(bravo.events.map(e => e.kind)));
  } finally {
    // Leave nothing ringing: a leaked call would hold the account's single seat and make
    // the next run look like a refusal. Best effort, and never fatal.
    try {
      if (alpha.lifecycle?.phase !== 'ended')
        await alpha.control.endCall({ callId, membershipEpoch: call.epoch, recipientDeviceId: PEER.deviceId });
      await sleep(150);
    } catch { /* the hub may already have ended it */ }
    for (const endpoint of [alpha, bravo]) {
      try { endpoint.control.close(); } catch { /* teardown */ }
      try { await endpoint.audio?.stop(); } catch { /* teardown */ }
      try { endpoint.readiness?.close(); } catch { /* teardown */ }
      try { endpoint.handshake?.close(); } catch { /* teardown */ }
      try { endpoint.capture && (endpoint.capture.env.stopped = true); } catch { /* teardown */ }
      try { endpoint.lifecycle?.close(); } catch { /* teardown */ }
    }
    for (const endpoint of [alpha, bravo]) endpoint.stopped = true;
    await loops.catch(() => {});
    companionA.close(); companionB.close();
    await sleep(250);
    companionA.kill(); companionB.kill();
  }
  if (failures.length) { console.log(`FAILED: ${failures.join(', ')}`); process.exitCode = 1; }
  else console.log('all live two-endpoint call checks passed');
}

main().catch(error => { console.error('E2E ERROR', error); process.exit(1); });
