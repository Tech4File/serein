const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');
const root = path.resolve(__dirname, '../../..');

function loadCore() {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const script = fs.readFileSync(path.join(root, 'frontend/web/core-bridge.js'), 'utf8');
  const sandbox = {
    window: {}, crypto: webcrypto,
    document: { currentScript: { src: 'https://serein.test/core-bridge.js' } },
    location: { href: 'https://serein.test/core-bridge.js', origin: 'https://serein.test' },
    fetch: async () => ({ ok: true, arrayBuffer: async () => wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength) }),
    WebAssembly, Uint8Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, URL, performance, console,
  };
  vm.runInNewContext(script, sandbox, { filename: 'core-bridge.js' });
  return sandbox.window.SereinCore;
}

function loadDriver() {
  const source = fs.readFileSync(path.join(root, 'frontend/web/call-media-readiness.js'), 'utf8');
  const sandbox = { crypto: webcrypto, Uint8Array, Object, Math, Number, TypeError, RangeError, Error, console };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(source, sandbox, { filename: 'call-media-readiness.js' });
  return sandbox.SereinCallMediaReadiness;
}

const OPUS = { profile: 1, sampleRate: 48_000, frameBytes: 960 };
const PCM16 = { profile: 2, sampleRate: 16_000, frameBytes: 640 };

/** A pair of drivers whose signed control channel is a direct in-memory hop. */
function pair(core, Driver, { profileA = OPUS, profileB = OPUS } = {}) {
  const statuses = [];
  const sent = [];
  const history = [];
  const make = (name, profile) => Driver.create({
    core, callId: '11111111-1111-4111-8111-111111111111', membershipEpoch: 2,
    recipientDeviceId: '22222222-2222-4222-8222-222222222222', mediaProfile: profile,
    sendBody: async body => { const entry = { from: name, body: body.slice() }; sent.push(entry); history.push(entry); return true; },
    onStatus: (label) => statuses.push(label),
  });
  const a = make('a', profileA);
  const b = make('b', profileB);
  // Deliver the bodies each side sent to the other side, decoding them the way the
  // call-control consumer does (phase + payload inside a versioned body).
  async function pump() {
    while (sent.length) {
      const { from, body } = sent.shift();
      const decoded = await core.decodeCallSetupBody({ kind: 'media_ready', body });
      const target = from === 'a' ? b : a;
      await target.acceptPeer({ phase: decoded.phase, payload: decoded.payload });
    }
  }
  return { a, b, pump, statuses, sent, history, mutual: async () => {
    await pump();
    return a.mutual && b.mutual;
  } };
}

test('two endpoints only become mutually ready after both signed proofs arrive', async () => {
  const core = loadCore();
  const Driver = loadDriver();
  const { a, b, pump } = pair(core, Driver);

  await a.begin();
  await b.begin();
  await pump();
  assert.equal(a.mutual, false, 'declarations alone prove nothing about either decoder');
  assert.equal(b.mutual, false);
  assert.equal(a.localReady, false);

  // Local capture/playback evidence is a precondition for our own proof.
  a.noteLocalMedia({ encoderStarted: true, decoderReady: false });
  assert.equal(a.proofSent, false, 'an encoder without a decoder cannot claim readiness');
  a.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  b.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  assert.equal(a.proofSent, false, 'a proof needs at least one decoded inbound frame');
  a.noteInboundFrameDecoded(3);
  b.noteInboundFrameDecoded(1);
  await pump();
  assert.equal(a.mutual, true, 'both declarations and both proofs are held');
  assert.equal(b.mutual, true);
  assert.equal(a.decodedFrames, 3);
  assert.equal(b.decodedFrames, 1);

  a.close();
  b.close();
});

test('a profile disagreement fails the attempt instead of pretending readiness', async () => {
  const core = loadCore();
  const Driver = loadDriver();
  const { a, b, pump } = pair(core, Driver, { profileA: OPUS, profileB: PCM16 });
  await a.begin();
  await b.begin();
  await assert.rejects(pump, /different audio profiles/);
  assert.equal(a.mutual, false);
  assert.equal(b.mutual, false);
  a.close();
  b.close();
});

test('a peer control that arrives before begin() is queued, not lost', async () => {
  const core = loadCore();
  const Driver = loadDriver();
  const { a, b, pump } = pair(core, Driver);
  await a.begin();
  await a.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  a.noteInboundFrameDecoded(2);
  await pump(); // A's declaration reaches B before B has started.
  assert.equal(b.mutual, false);
  await b.begin(); // B replays the queued declaration and answers with its own.
  await b.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  b.noteInboundFrameDecoded(1);
  await pump();
  assert.equal(a.mutual, true);
  assert.equal(b.mutual, true);
  a.close();
  b.close();
});

test('local media evidence observed before core creation is retained without fabricating peer evidence', async () => {
  const core = loadCore(), Driver = loadDriver();
  const { a, b, pump } = pair(core, Driver);
  a.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  a.noteInboundFrameDecoded(1);
  b.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  b.noteInboundFrameDecoded(1);
  assert.equal(a.mutual, false);
  assert.equal(b.mutual, false);
  await a.begin(); await b.begin();
  await pump();
  assert.equal(a.mutual, true);
  assert.equal(b.mutual, true);
  a.close(); b.close();
});

test('only one early peer declaration may be queued', async () => {
  const core = loadCore(), Driver = loadDriver();
  const { a, b, sent } = pair(core, Driver);
  await a.begin();
  const decoded = await core.decodeCallSetupBody({ kind: 'media_ready', body: sent.shift().body });
  await b.acceptPeer(decoded);
  await assert.rejects(b.acceptPeer(decoded), /duplicate early/);
  assert.equal(b.mutual, false);
  a.close(); b.close();
});

test('the driver never fabricates readiness without the shared core', async () => {
  const Driver = loadDriver();
  assert.throws(() => Driver.create({ core: null }), /shared media-readiness core/i);
  const core = loadCore();
  assert.throws(() => Driver.create({ core, sendBody: async () => true }), /profile/i);
  // A replayed proof is refused by the core, not silently accepted.
  const { a, b, pump, sent, history } = pair(core, Driver);
  await a.begin();
  await b.begin();
  await pump();
  a.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  b.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  a.noteInboundFrameDecoded(1);
  b.noteInboundFrameDecoded(1);
  // Exactly two messages per side: one declaration (phase 1) and one proof (phase 2).
  const phases = body => body[1];
  const counted = history.map(entry => `${entry.from}:${phases(entry.body)}`).sort();
  assert.deepEqual(counted, ['a:1', 'a:2', 'b:1', 'b:2']);
  await pump();
  assert.equal(a.mutual, true);
  assert.equal(b.mutual, true);
  // A ready endpoint produces nothing further, however often it is nudged.
  a.noteInboundFrameDecoded(9);
  b.noteLocalMedia({ encoderStarted: true, decoderReady: true });
  assert.deepEqual(sent, [], 'a mutually ready pair sends no extra readiness traffic');
  a.close();
  b.close();
});

test('mutual readiness waits for the signed local proof send to finish', async () => {
  const core = loadCore(), Driver = loadDriver(), sent = [];
  let releaseProof;
  const held = new Promise(resolve => { releaseProof = resolve; });
  const make = name => Driver.create({ core, callId: '11111111-1111-4111-8111-111111111111', membershipEpoch: 2,
    recipientDeviceId: '22222222-2222-4222-8222-222222222222', mediaProfile: PCM16,
    sendBody: async body => { sent.push({ name, body: body.slice() }); if (name === 'a' && body[1] === 2) await held; } });
  const a = make('a'), b = make('b');
  const deliver = async entry => { const decoded = await core.decodeCallSetupBody({kind:'media_ready', body:entry.body});
    await (entry.name === 'a' ? b : a).acceptPeer(decoded); };
  await a.begin(); await b.begin();
  await deliver(sent.shift()); await deliver(sent.shift());
  a.noteLocalMedia({encoderStarted:true, decoderReady:true}); b.noteLocalMedia({encoderStarted:true, decoderReady:true});
  a.noteInboundFrameDecoded(1); b.noteInboundFrameDecoded(1);
  const aProof = sent.shift(), bProof = sent.shift();
  await deliver(bProof);
  assert.equal(a.mutual, false, 'a local proof still in flight must not claim mutual readiness');
  releaseProof(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(a.mutual, true);
  await deliver(aProof);
  assert.equal(b.mutual, true);
  a.close(); b.close();
});

test('a failed proof send is reported rather than silently ignored', async () => {
  const core=loadCore(), Driver=loadDriver(), sent=[], errors=[];
  const make=(name, fail)=>Driver.create({core,callId:'11111111-1111-4111-8111-111111111111',membershipEpoch:2,
    recipientDeviceId:'22222222-2222-4222-8222-222222222222',mediaProfile:PCM16,
    sendBody:async body=>{ if(fail && body[1]===2)throw new Error('send failed'); sent.push({name,body:body.slice()}); },
    onError:error=>errors.push(error.message)});
  const a=make('a',true), b=make('b',false);
  await a.begin();await b.begin();
  while(sent.length){const entry=sent.shift(), decoded=await core.decodeCallSetupBody({kind:'media_ready',body:entry.body}); await (entry.name==='a'?b:a).acceptPeer(decoded);}
  a.noteLocalMedia({encoderStarted:true,decoderReady:true});a.noteInboundFrameDecoded(1);
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(errors,['send failed']); assert.equal(a.mutual,false);
  a.close();b.close();
});
