const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');
const moduleSource = read('frontend/web/call-ringtone.js');

function fakeContext({ state = 'running', resumeTo = 'running', throwOnCreate = false } = {}) {
  const context = {
    state,
    currentTime: 0,
    destination: {},
    oscillators: [],
    gains: [],
    resumeCalls: 0,
    closeCalls: 0,
    async resume() { context.resumeCalls += 1; context.state = resumeTo; },
    async close() { context.closeCalls += 1; },
    createOscillator() {
      const node = {
        type: 'sine',
        starts: [],
        stops: [],
        frequency: { setValueAtTime(value, at) { node.frequency.value = value; node.frequency.at = at; } },
        connect() {},
        start(at) { node.starts.push(at); },
        stop(at) { node.stops.push(at); },
      };
      context.oscillators.push(node);
      return node;
    },
    createGain() {
      const node = {
        connect() {},
        gain: {
          setValueAtTime() {},
          linearRampToValueAtTime() {},
        },
      };
      context.gains.push(node);
      return node;
    },
  };
  return { context, throwOnCreate };
}

function loadRingtone(options = {}) {
  const timers = { intervals: [], timeouts: [], cleared: [], nextId: 1 };
  const sandbox = {
    setInterval(fn, ms) { const id = timers.nextId++; timers.intervals.push({ id, fn, ms }); return id; },
    clearInterval(id) { timers.cleared.push(id); },
    setTimeout(fn, ms) { const id = timers.nextId++; timers.timeouts.push({ id, fn, ms }); return id; },
    clearTimeout(id) { timers.cleared.push(id); },
  };
  vm.createContext(sandbox);
  vm.runInContext(moduleSource, sandbox);
  const { context, throwOnCreate } = fakeContext(options);
  const createAudioContext = () => { if (throwOnCreate || options.throwOnCreate) throw new Error('no audio'); return context; };
  return { api: sandbox.SereinCallRingtone, timers, context, createAudioContext };
}

test('ringtone refuses unsafe construction inputs', () => {
  const { api } = loadRingtone();
  assert.throws(() => api.create({}), /AudioContext factory/);
  assert.throws(() => api.create({ createAudioContext() {}, maxRingMs: 0 }), /positive bound/);
  assert.throws(() => api.create({ createAudioContext() {}, maxRingMs: 120_001 }), /positive bound/);
  assert.throws(() => api.create({ createAudioContext() {}, patternMs: 10 }), /pattern length/);
  assert.equal(api.maxRingMs, 120_000);
});

test('an unsupported or throwing AudioContext degrades to a silent, visual-only ring', async () => {
  const { api } = loadRingtone({ throwOnCreate: true });
  const ringtone = api.create({ createAudioContext: () => { throw new Error('blocked by policy'); } });
  const result = await ringtone.start();
  assert.equal(result.audible, false);
  assert.equal(result.reason, 'unsupported');
  assert.equal(ringtone.ringing, false);
  assert.equal(ringtone.audible, false);
});

test('autoplay policy is respected: a suspended context never plays until it is actually running', async () => {
  const blocked = loadRingtone({ state: 'suspended', resumeTo: 'suspended' });
  const blockedRingtone = blocked.api.create({ createAudioContext: blocked.createAudioContext });
  const blockedResult = await blockedRingtone.start();
  assert.equal(blockedResult.audible, false);
  assert.equal(blockedResult.reason, 'blocked');
  assert.equal(blocked.context.resumeCalls, 1);
  assert.equal(blocked.context.oscillators.length, 0);
  assert.equal(blocked.timers.intervals.length, 0);

  const allowed = loadRingtone({ state: 'suspended', resumeTo: 'running' });
  const allowedRingtone = allowed.api.create({ createAudioContext: allowed.createAudioContext });
  const allowedResult = await allowedRingtone.start();
  assert.equal(allowedResult.audible, true);
  assert.equal(allowedRingtone.ringing, true);
  assert.equal(allowed.context.oscillators.length, 2);
});

test('a running ring schedules the two-tone pattern, loops once per pattern, and never overlaps starts', async () => {
  const { api, timers, context, createAudioContext } = loadRingtone();
  const ringtone = api.create({ createAudioContext });
  await ringtone.start();
  assert.equal(context.oscillators.length, 2);
  assert.deepEqual(context.oscillators.map(node => node.frequency.value), [480, 620]);
  assert.equal(timers.intervals.length, 1);
  assert.equal(timers.intervals[0].ms, 3_000);
  assert.equal(timers.timeouts.length, 1);
  assert.equal(timers.timeouts[0].ms, 120_000);
  timers.intervals[0].fn();
  assert.equal(context.oscillators.length, 4);
  const repeated = await ringtone.start();
  assert.equal(repeated.audible, true, 'repeated start is idempotent');
  assert.equal(timers.intervals.length, 1);
  assert.equal(context.oscillators.length, 4);
});

test('the ring is capped by the 120-second window and stops itself', async () => {
  const { api, timers, createAudioContext } = loadRingtone();
  const ringtone = api.create({ createAudioContext });
  await ringtone.start();
  const deadline = timers.timeouts[0];
  assert.equal(deadline.ms, 120_000);
  deadline.fn();
  assert.equal(ringtone.ringing, false);
  assert.equal(ringtone.audible, false);
  assert.equal(ringtone.reason, 'deadline');
  assert.equal(timers.cleared.includes(timers.intervals[0].id), true, 'pattern interval is cleared');
});

test('stop is idempotent, reports its reason, and dispose releases the audio context', async () => {
  const { api, timers, context, createAudioContext } = loadRingtone();
  const ringtone = api.create({ createAudioContext });
  await ringtone.start();
  assert.equal(ringtone.stop('answered'), true);
  assert.equal(ringtone.stop('answered'), false);
  assert.equal(ringtone.reason, 'answered');
  assert.equal(timers.cleared.includes(timers.intervals[0].id), true);
  assert.equal(timers.cleared.includes(timers.timeouts[0].id), true);

  const second = api.create({ createAudioContext });
  await second.start();
  await second.dispose();
  assert.equal(context.closeCalls, 1);
  const closedResult = await second.start();
  assert.equal(closedResult.audible, false);
  assert.equal(closedResult.reason, 'closed');
});

test('Web rings only for a real inbound invitation and stops on every terminal transition', () => {
  const app = read('frontend/web/app.js');
  const html = read('frontend/web/index.html');
  assert.match(html, /<script src="call-ringtone\.js\?v=[^"]+"><\/script>/);
  const ringtoneIndex = html.indexOf('call-ringtone.js');
  const appIndex = html.indexOf('src="app.js');
  assert.ok(ringtoneIndex > 0 && appIndex > ringtoneIndex, 'ringtone loads before the app module');
  assert.match(app, /window\.SereinCallRingtone\.create\(\{\s*createAudioContext:\s*\(\)\s*=>\s*new factory\(\)\s*\}\)/);
  assert.match(app, /startIncomingRingtone\(\);/);
  assert.match(app, /stopIncomingRingtone\('answered'\);/);
  assert.match(app, /stopIncomingRingtone\('declined'\);/);
  assert.match(app, /stopIncomingRingtone\('answered_elsewhere'\);/);
  assert.match(app, /stopIncomingRingtone\(event\.kind\);/);
  assert.match(app, /blocked ring audio until you interact with the page/);
  assert.doesNotMatch(read('frontend/web/call-ringtone.js'), /autoplay.*=.*true|state\s*===\s*'running'\s*\?/);
});

test('every client bounds the ring window at 120 seconds and endpoint setup at 60 seconds', () => {
  const web = read('frontend/web/call-deadlines.js');
  const ringtone = read('frontend/web/call-ringtone.js');
  const ios = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  assert.match(web, /const RING_TIMEOUT_MS = 120_000;/);
  assert.match(web, /const SETUP_TIMEOUT_MS = 60_000;/);
  assert.match(ringtone, /const MAX_RING_MS = 120_000;/);
  assert.match(ios, /private static let ringDeadlineSeconds: UInt64 = 120/);
  assert.match(ios, /private static let setupDeadlineSeconds: UInt64 = 60/);
  assert.match(android, /handler\.postDelayed\(callDeadlineRunnable,phase==1\?120_000L:60_000L\)/);
});
