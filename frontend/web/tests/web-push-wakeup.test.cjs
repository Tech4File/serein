'use strict';
// 0.5.100-dev — the browser's half of a call wake-up.
//
// A Web Push delivery arrives at a service worker, not at a page. These tests drive the real
// worker source in a fake `self`, and the real `web-push.js` registration flow against fake
// browser and fetch objects, so the claims that matter are pinned:
//
//   1. only a well-formed 18-byte envelope ever draws a notification;
//   2. the nonce is stored and handed to the page, never acted on by the worker;
//   3. registration refuses to create a switch that cannot work (no VAPID key, no permission);
//   4. the subscription posted to the server is exactly what the RFC 8291 receiver needs;
//   5. nothing anywhere claims a browser can be woken once it is closed.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.join(__dirname, '..');
const read = name => fs.readFileSync(path.join(WEB, name), 'utf8');

const NONCE = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12, 13, 14, 15, 16]);
/** A real-shaped VAPID application server key: 65 bytes, uncompressed point, 87 base64url chars. */
const VAPID_KEY = (() => {
  const bytes = Buffer.alloc(65, 0x2a);
  bytes[0] = 0x04;
  return bytes.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
})();
if (VAPID_KEY.length !== 87) throw new Error('the fixture key must be 87 characters');
const envelope = (version = 1, kind = 1, nonce = NONCE) => {
  const bytes = new Uint8Array(18);
  bytes[0] = version;
  bytes[1] = kind;
  bytes.set(nonce, 2);
  return bytes;
};

/** Load the worker with a fake `self` and capture what it registers and shows. */
function loadWorker({ permission = 'granted' } = {}) {
  const listeners = new Map();
  const shown = [];
  const opened = [];
  const posted = [];
  const subscribed = [];
  const fetches = [];
  const sandbox = {
    console,
    btoa,
    atob,
    setTimeout,
    clearTimeout,
    Date,
    JSON,
    Promise,
    URL,
    indexedDB: undefined, // the memory fallback, so the tests do not need a database
    self: null,
  };
  sandbox.self = {
    addEventListener: (name, handler) => listeners.set(name, handler),
    skipWaiting: () => Promise.resolve(),
    clients: {
      claim: () => Promise.resolve(),
      matchAll: () => Promise.resolve([]),
      openWindow: url => { opened.push(url); return Promise.resolve(null); },
    },
    registration: {
      scope: 'https://serein.example/',
      showNotification: (title, options) => { shown.push({ title, options }); return Promise.resolve(); },
      pushManager: {
        subscribe: options => { subscribed.push(options); return Promise.resolve({ toJSON: () => ({ endpoint: 'https://push.example/x', keys: { p256dh: 'p', auth: 'a' } }) }); },
      },
    },
    fetch: (url, options) => {
      fetches.push({ url, options });
      if (String(url).includes('capabilities')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ calls: { web_push: { application_server_key: VAPID_KEY } } }) });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ platform: 'browser' }) });
    },
    Notification: { permission },
  };
  sandbox.self.self = sandbox.self;
  vm.createContext(sandbox);
  vm.runInContext(read('serein-sw.js'), sandbox, { filename: 'serein-sw.js' });
  return { listeners, shown, opened, posted, subscribed, fetches, sandbox };
}

function pushEvent(data) {
  const waits = [];
  return {
    data: data === null ? null : { arrayBuffer: () => Promise.resolve(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)) },
    waitUntil: promise => waits.push(promise),
    waits,
  };
}

test('the worker registers the five events a wake-up path needs', () => {
  const { listeners } = loadWorker();
  for (const name of ['install', 'activate', 'push', 'notificationclick', 'pushsubscriptionchange']) {
    assert.ok(listeners.has(name), `${name} must be handled`);
  }
});

test('a well-formed envelope shows exactly one call notification and stores the nonce', async () => {
  const { listeners, shown } = loadWorker();
  const event = pushEvent(envelope());
  listeners.get('push')(event);
  await Promise.all(event.waits);
  assert.equal(shown.length, 1);
  assert.equal(shown[0].title, 'Incoming Serein call');
  assert.equal(shown[0].options.tag, 'serein-incoming-call');
  assert.equal(shown[0].options.requireInteraction, true);
  // The nonce travels in the data so a click can claim it, and the body never claims a
  // connection: nothing is connected until both devices confirm the call keys.
  assert.match(shown[0].options.body, /Nothing is connected/);
  assert.equal(shown[0].options.data.nonce.length > 0, true);
});

test('a payload that is not exactly one envelope draws nothing at all', async () => {
  const cases = {
    'too short': new Uint8Array([1, 1, 2, 3]),
    'too long': new Uint8Array(19),
    'wrong version': envelope(2, 1),
    'wrong kind': envelope(1, 7),
    'all-zero nonce': envelope(1, 1, new Uint8Array(16)),
    'no data': null,
  };
  for (const [name, data] of Object.entries(cases)) {
    const { listeners, shown } = loadWorker();
    const event = pushEvent(data);
    listeners.get('push')(event);
    await Promise.all(event.waits);
    assert.equal(shown.length, 0, `${name} must not draw a call notification`);
  }
});

test('a click opens the ring URL with the nonce, and the notification is closed', async () => {
  const { listeners, opened, sandbox } = loadWorker();
  let closed = 0;
  const event = {
    notification: { data: { kind: 'call', nonce: 'abc123' }, close: () => { closed += 1; } },
    waitUntil: () => {},
  };
  listeners.get('notificationclick')(event);
  assert.equal(closed, 1);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(opened.length, 1);
  assert.match(opened[0], /^https:\/\/serein\.example\/\?ring=abc123$/);
  void sandbox;
});

test('a rotated subscription is re-created with the deployment key and re-registered', async () => {
  const { listeners, subscribed, fetches } = loadWorker();
  const event = { waitUntil: promise => { event.done = promise; } };
  listeners.get('pushsubscriptionchange')(event);
  await event.done;
  assert.equal(subscribed.length, 1);
  assert.equal(subscribed[0].userVisibleOnly, true);
  // The worker hands the base64url string straight to `pushManager.subscribe`, because that is
  // what the browser accepts. Decoding it to 65 bytes is the *page* module's job (tested below).
  assert.equal(Buffer.from(subscribed[0].applicationServerKey, 'base64url').length, 65);
  const post = fetches.find(item => String(item.url).endsWith('/api/v1/devices/push'));
  assert.ok(post, 'the fresh subscription must be registered or it is never reachable');
  const body = JSON.parse(post.options.body);
  assert.equal(body.platform, 'browser');
  assert.equal(body.webpush.endpoint, 'https://push.example/x');
  assert.equal(body.webpush.p256dh, 'p');
  assert.equal(body.webpush.auth, 'a');
});

test('the worker caches nothing: it never intercepts fetch', () => {
  const source = read('serein-sw.js');
  assert.equal(/addEventListener\('fetch'/.test(source), false);
  assert.equal(/caches\.open/.test(source), false);
});

test('the page module refuses to create a switch that cannot work', async () => {
  const sandbox = { window: {}, console, atob, btoa, URL, Promise, Object, Uint8Array, TypeError, RangeError, Error, Math, JSON };
  sandbox.window.window = sandbox.window;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(read('web-push.js'), sandbox, { filename: 'web-push.js' });
  const WebPush = sandbox.window.SereinWebPush;
  const fetchImpl = () => Promise.resolve({ ok: true, json: () => Promise.resolve({ calls: {} }) });

  // No service worker at all.
  const unsupported = await WebPush.register({ fetchImpl, env: { navigator: {}, window: {}, secureContext: true } });
  assert.equal(unsupported.state, 'unsupported');

  // A service worker but no VAPID identity on the deployment: registering would be a lie.
  const notConfigured = await WebPush.register({
    fetchImpl,
    env: {
      navigator: { serviceWorker: { register: () => Promise.resolve({}) } },
      window: { PushManager: function PushManager() {}, Notification: Object.assign(function Notification() {}, { permission: 'default' }) },
      secureContext: true,
    },
  });
  assert.equal(notConfigured.state, 'not_configured');
});

test('the registration posts exactly the three values RFC 8291 needs', async () => {
  const sandbox = { window: {}, console, atob, btoa, URL, Promise, Object, Uint8Array, TypeError, RangeError, Error, Math, JSON };
  sandbox.window.window = sandbox.window;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(read('web-push.js'), sandbox, { filename: 'web-push.js' });
  const WebPush = sandbox.window.SereinWebPush;

  const posted = [];
  const fetchImpl = (url, options) => {
    if (String(url).includes('capabilities')) {
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ calls: { web_push: { application_server_key: VAPID_KEY } } }) });
    }
    posted.push(JSON.parse(options.body));
    return Promise.resolve({ ok: true, json: () => Promise.resolve({ delivery: 'configured_webpush_only_pending_first_delivery' }) });
  };
  const registration = {
    ready: Promise.resolve(),
    pushManager: {
      getSubscription: () => Promise.resolve(null),
      subscribe: options => {
        assert.equal(options.userVisibleOnly, true);
        assert.equal(options.applicationServerKey.length, 65);
        return Promise.resolve({
          toJSON: () => ({ endpoint: 'https://up.example/abc', keys: { p256dh: 'BP'.padEnd(87, 'X'), auth: 'AAAA' } }),
        });
      },
    },
  };
  const result = await WebPush.register({
    fetchImpl,
    env: {
      navigator: { serviceWorker: { register: () => Promise.resolve(registration) } },
      window: {
        PushManager: function PushManager() {},
        Notification: Object.assign(function Notification() {}, { permission: 'granted' }),
        navigator: { serviceWorker: { register: () => Promise.resolve(registration) } },
      },
      secureContext: true,
    },
  });
  assert.equal(result.state, 'registered');
  assert.equal(result.delivery, 'configured_webpush_only_pending_first_delivery',
    'the row repeats the server word rather than inventing a friendlier one');
  assert.deepEqual(Object.keys(posted[0]), ['platform', 'webpush']);
  assert.deepEqual(Object.keys(posted[0].webpush).sort(), ['auth', 'endpoint', 'p256dh']);
});

test('the module never claims a browser can be woken once it is closed', () => {
  const module = read('web-push.js');
  assert.match(module, /wakeWhen: 'only_while_the_tab_or_its_worker_is_alive'/);
  assert.match(module, /available: false/);
  assert.match(module, /nothing can wake a tab the user closed/);
  // The settings row lives in the page; the label it shows is the module's own STATE text, so
  // the wording a user reads is the wording this test just pinned.
  assert.match(module, /Call wake-ups registered for this tab/);
  assert.match(module, /A closed tab is unreachable/);
  const html = read('index.html');
  assert.match(html, /id="webPushStatus"/);
  assert.match(html, /id="webPushEnable"/);
  assert.match(html, /Call wake-ups on this tab/);
});

test('the page claims a nonce over its own session and strips it from the URL', () => {
  const app = read('app.js');
  const claim = app.match(/async function claimWebPushRing\(nonce\)\s*\{([\s\S]*?)\n  \}/);
  const bind = app.match(/function bindWebPushWakeUps\(\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(claim && bind, 'the page binds wake-ups and handles claims separately');
  assert.match(claim[1], /if\s*\(!state\.user\)\s*\{[^}]*\breturn;/);
  assert.match(claim[1], /window\.SereinWebPush\.claim\(\{\s*nonce,\s*apiBase:\s*configuredApiBase\(\)\s*\}\)/);
  // Strip the nonce before dispatching the claim, so reload cannot replay it.
  assert.match(bind[1], /url\.searchParams\.delete\('ring'\);\s*history\.replaceState\(null,\s*'',\s*url\.toString\(\)\);\s*void claimWebPushRing\(ring\);/);
  // The nonce alone cannot drive presentation. A returned invitation goes through the hub handler.
  assert.match(claim[1], /if\s*\(claimed\.invitation\s*&&\s*!incomingCallState\)\s*\{\s*try\s*\{\s*await handleCallHubEvent\(claimed\.invitation\);/);
  assert.match(claim[1], /toast\('That call ended before this tab could show it\. Nothing is ringing\.'\)/);
});

// ---- parity with the shared core ------------------------------------------------------------
//
// The worker hard-codes the envelope constants because a service worker cannot load the WASM core
// before the push handler returns. Hard-coded constants drift, so they are checked against the
// Rust source that defines them rather than against a second copy of the same assumption.

test('the worker envelope constants match the shared core', () => {
  const rust = fs.readFileSync(
    path.join(__dirname, '../../../crates/serein-core/src/push_ringing.rs'),
    'utf8',
  );
  const constant = name => {
    const match = rust.match(new RegExp(`pub const ${name}: (?:usize|u8) = (\\d+);`));
    assert.ok(match, `${name} must exist in the shared core`);
    return Number(match[1]);
  };
  const worker = read('serein-sw.js');
  const js = name => {
    const match = worker.match(new RegExp(`var ${name} = (\\d+);`));
    assert.ok(match, `${name} must exist in the worker`);
    return Number(match[1]);
  };
  assert.equal(js('RING_PUSH_BYTES'), constant('RING_PUSH_BYTES'));
  assert.equal(js('RING_PUSH_VERSION'), constant('RING_PUSH_VERSION'));
  assert.equal(js('RING_PUSH_KIND_INVITE'), constant('RING_PUSH_KIND_INVITE'));
  assert.equal(js('NONCE_BYTES'), constant('RING_PUSH_NONCE_BYTES'));
});

/** Load `web-push.js` into a fake window, the way the page does. */
function loadWebPush() {
  const source = fs.readFileSync(path.join(__dirname, '../web-push.js'), 'utf8');
  const window = {
    isSecureContext: true,
    SEREIN_CONFIG: { apiBase: 'https://serein.example' },
  };
  const sandbox = {
    window,
    globalThis: window,
    navigator: { serviceWorker: { register: async () => ({ pushManager: {} }) } },
    console,
    setTimeout,
    Promise,
    URL,
  };
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  return window.SereinWebPush;
}

test('a claim hands back the invitation a woken tab was never sent', async () => {
  const push = loadWebPush();
  const invitation = {
    kind: 'invite',
    call_id: '11111111-1111-4111-8111-111111111111',
    caller_user_id: '22222222-2222-4222-8222-222222222222',
    caller_device_id: '33333333-3333-4333-8333-333333333333',
    media_mode: 'audio',
    membership_epoch: 1,
    relay_nonce_b64: 'A'.repeat(43),
    participants: [],
  };
  const replies = [{
    call_id: invitation.call_id,
    media_mode: 'audio',
    invitation,
  }];
  const claimed = await push.claim({
    nonce: Buffer.alloc(16, 7).toString('base64url'),
    fetchImpl: async () => ({ status: 200, ok: true, json: async () => replies[0] }),
  });
  assert.equal(claimed.callId, invitation.call_id);
  // Compared as JSON: the module runs in a vm realm, so its objects have a different prototype
  // and `deepEqual` would fail on identity rather than on content.
  assert.equal(JSON.stringify(claimed.invitation), JSON.stringify(invitation),
    'the page must be able to show who is calling, not just prove a call exists');
});

test('a claim never invents an invitation, and never accepts a mismatched one', async () => {
  const push = loadWebPush();
  const nonce = Buffer.alloc(16, 9).toString('base64url');
  const cases = [
    // No invitation at all: the call ended between redemption and the snapshot.
    { call_id: 'call-1', media_mode: 'audio' },
    // An invitation for a different call is not this wake-up's business.
    { call_id: 'call-1', media_mode: 'audio', invitation: { kind: 'invite', call_id: 'call-2' } },
    // Anything that is not an invite is not an invitation.
    { call_id: 'call-1', media_mode: 'audio', invitation: { kind: 'ended', call_id: 'call-1' } },
    // A string is not an object.
    { call_id: 'call-1', media_mode: 'audio', invitation: 'nope' },
  ];
  for (const reply of cases) {
    const claimed = await push.claim({
      nonce,
      fetchImpl: async () => ({ status: 200, ok: true, json: async () => reply }),
    });
    assert.equal(claimed.callId, 'call-1');
    assert.equal(claimed.invitation, null, `refused: ${JSON.stringify(reply.invitation)}`);
  }
});
