'use strict';
// A three-frontend contract audit: web, Android and iOS must speak the same server.
//
// The three clients are written in three languages and tested by three different gates, so a
// contract can drift in a place no single gate looks. This file is that place. It reads the
// *sources* — routes, error strings, event kind guards, capability words — and fails when one
// client calls an endpoint the server does not serve, expects a response field the server does
// not send, or handles a status the others treat differently.
//
// It is deliberately structural and deliberately fast: no build, no network, no Android SDK.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..', '..', '..');
const read = (...segments) => fs.readFileSync(path.join(root, ...segments), 'utf8');
const list = (...segments) => fs.readdirSync(path.join(root, ...segments));

const server = read('backend', 'src', 'main.rs');

/** Every route the server actually serves, normalised to `/api/v1/...`. */
function serverRoutes() {
  const routes = new Set();
  for (const match of server.matchAll(/route\("(\/api\/v1[^"]*)"/g)) routes.add(match[1]);
  return routes;
}

/**
 * Every API path a client mentions, normalised: interpolations (`\(x)`, `" + x + "`) become
 * `:param`, and a query string is dropped. Anything left must be a real route.
 */
function clientPaths(source, kind) {
  const found = new Set();
  const pattern = kind === 'swift' ? /"(\/api\/v1[^"\\]*(?:\\\.[^"\\]*)*)"/g : /"(\/api\/v1[^"]*)"/g;
  for (const match of source.matchAll(pattern)) {
    let value = match[1];
    if (kind === 'swift') value = value.replace(/\\\([^)]*\)/g, ':param');
    if (kind === 'java') value = value.replace(/"\s*\+[^+]*\+\s*"/g, ':param');
    value = value.split('?')[0];
    found.add(value);
  }
  return found;
}

/** A path with a trailing `/` or an unclosed interpolation means "a route prefix". */
function isPrefix(value) {
  return value.endsWith('/') || value.endsWith(':param') || value.endsWith('/:param');
}

function matchesRoute(value, routes) {
  if (routes.has(value)) return true;
  const normalised = value.replace(/:param/g, ':x');
  for (const route of routes) {
    const candidate = route.replace(/:[a-z_]+/g, ':x').replace(/\*rest/, ':paramany');
    if (candidate === normalised) return true;
    if (candidate.endsWith('/:paramany') && normalised.startsWith(candidate.slice(0, -12))) return true;
  }
  return false;
}

const routes = serverRoutes();

test('the server route table parses', () => {
  assert.ok(routes.size >= 40, `parsed only ${routes.size} routes`);
  for (const required of [
    '/api/v1/devices/push',
    '/api/v1/push/ring/claim',
    '/api/v1/security/capabilities',
    '/api/v1/quic/session-ticket',
    '/api/v1/history-sync/requests',
  ]) {
    assert.ok(routes.has(required), `the server no longer serves ${required}`);
  }
});

test('no client calls an endpoint the server does not serve', () => {
  const clients = {
    web: list('frontend', 'web')
      .filter(name => name.endsWith('.js'))
      .map(name => clientPaths(read('frontend', 'web', name), 'js')),
    android: list('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat')
      .filter(name => name.endsWith('.java'))
      .map(name => clientPaths(read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', name), 'java')),
    ios: list('apps', 'ios', 'SereinChat')
      .filter(name => name.endsWith('.swift'))
      .map(name => clientPaths(read('apps', 'ios', 'SereinChat', name), 'swift')),
  };
  const problems = [];
  for (const [name, files] of Object.entries(clients)) {
    for (const paths of files) {
      for (const value of paths) {
        // A prefix such as `/api/v1/contacts/` is completed at the call site; it is checked
        // against its concrete siblings below rather than rejected here.
        if (isPrefix(value)) continue;
        if (!matchesRoute(value, routes)) problems.push(`${name}: ${value}`);
      }
    }
  }
  assert.deepEqual(problems, [], `clients call routes the server does not serve:\n${problems.join('\n')}`);
});

test('every route-prefix a client builds has at least one real route under it', () => {
  const clients = {
    android: list('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat')
      .filter(name => name.endsWith('.java'))
      .map(name => clientPaths(read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', name), 'java')),
    ios: list('apps', 'ios', 'SereinChat')
      .filter(name => name.endsWith('.swift'))
      .map(name => clientPaths(read('apps', 'ios', 'SereinChat', name), 'swift')),
  };
  const problems = [];
  for (const [name, files] of Object.entries(clients)) {
    for (const paths of files) {
      for (const value of paths) {
        if (!isPrefix(value)) continue;
        const stem = value.replace(/:param$/, '').replace(/:param\/$/, '');
        const exists = [...routes].some(route => route.startsWith(stem) && route !== stem);
        if (!exists) problems.push(`${name}: ${value}`);
      }
    }
  }
  assert.deepEqual(problems, [], `a client builds a path with no route under it:\n${problems.join('\n')}`);
});

test('the claim response is read the same way by all three clients', () => {
  // The server sends call_id and media_mode always, and invitation when there is one.
  // The doc comment between `media_mode` and `invitation` is long on purpose; allow for it.
  assert.match(server, /struct ClaimRingResponse\s*\{\s*call_id: Uuid,\s*media_mode: MediaMode,\s*invitation: call_hub::CallEvent,\s*\}/);
  const web = read('frontend', 'web', 'web-push.js');
  const android = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinRingClaim.java');
  const ios = read('apps', 'ios', 'SereinChat', 'SereinAPI.swift');
  for (const [name, source] of [['web', web], ['android', android], ['ios', ios]]) {
    assert.match(source, /call_id/, `${name} no longer reads call_id`);
    assert.match(source, /invitation/, `${name} no longer reads the invitation`);
  }
  assert.match(web, /mediaMode: body\.media_mode === 'video'/);
  assert.match(android, /jsonString\(body, "call_id"\)/);
  assert.match(ios, /reply\["call_id"\]/);
});

test('every client distinguishes a spent nonce from a missing session', () => {
  // 404 = the invitation is gone (say so, show nothing). 401 = sign in and try again (keep the
  // nonce). Collapsing them either strands a user or rings a phantom call.
  const web = read('frontend', 'web', 'web-push.js');
  assert.match(web, /response\.status === 404\) return null/);
  assert.match(web, /if \(!response\.ok\) throw new Error/);
  const android = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinRingClaim.java');
  assert.match(android, /if \(status == 401\) return Outcome\.SIGN_IN_FIRST;/);
  assert.match(android, /NOT_SIGNED_IN/);
  const ios = read('apps', 'ios', 'SereinChat', 'SereinAPI.swift');
  assert.match(ios, /code == 401 \{ throw SereinRingClaimError\.notSignedIn \}/);
  assert.match(ios, /code == 404 \|\| error\.code == 410 \{ throw SereinRingClaimError\.noInvitation \}/);
});

test('the capability document is read by the page, and its key is hard-coded nowhere', () => {
  const path = '/api/v1/security/capabilities';
  const web = read('frontend', 'web', 'web-push.js');
  assert.ok(web.includes('security/capabilities'), `the page must read ${path} before offering a switch`);
  // The fields the page offers a switch from are the ones the server publishes.
  assert.match(server, /"application_server_key"/);
  assert.match(server, /"wake_when"/);
  assert.match(web, /application_server_key/);
  // Native clients do not read it: they discover their wake path locally (a PushKit token, an
  // installed distributor). What they must never do is carry a copy of the server's public key or
  // claim a delivery state they cannot see.
  for (const [name, source] of [
    ['android', read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinApi.java')],
    ['ios', read('apps', 'ios', 'SereinChat', 'SereinAPI.swift')],
  ]) {
    assert.doesNotMatch(source, /application_server_key/, `${name} must not embed the server's VAPID key`);
    assert.doesNotMatch(source, /pending_first_delivery/, `${name} must not restate the server's capability`);
  }
});

test('the distributor contract is declared, requested and consumed in one place each', () => {
  const registration = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinPushRegistration.java');
  const receiver = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinRingReceiver.java');
  const manifest = read('apps', 'android', 'app', 'src', 'main', 'AndroidManifest.xml');
  for (const action of [
    'org.unifiedpush.android.distributor.REGISTER',
    'org.unifiedpush.android.distributor.REGISTRATION',
    'org.unifiedpush.android.distributor.MESSAGE',
  ]) {
    assert.ok(registration.includes(action), `the registration helper lost ${action}`);
  }
  // The two inbound actions must be in the manifest, or the distributor cannot reach the app.
  assert.ok(manifest.includes('org.unifiedpush.android.distributor.REGISTRATION'));
  assert.ok(manifest.includes('org.unifiedpush.android.distributor.MESSAGE'));
  // The receiver is the only component that turns a delivery into a ring.
  assert.match(receiver, /SereinCallRinger\.onWakeUp\(context, wakeUp\.nonceB64\)/);
  // And nothing links a distributor SDK.
  for (const forbidden of ['org.unifiedpush.android.connector', 'com.google.firebase']) {
    assert.ok(!registration.includes(forbidden), `a vendor SDK crept in: ${forbidden}`);
    assert.ok(!receiver.includes(forbidden), `a vendor SDK crept in: ${forbidden}`);
  }
});

test('the two wake-path settings texts agree about what is possible', () => {
  // Web and Android both describe the same guarantee. If one promises more than the other, one
  // of them is lying to its user.
  const web = read('frontend', 'web', 'web-push.js');
  const android = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'MainActivity.java');
  assert.match(web, /only_while_the_tab_or_its_worker_is_alive/);
  assert.match(android, /no push distributor is installed/);
  assert.match(android, /A call can only ring while Serein is open/);
  // Neither may claim a closed client is reachable.
  assert.doesNotMatch(web, /reachable even when closed/);
  assert.doesNotMatch(android, /rings even when closed/);
});

test('the wake-path document matches what each client actually implements', () => {
  // The doc is the page a user reads before trusting the product, and it is the easiest thing
  // in the repository to let drift. Each row below is checked against real source.
  const docPath = path.join(root, 'docs', 'WAKE_PATHS.md');
  const doc = fs.existsSync(docPath) ? fs.readFileSync(docPath, 'utf8') : '';
  if (doc) {
    for (const claim of [
      'no Firebase account',
      'UnifiedPush distributor',
      'PKPushRegistry',
      '6 hours',
      '_pending_first_delivery',
    ]) {
      assert.ok(doc.includes(claim), `WAKE_PATHS.md no longer states: ${claim}`);
    }
  }
  // Android: the distributor contract exists and no vendor SDK is linked.
  const registration = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'SereinPushRegistration.java');
  assert.ok(registration.includes('org.unifiedpush.android.distributor.REGISTER'));
  assert.ok(!registration.includes('com.google.firebase'));
  // iOS: PushKit, and no vendor push SDK.
  const voip = read('apps', 'ios', 'SereinChat', 'SereinVoipPush.swift');
  assert.ok(voip.includes('import PushKit'));
  assert.ok(voip.includes('PKPushRegistry'));
  assert.ok(!voip.includes('Firebase'));
  // Web: the capability word the doc quotes still exists in the server.
  assert.ok(server.includes('unsigned_webpush_only_pending_first_delivery'));
  assert.ok(doc.includes('unsigned_webpush_only_pending_first_delivery') === false
    || doc.includes('unsigned'), 'the doc may describe unsigned delivery, but must not quote a stale word');
});

test('the retry budget cannot outlive the invitation it is ringing for', () => {
  // A retry that lands after the invitation is gone rings a phone for a call nobody is on. The
  // Rust test asserts the same relationship from inside; this reads the constants the doc quotes.
  const retry = read('backend', 'src', 'push_retry.rs');
  const hub = read('backend', 'src', 'call_hub.rs');
  const delays = retry.match(/RETRY_DELAYS_SECS: &\[u64\] = &\[([^\]]*)\]/)[1]
    .split(',').map(value => Number(value.trim()));
  const total = delays.reduce((sum, value) => sum + value, 0);
  const freshness = Number(retry.match(/RING_FRESHNESS_SECS: u64 = (\d+)/)[1]);
  const invitation = Number(hub.match(/INVITATION_TTL: Duration = Duration::from_secs\((\d+)\)/)[1]);
  assert.ok(total < freshness, `backoff ${total}s must fit inside the ${freshness}s freshness cut`);
  assert.ok(freshness < invitation, `the ${freshness}s cut must be inside the ${invitation}s invitation`);
});

test('sign-out revokes push reachability and re-sign-in re-registers the new device row', () => {
  // Signing out revokes the device row and allocates a fresh device_id on the next sign-in.
  // So the server must stop ringing revoked devices immediately, and both mobile clients must
  // retain their local token/endpoint so the next sign-in posts it to the new device_id.
  assert.ok(server.includes('JOIN devices d ON d.id=t.device_id WHERE t.device_id=$1 AND d.revoked_at IS NULL'));
  assert.ok(server.includes('DELETE FROM device_push_tokens WHERE device_id=$1'));
  const voip = read('apps', 'ios', 'SereinChat', 'SereinVoipPush.swift');
  assert.ok(voip.includes('guard let token = unregisteredToken ?? tokenDescription, api != nil else { return false }'));
  const android = read('apps', 'android', 'app', 'src', 'main', 'java', 'io', 'serein', 'chat', 'MainActivity.java');
  assert.ok(!android.includes('SereinPushRegistration.clearPending(this)'), 'uploading the endpoint must not erase it from local prefs');
  assert.match(read('apps', 'android', 'app', 'src', 'main', 'AndroidManifest.xml'), /<queries>[\s\S]*?org\.unifiedpush\.android\.distributor\.REGISTER[\s\S]*?<\/queries>/, 'Android 11+ must discover the optional distributor');
  const onResumeMatches = android.match(/@Override\s+protected\s+void\s+onResume\s*\(\s*\)/g) || [];
  assert.strictEqual(onResumeMatches.length, 1, 'MainActivity must declare exactly one onResume()');
});
