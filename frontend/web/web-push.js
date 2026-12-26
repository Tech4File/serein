(function (global) {
  'use strict';

  /**
   * Web Push on the web client — the browser's half of a call wake-up.
   *
   * The chain is short and each link is a different failure in practice:
   *
   *   service worker registered  →  push subscription created with the deployment's VAPID
   *   application server key  →  `{endpoint, p256dh, auth}` POSTed to `/api/v1/devices/push`
   *   →  the server may wake this *tab* while its worker is alive  →  the worker shows a ring
   *   →  the page claims the nonce over its own session  →  the normal invitation dialog
   *
   * **What this cannot do, and says so.** A browser tab cannot be woken once it is closed: there
   * is no persistent process, no push relay and no installer. So the honest claim is
   * `wake_when: only_while_the_tab_or_its_worker_is_alive`, and `availability()` never pretends
   * otherwise. A phone is still the only device that rings in a pocket.
   *
   * Nothing here decides whether a call may ring. It registers a *reachable address* and hands a
   * nonce to the claim path; the hub decides, exactly as it does for APNs and FCM.
   */

  const SERVICE_WORKER_PATH = '/serein-sw.js';
  const REGISTER_PATH = '/api/v1/devices/push';
  const CLAIM_PATH = '/api/v1/push/ring/claim';

  /** The one sentence a settings row may show, per state. */
  const STATES = Object.freeze({
    unsupported: {
      label: 'Call wake-ups unavailable on this browser',
      detail: 'This browser has no service worker push, so this tab can only ring while it is open and polling.',
      tone: 'bad',
    },
    needs_permission: {
      label: 'Allow notifications to be woken for calls',
      detail: 'A browser tab can be woken only while it or its background worker is running. Nothing is sent until you allow notifications.',
      tone: 'warn',
    },
    blocked: {
      label: 'Notifications are blocked for this site',
      detail: 'The browser is refusing notifications, so no call wake-up can be shown. Allow notifications in site settings and try again.',
      tone: 'bad',
    },
    not_configured: {
      label: 'This server cannot sign a web push',
      detail: 'The deployment has no VAPID identity, so registering this tab would create a switch that cannot work.',
      tone: 'bad',
    },
    registered: {
      label: 'Call wake-ups registered for this tab',
      detail: 'While this tab or its background worker is alive, the server can wake it for a call. A closed tab is unreachable — a phone is still the only device that rings in a pocket.',
      tone: 'warn',
    },
    failed: {
      label: 'Call wake-up registration failed',
      detail: 'The subscription could not be created or stored. Calls still ring while this tab is open.',
      tone: 'bad',
    },
  });

  function availability() {
    return Object.freeze({
      // Never `true`: a tab cannot be woken once it is closed, and no wording here may imply
      // otherwise. `registered` below describes this tab, not the product.
      available: false,
      wakeWhen: 'only_while_the_tab_or_its_worker_is_alive',
      label: 'WAKE-UPS: THIS TAB ONLY, NEVER A CLOSED ONE',
      reason:
        'A browser has no persistent process. A service-worker push can wake a live tab; nothing can wake a tab the user closed.',
    });
  }

  function supportFor(env) {
    // `'navigator' in env` rather than `env.navigator || …`: a test that passes `{}` means "this
    // browser has no service worker", and a fallback would silently reach the Node global instead.
    const nav = 'navigator' in env ? env.navigator : global.navigator;
    const win = 'window' in env ? env.window || {} : global.window || global;
    const serviceWorker = env.serviceWorker !== undefined ? env.serviceWorker : nav && nav.serviceWorker;
    const PushManager = env.PushManager !== undefined ? env.PushManager : win && win.PushManager;
    const NotificationCtor = env.Notification !== undefined ? env.Notification : win && win.Notification;
    return {
      serviceWorker: Boolean(serviceWorker && typeof serviceWorker.register === 'function'),
      pushManager: typeof PushManager === 'function',
      notification: typeof NotificationCtor === 'function',
      // A push subscription is only allowed on a secure origin. `localhost` counts as secure.
      secureContext: env.secureContext !== undefined ? Boolean(env.secureContext) : Boolean(win && win.isSecureContext),
    };
  }

  /** The base64url application server key as the byte array `pushManager.subscribe` wants. */
  function applicationServerKey(value) {
    if (typeof value !== 'string' || !value) throw new TypeError('A VAPID application server key is required.');
    if (value.length !== 87) throw new RangeError('A VAPID application server key is an uncompressed P-256 point (87 base64url characters).');
    const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
    let binary;
    try {
      binary = atob(padded);
    } catch {
      throw new TypeError('The VAPID application server key is not base64url.');
    }
    if (binary.length !== 65 || binary.charCodeAt(0) !== 4) {
      throw new RangeError('The VAPID application server key is not an uncompressed P-256 point.');
    }
    const bytes = new Uint8Array(65);
    for (let index = 0; index < 65; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  }

  function subscriptionPayload(subscription) {
    if (!subscription || typeof subscription.toJSON !== 'function') {
      throw new TypeError('A PushSubscription is required.');
    }
    const json = subscription.toJSON();
    const keys = json.keys || {};
    if (!json.endpoint || !keys.p256dh || !keys.auth) {
      throw new Error('The browser returned an incomplete push subscription.');
    }
    return Object.freeze({ endpoint: json.endpoint, p256dh: keys.p256dh, auth: keys.auth });
  }

  /**
   * Register this tab, once. Safe to call on every page load: an existing subscription is reused,
   * and the server overwrites the row for `(device, webpush)`.
   */
  async function register({
    apiBase = '',
    fetchImpl = global.fetch,
    env = {},
    permissionRequest = null,
    serviceWorkerPath = SERVICE_WORKER_PATH,
  } = {}) {
    if (typeof fetchImpl !== 'function') throw new TypeError('Fetch is required to register a wake-up.');
    const support = supportFor(env);
    if (!support.serviceWorker || !support.pushManager || !support.notification) {
      return Object.freeze({ state: 'unsupported', ...STATES.unsupported });
    }
    if (!support.secureContext) {
      return Object.freeze({ state: 'unsupported', ...STATES.unsupported, detail: 'Push needs HTTPS (or localhost). This page is not a secure context.' });
    }
    const capabilities = await readCapabilities(apiBase, fetchImpl);
    const key = capabilities && capabilities.calls && capabilities.calls.web_push
      ? capabilities.calls.web_push.application_server_key
      : null;
    if (!key) return Object.freeze({ state: 'not_configured', ...STATES.not_configured });
    const NotificationCtor = (env.window || global.window).Notification;
    if (NotificationCtor.permission === 'denied') return Object.freeze({ state: 'blocked', ...STATES.blocked });
    if (NotificationCtor.permission !== 'granted') {
      // Requested from the caller's click, never on load: a permission prompt nobody asked for
      // is denied by reflex and cannot be asked for again.
      if (typeof permissionRequest !== 'function') return Object.freeze({ state: 'needs_permission', ...STATES.needs_permission });
      const granted = await permissionRequest();
      if (granted !== 'granted') {
        return Object.freeze({ state: granted === 'denied' ? 'blocked' : 'needs_permission', ...(granted === 'denied' ? STATES.blocked : STATES.needs_permission) });
      }
    }
    let subscription;
    try {
      const serviceWorker = (env.window || global.window).navigator.serviceWorker;
      // No `scope` option on purpose. The worker lives at the origin root, so the browser
      // already defaults its scope to `/` — the whole app. Passing `{ scope: '/' }` looks
      // harmless and is not: a registration that explicitly widens beyond Service-Worker-Allowed
      // is rejected outright, and a push registration that fails is a ring that never comes.
      const registration = await serviceWorker.register(serviceWorkerPath);
      await (registration.ready || registration);
      subscription = await registration.pushManager.getSubscription();
      if (!subscription) {
        subscription = await registration.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: applicationServerKey(key),
        });
      }
    } catch (error) {
      return Object.freeze({ state: 'failed', ...STATES.failed, detail: `${STATES.failed.detail} (${error && error.message ? error.message : error})` });
    }
    const payload = subscriptionPayload(subscription);
    const response = await fetchImpl(`${apiBase}${REGISTER_PATH}`, {
      method: 'POST',
      credentials: 'include',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ platform: 'browser', webpush: payload }),
    });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      return Object.freeze({
        state: 'failed',
        ...STATES.failed,
        detail: `${STATES.failed.detail} (${body.error || `HTTP ${response.status}`})`,
      });
    }
    const body = await response.json().catch(() => ({}));
    return Object.freeze({
      state: 'registered',
      ...STATES.registered,
      // Repeating the server's own delivery word keeps this row from claiming more than the
      // server does: it says which providers loaded, and *pending first delivery*.
      delivery: typeof body.delivery === 'string' ? body.delivery : null,
    });
  }

  /** Remove a claimed/expired ring nonce from the service worker's transient store. */
  function forgetRingNonce(nonce) {
    if (!nonce || typeof global.indexedDB === 'undefined' || !global.indexedDB) return Promise.resolve();
    return new Promise(resolve => {
      let request;
      try { request = global.indexedDB.open('serein-ring-nonces', 1); } catch { resolve(); return; }
      request.onerror = () => resolve();
      request.onsuccess = () => {
        const db = request.result;
        try {
          if (!db.objectStoreNames.contains('nonces')) { db.close(); resolve(); return; }
          const tx = db.transaction('nonces', 'readwrite');
          tx.objectStore('nonces').delete(nonce);
          tx.oncomplete = () => { db.close(); resolve(); };
          tx.onerror = () => { db.close(); resolve(); };
        } catch {
          try { db.close(); } catch {}
          resolve();
        }
      };
    });
  }

  /** Ask the account service which call this nonce belongs to. */
  async function claim({ nonce, apiBase = '', fetchImpl = global.fetch } = {}) {
    if (typeof nonce !== 'string' || !nonce) throw new TypeError('A ring nonce is required.');
    try {
      const response = await fetchImpl(`${apiBase}${CLAIM_PATH}`, {
        method: 'POST',
        credentials: 'include',
        cache: 'no-store',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ nonce }),
      });
      if (response.status === 404) return null; // redeemed elsewhere, expired, or withdrawn
      if (!response.ok) throw new Error(`The account service could not resolve this wake-up (HTTP ${response.status}).`);
      const body = await response.json().catch(() => null);
      if (!body || typeof body.call_id !== 'string' || !body.call_id) return null;
      const invitation = body.invitation && typeof body.invitation === 'object'
        && body.invitation.kind === 'invite' && typeof body.invitation.call_id === 'string'
        && body.invitation.call_id === body.call_id
          ? Object.freeze({ ...body.invitation })
          : null;
      return Object.freeze({
        callId: body.call_id,
        mediaMode: body.media_mode === 'video' ? 'video' : 'audio',
        invitation,
      });
    } finally {
      await forgetRingNonce(nonce);
    }
  }

  async function readCapabilities(apiBase, fetchImpl) {
    try {
      const response = await fetchImpl(`${apiBase}/api/v1/security/capabilities`, {
        credentials: 'include',
        cache: 'no-store',
      });
      return response.ok ? await response.json() : null;
    } catch {
      return null;
    }
  }

  global.SereinWebPush = Object.freeze({
    SERVICE_WORKER_PATH,
    STATES,
    availability,
    supportFor,
    applicationServerKey,
    subscriptionPayload,
    register,
    claim,
  });
})(typeof window === 'undefined' ? globalThis : window);
