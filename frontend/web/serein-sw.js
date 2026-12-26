/*
 * Serein service worker — the browser's half of a call wake-up.
 *
 * A browser tab cannot be woken from outside, but a tab's *service worker* can, by a Web Push
 * message, and that is what this file exists for. It is the smallest thing that can turn a
 * Web Push delivery into a ring:
 *
 *   push  →  the 18-byte envelope (version | kind | nonce)  →  remember the nonce
 *         →  show a CATEGORY_CALL-shaped notification  →  the page claims the nonce
 *
 * Three rules, and each one is a test:
 *
 * 1. **A payload that is not exactly the envelope shows nothing.** A wake-up is 18 bytes with a
 *    known version and kind. Anything else is not a ring, and drawing a call notification for it
 *    would teach users to distrust the ring.
 * 2. **The nonce is stored, not acted on.** The worker has no account, no session, and no right
 *    to decide which call is ringing; it hands the nonce to the page, which redeems it over its
 *    own authenticated session. A nonce that outlives its notification is expired server-side.
 * 3. **Nothing here claims a call is connected.** The text says an invitation is pending, never
 *    that anyone answered.
 *
 * It caches nothing on purpose. A cache-first worker on an app that carries end-to-end encrypted
 * media is a liability, not an optimisation, so `fetch` is not intercepted at all.
 */
'use strict';

/** The fixed envelope from `crates/serein-core/src/push_ringing.rs`. */
var RING_PUSH_BYTES = 18;
var RING_PUSH_VERSION = 1;
var RING_PUSH_KIND_INVITE = 1;
var NONCE_BYTES = 16;

var NOTIFICATION_TAG = 'serein-incoming-call';
var NOTIFICATION_ID = 'call';

/** Where a stored nonce waits for a page to claim it. Memory is a fallback for tests only. */
var NONCE_STORE = 'serein-ring-nonces';
var memoryNonces = [];

function base64Url(bytes) {
  var binary = '';
  for (var index = 0; index < bytes.length; index += 1) {
    binary += String.fromCharCode(bytes[index]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Decode a wake-up payload.
 *
 * Returns `null` for anything that is not exactly one envelope of the version and kind this
 * build understands. `null` is deliberately not an exception: a push from a newer server is a
 * normal event that must be ignored quietly, not a worker crash.
 */
function decodeWakeUp(data) {
  if (!data) return null;
  var bytes;
  try {
    bytes = new Uint8Array(data);
  } catch (error) {
    return null;
  }
  if (bytes.length !== RING_PUSH_BYTES) return null;
  if (bytes[0] !== RING_PUSH_VERSION) return null;
  if (bytes[1] !== RING_PUSH_KIND_INVITE) return null;
  var nonce = bytes.slice(2, 2 + NONCE_BYTES);
  var allZero = true;
  for (var index = 0; index < nonce.length; index += 1) {
    if (nonce[index] !== 0) { allZero = false; break; }
  }
  // A zero nonce can never be redeemed; showing a call for it would be a dead ring.
  if (allZero) return null;
  return { nonce: base64Url(nonce) };
}

/** Store the nonce briefly so a page that wakes later can claim it, pruning expired entries. */
function rememberNonce(nonce) {
  if (typeof indexedDB === 'undefined' || !indexedDB) {
    memoryNonces.push(nonce);
    if (memoryNonces.length > 8) memoryNonces.shift();
    return Promise.resolve();
  }
  return new Promise(function (resolve) {
    var request;
    try {
      request = indexedDB.open(NONCE_STORE, 1);
    } catch (error) {
      memoryNonces.push(nonce);
      resolve();
      return;
    }
    request.onupgradeneeded = function () {
      if (!request.result.objectStoreNames.contains('nonces')) request.result.createObjectStore('nonces');
    };
    request.onerror = function () { memoryNonces.push(nonce); resolve(); };
    request.onsuccess = function () {
      var db = request.result;
      try {
        var tx = db.transaction('nonces', 'readwrite');
        var store = tx.objectStore('nonces');
        var now = Date.now();
        // Prune nonces past the 120-second invitation window so nothing lingers as history.
        if (typeof store.openCursor === 'function') {
          var cursorReq = store.openCursor();
          cursorReq.onsuccess = function () {
            var cursor = cursorReq.result;
            if (!cursor) return;
            var record = cursor.value;
            if (!record || typeof record.at !== 'number' || now - record.at > 120000) {
              cursor.delete();
            }
            cursor.continue();
          };
        }
        store.put({ at: now }, nonce);
        tx.oncomplete = function () { db.close(); resolve(); };
        tx.onerror = function () { db.close(); memoryNonces.push(nonce); resolve(); };
      } catch (error) {
        memoryNonces.push(nonce);
        resolve();
      }
    };
  });
}

/** Delete a ring nonce once handed to the page or clicked so no wake-up history remains. */
function forgetNonce(nonce) {
  if (!nonce) return Promise.resolve();
  memoryNonces = memoryNonces.filter(function (entry) { return entry !== nonce; });
  if (typeof indexedDB === 'undefined' || !indexedDB) return Promise.resolve();
  return new Promise(function (resolve) {
    var request;
    try {
      request = indexedDB.open(NONCE_STORE, 1);
    } catch (error) {
      resolve();
      return;
    }
    request.onerror = function () { resolve(); };
    request.onsuccess = function () {
      var db = request.result;
      try {
        if (!db.objectStoreNames.contains('nonces')) { db.close(); resolve(); return; }
        var tx = db.transaction('nonces', 'readwrite');
        tx.objectStore('nonces').delete(nonce);
        tx.oncomplete = function () { db.close(); resolve(); };
        tx.onerror = function () { db.close(); resolve(); };
      } catch (error) {
        db.close();
        resolve();
      }
    };
  });
}

/** Ring presentation. The OS owns the sound; this owns the fact. */
function ringPresentation(nonce) {
  return {
    title: 'Incoming Serein call',
    options: {
      body: 'Tap to open the call. Nothing is connected until both devices confirm the call keys.',
      tag: NOTIFICATION_TAG,
      // Replacing the tag keeps one ringing notification per call rather than a stack, and the
      // timestamp lets the OS order it with a real call if it wants to.
      renotify: true,
      requireInteraction: true,
      silent: false,
      data: { kind: NOTIFICATION_ID, nonce: nonce },
    },
  };
}

/** Bring an open tab forward, or open one at the ring URL. */
function focusOrOpen(url) {
  return self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (windows) {
    for (var index = 0; index < windows.length; index += 1) {
      var client = windows[index];
      if (client.url && client.url.indexOf(self.registration.scope) === 0) {
        if (typeof client.focus === 'function') {
          try { client.postMessage({ kind: 'serein:ring', nonce: url.nonce }); } catch (error) { /* a closed tab */ }
          return client.focus().catch(function () { return self.clients.openWindow(url.href); });
        }
      }
    }
    return self.clients.openWindow(url.href);
  });
}

self.addEventListener('install', function (event) {
  // Take over as soon as the page asks, so a delivery that lands during a page reload is handled
  // by this worker rather than the previous one.
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', function (event) {
  // `PushMessageData.arrayBuffer()` is the only binary-safe read, and it is asynchronous — so the
  // whole handler is one promise the browser keeps the worker alive for, not a synchronous check
  // on a promise that would always be null.
  event.waitUntil(
    Promise.resolve()
      .then(function () { return event.data ? event.data.arrayBuffer() : null; })
      .then(function (buffer) {
        var wakeUp = decodeWakeUp(buffer);
        // A payload that is not exactly one envelope of a version this build knows is ignored:
        // a newer server sending a newer kind is a normal event, not an error to show a user.
        if (!wakeUp) return null;
        return rememberNonce(wakeUp.nonce).then(function () {
          var presentation = ringPresentation(wakeUp.nonce);
          return self.registration.showNotification(presentation.title, presentation.options);
        });
      })
      .catch(function () { /* a worker must never crash on a wake-up */ }),
  );
});

self.addEventListener('notificationclick', function (event) {
  var data = event.notification && event.notification.data ? event.notification.data : {};
  if (data.kind !== NOTIFICATION_ID) return;
  event.notification.close();
  var scope = self.registration.scope;
  var href = scope + (scope.indexOf('?') === -1 ? '?' : '&') + 'ring=' + encodeURIComponent(data.nonce || '');
  event.waitUntil(forgetNonce(data.nonce).then(function () { return focusOrOpen({ href: href, nonce: data.nonce }); }));
});

self.addEventListener('pushsubscriptionchange', function (event) {
  // The push service rotated our subscription. Re-subscribe with the same VAPID key and tell the
  // server, or this browser silently stops being reachable — the failure that looks like "calls
  // never ring on the web".
  event.waitUntil(
    self.fetch('/api/v1/security/capabilities', { credentials: 'same-origin', cache: 'no-store' })
      .then(function (response) { return response.ok ? response.json() : null; })
      .then(function (capabilities) {
        var key = capabilities && capabilities.calls && capabilities.calls.web_push
          ? capabilities.calls.web_push.application_server_key
          : null;
        if (!key) return null;
        return self.registration.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: key,
        });
      })
      .then(function (subscription) {
        if (!subscription) return null;
        var json = subscription.toJSON();
        return self.fetch('/api/v1/devices/push', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            platform: 'browser',
            webpush: {
              endpoint: json.endpoint,
              p256dh: json.keys && json.keys.p256dh,
              auth: json.keys && json.keys.auth,
            },
          }),
        });
      })
      .catch(function () { /* the next page load re-subscribes anyway */ }),
  );
});
