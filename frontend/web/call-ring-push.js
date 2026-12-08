(function (global) {
  'use strict';

  /**
   * The claim half of push ringing — and only that half.
   *
   * A wake-up is an 18-byte envelope (`version | kind | nonce`) that says nothing about
   * who is calling or which call it is. The device that receives it exchanges the nonce
   * here for the call that is ringing, over its own authenticated session. That is the
   * entire hand-off, and it is deliberately small: whatever Apple or Google store about
   * the wake-up is worthless to anyone else.
   *
   * **A browser *is* woken now, but only while its worker is alive.** A Web Push
   * subscription keeps the tab reachable when it is backgrounded, when the phone is
   * locked and when the page was reloaded — in every state where the browser still runs
   * the service worker. Once the tab and its worker are gone, nothing on this platform
   * can deliver the envelope: there is no background daemon, and the page refuses to
   * pretend otherwise. `availability()` therefore states the wake-up window in full and
   * leaves `available` false — "reachable while the worker lives" is not "always
   * reachable", and a switch drawn from this module must say which one it means.
   *
   * The switch itself belongs to `web-push.js`, which owns the subscription and asks the
   * server whether a VAPID key exists before it draws anything. This module stays
   * claim-only: it decodes the envelope, redeems the nonce, and never subscribes.
   */

  /** Fixed envelope size; mirrors `RING_PUSH_BYTES` in the shared core. */
  const RING_PUSH_BYTES = 18;
  const NONCE_BYTES = 16;
  const PAYLOAD_VERSION = 1;

  const AVAILABILITY = Object.freeze({
    // False, and it stays false: this module cannot promise the closed-tab case, and a
    // half-truth here becomes a user who expects a ring that never comes.
    available: false,
    claim: 'available',
    // The honest window, in the same words the server uses for `calls.web_push.wake_when`
    // and the same words `web-push.js` exposes. Three places, one sentence: while the tab
    // or its service worker is alive.
    wakeUp: 'only_while_the_tab_or_its_worker_is_alive',
    // Registration moved to `web-push.js`: it is offered there, gated on the server's key,
    // and it names its own platform. A second registration path here would be a second
    // body to validate and a second way to be wrong.
    registration: 'web_push_js',
    reason: 'A wake-up reaches this device while the tab or its service worker is alive; a closed tab is unreachable and nothing here claims otherwise.',
  });

  function availability() {
    return Object.freeze({
      ...AVAILABILITY,
      label: 'WAKE-UPS WHILE THE TAB OR ITS WORKER IS ALIVE',
      capabilities: Object.freeze({
        push_ringing: 'server_decided_suppression_shared_core_nonce_only_payload_no_identifiers',
        push_ring_delivery: 'server_reported', // see /api/v1/security/capabilities
      }),
    });
  }

  function decodeNonce(value) {
    if (typeof value !== 'string' || !value) throw new TypeError('A ring nonce is required.');
    if (value.length > 64) throw new RangeError('A ring nonce is not that long.');
    let binary;
    try {
      binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
    } catch {
      throw new TypeError('A ring nonce must be URL-safe base64.');
    }
    if (binary.length !== NONCE_BYTES) throw new RangeError('A ring nonce is exactly 16 bytes.');
    const bytes = new Uint8Array(NONCE_BYTES);
    for (let index = 0; index < NONCE_BYTES; index += 1) bytes[index] = binary.charCodeAt(index);
    if (bytes.every(byte => byte === 0)) throw new RangeError('A zero ring nonce is never valid.');
    return bytes;
  }

  /**
   * Ask the server which call is ringing for this nonce.
   *
   * Resolves to `{ callId, mediaMode }` where `mediaMode` is `'audio'` or `'video'` —
   * the mode the hub actually stored, so a downgraded call can never be shown as video.
   */
  async function claimRing({ nonce, apiBase = '', fetchImpl = global.fetch, signal } = {}) {
    if (typeof fetchImpl !== 'function') throw new TypeError('Fetch is required to claim a ring.');
    const bytes = decodeNonce(nonce);
    const url = `${apiBase}/api/v1/push/ring/claim`;
    let response;
    try {
      response = await fetchImpl(url, {
        method: 'POST',
        credentials: 'include',
        cache: 'no-store',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ nonce }),
        ...(signal ? { signal } : {}),
      });
    } catch {
      throw new Error('Could not reach the account service to claim this call.');
    } finally {
      bytes.fill(0);
    }
    if (response.status === 404) throw new Error('No ringing invitation matches this wake-up.');
    if (response.status === 400) throw new Error('This wake-up is not a valid ring nonce.');
    if (!response.ok) throw new Error('The account service could not resolve this wake-up.');
    const body = await response.json();
    if (!body || typeof body.call_id !== 'string' || !body.call_id) {
      throw new Error('The account service returned no call for this wake-up.');
    }
    const mediaMode = body.media_mode === 'video' ? 'video' : 'audio';
    return Object.freeze({ callId: body.call_id, mediaMode });
  }

  global.SereinRingPush = Object.freeze({
    RING_PUSH_BYTES, NONCE_BYTES, PAYLOAD_VERSION, availability, claimRing,
  });
})(typeof window === 'undefined' ? globalThis : window);
