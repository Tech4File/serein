'use strict';

(() => {
  if (globalThis.__sereinCallCompanionInstalled === true) return;
  globalThis.__sereinCallCompanionInstalled = true;
  const PAGE_PORT = 'serein-call-page-v1';
  const REQUEST_TYPE = 'serein-call-companion-request-v1';
  const RESPONSE_TYPE = 'serein-call-companion-response-v1';
  const MAX_PENDING = 32;
  const METHODS = new Set(['hello', 'connect', 'send_call_control', 'request_track', 'send_media_object', 'send_media_packet', 'poll', 'close']);
  const pageOrigin = location.origin;
  const pending = new Set();
  let extensionReady = false;
  let pageRequestedReady = false;
  let port;
  try { port = chrome.runtime.connect({ name: PAGE_PORT }); } catch { return; }

  // The page-facing envelope type always wins: the page adapter filters on
  // `type === RESPONSE_TYPE` before it reads `id`/`ok`/`result`, so spreading the
  // extension's own `type` after it (the previous `{ type: RESPONSE_TYPE, ...message }`)
  // renamed every reply to `"response"` and the page silently dropped every one of
  // them. The whole bridge then only ever produced timeouts. Nothing can run "live"
  // through that, so the envelope is built last and the payload cannot override it.
  function toPage(payload) {
    return Object.freeze({ ...payload, type: RESPONSE_TYPE });
  }

  port.onMessage.addListener(message => {
    if (!message || typeof message !== 'object') return;
    if (message.type === 'response' && typeof message.id === 'string' && pending.has(message.id)) {
      pending.delete(message.id);
      const { type: _type, ...envelope } = message;
      window.postMessage(toPage(envelope), pageOrigin);
    } else if (message.type === 'ready') {
      extensionReady = true;
      if (pageRequestedReady) window.postMessage(toPage({ event: 'ready', protocol: 1 }), pageOrigin);
    } else if (message.type === 'error') {
      window.postMessage(toPage({ event: 'error', reason: message.reason || 'bridge_unavailable' }), pageOrigin);
    }
  });

  window.addEventListener('message', event => {
    if (event.source !== window || event.origin !== pageOrigin || !event.data || typeof event.data !== 'object'
      || event.data.type !== REQUEST_TYPE) return;
    if (event.data.action === 'bridge_ready') {
      pageRequestedReady = true;
      if (extensionReady) window.postMessage(toPage({ event: 'ready', protocol: 1 }), pageOrigin);
      return;
    }
    if (typeof event.data.id !== 'string'
      || !/^[A-Za-z0-9_-]{12,64}$/.test(event.data.id) || !METHODS.has(event.data.method)
      || pending.has(event.data.id)) return;
    if (pending.size >= MAX_PENDING) {
      window.postMessage(toPage({ id: event.data.id, ok: false, error: 'bridge_capacity' }), pageOrigin);
      return;
    }
    pending.add(event.data.id);
    port.postMessage({ type: 'request', id: event.data.id, method: event.data.method, params: event.data.params });
  });

  port.onDisconnect.addListener(() => {
    for (const id of pending) window.postMessage(toPage({ id, ok: false, error: 'bridge_disconnected' }), pageOrigin);
    pending.clear();
    window.postMessage(toPage({ event: 'error', reason: 'bridge_disconnected' }), pageOrigin);
  });
})();
