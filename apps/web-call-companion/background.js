'use strict';

const NATIVE_HOST = 'com.serein.call_companion';
const PAGE_PORT = 'serein-call-page-v1';
const MAX_PENDING = 32;
const ALLOWED_METHODS = new Set([
  'hello', 'connect', 'send_call_control', 'request_track',
  'send_media_object', 'send_media_packet', 'poll', 'close',
]);

function canonicalHttpsOrigin(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash)
      return null;
    return url.origin;
  } catch { return null; }
}

async function isAllowedOrigin(origin) {
  const canonical = canonicalHttpsOrigin(origin);
  if (!canonical) return false;
  const permissionGranted = await chrome.permissions.contains({ origins: [`${canonical}/*`] });
  if (permissionGranted !== true) return false;
  const stored = await chrome.storage.local.get({ allowedSereinOrigins: [] });
  return Array.isArray(stored.allowedSereinOrigins) && stored.allowedSereinOrigins.includes(canonical);
}

chrome.runtime.onConnect.addListener(pagePort => {
  if (pagePort.name !== PAGE_PORT) return;
  const senderUrl = pagePort.sender?.url;
  const origin = senderUrl ? canonicalHttpsOrigin(new URL(senderUrl).origin) : null;
  let nativePort = null;
  let pending = new Set();
  let closed = false;

  const failPage = reason => {
    if (closed) return;
    try { pagePort.postMessage({ type: 'error', reason }); } catch {}
    cleanup();
  };
  const cleanup = () => {
    if (closed) return;
    closed = true;
    for (const id of pending) {
      try { pagePort.postMessage({ type: 'response', id, ok: false, error: 'bridge_disconnected' }); } catch {}
    }
    pending.clear();
    try { nativePort?.disconnect(); } catch {}
    nativePort = null;
    try { pagePort.disconnect(); } catch {}
  };

  isAllowedOrigin(origin).then(allowed => {
    if (closed) return;
    if (!allowed) { failPage('site_origin_not_approved'); return; }
    try {
      nativePort = chrome.runtime.connectNative(NATIVE_HOST);
      nativePort.onMessage.addListener(message => {
        if (!message || message.version !== 1 || typeof message.id !== 'string' || !pending.has(message.id)) {
          failPage('invalid_native_response');
          return;
        }
        pending.delete(message.id);
        pagePort.postMessage({ type: 'response', ...message });
      });
      nativePort.onDisconnect.addListener(() => {
        const reason = chrome.runtime.lastError?.message ? 'native_host_unavailable' : 'native_host_disconnected';
        failPage(reason);
      });
      pagePort.postMessage({ type: 'ready', protocol: 1 });
    } catch {
      failPage('native_host_unavailable');
    }
  }).catch(() => failPage('site_origin_not_approved'));

  pagePort.onMessage.addListener(message => {
    if (closed || !nativePort || !message || message.type !== 'request'
      || typeof message.id !== 'string' || !/^[A-Za-z0-9_-]{12,64}$/.test(message.id)
      || !ALLOWED_METHODS.has(message.method) || pending.has(message.id)) return;
    if (pending.size >= MAX_PENDING) {
      pagePort.postMessage({ type: 'response', id: message.id, ok: false, error: 'bridge_capacity' });
      return;
    }
    const request = { version: 1, id: message.id, method: message.method };
    if (message.params !== undefined) request.params = message.params;
    pending.add(message.id);
    try { nativePort.postMessage(request); }
    catch { pending.delete(message.id); failPage('native_host_unavailable'); }
  });
  pagePort.onDisconnect.addListener(cleanup);
});
