'use strict';

const NATIVE_HOST = 'com.serein.call_companion';
const PROBE_TIMEOUT_MS = 5000;
const enableButton = document.getElementById('enable');
const probeButton = document.getElementById('probe');
const status = document.getElementById('status');
const siteCopy = document.getElementById('site-copy');
const api = globalThis.browser || globalThis.chrome;
const runtime = api?.runtime;

function show(message) { status.textContent = message; }

// Show this build's own extension ID. It is derived from the committed manifest key, so it is
// the same on every machine — but only if the browser actually loaded that manifest. Printing
// the live ID here means an operator comparing it with `--extension-id` can see immediately
// whether the native host was registered for the extension that is installed.
(function showExtensionIdentity() {
  const target = document.getElementById('extensionId');
  if (!target) return;
  try {
    const id = runtime?.id;
    target.textContent = typeof id === 'string' && id ? id : '(unavailable)';
  } catch { target.textContent = '(unavailable)'; }
})();


function invoke(target, method, ...args) {
  const fn = target?.[method];
  if (typeof fn !== 'function') return Promise.reject(new Error('extension_api_unavailable'));
  if (globalThis.browser) return Promise.resolve(fn.apply(target, args));
  return new Promise((resolve, reject) => {
    fn.call(target, ...args, result => {
      const error = runtime?.lastError;
      if (error) reject(new Error(error.message));
      else resolve(result);
    });
  });
}

function originFromTabUrl(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password) return null;
    return url.origin;
  } catch { return null; }
}

async function enableCurrentSite() {
  enableButton.disabled = true;
  show('Checking the active tab and requesting access to its exact HTTPS origin…');
  try {
    const tabs = await invoke(api.tabs, 'query', { active: true, currentWindow: true });
    const tab = tabs?.[0];
    const origin = originFromTabUrl(tab?.url);
    if (!origin || !Number.isInteger(tab?.id)) {
      show('Open Serein on an HTTPS site in this tab first. Browser-internal and non-HTTPS pages are refused.');
      return;
    }
    const granted = await invoke(api.permissions, 'request', { origins: [`${origin}/*`] });
    if (granted !== true) {
      show('Site access was not granted. No site scripts or network fallback were enabled.');
      return;
    }
    const saved = await invoke(api.storage.local, 'get', { allowedSereinOrigins: [] });
    const origins = Array.isArray(saved?.allowedSereinOrigins) ? saved.allowedSereinOrigins : [];
    if (!origins.includes(origin)) origins.push(origin);
    await invoke(api.storage.local, 'set', { allowedSereinOrigins: origins.slice(-32) });
    try {
      await invoke(api.scripting, 'registerContentScripts', [{
        id: `serein-call-bridge-${btoa(origin).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40)}`,
        matches: [`${origin}/*`],
        js: ['content.js'],
        runAt: 'document_start',
        persistAcrossSessions: true,
      }]);
    } catch (error) {
      if (!/duplicate/i.test(String(error?.message || ''))) throw error;
    }
    await invoke(api.scripting, 'executeScript', { target: { tabId: tab.id }, files: ['content.js'] });
    show(`Scoped local bridge enabled for ${origin}. This only connects the UI bridge; it does not place a call.`);
  } catch {
    show('Could not enable the bridge. Check the extension permission prompt and reload the Serein tab.');
  } finally { enableButton.disabled = false; }
}

function probeNativeHost() {
  if (!runtime?.connectNative) {
    show('This browser does not expose Native Messaging. No network fallback is available.');
    return;
  }
  probeButton.disabled = true;
  show('Checking the installed local companion…');
  let port;
  let settled = false;
  const finish = message => {
    if (settled) return;
    settled = true;
    clearTimeout(timeout);
    try { port?.disconnect(); } catch {}
    probeButton.disabled = false;
    show(message);
  };
  const timeout = setTimeout(() => finish('No native host response. Calls remain unavailable.'), PROBE_TIMEOUT_MS);
  try {
    port = runtime.connectNative(NATIVE_HOST);
    port.onMessage.addListener(message => {
      if (message?.version !== 1 || message?.id !== 'popup-probe' || message?.ok !== true) {
        finish('The native host returned an invalid response. Calls remain unavailable.');
        return;
      }
      const ready = message?.result?.call_transport_ready === true;
      finish(ready
        ? 'Authenticated QUIC/MOQT session exists. This does not mean a call or media is ready.'
        : 'Native host framing works; each approved HTTPS page opens its own authenticated QUIC/MOQT session. The popup probe itself does not place a call or test media.');
    });
    port.onDisconnect.addListener(() => {
      const error = runtime.lastError?.message;
      if (!settled) finish(error ? `Native host unavailable: ${error}` : 'Native host disconnected.');
    });
    port.postMessage({ version: 1, id: 'popup-probe', method: 'hello' });
  } catch { finish('Could not start the native host. Calls remain unavailable.'); }
}

async function showCurrentSite() {
  try {
    const tabs = await invoke(api.tabs, 'query', { active: true, currentWindow: true });
    const origin = originFromTabUrl(tabs?.[0]?.url);
    siteCopy.textContent = origin
      ? `Current site: ${origin}. Access is requested for this exact HTTPS origin only.`
      : 'Open Serein on an HTTPS site to request a bridge for that exact origin.';
  } catch {}
}

enableButton.addEventListener('click', enableCurrentSite);
probeButton.addEventListener('click', probeNativeHost);
showCurrentSite();
