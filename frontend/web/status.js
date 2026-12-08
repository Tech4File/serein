(() => {
  'use strict';
  let savedFontScale = 'system';
  try { savedFontScale = localStorage.getItem('serein.font-scale.v1') || 'system'; } catch { /* use the system default */ }
  document.documentElement.dataset.fontScale = ['system', 'large', 'extra_large'].includes(savedFontScale) ? savedFontScale : 'system';
  let selectedApiBase = '';
  try { selectedApiBase = localStorage.getItem('serein.api-origin.v1') || ''; } catch { /* use the runtime default */ }
  const apiBase = String(selectedApiBase || window.SEREIN_CONFIG?.apiBase || location.origin).replace(/\/+$/, '');
  const healthLabels = {
    api: { ready: ['Operational', 'ok'], unavailable: ['Unavailable', 'bad'] },
    database: { ready: ['Connected', 'ok'], unavailable: ['Unavailable', 'bad'] },
    frontend: { available: ['Available', 'ok'], unavailable: ['Unavailable', 'bad'] },
    email_delivery: { configured: ['Configured', 'ok'], disabled: ['Not configured', 'warn'] },
  };
  function setPill(id, label, state = '') {
    const element = document.getElementById(id);
    element.textContent = label;
    element.className = `pill ${state}`;
  }
  function setHealthPill(id, value) {
    const mapping = healthLabels[id]?.[value] || ['Unknown', ''];
    setPill(id === 'email_delivery' ? 'email' : id, mapping[0], mapping[1]);
  }
  function safeCapability(value) {
    return typeof value === 'string' && /^[a-z0-9_ -]{1,64}$/i.test(value) ? value.toLowerCase() : '';
  }
  function apiRequestUrl(path) {
    const origin = new URL(apiBase, location.origin);
    const localHttp = origin.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname);
    if ((origin.protocol !== 'https:' && !localHttp) || origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash) {
      throw new Error('The selected API origin is invalid or insecure.');
    }
    return new URL(path, origin.origin);
  }
  function showCapabilityStatus(capabilities) {
    if (!capabilities || typeof capabilities !== 'object') {
      setPill('messaging', 'Unknown'); setPill('transfers', 'Unknown');
      setPill('calls', 'Unknown'); setPill('background', 'Unknown');
      return;
    }
    const e2ee = capabilities.e2ee || {}, transfers = capabilities.file_transfers || {}, calls = capabilities.calls || {};
    const messagingOn = capabilities.messaging_enabled === true && e2ee.message_delivery === 'enabled';
    setPill('messaging', messagingOn ? 'Enabled · not live-validated' : 'Unavailable', messagingOn ? 'warn' : 'bad');
    const transferState = safeCapability(transfers.server_chunk_store);
    setPill('transfers', transferState === 'source_implemented_unverified' ? 'Source present · unverified' : 'Unavailable', transferState === 'source_implemented_unverified' ? 'warn' : 'bad');
    const control = safeCapability(calls.control_plane);
    const transport = safeCapability(calls.quic_media_transport), signaling = safeCapability(calls.session_signaling);
    if (calls.mutual_media_readiness === 'not_verified') setPill('calls', 'Partial source · not end-to-end verified', 'warn');
    else if (transport === 'not_implemented' || signaling === 'not_implemented' || control === 'not_implemented') setPill('calls', 'Not implemented · QUIC/MOQT required', 'bad');
    else if (transport === 'source_implemented_unverified' && signaling === 'source_implemented_unverified') setPill('calls', 'Source present · unverified', 'warn');
    else setPill('calls', 'Unknown');
    setPill('background', 'Not configured', 'warn');
  }
  async function checkWebClient() {
    const paths = ['/status.html', '/app.js'];
    const responses = await Promise.all(paths.map(path => fetch(new URL(path, location.origin), {
      method: 'HEAD', cache: 'no-store', credentials: 'same-origin',
    })));
    return responses.every(response => response.ok);
  }
  async function readApiHealth() {
    const response = await fetch(apiRequestUrl('/healthz'), { cache: 'no-store', credentials: 'omit' });
    const data = await response.json();
    return { response, data };
  }
  async function readCapabilities() {
    const response = await fetch(apiRequestUrl('/api/v1/security/capabilities'), { cache: 'no-store', credentials: 'omit' });
    return response.ok ? response.json() : null;
  }
  async function refresh() {
    const summary = document.getElementById('summary');
    document.getElementById('overall').textContent = 'Checking API and Web client';
    summary.dataset.state = 'loading';
    const results = await Promise.allSettled([checkWebClient(), readApiHealth(), readCapabilities()]);
    const webAvailable = results[0].status === 'fulfilled' && results[0].value;
    setHealthPill('frontend', webAvailable ? 'available' : 'unavailable');

    let apiOperational = false;
    let databaseReady = false;
    if (results[1].status === 'fulfilled') {
      const { data } = results[1].value;
      const components = data.components || {};
      apiOperational = components.api === 'ready';
      databaseReady = components.database === 'ready';
      setHealthPill('api', apiOperational ? 'ready' : 'unavailable');
      setHealthPill('database', components.database);
      setHealthPill('email_delivery', components.email_delivery);
    } else {
      setHealthPill('api', 'unavailable');
      setHealthPill('database', '');
      setHealthPill('email_delivery', '');
    }
    showCapabilityStatus(results[2].status === 'fulfilled' ? results[2].value : null);

    const ready = apiOperational && databaseReady && webAvailable;
    summary.dataset.state = ready ? 'ready' : 'degraded';
    document.getElementById('overall').textContent = ready
      ? 'API and Web client are operational'
      : 'API or Web client needs attention';
    const checkedAt = new Date().toLocaleTimeString();
    document.getElementById('checkedAt').textContent = `API, database, and Web client checked ${checkedAt}. Their health is reported separately; feature rows report implementation status.`;
  }
  document.getElementById('refresh').addEventListener('click', refresh);
  refresh();
})();
