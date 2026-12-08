const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const html = fs.readFileSync(path.join(__dirname, '../status.html'), 'utf8');
const script = fs.readFileSync(path.join(__dirname, '../status.js'), 'utf8');

const ids = ['summary','overall','checkedAt','api','database','frontend','email','messaging','transfers','calls','background','refresh'];
function runStatus(fetchImpl, apiBase = 'https://api.testing', selectedApiBase = '') {
  const elements = new Map(ids.map(id => [id, { textContent: '', className: '', dataset: {}, addEventListener() {} }]));
  const context = {
    document: { documentElement: { dataset: {} }, getElementById: id => elements.get(id) },
    localStorage: { getItem: key => key === 'serein.api-origin.v1' ? selectedApiBase : 'system' },
    window: { SEREIN_CONFIG: { apiBase } },
    location: { origin: 'https://web.testing' },
    fetch: fetchImpl, Date, Promise, URL, console,
  };
  vm.runInNewContext(script, context, { filename: 'status.js' });
  return elements;
}
function response(data, ok = true) { return { ok, json: async () => data }; }
async function settle() { await new Promise(resolve => setImmediate(resolve)); }

const healthyApi = { status: 'ready', components: { api: 'ready', database: 'ready', frontend: 'unavailable', email_delivery: 'disabled' } };
const capabilities = { messaging_enabled: true, e2ee: { message_delivery: 'enabled' }, file_transfers: { server_chunk_store: 'source_implemented_unverified' }, calls: { control_plane: 'source_implemented_unverified', quic_media_transport: 'source_implemented_unverified', session_signaling: 'source_implemented_unverified', mutual_media_readiness: 'not_verified' } };

test('status page reports API, database, and Web client health separately from feature status', () => {
  for (const id of ids) assert.match(html, new RegExp(`id=["']${id}["']`));
  assert.match(html, /LIVE SERVICE HEALTH/);
  assert.match(html, /The browser checks that the status page and app script are served by this Web origin/);
  assert.match(html, /FEATURE IMPLEMENTATION STATUS · NOT LIVE QA/);
  assert.match(html, /Some QUIC\/MOQT and client setup components exist in source, but no live cross-client call or mutual media readiness has been verified; call initiation remains unavailable/);
  assert.match(html, /Remote push delivery is not configured/);
  assert.match(html, /<script src="\/config\.js"><\/script>/);
  assert.match(script, /calls\.mutual_media_readiness === 'not_verified'/);
  assert.match(script, /Partial source · not end-to-end verified/);
});

test('status page checks the configured API origin and the Web origin independently', async () => {
  const paths = [];
  const elements = runStatus(async (input, options = {}) => {
    const url = String(input); paths.push(`${options.method || 'GET'} ${url}`);
    if (url === 'https://api.testing/healthz') return response(healthyApi);
    if (url === 'https://api.testing/api/v1/security/capabilities') return response(capabilities);
    if (url === 'https://web.testing/status.html' || url === 'https://web.testing/app.js') return response(null);
    throw new Error(`Unexpected request ${url}`);
  }, 'https://runtime-api.testing', 'https://api.testing');
  await settle();
  assert.deepEqual(paths.sort(), [
    'GET https://api.testing/api/v1/security/capabilities',
    'GET https://api.testing/healthz',
    'HEAD https://web.testing/app.js',
    'HEAD https://web.testing/status.html',
  ]);
  assert.equal(elements.get('overall').textContent, 'API and Web client are operational');
  assert.equal(elements.get('api').textContent, 'Operational');
  assert.equal(elements.get('database').textContent, 'Connected');
  assert.equal(elements.get('frontend').textContent, 'Available');
  assert.equal(elements.get('messaging').textContent, 'Enabled · not live-validated');
  assert.equal(elements.get('transfers').textContent, 'Source present · unverified');
  assert.equal(elements.get('calls').textContent, 'Partial source · not end-to-end verified');
  assert.equal(elements.get('background').textContent, 'Not configured');
});

test('status remains useful when the API or the Web client independently fails', async t => {
  await t.test('API failure does not hide a healthy Web client', async () => {
    const elements = runStatus(async input => {
      const url = String(input);
      if (url.startsWith('https://api.testing/')) throw new Error('API offline');
      return response(null);
    });
    await settle();
    assert.equal(elements.get('api').textContent, 'Unavailable');
    assert.equal(elements.get('frontend').textContent, 'Available');
    assert.equal(elements.get('overall').textContent, 'API or Web client needs attention');
    assert.equal(elements.get('calls').textContent, 'Unknown');
  });
  await t.test('Web failure does not hide a healthy API or database degradation', async () => {
    const elements = runStatus(async input => {
      const url = String(input);
      if (url === 'https://api.testing/healthz') return response({ status: 'degraded', components: { api: 'ready', database: 'unavailable', email_delivery: 'disabled' } }, false);
      if (url === 'https://api.testing/api/v1/security/capabilities') return response(capabilities);
      throw new Error('Web static client offline');
    });
    await settle();
    assert.equal(elements.get('api').textContent, 'Operational');
    assert.equal(elements.get('database').textContent, 'Unavailable');
    assert.equal(elements.get('frontend').textContent, 'Unavailable');
    assert.equal(elements.get('overall').textContent, 'API or Web client needs attention');
  });
});

test('status fails closed for feature details when the capability endpoint cannot be reached', async () => {
  const elements = runStatus(async input => {
    const url = String(input);
    if (url === 'https://api.testing/healthz') return response(healthyApi);
    if (url === 'https://api.testing/api/v1/security/capabilities') throw new Error('offline');
    return response(null);
  });
  await settle();
  assert.equal(elements.get('overall').textContent, 'API and Web client are operational');
  assert.equal(elements.get('messaging').textContent, 'Unknown');
  assert.equal(elements.get('calls').textContent, 'Unknown');
  assert.equal(elements.get('background').textContent, 'Unknown');
});
