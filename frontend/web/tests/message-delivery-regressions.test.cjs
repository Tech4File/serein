const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { appFunction } = require('./helpers/formatted-source.cjs');

const webRoot = path.resolve(__dirname, '..');
const app = fs.readFileSync(path.join(webRoot, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(webRoot, 'index.html'), 'utf8');

test('call deadline and history helpers load before the chat client', () => {
  const scripts = [...html.matchAll(/<script src="([^"]+)"/g)].map(match => match[1].split('?')[0]);
  const index = name => scripts.indexOf(name);
  for (const name of ['call-deadlines.js', 'call-control-consumer.js', 'call-handshake-coordinator.js',
    'call-session-control.js', 'web-call-transport.js', 'call-audio-session.js', 'history-sync.js', 'session-restore.js', 'app.js'])
    assert.notEqual(index(name), -1, `${name} is loaded`);
  assert.ok(index('call-deadlines.js') < index('call-control-consumer.js'));
  assert.ok(index('history-sync.js') < index('session-restore.js'));
  assert.ok(index('session-restore.js') < index('app.js'));
});

test('incoming delivery ACK waits for the authenticated server ACK endpoint', () => {
  const body = appFunction(app, 'acknowledgeMessage');
  assert.match(body, /await api\(`\/api\/v1\/messages\/\$\{encodeURIComponent\(id\)\}\/ack`/);
  assert.doesNotMatch(body, /socket\.send/);
});

test('history sync isolates per-message processing failures and keeps the retry cursor safe', () => {
  const history = appFunction(app, 'syncServerHistory');
  assert.match(history, /SereinHistorySync\.processPage\(items,\s*cursor/);
  assert.match(history, /if\s*\(result\.blocked\s*\|\|\s*!page\.has_more\)\s*break/);
});
