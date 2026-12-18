const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const app = read('frontend/web/app.js');
const backend = read('backend/src/main.rs');

test('parallel contact and request refresh triggers share one in-flight API call', () => {
  assert.match(app, /contactsRefreshPromise:\s*null/);
  assert.match(app, /contactRequestsRefreshPromise:\s*null/);
  assert.match(app, /async function refreshContacts\(\)\s*\{\s*if\s*\(state\.contactsRefreshPromise\)\s*return state\.contactsRefreshPromise;/);
  assert.match(app, /async function refreshContactRequests\(\)\s*\{\s*if\s*\(state\.contactRequestsRefreshPromise\)\s*return state\.contactRequestsRefreshPromise;/);
  assert.match(app, /refreshContacts\(\)\.catch\(\(\)\s*=>\s*\{\s*\}\);\s*\},\s*20000\)/);
  assert.match(app, /refreshContactRequests\(\)\.catch\(\(\)\s*=>\s*\{\s*\}\);[\s\S]{0,360}resendPendingMessages\(\)\.catch\(\(\)\s*=>\s*\{\s*\}\);\s*\}\s*\},\s*60000\)/);
});

test('deletion sync has one dedicated cadence, avoids the 15-second history poll and backs off after server/network failure', () => {
  const history = app.slice(app.indexOf('async function syncServerHistory()'), app.indexOf('async function syncExpiredNotices('));
  const deletions = app.slice(app.indexOf('async function syncMessageDeletions()'), app.indexOf('async function deleteSelectedMessages('));
  assert.doesNotMatch(history, /syncMessageDeletions\(\)/);
  assert.match(app, /setInterval\(\(\)\s*=>\s*\{\s*if\s*\(document\.visibilityState\s*===\s*'visible'\)\s*syncMessageDeletions\(\)\.catch\(error\s*=>\s*console\.warn\('Deletion sync will retry',\s*error\)\);\s*\},\s*60000\)/);
  assert.match(deletions, /Date\.now\(\)\s*<\s*state\.deletionSyncRetryAt/);
  assert.match(deletions, /state\.deletionSyncFailures\s*=\s*Math\.min\(8,\s*state\.deletionSyncFailures\s*\+\s*1\)/);
  assert.match(deletions, /Math\.min\(300000,\s*15000\s*\*\s*2\s*\*\*\s*\(state\.deletionSyncFailures\s*-\s*1\)\)/);
  assert.match(deletions, /error\.retryAfterSeconds/);
});

test('durable history HTTP polling is fallback-only while WebSocket is down; expiry notices poll once a minute', () => {
  assert.match(app, /if\s*\(state\.socket\?\.readyState\s*!==\s*WebSocket\.OPEN\)\s*syncServerHistory\(\)\.catch\(\(\)\s*=>\s*\{\s*\}\)/);
  assert.match(app, /syncExpiredNotices\(state\.selected\?\.id\)\.catch\(\(\)\s*=>\s*\{\s*\}\);\s*\},\s*60000\)/);
  assert.doesNotMatch(app, /state\.socket\?\.readyState\s*===\s*WebSocket\.OPEN\)\s*syncServerHistory/);
});

test('receipt-only changes update the visible status label without rebuilding GIF/media message rows', () => {
  const refresh = app.slice(app.indexOf('async function refreshOutgoingReceipts('), app.indexOf('async function processPacket('));
  const updater = app.slice(app.indexOf('function updateOutgoingReceiptMeta('), app.indexOf('async function refreshOutgoingReceipts('));
  assert.match(refresh, /updateOutgoingReceiptMeta\(item\)/);
  assert.doesNotMatch(refresh, /renderSelectedConversation\(/);
  assert.match(updater, /querySelector\('\.bubble-meta'\)/);
  assert.match(updater, /meta\.textContent\s*=\s*`\$\{item\.time\} · \$\{stateText\}`/);
});

test('full timeline rerenders preserve the first visible message anchor instead of applying total scroll-height growth', () => {
  const render = app.slice(app.indexOf('function renderSelectedConversation('), app.indexOf('async function handleBackupDialogSubmit('));
  assert.match(render, /anchor\s*=\s*\[\.\.\.list\.querySelectorAll\('\.message-row\[data-message-id\]'\)\]\.find\(row\s*=>\s*row\.getBoundingClientRect\(\)\.bottom\s*>\s*listRect\.top\)/);
  assert.match(render, /anchorOffset\s*=\s*anchor\s*\?\s*anchor\.getBoundingClientRect\(\)\.top\s*-\s*listRect\.top\s*:\s*0/);
  assert.match(render, /replacement\.getBoundingClientRect\(\)\.top\s*-\s*list\.getBoundingClientRect\(\)\.top\s*-\s*anchorOffset/);
  assert.doesNotMatch(render, /oldHeight|Math\.max\(0,\s*list\.scrollHeight\s*-\s*oldHeight\)/);
});

test('deletion-sync 503 logs useful SQL diagnostics server-side and preserves a generic client response', () => {
  const handler = backend.slice(backend.indexOf('async fn list_message_deletions('), backend.indexOf('async fn list_messages('));
  assert.match(handler, /warn!\(error=%error,"message deletion sync query failed"\)/);
  assert.match(handler, /api_error\(StatusCode::SERVICE_UNAVAILABLE,"message deletion sync unavailable"\)/);
  const warning = handler.slice(handler.indexOf('warn!'), handler.indexOf('return api_error(StatusCode::SERVICE_UNAVAILABLE'));
  assert.doesNotMatch(warning, /ctx\.user_id|after|query\.after_id/);
});
