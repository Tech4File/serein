const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const app = read('frontend/web/app.js');
const backend = read('backend/src/main.rs');

test('parallel contact and request refresh triggers share one in-flight API call', () => {
  assert.match(app, /contactsRefreshPromise:null/);
  assert.match(app, /contactRequestsRefreshPromise:null/);
  assert.match(app, /async function refreshContacts\(\)\{\s*if\(state\.contactsRefreshPromise\)return state\.contactsRefreshPromise;/);
  assert.match(app, /async function refreshContactRequests\(\)\{\s*if\(state\.contactRequestsRefreshPromise\)return state\.contactRequestsRefreshPromise;/);
  assert.match(app, /refreshContacts\(\)\.catch\(\(\)=>\{\}\);\},20000\)/);
  assert.match(app, /refreshContactRequests\(\)\.catch\(\(\)=>\{\}\);[\s\S]{0,300}resendPendingMessages\(\)\.catch\(\(\)=>\{\}\);\}\},60000\)/);
});

test('deletion sync has one dedicated cadence, avoids the 15-second history poll and backs off after server/network failure', () => {
  const history = app.slice(app.indexOf('async function syncServerHistory()'), app.indexOf('async function syncExpiredNotices('));
  const deletions = app.slice(app.indexOf('async function syncMessageDeletions()'), app.indexOf('async function deleteSelectedMessages('));
  assert.doesNotMatch(history, /syncMessageDeletions\(\)/);
  assert.match(app, /setInterval\(\(\)=>\{if\(document\.visibilityState==='visible'\)syncMessageDeletions\(\)\.catch\(error=>console\.warn\('Deletion sync will retry',error\)\);\},60000\)/);
  assert.match(deletions, /Date\.now\(\)<state\.deletionSyncRetryAt/);
  assert.match(deletions, /state\.deletionSyncFailures=Math\.min\(8,state\.deletionSyncFailures\+1\)/);
  assert.match(deletions, /Math\.min\(300000,15000\*2\*\*\(state\.deletionSyncFailures-1\)\)/);
  assert.match(deletions, /error\.retryAfterSeconds/);
});

test('durable history HTTP polling is fallback-only while WebSocket is down; expiry notices poll once a minute', () => {
  assert.match(app, /if\(state\.socket\?\.readyState!==WebSocket\.OPEN\)syncServerHistory\(\)\.catch\(\(\)=>\{\}\)/);
  assert.match(app, /syncExpiredNotices\(state\.selected\?\.id\)\.catch\(\(\)=>\{\}\);\},60000\)/);
  assert.doesNotMatch(app, /state\.socket\?\.readyState===WebSocket\.OPEN\)syncServerHistory/);
});

test('receipt-only changes update the visible status label without rebuilding GIF/media message rows', () => {
  const refresh = app.slice(app.indexOf('async function refreshOutgoingReceipts('), app.indexOf('async function processPacket('));
  const updater = app.slice(app.indexOf('function updateOutgoingReceiptMeta('), app.indexOf('async function refreshOutgoingReceipts('));
  assert.match(refresh, /updateOutgoingReceiptMeta\(item\)/);
  assert.doesNotMatch(refresh, /renderSelectedConversation\(/);
  assert.match(updater, /querySelector\('\.bubble-meta'\)/);
  assert.match(updater, /meta\.textContent=`\$\{item\.time\} · \$\{stateText\}`/);
});

test('full timeline rerenders preserve the first visible message anchor instead of applying total scroll-height growth', () => {
  const render = app.slice(app.indexOf('function renderSelectedConversation('), app.indexOf('async function handleBackupDialogSubmit('));
  assert.match(render, /anchor=\[\.\.\.list\.querySelectorAll\('\.message-row\[data-message-id\]'\)\]\.find\(row=>row\.getBoundingClientRect\(\)\.bottom>listRect\.top\)/);
  assert.match(render, /anchorOffset=anchor\?anchor\.getBoundingClientRect\(\)\.top-listRect\.top:0/);
  assert.match(render, /replacement\.getBoundingClientRect\(\)\.top-list\.getBoundingClientRect\(\)\.top-anchorOffset/);
  assert.doesNotMatch(render, /oldHeight|Math\.max\(0,list\.scrollHeight-oldHeight\)/);
});

test('deletion-sync 503 logs sanitized SQLx cause server-side and preserves generic client response', () => {
  const handler = backend.slice(backend.indexOf('async fn list_message_deletions('), backend.indexOf('async fn list_messages('));
  assert.match(handler, /warn!\(error=%error,"message deletion sync query failed"\)/);
  assert.match(handler, /api_error\(StatusCode::SERVICE_UNAVAILABLE,"message deletion sync unavailable"\)/);
  const warning = handler.slice(handler.indexOf('warn!'), handler.indexOf('return api_error(StatusCode::SERVICE_UNAVAILABLE', handler.indexOf('warn!')));
  assert.match(warning, /warn!\(error=%error,"message deletion sync query failed"\)/);
  assert.doesNotMatch(warning, /ctx\.user_id|after|query\.after_id/);
});
