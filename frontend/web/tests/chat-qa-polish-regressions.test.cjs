const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const app = read('frontend/web/app.js');
const css = read('frontend/web/experience.css');
const backend = read('backend/src/main.rs');

test('image and GIF bubbles use intrinsic preview width and cap only media messages', () => {
  assert.match(app, /if\(mediaPreview\)\{bubble\.classList\.add\('bubble-media'\);bubble\.append\(mediaPreview\);\}/);
  const mediaRules = css.slice(css.indexOf('/* Final media/picker sizing:'));
  assert.match(mediaRules, /\.message-row > \.bubble\.bubble-media \{ width: fit-content; max-width: min\(76%, 390px\); \}/);
  assert.match(mediaRules, /\.chat-media-preview \{ width: fit-content; max-width: min\(100%, 360px\)/);
  assert.match(mediaRules, /\.chat-media-content, \.chat-gif-frame \{ width: auto; height: auto; max-width: 100%; \}/);
  assert.match(mediaRules, /@media \(max-width: 680px\)[\s\S]*?\.message-row > \.bubble\.bubble-media \{ max-width: min\(86%, 344px\); \}/);
});

test('Emoji and GIF picker has one vertical results scroller and horizontally scrollable category chips', () => {
  const pickerRules = css.slice(css.indexOf('/* Final media/picker sizing:'));
  assert.match(pickerRules, /\.emoji-panel, \.gif-panel \{[\s\S]*?overflow: hidden;/);
  assert.match(pickerRules, /\.emoji-categories, \.gif-categories \{[\s\S]*?overflow-x: auto;\s*overflow-y: hidden;/);
  assert.match(pickerRules, /\.emoji-grid, \.gif-results \{[\s\S]*?overflow-x: hidden;\s*overflow-y: auto;/);
  assert.match(pickerRules, /\.emoji-picker \{ height: min\(52dvh, 520px, calc\(100dvh - 230px\)\); \}/);
});

test('visible-chat receipt polling is five seconds and coalesces overlapping requests per conversation', () => {
  assert.match(app, /receiptRefreshes:new Set\(\)/);
  const refresh = app.slice(app.indexOf('async function refreshOutgoingReceipts('), app.indexOf('function ', app.indexOf('async function refreshOutgoingReceipts(') + 20));
  assert.match(refresh, /state\.receiptRefreshes\.has\(contactId\)/);
  assert.match(refresh, /state\.receiptRefreshes\.add\(contactId\)/);
  assert.match(refresh, /finally\s*\{\s*state\.receiptRefreshes\.delete\(contactId\);\s*\}/);
  assert.match(app, /refreshOutgoingReceipts\(state\.selected\.id\)\.catch\(\(\)=>\{\}\);\},5000\)/);
});

test('5xx diagnostics log method, status, and a UUID-redacted path without query strings or request data', () => {
  const diagnostics = backend.slice(backend.indexOf('fn safe_route_path('), backend.indexOf('fn api_error('));
  assert.match(diagnostics, /Uuid::parse_str\(segment\)\.is_ok\(\)/);
  assert.match(diagnostics, /request\.uri\(\)\.path\(\)/);
  assert.match(diagnostics, /warn!\(method=%method, path=%path, status=%status\.as_u16\(\)/);
  assert.doesNotMatch(diagnostics, /request\.uri\(\)\.query|request\.body\(|headers\(/);
  assert.match(backend, /middleware::from_fn\(log_server_error_responses\)/);
});
