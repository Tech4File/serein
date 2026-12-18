const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const app = read('frontend/web/app.js');
const backend = read('backend/src/main.rs');
const html = read('frontend/web/index.html');
const css = read('frontend/web/experience.css');

test('device enrollment waits for the shared ratchet core and never publishes a temporary v2 downgrade', () => {
  const enroll = app.slice(app.indexOf('async function ensureDeviceKeyEnrollment()'), app.indexOf('async function deriveCandidateConversationKeys('));
  assert.match(enroll, /await window\.SereinCore\.ready/);
  assert.match(enroll, /if\s*\(!coreReady\s*\|\|\s*!window\.SereinCore\.wasmActive\)\s*throw/);
  assert.match(enroll, /ratchet_version:\s*3/);
  assert.match(enroll, /Number\(reply\.ratchet_version\)\s*!==\s*3/);
  assert.match(backend, /old_ratchet\s*>\s*ratchet_version\s+as\s+i16/);
  assert.match(backend, /ratchet capability downgrade rejected/);
});

test('browser notices target incoming messages when the Serein tab is not active, without exposing message text', () => {
  const notify = app.slice(app.indexOf('function notifyIncomingMessage('), app.indexOf('function loadTheme('));
  assert.match(notify, /isConversationActivelyViewed\(contact\.id\)/);
  assert.match(notify, /new Notification\('New encrypted message'/);
  assert.match(notify, /body:\s*'A new message is waiting in Serein\.'/);
  assert.match(notify, /silent:\s*pageVisible\s*\|\|\s*!state\.settings\.notification_sound/);
  assert.match(notify, /notice\.onclick\s*=\s*\(\)\s*=>\s*\{\s*window\.focus\(\)/);
  // 0.5.100-dev: the panel no longer says Web Push is unconfigured — it now says exactly what a
  // browser can and cannot do, because a tab CAN be woken while its worker is alive.
  assert.match(html, /Call wake-ups on this tab/);
  assert.match(html, /never once it is closed/);
});

test('tab title tracks total unread messages and CHATS badge has an independent local toggle', () => {
  assert.match(html, /id="chatsUnreadBadge"[^>]*aria-live="polite"/);
  assert.match(html, /id="unreadBadgeToggle"[^>]*aria-pressed="true"/);
  assert.match(app, /function syncUnreadIndicators\(\)[\s\S]*?state\.contacts\.reduce/);
  assert.match(app, /document\.title\s*=\s*count\s*\?\s*`\$\{count\} new message\$\{count\s*===\s*1\s*\?\s*''\s*:\s*'s'\} · Serein`\s*:\s*'Serein'/);
  assert.match(app, /localStorage\.setItem\(UNREAD_BADGE_KEY,\s*String\(state\.unreadBadgeEnabled\)\)/);
  assert.match(app, /event\.key\s*===\s*UNREAD_BADGE_KEY/);
  assert.match(app, /syncUnreadIndicators\(\);\s*const list\s*=\s*el\.contactList/);
});

test('notification tone is stronger, smoothly enveloped, previewable, and audio is warmed by a gesture', () => {
  assert.match(app, /envelope\.gain\.exponentialRampToValueAtTime\(\.18/);
  assert.match(app, /\[\[660,\s*0,\s*\.24\],\s*\[880,\s*\.095,\s*\.27\]\]/);
  assert.match(html, /id="notificationSoundPreview"/);
  assert.match(app, /notificationSoundPreview'\)\.addEventListener\('click',\s*playIncomingTone/);
  assert.match(app, /document\.addEventListener\('pointerdown',[\s\S]*?state\.notificationAudioContext\.resume\(\)/);
});

test('emoji selection keeps the picker open; outside click and Escape close it with a short exit animation', () => {
  const insert = app.slice(app.indexOf('function insertComposerEmoji('), app.indexOf('function renderEmojiChoices('));
  assert.match(insert, /input\.setRangeText\(emoji/);
  assert.doesNotMatch(insert, /setEmojiPickerOpen\(false\)/);
  assert.match(app, /picker\.classList\.add\('is-closing'\)/);
  assert.match(app, /pickerCloseTimer\s*=\s*setTimeout\(\(\)\s*=>\s*\{\s*picker\.hidden\s*=\s*true/);
  assert.match(app, /if\s*\(event\.key\s*===\s*'Escape'\s*&&\s*!\$\('emojiPicker'\)\.hidden\)/);
  assert.match(app, /picker\.contains\(event\.target\)/);
  assert.match(css, /\.emoji-picker\.is-closing[^}]*animation: picker-close-center 135ms/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\) \{ \.emoji-picker\.is-closing \{ animation: none/);
});
