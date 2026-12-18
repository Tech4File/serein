const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const app = fs.readFileSync(path.join(root, 'frontend/web/app.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'frontend/web/index.html'), 'utf8');
const css = fs.readFileSync(path.join(root, 'frontend/web/experience.css'), 'utf8');

test('contact profile closes through the existing animated path when leaving its chat or opening another area', () => {
  assert.match(app, /if\s*\(state\.selected\?\.id\s*!==\s*contact\.id\s*&&\s*isContactProfileOpen\(\)\)\s*closeContactProfilePanel\(\{\s*restoreFocus:\s*false\s*\}\)/);
  assert.match(app, /function showSettings\(section\s*=\s*'profile'\)\s*\{\s*if\s*\(isContactProfileOpen\(\)\)\s*closeContactProfilePanel\(\{\s*restoreFocus:\s*false\s*\}\)/);
  assert.match(app, /function leaveConversation\(\)\s*\{\s*if\s*\(activeCallState\s*&&\s*callPreviewState\?\.callId\s*===\s*activeCallState\.callId\)\s*\{\s*toast\([\s\S]*?return;\s*\}\s*clearCallPreview\(\);\s*if\s*\(isContactProfileOpen\(\)\)\s*closeContactProfilePanel\(\{\s*restoreFocus:\s*false\s*\}\)/);
  assert.match(app, /const openContactDialog\s*=\s*\(\)\s*=>\s*\{\s*if\s*\(isContactProfileOpen\(\)\)\s*closeContactProfilePanel\(\{\s*restoreFocus:\s*false\s*\}\)/);
  assert.match(app, /requestsOpen'\)\.addEventListener\('click',\s*\(\)\s*=>\s*\{\s*if\s*\(isContactProfileOpen\(\)\)\s*closeContactProfilePanel\(\{\s*restoreFocus:\s*false\s*\}\)/);
  assert.match(app, /function closeContactProfilePanel\(\{\s*restoreFocus\s*=\s*true,\s*clear\s*=\s*true\s*\}\s*=\s*\{\}\)[\s\S]*?panel\.classList\.remove\('is-open'\)/);
  assert.match(css, /\.contact-profile-panel\.is-open \{ transform: translateX\(0\); visibility: visible/);
});

test('account sidebar reports relay online/reconnecting state instead of the ambiguous Account ready tagline', () => {
  assert.match(html, /id="accountPresence" class="account-presence-label">Connecting…/);
  assert.doesNotMatch(html, /Account ready/);
  assert.match(app, /accountOnline\s*=\s*!!state\.user\s*&&\s*active/);
  assert.match(app, /accountPresence\.textContent\s*=\s*accountOnline\s*\?\s*'Online'\s*:\s*state\.user\s*\?\s*'Reconnecting…'\s*:\s*'Offline'/);
  assert.match(css, /\.profile-meta \.account-presence-dot\.is-offline/);
});
