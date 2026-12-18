const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const html = fs.readFileSync(path.join(root, 'frontend/web/index.html'), 'utf8');
const app = fs.readFileSync(path.join(root, 'frontend/web/app.js'), 'utf8');

test('chat favorite action is an accessible star toggle, not a more-options ellipsis', () => {
  assert.match(html, /id="chatMenu"[^>]*favorite-toggle[^>]*aria-label="Add to favorites"[^>]*aria-pressed="false"[^>]*disabled>☆<\/button>/);
  assert.doesNotMatch(html, /id="chatMenu"[^>]*>•••<\/button>/);
  assert.match(app, /button\.textContent\s*=\s*favorite\s*\?\s*'★'\s*:\s*'☆'/);
  assert.match(app, /button\.setAttribute\('aria-pressed',\s*String\(favorite\)\)/);
  assert.match(app, /button\.title\s*=\s*favorite\s*\?\s*'Remove from favorites'\s*:\s*'Add to favorites'/);
  assert.match(app, /contact\.favorite\s*=\s*!contact\.favorite;\s*syncFavoriteButton\(\);\s*saveContacts\(\)/);
  assert.match(app, /\$\('profileFavorite'\)\.textContent\s*=\s*contact\.favorite\s*\?/);
  assert.match(app, /\$\('profileFavorite'\)\.addEventListener\('click',\s*toggleSelectedFavorite\)/);
  assert.match(app, /disabled\s*=\s*!contact\s*\|\|\s*!!contact\.deleted\s*\|\|\s*!!contact\.historyOnly/);
});
