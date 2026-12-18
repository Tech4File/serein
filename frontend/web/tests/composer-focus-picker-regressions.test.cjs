const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const app = fs.readFileSync(path.join(root, 'frontend/web/app.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'frontend/web/index.html'), 'utf8');
const css = fs.readFileSync(path.join(root, 'frontend/web/experience.css'), 'utf8');

test('opening a chat focuses the enabled composer without stealing focus from dialogs or profiles', () => {
  assert.match(app, /function focusComposerIfAvailable\(\)\s*\{\s*if\s*\(!state\.selected\s*\|\|\s*el\.messageInput\.disabled\s*\|\|\s*\$\('conversation'\)\.classList\.contains\('hidden'\)\s*\|\|\s*isContactProfileOpen\(\)\s*\|\|\s*document\.querySelector\('dialog\[open\]'\)\)\s*return;\s*el\.messageInput\.focus\(\{\s*preventScroll:\s*true\s*\}\);\s*\}/);
  const openContact = app.slice(app.indexOf('async function openContact('), app.indexOf('async function sendMessage('));
  assert.match(openContact, /el\.messageInput\.value\s*=\s*state\.drafts\[contact\.id\]\s*\|\|\s*'';\s*updateComposerCounter\(\);\s*setConnected\(\);\s*focusComposerIfAvailable\(\)/);
});

test('clicking non-interactive desktop chat canvas restores composer focus but leaves touch and controls alone', () => {
  assert.match(app, /\$\('conversation'\)\.addEventListener\('click',\s*event\s*=>\s*\{\s*if\s*\(event\.detail\s*===\s*0\s*\|\|\s*matchMedia\('\(pointer: coarse\)'\)\.matches\s*\|\|\s*!\(event\.target instanceof Element\)\s*\|\|\s*window\.getSelection\(\)\?\.toString\(\)\)\s*return;\s*if\s*\(event\.target\.closest\('button,a,input,textarea,select,\[contenteditable="true"\],\[tabindex\],\[role="dialog"\],dialog,\.contact-profile-panel'\)\s*\|\|\s*state\.selectedMessages\.size\)\s*return;\s*focusComposerIfAvailable\(\);\s*\}\)/);
  assert.match(app, /tabs\[\(index\s*\+\s*\(event\.key\s*===\s*'ArrowRight'\s*\?\s*1\s*:\s*tabs\.length\s*-\s*1\)\)\s*%\s*tabs\.length\];\s*setMediaLibraryTab\(next\.dataset\.libraryTab\);\s*next\.focus\(\)/);
});

test('GIF privacy disclosure is concise and retains provider, request metadata and encryption details', () => {
  const note = html.match(/<p class="gif-provider-note">([^<]+)<\/p>/)?.[1] || '';
  assert.match(note, /nekos\.best/);
  assert.match(note, /searches and request metadata/i);
  assert.match(note, /encrypted by Serein before sending/i);
  assert.ok(note.length < 150, `expected concise disclosure, got ${note.length} characters`);
});

test('picker keeps composer-relative desktop placement and results height, with three desktop and two mobile GIF columns', () => {
  assert.match(css, /@media \(min-width: 681px\) \{\s*\.emoji-picker \{[^}]*bottom: calc\(108px \+ env\(safe-area-inset-bottom\)\);[^}]*max-height: min\(52dvh, 520px, calc\(100dvh - 230px\)\)/);
  assert.match(css, /@media \(min-width: 681px\) \{\s*\.emoji-picker \{ height: min\(52dvh, 520px, calc\(100dvh - 230px\)\); \}\s*\}/);
  assert.match(css, /\.gif-results \{\s*display: grid; grid-template-columns: repeat\(3, minmax\(0, 1fr\)\)/);
  const mobilePicker = css.slice(css.indexOf('@media (max-width: 680px)'), css.indexOf('@media (max-width: 430px)'));
  assert.match(mobilePicker, /\.gif-results \{ grid-template-columns: repeat\(2, minmax\(0, 1fr\)\)/);
  assert.doesNotMatch(css.slice(css.indexOf('@media (min-width: 681px)', css.indexOf('Keep desktop reactions attached')), css.indexOf('@keyframes picker-rise-from-composer')), /top:\s*50%/);
});
