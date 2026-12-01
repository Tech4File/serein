const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const app = fs.readFileSync(path.join(root, 'frontend/web/app.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'frontend/web/index.html'), 'utf8');
const css = fs.readFileSync(path.join(root, 'frontend/web/experience.css'), 'utf8');

test('opening a chat focuses the enabled composer without stealing focus from dialogs or profiles', () => {
  assert.match(app, /function focusComposerIfAvailable\(\)\{if\(!state\.selected\|\|el\.messageInput\.disabled\|\|\$\('conversation'\)\.classList\.contains\('hidden'\)\|\|isContactProfileOpen\(\)\|\|document\.querySelector\('dialog\[open\]'\)\)return;el\.messageInput\.focus\(\{preventScroll:true\}\);\}/);
  const openContact = app.slice(app.indexOf('async function openContact('), app.indexOf('async function sendMessage('));
  assert.match(openContact, /el\.messageInput\.value=state\.drafts\[contact\.id\]\|\|'';updateComposerCounter\(\);setConnected\(\);focusComposerIfAvailable\(\)/);
});

test('clicking non-interactive desktop chat canvas restores composer focus but leaves touch and controls alone', () => {
  assert.match(app, /\$\('conversation'\)\.addEventListener\('click',event=>\{if\(event\.detail===0\|\|matchMedia\('\(pointer: coarse\)'\)\.matches\|\|!\(event\.target instanceof Element\)\|\|window\.getSelection\(\)\?\.toString\(\)\)return;if\(event\.target\.closest\('button,a,input,textarea,select,\[contenteditable="true"\],\[tabindex\],\[role="dialog"\],dialog,\.contact-profile-panel'\)\|\|state\.selectedMessages\.size\)return;focusComposerIfAvailable\(\);\}\)/);
  assert.match(app, /tabs\[\(index\+\(event\.key==='ArrowRight'\?1:tabs\.length-1\)\)%tabs\.length\];setMediaLibraryTab\(next\.dataset\.libraryTab\);next\.focus\(\)/);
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
