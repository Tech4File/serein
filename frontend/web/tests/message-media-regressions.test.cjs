const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const app = read('frontend/web/app.js');
const html = read('frontend/web/index.html');
const css = read('frontend/web/experience.css');
const workspaceCss = read('frontend/web/workspace.css');
const playback = require('../media-playback.js');

test('GIF duration parser uses frame delays and safely falls back for malformed input', () => {
  const oneFrameGif = Buffer.from([
    0x47,0x49,0x46,0x38,0x39,0x61, 1,0, 1,0, 0,0,0,
    0x21,0xf9,0x04,0x00,0x32,0x00,0x00,0x00,
    0x2c,0,0,0,0,1,0,1,0,0, 0x02,0x02,0x44,0x01,0x00, 0x3b,
  ]);
  assert.equal(playback.gifDurationMs(oneFrameGif), 500);
  assert.equal(playback.gifDurationMs(Buffer.from('not a gif')), 1000);
});

test('chat GIFs preload in view, autoplay twice, stop, and open media details on tap', () => {
  assert.match(app, /function queueChatAttachmentPreview/);
  assert.match(app, /IntersectionObserver\(entries\s*=>/);
  assert.match(app, /attachTwoPassPlayback\(\{\s*image:\s*media,\s*canvas,\s*sourceUrl:\s*cached\.url,\s*durationMs,\s*onComplete:\s*\(\)\s*=>\s*state\.completedGifAutoplay\.add\(item\.id\)\s*\}\)/);
  assert.match(app, /item\.attachment\?\.size\s*>\s*8\s*\*\s*1024\s*\*\s*1024/);
  assert.match(playback.attachTwoPassPlayback.toString(), /durationMs \* 2/);
  assert.doesNotMatch(playback.attachTwoPassPlayback.toString(), /addEventListener\('click'/);
  assert.match(app, /if\s*\(gif\)\s*\{\s*preview\.addEventListener\('click',\s*\(\)\s*=>\s*openAttachmentItem\(item\)\)/);
  assert.match(app, /plays twice automatically; tap to open its details/);
  assert.match(html, /media-playback\.js\?v=/);
  assert.match(app, /Stored in browser-managed data; filesystem path unavailable/);
  assert.match(app, /if\s*\(!gif\)\s*\{\s*const card/);
});

test('chat bubbles hug message content, wrap at their existing max width, and completed GIF source images stay hidden', () => {
  assert.match(css, /\.message-row > \.bubble\s*\{[^}]*width:\s*fit-content;[^}]*min-width:\s*0/s);
  assert.match(css, /\.bubble \.attachment-card\s*\{[^}]*width:\s*fit-content;[^}]*min-width:\s*0;[^}]*max-width:\s*100%/s);
  assert.match(workspaceCss, /\.bubble\s*\{[^}]*max-width:\s*min\(76%,\s*610px\)/s);
  assert.match(css, /\.chat-media-content\[hidden\]\s*\{\s*display:\s*none\s*!important/);
});

test('attachment captions render with the file/media in one chat bubble and older filename labels are not shown as captions', () => {
  assert.match(app, /function attachmentCaption\(item\)/);
  assert.match(app, /caption\s*===\s*`📎 \$\{item\.attachment\.filename\}`\s*\?\s*''\s*:\s*caption/);
  assert.match(app, /captionNode\.className\s*=\s*'attachment-caption'/);
  assert.match(app, /if\s*\(!gif\)\s*\{\s*const card\s*=\s*document\.createElement\('div'\);\s*card\.className\s*=\s*'attachment-card'/);
  assert.match(app, /bubble\.append\(card\);\s*\}\s*const caption\s*=\s*attachmentCaption\(item\)/);
  assert.match(css, /\.attachment-caption\s*\{[^}]*white-space:\s*pre-wrap/);
});

test('attachment modal removes hidden utility classes before displaying decrypted image, video, audio, or document', () => {
  const clear = app.slice(app.indexOf('function clearAttachmentPreview()'), app.indexOf('async function openEncryptedAttachment('));
  assert.match(clear, /node\.classList\.add\('hidden'\)/);
  assert.match(clear, /node\.classList\.remove\('hidden'\)/);
  assert.match(clear, /video\.autoplay\s*=\s*false/);
  assert.match(clear, /video\.controls\s*=\s*true/);
  assert.match(html, /id="attachmentPreviewVideo"[^>]*controls playsinline hidden/);
});

test('emoji picker keeps the composer focused by default, exposes an accessible delete key, and is viewport bounded', () => {
  assert.match(app, /function setEmojiPickerOpen\(open\)[\s\S]*?el\.messageInput\.focus\(\{\s*preventScroll:\s*true\s*\}\)/);
  assert.match(app, /function deletePreviousComposerCharacter\(\)/);
  assert.match(app, /emojiBackspace'\)\.addEventListener\('click',\s*deletePreviousComposerCharacter/);
  assert.match(app, /e\.key\s*===\s*'Tab'\s*&&\s*!e\.shiftKey\s*&&\s*!\$\('emojiPicker'\)\.hidden/);
  assert.match(html, /id="emojiBackspace"[^>]*aria-controls="messageInput"/);
  assert.match(css, /max-height:\s*min\(54dvh,\s*430px,\s*calc\(100dvh - 118px/);
});

test('presence is refreshed while visible and immediately when the web client regains focus', () => {
  assert.match(app, /setInterval\(\(\)\s*=>\s*\{\s*if\s*\(state\.user\s*&&\s*document\.visibilityState\s*===\s*'visible'\)\s*refreshContacts\(\)\.catch\(\(\)\s*=>\s*\{\s*\}\);\s*\},\s*20000\)/);
  assert.match(app, /window\.addEventListener\('focus',[\s\S]*?refreshContacts\(\)\.catch\(\(\)\s*=>\s*\{\s*\}\)/);
  assert.match(app, /renderSelectedContactProfilePresence\(next\)/);
  assert.match(app, /contact-presence-dot/);
});

test('message tone awaits resumed audio after a suspended tab and can be previewed', () => {
  const tone = app.slice(app.indexOf('async function playIncomingTone()'), app.indexOf('function notifyIncomingMessage('));
  assert.match(tone, /context\.state\s*===\s*'closed'/);
  assert.match(tone, /await context\.resume\(\)/);
  assert.match(tone, /context\.state\s*!==\s*'running'/);
  assert.match(app, /notificationSoundPreview'\)\.addEventListener\('click',\s*playIncomingTone/);
});
