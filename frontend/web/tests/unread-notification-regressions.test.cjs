const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { appFunction } = require('./helpers/formatted-source.cjs');

const root = path.resolve(__dirname, '../../..');
const app = fs.readFileSync(path.join(root, 'frontend/web/app.js'), 'utf8');

test('mobile back leaves the conversation instead of keeping a stale selected contact', () => {
  const leave = appFunction(app, 'leaveConversation');
  assert.match(leave, /state\.drafts\[contact\.id\]\s*=\s*el\.messageInput\.value/);
  assert.match(leave, /state\.selected\s*=\s*null/);
  assert.match(leave, /state\.conversationKeys\.clear\(\)/);
  assert.match(leave, /\$\('conversation'\)\.classList\.add\('hidden'\)/);
  assert.match(app, /\$\('mobileBack'\)\.addEventListener\('click',\s*leaveConversation\)/);
});

test('unread state and in-app sound depend on the visible foreground conversation, not only selection', () => {
  const viewed = appFunction(app, 'isConversationActivelyViewed');
  assert.match(viewed, /return !!contactId\s*&&\s*document\.visibilityState\s*===\s*'visible'\s*&&\s*document\.hasFocus\?\.\(\)\s*!==\s*false\s*&&\s*state\.selected\?\.id\s*===\s*contactId\s*&&\s*!\$\('app'\)\.classList\.contains\('hidden'\)\s*&&\s*!\$\('conversation'\)\.classList\.contains\('hidden'\);/);
  const notify = appFunction(app, 'notifyIncomingMessage');
  assert.match(notify, /if\s*\(isConversationActivelyViewed\(contact\.id\)\)\s*return/);
  assert.match(notify, /pageVisible\s*=\s*document\.visibilityState\s*===\s*'visible'/);
  assert.doesNotMatch(notify, /document\.hasFocus/);
  assert.match(notify, /if\s*\(pageVisible\s*&&\s*state\.settings\.notification_sound\)\s*playIncomingTone\(\)/);
  assert.match(notify, /silent:\s*pageVisible\s*\|\|\s*!state\.settings\.notification_sound/);
  assert.match(notify, /state\.settings\.notifications\s*&&\s*'Notification'\s+in window\s*&&\s*Notification\.permission\s*===\s*'granted'/);
  const process = appFunction(app, 'processPacket');
  assert.match(process, /if\s*\(isConversationActivelyViewed\(contact\.id\)\)\s*contact\.unread\s*=\s*0;\s*else\s*\{\s*contact\.unread\+\+;/);
  assert.match(process, /if\s*\(isConversationActivelyViewed\(contact\.id\)\)\s*await markMessageRead\(packet\.id\)/);
});

test('returning to a visible chat clears unread counts accumulated in Settings or a background tab', () => {
  assert.match(appFunction(app, 'markSelectedConversationViewed'), /contact\.unread\s*=\s*0;\s*saveContacts\(\)[\s\S]*?markConversationMessagesRead\(contact\.id\)/);
  assert.match(app, /\$\('settingsBack'\)\.addEventListener\('click',[\s\S]*?markSelectedConversationViewed\(\)/);
  assert.match(app, /document\.addEventListener\('visibilitychange',[\s\S]*?document\.visibilityState\s*===\s*'visible'[\s\S]*?markSelectedConversationViewed\(\)/);
  assert.match(app, /window\.addEventListener\('focus',[\s\S]*?markSelectedConversationViewed\(\)/);
});
