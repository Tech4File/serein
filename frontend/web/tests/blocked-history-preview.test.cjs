const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');

test('attachment previews have an Escape/cancel close path on all clients', () => {
  const web = read('frontend/web/app.js');
  const android = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  const ios = read('apps/ios/SereinChat/SereinProductView.swift');
  assert.match(web, /attachmentPreviewDialog'\)\.addEventListener\('cancel'/);
  assert.match(web, /event\.key\s*===\s*'Escape'\s*&&\s*preview\.open/);
  assert.match(android, /KEYCODE_ESCAPE&&event\.getAction\(\)==android\.view\.KeyEvent\.ACTION_UP/);
  assert.match(ios, /UIKeyCommand\.inputEscape/);
});

test('blocked chats remain locally accessible but read-only and require a fresh accepted connection', () => {
  const web = read('frontend/web/app.js');
  const androidMain = read('apps/android/app/src/main/java/io/serein/chat/MainActivity.java');
  const androidEngine = read('apps/android/app/src/main/java/io/serein/chat/SereinChatEngine.java');
  const iosApi = read('apps/ios/SereinChat/SereinAPI.swift');
  const iosSettings = read('apps/ios/SereinChat/SereinProductView.swift');
  const iosEngine = read('apps/ios/SereinChat/SereinChatEngine.swift');
  assert.match(web, /View saved chat/);
  assert.match(web, /Saved chat history · reconnect to message/);
  assert.match(androidMain, /View saved chat/);
  assert.match(androidEngine, /contact\.optBoolean\("history_only"\)/);
  assert.match(iosApi, /blocked-chat:\\?\(contact\.user_id\)/);
  assert.match(iosSettings, /Section\("Saved chats"\)/);
  assert.match(iosSettings, /NavigationLink\(destination:SereinNativeConversation\(api:api,contact:SereinContact\(user_id:blocked\.user_id/);
  assert.match(iosEngine, /guard !contact\.isReadOnly && !archived/);
});
