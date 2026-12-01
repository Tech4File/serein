const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = (relative) => fs.readFileSync(path.join(root, relative), 'utf8');

test('web, Android, and iOS reject inconsistent backend readiness and HTTP status', () => {
  const web = read('frontend/web/app.js');
  const androidApi = read('apps/android/app/src/main/java/io/serein/chat/SereinApi.java');
  const androidUi = read('apps/android/app/src/main/java/io/serein/chat/MainActivity.java');
  const ios = read('apps/ios/SereinChat/SereinAPI.swift');
  const backend = read('backend/src/main.rs');

  assert.match(web, /validStates=\{api:\['ready'\],database:\['ready','unavailable'\],frontend:\['available','unavailable'\],email_delivery:\['configured','disabled'\]\}/);
  assert.match(web, /response\.status===\(shouldBeReady\?200:503\)/);
  assert.match(web, /Server ready · sign-in not tested/);
  assert.match(androidApi, /put\("_http_status",code\)/);
  assert.match(androidUi, /health\.optInt\("_http_status"\)==200/);
  assert.match(androidUi, /health\.optInt\("_http_status"\)==503/);
  assert.match(ios, /http\.statusCode == 200/);
  assert.match(ios, /http\.statusCode == 503/);
  assert.match(ios, /The server returned inconsistent readiness information/);
  assert.match(backend, /let\s+status\s*=\s*if\s+ready\s*\{\s*StatusCode::OK\s*\}\s*else\s*\{\s*StatusCode::SERVICE_UNAVAILABLE\s*\}/);
});
