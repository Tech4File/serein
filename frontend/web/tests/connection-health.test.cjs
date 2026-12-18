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

  assert.match(web, /validStates\s*=\s*\{\s*api:\s*\['ready'\],\s*database:\s*\['ready',\s*'unavailable'\],\s*frontend:\s*\['available',\s*'unavailable'\],\s*email_delivery:\s*\['configured',\s*'disabled'\]\s*\}/);
  assert.match(web, /const shouldBeReady\s*=\s*components\.api\s*===\s*'ready'\s*&&\s*components\.database\s*===\s*'ready'/);
  assert.doesNotMatch(web, /const shouldBeReady\s*=\s*components\.api\s*===\s*'ready'\s*&&\s*components\.database\s*===\s*'ready'\s*&&\s*components\.frontend\s*===\s*'available'/);
  assert.match(web, /response\.status\s*===\s*\(shouldBeReady\s*\?\s*200\s*:\s*503\)/);
  assert.match(web, /Server ready · sign-in not tested/);
  assert.match(androidApi, /put\("_http_status",code\)/);
  assert.match(androidUi, /health\.optInt\("_http_status"\)==200/);
  assert.match(androidUi, /health\.optInt\("_http_status"\)==503/);
  assert.match(androidUi, /boolean healthy=apiState\.equals\("ready"\)&&dbState\.equals\("ready"\)/);
  assert.match(ios, /let ready = database == "ready"/);
  assert.match(ios, /http\.statusCode == 200/);
  assert.match(ios, /http\.statusCode == 503/);
  assert.match(ios, /The server returned inconsistent readiness information/);
  assert.match(backend, /fn health_status\(database_ready: bool\) -> StatusCode/);
  assert.match(backend, /\(health_status\(database_ready\), Json\(health\)\)\.into_response\(\)/);
  assert.match(backend, /fn frontend_web_root\(\) -> PathBuf/);
  assert.match(backend, /API_STATUS_PAGE_HTML/);
  assert.doesNotMatch(backend, /include_str!\("\.\.\/\.\.\/frontend\/web\/status\.html"\)/);
});
