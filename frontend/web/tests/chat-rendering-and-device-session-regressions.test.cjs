const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { appFunction, assertOrdered } = require('./helpers/formatted-source.cjs');

const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const web = read('frontend/web/app.js');
const backend = read('backend/src/main.rs');
const android = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
const androidMain = read('apps/android/app/src/main/java/io/serein/chat/MainActivity.java');
const iosView = read('apps/ios/SereinChat/SereinProductView.swift');
const iosApi = read('apps/ios/SereinChat/SereinAPI.swift');
const experienceCss = read('frontend/web/experience.css');

test('web inserts a bubble and metadata for every ordinary timeline row before attaching the row', () => {
  const render = appFunction(web, 'renderSelectedConversation');
  const paint = appFunction(web, 'paintMessage');
  assert.match(render, /if\s*\(item\.system\)\s*paintSystemEvent\(item\.text,\s*item\.createdAt\);\s*else paintMessage\(item/);
  const remember = web.slice(web.indexOf('function rememberMessage('), web.indexOf('function safeAttachmentName('));
  const send = web.slice(web.indexOf('async function sendMessage('), web.indexOf('async function encryptAndUploadAttachment('));
  const receive = appFunction(web, 'processPacket');
  assert.match(remember, /paintMessage\(item\)/);
  assert.match(send, /rememberMessage\(contact,\s*text,\s*true/);
  assert.match(receive, /rememberMessage\(contact,\s*content\.text,\s*false/);
  assert.match(paint, /bubble\.className\s*=\s*'bubble'/);
  assert.match(paint, /const meta\s*=\s*document\.createElement\('small'\);\s*meta\.className\s*=\s*'bubble-meta'/);
  assert.match(paint, /bubble\.append\(meta\)/);
  assert.match(paint, /row\.append\(bubble\)/);
  assertOrdered(paint, 'bubble.append(meta)', 'row.append(bubble)', 'el.messageList.append(row)');
  assert.match(paint, /if\s*\(!item\.mine\)\s*row\.append\(avatar\(item\.sender,\s*'sm',\s*'message-avatar'\)\)/);
});

test('Android and iOS render message body, bubble surface, and timestamp/delivery state independently of Web', () => {
  const androidRender = android.slice(android.indexOf('private void renderMessage(JSONObject row)'), android.indexOf('private String deliverySummary('));
  assert.match(androidRender, /SereinUi\.chatBubble\(this,mine\)/);
  assert.match(androidRender, /TextView body=SereinUi\.text\(this,messageText,16/);
  assert.match(androidRender, /bubble\.addView\(meta\)/);
  assert.match(androidRender, /line\.addView\(bubble,bubbleParams\)/);
  const iosTimeline = iosView.slice(iosView.indexOf('private var timeline:'), iosView.indexOf('private func deliverySummary('));
  assert.match(iosTimeline, /engine\.messages\.map/);
  const iosRender = iosView.slice(iosView.indexOf('if let message=item\.message'), iosView.indexOf('}.onChange\(of: engine\.messages\.count\)'));
  assert.match(iosRender, /Text\(message\.text\)/);
  assert.match(iosRender, /Text\(message\.mine \? deliverySummary\(message\) :/);
  assert.match(iosRender, /\.background\(message\.mine \? outgoingBubble : incomingBubble/);
});

test('web refreshes keys and composer readiness when the selected contact gains or loses devices', () => {
  assert.match(web, /function sameContactDeviceSet\(left,\s*right\)/);
  assert.match(web, /deviceSetChanged\s*=\s*!!next\s*&&\s*!sameContactDeviceSet\(old,\s*next\)/);
  assert.match(web, /if\s*\(deviceSetChanged\s*&&\s*!next\.deleted\s*&&\s*!next\.historyOnly\)\s*refreshSelectedPeerKeys\(next\)/);
  const refresh = web.slice(web.indexOf('async function refreshSelectedPeerKeys('), web.indexOf('async function refreshContacts('));
  assert.match(refresh, /for\s*\(const key of state\.conversationKeys\.keys\(\)\)\s*if\s*\(key\.startsWith\(`\$\{contact\.id\}:`\)\)\s*state\.conversationKeys\.delete\(key\)/);
  assert.match(refresh, /deriveCandidateConversationKeys\(contact\)/);
  assert.match(refresh, /renderPeerKeyControls\(contact,\s*result\.devices,\s*result\.missingDevices\)/);
  assert.match(refresh, /setConnected\(\)/);
});

test('emoji and GIF picker stays centered in the conversation and sits above the desktop composer', () => {
  const finalRules = experienceCss.slice(experienceCss.lastIndexOf('/* Preserve the established conversation-centered modal'));
  assert.match(finalRules, /\.emoji-picker \{ top: 50%; left: 50%; right: auto; bottom: auto;[\s\S]*?transform: translate\(-50%, -50%\); \}/);
  assert.match(finalRules, /@media \(min-width: 681px\) \{\s*\.emoji-picker \{[\s\S]*?width: min\(570px, calc\(100% - 14px\)\);[\s\S]*?min-width: min\(490px, calc\(100% - 14px\)\);[\s\S]*?max-width: calc\(100% - 14px\);/);
  assert.match(finalRules, /@media \(max-width: 680px\) \{\s*\.emoji-picker \{ top: 50%; left: 50%; right: auto; bottom: auto;/);
  assert.match(finalRules, /@media \(max-width: 370px\) \{\s*\.emoji-picker \{ top: 50%; left: 50%; right: auto; bottom: auto;/);
  assert.match(experienceCss, /@media \(min-width: 681px\) \{\s*\.emoji-picker \{\s*top: auto;\s*bottom: calc\(108px \+ env\(safe-area-inset-bottom\)\);[\s\S]*?transform: translateX\(-50%\);[\s\S]*?\.emoji-picker\.is-closing \{ animation: picker-close-to-composer/);
  assert.match(experienceCss, /@keyframes picker-close-to-composer \{[\s\S]*?translate\(-50%, 0\)[\s\S]*?translate\(-50%, 8px\)/);
  assert.doesNotMatch(finalRules, /\.emoji-picker \{ left: max\(8px, calc\(\(100% - 900px\) \/ 2\)\)/);
  assert.match(experienceCss, /\.emoji-categories, \.gif-categories \{[\s\S]*?flex-wrap: nowrap;[\s\S]*?overflow-x: auto;[\s\S]*?overscroll-behavior-x: auto/);
  assert.match(experienceCss, /container-type: inline-size/);
  assert.match(experienceCss, /font-size: clamp\(22px, 5\.6cqi, 27px\)/);
});

test('native clients refresh selected-contact keys on their own foreground cadence', () => {
  const androidEngine = read('apps/android/app/src/main/java/io/serein/chat/SereinChatEngine.java');
  const androidActivity = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  const iosEngine = read('apps/ios/SereinChat/SereinChatEngine.swift');
  const iosUi = read('apps/ios/SereinChat/SereinProductView.swift');
  assert.match(androidActivity, /pollCounter%12==0\)engine\.refreshPeers\(\)/);
  assert.match(androidEngine, /contact\.put\("devices",latest\.optJSONArray\("devices"\)/);
  assert.match(androidEngine, /synchronized\(this\)\{peers\.clear\(\);peers\.putAll\(next\);\}status=peerStatus\(\);notifyUi\(\)/);
  assert.match(iosUi, /cycles % 12 == 0 \{ try\? await engine\.refreshPeerKeys\(\) \}/);
  assert.match(iosEngine, /activeDevices = latestDevices\s*peerKeys = next\s*status = peerStatus/);
});

test('Online now is based on visible, recent WebSocket presence and not on device-session listing', () => {
  const contactHandler = backend.slice(backend.indexOf('async fn list_contacts('), backend.indexOf('async fn get_settings('));
  const devicesHandler = backend.slice(backend.indexOf('async fn list_devices('), backend.indexOf('async fn revoke_device('));
  assert.match(contactHandler, /contact\.online\s*\|=\s*presence_visible\s*&&\s*recently_active\.unwrap_or\(false\)\s*&&\s*state\.peers\.contains_key\(&device_id\)/);
  assert.match(devicesHandler, /online\s*:\s*recently_active\s*&&\s*state\.peers\.contains_key\(&id\)/);
  assert.match(web, /async function refreshContacts\(\)[\s\S]*?api\('\/api\/v1\/contacts'\)/);
  assert.match(iosApi, /func refreshContactPresence\(\) async[\s\S]*?request\("\/api\/v1\/contacts"\)/);
  assert.match(android, /private void refreshContactPresence\(\)[\s\S]*?api\.contacts\(/);
});

test('device-session SQL safely maps a missing designated main and logs useful SQL diagnostics', () => {
  const handler = backend.slice(backend.indexOf('async fn list_devices('), backend.indexOf('async fn revoke_device('));
  assert.match(handler, /query_as::<_,\(Uuid,String,String,String,String,bool,bool,bool\)>/);
  assert.match(handler, /COALESCE\(d\.id=a\.main_device_id,FALSE\)/);
  assert.match(handler, /error=%error,"device session query failed"/);
  const warning = handler.slice(handler.indexOf('warn!'), handler.indexOf('return api_error(StatusCode::SERVICE_UNAVAILABLE'));
  assert.doesNotMatch(warning, /ctx\.user_id|ctx\.device_id/);
  assert.match(handler, /api_error\(StatusCode::SERVICE_UNAVAILABLE,"device sessions unavailable"\)/);
  assert.match(read('backend/migrations/0020_main_device_history_sync.sql'), /main_device_id UUID NULL/);
});

test('Web and Android keep device-list errors in the device-management UI without unhandled rejection', () => {
  assert.match(web, /if\s*\(section\s*===\s*'devices'\)\s*refreshDevices\(\)\.catch\(\(\)\s*=>\s*\{\s*\}\)/);
  assert.match(web, /catch\s*\(error\)\s*\{\s*if\s*\(list\)\s*list\.textContent\s*=\s*error\.message;\s*throw error;\s*\}/);
  const deviceLoader = androidMain.slice(androidMain.indexOf('private void loadSignedInDevices('), androidMain.indexOf('private void showDeleteAccountDialog('));
  assert.match(deviceLoader, /Signed-in device sessions are unavailable:/);
  assert.match(deviceLoader, /Presence and messaging status are separate/);
  assert.match(deviceLoader, /Button retry=SereinUi\.button\(this,"Retry device list"/);
  assert.match(deviceLoader, /retry\.setOnClickListener\(v->loadSignedInDevices\(deviceCard\)\)/);
});

test('iOS device-list failure is isolated from contacts/settings and offers its own retry', () => {
  const refresh = iosApi.slice(iosApi.indexOf('func refreshAccountData() async'), iosApi.indexOf('func contactsData()'));
  assert.match(refresh, /async let contactsResponse = refreshResponse\("\/api\/v1\/contacts"\)/);
  assert.match(refresh, /async let devicesResponse = refreshResponse\("\/api\/v1\/devices"\)/);
  assert.match(refresh, /if let data = c\.data[\s\S]*?if let data = d\.data/);
  assert.match(refresh, /deviceSessionsError = "Signed-in device sessions are unavailable:/);
  assert.doesNotMatch(refresh, /let \(c, r, b, d, s\) = try await/);
  assert.match(iosView, /if let error = api\.deviceSessionsError[\s\S]*?Button\("Retry device list"\) \{ Task \{ await api\.refreshDeviceSessions\(\) \} \}/);
});
