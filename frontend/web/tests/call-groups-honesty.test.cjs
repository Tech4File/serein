const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

const webApp = read('frontend/web/app.js');
const androidActivity = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
const iosCoordinator = read('apps/ios/SereinChat/SereinCallCoordinator.swift');
const iosView = read('apps/ios/SereinChat/SereinCallView.swift');
const apiMain = read('backend/src/main.rs');
const hub = read('backend/src/call_hub.rs');

test('a group invitation requires room support and does not promise connected media', () => {
  assert.match(webApp, /const groupInvite\s*=\s*Array\.isArray\(event\.participants\)\s*&&\s*event\.participants\.length\s*>\s*2;/);
  assert.match(webApp, /\$\('callAnswerIncoming'\)\.disabled\s*=\s*groupInvite && !roomCapable;/);
  assert.match(webApp, /if \(!invite \|\| \(invite\.groupInvite && !roomCapable\) \|\| activeCallState\) return;/);
  assert.match(webApp, /GROUP KEYS COMMITTED · MEDIA UNCONFIRMED/);
  assert.match(androidActivity, /boolean groupInvite=invitedMembers!=null&&invitedMembers\.length\(\)>2;/);
  assert.match(androidActivity, /Answering stages sender keys for the new epoch/);
  assert.match(iosCoordinator, /let groupInvite = event\.isGroup/);
  assert.match(iosView, /calls\.incomingIsGroup \? "Join group" : "Answer"/);
});

test('a group invitation still rings and can be declined', () => {
  assert.match(webApp, /Declining affects only your invitation and never ends an established call\./);
  assert.match(webApp, /startIncomingRingtone\(\);/);
  assert.match(androidActivity, /Declining affects only your invitation and never ends an established call\./);
  assert.match(iosCoordinator, /incomingIsGroup = groupInvite/);
  assert.match(iosCoordinator, /SereinCallKitRinger\.shared\.reportIncoming\(callID: event\.callID, callerName: peerName,/);
});

test('the Web answer control is restored after any incoming dialog dismissal', () => {
  assert.match(webApp, /function resetIncomingAnswerControl\(\)\s*\{/);
  assert.match(webApp, /button\.disabled\s*=\s*false;/);
  // both the ring deadline and session teardown restore the control
  assert.match(webApp, /stopIncomingRingtone\('ring_deadline'\);\s*incomingCallState\s*=\s*null;\s*resetIncomingAnswerControl\(\);/);
  assert.match(webApp, /stopIncomingRingtone\('call_teardown'\);\s*incomingCallState\s*=\s*null;\s*resetIncomingAnswerControl\(\);/);
});

test('no client offers to place a group call it cannot complete', () => {
  // Web and Android placing a call always go through the one-to-one builder.
  assert.match(read('apps/android/app/src/main/java/io/serein/chat/SereinAndroidCallController.java'),
    /CompletableFuture<UUID> createCall\(int mediaMode\)|CompletableFuture<UUID> createOneToOne\(int mediaMode\)/);
  assert.doesNotMatch(androidActivity, /createGroupCall|createGroup\(/);
  assert.doesNotMatch(webApp, /createGroupCall/);
  assert.doesNotMatch(iosCoordinator, /createGroupCall/);
});

test('AddMember checks membership, contact authorization, eligible device and signed route', () => {
  const start = apiMain.indexOf('CallControlKind::AddMember => {', apiMain.indexOf('dispatch_quic_call_control_with_directory'));
  const end = apiMain.indexOf('CallControlKind::RekeyShare => {', start);
  assert.ok(start >= 0 && end > start);
  const add = apiMain.slice(start, end);
  assert.match(add, /active_media_call\(call_id\)/);
  assert.match(add, /add_member_route\(\s*sender_user_id,\s*sender_device_id,\s*target_user_id,\s*recipient_device_id,?\s*\)/);
  assert.match(add, /validate_call_control_envelope/);
  assert.match(add, /directory_call_roster_is_authorized/);
  assert.match(add, /create_targets\(sender_user_id, &\[target_user_id\]\)/);
  assert.match(add, /!devices\.contains\(&recipient_device_id\)/);
  assert.match(add, /invite_to_active_call_from_device/);
  assert.match(hub, /pub fn authorization_pairs\(&self, call_id: Uuid\)/);
  assert.match(hub, /invited_by: Some\(inviter_user_id\)/);
  assert.match(apiMain, /async fn directory_call_roster_is_authorized[\s\S]*?for \(inviter_user_id, member_user_id\) in pairs/);
});
