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

test('a group invitation can never be accepted on any client', () => {
  // Web: detect the group by participant count and disable Answer with the reason.
  assert.match(webApp, /const groupInvite\s*=\s*Array\.isArray\(event\.participants\)\s*&&\s*event\.participants\.length\s*>\s*2;/);
  assert.match(webApp, /\$\('callAnswerIncoming'\)\.disabled\s*=\s*groupInvite;/);
  assert.match(webApp, /Group calls need the group key protocol, which this build does not implement\./);
  // Android: the positive button is not offered at all for a group invite.
  assert.match(androidActivity, /boolean groupInvite=invitedMembers!=null&&invitedMembers\.length\(\)>2;/);
  assert.match(androidActivity, /\.setPositiveButton\(groupInvite\?null:canAnswerVideo\?"Answer with video":"Answer",groupInvite\?null:/);
  assert.match(androidActivity, /\.setNeutralButton\(canAnswerVideo\?"Audio only":null,canAnswerVideo\?/);
  // iOS: accepting a group invite declines it with the reason instead of joining.
  assert.match(iosCoordinator, /guard !incomingIsGroup else \{[\s\S]{0,200}declineIncoming\(message: "Group calling is not implemented in this iOS build\."\)/);
  assert.match(iosView, /\.disabled\(calls\.incomingIsGroup\)/);
});

test('a group invitation still rings and can be declined honestly', () => {
  // Refusing silently would leave the caller ringing for the whole two-minute window.
  assert.match(webApp, /Declining affects only your invitation and never ends an established one-to-one call\./);
  assert.match(webApp, /startIncomingRingtone\(\);/);
  assert.match(androidActivity, /Declining affects only your invitation and never ends an established one-to-one call\./);
  assert.match(iosCoordinator, /let groupInvite = event\.isGroup/);
  assert.match(iosCoordinator, /incomingIsGroup = groupInvite/);
  assert.match(iosCoordinator, /declining affects only this invitation/);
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

test('the production AddMember gate stays closed and does not promise group media', () => {
  // The dispatcher validates an AddMember request and leaves the established
  // room untouched until all clients can perform the sender-key cutover.
  assert.match(apiMain, /CallControlKind::AddMember => \{[\s\S]*?Keep the invitation delivery gated until every client can complete[\s\S]*?Ok\(\(\)\)/);
  assert.match(apiMain, /"group_from_live_call": "gated_off_group_key_cutover_transport_and_clients_pending"/);
  assert.match(apiMain, /fn signed_call_wake_plan[\s\S]*?AddMember stays off the wake path until group clients can join the room/);
  // Hub invitation bookkeeping and inviter-aware authorization still exist for
  // the later connected cutover, but are test-gated off the production wire.
  assert.match(hub, /pub fn authorization_pairs\(&self, call_id: Uuid\)/);
  assert.match(hub, /invited_by: Some\(inviter_user_id\)/);
  assert.match(hub, /#\[cfg\(test\)\]\s*#\[allow\(clippy::too_many_arguments\)\]\s*pub fn invite_to_active_call_from_device\(/);
  assert.match(hub, /invited_by: Some\(inviter_user_id\),\s*seat_reoffer_used: false,/);
  // A caller-only contact check would reject a valid group or keep it after the
  // caller leaves; both authorization paths must use the per-inviter pairs.
  assert.match(apiMain, /async fn directory_call_roster_is_authorized[\s\S]*?for \(inviter_user_id, member_user_id\) in pairs/);
  assert.match(apiMain, /async fn call_roster_authorized\(&self, call_id: Uuid\)[\s\S]*?authorization_pairs/);
});
