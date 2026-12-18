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
    /CompletableFuture<UUID> createOneToOne\(int mediaMode\)/);
  assert.doesNotMatch(androidActivity, /createGroupCall|createGroup\(/);
  assert.doesNotMatch(webApp, /createGroupCall/);
  assert.doesNotMatch(iosCoordinator, /createGroupCall/);
});
