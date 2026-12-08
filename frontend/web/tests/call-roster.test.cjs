'use strict';
// 0.5.89-dev — the room roster, folded from the hub's snapshots.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = path.join(__dirname, '..', 'call-roster.js');

function load() {
  const sandbox = { globalThis: {}, console };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync(SOURCE, 'utf8'), sandbox, { filename: SOURCE });
  return sandbox.SereinCallRoster;
}

const Roster = load();
const CALL = 'call-1';
const SELF = 'user-self';

function event(kind, people, extra) {
  return Object.assign({ kind, call_id: CALL, participants: people }, extra || {});
}

function person(id, joined) {
  return { user_id: id, device_id: id + '-dev', joined: !!joined };
}

test('the first snapshot is the join order and it survives later ones', () => {
  let state = Roster.apply(Roster.empty(CALL), event('participant_invited', [person('bob'), person('kub'), person('bat')]));
  assert.deepEqual(state.members.map(m => m.id), ['bob', 'kub', 'bat']);
  // A later snapshot lists the same people in a different order: the room must not shuffle.
  state = Roster.apply(state, event('participant_joined', [person('bat', true), person('bob', true), person('kub', true)]));
  assert.deepEqual(state.members.map(m => m.id), ['bob', 'kub', 'bat']);
  assert.deepEqual(state.members.map(m => m.status), ['joined', 'joined', 'joined']);
});

test('you are the stage, never a tile in the roster', () => {
  const state = Roster.apply(Roster.empty(CALL), event('participant_joined', [person(SELF, true), person('bob', true)]), { selfUserId: SELF });
  assert.deepEqual(state.members.map(m => m.id), ['bob']);
});

test('people who leave are removed, and the room keeps the rest', () => {
  let state = Roster.apply(Roster.empty(CALL), event('participant_joined', [person('bob', true), person('kub', true)]), { selfUserId: SELF });
  // The hub's snapshot after a leave lists the members that remain.
  state = Roster.apply(state, event('participant_left', [person('kub', true)]), { selfUserId: SELF });
  assert.deepEqual(state.members.map(m => m.id), ['kub']);
});

test('a reconnecting member keeps their tile instead of vanishing', () => {
  let state = Roster.apply(Roster.empty(CALL), event('participant_joined', [person('bob', true)]));
  state = Roster.apply(state, event('participant_reconnecting', [person('bob', true)], { sender_user_id: 'bob' }));
  assert.equal(state.members.length, 1);
  assert.equal(state.members[0].status, 'reconnecting');
  state = Roster.apply(state, event('participant_reconnected', [person('bob', true)], { sender_user_id: 'bob' }));
  assert.equal(state.members[0].status, 'joined');
});

test('a sender-less snapshot still marks the member it is about', () => {
  // call_hub::make_event leaves sender_user_id unset, so the status has to be inferred from the
  // roster itself: the person not joined yet is the one connecting.
  let state = Roster.apply(Roster.empty(CALL), event('participant_joined', [person('bob', true), person('sai')],
    { kind: 'participant_joined' }));
  state = Roster.apply(state, event('participant_connecting', [person('bob', true), person('sai')]));
  assert.deepEqual(state.members.map(m => [m.id, m.status]), [['bob', 'joined'], ['sai', 'connecting']]);
});

test('an invited contact is listed before they have joined', () => {
  const state = Roster.apply(Roster.empty(CALL), event('participant_invited', [person('bob', true), person('sai')], { sender_user_id: 'sai' }), { selfUserId: SELF });
  assert.deepEqual(state.members.map(m => [m.id, m.status]), [['bob', 'joined'], ['sai', 'invited']]);
});

test('the roster is bounded at the hub limit and reports the overflow', () => {
  const many = [];
  for (let i = 0; i < 25; i += 1) many.push(person('p' + i, true));
  const state = Roster.apply(Roster.empty(CALL), event('participant_joined', many));
  assert.equal(state.members.length, Roster.MAX_MEMBERS);
  assert.equal(Roster.MAX_MEMBERS, 16, 'the hub admits sixteen people to one call');
  assert.equal(state.overflow, 9);
  const counted = Roster.counts(state);
  assert.equal(counted.members, 16);
  assert.equal(counted.overflow, 9);
});

test('ending, expiring or a security stop empties the room', () => {
  for (const kind of ['ended', 'expired', 'security_ended']) {
    let state = Roster.apply(Roster.empty(CALL), event('participant_joined', [person('bob', true), person('kub', true)]));
    state = Roster.apply(state, { kind, call_id: CALL });
    assert.deepEqual(state.members, [], kind);
    assert.equal(state.ended, true, kind);
  }
});

test('another call\'s events and junk entries cannot corrupt this room', () => {
  let state = Roster.apply(Roster.empty(CALL), event('participant_joined', [person('bob', true)]));
  state = Roster.apply(state, event('participant_joined', [person('stranger', true)], { call_id: 'other-call' }));
  assert.deepEqual(state.members.map(m => m.id), ['bob'], 'a different call is ignored');
  state = Roster.apply(state, event('participant_joined', [
    { user_id: 'bob', device_id: 'bob-dev', joined: true },
    { user_id: '', joined: true },
    null,
    { joined: true },
    { user_id: 'bob', joined: true }
  ]));
  assert.deepEqual(state.members.map(m => m.id), ['bob'], 'duplicates, blanks and nulls are dropped');
  // Events without a roster keep the last known room instead of clearing it.
  const kept = Roster.apply(state, { kind: 'control', call_id: CALL });
  assert.deepEqual(kept.members.map(m => m.id), ['bob']);
});

test('participants are named locally and never from the wire', () => {
  const state = Roster.apply(Roster.empty(CALL), event('participant_joined', [person('bob', true), person('unknown', true)]));
  const participants = Roster.toParticipants(state, {
    selfUserId: SELF,
    selfName: 'Alice',
    contacts: [{ id: 'bob', name: 'Bob Kumar' }]
  });
  assert.deepEqual(participants.map(p => p.id), [SELF, 'bob', 'unknown']);
  assert.equal(participants[0].self, true);
  assert.equal(participants[1].name, 'Bob Kumar');
  assert.equal(participants[2].name, 'Participant', 'an unknown id is not guessed at');
  // A contact name supplied by a malicious event is not used: the wire carries ids only.
  const spoofed = Roster.apply(Roster.empty(CALL), { kind: 'participant_joined', call_id: CALL,
    participants: [{ user_id: 'evil', name: 'Alice (admin)', joined: true }] });
  assert.equal(Roster.toParticipants(spoofed, { contacts: [] })[0].name, 'Participant');
});

test('a two-person room becomes a one-to-one and a third person makes it a grid', () => {
  let state = Roster.apply(Roster.empty(CALL), event('participant_joined', [person('bob', true)]), { selfUserId: SELF });
  assert.equal(Roster.toParticipants(state, { selfUserId: SELF, selfName: 'Alice' }).length, 2);
  state = Roster.apply(state, event('participant_joined', [person('bob', true), person('kub', true)]), { selfUserId: SELF });
  assert.equal(Roster.toParticipants(state, { selfUserId: SELF, selfName: 'Alice' }).length, 3);
});

test('the fold is pure: the state passed in is never mutated', () => {
  const original = Roster.apply(Roster.empty(CALL), event('participant_joined', [person('bob', true)]));
  const snapshot = JSON.stringify(original);
  Roster.apply(original, event('participant_joined', [person('bob', true), person('kub', true)]));
  Roster.toParticipants(original, { selfUserId: SELF });
  assert.equal(JSON.stringify(original), snapshot);
});

test('nothing here persists, logs or reaches the network', () => {
  const source = fs.readFileSync(SOURCE, 'utf8');
  for (const forbidden of ['localStorage', 'sessionStorage', 'indexedDB', 'fetch(', 'WebSocket', 'RTCPeerConnection', 'console.log']) {
    assert.ok(!source.includes(forbidden), 'call-roster.js must not use ' + forbidden);
  }
  assert.match(source, /no call data is ever persisted/i);
});
