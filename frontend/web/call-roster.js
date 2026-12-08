/*
 * SereinCallRoster — who is in this call, folded from the hub's own snapshots.
 *
 * The hub already sends an authoritative roster with every call event:
 * `participants: [{user_id, device_id, joined}]` (see `CallEvent` in `backend/src/call_hub.rs`,
 * kinds `participant_invited`, `participant_joined`, `participant_left`, `participant_reconnecting`,
 * `participant_reconnected`, `seat_taken`, `ended`, `expired`, `security_ended`). Each of those is a
 * complete snapshot, not a delta, so folding is just "replace the room with what the hub said",
 * with the one thing a UI needs added on top: **stable join order**.
 *
 * Three rules that matter:
 *
 *   1. Ids only. The hub never sends names, and this module never invents one: the caller maps an
 *      id to a name from their own contact list, and an unknown id stays "Participant".
 *   2. Bounded. The hub admits at most `MAX_CALL_PARTICIPANTS` (16) people to a room; the roster
 *      keeps exactly that many and counts the rest as overflow rather than growing without limit.
 *   3. Nothing is stored. A roster is derived state for the screen; it lives in memory with the
 *      call and is thrown away when the call ends. No call data is ever persisted.
 *
 * `apply()` is a pure function of (state, event) so the whole fold is testable without a hub.
 */
(function (global) {
  'use strict';

  // Mirrors call_hub::MAX_CALL_PARTICIPANTS. The hub refuses the seventeenth person, so there is no
  // point pretending otherwise in the UI.
  var MAX_MEMBERS = 16;

  var ENDING_KINDS = ['ended', 'expired', 'security_ended'];

  // Event kinds that carry a member status transition for `sender_user_id`.
  var STATUS_BY_KIND = {
    participant_invited: 'invited',
    participant_connecting: 'connecting',
    participant_joined: 'joined',
    participant_reconnected: 'joined',
    participant_reconnecting: 'reconnecting'
  };

  function text(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function empty(callId) {
    return { callId: callId ? text(callId) : null, members: [], ended: false, overflow: 0 };
  }

  function clone(state) {
    var source = state || empty(null);
    return {
      callId: source.callId === undefined ? null : source.callId,
      ended: !!source.ended,
      overflow: Number(source.overflow) > 0 ? Number(source.overflow) : 0,
      members: (Array.isArray(source.members) ? source.members : []).map(function (member) {
        return { id: text(member.id), deviceId: member.deviceId ? text(member.deviceId) : null, status: text(member.status) || 'invited' };
      })
    };
  }

  /**
   * apply(state, event, {selfUserId, maxMembers}) -> next state.
   *
   * Returns the same shape even for events it ignores, so a caller can call it unconditionally
   * for every hub event without branching.
   */
  function apply(state, event, options) {
    var next = clone(state);
    if (!event || typeof event !== 'object') return next;
    var callId = text(event.call_id);
    if (callId) {
      if (next.callId && next.callId !== callId) return next; // another call's traffic
      next.callId = callId;
    }
    var kind = text(event.kind);

    if (ENDING_KINDS.indexOf(kind) !== -1) {
      next.members = [];
      next.overflow = 0;
      next.ended = true;
      return next;
    }

    var roster = Array.isArray(event.participants) ? event.participants : null;
    if (!roster) return next; // no roster in this event: keep what we have

    var opts = options || {};
    var selfId = text(opts.selfUserId);
    var limit = Number(opts.maxMembers);
    if (!isFinite(limit) || limit < 1) limit = MAX_MEMBERS;
    var senderId = text(event.sender_user_id);
    var senderStatus = STATUS_BY_KIND[kind] || null;

    var previous = {};
    next.members.forEach(function (member) { previous[member.id] = member; });

    var members = [];
    var seen = {};
    roster.forEach(function (entry) {
      if (!entry) return;
      var id = text(entry.user_id !== undefined ? entry.user_id : entry.id);
      if (!id || seen[id]) return;
      if (selfId && id === selfId) return;      // you are the stage, not a tile in it
      seen[id] = true;
      var known = previous[id] || null;
      var status = 'invited';
      if (senderStatus && senderId && id === senderId) status = senderStatus;
      else if (entry.joined === true) status = 'joined';
      else if (known && known.status === 'reconnecting') status = 'reconnecting';
      // The hub's own snapshots leave `sender_user_id` unset; the member such an event is about is
      // the one nobody has joined yet, so a "connecting" tile is not mislabelled as an invitation.
      else if (senderStatus && !senderId && entry.joined !== true) status = senderStatus;
      members.push({
        id: id,
        deviceId: entry.device_id ? text(entry.device_id) : (known ? known.deviceId : null),
        status: status
      });
    });

    // Stable join order: whoever was already listed keeps their slot; new people append in the
    // order the hub listed them. A member the hub no longer lists is gone.
    var ordered = next.members.filter(function (member) {
      return members.some(function (candidate) { return candidate.id === member.id; });
    }).map(function (member) {
      return members.filter(function (candidate) { return candidate.id === member.id; })[0];
    });
    members.forEach(function (member) {
      if (!ordered.some(function (existing) { return existing.id === member.id; })) ordered.push(member);
    });

    next.overflow = Math.max(0, ordered.length - limit);
    next.members = ordered.slice(0, limit);
    if (!next.members.length && next.callId === null && callId) next.callId = callId;
    return next;
  }

  /**
   * toParticipants(state, {contacts, selfUserId, selfName}) -> stage participants.
   * Join order, self first, names resolved locally and never from the wire.
   */
  function toParticipants(state, options) {
    var opts = options || {};
    var current = clone(state);
    var byId = {};
    (Array.isArray(opts.contacts) ? opts.contacts : []).forEach(function (contact) {
      if (!contact) return;
      var id = text(contact.id);
      if (id) byId[id] = text(contact.name || contact.username);
    });
    var participants = [];
    var selfId = text(opts.selfUserId);
    if (selfId) {
      participants.push({ id: selfId, name: text(opts.selfName) || 'You', self: true, muted: false, videoLive: false });
    }
    current.members.forEach(function (member) {
      participants.push({
        id: member.id,
        name: byId[member.id] || 'Participant',
        self: false,
        muted: false,
        videoLive: false,
        status: member.status
      });
    });
    return participants;
  }

  /** How many people (excluding you) the room holds, and how many the hub refused. */
  function counts(state) {
    var current = clone(state);
    return {
      members: current.members.length,
      joined: current.members.filter(function (member) { return member.status === 'joined'; }).length,
      overflow: current.overflow,
      ended: current.ended
    };
  }

  global.SereinCallRoster = Object.freeze({
    MAX_MEMBERS: MAX_MEMBERS,
    empty: empty,
    apply: apply,
    toParticipants: toParticipants,
    counts: counts
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
