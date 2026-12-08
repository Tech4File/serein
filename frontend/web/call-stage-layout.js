/*
 * SereinStageLayout — where every tile goes, as a pure function.
 *
 * One layout serves both a one-to-one call and a group call; the difference is arithmetic, not a
 * second screen. The rules, in the order they win:
 *
 *   1. Pinned people keep a fixed seat. A person you added with "Add person" sits in the
 *      bottom-right cell of the page, not wherever the shuffle left them.
 *   2. The person who joined first is listed first. That is the room's stable memory of itself.
 *   3. A person who starts talking moves to the first cell. If they are on another page, the page
 *      follows them (unless the viewer took the page over by hand).
 *   4. Everyone else keeps join order, so the grid only moves when it has a reason to.
 *
 * Capacity follows the familiar gallery maths: 2 tiles side by side, 4 in a 2x2, 9 in a 3x3
 * (6 in a portrait 2x3), then another page. The total people in a call is bounded by the hub
 * (MAX_CALL_PARTICIPANTS = 16), so a page is never more than 9 tiles and a room is never more than
 * two pages. Nothing here draws anything: plan() returns a view model, createView() renders it.
 */
(function (global) {
  'use strict';

  var MAX_PAGE_SIZE = 9;
  var DEFAULT_MAX_PARTICIPANTS = 16;

  function text(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function initials(name) {
    var parts = text(name).trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return '?';
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  /** Columns and rows for `count` tiles on this viewport. Portrait stacks, landscape lays out. */
  function gridShape(count, viewport) {
    var width = Number(viewport && viewport.width);
    var height = Number(viewport && viewport.height);
    var portrait = isFinite(width) && isFinite(height) && height > width;
    if (count <= 1) return { columns: 1, rows: 1 };
    if (count === 2) return portrait ? { columns: 1, rows: 2 } : { columns: 2, rows: 1 };
    if (count <= 4) return { columns: 2, rows: 2 };
    return portrait ? { columns: 2, rows: 3 } : { columns: 3, rows: 3 };
  }

  function uniqueIds(list) {
    var seen = {};
    var out = [];
    (Array.isArray(list) ? list : []).forEach(function (value) {
      var id = text(value);
      if (!id || seen[id]) return;
      seen[id] = true;
      out.push(id);
    });
    return out;
  }

  function tileFor(participant, options) {
    var opts = options || {};
    var self = !!participant.self;
    var videoVisible = opts.mode === 'video' && opts.videoAvailable === true;
    return {
      id: text(participant.id),
      name: text(participant.name) || (self ? 'You' : 'Participant'),
      initials: initials(participant.name),
      kind: self ? 'self' : 'remote',
      self: self,
      slot: -1,
      page: 0,
      pinned: false,
      speaking: false,
      muted: self ? !!opts.micMuted : !!participant.muted,
      // Video is only "visible" when the build can actually show video; otherwise the tile keeps
      // its honest badge and never pretends a stream exists.
      videoVisible: videoVisible && (self ? !!opts.cameraEnabled : participant.videoLive === true),
      badge: null
    };
  }

  /**
   * plan(input) -> view model.
   *
   * input: {
   *   participants: [{id, name, self?, muted?, videoLive?, cameraOn?}],  // join order
   *   dominantId?, speakingId?, pinnedIds?: [id], selfId?,
   *   mode?: 'audio'|'video', viewport?: {width, height},
   *   pageIndex?: 0, followSpeaker?: true, previous?: <previous plan>,
   *   micMuted?, cameraEnabled?, videoAvailable?: false, maxParticipants?: 16
   * }
   */
  function plan(input) {
    var state = input || {};
    var mode = state.mode === 'video' ? 'video' : 'audio';
    var maxParticipants = Number(state.maxParticipants);
    if (!isFinite(maxParticipants) || maxParticipants < 2) maxParticipants = DEFAULT_MAX_PARTICIPANTS;

    var raw = Array.isArray(state.participants) ? state.participants : [];
    var participants = [];
    var seen = {};
    raw.forEach(function (participant) {
      if (!participant) return;
      var id = text(participant.id);
      if (!id || seen[id]) return;
      seen[id] = true;
      participants.push(participant);
    });

    // Resolve self exactly once: by flag, then by id, then "nobody".
    var selfId = text(state.selfId);
    if (!selfId) {
      var flagged = participants.filter(function (p) { return p.self; })[0];
      if (flagged) selfId = text(flagged.id);
    }
    participants = participants.map(function (p) {
      var copy = {};
      Object.keys(p).forEach(function (key) { copy[key] = p[key]; });
      copy.self = text(p.id) === selfId && selfId !== '';
      return copy;
    });

    var tileOptions = {
      mode: mode,
      videoAvailable: state.videoAvailable === true,
      cameraEnabled: !!state.cameraEnabled,
      micMuted: !!state.micMuted
    };

    var model = {
      mode: mode,
      presentation: 'empty',
      pageSize: 1,
      columns: 1,
      rows: 1,
      pageCount: 1,
      pageIndex: 0,
      askedPageIndex: 0,
      autoFollowed: false,
      followSpeaker: state.followSpeaker !== false,
      speakerId: text(state.dominantId) || null,
      speakingId: text(state.speakingId) || text(state.dominantId) || null,
      pinnedIds: [],
      spotlight: null,
      pip: null,
      tiles: [],
      pages: [],
      allSlots: {},
      overflowCount: Math.max(0, participants.length - maxParticipants),
      maxParticipants: maxParticipants,
      transition: { kind: 'none', fromPage: 0, toPage: 0, direction: 0, moves: [] },
      controls: { prev: false, next: false, follow: state.followSpeaker !== false },
      notice: null
    };

    if (mode === 'audio') {
      model.notice = { tone: 'info', text: 'AUDIO CALL — CAMERAS OFF' };
    } else if (state.videoAvailable !== true) {
      model.notice = { tone: 'warn', text: 'VIDEO UNAVAILABLE — THIS CALL CARRIES AUDIO ONLY' };
    }

    if (!participants.length) return model;

    var previous = state.previous && state.previous.allSlots ? state.previous.allSlots : null;
    var askedPage = Number(state.pageIndex);
    if (!isFinite(askedPage) || askedPage < 0) askedPage = 0;
    model.askedPageIndex = Math.floor(askedPage);

    /* ---- one-to-one ------------------------------------------------------------------- */
    if (participants.length === 2) {
      var self = participants.filter(function (p) { return p.self; })[0] || null;
      var other = participants.filter(function (p) { return !p.self; })[0] || null;
      // A two-person call with an unidentified peer still renders one tile, not a fake second one.
      var remote = other || self;
      var remoteTile = tileFor(remote, tileOptions);
      remoteTile.slot = 0;
      remoteTile.page = 0;
      remoteTile.speaking = model.speakingId !== null && remoteTile.id === model.speakingId;
      if (mode === 'audio') remoteTile.badge = 'AUDIO';
      else if (!tileOptions.videoAvailable) remoteTile.badge = 'NO VIDEO';
      else if (!remoteTile.videoVisible) remoteTile.badge = 'CAMERA OFF';
      model.presentation = 'one_to_one';
      model.pageSize = 1;
      model.columns = 1;
      model.rows = 1;
      model.spotlight = remoteTile;
      model.tiles = [remoteTile];
      model.pages = [[remoteTile]];
      model.allSlots[remoteTile.id] = { page: 0, slot: 0 };
      if (self && other && text(self.id) !== text(other.id)) {
        var pip = tileFor(self, tileOptions);
        pip.slot = 1;
        if (mode === 'audio') pip.badge = 'YOU · MIC';
        else if (!pip.videoVisible) pip.badge = 'CAMERA OFF';
        model.pip = pip;
        model.allSlots[pip.id] = { page: 0, slot: 1 };
      }
      model.transition = compareTransition({}, model.allSlots, 0, 0);
      return model;
    }

    /* ---- grid -------------------------------------------------------------------------- */
    var pinnedLimit = MAX_PAGE_SIZE - 1;
    var pinnedIds = uniqueIds(state.pinnedIds)
      .filter(function (id) { return id !== selfId && participants.some(function (p) { return text(p.id) === id; }); })
      .slice(0, pinnedLimit);

    var shape = gridShape(participants.length, state.viewport);
    var pageSize = Math.min(MAX_PAGE_SIZE, shape.columns * shape.rows);
    var pinnedOnPage = Math.min(pinnedIds.length, pageSize - 1);
    var flowSlots = Math.max(1, pageSize - pinnedOnPage);

    var byId = {};
    participants.forEach(function (p) { byId[text(p.id)] = p; });

    var flow = participants.filter(function (p) { return pinnedIds.indexOf(text(p.id)) === -1; });
    var dominantId = model.speakerId && byId[model.speakerId] && pinnedIds.indexOf(model.speakerId) === -1
      ? model.speakerId
      : null;
    // Stable "speaker first, then join order": splice the speaker to the front, never sort.
    if (dominantId) {
      var at = -1;
      for (var i = 0; i < flow.length; i += 1) if (text(flow[i].id) === dominantId) { at = i; break; }
      if (at > 0) {
        var mover = flow.splice(at, 1)[0];
        flow.unshift(mover);
      }
    }

    var pageCount = Math.max(1, Math.ceil(flow.length / flowSlots));
    var pageIndex = Math.min(model.askedPageIndex, pageCount - 1);

    // The speaker was moved to the front of the flow, so the speaker is always on the first page.
    // "Follow speaker" therefore means one thing: if the viewer is reading another page when
    // somebody starts talking, the stage comes back to the page that now holds the speaker.
    if (model.followSpeaker && dominantId && pageIndex !== 0) {
      pageIndex = 0;
      model.autoFollowed = true;
    }

    var allSlots = {};
    var pages = [];
    for (var page = 0; page < pageCount; page += 1) {
      var pageTiles = [];
      var start = page * flowSlots;
      for (var slot = 0; slot < flowSlots; slot += 1) {
        var participant = flow[start + slot];
        if (!participant) continue;
        var tile = tileFor(participant, tileOptions);
        tile.page = page;
        tile.slot = slot;
        tile.speaking = model.speakingId !== null && tile.id === model.speakingId;
        if (mode === 'audio') tile.badge = tile.speaking ? 'SPEAKING' : null;
        else if (!tileOptions.videoAvailable) tile.badge = 'NO VIDEO';
        else if (!tile.videoVisible) tile.badge = 'CAMERA OFF';
        pageTiles.push(tile);
        allSlots[tile.id] = { page: page, slot: slot };
      }
      for (var pin = 0; pin < pinnedOnPage; pin += 1) {
        var pinnedParticipant = byId[pinnedIds[pin]];
        if (!pinnedParticipant) continue;
        var pinnedTile = tileFor(pinnedParticipant, tileOptions);
        pinnedTile.page = page;
        pinnedTile.slot = pageSize - 1 - pin; // bottom-right first
        pinnedTile.pinned = true;
        pinnedTile.badge = 'PINNED';
        pinnedTile.speaking = model.speakingId !== null && pinnedTile.id === model.speakingId;
        pageTiles.push(pinnedTile);
        allSlots[pinnedTile.id] = { page: page, slot: pinnedTile.slot };
      }
      pageTiles.sort(function (a, b) { return a.slot - b.slot; });
      pages.push(pageTiles);
    }

    var transition = compareTransition(previous || {}, allSlots, model.askedPageIndex, pageIndex);
    model.presentation = 'grid';
    model.pageSize = pageSize;
    model.columns = shape.columns;
    model.rows = shape.rows;
    model.pageCount = pageCount;
    model.pageIndex = pageIndex;
    model.pinnedIds = pinnedIds;
    model.tiles = pages[pageIndex] || [];
    model.pages = pages;
    model.allSlots = allSlots;
    model.controls = {
      prev: pageIndex > 0,
      next: pageIndex < pageCount - 1,
      follow: model.followSpeaker
    };
    model.transition = transition;
    return model;
  }

  /**
   * What the renderer has to animate: a page slide, people entering or leaving, or a reorder.
   * `direction` is +1 when the page index grew, -1 when it shrank, 0 for an in-page reorder.
   */
  function compareTransition(previousSlots, nextSlots, fromPage, toPage) {
    var moves = [];
    var ids = Object.keys(nextSlots);
    ids.forEach(function (id) {
      var before = previousSlots[id];
      var after = nextSlots[id];
      if (!before) moves.push({ id: id, kind: 'enter', page: after.page, slot: after.slot });
      else if (before.page !== after.page || before.slot !== after.slot) {
        moves.push({ id: id, kind: 'move', from: before, to: after });
      }
    });
    Object.keys(previousSlots).forEach(function (id) {
      if (!nextSlots[id]) moves.push({ id: id, kind: 'leave' });
    });
    var kind = 'none';
    if (fromPage !== toPage) kind = 'page';
    else if (moves.some(function (move) { return move.kind === 'enter' || move.kind === 'leave'; })) kind = 'enter';
    else if (moves.length) kind = 'reorder';
    return {
      kind: kind,
      fromPage: fromPage,
      toPage: toPage,
      direction: fromPage === toPage ? 0 : (toPage > fromPage ? 1 : -1),
      moves: moves
    };
  }

  global.SereinStageLayout = Object.freeze({
    plan: plan,
    gridShape: gridShape,
    MAX_PAGE_SIZE: MAX_PAGE_SIZE,
    DEFAULT_MAX_PARTICIPANTS: DEFAULT_MAX_PARTICIPANTS
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
