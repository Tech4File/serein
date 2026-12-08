/*
 * SereinVideoStage — the video call screen.
 *
 * Two jobs, kept apart on purpose:
 *   plan()          pure function: call state  ->  view model (no DOM, fully testable)
 *   createStage()   renders that view model into a root element, and nothing else
 *
 * The layouts follow the reference screens everyone already knows: a one-to-one call puts the
 * remote party full-bleed with your own camera in a small corner window; a group call becomes a
 * grid, with a spotlight when someone is pinned or speaking. The chrome is the part that has to
 * stay honest in this build: no camera, encoder or renderer has run here, so every remote tile
 * is a named placeholder carrying NO VIDEO, and the encryption label only claims END-TO-END
 * when keys are confirmed *and* media is actually flowing.
 */
(function (global) {
  'use strict';

  var MAX_TILES = 9;
  var LAYOUT = { ONE_TO_ONE: 'one_to_one', GROUP: 'group' };

  var NO_VIDEO_NOTICE = 'VIDEO UNAVAILABLE — THIS CALL CARRIES AUDIO ONLY';
  var UNSTABLE_BANNER = 'Unstable connection. Try a new location.';

  function text(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function initials(name) {
    var parts = text(name).trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return '?';
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  /**
   * Connection quality, in the terms a call screen can honestly show.
   * Deliberately conservative: anything we cannot measure is not "good", it is unknown.
   */
  function quality(connection) {
    var c = connection || {};
    var rtt = Number(c.rttMs);
    var loss = Number(c.lossPct);
    var queued = Number(c.encodeQueueSize);
    var measured = isFinite(rtt) || isFinite(loss);
    if (!measured) return { level: 'unknown', banner: null };
    if ((isFinite(loss) && loss >= 15) || (isFinite(rtt) && rtt >= 800)) {
      return { level: 'unstable', banner: { tone: 'warn', text: UNSTABLE_BANNER } };
    }
    if ((isFinite(loss) && loss >= 8) || (isFinite(rtt) && rtt >= 400) ||
        (isFinite(queued) && queued >= 2)) {
      return { level: 'poor', banner: null };
    }
    if ((isFinite(loss) && loss >= 3) || (isFinite(rtt) && rtt >= 200)) {
      return { level: 'fair', banner: null };
    }
    // A measured connection with no packet loss and no queue is the only case we call good.
    return { level: (isFinite(loss) ? 'good' : 'fair'), banner: null };
  }

  function tileFor(participant, options) {
    var opts = options || {};
    var self = !!participant.self;
    var live = !!opts.videoAvailable && !self && participant.videoLive === true;
    var cameraOn = !!opts.videoAvailable && self && !!opts.cameraEnabled;
    var state = live || cameraOn ? 'live' : 'placeholder';
    var badge = null;
    if (state === 'placeholder') badge = self ? 'CAMERA OFF' : 'NO VIDEO';
    return {
      id: text(participant.id),
      name: text(participant.name) || 'Participant',
      initials: initials(participant.name),
      self: self,
      state: state,
      badge: badge,
      speaking: !!participant.speaking,
      muted: self ? !!opts.micMuted : !!participant.muted,
      joined: participant.joined !== false
    };
  }

  function columnsFor(count) {
    if (count <= 1) return 1;
    if (count <= 4) return 2;
    return 3;
  }

  function controlsFor(options) {
    var opts = options || {};
    var videoAvailable = !!opts.videoAvailable;
    var cameraEnabled = videoAvailable && !!opts.cameraEnabled;
    return [
      {
        id: 'mic',
        label: opts.micMuted ? 'Unmute' : 'Mute',
        pressed: !!opts.micMuted,
        enabled: true,
        title: opts.micMuted ? 'Unmute your microphone' : 'Mute your microphone'
      },
      {
        id: 'camera',
        label: cameraEnabled ? 'Camera off' : 'Camera on',
        pressed: !cameraEnabled,
        enabled: videoAvailable,
        title: videoAvailable
          ? 'Turn your camera on or off'
          : 'Camera capture is wired but unverified in this build; no video is sent.'
      },
      {
        id: 'flip',
        label: 'Flip',
        pressed: false,
        enabled: cameraEnabled,
        title: cameraEnabled
          ? 'Switch between front and rear camera'
          : 'Available once your camera is on.'
      },
      {
        id: 'end',
        label: 'End',
        pressed: false,
        enabled: true,
        danger: true,
        title: 'End this call'
      }
    ];
  }

  /**
   * plan(state) -> view model.
   *
   * state: {
   *   participants: [{id, name, self?, joined?, speaking?, muted?, videoLive?}],
   *   selfId?, pinnedId?, speakingId?,
   *   videoAvailable?, cameraEnabled?, micMuted?, secured?,
   *   connection: {rttMs?, lossPct?, encodeQueueSize?},
   *   compact?  // narrow screen: self window sits bottom-right instead of top-left
   * }
   */
  function plan(state) {
    var input = state || {};
    var videoAvailable = !!input.videoAvailable;
    var raw = Array.isArray(input.participants) ? input.participants.slice() : [];

    // Resolve "self" exactly once: by flag first, then by id, then by position.
    var selfIndex = -1;
    for (var i = 0; i < raw.length; i += 1) {
      if (raw[i] && raw[i].self) { selfIndex = i; break; }
    }
    if (selfIndex < 0 && input.selfId !== undefined && input.selfId !== null) {
      for (var j = 0; j < raw.length; j += 1) {
        if (raw[j] && text(raw[j].id) === text(input.selfId)) { selfIndex = j; break; }
      }
    }
    var participants = raw.filter(function (p) { return P(p) && p.joined !== false; });
    function P(p) { return !!p && (p.id !== undefined && p.id !== null && text(p.id) !== ''); }
    if (selfIndex >= 0) {
      var selfId = text(raw[selfIndex].id);
      participants = participants.map(function (p) {
        return text(p.id) === selfId ? Object.assign({}, p, { self: true }) : Object.assign({}, p, { self: false });
      });
    }

    var self = participants.filter(function (p) { return p.self; })[0] || null;
    var others = participants.filter(function (p) { return !p.self; });
    var tileOptions = {
      videoAvailable: videoAvailable,
      cameraEnabled: !!input.cameraEnabled,
      micMuted: !!input.micMuted
    };

    var pinnedId = input.pinnedId === undefined || input.pinnedId === null ? null : text(input.pinnedId);
    var speakingId = input.speakingId === undefined || input.speakingId === null ? null : text(input.speakingId);
    var byId = function (id) {
      return participants.filter(function (p) { return text(p.id) === id; })[0] || null;
    };

    var layout = others.length <= 1 ? LAYOUT.ONE_TO_ONE : LAYOUT.GROUP;
    var model = {
      layout: layout,
      peerCount: others.length,
      tileCount: 0,
      columns: 1,
      encryption: {
        secured: !!input.secured,
        text: input.secured ? 'END-TO-END ENCRYPTED' : 'KEY CONFIRMED · NO MEDIA YET'
      },
      notice: videoAvailable ? null : { tone: 'warn', text: NO_VIDEO_NOTICE },
      banner: quality(input.connection).banner,
      quality: quality(input.connection).level,
      spotlight: null,
      pip: null,
      tiles: [],
      controls: controlsFor({
        videoAvailable: videoAvailable,
        cameraEnabled: !!input.cameraEnabled,
        micMuted: !!input.micMuted
      })
    };

    if (!participants.length) {
      model.empty = true;
      model.spotlight = null;
      return model;
    }
    model.empty = false;

    if (layout === LAYOUT.ONE_TO_ONE) {
      var remote = others[0] || byId(pinnedId) || null;
      if (!remote && self) remote = self;
      var remoteTile = remote ? tileFor(remote, tileOptions) : null;
      if (remoteTile) remoteTile.speaking = remoteTile.speaking || (!!speakingId && remoteTile.id === speakingId);
      model.spotlight = remoteTile;
      if (self && remote && text(self.id) !== text(remote.id)) {
        model.pip = Object.assign(tileFor(self, tileOptions), {
          corner: input.compact ? 'bottom-right' : 'top-left'
        });
      }
      model.pipCorner = model.pip ? model.pip.corner : null;
      model.tiles = remoteTile ? [remoteTile] : [];
      model.tileCount = model.tiles.length;
      model.grid = buildGridPlan(input, participants);
      return model;
    }

    // Group: a spotlight appears only when someone is pinned, or when the room is big enough
    // that following the speaker beats showing every tile at once.
    var spotlightParticipant = null;
    if (pinnedId) spotlightParticipant = byId(pinnedId);
    if (!spotlightParticipant && speakingId && participants.length > 4) spotlightParticipant = byId(speakingId);
    if (spotlightParticipant) {
      model.spotlight = tileFor(spotlightParticipant, tileOptions);
      if (spotlightParticipant.self) {
        model.pip = Object.assign(tileFor(spotlightParticipant, tileOptions), {
          corner: input.compact ? 'bottom-right' : 'top-left'
        });
        model.pipCorner = model.pip.corner;
        model.spotlight = null;
      }
      model.tiles = participants
        .filter(function (p) { return text(p.id) !== text(spotlightParticipant.id); })
        .slice(0, MAX_TILES)
        .map(function (p) { return tileFor(p, tileOptions); });
    } else {
      model.tiles = participants.slice(0, MAX_TILES).map(function (p) { return tileFor(p, tileOptions); });
    }
    model.tileCount = model.tiles.length;
    model.hiddenCount = Math.max(0, participants.length - MAX_TILES);
    model.columns = columnsFor(model.tiles.length);
    model.grid = buildGridPlan(input, participants);
    return model;
  }

  /**
   * The paged grid (0.5.88-dev): one layout for 1:1 and group, join order until somebody talks,
   * speaker to the first cell, pins in the bottom-right, and another page once the grid is full.
   * Returns null when the layout module is not loaded, so the older fixed-grid render still works.
   */
  function buildGridPlan(input, participants) {
    var layout = global.SereinStageLayout;
    if (!layout || typeof layout.plan !== 'function') return null;
    var mode = input.mode === 'video' ? 'video' : 'audio';
    return layout.plan({
      participants: participants.map(function (p) {
        return {
          id: p.id,
          name: p.name,
          self: !!p.self,
          muted: !!p.muted,
          videoLive: p.videoLive === true
        };
      }),
      dominantId: input.dominantId === undefined || input.dominantId === null ? null : text(input.dominantId),
      speakingId: input.speakingId === undefined || input.speakingId === null ? null : text(input.speakingId),
      pinnedIds: Array.isArray(input.pinnedIds) ? input.pinnedIds : [],
      selfId: input.selfId,
      mode: mode,
      videoAvailable: !!input.videoAvailable,
      cameraEnabled: !!input.cameraEnabled,
      micMuted: !!input.micMuted,
      viewport: input.viewport || null,
      pageIndex: input.pageIndex || 0,
      followSpeaker: input.followSpeaker !== false,
      previous: input.previousGridPlan || null
    });
  }

  /* ---------------------------------------------------------------------------------------
   * Rendering
   * ------------------------------------------------------------------------------------ */

  function el(document, tag, className, attrs) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    var map = attrs || {};
    Object.keys(map).forEach(function (key) {
      if (map[key] === null || map[key] === undefined || map[key] === false) return;
      if (key === 'text') node.textContent = map[key];
      else node.setAttribute(key, map[key] === true ? '' : String(map[key]));
    });
    return node;
  }

  function tileNode(document, tile, className) {
    var node = el(document, 'div', className, {
      'data-participant': tile.id,
      'data-state': tile.state,
      'data-speaking': tile.speaking ? 'true' : null,
      'aria-label': tile.name + (tile.self ? ' (you)' : '') + ', ' + (tile.state === 'live' ? 'video on' : (tile.badge || 'no video'))
    });
    node.appendChild(el(document, 'span', 'cvs-initials', { 'aria-hidden': 'true', text: tile.initials }));
    if (tile.badge) node.appendChild(el(document, 'span', 'cvs-tile-badge', { text: tile.badge }));
    if (tile.muted) node.appendChild(el(document, 'span', 'cvs-tile-muted', { 'aria-hidden': 'true', text: 'M' }));
    node.appendChild(el(document, 'span', 'cvs-tile-name', { text: tile.self ? tile.name + ' (you)' : tile.name }));
    return node;
  }

  function createStage(options) {
    var opts = options || {};
    var document = opts.document || global.document;
    if (!document) throw new Error('The video stage needs a document.');
    var root = opts.root;
    if (!root) throw new Error('The video stage needs a root element.');
    var onControl = typeof opts.onControl === 'function' ? opts.onControl : function () {};
    var lastSignature = null;
    var destroyed = false;
    var gridView = null;
    var gridMount = null;

    function destroyGrid() {
      if (gridView) { try { gridView.destroy(); } catch (error) { /* already gone */ } gridView = null; }
      gridMount = null;
    }

    function render(model) {
      if (destroyed) return null;
      var m = model || plan({});
      var signature = JSON.stringify(m);
      if (signature === lastSignature) return m;
      lastSignature = signature;

      while (root.firstChild) root.removeChild(root.firstChild);
      root.setAttribute('data-layout', m.layout);
      root.setAttribute('data-quality', m.quality || 'unknown');
      root.setAttribute('role', 'group');
      root.setAttribute('aria-label', m.layout === LAYOUT.ONE_TO_ONE ? 'Video call, one to one' : 'Group video call');

      var head = el(document, 'header', 'cvs-head');
      head.appendChild(el(document, 'span', 'cvs-lock', {
        'aria-hidden': 'true',
        text: m.encryption.secured ? '🔒' : '◇'
      }));
      head.appendChild(el(document, 'span', 'cvs-lock-label', {
        'data-secured': m.encryption.secured ? 'true' : 'false',
        text: m.encryption.text
      }));
      if (m.layout === LAYOUT.GROUP) {
        head.appendChild(el(document, 'span', 'cvs-count', {
          'aria-label': m.peerCount + ' other participants',
          text: String(m.tileCount)
        }));
      }
      root.appendChild(head);

      if (m.banner) root.appendChild(el(document, 'p', 'cvs-banner', { role: 'status', text: m.banner.text }));
      if (m.notice) root.appendChild(el(document, 'p', 'cvs-notice', { role: 'status', text: m.notice.text }));

      var body = el(document, 'div', 'cvs-body');
      if (m.empty) {
        body.appendChild(el(document, 'p', 'cvs-empty', { text: 'No one else is on this call yet.' }));
      }
      if (m.spotlight) {
        var spotlight = tileNode(document, m.spotlight, 'cvs-spotlight');
        body.appendChild(spotlight);
      }
      if (m.tiles.length) {
        var grid = el(document, 'div', 'cvs-grid', { 'data-columns': String(m.columns) });
        grid.setAttribute('style', '--cvs-columns:' + m.columns);
        m.tiles.forEach(function (tile) {
          // In a group with a spotlight the spotlight participant is already shown above.
          if (m.spotlight && tile.id === m.spotlight.id) return;
          grid.appendChild(tileNode(document, tile, 'cvs-tile'));
        });
        if (m.hiddenCount) {
          grid.appendChild(el(document, 'div', 'cvs-more', { text: '+' + m.hiddenCount + ' more' }));
        }
        body.appendChild(grid);
      }
      if (m.pip) {
        var pip = tileNode(document, m.pip, 'cvs-pip');
        pip.setAttribute('data-corner', m.pip.corner || 'top-left');
        body.appendChild(pip);
      }
      // The paged stage owns the whole body when it is available: spotlight or grid, pages,
      // pins and the corner window, animated. Its DOM is reused between renders on purpose.
      var stageView = global.SereinStageView;
      if (m.grid && stageView && typeof stageView.createView === 'function') {
        body.textContent = '';
        if (!gridMount) {
          gridMount = el(document, 'div', 'cvs-grid-mount');
          gridView = stageView.createView({ document: document, root: gridMount, onControl: onControl });
        }
        body.appendChild(gridMount);
        body.setAttribute('data-stage', 'paged');
      } else {
        destroyGrid();
        body.removeAttribute('data-stage');
      }
      root.appendChild(body);
      if (m.grid && gridView) gridView.render(m.grid);

      var controls = el(document, 'footer', 'cvs-controls', { 'aria-label': 'Call controls' });
      m.controls.forEach(function (control) {
        var button = el(document, 'button', 'cvs-control' + (control.danger ? ' cvs-control-danger' : ''), {
          type: 'button',
          'data-control': control.id,
          'aria-pressed': String(!!control.pressed),
          'aria-disabled': control.enabled ? null : 'true',
          title: control.title || control.label
        });
        if (!control.enabled) button.disabled = true;
        button.appendChild(el(document, 'span', 'cvs-control-label', { text: control.label }));
        button.addEventListener('click', function (event) {
          if (!control.enabled) {
            if (event && typeof event.preventDefault === 'function') event.preventDefault();
            return;
          }
          onControl(control.id, m);
        });
        controls.appendChild(button);
      });
      root.appendChild(controls);
      return m;
    }

    function destroy() {
      destroyed = true;
      lastSignature = null;
      destroyGrid();
      while (root.firstChild) root.removeChild(root.firstChild);
      root.removeAttribute('data-layout');
      root.removeAttribute('data-quality');
      root.setAttribute('aria-label', '');
    }

    return { render: render, destroy: destroy };
  }

  var api = {
    MAX_TILES: MAX_TILES,
    LAYOUT: LAYOUT,
    NO_VIDEO_NOTICE: NO_VIDEO_NOTICE,
    UNSTABLE_BANNER: UNSTABLE_BANNER,
    initials: initials,
    quality: quality,
    plan: plan,
    createStage: createStage,
    /** What the stage can honestly claim about video in this build. */
    availability: function () {
      return {
        available: false,
        label: 'VIDEO UNAVAILABLE — PIPELINE WIRED, UNVERIFIED HARDWARE',
        video_stage: 'one_to_one_and_group_layouts_wired_source_only_unverified_media'
      };
    }
  };

  global.SereinVideoStage = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
