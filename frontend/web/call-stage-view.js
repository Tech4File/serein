/*
 * SereinStageView — draws a stage plan and animates the moves.
 *
 * The plan says where each tile belongs; this module makes the transition between two plans look
 * like one continuous movement instead of a flicker of new divs. Three animations, nothing else:
 *
 *   reorder   FLIP: measure each tile, re-place it, then ease from its old position to its new one.
 *   page      the carousel slides sideways; the layout of each page does not change underneath.
 *   pip       your own video starts full size (a video call that just connected) and shrinks into
 *             the corner window; an audio call never opens a video window at all.
 *
 * It renders no video and starts no camera. Every remote tile is a named placeholder until a real
 * frame has been authenticated somewhere else in the stack, so nothing here can claim a stream.
 */
(function (global) {
  'use strict';

  var REDUCED_MOTION_QUERY = '(prefers-reduced-motion: reduce)';

  function text(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function el(document, tag, className, attrs) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    var map = attrs || {};
    Object.keys(map).forEach(function (key) {
      var value = map[key];
      if (value === null || value === undefined || value === false) return;
      if (key === 'text') node.textContent = value;
      else node.setAttribute(key, value === true ? '' : String(value));
    });
    return node;
  }

  function prefersReducedMotion(win) {
    try {
      var media = win && typeof win.matchMedia === 'function' ? win.matchMedia(REDUCED_MOTION_QUERY) : null;
      return !!(media && media.matches);
    } catch (error) {
      return false;
    }
  }

  function createView(options) {
    var opts = options || {};
    var document = opts.document;
    var root = opts.root;
    var onControl = typeof opts.onControl === 'function' ? opts.onControl : function () {};
    var win = opts.win || global;
    var raf = typeof opts.requestAnimationFrame === 'function'
      ? opts.requestAnimationFrame
      : (typeof win.requestAnimationFrame === 'function'
        ? function (fn) { return win.requestAnimationFrame(fn); }
        : function (fn) { return setTimeout(fn, 16); });
    if (!document || !root) throw new TypeError('createView needs a document and a root element.');

    var shell = el(document, 'div', 'cs-stage', { role: 'group', 'aria-label': 'Call participants' });
    var viewport = el(document, 'div', 'cs-viewport');
    var track = el(document, 'div', 'cs-track');
    var bar = el(document, 'div', 'cs-page-bar');
    var prevButton = el(document, 'button', 'cs-page-btn', { type: 'button', 'data-control': 'page-prev', 'aria-label': 'Previous page of participants', text: '‹' });
    var label = el(document, 'span', 'cs-page-label', { 'aria-live': 'polite' });
    var nextButton = el(document, 'button', 'cs-page-btn', { type: 'button', 'data-control': 'page-next', 'aria-label': 'Next page of participants', text: '›' });
    var followButton = el(document, 'button', 'cs-follow', { type: 'button', 'data-control': 'follow', 'aria-pressed': 'true', text: 'Follow speaker' });
    viewport.appendChild(track);
    bar.appendChild(prevButton);
    bar.appendChild(label);
    bar.appendChild(nextButton);
    bar.appendChild(followButton);
    shell.appendChild(viewport);
    shell.appendChild(bar);
    root.appendChild(shell);

    [prevButton, nextButton, followButton].forEach(function (button) {
      button.addEventListener('click', function (event) {
        if (event && typeof event.preventDefault === 'function') event.preventDefault();
        onControl(button.getAttribute('data-control'));
      });
    });

    var tileNodes = {};      // id -> element, reused across renders
    var lastPlan = null;
    var lastSignature = '';
    var destroyed = false;

    function rectOf(node) {
      if (!node || typeof node.getBoundingClientRect !== 'function') return null;
      var rect = node.getBoundingClientRect();
      if (!rect || !isFinite(rect.left) || !isFinite(rect.top)) return null;
      return { left: rect.left, top: rect.top, width: rect.width, height: rect.height };
    }

    function tileNode(tile, model) {
      var node = el(document, 'div', 'cs-tile', { 'data-tile-id': tile.id, 'data-slot': tile.slot });
      if (tile.kind === 'self') node.setAttribute('data-self', 'true');
      if (tile.pinned) node.setAttribute('data-pinned', 'true');
      if (tile.speaking) node.setAttribute('data-speaking', 'true');
      if (tile.muted) node.setAttribute('data-muted', 'true');
      node.setAttribute('data-video', tile.videoVisible ? 'live' : 'placeholder');
      var avatar = el(document, 'div', 'cs-avatar', { 'aria-hidden': 'true', text: tile.initials });
      var name = el(document, 'p', 'cs-name', { text: tile.name });
      node.appendChild(avatar);
      node.appendChild(name);
      if (tile.badge) node.appendChild(el(document, 'span', 'cs-badge', { text: tile.badge }));
      if (tile.speaking) node.appendChild(el(document, 'span', 'cs-speaking-ring', { 'aria-hidden': 'true' }));
      var label = tile.name + (tile.kind === 'self' ? ' (you)' : '')
        + (tile.pinned ? ', pinned' : '') + (tile.speaking ? ', speaking' : '')
        + (tile.videoVisible ? '' : ', no video');
      node.setAttribute('aria-label', label);
      return node;
    }

    function renderPages(model) {
      track.textContent = '';
      var pages = Array.isArray(model.pages) ? model.pages : [];
      pages.forEach(function (pageTiles, index) {
        var page = el(document, 'div', 'cs-page', { 'data-page': index, 'aria-hidden': index === model.pageIndex ? null : 'true' });
        var grid = el(document, 'div', 'cs-grid', { style: '--cs-cols:' + model.columns + ';--cs-rows:' + model.rows });
        pageTiles.forEach(function (tile) {
          var node = tileNode(tile, model);
          grid.appendChild(node);
          tileNodes[tile.id] = node;
        });
        page.appendChild(grid);
        track.appendChild(page);
      });
      track.setAttribute('data-pages', String(pages.length || 1));
    }

    function renderPip(model, entering) {
      var existing = shell.querySelector ? shell.querySelector('.cs-pip') : null;
      if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
      if (!model.pip) return;
      var pip = el(document, 'div', 'cs-pip', {
        'data-tile-id': model.pip.id,
        'data-state': entering ? 'entering' : 'idle',
        'aria-label': (model.pip.name || 'You') + ' (you)' + (model.pip.videoVisible ? '' : ', camera off')
      });
      pip.appendChild(el(document, 'div', 'cs-avatar', { 'aria-hidden': 'true', text: model.pip.initials }));
      if (model.pip.badge) pip.appendChild(el(document, 'span', 'cs-badge', { text: model.pip.badge }));
      viewport.appendChild(pip);
    }

    function applyFlip(before, model) {
      if (!before || prefersReducedMotion(win)) return;
      var moves = (model.transition && model.transition.moves) || [];
      if (!moves.length) return;
      var pending = [];
      moves.forEach(function (move) {
        if (move.kind !== 'move' || !move.from || !move.to || move.from.page !== move.to.page) return;
        var node = tileNodes[move.id];
        var was = before[move.id];
        var now = rectOf(node);
        if (!node || !was || !now) return;
        var dx = was.left - now.left;
        var dy = was.top - now.top;
        if (!dx && !dy) return;
        node.style.transition = 'none';
        node.style.transform = 'translate(' + dx + 'px,' + dy + 'px)';
        pending.push(node);
      });
      if (!pending.length) return;
      raf(function () {
        if (destroyed) return;
        pending.forEach(function (node) {
          node.style.transition = 'transform 260ms cubic-bezier(.2,.8,.2,1)';
          node.style.transform = 'translate(0,0)';
        });
      });
    }

    function measureTiles() {
      var rects = {};
      Object.keys(tileNodes).forEach(function (id) {
        var rect = rectOf(tileNodes[id]);
        if (rect) rects[id] = rect;
      });
      return rects;
    }

    function render(model) {
      if (destroyed || !model) return null;
      var plan = model;
      var signature = JSON.stringify({
        presentation: plan.presentation,
        pages: (plan.pages || []).map(function (page) { return page.map(function (t) { return t.id; }); }),
        speaking: plan.speakingId,
        mode: plan.mode,
        pinned: plan.pinnedIds
      });
      var before = lastPlan ? measureTiles() : null;
      var structural = signature !== lastSignature;

      // The corner window animates (the shrink from full frame) only when it first appears.
      var pipEntering = !!(plan.pip && (!lastPlan || !lastPlan.pip));
      if (structural) {
        tileNodes = {};
        renderPages(plan);
      }
      renderPip(plan, pipEntering);

      var pageIndex = plan.pageIndex || 0;
      track.style.transform = 'translateX(' + (-100 * pageIndex) + '%)';
      shell.setAttribute('data-presentation', plan.presentation || 'grid');
      shell.setAttribute('data-mode', plan.mode || 'audio');
      shell.setAttribute('data-transition', (plan.transition && plan.transition.kind) || 'none');

      var pageCount = plan.pageCount || 1;
      var paged = plan.presentation === 'grid' && pageCount > 1;
      bar.hidden = !paged;
      prevButton.disabled = !(plan.controls && plan.controls.prev);
      nextButton.disabled = !(plan.controls && plan.controls.next);
      followButton.setAttribute('aria-pressed', plan.followSpeaker ? 'true' : 'false');
      label.textContent = paged ? (pageIndex + 1) + '/' + pageCount : '';

      if (before && plan.transition && plan.transition.kind === 'reorder') applyFlip(before, plan);
      lastSignature = signature;
      lastPlan = plan;
      return shell;
    }

    function destroy() {
      destroyed = true;
      tileNodes = {};
      if (shell.parentNode) shell.parentNode.removeChild(shell);
      lastPlan = null;
      lastSignature = '';
    }

    return Object.freeze({ render: render, destroy: destroy, element: shell });
  }

  global.SereinStageView = Object.freeze({ createView: createView });
})(typeof globalThis !== 'undefined' ? globalThis : this);
