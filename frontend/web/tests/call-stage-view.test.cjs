'use strict';
// 0.5.88-dev — the renderer: pages, the speaking ring, the corner window and the FLIP move.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const LAYOUT_SOURCE = path.join(__dirname, '..', 'call-stage-layout.js');
const VIEW_SOURCE = path.join(__dirname, '..', 'call-stage-view.js');

function loadLayout() {
  const sandbox = { globalThis: {}, console };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync(LAYOUT_SOURCE, 'utf8'), sandbox, { filename: LAYOUT_SOURCE });
  return sandbox.SereinStageLayout;
}

function loadView() {
  const sandbox = { globalThis: {}, console, setTimeout };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync(VIEW_SOURCE, 'utf8'), sandbox, { filename: VIEW_SOURCE });
  return sandbox.SereinStageView;
}

const Layout = loadLayout();
const StageView = loadView();

/** A DOM small enough to reason about, with real node identity and selectable attributes. */
function fakeDocument(rectSource) {
  function makeNode(tag) {
    const node = {
      tagName: tag.toUpperCase(),
      className: '',
      children: [],
      parentNode: null,
      attributes: {},
      listeners: {},
      style: {},
      hidden: false,
      disabled: false,
      textContentValue: '',
      setAttribute(name, value) { this.attributes[name] = String(value); },
      getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null; },
      removeAttribute(name) { delete this.attributes[name]; },
      appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
      removeChild(child) {
        const index = this.children.indexOf(child);
        if (index >= 0) this.children.splice(index, 1);
        child.parentNode = null;
        return child;
      },
      addEventListener(type, handler) { (this.listeners[type] = this.listeners[type] || []).push(handler); },
      click() { (this.listeners.click || []).forEach(handler => handler({ preventDefault() {} })); },
      getBoundingClientRect() {
        return rectSource ? rectSource(this) : { left: 0, top: 0, width: 100, height: 100 };
      },
      querySelector(selector) {
        const wanted = selector.replace(/^\./, '');
        const stack = this.children.slice();
        while (stack.length) {
          const child = stack.shift();
          if (child.className.split(/\s+/).includes(wanted)) return child;
          stack.push(...child.children);
        }
        return null;
      }
    };
    Object.defineProperty(node, 'textContent', {
      get() { return this.textContentValue; },
      set(value) {
        this.textContentValue = String(value);
        this.children.forEach(child => { child.parentNode = null; });
        this.children = [];
      }
    });
    return node;
  }
  return { createElement: tag => makeNode(tag) };
}

function render(plan, options) {
  const opts = options || {};
  const document = fakeDocument(opts.rectSource);
  const root = document.createElement('div');
  const controls = [];
  const frames = [];
  const view = StageView.createView({
    document,
    root,
    onControl: control => controls.push(control),
    requestAnimationFrame: callback => { frames.push(callback); return frames.length; },
    win: { matchMedia: () => ({ matches: !!opts.reducedMotion }) }
  });
  view.render(plan);
  return { view, root, document, controls, frames };
}

function tiles(root) {
  const found = [];
  const stack = root.children.slice();
  while (stack.length) {
    const node = stack.shift();
    if (node.getAttribute('data-tile-id') !== null && node.className.includes('cs-tile')) found.push(node);
    stack.push(...node.children);
  }
  return found;
}

const eleven = [];
for (let i = 0; i < 11; i += 1) eleven.push({ id: i === 0 ? 'self' : 'p' + i, name: i === 0 ? 'You' : 'Person ' + i, self: i === 0 });

test('a paged grid renders every page and shows which one you are on', () => {
  const plan = Layout.plan({ participants: eleven, mode: 'audio', viewport: { width: 1280, height: 720 } });
  const { root, view } = render(plan);
  const shell = view.element;
  assert.equal(shell.getAttribute('data-presentation'), 'grid');
  assert.equal(shell.getAttribute('data-mode'), 'audio');
  const track = shell.children[0].children[0];
  assert.equal(track.getAttribute('data-pages'), '2');
  // All nine + one second-page tiles exist, so a page change is a slide, not a rebuild.
  assert.equal(tiles(root).length, 11, 'nine on the first page and two on the second');
  assert.equal(track.style.transform, 'translateX(0%)');
  assert.equal(view.render(Object.assign({}, plan, { pageIndex: 1 })).getAttribute('data-presentation'), 'grid');
  assert.equal(track.style.transform, 'translateX(-100%)');
  view.destroy();
});

test('page arrows and the follow toggle report what the viewer did', () => {
  const plan = Layout.plan({ participants: eleven, mode: 'audio', viewport: { width: 1280, height: 720 } });
  const { view, controls } = render(plan);
  const buttons = view.element.children[1].children;
  const [prev, , next, follow] = buttons;
  assert.equal(prev.disabled, true, 'there is no page before the first');
  assert.equal(next.disabled, false);
  next.click();
  prev.click();
  follow.click();
  assert.deepEqual(controls, ['page-next', 'page-prev', 'follow']);
  view.destroy();
});

test('the speaker gets the ring, the pinned person gets the corner, audio hides video', () => {
  const plan = Layout.plan({
    participants: eleven, mode: 'audio', dominantId: 'p4', speakingId: 'p4', pinnedIds: ['p7'],
    viewport: { width: 1280, height: 720 }
  });
  const { view } = render(plan);
  const nodes = tiles(view.element);
  const speaker = nodes.filter(node => node.getAttribute('data-tile-id') === 'p4')[0];
  assert.equal(speaker.getAttribute('data-speaking'), 'true');
  assert.equal(speaker.getAttribute('data-video'), 'placeholder');
  const pinned = nodes.filter(node => node.getAttribute('data-tile-id') === 'p7')[0];
  assert.equal(pinned.getAttribute('data-pinned'), 'true');
  assert.equal(pinned.getAttribute('data-slot'), String(plan.pageSize - 1));
  assert.equal(view.element.getAttribute('data-mode'), 'audio');
  view.destroy();
});

test('a one-to-one video call shrinks your own feed into the corner window once', () => {
  const participants = [
    { id: 'self', name: 'You', self: true },
    { id: 'p1', name: 'Person 1', videoLive: true }
  ];
  const plan = Layout.plan({ participants, mode: 'video', videoAvailable: true, cameraEnabled: true });
  const { view } = render(plan);
  const pip = view.element.querySelector('.cs-pip');
  assert.ok(pip, 'your own feed has its own window');
  assert.equal(pip.getAttribute('data-state'), 'entering', 'the first frame animates the shrink');
  const again = Object.assign({}, plan, { pipEntering: false });
  view.render(again);
  assert.equal(view.element.querySelector('.cs-pip').getAttribute('data-state'), 'idle');
  view.destroy();

  const audio = Layout.plan({ participants, mode: 'audio', videoAvailable: false });
  const audioScene = render(audio);
  assert.equal(audioScene.view.element.querySelector('.cs-pip') !== null, true, 'an audio call keeps a mic-only corner');
  assert.equal(audioScene.view.element.getAttribute('data-mode'), 'audio');
  audioScene.view.destroy();
});

test('a reorder animates from the old position instead of jumping', () => {
  const quiet = Layout.plan({ participants: eleven, mode: 'audio', viewport: { width: 1280, height: 720 } });
  // Like a real browser: a tile's position is where it sits in its parent grid right now, so the
  // old nodes measured before the re-render still report their old slots.
  const rectSource = node => {
    if (!node.className || !node.className.includes('cs-tile')) return { left: 0, top: 0, width: 0, height: 0 };
    const siblings = node.parentNode ? node.parentNode.children : [];
    const slot = siblings.indexOf(node);
    return { left: (slot % 3) * 100, top: Math.floor(slot / 3) * 100, width: 90, height: 90 };
  };
  const { view, frames } = render(quiet, { rectSource });
  const speaking = Layout.plan({
    participants: eleven, mode: 'audio', dominantId: 'p5', speakingId: 'p5', previous: quiet,
    viewport: { width: 1280, height: 720 }
  });
  assert.equal(speaking.transition.kind, 'reorder');
  view.render(speaking);
  const moved = tiles(view.element).filter(node => node.getAttribute('data-tile-id') === 'p5')[0];
  assert.match(String(moved.style.transform), /translate\(/);
  assert.equal(frames.length, 1, 'one animation frame is scheduled to ease the tile home');
  frames[0]();
  assert.equal(moved.style.transform, 'translate(0,0)');
  assert.match(String(moved.style.transition), /transform/);
  view.destroy();
});

test('reduced motion skips the animation but still renders the layout', () => {
  const quiet = Layout.plan({ participants: eleven, mode: 'audio', viewport: { width: 1280, height: 720 } });
  const rectSource = node => ({ left: node.getAttribute('data-tile-id') === 'p5' ? 300 : 0, top: 0, width: 90, height: 90 });
  const { view, frames } = render(quiet, { rectSource, reducedMotion: true });
  const speaking = Layout.plan({
    participants: eleven, mode: 'audio', dominantId: 'p5', previous: quiet, viewport: { width: 1280, height: 720 }
  });
  view.render(speaking);
  assert.equal(frames.length, 0);
  assert.equal(tiles(view.element)[0].getAttribute('data-tile-id'), 'p5', 'the order is still correct');
  view.destroy();
});

test('destroy removes the shell and stops responding', () => {
  const plan = Layout.plan({ participants: eleven, mode: 'audio', viewport: { width: 1280, height: 720 } });
  const { view, root } = render(plan);
  assert.equal(root.children.length, 1);
  view.destroy();
  assert.equal(root.children.length, 0);
  assert.equal(view.render(plan), null);
});
