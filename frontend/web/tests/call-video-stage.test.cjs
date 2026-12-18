'use strict';
// 0.5.82-dev — the video call screen: layouts, chrome and controls.
//
// plan() is pure, so most of these tests never touch a DOM. The rendering tests use the small
// fake document below, which is deliberately dumb: it records what a real browser would have
// built and lets a test click a button.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = path.join(__dirname, '..', 'call-video-stage.js');

function load() {
  const code = fs.readFileSync(SOURCE, 'utf8');
  const sandbox = { console, module: { exports: {} } };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { filename: 'call-video-stage.js' });
  assert.ok(sandbox.SereinVideoStage, 'the stage module registered itself');
  return sandbox.SereinVideoStage;
}

class FakeNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.className = '';
    this.attributes = {};
    this.children = [];
    this.listeners = {};
    this.textContent = '';
    this.disabled = false;
    this.parent = null;
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  removeAttribute(name) { delete this.attributes[name]; }
  getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null; }
  appendChild(child) { this.children.push(child); child.parent = this; return child; }
  removeChild(child) {
    const index = this.children.indexOf(child);
    if (index < 0) throw new Error('removeChild: not a child');
    this.children.splice(index, 1);
    child.parent = null;
    return child;
  }
  get firstChild() { return this.children[0] || null; }
  addEventListener(type, handler) { (this.listeners[type] = this.listeners[type] || []).push(handler); }
  click() {
    const handlers = this.listeners.click || [];
    let prevented = false;
    const event = { preventDefault() { prevented = true; } };
    handlers.forEach((handler) => handler(event));
    return prevented;
  }
  all(predicate) {
    const out = [];
    (function walk(node) {
      node.children.forEach((child) => { if (predicate(child)) out.push(child); walk(child); });
    })(this);
    return out;
  }
  byClass(name) { return this.all((node) => node.className.split(/\s+/).includes(name)); }
  byTag(tag) { return this.all((node) => node.tagName === String(tag).toUpperCase()); }
}

function fakeDocument() {
  return { createElement: (tag) => new FakeNode(tag) };
}

const SELF = { id: 'u-self', name: 'You Person', self: true };
const A = { id: 'u-a', name: 'Asha Rao' };
const B = { id: 'u-b', name: 'Bilal Khan' };
const C = { id: 'u-c', name: 'Chen Wei' };
const D = { id: 'u-d', name: 'Dana Ortiz' };
const E = { id: 'u-e', name: 'Emeka Obi' };

test('a one-to-one call shows the other party full-bleed and self in a corner window', () => {
  const stage = load();
  const desktop = stage.plan({ participants: [SELF, A], connection: { rttMs: 40, lossPct: 0 } });
  assert.equal(desktop.layout, 'one_to_one');
  assert.equal(desktop.spotlight.name, 'Asha Rao');
  assert.equal(desktop.pip.self, true);
  assert.equal(desktop.pip.corner, 'top-left', 'desktop puts your own window top-left');
  assert.equal(desktop.tiles.length, 1);
  assert.equal(desktop.columns, 1);

  const phone = stage.plan({ participants: [SELF, A], compact: true });
  assert.equal(phone.pip.corner, 'bottom-right', 'narrow screens put your own window bottom-right');

  // Self is recognised by flag, by id, or by position — never twice.
  const byId = stage.plan({ participants: [A, SELF], selfId: 'u-self' });
  assert.equal(byId.spotlight.name, 'Asha Rao');
  assert.equal(byId.pip.self, true);
  const selfFlagged = stage.plan({ participants: [{ id: 'u-a', name: 'Asha Rao' }, { id: 'u-z', name: 'Zed', self: true }] });
  assert.equal(selfFlagged.spotlight.name, 'Asha Rao');
});

test('a group call becomes a grid, two columns up to four tiles and three above', () => {
  const stage = load();
  const three = stage.plan({ participants: [SELF, A, B] });
  assert.equal(three.layout, 'group');
  assert.equal(three.tileCount, 3);
  assert.equal(three.columns, 2);
  assert.equal(three.spotlight, null);

  const four = stage.plan({ participants: [SELF, A, B, C] });
  assert.equal(four.columns, 2);

  const five = stage.plan({ participants: [SELF, A, B, C, D] });
  assert.equal(five.columns, 3);
  assert.equal(five.tileCount, 5);
  assert.equal(five.peerCount, 4);

  // The stage never renders more than MAX_TILES and says how many it hid.
  const many = [SELF, A, B, C, D, E];
  for (let i = 0; i < 8; i += 1) many.push({ id: 'u-extra-' + i, name: 'Extra ' + i });
  const crowded = stage.plan({ participants: many });
  assert.equal(crowded.tileCount, stage.MAX_TILES);
  assert.equal(crowded.hiddenCount, many.length - stage.MAX_TILES);
});

test('a pinned participant is spotlighted; a speaker only steals the room when it is big', () => {
  const stage = load();
  const pinned = stage.plan({ participants: [SELF, A, B, C], pinnedId: 'u-b' });
  assert.equal(pinned.spotlight.name, 'Bilal Khan');
  assert.equal(pinned.tiles.length, 3, 'everyone else stays in the grid');
  assert.ok(pinned.tiles.every((tile) => tile.id !== 'u-b'));

  const smallRoom = stage.plan({ participants: [SELF, A, B, C], speakingId: 'u-a' });
  assert.equal(smallRoom.spotlight, null, 'four people still fit without a spotlight');

  const bigRoom = stage.plan({ participants: [SELF, A, B, C, D], speakingId: 'u-d' });
  assert.equal(bigRoom.spotlight.name, 'Dana Ortiz');
  assert.equal(bigRoom.tiles.length, 4);

  const speakingTile = stage.plan({ participants: [SELF, A], speakingId: 'u-a' });
  assert.equal(speakingTile.spotlight.speaking, true);
});

test('with no video available every remote tile is a named placeholder and says so', () => {
  const stage = load();
  const model = stage.plan({ participants: [SELF, A, B], videoAvailable: false, cameraEnabled: true });
  assert.deepEqual(model.notice, { tone: 'warn', text: 'VIDEO UNAVAILABLE — THIS CALL CARRIES AUDIO ONLY' });
  const remoteTiles = model.tiles.filter((tile) => !tile.self);
  assert.equal(remoteTiles.length, 2);
  assert.ok(remoteTiles.every((tile) => tile.state === 'placeholder' && tile.badge === 'NO VIDEO'));
  const selfTile = model.tiles.find((tile) => tile.self);
  assert.equal(selfTile.state, 'placeholder');
  assert.equal(selfTile.badge, 'CAMERA OFF', 'cameraEnabled cannot mean anything without the video plane');

  const controls = Object.fromEntries(model.controls.map((control) => [control.id, control]));
  assert.equal(controls.camera.enabled, false);
  assert.equal(controls.camera.title, 'Camera capture is wired but unverified in this build; no video is sent.');
  assert.equal(controls.flip.enabled, false);

  // Once the plane is real, a live remote frame becomes a live tile.
  const live = stage.plan({
    participants: [SELF, Object.assign({}, A, { videoLive: true })],
    videoAvailable: true,
    cameraEnabled: true
  });
  assert.equal(live.notice, null);
  assert.equal(live.spotlight.state, 'live');
  assert.equal(live.spotlight.badge, null);
  assert.equal(live.pip.state, 'live');
});

test('quality is reported honestly, and only an unstable link raises the banner', () => {
  const stage = load();
  assert.equal(stage.quality({}).level, 'unknown');
  assert.equal(stage.quality({}).banner, null, 'nothing measured is not "good"');
  assert.equal(stage.quality({ rttMs: 40, lossPct: 0 }).level, 'good');
  assert.equal(stage.quality({ rttMs: 260, lossPct: 0 }).level, 'fair');
  assert.equal(stage.quality({ rttMs: 420, lossPct: 0 }).level, 'poor');
  assert.equal(stage.quality({ rttMs: 40, lossPct: 9 }).level, 'poor');
  assert.equal(stage.quality({ rttMs: 40, lossPct: 0, encodeQueueSize: 2 }).level, 'poor', 'a queued encoder is a sick call');
  const unstable = stage.quality({ rttMs: 900, lossPct: 2 });
  assert.equal(unstable.level, 'unstable');
  assert.deepEqual(unstable.banner, { tone: 'warn', text: 'Unstable connection. Try a new location.' });
  assert.deepEqual(stage.plan({ participants: [SELF, A], connection: { rttMs: 900 } }).banner, unstable.banner);
});

test('the encryption label only claims end-to-end once keys are confirmed and media flows', () => {
  const stage = load();
  const unsecured = stage.plan({ participants: [SELF, A], secured: false });
  assert.equal(unsecured.encryption.secured, false);
  assert.equal(unsecured.encryption.text, 'KEY CONFIRMED · NO MEDIA YET');
  const secured = stage.plan({ participants: [SELF, A], secured: true });
  assert.equal(secured.encryption.secured, true);
  assert.equal(secured.encryption.text, 'END-TO-END ENCRYPTED');
});

test('controls carry the four actions a call screen needs, with honest enablement', () => {
  const stage = load();
  const idle = stage.plan({ participants: [SELF, A], micMuted: false });
  assert.deepEqual(idle.controls.map((control) => control.id), ['mic', 'camera', 'flip', 'end']);
  assert.equal(idle.controls[0].label, 'Mute');
  assert.equal(idle.controls[0].enabled, true);
  assert.equal(idle.controls[3].enabled, true);
  assert.equal(idle.controls[3].danger, true);

  const muted = stage.plan({ participants: [SELF, A], micMuted: true });
  assert.equal(muted.controls[0].label, 'Unmute');
  assert.equal(muted.controls[0].pressed, true);
});

test('initials never invent a name, and an empty call renders an empty stage', () => {
  const stage = load();
  assert.equal(stage.initials('Asha Rao'), 'AR');
  assert.equal(stage.initials('prince'), 'PR');
  assert.equal(stage.initials('  Rani  Lal  Das '), 'RD');
  assert.equal(stage.initials(''), '?');
  assert.equal(stage.initials(null), '?');

  const empty = stage.plan({ participants: [] });
  assert.equal(empty.empty, true);
  assert.equal(empty.spotlight, null);
  assert.equal(empty.tiles.length, 0);
});

test('rendering builds the header, notice, tiles, corner window and controls', () => {
  const stage = load();
  const document = fakeDocument();
  const root = new FakeNode('div');
  const clicks = [];
  const view = stage.createStage({ document, root, onControl: (id) => clicks.push(id) });

  view.render(stage.plan({
    participants: [SELF, A, B, C],
    videoAvailable: false,
    pinnedId: 'u-a',
    connection: { rttMs: 900 },
    compact: true
  }));

  assert.equal(root.getAttribute('data-layout'), 'group');
  assert.equal(root.getAttribute('data-quality'), 'unstable');
  assert.equal(root.getAttribute('aria-label'), 'Group video call');

  const labels = root.byClass('cvs-lock-label');
  assert.equal(labels.length, 1);
  assert.equal(labels[0].textContent, 'KEY CONFIRMED · NO MEDIA YET');
  assert.equal(labels[0].getAttribute('data-secured'), 'false');

  assert.equal(root.byClass('cvs-notice')[0].textContent, 'VIDEO UNAVAILABLE — THIS CALL CARRIES AUDIO ONLY');
  assert.equal(root.byClass('cvs-banner')[0].textContent, 'Unstable connection. Try a new location.');
  assert.equal(root.byClass('cvs-spotlight').length, 1);
  assert.equal(root.byClass('cvs-spotlight')[0].getAttribute('data-participant'), 'u-a');
  assert.equal(root.byClass('cvs-pip').length, 0, 'in a group you stay in the grid, not in a corner window');
  assert.equal(root.byClass('cvs-tile').length, 3, 'the spotlight is not repeated in the grid');
  // Every placeholder carries its own badge: both remote tiles say NO VIDEO, you say CAMERA OFF,
  // and the spotlighted party says NO VIDEO too — four badges for four people.
  assert.equal(root.byClass('cvs-tile-badge').length, 4);

  const buttons = root.byClass('cvs-control');
  assert.deepEqual(buttons.map((button) => button.getAttribute('data-control')), ['mic', 'camera', 'flip', 'end']);
  assert.equal(buttons[1].disabled, true);
  assert.equal(buttons[1].getAttribute('aria-disabled'), 'true');
  assert.equal(buttons[1].click(), true, 'a disabled control prevents the default action');
  assert.deepEqual(clicks, [], 'and never reports a control press');
  buttons[0].click();
  buttons[3].click();
  assert.deepEqual(clicks, ['mic', 'end']);

  // A one-to-one render puts your own window in the corner, and the remote party full-bleed.
  view.render(stage.plan({ participants: [SELF, A], videoAvailable: false, compact: true }));
  const pip = root.byClass('cvs-pip')[0];
  assert.equal(root.getAttribute('data-layout'), 'one_to_one');
  assert.equal(pip.getAttribute('data-corner'), 'bottom-right');
  assert.equal(pip.getAttribute('data-participant'), 'u-self');
  assert.equal(root.byClass('cvs-spotlight')[0].getAttribute('data-participant'), 'u-a');
  assert.equal(root.byClass('cvs-banner').length, 0, 'a one-to-one render without a measured link shows no banner');

  view.render(stage.plan({
    participants: [SELF, A, B, C],
    videoAvailable: false,
    pinnedId: 'u-a',
    connection: { rttMs: 900 },
    compact: true
  }));

  // Re-rendering an unchanged model must not rebuild the DOM (focus and scroll survive).
  const buttonsBefore = root.byClass('cvs-control');
  view.render(stage.plan({
    participants: [SELF, A, B, C],
    videoAvailable: false,
    pinnedId: 'u-a',
    connection: { rttMs: 900 },
    compact: true
  }));
  assert.equal(root.byClass('cvs-control')[0], buttonsBefore[0], 'identical state reuses the same nodes');

  view.destroy();
  assert.equal(root.children.length, 0);
  assert.equal(root.getAttribute('data-layout'), null);
  assert.equal(root.getAttribute('aria-label'), '');
  view.render(stage.plan({ participants: [SELF, A] }));
  assert.equal(root.children.length, 0, 'a destroyed stage stays destroyed');
});

test('the stage states plainly what it cannot do', () => {
  const stage = load();
  const availability = stage.availability();
  assert.equal(availability.available, false);
  assert.equal(availability.label, 'VIDEO UNAVAILABLE — PIPELINE WIRED, UNVERIFIED HARDWARE');
  assert.equal(availability.video_stage, 'one_to_one_and_group_layouts_wired_source_only_unverified_media');
});

test('the page loads the stage and mounts it inside the call surface', () => {
  const index = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  const app = fs.readFileSync(path.join(__dirname, '..', 'app.js'), 'utf8');
  assert.equal((index.match(/call-video-stage\.js\?v=/g) || []).length, 1, 'script tag is present exactly once');
  assert.ok(/id="callVideoStage" class="call-video-stage" hidden/.test(index), 'the mount point exists and starts hidden');
  assert.ok(index.indexOf('id="callVideoStage"') < index.indexOf('class="call-stage-dock"'),
    'the stage sits above the docked control row, inside the call dialog');
  assert.ok(/renderCallVideoStage\(\)/.test(app), 'app.js renders the stage');
  const render = app.match(/function renderCallVideoStage\(\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(render, 'the call stage renderer exists');
  assert.match(render[1], /if\s*\(!show\)\s*\{/);
  assert.match(app, /function destroyCallVideoStage\(\)/);
  // 0.5.98-dev: the camera control no longer answers with an apology. It constructs the video
  // plane, and reports the reason when it cannot — a build where video is unreachable is what
  // this round was asked to end.
  assert.equal(/Camera control is wired but unverified in this build/.test(app), false,
    'the placeholder camera toast must be gone');
  assert.ok(/startCallVideoPlane\(\)/.test(app), 'the camera control starts the video plane');
  assert.ok(/Video unavailable: \$\{result\.reason\}/.test(app), 'and names the reason when it refuses');
});
