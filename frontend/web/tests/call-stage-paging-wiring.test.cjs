'use strict';
// 0.5.88-dev — the paged stage is actually loaded, wired and unable to reach the network.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const read = file => fs.readFileSync(path.join(ROOT, file), 'utf8');

function loadStage() {
  const sandbox = { globalThis: {}, console };
  sandbox.globalThis = sandbox;
  for (const file of ['frontend/web/call-speaker-tracker.js', 'frontend/web/call-stage-layout.js',
    'frontend/web/call-stage-view.js', 'frontend/web/call-video-stage.js']) {
    vm.runInNewContext(read(file), sandbox, { filename: file });
  }
  return sandbox;
}

test('the stage modules load in the order the stage needs them', () => {
  const index = read('frontend/web/index.html');
  const order = ['call-speaker-tracker.js', 'call-stage-layout.js', 'call-stage-view.js', 'call-video-stage.js']
    .map(name => index.indexOf(name + '?v='));
  order.forEach((position, index_) => assert.ok(position > -1, 'every stage module is loaded'));
  for (let i = 1; i < order.length; i += 1) assert.ok(order[i] > order[i - 1], 'load order is tracker, layout, view, stage');
  assert.ok(index.indexOf('call-stage-view.js') < index.indexOf('app.js?v='), 'modules load before the app');
});

test('the stage hands its body to the paged view and keeps one instance alive', () => {
  const sandbox = loadStage();
  const stage = sandbox.SereinVideoStage;
  assert.equal(typeof stage.createStage, 'function');
  const participants = [{ id: 'self', name: 'You', self: true }];
  for (let i = 1; i <= 10; i += 1) participants.push({ id: 'p' + i, name: 'Person ' + i });
  const model = stage.plan({ participants, mode: 'video', videoAvailable: false, viewport: { width: 1280, height: 720 } });
  assert.ok(model.grid, 'the stage carries a paged grid plan');
  assert.equal(model.grid.presentation, 'grid');
  assert.equal(model.grid.pageCount, 2);

  // Rendering the same stage twice must not create a second grid view: the tile nodes are what
  // the reorder animation moves.
  function node(tag) {
    const el = { tagName: tag.toUpperCase(), className: '', children: [], parentNode: null, attributes: {}, listeners: {}, style: {},
      textContentValue: '', hidden: false, disabled: false,
      setAttribute(k, v) { this.attributes[k] = String(v); }, getAttribute(k) { return this.attributes[k] ?? null; },
      removeAttribute(k) { delete this.attributes[k]; },
      appendChild(c) { c.parentNode = this; this.children.push(c); return c; },
      removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; },
      addEventListener(type, handler) { (this.listeners[type] = this.listeners[type] || []).push(handler); },
      getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; },
      querySelector() { return null; },
      get firstChild() { return this.children[0] || null; } };
    Object.defineProperty(el, 'textContent', {
      get() { return this.textContentValue; },
      set(value) { this.textContentValue = String(value); this.children.forEach(c => { c.parentNode = null; }); this.children = []; }
    });
    return el;
  }
  const document = { createElement: node };
  const root = node('div');
  const view = stage.createStage({ document, root, onControl() {} });
  view.render(model);
  view.render(Object.assign({}, model, { grid: Object.assign({}, model.grid, { pageIndex: 1 }) }));
  const mounts = root.children.filter(child => child.className === 'cvs-grid-mount');
  assert.ok(mounts.length <= 1, 'a single grid mount, reused across renders');
  view.destroy();
});

test('the app feeds real levels into the tracker and lets the viewer page', () => {
  const app = read('frontend/web/app.js');
  assert.match(app, /onLevel:\s*noteCallAudioLevel/, 'both audio session factories report levels');
  assert.equal((app.match(/onLevel:\s*noteCallAudioLevel/g) || []).length, 2,
    'the first connection and the reconnect path both report levels');
  assert.match(app, /SereinSpeakerTracker\.createTracker\(\)/);
  assert.match(app, /function noteCallAudioLevel\(sample\)/);
  assert.match(app, /tracker\.record\(id,\s*Number\(sample\.rms\)\s*\|\|\s*0/);
  assert.match(app, /tracker\.tick\(callStageNow\(\)\)/);
  // Page controls exist and take the viewer's intent away from the follower.
  assert.match(app, /control\s*===\s*'page-next'\s*\|\|\s*control\s*===\s*'page-prev'/);
  assert.match(app, /callStageFollowSpeaker\s*=\s*false;/);
  assert.match(app, /control\s*===\s*'follow'/);
  // The stage plan carries what the layout needs, including the previous plan for animations.
  for (const key of ['dominantId: speaking.dominantId', 'speakingId: speaking.speakingId', 'pinnedIds: callStagePinnedIds',
    'pageIndex: callStagePageIndex', 'followSpeaker: callStageFollowSpeaker', 'previousGridPlan: callStageGridPlan']) {
    assert.ok(app.includes(key), 'the stage state includes ' + key);
  }
  // Ending a call clears the paging state instead of leaving it for the next call.
  assert.match(app, /callStageGridPlan\s*=\s*null;\s*callStagePageIndex\s*=\s*0;\s*callStageFollowSpeaker\s*=\s*true;\s*callStagePinnedIds\s*=\s*\[\];/);
});

test('the hub roster, not the 1:1 preview, decides who is on the stage', () => {
  const index = read('frontend/web/index.html');
  assert.ok(index.indexOf('call-roster.js') > -1, 'the roster module is loaded');
  assert.ok(index.indexOf('call-roster.js') < index.indexOf('app.js?v='), 'it loads before the app');
  const app = read('frontend/web/app.js');
  // Every hub event folds into the roster first, and only events for this call are accepted.
  assert.match(app, /callRosterState\s*=\s*window\.SereinCallRoster\.apply\(callRosterState/);
  assert.match(app, /selfUserId:\s*callSelfUserId\(\)/);
  assert.match(app, /function callRosterParticipants\(\)/);
  assert.match(app, /const fromRoster\s*=\s*callRosterParticipants\(\);\s*if\s*\(fromRoster\)\s*return fromRoster;/);
  // The add-person picker is fed from the hub roster, so nobody already in the room is re-invited.
  assert.match(app, /function callRosterInCallIds\(\)/);
  assert.match(app, /inCallIds:\s*callRosterInCallIds\(\)/);
  // Ending a call throws the roster away rather than leaving it for the next call.
  assert.match(app, /callStageTracker\s*=\s*null;\s*callRosterState\s*=\s*null;/);
  // The roster is ids-and-state only: no names, no media, no storage.
  const roster = read('frontend/web/call-roster.js');
  assert.match(roster, /MAX_MEMBERS = 16/);
  for (const forbidden of ['localStorage', 'sessionStorage', 'indexedDB', 'fetch(']) {
    assert.ok(!roster.includes(forbidden), 'call-roster.js must not use ' + forbidden);
  }
});

test('nothing in the stage path can reach the network, storage or a second transport', () => {
  for (const file of ['frontend/web/call-speaker-tracker.js', 'frontend/web/call-stage-layout.js',
    'frontend/web/call-stage-view.js']) {
    const source = read(file);
    for (const forbidden of ['RTCPeerConnection', 'WebSocket', 'WebTransport', 'fetch(', 'XMLHttpRequest',
      'localStorage', 'sessionStorage', 'indexedDB', 'console.log']) {
      assert.ok(!source.includes(forbidden), file + ' must not use ' + forbidden);
    }
  }
});

test('the speaker hint can never become a capability claim', () => {
  const tracker = read('frontend/web/call-speaker-tracker.js');
  // The tracker must describe itself as a local hint; the hub never sees these numbers.
  assert.match(tracker, /local hint for the layout/);
  assert.match(tracker, /no server-authoritative speaker/);
  assert.match(tracker, /carries media and never inspects it/);
  const app = read('frontend/web/app.js');
  // Video availability is derived from decoded peer frames, never from a literal and never
  // from a speaker ring: `call-media-evidence.test.cjs` pins the counters behind it.
  assert.match(app, /videoAvailable:\s*callStageVideoEvidence\(\)\.videoAvailable/);
  assert.ok(!/videoAvailable\s*:\s*(?:true|false)\b/.test(app));
});
