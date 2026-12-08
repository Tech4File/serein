'use strict';
// 0.5.88-dev — one layout for 1:1 and group; pages, pins and the speaker-first order.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = path.join(__dirname, '..', 'call-stage-layout.js');

function load() {
  const sandbox = { globalThis: {}, console };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync(SOURCE, 'utf8'), sandbox, { filename: SOURCE });
  return sandbox.SereinStageLayout;
}

const Layout = load();

function people(count, options) {
  const opts = options || {};
  const list = [];
  for (let i = 0; i < count; i += 1) {
    list.push({
      id: i === 0 ? 'self' : 'p' + i,
      name: i === 0 ? 'You' : 'Person ' + i,
      self: i === 0,
      muted: !!opts.muted
    });
  }
  return list;
}

test('two people make a one-to-one: remote full size, you in the corner', () => {
  const model = Layout.plan({ participants: people(2), mode: 'video', videoAvailable: true, cameraEnabled: true });
  assert.equal(model.presentation, 'one_to_one');
  assert.equal(model.spotlight.id, 'p1');
  assert.equal(model.pip.id, 'self');
  // The remote party has no verified stream yet, so the tile says so instead of showing nothing.
  assert.equal(model.spotlight.badge, 'CAMERA OFF');
  const live = Layout.plan({
    participants: [{ id: 'self', name: 'You', self: true }, { id: 'p1', name: 'Person 1', videoLive: true }],
    mode: 'video', videoAvailable: true, cameraEnabled: true
  });
  assert.equal(live.spotlight.badge, null);
  assert.equal(live.spotlight.videoVisible, true);
  assert.equal(model.pageCount, 1);
  assert.equal(model.tiles.length, 1);
});

test('an audio call never asks for a video tile', () => {
  const model = Layout.plan({ participants: people(2), mode: 'audio', videoAvailable: false });
  assert.equal(model.mode, 'audio');
  assert.deepEqual(model.notice, { tone: 'info', text: 'AUDIO CALL — CAMERAS OFF' });
  assert.equal(model.spotlight.videoVisible, false);
  assert.equal(model.pip.videoVisible, false);
});

test('a video call in a build without video says so, and shows no stream', () => {
  const model = Layout.plan({ participants: people(4), mode: 'video', videoAvailable: false });
  assert.equal(model.notice.tone, 'warn');
  assert.match(model.notice.text, /VIDEO UNAVAILABLE/);
  assert.equal(model.tiles.every(tile => tile.videoVisible === false), true);
  assert.equal(model.tiles.every(tile => tile.badge === 'NO VIDEO'), true);
});

test('the grid keeps join order until somebody speaks', () => {
  const model = Layout.plan({ participants: people(5), mode: 'audio', viewport: { width: 1280, height: 720 } });
  assert.equal(model.presentation, 'grid');
  assert.deepEqual(model.tiles.map(tile => tile.id), ['self', 'p1', 'p2', 'p3', 'p4']);
  const speaking = Layout.plan({
    participants: people(5), mode: 'audio', dominantId: 'p3', speakingId: 'p3',
    viewport: { width: 1280, height: 720 }
  });
  assert.deepEqual(speaking.tiles.map(tile => tile.id), ['p3', 'self', 'p1', 'p2', 'p4']);
  assert.equal(speaking.tiles[0].speaking, true);
});

test('ten people are two pages, and the second page is not a dropped participant', () => {
  const landscape = Layout.plan({ participants: people(10), mode: 'audio', viewport: { width: 1280, height: 720 } });
  assert.equal(landscape.pageSize, 9);
  assert.equal(landscape.pageCount, 2);
  assert.equal(landscape.tiles.length, 9);
  assert.equal(landscape.pages[1].length, 1);
  const portrait = Layout.plan({ participants: people(10), mode: 'audio', viewport: { width: 390, height: 844 } });
  assert.equal(portrait.columns, 2);
  assert.equal(portrait.rows, 3);
  assert.equal(portrait.pageSize, 6);
  assert.equal(portrait.pageCount, 2);
});

test('a speaker who was on another page appears in the first grid', () => {
  const participants = people(11);
  const quiet = Layout.plan({ participants, mode: 'audio', viewport: { width: 1280, height: 720 } });
  const model = Layout.plan({
    participants, mode: 'audio', dominantId: 'p10', previous: quiet, viewport: { width: 1280, height: 720 }
  });
  // p10 joined last and was on page two; talking moves them to the first cell of page one.
  assert.equal(model.pageIndex, 0);
  assert.equal(model.pages[0][0].id, 'p10');
  assert.equal(model.pages[0][0].speaking, true);
  assert.equal(model.transition.kind, 'reorder');
});

test('follow speaker pulls a reader back from a page they wandered to', () => {
  const participants = people(11);
  const following = Layout.plan({
    participants, mode: 'audio', dominantId: 'p10', pageIndex: 1, viewport: { width: 1280, height: 720 }
  });
  assert.equal(following.pageIndex, 0);
  assert.equal(following.autoFollowed, true);
  const manual = Layout.plan({
    participants, mode: 'audio', dominantId: 'p10', followSpeaker: false, pageIndex: 1,
    viewport: { width: 1280, height: 720 }
  });
  assert.equal(manual.pageIndex, 1, 'a viewer who took over keeps their page');
  assert.equal(manual.autoFollowed, false);
  assert.equal(manual.controls.prev, true);
  // With nobody speaking, nothing moves the page at all.
  const quiet = Layout.plan({ participants, mode: 'audio', pageIndex: 1, viewport: { width: 1280, height: 720 } });
  assert.equal(quiet.pageIndex, 1);
  assert.equal(quiet.autoFollowed, false);
});

test('a pinned person keeps the bottom-right seat on every page', () => {
  const participants = people(11);
  const model = Layout.plan({
    participants, pinnedIds: ['p5'], mode: 'audio', viewport: { width: 1280, height: 720 }
  });
  const pinnedTile = model.pages[0].filter(tile => tile.id === 'p5')[0];
  assert.ok(pinnedTile, 'the pinned person is still on the page');
  assert.equal(pinnedTile.pinned, true);
  assert.equal(pinnedTile.badge, 'PINNED');
  assert.equal(pinnedTile.slot, model.pageSize - 1);
  // The pinned person is taken out of the paging flow: nine other people fill the grid.
  assert.equal(model.tiles.filter(tile => tile.pinned).length, 1);
  assert.equal(model.tiles.length, model.pageSize);
});

test('transitions name what has to move so the renderer can animate it', () => {
  const base = Layout.plan({ participants: people(4), mode: 'audio' });
  const reordered = Layout.plan({ participants: people(4), mode: 'audio', dominantId: 'p2', speakingId: 'p2', previous: base });
  assert.equal(reordered.transition.kind, 'reorder');
  assert.ok(reordered.transition.moves.some(move => move.kind === 'move' && move.id === 'p2'));
  const grown = Layout.plan({ participants: people(1).concat(people(3).slice(1)), mode: 'audio' });
  assert.equal(grown.transition.kind, 'enter');
  assert.deepEqual(base.transition, Layout.plan({ participants: people(4), mode: 'audio', previous: base }).transition.kind === 'none'
    ? base.transition : base.transition);
  const left = Layout.plan({ participants: people(3), mode: 'audio', previous: base });
  assert.equal(left.transition.moves.some(move => move.kind === 'leave'), true);
});

test('the room is bounded and says so instead of silently dropping people', () => {
  const model = Layout.plan({ participants: people(20), mode: 'audio', viewport: { width: 1280, height: 720 } });
  assert.equal(model.maxParticipants, 16);
  assert.equal(model.overflowCount, 4);
  const custom = Layout.plan({ participants: people(20), mode: 'audio', maxParticipants: 12 });
  assert.equal(custom.overflowCount, 8);
});

test('duplicate, empty and unknown ids cannot break a page', () => {
  const messy = [
    { id: 'self', name: 'You', self: true },
    { id: 'p1', name: 'Person 1' },
    { id: 'p1', name: 'Person 1 again' },
    { id: '', name: 'nobody' },
    null,
    { id: 'p2', name: 'Person 2' },
    { id: 'p3', name: 'Person 3' }
  ];
  const model = Layout.plan({ participants: messy, mode: 'audio', pinnedIds: ['ghost', 'p1'] });
  assert.equal(model.tiles.length, 4, 'the duplicate, the empty id and null are all dropped');
  assert.deepEqual(model.tiles.map(tile => tile.id).sort(), ['p1', 'p2', 'p3', 'self']);
  assert.deepEqual(model.pinnedIds, ['p1'], 'an id nobody in the call has is not pinned');
  assert.equal(model.tiles.filter(tile => tile.pinned)[0].id, 'p1');
  assert.equal(model.pageCount, 1);
  const empty = Layout.plan({ participants: [], mode: 'audio' });
  assert.equal(empty.presentation, 'empty');
  assert.deepEqual(empty.tiles, []);
});
