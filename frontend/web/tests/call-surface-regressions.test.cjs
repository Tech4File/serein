'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
const css = fs.readFileSync(path.join(root, 'experience.css'), 'utf8');

test('browser loads media readiness and audio session as separate scripts', () => {
  assert.match(html, /<script src="call-media-readiness\.js\?v=[^"]+"><\/script>\s*<script src="call-audio-session\.js\?v=[^"]+"><\/script>/);
});
test('pre-call controls and reaction picker are constrained by actual state and viewport', () => {
  assert.match(html, /id="callActiveDock"[^>]* hidden/);
  assert.match(html, /id="callHeaderAddPerson"[^>]*disabled/);
  const dock = app.match(/function paintCallDock\(\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(dock, 'the active dock has a state renderer');
  assert.match(dock[1], /\$\('callActiveDock'\)\.hidden\s*=\s*!live\b/);
  assert.match(dock[1], /\$\('callPreviewMode'\)\.hidden\s*=\s*true\b/);
  assert.match(css, /\.call-stage-dock\[hidden\][\s\S]*?display: none !important/);
  assert.match(css, /height: min\(70dvh, 520px, calc\(100dvh - 145px\)\)/);
  assert.doesNotMatch(app, /Return to preview/);
});
test('minimized strip only appears for a dispatched active call and shows a timer only when connected', () => {
  const minibar = app.match(/function renderCallPreviewMinibar\(\)\s*\{[\s\S]*?\n  \}/);
  assert.ok(minibar, 'the minibar has a state renderer');
  const nodes = Object.fromEntries(['callPreviewMinimized','callPreviewMiniBadge','callPreviewMiniTitle',
    'callPreviewMiniDetail','callPreviewResume','callPreviewDismiss'].map(id => [id, {hidden: false, setAttribute() {}}]));
  const context = {$: id => nodes[id], callPreviewState: {minimized:true, callId:'c', name:'A', mediaKind:1},
    activeCallState:null, callLifecycle:null, callRoomSession:null, formatCallDuration: () => '0:05'};
  const stage = app.match(/function callStagePhase\(\)\s*\{[\s\S]*?\n  \}/);
  assert.ok(stage);
  vm.runInNewContext(stage[0] + '\n' + minibar[0] + '\nrenderCallPreviewMinibar()', context);
  assert.equal(nodes.callPreviewMinimized.hidden, true);
  context.activeCallState = {callId:'c',requestSent:false,status:'Calling'};
  vm.runInNewContext('renderCallPreviewMinibar()',context);
  assert.equal(nodes.callPreviewMinimized.hidden, true);
  context.activeCallState.requestSent=true;
  context.callLifecycle={phase:'connecting',connectedElapsedMs:5000};
  vm.runInNewContext('renderCallPreviewMinibar()',context);
  assert.equal(nodes.callPreviewMinimized.hidden, false);
  assert.doesNotMatch(nodes.callPreviewMiniDetail.textContent, /0:05/);
  context.callLifecycle.phase='connected';
  vm.runInNewContext('renderCallPreviewMinibar()',context);
  assert.match(nodes.callPreviewMiniDetail.textContent, /0:05/);
  context.callRoomSession = {committed:true};
  vm.runInNewContext('renderCallPreviewMinibar()',context);
  assert.doesNotMatch(nodes.callPreviewMiniDetail.textContent, /0:05/);
  assert.equal(nodes.callPreviewMiniBadge.textContent, 'Call in progress');
});
