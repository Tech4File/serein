const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

const html = read('frontend/web/index.html');
const app = read('frontend/web/app.js');
const css = read('frontend/web/style.css');

test('an ended call always leaves a truthful terminal screen with a retry path', () => {
  // The dialog owns an explicit terminal block with both required actions.
  assert.match(html, /id="callTerminal"/);
  assert.match(html, /id="callTerminalTitle"/);
  assert.match(html, /id="callTerminalReason"/);
  assert.match(html, /id="callTerminalRetry"[^>]*>Call again</);
  assert.match(html, /id="callTerminalCancel"[^>]*>Cancel</);
  assert.match(css, /\.call-terminal\{/);
  assert.match(css, /\.call-terminal\[hidden\]\{display:none!important\}/);

  // Every ending path routes through it.
  assert.match(app, /function showCallTerminal\(/);
  assert.match(app, /showCallTerminal\(\{\s*title:\s*'CALL ENDED'/);
  assert.match(app, /showCallTerminal\(\{\s*title:\s*label,\s*reason:\s*detail,\s*canRetry:\s*true,\s*\.\.\.terminal\s*\}\)/);
  assert.match(app, /showCallTerminal\(\{\s*title:\s*'CALL SETUP FAILED',\s*reason:\s*description,\s*canRetry:\s*true,\s*\.\.\.terminal\s*\}\)/);
  assert.match(app, /title:\s*'RECONNECT FAILED · CALL ENDED'/);
  // A brief failure display still checks that the terminal is visible before closing it.
  assert.match(app, /if\s*\(brief\)\s*setTimeout\(\(\)\s*=>\s*\{\s*if\s*\(callTerminalState\s*&&\s*\$\('callTerminal'\)\s*&&\s*!\$\('callTerminal'\)\.hidden\)\s*\{\s*callTerminalState\s*=\s*null;\s*clearCallPreview\(\);\s*\}\s*\},\s*1800\);/);
  // "Call again" reopens the same contact. A new signed request needs another explicit Start.
  const retry = app.match(/async function retryEndedCall\(\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(retry, 'the retry handler exists');
  assert.match(retry[1], /await openContact\(contact\)/);
  assert.match(retry[1], /openCallReadiness\(terminal\.mediaKind\s*\|\|\s*1\);/);
  assert.doesNotMatch(retry[1], /\bstartCallControl\(/);
  assert.match(retry[1], /if\s*\(activeCallState\)\s*\{\s*showCallTerminal\(\{\s*title:\s*'CALL ALREADY ACTIVE'/);
});

test('the terminal screen hides the live controls instead of leaving dead buttons', () => {
  const terminal = app.match(/function showCallTerminal\([^\n]*\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(terminal, 'the terminal renderer exists');
  const hidden = terminal[1].match(/for\s*\(const id of \[([^\]]+)\]\)\s*\{\s*const el\s*=\s*\$\(id\);\s*if\s*\(el\)\s*\{\s*el\.hidden\s*=\s*true;/);
  assert.ok(hidden, 'the renderer hides the call controls');
  for (const id of ['callPreviewAudio', 'callPreviewVideo', 'callStartControl', 'callAudioStart', 'callPreviewEnd', 'callPreviewMute', 'callPreviewMessage', 'callPreviewMessageDock', 'callPreviewSpeaker', 'callPreviewCamera', 'callPreviewMoreDock', 'callPreviewMore', 'callPreviewMinimize', 'callControlStatus']) {
    assert.ok(hidden[1].includes(`'${id}'`), `${id} is hidden`);
  }
  assert.match(app, /function hideCallTerminal\(\)/);
  assert.match(app, /hideCallTerminal\(\);\s*clearCallPreview\(\);/);
  // Opening the call surface clears any leftover terminal state.
  assert.match(app, /function openCallReadiness\(mediaKind\)\s*\{\s*hideCallTerminal\(\);/);
});

test('Web video starts only after capability and endpoint checks, and audio never opens a camera', () => {
  assert.match(html, /Web-to-native H\.264 is not available/);
  assert.match(app, /probeWebCallVideo\(\)/);
  assert.match(app, /requestCapture\(1, window, \{ signal: controller\.signal \}\)/);
  const start = app.match(/async function startCallControl\(\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(start, 'the outgoing request handler exists');
  const probe = start[1].indexOf('probeWebCallVideo()');
  const capture = start[1].indexOf('requestCallMicrophone(');
  assert.ok(probe >= 0 && capture > probe, 'probe video support before requesting microphone access');
  // Audio media never opens a camera.
  assert.doesNotMatch(read('frontend/web/call-audio-session.js'), /getUserMedia\(\{[^}]*video: true/);
  assert.match(read('frontend/web/call-audio-session.js'), /video: false/);
});

test('the incoming call dialog identifies the caller and states what answering means', () => {
  assert.match(html, /id="incomingCallInitials"/);
  assert.match(app, /\$\('incomingCallInitials'\)\.textContent\s*=\s*incomingName\.trim\(\)\.split/);
  assert.match(app, /'Video call request · answer with audio or video/);
  // Answering is still the explicit audio path; declining stays available.
  assert.match(app, /\$\('callAnswerIncoming'\)\.addEventListener\('click',\s*\(\)\s*=>\s*\{\s*void answerIncomingCall\(\{ allowVideo: false \}\);\s*\}\);/);
  assert.match(app, /\$\('callDeclineIncoming'\)\.addEventListener\('click',\s*declineIncomingCall\);/);
});
