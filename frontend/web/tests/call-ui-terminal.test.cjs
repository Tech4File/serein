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
  assert.match(app, /showCallTerminal\(\{title:'CALL ENDED'/);
  assert.match(app, /showCallTerminal\(\{title:label,reason:detail,canRetry:true,\.\.\.terminal\}\)/);
  assert.match(app, /showCallTerminal\(\{title:'CALL SETUP FAILED',reason:description,canRetry:true,brief:true/);
  assert.match(app, /title:'RECONNECT FAILED · CALL ENDED'/);
  // A failed outbound attempt shows the reason briefly, then returns safely.
  assert.match(app, /if\(brief\)setTimeout\(\(\)=>\{[\s\S]{0,160}\},1800\);/);
  // "Call again" re-opens the same contact and places a new signed request.
  assert.match(app, /async function retryEndedCall\(\)/);
  assert.match(app, /openCallReadiness\(terminal\.mediaKind\|\|1\);/);
  assert.match(app, /await startCallControl\(\);/);
  assert.match(app, /if\(activeCallState\)\{\s*showCallTerminal\(\{title:'CALL ALREADY ACTIVE'/);
});

test('the terminal screen hides the live controls instead of leaving dead buttons', () => {
  assert.match(app, /for\(const id of \['callPreviewAudio','callPreviewVideo','callStartControl','callAudioStart','callPreviewEnd','callPreviewMute','callPreviewMessage','callPreviewMessageDock','callPreviewSpeaker','callPreviewCamera','callPreviewMoreDock','callPreviewMore','callPreviewMinimize','callControlStatus'\]\)\{/);
  assert.match(app, /function hideCallTerminal\(\)/);
  assert.match(app, /hideCallTerminal\(\);\s*clearCallPreview\(\);/);
  // Opening the call surface clears any leftover terminal state.
  assert.match(app, /function openCallReadiness\(mediaKind\)\{\s*hideCallTerminal\(\);/);
});

test('Web video does not start a call until video media is implemented', () => {
  assert.match(html, /id="callPreviewVideo"[^>]*disabled[^>]*title="Video media is not implemented in this build/);
  assert.match(html, /id="callAnswerIncomingVideo"[^>]*disabled[^>]*title="Video media is not implemented in this build\."/);
  assert.match(app, /\$\('callPreviewVideo'\)\.disabled=true;/);
  assert.match(app, /Video calling is not available yet\. No call was started and camera access was not requested/);
  const start = app.split('async function startCallControl(){')[1].split('async function ', 1)[0];
  assert.ok(start.indexOf('if(callReadinessMode===2)') < start.indexOf('requestCapture(callReadinessMode)'));
  // Audio media never opens a camera.
  assert.doesNotMatch(read('frontend/web/call-audio-session.js'), /getUserMedia\(\{[^}]*video: true/);
  assert.match(read('frontend/web/call-audio-session.js'), /video: false/);
});

test('the incoming call dialog identifies the caller and states what answering means', () => {
  assert.match(html, /id="incomingCallInitials"/);
  assert.match(app, /\$\('incomingCallInitials'\)\.textContent=incomingName\.trim\(\)\.split/);
  assert.match(app, /'Video call request · this build answers with audio only and never opens the camera'/);
  // Answering is still the explicit audio path; declining stays available.
  assert.match(app, /\$\('callAnswerIncoming'\)\.addEventListener\('click',answerIncomingCall\);/);
  assert.match(app, /\$\('callDeclineIncoming'\)\.addEventListener\('click',declineIncomingCall\);/);
});
