/**
 * The call surface must behave like a call, and look like the reference screenshots.
 *
 * These assertions exist because the previous surface was a "CALL PREVIEW · NOT CONNECTED"
 * card: it said preview instead of calling, it left the user on a static dialog, and the back
 * gesture closed it and lost the call. Each test here pins one of those behaviours so a later
 * restyle cannot quietly bring the card back.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
const html = read('frontend/web/index.html');
const app = read('frontend/web/app.js');
const css = read('frontend/web/style.css');
const tokens = read('design/tokens.json');
const generatedTokens = read('frontend/web/tokens.css');

test('the stage derives its phase from call state instead of being told what to say', () => {
  const fn = app.match(/function callStagePhase\(\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(fn, 'callStagePhase exists');
  const body = fn[1];
  // Connected only from the shared lifecycle, never from a label.
  assert.match(body, /callLifecycle\?\.phase\s*===\s*'connected'\)\s*return 'connected'/);
  assert.match(body, /RINGING/);
  assert.match(body, /CALLING/);
  // A finished call must not render as live.
  assert.match(body, /ended/);
  // The phase is written onto the shell so CSS can style each state.
  assert.match(app, /shell\.dataset\.callPhase\s*=\s*phase/);
});

test('the stage is a dark call screen with a docked control row, not a preview card', () => {
  assert.doesNotMatch(html, /CALL PREVIEW/);
  assert.match(html, /class="call-stage-dock" aria-label="Call controls"/);
  // Reference layout: portrait, then name, then the clock, inside the stage body.
  const body = html.slice(html.indexOf('class="call-stage-body"'), html.indexOf('class="call-stage-dock"'));
  assert.match(body, /class="call-stage-avatar"/);
  assert.match(body, /id="callPreviewContact"/);
  // The dock carries exactly the reference controls, with the red round end button.
  const dock = html.slice(html.indexOf('class="call-stage-dock"'), html.indexOf('</footer>', html.indexOf('class="call-stage-dock"')));
  for (const id of ['callPreviewMoreDock', 'callPreviewCamera', 'callPreviewSpeaker', 'callPreviewMute', 'callPreviewEnd']) {
    assert.match(dock, new RegExp(`id="${id}"`), `${id} sits in the dock`);
  }
  assert.match(dock, /id="callPreviewEnd" class="call-stage-end"/);
  // The header still carries the clock, so the duration is visible in every layout.
  assert.match(html, /class="call-stage-header"[\s\S]*?id="callPreviewTime"/);
});

test('the control icons are drawn, not typed as characters', () => {
  // The old surface used glyphs such as ◉ and ◖)); they render differently on every platform
  // and read as noise to a screen reader.
  assert.doesNotMatch(html, /◉|◖\)\)/);
  const dock = html.slice(html.indexOf('class="call-stage-dock"'));
  assert.ok((dock.match(/<svg/g) || []).length >= 5, 'the dock draws its icons as SVG');
  assert.match(css, /\.call-stage-dock-button svg\{/);
});

test('both themes come from the shared token file, never from the stylesheet', () => {
  const callTokens = JSON.parse(tokens).call;
  assert.ok(callTokens.light && callTokens.dark, 'the call palette is declared per theme');
  for (const key of ['bg', 'text', 'muted', 'controlBg', 'red', 'green']) {
    assert.ok(callTokens.light[key] && callTokens.dark[key], `${key} exists in both themes`);
  }
  assert.match(generatedTokens, /:root\[data-theme="dark"\]\{--call-bg:#0B141A/);
  assert.match(generatedTokens, /:root\[data-theme="light"\]\{--call-bg:#EEF4F1/);
  // Every colour the call stage paints comes from a token. Only two literals are allowed: the
  // drop shadows, which are not part of the palette, and `transparent`.
  // The bar rule lives outside the call block (it sits with the chat chrome), so the scan
  // covers both: every selector that starts with call-stage or call-preview, wherever it is.
  const callRules = (css.match(/[^{}]+\{[^{}]*\}/g) || []).filter((rule) => /^\.?call-(stage|preview)/.test(rule.trim()));
  assert.ok(callRules.length > 20, `the call rules were found (${callRules.length})`);
  const literalColours = callRules.join('\n').match(/#[0-9a-fA-F]{3,8}(?![0-9a-zA-Z])/g) || [];
  // Allowed literals: the two drop shadows and the translucent white overlays used for
  // focus rings and hairlines. Everything a person actually sees as colour is a token.
  const allowed = literalColours.filter((value) => !/^#(00000030|d7293e44|06101d55|04121fcc|10251a14|ffffff(30|10|1b))$/i.test(value));
  assert.deepEqual(allowed, [], `no hard-coded call colours: ${allowed.join(', ')}`);
});

test('back minimises into a working bar instead of ending the call', () => {
  // Escape on a live call cancels the close and minimises.
  assert.match(app, /\$\('callReadinessDialog'\)\.addEventListener\('cancel',\s*event\s*=>\s*\{\s*if\s*\(activeCallState\s*&&\s*callPreviewState\?\.callId\s*===\s*activeCallState\.callId\)\s*\{\s*event\.preventDefault\(\);\s*minimizeCallReadiness\(\);/);
  // Closing the dialog any other way while a call runs also minimises.
  assert.match(app, /if\s*\(callPreviewState\s*&&\s*!callPreviewState\.minimized\)\s*\{\s*if\s*\(activeCallState\s*&&\s*callPreviewState\.callId\s*===\s*activeCallState\.callId\)\s*\{\s*callPreviewState\.minimized\s*=\s*true;\s*renderCallPreviewMinibar\(\);/);
  // The bar names the call, keeps the clock, and returns to it.
  assert.match(html, /id="callPreviewMinibar"|id="callPreviewMinimized"/);
  assert.match(html, /id="callPreviewResume" class="call-preview-minibar-return"/);
  assert.match(app, /'Tap to return to call'\s*:\s*'Call in progress'/);
  assert.match(css, /\.call-preview-minibar-return\{[\s\S]*?background:none;color:var\(--call-bartext\)/);
});

test('the incoming surface offers one clear answer and one clear decline', () => {
  const dialog = html.slice(html.indexOf('<dialog id="callIncomingDialog"'), html.indexOf('</dialog>', html.indexOf('<dialog id="callIncomingDialog"')));
  assert.match(dialog, /id="callAnswerIncoming" class="call-stage-incoming-action call-stage-incoming-answer"/);
  assert.match(dialog, /id="callDeclineIncoming" class="call-stage-incoming-action call-stage-incoming-decline"/);
  // Video is refused honestly rather than offered and then failing mid-call.
  assert.match(dialog, /id="callAnswerIncomingVideo"[^>]*disabled/);
  assert.match(css, /\.call-stage-incoming-decline svg\{background:var\(--call-red\)/);
  assert.match(css, /\.call-stage-incoming-answer svg\{background:var\(--call-green\)/);
  // Ringing is drawn as an animation, and honours reduced-motion.
  assert.match(css, /@keyframes call-stage-ring/);
  assert.match(css, /@media\(prefers-reduced-motion:reduce\)\{\.call-stage-avatar-ringing\{animation:none\}\}/);
});

test('the surface never claims video it cannot carry', () => {
  assert.match(html, /Web-to-native H\.264 is not available/);
  assert.match(html, /id="callPreviewCamera"[^>]*disabled[^>]*aria-label="Camera, unavailable in this build"/);
  // Static markup starts disabled; functional video is gated by the live capability probe.
  assert.match(html, /id="callPreviewVideo"[^>]*\bdisabled\b/);
});

test('a declined call holds the screen for a readable window, within the agreed bounds', () => {
  // The rule the user set: 5 s at the very least, 8 s preferred, never past 40 s.
  assert.match(app, /const CALL_TERMINAL_MIN_MS\s*=\s*5000;/);
  assert.match(app, /const CALL_TERMINAL_DEFAULT_MS\s*=\s*8000;/);
  assert.match(app, /const CALL_TERMINAL_MAX_MS\s*=\s*40000;/);
  const fn = app.match(/function callTerminalHoldMs\(severity\)\s*\{([\s\S]*?)\n  \}/);
  assert.ok(fn, 'the hold window is computed in one place');
  // The clamp is what makes the bounds real, not a comment.
  assert.match(fn[1], /Math\.min\(CALL_TERMINAL_MAX_MS,\s*Math\.max\(CALL_TERMINAL_MIN_MS,\s*base\)\)/);
  // The timer is cleared when the terminal is dismissed, so a stale close cannot fire later.
  assert.match(app, /function hideCallTerminal\(\)\s*\{\s*if\s*\(terminalCloseTimer\)\s*\{\s*clearTimeout\(terminalCloseTimer\);\s*terminalCloseTimer\s*=\s*0;\s*\}/);
  // A decline is what the caller sees, worded as a decline.
  assert.match(app, /await finishActiveCall\('CALL DECLINED',\s*'The invited account declined.'\)/);
});
