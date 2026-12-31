'use strict';
// Which permissions a call actually needs — per platform, and why.
//
// A call is not just "the microphone". Android needs the recording path, an audio-mode change
// and, for a ringing call answerable from the lock screen, telephone-adjacent abilities that
// have no Web equivalent at all; iOS has no public "phone" permission and uses CallKit plus the
// play-and-record audio session instead. This test pins that table so a client cannot invent a
// requirement, silently require the wrong one, or pretend the Web has permissions it does not.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');

function load() {
  const context = { Object, RangeError, TypeError, String, Array, console, setTimeout, clearTimeout };
  context.globalThis = context;
  vm.runInNewContext(
    fs.readFileSync(path.join(root, 'frontend/web/call-permissions.js'), 'utf8'),
    context,
  );
  return context.SereinCallPermissions;
}

test('the web never claims a mobile-only permission', () => {
  const api = load();
  const web = api.REQUIREMENTS.web.map(item => item.id);
  for (const mobileOnly of ['read_phone_state', 'foreground_service_microphone',
    'use_full_screen_intent', 'audio_session', 'background_audio', 'callkit']) {
    assert.ok(!web.includes(mobileOnly), 'the web must not require ' + mobileOnly);
  }
  // …but the mobile clients must, or a real device cannot ring or stay alive in a call.
  const android = api.REQUIREMENTS.android.map(item => item.id);
  for (const id of ['record_audio', 'modify_audio_settings', 'foreground_service_microphone']) {
    assert.ok(android.includes(id), 'android must require ' + id);
  }
  const ios = api.REQUIREMENTS.ios.map(item => item.id);
  for (const id of ['microphone', 'audio_session', 'background_audio']) {
    assert.ok(ios.includes(id), 'ios must require ' + id);
  }
});

test('web notification permission is not mandatory, mobile ring is not blocked by it either', () => {
  const api = load();
  for (const platform of ['web', 'android']) {
    const notification = api.REQUIREMENTS[platform].find(item => item.id.includes('notification'));
    assert.ok(notification, platform + ' should declare its notification requirement');
    assert.equal(notification.mandatory, false, platform + ' must not block a call on notifications');
  }
});

test('a video call needs the camera; an audio call does not ask for it', () => {
  const api = load();
  for (const platform of ['web', 'android', 'ios']) {
    const audio = api.requirementsFor(platform, 'audio').map(item => item.id);
    const video = api.requirementsFor(platform, 'video').map(item => item.id);
    assert.ok(!audio.includes('camera'), platform + ' audio call must not request the camera');
    assert.ok(video.includes('camera'), platform + ' video call must request the camera');
  }
});

test('only a mandatory refusal blocks a call; a degraded permission is reported, not fatal', () => {
  const api = load();
  // Everything granted: ready, nothing to request.
  const ready = api.evaluate('android', 'audio', {
    record_audio: 'granted', modify_audio_settings: 'granted',
    foreground_service_microphone: 'granted', read_phone_state: 'granted',
    post_notifications: 'granted', use_full_screen_intent: 'granted',
  });
  assert.equal(ready.ready, true);
  assert.deepEqual([...ready.toRequest], []);

  // A refused optional permission degrades the call but keeps it possible.
  const degraded = api.evaluate('android', 'audio', {
    record_audio: 'granted', modify_audio_settings: 'granted',
    foreground_service_microphone: 'granted', read_phone_state: 'granted',
    use_full_screen_intent: 'granted', post_notifications: 'denied',
  });
  assert.equal(degraded.ready, true);
  assert.deepEqual([...degraded.degraded].map(item => item.id), ['post_notifications']);
  assert.deepEqual([...degraded.toRequest], [], 'a hard refusal is not silently re-asked');

  // A refused mandatory permission blocks, and names the exact request to make again.
  const blocked = api.evaluate('android', 'audio', {
    record_audio: 'denied', modify_audio_settings: 'granted',
    foreground_service_microphone: 'granted',
  });
  assert.equal(blocked.ready, false);
  assert.deepEqual([...blocked.blocking].map(item => item.id), ['record_audio']);
});

test('an unknown permission state is a prompt, never a grant', () => {
  const api = load();
  const result = api.evaluate('ios', 'audio', {});
  assert.equal(result.ready, false, 'missing states must not read as granted');
  // iOS audio: microphone, audio_session and background_audio are mandatory; camera and
  // CallKit are not part of this mode's requirement set.
  const mandatory = [...api.requirementsFor('ios', 'audio')].filter(item => item.mandatory);
  assert.equal(result.blocking.length, mandatory.length);
  // Every unresolved mandatory permission that was never refused is asked for.
  const requests = [...result.toRequest];
  assert.ok(requests.some(apiName => /requestRecordPermission/.test(apiName)),
    'a never-asked mandatory iOS permission must be requested again');
});

test('an unknown platform is refused instead of falling back to the web table', () => {
  const api = load();
  assert.throws(() => api.requirementsFor('windows', 'audio'), RangeError);
  assert.throws(() => api.evaluate('symbian', 'audio', {}), RangeError);
});

test('explicit capture request asks the browser for the right devices and stops every temporary track', async () => {
  const api = load();
  for (const video of [false, true]) {
    const stopped = [];
    const tracks = [{kind: 'audio', stop() { stopped.push('audio'); }},
      ...(video ? [{kind: 'video', stop() { stopped.push('video'); }}] : [])];
    let requested;
    const environment = {isSecureContext: true, navigator: {mediaDevices: {getUserMedia: async constraints => {
      requested = constraints;
      return {getTracks: () => tracks, getAudioTracks: () => tracks.filter(x => x.kind === 'audio'),
        getVideoTracks: () => tracks.filter(x => x.kind === 'video')};
    }}}};
    await api.requestCapture(video ? 2 : 1, environment);
    assert.equal(requested.audio, true);
    assert.equal(requested.video, video);
    assert.deepEqual(stopped, video ? ['audio', 'video'] : ['audio']);
  }
});

test('capture denial and missing tracks fail closed and do not retain capture', async () => {
  const api = load();
  const denied = {isSecureContext: true, navigator: {mediaDevices: {getUserMedia: async () => {
    const error = new Error('denied'); error.name = 'NotAllowedError'; throw error;
  }}}};
  await assert.rejects(api.requestCapture(1, denied), /browser site settings/);
  let stopped = false;
  const missing = {isSecureContext: true, navigator: {mediaDevices: {getUserMedia: async () => ({
    getAudioTracks: () => [], getVideoTracks: () => [], getTracks: () => [{stop() { stopped = true; }}]
  })}}};
  await assert.rejects(api.requestCapture(1, missing), /usable track/);
  assert.equal(stopped, true);
  await assert.rejects(api.requestCapture(1, {isSecureContext: false}), /secure HTTPS/);
});

test('aborting a pending permission settles immediately and stops a late stream', async () => {
  const api = load(); const controller = new AbortController(); let resolveStream, stops = 0;
  const wait = new Promise(resolve => { resolveStream = resolve; });
  const environment = { isSecureContext: true, navigator: { mediaDevices: { getUserMedia: () => wait } } };
  const pending = api.requestCapture(1, environment, { signal: controller.signal });
  await new Promise(resolve => setImmediate(resolve));
  const rejected = assert.rejects(pending, /cancelled/); controller.abort(); await rejected;
  resolveStream({ getTracks: () => [{ stop() { stops++; } }, { stop() { stops++; } }] });
  await new Promise(resolve => setImmediate(resolve)); assert.equal(stops, 2);
});

test('permission timeout settles and disposes any later microphone grant', async () => {
  const api = load(); let resolveStream, stopped = 0;
  const environment = { isSecureContext: true, navigator: { mediaDevices: { getUserMedia: () => new Promise(resolve => { resolveStream = resolve; }) } } };
  await assert.rejects(api.requestCapture(1, environment, { timeoutMs: 100 }), /timed out/);
  resolveStream({ getTracks: () => [{ stop() { stopped++; } }] });
  await new Promise(resolve => setImmediate(resolve)); assert.equal(stopped, 1);
});

test('pre-aborted requests never open a microphone, and ended tracks are not grants', async () => {
  const api = load(); const controller = new AbortController(); controller.abort(); let opens = 0, stops = 0;
  const environment = { isSecureContext: true, navigator: { mediaDevices: { getUserMedia: async () => {
    opens++; const track = { readyState: 'ended', stop() { stops++; } };
    return { getTracks: () => [track], getAudioTracks: () => [track] };
  } } } };
  await assert.rejects(api.requestCapture(1, environment, { signal: controller.signal }), /cancelled/);
  assert.equal(opens, 0);
  await assert.rejects(api.requestCapture(1, environment), /usable track/);
  assert.equal(opens, 1); assert.equal(stops, 1);
});

test('one failed track stop does not prevent cleanup of remaining tracks', async () => {
  const api = load(); let stopped = false;
  const track = { stop() { throw new Error('already gone'); } };
  const environment = { isSecureContext: true, navigator: { mediaDevices: { getUserMedia: async () => ({
    getAudioTracks: () => [track], getVideoTracks: () => [],
    getTracks: () => [track, { stop() { stopped = true; } }],
  }) } } };
  await api.requestCapture(1, environment); assert.equal(stopped, true);
});
