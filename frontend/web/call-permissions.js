(function (global) {
  'use strict';

  /**
   * Call-permission requirements, per platform, in one place.
   *
   * A call needs more than a capture session. It needs the OS to let the app *be* a call:
   * Android wants the recording path, an audio-focus/mode change and — for a ringing call
   * that must be answerable from the lock screen — the telephone-adjacent abilities; iOS
   * wants microphone access, an audio session category and, for CallKit, no special
   * entitlement beyond the background audio mode the project already declares.
   *
   * Two rules keep this honest:
   *
   * 1. **The requirement set is per platform, not per app.** The Web client has no
   *    `PHONE_STATE`-style permission and must not pretend to ask for one; the mobile clients
   *    need requirements that do not exist on the Web at all.
   * 2. **A requirement is an API name and a reason, never a guess.** Each entry names the
   *    exact Android permission or iOS capability and what it is for, so a reviewer can check
   *    it against the platform documentation instead of trusting a comment.
   *
   * Nothing here requests anything. This module states what must be true and classifies a
   * reported state, and both mobile clients and their tests read the same table.
   */

  /** What a call needs on each platform. `mandatory` blocks a call; `optional` only degrades it. */
  const REQUIREMENTS = Object.freeze({
    web: Object.freeze([
      Object.freeze({
        id: 'microphone',
        api: 'navigator.mediaDevices.getUserMedia({ audio: true })',
        mandatory: true,
        stage: 'before_media_starts',
        why: 'An audio call cannot carry audio without the microphone grant.',
      }),
      Object.freeze({
        id: 'camera',
        api: 'navigator.mediaDevices.getUserMedia({ video: true })',
        mandatory: false,
        stage: 'video_only',
        why: 'Only a video call needs the camera, and only for the sending side.',
      }),
      Object.freeze({
        id: 'notifications',
        api: 'Notification.requestPermission()',
        mandatory: false,
        stage: 'background_only',
        why: 'Web notification permission is deliberately not mandatory: a call must not be '
          + 'blocked because a browser will not show a notification.',
      }),
      Object.freeze({
        id: 'secure_context',
        api: 'window.isSecureContext',
        mandatory: true,
        stage: 'before_anything',
        why: 'Capture, Web Crypto and browser call transport require a secure origin.',
      }),
    ]),
    android: Object.freeze([
      Object.freeze({
        id: 'record_audio',
        api: 'android.permission.RECORD_AUDIO',
        mandatory: true,
        stage: 'before_media_starts',
        why: 'The microphone capture that feeds the encrypted audio path.',
      }),
      Object.freeze({
        id: 'modify_audio_settings',
        api: 'android.permission.MODIFY_AUDIO_SETTINGS',
        mandatory: true,
        stage: 'before_media_starts',
        why: 'Required to select the call audio mode and route (earpiece, speaker, headset).',
      }),
      Object.freeze({
        id: 'read_phone_state',
        api: 'android.permission.READ_PHONE_STATE',
        mandatory: false,
        stage: 'before_media_starts',
        why: 'Optional but recommended: lets the call pause for a real cellular call and use the '
          + 'routing hints the platform provides. Not needed to carry media, so it degrades rather '
          + 'than blocks.',
      }),
      Object.freeze({
        id: 'camera',
        api: 'android.permission.CAMERA',
        mandatory: false,
        stage: 'video_only',
        why: 'Only a video call needs the camera.',
      }),
      Object.freeze({
        id: 'post_notifications',
        api: 'android.permission.POST_NOTIFICATIONS',
        mandatory: false,
        stage: 'background_only',
        why: 'Android 13+ needs this for the incoming-call notification; a call still connects '
          + 'without it, it just cannot be answered from outside the app.',
      }),
      Object.freeze({
        id: 'foreground_service_microphone',
        api: 'android.permission.FOREGROUND_SERVICE_MICROPHONE',
        mandatory: true,
        stage: 'before_media_starts',
        why: 'Android 14+ refuses a microphone-typed foreground service without this pair '
          + '(with FOREGROUND_SERVICE), and an accepted call keeps audio alive in the background.',
      }),
      Object.freeze({
        id: 'use_full_screen_intent',
        api: 'android.permission.USE_FULL_SCREEN_INTENT',
        mandatory: false,
        stage: 'background_only',
        why: 'Android 14+ restricts full-screen intents to calling/alarm apps; without the grant '
          + 'the ring falls back to a heads-up notification.',
      }),
    ]),
    ios: Object.freeze([
      Object.freeze({
        id: 'microphone',
        api: 'NSMicrophoneUsageDescription + AVAudioApplication.requestRecordPermission',
        mandatory: true,
        stage: 'before_media_starts',
        why: 'The microphone grant that feeds the encrypted audio path.',
      }),
      Object.freeze({
        id: 'audio_session',
        api: 'AVAudioSession.setCategory(.playAndRecord, mode: .voiceChat)',
        mandatory: true,
        stage: 'before_media_starts',
        why: 'Without the play-and-record category the call cannot capture and play at once.',
      }),
      Object.freeze({
        id: 'background_audio',
        api: 'UIBackgroundModes = audio',
        mandatory: true,
        stage: 'before_media_starts',
        why: 'An accepted call keeps audio alive when the app is backgrounded; CallKit also '
          + 'needs an active audio session to hand over.',
      }),
      Object.freeze({
        id: 'camera',
        api: 'NSCameraUsageDescription + AVCaptureDevice.requestAccess(for: .video)',
        mandatory: false,
        stage: 'video_only',
        why: 'Only a video call needs the camera.',
      }),
      Object.freeze({
        id: 'callkit',
        api: 'CXProvider + CXProviderConfiguration',
        mandatory: false,
        stage: 'background_only',
        why: 'CallKit is how iOS lets a ringing call appear above the lock screen and respect '
          + 'silent mode, Focus and the system ringtone. There is no separate public "phone" '
          + 'permission on iOS; CallKit plus the audio session is the supported equivalent.',
      }),
    ]),
  });

  /** Reasons that must never be reported as "granted" by accident. */
  const DENIED_STATES = Object.freeze(['denied', 'blocked', 'restricted', 'revoked', 'unavailable']);

  function requirementsFor(platform, mediaMode) {
    const table = REQUIREMENTS[platform];
    if (!table) throw new RangeError('Unknown platform: ' + String(platform));
    const video = mediaMode === 'video' || mediaMode === 2;
    return Object.freeze(table.filter(item => item.stage !== 'video_only' || video));
  }

  /**
   * Classify a reported permission map against the requirements.
   *
   * `states` maps requirement id → 'granted' | 'denied' | 'prompt'. A missing entry is
   * treated as 'prompt' — unknown is not granted. The result separates what blocks the call
   * (`blocking`) from what only degrades it (`degraded`), and repeats the exact request to
   * make when the caller wants to retry, so a client never invents its own list.
   */
  function evaluate(platform, mediaMode, states = {}) {
    const required = requirementsFor(platform, mediaMode);
    const blocking = [];
    const degraded = [];
    const toRequest = [];
    for (const item of required) {
      const raw = states[item.id];
      const state = typeof raw === 'string' ? raw : 'prompt';
      const granted = state === 'granted';
      const refused = DENIED_STATES.includes(state);
      if (granted) continue;
      (item.mandatory ? blocking : degraded).push(Object.freeze({
        id: item.id, api: item.api, state, why: item.why,
      }));
      // A hard refusal is final for this call: re-asking a user who has just said no is how a
      // permission prompt turns into a nagging loop. Only a *prompt* (never asked, or unknown)
      // is a request worth making, and only a mandatory one can block anyway.
      if (!refused) toRequest.push(item.api);
    }
    return Object.freeze({
      platform,
      mediaMode: (mediaMode === 'video' || mediaMode === 2) ? 'video' : 'audio',
      ready: blocking.length === 0,
      blocking: Object.freeze(blocking),
      degraded: Object.freeze(degraded),
      toRequest: Object.freeze(toRequest),
      requirements: required,
    });
  }

  // Called only from an explicit Start call gesture. A temporary stream checks the actual
  // browser grant; it is never retained or sent. The media session obtains its own stream
  // only after endpoint authentication. A blocked site may require browser settings to reset.
  async function requestCapture(mediaMode, environment = global, { signal = null, timeoutMs = 60000 } = {}) {
    if (!environment.isSecureContext || !environment.navigator?.mediaDevices?.getUserMedia) {
      throw new Error('Microphone and camera access requires a secure HTTPS page and browser media support.');
    }
    if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120000)
      throw new RangeError('Invalid media permission timeout.');
    if (signal && (typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function'))
      throw new TypeError('Invalid permission cancellation signal.');
    const video = mediaMode === 'video' || mediaMode === 2;
    let stream, opened, released = false, cancelled = false, timer, cancel;
    const stopStream = value => {
      try { for (const track of value?.getTracks?.() || []) { try { track.stop(); } catch {} } } catch {}
    };
    const release = value => {
      if (!value || released) return;
      released = true;
      stopStream(value);
    };
    const cancellation = new Promise((_, reject) => {
      cancel = () => { cancelled = true; release(opened); reject(new Error('Media permission request was cancelled.')); };
      if (signal?.aborted) cancel();
      else signal?.addEventListener('abort', cancel, { once: true });
      timer = global.setTimeout(() => { cancelled = true; release(opened); reject(new Error('Media permission request timed out.')); }, timeoutMs);
    });
    // A browser permission prompt may remain pending after the UI or deadline closes.
    // Observe its eventual result and stop every late track rather than retaining capture.
    const opening = Promise.resolve().then(() => {
      if (cancelled) throw new Error('Media permission request was cancelled.');
      return environment.navigator.mediaDevices.getUserMedia({ audio: true, video });
    }).then(value => {
      opened = value;
      if (cancelled) { release(value); throw new Error('Media permission request was cancelled.'); }
      return value;
    });
    try {
      const acquired = await Promise.race([opening, cancellation]);
      if (cancelled) { release(acquired); throw new Error('Media permission request was cancelled.'); }
      stream = acquired;
      if (!stream.getAudioTracks().some(track => track.readyState !== 'ended')
        || (video && !stream.getVideoTracks().some(track => track.readyState !== 'ended'))) {
        throw new Error('The requested capture device did not provide a usable track.');
      }
    } catch (error) {
      if (error?.name === 'NotAllowedError' || error?.name === 'SecurityError') {
        throw new Error(`Microphone${video ? ' and camera' : ''} access was denied or blocked. Allow it in browser site settings and try again.`);
      }
      if (error?.name === 'NotFoundError' || error?.name === 'OverconstrainedError') {
        throw new Error(`No usable ${video ? 'microphone and camera' : 'microphone'} was found.`);
      }
      throw error;
    } finally {
      global.clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
      release(stream);
    }
  }

  global.SereinCallPermissions = Object.freeze({
    REQUIREMENTS,
    DENIED_STATES,
    requirementsFor,
    evaluate,
    requestCapture,
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
