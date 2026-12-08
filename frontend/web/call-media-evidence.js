(function (global) {
  'use strict';

  /**
   * What the call stage is allowed to claim, and why.
   *
   * The stage layout can render a video grid, a speaker ring and a pinned tile. None of
   * that is evidence that video is flowing. This module is the single place where the
   * two are kept apart, so "is video available?" is answered by counting things that
   * actually happened instead of by editing a literal in `app.js`.
   *
   * Three rules, in order:
   *
   * 1. **Audio and video are counted separately.** One counter for "media objects" made a
   *    busy audio call look like a working video call. Every object is attributed from its
   *    own public track header (`SRMO`), which is what the relay stamps and what the
   *    page reads before any subscriber alias is known.
   * 2. **Video availability needs decoded frames, not received bytes.** A frame that was
   *    sealed, reassembled and gated may still have failed to decode. Only a decoded frame
   *    from the peer is evidence that the video path works end to end.
   * 3. **The claim expires.** Availability is a *recent* fact: `STALE_AFTER_MS` of silence
   *    ends it, so a stalled decoder drops the stage back to the honest audio layout
   *    instead of leaving an empty video tile claiming to work.
   *
   * This module holds no transport, no codec and no state beyond counters. It is pure
   * enough to test directly and small enough to audit.
   */

  /** Media-kind bytes, shared with the shared core (`MEDIA_KIND_AUDIO`/`MEDIA_KIND_VIDEO`). */
  const MEDIA_KIND_AUDIO = 1;
  const MEDIA_KIND_VIDEO = 2;
  /** How long a decoded video frame keeps the stage claim alive. */
  const STALE_AFTER_MS = 4000;

  function createCallMediaEvidence({ now = () => Date.now() } = {}) {
    if (typeof now !== 'function') throw new TypeError('A monotonic clock is required.');

    let audioObjects = 0;
    let videoObjects = 0;
    let videoDecoded = 0;
    let audioDecoded = 0;
    let lastAudioDecodedAt = null;
    let lastVideoDecodedAt = null;
    let videoSent = 0;
    let lastVideoSentAt = null;
    let videoBlockedReason = null;

    function requireKind(kind) {
      if (kind !== MEDIA_KIND_AUDIO && kind !== MEDIA_KIND_VIDEO) {
        throw new RangeError('Media kind must be audio (1) or video (2).');
      }
      return kind;
    }

    /**
     * Count one authenticated media object by the kind its own header declares.
     *
     * The count is what the page received, not what it decoded: a received object is
     * proof the transport and the relay route work, and nothing more.
     */
    function noteObject(mediaKind) {
      if (requireKind(mediaKind) === MEDIA_KIND_VIDEO) videoObjects += 1;
      else audioObjects += 1;
      return mediaKind;
    }

    /**
     * Count one frame that reached the decoder's output. This is the only input that can
     * make `videoAvailable` true.
     */
    function noteDecodedFrame(mediaKind) {
      if (requireKind(mediaKind) === MEDIA_KIND_VIDEO) {
        videoDecoded += 1;
        lastVideoDecodedAt = now();
        videoBlockedReason = null;
      } else {
        audioDecoded += 1;
        lastAudioDecodedAt = now();
      }
      return mediaKind;
    }

    /**
     * Count a **local** frame that the encoder produced and the transport accepted.
     *
     * Sending and receiving are different directions and are never added together: a page
     * that encodes and publishes video but decodes nothing is the ordinary state of a call
     * whose peer has no camera, and it must not claim the peer's video works. `videoSending`
     * is what lets the *local* self-view be shown honestly, while `videoAvailable` (inbound)
     * stays exactly as strict as before.
     */
    function noteSentFrame(mediaKind) {
      if (requireKind(mediaKind) !== MEDIA_KIND_VIDEO) return mediaKind;
      videoSent += 1;
      lastVideoSentAt = now();
      return mediaKind;
    }

    /**
     * Record *why* video is not working, so the stage can say something truthful instead
     * of silently showing an empty tile. A reason never grants availability; it only
     * explains its absence.
     */
    function noteVideoBlocked(reason) {
      videoBlockedReason = String(reason || 'video path unavailable');
      return videoBlockedReason;
    }

    function isFresh(timestamp, at) {
      return timestamp !== null && at - timestamp < STALE_AFTER_MS;
    }

    /**
     * The whole claim, derived. `videoAvailable` is true only when a peer video frame was
     * decoded recently; every other field exists so a caller never has to guess.
     */
    function snapshot() {
      const at = now();
      const videoFresh = isFresh(lastVideoDecodedAt, at);
      const videoSending = isFresh(lastVideoSentAt, at);
      return Object.freeze({
        audioObjects,
        videoObjects,
        audioDecoded,
        videoDecoded,
        videoSent,
        // Inbound claim: a decoded peer frame. Outbound claim: our own recent publish.
        videoAvailable: videoFresh && videoDecoded > 0,
        videoSending,
        audioAvailable: audioDecoded > 0,
        videoReason: videoFresh
          ? null
          : videoBlockedReason || (videoObjects > 0
            ? 'video objects arrived but none decoded'
            : 'no video media has been received'),
        staleAfterMs: STALE_AFTER_MS,
      });
    }

    function reset() {
      audioObjects = 0;
      videoObjects = 0;
      videoDecoded = 0;
      audioDecoded = 0;
      videoSent = 0;
      lastVideoSentAt = null;
      lastAudioDecodedAt = null;
      lastVideoDecodedAt = null;
      videoBlockedReason = null;
    }

    return Object.freeze({
      noteObject, noteDecodedFrame, noteSentFrame, noteVideoBlocked, snapshot, reset,
      MEDIA_KIND_AUDIO, MEDIA_KIND_VIDEO, STALE_AFTER_MS,
    });
  }

  global.SereinCallMediaEvidence = Object.freeze({
    create: createCallMediaEvidence,
    MEDIA_KIND_AUDIO,
    MEDIA_KIND_VIDEO,
    STALE_AFTER_MS,
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
