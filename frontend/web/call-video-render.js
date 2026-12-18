(function (global) {
  'use strict';

  /**
   * Renderer for the web video path.
   *
   * A decoded `VideoFrame` is drawn to a canvas and then closed — always closed, in every
   * path, because a leaked frame pins a decoder buffer and a stream that never recovers.
   *
   * The renderer is intentionally boring: no scaling policy beyond "fit the source", no
   * effects, no rate shaping beyond dropping when a draw is already pending. A renderer that
   * queues frames lies about latency.
   */

  const MIN_WIDTH = 16;
  const MIN_HEIGHT = 16;
  const MAX_PIXELS = 3840 * 2160;

  /**
   * Check whether this document can render at all. `document.createElement('canvas')`
   * returning no 2D context is a real outcome on locked-down browsers.
   */
  function probe({ createCanvas } = {}) {
    const factory = createCanvas
      || (typeof global.document?.createElement === 'function'
        ? () => global.document.createElement('canvas')
        : null);
    if (!factory) return Object.freeze({ supported: false, reason: 'no_document', missing: ['document'] });
    try {
      const canvas = factory();
      const context = canvas?.getContext?.('2d');
      if (!context) return Object.freeze({ supported: false, reason: 'no_2d_context', missing: ['canvas_context'] });
      return Object.freeze({ supported: true, reason: null, missing: [] });
    } catch (error) {
      return Object.freeze({
        supported: false,
        reason: 'canvas_failed',
        missing: ['canvas'],
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * Create a renderer bound to `mount` (an element the canvas is appended to) or to a caller
   * supplied canvas.
   */
  function createVideoRenderer({
    mount = null,
    canvas: providedCanvas = null,
    onStatus = () => {},
    onDrawn = () => {},
    maxWidth = 1280,
    maxHeight = 720,
  } = {}) {
    const canvas = providedCanvas
      || (mount && typeof global.document?.createElement === 'function'
        ? global.document.createElement('canvas')
        : null);
    if (!canvas) throw new TypeError('A canvas or a mount element is required to render video.');
    const context = canvas.getContext?.('2d');
    if (!context) throw new Error('This browser cannot render video: no 2D canvas context.');
    if (mount && typeof mount.appendChild === 'function' && canvas.parentNode !== mount) {
      canvas.style.maxWidth = '100%';
      canvas.style.height = 'auto';
      mount.appendChild(canvas);
    }
    let closed = false;
    let drawing = false;
    const stats = {
      drawn: 0,
      droppedWhileDrawing: 0,
      droppedInvalid: 0,
      lastDrawnAt: null,
      sourceWidth: 0,
      sourceHeight: 0,
    };

    function ensureOpen() {
      if (closed) throw new Error('The video renderer is closed.');
    }

    function target(w, h) {
      // Fit inside the requested box without upscaling a small frame.
      const scale = Math.min(1, maxWidth / w, maxHeight / h);
      const width = Math.max(MIN_WIDTH, Math.round(w * scale));
      const height = Math.max(MIN_HEIGHT, Math.round(h * scale));
      if (width * height > MAX_PIXELS) throw new RangeError('A video frame is too large to render.');
      return { width, height };
    }

    /** Draw one decoded frame. The frame is closed either way. */
    function draw(frame) {
      ensureOpen();
      if (!frame || typeof frame.displayWidth !== 'number' || typeof frame.displayHeight !== 'number'
        || frame.displayWidth < MIN_WIDTH || frame.displayHeight < MIN_HEIGHT) {
        stats.droppedInvalid += 1;
        close(frame);
        return false;
      }
      if (drawing) {
        // One draw in flight is the budget: a canvas cannot show two frames at once, so
        // queueing the second only adds latency to the third.
        stats.droppedWhileDrawing += 1;
        close(frame);
        return false;
      }
      drawing = true;
      try {
        const size = target(frame.displayWidth, frame.displayHeight);
        if (canvas.width !== size.width || canvas.height !== size.height) {
          canvas.width = size.width;
          canvas.height = size.height;
        }
        context.drawImage(frame, 0, 0, size.width, size.height);
        stats.drawn += 1;
        stats.sourceWidth = frame.displayWidth;
        stats.sourceHeight = frame.displayHeight;
        stats.lastDrawnAt = typeof global.performance?.now === 'function' ? global.performance.now() : Date.now();
        try { onDrawn(stats); } catch { /* a UI callback must not break rendering */ }
        return true;
      } catch (error) {
        onStatus('VIDEO RENDER FAILED · VIDEO OFF', error?.message || 'The renderer failed to draw a frame.');
        return false;
      } finally {
        drawing = false;
        close(frame);
      }
    }

    function close(frame) {
      try { if (frame && typeof frame.close === 'function') frame.close(); } catch { /* already closed */ }
    }

    function wipe() {
      try { context.clearRect(0, 0, canvas.width, canvas.height); } catch { /* headless canvas */ }
    }

    function clear() {
      ensureOpen();
      wipe();
    }

    function closeRenderer() {
      if (closed) return;
      // Wipe before marking closed: `clear()` asserts an open renderer, and a close path that
      // throws would leave a canvas holding the last frame of a finished call.
      wipe();
      closed = true;
      if (!providedCanvas) try { canvas.remove?.(); } catch { /* not attached */ }
    }

    function snapshot() {
      return Object.freeze({
        ...stats,
        closed,
        width: canvas.width,
        height: canvas.height,
      });
    }

    return Object.freeze({ draw, clear, stats: snapshot, close: closeRenderer });
  }

  global.SereinVideoRender = Object.freeze({ probe, createVideoRenderer });
})(typeof window === 'undefined' ? globalThis : window);
