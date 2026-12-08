(function (global) {
  'use strict';

  const RING_TIMEOUT_MS = 120_000;
  const SETUP_TIMEOUT_MS = 60_000;

  function createCallDeadlines({ onExpire, setTimer = global.setTimeout, clearTimer = global.clearTimeout } = {}) {
    if (typeof onExpire !== 'function' || typeof setTimer !== 'function' || typeof clearTimer !== 'function')
      throw new TypeError('Call deadline callbacks and timer functions are required.');
    let current = null;
    let closed = false;

    function arm(callId, phase) {
      if (closed) throw new Error('call_deadlines_closed');
      if (typeof callId !== 'string' || !callId || !['ringing', 'setup'].includes(phase))
        throw new TypeError('Call deadline context is invalid.');
      if (current?.callId === callId && current.phase === phase) return false;
      if (current?.callId === callId && current.phase === 'setup' && phase === 'ringing') return false;
      cancel();
      const entry = { callId, phase, timer: null };
      current = entry;
      entry.timer = setTimer(() => {
        if (closed || current !== entry) return;
        current = null;
        Promise.resolve().then(() => onExpire(Object.freeze({ callId, phase }))).catch(() => {});
      }, phase === 'ringing' ? RING_TIMEOUT_MS : SETUP_TIMEOUT_MS);
      return true;
    }

    function cancel(callId) {
      if (!current || (callId !== undefined && current.callId !== callId)) return false;
      clearTimer(current.timer);
      current = null;
      return true;
    }

    function close() {
      if (closed) return;
      cancel();
      closed = true;
    }

    return Object.freeze({ arm, cancel, close,
      get active() { return current ? Object.freeze({ callId: current.callId, phase: current.phase }) : null; },
    });
  }

  global.SereinCallDeadlines = Object.freeze({ create: createCallDeadlines,
    ringTimeoutMs: RING_TIMEOUT_MS, setupTimeoutMs: SETUP_TIMEOUT_MS });
})(globalThis);
