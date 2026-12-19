(function (global) {
  'use strict';
  // Media objects are bounded separately so a burst of video fragments can never fill the
  // queue a control event needs: MAX_MEDIA_EVENTS + 128 control slots = MAX_EVENTS.
  const MAX_MEDIA_EVENTS = 256;
  const MAX_EVENTS = MAX_MEDIA_EVENTS + 128;
  const MAX_RESPONSE_BYTES = 8192;
  // Leave two browser I/O slots for the incoming and outgoing control streams.
  const MAX_PENDING_TRACK_REQUESTS = 14;
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const b64 = bytes => {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, Math.min(i + 0x8000, bytes.length)));
    return global.btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  };
  function fromB64(value, expected) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1)
      throw new Error('Shared call transport returned malformed base64url.');
    const binary = global.atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4));
    const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
    if ((expected !== undefined && bytes.length !== expected) || b64(bytes) !== value)
      throw new Error('Shared call transport returned non-canonical bytes.');
    return bytes;
  }
  function uuidBytes(value) {
    if (typeof value !== 'string' || !UUID_RE.test(value)) throw new TypeError('A signed-in canonical device ID is required.');
    return Uint8Array.from(value.replaceAll('-', '').match(/../g), pair => Number.parseInt(pair, 16));
  }
  function availability() {
    if (!global.isSecureContext || global.location?.protocol !== 'https:')
      return { ready: false, reason: 'Calling requires a secure HTTPS page. No call or media capture was started.' };
    if (typeof global.WebTransport !== 'function')
      return { ready: false, reason: 'This browser does not support WebTransport. No call or media capture was started.' };
    if (!global.SereinCore?.webCallAvailable || !global.SereinServerIdentity?.verifyWebTransportEndpoint)
      return { ready: false, reason: 'This browser bundle is missing the shared Rust WebTransport session or pinned endpoint verifier. No call or media capture was started; regenerate and deploy the WASM core and reload.' };
    if (!global.SereinWebTransportIO?.open)
      return { ready: false, reason: 'The bounded WebTransport I/O adapter is unavailable. No call or media capture was started.' };
    return { ready: true, reason: '' };
  }
  async function create() {
    const state = availability();
    if (!state.ready) throw new Error(state.reason);
    return createTransport();
  }
  function createTransport() {
    let io = null, rust = null, controlStream = null, closed = false, failed = false;
    let authenticated = false, signal = null, eventQueue = [];
    let controlWrite = Promise.resolve(), queuedWrites = 0, incomingControl = false, started = false;
    let mediaQueued = 0;
    const requestStreams = new Map();
    const closeWaiters = new Set();
    const encoder = new TextEncoder();
    function wake() { for (const resolve of closeWaiters) resolve(); closeWaiters.clear(); }
    function enqueue(event) {
      if (closed || !event) return;
      if (event.kind === 'object') {
        if (mediaQueued >= MAX_MEDIA_EVENTS || eventQueue.length >= MAX_EVENTS) return;
        mediaQueued++;
      } else if (eventQueue.length >= MAX_EVENTS) {
        fail(new Error('WebTransport control queue is full.')); return;
      }
      eventQueue.push(event); wake();
    }
    function fail(error) {
      if (closed || failed) return;
      failed = true;
      wake();
      try { signal?.(error instanceof Error ? error : new Error('WebTransport call session failed.')); } catch {}
      void dispose();
    }
    async function writeChunks(stream, bytes) {
      for (let at = 0; at < bytes.length; at += 8192) await stream.write(bytes.subarray(at, at + 8192));
    }
    function appendControlWrite(bytes) {
      if (!controlStream || closed) return Promise.reject(new Error('WebTransport call control stream is closed.'));
      if (queuedWrites >= 16) return Promise.reject(new Error('WebTransport control write queue is full.'));
      const owned = bytes.slice();
      queuedWrites++;
      controlWrite = controlWrite.then(() => writeChunks(controlStream, owned)).finally(() => { owned.fill(0); queuedWrites--; });
      return controlWrite;
    }
    async function pumpIncomingControl(stream) {
      try {
        let total = 0;
        for (;;) {
          const chunk = await stream.read();
          if (chunk === null) throw new Error('Peer MOQT control stream ended.');
          total += chunk.length;
          if (total > 1024 * 1024) throw new Error('Peer MOQT control stream exceeded its lifetime byte bound.');
          if (!chunk.length) continue;
          const report = rust.receiveControl(chunk);
          if (!report || !Array.isArray(report.events) || typeof report.authenticated !== 'boolean')
            throw new Error('Shared call session returned malformed control state.');
          for (const event of report.events) enqueue(event);
          if (report.authenticated) { authenticated = true; wake(); }
          chunk.fill(0);
        }
      } catch (error) { fail(error); }
      finally { await stream.close().catch(() => {}); }
    }
    async function pumpDatagram(bytes) {
      if (closed || !rust) return;
      try {
        if (!bytes.length) return;
        const event = rust.receiveObject(bytes);
        if (event?.kind === 'object') enqueue(event);
      } catch (error) { fail(error); }
    }
    async function readRequestResponse(logicalStreamId, stream) {
      const chunks = []; let total = 0;
      try {
        for (;;) {
          const bytes = await stream.read();
          if (bytes === null) break;
          total += bytes.length;
          if (total > MAX_RESPONSE_BYTES) throw new Error('MOQT request response exceeded its limit.');
          chunks.push(bytes);
        }
        if (!total) throw new Error('MOQT request stream ended before a response.');
        const wire = new Uint8Array(total); let at = 0;
        for (const chunk of chunks) { wire.set(chunk, at); at += chunk.length; chunk.fill(0); }
        try { enqueue(rust.response(logicalStreamId, wire)); }
        finally { wire.fill(0); }
      } catch (error) { fail(error); }
      finally {
        chunks.forEach(chunk => chunk.fill(0));
        requestStreams.delete(logicalStreamId);
        await stream.close().catch(() => {});
      }
    }
    async function waitUntil(predicate, ms) {
      const deadline = global.performance.now() + ms;
      while (!closed && !failed && !predicate()) {
        const remaining = deadline - global.performance.now();
        if (remaining <= 0) throw new Error('Timed out waiting for authenticated WebTransport call admission.');
        await new Promise(resolve => {
          const timer = setTimeout(() => { closeWaiters.delete(done); resolve(); }, Math.min(remaining, 100));
          const done = () => { clearTimeout(timer); resolve(); };
          closeWaiters.add(done);
        });
      }
      if (closed || failed) throw new Error('WebTransport call session closed before authentication.');
    }
    async function connectFromWebSession({ serverOrigin, deviceId, apiRequest, identityProvider = global.SereinServerIdentity }) {
      if (closed || started) throw new Error('WebTransport call session has already started.');
      started = true;
      if (typeof apiRequest !== 'function' || typeof identityProvider?.verifyWebTransportEndpoint !== 'function')
        throw new TypeError('Authenticated Serein API and pinned server identity verifier are required.');
      const origin = new URL(serverOrigin);
      if (origin.protocol !== 'https:' || origin.origin !== serverOrigin) throw new Error('Call API must be an exact HTTPS origin.');
      if (global.location.protocol !== 'https:') throw new Error('Browser origin is not authenticated HTTPS.');
      // Verify HTTPS server identity and the challenge-bound endpoint before requesting a ticket.
      const endpoint = await identityProvider.verifyWebTransportEndpoint(serverOrigin);
      if (closed) throw new Error('WebTransport call session was cancelled.');
      const localDevice = uuidBytes(deviceId);
      const session = await global.SereinCore.createWebCallSession(localDevice);
      if (closed) { session.close(); throw new Error('WebTransport call session was cancelled.'); }
      rust = session;
      let timer;
      try {
        timer = setTimeout(() => fail(new Error('WebTransport admission timed out.')), 14_000);
        const opened = await global.SereinWebTransportIO.open({
          url: endpoint.url,
          certificateHashes: [endpoint.certificateHash],
          onDatagram: pumpDatagram,
          onIncomingUnidirectional: stream => {
            if (incomingControl) { fail(new Error('Duplicate MOQT control stream.')); return; }
            incomingControl = true;
            void pumpIncomingControl(stream);
          },
          onIncomingBidirectional: () => fail(new Error('Unexpected server-initiated MOQT request stream.')),
          onFailure: fail,
          timeoutMs: 10_000,
        });
        if (closed) { opened.close(); throw new Error('WebTransport call session was cancelled.'); }
        io = opened;
        controlStream = await io.openUnidirectional();
        const ticket = await apiRequest('/api/v1/quic/session-ticket', { method: 'POST', body: '{}', cache: 'no-store' });
        if (closed || Date.now() >= endpoint.expiresAt * 1000 || !ticket || typeof ticket.ticket !== 'string'
          || !/^[A-Za-z0-9_-]{43}$/.test(ticket.ticket) || ticket.device_id?.toLowerCase() !== deviceId.toLowerCase()
          || !Number.isInteger(ticket.expires_in_seconds) || ticket.expires_in_seconds < 1 || ticket.expires_in_seconds > 30)
          throw new Error('Invalid or expired browser call admission.');
        const ticketBytes = encoder.encode(ticket.ticket);
        let setup;
        try { setup = rust.setup(ticketBytes); await controlStream.write(setup); }
        finally { ticketBytes.fill(0); setup?.fill(0); }
        await waitUntil(() => authenticated, 10_000);
      } catch (error) {
        dispose();
        throw error;
      } finally { clearTimeout(timer); }
      return Object.freeze({ quic_moq_session_ready: true, connected_call: false, media_ready: false,
        ticket_only: true, server_identity_verified: true, transport: 'webtransport_h3_moqt_22' });
    }
    async function requestTrack(params) {
      if (!authenticated || closed || requestStreams.size >= MAX_PENDING_TRACK_REQUESTS) throw new Error('Authenticated WebTransport session or stream capacity is unavailable.');
      let result;
      try { result = rust.request(params); }
      catch (error) { fail(error); throw error; }
      if (!Number.isSafeInteger(result?.request_stream_id) || result.request_stream_id < 0 || typeof result.wire_b64 !== 'string')
        throw new Error('Shared Rust track request is malformed.');
      const wire = fromB64(result.wire_b64);
      let stream;
      const streamId = result.request_stream_id;
      // Count openings too: otherwise concurrent calls all pass the bound before
      // any asynchronous browser stream creation resolves.
      requestStreams.set(streamId, null);
      try {
        stream = await io.openBidirectional();
        if (closed) throw new Error('WebTransport closed while opening a track stream.');
        requestStreams.set(streamId, stream);
        await stream.write(wire);
        await stream.finishWrite();
        void readRequestResponse(result.request_stream_id, stream);
      } catch (error) {
        wire.fill(0);
        requestStreams.delete(streamId);
        if (stream) await stream.close().catch(() => {});
        fail(error);
        throw error;
      }
      wire.fill(0);
      return { request_stream_id: result.request_stream_id };
    }
    async function sendCallControl(wireB64) {
      if (!authenticated || typeof wireB64 !== 'string') throw new Error('Call control requires authenticated WebTransport.');
      const bytes = fromB64(wireB64);
      let framed;
      try { framed = rust.control(bytes); await appendControlWrite(framed); }
      catch (error) { fail(error); throw error; }
      finally { bytes.fill(0); framed?.fill(0); }
    }
    async function sendMediaPacket({ trackAlias, groupId, objectId, payload }) {
      if (!authenticated || !Number.isSafeInteger(trackAlias) || !Number.isSafeInteger(groupId)
        || !Number.isSafeInteger(objectId) || !(payload instanceof Uint8Array)) throw new TypeError('Invalid call media packet.');
      // A refused or congested media object is lossy by design and never ends the control session.
      let wire;
      try {
        wire = rust.object({ trackAlias, groupId, objectId, payload });
        if (!wire) return false;
        return await io.writeDatagram(wire);
      } finally { wire?.fill(0); }
    }
    async function poll(timeoutMs = 250) {
      if (!Number.isInteger(timeoutMs) || timeoutMs < 0 || timeoutMs > 500) throw new RangeError('Poll timeout must be 0–500 ms.');
      if (!eventQueue.length && !closed && !failed && timeoutMs) {
        await new Promise(resolve => {
          const timer = setTimeout(() => { closeWaiters.delete(done); resolve(); }, timeoutMs);
          const done = () => { clearTimeout(timer); resolve(); };
          closeWaiters.add(done);
        });
      }
      if (failed || closed) throw new Error('WebTransport call session closed.');
      const events = eventQueue.splice(0, 96);
      const count = events.filter(event => event.kind === 'object').length;
      mediaQueued -= count;
      return { events, received_objects: count, call_connected: false, media_ready: false };
    }
    function dispose() {
      if (closed) return;
      closed = true; authenticated = false; wake();
      requestStreams.clear();
      io?.close(); io = null;
      rust?.close(); rust = null;
      eventQueue = [];
    }
    return Object.freeze({
      connectFromWebSession,
      sendCallControl,
      requestTrack,
      sendMediaPacket,
      clearCallTracks(callId) { if (!closed) rust?.clear(uuidBytes(callId)); },
      poll,
      onFailure(callback) { signal = callback; },
      async close() { await dispose(); },
      dispose,
    });
  }
  global.SereinWebCallTransport = Object.freeze({ availability, create });
})(globalThis);
