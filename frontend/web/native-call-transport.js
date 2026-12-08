(function (global) {
  'use strict';

  const REQUEST_TYPE = 'serein-call-companion-request-v1';
  const RESPONSE_TYPE = 'serein-call-companion-response-v1';
  const METHODS = new Set(['hello', 'connect', 'send_call_control', 'request_track', 'send_media_object', 'send_media_packet', 'poll', 'close']);
  const MAX_PENDING = 24;
  const DEFAULT_TIMEOUT_MS = 15_000;

  function createNativeCallTransport({ timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (!global.window || global.window.top !== global.window || global.location.protocol !== 'https:')
      throw new Error('The native call bridge requires a top-level HTTPS Serein page.');
    if (!global.crypto?.getRandomValues || typeof global.window.postMessage !== 'function')
      throw new Error('Secure browser messaging is not available.');
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 60_000)
      throw new RangeError('Native call bridge timeout is outside its safe range.');

    const origin = global.location.origin;
    const pending = new Map();
    let closed = false;
    let ready = false;
    const readyWaiters = new Set();

    function waitUntilReady() {
      if (ready) return Promise.resolve();
      if (closed) return Promise.reject(new Error('native_call_transport_closed'));
      return new Promise((resolve, reject) => {
        const waiter = { resolve, reject, timer: setTimeout(() => {
          readyWaiters.delete(waiter);
          reject(new Error('native_call_bridge_not_available'));
        }, timeoutMs) };
        readyWaiters.add(waiter);
      });
    }
    function settleReady(error) {
      for (const waiter of readyWaiters) {
        clearTimeout(waiter.timer);
        error ? waiter.reject(error) : waiter.resolve();
      }
      readyWaiters.clear();
    }

    function makeId() {
      const bytes = global.crypto.getRandomValues(new Uint8Array(18));
      return global.btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    }
    function onMessage(event) {
      if (closed || event.source !== global.window || event.origin !== origin || !event.data
        || event.data.type !== RESPONSE_TYPE) return;
      if (event.data.event === 'ready') { ready = true; settleReady(); return; }
      if (event.data.event === 'error') {
        ready = false;
        settleReady(new Error(event.data.reason || 'native_bridge_unavailable'));
        for (const [id, item] of pending) {
          clearTimeout(item.timer);
          item.reject(new Error(event.data.reason || 'native_bridge_unavailable'));
          pending.delete(id);
        }
        return;
      }
      const item = pending.get(event.data.id);
      if (!item) return;
      pending.delete(event.data.id);
      clearTimeout(item.timer);
      if (event.data.ok === true && event.data.version === 1) item.resolve(event.data.result);
      else item.reject(new Error(typeof event.data.error === 'string' ? event.data.error : 'native_request_failed'));
    }
    global.window.addEventListener('message', onMessage);
    global.window.postMessage({ type: REQUEST_TYPE, action: 'bridge_ready' }, origin);

    function request(method, params) {
      if (closed) return Promise.reject(new Error('native_call_transport_closed'));
      if (!METHODS.has(method)) return Promise.reject(new TypeError('Unsupported native call companion method.'));
      if (pending.size >= MAX_PENDING) return Promise.reject(new Error('native_call_bridge_capacity'));
      if (params !== undefined) {
        try {
          if (JSON.stringify(params).length > 12_000) return Promise.reject(new RangeError('Native call request exceeds its IPC budget.'));
        } catch { return Promise.reject(new TypeError('Native call parameters must be JSON serializable.')); }
      }
      return waitUntilReady().then(() => {
        if (closed) throw new Error('native_call_transport_closed');
        const id = makeId();
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            pending.delete(id);
            reject(new Error('native_call_request_timeout'));
          }, timeoutMs);
          pending.set(id, { resolve, reject, timer });
          const message = { type: REQUEST_TYPE, id, method };
          if (params !== undefined) message.params = params;
          global.window.postMessage(message, origin);
        });
      });
    }

    return Object.freeze({
      get ready() { return ready && !closed; },
      request,
      async connect(params) {
        const result = await request('connect', params);
        if (!result || result.quic_moq_session_ready !== true || result.connected_call !== false || result.media_ready !== false)
          throw new Error('native_call_session_not_authenticated');
        return result;
      },
      connectFromWebSession({ serverOrigin, deviceId, apiRequest, identityProvider = global.SereinServerIdentity }) {
        if (typeof apiRequest !== 'function' || typeof identityProvider?.createNativeCallIdentityHandoff !== 'function'
          || typeof identityProvider?.adoptVerifiedPin !== 'function')
          return Promise.reject(new TypeError('Authenticated Serein API and the single-owner server-identity service are required.'));
        return this.connectAuthenticated({
          origin: serverOrigin,
          deviceId,
          obtainTicket: () => apiRequest('/api/v1/quic/session-ticket', { method: 'POST', body: '{}' }),
          createIdentityHandoff: origin => identityProvider.createNativeCallIdentityHandoff(origin),
          adoptIdentity: (origin, evidence) => identityProvider.adoptVerifiedPin(origin, evidence),
        });
      },
      async connectAuthenticated({ origin: serverOrigin, deviceId, obtainTicket, createIdentityHandoff, adoptIdentity = null }) {
        await waitUntilReady();
        let url;
        try { url = new URL(serverOrigin); } catch { throw new TypeError('Call server origin is invalid.'); }
        if (url.protocol !== 'https:' || url.origin !== serverOrigin || typeof deviceId !== 'string'
          || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(deviceId)
          || typeof obtainTicket !== 'function' || typeof createIdentityHandoff !== 'function')
          throw new TypeError('Authenticated call-session bootstrap parameters are invalid.');
        const ticket = await obtainTicket();
        if (!ticket || typeof ticket.ticket !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(ticket.ticket)
          || !Number.isInteger(ticket.quic_port) || ticket.quic_port < 1 || ticket.quic_port > 65535
          || ticket.device_id?.toLowerCase() !== deviceId.toLowerCase()
          || !Number.isInteger(ticket.expires_in_seconds) || ticket.expires_in_seconds < 1 || ticket.expires_in_seconds > 30
          || (ticket.quic_host !== undefined && (typeof ticket.quic_host !== 'string'
            || ticket.quic_host.length === 0 || ticket.quic_host.length > 253
            || /[\s:/?#@\[\]]/.test(ticket.quic_host))))
          throw new Error('Call-session ticket with its relay endpoint was invalid, expired, or bound to another device.');
        const identity = await createIdentityHandoff(serverOrigin);
        if (!identity || ![identity.certificateB64, identity.pinB64, identity.proofChallengeB64, identity.proofSignatureB64]
          .every(value => typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value)))
          throw new Error('Fresh pinned server identity proof is unavailable.');
        // A relay behind a UDP tunnel is reachable at another host. The server states it in
        // the ticket; this page never guesses one. Trust is unaffected: the companion still
        // verifies the certificate against the origin's host and the pin this page adopted.
        const result = await this.connect({
          origin: serverOrigin,
          quic_port: ticket.quic_port,
          ...(typeof ticket.quic_host === 'string' && ticket.quic_host.length > 0 ? { quic_host: ticket.quic_host } : {}),
          device_id: deviceId,
          session_token: ticket.ticket,
          identity_certificate_b64: identity.certificateB64,
          identity_pin_b64: identity.pinB64,
          identity_proof_challenge_b64: identity.proofChallengeB64,
          identity_proof_signature_b64: identity.proofSignatureB64,
          timeout_ms: 10_000,
        });
        // The companion answers with the pin it actually accepted for this session. A
        // missing or malformed answer is a refusal: this page will not carry media on a
        // session whose server identity it cannot reconcile with its own store.
        const reportedPin = result?.server_identity_pin_b64;
        if (typeof reportedPin !== 'string' || !/^[A-Za-z0-9_-]{126}$/.test(reportedPin)) {
          await this.close().catch(() => {});
          throw new Error('The native companion did not report the server identity pin it authenticated; refusing the session.');
        }
        if (typeof adoptIdentity !== 'function') {
          await this.close().catch(() => {});
          throw new Error('The native companion pinned a server identity this page cannot adopt; refusing to split origin trust.');
        }
        try {
          // Always re-derived by the browser through the shared WASM core: equality with
          // the companion's pin is proven here, not assumed, and a rollback throws.
          await adoptIdentity(serverOrigin, { certificateB64: identity.certificateB64, pinB64: reportedPin });
        } catch (error) {
          await this.close().catch(() => {});
          throw error;
        }
        return Object.freeze({ ...result, server_identity_pin_b64: reportedPin });
      },
      sendCallControl(wireB64) { return request('send_call_control', { wire_b64: wireB64 }); },
      requestTrack(params) { return request('request_track', params); },
      sendMediaObject(wireB64) { return request('send_media_object', { wire_b64: wireB64 }); },
      sendMediaPacket({ trackAlias, groupId, objectId, payload }) {
        // Bound is `SRMO` header (46 B) + one sealed fragment (max 900 B): the relay refuses an
        // object that does not carry the authorized track header, so the header is part of the
        // packet the page hands to the companion.
        if (!Number.isSafeInteger(trackAlias) || trackAlias < 1 || trackAlias > 0xffffffffffff
          || !Number.isSafeInteger(groupId) || groupId < 0 || groupId > 0xffffffffffff
          || !Number.isSafeInteger(objectId) || objectId < 1 || objectId > 0xffffffffffff
          || !(payload instanceof Uint8Array) || payload.length < 90 || payload.length > 946)
          return Promise.reject(new TypeError('MOQT media packet context or payload is invalid.'));
        let binary = '';
        for (let offset = 0; offset < payload.length; offset += 0x8000)
          binary += String.fromCharCode(...payload.subarray(offset, Math.min(offset + 0x8000, payload.length)));
        const payloadB64 = global.btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
        return request('send_media_packet', { track_alias: trackAlias, group_id: groupId, object_id: objectId, payload_b64: payloadB64 });
      },
      poll(timeoutMs = 250) {
        if (!Number.isInteger(timeoutMs) || timeoutMs < 0 || timeoutMs > 500)
          return Promise.reject(new RangeError('Native poll wait must be between zero and 500 milliseconds.'));
        return request('poll', { timeout_ms: timeoutMs });
      },
      close() {
        if (closed) return Promise.resolve();
        return request('close').finally(() => dispose());
      },
      dispose,
    });

    function dispose() {
      if (closed) return;
      closed = true;
      ready = false;
      settleReady(new Error('native_call_transport_closed'));
      global.window.removeEventListener('message', onMessage);
      for (const item of pending.values()) {
        clearTimeout(item.timer);
        item.reject(new Error('native_call_transport_closed'));
      }
      pending.clear();
    }
  }

  global.SereinNativeCallTransport = Object.freeze({ create: createNativeCallTransport });
})(globalThis);
