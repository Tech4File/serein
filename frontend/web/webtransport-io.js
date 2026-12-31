(function (global) {
  'use strict';
  // Browser-owned I/O only. Its caller verifies the Serein endpoint binding,
  // while the shared Rust session owns MoQT and device admission.
  const MAX_DATAGRAM = 1000;
  const MAX_STREAM_CHUNK = 8192;
  const MAX_STREAMS = 16;
  const TIMEOUT_MS = 10000;

  async function open({ url, WebTransportCtor = global.WebTransport, timeoutMs = TIMEOUT_MS,
    certificateHashes, onDatagram, onIncomingBidirectional, onIncomingUnidirectional, onFailure = () => {} } = {}) {
    let endpoint;
    try { endpoint = new URL(url); } catch { throw new TypeError('Invalid WebTransport endpoint.'); }
    if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash)
      throw new TypeError('WebTransport endpoint must be HTTPS without credentials, query, or fragment.');
    if (typeof WebTransportCtor !== 'function' || typeof onDatagram !== 'function' || typeof onFailure !== 'function')
      throw new TypeError('WebTransport and datagram handlers are required.');
    if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60000)
      throw new RangeError('Invalid WebTransport setup timeout.');
    // h3 ALPN identifies HTTP/3, not the MOQT wire version. Require an
    // explicitly negotiated draft; never guess or retry without this offer.
    // Optional hashes are raw SHA-256 DER-leaf digests supplied by a future
    // identity-binding verifier. Merely supplying a hash here does NOT verify
    // its Serein identity, lifetime, rotation policy or endpoint binding.
    let hashes;
    if (certificateHashes !== undefined) {
      if (!Array.isArray(certificateHashes) || certificateHashes.length < 1 || certificateHashes.length > 2 ||
          certificateHashes.some(value => !(value instanceof Uint8Array) || value.byteLength !== 32))
        throw new TypeError('Certificate hashes must contain one or two SHA-256 digests.');
      hashes = certificateHashes.map(value => ({ algorithm: 'sha-256', value: value.slice() }));
    }
    const options = { allowPooling: false, requireUnreliable: true, protocols: ['moqt-22'] };
    let hashOptionRead = false;
    if (hashes) Object.defineProperty(options, 'serverCertificateHashes', {
      enumerable: true, get() { hashOptionRead = true; return hashes; },
    });
    const transport = new WebTransportCtor(endpoint.href, options);
    let closed = false;
    let datagramWritePending = false;
    let reader = null;
    let writer = null;
    const streams = new Set();
    const incomingReaders = [];
    let timeout;
    const sessionClosed = Promise.resolve(transport.closed);
    // Observe early rejection even if pin-option validation or ready fails first.
    sessionClosed.catch(() => {});
    function shut() {
      if (closed) return;
      closed = true;
      try { reader?.cancel().catch(() => {}); } catch { /* already closed */ }
      for (const incoming of incomingReaders) {
        try { incoming.cancel().catch(() => {}); } catch { /* already closed */ }
      }
      try { writer?.abort().catch(() => {}); } catch { /* already closed */ }
      for (const stream of streams) {
        try { stream.reader?.cancel().catch(() => {}); } catch { /* already closed */ }
        try { stream.writer?.abort().catch(() => {}); } catch { /* already closed */ }
      }
      streams.clear();
      try { transport.close(); } catch { /* already closed */ }
    }
    try {
      if (hashes && !hashOptionRead) throw new Error('This browser does not support pinned WebTransport certificates.');
      await Promise.race([
        transport.ready,
        sessionClosed.then(() => { throw new Error('WebTransport session closed before ready.'); }),
        new Promise((_, reject) => { timeout = setTimeout(() => reject(new Error('WebTransport connection timed out.')), timeoutMs); }),
      ]);
      if (transport.reliability !== 'supports-unreliable') throw new Error('The server did not negotiate unreliable QUIC datagrams.');
      if (transport.protocol !== 'moqt-22') throw new Error('The server did not negotiate the required MOQT draft 22 protocol.');
      reader = transport.datagrams.readable.getReader();
      writer = transport.datagrams.writable.getWriter();
    } catch (error) { shut(); throw error; }
    finally { clearTimeout(timeout); }

    function fail(error) {
      if (closed) return;
      shut();
      try { onFailure(error instanceof Error ? error : new Error('WebTransport closed.')); } catch { /* callback must not leak resources */ }
    }
    // Always observe both resolution and rejection; a clean remote close still
    // ends the transport, not a successful call or media-ready indication.
    sessionClosed.then(() => fail(new Error('WebTransport session closed.')), fail);
    (async () => {
      try {
        while (!closed) {
          const result = await reader.read();
          if (result.done) { fail(new Error('WebTransport datagram stream ended.')); return; }
          if (!(result.value instanceof Uint8Array) || result.value.byteLength > MAX_DATAGRAM)
            throw new Error('WebTransport datagram exceeded the session budget.');
          onDatagram(result.value);
        }
      } catch (error) { fail(error); }
    })();

    async function writeDatagram(bytes) {
      if (closed) throw new Error('WebTransport is closed.');
      if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_DATAGRAM)
        throw new RangeError('Invalid WebTransport datagram.');
      // Don't queue stale media when the browser's datagram writer is congested.
      const maximum = transport.datagrams.maxDatagramSize;
      if (Number.isFinite(maximum) && bytes.byteLength > maximum) return false;
      if (datagramWritePending || (writer.desiredSize !== null && writer.desiredSize <= 0)) return false;
      // At most one datagram write can be pending, even if many producers call
      // before desiredSize changes. Own the buffer across the asynchronous write.
      datagramWritePending = true;
      const copy = bytes.slice();
      try { await writer.write(copy); return true; }
      catch (error) { fail(error); throw error; }
      finally { copy.fill(0); datagramWritePending = false; }
    }
    // Stream slots are reserved before asynchronous creation or delivery. A
    // slot lives until both halves are closed, cancelled, or the session ends.
    function reserve() {
      if (closed) throw new Error('WebTransport is closed.');
      if (streams.size >= MAX_STREAMS) throw new Error('WebTransport stream limit reached.');
      const slot = { reader: null, writer: null }; streams.add(slot); return slot;
    }
    function wrap(slot, readable, writable) {
      slot.reader = readable?.getReader() || null;
      slot.writer = writable?.getWriter() || null;
      let readDone = !slot.reader, writeDone = !slot.writer;
      let reading = false, writing = false, finishing = false, closing = null;
      let pending = null, pendingOffset = 0;
      function release() { if (readDone && writeDone && !finishing) streams.delete(slot); }
      return Object.freeze({
        async read() {
          if (closed || readDone) return null;
          if (reading) throw new Error('Concurrent WebTransport stream reads are not allowed.');
          reading = true;
          try {
            if (!pending) {
              const result = await slot.reader.read();
              if (closed || readDone) return null;
              if (result.done) { readDone = true; release(); return null; }
              if (!(result.value instanceof Uint8Array) || result.value.byteLength > 1024 * 1024)
                throw new Error('Invalid WebTransport stream chunk.');
              pending = result.value; pendingOffset = 0;
            }
            const end = Math.min(pendingOffset + MAX_STREAM_CHUNK, pending.byteLength);
            const part = pending.slice(pendingOffset, end); pendingOffset = end;
            if (end === pending.byteLength) { pending = null; pendingOffset = 0; }
            return part;
          } catch (error) { fail(error); throw error; }
          finally { reading = false; }
        },
        async write(bytes) {
          if (closed || writeDone) throw new Error('WebTransport stream is closed for writing.');
          if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_STREAM_CHUNK)
            throw new RangeError('Invalid WebTransport stream chunk.');
          if (writing) throw new Error('Concurrent WebTransport stream writes are not allowed.');
          writing = true;
          const copy = bytes.slice();
          try { await slot.writer.write(copy); } catch (error) { fail(error); throw error; }
          finally { copy.fill(0); writing = false; }
        },
        async finishWrite() {
          if (writeDone) return;
          if (writing) throw new Error('WebTransport stream write is still pending.');
          writeDone = true; finishing = true;
          try { await slot.writer.close(); } catch (error) { if (!closing) fail(error); throw error; }
          finally { finishing = false; release(); }
        },
        async close() {
          if (closing) return closing;
          if (readDone && writeDone && !finishing) return;
          const cancelRead = !readDone; const abortWrite = !writeDone || finishing;
          readDone = true; writeDone = true; pending = null;
          // Start both shutdown operations immediately; a stuck read cancel must
          // not prevent aborting writes. Keep the slot until both settle, including FIN.
          closing = (async () => {
            const operations = [];
            if (cancelRead) operations.push(Promise.resolve().then(() => slot.reader.cancel()));
            if (abortWrite) operations.push(Promise.resolve().then(() => slot.writer.abort()));
            const results = await Promise.allSettled(operations);
            release();
            const failure = results.find(result => result.status === 'rejected');
            if (failure) throw failure.reason;
          })();
          return closing;
        },
      });
    }
    async function createStream(bidirectional) {
      const slot = reserve();
      let readable = null, writable = null;
      try {
        const stream = bidirectional ? await transport.createBidirectionalStream() : await transport.createUnidirectionalStream();
        readable = bidirectional ? stream.readable : null;
        writable = bidirectional ? stream.writable : stream;
        if (closed) throw new Error('WebTransport is closed.');
        return wrap(slot, readable, writable);
      } catch (error) {
        // getReader may have succeeded even when acquiring the writer failed.
        // Release whichever handles were acquired, without masking the failure.
        const readSide = slot.reader || readable, writeSide = slot.writer || writable;
        try { Promise.resolve(readSide?.cancel()).catch(() => {}); } catch { /* already closed */ }
        try { Promise.resolve(writeSide?.abort()).catch(() => {}); } catch { /* already closed */ }
        streams.delete(slot);
        throw error;
      }
    }
    function discardIncoming(value, bidi, slot = null) {
      const readSide = slot?.reader || (bidi ? value?.readable : value);
      const writeSide = slot?.writer || (bidi ? value?.writable : null);
      // Either half may stall or reject. Initiate them independently and never
      // wait for a browser shutdown operation before failing the session.
      try { Promise.resolve(readSide?.cancel()).catch(() => {}); } catch {}
      try { Promise.resolve(writeSide?.abort()).catch(() => {}); } catch {}
      if (slot) streams.delete(slot);
    }
    function acceptIncoming(readable, callback, bidi) {
      if (typeof callback !== 'function') return;
      if (!readable || typeof readable.getReader !== 'function') { fail(new Error('WebTransport incoming streams are unavailable.')); return; }
      let incoming;
      try { incoming = readable.getReader(); }
      catch (error) { fail(error); return; }
      incomingReaders.push(incoming);
      (async () => {
        try {
          while (!closed) {
            const item = await incoming.read();
            if (item.done) { if (!closed) throw new Error('WebTransport incoming stream source ended.'); return; }
            if (closed) { discardIncoming(item.value, bidi); return; }
            let slot;
            try {
              slot = reserve();
              callback(wrap(slot, bidi ? item.value.readable : item.value, bidi ? item.value.writable : null));
            } catch (error) {
              discardIncoming(item.value, bidi, slot);
              throw error;
            }
          }
        } catch (error) { fail(error); }
      })();
    }
    acceptIncoming(transport.incomingBidirectionalStreams, onIncomingBidirectional, true);
    acceptIncoming(transport.incomingUnidirectionalStreams, onIncomingUnidirectional, false);
    async function openBidirectional() { return createStream(true); }
    async function openUnidirectional() { return createStream(false); }
    return Object.freeze({ writeDatagram, openBidirectional, openUnidirectional, close: shut,
      get maxDatagramSize() { return transport.datagrams.maxDatagramSize; }, get closed() { return closed; } });
  }
  global.SereinWebTransportIO = Object.freeze({ open });
})(globalThis);
