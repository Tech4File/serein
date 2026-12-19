'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '../webtransport-io.js'), 'utf8');
const sandbox = { URL, Uint8Array, setTimeout, clearTimeout, Error, TypeError, RangeError };
vm.runInNewContext(source, sandbox);
const IO = sandbox.SereinWebTransportIO;
const tick = () => new Promise(resolve => setImmediate(resolve));
let latest;
class FakeTransport {
  constructor(url, options) {
    // A supporting browser reads this dictionary member during construction.
    this.hashes = options.serverCertificateHashes;
    this.url = url; this.options = options; this.reliability = 'supports-unreliable'; this.protocol = 'moqt-22'; this.ready = Promise.resolve();
    this.closed = new Promise((resolve, reject) => { this.resolveClosed = resolve; this.rejectClosed = reject; });
    this.pending = []; this.readQueue = [];
    this.reader = { read: () => this.readQueue.length ? Promise.resolve(this.readQueue.shift()) : new Promise(resolve => this.pending.push(resolve)), cancel: async () => {} };
    this.writer = { desiredSize: 1, writes: [], write: async bytes => this.writer.writes.push(bytes.slice()), abort: async () => {} };
    this.datagrams = { readable: { getReader: () => this.reader }, writable: { getWriter: () => this.writer } };
    this.close = () => { this.didClose = true; };
    latest = this;
  }
  deliver(bytes) { const item = { value: bytes, done: false }; const next = this.pending.shift(); next ? next(item) : this.readQueue.push(item); }
  async createBidirectionalStream() { return { readable: { getReader: () => ({ read: async () => ({ done: true }), cancel: async () => {} }) }, writable: { getWriter: () => ({ write: async () => {}, close: async () => {}, abort: async () => {} }) } }; }
}
const options = extra => ({ url: 'https://relay.example/calls', WebTransportCtor: FakeTransport, onDatagram: () => {}, ...extra });
test('uses unreliable QUIC only and sends/receives bounded actual byte arrays', async () => {
  const received = [];
  const io = await IO.open(options({ onDatagram: bytes => received.push(...bytes) }));
  assert.equal(latest.options.requireUnreliable, true);
  assert.deepEqual([...latest.options.protocols], ['moqt-22']);
  latest.deliver(Uint8Array.from([1, 2])); await tick();
  assert.deepEqual(received, [1, 2]);
  assert.equal(await io.writeDatagram(Uint8Array.from([3])), true);
  assert.deepEqual([...latest.writer.writes[0]], [3]);
  latest.writer.desiredSize = 0; assert.equal(await io.writeDatagram(new Uint8Array(1)), false);
  await assert.rejects(io.writeDatagram(new Uint8Array(1001)), /Invalid/);
  io.close(); assert.equal(latest.didClose, true); assert.equal(io.closed, true);
});
test('rejects URL credentials and refuses reliable-only negotiation', async () => {
  for (const url of ['http://relay.example/x', 'https://relay.example/x?token=secret', 'https://user@relay.example/x'])
    await assert.rejects(IO.open(options({ url })), /HTTPS/);
  class Reliable extends FakeTransport { constructor(...args) { super(...args); this.reliability = 'reliable-only'; } }
  await assert.rejects(IO.open(options({ WebTransportCtor: Reliable })), /unreliable/);
  assert.equal(latest.didClose, true);
});
test('session close and oversized incoming datagrams fail closed exactly once', async () => {
  const failures = [];
  const io = await IO.open(options({ onFailure: error => failures.push(error.message) }));
  latest.deliver(new Uint8Array(1001)); await tick(); latest.resolveClosed(); await tick();
  assert.equal(io.closed, true); assert.equal(failures.length, 1);
  assert.match(failures[0], /budget/);
});
test('a session closed before ready rejects admission without waiting for the setup timeout', async () => {
  class ClosedBeforeReady extends FakeTransport {
    constructor(...args) {
      super(...args);
      this.ready = new Promise(() => {});
      this.resolveClosed();
    }
  }
  await assert.rejects(IO.open(options({ WebTransportCtor: ClosedBeforeReady, timeoutMs: 100 })), /closed before ready/);
  assert.equal(latest.didClose, true);
});

test('limits concurrent streams and releases a closed stream slot', async () => {
  const io = await IO.open(options());
  const streams = await Promise.all(Array.from({ length: 16 }, () => io.openBidirectional()));
  await assert.rejects(io.openBidirectional(), /limit/);
  await streams[0].close(); const next = await io.openBidirectional();
  await next.close(); io.close();
});

test('incoming uni stream reads bounded slices and closes without a writer', async () => {
  let emit;
  class Incoming extends FakeTransport {
    constructor(...args) {
      super(...args);
      this.incomingUnidirectionalStreams = { getReader: () => ({
        read: () => new Promise(resolve => { emit = resolve; }), cancel: async () => {},
      }) };
    }
  }
  let incoming;
  const io = await IO.open(options({ WebTransportCtor: Incoming, onIncomingUnidirectional: s => { incoming = s; } }));
  const bytes = new Uint8Array(9000).fill(7);
  let first = true;
  emit({ value: { getReader: () => ({ read: async () => first ? (first = false, { value: bytes, done: false }) : { done: true }, cancel: async () => {} }) }, done: false });
  await tick();
  assert.equal((await incoming.read()).length, 8192);
  assert.equal((await incoming.read()).length, 808);
  assert.equal(await incoming.read(), null);
  await assert.rejects(incoming.write(new Uint8Array()), /closed/);
  io.close();
});

test('outgoing uni stream supports write then FIN without cancelling a reader', async () => {
  let finished = false, aborted = false, writes = 0;
  class Outgoing extends FakeTransport {
    async createUnidirectionalStream() { return { getWriter: () => ({ write: async () => { writes++; }, close: async () => { finished = true; }, abort: async () => { aborted = true; } }) }; }
  }
  const io = await IO.open(options({ WebTransportCtor: Outgoing }));
  const stream = await io.openUnidirectional();
  await stream.write(new Uint8Array([2]));
  await stream.finishWrite();
  assert.equal(writes, 1); assert.equal(finished, true); assert.equal(aborted, false);
  assert.equal(await stream.read(), null);
  await assert.rejects(stream.write(new Uint8Array()), /closed/);
  io.close();
});

test('session close while an async stream opens aborts the late stream', async () => {
  let finishOpen, cancelled = false, aborted = false;
  class Pending extends FakeTransport {
    createBidirectionalStream() { return new Promise(resolve => { finishOpen = resolve; }); }
  }
  const io = await IO.open(options({ WebTransportCtor: Pending }));
  const opening = io.openBidirectional(); io.close();
  finishOpen({ readable: { cancel: async () => { cancelled = true; } }, writable: { abort: async () => { aborted = true; } } });
  await assert.rejects(opening, /closed/);
  assert.equal(cancelled, true); assert.equal(aborted, true);
});

test('refuses missing or downgraded negotiated MOQT protocol', async () => {
  for (const protocol of ['', 'moqt-18', undefined]) {
    class WrongProtocol extends FakeTransport { constructor(...args) { super(...args); this.protocol = protocol; } }
    await assert.rejects(IO.open(options({ WebTransportCtor: WrongProtocol })), /draft 22/);
    assert.equal(latest.didClose, true);
  }
});

test('certificate hash input is copied, bounded and never enables pooling', async () => {
  const hash = new Uint8Array(32).fill(7);
  const io = await IO.open(options({ certificateHashes: [hash] }));
  assert.equal(latest.options.allowPooling, false);
  assert.equal(latest.options.serverCertificateHashes[0].algorithm, 'sha-256');
  hash.fill(0);
  assert.equal(latest.options.serverCertificateHashes[0].value[0], 7);
  io.close();
  for (const hashes of [[], [new Uint8Array(31)], [new Uint8Array(32), new Uint8Array(32), new Uint8Array(32)]])
    await assert.rejects(IO.open(options({ certificateHashes: hashes })), /hashes/);
  class Ignores extends FakeTransport { constructor(url, opts) { super(url, {}); this.options = opts; } }
  await assert.rejects(IO.open(options({ WebTransportCtor: Ignores, certificateHashes: [new Uint8Array(32).fill(1)] })), /pinned WebTransport certificates/);
});

test('datagram writes are single-flight, copy their input and respect peer maximum', async () => {
  let finish, sent;
  class Slow extends FakeTransport {
    constructor(...args) {
      super(...args);
      this.datagrams.maxDatagramSize = 4;
      this.writer.write = bytes => new Promise(resolve => { sent = bytes; finish = resolve; });
    }
  }
  const io = await IO.open(options({ WebTransportCtor: Slow }));
  assert.equal(await io.writeDatagram(new Uint8Array(5)), false);
  const source = new Uint8Array([1, 2]);
  const first = io.writeDatagram(source);
  source.fill(9);
  assert.deepEqual([...sent], [1, 2]);
  assert.equal(await io.writeDatagram(new Uint8Array([3])), false);
  finish(); assert.equal(await first, true); assert.deepEqual([...sent], [0, 0]);
  io.close();
});

test('stream refuses simultaneous reads and writes and late reads after close', async () => {
  let finishRead, finishWrite;
  class SlowStream extends FakeTransport {
    async createBidirectionalStream() {
      return { readable: { getReader: () => ({ read: () => new Promise(resolve => { finishRead = resolve; }), cancel: async () => {} }) },
        writable: { getWriter: () => ({ write: () => new Promise(resolve => { finishWrite = resolve; }), close: async () => {}, abort: async () => {} }) } };
    }
  }
  const io = await IO.open(options({ WebTransportCtor: SlowStream }));
  const stream = await io.openBidirectional();
  const reading = stream.read();
  await assert.rejects(stream.read(), /Concurrent/);
  const writing = stream.write(new Uint8Array([1]));
  await assert.rejects(stream.write(new Uint8Array([2])), /Concurrent/);
  await assert.rejects(stream.finishWrite(), /pending/);
  await stream.close();
  finishRead({ done: false, value: new Uint8Array([1]) });
  assert.equal(await reading, null);
  finishWrite(); await writing; io.close();
});
