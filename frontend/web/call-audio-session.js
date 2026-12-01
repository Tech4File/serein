(function (global) {
  'use strict';

  const TRACK_ALIAS = 1;
  const AUDIO_KIND = 1;
  const BASE64URL = /^[A-Za-z0-9_-]+$/;

  function randomSafeId() {
    const bytes = global.crypto.getRandomValues(new Uint32Array(2));
    const value = (bytes[0] & 0x1fffff) * 0x100000000 + bytes[1];
    return Math.max(1, value);
  }

  function decodeBase64Url(value) {
    if (typeof value !== 'string' || !value || !BASE64URL.test(value) || value.length % 4 === 1)
      throw new TypeError('MOQT audio packet is not canonical base64url.');
    const binary = global.atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4));
    const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
    let canonical = '';
    for (let offset = 0; offset < bytes.length; offset += 0x8000)
      canonical += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + 0x8000, bytes.length)));
    canonical = global.btoa(canonical).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    if (canonical !== value) { bytes.fill(0); throw new TypeError('MOQT audio packet is not canonical base64url.'); }
    return bytes;
  }

  function createCallAudioSession({ core, transport, handshake, callId, membershipEpoch,
    localDeviceId, peerDeviceId, initiator, onStatus = () => {}, audioContextFactory = options => new global.AudioContext(options) }) {
    if (!core || typeof core.createCallPacketReassembler !== 'function' || !transport
      || typeof transport.requestTrack !== 'function' || typeof transport.sendMediaPacket !== 'function'
      || !handshake || typeof handshake.mediaSession !== 'function'
      || typeof callId !== 'string' || !Number.isSafeInteger(membershipEpoch) || membershipEpoch < 1
      || typeof localDeviceId !== 'string' || typeof peerDeviceId !== 'string' || localDeviceId === peerDeviceId
      || typeof initiator !== 'boolean') throw new TypeError('Authenticated call audio prerequisites are unavailable.');

    let closed = false;
    let started = false;
    let stream = null;
    let context = null;
    let source = null;
    let tap = null;
    let mutedGain = null;
    let encoder = null;
    let decoder = null;
    let reassembler = null;
    let outbound = null;
    let inbound = null;
    let nextObjectId = 1n;
    let txTimestamp = 0;
    let rxTimestamp = 0;
    let playAt = 0;
    let publishStreamId = null;
    let subscribeStreamId = null;
    let publishReady = false;
    let subscribeReady = false;
    let remoteTrackAlias = null;
    let firstFrameSent = false;
    let firstFrameReceived = false;
    let sendChain = Promise.resolve();
    const responses = new Map();

    function requireOpen() { if (closed) throw new Error('Call audio session is closed.'); }
    function responseWaiter() {
      let resolve, reject;
      const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
      const timer = global.setTimeout(() => reject(new Error('MOQT audio track request timed out.')), 15000);
      return { promise: promise.finally(() => global.clearTimeout(timer)), resolve, reject };
    }
    async function requestTrack(operation, deviceId, alias) {
      const result = await transport.requestTrack({
        operation,
        request_id: randomSafeId(),
        call_id: callId,
        membership_epoch: membershipEpoch,
        track_device_id: deviceId,
        media_kind: 'audio',
        ...(alias == null ? {} : { track_alias: alias }),
      });
      if (!Number.isSafeInteger(result?.request_stream_id) || result.request_stream_id < 0)
        throw new Error('MOQT audio track request did not return a valid stream identifier.');
      const waiter = responseWaiter();
      waiter.promise.catch(() => {});
      responses.set(result.request_stream_id, waiter);
      return { streamId: result.request_stream_id, response: waiter.promise };
    }
    function handleTrackEvent(event) {
      if (!event || !['publish_ok', 'subscribe_ok', 'request_error'].includes(event.kind)) return false;
      const waiter = responses.get(event.stream_id);
      if (!waiter) return false;
      responses.delete(event.stream_id);
      if (event.kind === 'request_error') waiter.reject(new Error(`MOQT audio track request was denied (${event.error_code ?? 'unknown'}).`));
      else if (event.kind === 'publish_ok' && event.stream_id === publishStreamId) {
        publishReady = true; waiter.resolve(event);
      } else if (event.kind === 'subscribe_ok' && event.stream_id === subscribeStreamId
        && Number.isSafeInteger(event.track_alias) && event.track_alias > 0) {
        remoteTrackAlias = event.track_alias; subscribeReady = true; waiter.resolve(event);
      } else waiter.reject(new Error('MOQT returned a mismatched audio track response.'));
      return true;
    }
    function announceActive() {
      if (firstFrameSent && firstFrameReceived && publishReady && subscribeReady)
        onStatus('ENCRYPTED AUDIO FLOW VERIFIED · NOT CONNECTED', 'Local audio was encrypted and published; at least one remote audio frame authenticated and decoded. This does not assert both endpoints are media-ready.');
      else if (firstFrameSent)
        onStatus('ENCRYPTED AUDIO SENDING · NOT CONNECTED', 'Microphone audio is encoded and encrypted before QUIC/MOQT publication. Remote media has not yet been confirmed.');
    }
    function playAudio(data) {
      const frames = data.numberOfFrames;
      const sampleRate = data.sampleRate;
      if (!Number.isInteger(frames) || frames < 1 || frames > 5760 || sampleRate !== 48000) throw new RangeError('Decoded Opus frame duration is outside the audio bound.');
      const samples = new Float32Array(frames);
      try { data.copyTo(samples, { planeIndex: 0, format: 'f32-planar' }); }
      finally { data.close(); }
      const buffer = context.createBuffer(1, frames, sampleRate);
      buffer.copyToChannel(samples, 0);
      samples.fill(0);
      const node = context.createBufferSource();
      node.buffer = buffer;
      node.connect(context.destination);
      const now = context.currentTime;
      playAt = Math.max(playAt, now + 0.025);
      node.start(playAt);
      playAt += buffer.duration;
      node.onended = () => { try { node.disconnect(); } catch {} };
      firstFrameReceived = true;
      announceActive();
    }
    function queueEncryptedFrame(frame) {
      if (!frame) return;
      if (closed || !outbound) { frame.close(); return; }
      const encoded = new Uint8Array(frame.byteLength);
      frame.copyTo(encoded);
      const timestamp = frame.timestamp;
      const duration = frame.duration || 20000;
      const keyFrame = frame.type === 'key';
      frame.close();
      sendChain = sendChain.then(async () => {
        if (closed) return;
        let clear, encrypted, packets;
        try {
          if (!Number.isSafeInteger(timestamp) || timestamp < 0 || !Number.isSafeInteger(duration) || duration < 1 || duration > 120000)
            throw new Error('Opus encoder returned invalid frame timing.');
          clear = new Uint8Array(13 + encoded.length);
          const view = new DataView(clear.buffer);
          view.setBigUint64(0, BigInt(timestamp), false);
          view.setUint32(8, duration, false);
          clear[12] = keyFrame ? 1 : 0;
          clear.set(encoded, 13);
          encrypted = outbound.encryptEncodedFrame(clear);
          packets = outbound.packetizeEncryptedFrame(encrypted, nextObjectId);
          if (!packets.length || packets.length > 300) throw new Error('Encrypted audio frame packet count is invalid.');
          nextObjectId += BigInt(packets.length);
          for (const packet of packets) {
            if (packet.objectId > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('MOQT audio object sequence exceeded the safe local counter.');
            await transport.sendMediaPacket({ trackAlias: TRACK_ALIAS, groupId: membershipEpoch,
              objectId: Number(packet.objectId), payload: packet.payload });
            packet.payload.fill(0);
          }
          firstFrameSent = true;
          announceActive();
        } finally { encoded.fill(0); clear?.fill(0); encrypted?.fill(0); }
      }).catch(error => { if (!closed) onStatus('AUDIO TRANSPORT FAILED · NOT CONNECTED', error.message || 'Encrypted MOQT audio publication failed.'); });
    }
    function receiveObject(event) {
      if (!started || closed || !decoder || !reassembler || !inbound || !event || event.kind !== 'object' || event.track_alias !== remoteTrackAlias) return false;
      if (!Number.isSafeInteger(event.object_id) || event.object_id < 0 || !Number.isSafeInteger(event.group_id) || event.group_id < 0)
        throw new TypeError('MOQT audio object identifiers are malformed.');
      if (event.group_id !== membershipEpoch) return false;
      const packet = decodeBase64Url(event.payload_b64);
      try {
        const complete = reassembler.push({ objectId: BigInt(event.object_id), payload: packet });
        if (!complete) return true;
        let clear;
        try {
          clear = inbound.decryptEncodedFrame(complete);
          if (clear.length < 14) throw new Error('Decrypted audio frame is truncated.');
          const view = new DataView(clear.buffer, clear.byteOffset, clear.byteLength);
          const timestampBig = view.getBigUint64(0, false);
          const duration = view.getUint32(8, false);
          const frameType = clear[12];
          if (timestampBig > BigInt(Number.MAX_SAFE_INTEGER) || duration < 1 || duration > 120000 || frameType > 1)
            throw new Error('Decrypted audio frame metadata is invalid.');
          const timestamp = Number(timestampBig);
          rxTimestamp = Math.max(rxTimestamp, timestamp + duration);
          decoder.decode(new global.EncodedAudioChunk({ type: frameType ? 'key' : 'delta', timestamp, duration, data: clear.subarray(13) }));
        } finally { complete.fill(0); clear?.fill(0); }
      } finally { packet.fill(0); }
      return true;
    }

    async function start() {
      requireOpen();
      if (started) return;
      if (!global.isSecureContext || !global.navigator?.mediaDevices?.getUserMedia
        || typeof global.AudioWorkletNode !== 'function' || typeof global.AudioEncoder !== 'function'
        || typeof global.AudioDecoder !== 'function' || typeof global.AudioData !== 'function'
        || typeof global.EncodedAudioChunk !== 'function')
        throw new Error('This browser lacks secure-context microphone capture, AudioWorklet, or WebCodecs Opus support.');
      if (!handshake.mediaReady) throw new Error('Both endpoint key confirmations must pass before audio starts.');
      started = true;
      onStatus('REQUESTING MICROPHONE · NOT CONNECTED', 'Microphone access is requested only after authenticated endpoint key confirmation.');
      try {
        const trackRole = initiator ? 0 : 1;
        outbound = handshake.mediaSession(trackRole, AUDIO_KIND);
        inbound = handshake.mediaSession(1 - trackRole, AUDIO_KIND);
        reassembler = await core.createCallPacketReassembler();
        const publish = await requestTrack('publish', localDeviceId, TRACK_ALIAS);
        publishStreamId = publish.streamId;
        const subscribe = await requestTrack('subscribe', peerDeviceId, null);
        subscribeStreamId = subscribe.streamId;
        await Promise.all([publish.response, subscribe.response]);
        stream = await global.navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, sampleRate: 48000 }, video: false });
        context = audioContextFactory({ sampleRate: 48000 });
        if (context.sampleRate !== 48000) throw new Error('This browser cannot provide a 48 kHz audio clock for the selected Opus profile.');
        await context.resume();
        await context.audioWorklet.addModule(new URL('call-audio-worklet.js', global.location.href));
        source = context.createMediaStreamSource(stream);
        tap = new global.AudioWorkletNode(context, 'serein-audio-tap', { numberOfInputs: 1, numberOfOutputs: 1, channelCount: 1, channelCountMode: 'explicit', outputChannelCount: [1] });
        mutedGain = context.createGain(); mutedGain.gain.value = 0;
        source.connect(tap); tap.connect(mutedGain); mutedGain.connect(context.destination);
        const support = await global.AudioEncoder.isConfigSupported({ codec: 'opus', sampleRate: 48000, numberOfChannels: 1, bitrate: 32000 });
        if (!support?.supported) throw new Error('This browser does not provide the required 48 kHz mono Opus encoder.');
        encoder = new global.AudioEncoder({ output: queueEncryptedFrame, error: error => onStatus('AUDIO ENCODER FAILED · NOT CONNECTED', error.message || 'Opus encoder failed.') });
        encoder.configure(support.config);
        decoder = new global.AudioDecoder({ output: playAudio, error: error => onStatus('AUDIO DECODER FAILED · NOT CONNECTED', error.message || 'Opus decoder failed.') });
        decoder.configure({ codec: 'opus', sampleRate: 48000, numberOfChannels: 1 });
        tap.port.onmessage = event => {
          const samples = event.data;
          if (closed || !encoder || encoder.encodeQueueSize > 8) { samples?.fill(0); return; }
          const audio = new global.AudioData({ format: 'f32', sampleRate: 48000, numberOfFrames: samples.length,
            numberOfChannels: 1, timestamp: txTimestamp, data: samples });
          txTimestamp += Math.round(samples.length * 1_000_000 / 48000);
          samples.fill(0);
          try { encoder.encode(audio); } finally { audio.close(); }
        };
        onStatus('ENCRYPTED AUDIO STARTING · NOT CONNECTED', 'Microphone capture is active; waiting for initial encrypted audio packets. Camera/video is not implemented.');
      } catch (error) {
        await stop();
        throw error;
      }
    }

    async function stop() {
      if (closed) return;
      closed = true; started = false;
      for (const waiter of responses.values()) waiter.reject(new Error('Call audio session closed.'));
      responses.clear();
      try { tap?.port.close(); tap?.disconnect(); } catch {}
      try { source?.disconnect(); mutedGain?.disconnect(); } catch {}
      try { for (const track of stream?.getTracks() || []) track.stop(); } catch {}
      try { await encoder?.flush(); } catch {}
      try { encoder?.close(); } catch {}
      try { decoder?.close(); } catch {}
      try { reassembler?.close(); } catch {}
      try { await sendChain.catch(() => {}); } catch {}
      try { await context?.close(); } catch {}
      stream = null; context = null; source = null; tap = null; mutedGain = null;
      encoder = null; decoder = null; reassembler = null; outbound = null; inbound = null;
    }

    return Object.freeze({ start, stop, handleTrackEvent, receiveObject,
      get started() { return started && !closed; },
      get hasSentAudio() { return firstFrameSent; },
      get hasReceivedAudio() { return firstFrameReceived; },
    });
  }

  global.SereinCallAudioSession = Object.freeze({ create: createCallAudioSession });
})(globalThis);
