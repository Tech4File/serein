import AVFoundation
import Foundation

/// Bounds immutable capture buffers waiting to cross from the audio callback to
/// the main actor. A stalled UI must not retain unbounded microphone samples.
private final class SereinCallAudioCaptureMailbox: @unchecked Sendable {
    private let lock = NSLock()
    private var outstanding = 0
    private var closed = false
    private let limit = 8

    func reserve() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !closed, outstanding < limit else { return false }
        outstanding += 1
        return true
    }
    func release() {
        lock.lock(); defer { lock.unlock() }
        outstanding = max(0, outstanding - 1)
    }
    func invalidate() {
        lock.lock(); defer { lock.unlock() }
        closed = true
    }
}

/// Real iOS audio media plane for authenticated Serein calls.
///
/// Audio profile **2** is raw little-endian mono PCM16 at 16 kHz in 20 ms
/// frames (640 clear bytes). That fits the shared core's 811-byte MOQT object
/// payload bound even after both endpoint encryption layers add their headers
/// and tags, so no external codec is required. Apple's AudioToolbox cannot
/// *encode* Opus, which is why the directory-derived profile rule sends any
/// call that involves an iOS device down this path.
///
/// Media only ever moves through the authenticated QUIC/MOQT call session and
/// the shared core's per-direction, per-layer media sessions. This class never
/// touches a fallback transport, never persists audio, and reports readiness
/// only after a frame has been published **and** a remote frame has been
/// authenticated, decrypted and scheduled for playback.
@MainActor
final class SereinCallAudioMedia {
    static let audioProfile: UInt16 = 2
    static let sampleRate: Double = 16_000
    static let frameSamples: Int = 320
    static let frameBytes: Int = 640
    static let audioKind: UInt8 = 1
    static let publishAlias: UInt64 = 1
    private static let maxQueuedFrames = 8
    private static let maxInboundBytes = 4 * SereinCallAudioMedia.frameBytes
    private static let maxScheduledPlaybackFrames = 6
    private static let trackSetupTimeout: TimeInterval = 8
    private static let trackRetryNanos: UInt64 = 200_000_000

    struct Listener {
        let onStatus: (String) -> Void
        let onReady: () -> Void
        let onFailure: (String) -> Void
    }

    private let controller: SereinCallConnectionController
    private let outbound: SereinCoreBridge.CallMediaSession
    private let inbound: SereinCoreBridge.CallMediaSession
    private let callID: UUID
    private let membershipEpoch: UInt64
    private let localDeviceID: UUID
    private let peerDeviceID: UUID
    private let listener: Listener

    private let engine = AVAudioEngine()
    private let player = AVAudioPlayerNode()
    private let outputFormat: AVAudioFormat?
    private let lock = NSRecursiveLock()
    private let captureMailbox = SereinCallAudioCaptureMailbox()
    private var converter: AVAudioConverter?
    private var reassembler: SereinCoreBridge.CallPacketReassembler?
    private var captureBuffer = Data()
    private var queuedFrames: [Data] = []
    private var nextObjectID: UInt64 = 1
    private var remoteAlias: UInt64?
    private var tapInstalled = false
    private var publishReady = false
    private var subscribeReady = false
    private var sentAny = false
    private var receivedAny = false
    private var readinessReported = false
    private var draining = false
    private var started = false
    private var closed = false
    private var muted = false
    private var speakerEnabled = false
    private var engineStarted = false
    private var trackDeadline: TimeInterval = 0
    private var trackTimeoutTask: Task<Void, Never>?
    private var retryTasks: [UInt8: Task<Void, Never>] = [:]
    private var scheduledPlaybackFrames = 0
    private var playbackGeneration: UInt64 = 0

    init(controller: SereinCallConnectionController,
         outbound: SereinCoreBridge.CallMediaSession,
         inbound: SereinCoreBridge.CallMediaSession,
         callID: UUID, membershipEpoch: UInt64, localDeviceID: UUID, peerDeviceID: UUID,
         listener: Listener) {
        self.controller = controller
        self.outbound = outbound
        self.inbound = inbound
        self.callID = callID
        self.membershipEpoch = membershipEpoch
        self.localDeviceID = localDeviceID
        self.peerDeviceID = peerDeviceID
        self.listener = listener
        self.outputFormat = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: Self.sampleRate,
                                          channels: 1, interleaved: true)
    }

    var isMuted: Bool { muted }
    var isSpeakerEnabled: Bool { speakerEnabled }

    // MARK: - Lifecycle

    func start() async throws {
        guard !started, !closed else { throw SereinCoreBridge.RatchetError.operationFailed }
        guard SereinCallAudioMedia.audioProfile == 2 else { throw SereinCoreBridge.RatchetError.invalidInput }
        let session = AVAudioSession.sharedInstance()
        guard session.recordPermission == .granted else {
            throw NSError(domain: "SereinCallAudio", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Microphone access was not granted, so no audio is captured or sent."])
        }
        // CallKit owns AVAudioSession activation. This leg only owns its audio engine.
        do {
            reassembler = try SereinCoreBridge.CallPacketReassembler()
            started = true
            trackDeadline = ProcessInfo.processInfo.systemUptime + Self.trackSetupTimeout
            trackTimeoutTask = Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(Self.trackSetupTimeout * 1_000_000_000))
                guard !Task.isCancelled, let self, !self.closed,
                      !self.publishReady || !self.subscribeReady else { return }
                self.fail("The hub did not authorize both audio tracks before the setup deadline. Try the call again.")
            }
            listener.onStatus("Requesting encrypted MOQT audio tracks; not connected.")
            try await requestTrack(operation: 1)
            guard !closed else { throw SereinCoreBridge.RatchetError.unavailable }
            try await requestTrack(operation: 2)
            guard !closed else { throw SereinCoreBridge.RatchetError.unavailable }
            try startMediaIfAuthorized()
        } catch {
            stop()
            throw error
        }
    }

    private func requestTrack(operation: UInt8) async throws {
        guard started, !closed, operation == 1 || operation == 2 else {
            throw SereinCoreBridge.RatchetError.unavailable
        }
        try await controller.requestTrack(operation: operation, callID: callID,
            membershipEpoch: membershipEpoch,
            trackDeviceID: operation == 1 ? localDeviceID : peerDeviceID,
            peerDeviceID: operation == 1 ? peerDeviceID : localDeviceID,
            mediaKind: Self.audioKind, trackAlias: operation == 1 ? Self.publishAlias : 0)
    }

    private func retryTrack(operation: UInt8) {
        guard !closed, started, retryTasks[operation] == nil else { return }
        guard ProcessInfo.processInfo.systemUptime + 0.2 < trackDeadline else {
            fail("The hub did not authorize the audio track. Try the call again.")
            return
        }
        listener.onStatus("Waiting for authenticated audio track authorization; not connected.")
        retryTasks[operation] = Task { [weak self] in
            try? await Task.sleep(nanoseconds: Self.trackRetryNanos)
            guard !Task.isCancelled, let self, !self.closed, self.started else { return }
            self.retryTasks[operation] = nil
            guard ProcessInfo.processInfo.systemUptime < self.trackDeadline,
                  !(operation == 1 ? self.publishReady : self.subscribeReady) else { return }
            do { try await self.requestTrack(operation: operation) }
            catch { if !self.closed { self.fail("The authenticated audio track could not be retried.") } }
        }
    }

    private func startMediaIfAuthorized() throws {
        guard started, !closed, publishReady, subscribeReady, !engineStarted else { return }
        trackTimeoutTask?.cancel()
        trackTimeoutTask = nil
        try startEngine()
        engineStarted = true
        listener.onStatus("Microphone capture is active. Encrypted audio is not yet verified in both directions.")
    }

    private func startEngine() throws {
        guard let outputFormat else { throw SereinCoreBridge.RatchetError.invalidInput }
        let input = engine.inputNode
        try? input.setVoiceProcessingEnabled(true)
        let inputFormat = input.inputFormat(forBus: 0)
        guard inputFormat.sampleRate > 0, inputFormat.channelCount > 0,
              let converter = AVAudioConverter(from: inputFormat, to: outputFormat) else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        self.converter = converter
        engine.attach(player)
        engine.connect(player, to: engine.mainMixerNode, format: outputFormat)
        // The tap runs on a realtime audio thread, so it only uses the captured
        // converter/format and hands an immutable Data value to the main actor.
        let mailbox = captureMailbox
        input.installTap(onBus: 0, bufferSize: 1_024, format: inputFormat) { [weak self] buffer, _ in
            guard self != nil, mailbox.reserve() else { return }
            guard let pcm = Self.convertToPCM16(buffer, using: converter, to: outputFormat), !pcm.isEmpty else {
                mailbox.release()
                return
            }
            DispatchQueue.main.async { [weak self] in
                defer { mailbox.release() }
                self?.ingest(pcm)
            }
        }
        tapInstalled = true
        engine.prepare()
        try engine.start()
        player.play()
    }

    /// AVAudioConverter input-block API; called on the audio thread with a buffer
    /// that is only valid inside the tap callback, so the result is copied out.
    private nonisolated static func convertToPCM16(_ buffer: AVAudioPCMBuffer,
                                                   using converter: AVAudioConverter,
                                                   to outputFormat: AVAudioFormat) -> Data? {
        let ratio = outputFormat.sampleRate / buffer.format.sampleRate
        let capacity = AVAudioFrameCount(Double(buffer.frameLength) * ratio) + 64
        guard capacity > 0, let converted = AVAudioPCMBuffer(pcmFormat: outputFormat, frameCapacity: capacity) else { return nil }
        var consumed = false
        var error: NSError?
        let status = converter.convert(to: converted, error: &error) { _, outStatus in
            if consumed { outStatus.pointee = .noDataNow; return nil }
            consumed = true
            outStatus.pointee = .haveData
            return buffer
        }
        guard status != .error, converted.frameLength > 0, let samples = converted.int16ChannelData?[0] else { return nil }
        return Data(bytes: samples, count: Int(converted.frameLength) * MemoryLayout<Int16>.size)
    }

    private func ingest(_ pcm: Data) {
        guard !closed, started else { return }
        lock.lock(); defer { lock.unlock() }
        captureBuffer.append(pcm)
        var offset = captureBuffer.startIndex
        let end = captureBuffer.endIndex
        while end - offset >= Self.frameBytes {
            let next = offset + Self.frameBytes
            enqueue(Data(captureBuffer[offset..<next]))
            offset = next
        }
        if offset > captureBuffer.startIndex {
            let remaining = end - offset
            captureBuffer = remaining > 0 && remaining <= Self.frameBytes * 4
                ? Data(captureBuffer[offset..<end]) : Data()
        } else if captureBuffer.count > Self.frameBytes * 4 {
            captureBuffer.removeAll(keepingCapacity: true)
        }
    }

    private func enqueue(_ frame: Data) {
        if queuedFrames.count >= Self.maxQueuedFrames {
            var stale = queuedFrames.removeFirst()
            stale.resetBytes(in: 0..<stale.count) // shed rather than accumulate plaintext
        }
        queuedFrames.append(frame)
        drainOutbound()
    }

    private func drainOutbound() {
        guard !draining else { return }
        draining = true
        Task { [weak self] in
            while let self, let frame = self.takeQueuedFrame() {
                do {
                    try await self.send(frame)
                } catch {
                    self.fail("Encrypted call audio could not be published: \((error as NSError).localizedDescription)")
                    break
                }
            }
            self?.draining = false
        }
    }

    private func takeQueuedFrame() -> Data? {
        lock.lock(); defer { lock.unlock() }
        guard !queuedFrames.isEmpty else { return nil }
        return queuedFrames.removeFirst()
    }

    private func send(_ frame: Data) async throws {
        guard !closed else { return }
        var clear = muted ? Data(count: frame.count) : frame
        defer { clear.resetBytes(in: 0..<clear.count) }
        var encrypted = try outbound.encrypt(encodedFrame: clear)
        defer { encrypted.resetBytes(in: 0..<encrypted.count) }
        let packets = try SereinCoreBridge.frameCallMediaObjects(encrypted, firstObjectID: nextObjectID,
            callID: callID, epoch: membershipEpoch, senderID: localDeviceID)
        guard !packets.isEmpty, packets.count <= 300 else { throw SereinCoreBridge.RatchetError.operationFailed }
        var next = nextObjectID
        for packet in packets {
            // Sending suspends the main actor. A stopped leg must not resume
            // publishing on a replacement connection or report stale readiness.
            guard !closed else { return }
            guard packet.objectID == next else { throw SereinCoreBridge.RatchetError.operationFailed }
            try await controller.sendMediaObject(trackAlias: Self.publishAlias, membershipEpoch: membershipEpoch,
                                                 objectID: packet.objectID, encryptedFragment: packet.payload)
            guard !closed else { return }
            next += 1
        }
        nextObjectID = next
        if !sentAny {
            sentAny = true
            listener.onStatus("Encrypted audio is being published. Waiting for an authenticated remote frame.")
        }
        announceReadyIfPossible()
    }

    // MARK: - Inbound

    /// Returns true when the event belonged to the call media plane.
    func handle(_ event: [String: Any]) -> Bool {
        guard !closed, (event["media_kind"] as? NSNumber)?.uint8Value == Self.audioKind,
              let kind = event["kind"] as? String else { return false }
        switch kind {
        case "publish_ok":
            guard (event["membership_epoch"] as? NSNumber)?.uint64Value == membershipEpoch,
                  (event["track_alias"] as? NSNumber)?.uint64Value == Self.publishAlias else { return false }
            publishReady = true
            do { try startMediaIfAuthorized() } catch { fail("Audio capture could not start after track authorization.") }
            return true
        case "subscribe_ok":
            guard (event["membership_epoch"] as? NSNumber)?.uint64Value == membershipEpoch,
                  let alias = (event["track_alias"] as? NSNumber)?.uint64Value, alias > 0 else { return false }
            remoteAlias = alias
            subscribeReady = true
            do { try startMediaIfAuthorized() } catch { fail("Audio capture could not start after track authorization.") }
            return true
        case "request_error":
            guard (event["membership_epoch"] as? NSNumber)?.uint64Value == membershipEpoch,
                  let operation = (event["operation"] as? NSNumber)?.uint8Value,
                  operation == 1 || operation == 2 else { return false }
            if (event["error_code"] as? NSNumber)?.uint64Value == 1 {
                retryTrack(operation: operation)
            } else {
                fail("The hub rejected an audio track request (\(event["reason"] as? String ?? "no reason given")).")
            }
            return true
        case "object":
            guard receiveObject(event) else { return true }
            return true
        default:
            return false
        }
    }

    private func receiveObject(_ event: [String: Any]) -> Bool {
        guard started, engineStarted, let reassembler, subscribeReady else { return false }
        guard (event["group_id"] as? NSNumber)?.uint64Value == membershipEpoch, let remoteAlias,
              (event["track_alias"] as? NSNumber)?.uint64Value == remoteAlias,
              let objectID = (event["object_id"] as? NSNumber)?.uint64Value,
              let payloadText = event["payload_b64"] as? String else { return false }
        do {
            var packetBytes = try Self.decodeCanonicalBase64URL(payloadText)
            defer { packetBytes.resetBytes(in: 0..<packetBytes.count) }
            var fragment = try SereinCoreBridge.extractCallMediaObject(packetBytes, callID: callID,
                epoch: membershipEpoch, senderID: peerDeviceID)
            defer { fragment.resetBytes(in: 0..<fragment.count) }
            guard let complete = try reassembler.push(SereinCoreBridge.CallMediaObject(objectID: objectID, payload: fragment)) else {
                return true
            }
            var clear = try inbound.decrypt(wireFrame: complete)
            defer { clear.resetBytes(in: 0..<clear.count) }
            guard clear.count >= 2, clear.count % 2 == 0, clear.count <= Self.maxInboundBytes else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            guard let scheduled = play(clear) else { return true } // bounded playout overflow: shed live audio
            guard scheduled else { throw SereinCoreBridge.RatchetError.operationFailed }
            if !receivedAny {
                receivedAny = true
                listener.onStatus("Authenticated remote audio was decrypted and scheduled for playback.")
            }
            announceReadyIfPossible()
            return true
        } catch {
            fail("An inbound call audio frame failed authentication: \((error as NSError).localizedDescription)")
            return true
        }
    }

    // nil means a valid authenticated frame was intentionally dropped to bound
    // playout latency; false means an actual playback setup failure.
    private func play(_ pcm: Data) -> Bool? {
        guard let outputFormat, !pcm.isEmpty else { return false }
        let frames = AVAudioFrameCount(pcm.count / 2)
        guard scheduledPlaybackFrames + Int(frames) <= Self.maxScheduledPlaybackFrames * Self.frameSamples else { return nil }
        guard frames > 0, let buffer = AVAudioPCMBuffer(pcmFormat: outputFormat, frameCapacity: frames) else { return false }
        buffer.frameLength = frames
        guard let destination = buffer.int16ChannelData?[0] else { return false }
        let copied = pcm.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            destination.update(from: base.assumingMemoryBound(to: Int16.self), count: Int(frames))
            return true
        }
        guard copied else { return false }
        scheduledPlaybackFrames += Int(frames)
        let generation = playbackGeneration
        player.scheduleBuffer(buffer) { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, self.playbackGeneration == generation else { return }
                self.scheduledPlaybackFrames = max(0, self.scheduledPlaybackFrames - Int(frames))
            }
        }
        if !player.isPlaying { player.play() }
        return true
    }

    private func announceReadyIfPossible() {
        guard sentAny, receivedAny, publishReady, subscribeReady, !readinessReported, !closed else { return }
        readinessReported = true
        listener.onReady()
    }

    // MARK: - Controls

    func setMuted(_ value: Bool) {
        lock.lock(); defer { lock.unlock() }
        muted = value
    }

    func setSpeakerEnabled(_ value: Bool) throws {
        let session = AVAudioSession.sharedInstance()
        do {
            try session.overrideOutputAudioPort(value ? .speaker : .none)
            speakerEnabled = value
        } catch {
            throw NSError(domain: "SereinCallAudio", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "The iOS audio route could not be changed for this call."])
        }
    }

    func stop() {
        guard !closed else { return }
        closed = true
        started = false
        captureMailbox.invalidate()
        trackTimeoutTask?.cancel()
        trackTimeoutTask = nil
        retryTasks.values.forEach { $0.cancel() }
        retryTasks.removeAll()
        playbackGeneration &+= 1
        scheduledPlaybackFrames = 0
        lock.lock()
        for index in queuedFrames.indices {
            let count = queuedFrames[index].count
            queuedFrames[index].resetBytes(in: 0..<count)
        }
        queuedFrames.removeAll()
        captureBuffer.resetBytes(in: 0..<captureBuffer.count)
        captureBuffer.removeAll(keepingCapacity: false)
        lock.unlock()
        if tapInstalled { engine.inputNode.removeTap(onBus: 0); tapInstalled = false }
        player.stop()
        engine.stop()
        reassembler = nil
        remoteAlias = nil
        publishReady = false
        subscribeReady = false
    }

    private func fail(_ message: String) {
        guard !closed else { return }
        stop()
        listener.onFailure(message)
    }


    private static func decodeCanonicalBase64URL(_ value: String) throws -> Data {
        guard !value.isEmpty, value.count <= 4_096, value.count % 4 != 1,
              value.unicodeScalars.allSatisfy({ scalar in
                  let v = scalar.value
                  return (v >= 0x41 && v <= 0x5A) || (v >= 0x61 && v <= 0x7A)
                      || (v >= 0x30 && v <= 0x39) || v == 0x2D || v == 0x5F
              }) else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        var standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.count % 4) % 4)
        guard let data = Data(base64Encoded: standard),
              data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == value else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        return data
    }
}
