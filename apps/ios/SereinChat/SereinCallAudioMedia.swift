import AVFoundation
import Foundation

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
    private var draining = false
    private var started = false
    private var closed = false
    private var muted = false
    private var speakerEnabled = false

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
        guard await Self.requestMicrophonePermission() else {
            throw NSError(domain: "SereinCallAudio", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Microphone access was not granted, so no audio is captured or sent."])
        }
        guard !closed else { throw SereinCoreBridge.RatchetError.unavailable }
        do {
            try session.setCategory(.playAndRecord, mode: .voiceChat, options: [.allowBluetooth, .defaultToSpeaker])
            try session.setActive(true)
        } catch {
            throw NSError(domain: "SereinCallAudio", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "The iOS audio session could not be activated for this call."])
        }
        reassembler = try SereinCoreBridge.CallPacketReassembler()
        listener.onStatus("Requesting encrypted MOQT audio tracks…")
        try await controller.requestTrack(operation: 1, callID: callID, membershipEpoch: membershipEpoch,
            trackDeviceID: localDeviceID, peerDeviceID: peerDeviceID, mediaKind: Self.audioKind,
            trackAlias: Self.publishAlias)
        guard !closed else { throw SereinCoreBridge.RatchetError.unavailable }
        try await controller.requestTrack(operation: 2, callID: callID, membershipEpoch: membershipEpoch,
            trackDeviceID: peerDeviceID, peerDeviceID: localDeviceID, mediaKind: Self.audioKind,
            trackAlias: 0)
        guard !closed else { throw SereinCoreBridge.RatchetError.unavailable }
        try startEngine()
        started = true
        listener.onStatus("Microphone capture is active. Encrypted audio is not yet verified in both directions.")
    }

    private func startEngine() throws {
        guard let outputFormat else { throw SereinCoreBridge.RatchetError.invalidInput }
        let input = engine.inputNode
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
        input.installTap(onBus: 0, bufferSize: 1_024, format: inputFormat) { [weak self] buffer, _ in
            guard let self else { return }
            let pcm = Self.convertToPCM16(buffer, using: converter, to: outputFormat)
            guard let pcm, !pcm.isEmpty else { return }
            DispatchQueue.main.async { self.ingest(pcm) }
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
        while captureBuffer.count >= Self.frameBytes {
            let frame = captureBuffer.prefix(Self.frameBytes)
            captureBuffer.removeFirst(Self.frameBytes)
            enqueue(Data(frame))
        }
        if captureBuffer.count > Self.frameBytes * 4 { captureBuffer.removeAll(keepingCapacity: true) }
    }

    private func enqueue(_ frame: Data) {
        if queuedFrames.count >= Self.maxQueuedFrames { queuedFrames.removeFirst() } // shed rather than grow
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
            guard packet.objectID == next else { throw SereinCoreBridge.RatchetError.operationFailed }
            try await controller.sendMediaObject(trackAlias: Self.publishAlias, membershipEpoch: membershipEpoch,
                                                 objectID: packet.objectID, encryptedFragment: packet.payload)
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
        guard !closed, let kind = event["kind"] as? String else { return false }
        switch kind {
        case "publish_ok":
            guard (event["track_alias"] as? NSNumber)?.uint64Value == Self.publishAlias else { return true }
            publishReady = true
            return true
        case "subscribe_ok":
            guard let alias = (event["track_alias"] as? NSNumber)?.uint64Value, alias > 0 else { return true }
            remoteAlias = alias
            subscribeReady = true
            return true
        case "request_error":
            fail("The hub rejected an audio track request (\(event["reason"] as? String ?? "no reason given")).")
            return true
        case "object":
            guard receiveObject(event) else { return true }
            return true
        default:
            return false
        }
    }

    private func receiveObject(_ event: [String: Any]) -> Bool {
        guard started, let reassembler, subscribeReady else { return false }
        guard (event["group_id"] as? NSNumber)?.uint64Value == membershipEpoch,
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
            guard play(clear) else { throw SereinCoreBridge.RatchetError.operationFailed }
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

    private func play(_ pcm: Data) -> Bool {
        guard let outputFormat, !pcm.isEmpty else { return false }
        let frames = AVAudioFrameCount(pcm.count / 2)
        guard frames > 0, let buffer = AVAudioPCMBuffer(pcmFormat: outputFormat, frameCapacity: frames) else { return false }
        buffer.frameLength = frames
        guard let destination = buffer.int16ChannelData?[0] else { return false }
        let copied = pcm.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            destination.update(from: base.assumingMemoryBound(to: Int16.self), count: Int(frames))
            return true
        }
        guard copied else { return false }
        player.scheduleBuffer(buffer, completionHandler: nil)
        if !player.isPlaying { player.play() }
        return true
    }

    private func announceReadyIfPossible() {
        guard sentAny, receivedAny, publishReady, subscribeReady else { return }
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
        lock.lock()
        queuedFrames.removeAll()
        captureBuffer.resetBytes(in: 0..<captureBuffer.count)
        captureBuffer.removeAll(keepingCapacity: false)
        lock.unlock()
        if tapInstalled { engine.inputNode.removeTap(onBus: 0); tapInstalled = false }
        player.stop()
        engine.stop()
        try? AVAudioSession.sharedInstance().setActive(false, options: [.notifyOthersOnDeactivation])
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

    private static func requestMicrophonePermission() async -> Bool {
        await withCheckedContinuation { continuation in
            AVAudioSession.sharedInstance().requestRecordPermission { granted in
                continuation.resume(returning: granted)
            }
        }
    }

    private static func decodeCanonicalBase64URL(_ value: String) throws -> Data {
        guard !value.isEmpty, value.count <= 4_096, value.count % 4 != 1,
              value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else {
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
