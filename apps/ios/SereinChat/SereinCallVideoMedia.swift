import AVFoundation
import AVKit
import CoreMedia
import SwiftUI
import UIKit

/// Display layer used both inline and, when the OS permits, as the PiP content source.
final class SereinCallVideoDisplayView: UIView {
    override class var layerClass: AnyClass { AVSampleBufferDisplayLayer.self }
    var displayLayer: AVSampleBufferDisplayLayer { layer as! AVSampleBufferDisplayLayer }
}

/// One confirmed H.264 pair on the existing authenticated transport. Keys stay in Rust handles;
/// timing, codec bytes and frames are volatile and wiped where this layer owns them.
@MainActor
final class SereinCallVideoMedia: NSObject, AVPictureInPictureControllerDelegate {
    static let kind: UInt8 = 2
    private static let alias: UInt64 = 2
    private static let timingBytes = 13
    private static let durationMicros: UInt32 = 66_667
    private static let trackWindow: TimeInterval = 8

    let view = SereinCallVideoDisplayView()
    private let controller: SereinCallConnectionController
    private let control: SereinCallSessionControl
    private let outbound: SereinCoreBridge.CallMediaSession
    private let inbound: SereinCoreBridge.CallMediaSession
    private let callID: UUID, epoch: UInt64, localDeviceID: UUID, peerDeviceID: UUID
    private let onRemoteVideo: (Bool) -> Void
    private let onStatus: (String) -> Void
    private let gate: SereinCoreBridge.VideoReceiver
    private let packets: SereinCoreBridge.CallPacketReassembler
    private var codec: SereinCallVideoCodec?
    private var pip: AVPictureInPictureController?
    private var pipStarting = false
    private var acceptsRemoteVideo: Bool {
        renderingAllowed || pipStarting || pip?.isPictureInPictureActive == true
    }
    private var started = false, closed = false, publishReady = false, cameraWanted = false
    private var renderingAllowed = true, visible = false, sending = false, demandPending = false
    private var remoteAlias: UInt64?
    private var nextObjectID: UInt64 = 1
    private var deadline: TimeInterval = 0
    private var lastRendered: TimeInterval = 0
    private var lastCompletedFrameAt: TimeInterval = 0
    private var lastDemand: TimeInterval = 0
    private var captureGeneration: UInt64 = 0
    private var retries: [UInt8: Task<Void, Never>] = [:]
    private var watchdog: Task<Void, Never>?

    init(controller: SereinCallConnectionController, control: SereinCallSessionControl,
         outbound: SereinCoreBridge.CallMediaSession, inbound: SereinCoreBridge.CallMediaSession,
         callID: UUID, epoch: UInt64, localDeviceID: UUID, peerDeviceID: UUID,
         onRemoteVideo: @escaping (Bool) -> Void, onStatus: @escaping (String) -> Void) throws {
        self.controller = controller; self.control = control; self.outbound = outbound; self.inbound = inbound
        self.callID = callID; self.epoch = epoch; self.localDeviceID = localDeviceID; self.peerDeviceID = peerDeviceID
        self.onRemoteVideo = onRemoteVideo; self.onStatus = onStatus
        gate = try SereinCoreBridge.VideoReceiver(profile: .h264AVCC)
        do { packets = try SereinCoreBridge.CallPacketReassembler() }
        catch { gate.close(); throw error }
        super.init()
        view.displayLayer.videoGravity = .resizeAspect
        let encodeMailbox = DispatchSemaphore(value: 1), renderMailbox = DispatchSemaphore(value: 1)
        codec = SereinCallVideoCodec(
            onEncoded: { [weak self] frame, timestamp in
                guard encodeMailbox.wait(timeout: .now()) == .success else { return }
                Task { @MainActor [weak self] in
                    defer { encodeMailbox.signal() }
                    self?.offerSend(frame, timestamp: timestamp)
                }
            },
            onDecoded: { [weak self] image in
                guard renderMailbox.wait(timeout: .now()) == .success else { return }
                Task { @MainActor [weak self] in
                    defer { renderMailbox.signal() }
                    self?.render(image)
                }
            },
            onDecoderReset: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self, !self.closed else { return }
                    self.hideRemote()
                    try? self.gate.noteDecodeFailure()
                    self.demandKeyframe()
                }
            },
            onCameraStopped: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self, !self.closed else { return }
                    self.cameraWanted = false; self.captureGeneration &+= 1
                    self.onStatus("Camera unavailable. Encrypted audio can continue.")
                }
            })
        if AVPictureInPictureController.isPictureInPictureSupported() {
            let source = AVPictureInPictureController.ContentSource(sampleBufferDisplayLayer: view.displayLayer, playbackDelegate: self)
            let controller = AVPictureInPictureController(contentSource: source)
            controller.delegate = self
            // The OS may present PiP when the user backgrounds the app. There is no
            // custom Home-gesture permission prompt and no automatic PiP at call start.
            controller.canStartPictureInPictureAutomaticallyFromInline = false
            pip = controller
        }
    }

    private var authorized: Bool { !closed && publishReady && remoteAlias != nil }

    func start() {
        guard !closed, !started else { return }
        started = true
        deadline = ProcessInfo.processInfo.systemUptime + Self.trackWindow
        Task { [weak self] in
            await self?.request(operation: 1)
            await self?.request(operation: 2)
        }
        watchdog = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(Self.trackWindow * 1_000_000_000))
            guard let self, !Task.isCancelled else { return }
            if !self.authorized { self.fail() }
            while !Task.isCancelled, !self.closed {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                let now = ProcessInfo.processInfo.systemUptime
                if self.visible, now - self.lastRendered > 6.5 {
                    self.hideRemote()
                    self.demandKeyframe()
                } else if self.authorized, self.acceptsRemoteVideo,
                          self.lastCompletedFrameAt > 0, now - self.lastCompletedFrameAt > 1.5 {
                    self.demandKeyframe()
                }
            }
        }
    }

    private func request(operation: UInt8) async {
        guard !closed, operation == 1 ? !publishReady : remoteAlias == nil else { return }
        do {
            try await controller.requestTrack(operation: operation, callID: callID, membershipEpoch: epoch,
                trackDeviceID: operation == 1 ? localDeviceID : peerDeviceID,
                peerDeviceID: operation == 1 ? peerDeviceID : localDeviceID,
                mediaKind: Self.kind, trackAlias: operation == 1 ? Self.alias : 0)
        } catch { fail() }
    }

    /// Returns true only for video events; audio replies and objects remain with the audio plane.
    func handle(_ event: [String: Any]) -> Bool {
        guard !closed, started, (event["media_kind"] as? NSNumber)?.uint8Value == Self.kind,
              let kind = event["kind"] as? String else { return false }
        if kind == "object" { receive(event); return true }
        guard (event["membership_epoch"] as? NSNumber)?.uint64Value == epoch else { return false }
        switch kind {
        case "request_error":
            guard let operation = (event["operation"] as? NSNumber)?.uint8Value, operation == 1 || operation == 2 else { return false }
            guard (event["error_code"] as? NSNumber)?.uint64Value == 1,
                  ProcessInfo.processInfo.systemUptime + 0.25 < deadline else { fail(); return true }
            if retries[operation] == nil {
                retries[operation] = Task { [weak self] in
                    try? await Task.sleep(nanoseconds: 250_000_000)
                    guard let self, !Task.isCancelled else { return }
                    self.retries[operation] = nil
                    await self.request(operation: operation)
                }
            }
        case "publish_ok":
            guard (event["track_alias"] as? NSNumber)?.uint64Value == Self.alias else { return false }
            publishReady = true
        case "subscribe_ok":
            guard remoteAlias == nil, let alias = (event["track_alias"] as? NSNumber)?.uint64Value,
                  alias > 0, alias < (1 << 62) else { fail(); return true }
            remoteAlias = alias
        default:
            return false
        }
        if authorized { codec?.setCameraEnabled(cameraWanted); demandKeyframe() }
        return true
    }

    func setCameraEnabled(_ enabled: Bool) {
        guard !closed else { return }
        captureGeneration &+= 1
        cameraWanted = enabled
        codec?.setCameraEnabled(enabled && authorized)
    }

    func setRenderingAllowed(_ allowed: Bool) {
        guard !closed, renderingAllowed != allowed else { return }
        renderingAllowed = allowed
        if !acceptsRemoteVideo { hideRemote() }
        else if allowed { demandKeyframe() }
    }

    func refreshEncoder() { if authorized, cameraWanted { codec?.requestKeyframe() } }

    func startPictureInPicture() {
        guard !closed, !pipStarting, visible, let pip, pip.isPictureInPicturePossible,
              !pip.isPictureInPictureActive else { return }
        // Keep feeding the display layer if the scene goes inactive before PiP becomes active.
        pipStarting = true
        pip.startPictureInPicture()
    }

    nonisolated func pictureInPictureControllerDidStartPictureInPicture(_ controller: AVPictureInPictureController) {
        Task { @MainActor [weak self, weak controller] in
            guard let self, let controller, !self.closed, self.pip === controller else { return }
            self.pipStarting = false
            self.demandKeyframe()
        }
    }

    nonisolated func pictureInPictureControllerDidStopPictureInPicture(_ controller: AVPictureInPictureController) {
        finishPictureInPictureTransition(controller)
    }

    nonisolated func pictureInPictureController(_ controller: AVPictureInPictureController,
                                                  failedToStartPictureInPictureWithError error: Error) {
        finishPictureInPictureTransition(controller)
    }

    private nonisolated func finishPictureInPictureTransition(_ controller: AVPictureInPictureController) {
        Task { @MainActor [weak self, weak controller] in
            guard let self, let controller, !self.closed, self.pip === controller else { return }
            self.pipStarting = false
            if !self.acceptsRemoteVideo { self.hideRemote() }
        }
    }

    private func offerSend(_ frame: Data, timestamp: UInt64) {
        guard authorized, cameraWanted else { return }
        guard !sending else { refreshEncoder(); return }
        sending = true
        var clear = Data(capacity: Self.timingBytes + frame.count)
        var time = timestamp.bigEndian, duration = Self.durationMicros.bigEndian
        withUnsafeBytes(of: &time) { clear.append(contentsOf: $0) }
        withUnsafeBytes(of: &duration) { clear.append(contentsOf: $0) }
        clear.append(1)
        clear.append(frame)
        let generation = captureGeneration
        Task { [weak self] in
            defer { clear.resetBytes(in: 0..<clear.count) }
            guard let self else { return }
            defer { self.sending = false }
            do { try await self.send(clear, generation: generation) }
            catch { if self.authorized { self.refreshEncoder() } }
        }
    }

    private func send(_ clear: Data, generation: UInt64) async throws {
        guard authorized, cameraWanted, generation == captureGeneration else { return }
        var sealed = try outbound.encrypt(encodedFrame: clear)
        defer { sealed.resetBytes(in: 0..<sealed.count) }
        let first = nextObjectID
        let objects = try SereinCoreBridge.frameCallMediaObjects(sealed, firstObjectID: first, callID: callID,
            epoch: epoch, senderID: localDeviceID, mediaKind: Self.kind)
        guard (1...90).contains(objects.count), first <= (UInt64(1) << 62) - UInt64(objects.count) else { fail(); return }
        nextObjectID += UInt64(objects.count) // reserve object IDs even if a partial frame is shed
        for (offset, object) in objects.enumerated() {
            guard authorized, cameraWanted, generation == captureGeneration else { return }
            guard object.objectID == first + UInt64(offset) else { fail(); return }
            try await controller.sendMediaObject(trackAlias: Self.alias, membershipEpoch: epoch,
                objectID: object.objectID, encryptedFragment: object.payload)
        }
    }

    private func receive(_ event: [String: Any]) {
        guard authorized, acceptsRemoteVideo, let remoteAlias,
              (event["track_alias"] as? NSNumber)?.uint64Value == remoteAlias,
              (event["group_id"] as? NSNumber)?.uint64Value == epoch,
              let id = (event["object_id"] as? NSNumber)?.uint64Value, id < (1 << 62),
              let text = event["payload_b64"] as? String, !text.isEmpty, text.count <= 1_262 else { return }
        do {
            var object = try Self.decodeBase64URL(text)
            defer { object.resetBytes(in: 0..<object.count) }
            var fragment = try SereinCoreBridge.extractCallMediaObject(object, callID: callID, epoch: epoch,
                senderID: peerDeviceID, mediaKind: Self.kind)
            defer { fragment.resetBytes(in: 0..<fragment.count) }
            guard var sealed = try packets.push(SereinCoreBridge.CallMediaObject(objectID: id, payload: fragment)) else { return }
            lastCompletedFrameAt = ProcessInfo.processInfo.systemUptime
            defer { sealed.resetBytes(in: 0..<sealed.count) }
            var clear = try inbound.decrypt(wireFrame: sealed)
            defer { clear.resetBytes(in: 0..<clear.count) }
            guard clear.count > Self.timingBytes + 3,
                  clear.count <= Self.timingBytes + 3 + SereinCallVideoCodec.maxAU else { return }
            let bytes = [UInt8](clear.prefix(Self.timingBytes))
            let timestamp = bytes[0..<8].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            let duration = bytes[8..<12].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard timestamp <= (UInt64(1) << 53) - 1, (1...200_000).contains(duration), bytes[12] == 1 else { return }
            var framed = Data(clear.dropFirst(Self.timingBytes))
            defer { framed.resetBytes(in: 0..<framed.count) }
            if let frame = try gate.accept(framed),
               codec?.decode(frame.payload, idr: frame.keyframe, timestamp: timestamp) != true {
                codec?.discardDecoderState()
            }
            demandKeyframe()
        } catch {
            // Drop stale, malformed or unauthenticated video without ending the encrypted audio leg.
            try? gate.noteDecodeFailure()
            demandKeyframe()
        }
    }

    private func render(_ image: CVPixelBuffer) {
        guard !closed, acceptsRemoteVideo else { return }
        var format: CMVideoFormatDescription?
        guard CMVideoFormatDescriptionCreateForImageBuffer(allocator: nil, imageBuffer: image, formatDescriptionOut: &format) == noErr,
              let format else { return }
        var timing = CMSampleTimingInfo(duration: CMTime(value: 1, timescale: SereinCallVideoCodec.fps),
                                        presentationTimeStamp: CMClockGetTime(CMClockGetHostTimeClock()), decodeTimeStamp: .invalid)
        var sample: CMSampleBuffer?
        guard CMSampleBufferCreateReadyWithImageBuffer(allocator: nil, imageBuffer: image, formatDescription: format,
                  sampleTiming: &timing, sampleBufferOut: &sample) == noErr, let sample else { return }
        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true),
           CFArrayGetCount(attachments) > 0 {
            let first = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
            let immediate = NSNumber(value: true)
            withExtendedLifetime(immediate) {
                CFDictionarySetValue(first, Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                                     Unmanaged.passUnretained(immediate).toOpaque())
            }
        }
        if view.displayLayer.status == .failed { view.displayLayer.flush() }
        guard view.displayLayer.isReadyForMoreMediaData else { return }
        view.displayLayer.enqueue(sample)
        lastRendered = ProcessInfo.processInfo.systemUptime
        if !visible { visible = true; onRemoteVideo(true) }
    }

    private func demandKeyframe() {
        guard authorized, acceptsRemoteVideo, !demandPending else { return }
        let now = ProcessInfo.processInfo.systemUptime
        guard let reason = try? gate.demand(), (1...3).contains(reason), lastDemand == 0 || now - lastDemand >= 1 else { return }
        lastDemand = now
        demandPending = true
        defer { demandPending = false }
        try? control.sendVideoKeyframeRequest(callID: callID, membershipEpoch: epoch, peerDeviceID: peerDeviceID,
                                              reason: UInt8(reason))
    }

    private func hideRemote() {
        guard visible else { return }
        visible = false
        view.displayLayer.flushAndRemoveImage()
        onRemoteVideo(false)
    }

    private func fail() {
        guard !closed else { return }
        stop()
        onStatus("Encrypted video is unavailable. Audio can continue.")
    }

    func stop() {
        guard !closed else { return }
        closed = true; cameraWanted = false
        lastCompletedFrameAt = 0
        watchdog?.cancel(); watchdog = nil
        retries.values.forEach { $0.cancel() }; retries.removeAll()
        pipStarting = false
        pip?.delegate = nil
        pip?.stopPictureInPicture(); pip = nil
        codec?.close(); codec = nil
        hideRemote()
        view.displayLayer.flushAndRemoveImage()
        gate.close(); packets.close()
    }

    private static func decodeBase64URL(_ text: String) throws -> Data {
        guard text.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }), text.unicodeScalars.allSatisfy(\.isASCII) else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while standard.count % 4 != 0 { standard.append("=") }
        guard let data = Data(base64Encoded: standard), (136...946).contains(data.count),
              data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                .trimmingCharacters(in: CharacterSet(charactersIn: "=")) == text else { throw SereinCoreBridge.RatchetError.invalidInput }
        return data
    }
}

/// Live calls are not seekable media. The OS can show or hide PiP, but cannot pause, seek or skip.
extension SereinCallVideoMedia: AVPictureInPictureSampleBufferPlaybackDelegate {
    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, setPlaying playing: Bool) {}
    nonisolated func pictureInPictureControllerTimeRangeForPlayback(_ pictureInPictureController: AVPictureInPictureController) -> CMTimeRange {
        CMTimeRange(start: .negativeInfinity, duration: .positiveInfinity)
    }
    nonisolated func pictureInPictureControllerIsPlaybackPaused(_ pictureInPictureController: AVPictureInPictureController) -> Bool { false }
    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController,
                                                didTransitionToRenderSize newRenderSize: CMVideoDimensions) {}
    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController,
                                                skipByInterval skipInterval: CMTime, completion completionHandler: @escaping () -> Void) {
        completionHandler()
    }
}

/// Embeds the already-owned display view in the existing caller overlay.
@MainActor
struct SereinCallVideoSurface: UIViewRepresentable {
    let media: SereinCallVideoMedia
    func makeUIView(context: Context) -> SereinCallVideoDisplayView { media.view }
    func updateUIView(_ uiView: SereinCallVideoDisplayView, context: Context) {}
}
