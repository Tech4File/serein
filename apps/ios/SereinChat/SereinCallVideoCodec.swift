import AVFoundation
import CoreMedia
import Foundation
import VideoToolbox

/// The serial queue owns capture and both codecs. The call owner enables capture only
/// after authorization and gives the decoder only authenticated, receive-gated AVCC.
final class SereinCallVideoCodec: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    static let width: Int32 = 640
    static let height: Int32 = 480
    static let fps: Int32 = 15
    static let maxAU = 65_536
    private static let frameDuration = CMTime(value: 1, timescale: fps)
    private let queue = DispatchQueue(label: "io.serein.call.video.codec", qos: .userInitiated)
    private let capture = AVCaptureSession()
    private let decoderSlots = DispatchSemaphore(value: 3)
    private let lock = NSLock()
    private var closed = false
    private var cameraAllowed = false
    private var captureGeneration: UInt64 = 0
    private var encodeSlot: UInt64?
    private var resetQueued = false
    private var output: AVCaptureVideoDataOutput?
    private var input: AVCaptureDeviceInput?
    private var compression: VTCompressionSession?
    private var decompression: VTDecompressionSession?
    private var decoderFormat: CMVideoFormatDescription?
    private var lastEncodedTimestamp: UInt64?
    private var lastDecodedTimestamp: UInt64?
    private var forceIDR = true
    private var observers: [NSObjectProtocol] = []

    private let onEncoded: (Data, UInt64) -> Void
    private let onDecoded: (CVPixelBuffer) -> Void
    private let onDecoderReset: () -> Void
    private let onCameraStopped: () -> Void

    init(onEncoded: @escaping (Data, UInt64) -> Void, onDecoded: @escaping (CVPixelBuffer) -> Void,
         onDecoderReset: @escaping () -> Void, onCameraStopped: @escaping () -> Void) {
        self.onEncoded = onEncoded
        self.onDecoded = onDecoded
        self.onDecoderReset = onDecoderReset
        self.onCameraStopped = onCameraStopped
        super.init()
        for name in [AVCaptureSession.wasInterruptedNotification, AVCaptureSession.runtimeErrorNotification] {
            observers.append(NotificationCenter.default.addObserver(forName: name, object: capture, queue: nil) { [weak self] _ in
                guard let self else { return }
                self.queue.async { [weak self] in
                    guard let self, self.output != nil, self.canCapture else { return }
                    self.cameraFailed()
                }
            })
        }
    }

    static func isSupported() -> Bool { cameraChoice() != nil }
    private static func cameraChoice() -> (AVCaptureDevice, AVCaptureDevice.Format)? {
        let discovery = AVCaptureDevice.DiscoverySession(deviceTypes: [.builtInWideAngleCamera],
                                                          mediaType: .video, position: .unspecified)
        let devices = discovery.devices.filter { $0.position == .front } + discovery.devices.filter { $0.position != .front }
        for device in devices {
            if let format = device.formats.first(where: { format in
                let size = CMVideoFormatDescriptionGetDimensions(format.formatDescription)
                return size.width == width && size.height == height && format.videoSupportedFrameRateRanges.contains {
                    $0.minFrameRate <= Double(fps) && Double(fps) <= $0.maxFrameRate
                }
            }) { return (device, format) }
        }
        return nil
    }

    private var isClosed: Bool { lock.lock(); defer { lock.unlock() }; return closed }
    private var canCapture: Bool { lock.lock(); defer { lock.unlock() }; return !closed && cameraAllowed }

    func setCameraEnabled(_ enabled: Bool) {
        lock.lock()
        guard !closed, enabled != cameraAllowed else { lock.unlock(); return }
        cameraAllowed = enabled
        lock.unlock()
        queue.async { [weak self] in
            guard let self, !self.isClosed else { return }
            if !self.canCapture { self.stopCapture(); return }
            if self.output != nil { return }
            do { try self.startCapture() } catch { self.cameraFailed() }
        }
    }

    func requestKeyframe() {
        queue.async { [weak self] in self?.forceIDR = true }
    }

    private func startCapture() throws {
        guard canCapture, AVCaptureDevice.authorizationStatus(for: .video) == .authorized,
              let choice = Self.cameraChoice() else { throw SereinCoreBridge.RatchetError.unavailable }
        let (device, format) = choice
        var session: VTCompressionSession?
        guard VTCompressionSessionCreate(allocator: nil, width: Self.width, height: Self.height,
                  codecType: kCMVideoCodecType_H264, encoderSpecification: nil, imageBufferAttributes: nil,
                  compressedDataAllocator: nil, outputCallback: nil, refcon: nil,
                  compressionSessionOut: &session) == noErr, let session else {
            throw SereinCoreBridge.RatchetError.unavailable
        }
        compression = session
        let settings: [(CFString, CFTypeRef)] = [
            (kVTCompressionPropertyKey_RealTime, NSNumber(value: true)),
            (kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel as CFTypeRef),
            (kVTCompressionPropertyKey_AllowFrameReordering, NSNumber(value: false)),
            (kVTCompressionPropertyKey_ExpectedFrameRate, NSNumber(value: Self.fps) as CFTypeRef),
            (kVTCompressionPropertyKey_AverageBitRate, NSNumber(value: 180_000) as CFTypeRef),
            (kVTCompressionPropertyKey_MaxKeyFrameInterval, NSNumber(value: 45) as CFTypeRef)
        ]
        for (key, value) in settings {
            guard VTSessionSetProperty(session, key: key, value: value) == noErr else {
                throw SereinCoreBridge.RatchetError.unavailable
            }
        }
        guard VTCompressionSessionPrepareToEncodeFrames(session) == noErr else {
            throw SereinCoreBridge.RatchetError.unavailable
        }
        let input = try AVCaptureDeviceInput(device: device)
        let output = AVCaptureVideoDataOutput()
        output.alwaysDiscardsLateVideoFrames = true
        output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange]
        try configureCapture(device: device, format: format, input: input, output: output)
        captureGeneration &+= 1
        forceIDR = true
        capture.startRunning()
        guard capture.isRunning else { throw SereinCoreBridge.RatchetError.unavailable }
    }

    private func configureCapture(device: AVCaptureDevice, format: AVCaptureDevice.Format,
                                  input: AVCaptureDeviceInput, output: AVCaptureVideoDataOutput) throws {
        capture.beginConfiguration()
        defer { capture.commitConfiguration() }
        guard capture.canSetSessionPreset(.inputPriority), capture.canAddInput(input) else {
            throw SereinCoreBridge.RatchetError.unavailable
        }
        capture.sessionPreset = .inputPriority
        capture.addInput(input); self.input = input
        guard capture.canAddOutput(output) else { throw SereinCoreBridge.RatchetError.unavailable }
        capture.addOutput(output); self.output = output
        output.setSampleBufferDelegate(self, queue: queue)
        try device.lockForConfiguration()
        defer { device.unlockForConfiguration() }
        device.activeFormat = format
        device.activeVideoMinFrameDuration = Self.frameDuration
        device.activeVideoMaxFrameDuration = Self.frameDuration
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        guard output === self.output, canCapture, encodeSlot == nil, let compression,
              let image = CMSampleBufferGetImageBuffer(sampleBuffer),
              CVPixelBufferGetWidth(image) == Int(Self.width), CVPixelBufferGetHeight(image) == Int(Self.height) else { return }
        let timestamp = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        let micros = CMTimeConvertScale(timestamp, timescale: 1_000_000, method: .default)
        guard micros.isNumeric, micros.value >= 0 else { return }
        let us = UInt64(micros.value)
        let generation = captureGeneration
        let options = forceIDR ? [kVTEncodeFrameOptionKey_ForceKeyFrame as String: true] as CFDictionary : nil
        forceIDR = false
        encodeSlot = generation
        let status = VTCompressionSessionEncodeFrame(compression, imageBuffer: image, presentationTimeStamp: timestamp,
                             duration: Self.frameDuration, frameProperties: options, infoFlagsOut: nil) { [weak self] status, _, sample in
            guard let self else { return }
            self.queue.async { [weak self] in
                guard let self, self.captureGeneration == generation, self.encodeSlot == generation else { return }
                self.encodeSlot = nil
                guard self.canCapture else { return }
                guard status == noErr else { self.cameraFailed(); return }
                guard let sample else { self.forceIDR = true; return }
                do { try self.emit(sample, timestamp: us) }
                catch { self.cameraFailed() }
            }
        }
        if status != noErr { cameraFailed() }
    }

    private func emit(_ sample: CMSampleBuffer, timestamp: UInt64) throws {
        guard let block = CMSampleBufferGetDataBuffer(sample), let format = CMSampleBufferGetFormatDescription(sample),
              CMSampleBufferDataIsReady(sample), lastEncodedTimestamp.map({ timestamp > $0 }) ?? true else {
            forceIDR = true; return
        }
        let count = CMBlockBufferGetDataLength(block)
        guard count > 0, count <= Self.maxAU else {
            var isSync = true
            if let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false),
               CFArrayGetCount(attachments) > 0 {
                let first = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFDictionary.self)
                if let notSync = CFDictionaryGetValue(first, Unmanaged.passUnretained(kCMSampleAttachmentKey_NotSync).toOpaque()) {
                    isSync = !CFBooleanGetValue(unsafeBitCast(notSync, to: CFBoolean.self))
                }
            }
            if !isSync { forceIDR = true }
            return
        }
        var compressed = Data(count: count)
        defer { compressed.resetBytes(in: 0..<compressed.count) }
        let copied = compressed.withUnsafeMutableBytes { raw in
            CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: count, destination: raw.baseAddress!)
        }
        guard copied == noErr else { throw SereinCoreBridge.RatchetError.operationFailed }
        var headerLength: Int32 = 0
        guard CMVideoFormatDescriptionGetH264ParameterSetAtIndex(format, parameterSetIndex: 0,
                 parameterSetPointerOut: nil, parameterSetSizeOut: nil, parameterSetCountOut: nil,
                 nalUnitHeaderLengthOut: &headerLength) == noErr, headerLength == 4 else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let nals = try Self.split(compressed)
        // Shed an oversized IDR after accounting for its prepended parameter sets.
        let idr = nals.contains { $0.first.map { $0 & 31 == 5 } ?? false }
        var payload = Data()
        defer { payload.resetBytes(in: 0..<payload.count) }
        if idr {
            for index in 0...1 {
                var pointer: UnsafePointer<UInt8>?, length = 0
                guard CMVideoFormatDescriptionGetH264ParameterSetAtIndex(format, parameterSetIndex: index,
                         parameterSetPointerOut: &pointer, parameterSetSizeOut: &length, parameterSetCountOut: nil,
                         nalUnitHeaderLengthOut: nil) == noErr, let pointer, (1...Self.maxAU).contains(length),
                      (pointer[0] & 31) == (index == 0 ? 7 : 8) else { throw SereinCoreBridge.RatchetError.invalidInput }
                guard length <= Self.maxAU - payload.count - 4 else { return }
                try Self.appendNAL(Data(bytes: pointer, count: length), to: &payload)
            }
        }
        for nal in nals {
            guard let byte = nal.first else { continue }
            switch byte & 31 {
            case 1, 5:
                guard nal.count <= Self.maxAU - payload.count - 4 else { if !idr { forceIDR = true }; return }
                try Self.appendNAL(nal, to: &payload)
            case 6, 7, 8, 9, 12: continue
            default: throw SereinCoreBridge.RatchetError.invalidInput
            }
        }
        guard !payload.isEmpty else { return }
        var framed = try SereinCoreBridge.encodeVideoFrame(profile: .h264AVCC, keyframe: idr, payload: payload)
        defer { framed.resetBytes(in: 0..<framed.count) }
        lastEncodedTimestamp = timestamp
        if canCapture { onEncoded(framed, timestamp) }
    }

    func decode(_ avcc: Data, idr: Bool, timestamp: UInt64) -> Bool {
        guard !isClosed, !avcc.isEmpty, avcc.count <= Self.maxAU,
              decoderSlots.wait(timeout: .now()) == .success else { return false }
        queue.async { [self] in
            defer { decoderSlots.signal() }
            guard !isClosed else { return }
            do { try decodeOnQueue(avcc, idr: idr, timestamp: timestamp) }
            catch { resetDecoder() }
        }
        return true
    }

    func discardDecoderState() {
        lock.lock()
        guard !closed, !resetQueued else { lock.unlock(); return }
        resetQueued = true
        lock.unlock()
        queue.async { [self] in
            lock.lock(); resetQueued = false; lock.unlock()
            if !isClosed { resetDecoder() }
        }
    }

    private func decodeOnQueue(_ avcc: Data, idr: Bool, timestamp: UInt64) throws {
        guard timestamp <= UInt64(Int64.max), idr || (lastDecodedTimestamp.map { timestamp > $0 } ?? true) else { return }
        let nals = try Self.split(avcc)
        if idr {
            guard let sps = nals.first(where: { $0.first.map { $0 & 31 == 7 } ?? false }),
                  let pps = nals.first(where: { $0.first.map { $0 & 31 == 8 } ?? false }) else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            let next = try Self.makeFormat(sps: sps, pps: pps)
            if let decompression, !VTDecompressionSessionCanAcceptFormatDescription(decompression, formatDescription: next) {
                releaseDecoder()
            }
            decoderFormat = next
            if decompression == nil {
                var decoder: VTDecompressionSession?
                guard VTDecompressionSessionCreate(allocator: nil, formatDescription: next,
                              decoderSpecification: nil, imageBufferAttributes: nil,
                              outputCallback: nil, decompressionSessionOut: &decoder) == noErr, let decoder else {
                    throw SereinCoreBridge.RatchetError.unavailable
                }
                decompression = decoder
            }
        }
        guard let decompression, let decoderFormat else { return }
        var picture = Data()
        defer { picture.resetBytes(in: 0..<picture.count) }
        for nal in nals where nal.first.map({ $0 & 31 != 7 && $0 & 31 != 8 }) ?? false {
            try Self.appendNAL(nal, to: &picture)
        }
        let sample = try Self.compressedSample(picture, format: decoderFormat, timestamp: timestamp)
        let result = DecodeResult()
        let status = VTDecompressionSessionDecodeFrame(decompression, sampleBuffer: sample, flags: [], infoFlagsOut: nil) { status, _, image, _, _ in
            if status == noErr, let image { result.store(image) }
        }
        guard status == noErr, VTDecompressionSessionWaitForAsynchronousFrames(decompression) == noErr,
              let image = result.take(), CVPixelBufferGetWidth(image) == Int(Self.width),
              CVPixelBufferGetHeight(image) == Int(Self.height) else { throw SereinCoreBridge.RatchetError.operationFailed }
        lastDecodedTimestamp = timestamp
        if !isClosed { onDecoded(image) }
    }

    private final class DecodeResult: @unchecked Sendable {
        private let lock = NSLock()
        private var image: CVPixelBuffer?
        func store(_ image: CVPixelBuffer) { lock.lock(); defer { lock.unlock() }; self.image = image }
        func take() -> CVPixelBuffer? { lock.lock(); defer { lock.unlock() }; return image }
    }

    private static func makeFormat(sps: Data, pps: Data) throws -> CMVideoFormatDescription {
        var format: CMVideoFormatDescription?
        let sizes = [sps.count, pps.count]
        let status = sps.withUnsafeBytes { s in pps.withUnsafeBytes { p in
            let pointers = [s.bindMemory(to: UInt8.self).baseAddress!, p.bindMemory(to: UInt8.self).baseAddress!]
            return CMVideoFormatDescriptionCreateFromH264ParameterSets(allocator: nil, parameterSetCount: 2,
                      parameterSetPointers: pointers, parameterSetSizes: sizes, nalUnitHeaderLength: 4,
                      formatDescriptionOut: &format)
        } }
        guard status == noErr, let format else { throw SereinCoreBridge.RatchetError.invalidInput }
        return format
    }

    private static func compressedSample(_ bytes: Data, format: CMVideoFormatDescription, timestamp: UInt64) throws -> CMSampleBuffer {
        guard !bytes.isEmpty else { throw SereinCoreBridge.RatchetError.invalidInput }
        var block: CMBlockBuffer?
        guard CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: bytes.count,
                  blockAllocator: nil, customBlockSource: nil, offsetToData: 0, dataLength: bytes.count,
                  flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &block) == noErr, let block else {
            throw SereinCoreBridge.RatchetError.operationFailed
        }
        guard bytes.withUnsafeBytes({ CMBlockBufferReplaceDataBytes(with: $0.baseAddress!, blockBuffer: block,
                         offsetIntoDestination: 0, dataLength: bytes.count) }) == noErr else {
            throw SereinCoreBridge.RatchetError.operationFailed
        }
        var timing = CMSampleTimingInfo(duration: frameDuration,
                      presentationTimeStamp: CMTime(value: Int64(timestamp), timescale: 1_000_000), decodeTimeStamp: .invalid)
        var size = bytes.count
        var sample: CMSampleBuffer?
        guard CMSampleBufferCreateReady(allocator: nil, dataBuffer: block, formatDescription: format,
                  sampleCount: 1, sampleTimingEntryCount: 1, sampleTimingArray: &timing, sampleSizeEntryCount: 1,
                  sampleSizeArray: &size, sampleBufferOut: &sample) == noErr, let sample else {
            throw SereinCoreBridge.RatchetError.operationFailed
        }
        return sample
    }

    private static func split(_ unit: Data) throws -> [Data] {
        var nals: [Data] = []
        var cursor = unit.startIndex
        while cursor < unit.endIndex {
            guard unit.endIndex - cursor >= 5, nals.count < 256 else { throw SereinCoreBridge.RatchetError.invalidInput }
            let length = (0..<4).reduce(0) { ($0 << 8) | Int(unit[cursor + $1]) }
            cursor += 4
            guard length > 0, length <= unit.endIndex - cursor, unit[cursor] & 0x80 == 0 else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            nals.append(unit[cursor..<(cursor + length)])
            cursor += length
        }
        return nals
    }

    private static func appendNAL(_ nal: Data, to unit: inout Data) throws {
        guard !nal.isEmpty, nal.count <= maxAU - unit.count - 4 else { throw SereinCoreBridge.RatchetError.invalidInput }
        var length = UInt32(nal.count).bigEndian
        withUnsafeBytes(of: &length) { unit.append(contentsOf: $0) }
        unit.append(nal)
    }

    private func cameraFailed() {
        lock.lock(); cameraAllowed = false; lock.unlock()
        stopCapture()
        if !isClosed { onCameraStopped() }
    }
    private func stopCapture() {
        captureGeneration &+= 1
        encodeSlot = nil
        output?.setSampleBufferDelegate(nil, queue: nil)
        if capture.isRunning { capture.stopRunning() }
        if let output { capture.removeOutput(output) }; output = nil
        if let input { capture.removeInput(input) }; input = nil
        if let compression { VTCompressionSessionInvalidate(compression) }; compression = nil
        lastEncodedTimestamp = nil
    }
    private func releaseDecoder() {
        if let decompression { VTDecompressionSessionInvalidate(decompression) }; decompression = nil
        decoderFormat = nil
        lastDecodedTimestamp = nil
    }
    private func resetDecoder() { releaseDecoder(); if !isClosed { onDecoderReset() } }

    func close() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true; cameraAllowed = false
        lock.unlock()
        queue.async { [self] in stopCapture(); releaseDecoder() }
    }

    deinit { for observer in observers { NotificationCenter.default.removeObserver(observer) } }
}
