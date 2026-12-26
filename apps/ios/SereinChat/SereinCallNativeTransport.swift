import Foundation
import SereinCore

/// Small Swift owner for the shared Rust QUIC/MOQT socket client. Call protocol,
/// crypto, and transport remain in Rust; Swift must call on a worker task.
final class SereinCallNativeTransport: @unchecked Sendable {
    private var handle: OpaquePointer?
    private let lock = NSLock()

    init(configJSON: Data) throws {
        let connected: OpaquePointer? = configJSON.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            return serein_call_client_connect(base, raw.count)
        }
        guard let connected else {
            if let error = serein_call_client_last_error() {
                throw NSError(domain: "SereinCallTransport", code: 1, userInfo: [NSLocalizedDescriptionKey: String(cString: error)])
            }
            throw NSError(domain: "SereinCallTransport", code: 1, userInfo: [NSLocalizedDescriptionKey: "Authenticated QUIC/MOQT session setup failed."])
        }
        handle = connected
    }

    func sendSignedCallControl(_ wire: Data) throws {
        lock.lock(); defer { lock.unlock() }
        guard let handle, !wire.isEmpty, wire.count <= 45 * 1024 else { throw SereinCoreBridge.RatchetError.invalidInput }
        let result = wire.withUnsafeBytes { raw in
            serein_call_client_send_control(handle, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count)
        }
        guard result == 0 else { throw SereinCoreBridge.RatchetError.operationFailed }
    }

    func requestTrack(operation: UInt8, callID: UUID, membershipEpoch: UInt64, trackDeviceID: UUID,
                      peerDeviceID: UUID, mediaKind: UInt8, trackAlias: UInt64 = 0) throws {
        lock.lock(); defer { lock.unlock() }
        guard let handle, operation == 1 || operation == 2, membershipEpoch > 0,
              mediaKind == 1 || mediaKind == 2 else { throw SereinCoreBridge.RatchetError.invalidInput }
        var call = Self.uuidBytes(callID), track = Self.uuidBytes(trackDeviceID), peer = Self.uuidBytes(peerDeviceID)
        defer { call.resetBytes(in: 0..<call.count); track.resetBytes(in: 0..<track.count); peer.resetBytes(in: 0..<peer.count) }
        let result = call.withUnsafeBytes { callRaw in track.withUnsafeBytes { trackRaw in peer.withUnsafeBytes { peerRaw in
            serein_call_client_send_track_request(handle, operation, callRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), callRaw.count,
                membershipEpoch, trackRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), trackRaw.count,
                peerRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), peerRaw.count, mediaKind, trackAlias)
        } } }
        guard result == 0 else { throw SereinCoreBridge.RatchetError.operationFailed }
    }

    func requestRoomTrack(operation: UInt8, callID: UUID, membershipEpoch: UInt64, trackDeviceID: UUID,
                          mediaKind: UInt8, codecProfile: UInt16, trackAlias: UInt64 = 0) throws {
        lock.lock(); defer { lock.unlock() }
        guard let handle, operation == 1 || operation == 2, membershipEpoch > 0,
              (mediaKind == 1 || mediaKind == 2), (codecProfile == 1 || codecProfile == 2) else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        var call = Self.uuidBytes(callID), track = Self.uuidBytes(trackDeviceID)
        defer { call.resetBytes(in: 0..<call.count); track.resetBytes(in: 0..<track.count) }
        let result = call.withUnsafeBytes { callRaw in track.withUnsafeBytes { trackRaw in
            serein_call_client_send_room_track_request(handle, operation,
                callRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), callRaw.count,
                membershipEpoch, trackRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), trackRaw.count,
                mediaKind, codecProfile, trackAlias)
        } }
        guard result == 0 else { throw SereinCoreBridge.RatchetError.operationFailed }
    }

    func sendMediaObject(trackAlias: UInt64, membershipEpoch: UInt64, objectID: UInt64, encryptedFragment: Data) throws {
        lock.lock(); defer { lock.unlock() }
        guard let handle, trackAlias > 0, membershipEpoch > 0, !encryptedFragment.isEmpty, encryptedFragment.count <= 948 else { throw SereinCoreBridge.RatchetError.invalidInput }
        let result = encryptedFragment.withUnsafeBytes { raw in
            serein_call_client_send_media_object(handle, trackAlias, membershipEpoch, objectID,
                raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count)
        }
        guard result == 0 else { throw SereinCoreBridge.RatchetError.operationFailed }
    }

    func clearCallTracks(_ callID: UUID) throws {
        lock.lock(); defer { lock.unlock() }
        guard let handle else { return }
        var call = Self.uuidBytes(callID); defer { call.resetBytes(in: 0..<call.count) }
        let result = call.withUnsafeBytes { raw in
            serein_call_client_clear_call_tracks(handle, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count)
        }
        guard result == 0 else { throw SereinCoreBridge.RatchetError.operationFailed }
    }

    private static func uuidBytes(_ value: UUID) -> Data { var raw = value.uuid; return withUnsafeBytes(of: &raw) { Data($0) } }

    func poll(timeoutMilliseconds: UInt64 = 250) throws -> [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        guard let handle, timeoutMilliseconds <= 500,
              let raw = serein_call_client_poll_json(handle, timeoutMilliseconds) else { throw SereinCoreBridge.RatchetError.operationFailed }
        defer { serein_call_client_string_free(raw) }
        let data = Data(String(cString: raw).utf8)
        guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              value["quic_moq_session_ready"] as? Bool == true,
              value["call_connected"] as? Bool == false, value["media_ready"] as? Bool == false,
              let events = value["events"] as? [[String: Any]] else { throw SereinCoreBridge.RatchetError.operationFailed }
        return events
    }

    func close() {
        lock.lock(); defer { lock.unlock() }
        if let handle { serein_call_client_close(handle); self.handle = nil }
    }

    deinit { close() }
}
