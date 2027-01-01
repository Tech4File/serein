import Foundation

/// A `control` CallEvent received from the authenticated Serein QUIC/MOQT session.
/// Other lifecycle event kinds are intentionally handled by the call controller.
struct SereinRoutedCallControl {
    let kind: String
    let callID: String
    let membershipEpoch: UInt64
    let senderUserID: String
    let senderDeviceID: String
    let controlPayloadBase64URL: String
}

struct SereinPinnedCallDevice {
    let userID: UUID
    let deviceID: UUID
    let signingPublicSEC1: Data
    let signingFingerprint: Data
    let isPinned: Bool
}

struct SereinVerifiedCallSetupControl {
    let callID: UUID
    let membershipEpoch: UInt64
    let senderUserID: UUID
    let senderDeviceID: UUID
    let recipientDeviceID: UUID
    let kind: UInt8
    let phase: UInt8
    let payload: Data
}

/// Shared-core verifier for routed call setup. It never sends controls itself;
/// an authenticated QUIC/MOQT client session supplies events and transmits the
/// caller's subsequent response. It does not create a fallback transport.
final class SereinCallControlConsumer {
    typealias IdentityResolver = (UUID, UUID) throws -> SereinPinnedCallDevice?

    private static let maxWireBytes = 65_536
    private static let maxReplayGuards = 64

    private let localDeviceID: UUID
    private let localDeviceBytes: Data
    private let resolvePinnedDevice: IdentityResolver
    private let lock = NSRecursiveLock()
    private var guards: [String: SereinCoreBridge.CallControlReplayGuard] = [:]
    private var closed = false

    init(localDeviceID: UUID, resolvePinnedDevice: @escaping IdentityResolver) {
        self.localDeviceID = localDeviceID
        self.localDeviceBytes = Self.uuidBytes(localDeviceID)
        self.resolvePinnedDevice = resolvePinnedDevice
    }

    /// Returns nil for non-control lifecycle events. Throws for invalid or
    /// unauthenticated controls so the caller can fail the current call closed.
    func consume(_ event: SereinRoutedCallControl) throws -> SereinVerifiedCallSetupControl? {
        guard event.kind == "control" else { return nil }
        lock.lock(); defer { lock.unlock() }
        guard !closed else { throw RatchetError.unavailable }
        guard event.membershipEpoch > 0 else { throw RatchetError.invalidInput }
        let callID = try Self.canonicalUUID(event.callID)
        let senderUserID = try Self.canonicalUUID(event.senderUserID)
        let senderDeviceID = try Self.canonicalUUID(event.senderDeviceID)
        guard senderDeviceID != localDeviceID else { throw RatchetError.invalidInput }
        guard let pinned = try resolvePinnedDevice(senderUserID, senderDeviceID), pinned.isPinned,
              pinned.userID == senderUserID, pinned.deviceID == senderDeviceID,
              pinned.signingPublicSEC1.count == 65, pinned.signingFingerprint.count == 32 else {
            throw RatchetError.operationFailed
        }
        var wire = try Self.decodeCanonicalBase64URL(event.controlPayloadBase64URL)
        defer { wire.resetBytes(in: 0..<wire.count) }
        guard !wire.isEmpty, wire.count <= Self.maxWireBytes else { throw RatchetError.invalidInput }

        let key = "\(callID.uuidString.lowercased())/\(event.membershipEpoch)/\(senderDeviceID.uuidString.lowercased())"
        let guardHandle: SereinCoreBridge.CallControlReplayGuard
        if let existing = guards[key] {
            guardHandle = existing
        } else {
            guard guards.count < Self.maxReplayGuards else { throw RatchetError.unavailable }
            let created = try SereinCoreBridge.CallControlReplayGuard(
                callID: Self.uuidBytes(callID), membershipEpoch: event.membershipEpoch,
                localDeviceID: localDeviceBytes, peerDeviceID: Self.uuidBytes(senderDeviceID))
            guards[key] = created
            guardHandle = created
        }

        let envelope = try guardHandle.verifyAndAccept(wire: wire,
            senderSigningPublicSEC1: pinned.signingPublicSEC1,
            pinnedFingerprint: pinned.signingFingerprint)
        guard envelope.callID == Self.uuidBytes(callID), envelope.membershipEpoch == event.membershipEpoch,
              envelope.senderDeviceID == Self.uuidBytes(senderDeviceID),
              envelope.recipientDeviceID == localDeviceBytes else { throw RatchetError.operationFailed }
        if envelope.kind == 3 {
            guard (2...8192).contains(envelope.body.count),
                  envelope.body[envelope.body.startIndex] == 1 else { throw RatchetError.invalidInput }
            let phase = envelope.body[envelope.body.startIndex + 1]
            guard (1...4).contains(phase) else { throw RatchetError.invalidInput }
            return SereinVerifiedCallSetupControl(callID: callID, membershipEpoch: event.membershipEpoch,
                senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientDeviceID: localDeviceID,
                kind: 3, phase: phase, payload: envelope.body)
        }
        guard SereinCoreBridge.isCallSetupKind(envelope.kind) else { throw RatchetError.operationFailed }
        let setup = try SereinCoreBridge.decodeCallSetupBody(kind: envelope.kind, body: envelope.body)
        guard (envelope.kind == 1 && (setup.phase == 1 || setup.phase == 2)
                    && (setup.phase != 1 || setup.payload.count == 64
                        || (setup.payload.count == 65 && setup.payload[64] != 0 && (setup.payload[64] & ~3) == 0)))
                || (envelope.kind == 2 && setup.phase == 1)
                || (envelope.kind == 12 && setup.phase == 1 && setup.payload.count == 2
                    && (setup.payload[0] == 1 || setup.payload[0] == 2)
                    && (1...4).contains(setup.payload[1]))
                || (envelope.kind == 11 && (setup.phase == 1 || setup.phase == 2) && setup.payload.count <= 200)
                || (envelope.kind == 9 && setup.phase == 1
                    && setup.payload.count == SereinCallRejoinDriver.payloadBytes
                    && setup.payload.first == SereinCallRejoinDriver.bodyTag) else { throw RatchetError.invalidInput }
        return SereinVerifiedCallSetupControl(callID: callID, membershipEpoch: event.membershipEpoch,
            senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientDeviceID: localDeviceID,
            kind: envelope.kind, phase: setup.phase, payload: setup.payload)
    }

    func forgetCall(_ callID: UUID) {
        lock.lock(); defer { lock.unlock() }
        let prefix = "\(callID.uuidString.lowercased())/"
        for key in Array(guards.keys) where key.hasPrefix(prefix) {
            guards.removeValue(forKey: key)?.close()
        }
    }

    func close() {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        for guardHandle in guards.values { guardHandle.close() }
        guards.removeAll()
    }

    private static func canonicalUUID(_ value: String) throws -> UUID {
        guard let parsed = UUID(uuidString: value), parsed.uuidString.lowercased() == value.lowercased() else {
            throw RatchetError.invalidInput
        }
        return parsed
    }

    private static func uuidBytes(_ uuid: UUID) -> Data {
        var tuple = uuid.uuid
        return withUnsafeBytes(of: &tuple) { Data($0) }
    }

    private static func decodeCanonicalBase64URL(_ value: String) throws -> Data {
        guard !value.isEmpty, value.count <= ((maxWireBytes * 4 + 2) / 3),
              value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil,
              value.count % 4 != 1 else { throw RatchetError.invalidInput }
        var standard = value.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.count % 4) % 4)
        guard let data = Data(base64Encoded: standard),
              data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == value else {
            throw RatchetError.invalidInput
        }
        return data
    }
}
