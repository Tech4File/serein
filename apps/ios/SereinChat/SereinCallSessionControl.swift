import Foundation
import CryptoKit
import Security

/// One validated participant entry from a private `0x3f02` call event.
struct SereinCallParticipant {
    let userID: UUID
    let deviceID: UUID?
    let joined: Bool
}

/// A strictly validated private hub call event. Only the bounded `0x3f02`
/// message type decodes into this type; every other MOQT message is ignored.
struct SereinCallHubEvent {
    let kind: String
    let callID: UUID
    let callerUserID: UUID
    let callerDeviceID: UUID
    let membershipEpoch: UInt64
    let mediaMode: String
    let relayNonce: Data
    let participants: [SereinCallParticipant]
    let senderUserID: UUID?
    let senderDeviceID: UUID?
    let controlPayload: Data?
    let controlPayloadBase64URL: String?

    var mediaModeByte: UInt8 { mediaMode == "video" ? 2 : 1 }
    var mediaModeLabel: String { mediaMode == "video" ? "Video call" : "Audio call" }
    var isGroup: Bool { Set(participants.map { $0.userID }).count > 2 }
}

/// Signed call lifecycle controls over the authenticated QUIC/MOQT session.
/// Call state remains caller-owned and volatile; this class holds no persistence.
final class SereinCallSessionControl {
    static let hubEventType: UInt64 = 0x3f02
    private static let maxEventBytes = 65_536
    /// Every kind the hub can emit; pinned to the server's EventKind enum by
    /// tests/call-hub-event-kind-parity.test.cjs. Never narrow this to the kinds a
    /// screen happens to draw — a dropped kind is a missed teardown.
    private static let knownKinds: Set<String> = [
        "invite", "calling", "control", "declined", "participant_connecting",
        "participant_joined", "setup_failed", "participant_left", "participant_invited",
        "participant_reconnecting", "participant_reconnected", "seat_taken",
        "invite_withdrawn", "call_refused", "security_ended", "ended", "expired",
    ]
    private let signingKey: P256.Signing.PrivateKey
    private let localDeviceID: UUID
    private let transport: SereinCallNativeTransport
    private let lock = NSRecursiveLock()
    private var closed = false
    private(set) var lastRecipientDeviceID: UUID?

    init(signingKey: P256.Signing.PrivateKey, localDeviceID: UUID, transport: SereinCallNativeTransport) {
        self.signingKey = signingKey
        self.localDeviceID = localDeviceID
        self.transport = transport
    }

    func createOneToOne(callID: UUID, recipientUserID: UUID, recipientDeviceIDs: [UUID], mediaMode: UInt8) throws {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard mediaMode == 1 || mediaMode == 2, !recipientDeviceIDs.isEmpty,
              recipientDeviceIDs.count <= 32, Set(recipientDeviceIDs).count == recipientDeviceIDs.count,
              !recipientDeviceIDs.contains(localDeviceID) else { throw SereinCoreBridge.RatchetError.invalidInput }
        let target = recipientDeviceIDs.sorted { $0.uuidString.lowercased() < $1.uuidString.lowercased() }.first!
        var body = Data([1, mediaMode, 1]) + Self.uuidBytes(recipientUserID)
        defer { body.resetBytes(in: 0..<body.count) }
        lastRecipientDeviceID = target
        try send(kind: 4, callID: callID, epoch: 1, recipient: target, body: body)
    }

    func answerInvite(_ event: SereinCallHubEvent, acceptVideo: Bool = false) throws {
        try sendInviteAction(kind: 5, event: event, acceptIntent: event.mediaMode == "video" && !acceptVideo ? 2 : 1)
    }
    func declineInvite(_ event: SereinCallHubEvent) throws { try sendInviteAction(kind: 6, event: event) }
    func leaveCall(callID: UUID, membershipEpoch: UInt64, peerDeviceID: UUID) throws {
        try send(kind: 7, callID: callID, epoch: membershipEpoch, recipient: peerDeviceID, body: Data([1]))
    }
    func endCall(callID: UUID, membershipEpoch: UInt64, peerDeviceID: UUID) throws {
        try send(kind: 8, callID: callID, epoch: membershipEpoch, recipient: peerDeviceID, body: Data([1]))
    }

    func addMember(callID: UUID, membershipEpoch: UInt64, targetUserID: UUID, recipientDeviceID: UUID) throws {
        var body = Data([1]) + Self.uuidBytes(targetUserID)
        defer { body.resetBytes(in: 0..<body.count) }
        try send(kind: 10, callID: callID, epoch: membershipEpoch, recipient: recipientDeviceID, body: body)
    }

    func sendRoomControl(callID: UUID, membershipEpoch: UInt64, recipientDeviceID: UUID, body: Data) throws {
        guard (1...8192).contains(body.count) else { throw SereinCoreBridge.RatchetError.invalidInput }
        try send(kind: 3, callID: callID, epoch: membershipEpoch, recipient: recipientDeviceID, body: body)
    }

    /// Relay one reconnect proof (kind 9) to the peer device. The body is the shared
    /// core's canonical `[1, 1, 0x52, nonce32, tag32]`; it is never built here.
    func sendRejoinProof(callID: UUID, membershipEpoch: UInt64, peerDeviceID: UUID, body: Data) throws {
        guard body.count == SereinCallRejoinDriver.payloadBytes + 2,
              body[body.startIndex] == 1,
              body[body.startIndex + 1] == SereinCallRejoinDriver.phaseRejoinProof,
              body[body.startIndex + 2] == SereinCallRejoinDriver.bodyTag else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        try send(kind: SereinCallRejoinDriver.controlKindRejoinProof,
                 callID: callID, epoch: membershipEpoch, recipient: peerDeviceID, body: body)
    }

    func sendVideoKeyframeRequest(callID: UUID, membershipEpoch: UInt64, peerDeviceID: UUID, reason: UInt8) throws {
        let body = try SereinCoreBridge.encodeCallSetupBody(kind: 12, phase: 1, payload: Data([2, reason]))
        try send(kind: 12, callID: callID, epoch: membershipEpoch, recipient: peerDeviceID, body: body)
    }

    func sendMediaReadiness(callID: UUID, membershipEpoch: UInt64, peerDeviceID: UUID, body: Data) throws {
        guard body.count >= 3, body.count <= 202, body[body.startIndex] == 1,
              body[body.startIndex + 1] == 1 || body[body.startIndex + 1] == 2 else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        try send(kind: 11, callID: callID, epoch: membershipEpoch, recipient: peerDeviceID, body: body)
    }

    /// Forwards an endpoint handshake share/signature/confirmation produced by
    /// the shared Rust core. The hub routes it opaquely; this device never
    /// interprets the relayed payload.
    func sendSetupControl(_ wire: Data) throws {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard !wire.isEmpty, wire.count <= 65_536 else { throw SereinCoreBridge.RatchetError.invalidInput }
        try transport.sendSignedCallControl(wire)
    }

    private func sendInviteAction(kind: UInt8, event: SereinCallHubEvent, acceptIntent: UInt8 = 1) throws {
        try requireOpen()
        guard event.kind == "invite", event.membershipEpoch > 0,
              event.callerDeviceID != localDeviceID else { throw SereinCoreBridge.RatchetError.invalidInput }
        let body = kind == 5 ? Data([acceptIntent]) : Data([1])
        try send(kind: kind, callID: event.callID, epoch: event.membershipEpoch,
                 recipient: event.callerDeviceID, body: body)
    }

    private func send(kind: UInt8, callID: UUID, epoch: UInt64, recipient: UUID, body: Data) throws {
        try requireOpen()
        // 3 is rekey_share (room candidate, key envelope, ready, commit);
        // 4..12 covers the rest of the call-control kind space validated by shared core.
        guard (kind == 3 || (4...12).contains(kind)), epoch > 0, recipient != localDeviceID,
              !body.isEmpty, body.count <= 65_536 else { throw SereinCoreBridge.RatchetError.invalidInput }
        var nonce = Data(count: 32)
        guard nonce.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
            nonce.resetBytes(in: 0..<nonce.count)
            throw SereinCoreBridge.RatchetError.unavailable
        }
        defer { nonce.resetBytes(in: 0..<nonce.count) }
        var signingBytes = try SereinCoreBridge.callControlSigningBytes(kind: kind, callID: Self.uuidBytes(callID),
            membershipEpoch: epoch, senderDeviceID: Self.uuidBytes(localDeviceID),
            recipientDeviceID: Self.uuidBytes(recipient), nonce: nonce, body: body)
        defer { signingBytes.resetBytes(in: 0..<signingBytes.count) }
        var signature = try SereinDeviceCrypto.signCallHandshakeTranscript(signingKey, canonicalTranscript: signingBytes)
        defer { signature.resetBytes(in: 0..<signature.count) }
        var wire = try SereinCoreBridge.encodeSignedCallControl(kind: kind, callID: Self.uuidBytes(callID),
            membershipEpoch: epoch, senderDeviceID: Self.uuidBytes(localDeviceID),
            recipientDeviceID: Self.uuidBytes(recipient), nonce: nonce, body: body, signatureDER: signature)
        defer { wire.resetBytes(in: 0..<wire.count) }
        try transport.sendSignedCallControl(wire)
    }

    /// Decode and strictly validate the bounded private hub-event message type.
    /// Returns nil for unrelated MOQT messages so the event pump stays untouched.
    static func decodeHubEvent(_ raw: Any) throws -> SereinCallHubEvent? {
        guard let dictionary = raw as? [String: Any],
              dictionary["kind"] as? String == "control",
              (dictionary["message_type"] as? NSNumber)?.uint64Value == hubEventType,
              let encoded = dictionary["body_b64"] as? String else { return nil }
        var bytes = try decodeCanonicalBase64URL(encoded, maximum: maxEventBytes)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        return try validate(object)
    }

    /// Validate one hub event from a claim response.
    ///
    /// Exposed so a woken device runs the *same* checks as a connected one: the invitation in a
    /// claim reply is not trusted more just because it came over HTTPS to an authenticated
    /// session, and a shape the live path would reject must not become answerable here.
    static func validateInvitation(_ event: [String: Any]) throws -> SereinCallHubEvent {
        try validate(event)
    }

    private static func validate(_ event: [String: Any]) throws -> SereinCallHubEvent {
        guard let kind = event["kind"] as? String, knownKinds.contains(kind),
              let callID = uuid(event["call_id"]),
              let callerUserID = uuid(event["caller_user_id"]),
              let callerDeviceID = uuid(event["caller_device_id"]),
              let epoch = (event["membership_epoch"] as? NSNumber)?.uint64Value, epoch > 0,
              let mediaMode = event["media_mode"] as? String, ["audio", "video"].contains(mediaMode),
              let rawParticipants = event["participants"] as? [[String: Any]],
              (1...32).contains(rawParticipants.count),
              let nonceText = event["relay_nonce_b64"] as? String else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        var nonce = try decodeCanonicalBase64URL(nonceText, maximum: 32)
        defer { nonce.resetBytes(in: 0..<nonce.count) }
        guard nonce.count == 32, nonce.contains(where: { $0 != 0 }) else { throw SereinCoreBridge.RatchetError.invalidInput }
        var participants: [SereinCallParticipant] = []
        var users = Set<UUID>()
        for raw in rawParticipants {
            guard let userID = uuid(raw["user_id"]), users.insert(userID).inserted,
                  let joined = raw["joined"] as? Bool,
                  raw.keys.contains("device_id") else { throw SereinCoreBridge.RatchetError.invalidInput }
            var deviceID: UUID?
            if !(raw["device_id"] is NSNull) {
                guard let parsed = uuid(raw["device_id"]), parsed != deviceID else {
                    throw SereinCoreBridge.RatchetError.invalidInput
                }
                deviceID = parsed
            } else if joined {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            participants.append(SereinCallParticipant(userID: userID, deviceID: deviceID, joined: joined))
        }
        var senderUserID: UUID?
        var senderDeviceID: UUID?
        var payload: Data?
        var payloadTextValue: String?
        if kind == "control" {
            guard let senderUser = uuid(event["sender_user_id"]),
                  let senderDevice = uuid(event["sender_device_id"]),
                  let payloadText = event["control_payload_b64"] as? String else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            var decoded = try decodeCanonicalBase64URL(payloadText, maximum: maxEventBytes)
            guard !decoded.isEmpty else { throw SereinCoreBridge.RatchetError.invalidInput }
            payload = decoded
            payloadTextValue = payloadText
            decoded.resetBytes(in: 0..<decoded.count)
            senderUserID = senderUser
            senderDeviceID = senderDevice
        }
        return SereinCallHubEvent(kind: kind, callID: callID, callerUserID: callerUserID,
            callerDeviceID: callerDeviceID, membershipEpoch: epoch, mediaMode: mediaMode,
            relayNonce: nonce, participants: participants, senderUserID: senderUserID,
            senderDeviceID: senderDeviceID, controlPayload: payload,
            controlPayloadBase64URL: payloadTextValue)
    }

    private static func uuid(_ value: Any?) -> UUID? {
        guard let text = value as? String, let parsed = UUID(uuidString: text),
              parsed.uuidString.lowercased() == text.lowercased() else { return nil }
        return parsed
    }

    func close() { lock.lock(); defer { lock.unlock() }; closed = true; lastRecipientDeviceID = nil }
    private func requireOpen() throws { if closed { throw SereinCoreBridge.RatchetError.unavailable } }

    private static func decodeCanonicalBase64URL(_ value: String, maximum: Int) throws -> Data {
        guard !value.isEmpty, value.count <= ((maximum * 4 + 2) / 3), value.count % 4 != 1,
              value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        var standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.count % 4) % 4)
        guard let decoded = Data(base64Encoded: standard), !decoded.isEmpty, decoded.count <= maximum,
              decoded.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == value else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        return decoded
    }

    private static func uuidBytes(_ uuid: UUID) -> Data {
        var tuple = uuid.uuid
        return withUnsafeBytes(of: &tuple) { Data($0) }
    }
}
