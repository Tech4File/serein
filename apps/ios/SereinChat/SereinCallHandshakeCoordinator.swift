import Foundation
import CryptoKit
import Security

/// Runs the two-endpoint, two-layer call handshake over an authenticated
/// Serein QUIC/MOQT session. It never opens a fallback transport.
final class SereinCallHandshakeCoordinator {
    struct Result {
        let outboundControl: Data?
        let mediaReady: Bool
    }

    private let callID: UUID
    private let localDeviceID: UUID
    private let peerDeviceID: UUID
    private let membershipEpoch: UInt64
    private let envelopeMembershipEpoch: UInt64
    private var roomCommitment: Data?
    let cipherSuite: UInt16
    private(set) var videoProfile: UInt16
    private var mediaProfile: UInt16
    private let initiator: Bool
    private let localPlatform: UInt8
    private let peerPlatform: UInt8
    private let localVideoCapabilities: UInt8
    private(set) var peerVideoCapabilities: UInt8 = 0
    private let relayNonce: Data
    private let localSigningKey: P256.Signing.PrivateKey
    private let localSigningPublic: Data
    private let peerSigningPublic: Data
    private var ephemeral: SereinCoreBridge.CallEphemeralKeys?
    private var transcript: SereinCoreBridge.CallHandshakeTranscript?
    private var established: SereinCoreBridge.EstablishedCallHandshake?
    private var localLayer1: Data?
    private var localLayer2: Data?
    private var peerLayer1: Data?
    private var peerLayer2: Data?
    private var localSignature: Data?
    private var peerSignature: Data?
    private var signatureSent = false
    private var confirmationSent = false
    private var closed = false
    private(set) var mediaReady = false
    private var sessions: [String: SereinCoreBridge.CallMediaSession] = [:]
    private let lock = NSRecursiveLock()

    init(callID: UUID, localDeviceID: UUID, peerDeviceID: UUID, membershipEpoch: UInt64,
         mediaMode: UInt8, mediaProfile: UInt16 = 2, cipherSuite: UInt16 = SereinCoreBridge.callSuiteV2AES256GCMChaCha20Poly1305,
         initiator: Bool, relayNonce: Data,
         localSigningKey: P256.Signing.PrivateKey, pinnedPeerSigningSEC1: Data,
         localPlatform: UInt8 = 0, peerPlatform: UInt8 = 0, localVideoCapabilities: UInt8 = 0,
         envelopeMembershipEpoch: UInt64? = nil, roomCommitment: Data? = nil) throws {
        guard SereinCoreBridge.isCallSuiteImplemented(cipherSuite) else { throw RatchetError.invalidInput }
        let envelopeEpoch = envelopeMembershipEpoch ?? membershipEpoch
        guard localDeviceID != peerDeviceID, membershipEpoch > 0, envelopeEpoch > 0, (mediaMode == 1 || mediaMode == 2),
              localPlatform <= 3, peerPlatform <= 3, localVideoCapabilities <= 3, mediaMode == 2 || localVideoCapabilities == 0,
              mediaProfile > 0, relayNonce.count == 32, relayNonce.contains(where: { $0 != 0 }), pinnedPeerSigningSEC1.count == 65 else {
            throw RatchetError.invalidInput
        }
        if let roomCommitment {
            guard roomCommitment.count == 32 else { throw RatchetError.invalidInput }
        }
        self.callID = callID; self.localDeviceID = localDeviceID; self.peerDeviceID = peerDeviceID
        let video = SereinCoreBridge.callMediaVideoProfile(mediaProfile)
        guard SereinCoreBridge.callMediaAudioProfile(mediaProfile) != 0, mediaMode == 2 || video == 0 else {
            throw RatchetError.invalidInput
        }
        self.membershipEpoch = membershipEpoch
        self.envelopeMembershipEpoch = envelopeEpoch
        self.roomCommitment = roomCommitment
        self.cipherSuite = cipherSuite
        self.videoProfile = video; self.mediaProfile = mediaProfile
        self.initiator = initiator
        self.localPlatform = localPlatform
        self.peerPlatform = peerPlatform
        self.localVideoCapabilities = localVideoCapabilities
        self.relayNonce = relayNonce; self.localSigningKey = localSigningKey
        self.localSigningPublic = SereinDeviceCrypto.signingPublicSEC1(localSigningKey)
        self.peerSigningPublic = pinnedPeerSigningSEC1
        guard localSigningPublic != pinnedPeerSigningSEC1 else { throw RatchetError.invalidInput }
    }

    func begin() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard ephemeral == nil else { throw RatchetError.operationFailed }
        let created = try SereinCoreBridge.CallEphemeralKeys.create()
        ephemeral = created; localLayer1 = created.layer1Public; localLayer2 = created.layer2Public
        var shares = created.layer1Public + created.layer2Public
        if localVideoCapabilities != 0 { shares.append(localVideoCapabilities) }
        defer { shares.resetBytes(in: 0..<shares.count) }
        let body = try SereinCoreBridge.encodeCallSetupBody(kind: 1, phase: 1, payload: shares)
        return try signControl(kind: 1, body: body)
    }

    /// Call only with a control returned by `SereinCallControlConsumer`.
    func accept(_ control: SereinVerifiedCallSetupControl) throws -> Result {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard control.callID == callID, control.membershipEpoch == envelopeMembershipEpoch,
              control.senderDeviceID == peerDeviceID, control.recipientDeviceID == localDeviceID else {
            throw RatchetError.operationFailed
        }
        if control.kind == 1 && control.phase == 1 {
            guard peerLayer1 == nil, control.payload.count == 64 || control.payload.count == 65 else { throw RatchetError.operationFailed }
            peerLayer1 = control.payload.subdata(in: 0..<32); peerLayer2 = control.payload.subdata(in: 32..<64)
            let peerCapabilities = control.payload.count == 65 ? control.payload[64] : 0
            peerVideoCapabilities = peerCapabilities
            let negotiated = SereinCoreBridge.callMediaProfiles(localPlatform: localPlatform, peerPlatform: peerPlatform,
                localVideoCapabilities: localVideoCapabilities, peerVideoCapabilities: peerCapabilities)
            // A video offer has no video session when the signed masks have no
            // intersection. Audio-only keeps its legacy profile value.
            mediaProfile = negotiated
            videoProfile = SereinCoreBridge.callMediaVideoProfile(negotiated)
            try ensureTranscript()
            var outbound: Data?
            if !signatureSent {
                var canonical = try transcript!.canonicalBytes()
                defer { canonical.resetBytes(in: 0..<canonical.count) }
                localSignature = try SereinDeviceCrypto.signCallHandshakeTranscript(localSigningKey, canonicalTranscript: canonical)
                let hash = Data(SHA256.hash(data: canonical))
                var payload = hash + localSignature!
                defer { payload.resetBytes(in: 0..<payload.count) }
                let body = try SereinCoreBridge.encodeCallSetupBody(kind: 1, phase: 2, payload: payload)
                outbound = try signControl(kind: 1, body: body)
                signatureSent = true
            }
            return Result(outboundControl: outbound, mediaReady: false)
        }
        if control.kind == 1 && control.phase == 2 {
            guard ephemeral != nil, peerLayer1 != nil, (40...104).contains(control.payload.count) else { throw RatchetError.operationFailed }
            try ensureTranscript()
            var canonical = try transcript!.canonicalBytes()
            let expectedHash = Data(SHA256.hash(data: canonical)); canonical.resetBytes(in: 0..<canonical.count)
            guard expectedHash == Data(control.payload.prefix(32)) else { throw RatchetError.operationFailed }
            guard peerSignature == nil, let localSignature else { throw RatchetError.operationFailed }
            peerSignature = control.payload.subdata(in: 32..<control.payload.count)
            let initiatorKey = initiator ? localSigningPublic : peerSigningPublic
            let initiatorSig = initiator ? localSignature : peerSignature!
            let responderKey = initiator ? peerSigningPublic : localSigningPublic
            let responderSig = initiator ? peerSignature! : localSignature
            established = try ephemeral!.establish(transcript: transcript!, role: initiator ? 0 : 1,
                localDeviceID: Self.uuidBytes(localDeviceID), initiatorSigningPublicSEC1: initiatorKey,
                initiatorSignatureDER: initiatorSig, responderSigningPublicSEC1: responderKey,
                responderSignatureDER: responderSig)
            var confirmation = try established!.makeKeyConfirmation()
            defer { confirmation.resetBytes(in: 0..<confirmation.count) }
            let body = try SereinCoreBridge.encodeCallSetupBody(kind: 2, phase: 1, payload: confirmation)
            let outbound = try signControl(kind: 2, body: body)
            confirmationSent = true
            return Result(outboundControl: outbound, mediaReady: false)
        }
        if control.kind == 2 && control.phase == 1 {
            guard let established, confirmationSent, control.payload.count == 64 else { throw RatchetError.operationFailed }
            guard try established.verifyPeerKeyConfirmation(control.payload) else { throw RatchetError.operationFailed }
            if roomCommitment == nil {
                try createMediaSessions(established)
            }
            mediaReady = true
            return Result(outboundControl: nil, mediaReady: true)
        }
        throw RatchetError.invalidInput
    }

    var establishedHandshake: SereinCoreBridge.EstablishedCallHandshake? {
        lock.lock(); defer { lock.unlock() }
        guard !closed, mediaReady else { return nil }
        return established
    }

    func mediaSession(direction: UInt8, mediaKind: UInt8) throws -> SereinCoreBridge.CallMediaSession {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard mediaReady, let session = sessions["\(direction)/\(mediaKind)"] else { throw RatchetError.unavailable }
        return session
    }

    private func ensureTranscript() throws {
        guard transcript == nil else { return }
        guard let localLayer1, let localLayer2, let peerLayer1, let peerLayer2 else { throw RatchetError.unavailable }
        let initiatorID = Self.uuidBytes(initiator ? localDeviceID : peerDeviceID)
        let responderID = Self.uuidBytes(initiator ? peerDeviceID : localDeviceID)
        transcript = try SereinCoreBridge.CallHandshakeTranscript(callID: Self.uuidBytes(callID),
            membershipEpoch: membershipEpoch, relayNonce: relayNonce, mediaProfile: mediaProfile,
            cipherSuite: cipherSuite,
            initiatorDeviceID: initiatorID, initiatorLayer1Public: initiator ? localLayer1 : peerLayer1,
            initiatorLayer2Public: initiator ? localLayer2 : peerLayer2,
            initiatorSigningPublicSEC1: initiator ? localSigningPublic : peerSigningPublic,
            responderDeviceID: responderID, responderLayer1Public: initiator ? peerLayer1 : localLayer1,
            responderLayer2Public: initiator ? peerLayer2 : localLayer2,
            responderSigningPublicSEC1: initiator ? peerSigningPublic : localSigningPublic,
            roomCommitment: roomCommitment)
    }

    private func signControl(kind: UInt8, body: Data) throws -> Data {
        var nonce = Data(count: 32)
        let randomStatus = nonce.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard randomStatus == errSecSuccess else { nonce.resetBytes(in: 0..<nonce.count); throw RatchetError.unavailable }
        defer { nonce.resetBytes(in: 0..<nonce.count) }
        var signingBytes = try SereinCoreBridge.callControlSigningBytes(kind: kind,
            callID: Self.uuidBytes(callID), membershipEpoch: envelopeMembershipEpoch,
            senderDeviceID: Self.uuidBytes(localDeviceID), recipientDeviceID: Self.uuidBytes(peerDeviceID),
            nonce: nonce, body: body)
        defer { signingBytes.resetBytes(in: 0..<signingBytes.count) }
        var signature = try SereinDeviceCrypto.signCallHandshakeTranscript(localSigningKey, canonicalTranscript: signingBytes)
        defer { signature.resetBytes(in: 0..<signature.count) }
        return try SereinCoreBridge.encodeSignedCallControl(kind: kind, callID: Self.uuidBytes(callID),
            membershipEpoch: envelopeMembershipEpoch, senderDeviceID: Self.uuidBytes(localDeviceID),
            recipientDeviceID: Self.uuidBytes(peerDeviceID), nonce: nonce, body: body, signatureDER: signature)
    }

    private func createMediaSessions(_ handshake: SereinCoreBridge.EstablishedCallHandshake) throws {
        let kinds: [UInt8] = videoProfile == 0 ? [1] : [1, 2]
        let initiatorID = Self.uuidBytes(initiator ? localDeviceID : peerDeviceID)
        let responderID = Self.uuidBytes(initiator ? peerDeviceID : localDeviceID)
        do {
            for direction in UInt8(0)...UInt8(1) {
                for kind in kinds {
                    let sender = direction == 0 ? initiatorID : responderID
                    let recipient = direction == 0 ? responderID : initiatorID
                    sessions["\(direction)/\(kind)"] = try handshake.createMediaSession(
                        senderDeviceID: sender, recipientDeviceID: recipient,
                        direction: direction, mediaKind: kind)
                }
            }
        } catch {
            for session in sessions.values { session.close() }
            sessions.removeAll()
            throw error
        }
    }

    private func requireOpen() throws { if closed { throw RatchetError.unavailable } }
    func close() {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }
        closed = true; mediaReady = false
        for session in sessions.values { session.close() }
        sessions.removeAll()
        established?.close(); transcript?.close(); ephemeral?.close()
        established = nil; transcript = nil; ephemeral = nil
        if var value = peerLayer1 { value.resetBytes(in: 0..<value.count); peerLayer1 = nil }
        if var value = peerLayer2 { value.resetBytes(in: 0..<value.count); peerLayer2 = nil }
        if var value = localSignature { value.resetBytes(in: 0..<value.count); localSignature = nil }
        if var value = peerSignature { value.resetBytes(in: 0..<value.count); peerSignature = nil }
        if var value = roomCommitment { value.resetBytes(in: 0..<value.count); roomCommitment = nil }
    }

    deinit { close() }

    private static func uuidBytes(_ value: UUID) -> Data {
        var tuple = value.uuid
        return withUnsafeBytes(of: &tuple) { Data($0) }
    }
}
