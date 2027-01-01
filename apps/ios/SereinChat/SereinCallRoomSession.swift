import CryptoKit
import Foundation
import Security

/// Volatile sender-key group room session for iOS.
///
/// Mirrors `frontend/web/call-room-session.js` and Android's `SereinCallRoomSession.java`.
/// Outer `SignedCallControl` envelopes for `rekey_share` (kind 3) and pairwise
/// `for_room` handshakes (kinds 1/2) carry `predecessorEpoch` (the active hub epoch);
/// inner `CallHandshakeTranscript::for_room(commitment)` binds `targetEpoch` (`E + 1`).
/// Sender keys live exclusively inside the Rust `RoomMediaRuntime` handle and are
/// never persisted, logged, or exposed to the hub.
final class SereinCallRoomSession {
    struct MemberPin {
        let accountID: UUID
        let deviceID: UUID
        let signingPublicSEC1: Data
        let signingFingerprint: Data
    }

    struct CommitInfo {
        let epoch: UInt64
        let commitment: Data
        let audioProfile: UInt16
        let videoProfile: UInt16
        let roster: [SereinCoreBridge.RoomMemberPin]
        let routes: [SereinCoreBridge.RoomRoute]
    }

    struct StagedEpoch {
        let predecessorEpoch: UInt64
        let predecessorCommitment: Data
        let targetEpoch: UInt64
        let targetCommitment: Data
        let audioProfile: UInt16
        let videoProfile: UInt16
        let roster: [SereinCoreBridge.RoomMemberPin]
        let routes: [SereinCoreBridge.RoomRoute]
        let pinsByDevice: [String: MemberPin]
        let leaderDeviceID: UUID
        var pairs: [String: SereinCallHandshakeCoordinator] = [:]
        var establishedPairs: [String: SereinCoreBridge.EstablishedCallHandshake] = [:]
        var wrappedSent: Set<String> = []
        var installedFrom: Set<String> = []
        var pendingPairControls: [String: [SereinVerifiedCallSetupControl]] = [:]
        var pendingEnvelopes: [String: Data] = [:]
        var readySent = false
        var proofs: [String: Data] = [:]
        var pendingCommit: (predecessorEpoch: UInt64, predecessorCommitment: Data, targetEpoch: UInt64, targetCommitment: Data)?
    }

    typealias PinResolver = (UUID, UUID) throws -> SereinPinnedCallDevice?
    typealias CommitCallback = (CommitInfo) -> Void
    typealias StatusCallback = (String) -> Void
    typealias FailureCallback = (String) -> Void

    private static let maxPendingPerPeer = 8
    private static let maxReassemblers = 16

    private let callID: UUID
    private let localUserID: UUID
    private let localDeviceID: UUID
    private let relayNonce: Data
    private let localSigningKey: P256.Signing.PrivateKey
    private let resolvePin: PinResolver
    private let onCommit: CommitCallback
    private let onStatus: StatusCallback
    private let onFailure: FailureCallback
    private let lock = NSRecursiveLock()

    private var runtime: SereinCoreBridge.RoomMediaRuntime?
    let cipherSuite: UInt16
    private var activeEpoch: UInt64
    private var activeCommitment: Data
    private var activeAudioProfile: UInt16 = 2
    private var activeVideoProfile: UInt16 = 0
    private var activeRoster: [SereinCoreBridge.RoomMemberPin] = []
    private var activeRoutes: [SereinCoreBridge.RoomRoute] = []
    private var staged: StagedEpoch?
    private var pendingEarlyEnvelopes: [String: (envelopeEpoch: UInt64, targetEpoch: UInt64, commitment: Data, sealed: Data)] = [:]
    private var pendingEarlyPairControls: [String: [SereinVerifiedCallSetupControl]] = [:]
    private var pendingEarlyReady: [String: SereinVerifiedCallSetupControl] = [:]
    private var pendingEarlyCommit: SereinVerifiedCallSetupControl?
    private var reassemblers: [String: SereinCoreBridge.RoomPacketReassembler] = [:]
    private var closed = false

    init(callID: UUID, localUserID: UUID, localDeviceID: UUID, relayNonce: Data,
         localSigningKey: P256.Signing.PrivateKey,
         initialEpoch: UInt64, initialRoster: [MemberPin],
         resolvePin: @escaping PinResolver,
         onCommit: @escaping CommitCallback,
         onStatus: @escaping StatusCallback,
         onFailure: @escaping FailureCallback) throws {
        guard initialEpoch > 0, relayNonce.count == 32,
              relayNonce.contains(where: { $0 != 0 }),
              initialRoster.count >= 2 else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        self.callID = callID
        self.localUserID = localUserID
        self.localDeviceID = localDeviceID
        self.relayNonce = relayNonce
        self.localSigningKey = localSigningKey
        self.resolvePin = resolvePin
        self.onCommit = onCommit
        self.onStatus = onStatus
        self.onFailure = onFailure
        self.activeEpoch = initialEpoch
        let callBytes = Self.uuidBytes(callID)
        let localBytes = Self.uuidBytes(localDeviceID)
        let rosterBlock = Self.encodeRosterBlock(initialRoster)
        let bootstrap = try SereinCoreBridge.roomBootstrapCommitment(
            callID: callBytes, epoch: initialEpoch, rosterBlock: rosterBlock)
        self.activeCommitment = bootstrap
        let suite = SereinCoreBridge.callSuiteV2AES256GCMChaCha20Poly1305
        self.cipherSuite = suite
        self.runtime = try SereinCoreBridge.RoomMediaRuntime(
            callID: callBytes, localDeviceID: localBytes, epoch: initialEpoch, commitment: bootstrap,
            cipherSuite: suite)
    }

    var currentEpoch: UInt64 { lock.lock(); defer { lock.unlock() }; return activeEpoch }
    var audioProfile: UInt16 { lock.lock(); defer { lock.unlock() }; return activeAudioProfile }
    var videoProfile: UInt16 { lock.lock(); defer { lock.unlock() }; return activeVideoProfile }
    var isStaging: Bool { lock.lock(); defer { lock.unlock() }; return staged != nil }

    func hasActiveRoute(senderDeviceID: UUID, mediaKind: UInt8) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return activeRoutes.contains { $0.senderDeviceID == senderDeviceID && $0.mediaKind == mediaKind }
    }

    /// Leader creates and broadcasts a canonical room candidate for `tip.epoch + 1`.
    func proposeCandidate(members: [MemberPin], audioProfile: UInt16, videoProfile: UInt16,
                          control: SereinCallSessionControl) throws {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard let runtime else { throw SereinCoreBridge.RatchetError.unavailable }
        guard staged == nil, members.count >= 2, members.count <= 8,
              (audioProfile == 1 || audioProfile == 2), (videoProfile == 0 || videoProfile == 2) else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let tip = try runtime.tip()
        let sorted = members.sorted { $0.deviceID.uuidString.lowercased() < $1.deviceID.uuidString.lowercased() }
        guard let leader = sorted.first, leader.deviceID == localDeviceID else { return }
        let rosterBlock = Self.encodeRosterBlock(sorted)
        let routeBlock = Self.encodeRouteBlock(members: sorted, audioProfile: audioProfile, videoProfile: videoProfile)
        var candidateBody = try SereinCoreBridge.encodeRoomCandidate(
            predecessorEpoch: tip.epoch, predecessorCommitment: tip.commitment,
            targetEpoch: tip.epoch + 1, rosterBlock: rosterBlock, routeBlock: routeBlock)
        defer { candidateBody.resetBytes(in: 0..<candidateBody.count) }
        for member in sorted where member.deviceID != localDeviceID {
            try control.sendRoomControl(callID: callID, membershipEpoch: tip.epoch,
                                        recipientDeviceID: member.deviceID, body: candidateBody)
        }
        // Stage locally using the exact canonical body sent to the roster.
        try stageCandidateLocked(candidateBody: candidateBody, control: control)
        onStatus("Staged group room epoch \(tip.epoch + 1); running pairwise room handshakes…")
    }

    /// Handles a verified `rekey_share` control (kind 3, phases 1..4).
    func acceptRoomControl(_ verified: SereinVerifiedCallSetupControl,
                           control: SereinCallSessionControl) throws {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard verified.callID == callID, verified.kind == 3,
              verified.recipientDeviceID == localDeviceID else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let phase = SereinCoreBridge.roomControlPhase(verified.payload)
        switch phase {
        case 1:
            guard verified.membershipEpoch == activeEpoch else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            try stageCandidateLocked(candidateBody: verified.payload, control: control)
        case 2:
            let decoded = try SereinCoreBridge.decodeRoomKeyEnvelope(verified.payload)
            guard decoded.senderDeviceID == verified.senderDeviceID,
                  verified.payload.count == 58 + 177 else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            let sealed = verified.payload.subdata(in: 58..<(58 + 177))
            guard let stage = staged else {
                let peerKey = verified.senderDeviceID.uuidString.lowercased()
                if pendingEarlyEnvelopes.count < 8 || pendingEarlyEnvelopes[peerKey] != nil {
                    pendingEarlyEnvelopes[peerKey] = (
                        envelopeEpoch: verified.membershipEpoch,
                        targetEpoch: decoded.targetEpoch,
                        commitment: decoded.commitment,
                        sealed: sealed)
                }
                return
            }
            guard verified.membershipEpoch == stage.predecessorEpoch,
                  decoded.targetEpoch == stage.targetEpoch,
                  decoded.commitment == stage.targetCommitment else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            try acceptEnvelopeLocked(senderDeviceID: verified.senderDeviceID, sealedEnvelope: sealed, control: control)
        case 3:
            let key = verified.senderDeviceID.uuidString.lowercased()
            guard staged != nil else {
                pendingEarlyReady[key] = verified
                return
            }
            try acceptReadyLocked(verified, control: control)
        case 4:
            guard staged != nil else {
                pendingEarlyCommit = verified
                return
            }
            try acceptCommitLocked(verified)
        default:
            throw SereinCoreBridge.RatchetError.invalidInput
        }
    }

    /// Handles a verified pairwise `for_room` setup control (kind 1 or 2) when staging.
    func acceptPairControl(_ verified: SereinVerifiedCallSetupControl,
                           control: SereinCallSessionControl) throws {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard verified.callID == callID, verified.recipientDeviceID == localDeviceID else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let peerKey = verified.senderDeviceID.uuidString.lowercased()
        guard var stage = staged else {
            var queue = pendingEarlyPairControls[peerKey] ?? []
            guard queue.count < Self.maxPendingPerPeer else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            queue.append(verified)
            pendingEarlyPairControls[peerKey] = queue
            return
        }
        guard verified.membershipEpoch == stage.predecessorEpoch else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        guard let pair = stage.pairs[peerKey] else {
            var queue = stage.pendingPairControls[peerKey] ?? []
            guard queue.count < Self.maxPendingPerPeer else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            queue.append(verified)
            stage.pendingPairControls[peerKey] = queue
            staged = stage
            return
        }
        try drivePairLocked(peerKey: peerKey, peerDeviceID: verified.senderDeviceID,
                            pair: pair, control: verified, sessionControl: control)
    }

    /// Abort any pending staged epoch without touching the active committed room.
    @discardableResult
    func abortStage() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let stage = staged else { return false }
        let aborted = (try? runtime?.abort(epoch: stage.targetEpoch, commitment: stage.targetCommitment)) ?? false
        closeStageLocked(stage)
        staged = nil
        pendingEarlyReady.removeAll()
        pendingEarlyCommit = nil
        for var entry in pendingEarlyEnvelopes.values {
            entry.sealed.resetBytes(in: 0..<entry.sealed.count)
            entry.commitment.resetBytes(in: 0..<entry.commitment.count)
        }
        pendingEarlyEnvelopes.removeAll()
        pendingEarlyPairControls.removeAll()
        return aborted
    }

    /// Seal, externally sign, and packetize one room frame into `SRGM` relay objects.
    func sealAndFrame(mediaKind: UInt8, codecProfile: UInt16, plaintext: Data,
                      firstObjectID: UInt64) throws -> [SereinCoreBridge.CallMediaObject] {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard let runtime else { throw SereinCoreBridge.RatchetError.unavailable }
        var (sealed, signing) = try runtime.sealForSignature(
            mediaKind: mediaKind, codecProfile: codecProfile, frame: plaintext)
        defer {
            sealed.resetBytes(in: 0..<sealed.count)
            signing.resetBytes(in: 0..<signing.count)
        }
        var sigDER = try SereinDeviceCrypto.signCallHandshakeTranscript(localSigningKey, canonicalTranscript: signing)
        defer { sigDER.resetBytes(in: 0..<sigDER.count) }
        var signedFrame = try runtime.attachSignature(sealedFrame: sealed, signatureDER: sigDER)
        defer { signedFrame.resetBytes(in: 0..<signedFrame.count) }
        return try SereinCoreBridge.frameRoomMediaObjects(
            signedFrame, firstObjectID: firstObjectID, callID: callID,
            epoch: activeEpoch, senderID: localDeviceID,
            mediaKind: mediaKind, codecProfile: codecProfile)
    }

    /// Validate an `SRGM` room object, reassemble `SRGP` fragments, verify sender
    /// signature and decrypt both sender-key layers inside Rust.
    func receiveObject(senderDeviceID: UUID, objectID: UInt64, mediaKind: UInt8,
                       codecProfile: UInt16, payload: Data) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        try requireOpen()
        guard let runtime else { throw SereinCoreBridge.RatchetError.unavailable }
        var fragment = try SereinCoreBridge.extractRoomMediaObject(
            payload, callID: callID, epoch: activeEpoch, senderID: senderDeviceID,
            mediaKind: mediaKind, codecProfile: codecProfile)
        defer { fragment.resetBytes(in: 0..<fragment.count) }
        let key = "\(senderDeviceID.uuidString.lowercased())/\(mediaKind)/\(codecProfile)"
        let reassembler: SereinCoreBridge.RoomPacketReassembler
        if let existing = reassemblers[key] {
            reassembler = existing
        } else {
            guard reassemblers.count < Self.maxReassemblers else {
                throw SereinCoreBridge.RatchetError.unavailable
            }
            let created = try SereinCoreBridge.RoomPacketReassembler()
            reassemblers[key] = created
            reassembler = created
        }
        guard var complete = try reassembler.push(
            SereinCoreBridge.CallMediaObject(objectID: objectID, payload: fragment)) else {
            return nil
        }
        defer { complete.resetBytes(in: 0..<complete.count) }
        return try runtime.open(
            mediaKind: mediaKind, codecProfile: codecProfile,
            senderDeviceID: Self.uuidBytes(senderDeviceID), frame: complete)
    }

    func close() {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        if let stage = staged { closeStageLocked(stage); staged = nil }
        for r in reassemblers.values { r.close() }
        reassemblers.removeAll()
        pendingEarlyReady.removeAll()
        pendingEarlyCommit = nil
        for var entry in pendingEarlyEnvelopes.values {
            entry.sealed.resetBytes(in: 0..<entry.sealed.count)
            entry.commitment.resetBytes(in: 0..<entry.commitment.count)
        }
        pendingEarlyEnvelopes.removeAll()
        pendingEarlyPairControls.removeAll()
        activeCommitment.resetBytes(in: 0..<activeCommitment.count)
        runtime?.close()
        runtime = nil
    }

    deinit { close() }

    // MARK: - Staging internals

    private func stageCandidateLocked(candidateBody: Data, control: SereinCallSessionControl) throws {
        guard let runtime else { throw SereinCoreBridge.RatchetError.unavailable }
        guard staged == nil else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let tip = try runtime.tip()
        let candidate = try SereinCoreBridge.decodeRoomCandidate(candidateBody)
        guard candidate.predecessorEpoch == tip.epoch,
              candidate.predecessorCommitment == tip.commitment,
              candidate.targetEpoch == tip.epoch + 1,
              candidate.roster.count >= 2, candidate.roster.count <= 8 else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        guard candidate.roster.contains(where: { $0.accountID == localUserID && $0.deviceID == localDeviceID }) else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        var pinsByDevice: [String: MemberPin] = [:]
        var pinBlock = Data([UInt8(candidate.roster.count)])
        for entry in candidate.roster {
            let sec1: Data
            let fingerprint: Data
            if entry.deviceID == localDeviceID {
                sec1 = SereinDeviceCrypto.signingPublicSEC1(localSigningKey)
                fingerprint = Data(SHA256.hash(data: sec1))
            } else {
                guard let pinned = try resolvePin(entry.accountID, entry.deviceID),
                      pinned.isPinned, pinned.signingPublicSEC1.count == 65,
                      pinned.signingFingerprint.count == 32 else {
                    throw SereinCoreBridge.RatchetError.operationFailed
                }
                sec1 = pinned.signingPublicSEC1
                fingerprint = pinned.signingFingerprint
            }
            guard fingerprint == entry.signingFingerprint else {
                throw SereinCoreBridge.RatchetError.operationFailed
            }
            pinsByDevice[entry.deviceID.uuidString.lowercased()] = MemberPin(
                accountID: entry.accountID, deviceID: entry.deviceID,
                signingPublicSEC1: sec1, signingFingerprint: fingerprint)
            pinBlock.append(Self.uuidBytes(entry.deviceID))
            pinBlock.append(sec1)
        }

        let audioProf = candidate.routes.first(where: { $0.mediaKind == 1 })?.codecProfile ?? 2
        let videoProf = candidate.routes.first(where: { $0.mediaKind == 2 })?.codecProfile ?? 0
        guard audioProf == 1 || audioProf == 2 else { throw SereinCoreBridge.RatchetError.invalidInput }

        var layer1 = Data(count: 32), layer2 = Data(count: 32)
        guard layer1.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess,
              layer2.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
            layer1.resetBytes(in: 0..<layer1.count); layer2.resetBytes(in: 0..<layer2.count)
            throw SereinCoreBridge.RatchetError.unavailable
        }
        defer { layer1.resetBytes(in: 0..<layer1.count); layer2.resetBytes(in: 0..<layer2.count) }
        let stagedTip = try runtime.stage(candidateBody: candidateBody, pins: pinBlock,
                                          localLayer1: layer1, localLayer2: layer2)
        let sortedRoster = candidate.roster.sorted { $0.deviceID.uuidString.lowercased() < $1.deviceID.uuidString.lowercased() }
        let leader = sortedRoster[0].deviceID
        var stage = StagedEpoch(
            predecessorEpoch: tip.epoch, predecessorCommitment: tip.commitment,
            targetEpoch: stagedTip.epoch, targetCommitment: stagedTip.commitment,
            audioProfile: audioProf, videoProfile: videoProf,
            roster: sortedRoster, routes: candidate.routes,
            pinsByDevice: pinsByDevice, leaderDeviceID: leader)

        let localHex = localDeviceID.uuidString.lowercased()
        for member in sortedRoster where member.deviceID != localDeviceID {
            let peerHex = member.deviceID.uuidString.lowercased()
            guard let pin = pinsByDevice[peerHex] else { throw SereinCoreBridge.RatchetError.operationFailed }
            let pair = try SereinCallHandshakeCoordinator(
                callID: callID, localDeviceID: localDeviceID, peerDeviceID: member.deviceID,
                membershipEpoch: stagedTip.epoch, mediaMode: 1, mediaProfile: audioProf,
                cipherSuite: cipherSuite,
                initiator: localHex < peerHex, relayNonce: relayNonce,
                localSigningKey: localSigningKey, pinnedPeerSigningSEC1: pin.signingPublicSEC1,
                envelopeMembershipEpoch: tip.epoch, roomCommitment: stagedTip.commitment)
            stage.pairs[peerHex] = pair
        }
        staged = stage

        for member in sortedRoster where member.deviceID != localDeviceID {
            let peerHex = member.deviceID.uuidString.lowercased()
            guard let pair = staged?.pairs[peerHex] else { continue }
            var wire = try pair.begin()
            defer { wire.resetBytes(in: 0..<wire.count) }
            try control.sendSetupControl(wire)
        }

        // Drain any early buffered pairwise/envelope/ready/commit controls for this epoch.
        let envelopeKeys = Array(pendingEarlyEnvelopes.keys)
        for key in envelopeKeys {
            if var early = pendingEarlyEnvelopes.removeValue(forKey: key) {
                if var currentStage = staged,
                   currentStage.pairs[key] != nil,
                   early.envelopeEpoch == currentStage.predecessorEpoch,
                   early.targetEpoch == currentStage.targetEpoch,
                   early.commitment == currentStage.targetCommitment {
                    currentStage.pendingEnvelopes[key] = early.sealed
                    staged = currentStage
                } else {
                    early.sealed.resetBytes(in: 0..<early.sealed.count)
                    early.commitment.resetBytes(in: 0..<early.commitment.count)
                }
            }
        }
        let pairKeys = Array(pendingEarlyPairControls.keys)
        for key in pairKeys {
            if let earlyControls = pendingEarlyPairControls.removeValue(forKey: key) {
                for item in earlyControls {
                    try? acceptPairControl(item, control: control)
                }
            }
        }
        let readyKeys = Array(pendingEarlyReady.keys)
        for key in readyKeys {
            if let early = pendingEarlyReady.removeValue(forKey: key) {
                try? acceptReadyLocked(early, control: control)
            }
        }
        if let earlyCommit = pendingEarlyCommit {
            pendingEarlyCommit = nil
            try? acceptCommitLocked(earlyCommit)
        }
    }

    private func drivePairLocked(peerKey: String, peerDeviceID: UUID,
                                 pair: SereinCallHandshakeCoordinator,
                                 control verified: SereinVerifiedCallSetupControl,
                                 sessionControl: SereinCallSessionControl) throws {
        let result = try pair.accept(verified)
        if var outbound = result.outboundControl {
            defer { outbound.resetBytes(in: 0..<outbound.count) }
            try sessionControl.sendSetupControl(outbound)
        }
        guard result.mediaReady, let established = pair.establishedHandshake,
              var stage = staged, let runtime else { return }
        stage.establishedPairs[peerKey] = established
        if !stage.wrappedSent.contains(peerKey) {
            var n1 = Data(count: 12), n2 = Data(count: 12)
            guard n1.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 12, $0.baseAddress!) }) == errSecSuccess,
                  n2.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 12, $0.baseAddress!) }) == errSecSuccess else {
                n1.resetBytes(in: 0..<n1.count); n2.resetBytes(in: 0..<n2.count)
                throw SereinCoreBridge.RatchetError.unavailable
            }
            defer { n1.resetBytes(in: 0..<n1.count); n2.resetBytes(in: 0..<n2.count) }
            var sealed = try runtime.wrapFor(peerDeviceID: Self.uuidBytes(peerDeviceID),
                                             pair: established, nonce1: n1, nonce2: n2)
            defer { sealed.resetBytes(in: 0..<sealed.count) }
            var envelope = try SereinCoreBridge.encodeRoomKeyEnvelope(
                targetEpoch: stage.targetEpoch, commitment: stage.targetCommitment,
                senderDeviceID: Self.uuidBytes(localDeviceID), sealedEnvelope: sealed)
            defer { envelope.resetBytes(in: 0..<envelope.count) }
            try sessionControl.sendRoomControl(callID: callID, membershipEpoch: stage.predecessorEpoch,
                                               recipientDeviceID: peerDeviceID, body: envelope)
            stage.wrappedSent.insert(peerKey)
        }
        staged = stage
        if var buffered = staged?.pendingEnvelopes.removeValue(forKey: peerKey) {
            defer { buffered.resetBytes(in: 0..<buffered.count) }
            try acceptEnvelopeLocked(senderDeviceID: peerDeviceID, sealedEnvelope: buffered, control: sessionControl)
        }
        try maybeSendReadyLocked(control: sessionControl)
    }

    private func acceptEnvelopeLocked(senderDeviceID: UUID, sealedEnvelope: Data,
                                      control: SereinCallSessionControl) throws {
        guard var stage = staged, let runtime else { return }
        let peerKey = senderDeviceID.uuidString.lowercased()
        guard let established = stage.establishedPairs[peerKey] else {
            stage.pendingEnvelopes[peerKey] = sealedEnvelope
            staged = stage
            return
        }
        guard !stage.installedFrom.contains(peerKey) else { return }
        try runtime.installFrom(peerDeviceID: Self.uuidBytes(senderDeviceID),
                                pair: established, envelope: sealedEnvelope)
        stage.installedFrom.insert(peerKey)
        staged = stage
        try maybeSendReadyLocked(control: control)
    }

    private func maybeSendReadyLocked(control: SereinCallSessionControl) throws {
        guard var stage = staged, !stage.readySent, let runtime else { return }
        let expectedPeers = stage.roster.count - 1
        guard stage.wrappedSent.count == expectedPeers,
              stage.installedFrom.count == expectedPeers else { return }
        var signingBytes = try runtime.readySigningBytes()
        defer { signingBytes.resetBytes(in: 0..<signingBytes.count) }
        var der = try SereinDeviceCrypto.signCallHandshakeTranscript(localSigningKey, canonicalTranscript: signingBytes)
        defer { der.resetBytes(in: 0..<der.count) }
        let fixed = try SereinCoreBridge.roomP256FixedSignature(der)
        let localHex = localDeviceID.uuidString.lowercased()
        stage.proofs[localHex] = fixed
        stage.readySent = true
        staged = stage
        let readyBody = try SereinCoreBridge.encodeRoomReady(
            targetEpoch: stage.targetEpoch, commitment: stage.targetCommitment, signatureFixed: fixed)
        for member in stage.roster where member.deviceID != localDeviceID {
            try control.sendRoomControl(callID: callID, membershipEpoch: stage.predecessorEpoch,
                                        recipientDeviceID: member.deviceID, body: readyBody)
        }
        try maybeCommitLocked(control: control)
    }

    private func acceptReadyLocked(_ verified: SereinVerifiedCallSetupControl,
                                   control: SereinCallSessionControl) throws {
        guard var stage = staged else { return }
        guard verified.membershipEpoch == stage.predecessorEpoch else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let decoded = try SereinCoreBridge.decodeRoomReady(verified.payload)
        guard decoded.targetEpoch == stage.targetEpoch,
              decoded.commitment == stage.targetCommitment else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let peerHex = verified.senderDeviceID.uuidString.lowercased()
        guard stage.pinsByDevice[peerHex] != nil else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        stage.proofs[peerHex] = decoded.signatureFixed
        staged = stage
        try maybeCommitLocked(control: control)
    }

    private func maybeCommitLocked(control: SereinCallSessionControl) throws {
        guard let stage = staged else { return }
        guard stage.proofs.count == stage.roster.count else { return }
        if stage.leaderDeviceID == localDeviceID {
            let commitBody = try SereinCoreBridge.encodeRoomCommit(
                predecessorEpoch: stage.predecessorEpoch,
                predecessorCommitment: stage.predecessorCommitment,
                targetEpoch: stage.targetEpoch,
                targetCommitment: stage.targetCommitment)
            for member in stage.roster where member.deviceID != localDeviceID {
                try control.sendRoomControl(callID: callID, membershipEpoch: stage.predecessorEpoch,
                                            recipientDeviceID: member.deviceID, body: commitBody)
            }
            try applyCommitLocked(stage)
        } else if let pending = stage.pendingCommit,
                  pending.predecessorEpoch == stage.predecessorEpoch,
                  pending.predecessorCommitment == stage.predecessorCommitment,
                  pending.targetEpoch == stage.targetEpoch,
                  pending.targetCommitment == stage.targetCommitment {
            try applyCommitLocked(stage)
        }
    }

    private func acceptCommitLocked(_ verified: SereinVerifiedCallSetupControl) throws {
        guard var stage = staged else { return }
        guard verified.membershipEpoch == stage.predecessorEpoch else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let decoded = try SereinCoreBridge.decodeRoomCommit(verified.payload)
        guard decoded.predecessorEpoch == stage.predecessorEpoch,
              decoded.predecessorCommitment == stage.predecessorCommitment,
              decoded.targetEpoch == stage.targetEpoch,
              decoded.targetCommitment == stage.targetCommitment else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        stage.pendingCommit = decoded
        staged = stage
        if stage.proofs.count == stage.roster.count {
            try applyCommitLocked(stage)
        }
    }

    private func applyCommitLocked(_ stage: StagedEpoch) throws {
        guard let runtime else { throw SereinCoreBridge.RatchetError.unavailable }
        let sorted = stage.roster.sorted { $0.deviceID.uuidString.lowercased() < $1.deviceID.uuidString.lowercased() }
        var proofsBlock = Data([UInt8(sorted.count)])
        for member in sorted {
            guard let sig = stage.proofs[member.deviceID.uuidString.lowercased()], sig.count == 64 else {
                throw SereinCoreBridge.RatchetError.operationFailed
            }
            proofsBlock.append(Self.uuidBytes(member.deviceID))
            proofsBlock.append(sig)
        }
        try runtime.commit(epoch: stage.targetEpoch, commitment: stage.targetCommitment, proofs: proofsBlock)
        closeStageLocked(stage)
        staged = nil
        for r in reassemblers.values { r.close() }
        reassemblers.removeAll()
        activeEpoch = stage.targetEpoch
        activeCommitment = stage.targetCommitment
        activeAudioProfile = stage.audioProfile
        activeVideoProfile = stage.videoProfile
        activeRoster = stage.roster
        activeRoutes = stage.routes
        onCommit(CommitInfo(
            epoch: activeEpoch, commitment: activeCommitment,
            audioProfile: activeAudioProfile, videoProfile: activeVideoProfile,
            roster: activeRoster, routes: activeRoutes))
    }

    private func closeStageLocked(_ stage: StagedEpoch) {
        for pair in stage.pairs.values { pair.close() }
        for var env in stage.pendingEnvelopes.values { env.resetBytes(in: 0..<env.count) }
    }

    private func requireOpen() throws {
        if closed { throw SereinCoreBridge.RatchetError.unavailable }
    }

    private static func encodeRosterBlock(_ members: [MemberPin]) -> Data {
        let sorted = members.sorted { $0.deviceID.uuidString.lowercased() < $1.deviceID.uuidString.lowercased() }
        var out = Data([UInt8(sorted.count)])
        for member in sorted {
            out.append(uuidBytes(member.accountID))
            out.append(uuidBytes(member.deviceID))
            out.append(member.signingFingerprint)
        }
        return out
    }

    private static func encodeRouteBlock(members: [MemberPin], audioProfile: UInt16, videoProfile: UInt16) -> Data {
        let sorted = members.sorted { $0.deviceID.uuidString.lowercased() < $1.deviceID.uuidString.lowercased() }
        let kinds: [(UInt8, UInt16)] = videoProfile == 2 ? [(1, audioProfile), (2, videoProfile)] : [(1, audioProfile)]
        var out = Data([UInt8(sorted.count * kinds.count)])
        for sender in sorted {
            let recipients = sorted.filter { $0.deviceID != sender.deviceID }
            for (kind, profile) in kinds {
                out.append(uuidBytes(sender.deviceID))
                out.append(kind)
                out.append(UInt8((profile >> 8) & 0xff))
                out.append(UInt8(profile & 0xff))
                out.append(UInt8(recipients.count))
                for recipient in recipients {
                    out.append(uuidBytes(recipient.deviceID))
                }
            }
        }
        return out
    }

    private static func uuidBytes(_ value: UUID) -> Data {
        var tuple = value.uuid
        return withUnsafeBytes(of: &tuple) { Data($0) }
    }
}
