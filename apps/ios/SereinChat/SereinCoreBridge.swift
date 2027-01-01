import CryptoKit
import Foundation
import Security
import SereinCore

private func withCallBytePointers<Result>(_ values: [Data], _ body: ([UnsafePointer<UInt8>]) throws -> Result) rethrows -> Result {
    func descend(_ index: Int, _ pointers: [UnsafePointer<UInt8>]) rethrows -> Result {
        guard index < values.count else { return try body(pointers) }
        return try values[index].withUnsafeBytes { raw in
            try descend(index + 1, pointers + [raw.bindMemory(to: UInt8.self).baseAddress!])
        }
    }
    return try descend(0, [])
}

/// Shared Rust-core API. Ratchet snapshots are sensitive; call media sessions are created only from confirmed endpoint handshake handles.
enum SereinCoreBridge {
    enum RatchetError: Error { case unavailable, invalidInput, operationFailed }

    static let version: String = {
        guard let bytes = serein_core_version() else { return "unavailable" }
        return String(cString: UnsafeRawPointer(bytes).assumingMemoryBound(to: CChar.self))
    }()

    /// Call only after URLSession/platform trust has authenticated the configured HTTPS origin.
    static func bootstrapServerIdentity(certificate: Data) throws -> Data {
        guard (160...232).contains(certificate.count) else { throw RatchetError.invalidInput }
        var pin = Data(count: 94)
        let status = certificate.withUnsafeBytes { certRaw in
            pin.withUnsafeMutableBytes { pinRaw in
                serein_server_identity_bootstrap(certRaw.bindMemory(to: UInt8.self).baseAddress!, certificate.count,
                    pinRaw.bindMemory(to: UInt8.self).baseAddress!, pin.count)
            }
        }
        guard status == 1 else { pin.resetBytes(in: 0..<pin.count); throw RatchetError.operationFailed }
        return pin
    }

    static func updateServerIdentity(certificate: Data, currentPin: Data) throws -> Data {
        guard (160...232).contains(certificate.count), currentPin.count == 94 else { throw RatchetError.invalidInput }
        var updatedPin = currentPin
        let pinLength = updatedPin.count
        let status = certificate.withUnsafeBytes { certRaw in
            updatedPin.withUnsafeMutableBytes { pinRaw in
                serein_server_identity_update(certRaw.bindMemory(to: UInt8.self).baseAddress!, certificate.count,
                    pinRaw.bindMemory(to: UInt8.self).baseAddress!, pinLength)
            }
        }
        guard status == 1 else { updatedPin.resetBytes(in: 0..<updatedPin.count); throw RatchetError.operationFailed }
        return updatedPin
    }

    static func verifyServerIdentityProof(certificate: Data, challenge: Data, signature: Data) throws -> Bool {
        guard (160...232).contains(certificate.count), (16...64).contains(challenge.count), (8...72).contains(signature.count) else { throw RatchetError.invalidInput }
        return withCallBytePointers([certificate, challenge, signature]) { pointers in
            serein_server_identity_verify_proof(pointers[0], certificate.count, pointers[1], challenge.count,
                pointers[2], signature.count) == 1
        }
    }

    struct Chains {
        let initiatorToResponder: Data
        let responderToInitiator: Data
    }

    static let callSuiteLegacyV1AES256GCMDual: UInt16 = 1
    static let callSuiteV2AES256GCMChaCha20Poly1305: UInt16 = 2

    static func callSuiteSupportedMask() -> UInt16 { serein_core_call_suite_supported_mask() }
    static func callSuiteKnownMask() -> UInt16 { serein_core_call_suite_known_mask() }
    static func isCallSuiteImplemented(_ suiteID: UInt16) -> Bool { serein_core_call_suite_is_implemented(suiteID) == 1 }
    static func callSuiteHasDistinctAlgorithms(_ suiteID: UInt16) -> Bool { serein_core_call_suite_distinct_algorithms(suiteID) == 1 }

    static func negotiateCallSuite(localMask: UInt16, peerMask: UInt16) throws -> UInt16 {
        let selected = serein_core_call_suite_negotiate(localMask, peerMask)
        guard selected > 0, selected <= Int32(UInt16.max) else { throw RatchetError.operationFailed }
        return UInt16(selected)
    }

    final class CallHandshakeTranscript {
        private var handle: OpaquePointer?
        private let lock = NSLock()
        let cipherSuite: UInt16

        init(callID: Data, membershipEpoch: UInt64, relayNonce: Data, mediaProfile: UInt16,
             cipherSuite: UInt16 = 2,
             initiatorDeviceID: Data, initiatorLayer1Public: Data, initiatorLayer2Public: Data,
             initiatorSigningPublicSEC1: Data, responderDeviceID: Data, responderLayer1Public: Data,
             responderLayer2Public: Data, responderSigningPublicSEC1: Data,
             roomCommitment: Data? = nil) throws {
            guard serein_core_call_suite_is_implemented(cipherSuite) == 1 else { throw RatchetError.invalidInput }
            guard callID.count == 16, membershipEpoch > 0, relayNonce.count == 32, mediaProfile > 0,
                  initiatorDeviceID.count == 16, responderDeviceID.count == 16,
                  initiatorLayer1Public.count == 32, initiatorLayer2Public.count == 32,
                  responderLayer1Public.count == 32, responderLayer2Public.count == 32,
                  initiatorSigningPublicSEC1.count == 65, responderSigningPublicSEC1.count == 65 else { throw RatchetError.invalidInput }
            self.cipherSuite = cipherSuite
            if let roomCommitment {
                guard roomCommitment.count == 32 else { throw RatchetError.invalidInput }
                handle = withCallBytePointers([callID, relayNonce, roomCommitment, initiatorDeviceID,
                    initiatorLayer1Public, initiatorLayer2Public, initiatorSigningPublicSEC1,
                    responderDeviceID, responderLayer1Public, responderLayer2Public,
                    responderSigningPublicSEC1]) { p in
                    serein_core_call_handshake_transcript_for_room_with_suite(p[0], membershipEpoch, p[1],
                        mediaProfile, cipherSuite, p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10])
                }
            } else {
                handle = withCallBytePointers([callID, relayNonce, initiatorDeviceID, initiatorLayer1Public,
                    initiatorLayer2Public, initiatorSigningPublicSEC1, responderDeviceID, responderLayer1Public,
                    responderLayer2Public, responderSigningPublicSEC1]) { p in
                    serein_core_call_handshake_transcript_new_with_suite(p[0], membershipEpoch, p[1], mediaProfile,
                        cipherSuite, p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9])
                }
            }
            guard handle != nil else { throw RatchetError.operationFailed }
        }

        func canonicalBytes() throws -> Data {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            let length = serein_core_call_handshake_transcript_len(handle)
            guard length >= 200, length <= 4096 else { throw RatchetError.operationFailed }
            var output = Data(count: length)
            let written = output.withUnsafeMutableBytes { raw in
                serein_core_call_handshake_transcript_copy(handle, raw.bindMemory(to: UInt8.self).baseAddress!, length)
            }
            guard written == length else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
            return output
        }

        fileprivate func withHandle<Result>(_ body: (OpaquePointer) throws -> Result) throws -> Result {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            return try body(handle)
        }

        func sharedCoreCipherSuite() throws -> UInt16 {
            try withHandle { serein_core_call_handshake_transcript_suite($0) }
        }

        func close() { lock.lock(); defer { lock.unlock() }; if let handle { serein_core_call_handshake_transcript_free(handle); self.handle = nil } }
        deinit { close() }
    }

    final class CallEphemeralKeys {
        private var handle: OpaquePointer?
        private let lock = NSLock()
        let layer1Public: Data
        let layer2Public: Data

        private init(handle: OpaquePointer, publicKeys: Data) {
            self.handle = handle; layer1Public = publicKeys.subdata(in: 0..<32); layer2Public = publicKeys.subdata(in: 32..<64)
        }

        static func create() throws -> CallEphemeralKeys {
            var layer1 = Data(count: 32), layer2 = Data(count: 32)
            defer { layer1.resetBytes(in: 0..<layer1.count); layer2.resetBytes(in: 0..<layer2.count) }
            let firstStatus = layer1.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
            let secondStatus = layer2.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
            guard firstStatus == errSecSuccess, secondStatus == errSecSuccess else { throw RatchetError.unavailable }
            let handle = withCallBytePointers([layer1, layer2]) { serein_core_call_handshake_ephemeral_new($0[0], $0[1]) }
            guard let handle else { throw RatchetError.operationFailed }
            var publicKeys = Data(count: 64)
            let status = publicKeys.withUnsafeMutableBytes { raw in
                let base = raw.bindMemory(to: UInt8.self).baseAddress!
                return serein_core_call_handshake_ephemeral_public(handle, base, base.advanced(by: 32))
            }
            guard status == 1 else { serein_core_call_handshake_ephemeral_free(handle); throw RatchetError.operationFailed }
            return CallEphemeralKeys(handle: handle, publicKeys: publicKeys)
        }

        func establish(transcript: CallHandshakeTranscript, role: UInt8, localDeviceID: Data,
                       initiatorSigningPublicSEC1: Data, initiatorSignatureDER: Data,
                       responderSigningPublicSEC1: Data, responderSignatureDER: Data) throws -> EstablishedCallHandshake {
            guard role <= 1, localDeviceID.count == 16, initiatorSigningPublicSEC1.count == 65,
                  responderSigningPublicSEC1.count == 65, (8...72).contains(initiatorSignatureDER.count),
                  (8...72).contains(responderSignatureDER.count) else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            guard let ephemeral = handle else { throw RatchetError.unavailable }
            let established = try transcript.withHandle { transcriptHandle in
                withCallBytePointers([localDeviceID, initiatorSigningPublicSEC1, initiatorSignatureDER,
                    responderSigningPublicSEC1, responderSignatureDER]) { p in
                    serein_core_call_handshake_establish(ephemeral, transcriptHandle, role, p[0], p[1], p[2],
                        initiatorSignatureDER.count, p[3], p[4], responderSignatureDER.count)
                }
            }
            guard let established else { throw RatchetError.operationFailed }
            return EstablishedCallHandshake(handle: established)
        }

        func close() { lock.lock(); defer { lock.unlock() }; if let handle { serein_core_call_handshake_ephemeral_free(handle); self.handle = nil } }
        deinit { close() }
    }

    final class EstablishedCallHandshake {
        private var handle: OpaquePointer?
        private let lock = NSLock()
        fileprivate init(handle: OpaquePointer) { self.handle = handle }

        fileprivate func withLiveHandle<Result>(_ body: (OpaquePointer) throws -> Result) throws -> Result {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            return try body(handle)
        }

        func sharedCoreCipherSuite() throws -> UInt16 {
            try withLiveHandle { serein_core_call_handshake_suite($0) }
        }

        func makeKeyConfirmation() throws -> Data {
            lock.lock(); defer { lock.unlock() }; guard let handle else { throw RatchetError.unavailable }
            var output = Data(count: 64)
            let status = output.withUnsafeMutableBytes { serein_core_call_handshake_make_confirmation(handle, $0.bindMemory(to: UInt8.self).baseAddress!) }
            guard status == 1 else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
            return output
        }

        func verifyPeerKeyConfirmation(_ value: Data) throws -> Bool {
            guard value.count == 64 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }; guard let handle else { throw RatchetError.unavailable }
            return value.withUnsafeBytes { serein_core_call_handshake_verify_confirmation(handle, $0.bindMemory(to: UInt8.self).baseAddress!) == 1 }
        }

        func createMediaSession(senderDeviceID: Data, recipientDeviceID: Data, direction: UInt8, mediaKind: UInt8) throws -> CallMediaSession {
            guard senderDeviceID.count == 16, recipientDeviceID.count == 16, direction <= 1,
                  mediaKind == 1 || mediaKind == 2 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }; guard let handle else { throw RatchetError.unavailable }
            let media = withCallBytePointers([senderDeviceID, recipientDeviceID]) {
                serein_core_call_handshake_media_session_new(handle, $0[0], $0[1], direction, mediaKind)
            }
            guard let media else { throw RatchetError.operationFailed }
            return CallMediaSession(handle: media)
        }

        func close() { lock.lock(); defer { lock.unlock() }; if let handle { serein_core_call_handshake_free(handle); self.handle = nil } }
        deinit { close() }
    }

    struct CallControlEnvelope {
        let kind: UInt8
        let callID: Data
        let membershipEpoch: UInt64
        let senderDeviceID: Data
        let recipientDeviceID: Data
        let nonce: Data
        let body: Data
    }

    struct CallSetupBody {
        let phase: UInt8
        let payload: Data
    }

    /// Setup kinds this build may encode: 1 key_share, 2 key_confirmation, 9 rejoin_proof,
    /// 11 mutual audio readiness, 12 video keyframe. The shared core validates their bodies.
    static func isCallSetupKind(_ kind: UInt8) -> Bool { kind == 1 || kind == 2 || kind == 9 || kind == 11 || kind == 12 }

    static func encodeCallSetupBody(kind: UInt8, phase: UInt8, payload: Data) throws -> Data {
        guard isCallSetupKind(kind), phase > 0, (1...104).contains(payload.count) else { throw RatchetError.invalidInput }
        if kind == 9, phase != 1 || payload.count != 65 || payload.first != 0x52 {
            throw RatchetError.invalidInput
        }
        var output = Data(count: payload.count + 2)
        let written = withCallBytePointers([payload]) { pointers in
            output.withUnsafeMutableBytes { raw in
                serein_core_call_setup_body_encode(kind, phase, pointers[0], payload.count,
                    raw.bindMemory(to: UInt8.self).baseAddress!, output.count)
            }
        }
        guard written > 0, written <= output.count else { throw RatchetError.operationFailed }
        output.removeSubrange(written..<output.count)
        return output
    }

    static func decodeCallSetupBody(kind: UInt8, body: Data) throws -> CallSetupBody {
        guard isCallSetupKind(kind), (3...110).contains(body.count) else { throw RatchetError.invalidInput }
        var phase: UInt8 = 0
        var payload = Data(count: 104)
        let written = withCallBytePointers([body]) { pointers in
            payload.withUnsafeMutableBytes { raw in
                serein_core_call_setup_body_decode(kind, pointers[0], body.count, &phase,
                    raw.bindMemory(to: UInt8.self).baseAddress!, payload.count)
            }
        }
        guard written > 0, written <= payload.count else { throw RatchetError.operationFailed }
        payload.removeSubrange(written..<payload.count)
        return CallSetupBody(phase: phase, payload: payload)
    }

    static func encodeCallPublicShares(_ ephemeral: CallEphemeralKeys) throws -> Data {
        var payload = ephemeral.layer1Public + ephemeral.layer2Public
        defer { payload.resetBytes(in: 0..<payload.count) }
        guard payload.count == 64 else { throw RatchetError.invalidInput }
        return try encodeCallSetupBody(kind: 1, phase: 1, payload: payload)
    }

    static func encodeCallTranscriptSignature(canonicalTranscript: Data, signatureDER: Data) throws -> Data {
        guard !canonicalTranscript.isEmpty, canonicalTranscript.count <= 4096, (8...72).contains(signatureDER.count) else { throw RatchetError.invalidInput }
        let hash = Data(SHA256.hash(data: canonicalTranscript))
        var payload = hash + signatureDER
        defer { payload.resetBytes(in: 0..<payload.count) }
        return try encodeCallSetupBody(kind: 1, phase: 2, payload: payload)
    }

    static func encodeCallKeyConfirmation(_ handshake: EstablishedCallHandshake) throws -> Data {
        var confirmation = try handshake.makeKeyConfirmation()
        defer { confirmation.resetBytes(in: 0..<confirmation.count) }
        return try encodeCallSetupBody(kind: 2, phase: 1, payload: confirmation)
    }

    static func callControlSigningBytes(kind: UInt8, callID: Data, membershipEpoch: UInt64,
        senderDeviceID: Data, recipientDeviceID: Data, nonce: Data, body: Data) throws -> Data {
        guard (1...12).contains(kind), callID.count == 16, membershipEpoch > 0,
              senderDeviceID.count == 16, recipientDeviceID.count == 16, nonce.count == 32,
              !body.isEmpty, body.count <= 65_536 else { throw RatchetError.invalidInput }
        var output = Data(count: body.count + 256)
        let written = withCallBytePointers([callID, senderDeviceID, recipientDeviceID, nonce, body]) { p in
            output.withUnsafeMutableBytes { raw in
                serein_core_call_control_signing_bytes(kind, p[0], membershipEpoch, p[1], p[2], p[3],
                    p[4], body.count, raw.bindMemory(to: UInt8.self).baseAddress!, output.count)
            }
        }
        guard written > 0, written <= output.count else { throw RatchetError.operationFailed }
        output.removeSubrange(written..<output.count)
        return output
    }

    static func encodeSignedCallControl(kind: UInt8, callID: Data, membershipEpoch: UInt64,
        senderDeviceID: Data, recipientDeviceID: Data, nonce: Data, body: Data, signatureDER: Data) throws -> Data {
        guard (1...12).contains(kind), callID.count == 16, membershipEpoch > 0,
              senderDeviceID.count == 16, recipientDeviceID.count == 16, nonce.count == 32,
              !body.isEmpty, body.count <= 65_536, (8...72).contains(signatureDER.count) else { throw RatchetError.invalidInput }
        var output = Data(count: body.count + 256)
        let written = withCallBytePointers([callID, senderDeviceID, recipientDeviceID, nonce, body, signatureDER]) { p in
            output.withUnsafeMutableBytes { raw in
                serein_core_call_control_encode(kind, p[0], membershipEpoch, p[1], p[2], p[3], p[4], body.count,
                    p[5], signatureDER.count, raw.bindMemory(to: UInt8.self).baseAddress!, output.count)
            }
        }
        guard written > 0, written <= output.count else { throw RatchetError.operationFailed }
        output.removeSubrange(written..<output.count)
        return output
    }

    final class CallControlReplayGuard {
        private var handle: OpaquePointer?
        private let lock = NSLock()
        init(callID: Data, membershipEpoch: UInt64, localDeviceID: Data, peerDeviceID: Data) throws {
            guard callID.count == 16, membershipEpoch > 0, localDeviceID.count == 16, peerDeviceID.count == 16 else { throw RatchetError.invalidInput }
            handle = withCallBytePointers([callID, localDeviceID, peerDeviceID]) {
                serein_core_call_control_replay_guard_new($0[0], membershipEpoch, $0[1], $0[2])
            }
            guard handle != nil else { throw RatchetError.operationFailed }
        }

        func verifyAndAccept(wire: Data, senderSigningPublicSEC1: Data, pinnedFingerprint: Data) throws -> CallControlEnvelope {
            guard wire.count <= 65_536 + 256, senderSigningPublicSEC1.count == 65, pinnedFingerprint.count == 32 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            guard let decoded = wire.withUnsafeBytes({ serein_core_call_control_decode($0.bindMemory(to: UInt8.self).baseAddress!, wire.count) }) else { throw RatchetError.operationFailed }
            defer { serein_core_call_control_free(decoded) }
            let status = withCallBytePointers([senderSigningPublicSEC1, pinnedFingerprint]) {
                serein_core_call_control_replay_guard_verify(handle, decoded, $0[0], $0[1])
            }
            guard status == 1 else { throw RatchetError.operationFailed }
            var kind: UInt8 = 0; var epoch: UInt64 = 0
            var call = [UInt8](repeating: 0, count: 16), sender = [UInt8](repeating: 0, count: 16)
            var recipient = [UInt8](repeating: 0, count: 16), nonce = [UInt8](repeating: 0, count: 32)
            let metadataOK = call.withUnsafeMutableBufferPointer { c in
                sender.withUnsafeMutableBufferPointer { s in
                    recipient.withUnsafeMutableBufferPointer { r in
                        nonce.withUnsafeMutableBufferPointer { n in
                            serein_core_call_control_metadata(decoded, &kind, c.baseAddress!, &epoch,
                                s.baseAddress!, r.baseAddress!, n.baseAddress!)
                        }
                    }
                }
            }
            let bodyLength = serein_core_call_control_body_len(decoded)
            guard metadataOK == 1, bodyLength > 0, bodyLength <= 65_536 else { throw RatchetError.operationFailed }
            var body = Data(count: bodyLength)
            let bodyWritten = body.withUnsafeMutableBytes {
                serein_core_call_control_body_copy(decoded, $0.bindMemory(to: UInt8.self).baseAddress!, bodyLength)
            }
            guard bodyWritten == bodyLength else { throw RatchetError.operationFailed }
            return CallControlEnvelope(kind: kind, callID: Data(call), membershipEpoch: epoch,
                senderDeviceID: Data(sender), recipientDeviceID: Data(recipient), nonce: Data(nonce), body: body)
        }

        func close() { lock.lock(); defer { lock.unlock() }; if let handle { serein_core_call_control_replay_guard_free(handle); self.handle = nil } }
        deinit { close() }
    }

    /// One side of the mutual media-readiness handshake (protocol control kind 11).
    ///
    /// Both endpoints declare the audio profile they actually run, then each proves it
    /// decoded at least one of the other side's frames. Media keys never cross this
    /// boundary, and nothing here can fabricate readiness: the shared core decides.
    final class MediaReadiness {
        static let statusLocal: Int32 = 1
        static let statusPeerProven: Int32 = 2
        static let statusMutual: Int32 = 4
        private var handle: OpaquePointer?
        private let lock = NSRecursiveLock()

        init(profile: UInt8, sampleRate: UInt32, frameBytes: UInt16, nonce: Data) throws {
            guard (1...2).contains(profile), nonce.count == 32 else { throw RatchetError.invalidInput }
            handle = nonce.withUnsafeBytes { raw in
                serein_core_media_readiness_new(profile, sampleRate, frameBytes,
                    raw.bindMemory(to: UInt8.self).baseAddress!)
            }
            guard handle != nil else { throw RatchetError.invalidInput }
        }

        private func requireHandle() throws -> OpaquePointer {
            guard let handle else { throw RatchetError.unavailable }
            return handle
        }
        private func requireOK(_ status: Int32) throws {
            guard status > 0 else { throw status == -6 ? RatchetError.unavailable : RatchetError.operationFailed }
        }
        var status: Int32 {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { return 0 }
            return serein_core_media_readiness_status(handle)
        }
        var localReady: Bool { (status & Self.statusLocal) != 0 }
        var peerProven: Bool { (status & Self.statusPeerProven) != 0 }
        var mutual: Bool { (status & Self.statusMutual) != 0 }

        func declareBody() throws -> Data {
            lock.lock(); defer { lock.unlock() }
            let value = try requireHandle()
            var output = Data(count: 128)
            let written = output.withUnsafeMutableBytes { raw in
                serein_core_media_readiness_declare_body(value,
                    raw.bindMemory(to: UInt8.self).baseAddress!, 128)
            }
            guard written > 0, written <= output.count else { throw RatchetError.operationFailed }
            output.removeSubrange(written..<output.count)
            return output
        }
        func proofBody(decodedFrames: UInt32) throws -> Data {
            guard decodedFrames > 0 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            let value = try requireHandle()
            var output = Data(count: 128)
            let written = output.withUnsafeMutableBytes { raw in
                serein_core_media_readiness_proof_body(value, decodedFrames,
                    raw.bindMemory(to: UInt8.self).baseAddress!, 128)
            }
            guard written > 0, written <= output.count else { throw RatchetError.operationFailed }
            output.removeSubrange(written..<output.count)
            return output
        }
        func noteLocalReady(encoderStarted: Bool, decoderReady: Bool) throws {
            lock.lock(); defer { lock.unlock() }
            try requireOK(serein_core_media_readiness_local_ready(try requireHandle(),
                encoderStarted ? 1 : 0, decoderReady ? 1 : 0))
        }
        func accept(phase: UInt8, payload: Data) throws {
            guard (1...2).contains(phase), !payload.isEmpty, payload.count <= 200 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            let value = try requireHandle()
            try requireOK(payload.withUnsafeBytes { raw in
                serein_core_media_readiness_accept(value, phase, raw.bindMemory(to: UInt8.self).baseAddress!, payload.count)
            })
        }
        func nonce() throws -> Data {
            lock.lock(); defer { lock.unlock() }
            let value = try requireHandle()
            var output = Data(count: 32)
            let written = output.withUnsafeMutableBytes { raw in
                serein_core_media_readiness_nonce(value, raw.bindMemory(to: UInt8.self).baseAddress!, 32)
            }
            guard written == 32 else { throw RatchetError.operationFailed }
            return output
        }
        func close() { lock.lock(); defer { lock.unlock() }; if let handle { serein_core_media_readiness_free(handle); self.handle = nil } }
        deinit { close() }
    }

    /// Volatile phase gate only. Transitions are trusted controller assertions, not transport authentication.
    final class CallLifecycle {
        private var handle: OpaquePointer?
        private let lock = NSRecursiveLock()
        private static var monotonicMs: UInt64 { UInt64(max(0, ProcessInfo.processInfo.systemUptime * 1000)) }

        init(callID: Data, localDeviceID: Data) throws {
            guard callID.count == 16, localDeviceID.count == 16 else { throw RatchetError.invalidInput }
            handle = withCallBytePointers([callID, localDeviceID]) { serein_core_call_lifecycle_new($0[0], $0[1]) }
            guard handle != nil else { throw RatchetError.operationFailed }
        }

        private func requireHandle() throws -> OpaquePointer {
            guard let handle else { throw RatchetError.unavailable }
            return handle
        }
        private func requireOK(_ status: Int32) throws {
            guard status == 1 else { throw status == -4 ? RatchetError.invalidInput : RatchetError.operationFailed }
        }
        var phase: Int32 {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { return -1 }
            return serein_core_call_lifecycle_phase(handle)
        }
        var connectedElapsedMs: Int64? {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { return nil }
            let value = serein_core_call_lifecycle_connected_elapsed_ms(handle, Self.monotonicMs)
            return value < 0 ? nil : value
        }
        func inviteDelivered(deviceID: Data) throws {
            guard deviceID.count == 16 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            let value = try requireHandle()
            try requireOK(withCallBytePointers([deviceID]) { serein_core_call_lifecycle_invite_delivered(value, $0[0]) })
        }
        func answerWon(deviceID: Data) throws {
            guard deviceID.count == 16 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            let value = try requireHandle()
            try requireOK(withCallBytePointers([deviceID]) { serein_core_call_lifecycle_answer_won(value, $0[0]) })
        }
        func peerIdentityVerified() throws { lock.lock(); defer { lock.unlock() }; try requireOK(serein_core_call_lifecycle_peer_identity_verified(try requireHandle())) }
        func verifyMembershipEpoch(expected: UInt64, peer: UInt64) throws {
            lock.lock(); defer { lock.unlock() }
            try requireOK(serein_core_call_lifecycle_epoch_verified(try requireHandle(), expected, peer))
        }
        func confirmLayer1() throws { lock.lock(); defer { lock.unlock() }; try requireOK(serein_core_call_lifecycle_layer1_confirmed(try requireHandle())) }
        func confirmLayer2() throws { lock.lock(); defer { lock.unlock() }; try requireOK(serein_core_call_lifecycle_layer2_confirmed(try requireHandle())) }
        func mediaReady() throws { lock.lock(); defer { lock.unlock() }; try requireOK(serein_core_call_lifecycle_media_ready(try requireHandle(), Self.monotonicMs)) }
        /// Record the peer's signed mutual media-readiness proof for this session.
        func confirmMutualMedia() throws { lock.lock(); defer { lock.unlock() }; try requireOK(serein_core_call_lifecycle_mutual_media_confirmed(try requireHandle())) }
        /// True only while the mutual media proof is held (cleared by a reconnect).
        var mutualMediaReady: Bool {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { return false }
            return serein_core_call_lifecycle_mutual_media_ready(handle) == 1
        }
        func beginReconnect() throws { lock.lock(); defer { lock.unlock() }; try requireOK(serein_core_call_lifecycle_begin_reconnect(try requireHandle(), Self.monotonicMs)) }
        /// Resume after a reconnect. The core refuses it unless every gate was re-armed.
        func resumeConnected() throws { lock.lock(); defer { lock.unlock() }; try requireOK(serein_core_call_lifecycle_resume_connected(try requireHandle(), Self.monotonicMs)) }
        func end(reason: UInt8) throws {
            guard (1...8).contains(reason) else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            try requireOK(serein_core_call_lifecycle_end(try requireHandle(), reason, Self.monotonicMs))
        }
        func close() { lock.lock(); defer { lock.unlock() }; if let handle { serein_core_call_lifecycle_free(handle); self.handle = nil } }
        deinit { close() }
    }

    static func deriveChains(bootstrapSecret: Data, sessionID: Data) throws -> Chains {
        guard bootstrapSecret.count == 32, sessionID.count == 16 else { throw RatchetError.invalidInput }
        var output = Data(count: 64)
        let result = bootstrapSecret.withUnsafeBytes { bootstrap in
            sessionID.withUnsafeBytes { session in
                output.withUnsafeMutableBytes { destination in
                    serein_core_ratchet_derive_chains(
                        bootstrap.bindMemory(to: UInt8.self).baseAddress!,
                        session.bindMemory(to: UInt8.self).baseAddress!,
                        0,
                        destination.bindMemory(to: UInt8.self).baseAddress!
                    )
                }
            }
        }
        guard result == 1 else { throw RatchetError.operationFailed }
        return Chains(initiatorToResponder: output.subdata(in: 0..<32), responderToInitiator: output.subdata(in: 32..<64))
    }

    /// Low-level two-layer frame protection only; no call signaling or key establishment is provided.
    final class CallMediaSession {
        private var handle: OpaquePointer?
        private let lock = NSLock()
        fileprivate init(handle: OpaquePointer) { self.handle = handle }

        func sharedCoreCipherSuite() throws -> UInt16 {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            return serein_core_call_media_suite(handle)
        }

        func encrypt(encodedFrame: Data) throws -> Data {
            lock.lock(); defer { lock.unlock() }
            guard let handle, encodedFrame.count <= 2 * 1024 * 1024 - 69 - 32 else { throw RatchetError.invalidInput }
            var output = Data(count: encodedFrame.count + 69 + 32)
            let written = encodedFrame.withUnsafeBytes { clear in
                output.withUnsafeMutableBytes { wire in
                    serein_core_call_media_encrypt(handle, clear.bindMemory(to: UInt8.self).baseAddress,
                                                   encodedFrame.count, wire.bindMemory(to: UInt8.self).baseAddress!, output.count)
                }
            }
            guard written >= 69 + 32, written <= output.count else { throw RatchetError.operationFailed }
            output.removeSubrange(Int(written)..<output.count)
            return output
        }

        func decrypt(wireFrame: Data) throws -> Data {
            lock.lock(); defer { lock.unlock() }
            guard let handle, wireFrame.count >= 69 + 32, wireFrame.count <= 2 * 1024 * 1024 else { throw RatchetError.invalidInput }
            let bytes = [UInt8](wireFrame.prefix(69))
            let declared = (UInt32(bytes[65]) << 24) | (UInt32(bytes[66]) << 16) | (UInt32(bytes[67]) << 8) | UInt32(bytes[68])
            guard declared <= UInt32(2 * 1024 * 1024 - 69 - 32) else { throw RatchetError.invalidInput }
            var output = Data(count: Int(declared))
            let written = wireFrame.withUnsafeBytes { wire in
                output.withUnsafeMutableBytes { clear in
                    serein_core_call_media_decrypt(handle, wire.bindMemory(to: UInt8.self).baseAddress!, wireFrame.count,
                                                   clear.bindMemory(to: UInt8.self).baseAddress, output.count)
                }
            }
            guard written >= 0, written <= output.count else { throw RatchetError.operationFailed }
            output.removeSubrange(Int(written)..<output.count)
            return output
        }

        /// Shared-core reconnect proof bound to this direction/track and a fresh nonce.
        func rejoinTag(nonce: Data) throws -> Data {
            lock.lock(); defer { lock.unlock() }
            guard let handle, nonce.count == 32, nonce.contains(where: { $0 != 0 }) else { throw RatchetError.invalidInput }
            var output = Data(count: 32)
            let status = nonce.withUnsafeBytes { nonceBytes in
                output.withUnsafeMutableBytes { out in
                    serein_core_call_media_rejoin_tag(handle, nonceBytes.bindMemory(to: UInt8.self).baseAddress,
                                                      out.bindMemory(to: UInt8.self).baseAddress)
                }
            }
            guard status == 1 else { throw RatchetError.operationFailed }
            return output
        }

        /// Verify a peer reconnect proof in constant time inside shared core.
        /// True only when the peer still holds the same pair of call keys for
        /// this direction, media kind, profile, and the fresh nonce.
        func verifyRejoin(nonce: Data, peerTag: Data) throws -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard let handle, nonce.count == 32, peerTag.count == 32,
                  nonce.contains(where: { $0 != 0 }) else { throw RatchetError.invalidInput }
            let status = nonce.withUnsafeBytes { nonceBytes in
                peerTag.withUnsafeBytes { tagBytes in
                    serein_core_call_media_verify_rejoin(handle,
                                                        nonceBytes.bindMemory(to: UInt8.self).baseAddress,
                                                        tagBytes.bindMemory(to: UInt8.self).baseAddress)
                }
            }
            switch status {
            case 1: return true
            case 0: return false
            default: throw RatchetError.operationFailed
            }
        }

        func close() {
            lock.lock(); defer { lock.unlock() }
            if let handle { serein_core_call_media_free(handle); self.handle = nil }
        }

        deinit { close() }
    }

    struct CallMediaObject {
        let objectID: UInt64
        let payload: Data
    }

    /// Shared-core call audio profile: 1 = Opus, 2 = raw PCM16.
    static func callAudioProfile(localPlatform: UInt8, peerPlatform: UInt8) -> UInt16 {
        let value = serein_core_call_audio_profile(localPlatform, peerPlatform)
        return value == 2 ? 2 : 1
    }

    /// Zero masks keep this pair audio-only. The low/high bytes carry audio/video IDs.
    static func callMediaProfiles(localPlatform: UInt8, peerPlatform: UInt8,
                                  localVideoCapabilities: UInt8 = 0, peerVideoCapabilities: UInt8 = 0) -> UInt16 {
        serein_core_call_media_profiles(localPlatform, peerPlatform, localVideoCapabilities, peerVideoCapabilities)
    }
    static func callMediaAudioProfile(_ packed: UInt16) -> UInt16 { serein_core_call_media_audio_profile(packed) }
    static func callMediaVideoProfile(_ packed: UInt16) -> UInt16 { serein_core_call_media_video_profile(packed) }

    enum VideoProfile: UInt8 { case vp8 = 1, h264AVCC = 2 }
    private static let maxVideoPayload = 96 * 1024
    private static let maxH264Payload = 64 * 1024
    private static let videoHeaderBytes = 3

    /// Frames already encoded payload bytes. Rust owns validation of the AVCC wire format.
    static func encodeVideoFrame(profile: VideoProfile, keyframe: Bool, payload: Data) throws -> Data {
        let limit = profile == .h264AVCC ? maxH264Payload : maxVideoPayload
        guard (1...limit).contains(payload.count) else { throw RatchetError.invalidInput }
        let capacity = payload.count + videoHeaderBytes
        var output = Data(count: capacity)
        let written = payload.withUnsafeBytes { input in
            output.withUnsafeMutableBytes { bytes in
                serein_core_video_frame_encode(profile.rawValue, keyframe ? 1 : 0,
                    input.bindMemory(to: UInt8.self).baseAddress!, payload.count,
                    bytes.bindMemory(to: UInt8.self).baseAddress!, capacity)
            }
        }
        guard written == capacity else {
            output.resetBytes(in: 0..<output.count)
            throw RatchetError.invalidInput
        }
        return output
    }

    struct VideoFrame {
        let keyframe: Bool
        let payload: Data
    }

    final class VideoReceiver {
        private let lock = NSLock()
        private var handle: OpaquePointer?

        init(profile: VideoProfile) throws {
            guard let handle = serein_core_video_receive_new(profile.rawValue) else { throw RatchetError.unavailable }
            self.handle = handle
        }

        /// Gate an authenticated, decrypted video frame. Nil means waiting for a keyframe.
        func accept(_ frame: Data) throws -> VideoFrame? {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            let capacity = frame.count - SereinCoreBridge.videoHeaderBytes
            guard (1...SereinCoreBridge.maxVideoPayload).contains(capacity) else { throw RatchetError.invalidInput }
            var payload = Data(count: capacity)
            var length = 0
            var keyframe: UInt8 = 0
            let result = frame.withUnsafeBytes { bytes in
                payload.withUnsafeMutableBytes { out in
                    serein_core_video_receive_accept(handle, bytes.bindMemory(to: UInt8.self).baseAddress!, frame.count,
                        &length, &keyframe, out.bindMemory(to: UInt8.self).baseAddress!, capacity)
                }
            }
            if result == 0 {
                payload.resetBytes(in: 0..<payload.count)
                return nil
            }
            guard result == 1, (1...capacity).contains(length) else {
                payload.resetBytes(in: 0..<payload.count)
                throw RatchetError.invalidInput
            }
            payload.removeSubrange(length..<capacity)
            return VideoFrame(keyframe: keyframe == 1, payload: payload)
        }

        func demand() throws -> Int32 {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            return serein_core_video_receive_demand(handle)
        }

        func noteDecodeFailure() throws {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            guard serein_core_video_receive_note_failure(handle) == 1 else { throw RatchetError.operationFailed }
        }

        func close() {
            lock.lock(); defer { lock.unlock() }
            if let handle { serein_core_video_receive_free(handle); self.handle = nil }
        }

        deinit { close() }
    }

    /// Platform codes exchanged with the shared core.
    enum CallPlatform: UInt8 { case unknown = 0, web = 1, android = 2, ios = 3 }

    static func callAudioFrameBytes(profile: UInt16) -> Int {
        Int(serein_core_call_audio_frame_bytes(profile))
    }

    static func packetizeCallFrame(_ encryptedFrame: Data, firstObjectID: UInt64) throws -> [CallMediaObject] {
        guard (101...(2 * 1024 * 1024)).contains(encryptedFrame.count) else { throw RatchetError.invalidInput }
        let bodyLength = encryptedFrame.count - 69
        let count = (bodyLength + 810) / 811
        let recordsCapacity = bodyLength + count * 99
        var records = Data(count: recordsCapacity)
        let written = encryptedFrame.withUnsafeBytes { frame in
            records.withUnsafeMutableBytes { output in
                serein_core_call_packetize(frame.bindMemory(to: UInt8.self).baseAddress!, encryptedFrame.count, firstObjectID,
                                           output.bindMemory(to: UInt8.self).baseAddress!, recordsCapacity)
            }
        }
        guard written >= 0, written <= recordsCapacity else { throw RatchetError.operationFailed }
        records.removeSubrange(Int(written)..<records.count)
        var packets: [CallMediaObject] = []
        var offset = 0
        while offset < records.count {
            guard offset + 10 <= records.count else { throw RatchetError.operationFailed }
            let objectID = records[offset..<(offset + 8)].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            offset += 8
            let size = (Int(records[offset]) << 8) | Int(records[offset + 1]); offset += 2
            guard (90...900).contains(size), offset + size <= records.count else { throw RatchetError.operationFailed }
            packets.append(CallMediaObject(objectID: objectID, payload: records.subdata(in: offset..<(offset + size)))); offset += size
        }
        return packets
    }

    /// Produce public-track objects using the same Rust framing as Web and Android.
    static func frameCallMediaObjects(_ frame: Data, firstObjectID: UInt64,
                                      callID: UUID, epoch: UInt64, senderID: UUID,
                                      mediaKind: UInt8 = 1) throws -> [CallMediaObject] {
        guard mediaKind == 1 || mediaKind == 2 else { throw RatchetError.invalidInput }
        let packets = try packetizeCallFrame(frame, firstObjectID: firstObjectID)
        var records = Data()
        for packet in packets {
            var objectID = packet.objectID.bigEndian
            var size = UInt16(packet.payload.count).bigEndian
            withUnsafeBytes(of: &objectID) { records.append(contentsOf: $0) }
            withUnsafeBytes(of: &size) { records.append(contentsOf: $0) }
            records.append(packet.payload)
        }
        var callUUID = callID.uuid, senderUUID = senderID.uuid
        let call = withUnsafeBytes(of: &callUUID) { Data($0) }
        let sender = withUnsafeBytes(of: &senderUUID) { Data($0) }
        let capacity = records.count + packets.count * 46
        var result = Data(count: capacity)
        let written = withCallBytePointers([records, call, sender]) { ptr in
            result.withUnsafeMutableBytes { output in
                serein_core_call_media_objects_encode(ptr[0], records.count, mediaKind, ptr[1], epoch, ptr[2],
                    output.bindMemory(to: UInt8.self).baseAddress!, capacity)
            }
        }
        guard written > 0, written <= capacity else { throw RatchetError.operationFailed }
        result.removeSubrange(Int(written)..<result.count)
        var framed: [CallMediaObject] = []
        var offset = 0
        while offset < result.count {
            guard offset + 10 <= result.count else { throw RatchetError.operationFailed }
            let objectID = result[offset..<(offset + 8)].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            offset += 8
            let size = (Int(result[offset]) << 8) | Int(result[offset + 1]); offset += 2
            guard (136...946).contains(size), offset + size <= result.count else { throw RatchetError.operationFailed }
            framed.append(CallMediaObject(objectID: objectID, payload: result.subdata(in: offset..<(offset + size))))
            offset += size
        }
        return framed
    }

    static func extractCallMediaObject(_ object: Data, callID: UUID, epoch: UInt64, senderID: UUID,
                                       mediaKind: UInt8 = 1) throws -> Data {
        guard (136...946).contains(object.count), epoch > 0, mediaKind == 1 || mediaKind == 2 else { throw RatchetError.invalidInput }
        var callUUID = callID.uuid, senderUUID = senderID.uuid
        let call = withUnsafeBytes(of: &callUUID) { Data($0) }
        let sender = withUnsafeBytes(of: &senderUUID) { Data($0) }
        var fragment = Data(count: 900)
        let written = withCallBytePointers([object, call, sender]) { ptr in
            fragment.withUnsafeMutableBytes { output in
                serein_core_call_media_object_extract(ptr[0], object.count, mediaKind, ptr[1], epoch, ptr[2],
                    output.bindMemory(to: UInt8.self).baseAddress!, 900)
            }
        }
        guard written > 0, written <= 900 else { throw RatchetError.invalidInput }
        fragment.removeSubrange(Int(written)..<fragment.count)
        return fragment
    }

    final class CallPacketReassembler {
        private var handle: OpaquePointer?
        private let lock = NSLock()

        init() throws {
            guard let value = serein_core_call_packet_reassembler_new() else { throw RatchetError.unavailable }
            handle = value
        }

        func push(_ object: CallMediaObject) throws -> Data? {
            lock.lock(); defer { lock.unlock() }
            let packet = object.payload
            guard let handle, (90...900).contains(packet.count), packet.prefix(4) == Data("SCMP".utf8) else { throw RatchetError.invalidInput }
            let declared = packet[16..<20].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard (101...(2 * 1024 * 1024)).contains(Int(declared)) else { throw RatchetError.invalidInput }
            let frameCapacity = Int(declared)
            var frame = Data(count: frameCapacity)
            let now = DispatchTime.now().uptimeNanoseconds / 1_000_000
            let written = packet.withUnsafeBytes { input in
                frame.withUnsafeMutableBytes { output in
                    serein_core_call_packet_reassembler_push(handle, input.bindMemory(to: UInt8.self).baseAddress!, packet.count,
                        object.objectID, now, output.bindMemory(to: UInt8.self).baseAddress!, frameCapacity)
                }
            }
            guard written >= 0, written <= frameCapacity else { throw RatchetError.operationFailed }
            guard written > 0 else { return nil }
            frame.removeSubrange(Int(written)..<frame.count)
            return frame
        }

        func close() {
            lock.lock(); defer { lock.unlock() }
            if let handle { serein_core_call_packet_reassembler_free(handle); self.handle = nil }
        }

        deinit { close() }
    }

    static func frameRoomMediaObjects(_ signedFrame: Data, firstObjectID: UInt64,
                                      callID: UUID, epoch: UInt64, senderID: UUID,
                                      mediaKind: UInt8, codecProfile: UInt16) throws -> [CallMediaObject] {
        guard (mediaKind == 1 || mediaKind == 2), (codecProfile == 1 || codecProfile == 2),
              epoch > 0, (128...(2 * 1024 * 1024)).contains(signedFrame.count) else { throw RatchetError.invalidInput }
        let estimatedPackets = max(1, (signedFrame.count + 718) / 719 + 2)
        let recordsCapacity = signedFrame.count + estimatedPackets * (21 + 72 + 88 + 10)
        var records = Data(count: recordsCapacity)
        let recordsWritten = signedFrame.withUnsafeBytes { frame in
            records.withUnsafeMutableBytes { output in
                serein_core_call_room_packetize(frame.bindMemory(to: UInt8.self).baseAddress!,
                    signedFrame.count, firstObjectID,
                    output.bindMemory(to: UInt8.self).baseAddress!, recordsCapacity)
            }
        }
        guard recordsWritten > 0, recordsWritten <= recordsCapacity else {
            records.resetBytes(in: 0..<records.count)
            throw RatchetError.operationFailed
        }
        records.removeSubrange(Int(recordsWritten)..<records.count)
        defer { records.resetBytes(in: 0..<records.count) }
        var callUUID = callID.uuid, senderUUID = senderID.uuid
        let call = withUnsafeBytes(of: &callUUID) { Data($0) }
        let sender = withUnsafeBytes(of: &senderUUID) { Data($0) }
        let objectCapacity = records.count + estimatedPackets * 48
        var encoded = Data(count: objectCapacity)
        let written = withCallBytePointers([records, call, sender]) { ptr in
            encoded.withUnsafeMutableBytes { output in
                serein_core_call_room_media_objects_encode(ptr[0], records.count, mediaKind, codecProfile,
                    ptr[1], epoch, ptr[2], output.bindMemory(to: UInt8.self).baseAddress!, objectCapacity)
            }
        }
        guard written > 0, written <= objectCapacity else {
            encoded.resetBytes(in: 0..<encoded.count)
            throw RatchetError.operationFailed
        }
        encoded.removeSubrange(Int(written)..<encoded.count)
        var framed: [CallMediaObject] = []
        var offset = 0
        while offset < encoded.count {
            guard offset + 10 <= encoded.count else { throw RatchetError.operationFailed }
            let objectID = encoded[offset..<(offset + 8)].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            offset += 8
            let size = (Int(encoded[offset]) << 8) | Int(encoded[offset + 1])
            offset += 2
            guard (49...948).contains(size), offset + size <= encoded.count else { throw RatchetError.operationFailed }
            framed.append(CallMediaObject(objectID: objectID, payload: encoded.subdata(in: offset..<(offset + size))))
            offset += size
        }
        return framed
    }

    static func extractRoomMediaObject(_ object: Data, callID: UUID, epoch: UInt64, senderID: UUID,
                                       mediaKind: UInt8, codecProfile: UInt16) throws -> Data {
        guard (49...948).contains(object.count), epoch > 0,
              (mediaKind == 1 || mediaKind == 2), (codecProfile == 1 || codecProfile == 2) else {
            throw RatchetError.invalidInput
        }
        var callUUID = callID.uuid, senderUUID = senderID.uuid
        let call = withUnsafeBytes(of: &callUUID) { Data($0) }
        let sender = withUnsafeBytes(of: &senderUUID) { Data($0) }
        var fragment = Data(count: 900)
        let written = withCallBytePointers([object, call, sender]) { ptr in
            fragment.withUnsafeMutableBytes { output in
                serein_core_call_room_media_object_extract(ptr[0], object.count, mediaKind, codecProfile,
                    ptr[1], epoch, ptr[2], output.bindMemory(to: UInt8.self).baseAddress!, 900)
            }
        }
        guard written > 0, written <= 900 else {
            fragment.resetBytes(in: 0..<fragment.count)
            throw RatchetError.invalidInput
        }
        fragment.removeSubrange(Int(written)..<fragment.count)
        return fragment
    }

    final class RoomPacketReassembler {
        private var handle: OpaquePointer?
        private let lock = NSLock()

        init() throws {
            guard let value = serein_core_call_room_packet_reassembler_new() else { throw RatchetError.unavailable }
            handle = value
        }

        func push(_ object: CallMediaObject) throws -> Data? {
            lock.lock(); defer { lock.unlock() }
            let packet = object.payload
            guard let handle, (118...900).contains(packet.count),
                  packet.prefix(4) == Data("SRGP".utf8) else { throw RatchetError.invalidInput }
            let declared = packet[16..<20].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard (128...(2 * 1024 * 1024)).contains(Int(declared)) else { throw RatchetError.invalidInput }
            let frameCapacity = Int(declared)
            var frame = Data(count: frameCapacity)
            let now = DispatchTime.now().uptimeNanoseconds / 1_000_000
            let written = packet.withUnsafeBytes { input in
                frame.withUnsafeMutableBytes { output in
                    serein_core_call_room_packet_reassembler_push(handle,
                        input.bindMemory(to: UInt8.self).baseAddress!, packet.count,
                        object.objectID, now, output.bindMemory(to: UInt8.self).baseAddress!, frameCapacity)
                }
            }
            guard written >= 0, written <= frameCapacity else {
                frame.resetBytes(in: 0..<frame.count)
                throw RatchetError.operationFailed
            }
            guard written > 0 else { return nil }
            frame.removeSubrange(Int(written)..<frame.count)
            return frame
        }

        func close() {
            lock.lock(); defer { lock.unlock() }
            if let handle { serein_core_call_room_packet_reassembler_free(handle); self.handle = nil }
        }

        deinit { close() }
    }

    /// Platform DER P-256 signature -> fixed 64-byte r||s for room readiness proofs.
    static func roomP256FixedSignature(_ der: Data) throws -> Data {
        guard (8...72).contains(der.count) else { throw RatchetError.invalidInput }
        var output = Data(count: 64)
        let status = der.withUnsafeBytes { input in
            output.withUnsafeMutableBytes { out in
                serein_core_call_room_p256_fixed_signature(input.bindMemory(to: UInt8.self).baseAddress,
                    der.count, out.bindMemory(to: UInt8.self).baseAddress!)
            }
        }
        guard status == 1 else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
        return output
    }

    /// Staged endpoint sender-key room runtime. Sender keys and call secrets never
    /// cross this bridge; platform device signing keys stay in the Keychain.
    final class RoomMediaRuntime {
        private var handle: OpaquePointer?
        private let lock = NSLock()
        let cipherSuite: UInt16
        private init(handle: OpaquePointer, cipherSuite: UInt16) { self.handle = handle; self.cipherSuite = cipherSuite }

        init(callID: Data, localDeviceID: Data, epoch: UInt64, commitment: Data,
             cipherSuite: UInt16 = 2) throws {
            guard callID.count == 16, localDeviceID.count == 16, epoch > 0, commitment.count == 32,
                  serein_core_call_suite_is_implemented(cipherSuite) == 1 else {
                throw RatchetError.invalidInput
            }
            self.cipherSuite = cipherSuite
            handle = withCallBytePointers([callID, localDeviceID, commitment]) { p in
                serein_core_call_room_new_with_suite(p[0], p[1], epoch, p[2], cipherSuite)
            }
            guard handle != nil else { throw RatchetError.operationFailed }
        }

        func sharedCoreCipherSuite() throws -> UInt16 {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            return serein_core_call_room_suite(handle)
        }

        func tip() throws -> (epoch: UInt64, commitment: Data) {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            var epoch: UInt64 = 0
            var commitment = Data(count: 32)
            let status = commitment.withUnsafeMutableBytes { out in
                serein_core_call_room_tip(handle, &epoch, out.bindMemory(to: UInt8.self).baseAddress!)
            }
            guard status == 1 else { throw RatchetError.operationFailed }
            return (epoch, commitment)
        }

        func stage(candidateBody: Data, pins: Data, localLayer1: Data, localLayer2: Data) throws -> (epoch: UInt64, commitment: Data) {
            lock.lock(); defer { lock.unlock() }
            guard let handle, (1...8192).contains(candidateBody.count), !pins.isEmpty,
                  localLayer1.count == 32, localLayer2.count == 32 else { throw RatchetError.invalidInput }
            var epoch: UInt64 = 0
            var commitment = Data(count: 32)
            let status = withCallBytePointers([candidateBody, pins, localLayer1, localLayer2]) { p in
                commitment.withUnsafeMutableBytes { out in
                    serein_core_call_room_stage(handle, p[0], candidateBody.count, p[1], pins.count,
                        p[2], p[3], &epoch, out.bindMemory(to: UInt8.self).baseAddress!)
                }
            }
            guard status == 1 else { throw RatchetError.operationFailed }
            return (epoch, commitment)
        }

        func wrapFor(peerDeviceID: Data, pair: EstablishedCallHandshake, nonce1: Data, nonce2: Data) throws -> Data {
            guard peerDeviceID.count == 16, nonce1.count == 12, nonce2.count == 12 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            var envelope = Data(count: 177)
            let written = try pair.withLiveHandle { pairHandle in
                withCallBytePointers([peerDeviceID, nonce1, nonce2]) { p in
                    envelope.withUnsafeMutableBytes { out in
                        serein_core_call_room_wrap_for(handle, p[0], pairHandle, p[1], p[2],
                            out.bindMemory(to: UInt8.self).baseAddress!, envelope.count)
                    }
                }
            }
            guard written == envelope.count else { envelope.resetBytes(in: 0..<envelope.count); throw RatchetError.operationFailed }
            return envelope
        }

        func installFrom(peerDeviceID: Data, pair: EstablishedCallHandshake, envelope: Data) throws {
            guard peerDeviceID.count == 16, envelope.count == 177 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            let status = try pair.withLiveHandle { pairHandle in
                withCallBytePointers([peerDeviceID, envelope]) { p in
                    serein_core_call_room_install_from(handle, p[0], pairHandle, p[1], envelope.count)
                }
            }
            guard status == 1 else { throw RatchetError.operationFailed }
        }

        func readySigningBytes() throws -> Data {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            var output = Data(count: 256)
            let written = output.withUnsafeMutableBytes { out in
                serein_core_call_room_ready_signing_bytes(handle, out.bindMemory(to: UInt8.self).baseAddress!, output.count)
            }
            guard written > 0, written <= output.count else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
            output.removeSubrange(written..<output.count)
            return output
        }

        func abort(epoch: UInt64, commitment: Data) throws -> Bool {
            guard commitment.count == 32 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            return commitment.withUnsafeBytes {
                serein_core_call_room_abort(handle, epoch, $0.bindMemory(to: UInt8.self).baseAddress!) == 1
            }
        }

        func commit(epoch: UInt64, commitment: Data, proofs: Data) throws {
            guard commitment.count == 32, !proofs.isEmpty, proofs.count <= 641 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            let status = withCallBytePointers([commitment, proofs]) { p in
                serein_core_call_room_commit(handle, epoch, p[0], p[1], proofs.count)
            }
            guard status == 1 else { throw RatchetError.operationFailed }
        }

        /// Returns `(sealedFrame, signingBytes)`. Sign `signingBytes` with the local
        /// device signing key (SHA-256 ECDSA, DER) and pass both to `attachSignature`.
        func sealForSignature(mediaKind: UInt8, codecProfile: UInt16, frame: Data) throws -> (sealedFrame: Data, signingBytes: Data) {
            guard [1, 2].contains(mediaKind), [1, 2].contains(codecProfile), !frame.isEmpty, frame.count <= 2 * 1024 * 1024 else {
                throw RatchetError.invalidInput
            }
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            let sealedCapacity = frame.count + 88 + 32
            var sealed = Data(count: sealedCapacity)
            var signing = Data(count: 146)
            let written = frame.withUnsafeBytes { clear in
                sealed.withUnsafeMutableBytes { sealedOut in
                    signing.withUnsafeMutableBytes { signingOut in
                        serein_core_call_room_seal_for_signature(handle, mediaKind, codecProfile,
                            clear.bindMemory(to: UInt8.self).baseAddress!, frame.count,
                            sealedOut.bindMemory(to: UInt8.self).baseAddress!, sealedCapacity,
                            signingOut.bindMemory(to: UInt8.self).baseAddress!, signing.count)
                    }
                }
            }
            guard written > 0, written <= sealedCapacity else {
                sealed.resetBytes(in: 0..<sealed.count); signing.resetBytes(in: 0..<signing.count)
                throw RatchetError.operationFailed
            }
            sealed.removeSubrange(Int(written)..<sealed.count)
            return (sealed, signing)
        }

        func attachSignature(sealedFrame: Data, signatureDER: Data) throws -> Data {
            guard !sealedFrame.isEmpty, (8...72).contains(signatureDER.count) else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            var output = Data(count: sealedFrame.count + signatureDER.count + 2)
            let written = withCallBytePointers([sealedFrame, signatureDER]) { p in
                output.withUnsafeMutableBytes { out in
                    serein_core_call_room_attach_signature(handle, p[0], sealedFrame.count, p[1],
                        signatureDER.count, out.bindMemory(to: UInt8.self).baseAddress!, output.count)
                }
            }
            guard written > 0, written <= output.count else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
            output.removeSubrange(Int(written)..<output.count)
            return output
        }

        func open(mediaKind: UInt8, codecProfile: UInt16, senderDeviceID: Data, frame: Data) throws -> Data {
            guard [1, 2].contains(mediaKind), [1, 2].contains(codecProfile), senderDeviceID.count == 16,
                  frame.count >= 90, frame.count <= 2 * 1024 * 1024 else { throw RatchetError.invalidInput }
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            let bytes = [UInt8](frame)
            let signatureLength = Int(bytes[1])
            guard 2 + signatureLength + 88 <= bytes.count else { throw RatchetError.invalidInput }
            let header = 2 + signatureLength
            let declared = (Int(bytes[header + 84]) << 24) | (Int(bytes[header + 85]) << 16)
                | (Int(bytes[header + 86]) << 8) | Int(bytes[header + 87])
            guard declared > 0, declared <= 2 * 1024 * 1024 else { throw RatchetError.invalidInput }
            var output = Data(count: declared)
            let written = withCallBytePointers([senderDeviceID, frame]) { p in
                output.withUnsafeMutableBytes { out in
                    serein_core_call_room_open(handle, mediaKind, codecProfile, p[0], p[1], frame.count,
                        out.bindMemory(to: UInt8.self).baseAddress!, declared)
                }
            }
            guard written >= 0, written <= declared else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
            output.removeSubrange(Int(written)..<output.count)
            return output
        }

        func close() { lock.lock(); defer { lock.unlock() }; if let handle { serein_core_call_room_free(handle); self.handle = nil } }
        deinit { close() }
    }

    // Room-control wire helpers mirror the packed blocks documented in serein_core.h.
    static func encodeRoomCandidate(predecessorEpoch: UInt64, predecessorCommitment: Data, targetEpoch: UInt64,
                                    rosterBlock: Data, routeBlock: Data) throws -> Data {
        guard predecessorEpoch > 0, targetEpoch > predecessorEpoch, predecessorCommitment.count == 32,
              !rosterBlock.isEmpty, !routeBlock.isEmpty else { throw RatchetError.invalidInput }
        var output = Data(count: 8192)
        let written = withCallBytePointers([predecessorCommitment, rosterBlock, routeBlock]) { p in
            output.withUnsafeMutableBytes { out in
                serein_core_call_room_candidate_encode(predecessorEpoch, p[0], targetEpoch,
                    p[1], rosterBlock.count, p[2], routeBlock.count,
                    out.bindMemory(to: UInt8.self).baseAddress!, output.count)
            }
        }
        guard written > 0, written <= output.count else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
        output.removeSubrange(Int(written)..<output.count)
        return output
    }

    static func roomBootstrapCommitment(callID: Data, epoch: UInt64, rosterBlock: Data) throws -> Data {
        guard callID.count == 16, epoch > 0, !rosterBlock.isEmpty else { throw RatchetError.invalidInput }
        var output = Data(count: 32)
        let status = withCallBytePointers([callID, rosterBlock]) { p in
            output.withUnsafeMutableBytes { out in
                serein_core_call_room_bootstrap_commitment(p[0], epoch, p[1], rosterBlock.count,
                    out.bindMemory(to: UInt8.self).baseAddress!)
            }
        }
        guard status == 1 else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
        return output
    }

    static func encodeRoomKeyEnvelope(targetEpoch: UInt64, commitment: Data, senderDeviceID: Data,
                                      sealedEnvelope: Data) throws -> Data {
        guard targetEpoch > 0, commitment.count == 32, senderDeviceID.count == 16, sealedEnvelope.count == 177 else {
            throw RatchetError.invalidInput
        }
        var output = Data(count: 256)
        let written = withCallBytePointers([commitment, senderDeviceID, sealedEnvelope]) { p in
            output.withUnsafeMutableBytes { out in
                serein_core_call_room_key_envelope_encode(targetEpoch, p[0], p[1], p[2],
                    out.bindMemory(to: UInt8.self).baseAddress!, output.count)
            }
        }
        guard written > 0, written <= output.count else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
        output.removeSubrange(Int(written)..<output.count)
        return output
    }

    static func encodeRoomReady(targetEpoch: UInt64, commitment: Data, signatureFixed: Data) throws -> Data {
        guard targetEpoch > 0, commitment.count == 32, signatureFixed.count == 64 else { throw RatchetError.invalidInput }
        var output = Data(count: 128)
        let written = withCallBytePointers([commitment, signatureFixed]) { p in
            output.withUnsafeMutableBytes { out in
                serein_core_call_room_ready_encode(targetEpoch, p[0], p[1],
                    out.bindMemory(to: UInt8.self).baseAddress!, output.count)
            }
        }
        guard written > 0, written <= output.count else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
        output.removeSubrange(Int(written)..<output.count)
        return output
    }

    static func encodeRoomCommit(predecessorEpoch: UInt64, predecessorCommitment: Data,
                                 targetEpoch: UInt64, targetCommitment: Data) throws -> Data {
        guard predecessorEpoch > 0, targetEpoch > predecessorEpoch,
              predecessorCommitment.count == 32, targetCommitment.count == 32 else { throw RatchetError.invalidInput }
        var output = Data(count: 128)
        let written = withCallBytePointers([predecessorCommitment, targetCommitment]) { p in
            output.withUnsafeMutableBytes { out in
                serein_core_call_room_commit_encode(predecessorEpoch, p[0], targetEpoch, p[1],
                    out.bindMemory(to: UInt8.self).baseAddress!, output.count)
            }
        }
        guard written > 0, written <= output.count else { output.resetBytes(in: 0..<output.count); throw RatchetError.operationFailed }
        output.removeSubrange(Int(written)..<output.count)
        return output
    }

    static func roomControlPhase(_ body: Data) -> Int32 {
        guard !body.isEmpty, body.count <= 8192 else { return -1 }
        return body.withUnsafeBytes {
            serein_core_call_room_control_phase($0.bindMemory(to: UInt8.self).baseAddress!, body.count)
        }
    }

    struct RoomCandidate {
        let targetEpoch: UInt64
        let predecessorEpoch: UInt64
        let predecessorCommitment: Data
        let roster: [RoomMemberPin]
        let routes: [RoomRoute]
    }
    struct RoomMemberPin {
        let accountID: Data
        let deviceID: Data
        let signingFingerprint: Data
    }
    struct RoomRoute {
        let senderDeviceID: Data
        let mediaKind: UInt8
        let codecProfile: UInt16
        let recipients: [Data]
    }

    static func decodeRoomCandidate(_ body: Data) throws -> RoomCandidate {
        guard !body.isEmpty, body.count <= 8192 else { throw RatchetError.invalidInput }
        var targetEpoch: UInt64 = 0, predecessorEpoch: UInt64 = 0
        var predecessorCommitment = Data(count: 32)
        var rosterCount: UInt8 = 0, routeCount: UInt8 = 0
        let status = withCallBytePointers([body]) { p in
            predecessorCommitment.withUnsafeMutableBytes { commit in
                serein_core_call_room_candidate_inspect(p[0], body.count, &targetEpoch,
                    &predecessorEpoch, commit.bindMemory(to: UInt8.self).baseAddress!, &rosterCount, &routeCount)
            }
        }
        guard status == 1 else { throw RatchetError.operationFailed }
        var roster: [RoomMemberPin] = []
        for index in 0..<Int(rosterCount) {
            var account = Data(count: 16), device = Data(count: 16), fingerprint = Data(count: 32)
            let ok = withCallBytePointers([body]) { p in
                account.withUnsafeMutableBytes { a in
                    device.withUnsafeMutableBytes { d in
                        fingerprint.withUnsafeMutableBytes { f in
                            serein_core_call_room_candidate_roster_copy(p[0], body.count, UInt8(index),
                                a.bindMemory(to: UInt8.self).baseAddress!, d.bindMemory(to: UInt8.self).baseAddress!,
                                f.bindMemory(to: UInt8.self).baseAddress!)
                        }
                    }
                }
            }
            guard ok == 1 else { throw RatchetError.operationFailed }
            roster.append(RoomMemberPin(accountID: account, deviceID: device, signingFingerprint: fingerprint))
        }
        var routes: [RoomRoute] = []
        for routeIndex in 0..<Int(routeCount) {
            var sender = Data(count: 16)
            var kind: UInt8 = 0, recipientsCount: UInt8 = 0
            var profile: UInt16 = 0
            let metaOK = withCallBytePointers([body]) { p in
                sender.withUnsafeMutableBytes { s in
                    serein_core_call_room_candidate_route_meta(p[0], body.count, UInt8(routeIndex),
                        s.bindMemory(to: UInt8.self).baseAddress!, &kind, &profile, &recipientsCount)
                }
            }
            guard metaOK == 1 else { throw RatchetError.operationFailed }
            var recipients: [Data] = []
            for recipientIndex in 0..<Int(recipientsCount) {
                var device = Data(count: 16)
                let recipientOK = withCallBytePointers([body]) { p in
                    device.withUnsafeMutableBytes { d in
                        serein_core_call_room_candidate_route_recipient_copy(p[0], body.count,
                            UInt8(routeIndex), UInt8(recipientIndex), d.bindMemory(to: UInt8.self).baseAddress!)
                    }
                }
                guard recipientOK == 1 else { throw RatchetError.operationFailed }
                recipients.append(device)
            }
            routes.append(RoomRoute(senderDeviceID: sender, mediaKind: kind, codecProfile: profile, recipients: recipients))
        }
        return RoomCandidate(targetEpoch: targetEpoch, predecessorEpoch: predecessorEpoch,
            predecessorCommitment: predecessorCommitment, roster: roster, routes: routes)
    }

    static func decodeRoomKeyEnvelope(_ body: Data) throws -> (targetEpoch: UInt64, commitment: Data, senderDeviceID: Data) {
        guard !body.isEmpty, body.count <= 8192 else { throw RatchetError.invalidInput }
        var epoch: UInt64 = 0
        var commitment = Data(count: 32), sender = Data(count: 16)
        let status = withCallBytePointers([body]) { p in
            commitment.withUnsafeMutableBytes { c in
                sender.withUnsafeMutableBytes { s in
                    serein_core_call_room_key_envelope_inspect(p[0], body.count, &epoch,
                        c.bindMemory(to: UInt8.self).baseAddress!, s.bindMemory(to: UInt8.self).baseAddress!)
                }
            }
        }
        guard status == 1 else { throw RatchetError.operationFailed }
        return (epoch, commitment, sender)
    }

    static func decodeRoomReady(_ body: Data) throws -> (targetEpoch: UInt64, commitment: Data, signatureFixed: Data) {
        guard !body.isEmpty, body.count <= 8192 else { throw RatchetError.invalidInput }
        var epoch: UInt64 = 0
        var commitment = Data(count: 32), signature = Data(count: 64)
        let status = withCallBytePointers([body]) { p in
            commitment.withUnsafeMutableBytes { c in
                signature.withUnsafeMutableBytes { s in
                    serein_core_call_room_ready_inspect(p[0], body.count, &epoch,
                        c.bindMemory(to: UInt8.self).baseAddress!, s.bindMemory(to: UInt8.self).baseAddress!)
                }
            }
        }
        guard status == 1 else { throw RatchetError.operationFailed }
        return (epoch, commitment, signature)
    }

    static func decodeRoomCommit(_ body: Data) throws -> (predecessorEpoch: UInt64, predecessorCommitment: Data,
                                                          targetEpoch: UInt64, targetCommitment: Data) {
        guard !body.isEmpty, body.count <= 8192 else { throw RatchetError.invalidInput }
        var predecessorEpoch: UInt64 = 0, targetEpoch: UInt64 = 0
        var predecessorCommitment = Data(count: 32), targetCommitment = Data(count: 32)
        let status = withCallBytePointers([body]) { p in
            predecessorCommitment.withUnsafeMutableBytes { pc in
                targetCommitment.withUnsafeMutableBytes { tc in
                    serein_core_call_room_commit_inspect(p[0], body.count, &predecessorEpoch,
                        pc.bindMemory(to: UInt8.self).baseAddress!, &targetEpoch,
                        tc.bindMemory(to: UInt8.self).baseAddress!)
                }
            }
        }
        guard status == 1 else { throw RatchetError.operationFailed }
        return (predecessorEpoch, predecessorCommitment, targetEpoch, targetCommitment)
    }

    final class Ratchet {
        private var handle: OpaquePointer?
        private let lock = NSLock()

        init(sessionID: Data, sendDirection: UInt8, sendChainKey: Data, receiveChainKey: Data) throws {
            guard sessionID.count == 16, sendChainKey.count == 32, receiveChainKey.count == 32, sendDirection <= 1 else {
                throw RatchetError.invalidInput
            }
            handle = sessionID.withUnsafeBytes { session in
                sendChainKey.withUnsafeBytes { send in
                    receiveChainKey.withUnsafeBytes { receive in
                        serein_core_ratchet_new(
                            session.bindMemory(to: UInt8.self).baseAddress!, sendDirection,
                            send.bindMemory(to: UInt8.self).baseAddress!, receive.bindMemory(to: UInt8.self).baseAddress!
                        )
                    }
                }
            }
            guard handle != nil else { throw RatchetError.operationFailed }
        }

        init(snapshot: Data) throws {
            guard !snapshot.isEmpty else { throw RatchetError.invalidInput }
            handle = snapshot.withUnsafeBytes { bytes in
                serein_core_ratchet_restore(bytes.bindMemory(to: UInt8.self).baseAddress!, snapshot.count)
            }
            guard handle != nil else { throw RatchetError.operationFailed }
        }

        func snapshot() throws -> Data {
            lock.lock(); defer { lock.unlock() }
            guard let handle else { throw RatchetError.unavailable }
            let length = serein_core_ratchet_snapshot_len(handle)
            guard length > 0, length <= 1_048_576 else { throw RatchetError.operationFailed }
            var output = Data(count: length)
            let written = output.withUnsafeMutableBytes { bytes in
                serein_core_ratchet_snapshot(handle, bytes.bindMemory(to: UInt8.self).baseAddress!, length)
            }
            guard written == length else { throw RatchetError.operationFailed }
            return output
        }

        /// Returns the fixed 22-byte ratchet header and ciphertext; pass the fresh 12-byte nonce separately.
        func encrypt(nonce: Data, plaintext: Data, aad: Data) throws -> (header: Data, ciphertext: Data) {
            lock.lock(); defer { lock.unlock() }
            guard let handle, nonce.count == 12, plaintext.count <= 32_768, aad.count <= 4_096 else { throw RatchetError.invalidInput }
            var header = Data(count: 22)
            var ciphertext = Data(count: plaintext.count + 16)
            let written = nonce.withUnsafeBytes { nonceBytes in
                plaintext.withUnsafeBytes { clear in
                    aad.withUnsafeBytes { aadBytes in
                        header.withUnsafeMutableBytes { headerBytes in
                            ciphertext.withUnsafeMutableBytes { cipherBytes in
                                serein_core_ratchet_encrypt(
                                    handle, nonceBytes.bindMemory(to: UInt8.self).baseAddress!,
                                    clear.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                                    aadBytes.bindMemory(to: UInt8.self).baseAddress, aad.count,
                                    headerBytes.bindMemory(to: UInt8.self).baseAddress!, header.count,
                                    cipherBytes.bindMemory(to: UInt8.self).baseAddress!, ciphertext.count
                                )
                            }
                        }
                    }
                }
            }
            guard written >= 16, written <= ciphertext.count else { throw RatchetError.operationFailed }
            ciphertext.removeSubrange(written..<ciphertext.count)
            return (header, ciphertext)
        }

        func decrypt(header: Data, nonce: Data, ciphertext: Data, aad: Data) throws -> Data {
            lock.lock(); defer { lock.unlock() }
            guard let handle, header.count == 22, nonce.count == 12, ciphertext.count >= 16,
                  ciphertext.count <= 32_768 + 16, aad.count <= 4_096 else { throw RatchetError.invalidInput }
            let capacity = ciphertext.count - 16
            var plaintext = Data(count: max(1, capacity))
            let written = header.withUnsafeBytes { headerBytes in
                nonce.withUnsafeBytes { nonceBytes in
                    ciphertext.withUnsafeBytes { cipherBytes in
                        aad.withUnsafeBytes { aadBytes in
                            plaintext.withUnsafeMutableBytes { clear in
                                serein_core_ratchet_decrypt(
                                    handle, headerBytes.bindMemory(to: UInt8.self).baseAddress!,
                                    nonceBytes.bindMemory(to: UInt8.self).baseAddress!,
                                    cipherBytes.bindMemory(to: UInt8.self).baseAddress!, ciphertext.count,
                                    aadBytes.bindMemory(to: UInt8.self).baseAddress, aad.count,
                                    clear.bindMemory(to: UInt8.self).baseAddress!, capacity
                                )
                            }
                        }
                    }
                }
            }
            guard written >= 0, written <= capacity else { throw RatchetError.operationFailed }
            plaintext.removeSubrange(written..<plaintext.count)
            return plaintext
        }

        func close() {
            lock.lock(); defer { lock.unlock() }
            if let handle { serein_core_ratchet_free(handle); self.handle = nil }
        }

        deinit { close() }
    }
}
