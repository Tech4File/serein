import Foundation
import Security

/// Serein reconnect ("rejoin") driver — iOS client side.
///
/// Mirrors `frontend/web/call-rejoin.js` and Android's `SereinCallRejoinDriver`:
/// the proof tag and its constant-time verification are produced by the shared Rust
/// core bundle through `SereinCoreBridge.CallMediaSession`; this type only drives one
/// bounded attempt and is the only place that may let the shared call lifecycle
/// leave its `Reconnecting` phase.
///
/// NOT COMPILED IN THIS ENVIRONMENT: there is no `swiftc`/Xcode here, so this file
/// is reviewed-but-unbuilt source. Treat it as unverified until an Xcode build runs.
final class SereinCallRejoinDriver {
    static let controlKindRejoinProof: UInt8 = 9
    static let phaseRejoinProof: UInt8 = 1
    static let bodyTag: UInt8 = 0x52
    static let nonceBytes = 32
    static let tagBytes = 32
    static let payloadBytes = 1 + nonceBytes + tagBytes

    enum Phase: String {
        case idle, sendingProof, awaitingPeer, resuming, verified, expired, cancelled
    }

    enum RejoinError: Error {
        case unusableNonce
        case malformedProofTag
        case malformedProofBody
        case invalidPeerProof
        case closed
        case alreadyInProgress
    }

    /// Sends the signed kind-9 control over the authenticated call-control channel.
    typealias ProofSender = (Data) throws -> Void

    private let outbound: SereinCoreBridge.CallMediaSession
    private let inbound: SereinCoreBridge.CallMediaSession
    private let lifecycle: SereinCoreBridge.CallLifecycle
    private let sendProof: ProofSender
    private let onVerified: () throws -> Void
    private let onExpired: (String) -> Void
    private let timeout: TimeInterval
    private let lock = NSLock()

    private var currentPhase: Phase = .idle
    private var deadline: DispatchWorkItem?
    private var isClosed = false

    init(outbound: SereinCoreBridge.CallMediaSession,
         inbound: SereinCoreBridge.CallMediaSession,
         lifecycle: SereinCoreBridge.CallLifecycle,
         timeout: TimeInterval = 20,
         sendProof: @escaping ProofSender,
         onVerified: @escaping () throws -> Void,
         onExpired: @escaping (String) -> Void) {
        self.outbound = outbound
        self.inbound = inbound
        self.lifecycle = lifecycle
        self.timeout = timeout
        self.sendProof = sendProof
        self.onVerified = onVerified
        self.onExpired = onExpired
    }

    var phase: Phase { lock.lock(); defer { lock.unlock() }; return currentPhase }

    /// Derive our proof from the outbound session and relay it as control kind 9.
    func begin() throws {
        lock.lock()
        guard !isClosed else { lock.unlock(); throw RejoinError.closed }
        guard currentPhase == .idle else { lock.unlock(); throw RejoinError.alreadyInProgress }
        currentPhase = .sendingProof
        lock.unlock()

        var nonce = Data(count: Self.nonceBytes)
        let status = nonce.withUnsafeMutableBytes { buffer -> Int32 in
            guard let base = buffer.baseAddress else { return -1 }
            return SecRandomCopyBytes(kSecRandomDefault, Self.nonceBytes, base)
        }
        guard status == errSecSuccess, nonce.contains(where: { $0 != 0 }) else { throw RejoinError.unusableNonce }
        defer { nonce.resetBytes(in: 0..<nonce.count) }

        let tag = try outbound.rejoinTag(nonce: nonce)
        guard tag.count == Self.tagBytes else { throw RejoinError.malformedProofTag }
        var payload = Data([Self.bodyTag])
        payload.append(nonce)
        payload.append(tag)
        guard payload.count == Self.payloadBytes else { throw RejoinError.malformedProofBody }

        let body = try SereinCoreBridge.encodeCallSetupBody(
            kind: Self.controlKindRejoinProof, phase: Self.phaseRejoinProof, payload: payload)
        guard body.count == Self.payloadBytes + 2, body[2] == Self.bodyTag else { throw RejoinError.malformedProofBody }
        try sendProof(body)

        lock.lock()
        currentPhase = .awaitingPeer
        let work = DispatchWorkItem { [weak self] in
            self?.expire("the peer did not prove possession of the call keys inside the reconnect window")
        }
        deadline = work
        lock.unlock()
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout, execute: work)
    }

    /// Accept the peer's already signature-verified payload `[0x52, nonce32, tag32]`.
    @discardableResult
    func acceptPeerProof(_ payload: Data) throws -> Bool {
        lock.lock()
        let awaiting = !isClosed && currentPhase == .awaitingPeer
        lock.unlock()
        guard awaiting else { return false }
        guard payload.count == Self.payloadBytes, payload[0] == Self.bodyTag else { throw RejoinError.invalidPeerProof }
        var nonce = payload.subdata(in: 1..<(1 + Self.nonceBytes))
        var peerTag = payload.subdata(in: (1 + Self.nonceBytes)..<Self.payloadBytes)
        defer {
            nonce.resetBytes(in: 0..<nonce.count)
            peerTag.resetBytes(in: 0..<peerTag.count)
        }
        guard try inbound.verifyRejoin(nonce: nonce, peerTag: peerTag) else {
            expire("the peer could not prove possession of the same call key layers")
            return false
        }
        return try resume()
    }

    /// Leave the shared lifecycle's reconnect window; media restart is the caller's job.
    @discardableResult
    func resume() throws -> Bool {
        lock.lock()
        guard !isClosed, currentPhase == .awaitingPeer else { lock.unlock(); return false }
        currentPhase = .resuming
        deadline?.cancel()
        deadline = nil
        lock.unlock()

        // The peer has proved the retained keys, but the new media session must
        // still exchange signed readiness before the lifecycle can resume.
        do {
            try onVerified()
        } catch {
            expire("audio could not be restored after reconnect: \(error.localizedDescription)")
            return false
        }
        lock.lock(); currentPhase = .verified; lock.unlock()
        return true
    }

    func expire(_ reason: String) {
        lock.lock()
        guard currentPhase != .expired, currentPhase != .verified, currentPhase != .cancelled else { lock.unlock(); return }
        currentPhase = .expired
        deadline?.cancel()
        deadline = nil
        lock.unlock()
        onExpired(reason)
    }

    func cancel() {
        lock.lock()
        defer { lock.unlock() }
        deadline?.cancel()
        deadline = nil
        if currentPhase != .verified { currentPhase = .cancelled }
    }

    func close() {
        lock.lock()
        isClosed = true
        deadline?.cancel()
        deadline = nil
        if currentPhase != .verified { currentPhase = .cancelled }
        lock.unlock()
    }

    deinit { close() }
}
