import Foundation
import CryptoKit

/// Owns one authenticated QUIC/MOQT session and its single bounded event pump.
/// It deliberately exposes raw hub events as transient JSON bytes; it does not
/// interpret invitations or claim call/media readiness.
@MainActor
final class SereinCallConnectionController {
    enum State: Equatable {
        case idle
        case connecting
        case transportReady
        case failed(String)
    }

    private let api: SereinAPI
    private let onEvents: @MainActor (Data) -> Void
    private let onState: @MainActor (State) -> Void
    private var connectTask: Task<Void, Never>?
    private var pollTask: Task<Void, Never>?
    private var transport: SereinCallNativeTransport?
    private var readyWaiters: [CheckedContinuation<Void, Error>] = []
    private(set) var state: State = .idle

    init(api: SereinAPI, onEvents: @escaping @MainActor (Data) -> Void,
         onState: @escaping @MainActor (State) -> Void) {
        self.api = api
        self.onEvents = onEvents
        self.onState = onState
    }

    func connectAndWait() async throws {
        if state == .transportReady { return }
        if case .failed(let message) = state {
            state = .idle
            onState(state)
            throw NSError(domain: "SereinCallTransport", code: 20, userInfo: [NSLocalizedDescriptionKey: message])
        }
        try await withCheckedThrowingContinuation { continuation in
            readyWaiters.append(continuation)
            connect()
        }
    }

    func connect() {
        guard state == .idle || isFailed else { return }
        state = .connecting
        onState(state)
        connectTask = Task { [weak self, api] in
            do {
                // Ticket issuance and server-identity refresh use the existing
                // HTTPS session. Socket/TLS/MOQT startup must not block UI.
                let config = try await api.quicCallClientConfig()
                try Task.checkCancellation()
                let connected = try await Task.detached(priority: .userInitiated) {
                    try SereinCallNativeTransport(configJSON: config)
                }.value
                guard let self, !Task.isCancelled else { connected.close(); return }
                self.transport = connected
                self.state = .transportReady
                self.onState(self.state)
                let waiters = self.readyWaiters
                self.readyWaiters.removeAll()
                waiters.forEach { $0.resume() }
                self.startEventPump(connected)
            } catch is CancellationError {
                return
            } catch {
                guard let self, !Task.isCancelled else { return }
                self.state = .failed(error.localizedDescription)
                self.onState(self.state)
                let waiters = self.readyWaiters
                self.readyWaiters.removeAll()
                waiters.forEach { $0.resume(throwing: error) }
            }
        }
    }

    /// Send signed control bytes only through the authenticated QUIC/MOQT session.
    /// The caller must produce canonical controls with the shared Rust core first.
    func sendSignedCallControl(_ wire: Data) async throws {
        guard state == .transportReady, let transport else { throw SereinCoreBridge.RatchetError.unavailable }
        try await Task.detached(priority: .userInitiated) { try transport.sendSignedCallControl(wire) }.value
    }

    func requestTrack(operation: UInt8, callID: UUID, membershipEpoch: UInt64, trackDeviceID: UUID,
                      peerDeviceID: UUID, mediaKind: UInt8, trackAlias: UInt64 = 0) async throws {
        guard state == .transportReady, let transport else { throw SereinCoreBridge.RatchetError.unavailable }
        try await Task.detached(priority: .userInitiated) {
            try transport.requestTrack(operation: operation, callID: callID, membershipEpoch: membershipEpoch,
                trackDeviceID: trackDeviceID, peerDeviceID: peerDeviceID, mediaKind: mediaKind, trackAlias: trackAlias)
        }.value
    }

    func requestRoomTrack(operation: UInt8, callID: UUID, membershipEpoch: UInt64, trackDeviceID: UUID,
                          mediaKind: UInt8, codecProfile: UInt16, trackAlias: UInt64 = 0) async throws {
        guard state == .transportReady, let transport else { throw SereinCoreBridge.RatchetError.unavailable }
        try await Task.detached(priority: .userInitiated) {
            try transport.requestRoomTrack(operation: operation, callID: callID, membershipEpoch: membershipEpoch,
                trackDeviceID: trackDeviceID, mediaKind: mediaKind, codecProfile: codecProfile, trackAlias: trackAlias)
        }.value
    }

    func sendMediaObject(trackAlias: UInt64, membershipEpoch: UInt64, objectID: UInt64, encryptedFragment: Data) async throws {
        guard state == .transportReady, let transport else { throw SereinCoreBridge.RatchetError.unavailable }
        try await Task.detached(priority: .userInitiated) {
            try transport.sendMediaObject(trackAlias: trackAlias, membershipEpoch: membershipEpoch,
                objectID: objectID, encryptedFragment: encryptedFragment)
        }.value
    }

    func clearCallTracks(_ callID: UUID) async throws {
        guard let transport else { return }
        try await Task.detached(priority: .userInitiated) { try transport.clearCallTracks(callID) }.value
    }

    /// Stop the poller and close its QUIC socket. Pending ticket/config bytes
    /// are owned by the short-lived API task and never written to disk.
    func close() {
        connectTask?.cancel()
        connectTask = nil
        pollTask?.cancel()
        pollTask = nil
        transport?.close()
        transport = nil
        state = .idle
        onState(state)
        let waiters = readyWaiters
        readyWaiters.removeAll()
        waiters.forEach { $0.resume(throwing: CancellationError()) }
    }

    func makeSessionControl(signingKey: P256.Signing.PrivateKey, localDeviceID: UUID) throws -> SereinCallSessionControl {
        guard state == .transportReady, let transport else { throw SereinCoreBridge.RatchetError.unavailable }
        return SereinCallSessionControl(signingKey: signingKey, localDeviceID: localDeviceID, transport: transport)
    }

    private var isFailed: Bool {
        if case .failed = state { return true }
        return false
    }

    private func startEventPump(_ connected: SereinCallNativeTransport) {
        guard pollTask == nil else { return }
        pollTask = Task.detached(priority: .userInitiated) { [weak self] in
            while !Task.isCancelled {
                do {
                    // Poll owns the native handle lock: a short wait leaves time
                    // for setup controls and real-time media writes on other tasks.
                    let events = try connected.poll(timeoutMilliseconds: 10)
                    guard !events.isEmpty else { continue }
                    let encoded = try JSONSerialization.data(withJSONObject: events, options: [.sortedKeys])
                    await self?.deliver(encoded, from: connected)
                } catch {
                    guard !Task.isCancelled else { return }
                    await self?.pollFailed(error.localizedDescription, from: connected)
                    return
                }
            }
        }
    }

    private func deliver(_ boundedEventBatch: Data, from source: SereinCallNativeTransport) {
        guard transport === source, state == .transportReady else { return }
        guard boundedEventBatch.count <= 128 * 1024 else {
            // Silently dropping a control or track response could leave the UI
            // indefinitely waiting while the peer believes the call advanced.
            pollFailed("The call event batch exceeded the safe limit.", from: source)
            return
        }
        onEvents(boundedEventBatch)
    }

    private func pollFailed(_ message: String, from source: SereinCallNativeTransport) {
        // A late callback from an old socket must not tear down its replacement.
        guard transport === source, state == .transportReady else { return }
        pollTask = nil
        transport?.close()
        transport = nil
        state = .failed(message)
        onState(state)
    }

    deinit {
        connectTask?.cancel()
        pollTask?.cancel()
        transport?.close()
    }
}
