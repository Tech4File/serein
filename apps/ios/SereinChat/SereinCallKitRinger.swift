import AVFoundation
import CallKit
import Foundation

/// Incoming-call presentation on iOS that behaves like a phone call.
///
/// iOS owns the ringtone, the vibration, the lock-screen/full-screen call UI and
/// the audio-focus behaviour; Serein only reports the pending invite and hands
/// over answer/decline callbacks. Nothing here plays or synthesises a tone, and
/// no call state is invented: CallKit is told "incoming", and only later
/// "connected", based on the real authenticated media plane transitions.
///
/// Calls are not reported into Recents, because Serein keeps no server-side call
/// log and must not fabricate one on the device.
@MainActor
final class SereinCallKitRinger: NSObject, CXProviderDelegate {
    static let shared = SereinCallKitRinger()
    /// One volatile call owner, installed by the coordinator before outgoing presentation.
    static weak var activeCoordinator: SereinCallCoordinator?

    private let provider: CXProvider
    private var activeCallID: UUID?
    private var onAnswer: (() -> Void)?
    private var onDecline: (() -> Void)?
    private var reportedConnected = false
    private let lock = NSLock()

    override private init() {
        let configuration = CXProviderConfiguration(localizedName: "Serein")
        configuration.supportsVideo = SereinCallCoordinator.nativeVideoAvailable
        configuration.maximumCallGroups = 1
        configuration.maximumCallsPerCallGroup = 1
        configuration.supportedHandleTypes = [.generic]
        configuration.includesCallsInRecents = false
        provider = CXProvider(configuration: configuration)
        super.init()
        provider.setDelegate(self, queue: .main)
    }

    /// Touch the singleton during startup without replacing its active provider.
    static func prepare() { _ = shared }

    /// Outgoing calls use the same single in-memory CallKit identity as incoming calls.
    func startOutgoing(callID: UUID, peerName: String, hasVideo: Bool, onEnd: @escaping () -> Void) {
        stop(reason: .remoteEnded, keepIdentity: false)
        let handle = CXHandle(type: .generic, value: peerName.isEmpty ? "Serein contact" : peerName)
        let action = CXStartCallAction(call: callID, handle: handle)
        action.isVideo = hasVideo
        lock.lock()
        activeCallID = callID
        onDecline = onEnd
        reportedConnected = false
        lock.unlock()
        CXCallController().request(CXTransaction(action: action)) { [weak self] error in
            guard error != nil else { return }
            Task { @MainActor in
                guard let self, self.activeCallID == callID else { return }
                self.stop(reason: .failed, keepIdentity: false)
                onEnd()
            }
        }
    }

    var hasActiveCall: Bool { activeCallID != nil }

    @discardableResult
    func requestAnswer(onFailure: @escaping () -> Void) -> Bool {
        guard let activeCallID else { return false }
        let action = CXAnswerCallAction(call: activeCallID)
        CXCallController().request(CXTransaction(action: action)) { error in
            guard error != nil else { return }
            Task { @MainActor in onFailure() }
        }
        return true
    }

    private func configureAudioSession() throws {
        try AVAudioSession.sharedInstance().setCategory(.playAndRecord, mode: .voiceChat,
                                                        options: [.allowBluetooth, .defaultToSpeaker])
    }

    /// Report the invite. If CallKit refuses the report, the in-app incoming call sheet remains.
    @discardableResult
    func reportIncoming(callID: UUID, callerName: String, hasVideo: Bool = false,
                        replacingWakeUpID: UUID? = nil,
                        onAnswer: @escaping () -> Void, onDecline: @escaping () -> Void) -> Bool {
        let reuseReport = activeCallID != nil && activeCallID == replacingWakeUpID
        if !reuseReport { stop(reason: .remoteEnded, keepIdentity: false) }
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: callerName.isEmpty ? "Serein contact" : callerName)
        update.localizedCallerName = callerName
        update.hasVideo = hasVideo
        update.supportsHolding = false
        update.supportsGrouping = false
        update.supportsUngrouping = false
        update.supportsDTMF = false
        let presentedID = reuseReport ? (activeCallID ?? callID) : callID
        activeCallID = presentedID
        self.onAnswer = onAnswer
        self.onDecline = onDecline
        reportedConnected = false
        if reuseReport {
            provider.reportCall(with: presentedID, updated: update)
            return true
        }
        provider.reportNewIncomingCall(with: callID, update: update) { [weak self] error in
            guard error != nil else { return }
            Task { @MainActor in
                guard let self, self.activeCallID == callID else { return }
                self.stop(reason: .failed, keepIdentity: false)
            }
        }
        return true
    }

    /// CallKit actions may arrive after the outgoing invitation failed or another call won.
    /// Reconcile them through the real coordinator instead of blindly fulfilling the action.
    static func reconcileAction() -> (answer: Bool, end: Bool)? {
        guard let coordinator = activeCoordinator, coordinator.callKitActionAllowed else { return nil }
        return (answer: coordinator.phase == .ringing && !coordinator.incomingIsGroup,
                end: coordinator.phase != .idle)
    }

    /// Refine the reported call's caller name once the claim has named them.
    ///
    /// A wake-up carries no name, so the report starts with a generic handle. This is the
    /// follow-up, never a second report: `reportNewIncomingCall` may only be called once per
    /// call identifier.
    func updateCallerName(callID: UUID, callerName: String) {
        lock.lock()
        let owned = activeCallID
        lock.unlock()
        guard owned == callID else { return }
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: callerName.isEmpty ? "Serein contact" : callerName)
        update.localizedCallerName = callerName
        provider.reportCall(with: callID, updated: update)
    }

    /// The call reached verified bidirectional media. This only updates the call
    /// UI timestamp; it never grants call state to the coordinator.
    func markConnected() {
        lock.lock()
        let callID = activeCallID
        let alreadyReported = reportedConnected
        reportedConnected = true
        lock.unlock()
        guard let callID, !alreadyReported else { return }
        provider.reportOutgoingCall(with: callID, connectedAt: Date())
    }

    /// Report the outgoing call's transport/ringing stage, never a media connection.
    func markStartedConnecting(callID: UUID) {
        lock.lock()
        let owned = activeCallID
        lock.unlock()
        guard owned == callID else { return }
        provider.reportOutgoingCall(with: callID, startedConnectingAt: Date())
    }
    /// A late wake claim must not end a newer CallKit presentation.
    func stopWakeUp(callID: UUID, reason: CXCallEndedReason) {
        guard activeCallID == callID else { return }
        stop(reason: reason)
    }

    /// Satisfy the PushKit reporting requirement without replacing the current call.
    func reportUnavailableWakeUp(callID: UUID) {
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: "Serein contact")
        provider.reportNewIncomingCall(with: callID, update: update) { [weak self] error in
            guard error == nil else { return }
            Task { @MainActor in
                self?.provider.reportCall(with: callID, endedAt: Date(), reason: .unanswered)
            }
        }
    }

    /// Stop ringing/presentation for any reason that did not come from CallKit.
    func stop(reason: CXCallEndedReason = .remoteEnded, keepIdentity: Bool = false) {
        lock.lock()
        let callID = activeCallID
        if !keepIdentity {
            activeCallID = nil
            onAnswer = nil
            onDecline = nil
            reportedConnected = false
        }
        lock.unlock()
        guard let callID else { return }
        provider.reportCall(with: callID, endedAt: Date(), reason: reason)
    }

    // MARK: - CXProviderDelegate

    // CallKit invokes these on the main queue configured in init. The delegate
    // requirements are nonisolated, so each callback hops to the main actor where
    // the provider state and coordinator live.
    nonisolated func providerDidReset(_ provider: CXProvider) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            let end = self.onDecline
            self.activeCallID = nil
            self.onAnswer = nil
            self.onDecline = nil
            self.reportedConnected = false
            end?()
        }
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXStartCallAction) {
        Task { @MainActor [weak self] in
            guard let self else { action.fail(); return }
            guard self.activeCallID == action.callUUID, Self.reconcileAction()?.end == true else { action.fail(); return }
            do { try self.configureAudioSession() }
            catch { action.fail(); self.onDecline?(); return }
            self.markStartedConnecting(callID: action.callUUID)
            action.fulfill()
        }
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXAnswerCallAction) {
        Task { @MainActor [weak self] in
            guard let self else { action.fail(); return }
            guard self.activeCallID == action.callUUID, Self.reconcileAction()?.answer == true,
                  let answer = self.onAnswer else { action.fail(); return }
            do { try self.configureAudioSession() }
            catch { action.fail(); return }
            answer()
            action.fulfill()
        }
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXEndCallAction) {
        Task { @MainActor [weak self] in
            guard let self, self.activeCallID == action.callUUID, let decline = self.onDecline else { action.fail(); return }
            decline()
            action.fulfill()
        }
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXSetMutedCallAction) {
        Task { @MainActor [weak self] in
            guard let self, self.activeCallID == action.callUUID,
                  let coordinator = Self.activeCoordinator,
                  coordinator.callKitActionAllowed else { action.fail(); return }
            coordinator.setMutedFromCallKit(action.isMuted)
            action.fulfill()
        }
    }

    nonisolated func provider(_ provider: CXProvider, didActivate audioSession: AVAudioSession) {
        Task { @MainActor [weak self] in
            guard let self, self.activeCallID != nil else { return }
            Self.activeCoordinator?.audioSessionActivated()
        }
    }

    nonisolated func provider(_ provider: CXProvider, didDeactivate audioSession: AVAudioSession) {
        Task { @MainActor in Self.activeCoordinator?.audioSessionDeactivated() }
    }
}
