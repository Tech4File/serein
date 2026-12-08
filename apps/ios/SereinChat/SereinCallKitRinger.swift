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
final class SereinCallKitRinger: NSObject, CXProviderDelegate {
    static let shared = SereinCallKitRinger()

    private let provider: CXProvider
    private var activeCallID: UUID?
    private var onAnswer: (() -> Void)?
    private var onDecline: (() -> Void)?
    private var reportedConnected = false
    private let lock = NSLock()

    override private init() {
        let configuration = CXProviderConfiguration()
        configuration.supportsVideo = false          // video calling is not implemented
        configuration.maximumCallGroups = 1
        configuration.maximumCallsPerCallGroup = 1
        configuration.supportedHandleTypes = [.generic]
        configuration.includesCallsInRecents = false
        provider = CXProvider(configuration: configuration)
        super.init()
        provider.setDelegate(self, queue: .main)
    }

    /// Report the invite. iOS rings and shows the system call UI; if reporting
    /// fails (for example CallKit is unavailable in the host environment) the
    /// in-app incoming call sheet remains the only presentation.
    @discardableResult
    /// Give CallKit the app's name. Without this the provider presents calls as an unknown app.
    func start() {
        let configuration = CXProviderConfiguration(localizedName: "Serein")
        configuration.supportsVideo = false
        configuration.maximumCallGroups = 1
        configuration.maximumCallsPerCallGroup = 1
        configuration.supportedHandleTypes = [.generic]
        provider = CXProvider(configuration: configuration)
        provider.setDelegate(self, queue: nil)
    }

    func reportIncoming(callID: UUID, callerName: String,
                        onAnswer: @escaping () -> Void, onDecline: @escaping () -> Void) -> Bool {
        stop(reason: .remoteEnded, keepIdentity: false)
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: callerName.isEmpty ? "Serein contact" : callerName)
        update.localizedCallerName = callerName
        update.hasVideo = false
        update.supportsHolding = false
        update.supportsGrouping = false
        update.supportsUngrouping = false
        update.supportsDTMF = false
        lock.lock()
        activeCallID = callID
        self.onAnswer = onAnswer
        self.onDecline = onDecline
        reportedConnected = false
        lock.unlock()
        provider.reportNewIncomingCall(with: callID, update: update) { [weak self] error in
            guard error != nil else { return }
            // The OS refused to present the call; stop owning a call identifier
            // that the system does not know about.
            self?.stop(reason: .failed, keepIdentity: false)
        }
        return true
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
        update.hasVideo = false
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

    func providerDidReset(_ provider: CXProvider) {
        lock.lock()
        activeCallID = nil
        onAnswer = nil
        onDecline = nil
        reportedConnected = false
        lock.unlock()
    }

    func provider(_ provider: CXProvider, perform action: CXAnswerCallAction) {
        lock.lock()
        let answer = onAnswer
        lock.unlock()
        answer?()
        action.fulfill(withDateConnected: Date())
    }

    func provider(_ provider: CXProvider, perform action: CXEndCallAction) {
        lock.lock()
        let decline = onDecline
        lock.unlock()
        decline?()
        action.fulfill()
    }

    func provider(_ provider: CXProvider, perform action: CXSetMutedCallAction) {
        // Mute stays owned by SereinCallAudioMedia; CallKit only mirrors it.
        action.fulfill()
    }

    func provider(_ provider: CXProvider, didActivate audioSession: AVAudioSession) {
        // SereinCallAudioMedia owns audio-session activation; nothing to do.
    }

    func provider(_ provider: CXProvider, didDeactivate audioSession: AVAudioSession) {
        // SereinCallAudioMedia deactivates on teardown; nothing to do.
    }
}
