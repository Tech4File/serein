import CallKit
import Foundation
import UIKit

/// Routes a PushKit wake-up to the conversation that can actually answer it.
///
/// A VoIP push arrives at the *app*, not at a screen: the person may be on the lock screen, in a
/// different conversation, or in none. `SereinVoipPush` decodes the envelope and redeems the
/// nonce; this object decides what the result means and is the only place that knows about both
/// CallKit and the conversation coordinator.
///
/// The rules, in order:
///
/// 1. **Report before asking.** CallKit must be told about a VoIP push before the handler
///    returns, so a report happens immediately with the only handle a wake-up can honestly
///    supply. The caller's name is not in the push and is never invented here.
/// 2. **End what cannot be answered.** When the claim comes back empty, the reported call is
///    ended. A lock screen offering an answer to a call that no longer exists is worse than no
///    call at all.
/// 3. **Hand the live invitation to the coordinator.** If a conversation for that contact is on
///    screen it is offered directly; otherwise it waits for the next `attach`, and the CallKit
///    call stays up until then or until it is declined.
@MainActor
final class SereinWakeUpRouter {
    static let shared = SereinWakeUpRouter()

    private let ringer = SereinCallKitRinger.shared
    private let voip = SereinVoipPush()
    private weak var conversation: SereinCallCoordinator?
    private weak var api: SereinAPI?
    /// An invitation waiting for a conversation that can answer it.
    private var heldInvitation: SereinCallHubEvent?
    /// Volatile link from the generic local notification to the device-bound claim.
    private var reportedCallID: UUID?
    private var claimedCallID: UUID?

    private init() { }

    /// Called once at launch. Safe to call again: PushKit registration is idempotent.
    func start(api: SereinAPI) {
        self.api = api
        voip.onClaim = { [weak self] invitation in self?.resolved(invitation) }
        voip.onUnclaimed = { [weak self] in self?.resolved(nil) }
        voip.onWakeUpReport = { [weak self] in self?.reportWakeUp() ?? false }
        voip.onOverlappingWakeUp = { [weak self] in self?.ringer.reportUnavailableWakeUp(callID: UUID()) }
        voip.start(api: api)
    }

    /// The account just became signed in.
    ///
    /// Two things were waiting for it: a PushKit token PushKit issued before the session
    /// existed (without this the phone is not ringable until the token rotates), and an
    /// invitation whose nonce could not be redeemed because there was nobody to redeem it as.
    func signedIn(api: SereinAPI) {
        self.api = api
        voip.start(api: api)
        voip.registerIfPending()
        voip.retryPendingClaim()
    }

    /// A conversation came on screen and can answer. Takes any held invitation with it.
    func attach(conversation: SereinCallCoordinator, api: SereinAPI) {
        self.conversation = conversation
        self.api = api
        if let invitation = heldInvitation {
            heldInvitation = nil
            updateHandle(for: invitation)
            conversation.offerWokenInvitation(invitation)
        }
    }

    func detach(conversation: SereinCallCoordinator) {
        if self.conversation === conversation { self.conversation = nil }
    }

    /// A VoIP push arrived with a valid nonce: report now, refine when the claim answers.
    func reportWakeUp() -> Bool {
        let callID = UUID()
        guard SereinCallKitRinger.activeCoordinator == nil, reportedCallID == nil else {
            ringer.reportUnavailableWakeUp(callID: callID)
            return false
        }
        reportedCallID = callID
        ringer.reportIncoming(callID: callID, callerName: "Serein contact", onAnswer: { [weak self] in
            Task { @MainActor in
                // Answering from CallKit is only meaningful once the coordinator holds the
                // invitation; if it does not, the call is ended rather than left pretending.
                self?.finishReportedCall(reason: .unanswered)
            }
        }, onDecline: { [weak self] in
            Task { @MainActor in
                guard let self, self.reportedCallID == callID else { return }
                self.finishReportedCall(reason: .declinedElsewhere)
            }
        })
        return true
    }

    /// The claim finished. `nil` means the invitation is gone.
    private func resolved(_ invitation: SereinCallHubEvent?) {
        guard let invitation else {
            // The call ended, was answered on another device, or was withdrawn while this phone
            // was waking. Nothing is shown and the reported call is ended.
            finishReportedCall()
            return
        }
        guard reportedCallID != nil else { return }
        claimedCallID = invitation.callID
        updateHandle(for: invitation)
        if let coordinator = conversation {
            coordinator.offerWokenInvitation(invitation)
        } else {
            heldInvitation = invitation
        }
    }

    /// Put the real caller name on the reported call, once the claim has named them.
    private func updateHandle(for invitation: SereinCallHubEvent) {
        guard let callID = reportedCallID, let api else { return }
        let caller = invitation.callerUserID.uuidString.lowercased()
        let name = api.contacts.first(where: { $0.user_id.lowercased() == caller })?.display_name
        ringer.updateCallerName(callID: callID, callerName: (name?.isEmpty == false ? name! : "Serein contact"))
    }

    func takeReportedCallID(for callID: UUID) -> UUID? {
        guard claimedCallID == callID, let reportedCallID else { return nil }
        self.reportedCallID = nil
        claimedCallID = nil
        return reportedCallID
    }

    /// The call is over, whichever way it ended.
    func finishReportedCall(reason: CXCallEndedReason = .remoteEnded) {
        heldInvitation = nil
        if let reportedCallID { ringer.stopWakeUp(callID: reportedCallID, reason: reason) }
        reportedCallID = nil
        claimedCallID = nil
    }
}
