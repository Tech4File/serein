import Foundation
import PushKit
import UIKit

/// The iOS half of a call wake-up: a PushKit VoIP token, delivered to the server, redeemed once.
///
/// This is the counterpart of `SereinRingReceiver.java` on Android and of `web-push.js` in a
/// browser, and it obeys the same three rules:
///
/// 1. **The wake-up carries no call.** A VoIP push is an 18-byte envelope — version, kind, nonce —
///    and nothing else. No caller name, no call id, no video flag. Whoever can see the push
///    (Apple included) learns only that *something* happened for this device.
/// 2. **The device redeems the nonce over its own session.** `SereinAPI` performs the claim; the
///    caller name and the media mode only become visible once the account session has answered.
/// 3. **Report to CallKit immediately, or Apple will kill the app.** From iOS 13 a VoIP push must
///    result in `reportNewIncomingCall` before the handler returns, so the notification is
///    reported first and the claim refines it afterwards; a claim that resolves to nothing ends
///    the reported call instead of leaving a phantom ring on the lock screen.
///
/// Nothing here links a third-party SDK: PushKit ships with iOS. Registering a VoIP token needs
/// the `aps-environment` entitlement and a certificate from the account holder's Apple
/// developer team — an account requirement the server side does not impose, because the server
/// only ever stores the token it is given.
@MainActor
final class SereinVoipPush: NSObject, PKPushRegistryDelegate {
    /// The size of the shared envelope. Mirrors `RING_PUSH_BYTES` in the core and
    /// `PAYLOAD_BYTES` in the Android receiver; the three must agree.
    static let payloadBytes = 18
    private static let payloadVersion: UInt8 = 1
    private static let payloadKindInvite: UInt8 = 1
    private static let nonceBytes = 16

    /// Called with the invitation the claim produced, or nil when the invitation is gone. The
    /// router decides what to do with it; this class never touches call state itself.
    var onClaim: ((SereinCallHubEvent?) -> Void)?
    /// Called when the push is a wake-up but the session cannot claim it (signed out, expired).
    var onUnclaimed: (() -> Void)?
    /// Report synchronously. A busy router reports and ends the extra presentation without claiming it.
    var onWakeUpReport: (() -> Bool)?
    var onOverlappingWakeUp: (() -> Void)?
    private var claiming = false

    private var registry: PKPushRegistry?
    private weak var api: SereinAPI?
    private var pendingNonce: String?

    /// Start PushKit. Safe to call more than once; the registry is created once.
    func start(api: SereinAPI) {
        self.api = api
        guard registry == nil else { return }
        let registry = PKPushRegistry(queue: .main)
        registry.delegate = self
        registry.desiredPushTypes = [.voIP]
        self.registry = registry
    }

    /// The token this device last received, if any. The app posts it on sign-in and after a
    /// rotation; the server keys it to the device row, exactly like an APNs or Web Push endpoint.
    private(set) var tokenDescription: String?

    /// A token that PushKit issued while the app had no session.
    ///
    /// PushKit always answers `didUpdate` shortly after launch, which is usually *before* a
    /// signed-out user has signed in — so a token obtained at launch was being dropped: the
    /// phone looked reachable to itself and to nobody else. Keeping it here means the next
    /// sign-in can post it, and the device becomes ringable without waiting for a rotation.
    private var unregisteredToken: String?

    /// Post any token that arrived before the session existed. Returns true when one was sent.
    @discardableResult
    func registerIfPending() -> Bool {
        guard let token = unregisteredToken ?? tokenDescription, api != nil else { return false }
        Task { await register(token: token) }
        return true
    }

    // MARK: - PKPushRegistryDelegate

    func pushRegistry(_ registry: PKPushRegistry, didUpdate credentials: PKPushCredentials, for type: PKPushType) {
        guard type == .voIP else { return }
        let token = credentials.token.map { String(format: "%02x", $0) }.joined()
        // 32 bytes of hexadecimal. Anything else is not a token PushKit would have produced, and
        // registering it would make the phone look reachable with an address nothing can ring.
        guard credentials.token.count == 32, !token.isEmpty else { return }
        tokenDescription = token
        Task { await register(token: token) }
    }

    func pushRegistry(_ registry: PKPushRegistry, didInvalidatePushTokenFor type: PKPushType) {
        guard type == .voIP else { return }
        tokenDescription = nil
        // Tell the server to forget it rather than leaving a row that will fail on the next call.
        Task { await clearRegistration() }
    }

    func pushRegistry(_ registry: PKPushRegistry, didReceiveIncomingPushWith payload: PKPushPayload, for type: PKPushType, completion: @escaping () -> Void) {
        guard type == .voIP else { completion(); return }
        guard let nonce = Self.decodeNonce(payload.dictionaryPayload) else {
            // Not a wake-up this build understands. Apple's rule is about *VoIP* pushes: a
            // payload that is not one must not be reported as a call, but the completion handler
            // must still run or the system will throttle the app's pushes.
            completion()
            return
        }
        // Report before this handler returns: iOS 13+ stops trusting an app whose VoIP pushes
        // do not produce a CallKit call. The report is generic because the envelope carries no
        // caller; the claim refines it a moment later.
        if claiming {
            onOverlappingWakeUp?()
            completion()
            return
        }
        let shouldClaim = onWakeUpReport?() == true
        if shouldClaim { claiming = true }
        completion()
        if shouldClaim { Task { await claim(nonce: nonce) } }
    }

    // MARK: - The network half

    private func register(token: String) async {
        guard let api else {
            // No session yet: remember the token so sign-in can post it.
            unregisteredToken = token
            return
        }
        // An APNs VoIP token is a token, not a subscription: no p256dh, no auth secret.
        do {
            _ = try await api.registerVoipPushToken(token)
            unregisteredToken = nil
        } catch {
            // A failed registration is not fatal, but it is not nothing either: keep the token
            // so the next sign-in or foreground pass posts it, and the app keeps working in the
            // foreground meanwhile.
            unregisteredToken = token
        }
    }

    private func clearRegistration() async {
        unregisteredToken = nil
        guard let api else { return }
        _ = try? await api.clearPushEndpoint()
    }

    /// Redeem the nonce. The claim is what turns an envelope into a caller name, and it is the
    /// only place this device learns whether the invitation is still live.
    private func claim(nonce: String) async {
        defer { claiming = false }
        guard let api else { onUnclaimed?(); return }
        pendingNonce = nonce
        do {
            let claim = try await api.claimRing(nonce: nonce)
            pendingNonce = nil
            onClaim?(claim.invitation)
        } catch SereinRingClaimError.noInvitation {
            // The call ended, was withdrawn, or another device of this account won the race. A
            // reported call that resolves to nothing must be ended, not left ringing.
            pendingNonce = nil
            onClaim?(nil)
        } catch SereinRingClaimError.notSignedIn {
            // Keep the nonce: after the user signs in the same invitation may still be live, and
            // the coordinator can offer it rather than making the user ask for a second call.
            onUnclaimed?()
        } catch {
            pendingNonce = nil
            onClaim?(nil)
        }
    }

    /// Retry the last unclaimed nonce after a sign-in. Returns true when there was one.
    @discardableResult
    func retryPendingClaim() -> Bool {
        guard !claiming, let nonce = pendingNonce else { return false }
        guard onWakeUpReport?() == true else { return false }
        claiming = true
        pendingNonce = nil
        Task { await claim(nonce: nonce) }
        return true
    }

    // MARK: - The envelope

    /// Decode one 18-byte envelope from the PushKit payload.
    ///
    /// The server sends the envelope as base64url under `serein`, the same bytes it sends to
    /// Android and to a browser, so all three clients agree on one decoder. A payload of the
    /// wrong length, the wrong version, the wrong kind or an all-zero nonce is not a call.
    static func decodeNonce(_ payload: [AnyHashable: Any]) -> String? {
        guard let encoded = payload["serein"] as? String, !encoded.isEmpty else { return nil }
        var base64 = encoded.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64 += "=" }
        guard let raw = Data(base64Encoded: base64), raw.count == payloadBytes else { return nil }
        let bytes = [UInt8](raw)
        guard bytes[0] == payloadVersion, bytes[1] == payloadKindInvite else { return nil }
        let nonce = Array(bytes[2..<(2 + nonceBytes)])
        guard nonce.contains(where: { $0 != 0 }) else { return nil }
        return Data(nonce).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// What a failed claim means to a ringing phone.
enum SereinRingClaimError: Error {
    /// The invitation is gone: ended, withdrawn, expired, or claimed by another device.
    case noInvitation
    /// The device has no usable session, so it cannot redeem the nonce yet.
    case notSignedIn
}
