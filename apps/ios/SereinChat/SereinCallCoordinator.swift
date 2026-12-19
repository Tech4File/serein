import AVFoundation
import Foundation
import Combine
import CryptoKit

/// Drives one authenticated 1:1 call over the inbuilt QUIC/MOQT client.
///
/// Scope of this implementation: the complete signed control plane (invite,
/// answer, decline, leave, end), private hub-event validation, local pinned
/// device resolution, the two-layer endpoint key handshake, membership-epoch
/// verification and endpoint key confirmation, then the Opus/PCM audio media
/// plane. `Connected` is reported only after both capture and playback frames
/// have been proven in the shared core; until then the phase stays at
/// `Connecting…`. Native video has separate readiness; group join remains disabled.
/// Call state is volatile only: it is never persisted or written to the
/// database, and no fallback transport, HTTP control path or P2P path exists.
@MainActor
final class SereinCallCoordinator: ObservableObject {
    enum Phase: Equatable {
        case idle
        case preparing
        case dialing
        case ringing
        case connecting
        /// The authenticated session dropped inside a confirmed call; audio is paused
        /// and the call may only return to `.connected` through a full proof cycle.
        case reconnecting
        case connected
        case mediaUnavailable
        case ended
        case failed(String)

        var isBusy: Bool {
            switch self {
            case .preparing, .dialing, .ringing, .connecting, .reconnecting, .connected: return true
            case .idle, .mediaUnavailable, .ended, .failed: return false
            }
        }
    }

    @Published private(set) var phase: Phase = .idle
    @Published private(set) var statusText = ""
    @Published private(set) var peerName = ""
    @Published private(set) var mediaMode: UInt8 = 1
    @Published private(set) var isCaller = false
    @Published private(set) var keysConfirmed = false
    /// True only after the hub confirms the invitation was delivered to the peer
    /// device, which is the only honest moment to show "Ringing…".
    @Published private(set) var inviteDelivered = false
    /// Elapsed connected time preserved across a reconnect so the timer resumes,
    /// it never restarts from zero and never runs while not Connected.
    @Published private(set) var pausedElapsed: TimeInterval = 0
    /// True when the ringing invitation belongs to a group call this build cannot join.
    @Published private(set) var incomingIsGroup = false
    @Published private(set) var hubMemberJoined = false
    // The hub may admit a peer before this actor completes the pinned handshake.
    // Hold the new epoch until the local setup transcript is initialized.
    private var pendingJoinedEvent: SereinCallHubEvent?
    @Published private(set) var incomingInvite: SereinCallHubEvent?
    /// An invitation that came from a wake-up claim and had no transport to be offered on yet.
    private var pendingWokenInvitation: SereinCallHubEvent?
    @Published private(set) var callID: UUID?
    @Published private(set) var transportState: SereinCallConnectionController.State = .idle
    @Published private(set) var mediaConnected = false
    @Published private(set) var muted = false
    @Published private(set) var speakerEnabled = false
    private var mutedBeforeAudioDeactivation = false
    private var resumeAudioOnSystemActivation = false
    @Published private(set) var outgoingPreview: UInt8?
    @Published private(set) var video: SereinCallVideoMedia?
    @Published private(set) var remoteVideoVisible = false
    @Published private(set) var cameraEnabled = false
    @Published private(set) var videoStatus = ""
    private var cameraConsent = false

    /// CallKit may act only on this live conversation's current call.
    var callKitActionAllowed: Bool { SereinCallKitRinger.activeCoordinator === self && phase.isBusy }
    private var audioSessionActive = false
    private var ownsAudioSession = false
    private var requestedCallKitVideo: Bool?
    private var invitedDeviceIDs: Set<UUID> = []

    func setMutedFromCallKit(_ value: Bool) {
        guard phase == .connected, let audio else { return }
        audio.setMuted(value)
        muted = audio.isMuted
    }

    func audioSessionActivated() {
        audioSessionActive = true
        if resumeAudioOnSystemActivation {
            resumeAudioOnSystemActivation = false
            statusText = "iOS reactivated the call audio session. Reattaching encrypted audio."
        }
        startAudioIfPossible()
    }

    func audioSessionDeactivated() {
        audioSessionActive = false
        ownsAudioSession = false
        resumeAudioOnSystemActivation = true
        mutedBeforeAudioDeactivation = muted
        if phase == .connected {
            statusText = "iOS deactivated the call audio session. Encrypted audio is paused until the system permits it again."
        }
        stopVideo()
        audio?.stop()
        audio = nil
        mediaConnected = false
        connectedAt = nil
        if phase == .connected { phase = .connecting }
        resetMediaReadiness()
        muted = mutedBeforeAudioDeactivation
    }

    /// Device validation is required before advertising H.264 from release builds.
    nonisolated static let nativeVideoAvailable: Bool = {
        #if DEBUG
        return SereinCallVideoCodec.isSupported()
        #else
        return false
        #endif
    }()

    private var engine: SereinChatEngine?
    private var api: SereinAPI?
    private var controller: SereinCallConnectionController?
    private var sessionControl: SereinCallSessionControl?
    private var consumer: SereinCallControlConsumer?
    private var handshake: SereinCallHandshakeCoordinator?
    private var lifecycle: SereinCoreBridge.CallLifecycle?
    private var audio: SereinCallAudioMedia?
    private var connectedAt: Date?
    private var deferredControls: [SereinVerifiedCallSetupControl] = []
    private var readiness: SereinCoreBridge.MediaReadiness?
    private var earlyReadiness: SereinVerifiedCallSetupControl?
    private var readinessPeerDeclared = false
    private var readinessLocalEvidence = false
    private var readinessProofSent = false
    private var readinessCompleted = false
    private var membershipEpoch: UInt64 = 1
    private var localDeviceID: UUID?
    private var localUserID: UUID?
    private var peerDeviceID: UUID?
    private var deadlineTask: Task<Void, Never>?
    private var generation = 0

    private static let ringDeadlineSeconds: UInt64 = 120
    /// Bounded reconnect window. The shared lifecycle pauses the connected timer
    /// and clears every setup gate, so nothing can claim Connected until the
    /// peer's authenticated session and the media path are revalidated.
    private static let reconnectGraceSeconds: UInt64 = 20
    /// Owns the bounded reconnect proof exchange; nil outside a reconnect window.
    private var rejoinDriver: SereinCallRejoinDriver?
    private static let setupDeadlineSeconds: UInt64 = 60
    private static let maxDeferredControls = 8
    /// Audio profile 2 = raw PCM16 16 kHz mono in 20 ms frames (see SereinCallAudioMedia).
    static let audioProfile: UInt16 = 2

    // MARK: - Wiring

    func attach(engine: SereinChatEngine, api: SereinAPI) {
        guard self.engine !== engine else { return }
        teardown(keepStatus: true)
        self.engine = engine
        self.api = api
        peerName = engine.peerDisplayName
    }

    /// Called by the conversation view with the raw bounded event batch that
    /// the QUIC/MOQT poll pump produced. Non-call messages are ignored.
    func handleEventBatch(_ data: Data) {
        guard data.count <= 128 * 1024,
              let batch = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return }
        for raw in batch {
            if let video, video.handle(raw) { continue }
            if let media = audio, media.handle(raw) { continue }
            guard let event = try? SereinCallSessionControl.decodeHubEvent(raw) else { continue }
            handle(event)
        }
    }

    /// Keeps one authenticated QUIC/MOQT session open while the conversation is
    /// on screen so signed invites for it can arrive. Failure is silent here:
    /// call actions remain unavailable and every action reports its own error.
    func listenForInvites() async {
        guard let api else { return }
        let connection = makeController(api: api)
        guard connection.state != .transportReady else { return }
        try? await connection.connectAndWait()
    }

    // MARK: - Outgoing

    func openOutgoingPreview(mediaMode: UInt8) {
        guard phase == .idle, mediaMode == 1 || (mediaMode == 2 && Self.nativeVideoAvailable) else { return }
        outgoingPreview = mediaMode
    }

    func cancelOutgoingPreview() { outgoingPreview = nil }

    /// Picture-in-Picture is offered only while a decoded remote frame is rendering.
    func startPictureInPicture() { video?.startPictureInPicture() }
    func setVideoRenderingAllowed(_ allowed: Bool) { video?.setRenderingAllowed(allowed) }

    func startCall(mediaMode: UInt8) async {
        guard phase == .idle else { return }
        guard let engine, let api else {
            phase = .failed("This conversation is not ready for calling.")
            return
        }
        guard mediaMode == 1 || (mediaMode == 2 && Self.nativeVideoAvailable) else {
            phase = .failed("The native video profile is not available on this device and build.")
            return
        }
        guard engine.ready, let localUserID = engine.callLocalUserID,
              let localDeviceID = engine.callLocalDeviceID, let peerUserID = engine.callPeerUserID else {
            phase = .failed("Sign in again and open a fully keyed conversation before calling.")
            return
        }
        let devices = engine.callEligiblePeerDeviceIDs
        guard !devices.isEmpty else {
            phase = .failed("No app-checked, locally pinned recipient device is available for a call.")
            return
        }
        generation += 1
        let callGeneration = generation
        self.localUserID = localUserID
        self.localDeviceID = localDeviceID
        self.mediaMode = mediaMode
        isCaller = true
        peerName = engine.peerDisplayName
        phase = .preparing
        outgoingPreview = nil
        statusText = "Checking call permissions…"
        incomingInvite = nil
        keysConfirmed = false
        hubMemberJoined = false
        pendingJoinedEvent = nil
        inviteDelivered = false
        rejoinDriver = nil
        pausedElapsed = 0
        incomingIsGroup = false

        let allowed = await Self.requestCallPermissions(video: mediaMode == 2)
        guard callGeneration == generation, phase == .preparing else { return }
        guard allowed else {
            phase = .failed("Required call permission was denied. Enable it in Settings or choose an audio call.")
            statusText = "No invitation was sent and no media was captured."
            return
        }
        cameraConsent = mediaMode == 2
        cameraEnabled = cameraConsent
        statusText = "Opening an authenticated QUIC/MOQT session…"
        let connection = makeController(api: api)
        do {
            try await connection.connectAndWait()
            guard callGeneration == generation, phase == .preparing else { return }
            let signingKey = try engine.callSigningKey()
            let control = try connection.makeSessionControl(signingKey: signingKey, localDeviceID: localDeviceID)
            consumer = try makeConsumer(engine: engine, peerUserID: peerUserID,
                                        devices: devices, localDeviceID: localDeviceID)
            sessionControl = control
            guard SereinCallKitRinger.activeCoordinator == nil else {
                throw SereinCoreBridge.RatchetError.unavailable
            }
            let callID = UUID()
            self.callID = callID
            SereinCallKitRinger.activeCoordinator = self
            SereinCallKitRinger.shared.startOutgoing(callID: callID, peerName: peerName, hasVideo: mediaMode == 2) { [weak self] in
                Task { @MainActor in
                    guard let self, self.callID == callID else { return }
                    await self.endCall()
                }
            }
            membershipEpoch = 1
            let callBytes = Self.uuidBytes(callID)
            lifecycle = try SereinCoreBridge.CallLifecycle(callID: callBytes, localDeviceID: Self.uuidBytes(localDeviceID))
            invitedDeviceIDs = Set(devices)
            try control.createOneToOne(callID: callID, recipientUserID: peerUserID,
                                       recipientDeviceIDs: devices, mediaMode: mediaMode)
            phase = .dialing
            statusText = "Calling \(engine.peerDisplayName)…"
            if let invited = control.lastRecipientDeviceID {
                peerDeviceID = invited
                try? lifecycle?.inviteDelivered(deviceID: Self.uuidBytes(invited))
            }
            startDeadline(seconds: Self.ringDeadlineSeconds, generation: callGeneration) {
                "No answer. The call was ended after \(Self.ringDeadlineSeconds) seconds."
            }
        } catch {
            fail(callGeneration, message: Self.describe(error))
        }
    }

    // MARK: - Incoming

    func acceptIncoming(withVideo: Bool = true) async {
        guard phase == .ringing, callKitActionAllowed, let invite = incomingInvite,
              let control = sessionControl, let localDeviceID else { return }
        guard !incomingIsGroup else {
            // Group calls need the group key/epoch-rekey protocol: never fake a join.
            await declineIncoming(message: "Group calling is not implemented in this iOS build.")
            return
        }
        generation += 1
        let callGeneration = generation
        phase = .connecting
        statusText = "Checking call permissions…"
        let videoRequested = invite.mediaModeByte == 2 && withVideo && Self.nativeVideoAvailable
        let allowed = await Self.requestCallPermissions(video: videoRequested)
        guard callGeneration == generation, phase == .connecting, incomingInvite?.callID == invite.callID else { return }
        guard allowed else {
            await declineIncoming(message: "Required permission was denied. No media was captured.")
            return
        }
        cameraConsent = videoRequested
        cameraEnabled = videoRequested
        mediaMode = videoRequested ? 2 : 1
        statusText = "Answering over the authenticated QUIC/MOQT session…"
        do {
            if !SereinCallKitRinger.shared.hasActiveCall, !audioSessionActive {
                let session = AVAudioSession.sharedInstance()
                try session.setCategory(.playAndRecord, mode: .voiceChat,
                                        options: [.allowBluetooth, .defaultToSpeaker])
                try session.setActive(true)
                ownsAudioSession = true
                audioSessionActive = true
            }
            try control.answerInvite(invite, acceptVideo: videoRequested)
            let callBytes = Self.uuidBytes(invite.callID)
            let localBytes = Self.uuidBytes(localDeviceID)
            if lifecycle == nil {
                lifecycle = try SereinCoreBridge.CallLifecycle(callID: callBytes, localDeviceID: localBytes)
                try lifecycle?.inviteDelivered(deviceID: localBytes)
                try lifecycle?.answerWon(deviceID: localBytes)
            }
            peerDeviceID = invite.callerDeviceID
            incomingInvite = nil
            statusText = "Waiting for authenticated endpoint key setup…"
            startDeadline(seconds: Self.setupDeadlineSeconds, generation: callGeneration) {
                "Endpoint setup did not finish within \(Self.setupDeadlineSeconds) seconds."
            }
        } catch {
            fail(callGeneration, message: Self.describe(error))
        }
    }

    func declineIncoming() async {
        guard phase == .ringing else { return }
        await declineIncoming(message: nil)
    }

    /// In-app and lock-screen answers both go through CallKit audio activation.
    func requestIncomingAnswer(withVideo: Bool) {
        guard phase == .ringing, !incomingIsGroup, callKitActionAllowed,
              requestedCallKitVideo == nil, let callID else { return }
        requestedCallKitVideo = withVideo
        let submitted = SereinCallKitRinger.shared.requestAnswer { [weak self] in
            guard let self, self.callID == callID, self.phase == .ringing else { return }
            self.requestedCallKitVideo = nil
            self.statusText = "iOS could not answer this call. No media was started."
        }
        if !submitted {
            // CallKit presentation failed or was unavailable. The in-app sheet may still
            // answer, but then this coordinator owns the audio-session activation.
            requestedCallKitVideo = nil
            Task { await self.acceptIncoming(withVideo: withVideo) }
        }
    }

    func acceptIncomingFromCallKit() async {
        let withVideo = requestedCallKitVideo ?? true
        requestedCallKitVideo = nil
        await acceptIncoming(withVideo: withVideo)
    }

    private func declineIncoming(message: String?) async {
        generation += 1
        let invite = incomingInvite
        incomingInvite = nil
        if let invite, let control = sessionControl {
            try? control.declineInvite(invite)
        }
        teardown(keepStatus: false)
        phase = .idle
        statusText = message ?? ""
    }

    func dismissTerminal() {
        guard !phase.isBusy else { return }
        teardown(keepStatus: false)
        phase = .idle
        statusText = ""
    }

    // MARK: - Hang up

    func endCall() async {
        guard phase != .idle else { return }
        generation += 1
        let call = callID
        let epoch = membershipEpoch
        let peer = peerDeviceID
        let control = sessionControl
        let wasCaller = isCaller
        // Stop capture immediately, but keep the authenticated control channel open until
        // the signed leave/end has been attempted. Teardown closes both control and transport.
        audio?.stop()
        audio = nil
        var sent = false
        if let call, let peer, let control {
            do {
                if wasCaller { try control.endCall(callID: call, membershipEpoch: epoch, peerDeviceID: peer) }
                else { try control.leaveCall(callID: call, membershipEpoch: epoch, peerDeviceID: peer) }
                sent = true
            } catch { sent = false }
        }
        teardown(keepStatus: false)
        phase = .ended
        statusText = sent ? "Call ended." : "Local audio stopped; the end request could not be confirmed."
    }

    func clearEndedNotice() {
        if phase == .ended { phase = .idle; statusText = "" }
    }

    // MARK: - Hub events

    private func handle(_ event: SereinCallHubEvent) {
        switch event.kind {
        case "invite":
            receiveInvite(event)
        case "calling":
            guard isCaller, event.callID == callID else { return }
            inviteDelivered = true
            statusText = "Ringing on \(peerName)'s pinned device…"
        case "participant_connecting":
            Task { await beginEndpointSetup(with: event) }
        case "participant_joined":
            guard event.callID == callID, phase == .ringing || phase == .dialing || phase == .connecting else { return }
            guard event.membershipEpoch > membershipEpoch else { return }
            guard !hubMemberJoined, pendingJoinedEvent == nil,
                  event.membershipEpoch - membershipEpoch == 1 else {
                fail(generation, message: "Invalid or stale hub membership epoch; call setup stopped.")
                return
            }
            if handshake == nil || lifecycle == nil {
                pendingJoinedEvent = event
            } else {
                do { try applyJoinedEpoch(event) }
                catch { fail(generation, message: "Hub membership could not be verified: \(Self.describe(error))"); return }
            }
            statusText = keysConfirmed
                ? "Endpoint keys confirmed. Starting encrypted audio…"
                : "Peer joined the hub. Completing authenticated endpoint setup…"
            startAudioIfPossible()
        case "control":
            Task { await acceptRelayedControl(event) }
        case "declined":
            finishUnexpected(event, message: "\(peerName) declined the call.")
        case "setup_failed":
            finishUnexpected(event, message: "Endpoint key setup failed. The call was terminated.")
        case "participant_left":
            finishUnexpected(event, message: "\(peerName) left the call.")
        case "ended":
            finishUnexpected(event, message: "The call was ended.")
        case "expired":
            finishUnexpected(event, message: "The call invitation expired before it was answered.")
        case "security_ended":
            // The hub destroyed the room: nothing may continue on it.
            finishUnexpected(event, message: "The hub ended this call for security reasons. Start a new call with fresh keys.")
        case "seat_taken":
            if let mine = localDeviceID, event.senderDeviceID == mine { return }
            finishUnexpected(event, message: "This call was answered on another of your devices. One account holds one seat per call.")
        case "call_refused":
            // `senderUserID` names the account that is already inside another call.
            let localUserID = engine?.callLocalUserID
            let busyIsSelf = localUserID != nil && event.senderUserID != nil && event.senderUserID == localUserID
            finishUnexpected(event, message: busyIsSelf
                ? "This account is already in another call on one of its devices. Leave that call first."
                : "That account is already in another call on one of its devices. The call was not placed.")
        case "invite_withdrawn":
            finishUnexpected(event, message: "This invitation was withdrawn because the account joined another call. One account holds one active call across all of its devices.")
        case "participant_reconnecting":
            statusText = "The other device is reconnecting; media is paused and readiness must be re-proven."
        case "participant_reconnected":
            statusText = "The other device reconnected. The call is not Connected until the endpoints re-run the handshake and mutual media readiness."
        case "participant_invited":
            statusText = "Another member invited a contact. Group join is not implemented in this build."
        default:
            break
        }
    }

    /// Offer an invitation that arrived through a wake-up claim rather than the live hub.
    ///
    /// A woken device has no connection yet, so `receiveInvite` may refuse for the honest reason
    /// that there is no authenticated transport. The invitation is then held here and offered
    /// again once the transport is ready, because the alternative is a lock-screen call that
    /// CallKit reports and the app cannot answer.
    ///
    /// Returns true when the invitation was taken, false when it was held for later.
    @discardableResult
    func offerWokenInvitation(_ event: SereinCallHubEvent) -> Bool {
        if let controller, controller.state == .transportReady {
            receiveInvite(event)
            return phase == .ringing
        }
        pendingWokenInvitation = event
        statusText = "Answering needs this device's authenticated session; connecting…"
        // `listenForInvites` publishes phase changes; this task is the second half of that: the
        // transport arriving is what makes a held invitation answerable.
        Task { [weak self] in
            for _ in 0..<40 {
                try? await Task.sleep(nanoseconds: 500_000_000)
                guard let self else { return }
                guard self.pendingWokenInvitation != nil else { return }
                if let controller = self.controller, controller.state == .transportReady {
                    self.retryWokenInvitation()
                    return
                }
                if self.pendingWokenInvitation == nil { return }
            }
            // Twenty seconds without a transport: stop pretending the call can be answered.
            self?.pendingWokenInvitation = nil
            self?.statusText = "That incoming call could not be answered: this device did not reach an authenticated session in time."
        }
        return false
    }

    /// Try a held wake-up invitation again. Called when the transport reports ready.
    func retryWokenInvitation() {
        guard let event = pendingWokenInvitation else { return }
        pendingWokenInvitation = nil
        offerWokenInvitation(event)
    }

    /// Forget a held invitation: the call ended, was answered elsewhere, or the user dismissed it.
    func clearWokenInvitation() {
        pendingWokenInvitation = nil
    }

    private func receiveInvite(_ event: SereinCallHubEvent) {
        guard let engine, let localUserID = engine.callLocalUserID,
              let localDeviceID = engine.callLocalDeviceID else { return }
        guard phase == .idle || phase == .ended || isTerminalFailure else { return }
        guard SereinCallKitRinger.activeCoordinator == nil else { return }
        guard event.callerDeviceID != localDeviceID,
              event.participants.contains(where: { $0.userID == localUserID && $0.deviceID == localDeviceID }) else { return }
        guard event.callerUserID == engine.callPeerUserID else { return }
        // A group invitation still rings and still offers Decline: refusing silently
        // would leave the peer ringing for two minutes. Joining stays unavailable.
        let groupInvite = event.isGroup
        let videoInvite = event.mediaMode == "video" && Self.nativeVideoAvailable && !groupInvite
        guard let connection = controller, connection.state == .transportReady else {
            statusText = "An incoming call arrived without an authenticated session."
            return
        }
        do {
            let signingKey = try engine.callSigningKey()
            sessionControl = try connection.makeSessionControl(signingKey: signingKey, localDeviceID: localDeviceID)
            consumer = try makeConsumer(engine: engine, peerUserID: event.callerUserID,
                                        devices: [event.callerDeviceID], localDeviceID: localDeviceID)
        } catch {
            statusText = "Incoming call could not be authenticated: \(Self.describe(error))"
            return
        }
        self.localUserID = localUserID
        self.localDeviceID = localDeviceID
        generation += 1
        let callGeneration = generation
        phase = .ringing
        isCaller = false
        keysConfirmed = false
        hubMemberJoined = false
        pendingJoinedEvent = nil
        incomingInvite = event
        incomingIsGroup = groupInvite
        callID = event.callID
        membershipEpoch = event.membershipEpoch
        peerDeviceID = event.callerDeviceID
        mediaMode = videoInvite ? 2 : 1
        peerName = engine.peerDisplayName
        statusText = groupInvite
            ? "Incoming group call from \(peerName) · joining is unavailable in this build; declining affects only this invitation."
            : videoInvite ? "Incoming video call from \(peerName)" : "Incoming call from \(peerName) · audio answer available"
        // iOS owns the ringtone, vibration, and call UI; Serein only supplies the
        // handle plus the answer/decline callbacks.
        let wakeUpID = SereinWakeUpRouter.shared.takeReportedCallID(for: event.callID)
        SereinCallKitRinger.activeCoordinator = self
        SereinCallKitRinger.shared.reportIncoming(callID: event.callID, callerName: peerName, hasVideo: videoInvite,
            replacingWakeUpID: wakeUpID,
            onAnswer: { [weak self] in
                Task { @MainActor in await self?.acceptIncomingFromCallKit() }
            },
            onDecline: { [weak self] in
                Task { @MainActor in
                    guard let self else { return }
                    if self.phase == .ringing { await self.declineIncoming() }
                    else { await self.endCall() }
                }
            })
        startDeadline(seconds: Self.ringDeadlineSeconds, generation: callGeneration) {
            "Missed call. The invitation expired after \(Self.ringDeadlineSeconds) seconds."
        }
    }

    /// Apply a join only after the pinned setup has established its transcript epoch.
    private func applyJoinedEpoch(_ event: SereinCallHubEvent) throws {
        let epoch = event.membershipEpoch
        guard handshake != nil, let lifecycle, epoch > membershipEpoch, epoch - membershipEpoch == 1,
              let localUser = engine?.callLocalUserID, let localDeviceID, let peerDeviceID,
              let peerUser = isCaller ? engine?.callPeerUserID : Optional(event.callerUserID) else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let joined = event.participants.filter { $0.joined }
        guard joined.count == 2,
              joined.contains(where: { $0.userID == localUser && $0.deviceID == localDeviceID }),
              joined.contains(where: { $0.userID == peerUser && $0.deviceID == peerDeviceID }) else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        try lifecycle.verifyMembershipEpoch(expected: epoch, peer: epoch)
        membershipEpoch = epoch
        hubMemberJoined = true
    }

    private func beginEndpointSetup(with event: SereinCallHubEvent) async {
        guard event.callID == callID, phase == .ringing || phase == .dialing || phase == .connecting else { return }
        guard let engine, let localDeviceID, consumer != nil,
              let control = sessionControl else { return }
        do {
            let peer = try resolvePeerDevice(event, localDeviceID: localDeviceID)
            let peerUser = isCaller ? (engine.callPeerUserID ?? event.callerUserID) : event.callerUserID
            guard let pinned = try engine.resolvePinnedCallDevice(userID: peerUser, deviceID: peer),
                  pinned.isPinned else {
                throw CallError.unpinnedPeer
            }
            if handshake != nil { return }
            guard event.membershipEpoch == membershipEpoch else {
                throw SereinCoreBridge.RatchetError.invalidInput
            }
            if isCaller, let lifecycle {
                guard invitedDeviceIDs.contains(peer) else { throw CallError.unpinnedPeer }
                // The hub can route an invitation to several pinned devices. The
                // device named by the outgoing envelope need not win the answer.
                try lifecycle.inviteDelivered(deviceID: Self.uuidBytes(peer))
                try lifecycle.answerWon(deviceID: Self.uuidBytes(peer))
            }
            peerDeviceID = peer
            let signingKey = try engine.callSigningKey()
            let peerPlatform = engine.peerKeys.first(where: { UUID(uuidString: $0.id) == peer && $0.trusted })?.platform ?? ""
            let platform = SereinChatEngine.platformCode(peerPlatform)
            mediaMode = event.mediaModeByte
            if mediaMode == 1 { cameraConsent = false; cameraEnabled = false }
            let videoCapabilities: UInt8 = mediaMode == 2 && cameraConsent && Self.nativeVideoAvailable
                && (platform == 2 || platform == 3) ? 2 : 0
            let profile = SereinCoreBridge.callMediaProfiles(localPlatform: SereinCoreBridge.CallPlatform.ios.rawValue,
                peerPlatform: platform)
            let coordinator = try SereinCallHandshakeCoordinator(
                callID: event.callID, localDeviceID: localDeviceID, peerDeviceID: peer,
                membershipEpoch: event.membershipEpoch, mediaMode: event.mediaModeByte,
                mediaProfile: profile,
                initiator: isCaller, relayNonce: event.relayNonce,
                localSigningKey: signingKey, pinnedPeerSigningSEC1: pinned.signingPublicSEC1,
                localPlatform: SereinCoreBridge.CallPlatform.ios.rawValue,
                peerPlatform: platform, localVideoCapabilities: videoCapabilities)
            handshake = coordinator
            membershipEpoch = event.membershipEpoch
            try lifecycle?.peerIdentityVerified()
            try lifecycle?.verifyMembershipEpoch(expected: event.membershipEpoch, peer: event.membershipEpoch)
            if let joined = pendingJoinedEvent {
                try applyJoinedEpoch(joined)
                pendingJoinedEvent = nil
            }
            var share = try coordinator.begin()
            defer { share.resetBytes(in: 0..<share.count) }
            try control.sendSetupControl(share)
            phase = .connecting
            statusText = "Exchanging two independent ephemeral key layers…"
            let callGeneration = generation
            startDeadline(seconds: Self.setupDeadlineSeconds, generation: callGeneration) {
                "Endpoint setup did not finish within \(Self.setupDeadlineSeconds) seconds."
            }
            drainDeferredControls()
        } catch {
            fail(generation, message: Self.describe(error))
        }
    }

    private func acceptRelayedControl(_ event: SereinCallHubEvent) async {
        guard event.callID == callID,
              let payloadText = event.controlPayloadBase64URL,
              let sender = event.senderDeviceID, let senderUser = event.senderUserID,
              let consumer, let control = sessionControl else { return }
        let routed = SereinRoutedCallControl(kind: "control", callID: event.callID.uuidString.lowercased(),
            membershipEpoch: event.membershipEpoch, senderUserID: senderUser.uuidString.lowercased(),
            senderDeviceID: sender.uuidString.lowercased(), controlPayloadBase64URL: payloadText)
        guard sender != localDeviceID else { return }
        do {
            let verified = try consumer.consume(routed)
            guard let verified else { return }
            if verified.kind == SereinCallRejoinDriver.controlKindRejoinProof {
                guard verified.callID == callID, verified.senderDeviceID == peerDeviceID,
                      verified.senderUserID == engine?.callPeerUserID, verified.recipientDeviceID == localDeviceID,
                      verified.membershipEpoch == membershipEpoch else { throw SereinCoreBridge.RatchetError.invalidInput }
                // A reconnect proof is meaningful only inside this call's window.
                guard acceptRejoinProof(payload: verified.payload) else {
                    throw SereinCoreBridge.RatchetError.invalidInput
                }
                return
            }
            if verified.kind == 12 {
                if verified.membershipEpoch == membershipEpoch, verified.senderUserID == engine?.callPeerUserID,
                   verified.senderDeviceID == peerDeviceID, verified.recipientDeviceID == localDeviceID,
                   verified.payload.first == 2 { video?.refreshEncoder() }
                return
            }
            if verified.kind == 11 {
                try acceptMediaReadiness(verified)
                return
            }
            guard let coordinator = handshake else {
                guard deferredControls.count < Self.maxDeferredControls else { throw SereinCoreBridge.RatchetError.invalidInput }
                deferredControls.append(verified)
                return
            }
            try relay(verified, through: coordinator, control: control)
        } catch {
            fail(generation, message: "A relayed call control failed endpoint verification: \(Self.describe(error))")
        }
    }

    private func relay(_ verified: SereinVerifiedCallSetupControl, through coordinator: SereinCallHandshakeCoordinator,
                       control: SereinCallSessionControl) throws {
        let result = try coordinator.accept(verified)
        if var outbound = result.outboundControl {
            defer { outbound.resetBytes(in: 0..<outbound.count) }
            try control.sendSetupControl(outbound)
        }
        if result.mediaReady {
            try confirmEndpointKeys()
        }
    }

    private func drainDeferredControls() {
        guard let coordinator = handshake, let control = sessionControl else { return }
        let pending = deferredControls
        deferredControls.removeAll()
        for verified in pending {
            do {
                try relay(verified, through: coordinator, control: control)
            } catch {
                fail(generation, message: "Deferred call control failed verification: \(Self.describe(error))")
                return
            }
        }
    }

    /// Both independent media-key layers are confirmed by the shared Rust core.
    /// Audio only starts after this point, and `Connected` is reported only once
    /// a frame was published **and** an authenticated remote frame was played.
    private func confirmEndpointKeys() throws {
        guard !keysConfirmed else { return }
        try lifecycle?.confirmLayer1()
        try lifecycle?.confirmLayer2()
        keysConfirmed = true
        if mediaMode == 2, handshake?.videoProfile != 2 {
            mediaMode = 1
            cameraEnabled = false
            videoStatus = "No compatible video profile was negotiated. Encrypted audio only."
        }
        statusText = "Both endpoint key layers are confirmed. Starting encrypted audio…"
        startAudioIfPossible()
    }

    private func startAudioIfPossible() {
        guard keysConfirmed, hubMemberJoined, audio == nil, phase != .connected,
              let controller, let handshake, let callID, let localDeviceID, let peerDeviceID,
              let lifecycle else { return }
        guard audioSessionActive else {
            statusText = "Endpoint keys confirmed. Waiting for iOS to activate the call audio session."
            return
        }
        let outboundDirection: UInt8 = isCaller ? 0 : 1
        let inboundDirection: UInt8 = isCaller ? 1 : 0
        do {
            let outbound = try handshake.mediaSession(direction: outboundDirection, mediaKind: 1)
            let inbound = try handshake.mediaSession(direction: inboundDirection, mediaKind: 1)
            let media = SereinCallAudioMedia(controller: controller, outbound: outbound, inbound: inbound,
                callID: callID, membershipEpoch: membershipEpoch, localDeviceID: localDeviceID,
                peerDeviceID: peerDeviceID, listener: SereinCallAudioMedia.Listener(
                    onStatus: { [weak self] message in self?.statusText = message },
                    onReady: { [weak self] in self?.observeBidirectionalMedia() },
                    onFailure: { [weak self] message in
                        guard let self else { return }
                        self.fail(self.generation, message: message)
                    }))
            audio = media
            media.setMuted(muted)
            try beginMediaReadiness()
            let generation = self.generation
            Task { [weak self] in
                do {
                    try await media.start()
                    _ = lifecycle
                } catch {
                    guard let self, self.generation == generation, self.audio === media else { return }
                    self.fail(generation, message: Self.describe(error))
                }
            }
        } catch {
            fail(generation, message: "Authenticated call audio sessions are unavailable: \(Self.describe(error))")
        }
    }

    /// The Rust core owns the nonce/profile/proof rules; these adapters only send
    /// signed bodies and supply evidence after a real encrypted frame was played.
    private func beginMediaReadiness() throws {
        guard readiness == nil, let callID, let peerDeviceID, let control = sessionControl else {
            throw SereinCoreBridge.RatchetError.unavailable
        }
        var nonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        defer { nonce.resetBytes(in: 0..<nonce.count) }
        let attempt = try SereinCoreBridge.MediaReadiness(profile: 2, sampleRate: 16_000, frameBytes: 640, nonce: nonce)
        readiness = attempt
        var body = try attempt.declareBody()
        defer { body.resetBytes(in: 0..<body.count) }
        try control.sendMediaReadiness(callID: callID, membershipEpoch: membershipEpoch, peerDeviceID: peerDeviceID, body: body)
        if let pending = earlyReadiness {
            earlyReadiness = nil
            try acceptMediaReadiness(pending)
        }
    }

    private func acceptMediaReadiness(_ value: SereinVerifiedCallSetupControl) throws {
        guard value.callID == callID, value.senderDeviceID == peerDeviceID,
              value.senderUserID == engine?.callPeerUserID, value.recipientDeviceID == localDeviceID else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        guard let readiness else {
            guard value.phase == 1, earlyReadiness == nil else { throw SereinCoreBridge.RatchetError.invalidInput }
            earlyReadiness = value
            return
        }
        guard value.membershipEpoch == membershipEpoch else { throw SereinCoreBridge.RatchetError.invalidInput }
        try readiness.accept(phase: value.phase, payload: value.payload)
        if value.phase == 1 { readinessPeerDeclared = true }
        try advanceMediaReadiness()
    }

    private func observeBidirectionalMedia() {
        guard let readiness, !readinessCompleted else { return }
        do {
            try readiness.noteLocalReady(encoderStarted: true, decoderReady: true)
            readinessLocalEvidence = true
            try advanceMediaReadiness()
        } catch {
            fail(generation, message: "Signed media readiness failed: \(Self.describe(error))")
        }
    }

    private func advanceMediaReadiness() throws {
        guard let readiness, !readinessCompleted, let control = sessionControl,
              let callID, let peerDeviceID, let lifecycle else { return }
        if readinessLocalEvidence && readinessPeerDeclared && !readinessProofSent {
            var body = try readiness.proofBody(decodedFrames: 1)
            defer { body.resetBytes(in: 0..<body.count) }
            readinessProofSent = true
            try control.sendMediaReadiness(callID: callID, membershipEpoch: membershipEpoch, peerDeviceID: peerDeviceID, body: body)
        }
        guard readiness.mutual else { return }
        try lifecycle.confirmMutualMedia()
        readinessCompleted = true
        if phase == .reconnecting { completeReconnectResume(lifecycle: lifecycle) }
        else { markMediaConnected() }
    }

    private func resetMediaReadiness() {
        readiness?.close()
        readiness = nil
        earlyReadiness = nil
        readinessPeerDeclared = false
        readinessLocalEvidence = false
        readinessProofSent = false
        readinessCompleted = false
    }

    /// The one and only transition to `Connected`: both directions were proven.
    private func markMediaConnected() {
        guard phase == .connecting, !mediaConnected, let lifecycle else { return }
        // Local sent/received frames alone do not prove the peer decoded our audio.
        // The shared Rust lifecycle owns the mutual signed-readiness gate.
        guard lifecycle.mutualMediaReady else {
            statusText = "Encrypted audio received; waiting for the peer's signed media proof."
            return
        }
        do {
            try lifecycle.mediaReady()
            guard lifecycle.phase == 3 else { throw SereinCoreBridge.RatchetError.operationFailed }
        } catch {
            statusText = "Call setup is incomplete; the call is not connected."
            return
        }
        mediaConnected = true
        phase = .connected
        connectedAt = Date().addingTimeInterval(-pausedElapsed)
        deadlineTask?.cancel()
        deadlineTask = nil
        if isCaller { SereinCallKitRinger.shared.markConnected() }
        statusText = "Connected with end-to-end encrypted audio in both directions."
        startVideoIfPossible()
    }

    private func startVideoIfPossible() {
        guard phase == .connected, hubMemberJoined, keysConfirmed, video == nil,
              let handshake, handshake.videoProfile == 2, let controller, let control = sessionControl,
              let callID, let localDeviceID, let peerDeviceID else { return }
        do {
            let outbound = try handshake.mediaSession(direction: isCaller ? 0 : 1, mediaKind: 2)
            let inbound = try handshake.mediaSession(direction: isCaller ? 1 : 0, mediaKind: 2)
            let leg = try SereinCallVideoMedia(controller: controller, control: control, outbound: outbound, inbound: inbound,
                callID: callID, epoch: membershipEpoch, localDeviceID: localDeviceID, peerDeviceID: peerDeviceID,
                onRemoteVideo: { [weak self] visible in self?.remoteVideoVisible = visible },
                onStatus: { [weak self] status in self?.videoStatus = status; self?.cameraEnabled = false })
            videoStatus = "Waiting for an authenticated decoded video frame…"
            video = leg
            leg.setCameraEnabled(cameraEnabled)
            leg.start()
        } catch {
            cameraEnabled = false
            videoStatus = "Encrypted video could not start. Audio can continue."
        }
    }

    func toggleCamera() {
        guard let video, phase == .connected, cameraConsent else { return }
        cameraEnabled.toggle()
        video.setCameraEnabled(cameraEnabled)
    }

    private func stopVideo() {
        video?.stop()
        video = nil
        remoteVideoVisible = false
    }

    private static func requestCallPermissions(video: Bool) async -> Bool {
        let microphone = await withCheckedContinuation { (result: CheckedContinuation<Bool, Never>) in
            AVAudioSession.sharedInstance().requestRecordPermission { result.resume(returning: $0) }
        }
        guard microphone else { return false }
        if !video { return true }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return true
        case .notDetermined: return await AVCaptureDevice.requestAccess(for: .video)
        default: return false
        }
    }

    var connectedElapsed: TimeInterval? {
        guard phase == .connected, let connectedAt else { return nil }
        return Date().timeIntervalSince(connectedAt)
    }

    func toggleMute() {
        guard let audio else { return }
        audio.setMuted(!audio.isMuted)
        muted = audio.isMuted
    }

    func toggleSpeaker() {
        guard let audio else { return }
        do {
            try audio.setSpeakerEnabled(!audio.isSpeakerEnabled)
            speakerEnabled = audio.isSpeakerEnabled
        } catch {
            statusText = (error as NSError).localizedDescription
        }
    }

    // MARK: - Deadlines

    /// A connected call lost its authenticated transport: enter the shared core's
    /// bounded reconnect handling instead of ending the call immediately. Audio is
    /// released, the timer pauses, and every gate is cleared by the core, so the UI
    /// can only return to Connected through a full revalidation.
    private func beginReconnectGrace(message: String) {
        guard mediaConnected, let lifecycle else {
            fail(generation, message: "The authenticated QUIC/MOQT session failed: \(message)")
            return
        }
        do {
            try lifecycle.beginReconnect()
        } catch {
            fail(generation, message: "The call could not enter reconnect handling: \(Self.describe(error))")
            return
        }
        pausedElapsed = connectedElapsed ?? pausedElapsed
        stopVideo()
        audio?.stop()
        audio = nil
        resetMediaReadiness()
        mediaConnected = false
        connectedAt = nil
        phase = .reconnecting
        let callGeneration = generation
        statusText = "Reconnecting… the authenticated session dropped and audio is paused. This is not Connected."
        startDeadline(seconds: Self.reconnectGraceSeconds, generation: callGeneration) {
            "The call could not be restored within \(Self.reconnectGraceSeconds) seconds and was ended."
        }
        // The old session is dead: every control, track request and media object must
        // travel over a replacement session before any key can be claimed again.
        sessionControl = nil
        controller?.close()
        controller = nil
        Task { [weak self] in await self?.reaestablishSession(generation: callGeneration) }
    }

    /// Build a replacement authenticated QUIC/MOQT session for this call. The confirmed
    /// call keys, media sessions and membership epoch are reused — no re-handshake is
    /// performed, and no call is shown as Connected until audio flows again.
    private func reaestablishSession(generation callGeneration: Int) async {
        guard callGeneration == generation, phase == .reconnecting,
              let api, let engine, let localDeviceID, let handshake,
              let call = callID, let peer = peerDeviceID else { return }
        do {
            let replacement = makeController(api: api)
            try await replacement.connectAndWait()
            guard callGeneration == generation, phase == .reconnecting else { return }
            let control = try replacement.makeSessionControl(signingKey: engine.callSigningKey(), localDeviceID: localDeviceID)
            sessionControl = control
            guard let outbound = try? handshake.mediaSession(direction: isCaller ? 0 : 1, mediaKind: 1),
                  let inbound = try? handshake.mediaSession(direction: isCaller ? 1 : 0, mediaKind: 1) else {
                throw SereinCoreBridge.RatchetError.unavailable
            }
            let proof = SereinCallRejoinDriver(
                outbound: outbound, inbound: inbound, lifecycle: try requireLifecycle(),
                timeout: TimeInterval(Self.reconnectGraceSeconds),
                sendProof: { [weak self] body in
                    guard let epoch = self?.membershipEpoch else { throw SereinCoreBridge.RatchetError.unavailable }
                    try control.sendRejoinProof(callID: call, membershipEpoch: epoch, peerDeviceID: peer, body: body)
                },
                onVerified: { [weak self] in
                    guard let self else { return }
                    let lifecycle = try self.requireLifecycle()
                    try lifecycle.peerIdentityVerified()
                    try lifecycle.verifyMembershipEpoch(expected: self.membershipEpoch, peer: self.membershipEpoch)
                    try lifecycle.confirmLayer1()
                    try lifecycle.confirmLayer2()
                    try self.restartAudioAfterReconnect(controller: replacement)
                },
                onExpired: { [weak self] reason in
                    self?.statusText = "Reconnect failed: \(reason)"
                })
            rejoinDriver = proof
            try proof.begin()
            statusText = "Reconnecting… this device proved it still holds both call key layers over the new session; waiting for the peer proof and for audio to flow again."
        } catch {
            guard callGeneration == generation else { return }
            rejoinDriver = nil
            statusText = "Reconnect failed: the authenticated session could not be re-established (\(Self.describe(error)))."
        }
    }

    private func requireLifecycle() throws -> SereinCoreBridge.CallLifecycle {
        guard let lifecycle else { throw SereinCoreBridge.RatchetError.unavailable }
        return lifecycle
    }

    /// Feed a peer reconnect proof verified by the pinned control consumer.
    @discardableResult
    func acceptRejoinProof(payload: Data) -> Bool {
        guard let driver = rejoinDriver else { return false }
        do {
            return try driver.acceptPeerProof(payload)
        } catch {
            statusText = "Reconnect failed: the peer proof was rejected (\(Self.describe(error)))."
            return false
        }
    }

    /// Reattach audio to the replacement session using the *confirmed* media sessions,
    /// then resume the shared lifecycle. Throwing keeps the call ended rather than
    /// resuming without audible audio.
    private func restartAudioAfterReconnect(controller: SereinCallConnectionController) throws {
        guard audioSessionActive, let handshake, let callID, let localDeviceID, let peerDeviceID,
              let lifecycle, phase == .reconnecting else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        let outbound = try handshake.mediaSession(direction: isCaller ? 0 : 1, mediaKind: 1)
        let inbound = try handshake.mediaSession(direction: isCaller ? 1 : 0, mediaKind: 1)
        let generation = self.generation
        let media = SereinCallAudioMedia(controller: controller, outbound: outbound, inbound: inbound,
            callID: callID, membershipEpoch: membershipEpoch, localDeviceID: localDeviceID,
            peerDeviceID: peerDeviceID, listener: SereinCallAudioMedia.Listener(
                onStatus: { [weak self] message in self?.statusText = message },
                onReady: { [weak self] in self?.observeBidirectionalMedia() },
                onFailure: { [weak self] message in
                    self?.statusText = "Reconnect failed: audio could not be reattached (\(message))."
                }))
        audio = media
        try beginMediaReadiness()
        statusText = "Reconnect verified… reattaching encrypted audio before the call may be Connected again."
        Task { [weak self] in
            do {
                try await media.start()
            } catch {
                guard let self, self.generation == generation else { return }
                self.statusText = "Reconnect failed: audio could not be reattached (\(Self.describe(error)))."
            }
        }
    }

    /// Both directions are flowing on the replacement session: resume the shared core.
    private func completeReconnectResume(lifecycle: SereinCoreBridge.CallLifecycle) {
        guard phase == .reconnecting, mediaConnected == false else { return }
        do {
            try lifecycle.resumeConnected()
        } catch {
            statusText = "Reconnect failed: the shared call lifecycle refused the resume (\(Self.describe(error)))."
            return
        }
        mediaConnected = true
        phase = .connected
        connectedAt = Date().addingTimeInterval(-pausedElapsed)
        deadlineTask?.cancel()
        deadlineTask = nil
        rejoinDriver = nil
        statusText = "Reconnected · both endpoints proved the same call key layers and encrypted audio is flowing again."
        startVideoIfPossible()
    }

    private func startDeadline(seconds: UInt64, generation: Int, message: @escaping () -> String) {
        deadlineTask?.cancel()
        deadlineTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            guard !Task.isCancelled, let self, self.generation == generation, self.phase.isBusy else { return }
            let text = message()
            await self.endBecauseOfDeadline(text)
        }
    }

    private func endBecauseOfDeadline(_ message: String) async {
        let call = callID
        let epoch = membershipEpoch
        let peer = peerDeviceID
        let control = sessionControl
        let wasCaller = isCaller
        generation += 1
        audio?.stop()
        audio = nil
        if let call, let peer, let control {
            if wasCaller { try? control.endCall(callID: call, membershipEpoch: epoch, peerDeviceID: peer) }
            else { try? control.leaveCall(callID: call, membershipEpoch: epoch, peerDeviceID: peer) }
        }
        teardown(keepStatus: false)
        phase = .failed(message)
        statusText = message
    }

    private func finishUnexpected(_ event: SereinCallHubEvent, message: String) {
        guard event.callID == callID else { return }
        generation += 1
        teardown(keepStatus: false)
        phase = .failed(message)
        statusText = message
    }

    // MARK: - Helpers

    private var isTerminalFailure: Bool {
        if case .failed = phase { return true }
        return false
    }

    private func makeController(api: SereinAPI) -> SereinCallConnectionController {
        if let controller { return controller }
        let created = SereinCallConnectionController(api: api, onEvents: { [weak self] batch in
            self?.handleEventBatch(batch)
        }, onState: { [weak self] state in
            self?.transportState = state
            guard case .failed(let message) = state, let self, self.phase.isBusy else { return }
            if self.mediaConnected {
                self.beginReconnectGrace(message: message)
            } else {
                self.fail(self.generation, message: "The authenticated QUIC/MOQT session failed: \(message)")
            }
        })
        controller = created
        return created
    }

    /// Builds the verified-control consumer from a call-scoped snapshot of the
    /// conversation's locally pinned signing identities. Nothing is resolved from
    /// the network, and an unpinned or mismatched signer fails closed.
    private func makeConsumer(engine: SereinChatEngine, peerUserID: UUID, devices: [UUID],
                              localDeviceID: UUID) throws -> SereinCallControlConsumer {
        var pins: [String: SereinPinnedCallDevice] = [:]
        for device in devices {
            if let pinned = try engine.resolvePinnedCallDevice(userID: peerUserID, deviceID: device), pinned.isPinned {
                pins[device.uuidString.lowercased()] = pinned
            }
        }
        guard !pins.isEmpty else { throw CallError.unpinnedPeer }
        return SereinCallControlConsumer(localDeviceID: localDeviceID) { user, device in
            guard let pinned = pins[device.uuidString.lowercased()],
                  pinned.userID == user, pinned.isPinned else { return nil }
            return pinned
        }
    }

    private func resolvePeerDevice(_ event: SereinCallHubEvent, localDeviceID: UUID) throws -> UUID {
        if isCaller {
            guard let peerUser = engine?.callPeerUserID,
                  let device = event.participants.first(where: { $0.userID == peerUser })?.deviceID else {
                throw CallError.missingPeerDevice
            }
            return device
        }
        guard event.callerDeviceID != localDeviceID else { throw CallError.missingPeerDevice }
        return event.callerDeviceID
    }

    private func fail(_ callGeneration: Int, message: String) {
        guard callGeneration == generation else { return }
        generation += 1
        audio?.stop()
        audio = nil
        if let callID, let peerDeviceID, let control = sessionControl {
            if isCaller { try? control.endCall(callID: callID, membershipEpoch: membershipEpoch, peerDeviceID: peerDeviceID) }
            else { try? control.leaveCall(callID: callID, membershipEpoch: membershipEpoch, peerDeviceID: peerDeviceID) }
        }
        teardown(keepStatus: false)
        phase = .failed(message)
        statusText = message
    }

    private func teardown(keepStatus: Bool) {
        if ownsAudioSession {
            ownsAudioSession = false
            try? AVAudioSession.sharedInstance().setActive(false, options: [.notifyOthersOnDeactivation])
        }
        if SereinCallKitRinger.activeCoordinator === self {
            SereinCallKitRinger.activeCoordinator = nil
            SereinCallKitRinger.shared.stop(reason: .remoteEnded)
        }
        requestedCallKitVideo = nil
        deadlineTask?.cancel()
        deadlineTask = nil
        deferredControls.removeAll()
        resetMediaReadiness()
        stopVideo()
        cameraConsent = false
        cameraEnabled = false
        videoStatus = ""
        outgoingPreview = nil
        audio?.stop()
        audio = nil
        audioSessionActive = false
        resumeAudioOnSystemActivation = false
        mediaConnected = false
        muted = false
        speakerEnabled = false
        connectedAt = nil
        rejoinDriver = nil
        inviteDelivered = false
        pausedElapsed = 0
        handshake?.close()
        handshake = nil
        lifecycle?.close()
        lifecycle = nil
        sessionControl?.close()
        sessionControl = nil
        consumer?.close()
        consumer = nil
        controller?.close()
        controller = nil
        transportState = .idle
        callID = nil
        peerDeviceID = nil
        keysConfirmed = false
        hubMemberJoined = false
        pendingJoinedEvent = nil
        incomingInvite = nil
        incomingIsGroup = false
        invitedDeviceIDs.removeAll()
        isCaller = false
        membershipEpoch = 1
        if !keepStatus { statusText = "" }
    }

    private static func describe(_ error: Error) -> String {
        if let ratchet = error as? SereinCoreBridge.RatchetError {
            switch ratchet {
            case .invalidInput: return "Call data failed validation."
            case .unavailable: return "The authenticated call session is unavailable."
            default: return "The call operation failed in the shared core."
            }
        }
        return (error as NSError).localizedDescription
    }

    private static func uuidBytes(_ value: UUID) -> Data {
        var tuple = value.uuid
        return withUnsafeBytes(of: &tuple) { Data($0) }
    }

    private enum CallError: Error {
        case unpinnedPeer
        case missingPeerDevice
    }
}
