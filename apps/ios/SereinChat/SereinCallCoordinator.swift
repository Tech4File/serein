import AVFoundation
import CoreMedia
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
    @Published private(set) var requestedMediaMode: UInt8 = 1
    var lastCallMediaMode: UInt8 { requestedMediaMode == 2 && Self.nativeVideoAvailable ? 2 : 1 }
    struct RosterRow: Identifiable {
        let id: String
        let name: String
        let detail: String
        let active: Bool
        let isSelf: Bool
        let isMuted: Bool?
        let cameraOn: Bool?
    }
    @Published private(set) var isCaller = false
    @Published private(set) var keysConfirmed = false
    /// True only after the hub confirms the invitation was delivered to the peer
    /// device, which is the only honest moment to show "Ringing…".
    @Published private(set) var inviteDelivered = false
    /// Elapsed connected time preserved across a reconnect so the timer resumes,
    /// it never restarts from zero and never runs while not Connected.
    @Published private(set) var pausedElapsed: TimeInterval = 0
    /// True when the ringing invitation belongs to a group call.
    @Published private(set) var incomingIsGroup = false
    @Published private(set) var isGroupCall = false
    @Published private(set) var roomParticipants: [SereinCallParticipant] = []
    @Published private(set) var roomAudioProfile: UInt16 = 2
    @Published private(set) var roomVideoProfile: UInt16 = 0
    @Published private(set) var roomVideoVisible = false
    @Published private(set) var roomVideoActiveSenderName = ""
    let roomVideoDisplayView = SereinCallVideoDisplayView()
    @Published private(set) var groupAddStatus = ""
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

    var groupAudioActive: Bool { isGroupCall && roomAudioStarted }
    /// True only when group camera toggle is actually wired to a live H.264 AVCC room track.
    var groupCameraAvailable: Bool { isGroupCall && roomVideoProfile == 2 && roomVideoCodec != nil }

    func setMutedFromCallKit(_ value: Bool) {
        if let audio, phase == .connected {
            audio.setMuted(value)
            muted = audio.isMuted
        } else if groupAudioActive {
            muted = value
        }
    }

    func audioSessionActivated() {
        audioSessionActive = true
        if resumeAudioOnSystemActivation {
            resumeAudioOnSystemActivation = false
            statusText = "iOS reactivated the call audio session. Reattaching encrypted audio."
        }
        if let room = activeRoomCommit, isGroupCall {
            if !roomAudioStarted { startRoomAudioTracks(room) }
        } else {
            startAudioIfPossible()
        }
    }

    func audioSessionDeactivated() {
        audioSessionActive = false
        ownsAudioSession = false
        resumeAudioOnSystemActivation = true
        mutedBeforeAudioDeactivation = muted
        if phase == .connected {
            pausedElapsed = connectedElapsed ?? pausedElapsed
            statusText = "iOS deactivated the call audio session. Encrypted audio is paused until the system permits it again."
        }
        stopVideo()
        stopRoomAudio()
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
    private var roomSession: SereinCallRoomSession?
    // Volatile room metadata permits the current epoch to resume after CallKit interrupts audio.
    private var activeRoomCommit: SereinCallRoomSession.CommitInfo?
    private var roomTrackGeneration: UInt64 = 0
    private var roomRelayNonce: Data?
    private var isGroupInvitee = false
    private var roomAudioEngine: AVAudioEngine?
    private var roomConverter: AVAudioConverter?
    private var roomPlayerNodes: [String: AVAudioPlayerNode] = [:]
    private var roomTapInstalled = false
    private var roomAudioStarted = false
    private var roomAudioLock = NSRecursiveLock()
    private var roomCaptureBuffer = Data()
    private var roomQueuedFrames: [Data] = []
    private var roomDraining = false
    private var roomPublishAlias: UInt64 = 10
    private var roomPublishReady = false
    private var roomSubscribeAliases: [UInt64: UUID] = [:]
    private var roomSubscribedDevices: Set<UUID> = []
    private var roomNextObjectID: UInt64 = 1
    private var roomSentAny = false
    private var roomReceivedAny = false
    private var roomScheduledFrames: [String: Int] = [:]
    private var roomPlaybackGeneration: UInt64 = 0
    private var roomTrackTimeoutTask: Task<Void, Never>?
    private var roomMemberNames: [String: String] = [:]
    private var peerVideoCaps: [String: UInt8] = [:]
    /// Volatile, call-scoped signing keys for cross-contact group co-participants
    /// fetched from `/api/v1/call-member-keys/{callID}/{userID}`. Never persisted,
    /// never overrides a local direct-contact pin, and cleared on teardown.
    private var ephemeralRoomMemberPins: [String: SereinPinnedCallDevice] = [:]
    private var groupInvitePrefetchingID: UUID?
    private var roomVideoCodec: SereinCallVideoCodec?
    private var roomVideoGate: SereinCoreBridge.VideoReceiver?
    private var roomVideoAlias: UInt64 = 0
    private var roomVideoPublishReady = false
    private var roomVideoSubscribeAliases: [UInt64: UUID] = [:]
    private var roomVideoNextObjectID: UInt64 = 1
    private var roomVideoActiveSender: UUID?
    private var roomVideoSending = false
    private var roomVideoRenderingAllowed = true
    private var roomVideoLastRendered: TimeInterval = 0
    private var roomVideoGeneration: UInt64 = 0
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
    private var inviteReconnectTask: Task<Void, Never>?
    private var inviteReconnectAttempt = 0
    private var peerRefreshRetriedCallID: UUID?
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
            if roomSession != nil, raw["namespace"] as? String == "rooms", handleRoomMediaEvent(raw) { continue }
            if let video, video.handle(raw) { continue }
            if let media = audio, media.handle(raw) { continue }
            guard let event = try? SereinCallSessionControl.decodeHubEvent(raw) else { continue }
            handle(event)
        }
    }

    /// Keeps one authenticated QUIC/MOQT session open while the conversation is
    /// on screen so signed invites for it can arrive. If the idle session fails,
    /// reconnect with bounded exponential backoff while still attached.
    func listenForInvites() async {
        guard let api, engine != nil, !phase.isBusy else { return }
        inviteReconnectTask?.cancel()
        inviteReconnectTask = nil
        let connection = makeController(api: api)
        guard connection.state != .transportReady else {
            inviteReconnectAttempt = 0
            return
        }
        do {
            try await connection.connectAndWait()
            inviteReconnectAttempt = 0
        } catch {
            if !phase.isBusy, self.api != nil, self.engine != nil {
                scheduleInviteReconnect()
            }
        }
    }

    private func scheduleInviteReconnect() {
        guard inviteReconnectTask == nil, !phase.isBusy, api != nil, engine != nil else { return }
        let attempt = inviteReconnectAttempt
        inviteReconnectAttempt = min(attempt + 1, 8)
        let delaySeconds = min(30, 3 << min(attempt, 4))
        inviteReconnectTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delaySeconds) * 1_000_000_000)
            guard let self, !Task.isCancelled else { return }
            self.inviteReconnectTask = nil
            guard !self.phase.isBusy, self.api != nil, self.engine != nil else { return }
            self.controller?.close()
            self.controller = nil
            self.transportState = .idle
            await self.listenForInvites()
        }
    }

    // MARK: - Outgoing

    func openOutgoingPreview(mediaMode: UInt8) {
        guard phase == .idle, mediaMode == 1 || (mediaMode == 2 && Self.nativeVideoAvailable) else { return }
        outgoingPreview = mediaMode
    }

    func cancelOutgoingPreview() { outgoingPreview = nil }

    /// Returns accepted non-read-only contacts for the live call Add Person picker.
    func availableContactsForInvite() -> [(contact: SereinContact, inRoom: Bool, hasPinnedDevice: Bool)] {
        guard let api, let engine else { return [] }
        let present = Set(roomParticipants.map { $0.userID.uuidString.lowercased() })
        let peerID = engine.callPeerUserID?.uuidString.lowercased()
        let selfID = localUserID?.uuidString.lowercased()
        return api.contacts.filter { !$0.isReadOnly && $0.user_id.lowercased() != selfID }.map { contact in
            let uid = contact.user_id.lowercased()
            let inRoom = present.contains(uid) || uid == peerID
            let pinned = UUID(uuidString: contact.user_id).map { userUUID in
                contact.devices.contains { device in
                    guard let devUUID = UUID(uuidString: device.id) else { return false }
                    return (try? engine.resolveLocallyPinnedCallDevice(userID: userUUID, deviceID: devUUID)?.isPinned) == true
                }
            } ?? false
            return (contact: contact, inRoom: inRoom, hasPinnedDevice: pinned)
        }
    }

    func displayName(for userID: UUID) -> String {
        let key = userID.uuidString.lowercased()
        if key == localUserID?.uuidString.lowercased() { return "You" }
        if key == engine?.callPeerUserID?.uuidString.lowercased() { return peerName }
        if let cached = roomMemberNames[key] { return cached }
        if let match = api?.contacts.first(where: { $0.user_id.lowercased() == key }) {
            return match.display_name
        }
        return "Member"
    }

    func participantRosterRows() -> [RosterRow] {
        var rows: [RosterRow] = []
        let selfKey = localUserID?.uuidString.lowercased() ?? "self"
        let selfDetail = (muted ? "Muted" : "Mic on") + (mediaMode == 2 ? (cameraEnabled ? " · Camera on" : " · Camera off") : " · Audio")
        rows.append(RosterRow(id: selfKey, name: "You", detail: selfDetail, active: true,
                              isSelf: true, isMuted: muted, cameraOn: mediaMode == 2 ? cameraEnabled : nil))
        var seen = Set<String>([selfKey])
        for participant in roomParticipants {
            let key = participant.userID.uuidString.lowercased()
            guard seen.insert(key).inserted else { continue }
            let detail = participant.joined ? "Joined call" : (participant.deviceID != nil ? "Connecting…" : "Invited")
            rows.append(RosterRow(id: key, name: displayName(for: participant.userID), detail: detail,
                                  active: participant.joined, isSelf: false, isMuted: nil, cameraOn: nil))
        }
        if let peerKey = engine?.callPeerUserID?.uuidString.lowercased(), seen.insert(peerKey).inserted {
            let detail = phase == .connected ? "In this call" : "Connecting…"
            rows.append(RosterRow(id: peerKey, name: peerName.isEmpty ? "Contact" : peerName,
                                  detail: detail, active: phase == .connected, isSelf: false,
                                  isMuted: nil, cameraOn: nil))
        }
        return rows
    }

    /// Invites an accepted contact into the current live call room via kind-10 `add_member`.
    /// Per backend `CallControlKind::AddMember`, `recipientDeviceID` on the signed envelope
    /// must be one of the invited contact's eligible devices (never an existing peer's device).
    func addMember(contact: SereinContact) async {
        guard (phase == .connected || groupAudioActive), let callID, let control = sessionControl,
              let targetUserID = UUID(uuidString: contact.user_id) else {
            groupAddStatus = "Wait until the current call is connected before adding someone."
            return
        }
        guard !roomParticipants.contains(where: { $0.userID == targetUserID }) else {
            groupAddStatus = "\(contact.display_name) is already in this call."
            return
        }
        try? await engine?.refreshPeerKeys()
        guard let targetDeviceID = contact.devices.compactMap({ device -> UUID? in
            guard let devUUID = UUID(uuidString: device.id) else { return nil }
            let pinned = (try? engine?.resolveLocallyPinnedCallDevice(userID: targetUserID, deviceID: devUUID)?.isPinned) == true
            return pinned ? devUUID : nil
        }).sorted(by: { $0.uuidString.lowercased() < $1.uuidString.lowercased() }).first else {
            groupAddStatus = "Open a chat with \(contact.display_name) first to pin a device key before inviting them."
            return
        }
        do {
            try control.addMember(callID: callID, membershipEpoch: membershipEpoch,
                                  targetUserID: targetUserID, recipientDeviceID: targetDeviceID)
            roomMemberNames[targetUserID.uuidString.lowercased()] = contact.display_name
            groupAddStatus = "Invitation sent to \(contact.display_name)…"
            statusText = "Inviting \(contact.display_name) into this call; current audio continues."
        } catch {
            groupAddStatus = "Could not invite \(contact.display_name): \(Self.describe(error))"
        }
    }
    /// Picture-in-Picture is offered only while a decoded remote frame is rendering.
    func startPictureInPicture() { video?.startPictureInPicture() }
    func setVideoRenderingAllowed(_ allowed: Bool) {
        video?.setRenderingAllowed(allowed)
        roomVideoRenderingAllowed = allowed
        if !allowed {
            roomVideoDisplayView.displayLayer.flushAndRemoveImage()
            roomVideoVisible = false
        }
    }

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
        try? await engine.refreshPeerKeys()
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
        self.requestedMediaMode = mediaMode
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
        isGroupCall = false
        isGroupInvitee = false
        roomParticipants = []
        groupAddStatus = ""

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
        generation += 1
        let callGeneration = generation
        phase = .connecting
        statusText = "Checking call permissions…"
        let keepVideoMode = !incomingIsGroup && invite.mediaModeByte == 2 && Self.nativeVideoAvailable
        let startCamera = keepVideoMode && withVideo
        let allowed = await Self.requestCallPermissions(video: startCamera)
        guard callGeneration == generation, phase == .connecting, incomingInvite?.callID == invite.callID else { return }
        guard allowed else {
            await declineIncoming(message: "Required permission was denied. No media was captured.")
            return
        }
        cameraConsent = startCamera
        cameraEnabled = startCamera
        mediaMode = keepVideoMode ? 2 : 1
        requestedMediaMode = mediaMode
        statusText = incomingIsGroup
            ? "Answering group call over the authenticated QUIC/MOQT session…"
            : "Answering over the authenticated QUIC/MOQT session…"
        do {
            if !SereinCallKitRinger.shared.hasActiveCall, !audioSessionActive {
                let session = AVAudioSession.sharedInstance()
                try session.setCategory(.playAndRecord, mode: .voiceChat,
                                        options: [.allowBluetooth, .defaultToSpeaker])
                try session.setActive(true)
                ownsAudioSession = true
                audioSessionActive = true
            }
            if incomingIsGroup {
                isGroupCall = true
                isGroupInvitee = true
                roomRelayNonce = invite.relayNonce
                roomParticipants = invite.participants
            }
            try control.answerInvite(invite, acceptVideo: keepVideoMode)
            let callBytes = Self.uuidBytes(invite.callID)
            let localBytes = Self.uuidBytes(localDeviceID)
            if lifecycle == nil {
                lifecycle = try SereinCoreBridge.CallLifecycle(callID: callBytes, localDeviceID: localBytes)
                try lifecycle?.inviteDelivered(deviceID: localBytes)
                try lifecycle?.answerWon(deviceID: localBytes)
            }
            peerDeviceID = invite.callerDeviceID
            incomingInvite = nil
            statusText = incomingIsGroup
                ? "Waiting for sender-key room candidate and pinned verification…"
                : "Waiting for authenticated endpoint key setup…"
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
        guard phase == .ringing, callKitActionAllowed,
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
        let callContinues = establishedRoomContinues(event)
        switch event.kind {
        case "invite":
            receiveInvite(event)
        case "calling":
            guard isCaller, event.callID == callID else { return }
            inviteDelivered = true
            if let invited = peerDeviceID {
                try? lifecycle?.inviteDelivered(deviceID: Self.uuidBytes(invited))
            }
            statusText = "Ringing on \(peerName)'s pinned device…"
        case "participant_connecting":
            if event.callID == callID {
                roomParticipants = event.participants
                roomRelayNonce = event.relayNonce
            }
            if isGroupInvitee {
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    await self.prefetchEphemeralRoomPins(for: event)
                    do { try self.ensureRoomSession(for: event) }
                    catch { self.fail(self.generation, message: "Group room initialization failed: \(Self.describe(error))") }
                }
                return
            }
            if (phase == .connected || phase == .reconnecting || isGroupCall || roomSession != nil),
               event.callID == callID,
               event.participants.filter({ $0.joined }).count >= 2 {
                statusText = "A new participant accepted. Waiting for their hub admission to upgrade the room…"
                return
            }
            Task { await beginEndpointSetup(with: event) }
        case "participant_joined":
            guard event.callID == callID else { return }
            roomParticipants = event.participants
            roomRelayNonce = event.relayNonce
            let joinedCount = event.participants.filter { $0.joined }.count
            if isGroupInvitee || isGroupCall || roomSession != nil || joinedCount > 2 {
                guard event.membershipEpoch >= membershipEpoch else { return }
                let previousEpoch = membershipEpoch
                membershipEpoch = event.membershipEpoch
                hubMemberJoined = true
                if isGroupInvitee {
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        await self.prefetchEphemeralRoomPins(for: event)
                        do { try self.ensureRoomSession(for: event) }
                        catch { self.fail(self.generation, message: "Group room initialization failed: \(Self.describe(error))") }
                        self.statusText = "Joined the hub room; awaiting sender-key epoch transition…"
                    }
                    return
                }
                if event.membershipEpoch > previousEpoch || roomSession != nil {
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        await self.prefetchEphemeralRoomPins(for: event)
                        self.startGroupRoomUpgradeIfLeader(for: event)
                    }
                }
                return
            }
            guard phase == .ringing || phase == .dialing || phase == .connecting else { return }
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
            if callContinues {
                roomSession?.abortStage()
                roomParticipants = event.participants
                groupAddStatus = "An invited contact declined."
                statusText = "An invited contact declined. The existing call continues."
            } else { finishUnexpected(event, message: "\(peerName) declined the call.") }
        case "setup_failed":
            if callContinues {
                roomSession?.abortStage()
                roomParticipants = event.participants
                groupAddStatus = "An invited contact could not complete setup."
                statusText = "An invited contact could not complete endpoint setup. The existing call continues."
            } else { finishUnexpected(event, message: "Endpoint key setup failed. The call was terminated.") }
        case "participant_left":
            if callContinues {
                roomSession?.abortStage()
                roomParticipants = event.participants
                groupAddStatus = "A participant left the call."
                statusText = "A participant left. The remaining participants stay connected."
            } else { finishUnexpected(event, message: "\(peerName) left the call.") }
        case "ended":
            finishUnexpected(event, message: "The call was ended.")
        case "expired":
            if callContinues {
                roomSession?.abortStage()
                roomParticipants = event.participants
                groupAddStatus = "A pending invitation expired."
                statusText = "A pending invitation expired. The existing call continues."
            } else { finishUnexpected(event, message: "The call invitation expired before it was answered.") }
        case "security_ended":
            // The hub destroyed the room: nothing may continue on it.
            finishUnexpected(event, message: "The hub ended this call for security reasons. Start a new call with fresh keys.")
        case "seat_taken":
            if let mine = localDeviceID, event.senderDeviceID == mine { return }
            finishUnexpected(event, message: "This call was answered on another of your devices. One account holds one seat per call.")
        case "call_refused":
            if callContinues {
                roomSession?.abortStage()
                groupAddStatus = "That account is already in another call."
                statusText = "That account is already in another call. The existing call continues."
                return
            }
            // `senderUserID` names the account that is already inside another call.
            let localUserID = engine?.callLocalUserID
            let busyIsSelf = localUserID != nil && event.senderUserID != nil && event.senderUserID == localUserID
            finishUnexpected(event, message: busyIsSelf
                ? "This account is already in another call on one of its devices. Leave that call first."
                : "That account is already in another call on one of its devices. The call was not placed.")
        case "invite_withdrawn":
            finishUnexpected(event, message: "This invitation was withdrawn because the account joined another call. One account holds one active call across all of its devices.")
        case "participant_reconnecting":
            if phase == .connected, event.callID == callID {
                beginPeerReconnectGrace()
            } else if phase == .reconnecting {
                if rejoinDriver == nil { startPeerReconnectProof() }
                statusText = "The other device is reconnecting; media is paused and readiness must be re-proven."
            }
        case "participant_reconnected":
            if phase == .reconnecting {
                if rejoinDriver == nil { startPeerReconnectProof() }
                statusText = "The other device reconnected. Waiting for the signed key proof and media readiness before Connected."
            } else if phase == .connected, event.callID == callID, mediaConnected {
                // The loss event can be coalesced or missed; the return event is still
                // evidence the peer's transport dropped and came back. Require a fresh
                // proof rather than leaving Connected over the gap.
                beginPeerReconnectGrace()
            } else {
                statusText = "The other device reconnected. The call is not Connected until the endpoints re-run the handshake and mutual media readiness."
            }
        case "participant_invited":
            if event.callID == callID {
                roomParticipants = event.participants
                groupAddStatus = "Invitation pending…"
                statusText = "Another contact was invited into this call; current audio continues."
            }
        default:
            break
        }
    }

    /// A late invitee's decline, expiry, failed setup or departure is a member
    /// event, never a room teardown while two joined devices (including this
    /// device) remain in the hub's post-event roster.
    private func establishedRoomContinues(_ event: SereinCallHubEvent) -> Bool {
        let committedRoom = isGroupCall && activeRoomCommit != nil
        guard event.callID == callID, committedRoom || phase == .connected || phase == .reconnecting,
              let localUser = engine?.callLocalUserID, let localDeviceID else { return false }
        let joined = event.participants.filter { $0.joined }
        return joined.count >= 2 && joined.contains { $0.userID == localUser && $0.deviceID == localDeviceID }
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
        // A group invitation may come from a caller who is not the currently open chat's peer,
        // as long as the open chat peer is in the invited group's roster or is the caller.
        let groupInvite = event.isGroup
        let peerInRoster = event.callerUserID == engine.callPeerUserID
            || (groupInvite && event.participants.contains(where: { $0.userID == engine.callPeerUserID }))
        guard peerInRoster else { return }
        // A group invitation still rings and offers Answer + Decline; joining stays
        // audio-only PCM16 until pinned sender-key room verification succeeds.
        let videoInvite = event.mediaMode == "video" && Self.nativeVideoAvailable && !groupInvite
        guard let connection = controller, connection.state == .transportReady else {
            statusText = "An incoming call arrived without an authenticated session."
            return
        }
        do {
            let signingKey = try engine.callSigningKey()
            sessionControl = try connection.makeSessionControl(signingKey: signingKey, localDeviceID: localDeviceID)
            consumer = try makeConsumer(engine: engine, peerUserID: event.callerUserID,
                                        devices: [event.callerDeviceID], localDeviceID: localDeviceID,
                                        allowEphemeralRoom: groupInvite)
        } catch CallError.unpinnedPeer where !groupInvite && peerRefreshRetriedCallID != event.callID {
            peerRefreshRetriedCallID = event.callID
            Task { @MainActor [weak self] in
                guard let self, let engine = self.engine else { return }
                try? await engine.refreshPeerKeys()
                self.receiveInvite(event)
            }
            return
        } catch CallError.unpinnedPeer where groupInvite && groupInvitePrefetchingID != event.callID {
            groupInvitePrefetchingID = event.callID
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.prefetchEphemeralRoomPins(callID: event.callID,
                    members: [(event.callerUserID, event.callerDeviceID)])
                self.groupInvitePrefetchingID = nil
                self.receiveInvite(event)
            }
            return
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
        isGroupCall = groupInvite
        roomParticipants = event.participants
        roomRelayNonce = event.relayNonce
        callID = event.callID
        membershipEpoch = event.membershipEpoch
        peerDeviceID = event.callerDeviceID
        mediaMode = videoInvite ? 2 : 1
        peerName = engine.peerDisplayName
        statusText = groupInvite
            ? "Incoming group audio call from \(peerName) · Answer verifies pinned sender keys before joining."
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
            var resolvedPin = try engine.resolvePinnedCallDevice(userID: peerUser, deviceID: peer)
            if resolvedPin?.isPinned != true {
                try? await engine.refreshPeerKeys()
                resolvedPin = try engine.resolvePinnedCallDevice(userID: peerUser, deviceID: peer)
            }
            guard let pinned = resolvedPin, pinned.isPinned else {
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
            let videoCapabilities: UInt8 = mediaMode == 2 && Self.nativeVideoAvailable
                && (platform == 1 || platform == 2 || platform == 3) ? 2 : 0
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
        if (isGroupCall || isGroupInvitee || roomSession != nil),
           (try? resolveRoomMemberPin(engine: engine, userID: senderUser, deviceID: sender)) == nil {
            await prefetchEphemeralRoomPins(callID: event.callID, members: [(senderUser, sender)])
        }
        do {
            let verified = try consumer.consume(routed)
            guard let verified else { return }
            if verified.kind == 3 {
                do {
                    if roomSession == nil {
                        try ensureRoomSession(for: event)
                    }
                    try roomSession?.acceptRoomControl(verified, control: control)
                } catch {
                    if phase == .connected || phase == .reconnecting {
                        roomSession?.abortStage()
                        groupAddStatus = "Group room update failed verification; existing call continues."
                        statusText = "Group upgrade failed endpoint verification (\(Self.describe(error))); existing call continues."
                    } else {
                        fail(generation, message: "Group room control failed endpoint verification: \(Self.describe(error))")
                    }
                }
                return
            }
            if let room = roomSession, room.isStaging, (verified.kind == 1 || verified.kind == 2) {
                do { try room.acceptPairControl(verified, control: control) }
                catch {
                    if phase == .connected || phase == .reconnecting {
                        room.abortStage()
                        groupAddStatus = "Group handshake failed; existing call continues."
                        statusText = "Group handshake failed (\(Self.describe(error))); existing call continues."
                    } else {
                        fail(generation, message: "Group handshake failed endpoint verification: \(Self.describe(error))")
                    }
                }
                return
            }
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
            if let peerDeviceID {
                peerVideoCaps[peerDeviceID.uuidString.lowercased()] = coordinator.peerVideoCapabilities
            }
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
        guard !isGroupCall, activeRoomCommit == nil,
              keysConfirmed, hubMemberJoined, audio == nil, phase != .connected,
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
                onStatus: { [weak self] status in
                    self?.videoStatus = status
                    if status.hasPrefix("Camera unavailable") { self?.cameraEnabled = false }
                })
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
        if let video, phase == .connected {
            if !cameraConsent {
                Task { @MainActor [weak self] in
                    let granted = await Self.requestCallPermissions(video: true)
                    guard let self, self.phase == .connected, self.video === video else { return }
                    guard granted else {
                        self.videoStatus = "Camera permission denied. Encrypted audio continues."
                        return
                    }
                    self.cameraConsent = true
                    self.cameraEnabled = true
                    video.setCameraEnabled(true)
                }
                return
            }
            cameraEnabled.toggle()
            video.setCameraEnabled(cameraEnabled)
            return
        }
        if isGroupCall, roomVideoProfile == 2, let roomVideoCodec {
            if !cameraConsent {
                Task { @MainActor [weak self] in
                    let granted = await Self.requestCallPermissions(video: true)
                    guard let self, self.isGroupCall, self.roomVideoCodec === roomVideoCodec else { return }
                    guard granted else {
                        self.videoStatus = "Camera permission denied. Group audio continues."
                        return
                    }
                    self.cameraConsent = true
                    self.cameraEnabled = true
                    roomVideoCodec.setCameraEnabled(self.roomVideoPublishReady)
                }
                return
            }
            cameraEnabled.toggle()
            roomVideoCodec.setCameraEnabled(cameraEnabled && roomVideoPublishReady)
        }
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
        if let elapsedMs = lifecycle?.connectedElapsedMs {
            return TimeInterval(elapsedMs) / 1000.0
        }
        return Date().timeIntervalSince(connectedAt)
    }

    func toggleMute() {
        if let audio {
            audio.setMuted(!audio.isMuted)
            muted = audio.isMuted
            return
        }
        if roomAudioStarted {
            muted.toggle()
        }
    }

    func toggleSpeaker() {
        if let audio {
            do {
                try audio.setSpeakerEnabled(!audio.isSpeakerEnabled)
                speakerEnabled = audio.isSpeakerEnabled
            } catch {
                statusText = (error as NSError).localizedDescription
            }
            return
        }
        if roomAudioStarted {
            let next = !speakerEnabled
            do {
                try AVAudioSession.sharedInstance().overrideOutputAudioPort(next ? .speaker : .none)
                speakerEnabled = next
            } catch {
                statusText = "The iOS audio route could not be changed for this call."
            }
        }
    }

    // MARK: - Group room media plane (PCM16 sender-key tracks)

    private func ensureRoomSession(for event: SereinCallHubEvent) throws {
        if roomSession != nil { return }
        guard let engine, let localUserID, let localDeviceID, let callID,
              let signingKey = try? engine.callSigningKey() else {
            throw SereinCoreBridge.RatchetError.unavailable
        }
        let relayNonce = roomRelayNonce ?? event.relayNonce
        let joined = event.participants.filter { $0.joined && $0.deviceID != nil }
        let rosterSource = joined.count >= 2 ? joined : event.participants.filter { $0.deviceID != nil }
        var members: [SereinCallRoomSession.MemberPin] = []
        for entry in rosterSource {
            guard let devID = entry.deviceID else { continue }
            if devID == localDeviceID {
                let sec1 = SereinDeviceCrypto.signingPublicSEC1(signingKey)
                members.append(SereinCallRoomSession.MemberPin(
                    accountID: localUserID, deviceID: localDeviceID,
                    signingPublicSEC1: sec1, signingFingerprint: Data(SHA256.hash(data: sec1))))
            } else {
                guard let pin = try resolveRoomMemberPin(engine: engine, userID: entry.userID, deviceID: devID),
                      pin.isPinned else {
                    throw CallError.unpinnedPeer
                }
                members.append(SereinCallRoomSession.MemberPin(
                    accountID: entry.userID, deviceID: devID,
                    signingPublicSEC1: pin.signingPublicSEC1, signingFingerprint: pin.signingFingerprint))
            }
        }
        guard members.count >= 2 else { throw SereinCoreBridge.RatchetError.invalidInput }
        let initialEpoch = isGroupInvitee ? event.membershipEpoch : membershipEpoch
        let session = try SereinCallRoomSession(
            callID: callID, localUserID: localUserID, localDeviceID: localDeviceID,
            relayNonce: relayNonce, localSigningKey: signingKey,
            initialEpoch: initialEpoch, initialRoster: members,
            resolvePin: { [weak self, weak engine] user, device in
                guard let self, let engine else { return nil }
                return try self.resolveRoomMemberPin(engine: engine, userID: user, deviceID: device)
            },
            onCommit: { [weak self] info in
                Task { @MainActor in self?.handleRoomCommitted(info) }
            },
            onStatus: { [weak self] text in
                Task { @MainActor in self?.statusText = text }
            },
            onFailure: { [weak self] message in
                Task { @MainActor in
                    guard let self else { return }
                    if self.phase == .connected || self.phase == .reconnecting {
                        self.roomSession?.abortStage()
                        self.groupAddStatus = message
                    } else {
                        self.fail(self.generation, message: message)
                    }
                }
            })
        roomSession = session
        roomRelayNonce = relayNonce
    }

    private func startGroupRoomUpgradeIfLeader(for event: SereinCallHubEvent) {
        guard let control = sessionControl, let engine, let localUserID, let localDeviceID,
              let signingKey = try? engine.callSigningKey() else { return }
        let joined = event.participants.filter { $0.joined && $0.deviceID != nil }
        guard joined.count >= 2 else { return }
        let sorted = joined.sorted {
            ($0.deviceID?.uuidString.lowercased() ?? "") < ($1.deviceID?.uuidString.lowercased() ?? "")
        }
        guard sorted.first?.deviceID == localDeviceID else {
            // Non-leader prepares volatile runtime and waits for leader's Candidate.
            try? ensureRoomSession(for: event)
            return
        }
        do {
            try ensureRoomSession(for: event)
            guard let roomSession, !roomSession.isStaging else { return }
            var members: [SereinCallRoomSession.MemberPin] = []
            for entry in sorted {
                guard let devID = entry.deviceID else { continue }
                if devID == localDeviceID {
                    let sec1 = SereinDeviceCrypto.signingPublicSEC1(signingKey)
                    members.append(SereinCallRoomSession.MemberPin(
                        accountID: localUserID, deviceID: localDeviceID,
                        signingPublicSEC1: sec1, signingFingerprint: Data(SHA256.hash(data: sec1))))
                } else {
                    guard let pin = try resolveRoomMemberPin(engine: engine, userID: entry.userID, deviceID: devID),
                          pin.isPinned else {
                        groupAddStatus = "Could not verify pinned device key for invited member; existing call continues."
                        return
                    }
                    members.append(SereinCallRoomSession.MemberPin(
                        accountID: entry.userID, deviceID: devID,
                        signingPublicSEC1: pin.signingPublicSEC1, signingFingerprint: pin.signingFingerprint))
                }
            }
            // Any room containing iOS uses PCM16 (profile 2). Propose H.264 AVCC (2) only when
            // this device can run native H.264 and every non-local member either advertised bit 2
            // or is an explicit native peer without a cap-0 override.
            let localCanGroupVideo = mediaMode == 2 && cameraConsent && Self.nativeVideoAvailable
            let peersCanH264 = sorted.allSatisfy { entry in
                guard let devID = entry.deviceID, devID != localDeviceID else { return true }
                guard let cap = peerVideoCaps[devID.uuidString.lowercased()] else { return false }
                return (cap & 2) != 0
            }
            let proposedVideoProfile: UInt16 = (localCanGroupVideo && peersCanH264) ? 2 : 0
            try roomSession.proposeCandidate(members: members, audioProfile: 2, videoProfile: proposedVideoProfile, control: control)
        } catch {
            groupAddStatus = "Group room staging failed (\(Self.describe(error))); existing call continues."
            statusText = groupAddStatus
        }
    }

    private func handleRoomCommitted(_ info: SereinCallRoomSession.CommitInfo) {
        guard info.audioProfile == 2 else {
            fail(generation, message: "Group audio requires PCM16 when an iOS device participates.")
            return
        }
        if phase == .connected {
            pausedElapsed = connectedElapsed ?? pausedElapsed
        }
        // A previous 1:1 Connected state does not prove the new room epoch is ready.
        phase = .connecting
        mediaConnected = false
        connectedAt = nil
        isGroupCall = true
        roomAudioProfile = info.audioProfile
        roomVideoProfile = info.videoProfile
        membershipEpoch = info.epoch
        keysConfirmed = true
        hubMemberJoined = true
        stopVideo()
        audio?.stop()
        audio = nil
        resetMediaReadiness()
        stopRoomAudio()
        activeRoomCommit = info
        groupAddStatus = "Group room keys committed (\(info.roster.count) participants, epoch \(info.epoch)); media readiness is not confirmed."
        statusText = info.videoProfile == 2 && Self.nativeVideoAvailable
            ? "Group sender keys committed for epoch \(info.epoch). Starting encrypted PCM16 audio and H.264 AVCC video…"
            : "Group sender keys committed for epoch \(info.epoch). Starting encrypted PCM16 room audio…"
        startRoomAudioTracks(info)
        if info.videoProfile == 2 && Self.nativeVideoAvailable {
            startRoomVideo(info)
        }
    }

    private func startRoomAudioTracks(_ info: SereinCallRoomSession.CommitInfo) {
        guard let controller, let callID, let localDeviceID, audioSessionActive else {
            statusText = "Group keys committed; waiting for iOS audio session activation."
            return
        }
        roomPublishAlias &+= 1
        let publishAlias = roomPublishAlias
        roomPublishReady = false
        roomSubscribeAliases.removeAll()
        roomSubscribedDevices.removeAll()
        roomSentAny = false
        roomReceivedAny = false
        roomAudioStarted = true
        let callGeneration = generation
        let trackGeneration = roomTrackGeneration
        let epoch = info.epoch
        let peers = info.roster.map(\.deviceID).filter { $0 != localDeviceID }
        roomTrackTimeoutTask?.cancel()
        roomTrackTimeoutTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 8_000_000_000)
            guard !Task.isCancelled, let self, self.generation == callGeneration, self.roomAudioStarted else { return }
            if !self.roomPublishReady || self.roomSubscribedDevices.count < peers.count {
                self.groupAddStatus = "Some group audio tracks were not authorized yet."
            }
        }
        Task { [weak self] in
            guard let self else { return }
            do {
                try await controller.requestRoomTrack(operation: 1, callID: callID, membershipEpoch: epoch,
                    trackDeviceID: localDeviceID, mediaKind: 1, codecProfile: 2, trackAlias: publishAlias)
                for peer in peers {
                    guard self.generation == callGeneration, self.roomTrackGeneration == trackGeneration,
                          self.roomAudioStarted, self.membershipEpoch == epoch else { return }
                    try await controller.requestRoomTrack(operation: 2, callID: callID, membershipEpoch: epoch,
                        trackDeviceID: peer, mediaKind: 1, codecProfile: 2, trackAlias: 0)
                }
                guard self.generation == callGeneration, self.roomTrackGeneration == trackGeneration,
                      self.roomAudioStarted, self.membershipEpoch == epoch else { return }
                self.startRoomAudioEngineIfAuthorized()
            } catch {
                guard self.generation == callGeneration, self.roomTrackGeneration == trackGeneration,
                      self.roomAudioStarted, self.membershipEpoch == epoch else { return }
                self.fail(callGeneration, message: "Group room audio track setup failed: \(Self.describe(error))")
            }
        }
    }

    private func startRoomAudioEngineIfAuthorized() {
        guard roomAudioStarted, roomPublishReady, roomAudioEngine == nil else { return }
        guard AVAudioSession.sharedInstance().recordPermission == .granted else {
            fail(generation, message: "Microphone access was not granted for group audio.")
            return
        }
        guard let outputFormat = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: 16_000,
                                               channels: 1, interleaved: true) else { return }
        let engine = AVAudioEngine()
        let input = engine.inputNode
        let inputFormat = input.inputFormat(forBus: 0)
        guard inputFormat.sampleRate > 0, inputFormat.channelCount > 0,
              let converter = AVAudioConverter(from: inputFormat, to: outputFormat) else {
            fail(generation, message: "Could not initialize iOS audio capture converter for group call.")
            return
        }
        roomAudioEngine = engine
        roomConverter = converter
        let captureGeneration = roomTrackGeneration
        input.installTap(onBus: 0, bufferSize: 1_024, format: inputFormat) { [weak self] buffer, _ in
            guard self != nil else { return }
            let ratio = outputFormat.sampleRate / buffer.format.sampleRate
            let capacity = AVAudioFrameCount(Double(buffer.frameLength) * ratio) + 64
            guard capacity > 0, let converted = AVAudioPCMBuffer(pcmFormat: outputFormat, frameCapacity: capacity) else { return }
            var consumed = false
            var error: NSError?
            let status = converter.convert(to: converted, error: &error) { _, outStatus in
                if consumed { outStatus.pointee = .noDataNow; return nil }
                consumed = true
                outStatus.pointee = .haveData
                return buffer
            }
            guard status != .error, converted.frameLength > 0,
                  let samples = converted.int16ChannelData?[0] else { return }
            let pcm = Data(bytes: samples, count: Int(converted.frameLength) * MemoryLayout<Int16>.size)
            DispatchQueue.main.async { [weak self] in
                guard let self, self.roomTrackGeneration == captureGeneration else { return }
                self.ingestRoomPCM(pcm)
            }
        }
        roomTapInstalled = true
        do {
            engine.prepare()
            try engine.start()
        } catch {
            stopRoomAudio()
            fail(generation, message: "Could not start iOS group audio engine: \(Self.describe(error))")
        }
    }

    private func ingestRoomPCM(_ pcm: Data) {
        guard roomAudioStarted, roomSession != nil else { return }
        roomAudioLock.lock(); defer { roomAudioLock.unlock() }
        roomCaptureBuffer.append(pcm)
        while roomCaptureBuffer.count >= 640 {
            let frame = Data(roomCaptureBuffer.prefix(640))
            roomCaptureBuffer.removeFirst(640)
            if roomQueuedFrames.count >= 8 {
                var stale = roomQueuedFrames.removeFirst()
                stale.resetBytes(in: 0..<stale.count)
            }
            roomQueuedFrames.append(frame)
        }
        if roomCaptureBuffer.count > 2560 {
            roomCaptureBuffer.resetBytes(in: 0..<roomCaptureBuffer.count)
            roomCaptureBuffer.removeAll(keepingCapacity: true)
        }
        drainRoomOutbound()
    }

    private func drainRoomOutbound() {
        guard !roomDraining, roomAudioStarted else { return }
        roomDraining = true
        let trackGeneration = roomTrackGeneration
        Task { [weak self] in
            while let self, self.roomAudioStarted, self.roomTrackGeneration == trackGeneration {
                self.roomAudioLock.lock()
                let next = self.roomQueuedFrames.isEmpty ? nil : self.roomQueuedFrames.removeFirst()
                self.roomAudioLock.unlock()
                guard var frame = next else { break }
                defer { frame.resetBytes(in: 0..<frame.count) }
                guard let roomSession = self.roomSession, let controller = self.controller else { break }
                let clear = self.muted ? Data(count: frame.count) : frame
                do {
                    let objects = try roomSession.sealAndFrame(mediaKind: 1, codecProfile: 2,
                        plaintext: clear, firstObjectID: self.roomNextObjectID)
                    var nextID = self.roomNextObjectID
                    let epoch = roomSession.currentEpoch
                    let alias = self.roomPublishAlias
                    for object in objects {
                        guard self.roomAudioStarted, self.roomTrackGeneration == trackGeneration else { break }
                        guard object.objectID == nextID else { throw SereinCoreBridge.RatchetError.operationFailed }
                        try await controller.sendMediaObject(trackAlias: alias, membershipEpoch: epoch,
                                                             objectID: object.objectID, encryptedFragment: object.payload)
                        nextID += 1
                    }
                    guard self.roomAudioStarted, self.roomTrackGeneration == trackGeneration else { break }
                    self.roomNextObjectID = nextID
                    if !self.roomSentAny {
                        self.roomSentAny = true
                        self.announceRoomConnectedIfReady()
                    }
                } catch {
                    guard self.roomAudioStarted, self.roomTrackGeneration == trackGeneration else { break }
                    self.groupAddStatus = "Group audio publish error: \(Self.describe(error))"
                    break
                }
            }
            if let self, self.roomTrackGeneration == trackGeneration { self.roomDraining = false }
        }
    }

    private func handleRoomMediaEvent(_ event: [String: Any]) -> Bool {
        guard let roomSession,
              let mediaKind = (event["media_kind"] as? NSNumber)?.uint8Value,
              let codecProfile = (event["codec_profile"] as? NSNumber)?.uint16Value,
              let kind = event["kind"] as? String else { return false }
        if mediaKind == 2 && codecProfile == 2 {
            return handleRoomVideoEvent(event, kind: kind, roomSession: roomSession)
        }
        guard mediaKind == 1, codecProfile == 2 else { return false }
        let eventEpoch = (event["membership_epoch"] as? NSNumber)?.uint64Value
            ?? (event["group_id"] as? NSNumber)?.uint64Value ?? 0
        switch kind {
        case "publish_ok":
            guard eventEpoch == roomSession.currentEpoch,
                  (event["track_alias"] as? NSNumber)?.uint64Value == roomPublishAlias else { return false }
            roomPublishReady = true
            startRoomAudioEngineIfAuthorized()
            return true
        case "subscribe_ok":
            guard eventEpoch == roomSession.currentEpoch,
                  let alias = (event["track_alias"] as? NSNumber)?.uint64Value, alias > 0,
                  let senderText = event["sender_device_id"] as? String ?? event["track_device_id"] as? String,
                  let sender = UUID(uuidString: senderText) else { return false }
            roomSubscribeAliases[alias] = sender
            roomSubscribedDevices.insert(sender)
            return true
        case "object":
            guard eventEpoch == roomSession.currentEpoch,
                  let alias = (event["track_alias"] as? NSNumber)?.uint64Value,
                  let sender = roomSubscribeAliases[alias],
                  let objectID = (event["object_id"] as? NSNumber)?.uint64Value,
                  let payloadText = event["payload_b64"] as? String else { return true }
            do {
                var packet = try Self.decodeCanonicalBase64URL(payloadText)
                defer { packet.resetBytes(in: 0..<packet.count) }
                guard var clear = try roomSession.receiveObject(senderDeviceID: sender, objectID: objectID,
                    mediaKind: 1, codecProfile: 2, payload: packet) else { return true }
                defer { clear.resetBytes(in: 0..<clear.count) }
                playRoomPCM(clear, from: sender)
                if !roomReceivedAny {
                    roomReceivedAny = true
                    announceRoomConnectedIfReady()
                }
            } catch {
                // Isolate bad packet/sender frame instead of collapsing the whole room.
                groupAddStatus = "Dropped unauthenticated room audio frame from a participant."
            }
            return true
        case "request_error":
            if let reason = event["reason"] as? String {
                groupAddStatus = "Group audio track rejected: \(reason)"
            }
            return true
        default:
            return false
        }
    }

    private func playRoomPCM(_ pcm: Data, from sender: UUID) {
        guard roomAudioStarted, let engine = roomAudioEngine, pcm.count >= 2, pcm.count % 2 == 0,
              let format = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: 16_000,
                                         channels: 1, interleaved: true) else { return }
        let key = sender.uuidString.lowercased()
        let node: AVAudioPlayerNode
        if let existing = roomPlayerNodes[key] {
            node = existing
        } else {
            let created = AVAudioPlayerNode()
            engine.attach(created)
            engine.connect(created, to: engine.mainMixerNode, format: format)
            created.play()
            roomPlayerNodes[key] = created
            node = created
        }
        let frames = AVAudioFrameCount(pcm.count / 2)
        let queued = roomScheduledFrames[key] ?? 0
        guard queued + Int(frames) <= 6 * 320,
              let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: frames),
              let dest = buffer.int16ChannelData?[0] else { return }
        buffer.frameLength = frames
        pcm.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            dest.update(from: base.assumingMemoryBound(to: Int16.self), count: Int(frames))
        }
        roomScheduledFrames[key] = queued + Int(frames)
        let gen = roomPlaybackGeneration
        node.scheduleBuffer(buffer) { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, self.roomPlaybackGeneration == gen else { return }
                self.roomScheduledFrames[key] = max(0, (self.roomScheduledFrames[key] ?? 0) - Int(frames))
            }
        }
        if !node.isPlaying { node.play() }
    }

    private func announceRoomConnectedIfReady() {
        guard roomAudioStarted, roomSentAny, roomReceivedAny else { return }
        // Local send and one received frame do not prove every peer received audio.
        // Stop the setup deadline after observing media, without declaring readiness.
        deadlineTask?.cancel()
        deadlineTask = nil
        // Group-wide authenticated readiness is not implemented yet.
        statusText = "Group audio observed locally for epoch \(membershipEpoch); peer receipt and group-wide readiness are not confirmed."
    }

    private func startRoomVideo(_ info: SereinCallRoomSession.CommitInfo) {
        guard let controller, let callID, let localDeviceID, roomVideoCodec == nil else { return }
        stopRoomVideo()
        roomVideoGeneration &+= 1
        let videoGen = roomVideoGeneration
        let epoch = info.epoch
        let alias = 100 &+ ((epoch % 500) &* 4) &+ 1
        roomVideoAlias = alias
        roomVideoPublishReady = false
        roomVideoSubscribeAliases.removeAll()
        roomVideoNextObjectID = 1
        roomVideoActiveSender = nil
        roomVideoActiveSenderName = ""
        roomVideoDisplayView.displayLayer.videoGravity = .resizeAspect
        do {
            let gate = try SereinCoreBridge.VideoReceiver(profile: .h264AVCC)
            let encodeMailbox = DispatchSemaphore(value: 1)
            let renderMailbox = DispatchSemaphore(value: 1)
            let codec = SereinCallVideoCodec(
                onEncoded: { [weak self] frame, timestamp in
                    guard encodeMailbox.wait(timeout: .now()) == .success else { return }
                    Task { @MainActor [weak self] in
                        defer { encodeMailbox.signal() }
                        self?.sendRoomVideoFrame(frame, timestamp: timestamp, generation: videoGen)
                    }
                },
                onDecoded: { [weak self] image in
                    guard renderMailbox.wait(timeout: .now()) == .success else { return }
                    Task { @MainActor [weak self] in
                        defer { renderMailbox.signal() }
                        self?.renderRoomVideoFrame(image, generation: videoGen)
                    }
                },
                onDecoderReset: { [weak self] in
                    Task { @MainActor [weak self] in
                        guard let self, self.roomVideoGeneration == videoGen else { return }
                        try? self.roomVideoGate?.noteDecodeFailure()
                        self.roomVideoDisplayView.displayLayer.flushAndRemoveImage()
                        self.roomVideoVisible = false
                    }
                },
                onCameraStopped: { [weak self] in
                    Task { @MainActor [weak self] in
                        guard let self, self.roomVideoGeneration == videoGen else { return }
                        self.cameraEnabled = false
                        self.videoStatus = "Group camera unavailable. Audio continues."
                    }
                })
            roomVideoGate = gate
            roomVideoCodec = codec
            let peers = info.roster.map(\.deviceID).filter { $0 != localDeviceID }
            let callGeneration = generation
            Task { [weak self] in
                guard let self else { return }
                do {
                    try await controller.requestRoomTrack(operation: 1, callID: callID, membershipEpoch: epoch,
                        trackDeviceID: localDeviceID, mediaKind: 2, codecProfile: 2, trackAlias: alias)
                    for peer in peers {
                        guard self.generation == callGeneration, self.roomVideoGeneration == videoGen,
                              self.membershipEpoch == epoch else { return }
                        try await controller.requestRoomTrack(operation: 2, callID: callID, membershipEpoch: epoch,
                            trackDeviceID: peer, mediaKind: 2, codecProfile: 2, trackAlias: 0)
                    }
                } catch {
                    guard self.generation == callGeneration, self.roomVideoGeneration == videoGen else { return }
                    self.stopRoomVideo()
                    self.videoStatus = "Group video track setup failed. Audio continues."
                }
            }
            videoStatus = "Waiting for an authenticated decoded group video frame…"
        } catch {
            stopRoomVideo()
            videoStatus = "Group video unavailable. Audio continues."
        }
    }

    private func sendRoomVideoFrame(_ frame: Data, timestamp: UInt64, generation videoGen: UInt64) {
        guard roomVideoGeneration == videoGen, roomVideoPublishReady, cameraEnabled, cameraConsent,
              !roomVideoSending, roomSession != nil, controller != nil else { return }
        roomVideoSending = true
        var clear = Data(capacity: 13 + frame.count)
        var time = timestamp.bigEndian
        var duration = UInt32(66_667).bigEndian
        withUnsafeBytes(of: &time) { clear.append(contentsOf: $0) }
        withUnsafeBytes(of: &duration) { clear.append(contentsOf: $0) }
        clear.append(1)
        clear.append(frame)
        let alias = roomVideoAlias
        Task { [weak self] in
            defer { clear.resetBytes(in: 0..<clear.count) }
            guard let self else { return }
            defer { self.roomVideoSending = false }
            guard self.roomVideoGeneration == videoGen, let roomSession = self.roomSession,
                  let controller = self.controller else { return }
            do {
                let first = self.roomVideoNextObjectID
                let objects = try roomSession.sealAndFrame(mediaKind: 2, codecProfile: 2,
                    plaintext: clear, firstObjectID: first)
                guard !objects.isEmpty, objects.count <= 90,
                      first <= (UInt64(1) << 62) - UInt64(objects.count) else { return }
                var nextID = first
                let epoch = roomSession.currentEpoch
                for obj in objects {
                    guard self.roomVideoGeneration == videoGen, self.roomVideoPublishReady,
                          self.cameraEnabled else { return }
                    guard obj.objectID == nextID else { return }
                    try await controller.sendMediaObject(trackAlias: alias, membershipEpoch: epoch,
                                                         objectID: obj.objectID, encryptedFragment: obj.payload)
                    nextID += 1
                }
                self.roomVideoNextObjectID = nextID
            } catch {
                self.roomVideoCodec?.requestKeyframe()
            }
        }
    }

    private func handleRoomVideoEvent(_ event: [String: Any], kind: String,
                                      roomSession: SereinCallRoomSession) -> Bool {
        let eventEpoch = (event["membership_epoch"] as? NSNumber)?.uint64Value
            ?? (event["group_id"] as? NSNumber)?.uint64Value ?? 0
        switch kind {
        case "publish_ok":
            guard eventEpoch == roomSession.currentEpoch,
                  (event["track_alias"] as? NSNumber)?.uint64Value == roomVideoAlias else { return false }
            roomVideoPublishReady = true
            roomVideoCodec?.setCameraEnabled(cameraEnabled && cameraConsent)
            videoStatus = "Group H.264 AVCC video track authorized (active-sender stage)."
            return true
        case "subscribe_ok":
            guard eventEpoch == roomSession.currentEpoch,
                  let alias = (event["track_alias"] as? NSNumber)?.uint64Value, alias > 0,
                  let senderText = event["sender_device_id"] as? String ?? event["track_device_id"] as? String,
                  let sender = UUID(uuidString: senderText) else { return false }
            roomVideoSubscribeAliases[alias] = sender
            return true
        case "object":
            guard roomVideoRenderingAllowed, eventEpoch == roomSession.currentEpoch,
                  let alias = (event["track_alias"] as? NSNumber)?.uint64Value,
                  let sender = roomVideoSubscribeAliases[alias],
                  let objectID = (event["object_id"] as? NSNumber)?.uint64Value,
                  let payloadText = event["payload_b64"] as? String,
                  let codec = roomVideoCodec, let gate = roomVideoGate else { return true }
            do {
                var packet = try Self.decodeCanonicalBase64URL(payloadText)
                defer { packet.resetBytes(in: 0..<packet.count) }
                guard var clear = try roomSession.receiveObject(senderDeviceID: sender, objectID: objectID,
                    mediaKind: 2, codecProfile: 2, payload: packet) else { return true }
                defer { clear.resetBytes(in: 0..<clear.count) }
                guard clear.count > 16, clear.count <= 13 + 3 + SereinCallVideoCodec.maxAU else { return true }
                let header = [UInt8](clear.prefix(13))
                let timestamp = header[0..<8].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
                let duration = header[8..<12].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
                guard timestamp <= (UInt64(1) << 53) - 1, (1...200_000).contains(duration), header[12] == 1 else {
                    return true
                }
                var framed = Data(clear.dropFirst(13))
                defer { framed.resetBytes(in: 0..<framed.count) }
                let isKey = framed.count > 3 && (framed[framed.startIndex + 2] & 1) == 1
                if roomVideoActiveSender != sender {
                    guard isKey else { return true }
                    codec.discardDecoderState()
                    roomVideoActiveSender = sender
                    if let member = roomParticipants.first(where: { $0.deviceID == sender }) {
                        roomVideoActiveSenderName = displayName(for: member.userID)
                    } else {
                        roomVideoActiveSenderName = "Participant"
                    }
                }
                if let vf = try gate.accept(framed),
                   !codec.decode(vf.payload, idr: vf.keyframe, timestamp: timestamp) {
                    codec.discardDecoderState()
                }
            } catch {
                // Isolate bad packet/sender frame instead of collapsing the whole room.
            }
            return true
        case "request_error":
            if let reason = event["reason"] as? String {
                videoStatus = "Group video track rejected: \(reason)"
            }
            return true
        default:
            return false
        }
    }

    private func renderRoomVideoFrame(_ image: CVPixelBuffer, generation videoGen: UInt64) {
        guard roomVideoGeneration == videoGen, roomVideoRenderingAllowed else { return }
        var format: CMVideoFormatDescription?
        guard CMVideoFormatDescriptionCreateForImageBuffer(allocator: nil, imageBuffer: image, formatDescriptionOut: &format) == noErr,
              let format else { return }
        var timing = CMSampleTimingInfo(duration: CMTime(value: 1, timescale: SereinCallVideoCodec.fps),
                                        presentationTimeStamp: CMClockGetTime(CMClockGetHostTimeClock()), decodeTimeStamp: .invalid)
        var sample: CMSampleBuffer?
        guard CMSampleBufferCreateReadyWithImageBuffer(allocator: nil, imageBuffer: image, formatDescription: format,
                  sampleTiming: &timing, sampleBufferOut: &sample) == noErr, let sample else { return }
        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true),
           CFArrayGetCount(attachments) > 0 {
            let first = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
            let immediate = NSNumber(value: true)
            withExtendedLifetime(immediate) {
                CFDictionarySetValue(first, Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                                     Unmanaged.passUnretained(immediate).toOpaque())
            }
        }
        let layer = roomVideoDisplayView.displayLayer
        if layer.status == .failed { layer.flush() }
        guard layer.isReadyForMoreMediaData else { return }
        layer.enqueue(sample)
        roomVideoLastRendered = ProcessInfo.processInfo.systemUptime
        if !roomVideoVisible { roomVideoVisible = true }
    }

    private func stopRoomVideo() {
        roomVideoGeneration &+= 1
        roomVideoPublishReady = false
        roomVideoSending = false
        roomVideoSubscribeAliases.removeAll()
        roomVideoActiveSender = nil
        roomVideoActiveSenderName = ""
        roomVideoAlias = 0
        roomVideoNextObjectID = 1
        roomVideoVisible = false
        roomVideoCodec?.close()
        roomVideoCodec = nil
        roomVideoGate?.close()
        roomVideoGate = nil
        roomVideoDisplayView.displayLayer.flushAndRemoveImage()
    }

    private func stopRoomAudio() {
        stopRoomVideo()
        roomTrackGeneration &+= 1
        roomAudioStarted = false
        roomDraining = false
        roomTrackTimeoutTask?.cancel()
        roomTrackTimeoutTask = nil
        roomPlaybackGeneration &+= 1
        roomScheduledFrames.removeAll()
        roomAudioLock.lock()
        for index in roomQueuedFrames.indices {
            roomQueuedFrames[index].resetBytes(in: 0..<roomQueuedFrames[index].count)
        }
        roomQueuedFrames.removeAll()
        roomCaptureBuffer.resetBytes(in: 0..<roomCaptureBuffer.count)
        roomCaptureBuffer.removeAll(keepingCapacity: false)
        roomAudioLock.unlock()
        if let engine = roomAudioEngine {
            if roomTapInstalled { engine.inputNode.removeTap(onBus: 0); roomTapInstalled = false }
            for node in roomPlayerNodes.values { node.stop(); engine.detach(node) }
            engine.stop()
        }
        roomPlayerNodes.removeAll()
        roomAudioEngine = nil
        roomConverter = nil
        roomPublishReady = false
        roomSubscribeAliases.removeAll()
        roomSubscribedDevices.removeAll()
        roomSentAny = false
        roomReceivedAny = false
    }

    private static func decodeCanonicalBase64URL(_ value: String) throws -> Data {
        guard !value.isEmpty, value.count <= 4_096, value.count % 4 != 1,
              value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        var standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.count % 4) % 4)
        guard let data = Data(base64Encoded: standard),
              data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == value else {
            throw SereinCoreBridge.RatchetError.invalidInput
        }
        return data
    }

    // MARK: - Deadlines

    /// A connected call lost its authenticated transport: enter the shared core's
    /// bounded reconnect handling instead of ending the call immediately. Audio is
    /// released, the timer pauses, and every gate is cleared by the core, so the UI
    /// can only return to Connected through a full revalidation.
    /// The remote peer's authenticated transport dropped while this device's own
    /// session stayed healthy. Pause local media, enter the shared reconnect phase
    /// and prove both retained key layers over the *existing* control session.
    private func beginPeerReconnectGrace() {
        guard phase == .connected, mediaConnected, let lifecycle else { return }
        do {
            try lifecycle.beginReconnect()
        } catch {
            fail(generation, message: "The call could not enter reconnect handling: \(Self.describe(error))")
            return
        }
        let callGeneration = generation
        pausedElapsed = connectedElapsed ?? pausedElapsed
        stopVideo()
        audio?.stop()
        audio = nil
        resetMediaReadiness()
        mediaConnected = false
        connectedAt = nil
        phase = .reconnecting
        statusText = "The other device is reconnecting; media is paused and this is not Connected."
        startDeadline(seconds: Self.reconnectGraceSeconds, generation: callGeneration) {
            "The call could not be restored within \(Self.reconnectGraceSeconds) seconds and was ended."
        }
        startPeerReconnectProof()
    }

    /// Start the signed key proof over the still-healthy local control session.
    /// Safe to call twice: only one reconnect driver may exist per window.
    private func startPeerReconnectProof() {
        let callGeneration = generation
        guard phase == .reconnecting, rejoinDriver == nil,
              let lifecycle, let control = sessionControl, let call = callID,
              let peer = peerDeviceID, let handshake, let controller,
              let outbound = try? handshake.mediaSession(direction: isCaller ? 0 : 1, mediaKind: 1),
              let inbound = try? handshake.mediaSession(direction: isCaller ? 1 : 0, mediaKind: 1) else { return }
        let proof = SereinCallRejoinDriver(
            outbound: outbound, inbound: inbound, lifecycle: lifecycle,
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
                try self.restartAudioAfterReconnect(controller: controller)
            },
            onExpired: { [weak self] reason in
                guard let self else { return }
                self.fail(callGeneration, message: "Reconnect failed: \(reason)")
            })
        rejoinDriver = proof
        do {
            try proof.begin()
            statusText = "Reconnecting… this device proved it still holds both call key layers; waiting for the peer proof and for audio readiness."
        } catch {
            rejoinDriver = nil
            fail(callGeneration, message: "Reconnect failed: the proof could not be sent over the current session (\(Self.describe(error))).")
        }
    }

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
                    guard let self else { return }
                    self.fail(callGeneration, message: "Reconnect failed: \(reason)")
                })
            rejoinDriver = proof
            try proof.begin()
            statusText = "Reconnecting… this device proved it still holds both call key layers over the new session; waiting for the peer proof and for audio to flow again."
        } catch {
            guard callGeneration == generation else { return }
            rejoinDriver = nil
            fail(callGeneration, message: "Reconnect failed: the authenticated session could not be re-established (\(Self.describe(error))).")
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
                    guard let self else { return }
                    self.fail(generation, message: "Reconnect failed: audio could not be reattached (\(message)).")
                }))
        audio = media
        media.setMuted(muted)
        try beginMediaReadiness()
        statusText = "Reconnect verified… reattaching encrypted audio before the call may be Connected again."
        Task { [weak self] in
            do {
                try await media.start()
            } catch {
                guard let self, self.generation == generation else { return }
                self.fail(generation, message: "Reconnect failed: audio could not be reattached (\(Self.describe(error))).")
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
            if state == .transportReady {
                self?.inviteReconnectAttempt = 0
                self?.inviteReconnectTask?.cancel()
                self?.inviteReconnectTask = nil
                return
            }
            guard case .failed(let message) = state, let self else { return }
            if !self.phase.isBusy {
                if self.api != nil && self.engine != nil { self.scheduleInviteReconnect() }
                return
            }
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
    /// conversation's locally pinned signing identities. Direct contacts always
    /// require a matching local pin; for cross-contact group calls, co-participants
    /// introduced inside the active room may use volatile call-scoped keys fetched
    /// from `/api/v1/call-member-keys/{callID}/{userID}` (never persisted).
    private func makeConsumer(engine: SereinChatEngine, peerUserID: UUID, devices: [UUID],
                              localDeviceID: UUID, allowEphemeralRoom: Bool = false) throws -> SereinCallControlConsumer {
        var pins: [String: SereinPinnedCallDevice] = [:]
        for device in devices {
            if let pinned = try? engine.resolvePinnedCallDevice(userID: peerUserID, deviceID: device), pinned.isPinned {
                pins[device.uuidString.lowercased()] = pinned
            } else if allowEphemeralRoom,
                      let roomPin = ephemeralRoomMemberPins[device.uuidString.lowercased()],
                      roomPin.userID == peerUserID, roomPin.isPinned {
                pins[device.uuidString.lowercased()] = roomPin
            }
        }
        guard !pins.isEmpty else { throw CallError.unpinnedPeer }
        return SereinCallControlConsumer(localDeviceID: localDeviceID) { [weak self, weak engine] user, device in
            let key = device.uuidString.lowercased()
            if let pinned = pins[key], pinned.userID == user, pinned.isPinned { return pinned }
            if let self, let engine,
               self.roomParticipants.contains(where: { $0.userID == user && $0.deviceID == device }),
               let roomPin = try self.resolveRoomMemberPin(engine: engine, userID: user, deviceID: device),
               roomPin.isPinned {
                return roomPin
            }
            return nil
        }
    }

    private func resolveRoomMemberPin(engine: SereinChatEngine, userID: UUID, deviceID: UUID) throws -> SereinPinnedCallDevice? {
        if let localPin = try engine.resolveLocallyPinnedCallDevice(userID: userID, deviceID: deviceID) {
            return localPin.isPinned ? localPin : nil
        }
        if let ephemeral = ephemeralRoomMemberPins[deviceID.uuidString.lowercased()],
           ephemeral.userID == userID, ephemeral.isPinned {
            return ephemeral
        }
        return nil
    }

    private func prefetchEphemeralRoomPins(for event: SereinCallHubEvent) async {
        let pairs = event.participants.compactMap { p -> (UUID, UUID)? in
            guard let devID = p.deviceID else { return nil }
            return (p.userID, devID)
        }
        await prefetchEphemeralRoomPins(callID: event.callID, members: pairs)
    }

    private func prefetchEphemeralRoomPins(callID: UUID, members: [(UUID, UUID)]) async {
        guard let api, let engine else { return }
        let localID = engine.callLocalDeviceID
        var fetchedUsers = Set<String>()
        for (userID, deviceID) in members where deviceID != localID {
            let key = deviceID.uuidString.lowercased()
            if (try? engine.resolveLocallyPinnedCallDevice(userID: userID, deviceID: deviceID)?.isPinned) == true {
                continue
            }
            if ephemeralRoomMemberPins[key] != nil { continue }
            let userKey = userID.uuidString.lowercased()
            guard fetchedUsers.insert(userKey).inserted else { continue }
            guard let payload = try? await api.callMemberKeys(callID: callID.uuidString.lowercased(), userID: userKey),
                  let devices = payload["devices"] as? [[String: Any]] else { continue }
            for row in devices {
                guard let idText = row["device_id"] as? String, let rowDevID = UUID(uuidString: idText),
                      let jwk = row["signing_public_key"] as? [String: Any],
                      jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256",
                      let xText = jwk["x"] as? String, let yText = jwk["y"] as? String,
                      let x = SereinDeviceCrypto.base64URLDecode(xText),
                      let y = SereinDeviceCrypto.base64URLDecode(yText),
                      x.count == 32, y.count == 32 else { continue }
                let sec1 = Data([4]) + x + y
                let fp = Data(SHA256.hash(data: sec1))
                ephemeralRoomMemberPins[rowDevID.uuidString.lowercased()] = SereinPinnedCallDevice(
                    userID: userID, deviceID: rowDevID, signingPublicSEC1: sec1,
                    signingFingerprint: fp, isPinned: true)
            }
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
        inviteReconnectTask?.cancel()
        inviteReconnectTask = nil
        inviteReconnectAttempt = 0
        peerRefreshRetriedCallID = nil
        deadlineTask?.cancel()
        deadlineTask = nil
        deferredControls.removeAll()
        resetMediaReadiness()
        stopVideo()
        stopRoomAudio()
        roomSession?.close()
        roomSession = nil
        activeRoomCommit = nil
        if var nonce = roomRelayNonce { nonce.resetBytes(in: 0..<nonce.count); roomRelayNonce = nil }
        isGroupInvitee = false
        isGroupCall = false
        roomParticipants = []
        roomAudioProfile = 2
        roomVideoProfile = 0
        groupAddStatus = ""
        roomMemberNames.removeAll()
        peerVideoCaps.removeAll()
        ephemeralRoomMemberPins.removeAll()
        groupInvitePrefetchingID = nil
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
        try? lifecycle?.end(reason: 2)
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
        isGroupCall = false
        isGroupInvitee = false
        roomParticipants = []
        groupAddStatus = ""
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
