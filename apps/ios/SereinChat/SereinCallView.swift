import SwiftUI

/// Live call surface for the inbuilt QUIC/MOQT call client.
///
/// Every control shown here is genuinely wired to `SereinCallCoordinator`.
/// The surface only ever renders the coordinator's real phase: the timer runs
/// only while the phase is `Connected`, and `Connected` itself appears only
/// after both endpoint key layers are confirmed and encrypted audio has been
/// proven in both directions. Group readiness remains unconfirmed; video appears only
/// after a real decoded peer frame.
struct SereinCallOverlay: View {
    @ObservedObject var calls: SereinCallCoordinator
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    private var initials: String {
        let parts = calls.peerName.split(separator: " ").prefix(2)
        let value = parts.compactMap { $0.first }.map(String.init).joined().uppercased()
        return value.isEmpty ? "S" : value
    }

    /// Fixed, literal call labels. "Ringing…" is only ever shown after the hub
    /// confirmed the invitation reached the peer's pinned device, and the timer
    /// only runs while the phase is genuinely Connected.
    private var phaseLabel: String {
        switch calls.phase {
        case .idle: return "Idle"
        case .preparing: return "Calling…"
        case .dialing: return calls.inviteDelivered ? "Ringing…" : "Calling…"
        case .ringing: return "Incoming call"
        case .connecting: return "Connecting…"
        case .reconnecting: return "Reconnecting…"
        case .connected: return "Connected"
        case .mediaUnavailable: return "Endpoint keys confirmed"
        case .ended: return "Ended"
        case .failed: return "Call failed"
        }
    }

    private var accent: Color {
        switch calls.phase {
        case .failed: return .red
        case .connected: return SereinPalette.green
        case .mediaUnavailable: return .orange
        case .reconnecting: return .orange
        case .ended, .idle: return .secondary
        default: return SereinPalette.green
        }
    }

    var body: some View {
        if calls.phase == .idle, let mode = calls.outgoingPreview {
            outgoingPreview(mode)
        } else {
            callSurface
        }
    }

    /// Explicit pre-call step: the OS permission prompt appears only after Start call.
    @ViewBuilder
    private func outgoingPreview(_ mode: UInt8) -> some View {
        VStack(spacing: 20) {
            Spacer(minLength: 12)
            Image(systemName: mode == 2 ? "video.fill" : "phone.fill")
                .font(.system(size: 34, weight: .semibold)).foregroundStyle(SereinPalette.green)
            Text(mode == 2 ? "Start video call" : "Start audio call")
                .font(.system(size: 22, weight: .semibold, design: .rounded))
            Text(mode == 2
                 ? "Microphone and camera access are requested only after you tap Start call. Video is sent only after endpoint keys and both media tracks are authorized."
                 : "Microphone access is requested only after you tap Start call. No media is captured before that.")
                .font(.system(size: 12, relativeTo: .body)).foregroundStyle(.secondary)
                .multilineTextAlignment(.center).padding(.horizontal, 28)
            if mode == 2 && !SereinCallCoordinator.nativeVideoAvailable {
                Text("This device or build has no verified H.264 camera path, so video is unavailable.")
                    .font(.system(size: 11, relativeTo: .body)).foregroundStyle(.orange)
                    .multilineTextAlignment(.center).padding(.horizontal, 28)
            }
            Spacer(minLength: 12)
            HStack(spacing: 22) {
                Button { calls.cancelOutgoingPreview() } label: {
                    callButtonLabel(title: "Cancel", systemImage: "xmark", color: .secondary)
                }.buttonStyle(.plain)
                Button { Task { await calls.startCall(mediaMode: mode) } } label: {
                    callButtonLabel(title: "Start call", systemImage: mode == 2 ? "video.fill" : "phone.fill",
                                    color: SereinPalette.green)
                }.buttonStyle(.plain)
                .disabled(mode == 2 && !SereinCallCoordinator.nativeVideoAvailable)
            }
            .padding(.bottom, 24)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(uiColor: .systemBackground))
    }

    private var callSurface: some View {
        VStack(spacing: 22) {
            if let video = calls.video {
                SereinCallVideoSurface(media: video)
                    .frame(maxWidth: .infinity)
                    .frame(height: 220)
                    .background(Color.black, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(alignment: .bottomLeading) {
                        if !calls.remoteVideoVisible {
                            Text("Waiting for a decoded video frame")
                                .font(.system(size: 10, relativeTo: .body))
                                .padding(6).background(.black.opacity(0.55), in: Capsule())
                                .foregroundStyle(.white).padding(8)
                        }
                    }
                    .padding(.horizontal, 16)
                if calls.remoteVideoVisible {
                    Button("Picture in Picture") { calls.startPictureInPicture() }
                        .font(.system(size: 12, relativeTo: .body))
                }
            } else if calls.isGroupCall && calls.roomVideoProfile == 2 {
                SereinCallGroupVideoSurface(displayView: calls.roomVideoDisplayView)
                    .frame(maxWidth: .infinity)
                    .frame(height: 220)
                    .background(Color.black, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(alignment: .bottomLeading) {
                        Text(calls.roomVideoVisible
                             ? (calls.roomVideoActiveSenderName.isEmpty ? "Active speaker video" : calls.roomVideoActiveSenderName)
                             : "Waiting for a decoded group video frame")
                            .font(.system(size: 10, relativeTo: .body))
                            .padding(6).background(.black.opacity(0.55), in: Capsule())
                            .foregroundStyle(.white).padding(8)
                    }
                    .padding(.horizontal, 16)
            }
            Spacer(minLength: 8)
            ZStack {
                Circle().fill(Color.primary.opacity(0.08)).frame(width: 108, height: 108)
                Text(initials).font(.system(size: 38, weight: .semibold, design: .rounded)).foregroundStyle(SereinPalette.green)
            }
            VStack(spacing: 6) {
                Text(calls.peerName).font(.system(size: 24, weight: .semibold, design: .rounded)).lineLimit(1)
                Text(calls.mediaMode == 2 ? "Video call · encrypted H.264 + audio" : "Audio call · QUIC/MOQT")
                    .font(.system(size: 12, weight: .medium, relativeTo: .body)).foregroundStyle(.secondary)
                if calls.phase == .connected {
                    TimelineView(.periodic(from: .now, by: 1)) { _ in
                        if let elapsed = calls.connectedElapsed {
                            Text(Self.clock(elapsed))
                                .font(.system(size: 20, weight: .semibold, design: .monospaced))
                                .foregroundStyle(SereinPalette.green)
                                .accessibilityLabel("Connected call duration")
                        }
                    }
                }
                Text(phaseLabel.uppercased())
                    .font(.system(size: 11, weight: .bold, relativeTo: .body)).tracking(1.2)
                    .foregroundStyle(accent)
                    .padding(.horizontal, 10).padding(.vertical, 4)
                    .background(accent.opacity(0.12), in: Capsule())
            }
            if !calls.statusText.isEmpty {
                Text(calls.statusText)
                    .font(.system(size: 12, relativeTo: .body))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 24)
            }
            readinessSummary
            Spacer(minLength: 8)
            controls
        }
        .padding(.vertical, 24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(uiColor: .systemBackground))
        .onChange(of: scenePhase) { phase in
            // Pause hidden video work unless active PiP still needs the decoded frames.
            calls.setVideoRenderingAllowed(phase == .active)
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("\(calls.peerName) call, \(phaseLabel)")
    }

    @State private var showAddPersonPicker = false

    private var readinessSummary: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(calls.transportState == .transportReady ? "Authenticated QUIC/MOQT session open" : "Authenticated session not open",
                  systemImage: calls.transportState == .transportReady ? "lock.shield.fill" : "lock.slash")
            Label(calls.keysConfirmed ? "Both endpoint key layers confirmed" : "Endpoint key layers not yet confirmed",
                  systemImage: calls.keysConfirmed ? "checkmark.seal.fill" : "seal")
            Label(calls.mediaConnected ? "Encrypted audio verified in both directions" : "Waiting for bidirectional encrypted audio",
                  systemImage: calls.mediaConnected ? "waveform.circle.fill" : "waveform")
            Label("Raw PCM16 16 kHz audio, encrypted twice before QUIC/MOQT relay",
                  systemImage: "lock.shield")
            if calls.isGroupCall {
                let joined = calls.roomParticipants.filter(\.joined)
                Label("Group call · \(joined.count) joined participant\(joined.count == 1 ? "" : "s")",
                      systemImage: "person.3.fill")
                if !joined.isEmpty {
                    Text(joined.map { calls.displayName(for: $0.userID) }.joined(separator: ", "))
                        .font(.system(size: 11, relativeTo: .body)).foregroundStyle(.secondary)
                }
            }
            if !calls.groupAddStatus.isEmpty {
                Text(calls.groupAddStatus).font(.system(size: 11, relativeTo: .body)).foregroundStyle(.secondary)
            }
            if calls.mediaMode == 2 {
                Label(calls.remoteVideoVisible ? "Remote video decoded and rendering" : "Remote video not yet decoded",
                      systemImage: calls.remoteVideoVisible ? "video.fill" : "video.slash")
                if !calls.videoStatus.isEmpty {
                    Text(calls.videoStatus).font(.system(size: 11, relativeTo: .body)).foregroundStyle(.secondary)
                }
            }
        }
        .font(.system(size: 11, relativeTo: .body))
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .padding(.horizontal, 24)
        .sheet(isPresented: $showAddPersonPicker) {
            NavigationView {
                List {
                    let candidates = calls.availableContactsForInvite()
                    if candidates.isEmpty {
                        Text("No accepted contacts are available to invite.")
                            .font(.system(size: 12, relativeTo: .body)).foregroundStyle(.secondary)
                    }
                    ForEach(candidates, id: \.contact.user_id) { entry in
                        Button {
                            showAddPersonPicker = false
                            Task { await calls.addMember(contact: entry.contact) }
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.contact.display_name)
                                        .font(.system(size: 14, weight: .semibold, relativeTo: .body))
                                    Text(entry.inRoom
                                         ? "Already in this call"
                                         : (entry.hasPinnedDevice
                                            ? "@\(entry.contact.username) · pinned device ready"
                                            : "@\(entry.contact.username) · open chat to pin key first"))
                                        .font(.system(size: 11, relativeTo: .body)).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if entry.inRoom {
                                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.secondary)
                                } else if entry.hasPinnedDevice {
                                    Image(systemName: "person.badge.plus").foregroundStyle(SereinPalette.green)
                                }
                            }
                        }
                        .disabled(entry.inRoom || !entry.hasPinnedDevice)
                    }
                }
                .navigationTitle("Add person to call")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { showAddPersonPicker = false }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var controls: some View {
        HStack(spacing: 18) {
            if calls.phase == .ringing {
                Button {
                    Task { await calls.declineIncoming(); dismiss() }
                } label: {
                    callButtonLabel(title: "Decline", systemImage: "phone.down.fill", color: .red)
                }.buttonStyle(.plain)
                if calls.mediaMode == 2 && !calls.incomingIsGroup {
                    Button {
                        calls.requestIncomingAnswer(withVideo: false)
                    } label: {
                        callButtonLabel(title: "Audio only", systemImage: "mic.fill", color: .secondary)
                    }.buttonStyle(.plain)
                }
                Button {
                    calls.requestIncomingAnswer(withVideo: !calls.incomingIsGroup)
                } label: {
                    callButtonLabel(title: calls.incomingIsGroup ? "Join group" : "Answer",
                                    systemImage: "phone.fill",
                                    color: SereinPalette.green)
                }
                .buttonStyle(.plain)
                .accessibilityHint(calls.incomingIsGroup
                    ? "Join this group audio call after pinned sender-key verification."
                    : "Answer this call.")
            } else if calls.phase.isBusy {
                if calls.phase == .connected || calls.groupAudioActive {
                    Button { calls.toggleMute() } label: {
                        callButtonLabel(title: calls.muted ? "Unmute" : "Mute",
                                        systemImage: calls.muted ? "mic.slash.fill" : "mic.fill",
                                        color: calls.muted ? .orange : .secondary)
                    }.buttonStyle(.plain)
                    Button { calls.toggleSpeaker() } label: {
                        callButtonLabel(title: calls.speakerEnabled ? "Earpiece" : "Speaker",
                                        systemImage: calls.speakerEnabled ? "speaker.wave.3.fill" : "speaker.fill",
                                        color: calls.speakerEnabled ? SereinPalette.green : .secondary)
                    }.buttonStyle(.plain)
                    if calls.phase == .connected || calls.groupAudioActive {
                        Button { showAddPersonPicker = true } label: {
                            callButtonLabel(title: "Add", systemImage: "person.badge.plus", color: .secondary)
                        }.buttonStyle(.plain)
                    }
                }
                if calls.mediaMode == 2,
                   ((calls.video != nil && calls.phase == .connected) || (calls.isGroupCall && calls.roomVideoProfile == 2)) {
                    Button { calls.toggleCamera() } label: {
                        callButtonLabel(title: calls.cameraEnabled ? "Camera off" : "Camera on",
                                        systemImage: calls.cameraEnabled ? "video.fill" : "video.slash.fill",
                                        color: calls.cameraEnabled ? SereinPalette.green : .secondary)
                    }.buttonStyle(.plain)
                }
                Button {
                    Task { await calls.endCall() }
                } label: {
                    callButtonLabel(title: "End", systemImage: "phone.down.fill", color: .red)
                }.buttonStyle(.plain)
            } else {
                Button {
                    calls.dismissTerminal()
                    dismiss()
                } label: {
                    callButtonLabel(title: "Close", systemImage: "xmark", color: .secondary)
                }.buttonStyle(.plain)
            }
        }
    }

    private static func clock(_ elapsed: TimeInterval) -> String {
        let total = max(0, Int(elapsed))
        let hours = total / 3_600, minutes = (total % 3_600) / 60, seconds = total % 60
        return hours > 0 ? String(format: "%d:%02d:%02d", hours, minutes, seconds)
                         : String(format: "%02d:%02d", minutes, seconds)
    }

    private func callButtonLabel(title: String, systemImage: String, color: Color) -> some View {
        VStack(spacing: 6) {
            Image(systemName: systemImage)
                .font(.system(size: 22, weight: .semibold, relativeTo: .body))
                .foregroundStyle(.white)
                .frame(width: 64, height: 64)
                .background(color, in: Circle())
            Text(title).font(.system(size: 11, weight: .medium, relativeTo: .body)).foregroundStyle(.secondary)
        }
        .contentShape(Rectangle())
        .accessibilityLabel(title)
    }
}

/// Embeds the coordinator's active-sender group video display layer.
@MainActor
struct SereinCallGroupVideoSurface: UIViewRepresentable {
    let displayView: SereinCallVideoDisplayView
    func makeUIView(context: Context) -> SereinCallVideoDisplayView { displayView }
    func updateUIView(_ uiView: SereinCallVideoDisplayView, context: Context) {}
}
