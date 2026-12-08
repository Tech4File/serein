import SwiftUI

/// Live call surface for the inbuilt QUIC/MOQT call client.
///
/// Every control shown here is genuinely wired to `SereinCallCoordinator`.
/// The surface only ever renders the coordinator's real phase: the timer runs
/// only while the phase is `Connected`, and `Connected` itself appears only
/// after both endpoint key layers are confirmed and encrypted audio has been
/// proven in both directions. Video and group answering are disabled rather
/// than drawn as reachable states.
struct SereinCallOverlay: View {
    @ObservedObject var calls: SereinCallCoordinator
    @Environment(\.dismiss) private var dismiss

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
        VStack(spacing: 22) {
            Spacer(minLength: 8)
            ZStack {
                Circle().fill(Color.primary.opacity(0.08)).frame(width: 108, height: 108)
                Text(initials).font(.system(size: 38, weight: .semibold, design: .rounded)).foregroundStyle(SereinPalette.green)
            }
            VStack(spacing: 6) {
                Text(calls.peerName).font(.system(size: 24, weight: .semibold, design: .rounded)).lineLimit(1)
                Text(calls.mediaMode == 2 ? "Video call · audio media not implemented" : "Audio call · QUIC/MOQT")
                    .font(.system(size: 12, weight: .medium, relativeTo: .body)).foregroundStyle(.secondary)
                if let elapsed = calls.connectedElapsed {
                    Text(Self.clock(elapsed))
                        .font(.system(size: 20, weight: .semibold, design: .monospaced))
                        .foregroundStyle(SereinPalette.green)
                        .accessibilityLabel("Connected call duration")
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
        .accessibilityElement(children: .contain)
        .accessibilityLabel("\(calls.peerName) call, \(phaseLabel)")
    }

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
        }
        .font(.system(size: 11, relativeTo: .body))
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .padding(.horizontal, 24)
    }

    @ViewBuilder
    private var controls: some View {
        HStack(spacing: 22) {
            if calls.phase == .ringing {
                Button {
                    Task { await calls.declineIncoming(); dismiss() }
                } label: {
                    callButtonLabel(title: "Decline", systemImage: "phone.down.fill", color: .red)
                }.buttonStyle(.plain)
                Button {
                    Task { await calls.acceptIncoming() }
                } label: {
                    // A group invitation cannot be joined: the control stays visible but
                    // inert with the reason, instead of faking an answer.
                    callButtonLabel(title: calls.incomingIsGroup ? "Group calls unavailable" : "Answer",
                                    systemImage: "phone.fill",
                                    color: calls.incomingIsGroup ? .secondary : SereinPalette.green)
                        .opacity(calls.incomingIsGroup ? 0.55 : 1)
                }
                .buttonStyle(.plain)
                .disabled(calls.incomingIsGroup)
                .accessibilityHint(calls.incomingIsGroup
                    ? "Group calls need the group key protocol, which this build does not implement."
                    : "Answer this call with audio.")
            } else if calls.phase.isBusy {
                if calls.phase == .connected {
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
