package io.serein.chat;

import android.content.Context;
import org.json.JSONObject;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Owns audio capture/playback for one authenticated call leg; the call controller owns
 * the sole QUIC event pump and the reconnect window.
 *
 * Instance lifetime is one transport: when the authenticated session is lost the call
 * controller releases this object without ending the call and builds a replacement on
 * the re-established session ({@code resuming = true}).
 */
final class SereinAndroidCallMediaController implements AutoCloseable {
    interface Listener extends SereinAndroidCallMediaSession.Listener {
        /** The authenticated transport died; the controller decides between reconnect and end. */
        void onTransportClosed(String reason);
        /** Resuming leg: bidirectional audio is flowing again; the controller may resume. */
        void onReconnectMediaReady();
    }

    private final SereinAndroidCallMediaSession media;
    private final SereinCoreNative.CallLifecycle lifecycle;
    private final Listener listener;
    private final boolean resuming;
    private final AtomicBoolean closed = new AtomicBoolean();

    SereinAndroidCallMediaController(Context context, SereinCallNativeTransport transport,
            SereinCoreNative.CallMediaHandle outboundAudio, SereinCoreNative.CallMediaHandle inboundAudio,
            UUID callId, UUID localDeviceId, UUID peerDeviceId, long membershipEpoch, int audioProfile,
            SereinCoreNative.CallLifecycle lifecycle, Listener listener, boolean resuming) {
        if (context == null || transport == null || lifecycle == null || listener == null)
            throw new IllegalArgumentException("Authenticated Android call media dependencies are required.");
        this.lifecycle = lifecycle;
        this.listener = listener;
        this.resuming = resuming;
        this.media = new SereinAndroidCallMediaSession(transport, outboundAudio, inboundAudio, callId,
                localDeviceId, peerDeviceId, membershipEpoch, context, audioProfile, new SereinAndroidCallMediaSession.Listener() {
                    @Override public void onStatus(String message) { SereinAndroidCallMediaController.this.listener.onStatus(message); }
                    @Override public void onFailure(String message) {
                        SereinAndroidCallMediaController.this.listener.onFailure(message);
                        SereinAndroidCallMediaController.this.closeWithReason(resuming ? 8 : 7);
                    }
                    @Override public void onBidirectionalMediaReady() {
                        if (resuming) {
                            // The shared lifecycle is in its reconnect phase: the
                            // controller resumes it only through completeResume().
                            SereinAndroidCallMediaController.this.listener.onReconnectMediaReady();
                            return;
                        }
                        try {
                            SereinAndroidCallMediaController.this.lifecycle.mediaReady();
                            if (SereinAndroidCallMediaController.this.lifecycle.phase() != SereinCallReconnectWindow.PHASE_CONNECTED)
                                throw new IllegalStateException("Shared call lifecycle did not reach Connected after media readiness.");
                            SereinAndroidCallMediaController.this.listener.onStatus("Connected: encrypted "
                                    + SereinCallAudioProfile.describe(audioProfile)
                                    + " is flowing in both directions through QUIC/MOQT.");
                        } catch (RuntimeException incompleteSetup) {
                            SereinAndroidCallMediaController.this.listener.onFailure(
                                    "Bidirectional audio exists but authenticated call gates are incomplete; call remains unavailable.");
                            SereinAndroidCallMediaController.this.closeWithReason(6);
                        }
                    }
                });
    }

    /** Invoke only after explicit call acceptance and the runtime microphone grant. */
    synchronized void start() {
        if (closed.get()) throw new IllegalStateException("Android call media controller is closed.");
        media.start();
    }

    /** Called by the owning QUIC poll loop; never creates a second transport reader. */
    boolean handleTransportEvent(JSONObject event) {
        if (closed.get() || event == null) return false;
        String kind = event.optString("kind", "");
        if ("publish_ok".equals(kind) || "subscribe_ok".equals(kind) || "request_error".equals(kind))
            return media.handleTrackEvent(event);
        if ("object".equals(kind)) return media.receiveObject(event);
        if ("transport_error".equals(kind) || "closed".equals(kind)) {
            listener.onTransportClosed("the authenticated QUIC/MOQT call session closed: "
                    + event.optString("message", "transport closed"));
            return true;
        }
        return false;
    }

    void setMuted(boolean muted) { if (closed.get()) throw new IllegalStateException("Call is closed."); media.setMuted(muted); }
    void setSpeakerphoneEnabled(boolean enabled) { if (closed.get()) throw new IllegalStateException("Call is closed."); media.setSpeakerphoneEnabled(enabled); }
    boolean isMuted() { return media.isMuted(); }
    boolean isSpeakerphoneEnabled() { return media.isSpeakerphoneEnabled(); }

    /** True when this leg exists only to reattach audio after a verified reconnect. */
    boolean isResuming() { return resuming; }

    @Override public void close() { closeWithReason(1); }

    /**
     * Release capture/playback for a reconnect without ending the shared call lifecycle:
     * the confirmed call keys and media handles stay alive so they can be reattached to
     * the replacement session.
     */
    void closeWithoutEndingCall() {
        if (!closed.compareAndSet(false, true)) return;
        media.close();
    }

    void closeWithReason(int endReason) {
        if (endReason < 1 || endReason > 8) throw new IllegalArgumentException("Call end reason is invalid.");
        if (!closed.compareAndSet(false, true)) return;
        try { lifecycle.end(endReason); } catch (RuntimeException ignored) { }
        media.close();
    }
}
