package io.serein.chat;

import android.content.Context;
import org.json.JSONObject;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/** Owns audio capture/playback for one authenticated call; the call controller owns the sole QUIC event pump. */
final class SereinAndroidCallMediaController implements AutoCloseable {
    interface Listener extends SereinAndroidCallMediaSession.Listener {
        void onTransportClosed(String reason);
    }

    private final SereinAndroidCallMediaSession media;
    private final SereinCoreNative.CallLifecycle lifecycle;
    private final Listener listener;
    private final AtomicBoolean closed = new AtomicBoolean();

    SereinAndroidCallMediaController(Context context, SereinCallNativeTransport transport,
            SereinCoreNative.CallMediaHandle outboundAudio, SereinCoreNative.CallMediaHandle inboundAudio,
            UUID callId, UUID localDeviceId, UUID peerDeviceId, long membershipEpoch,
            SereinCoreNative.CallLifecycle lifecycle, Listener listener) {
        if (context == null || transport == null || lifecycle == null || listener == null)
            throw new IllegalArgumentException("Authenticated Android call media dependencies are required.");
        this.lifecycle = lifecycle;
        this.listener = listener;
        this.media = new SereinAndroidCallMediaSession(transport, outboundAudio, inboundAudio, callId,
                localDeviceId, peerDeviceId, membershipEpoch, context, new SereinAndroidCallMediaSession.Listener() {
                    @Override public void onStatus(String message) { SereinAndroidCallMediaController.this.listener.onStatus(message); }
                    @Override public void onFailure(String message) {
                        SereinAndroidCallMediaController.this.listener.onFailure(message);
                        SereinAndroidCallMediaController.this.closeWithReason(7);
                    }
                    @Override public void onBidirectionalMediaReady() {
                        try {
                            SereinAndroidCallMediaController.this.lifecycle.mediaReady();
                            if (SereinAndroidCallMediaController.this.lifecycle.phase() != 3)
                                throw new IllegalStateException("Shared call lifecycle did not reach Connected after media readiness.");
                            SereinAndroidCallMediaController.this.listener.onStatus("Connected: encrypted Opus is flowing in both directions through QUIC/MOQT.");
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
            listener.onTransportClosed("Authenticated call transport closed before media readiness.");
            closeWithReason(7);
            return true;
        }
        return false;
    }

    void setMuted(boolean muted) { if (closed.get()) throw new IllegalStateException("Call is closed."); media.setMuted(muted); }
    void setSpeakerphoneEnabled(boolean enabled) { if (closed.get()) throw new IllegalStateException("Call is closed."); media.setSpeakerphoneEnabled(enabled); }
    boolean isMuted() { return media.isMuted(); }
    boolean isSpeakerphoneEnabled() { return media.isSpeakerphoneEnabled(); }

    @Override public void close() { closeWithReason(1); }

    void closeWithReason(int endReason) {
        if (endReason < 1 || endReason > 8) throw new IllegalArgumentException("Call end reason is invalid.");
        if (!closed.compareAndSet(false, true)) return;
        try { lifecycle.end(endReason); } catch (RuntimeException ignored) { }
        media.close();
    }
}
