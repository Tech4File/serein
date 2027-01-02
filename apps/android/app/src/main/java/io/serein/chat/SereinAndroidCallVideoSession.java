package io.serein.chat;

import android.content.Context;
import android.os.SystemClock;
import android.view.Surface;
import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** One volatile, confirmed H.264 pair on the call controller's existing transport and event pump. */
final class SereinAndroidCallVideoSession implements AutoCloseable {
    interface Listener {
        void onRemoteVideo(boolean visible);
        void onVideoStatus(String status);
    }

    private static final int KIND = 2, PROFILE = SereinCoreNative.VIDEO_PROFILE_H264_AVCC;
    private static final int TIMING_BYTES = 13, DURATION_US = 66_667;
    private static final long ALIAS = 2, MAX_ID = (1L << 62) - 1, MAX_TIMESTAMP = (1L << 53) - 1;
    private static final long TRACK_WINDOW_MS = 8_000, TRACK_RETRY_MS = 250;
    private final SereinCallNativeTransport transport;
    private final SereinCallSessionControl controls;
    private final SereinCoreNative.CallMediaHandle outbound, inbound;
    private final UUID callId, localDevice, peerDevice;
    private final long epoch;
    private final Listener listener;
    private final SereinAndroidVideoCodec codec;
    private final SereinCoreNative.VideoReceiver gate = SereinCoreNative.createVideoReceiver(PROFILE);
    private final SereinCoreNative.CallPacketReassembler packets;
    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(work -> {
        Thread thread = new Thread(work, "serein-call-video-track"); thread.setDaemon(true); return thread;
    });
    private final AtomicBoolean closed = new AtomicBoolean(), sendSlot = new AtomicBoolean(), demandSlot = new AtomicBoolean();
    private final AtomicBoolean publishRetry = new AtomicBoolean(), subscribeRetry = new AtomicBoolean();
    private volatile boolean started, publishReady, cameraWanted, hasSurface, visible;
    private volatile long remoteAlias, deadline, lastRendered, lastCompletedFrameAt, captureGeneration;
    private long nextObjectId = 1, lastDemand;

    SereinAndroidCallVideoSession(Context context, SereinCallNativeTransport transport, SereinCallSessionControl controls,
            SereinCoreNative.CallMediaHandle outbound, SereinCoreNative.CallMediaHandle inbound,
            UUID callId, UUID localDevice, UUID peerDevice, long epoch, Listener listener) {
        this(context, transport, controls, outbound, inbound, callId, localDevice, peerDevice, epoch, 1L, listener);
    }

    SereinAndroidCallVideoSession(Context context, SereinCallNativeTransport transport, SereinCallSessionControl controls,
            SereinCoreNative.CallMediaHandle outbound, SereinCoreNative.CallMediaHandle inbound,
            UUID callId, UUID localDevice, UUID peerDevice, long epoch, long initialObjectId, Listener listener) {
        this.transport = transport; this.controls = controls; this.outbound = outbound; this.inbound = inbound;
        this.callId = callId; this.localDevice = localDevice; this.peerDevice = peerDevice; this.epoch = epoch;
        this.nextObjectId = Math.max(1L, initialObjectId);
        this.listener = listener;
        try { packets = new SereinCoreNative.CallPacketReassembler(); }
        catch (RuntimeException failed) { gate.close(); worker.shutdownNow(); throw failed; }
        codec = new SereinAndroidVideoCodec(context, new SereinAndroidVideoCodec.Listener() {
            @Override public void onEncoded(byte[] frame, long timestampUs) { offerSend(frame, timestampUs); }
            @Override public void onRendered() {
                if (closed.get() || !hasSurface) return;
                lastRendered = SystemClock.elapsedRealtime();
                if (!visible) { visible = true; listener.onRemoteVideo(true); }
            }
            @Override public void onDecoderReset() {
                if (closed.get()) return;
                hideRemote();
                try { gate.noteDecodeFailure(); } catch (IllegalStateException closedGate) { return; }
                demandKeyframe();
            }
            @Override public void onCameraStopped() {
                if (closed.get()) return;
                cameraWanted = false; ++captureGeneration;
                listener.onVideoStatus("Camera unavailable. Encrypted audio can continue.");
            }
        });
    }

    void start() {
        if (closed.get() || started) return;
        started = true;
        deadline = SystemClock.elapsedRealtime() + TRACK_WINDOW_MS;
        schedule(() -> { requestTrack(1); requestTrack(2); }, 0);
        schedule(() -> { if (!authorized()) fail(); }, TRACK_WINDOW_MS);
        worker.scheduleWithFixedDelay(() -> {
            long now = SystemClock.elapsedRealtime();
            if (visible && now - lastRendered > 6_500) { hideRemote(); demandKeyframe(); }
            else if (authorized() && hasSurface && lastCompletedFrameAt > 0 && now - lastCompletedFrameAt > 1_500) {
                demandKeyframe();
            }
        }, 1, 1, TimeUnit.SECONDS);
    }

    synchronized long nextObjectId() { return nextObjectId; }
    private boolean authorized() { return !closed.get() && publishReady && remoteAlias > 0; }
    private void requestTrack(int op) {
        if (closed.get() || (op == 1 ? publishReady : remoteAlias > 0)) return;
        try {
            transport.requestTrack(op, callId, epoch, op == 1 ? localDevice : peerDevice,
                    op == 1 ? peerDevice : localDevice, KIND, op == 1 ? ALIAS : 0);
        } catch (RuntimeException failed) { fail(); }
    }
    private boolean schedule(Runnable action, long delay) {
        if (closed.get()) return false;
        try { worker.schedule(action, delay, TimeUnit.MILLISECONDS); return true; }
        catch (RejectedExecutionException stopped) { return false; }
    }

    boolean handle(JSONObject event) {
        if (closed.get() || !started || event.optInt("media_kind", 0) != KIND) return false;
        String kind = event.optString("kind");
        if ("object".equals(kind)) { receive(event); return true; }
        if (event.optLong("membership_epoch", -1) != epoch) return false;
        if ("request_error".equals(kind)) {
            int op = event.optInt("operation", 0);
            if (op != 1 && op != 2) return false;
            if (event.optLong("error_code", -1) != 1 || SystemClock.elapsedRealtime() + TRACK_RETRY_MS >= deadline) {
                fail(); return true;
            }
            AtomicBoolean queued = op == 1 ? publishRetry : subscribeRetry;
            if (queued.compareAndSet(false, true)) schedule(() -> { queued.set(false); requestTrack(op); }, TRACK_RETRY_MS);
            return true;
        }
        if ("publish_ok".equals(kind) && event.optLong("track_alias", 0) == ALIAS) publishReady = true;
        else if ("subscribe_ok".equals(kind) && remoteAlias == 0) {
            long alias = event.optLong("track_alias", 0);
            if (alias <= 0 || alias > MAX_ID) { fail(); return true; }
            remoteAlias = alias;
        } else return false;
        if (authorized()) { codec.setCameraEnabled(cameraWanted); demandKeyframe(); }
        return true;
    }

    void setCameraEnabled(boolean enabled) {
        if (closed.get()) return;
        ++captureGeneration; cameraWanted = enabled;
        codec.setCameraEnabled(enabled && authorized());
    }
    void setRenderSurface(Surface surface) {
        if (closed.get()) return;
        hasSurface = surface != null;
        if (!hasSurface) hideRemote();
        codec.setRenderSurface(surface);
    }
    void refreshEncoder() { if (authorized() && cameraWanted) codec.requestKeyframe(); }

    private void offerSend(byte[] frame, long timestamp) {
        if (!authorized() || !cameraWanted) return;
        if (!sendSlot.compareAndSet(false, true)) { refreshEncoder(); return; }
        long generation = captureGeneration;
        byte[] clear = ByteBuffer.allocate(TIMING_BYTES + frame.length)
                .putLong(timestamp).putInt(DURATION_US).put((byte) 1).put(frame).array();
        if (!schedule(() -> {
            try { if (maySend(generation)) send(clear, generation); }
            catch (RuntimeException failed) { if (maySend(generation)) refreshEncoder(); }
            finally { wipe(clear); sendSlot.set(false); }
        }, 0)) { wipe(clear); sendSlot.set(false); }
    }
    private boolean maySend(long generation) { return authorized() && cameraWanted && generation == captureGeneration; }
    private void send(byte[] clear, long generation) {
        byte[] sealed = outbound.encryptEncodedFrame(clear);
        SereinCoreNative.CallMediaObject[] objects = null;
        try {
            long first = nextObjectId;
            objects = SereinCoreNative.frameCallMediaObjects(sealed, first, KIND, callId, epoch, localDevice);
            if (objects.length == 0 || objects.length > 90 || first > MAX_ID - objects.length) { fail(); return; }
            nextObjectId += objects.length; // reserve even if a partial frame is shed
            for (int i = 0; i < objects.length && maySend(generation); i++) {
                SereinCoreNative.CallMediaObject object = objects[i];
                if (object.objectId != first + i) { fail(); return; }
                transport.sendMediaObject(ALIAS, epoch, object.objectId, object.payload);
            }
        } finally {
            wipe(sealed);
            if (objects != null) for (SereinCoreNative.CallMediaObject object : objects) wipe(object.payload);
        }
    }

    private void receive(JSONObject event) {
        if (!authorized() || !hasSurface || event.optLong("group_id", -1) != epoch
                || event.optLong("track_alias", 0) != remoteAlias) return;
        long id = event.optLong("object_id", -1);
        String base64 = event.optString("payload_b64");
        if (id < 0 || id > MAX_ID || base64.isEmpty() || base64.length() > 1262) return;
        byte[] object = null, fragment = null, sealed = null, clear = null, framed = null;
        try {
            object = java.util.Base64.getUrlDecoder().decode(base64);
            if (object.length < 136 || object.length > 946
                    || !java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(object).equals(base64)) return;
            fragment = SereinCoreNative.extractCallMediaObject(object, KIND, callId, epoch, peerDevice);
            sealed = packets.push(new SereinCoreNative.CallMediaObject(id, fragment));
            if (sealed == null) return;
            lastCompletedFrameAt = SystemClock.elapsedRealtime();
            clear = inbound.decryptEncodedFrame(sealed);
            if (clear.length <= TIMING_BYTES + 3 || clear.length > TIMING_BYTES + 3 + SereinAndroidVideoCodec.MAX_AU) return;
            ByteBuffer body = ByteBuffer.wrap(clear);
            long timestamp = body.getLong(); int duration = body.getInt();
            if (timestamp < 0 || timestamp > MAX_TIMESTAMP || duration < 1 || duration > 200_000 || body.get() != 1) return;
            framed = Arrays.copyOfRange(clear, TIMING_BYTES, clear.length);
            SereinCoreNative.VideoFrame frame = gate.accept(framed);
            if (frame != null) {
                try { if (!codec.decode(frame.payload, frame.keyframe, timestamp)) codec.discardDecoderState(); }
                finally { wipe(frame.payload); }
            }
            demandKeyframe();
        } catch (RuntimeException rejected) {
            /* Drop stale, malformed or unauthenticated video without ending audio. */
            try { gate.noteDecodeFailure(); } catch (IllegalStateException ignored) { }
            demandKeyframe();
        }
        finally { wipe(object); wipe(fragment); wipe(sealed); wipe(clear); wipe(framed); }
    }

    private void demandKeyframe() {
        if (!authorized() || !hasSurface || !demandSlot.compareAndSet(false, true)) return;
        if (!schedule(() -> {
            try {
                if (!authorized() || !hasSurface) return;
                long now = SystemClock.elapsedRealtime();
                int reason = gate.demand();
                if (reason < 1 || reason > 3 || (lastDemand != 0 && now - lastDemand < 1_000)) return;
                lastDemand = now;
                controls.sendVideoKeyframeRequest(callId, epoch, peerDevice, reason);
            } catch (Exception rejected) { /* A periodic IDR can recover even if the signed demand was lost. */ }
            finally { demandSlot.set(false); }
        }, 0)) demandSlot.set(false);
    }
    private void hideRemote() { if (visible) { visible = false; listener.onRemoteVideo(false); } }
    private void fail() { if (!closed.get()) { close(); listener.onVideoStatus("Encrypted video is unavailable. Audio can continue."); } }
    private static void wipe(byte[] data) { if (data != null) Arrays.fill(data, (byte) 0); }

    @Override public void close() {
        if (!closed.compareAndSet(false, true)) return;
        cameraWanted = false; hasSurface = false;
        hideRemote();
        codec.close();
        gate.close(); packets.close();
        // Let a queued frame reach its finally block and wipe itself; no new media can be sent.
        worker.shutdown();
    }
}
