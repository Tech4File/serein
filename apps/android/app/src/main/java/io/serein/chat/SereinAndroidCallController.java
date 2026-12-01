package io.serein.chat;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Foreground-only Android call control and endpoint-key-setup owner. */
final class SereinAndroidCallController implements AutoCloseable {
    interface Listener {
        void onTransportReady();
        void onHubEvent(JSONObject event);
        void onEndpointKeysConfirmed(UUID callId, int mediaMode);
        void onEndpointSetupFailure(String message);
        void onTransportFailure(String message);
        default void onMediaStatus(String message) { }
        default void onMediaFailure(String message) { }
    }

    private final Context context;
    private final SereinApi api;
    private final SereinChatEngine engine;
    private final Listener listener;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService connectWorker = Executors.newSingleThreadExecutor(r -> daemon(r, "serein-android-call-connect"));
    private final ExecutorService pollWorker = Executors.newSingleThreadExecutor(r -> daemon(r, "serein-android-call-poll"));
    private final ExecutorService actionWorker = Executors.newSingleThreadExecutor(r -> daemon(r, "serein-android-call-control"));
    private final AtomicBoolean closed = new AtomicBoolean();
    private final Object callLock = new Object();
    private final ArrayDeque<SereinCallControlConsumer.VerifiedControl> deferredSetupControls = new ArrayDeque<>();
    private volatile SereinCallNativeTransport transport;
    private volatile SereinCallSessionControl control;
    private volatile SereinCallControlConsumer consumer;
    private UUID activeCallId;
    private UUID activePeerDeviceId;
    private int activeMediaMode;
    private boolean activeIsCaller;
    private long activeMembershipEpoch = 1;
    private boolean hubMemberJoined;
    private boolean endpointKeysConfirmed;
    private boolean endpointReadyNotified;
    private SereinCallHandshakeCoordinator handshake;
    private SereinCoreNative.CallLifecycle callLifecycle;
    private volatile SereinAndroidCallMediaController mediaController;

    SereinAndroidCallController(Context context, SereinApi api, SereinChatEngine engine, Listener listener) {
        if (context == null || api == null || engine == null || listener == null) throw new IllegalArgumentException("Android call controller dependencies are required.");
        this.context = context.getApplicationContext(); this.api = api; this.engine = engine; this.listener = listener;
    }

    CompletableFuture<Void> start() {
        CompletableFuture<Void> result = new CompletableFuture<>();
        if (closed.get()) return failed(new IllegalStateException("Android call controller is closed."));
        connectWorker.execute(() -> {
            SereinCallNativeTransport connected = null;
            try {
                if (!engine.ready() || engine.localDeviceId().isEmpty()) throw new IllegalStateException("Secure conversation device identity is not ready.");
                connected = SereinCallNativeTransport.connect(context, api, engine.localDeviceId()).get(30, TimeUnit.SECONDS);
                if (closed.get()) { connected.close(); throw new IllegalStateException("Call controller closed during QUIC setup."); }
                UUID localDevice = UUID.fromString(engine.localDeviceId());
                SereinCallSessionControl sessionControl = new SereinCallSessionControl(engine.callSigningKeyPair(), engine.localDeviceId(), connected);
                SereinCallControlConsumer eventConsumer = new SereinCallControlConsumer(localDevice, engine.callIdentityResolver());
                synchronized (callLock) {
                    if (closed.get()) { eventConsumer.close(); sessionControl.close(); connected.close(); throw new IllegalStateException("Call controller closed during QUIC setup."); }
                    transport = connected; control = sessionControl; consumer = eventConsumer;
                }
                connected = null;
                result.complete(null);
                main.post(() -> { if (!closed.get()) listener.onTransportReady(); });
                pollWorker.execute(this::pollLoop);
            } catch (Exception failure) {
                if (connected != null) connected.close();
                result.completeExceptionally(unwrap(failure));
                reportFailure(unwrap(failure));
            }
        });
        return result;
    }

    CompletableFuture<UUID> createOneToOne(int mediaMode) {
        return submit(() -> {
            requireReady();
            if (mediaMode != 1 && mediaMode != 2) throw new IllegalArgumentException("Call mode must be audio or video.");
            List<String> eligible = new ArrayList<>();
            for (SereinChatEngine.Peer peer : engine.peers()) {
                if (peer == null || !engine.contactId().equals(peer.userId) || !peer.trusted) continue;
                if (engine.pinnedCallPeer(engine.contactId(), peer.deviceId) != null) eligible.add(peer.deviceId);
            }
            if (eligible.isEmpty()) throw new IllegalStateException("No active locally trusted recipient device is available for a call invitation.");
            UUID callId = UUID.randomUUID();
            synchronized (callLock) {
                requireNoActiveCall();
                activeCallId = callId; activeMediaMode = mediaMode; activeIsCaller = true;
                hubMemberJoined = false; endpointKeysConfirmed = false; endpointReadyNotified = false;
            }
            try {
                UUID created = control.createOneToOne(callId, engine.contactId(), eligible, mediaMode);
                synchronized (callLock) { if (callId.equals(activeCallId)) activePeerDeviceId = UUID.fromString(control.lastRecipientDeviceId()); }
                return created;
            } catch (Exception failure) { clearCallState(callId); throw failure; }
        });
    }

    CompletableFuture<Void> answerInvite(JSONObject event) {
        return submit(() -> {
            requireReady();
            if (event == null) throw new IllegalArgumentException("Incoming call event is missing.");
            UUID callId = UUID.fromString(event.getString("call_id"));
            UUID callerDevice = UUID.fromString(event.getString("caller_device_id"));
            int mode = "video".equals(event.optString("media_mode")) ? 2 : 1;
            synchronized (callLock) { requireNoActiveCall(); activeCallId = callId; activePeerDeviceId = callerDevice; activeMediaMode = mode; activeIsCaller = false; activeMembershipEpoch = event.getLong("membership_epoch"); hubMemberJoined = false; endpointKeysConfirmed = false; endpointReadyNotified = false; }
            try { control.answerInvite(event); return null; }
            catch (Exception failure) { clearCallState(callId); throw failure; }
        });
    }

    CompletableFuture<Void> declineInvite(JSONObject event) { return submit(() -> { requireReady(); control.declineInvite(event); return null; }); }
    CompletableFuture<Void> endCall(UUID callId, long epoch, String remoteDeviceId) {
        return submit(() -> { requireReady(); control.endCall(callId, epoch, remoteDeviceId); clearCallState(callId); return null; });
    }
    CompletableFuture<Void> leaveCall(UUID callId, long epoch, String remoteDeviceId) {
        return submit(() -> { requireReady(); control.leaveCall(callId, epoch, remoteDeviceId); clearCallState(callId); return null; });
    }

    /** Start only after authenticated two-layer setup and an explicit OS microphone grant. */
    void startConfirmedAudio() {
        synchronized (callLock) {
            if (closed.get() || handshake == null || !handshake.isReady() || callLifecycle == null
                    || activeMediaMode != 1 || activeCallId == null || mediaController != null)
                throw new IllegalStateException("Authenticated audio media is not ready for this call.");
            SereinCallNativeTransport currentTransport = requireTransport();
            UUID localDevice = UUID.fromString(engine.localDeviceId());
            SereinCoreNative.CallMediaHandle outbound = handshake.localOutboundMediaSession(1);
            SereinCoreNative.CallMediaHandle inbound = handshake.localInboundMediaSession(1);
            mediaController = new SereinAndroidCallMediaController(context, currentTransport, outbound, inbound,
                    activeCallId, localDevice, activePeerDeviceId, activeMembershipEpoch, callLifecycle,
                    new SereinAndroidCallMediaController.Listener() {
                        @Override public void onStatus(String message) { main.post(() -> listener.onMediaStatus(message)); }
                        @Override public void onFailure(String message) { failCurrentMedia(message); }
                        @Override public void onTransportClosed(String message) { failCurrentMedia(message); }
                    });
            try { mediaController.start(); }
            catch (RuntimeException failure) {
                UUID failedCall = activeCallId;
                clearCallState(failedCall);
                throw failure;
            }
        }
    }

    void setMuted(boolean muted) {
        SereinAndroidCallMediaController current = mediaController;
        if (current == null) throw new IllegalStateException("Audio media is not active.");
        current.setMuted(muted);
    }

    void setSpeakerphoneEnabled(boolean enabled) {
        SereinAndroidCallMediaController current = mediaController;
        if (current == null) throw new IllegalStateException("Audio media is not active.");
        current.setSpeakerphoneEnabled(enabled);
    }

    private void pollLoop() {
        while (!closed.get()) {
            try {
                SereinCallNativeTransport current = transport;
                if (current == null) return;
                JSONObject batch = current.poll(mediaController == null ? 250 : 10);
                JSONArray events = batch.optJSONArray("events");
                if (!batch.optBoolean("quic_moq_session_ready", false) || events == null || batch.optBoolean("call_connected", true) || batch.optBoolean("media_ready", true))
                    throw new IllegalStateException("QUIC/MOQT returned malformed call readiness metadata.");
                for (int i = 0; i < events.length() && !closed.get(); i++) {
                    JSONObject raw = events.optJSONObject(i);
                    SereinAndroidCallMediaController audio = mediaController;
                    if (audio != null && audio.handleTransportEvent(raw)) continue;
                    JSONObject event = SereinCallSessionControl.decodeHubEvent(raw);
                    if (event == null) continue;
                    try { processSetupEvent(event); }
                    catch (Exception setupFailure) { failEndpointSetup(event.optString("call_id"), safeMessage(setupFailure)); }
                    main.post(() -> { if (!closed.get()) listener.onHubEvent(event); });
                }
            } catch (Exception failure) {
                if (!closed.get()) reportFailure(unwrap(failure));
                close();
                return;
            }
        }
    }

    private void processSetupEvent(JSONObject event) throws Exception {
        String kind = event.optString("kind", "");
        UUID eventCallId = UUID.fromString(event.getString("call_id"));
        if ("participant_connecting".equals(kind)) {
            synchronized (callLock) {
                if (activeCallId == null || !activeCallId.equals(eventCallId) || handshake != null) return;
                startHandshakeLocked(event);
            }
            drainSetupControls();
            return;
        }
        if ("participant_joined".equals(kind)) {
            synchronized (callLock) {
                if (activeCallId == null || !activeCallId.equals(eventCallId) || callLifecycle == null || handshake == null || !handshake.isReady())
                    throw new IllegalStateException("Hub membership became active before endpoint setup was confirmed.");
                long joinedEpoch = event.getLong("membership_epoch");
                if (joinedEpoch <= 0 || joinedEpoch <= activeMembershipEpoch)
                    throw new SecurityException("Hub membership epoch did not advance after authenticated setup.");
                activeMembershipEpoch = joinedEpoch;
                callLifecycle.verifyMembershipEpoch(joinedEpoch, joinedEpoch);
                hubMemberJoined = true;
            }
            notifyEndpointReadyIfPossible();
            return;
        }
        if ("control".equals(kind)) {
            SereinCallControlConsumer currentConsumer = consumer;
            if (currentConsumer == null) return;
            SereinCallControlConsumer.VerifiedControl verified = currentConsumer.consume(event);
            if (verified == null) return;
            boolean queued = false;
            synchronized (callLock) {
                if (activeCallId == null || !activeCallId.equals(verified.callId)) { Arrays.fill(verified.payload, (byte) 0); return; }
                if (handshake == null) {
                    if (deferredSetupControls.size() >= 16) { Arrays.fill(verified.payload, (byte) 0); throw new IllegalStateException("Call setup event buffer is full."); }
                    deferredSetupControls.addLast(verified); queued = true;
                }
            }
            if (!queued) acceptSetupControl(verified);
            return;
        }
        if ("setup_failed".equals(kind) || "declined".equals(kind) || "ended".equals(kind) || "expired".equals(kind)) clearCallState(eventCallId);
    }

    private void startHandshakeLocked(JSONObject event) throws Exception {
        UUID localDevice = UUID.fromString(engine.localDeviceId());
        UUID callerDevice = UUID.fromString(event.getString("caller_device_id"));
        UUID peerUser = UUID.fromString(event.getString("caller_user_id"));
        UUID peerDevice;
        if (callerDevice.equals(localDevice)) {
            peerUser = UUID.fromString(engine.contactId());
            peerDevice = findContactDevice(event, peerUser);
        } else {
            peerDevice = callerDevice;
        }
        if (!callerDevice.equals(localDevice) && activePeerDeviceId != null && !activePeerDeviceId.equals(peerDevice)) throw new SecurityException("Incoming call peer does not match its invitation device.");
        SereinChatEngine.Peer pinned = engine.pinnedCallPeer(peerUser.toString(), peerDevice.toString());
        if (pinned == null || pinned.signingPublicJwk == null) throw new SecurityException("Call peer is not a locally pinned device identity.");
        activePeerDeviceId = peerDevice;
        activeMembershipEpoch = event.getLong("membership_epoch");
        if (callLifecycle == null) {
            byte[] callBytes = uuidBytes(activeCallId), localBytes = uuidBytes(localDevice), deliveredDevice = null;
            try {
                callLifecycle = SereinCoreNative.createCallLifecycle(callBytes, localBytes);
                UUID invitedAndAnsweringDevice = callerDevice.equals(localDevice) ? peerDevice : localDevice;
                deliveredDevice = uuidBytes(invitedAndAnsweringDevice);
                callLifecycle.inviteDelivered(deliveredDevice);
                callLifecycle.answerWon(deliveredDevice);
                callLifecycle.peerIdentityVerified();
                long epoch = event.getLong("membership_epoch");
                callLifecycle.verifyMembershipEpoch(epoch, epoch);
            } finally {
                Arrays.fill(callBytes, (byte) 0); Arrays.fill(localBytes, (byte) 0);
                if (deliveredDevice != null) Arrays.fill(deliveredDevice, (byte) 0);
            }
        }
        byte[] relayNonce = decodeNonce(event.getString("relay_nonce_b64"));
        byte[] localPublic = SereinDeviceCrypto.signingPublicSec1(engine.callSigningKeyPair());
        byte[] peerPublic = SereinDeviceCrypto.signingPublicSec1(pinned.signingPublicJwk);
        try {
            handshake = new SereinCallHandshakeCoordinator(activeCallId, localDevice, peerDevice,
                    event.getLong("membership_epoch"), activeMediaMode, callerDevice.equals(localDevice),
                    relayNonce, localPublic, engine.callSigningKeyPair().getPrivate(), peerPublic);
            byte[] firstShare = handshake.start();
            try { requireTransport().sendCallControl(firstShare); }
            finally { Arrays.fill(firstShare, (byte) 0); }
        } finally {
            Arrays.fill(relayNonce, (byte) 0); Arrays.fill(localPublic, (byte) 0); Arrays.fill(peerPublic, (byte) 0);
        }
    }

    private UUID findContactDevice(JSONObject event, UUID peerUser) {
        JSONArray participants = event.optJSONArray("participants");
        for (int i = 0; participants != null && i < participants.length(); i++) {
            JSONObject participant = participants.optJSONObject(i);
            if (participant != null && peerUser.toString().equals(participant.optString("user_id")) && !participant.isNull("device_id"))
                return UUID.fromString(participant.optString("device_id"));
        }
        throw new IllegalStateException("Call hub did not provide the accepted recipient device.");
    }

    private void drainSetupControls() throws Exception {
        while (true) {
            SereinCallControlConsumer.VerifiedControl next;
            synchronized (callLock) { next = deferredSetupControls.pollFirst(); }
            if (next == null) return;
            acceptSetupControl(next);
        }
    }

    private void acceptSetupControl(SereinCallControlConsumer.VerifiedControl verified) throws Exception {
        SereinCallHandshakeCoordinator current;
        synchronized (callLock) { current = handshake; }
        if (current == null) { Arrays.fill(verified.payload, (byte) 0); throw new IllegalStateException("Authenticated setup control arrived before endpoint setup was initialized."); }
        SereinCallHandshakeCoordinator.Result result;
        try { result = current.accept(verified); }
        finally { Arrays.fill(verified.payload, (byte) 0); }
        if (result.outboundControl != null) {
            try { requireTransport().sendCallControl(result.outboundControl); }
            finally { Arrays.fill(result.outboundControl, (byte) 0); }
        }
        if (result.mediaReady) {
            synchronized (callLock) {
                if (callLifecycle == null) throw new IllegalStateException("Call lifecycle was not initialized before key confirmation.");
                callLifecycle.confirmLayer1();
                callLifecycle.confirmLayer2();
                endpointKeysConfirmed = true;
            }
            notifyEndpointReadyIfPossible();
        }
    }

    private void notifyEndpointReadyIfPossible() {
        UUID readyCall;
        int readyMode;
        synchronized (callLock) {
            if (!hubMemberJoined || !endpointKeysConfirmed || endpointReadyNotified || activeCallId == null) return;
            endpointReadyNotified = true;
            readyCall = activeCallId;
            readyMode = activeMediaMode;
        }
        main.post(() -> { if (!closed.get()) listener.onEndpointKeysConfirmed(readyCall, readyMode); });
    }

    private void failCurrentMedia(String message) {
        UUID call;
        synchronized (callLock) { call = activeCallId; }
        if (call != null) failEndpointSetup(call.toString(), message);
        else main.post(() -> { if (!closed.get()) listener.onMediaFailure(message); });
    }

    private void failEndpointSetup(String callId, String message) {
        UUID parsed;
        try { parsed = UUID.fromString(callId); } catch (Exception invalid) { return; }
        boolean active;
        synchronized (callLock) { active = activeCallId != null && activeCallId.equals(parsed); }
        if (!active) return;
        String remoteDevice;
        long epoch;
        boolean localCaller;
        synchronized (callLock) {
            remoteDevice = activePeerDeviceId == null ? null : activePeerDeviceId.toString();
            epoch = activeMembershipEpoch;
            localCaller = activeIsCaller;
        }
        if (remoteDevice != null && control != null) {
            SereinCallSessionControl currentControl = control;
            try {
                actionWorker.execute(() -> {
                    try {
                        if (localCaller) currentControl.endCall(parsed, epoch, remoteDevice);
                        else currentControl.leaveCall(parsed, epoch, remoteDevice);
                    } catch (Exception ignored) { }
                });
            } catch (RuntimeException ignored) { }
        }
        clearCallState(parsed);
        main.post(() -> { if (!closed.get()) listener.onEndpointSetupFailure(message); });
    }

    private void clearCallState(UUID callId) {
        SereinCallHandshakeCoordinator old = null;
        SereinAndroidCallMediaController oldMedia = null;
        SereinCoreNative.CallLifecycle oldLifecycle = null;
        SereinCallControlConsumer currentConsumer = consumer;
        synchronized (callLock) {
            if (callId != null && activeCallId != null && !activeCallId.equals(callId)) return;
            old = handshake; handshake = null;
            oldMedia = mediaController; mediaController = null;
            oldLifecycle = callLifecycle; callLifecycle = null;
            if (activeCallId != null && currentConsumer != null) currentConsumer.forgetCall(activeCallId);
            activeCallId = null; activePeerDeviceId = null; activeMediaMode = 0; activeIsCaller = false; activeMembershipEpoch = 1;
            hubMemberJoined = false; endpointKeysConfirmed = false; endpointReadyNotified = false;
            for (SereinCallControlConsumer.VerifiedControl pending : deferredSetupControls) Arrays.fill(pending.payload, (byte) 0);
            deferredSetupControls.clear();
        }
        if (oldMedia != null) oldMedia.closeWithReason(2);
        else if (oldLifecycle != null) { try { oldLifecycle.end(2); } catch (RuntimeException ignored) { } }
        if (oldLifecycle != null) oldLifecycle.close();
        if (old != null) old.close();
    }

    private UUID currentCallId() { synchronized (callLock) { return activeCallId; } }
    private static byte[] uuidBytes(UUID value) {
        if (value == null) throw new IllegalArgumentException("Call identity is missing.");
        java.nio.ByteBuffer bytes = java.nio.ByteBuffer.allocate(16);
        bytes.putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits());
        return bytes.array();
    }
    private void requireNoActiveCall() { if (activeCallId != null) throw new IllegalStateException("Another call is already active in this conversation."); }
    private SereinCallNativeTransport requireTransport() { SereinCallNativeTransport current = transport; if (current == null || closed.get()) throw new IllegalStateException("Authenticated QUIC/MOQT session is unavailable."); return current; }
    private static byte[] decodeNonce(String value) {
        if (value == null || !value.matches("[A-Za-z0-9_-]{43}")) throw new IllegalArgumentException("Call relay nonce is not canonical base64url.");
        byte[] decoded = Base64.getUrlDecoder().decode(value);
        if (decoded.length != 32 || !Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(value)) { Arrays.fill(decoded, (byte) 0); throw new IllegalArgumentException("Call relay nonce is malformed."); }
        boolean nonzero = false; for (byte item : decoded) nonzero |= item != 0;
        if (!nonzero) { Arrays.fill(decoded, (byte) 0); throw new IllegalArgumentException("Call relay nonce cannot be zero."); }
        return decoded;
    }

    private interface Action<T> { T run() throws Exception; }
    private <T> CompletableFuture<T> submit(Action<T> action) {
        CompletableFuture<T> result = new CompletableFuture<>();
        if (closed.get()) return failed(new IllegalStateException("Android call controller is closed."));
        actionWorker.execute(() -> {
            try { if (closed.get()) throw new IllegalStateException("Android call controller is closed."); result.complete(action.run()); }
            catch (Exception failure) { result.completeExceptionally(failure); }
        });
        return result;
    }
    private void requireReady() { if (closed.get() || transport == null || control == null) throw new IllegalStateException("Authenticated QUIC/MOQT call control is not ready."); }
    private void reportFailure(Throwable failure) {
        String message = safeMessage(failure);
        main.post(() -> listener.onTransportFailure(message));
    }
    @Override public void close() {
        if (!closed.compareAndSet(false, true)) return;
        clearCallState(null);
        SereinCallControlConsumer currentConsumer = consumer; consumer = null;
        if (currentConsumer != null) currentConsumer.close();
        SereinCallSessionControl currentControl = control; control = null;
        SereinCallNativeTransport currentTransport = transport; transport = null;
        if (currentControl != null) currentControl.close();
        if (currentTransport != null) currentTransport.close();
        connectWorker.shutdownNow(); pollWorker.shutdownNow(); actionWorker.shutdownNow();
    }
    private static String safeMessage(Throwable failure) { String message = failure == null ? null : failure.getMessage(); return message == null || message.isEmpty() ? "Endpoint call setup failed closed." : message; }
    private static <T> CompletableFuture<T> failed(Throwable error) { CompletableFuture<T> result = new CompletableFuture<>(); result.completeExceptionally(error); return result; }
    private static Throwable unwrap(Throwable error) { while ((error instanceof java.util.concurrent.CompletionException || error instanceof java.util.concurrent.ExecutionException) && error.getCause() != null) error = error.getCause(); return error; }
    private static Thread daemon(Runnable runnable, String name) { Thread thread = new Thread(runnable, name); thread.setDaemon(true); return thread; }
}
