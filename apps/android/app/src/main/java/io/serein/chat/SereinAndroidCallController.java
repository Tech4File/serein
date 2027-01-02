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
        default void onGroupAudioState(UUID callId, long epoch, boolean captureStarted, String message) { }
        default void onMediaFailure(String message) { }
        default void onRemoteVideo(boolean visible) { }
        default void onVideoStatus(String status) { }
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
    private List<String> invitedDeviceIds = java.util.Collections.emptyList();
    private int activeMediaMode;
    private boolean activeIsCaller;
    private long activeMembershipEpoch = 1;
    // A hub join may race ahead of the local endpoint confirmations. It is
    // retained only for this active call and validated against the setup epoch.
    private long pendingJoinedEpoch;
    private JSONObject pendingJoinedEvent;
    private boolean hubMemberJoined;
    private boolean endpointKeysConfirmed;
    private boolean endpointReadyNotified;
    private boolean isGroupInvitee;
    private byte[] roomRelayNonce;
    private JSONArray lastParticipants;
    private SereinCallRoomSession roomSession;
    private SereinCallControlConsumer.PinnedIdentityResolver extraRoomIdentityResolver;
    private volatile long roomAudioAlias;
    private volatile long roomVideoAlias;
    private volatile boolean roomAudioRunning;
    private volatile long roomCaptureGeneration;
    private volatile android.media.AudioRecord roomRecorder;
    private volatile Thread roomAudioThread;
    private volatile SereinAndroidVideoCodec roomVideoCodec;
    private volatile SereinCoreNative.VideoReceiver roomVideoGate;
    private volatile UUID roomActiveVideoSender;
    private final java.util.concurrent.atomic.AtomicBoolean roomVideoSendSlot = new java.util.concurrent.atomic.AtomicBoolean();
    private final java.util.Map<UUID, Integer> peerVideoCaps = new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.concurrent.atomic.AtomicLong lastPeerRefreshMs = new java.util.concurrent.atomic.AtomicLong();
    /** Volatile active-call-scoped signing keys for cross-contact group co-participants. Never persisted. */
    private final java.util.Map<UUID, SereinCallControlConsumer.PinnedDevice> ephemeralRoomMemberPins = new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.Map<UUID, android.media.AudioTrack> roomTracks = new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.Map<UUID, android.media.MediaCodec> roomOpusDecoders = new java.util.concurrent.ConcurrentHashMap<>();
    private long nextAudioObjectId = 1;
    private long nextVideoObjectId = 1;
    private volatile boolean lastMutedState;
    private SereinCallHandshakeCoordinator handshake;
    private SereinCoreNative.CallLifecycle callLifecycle;
    private SereinCoreNative.MediaReadiness mediaReadiness;
    private SereinCallControlConsumer.VerifiedControl earlyMediaDeclaration;
    private boolean readinessPeerDeclared, readinessLocalEvidence, readinessProofSent, readinessCompleted;
    private boolean rejoinPeerVerified;
    private volatile SereinAndroidCallMediaController mediaController;
    private volatile SereinAndroidCallVideoSession videoSession;
    private android.view.Surface videoSurface;
    private boolean cameraWanted;
    private final boolean nativeVideoAvailable;
    /** Negotiated call audio profile bound into the handshake transcript. */
    private volatile int activeMediaProfile = SereinCallAudioProfile.OPUS;
    /** Confirmed media handles survive a reconnect; only the transport is replaced. */
    private SereinCoreNative.CallMediaHandle outboundAudioHandle;
    private SereinCoreNative.CallMediaHandle inboundAudioHandle;
    /** Single bounded reconnect owner; null outside a reconnect window. */
    private volatile SereinCallReconnectWindow reconnectWindow;
    private final java.util.concurrent.ScheduledExecutorService reconnectScheduler =
            Executors.newSingleThreadScheduledExecutor(r -> daemon(r, "serein-android-call-reconnect"));

    SereinAndroidCallController(Context context, SereinApi api, SereinChatEngine engine, Listener listener) {
        if (context == null || api == null || engine == null || listener == null) throw new IllegalArgumentException("Android call controller dependencies are required.");
        this.context = context.getApplicationContext(); this.api = api; this.engine = engine; this.listener = listener;
        // Keep release advertisement off until the native bitstream paths are validated on devices.
        nativeVideoAvailable = BuildConfig.DEBUG && SereinAndroidVideoCodec.isSupported(this.context);
    }

    CompletableFuture<Void> start() {
        CompletableFuture<Void> result = new CompletableFuture<>();
        if (closed.get()) return failed(new IllegalStateException("Android call controller is closed."));
        connectWorker.execute(() -> {
            SereinCallNativeTransport connected = null;
            try {
                if (!engine.ready() || engine.localDeviceId().isEmpty()) throw new IllegalStateException("Secure conversation device identity is not ready.");
                connected = SereinCallConnectionAwait.await(
                        SereinCallNativeTransport.connect(context, api, engine.localDeviceId()), 30, TimeUnit.SECONDS);
                if (closed.get()) { connected.close(); throw new IllegalStateException("Call controller closed during QUIC setup."); }
                UUID localDevice = UUID.fromString(engine.localDeviceId());
                SereinCallSessionControl sessionControl = new SereinCallSessionControl(engine.callSigningKeyPair(), engine.localDeviceId(), connected);
                SereinCallControlConsumer eventConsumer = new SereinCallControlConsumer(localDevice, roomAwareIdentityResolver());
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

    boolean nativeVideoAvailable() { return nativeVideoAvailable; }
    private boolean cameraGranted() {
        return context.checkSelfPermission(android.Manifest.permission.CAMERA) == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }
    private void requireMicrophonePermission() {
        if (context.checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) != android.content.pm.PackageManager.PERMISSION_GRANTED)
            throw new SecurityException("Microphone permission is required before placing or answering the call.");
    }

    void setVideoSurface(android.view.Surface surface) {
        synchronized (callLock) {
            videoSurface = surface;
            if (videoSession != null) videoSession.setRenderSurface(surface);
            if (roomVideoCodec != null) roomVideoCodec.setRenderSurface(surface);
        }
    }

    void setCameraEnabled(boolean enabled) {
        synchronized (callLock) {
            if (activeCallId == null || activeMediaMode != 2) return;
            cameraWanted = enabled && cameraGranted();
            if (videoSession != null) videoSession.setCameraEnabled(cameraWanted);
            if (roomVideoCodec != null) roomVideoCodec.setCameraEnabled(cameraWanted);
        }
    }

    CompletableFuture<UUID> createOneToOne(int mediaMode) {
        return submit(() -> {
            requireReady();
            requireMicrophonePermission();
            if (mediaMode != 1 && (mediaMode != 2 || !nativeVideoAvailable || !cameraGranted()))
                throw new IllegalArgumentException("The native video profile and camera permission are required for this video call.");
            try { engine.refreshPeers().get(5, TimeUnit.SECONDS); } catch (Exception ignored) { }
            List<String> eligible = new ArrayList<>();
            for (SereinChatEngine.Peer peer : engine.peers()) {
                if (peer == null || !engine.contactId().equals(peer.userId) || !peer.trusted) continue;
                if (engine.pinnedCallPeer(engine.contactId(), peer.deviceId) != null) eligible.add(peer.deviceId);
            }
            if (eligible.isEmpty()) throw new IllegalStateException("No active locally trusted recipient device is available for a call invitation.");
            UUID callId = UUID.randomUUID();
            synchronized (callLock) {
                requireNoActiveCall();
                activeCallId = callId; activeMediaMode = mediaMode; activeIsCaller = true; cameraWanted = mediaMode == 2;
                invitedDeviceIds = new ArrayList<>(eligible);
                pendingJoinedEpoch = 0; pendingJoinedEvent = null; hubMemberJoined = false; endpointKeysConfirmed = false; endpointReadyNotified = false;
            }
            try {
                UUID created = control.createOneToOne(callId, engine.contactId(), eligible, mediaMode);
                synchronized (callLock) {
                    if (callId.equals(activeCallId) && activePeerDeviceId == null)
                        activePeerDeviceId = UUID.fromString(control.lastRecipientDeviceId());
                }
                return created;
            } catch (Exception failure) { clearCallState(callId); throw failure; }
        });
    }

    CompletableFuture<Void> answerInvite(JSONObject event, boolean withVideo) {
        return submit(() -> {
            requireReady();
            if (event == null) throw new IllegalArgumentException("Incoming call event is missing.");
            UUID callId = UUID.fromString(event.getString("call_id"));
            UUID callerDevice = UUID.fromString(event.getString("caller_device_id"));
            requireMicrophonePermission();
            JSONArray parts = event.optJSONArray("participants");
            boolean group = parts != null && parts.length() > 2;
            boolean keepVideoMode = !group && "video".equals(event.optString("media_mode")) && nativeVideoAvailable;
            boolean startCamera = withVideo && keepVideoMode;
            if (startCamera && !cameraGranted()) throw new SecurityException("Camera permission is required to answer with video.");
            synchronized (callLock) {
                requireNoActiveCall();
                activeCallId = callId; activePeerDeviceId = callerDevice; activeMediaMode = keepVideoMode ? 2 : 1;
                cameraWanted = startCamera; activeIsCaller = false; isGroupInvitee = group;
                activeMembershipEpoch = event.getLong("membership_epoch");
                lastParticipants = parts;
                if (group) {
                    roomRelayNonce = decodeNonce(event.getString("relay_nonce_b64"));
                    ensureRoomSessionLocked();
                }
                pendingJoinedEpoch = 0; pendingJoinedEvent = null; hubMemberJoined = false; endpointKeysConfirmed = false; endpointReadyNotified = false;
            }
            try { control.answerInvite(event, keepVideoMode); return null; }
            catch (Exception failure) { clearCallState(callId); throw failure; }
        });
    }

    /** Invite an accepted contact into the live call in the same room. */
    CompletableFuture<Void> addMember(String targetUserId, List<String> targetDeviceIds,
                                      SereinCallControlConsumer.PinnedIdentityResolver resolver) {
        return submit(() -> {
            requireReady();
            UUID call; long epoch;
            synchronized (callLock) {
                if (activeCallId == null || !hubMemberJoined)
                    throw new IllegalStateException("Connect the call before inviting another participant.");
                if (targetDeviceIds == null || targetDeviceIds.isEmpty())
                    throw new IllegalStateException("No eligible signed-in device is available for that contact.");
                call = activeCallId; epoch = activeMembershipEpoch;
                extraRoomIdentityResolver = resolver;
            }
            List<String> sorted = new ArrayList<>(targetDeviceIds);
            sorted.sort(String.CASE_INSENSITIVE_ORDER);
            control.addMember(call, epoch, targetUserId, sorted.get(0));
            return null;
        });
    }

    boolean isRoomActive() { synchronized (callLock) { return roomSession != null && roomSession.committed(); } }

    UUID currentActiveCallId() { synchronized (callLock) { return activeCallId; } }

    List<JSONObject> currentRoomParticipants() {
        List<JSONObject> copy = new ArrayList<>();
        synchronized (callLock) {
            JSONArray parts = lastParticipants;
            for (int i = 0; parts != null && i < parts.length(); i++) {
                JSONObject p = parts.optJSONObject(i);
                if (p == null) continue;
                try { copy.add(new JSONObject(p.toString())); } catch (Exception ignored) { }
            }
        }
        return copy;
    }

    java.util.Set<String> currentRoomParticipantUserIds() {
        java.util.Set<String> ids = new java.util.HashSet<>();
        synchronized (callLock) {
            if (roomSession != null && roomSession.committed()) {
                for (SereinCallRoomSession.Member member : roomSession.roster()) {
                    if (member.userId != null) ids.add(member.userId.toString());
                }
            }
            JSONArray parts = lastParticipants;
            for (int i = 0; parts != null && i < parts.length(); i++) {
                JSONObject p = parts.optJSONObject(i);
                if (p == null) continue;
                String uid = p.optString("user_id", "");
                if (!uid.isEmpty()) ids.add(uid);
            }
        }
        return ids;
    }

    void setRoomIdentityResolver(SereinCallControlConsumer.PinnedIdentityResolver resolver) {
        synchronized (callLock) { extraRoomIdentityResolver = resolver; }
    }

    CompletableFuture<Void> declineInvite(JSONObject event) { return submit(() -> { requireReady(); control.declineInvite(event); return null; }); }
    CompletableFuture<Void> endCall(UUID callId, long epoch, String remoteDeviceId) {
        return submit(() -> { requireReady(); control.endCall(callId, epoch, remoteDeviceId); clearCallState(callId); return null; });
    }
    CompletableFuture<Void> leaveCall(UUID callId, long epoch, String remoteDeviceId) {
        return submit(() -> { requireReady(); control.leaveCall(callId, epoch, remoteDeviceId); clearCallState(callId); return null; });
    }

    /** Fail-closed local media/key teardown when a signed hub end cannot be delivered. */
    void stopActiveCallLocally() { clearCallState(null); }

    /** Start only after authenticated two-layer setup and an explicit OS microphone grant. */
    void startConfirmedAudio() {
        synchronized (callLock) {
            if (closed.get() || handshake == null || !handshake.isReady() || callLifecycle == null
                    || !hubMemberJoined || activeCallId == null || mediaController != null)
                throw new IllegalStateException("Authenticated audio media is not ready for this call.");
            SereinCallNativeTransport currentTransport = requireTransport();
            UUID localDevice = UUID.fromString(engine.localDeviceId());
            outboundAudioHandle = handshake.localOutboundMediaSession(1);
            inboundAudioHandle = handshake.localInboundMediaSession(1);
            mediaController = new SereinAndroidCallMediaController(context, currentTransport,
                    outboundAudioHandle, inboundAudioHandle,
                    activeCallId, localDevice, activePeerDeviceId, activeMembershipEpoch, activeMediaProfile,
                    nextAudioObjectId, callLifecycle, mediaListener(false), false);
            try { beginMediaReadinessLocked(); mediaController.start(); }
            catch (Exception failure) {
                UUID failedCall = activeCallId;
                clearCallState(failedCall);
                throw new IllegalStateException("Signed media readiness could not start.", failure);
            }
        }
    }

    /**
     * One listener for both the original and the resuming media leg. Loss is routed to
     * the reconnect window; only a verified proof plus reattached audio resumes the call.
     */
    private SereinAndroidCallMediaController.Listener mediaListener(boolean resuming) {
        return new SereinAndroidCallMediaController.Listener() {
            @Override public void onStatus(String message) { main.post(() -> listener.onMediaStatus(message)); }
            @Override public void onFailure(String message) {
                if (resuming) { failReconnect("audio could not be reattached after reconnect: " + message); return; }
                failCurrentMedia(message);
            }
            @Override public void onTransportClosed(String reason) { handleCallTransportLoss(reason); }
            @Override public void onReconnectMediaReady() { }
            @Override public void onBidirectionalMediaReady() {
                try { synchronized (callLock) {
                    if (mediaReadiness == null || mediaController == null || mediaController.isResuming() != resuming) return;
                    mediaReadiness.noteLocalReady(true, true);
                    readinessLocalEvidence = true;
                    advanceMediaReadinessLocked(resuming);
                }} catch (Exception failure) {
                    if (resuming) failReconnect("Signed media readiness failed: " + safeMessage(failure));
                    else failCurrentMedia("Signed media readiness failed: " + safeMessage(failure));
                }
            }
        };
    }

    /** The rejoin proof sender for the current (re-established) control channel. */
    private SereinCallRejoinDriver.ProofSender rejoinProofSender() {
        return body -> {
            SereinCallSessionControl activeControl = control;
            UUID call = activeCallId;
            String peer = activePeerDeviceId == null ? null : activePeerDeviceId.toString();
            if (activeControl == null || call == null || peer == null)
                throw new IllegalStateException("Call control is not available for a reconnect proof.");
            activeControl.sendRejoinProof(call, activeMembershipEpoch, peer, body);
        };
    }

    /**
     * An authenticated call transport died. Inside Connected this opens the bounded
     * reconnect window: capture stops immediately, every gate is cleared by the shared
     * core, and a replacement QUIC/MOQT session is established before any key is claimed.
     */
    private void handleCallTransportLoss(String reason) {
        SereinCallReconnectWindow opened = openReconnectWindow(reason);
        if (opened != null) connectWorker.execute(() -> rebuildTransportForReconnect(opened));
    }

    /**
     * The remote peer's authenticated transport dropped (or came back) while this device's
     * own session stayed alive. Pause local media, enter the same bounded reconnect state
     * and run the signed key-proof exchange over the existing session. Do not tear down
     * or replace the healthy local transport.
     */
    private void handlePeerReconnectEvent(UUID eventCallId, boolean returned) {
        SereinCallReconnectWindow window;
        SereinCoreNative.CallMediaHandle outbound;
        SereinCoreNative.CallMediaHandle inbound;
        synchronized (callLock) {
            if (closed.get() || activeCallId == null || !activeCallId.equals(eventCallId)) return;
            if (reconnectWindow == null) {
                // A coalesced/missed participant_reconnecting is still followed by
                // participant_reconnected; treat the return as evidence of the gap.
                if (mediaController == null) return;
                if (callLifecycle == null || outboundAudioHandle == null || inboundAudioHandle == null) return;
                if (callLifecycle.phase() != SereinCallReconnectWindow.PHASE_CONNECTED) return;
                SereinCallReconnectWindow fresh = new SereinCallReconnectWindow(callLifecycle, reconnectListener(), reconnectScheduler);
                if (!fresh.onTransportLost(rejoinProofSender())) { fresh.close(); return; }
                reconnectWindow = fresh;
                resetMediaReadinessLocked();
                SereinAndroidCallMediaController audio = mediaController;
                mediaController = null;
                closeVideoLocked();
                // Capture stops immediately; the confirmed keys and media handles survive.
                if (audio != null) { nextAudioObjectId = Math.max(nextAudioObjectId, audio.nextObjectId()); audio.closeWithoutEndingCall(); }
            }
            window = reconnectWindow;
            if (window == null) return;
            outbound = outboundAudioHandle;
            inbound = inboundAudioHandle;
        }
        // Only send/drive the rejoin proof once the peer has actually returned;
        // on participant_reconnecting we simply pause media inside the bounded window.
        if (!returned) return;
        if (outbound == null || inbound == null) {
            failReconnect("the reconnect window lost its authenticated media handles.");
            return;
        }
        if (!window.transportReady(outbound, inbound))
            failReconnect("the reconnect proof could not be relayed over the current session.");
    }

    /** Open the bounded window once; returns null when the loss is not resumable. */
    private SereinCallReconnectWindow openReconnectWindow(String reason) {
        SereinCoreNative.CallLifecycle lifecycle = callLifecycle;
        synchronized (callLock) {
            if (closed.get() || reconnectWindow != null) return null; // an open window owns recovery
            if (lifecycle == null || outboundAudioHandle == null || inboundAudioHandle == null) {
                failCurrentMedia("Authenticated call transport closed before media readiness: " + reason);
                return null;
            }
            SereinCallReconnectWindow fresh = new SereinCallReconnectWindow(lifecycle, reconnectListener(), reconnectScheduler);
            if (!fresh.onTransportLost(rejoinProofSender())) {
                fresh.close();
                failCurrentMedia("Authenticated call transport closed before media readiness: " + reason);
                return null;
            }
            reconnectWindow = fresh;
            resetMediaReadinessLocked();
            SereinAndroidCallMediaController audio = mediaController;
            mediaController = null;
            closeVideoLocked();
            // Capture stops immediately; the confirmed keys and media handles survive.
            if (audio != null) { nextAudioObjectId = Math.max(nextAudioObjectId, audio.nextObjectId()); audio.closeWithoutEndingCall(); }
            return fresh;
        }
    }

    private SereinCallReconnectWindow.Listener reconnectListener() {
        return new SereinCallReconnectWindow.Listener() {
            @Override public void onReconnectStatus(String message) { main.post(() -> listener.onMediaStatus(message)); }
            @Override public void onReconnectVerified() throws Exception {
                synchronized (callLock) {
                    if (callLifecycle == null || activePeerDeviceId == null || activeCallId == null)
                        throw new IllegalStateException("Reconnect call context expired.");
                    callLifecycle.peerIdentityVerified();
                    callLifecycle.verifyMembershipEpoch(activeMembershipEpoch, activeMembershipEpoch);
                    callLifecycle.confirmLayer1();
                    callLifecycle.confirmLayer2();
                    rejoinPeerVerified = true;
                }
                // A local transport loss already reattached media before the peer proof.
                // A peer-side loss kept this device's session alive without a media leg,
                // so start that leg now; either way signed media readiness decides resume.
                startReconnectAudio();
                synchronized (callLock) {
                    if (mediaReadiness != null) advanceMediaReadinessLocked(true);
                }
                main.post(() -> listener.onMediaStatus("RECONNECT VERIFIED · REATTACHING ENCRYPTED AUDIO: "
                        + "the peer proved the same two call key layers. The call is still not Connected until "
                        + "encrypted audio flows in both directions again."));
            }
            @Override public void onReconnectExpired(String reason) {
                main.post(() -> listener.onMediaStatus("RECONNECT FAILED · CALL ENDED: " + reason
                        + " No audio is flowing and the call is not shown as connected."));
                endAfterReconnectFailure();
            }
        };
    }

    /** Replace only the transport; the confirmed keys, handles and call identity stay. */
    private void rebuildTransportForReconnect(SereinCallReconnectWindow window) {
        SereinCallNativeTransport previousTransport;
        SereinCallSessionControl previousControl;
        SereinCallControlConsumer previousConsumer;
        synchronized (callLock) {
            previousTransport = transport; previousControl = control; previousConsumer = consumer;
            transport = null; control = null; consumer = null;
        }
        if (previousConsumer != null) previousConsumer.close();
        if (previousControl != null) previousControl.close();
        if (previousTransport != null) previousTransport.close();
        SereinCallNativeTransport replacement = null;
        try {
            if (closed.get()) throw new IllegalStateException("Call controller closed during reconnect.");
            replacement = SereinCallConnectionAwait.await(
                    SereinCallNativeTransport.connect(context, api, engine.localDeviceId()), 30, TimeUnit.SECONDS);
            SereinCallSessionControl newControl = new SereinCallSessionControl(engine.callSigningKeyPair(),
                    engine.localDeviceId(), replacement);
            SereinCallControlConsumer newConsumer = new SereinCallControlConsumer(
                    UUID.fromString(engine.localDeviceId()), roomAwareIdentityResolver());
            synchronized (callLock) {
                if (closed.get() || window != reconnectWindow) {
                    newConsumer.close(); newControl.close(); replacement.close();
                    return;
                }
                transport = replacement; control = newControl; consumer = newConsumer;
            }
            replacement = null;
            if (!window.transportReady(outboundAudioHandle, inboundAudioHandle))
                throw new IllegalStateException("The reconnect proof could not be relayed over the new session.");
            startReconnectAudio();
            pollWorker.execute(this::pollLoop);
        } catch (Exception failure) {
            if (replacement != null) replacement.close();
            window.fail("the authenticated session could not be re-established: " + safeMessage(failure));
        }
    }

    /** Reattach audio to the replacement session; the call resumes only when it is ready. */
    private void startReconnectAudio() {
        synchronized (callLock) {
            if (closed.get() || mediaController != null || transport == null) return;
            mediaController = new SereinAndroidCallMediaController(context, requireTransport(),
                    outboundAudioHandle, inboundAudioHandle, activeCallId,
                    UUID.fromString(engine.localDeviceId()), activePeerDeviceId, activeMembershipEpoch,
                    activeMediaProfile, nextAudioObjectId, callLifecycle, mediaListener(true), true);
            try { mediaController.setMuted(lastMutedState); beginMediaReadinessLocked(); mediaController.start(); }
            catch (Exception failure) { failReconnect("audio could not be reattached after reconnect: " + safeMessage(failure)); }
        }
    }

    /** Encrypted audio flows both ways again: only now may the call be Connected. */
    private void resumeAfterReconnect() {
        SereinCallReconnectWindow window = reconnectWindow;
        if (window == null) return;
        if (!window.completeResume()) return;
        synchronized (callLock) { reconnectWindow = null; startVideoLocked(); }
        main.post(() -> listener.onMediaStatus("RECONNECTED · ENCRYPTED AUDIO BOTH WAYS: both endpoints proved the same "
                + "call key layers and encrypted audio is flowing again over the re-established QUIC/MOQT session."));
    }

    private void failReconnect(String reason) {
        SereinCallReconnectWindow window = reconnectWindow;
        if (window != null) window.fail(reason);
    }

    private void endAfterReconnectFailure() {
        SereinCoreNative.CallLifecycle lifecycle;
        synchronized (callLock) { reconnectWindow = null; lifecycle = callLifecycle; }
        // End reason 8 is the shared core's "reconnect window expired" reason.
        if (lifecycle != null) { try { lifecycle.end(8); } catch (RuntimeException ignored) { } }
        clearCallState(null);
    }

    void setMuted(boolean muted) {
        lastMutedState = muted;
        if (roomAudioRunning) return;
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
            SereinCallNativeTransport current = transport;
            if (current == null) return;
            try {
                // Poll holds the native handle monitor. Keep the wait short even
                // before audio starts so signed setup and track requests can send.
                JSONObject batch = current.poll(10);
                if (current != transport) return; // a replacement owns the event pump
                JSONArray events = batch.optJSONArray("events");
                if (!batch.optBoolean("quic_moq_session_ready", false) || events == null || batch.optBoolean("call_connected", true) || batch.optBoolean("media_ready", true))
                    throw new IllegalStateException("QUIC/MOQT returned malformed call readiness metadata.");
                for (int i = 0; i < events.length() && !closed.get(); i++) {
                    JSONObject raw = events.optJSONObject(i);
                    if (handleRoomMediaEvent(raw)) continue;
                    SereinAndroidCallVideoSession video = videoSession;
                    if (video != null && video.handle(raw)) continue;
                    SereinAndroidCallMediaController audio = mediaController;
                    if (audio != null && audio.handleTransportEvent(raw)) continue;
                    JSONObject event = SereinCallSessionControl.decodeHubEvent(raw);
                    if (event == null) continue;
                    try { processSetupEvent(event); }
                    catch (Exception setupFailure) { failEndpointSetup(event.optString("call_id"), safeMessage(setupFailure)); }
                    main.post(() -> { if (!closed.get()) listener.onHubEvent(event); });
                }
            } catch (Exception failure) {
                // Native I/O failures often arrive as poll errors, not a synthetic
                // closed event. Give an established call the same verified rejoin
                // path instead of ending it immediately. A replacement gets its
                // own poll loop and must not be closed by this old one.
                if (current != transport || reconnectWindow != null) return;
                if (!closed.get()) {
                    handleCallTransportLoss(safeMessage(failure));
                    if (reconnectWindow != null) return;
                    reportFailure(unwrap(failure));
                }
                close();
                return;
            }
        }
    }

    private void processSetupEvent(JSONObject event) throws Exception {
        String kind = event.optString("kind", "");
        UUID eventCallId = UUID.fromString(event.getString("call_id"));
        if ("participant_reconnecting".equals(kind) || "participant_reconnected".equals(kind)) {
            handlePeerReconnectEvent(eventCallId, "participant_reconnected".equals(kind));
            return;
        }
        if ("security_ended".equals(kind)) {
            // The hub destroyed the room because a security violation could not be
            // contained. Continuing would keep media in a room the server no longer
            // hosts, so the local session is torn down instead of ignored.
            failEndpointSetup(eventCallId.toString(), "The hub ended this call for security reasons; start a new call with fresh keys.");
            return;
        }
        if ("seat_taken".equals(kind)) {
            // Another device of this account holds the seat. Only the winning device
            // may proceed; this session must not keep a second seat alive.
            String winner = event.optString("sender_device_id", "");
            String local = engine == null ? "" : engine.localDeviceId();
            if (!winner.isEmpty() && !winner.equals(local))
                failEndpointSetup(eventCallId.toString(), "This call's seat was claimed by another of your devices.");
            return;
        }
        if ("participant_connecting".equals(kind)) {
            synchronized (callLock) {
                if (activeCallId == null || !activeCallId.equals(eventCallId)) return;
                lastParticipants = event.optJSONArray("participants");
                int joinedCount = 0, acceptedPending = 0;
                for (int i = 0; lastParticipants != null && i < lastParticipants.length(); i++) {
                    JSONObject p = lastParticipants.optJSONObject(i);
                    if (p == null || p.isNull("device_id")) continue;
                    if (p.optBoolean("joined")) joinedCount++; else acceptedPending++;
                }
                if (isGroupInvitee || (joinedCount >= 2 && acceptedPending >= 1) || (roomSession != null && roomSession.committed())) {
                    try { maybeStartRoomUpgradeLocked(event); }
                    catch (Exception stageFailure) {
                        if (roomSession != null) roomSession.abortStage();
                        main.post(() -> listener.onMediaStatus("Room staging failed; existing call continues: " + safeMessage(stageFailure)));
                    }
                    return;
                }
                if (handshake != null) return;
                startHandshakeLocked(event);
                if (pendingJoinedEpoch != 0) {
                    applyJoinedEpochLocked(pendingJoinedEpoch, pendingJoinedEvent);
                    pendingJoinedEpoch = 0; pendingJoinedEvent = null;
                }
            }
            drainSetupControls();
            notifyEndpointReadyIfPossible();
            return;
        }
        if ("participant_joined".equals(kind)) {
            synchronized (callLock) {
                if (activeCallId == null || !activeCallId.equals(eventCallId)) return;
                lastParticipants = event.optJSONArray("participants");
                long joinedEpoch = event.getLong("membership_epoch");
                if (roomSession != null && roomSession.committed() && joinedEpoch == roomSession.epoch()) {
                    activeMembershipEpoch = joinedEpoch;
                    hubMemberJoined = true;
                    return;
                }
                if (joinedEpoch <= activeMembershipEpoch) return; // reordered stale snapshot
                if (hubMemberJoined || pendingJoinedEpoch != 0 || joinedEpoch != activeMembershipEpoch + 1)
                    throw new SecurityException("Duplicate or invalid hub membership epoch.");
                if (handshake == null || callLifecycle == null) {
                    // Do not infer readiness or change the handshake transcript epoch.
                    pendingJoinedEpoch = joinedEpoch;
                    pendingJoinedEvent = new JSONObject(event.toString());
                } else {
                    applyJoinedEpochLocked(joinedEpoch, event);
                }
            }
            notifyEndpointReadyIfPossible();
            return;
        }
        if ("control".equals(kind)) {
            SereinCallControlConsumer currentConsumer = consumer;
            if (currentConsumer == null) return;
            SereinCallControlConsumer.VerifiedControl verified = currentConsumer.consume(event);
            if (verified == null) return;
            if (verified.kind == 3) {
                try { handleRoomControlVerified(verified); }
                finally { Arrays.fill(verified.payload, (byte) 0); }
                return;
            }
            if ((verified.kind == 1 || verified.kind == 2) && (isGroupInvitee || (roomSession != null && roomSession.staging()))) {
                try {
                    SereinCallRoomSession room;
                    UUID currentCall;
                    synchronized (callLock) { room = roomSession; currentCall = activeCallId; }
                    if (room != null && currentCall != null && currentCall.equals(verified.callId))
                        room.acceptPairControl(verified);
                } finally { Arrays.fill(verified.payload, (byte) 0); }
                return;
            }
            if (verified.kind == 12) {
                try { synchronized (callLock) {
                    if (videoSession != null && verified.callId.equals(activeCallId)
                            && verified.membershipEpoch == activeMembershipEpoch && verified.senderDeviceId.equals(activePeerDeviceId)
                            && verified.senderUserId.toString().equals(engine.contactId()) && verified.recipientDeviceId.toString().equals(engine.localDeviceId())
                            && verified.payload.length == 2 && verified.payload[0] == SereinCoreNative.VIDEO_PROFILE_H264_AVCC)
                        videoSession.refreshEncoder();
                }} finally { Arrays.fill(verified.payload, (byte) 0); }
                return;
            }
            if (verified.kind == 11) {
                try { synchronized (callLock) {
                    if (verified.callId.equals(activeCallId)) acceptMediaReadinessLocked(verified);
                } }
                finally { Arrays.fill(verified.payload, (byte) 0); }
                return;
            }
            if (verified.kind == SereinCallRejoinDriver.KIND_REJOIN_PROOF) {
                synchronized (callLock) {
                    if (!verified.callId.equals(activeCallId) || !verified.senderDeviceId.equals(activePeerDeviceId)
                            || !verified.senderUserId.equals(UUID.fromString(engine.contactId()))
                            || verified.membershipEpoch != activeMembershipEpoch) {
                        Arrays.fill(verified.payload, (byte) 0);
                        throw new SecurityException("Reconnect proof is not from the active call peer and epoch.");
                    }
                }
                // Reconnect proof: only meaningful inside this call's bounded window.
                SereinCallReconnectWindow window = reconnectWindow;
                byte[] payload = verified.payload;
                try {
                    if (window == null || !window.handlePeerProof(payload))
                        throw new IllegalStateException("Reconnect proof arrived outside a bounded reconnect window.");
                } finally { Arrays.fill(payload, (byte) 0); }
                return;
            }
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
        if ("setup_failed".equals(kind) || "declined".equals(kind) || "expired".equals(kind) || "participant_left".equals(kind)) {
            if (roomContinuesLocked(event)) {
                synchronized (callLock) {
                    lastParticipants = event.optJSONArray("participants");
                    if (roomSession != null) roomSession.abortStage();
                }
                return;
            }
            clearCallState(eventCallId);
            return;
        }
        if ("ended".equals(kind)) clearCallState(eventCallId);
    }

    private boolean roomContinuesLocked(JSONObject event) {
        synchronized (callLock) {
            if (event == null || activeCallId == null || callLifecycle == null) return false;
            int phase = callLifecycle.phase();
            boolean committedRoom = roomSession != null && roomSession.committed();
            if (!committedRoom && phase != SereinCallReconnectWindow.PHASE_CONNECTED && phase != 4) return false;
            JSONArray parts = event.optJSONArray("participants");
            if (parts == null) return false;
            int joined = 0; boolean self = false;
            for (int i = 0; i < parts.length(); i++) {
                JSONObject p = parts.optJSONObject(i);
                if (p == null || !p.optBoolean("joined")) continue;
                joined++;
                if (engine.localUserId().equals(p.optString("user_id")) && engine.localDeviceId().equals(p.optString("device_id")))
                    self = true;
            }
            return joined >= 2 && self;
        }
    }

    private SereinCallRoomSession ensureRoomSessionLocked() throws Exception {
        if (roomSession != null) return roomSession;
        final UUID call = activeCallId;
        final SereinCallSessionControl activeControl = control;
        roomSession = new SereinCallRoomSession(
                call,
                UUID.fromString(engine.localUserId()),
                UUID.fromString(engine.localDeviceId()),
                engine.callSigningKeyPair(),
                SereinCallAudioProfile.platformCode(engine.localPlatform()),
                new SereinCallRoomSession.Callbacks() {
                    @Override public SereinCallControlConsumer.PinnedDevice resolvePinned(UUID userId, UUID deviceId) throws Exception {
                        return roomAwareIdentityResolver().resolve(userId, deviceId);
                    }
                    @Override public void sendRoomControl(UUID c, long epoch, UUID recipient, byte[] body) throws Exception {
                        activeControl.sendRoomControl(c, epoch, recipient.toString(), body);
                    }
                    @Override public void sendPairControl(UUID peerDeviceId, byte[] signedWire) throws Exception {
                        activeControl.sendSignedControlWire(signedWire);
                    }
                    @Override public void onCommitted(SereinCallRoomSession.Snapshot snap) {
                        onRoomCommitted(call, snap);
                    }
                    @Override public void onStatus(String message) {
                        main.post(() -> { if (!closed.get()) listener.onMediaStatus(message); });
                    }
                });
        return roomSession;
    }

    private void maybeStartRoomUpgradeLocked(JSONObject event) throws Exception {
        roomRelayNonce = decodeNonce(event.getString("relay_nonce_b64"));
        JSONArray parts = event.optJSONArray("participants");
        if (parts == null) return;
        List<SereinCallRoomSession.Member> joined = new ArrayList<>();
        List<SereinCallRoomSession.Member> accepted = new ArrayList<>();
        int localCaps = activeMediaMode == 2 && nativeVideoAvailable
                ? SereinCoreNative.VIDEO_CAP_H264_AVCC : 0;
        String localId = engine.localDeviceId();
        for (int i = 0; i < parts.length(); i++) {
            JSONObject p = parts.optJSONObject(i);
            if (p == null || p.isNull("device_id")) continue;
            UUID uid = UUID.fromString(p.getString("user_id"));
            UUID did = UUID.fromString(p.getString("device_id"));
            boolean isSelf = did.toString().equals(localId);
            int platform = isSelf
                    ? SereinCallAudioProfile.platformCode(engine.localPlatform())
                    : SereinCallAudioProfile.platformCode(engine.peerPlatform(did.toString()));
            int caps = isSelf ? localCaps : peerVideoCaps.getOrDefault(did, -1);
            SereinCallRoomSession.Member m = new SereinCallRoomSession.Member(uid, did, platform, caps, new byte[65], new byte[32]);
            if (p.optBoolean("joined")) joined.add(m); else accepted.add(m);
        }
        if (joined.size() < 2 || accepted.isEmpty()) return;
        SereinCallRoomSession room = ensureRoomSessionLocked();
        room.proposeCandidate(event.getLong("membership_epoch"), joined, accepted, activeMediaMode, roomRelayNonce);
    }

    private void handleRoomControlVerified(SereinCallControlConsumer.VerifiedControl verified) {
        try {
            SereinCallRoomSession room;
            byte[] nonce;
            List<SereinCallRoomSession.Member> joinedBefore = new ArrayList<>();
            synchronized (callLock) {
                if (activeCallId == null || !activeCallId.equals(verified.callId) || roomRelayNonce == null) return;
                room = ensureRoomSessionLocked();
                nonce = roomRelayNonce.clone();
                JSONArray parts = lastParticipants;
                for (int i = 0; parts != null && i < parts.length(); i++) {
                    JSONObject p = parts.optJSONObject(i);
                    if (p == null || !p.optBoolean("joined") || p.isNull("device_id")) continue;
                    UUID uid = UUID.fromString(p.getString("user_id"));
                    UUID did = UUID.fromString(p.getString("device_id"));
                    int platform = did.toString().equals(engine.localDeviceId())
                            ? SereinCallAudioProfile.platformCode(engine.localPlatform())
                            : SereinCallAudioProfile.platformCode(engine.peerPlatform(did.toString()));
                    joinedBefore.add(new SereinCallRoomSession.Member(uid, did, platform, new byte[65], new byte[32]));
                }
            }
            try { room.handleRoomControl(verified.phase, verified.payload, verified.senderDeviceId, verified.membershipEpoch, nonce, joinedBefore); }
            finally { Arrays.fill(nonce, (byte) 0); }
        } catch (Exception failure) {
            synchronized (callLock) { if (roomSession != null) roomSession.abortStage(); }
            if (isGroupInvitee && (roomSession == null || !roomSession.committed())) {
                failEndpointSetup(verified.callId.toString(), safeMessage(failure));
            } else {
                main.post(() -> listener.onMediaStatus("Room control rejected; existing call continues: " + safeMessage(failure)));
            }
        }
    }

    private void onRoomCommitted(UUID call, SereinCallRoomSession.Snapshot snap) {
        SereinAndroidCallMediaController oldMedia;
        SereinCallNativeTransport activeTransport;
        synchronized (callLock) {
            if (closed.get() || activeCallId == null || !activeCallId.equals(call)) return;
            activeMembershipEpoch = snap.epoch;
            activeMediaProfile = snap.audioProfile;
            hubMemberJoined = true;
            endpointKeysConfirmed = true;
            oldMedia = mediaController; mediaController = null;
            closeVideoLocked();
            resetMediaReadinessLocked();
            activeTransport = transport;
            if (isGroupInvitee && callLifecycle == null) {
                byte[] callBytes = uuidBytes(call), localBytes = uuidBytes(UUID.fromString(engine.localDeviceId()));
                try {
                    callLifecycle = SereinCoreNative.createCallLifecycle(callBytes, localBytes);
                    callLifecycle.inviteDelivered(localBytes);
                    callLifecycle.answerWon(localBytes);
                } finally {
                    Arrays.fill(callBytes, (byte) 0); Arrays.fill(localBytes, (byte) 0);
                }
            }
            // A committed room epoch alone is not proof of mutual media readiness.
            // Keep the lifecycle unconnected until a real group-readiness protocol exists.
        }
        if (oldMedia != null) oldMedia.closeWithoutEndingCall();
        stopRoomAudio();
        postGroupAudioState(call, snap.epoch, false, "Group room epoch " + snap.epoch
                + " committed; media connectivity is not yet confirmed (" + snap.roster.size()
                + " participants, " + SereinCallAudioProfile.describe(snap.audioProfile)
                + (snap.videoProfile == 0 ? ", audio-only in mixed room)" : ")"));
        if (activeTransport != null) {
            try { activeTransport.clearCallTracks(call); } catch (RuntimeException ignored) { }
            startRoomAudio(call, snap, activeTransport);
            if (snap.videoProfile == SereinCoreNative.VIDEO_PROFILE_H264_AVCC && nativeVideoAvailable) {
                startRoomVideo(call, snap, activeTransport);
            }
        } else {
            postGroupAudioState(call, snap.epoch, false, "Group audio cannot start: call transport unavailable.");
        }
    }

    private void startRoomVideo(UUID call, SereinCallRoomSession.Snapshot snap, SereinCallNativeTransport activeTransport) {
        try {
            long videoAlias = 100L + ((snap.epoch % 500L) * 4L) + 1L;
            roomVideoAlias = videoAlias;
            roomActiveVideoSender = null;
            UUID local = UUID.fromString(engine.localDeviceId());
            activeTransport.requestRoomTrack(1, call, snap.epoch, local, 2, SereinCoreNative.VIDEO_PROFILE_H264_AVCC, videoAlias);
            for (SereinCallRoomSession.Member m : snap.roster) {
                if (local.equals(m.deviceId)) continue;
                activeTransport.requestRoomTrack(2, call, snap.epoch, m.deviceId, 2, SereinCoreNative.VIDEO_PROFILE_H264_AVCC, 0);
            }
            SereinCoreNative.VideoReceiver gate = SereinCoreNative.createVideoReceiver(SereinCoreNative.VIDEO_PROFILE_H264_AVCC);
            SereinAndroidVideoCodec codec = new SereinAndroidVideoCodec(context, new SereinAndroidVideoCodec.Listener() {
                @Override public void onEncoded(byte[] frame, long timestampUs) {
                    if (closed.get() || !cameraWanted || !roomVideoSendSlot.compareAndSet(false, true)) return;
                    byte[] clear = java.nio.ByteBuffer.allocate(13 + frame.length)
                            .putLong(timestampUs).putInt(66_667).put((byte) 1).put(frame).array();
                    try {
                        SereinCallRoomSession room;
                        SereinCallNativeTransport active;
                        synchronized (callLock) { room = roomSession; active = transport; }
                        if (room != null && room.committed() && active != null && call.equals(activeCallId)) {
                            room.sealAndSendMedia(2, SereinCoreNative.VIDEO_PROFILE_H264_AVCC, clear, videoAlias, active);
                        }
                    } catch (Exception ignored) {
                    } finally {
                        Arrays.fill(clear, (byte) 0);
                        roomVideoSendSlot.set(false);
                    }
                }
                @Override public void onRendered() {
                    main.post(() -> { if (!closed.get() && call.equals(currentCallId())) listener.onRemoteVideo(true); });
                }
                @Override public void onDecoderReset() {
                    try { if (roomVideoGate != null) roomVideoGate.noteDecodeFailure(); } catch (IllegalStateException ignored) { }
                    main.post(() -> { if (!closed.get() && call.equals(currentCallId())) listener.onRemoteVideo(false); });
                }
                @Override public void onCameraStopped() {
                    cameraWanted = false;
                    main.post(() -> { if (!closed.get() && call.equals(currentCallId())) listener.onVideoStatus("Group camera unavailable. Audio continues."); });
                }
            });
            synchronized (callLock) {
                if (closed.get() || !call.equals(activeCallId) || activeMembershipEpoch != snap.epoch) {
                    codec.close(); gate.close(); return;
                }
                roomVideoGate = gate;
                roomVideoCodec = codec;
                codec.setRenderSurface(videoSurface);
                codec.setCameraEnabled(cameraWanted);
            }
            main.post(() -> { if (!closed.get() && call.equals(currentCallId())) listener.onVideoStatus("Group H.264 AVCC video started (active-sender stage)."); });
        } catch (RuntimeException unavailable) {
            stopRoomVideo();
            main.post(() -> { if (!closed.get() && call.equals(currentCallId())) listener.onVideoStatus("Group video unavailable. Audio continues."); });
        }
    }

    private void stopRoomVideo() {
        SereinAndroidVideoCodec codec;
        SereinCoreNative.VideoReceiver gate;
        synchronized (callLock) {
            codec = roomVideoCodec; roomVideoCodec = null;
            gate = roomVideoGate; roomVideoGate = null;
            roomActiveVideoSender = null;
            roomVideoAlias = 0;
        }
        if (codec != null) codec.close();
        if (gate != null) gate.close();
    }

    private void postGroupAudioState(UUID call, long epoch, boolean captureStarted, String message) {
        main.post(() -> {
            synchronized (callLock) {
                if (closed.get() || !call.equals(activeCallId) || activeMembershipEpoch != epoch) return;
                if (captureStarted && !roomAudioRunning) return;
            }
            listener.onGroupAudioState(call, epoch, captureStarted, message);
        });
    }

    private void startRoomAudio(UUID call, SereinCallRoomSession.Snapshot snap, SereinCallNativeTransport activeTransport) {
        try {
            long alias = 100L + ((snap.epoch % 500L) * 4L);
            roomAudioAlias = alias;
            UUID local = UUID.fromString(engine.localDeviceId());
            activeTransport.requestRoomTrack(1, call, snap.epoch, local, 1, snap.audioProfile, alias);
            for (SereinCallRoomSession.Member m : snap.roster) {
                if (local.equals(m.deviceId)) continue;
                activeTransport.requestRoomTrack(2, call, snap.epoch, m.deviceId, 1, snap.audioProfile, 0);
            }
            final boolean isOpus = snap.audioProfile == SereinCallAudioProfile.OPUS;
            if (!isOpus && snap.audioProfile != SereinCallAudioProfile.PCM16) {
                postGroupAudioState(call, snap.epoch, false, "Unsupported group audio profile: " + snap.audioProfile);
                return;
            }
            if (context.checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                postGroupAudioState(call, snap.epoch, false, "Group room audio requires microphone permission.");
                return;
            }
            int sampleRate = isOpus ? 48_000 : SereinCallAudioProfile.PCM16_SAMPLE_RATE;
            int frameBytes = isOpus ? 1920 : SereinCallAudioProfile.PCM16_FRAME_BYTES;
            final android.media.MediaCodec opusEncoder;
            if (isOpus) {
                android.media.MediaFormat format = android.media.MediaFormat.createAudioFormat("audio/opus", 48_000, 1);
                format.setInteger(android.media.MediaFormat.KEY_BIT_RATE, 32_000);
                format.setInteger(android.media.MediaFormat.KEY_MAX_INPUT_SIZE, frameBytes * 4);
                String encoderName = new android.media.MediaCodecList(android.media.MediaCodecList.REGULAR_CODECS)
                        .findEncoderForFormat(format);
                if (encoderName == null) {
                    postGroupAudioState(call, snap.epoch, false, "Group Opus audio unavailable: device has no 48 kHz mono Opus encoder.");
                    return;
                }
                opusEncoder = android.media.MediaCodec.createByCodecName(encoderName);
                opusEncoder.configure(format, null, null, android.media.MediaCodec.CONFIGURE_FLAG_ENCODE);
                opusEncoder.start();
            } else {
                opusEncoder = null;
            }
            int minIn = android.media.AudioRecord.getMinBufferSize(sampleRate,
                    android.media.AudioFormat.CHANNEL_IN_MONO, android.media.AudioFormat.ENCODING_PCM_16BIT);
            android.media.AudioRecord recorder = new android.media.AudioRecord(
                    android.media.MediaRecorder.AudioSource.VOICE_COMMUNICATION, sampleRate,
                    android.media.AudioFormat.CHANNEL_IN_MONO, android.media.AudioFormat.ENCODING_PCM_16BIT,
                    Math.max(minIn * 2, frameBytes * 4));
            if (recorder.getState() != android.media.AudioRecord.STATE_INITIALIZED) {
                recorder.release();
                if (opusEncoder != null) { try { opusEncoder.stop(); } catch (RuntimeException ignored) { } try { opusEncoder.release(); } catch (RuntimeException ignored) { } }
                postGroupAudioState(call, snap.epoch, false, "Group microphone could not be initialized.");
                return;
            }
            final long captureGeneration;
            synchronized (callLock) {
                if (closed.get() || !call.equals(activeCallId) || activeMembershipEpoch != snap.epoch) {
                    recorder.release();
                    if (opusEncoder != null) { try { opusEncoder.stop(); } catch (RuntimeException ignored) { } try { opusEncoder.release(); } catch (RuntimeException ignored) { } }
                    return;
                }
                captureGeneration = ++roomCaptureGeneration;
                roomRecorder = recorder;
                roomAudioRunning = true;
            }
            try {
                recorder.startRecording();
            } catch (RuntimeException failure) {
                synchronized (callLock) {
                    if (roomCaptureGeneration == captureGeneration && roomRecorder == recorder) {
                        roomAudioRunning = false;
                        roomRecorder = null;
                    }
                }
                recorder.release();
                if (opusEncoder != null) { try { opusEncoder.stop(); } catch (RuntimeException ignored) { } try { opusEncoder.release(); } catch (RuntimeException ignored) { } }
                throw failure;
            }
            Thread thread = daemon(() -> {
                byte[] buf = new byte[frameBytes];
                android.media.MediaCodec.BufferInfo encInfo = isOpus ? new android.media.MediaCodec.BufferInfo() : null;
                long txPtsUs = 0;
                try {
                    while (roomAudioRunning && roomCaptureGeneration == captureGeneration && !closed.get()) {
                        int read = 0;
                        while (read < frameBytes && roomAudioRunning && roomCaptureGeneration == captureGeneration && !closed.get()) {
                            int n = recorder.read(buf, read, frameBytes - read);
                            if (n <= 0) throw new IllegalStateException("Microphone read failed: " + n);
                            read += n;
                        }
                        if (!roomAudioRunning || roomCaptureGeneration != captureGeneration || closed.get()) break;
                        if (read != frameBytes) continue;
                        if (lastMutedState) Arrays.fill(buf, (byte) 0);
                        SereinCallRoomSession room;
                        synchronized (callLock) { room = roomSession; }
                        if (room == null || !room.committed())
                            throw new IllegalStateException("Committed group room is unavailable.");
                        if (opusEncoder == null) {
                            room.sealAndSendMedia(1, SereinCallAudioProfile.PCM16, buf, alias, activeTransport);
                        } else {
                            int inIdx = opusEncoder.dequeueInputBuffer(10_000);
                            if (inIdx >= 0) {
                                java.nio.ByteBuffer inBuf = opusEncoder.getInputBuffer(inIdx);
                                if (inBuf != null && inBuf.capacity() >= frameBytes) {
                                    inBuf.clear(); inBuf.put(buf, 0, frameBytes);
                                    opusEncoder.queueInputBuffer(inIdx, 0, frameBytes, txPtsUs, 0);
                                    txPtsUs += 20_000;
                                }
                            }
                            while (roomAudioRunning && roomCaptureGeneration == captureGeneration && !closed.get()) {
                                int outIdx = opusEncoder.dequeueOutputBuffer(encInfo, 0);
                                if (outIdx < 0) break;
                                try {
                                    if (encInfo.size > 0 && encInfo.size <= 1275
                                            && (encInfo.flags & android.media.MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0) {
                                        java.nio.ByteBuffer outBuf = opusEncoder.getOutputBuffer(outIdx);
                                        if (outBuf != null) {
                                            outBuf.position(encInfo.offset); outBuf.limit(encInfo.offset + encInfo.size);
                                            byte[] packet = new byte[encInfo.size];
                                            outBuf.get(packet);
                                            try { room.sealAndSendMedia(1, SereinCallAudioProfile.OPUS, packet, alias, activeTransport); }
                                            finally { Arrays.fill(packet, (byte) 0); }
                                        }
                                    }
                                } finally { opusEncoder.releaseOutputBuffer(outIdx, false); }
                            }
                        }
                    }
                } catch (Exception failure) {
                    boolean ownsRecorder;
                    synchronized (callLock) {
                        ownsRecorder = roomCaptureGeneration == captureGeneration && roomRecorder == recorder;
                        if (ownsRecorder) { roomAudioRunning = false; roomRecorder = null; }
                    }
                    if (ownsRecorder) {
                        try { recorder.stop(); } catch (RuntimeException ignored) { }
                        try { recorder.release(); } catch (RuntimeException ignored) { }
                        postGroupAudioState(call, snap.epoch, false, "Group microphone stopped: " + safeMessage(failure));
                    }
                } finally {
                    Arrays.fill(buf, (byte) 0);
                    if (opusEncoder != null) {
                        try { opusEncoder.stop(); } catch (RuntimeException ignored) { }
                        try { opusEncoder.release(); } catch (RuntimeException ignored) { }
                    }
                }
            }, isOpus ? "serein-room-opus-tx" : "serein-room-audio-tx");
            roomAudioThread = thread;
            thread.start();
            postGroupAudioState(call, snap.epoch, true, "Group microphone active; media connectivity remains unconfirmed.");
        } catch (Exception failure) {
            postGroupAudioState(call, snap.epoch, false, "Group room audio could not start: " + safeMessage(failure));
        }
    }

    private boolean handleRoomMediaEvent(JSONObject raw) {
        if (raw == null || !"object".equals(raw.optString("kind")) || !"rooms".equals(raw.optString("namespace")))
            return false;
        SereinCallRoomSession room;
        synchronized (callLock) { room = roomSession; }
        if (room == null || !room.committed()) return true;
        String b64 = raw.optString("payload_b64", "");
        if (b64.isEmpty() || b64.length() > 1268) return true;
        byte[] wire = null;
        try {
            wire = Base64.getUrlDecoder().decode(b64);
            SereinCallRoomSession.OpenedFrame opened = room.receiveMediaObject(raw.optLong("object_id", -1), wire);
            if (opened == null || opened.plaintext == null) return true;
            try {
                if (opened.mediaKind == 1 && opened.codecProfile == SereinCallAudioProfile.PCM16) {
                    android.media.AudioTrack track = roomTracks.computeIfAbsent(opened.senderDeviceId, k -> {
                        int minOut = android.media.AudioTrack.getMinBufferSize(
                                SereinCallAudioProfile.PCM16_SAMPLE_RATE,
                                android.media.AudioFormat.CHANNEL_OUT_MONO,
                                android.media.AudioFormat.ENCODING_PCM_16BIT);
                        android.media.AudioTrack t = new android.media.AudioTrack.Builder()
                                .setAudioAttributes(new android.media.AudioAttributes.Builder()
                                        .setUsage(android.media.AudioAttributes.USAGE_VOICE_COMMUNICATION)
                                        .setContentType(android.media.AudioAttributes.CONTENT_TYPE_SPEECH).build())
                                .setAudioFormat(new android.media.AudioFormat.Builder()
                                        .setSampleRate(SereinCallAudioProfile.PCM16_SAMPLE_RATE)
                                        .setChannelMask(android.media.AudioFormat.CHANNEL_OUT_MONO)
                                        .setEncoding(android.media.AudioFormat.ENCODING_PCM_16BIT).build())
                                .setBufferSizeInBytes(Math.max(minOut * 2, SereinCallAudioProfile.PCM16_FRAME_BYTES * 4))
                                .setTransferMode(android.media.AudioTrack.MODE_STREAM).build();
                        t.play();
                        return t;
                    });
                    track.write(opened.plaintext, 0, opened.plaintext.length);
                } else if (opened.mediaKind == 1 && opened.codecProfile == SereinCallAudioProfile.OPUS
                        && opened.plaintext.length > 0 && opened.plaintext.length <= 1275) {
                    android.media.MediaCodec decoder = roomOpusDecoders.computeIfAbsent(opened.senderDeviceId, k -> {
                        try {
                            android.media.MediaFormat fmt = android.media.MediaFormat.createAudioFormat("audio/opus", 48_000, 1);
                            fmt.setInteger(android.media.MediaFormat.KEY_MAX_INPUT_SIZE, 8192);
                            String name = new android.media.MediaCodecList(android.media.MediaCodecList.REGULAR_CODECS)
                                    .findDecoderForFormat(fmt);
                            if (name == null) return null;
                            android.media.MediaCodec d = android.media.MediaCodec.createByCodecName(name);
                            d.configure(fmt, null, null, 0);
                            d.start();
                            return d;
                        } catch (Exception unavailable) { return null; }
                    });
                    if (decoder != null) {
                        int inIdx = decoder.dequeueInputBuffer(0);
                        if (inIdx >= 0) {
                            java.nio.ByteBuffer inBuf = decoder.getInputBuffer(inIdx);
                            if (inBuf != null && inBuf.capacity() >= opened.plaintext.length) {
                                inBuf.clear(); inBuf.put(opened.plaintext);
                                decoder.queueInputBuffer(inIdx, 0, opened.plaintext.length,
                                        android.os.SystemClock.elapsedRealtimeNanos() / 1000, 0);
                            }
                        }
                        android.media.AudioTrack track = roomTracks.computeIfAbsent(opened.senderDeviceId, k -> {
                            int minOut = android.media.AudioTrack.getMinBufferSize(
                                    48_000, android.media.AudioFormat.CHANNEL_OUT_MONO,
                                    android.media.AudioFormat.ENCODING_PCM_16BIT);
                            android.media.AudioTrack t = new android.media.AudioTrack.Builder()
                                    .setAudioAttributes(new android.media.AudioAttributes.Builder()
                                            .setUsage(android.media.AudioAttributes.USAGE_VOICE_COMMUNICATION)
                                            .setContentType(android.media.AudioAttributes.CONTENT_TYPE_SPEECH).build())
                                    .setAudioFormat(new android.media.AudioFormat.Builder()
                                            .setSampleRate(48_000)
                                            .setChannelMask(android.media.AudioFormat.CHANNEL_OUT_MONO)
                                            .setEncoding(android.media.AudioFormat.ENCODING_PCM_16BIT).build())
                                    .setBufferSizeInBytes(Math.max(minOut * 2, 1920 * 4))
                                    .setTransferMode(android.media.AudioTrack.MODE_STREAM).build();
                            t.play();
                            return t;
                        });
                        android.media.MediaCodec.BufferInfo decInfo = new android.media.MediaCodec.BufferInfo();
                        while (true) {
                            int outIdx = decoder.dequeueOutputBuffer(decInfo, 0);
                            if (outIdx < 0) break;
                            try {
                                if (decInfo.size > 0) {
                                    java.nio.ByteBuffer outBuf = decoder.getOutputBuffer(outIdx);
                                    if (outBuf != null) {
                                        outBuf.position(decInfo.offset); outBuf.limit(decInfo.offset + decInfo.size);
                                        byte[] pcm = new byte[decInfo.size];
                                        outBuf.get(pcm);
                                        try { track.write(pcm, 0, pcm.length, android.media.AudioTrack.WRITE_NON_BLOCKING); }
                                        finally { Arrays.fill(pcm, (byte) 0); }
                                    }
                                }
                            } finally { decoder.releaseOutputBuffer(outIdx, false); }
                        }
                    }
                } else if (opened.mediaKind == 2 && opened.codecProfile == SereinCoreNative.VIDEO_PROFILE_H264_AVCC
                        && opened.plaintext.length > 16
                        && opened.plaintext.length <= 13 + 3 + SereinAndroidVideoCodec.MAX_AU) {
                    SereinAndroidVideoCodec codec = roomVideoCodec;
                    SereinCoreNative.VideoReceiver gate = roomVideoGate;
                    if (codec != null && gate != null) {
                        java.nio.ByteBuffer body = java.nio.ByteBuffer.wrap(opened.plaintext);
                        long ts = body.getLong(); int dur = body.getInt(); int ver = body.get() & 255;
                        if (ts >= 0 && dur >= 1 && dur <= 200_000 && ver == 1) {
                            byte[] framed = Arrays.copyOfRange(opened.plaintext, 13, opened.plaintext.length);
                            try {
                                boolean isKey = framed.length > 3 && (framed[2] & 1) == 1;
                                UUID currentSender = roomActiveVideoSender;
                                if (!opened.senderDeviceId.equals(currentSender)) {
                                    if (!isKey) return true;
                                    codec.discardDecoderState();
                                    roomActiveVideoSender = opened.senderDeviceId;
                                }
                                SereinCoreNative.VideoFrame vf = gate.accept(framed);
                                if (vf != null) {
                                    try { if (!codec.decode(vf.payload, vf.keyframe, ts)) codec.discardDecoderState(); }
                                    finally { Arrays.fill(vf.payload, (byte) 0); }
                                }
                            } finally { Arrays.fill(framed, (byte) 0); }
                        }
                    }
                }
            } finally {
                Arrays.fill(opened.plaintext, (byte) 0);
            }
        } catch (Exception ignored) {
        } finally {
            if (wire != null) Arrays.fill(wire, (byte) 0);
        }
        return true;
    }

    private void stopRoomAudio() {
        android.media.AudioRecord rec;
        synchronized (callLock) {
            roomCaptureGeneration++;
            roomAudioRunning = false;
            rec = roomRecorder; roomRecorder = null;
        }
        if (rec != null) { try { rec.stop(); } catch (RuntimeException ignored) { } try { rec.release(); } catch (RuntimeException ignored) { } }
        Thread t = roomAudioThread; roomAudioThread = null;
        if (t != null) t.interrupt();
        for (android.media.AudioTrack track : roomTracks.values()) {
            try { track.stop(); } catch (RuntimeException ignored) { }
            try { track.release(); } catch (RuntimeException ignored) { }
        }
        roomTracks.clear();
        for (android.media.MediaCodec dec : roomOpusDecoders.values()) {
            try { dec.stop(); } catch (RuntimeException ignored) { }
            try { dec.release(); } catch (RuntimeException ignored) { }
        }
        roomOpusDecoders.clear();
        stopRoomVideo();
        roomAudioAlias = 0;
    }

    /** Called only with the call lock and an initialized, pinned setup transcript. */
    private void applyJoinedEpochLocked(long joinedEpoch, JSONObject event) {
        if (callLifecycle == null || handshake == null || event == null || activePeerDeviceId == null
                || joinedEpoch != activeMembershipEpoch + 1)
            throw new SecurityException("Hub membership epoch did not advance after authenticated setup.");
        String peerUser = activeIsCaller ? engine.contactId() : event.optString("caller_user_id", "");
        JSONArray participants = event.optJSONArray("participants");
        int joined = 0; boolean local = false, peer = false;
        for (int i = 0; participants != null && i < participants.length(); i++) {
            JSONObject participant = participants.optJSONObject(i);
            if (participant == null || !participant.optBoolean("joined")) continue;
            joined++;
            String user = participant.optString("user_id"), device = participant.optString("device_id");
            local |= engine.localUserId().equals(user) && engine.localDeviceId().equals(device);
            peer |= peerUser.equals(user) && activePeerDeviceId.toString().equals(device);
        }
        if (joined != 2 || !local || !peer)
            throw new SecurityException("Hub membership does not match the authenticated endpoint pair.");
        callLifecycle.verifyMembershipEpoch(joinedEpoch, joinedEpoch);
        activeMembershipEpoch = joinedEpoch;
        hubMemberJoined = true;
    }

    // The Rust state machine validates the two nonce-bound messages. Native code only
    // transports its bodies and supplies evidence from actual encrypted audio playback.
    private void beginMediaReadinessLocked() throws Exception {
        if (mediaReadiness != null || activeCallId == null || activePeerDeviceId == null || control == null)
            throw new IllegalStateException("Media readiness context is unavailable.");
        byte[] nonce = new byte[32];
        try {
            SereinDeviceCrypto.secureRandomBytes(nonce);
            int rate = activeMediaProfile == SereinCallAudioProfile.PCM16 ? 16000 : 48000;
            int frame = activeMediaProfile == SereinCallAudioProfile.PCM16 ? 640 : 960;
            mediaReadiness = SereinCoreNative.createMediaReadiness(activeMediaProfile, rate, frame, nonce);
        } finally { Arrays.fill(nonce, (byte) 0); }
        byte[] body = mediaReadiness.declareBody();
        try { control.sendMediaReadiness(activeCallId, activeMembershipEpoch, activePeerDeviceId.toString(), body); }
        finally { if (body != null) Arrays.fill(body, (byte) 0); }
        if (earlyMediaDeclaration != null) {
            SereinCallControlConsumer.VerifiedControl pending = earlyMediaDeclaration; earlyMediaDeclaration = null;
            try { acceptMediaReadinessLocked(pending); }
            finally { Arrays.fill(pending.payload, (byte) 0); }
        }
    }

    private void acceptMediaReadinessLocked(SereinCallControlConsumer.VerifiedControl value) throws Exception {
        if (activeCallId == null || !activeCallId.equals(value.callId)
                || activePeerDeviceId == null || !activePeerDeviceId.equals(value.senderDeviceId)
                || !UUID.fromString(engine.contactId()).equals(value.senderUserId)
                || !UUID.fromString(engine.localDeviceId()).equals(value.recipientDeviceId))
            throw new SecurityException("Media readiness is not from the active pinned peer.");
        if (mediaReadiness == null) {
            // A declaration may arrive before participant_joined or microphone permission.
            // Only one signed declaration can be retained; its epoch is checked on replay.
            if (value.phase != 1 || earlyMediaDeclaration != null)
                throw new SecurityException("Unexpected early media readiness message.");
            earlyMediaDeclaration = new SereinCallControlConsumer.VerifiedControl(value.callId, value.membershipEpoch,
                    value.senderUserId, value.senderDeviceId, value.recipientDeviceId, value.kind, value.phase, value.payload);
            return;
        }
        if (value.membershipEpoch != activeMembershipEpoch) throw new SecurityException("Stale media readiness epoch.");
        mediaReadiness.accept(value.phase, value.payload);
        if (value.phase == 1) readinessPeerDeclared = true;
        advanceMediaReadinessLocked(mediaController != null && mediaController.isResuming());
    }

    private void advanceMediaReadinessLocked(boolean resuming) throws Exception {
        if (mediaReadiness == null || readinessCompleted) return;
        if (readinessLocalEvidence && readinessPeerDeclared && !readinessProofSent) {
            byte[] proof = mediaReadiness.proofBody(1); // callback means >=1 authenticated decoded frame
            readinessProofSent = true;
            try { control.sendMediaReadiness(activeCallId, activeMembershipEpoch, activePeerDeviceId.toString(), proof); }
            finally { if (proof != null) Arrays.fill(proof, (byte) 0); }
        }
        if (!mediaReadiness.mutual() || (resuming && !rejoinPeerVerified)) return;
        callLifecycle.confirmMutualMedia();
        readinessCompleted = true;
        if (resuming) { resumeAfterReconnect(); return; }
        callLifecycle.mediaReady();
        if (callLifecycle.phase() != SereinCallReconnectWindow.PHASE_CONNECTED)
            throw new IllegalStateException("Shared lifecycle refused Connected.");
        startVideoLocked();
        main.post(() -> listener.onMediaStatus("Connected: encrypted " + SereinCallAudioProfile.describe(activeMediaProfile)
                + " is flowing in both directions through QUIC/MOQT."));
    }

    private void startVideoLocked() {
        if (!hubMemberJoined || handshake == null || handshake.videoProfile() != SereinCoreNative.VIDEO_PROFILE_H264_AVCC
                || videoSession != null || activeCallId == null || control == null) return;
        UUID call = activeCallId;
        try {
            videoSession = new SereinAndroidCallVideoSession(context, requireTransport(), control,
                    handshake.localOutboundMediaSession(2), handshake.localInboundMediaSession(2),
                    call, UUID.fromString(engine.localDeviceId()), activePeerDeviceId, activeMembershipEpoch,
                    nextVideoObjectId,
                    new SereinAndroidCallVideoSession.Listener() {
                        @Override public void onRemoteVideo(boolean visible) {
                            main.post(() -> { if (call.equals(currentCallId())) listener.onRemoteVideo(visible); });
                        }
                        @Override public void onVideoStatus(String status) {
                            main.post(() -> { if (call.equals(currentCallId())) listener.onVideoStatus(status); });
                        }
                    });
            videoSession.setRenderSurface(videoSurface);
            videoSession.setCameraEnabled(cameraWanted);
            videoSession.start();
        } catch (RuntimeException unavailable) {
            closeVideoLocked();
            main.post(() -> { if (call.equals(currentCallId())) listener.onVideoStatus("Encrypted video is unavailable. Audio can continue."); });
        }
    }

    private void closeVideoLocked() {
        SereinAndroidCallVideoSession oldVideo = videoSession;
        videoSession = null;
        if (oldVideo != null) { nextVideoObjectId = Math.max(nextVideoObjectId, oldVideo.nextObjectId()); oldVideo.close(); }
    }

    private void resetMediaReadinessLocked() {
        if (mediaReadiness != null) mediaReadiness.close();
        mediaReadiness = null;
        if (earlyMediaDeclaration != null) Arrays.fill(earlyMediaDeclaration.payload, (byte) 0);
        earlyMediaDeclaration = null;
        readinessPeerDeclared = readinessLocalEvidence = readinessProofSent = readinessCompleted = false;
        rejoinPeerVerified = false;
    }

    private void startHandshakeLocked(JSONObject event) throws Exception {
        UUID localDevice = UUID.fromString(engine.localDeviceId());
        UUID callerDevice = UUID.fromString(event.getString("caller_device_id"));
        UUID peerUser = UUID.fromString(event.getString("caller_user_id"));
        UUID peerDevice;
        if (callerDevice.equals(localDevice)) {
            peerUser = UUID.fromString(engine.contactId());
            peerDevice = findContactDevice(event, peerUser);
            if (!invitedDeviceIds.contains(peerDevice.toString()))
                throw new SecurityException("The answering device was not in the invitation targets.");
        } else {
            peerDevice = callerDevice;
        }
        if (!callerDevice.equals(localDevice) && activePeerDeviceId != null && !activePeerDeviceId.equals(peerDevice)) throw new SecurityException("Incoming call peer does not match its invitation device.");
        SereinChatEngine.Peer pinned = engine.pinnedCallPeer(peerUser.toString(), peerDevice.toString());
        if (pinned == null || pinned.signingPublicJwk == null) {
            try { engine.refreshPeers().get(5, TimeUnit.SECONDS); } catch (Exception ignored) { }
            pinned = engine.pinnedCallPeer(peerUser.toString(), peerDevice.toString());
        }
        if (pinned == null || pinned.signingPublicJwk == null) throw new SecurityException("Call peer is not a locally pinned device identity.");
        activePeerDeviceId = peerDevice;
        if (event.getLong("membership_epoch") != activeMembershipEpoch)
            throw new SecurityException("The answer does not match the invitation epoch.");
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
            activeMediaMode = "video".equals(event.optString("media_mode")) ? 2 : 1;
            int localPlatform = SereinCallAudioProfile.platformCode(engine.localPlatform());
            int peerPlatform = SereinCallAudioProfile.platformCode(engine.peerPlatform(peerDevice.toString()));
            int videoCapabilities = activeMediaMode == 2 && nativeVideoAvailable
                    && peerPlatform >= 1 && peerPlatform <= 3
                    ? SereinCoreNative.VIDEO_CAP_H264_AVCC : 0;
            int packedProfile = SereinCoreNative.callMediaProfiles(localPlatform, peerPlatform, 0, 0);
            activeMediaProfile = SereinCoreNative.callMediaAudioProfile(packedProfile);
            handshake = new SereinCallHandshakeCoordinator(activeCallId, localDevice, peerDevice,
                    event.getLong("membership_epoch"), activeMediaMode, packedProfile,
                    callerDevice.equals(localDevice),
                    relayNonce, localPublic, engine.callSigningKeyPair().getPrivate(), peerPublic,
                    localPlatform, peerPlatform, videoCapabilities);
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
                if (activePeerDeviceId != null) peerVideoCaps.put(activePeerDeviceId, current.peerVideoCapabilities());
                if (activeMediaMode == 2 && current.videoProfile() == 0) { activeMediaMode = 1; cameraWanted = false; }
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
        main.post(() -> {
            if (!closed.get() && readyCall.equals(currentCallId())) listener.onEndpointKeysConfirmed(readyCall, readyMode);
        });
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

    private SereinCallControlConsumer.PinnedIdentityResolver roomAwareIdentityResolver() {
        return (userId, deviceId) -> {
            SereinCallControlConsumer.PinnedDevice direct = engine.callIdentityResolver().resolve(userId, deviceId);
            if (direct != null) return direct.pinned ? direct : null;
            if (!isRoomActive() && Looper.myLooper() != Looper.getMainLooper()) {
                long nowMs = android.os.SystemClock.elapsedRealtime();
                long prevMs = lastPeerRefreshMs.get();
                if ((prevMs == 0 || nowMs - prevMs >= 5_000L) && lastPeerRefreshMs.compareAndSet(prevMs, nowMs)) {
                    try { engine.refreshPeers().get(5, TimeUnit.SECONDS); } catch (Exception ignored) { }
                    direct = engine.callIdentityResolver().resolve(userId, deviceId);
                    if (direct != null) return direct.pinned ? direct : null;
                }
            }
            SereinCallControlConsumer.PinnedIdentityResolver extra = extraRoomIdentityResolver;
            if (extra != null) {
                SereinCallControlConsumer.PinnedDevice extraPin = extra.resolve(userId, deviceId);
                if (extraPin != null && extraPin.pinned) return extraPin;
            }
            SereinCallControlConsumer.PinnedDevice cached = ephemeralRoomMemberPins.get(deviceId);
            if (cached != null && userId.equals(cached.userId) && cached.pinned) return cached;
            UUID call;
            boolean allowed;
            synchronized (callLock) {
                call = activeCallId;
                allowed = call != null && (isGroupInvitee || isRoomActive() || currentRoomParticipantUserIds().contains(userId.toString()));
            }
            if (!allowed) return null;
            try {
                JSONObject body = api.callMemberKeys(call.toString(), userId.toString()).get(5, TimeUnit.SECONDS);
                JSONArray devices = body == null ? null : body.optJSONArray("devices");
                for (int i = 0; devices != null && i < devices.length(); i++) {
                    JSONObject row = devices.optJSONObject(i);
                    if (row == null) continue;
                    if (!deviceId.toString().equalsIgnoreCase(row.optString("device_id", ""))) continue;
                    JSONObject jwk = row.optJSONObject("signing_public_key");
                    if (jwk == null) continue;
                    byte[] sec1 = SereinDeviceCrypto.signingPublicSec1(jwk);
                    byte[] fp = SereinDeviceCrypto.signingPublicFingerprint(jwk);
                    SereinCallControlConsumer.PinnedDevice resolved =
                            new SereinCallControlConsumer.PinnedDevice(userId, deviceId, sec1, fp, true);
                    ephemeralRoomMemberPins.put(deviceId, resolved);
                    return resolved;
                }
            } catch (Exception ignored) {
                // Fail closed if the hub refuses or the lookup times out.
            }
            return null;
        };
    }

    private void clearCallState(UUID callId) {
        SereinCallHandshakeCoordinator old = null;
        SereinCallRoomSession oldRoom = null;
        SereinAndroidCallMediaController oldMedia = null;
        SereinCoreNative.CallLifecycle oldLifecycle = null;
        SereinCallControlConsumer currentConsumer = consumer;
        synchronized (callLock) {
            if (callId != null && activeCallId != null && !activeCallId.equals(callId)) return;
            resetMediaReadinessLocked();
            closeVideoLocked();
            stopRoomAudio();
            oldRoom = roomSession; roomSession = null;
            if (roomRelayNonce != null) { Arrays.fill(roomRelayNonce, (byte) 0); roomRelayNonce = null; }
            isGroupInvitee = false; lastParticipants = null; extraRoomIdentityResolver = null;
            peerVideoCaps.clear();
            ephemeralRoomMemberPins.clear();
            nextAudioObjectId = 1; nextVideoObjectId = 1; lastMutedState = false;
            cameraWanted = false;
            old = handshake; handshake = null;
            outboundAudioHandle = null;
            inboundAudioHandle = null;
            oldMedia = mediaController; mediaController = null;
            oldLifecycle = callLifecycle; callLifecycle = null;
            if (activeCallId != null && currentConsumer != null) currentConsumer.forgetCall(activeCallId);
            activeCallId = null; activePeerDeviceId = null; activeMediaMode = 0; activeIsCaller = false; activeMembershipEpoch = 1;
            invitedDeviceIds = java.util.Collections.emptyList();
            pendingJoinedEpoch = 0; pendingJoinedEvent = null; hubMemberJoined = false; endpointKeysConfirmed = false; endpointReadyNotified = false;
            for (SereinCallControlConsumer.VerifiedControl pending : deferredSetupControls) Arrays.fill(pending.payload, (byte) 0);
            deferredSetupControls.clear();
        }
        if (oldMedia != null) oldMedia.closeWithReason(2);
        else if (oldLifecycle != null) { try { oldLifecycle.end(2); } catch (RuntimeException ignored) { } }
        if (oldLifecycle != null) oldLifecycle.close();
        if (oldRoom != null) oldRoom.close();
        if (old != null) old.close();
    }

    Long connectedElapsedMs() {
        synchronized (callLock) { return callLifecycle == null ? null : callLifecycle.connectedElapsedMs(); }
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
        SereinCallReconnectWindow window = reconnectWindow; reconnectWindow = null;
        if (window != null) window.close();
        reconnectScheduler.shutdownNow();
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
