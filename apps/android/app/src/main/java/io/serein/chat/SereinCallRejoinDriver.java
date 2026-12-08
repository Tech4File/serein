package io.serein.chat;

/**
 * Serein reconnect ("rejoin") driver — Android client side.
 *
 * Mirrors {@code frontend/web/call-rejoin.js} exactly: the proof tag and its
 * constant-time verification both come from the shared Rust core bundle through
 * {@link SereinCoreNative.CallMediaHandle}; this class only drives one bounded
 * attempt and is the only place that may let the shared call lifecycle leave its
 * {@code Reconnecting} phase on Android.
 */
final class SereinCallRejoinDriver implements AutoCloseable {

    static final int KIND_REJOIN_PROOF = 9;
    static final int PHASE_REJOIN_PROOF = 1;
    static final byte BODY_TAG = 0x52;
    static final int NONCE_BYTES = 32;
    static final int TAG_BYTES = 32;
    static final int PAYLOAD_BYTES = 1 + NONCE_BYTES + TAG_BYTES;

    /** Sends the signed kind-9 control over the authenticated call-control channel. */
    interface ProofSender { void send(byte[] body) throws Exception; }

    /**
     * Called only after the peer proved possession of the same call key layers.
     * The implementation must restart media and then call
     * {@code lifecycle.resumeConnected()}; throwing keeps the call in its failed
     * state so the caller ends it instead of showing a silent "connected" call.
     */

    interface Callback { void run() throws Exception; }

    interface ReasonCallback { void run(String reason); }

    enum Phase { IDLE, SENDING_PROOF, AWAITING_PEER, RESUMING, VERIFIED, EXPIRED, CANCELLED }

    private final SereinCoreNative.CallMediaHandle outbound;
    private final SereinCoreNative.CallMediaHandle inbound;
    private final SereinCoreNative.CallLifecycle lifecycle;
    private final ProofSender sender;
    private final Callback onVerified;
    private final ReasonCallback onExpired;
    private final long timeoutMs;
    private final java.util.concurrent.ScheduledExecutorService scheduler;

    private Phase phase = Phase.IDLE;
    private java.util.concurrent.ScheduledFuture<?> deadline;
    private boolean closed;

    SereinCallRejoinDriver(SereinCoreNative.CallMediaHandle outbound,
                           SereinCoreNative.CallMediaHandle inbound,
                           SereinCoreNative.CallLifecycle lifecycle,
                           ProofSender sender,
                           Callback onVerified,
                           ReasonCallback onExpired,
                           long timeoutMs,
                           java.util.concurrent.ScheduledExecutorService scheduler) {
        if (outbound == null || inbound == null) throw new IllegalArgumentException("Both call media directions are required for a reconnect proof.");
        if (lifecycle == null) throw new IllegalArgumentException("The shared call lifecycle is required for reconnect resume.");
        if (sender == null) throw new IllegalArgumentException("A rejoin proof sender is required.");
        if (timeoutMs <= 0) throw new IllegalArgumentException("Reconnect window must be positive.");
        if (scheduler == null) throw new IllegalArgumentException("A scheduler is required for the reconnect deadline.");
        this.outbound = outbound;
        this.inbound = inbound;
        this.lifecycle = lifecycle;
        this.sender = sender;
        this.onVerified = onVerified;
        this.onExpired = onExpired;
        this.timeoutMs = timeoutMs;
        this.scheduler = scheduler;
    }

    synchronized Phase phase() { return phase; }

    synchronized boolean isVerified() { return phase == Phase.VERIFIED; }

    /** Derive our proof from the outbound session and relay it as control kind 9. */
    synchronized void begin() throws Exception {
        if (closed) throw new IllegalStateException("Reconnect attempt is closed.");
        if (phase != Phase.IDLE) throw new IllegalStateException("A reconnect attempt is already in progress.");
        phase = Phase.SENDING_PROOF;
        byte[] nonce = new byte[NONCE_BYTES];
        new java.security.SecureRandom().nextBytes(nonce);
        boolean nonZero = false;
        for (byte value : nonce) { if (value != 0) { nonZero = true; break; } }
        if (!nonZero) throw new IllegalStateException("Secure randomness produced an unusable reconnect nonce.");
        byte[] tag;
        byte[] payload = new byte[PAYLOAD_BYTES];
        byte[] body;
        try {
            tag = outbound.rejoinTag(nonce);
            if (tag == null || tag.length != TAG_BYTES) throw new IllegalStateException("Shared core returned a malformed rejoin proof tag.");
            payload[0] = BODY_TAG;
            System.arraycopy(nonce, 0, payload, 1, NONCE_BYTES);
            System.arraycopy(tag, 0, payload, 1 + NONCE_BYTES, TAG_BYTES);
            body = SereinCoreNative.encodeCallSetupBody(KIND_REJOIN_PROOF, PHASE_REJOIN_PROOF, payload);
            if (body == null || body.length != PAYLOAD_BYTES + 2 || (body[2] & 0xff) != (BODY_TAG & 0xff))
                throw new IllegalStateException("Shared core returned a malformed rejoin proof body.");
        } finally {
            java.util.Arrays.fill(nonce, (byte) 0);
            java.util.Arrays.fill(payload, (byte) 0);
        }
        sender.send(body);
        java.util.Arrays.fill(body, (byte) 0);
        phase = Phase.AWAITING_PEER;
        deadline = scheduler.schedule(
            () -> expire("the peer did not prove possession of the call keys inside the reconnect window"),
            timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS);
    }

    /**
     * Accept the peer's already signature-verified proof payload
     * {@code [0x52, nonce32, tag32]}. Returns true only when the attempt resumed.
     */
    boolean acceptPeerProof(byte[] payloadValue) throws Exception {
        synchronized (this) {
            if (closed) throw new IllegalStateException("Reconnect attempt is closed.");
            if (phase != Phase.AWAITING_PEER) return false;
        }
        if (payloadValue == null || payloadValue.length != PAYLOAD_BYTES || (payloadValue[0] & 0xff) != (BODY_TAG & 0xff))
            throw new IllegalArgumentException("Peer reconnect proof has an invalid shape.");
        byte[] nonce = java.util.Arrays.copyOfRange(payloadValue, 1, 1 + NONCE_BYTES);
        byte[] peerTag = java.util.Arrays.copyOfRange(payloadValue, 1 + NONCE_BYTES, PAYLOAD_BYTES);
        boolean matches;
        try {
            matches = inbound.verifyRejoin(nonce, peerTag);
        } finally {
            java.util.Arrays.fill(nonce, (byte) 0);
            java.util.Arrays.fill(peerTag, (byte) 0);
        }
        if (!matches) {
            expire("the peer could not prove possession of the same call key layers");
            return false;
        }
        return resume();
    }

    /** Leave the shared lifecycle's reconnect window; audio restart is the caller's job. */
    boolean resume() throws Exception {
        synchronized (this) {
            if (closed || phase != Phase.AWAITING_PEER) return false;
            phase = Phase.RESUMING;
            cancelDeadlineLocked();
        }
        try {
            if (onVerified != null) onVerified.run();
        } catch (Exception error) {
            expire("audio could not be restored after reconnect: " + (error.getMessage() == null ? "media failure" : error.getMessage()));
            return false;
        }
        synchronized (this) { phase = Phase.VERIFIED; }
        return true;
    }

    void expire(String reason) {
        synchronized (this) {
            if (phase == Phase.EXPIRED || phase == Phase.VERIFIED || phase == Phase.CANCELLED) return;
            phase = Phase.EXPIRED;
            cancelDeadlineLocked();
        }
        if (onExpired != null) onExpired.run(reason);
    }

    synchronized void cancel() {
        if (closed) return;
        cancelDeadlineLocked();
        if (phase != Phase.VERIFIED) phase = Phase.CANCELLED;
    }

    @Override
    public synchronized void close() {
        if (closed) return;
        cancelDeadlineLocked();
        closed = true;
        if (phase != Phase.VERIFIED) phase = Phase.CANCELLED;
    }

    private void cancelDeadlineLocked() {
        if (deadline != null) { deadline.cancel(false); deadline = null; }
    }
}
