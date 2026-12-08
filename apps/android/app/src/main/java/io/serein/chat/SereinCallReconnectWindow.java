package io.serein.chat;

import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * The single owner of Android's bounded reconnect window.
 *
 * The window opens the instant an authenticated call transport is lost: the shared
 * call lifecycle is put into its reconnect phase (timer paused, every setup gate
 * cleared), media is released, and a fresh QUIC/MOQT session is re-established. Only
 * once that new session exists can the reconnect proof be relayed — a proof sent over
 * the dead socket would be a lie — so {@link #onTransportLost} arms the deadline and
 * {@link #transportReady} performs the proof exchange.
 *
 * The call returns to Connected only through {@link #completeResume}, which requires
 * the peer to have proven the same two call key layers *and* the caller to have
 * reattached bidirectional audio.
 *
 * Deliberately free of Android framework types so the compile gate covers it.
 */
final class SereinCallReconnectWindow implements AutoCloseable {

    /** Shared lifecycle phase 3 = Connected; reconnect may only start from there. */
    static final int PHASE_CONNECTED = 3;
    static final long GRACE_MILLIS = 20_000L;

    interface Listener {
        void onReconnectStatus(String message);
        /**
         * The peer proved possession of the same call key layers. The implementation
         * must reattach media and then call {@link #completeResume()}; throwing ends
         * the call instead of showing a silent "connected" call.
         */
        void onReconnectVerified() throws Exception;
        /** The attempt failed; the caller must end the call truthfully. */
        void onReconnectExpired(String reason);
    }

    private final SereinCoreNative.CallLifecycle lifecycle;
    private final Listener listener;
    private final ScheduledExecutorService scheduler;
    private final long graceMillis;

    private SereinCallRejoinDriver driver;
    private SereinCallRejoinDriver.ProofSender sender;
    private ScheduledFuture<?> deadline;
    private boolean opened;
    private boolean closed;

    SereinCallReconnectWindow(SereinCoreNative.CallLifecycle lifecycle, Listener listener,
                              ScheduledExecutorService scheduler) {
        this(lifecycle, listener, scheduler, GRACE_MILLIS);
    }

    SereinCallReconnectWindow(SereinCoreNative.CallLifecycle lifecycle, Listener listener,
                              ScheduledExecutorService scheduler, long graceMillis) {
        if (lifecycle == null || listener == null || scheduler == null)
            throw new IllegalArgumentException("Shared lifecycle, listener and scheduler are required.");
        if (graceMillis <= 0) throw new IllegalArgumentException("Reconnect window must be positive.");
        this.lifecycle = lifecycle;
        this.listener = listener;
        this.scheduler = scheduler;
        this.graceMillis = graceMillis;
    }

    /**
     * Open the window on an authenticated transport loss. Returns true when the call may
     * stay alive in reconnect (media paused, gates cleared), false when the loss is not
     * resumable and the caller must fail closed immediately.
     */
    synchronized boolean onTransportLost(SereinCallRejoinDriver.ProofSender proofSender) {
        if (closed) return false;
        if (opened) return true;
        if (proofSender == null) return false;
        try {
            if (lifecycle.phase() != PHASE_CONNECTED) return false;
            lifecycle.beginReconnect();
        } catch (RuntimeException notConnected) {
            return false;
        }
        opened = true;
        sender = proofSender;
        if (deadline != null) deadline.cancel(false);
        deadline = scheduler.schedule(this::expireIfPending, graceMillis + 1_000L, TimeUnit.MILLISECONDS);
        listener.onReconnectStatus("RECONNECTING · MEDIA PAUSED: the authenticated QUIC/MOQT session dropped. "
                + "The connected timer is paused and every setup gate was cleared; this is not Connected. "
                + "Re-establishing the authenticated session before any call key is claimed.");
        return true;
    }

    /**
     * The replacement QUIC/MOQT session is authenticated. Send our proof over it and wait
     * for the peer's. Returns false when the proof could not even be relayed.
     */
    boolean transportReady(SereinCoreNative.CallMediaHandle outbound,
                           SereinCoreNative.CallMediaHandle inbound) {
        SereinCallRejoinDriver.ProofSender current;
        synchronized (this) {
            if (closed || !opened) return false;
            if (driver != null) return true;
            current = sender;
        }
        if (current == null) return false;
        try {
            SereinCallRejoinDriver fresh = new SereinCallRejoinDriver(outbound, inbound, lifecycle,
                    current, this::resumeVerified, this::expired, remainingMillis(), scheduler);
            synchronized (this) {
                if (closed) { fresh.close(); return false; }
                driver = fresh;
            }
            fresh.begin();
            listener.onReconnectStatus("RECONNECTING · PROVING CALL KEYS: this device proved it still holds both "
                    + "call key layers; the call resumes only after the peer proves the same and audio is reattached.");
            return true;
        } catch (Exception failure) {
            expired("the reconnect proof could not be relayed over the re-established session: "
                    + messageOf(failure));
            return false;
        }
    }

    /** Feed a peer proof payload already verified by the pinned call-control consumer. */
    boolean handlePeerProof(byte[] payload) {
        SereinCallRejoinDriver current;
        synchronized (this) { current = driver; }
        if (current == null) return false;
        try {
            return current.acceptPeerProof(payload);
        } catch (Exception failure) {
            expired("the peer reconnect proof could not be verified: " + messageOf(failure));
            return false;
        }
    }

    /**
     * The peer proved the call keys and audio is flowing again: resume the shared
     * lifecycle. This is the only place a reconnecting call may become Connected.
     */
    boolean completeResume() {
        synchronized (this) {
            if (closed || driver == null) return false;
        }
        try {
            lifecycle.resumeConnected();
            if (lifecycle.phase() != PHASE_CONNECTED)
                throw new IllegalStateException("shared lifecycle did not reach Connected after a verified resume");
        } catch (RuntimeException refused) {
            expired("the shared call lifecycle refused the resume: " + messageOf(refused));
            return false;
        }
        synchronized (this) {
            if (deadline != null) { deadline.cancel(false); deadline = null; }
            if (driver != null) { driver.close(); driver = null; }
            sender = null;
            closed = true;
        }
        return true;
    }

    synchronized boolean isAwaitingPeer() {
        return !closed && driver != null && driver.phase() == SereinCallRejoinDriver.Phase.AWAITING_PEER;
    }

    synchronized boolean isOpen() { return opened && !closed; }

    private long remainingMillis() { return Math.max(1_000L, graceMillis); }

    /** The peer proved the keys; media reattachment is the caller's job. */
    private void resumeVerified() throws Exception {
        listener.onReconnectVerified();
    }

    private void expired(String reason) {
        synchronized (this) {
            if (closed) return;
            closed = true;
            if (deadline != null) { deadline.cancel(false); deadline = null; }
            if (driver != null) { driver.close(); driver = null; }
            sender = null;
        }
        listener.onReconnectExpired(reason);
    }

    private void expireIfPending() {
        SereinCallRejoinDriver current;
        synchronized (this) { current = driver; }
        if (current != null) current.expire("the peer did not prove possession of the call keys inside the reconnect window");
    }

    /** Fail the window from the caller's side (transport could not be rebuilt, media failed). */
    void fail(String reason) { expired(reason); }

    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        if (deadline != null) { deadline.cancel(false); deadline = null; }
        if (driver != null) { driver.close(); driver = null; }
        sender = null;
    }

    private static String messageOf(Throwable failure) {
        return failure == null || failure.getMessage() == null ? "call-control failure" : failure.getMessage();
    }
}
