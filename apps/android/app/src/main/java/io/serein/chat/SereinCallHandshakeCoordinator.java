package io.serein.chat;

import java.security.PrivateKey;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Endpoint-only two-layer call setup over the authenticated QUIC/MOQT control
 * stream. The caller must deliver returned signed envelopes over that session;
 * this coordinator never opens an alternate transport.
 */
final class SereinCallHandshakeCoordinator implements AutoCloseable {
    static final int KEY_SHARE = 1;
    static final int KEY_CONFIRMATION = 2;

    static final class Result {
        final byte[] outboundControl;
        final boolean mediaReady;
        Result(byte[] outbound, boolean ready) { outboundControl = outbound; mediaReady = ready; }
    }

    private final UUID callId;
    private final UUID localDeviceId;
    private final UUID peerDeviceId;
    private final long membershipEpoch;
    private final long envelopeMembershipEpoch;
    private final byte[] roomCommitment;
    private final int cipherSuite;
    private int videoProfile;
    private int mediaProfile;
    private final int localVideoCapabilities;
    private int peerVideoCapabilities;
    private final int localPlatform;
    private final int peerPlatform;
    private final boolean initiator;
    private final PrivateKey localSigningPrivateKey;
    private final byte[] localSigningPublicSec1;
    private final byte[] peerSigningPublicSec1;
    private final byte[] relayNonce;
    private final byte[] callIdBytes;
    private final byte[] localDeviceBytes;
    private final byte[] peerDeviceBytes;
    private final Map<Integer, SereinCoreNative.CallMediaHandle> media = new HashMap<>();

    private SereinCoreNative.CallEphemeralKeys ephemeral;
    private SereinCoreNative.CallHandshakeTranscript transcript;
    private SereinCoreNative.EstablishedCallHandshake established;
    private byte[] localLayer1, localLayer2, peerLayer1, peerLayer2;
    private byte[] localTranscriptSignature, peerTranscriptSignature;
    private boolean localSignatureSent;
    private boolean localConfirmationSent;
    private boolean ready;
    private boolean closed;

    SereinCallHandshakeCoordinator(UUID callId, UUID localDeviceId, UUID peerDeviceId,
            long membershipEpoch, int mediaMode, int mediaProfile, boolean initiator,
            byte[] relayNonce, byte[] localSigningPublicSec1,
            PrivateKey localSigningPrivateKey, byte[] peerSigningPublicSec1) {
        this(callId, localDeviceId, peerDeviceId, membershipEpoch, mediaMode, mediaProfile, initiator,
                relayNonce, localSigningPublicSec1, localSigningPrivateKey, peerSigningPublicSec1, 0, 0, 0);
    }

    SereinCallHandshakeCoordinator(UUID callId, UUID localDeviceId, UUID peerDeviceId,
            long membershipEpoch, int mediaMode, int mediaProfile, boolean initiator,
            byte[] relayNonce, byte[] localSigningPublicSec1,
            PrivateKey localSigningPrivateKey, byte[] peerSigningPublicSec1,
            int localPlatform, int peerPlatform, int localVideoCapabilities) {
        this(callId, localDeviceId, peerDeviceId, membershipEpoch, membershipEpoch, null, mediaMode,
                mediaProfile, initiator, relayNonce, localSigningPublicSec1, localSigningPrivateKey,
                peerSigningPublicSec1, localPlatform, peerPlatform, localVideoCapabilities);
    }

    SereinCallHandshakeCoordinator(UUID callId, UUID localDeviceId, UUID peerDeviceId,
            long membershipEpoch, long envelopeMembershipEpoch, byte[] roomCommitment,
            int mediaMode, int mediaProfile, boolean initiator,
            byte[] relayNonce, byte[] localSigningPublicSec1,
            PrivateKey localSigningPrivateKey, byte[] peerSigningPublicSec1,
            int localPlatform, int peerPlatform, int localVideoCapabilities) {
        this(callId, localDeviceId, peerDeviceId, membershipEpoch, envelopeMembershipEpoch, roomCommitment,
                mediaMode, mediaProfile, SereinCoreNative.CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305, initiator,
                relayNonce, localSigningPublicSec1, localSigningPrivateKey, peerSigningPublicSec1,
                localPlatform, peerPlatform, localVideoCapabilities);
    }

    SereinCallHandshakeCoordinator(UUID callId, UUID localDeviceId, UUID peerDeviceId,
            long membershipEpoch, long envelopeMembershipEpoch, byte[] roomCommitment,
            int mediaMode, int mediaProfile, int cipherSuite, boolean initiator,
            byte[] relayNonce, byte[] localSigningPublicSec1,
            PrivateKey localSigningPrivateKey, byte[] peerSigningPublicSec1,
            int localPlatform, int peerPlatform, int localVideoCapabilities) {
        if (!SereinCoreNative.isCallSuiteImplemented(cipherSuite)) {
            throw new IllegalArgumentException("Requested call cipher suite is unknown or unsupported in this build.");
        }
        this.cipherSuite = cipherSuite;
        if (callId == null || localDeviceId == null || peerDeviceId == null || localDeviceId.equals(peerDeviceId)
                || membershipEpoch <= 0 || envelopeMembershipEpoch <= 0 || (mediaMode != 1 && mediaMode != 2)
                || (roomCommitment != null && (roomCommitment.length != 32 || allZero(roomCommitment)))
                || mediaProfile <= 0 || mediaProfile > 65535
                || relayNonce == null || relayNonce.length != 32 || allZero(relayNonce)
                || localSigningPublicSec1 == null || localSigningPublicSec1.length != 65
                || peerSigningPublicSec1 == null || peerSigningPublicSec1.length != 65
                || localPlatform < 0 || localPlatform > 3 || peerPlatform < 0 || peerPlatform > 3
                || localVideoCapabilities < 0 || localVideoCapabilities > 3 || (mediaMode == 1 && localVideoCapabilities != 0)
                || Arrays.equals(localSigningPublicSec1, peerSigningPublicSec1) || localSigningPrivateKey == null) {
            throw new IllegalArgumentException("Call handshake identity, mode, epoch, or nonce is invalid.");
        }
        this.callId = callId;
        this.localDeviceId = localDeviceId;
        this.peerDeviceId = peerDeviceId;
        this.membershipEpoch = membershipEpoch;
        this.envelopeMembershipEpoch = envelopeMembershipEpoch;
        this.roomCommitment = roomCommitment == null ? null : roomCommitment.clone();
        this.videoProfile = SereinCoreNative.callMediaVideoProfile(mediaProfile);
        if (SereinCoreNative.callMediaAudioProfile(mediaProfile) == 0 || (mediaMode == 1 && videoProfile != 0))
            throw new IllegalArgumentException("Call media profile is not canonical for this mode.");
        this.mediaProfile = mediaProfile;
        this.localPlatform = localPlatform;
        this.peerPlatform = peerPlatform;
        this.localVideoCapabilities = localVideoCapabilities;
        this.initiator = initiator;
        this.relayNonce = relayNonce.clone();
        this.localSigningPublicSec1 = localSigningPublicSec1.clone();
        this.localSigningPrivateKey = localSigningPrivateKey;
        this.peerSigningPublicSec1 = peerSigningPublicSec1.clone();
        callIdBytes = uuidBytes(callId);
        localDeviceBytes = uuidBytes(localDeviceId);
        peerDeviceBytes = uuidBytes(peerDeviceId);
    }

    /** Starts the endpoint handshake. Only public shares leave this endpoint. */
    synchronized byte[] start() {
        requireOpen();
        if (ephemeral != null) throw new IllegalStateException("Call setup was already started.");
        ephemeral = SereinCoreNative.createCallEphemeralKeys();
        localLayer1 = ephemeral.layer1Public();
        localLayer2 = ephemeral.layer2Public();
        byte[] shares = localVideoCapabilities == 0 ? concat(localLayer1, localLayer2)
                : concat(concat(localLayer1, localLayer2), new byte[] { (byte) localVideoCapabilities });
        byte[] body = null;
        try { body = SereinCoreNative.encodeCallSetupBody(KEY_SHARE, 1, shares); return signControl(KEY_SHARE, body); }
        finally { Arrays.fill(shares, (byte) 0); if (body != null) Arrays.fill(body, (byte) 0); }
    }

    /**
     * Accepts a control only after SereinCallControlConsumer has authenticated
     * its outer signature, pinned identity, exact route and replay nonce.
     */
    synchronized Result accept(SereinCallControlConsumer.VerifiedControl control) {
        requireOpen();
        if (control == null || !callId.equals(control.callId) || control.membershipEpoch != envelopeMembershipEpoch
                || !peerDeviceId.equals(control.senderDeviceId) || !localDeviceId.equals(control.recipientDeviceId)) {
            throw new SecurityException("Authenticated setup event does not match this call endpoint.");
        }
        if (control.kind == KEY_SHARE && control.phase == 1) {
            if (peerLayer1 != null || (control.payload.length != 64 && control.payload.length != 65))
                throw new SecurityException("Duplicate or malformed peer public shares.");
            peerLayer1 = Arrays.copyOfRange(control.payload, 0, 32);
            peerLayer2 = Arrays.copyOfRange(control.payload, 32, 64);
            peerVideoCapabilities = control.payload.length == 65 ? control.payload[64] & 255 : 0;
            int negotiated = SereinCoreNative.callMediaProfiles(localPlatform, peerPlatform,
                    localVideoCapabilities, peerVideoCapabilities);
            // Both endpoints derive the same audio-only profile when the video masks
            // have no intersection; no video session can then be created.
            mediaProfile = negotiated;
            videoProfile = SereinCoreNative.callMediaVideoProfile(negotiated);
            ensureTranscript();
            byte[] outbound = null;
            if (!localSignatureSent) {
                byte[] canonical = transcript.canonicalBytes();
                try { localTranscriptSignature = SereinDeviceCrypto.signCallHandshakeTranscript(localSigningPrivateKey, canonical); }
                catch (Exception error) { throw new IllegalStateException("Local call transcript signing failed.", error); }
                finally { Arrays.fill(canonical, (byte) 0); }
                byte[] canonicalHashInput = transcript.canonicalBytes();
                byte[] hash;
                try { hash = sha256(canonicalHashInput); }
                finally { Arrays.fill(canonicalHashInput, (byte) 0); }
                byte[] payload = concat(hash, localTranscriptSignature);
                byte[] body = SereinCoreNative.encodeCallSetupBody(KEY_SHARE, 2, payload);
                try { outbound = signControl(KEY_SHARE, body); localSignatureSent = true; }
                finally { Arrays.fill(hash, (byte) 0); Arrays.fill(payload, (byte) 0); Arrays.fill(body, (byte) 0); }
            }
            return new Result(outbound, false);
        }
        if (control.kind == KEY_SHARE && control.phase == 2) {
            if (localLayer1 == null || peerLayer1 == null || control.payload.length < 40 || control.payload.length > 104)
                throw new SecurityException("Peer transcript signature arrived before both public shares.");
            ensureTranscript();
            byte[] canonical = transcript.canonicalBytes();
            byte[] expectedHash = sha256(canonical);
            byte[] receivedHash = Arrays.copyOfRange(control.payload, 0, 32);
            Arrays.fill(canonical, (byte) 0);
            boolean transcriptMatches = constantTimeEquals(expectedHash, receivedHash);
            Arrays.fill(expectedHash, (byte) 0); Arrays.fill(receivedHash, (byte) 0);
            if (!transcriptMatches) throw new SecurityException("Peer signed a different call transcript.");
            if (peerTranscriptSignature != null) throw new SecurityException("Duplicate peer transcript signature.");
            peerTranscriptSignature = Arrays.copyOfRange(control.payload, 32, control.payload.length);
            if (localTranscriptSignature == null) throw new IllegalStateException("Local transcript signature is not ready.");
            int role = initiator ? 0 : 1;
            established = ephemeral.establish(transcript, role, localDeviceBytes,
                    initiator ? localSigningPublicSec1 : peerSigningPublicSec1,
                    initiator ? localTranscriptSignature : peerTranscriptSignature,
                    initiator ? peerSigningPublicSec1 : localSigningPublicSec1,
                    initiator ? peerTranscriptSignature : localTranscriptSignature);
            byte[] confirmation = established.makeKeyConfirmation(), body = null;
            try {
                body = SereinCoreNative.encodeCallSetupBody(KEY_CONFIRMATION, 1, confirmation);
                byte[] outbound = signControl(KEY_CONFIRMATION, body);
                localConfirmationSent = true;
                return new Result(outbound, false);
            } finally { Arrays.fill(confirmation, (byte) 0); if (body != null) Arrays.fill(body, (byte) 0); }
        }
        if (control.kind == KEY_CONFIRMATION && control.phase == 1) {
            if (established == null || !localConfirmationSent || control.payload.length != 64)
                throw new SecurityException("Peer key confirmation arrived before transcript authentication.");
            if (!established.verifyPeerKeyConfirmation(control.payload))
                throw new SecurityException("Peer failed two-layer call key confirmation.");
            if (roomCommitment == null) createMediaSessions();
            ready = true;
            return new Result(null, true);
        }
        throw new SecurityException("Unsupported call handshake control phase.");
    }

    synchronized SereinCoreNative.CallMediaHandle localOutboundMediaSession(int mediaKind) {
        return mediaSession(initiator ? 0 : 1, mediaKind);
    }

    synchronized SereinCoreNative.CallMediaHandle localInboundMediaSession(int mediaKind) {
        return mediaSession(initiator ? 1 : 0, mediaKind);
    }

    synchronized SereinCoreNative.CallMediaHandle mediaSession(int direction, int mediaKind) {
        requireOpen();
        if (!ready) throw new IllegalStateException("Call media is unavailable until both key-confirmation layers verify.");
        int key = (direction << 8) | mediaKind;
        SereinCoreNative.CallMediaHandle handle = media.get(key);
        if (handle == null) throw new IllegalArgumentException("Media direction or kind was not negotiated.");
        return handle;
    }

    synchronized SereinCoreNative.EstablishedCallHandshake establishedHandshake() {
        return !closed && ready ? established : null;
    }
    synchronized int videoProfile() { return isReady() ? videoProfile : 0; }
    synchronized int peerVideoCapabilities() { return peerVideoCapabilities; }
    synchronized int cipherSuite() { return cipherSuite; }
    synchronized boolean isReady() { return !closed && ready; }
    synchronized long membershipEpoch() { return membershipEpoch; }

    private void ensureTranscript() {
        if (transcript != null) return;
        if (localLayer1 == null || localLayer2 == null || peerLayer1 == null || peerLayer2 == null)
            throw new IllegalStateException("Both call endpoint public shares are required.");
        byte[] initiatorId = uuidBytes(initiator ? localDeviceId : peerDeviceId);
        byte[] responderId = uuidBytes(initiator ? peerDeviceId : localDeviceId);
        byte[] initiatorL1 = initiator ? localLayer1 : peerLayer1;
        byte[] initiatorL2 = initiator ? localLayer2 : peerLayer2;
        byte[] responderL1 = initiator ? peerLayer1 : localLayer1;
        byte[] responderL2 = initiator ? peerLayer2 : localLayer2;
        transcript = roomCommitment != null
                ? SereinCoreNative.createCallHandshakeTranscriptForRoomWithSuite(callIdBytes, membershipEpoch, relayNonce, mediaProfile, cipherSuite, roomCommitment,
                    initiatorId, initiatorL1, initiatorL2,
                    initiator ? localSigningPublicSec1 : peerSigningPublicSec1,
                    responderId, responderL1, responderL2,
                    initiator ? peerSigningPublicSec1 : localSigningPublicSec1)
                : SereinCoreNative.createCallHandshakeTranscriptWithSuite(callIdBytes, membershipEpoch, relayNonce, mediaProfile, cipherSuite,
                    initiatorId, initiatorL1, initiatorL2,
                    initiator ? localSigningPublicSec1 : peerSigningPublicSec1,
                    responderId, responderL1, responderL2,
                    initiator ? peerSigningPublicSec1 : localSigningPublicSec1);
        Arrays.fill(initiatorId, (byte) 0); Arrays.fill(responderId, (byte) 0);
    }

    private void createMediaSessions() {
        int[] kinds = videoProfile == 0 ? new int[] { 1 } : new int[] { 1, 2 };
        UUID initiatorId = initiator ? localDeviceId : peerDeviceId;
        UUID responderId = initiator ? peerDeviceId : localDeviceId;
        byte[] initiatorBytes = uuidBytes(initiatorId), responderBytes = uuidBytes(responderId);
        try {
            for (int direction = 0; direction <= 1; direction++) {
                for (int kind : kinds) {
                    int key = (direction << 8) | kind;
                    media.put(key, established.createMediaSession(
                            direction == 0 ? initiatorBytes : responderBytes,
                            direction == 0 ? responderBytes : initiatorBytes, direction, kind));
                }
            }
        } catch (RuntimeException failure) {
            for (SereinCoreNative.CallMediaHandle handle : media.values()) handle.close();
            media.clear();
            throw failure;
        } finally { Arrays.fill(initiatorBytes, (byte) 0); Arrays.fill(responderBytes, (byte) 0); }
    }

    private byte[] signControl(int kind, byte[] body) {
        byte[] nonce = new byte[32], signingBytes = null, signature = null;
        try {
            SereinDeviceCrypto.secureRandomBytes(nonce);
            signingBytes = SereinCoreNative.callControlSigningBytes(kind, callIdBytes,
                    envelopeMembershipEpoch, localDeviceBytes, peerDeviceBytes, nonce, body);
            signature = SereinDeviceCrypto.signCallHandshakeTranscript(localSigningPrivateKey, signingBytes);
            return SereinCoreNative.encodeSignedCallControl(kind, callIdBytes, envelopeMembershipEpoch,
                    localDeviceBytes, peerDeviceBytes, nonce, body, signature);
        } catch (Exception error) { throw new IllegalStateException("Could not sign outbound call setup control.", error); }
        finally {
            Arrays.fill(nonce, (byte) 0);
            if (signingBytes != null) Arrays.fill(signingBytes, (byte) 0);
            if (signature != null) Arrays.fill(signature, (byte) 0);
        }
    }

    private void requireOpen() { if (closed) throw new IllegalStateException("Call setup coordinator is closed."); }
    @Override public synchronized void close() {
        if (closed) return;
        closed = true; ready = false;
        for (SereinCoreNative.CallMediaHandle handle : media.values()) handle.close();
        media.clear();
        if (established != null) established.close();
        if (transcript != null) transcript.close();
        if (ephemeral != null) ephemeral.close();
        for (byte[] value : new byte[][] { relayNonce, roomCommitment, callIdBytes, localDeviceBytes, peerDeviceBytes,
                localSigningPublicSec1, peerSigningPublicSec1, localLayer1, localLayer2, peerLayer1,
                peerLayer2, localTranscriptSignature, peerTranscriptSignature }) {
            if (value != null) Arrays.fill(value, (byte) 0);
        }
    }

    private static byte[] uuidBytes(UUID value) {
        java.nio.ByteBuffer buffer = java.nio.ByteBuffer.allocate(16);
        buffer.putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits());
        return buffer.array();
    }
    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
    private static byte[] sha256(byte[] value) {
        try { return java.security.MessageDigest.getInstance("SHA-256").digest(value); }
        catch (java.security.GeneralSecurityException error) { throw new IllegalStateException("SHA-256 is unavailable.", error); }
    }
    private static boolean constantTimeEquals(byte[] left, byte[] right) {
        if (left.length != right.length) return false;
        int difference = 0;
        for (int i = 0; i < left.length; i++) difference |= left[i] ^ right[i];
        return difference == 0;
    }
    private static boolean allZero(byte[] value) {
        int aggregate = 0;
        for (byte item : value) aggregate |= item;
        return aggregate == 0;
    }
}
