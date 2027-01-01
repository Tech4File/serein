package io.serein.chat;

/** JNI bridge for shared Rust ratchets and endpoint-owned, handshake-gated call media sessions. Call E2EE keys never cross this bridge. */
final class SereinCoreNative {
    private static final boolean LOADED;
    static {
        boolean loaded;
        try { System.loadLibrary("serein_core_jni"); loaded = true; }
        catch (UnsatisfiedLinkError error) { loaded = false; }
        LOADED = loaded;
    }
    private static final long MONOTONIC_ORIGIN_NANOS = System.nanoTime();
    private SereinCoreNative() { }
    private static long monotonicMs() { return (System.nanoTime() - MONOTONIC_ORIGIN_NANOS) / 1_000_000L; }
    static boolean isLoaded() { return LOADED; }
    static String version() {
        requireLoaded();
        return nativeVersion();
    }
    static byte[] bootstrapServerIdentity(byte[] certificate) {
        requireLoaded();
        if (certificate == null || certificate.length < 160 || certificate.length > 232) throw new IllegalArgumentException("Server identity certificate length is invalid.");
        byte[] pin = nativeBootstrapServerIdentity(certificate);
        if (pin == null || pin.length != 94) throw new IllegalArgumentException("Server identity certificate is invalid; first pinning requires platform-validated HTTPS.");
        return pin;
    }
    static byte[] updateServerIdentity(byte[] certificate, byte[] currentPin) {
        requireLoaded();
        if (certificate == null || certificate.length < 160 || certificate.length > 232 || currentPin == null || currentPin.length != 94) throw new IllegalArgumentException("Server identity update input is invalid.");
        byte[] updated = nativeUpdateServerIdentity(certificate, currentPin.clone());
        if (updated == null || updated.length != 94) throw new IllegalArgumentException("Server identity update failed recovery-key, server-ID, or generation validation.");
        return updated;
    }
    static boolean verifyServerIdentityProof(byte[] certificate, byte[] challenge, byte[] signature) {
        requireLoaded();
        if (certificate == null || certificate.length < 160 || certificate.length > 232 || challenge == null || challenge.length < 16 || challenge.length > 64 || signature == null || signature.length < 8 || signature.length > 72) throw new IllegalArgumentException("Server identity proof input is invalid.");
        return nativeVerifyServerIdentityProof(certificate, challenge, signature);
    }
    static byte[] deriveChains(byte[] bootstrapSecret, byte[] sessionId, int initiatorDirection) {
        requireLoaded();
        byte[] result = nativeDeriveChains(bootstrapSecret, sessionId, initiatorDirection);
        if (result == null || result.length != 64) throw new IllegalStateException("Shared ratchet chain derivation failed.");
        return result;
    }
    static RatchetHandle createRatchet(byte[] sessionId, int sendDirection, byte[] sendChainKey, byte[] receiveChainKey) {
        requireLoaded();
        long handle = nativeCreateRatchet(sessionId, sendDirection, sendChainKey, receiveChainKey);
        if (handle == 0) throw new IllegalArgumentException("Shared ratchet state could not be created.");
        return new RatchetHandle(handle);
    }
    static RatchetHandle restoreRatchet(byte[] locallyDecryptedSnapshot) {
        requireLoaded();
        long handle = nativeRestoreRatchet(locallyDecryptedSnapshot);
        if (handle == 0) throw new IllegalArgumentException("Shared ratchet snapshot could not be restored.");
        return new RatchetHandle(handle);
    }

    static final class CallSetupBody {
        final int phase;
        final byte[] payload;
        CallSetupBody(int phase, byte[] payload) { this.phase = phase; this.payload = payload; }
    }

    /** Setup kinds this build may encode/decode: 1 key_share, 2 key_confirmation, 9 rejoin_proof,
     *  11 mutual audio readiness, 12 video keyframe. The shared core validates their bodies. */
    private static boolean isSetupKind(int kind) { return kind == 1 || kind == 2 || kind == 9 || kind == 11 || kind == 12; }

    static byte[] encodeCallSetupBody(int kind, int phase, byte[] payload) {
        requireLoaded();
        if (!isSetupKind(kind) || phase < 1 || phase > 255 || payload == null || payload.length < 1 || payload.length > 104)
            throw new IllegalArgumentException("Call setup body phase is malformed.");
        if (kind == 9 && (phase != 1 || payload.length != 65 || (payload[0] & 0xff) != 0x52))
            throw new IllegalArgumentException("Reconnect proof body must be phase 1 with a 0x52-tagged 65-byte payload.");
        byte[] result = nativeEncodeCallSetupBody(kind, phase, payload);
        if (result == null || result.length < 3 || result.length > 106) throw new IllegalArgumentException("Shared core rejected call setup body.");
        return result;
    }

    static CallSetupBody decodeCallSetupBody(int kind, byte[] body) {
        requireLoaded();
        if (!isSetupKind(kind) || body == null || body.length < 3 || body.length > 110)
            throw new IllegalArgumentException("Call setup body is malformed.");
        byte[] packed = nativeDecodeCallSetupBody(kind, body);
        if (packed == null || packed.length < 2 || packed.length > 105) throw new IllegalArgumentException("Shared core rejected call setup body.");
        return new CallSetupBody(packed[0] & 255, java.util.Arrays.copyOfRange(packed, 1, packed.length));
    }

    static byte[] encodeCallPublicShares(CallEphemeralKeys ephemeral) {
        if (ephemeral == null) throw new IllegalArgumentException("Call ephemeral keys are required.");
        byte[] first = ephemeral.layer1Public(), second = ephemeral.layer2Public(), payload = new byte[64];
        try {
            System.arraycopy(first, 0, payload, 0, 32); System.arraycopy(second, 0, payload, 32, 32);
            return encodeCallSetupBody(1, 1, payload);
        } finally { java.util.Arrays.fill(first, (byte) 0); java.util.Arrays.fill(second, (byte) 0); java.util.Arrays.fill(payload, (byte) 0); }
    }

    static byte[] encodeCallTranscriptSignature(byte[] canonicalTranscript, byte[] signatureDer) {
        if (canonicalTranscript == null || canonicalTranscript.length == 0 || canonicalTranscript.length > 4096
                || signatureDer == null || signatureDer.length < 8 || signatureDer.length > 72)
            throw new IllegalArgumentException("Call transcript signature input is malformed.");
        byte[] hash = null, payload = null;
        try {
            hash = java.security.MessageDigest.getInstance("SHA-256").digest(canonicalTranscript);
            payload = new byte[hash.length + signatureDer.length];
            System.arraycopy(hash, 0, payload, 0, hash.length); System.arraycopy(signatureDer, 0, payload, hash.length, signatureDer.length);
            return encodeCallSetupBody(1, 2, payload);
        } catch (java.security.GeneralSecurityException error) { throw new IllegalStateException("SHA-256 is unavailable.", error); }
        finally { if (hash != null) java.util.Arrays.fill(hash, (byte) 0); if (payload != null) java.util.Arrays.fill(payload, (byte) 0); }
    }

    static byte[] encodeCallKeyConfirmation(EstablishedCallHandshake handshake) {
        if (handshake == null) throw new IllegalArgumentException("Call handshake is required.");
        byte[] confirmation = handshake.makeKeyConfirmation();
        try { return encodeCallSetupBody(2, 1, confirmation); }
        finally { java.util.Arrays.fill(confirmation, (byte) 0); }
    }

    static byte[] callControlSigningBytes(int kind, byte[] callId, long epoch, byte[] sender, byte[] recipient, byte[] nonce, byte[] body) {
        requireLoaded(); validateCallControl(kind, callId, epoch, sender, recipient, nonce, body);
        byte[] result = nativeCallControlSigningBytes(kind, callId, epoch, sender, recipient, nonce, body);
        if (result == null) throw new IllegalArgumentException("Shared core rejected call-control signing fields.");
        return result;
    }

    static byte[] encodeSignedCallControl(int kind, byte[] callId, long epoch, byte[] sender, byte[] recipient,
            byte[] nonce, byte[] body, byte[] signatureDer) {
        requireLoaded(); validateCallControl(kind, callId, epoch, sender, recipient, nonce, body);
        if (signatureDer == null || signatureDer.length < 8 || signatureDer.length > 72) throw new IllegalArgumentException("Call-control signature is malformed.");
        byte[] result = nativeEncodeCallControl(kind, callId, epoch, sender, recipient, nonce, body, signatureDer);
        if (result == null) throw new IllegalArgumentException("Shared core rejected signed call-control envelope.");
        return result;
    }

    private static void validateCallControl(int kind, byte[] callId, long epoch, byte[] sender, byte[] recipient, byte[] nonce, byte[] body) {
        if (kind < 1 || kind > 12 || callId == null || callId.length != 16 || epoch <= 0
                || sender == null || sender.length != 16 || recipient == null || recipient.length != 16
                || nonce == null || nonce.length != 32 || body == null || body.length < 1 || body.length > 65536)
            throw new IllegalArgumentException("Call-control context or body is malformed.");
    }

    static CallControlReplayGuard createCallControlReplayGuard(byte[] callId, long epoch, byte[] localDevice, byte[] peerDevice) {
        requireLoaded();
        if (callId == null || callId.length != 16 || epoch <= 0 || localDevice == null || localDevice.length != 16
                || peerDevice == null || peerDevice.length != 16) throw new IllegalArgumentException("Call-control replay context is malformed.");
        long handle = nativeNewCallControlGuard(callId, epoch, localDevice, peerDevice);
        if (handle == 0) throw new IllegalArgumentException("Shared core rejected call-control replay context.");
        return new CallControlReplayGuard(handle);
    }

    static final class CallControlEnvelope {
        final int kind; final long membershipEpoch; final byte[] callId, senderDeviceId, recipientDeviceId, nonce, body;
        CallControlEnvelope(int kind, long epoch, byte[] callId, byte[] sender, byte[] recipient, byte[] nonce, byte[] body) {
            this.kind=kind; membershipEpoch=epoch; this.callId=callId; senderDeviceId=sender; recipientDeviceId=recipient; this.nonce=nonce; this.body=body;
        }
    }

    static final class CallControlReplayGuard implements AutoCloseable {
        private long handle;
        private CallControlReplayGuard(long value) { handle=value; }
        synchronized CallControlEnvelope verifyAndAccept(byte[] wire, byte[] senderSigningPublicSec1, byte[] pinnedFingerprint) {
            if (handle == 0) throw new IllegalStateException("Call-control replay guard is closed.");
            if (wire == null || wire.length > 65536 + 256 || senderSigningPublicSec1 == null || senderSigningPublicSec1.length != 65
                    || pinnedFingerprint == null || pinnedFingerprint.length != 32) throw new IllegalArgumentException("Signed call-control verification input is malformed.");
            byte[] packed=nativeVerifyCallControl(handle, wire, senderSigningPublicSec1, pinnedFingerprint);
            if(packed==null || packed.length<93) throw new IllegalArgumentException("Call-control signature, identity, context, or replay check failed.");
            java.nio.ByteBuffer b=java.nio.ByteBuffer.wrap(packed).order(java.nio.ByteOrder.BIG_ENDIAN);
            int kind=b.get()&255; long epoch=b.getLong(); byte[] call=new byte[16],sender=new byte[16],recipient=new byte[16],nonce=new byte[32];
            b.get(call);b.get(sender);b.get(recipient);b.get(nonce);long length=b.getInt()&0xffffffffL;
            if(kind<1||kind>12||epoch<=0||length<1||length>65536||length!=b.remaining()) throw new IllegalStateException("Shared core returned malformed call-control metadata.");
            byte[] body=new byte[(int)length];b.get(body);return new CallControlEnvelope(kind,epoch,call,sender,recipient,nonce,body);
        }
        @Override public synchronized void close(){if(handle!=0){nativeFreeCallControlGuard(handle);handle=0;}}
    }

    static CallHandshakeTranscript createCallHandshakeTranscriptForRoom(byte[] callId, long membershipEpoch, byte[] relayNonce,
            int mediaProfile, byte[] roomCommitment, byte[] initiatorDeviceId, byte[] initiatorLayer1Public, byte[] initiatorLayer2Public,
            byte[] initiatorSigningPublicSec1, byte[] responderDeviceId, byte[] responderLayer1Public,
            byte[] responderLayer2Public, byte[] responderSigningPublicSec1) {
        requireLoaded();
        if (callId == null || callId.length != 16 || membershipEpoch <= 0 || relayNonce == null || relayNonce.length != 32
                || roomCommitment == null || roomCommitment.length != 32
                || mediaProfile <= 0 || mediaProfile > 65535 || initiatorDeviceId == null || initiatorDeviceId.length != 16
                || responderDeviceId == null || responderDeviceId.length != 16 || initiatorLayer1Public == null || initiatorLayer1Public.length != 32
                || initiatorLayer2Public == null || initiatorLayer2Public.length != 32 || responderLayer1Public == null || responderLayer1Public.length != 32
                || responderLayer2Public == null || responderLayer2Public.length != 32 || initiatorSigningPublicSec1 == null || initiatorSigningPublicSec1.length != 65
                || responderSigningPublicSec1 == null || responderSigningPublicSec1.length != 65) throw new IllegalArgumentException("Room call transcript inputs are malformed.");
        long handle = nativeCreateCallTranscriptForRoom(callId, membershipEpoch, relayNonce, mediaProfile, roomCommitment,
                initiatorDeviceId, initiatorLayer1Public, initiatorLayer2Public, initiatorSigningPublicSec1,
                responderDeviceId, responderLayer1Public, responderLayer2Public, responderSigningPublicSec1);
        if (handle == 0) throw new IllegalArgumentException("Shared core rejected room call transcript fields.");
        return new CallHandshakeTranscript(handle);
    }

    static CallHandshakeTranscript createCallHandshakeTranscript(byte[] callId, long membershipEpoch, byte[] relayNonce,
            int mediaProfile, byte[] initiatorDeviceId, byte[] initiatorLayer1Public, byte[] initiatorLayer2Public,
            byte[] initiatorSigningPublicSec1, byte[] responderDeviceId, byte[] responderLayer1Public,
            byte[] responderLayer2Public, byte[] responderSigningPublicSec1) {
        requireLoaded();
        if (callId == null || callId.length != 16 || membershipEpoch <= 0 || relayNonce == null || relayNonce.length != 32
                || mediaProfile <= 0 || mediaProfile > 65535 || initiatorDeviceId == null || initiatorDeviceId.length != 16
                || responderDeviceId == null || responderDeviceId.length != 16 || initiatorLayer1Public == null || initiatorLayer1Public.length != 32
                || initiatorLayer2Public == null || initiatorLayer2Public.length != 32 || responderLayer1Public == null || responderLayer1Public.length != 32
                || responderLayer2Public == null || responderLayer2Public.length != 32 || initiatorSigningPublicSec1 == null || initiatorSigningPublicSec1.length != 65
                || responderSigningPublicSec1 == null || responderSigningPublicSec1.length != 65) throw new IllegalArgumentException("Call transcript inputs are malformed.");
        long handle = nativeCreateCallTranscript(callId, membershipEpoch, relayNonce, mediaProfile,
                initiatorDeviceId, initiatorLayer1Public, initiatorLayer2Public, initiatorSigningPublicSec1,
                responderDeviceId, responderLayer1Public, responderLayer2Public, responderSigningPublicSec1);
        if (handle == 0) throw new IllegalArgumentException("Shared core rejected call transcript fields.");
        return new CallHandshakeTranscript(handle);
    }

    static CallEphemeralKeys createCallEphemeralKeys() {
        requireLoaded();
        byte[] layer1 = new byte[32], layer2 = new byte[32];
        try {
            SereinDeviceCrypto.secureRandomBytes(layer1);
            SereinDeviceCrypto.secureRandomBytes(layer2);
            long handle = nativeCreateCallEphemeral(layer1, layer2);
            if (handle == 0) throw new IllegalStateException("Fresh independent call ephemeral keys were rejected.");
            try {
                byte[] publicKeys = nativeCallEphemeralPublic(handle);
                if (publicKeys == null || publicKeys.length != 64) throw new IllegalStateException("Shared core returned malformed call ephemeral keys.");
                return new CallEphemeralKeys(handle, publicKeys);
            } catch (RuntimeException failure) { nativeFreeCallEphemeral(handle); throw failure; }
        } finally { java.util.Arrays.fill(layer1, (byte) 0); java.util.Arrays.fill(layer2, (byte) 0); }
    }

    static final class CallHandshakeTranscript implements AutoCloseable {
        private long handle;
        private CallHandshakeTranscript(long value) { handle = value; }
        synchronized long requireOpen() { if (handle == 0) throw new IllegalStateException("Call transcript is closed."); return handle; }
        synchronized int cipherSuite() { return nativeCallTranscriptSuite(requireOpen()); }
        synchronized byte[] canonicalBytes() {
            byte[] result = nativeCopyCallTranscript(requireOpen());
            if (result == null || result.length < 200 || result.length > 4096) throw new IllegalStateException("Shared core returned malformed canonical call transcript bytes.");
            return result;
        }
        @Override public synchronized void close() { if (handle != 0) { nativeFreeCallTranscript(handle); handle = 0; } }
    }

    static final class CallEphemeralKeys implements AutoCloseable {
        private long handle;
        private final byte[] publicKeys;
        private CallEphemeralKeys(long value, byte[] keys) {
            if (keys == null || keys.length != 64) throw new IllegalStateException("Shared core returned malformed call ephemeral keys.");
            handle = value; publicKeys = keys;
        }
        synchronized long requireOpen() { if (handle == 0) throw new IllegalStateException("Call ephemeral keys are closed."); return handle; }
        byte[] layer1Public() { return java.util.Arrays.copyOfRange(publicKeys, 0, 32); }
        byte[] layer2Public() { return java.util.Arrays.copyOfRange(publicKeys, 32, 64); }
        synchronized EstablishedCallHandshake establish(CallHandshakeTranscript transcript, int role, byte[] localDeviceId,
                byte[] initiatorSigningPublic, byte[] initiatorSignature, byte[] responderSigningPublic, byte[] responderSignature) {
            long established = nativeEstablishCallHandshake(requireOpen(), transcript.requireOpen(), role, localDeviceId,
                    initiatorSigningPublic, initiatorSignature, responderSigningPublic, responderSignature);
            if (established == 0) throw new IllegalArgumentException("Signed call transcript, endpoint identity, or ephemeral-key agreement was rejected.");
            return new EstablishedCallHandshake(established);
        }
        @Override public synchronized void close() { if (handle != 0) { nativeFreeCallEphemeral(handle); handle = 0; } java.util.Arrays.fill(publicKeys, (byte) 0); }
    }

    static final class EstablishedCallHandshake implements AutoCloseable {
        private long handle;
        private EstablishedCallHandshake(long value) { handle = value; }
        private synchronized long requireOpen() { if (handle == 0) throw new IllegalStateException("Call handshake is closed."); return handle; }
        synchronized int cipherSuite() { return nativeCallHandshakeSuite(requireOpen()); }
        synchronized byte[] makeKeyConfirmation() {
            byte[] result = nativeMakeCallConfirmation(requireOpen());
            if (result == null || result.length != 64) throw new IllegalStateException("Call key confirmation could not be created.");
            return result;
        }
        synchronized boolean verifyPeerKeyConfirmation(byte[] confirmation) {
            if (confirmation == null || confirmation.length != 64) throw new IllegalArgumentException("Call confirmation must be 64 bytes.");
            return nativeVerifyCallConfirmation(requireOpen(), confirmation);
        }
        synchronized CallMediaHandle createMediaSession(byte[] senderDeviceId, byte[] recipientDeviceId, int direction, int mediaKind) {
            if (senderDeviceId == null || senderDeviceId.length != 16 || recipientDeviceId == null || recipientDeviceId.length != 16
                    || direction < 0 || direction > 1 || (mediaKind != 1 && mediaKind != 2)) throw new IllegalArgumentException("Call media session binding is malformed.");
            long media = nativeCreateConfirmedCallMedia(requireOpen(), senderDeviceId, recipientDeviceId, direction, mediaKind);
            if (media == 0) throw new IllegalStateException("Confirmed call media session could not be created for this device direction.");
            return new CallMediaHandle(media);
        }
        @Override public synchronized void close() { if (handle != 0) { nativeFreeCallHandshake(handle); handle = 0; } }
    }

    private static void requireLoaded() {
        if (!LOADED) throw new IllegalStateException("The shared Rust core native library is unavailable.");
    }

    /** Low-level crypto only: caller must provide authenticated independent call secrets and encoded frames. */
    static final class CallMediaHandle implements AutoCloseable {
        private long handle;
        private CallMediaHandle(long value) { handle = value; }
        private void requireOpen() { if (handle == 0) throw new IllegalStateException("Call media handle is closed."); }
        synchronized int cipherSuite() { requireOpen(); return nativeCallMediaSuite(handle); }
        /** Shared-core reconnect proof bound to this direction/track and a fresh nonce. */
        synchronized byte[] rejoinTag(byte[] nonce) {
            requireOpen();
            if (nonce == null || nonce.length != 32) throw new IllegalArgumentException("Rejoin nonce must be 32 bytes.");
            byte[] tag = new byte[32];
            int status = nativeCallMediaRejoinTag(handle, nonce, tag);
            if (status != 1) {
                java.util.Arrays.fill(tag, (byte) 0);
                throw new IllegalStateException("Shared core refused the call rejoin proof (" + status + ").");
            }
            return tag;
        }

        /**
         * Verify a peer reconnect proof in constant time inside shared core.
         * Returns true only when the peer still holds the same pair of call keys
         * for this direction, media kind, profile, and the fresh nonce.
         */
        synchronized boolean verifyRejoin(byte[] nonce, byte[] peerTag) {
            requireOpen();
            if (nonce == null || nonce.length != 32) throw new IllegalArgumentException("Rejoin nonce must be 32 bytes.");
            if (peerTag == null || peerTag.length != 32) throw new IllegalArgumentException("Peer rejoin tag must be 32 bytes.");
            int status = nativeCallMediaVerifyRejoin(handle, nonce, peerTag);
            if (status == 1) return true;
            if (status == 0) return false;
            throw new IllegalStateException("Shared core refused the peer rejoin proof (" + status + ").");
        }

        synchronized byte[] encryptEncodedFrame(byte[] encodedFrame) {
            requireOpen();
            if (encodedFrame == null) throw new IllegalArgumentException("Encoded frame is required.");
            byte[] result = nativeEncryptCallMedia(handle, encodedFrame);
            if (result == null || result.length < 69 + 32) throw new IllegalArgumentException("Two-layer frame encryption failed.");
            return result;
        }
        synchronized byte[] decryptEncodedFrame(byte[] wireFrame) {
            requireOpen();
            if (wireFrame == null) throw new IllegalArgumentException("Encrypted frame is required.");
            byte[] result = nativeDecryptCallMedia(handle, wireFrame);
            if (result == null) throw new IllegalArgumentException("Call, replay, or two-layer authentication check failed.");
            return result;
        }
        @Override public synchronized void close() {
            if (handle != 0) { nativeFreeCallMedia(handle); handle = 0; }
        }
    }

    static final class RatchetHandle implements AutoCloseable {
        private long handle;
        private RatchetHandle(long value) { handle = value; }
        private void requireOpen() { if (handle == 0) throw new IllegalStateException("Ratchet handle is closed."); }
        synchronized byte[] snapshot() {
            requireOpen();
            byte[] result = nativeSnapshotRatchet(handle);
            if (result == null) throw new IllegalStateException("Ratchet snapshot failed.");
            return result;
        }
        /** Returns fixed 22-byte header followed by AES-GCM ciphertext; nonce is supplied separately by the caller. */
        synchronized byte[] encrypt(byte[] nonce, byte[] plaintext, byte[] aad) {
            requireOpen();
            byte[] result = nativeEncryptRatchet(handle, nonce, plaintext, aad);
            if (result == null || result.length < 22 + 16) throw new IllegalArgumentException("Ratchet encryption failed.");
            return result;
        }
        synchronized byte[] decrypt(byte[] header, byte[] nonce, byte[] ciphertext, byte[] aad) {
            requireOpen();
            byte[] result = nativeDecryptRatchet(handle, header, nonce, ciphertext, aad);
            if (result == null) throw new IllegalArgumentException("Ratchet authentication or ordering failed.");
            return result;
        }
        @Override public synchronized void close() {
            if (handle != 0) { nativeFreeRatchet(handle); handle = 0; }
        }
    }

    private static native String nativeVersion();
    private static native byte[] nativeBootstrapServerIdentity(byte[] certificate);
    private static native byte[] nativeUpdateServerIdentity(byte[] certificate, byte[] pin);
    private static native boolean nativeVerifyServerIdentityProof(byte[] certificate, byte[] challenge, byte[] signature);
    private static native byte[] nativeDeriveChains(byte[] bootstrapSecret, byte[] sessionId, int initiatorDirection);
    private static native long nativeCreateRatchet(byte[] sessionId, int sendDirection, byte[] sendChainKey, byte[] receiveChainKey);
    private static native long nativeRestoreRatchet(byte[] snapshot);
    private static native byte[] nativeSnapshotRatchet(long handle);
    private static native byte[] nativeEncryptRatchet(long handle, byte[] nonce, byte[] plaintext, byte[] aad);
    private static native byte[] nativeDecryptRatchet(long handle, byte[] header, byte[] nonce, byte[] ciphertext, byte[] aad);
    private static native void nativeFreeRatchet(long handle);
    private static native byte[] nativeEncodeCallSetupBody(int kind, int phase, byte[] payload);
    private static native byte[] nativeDecodeCallSetupBody(int kind, byte[] body);
    static CallLifecycle createCallLifecycle(byte[] callId, byte[] localDeviceId) {
        requireLoaded();
        if (callId == null || callId.length != 16 || localDeviceId == null || localDeviceId.length != 16)
            throw new IllegalArgumentException("Call lifecycle identifiers must be 16 bytes.");
        long handle = nativeNewCallLifecycle(callId, localDeviceId);
        if (handle == 0) throw new IllegalArgumentException("Shared call lifecycle rejected its identifiers.");
        return new CallLifecycle(handle);
    }

    /** Shared-core call audio profile: 1 = Opus, 2 = raw PCM16. */
    static int callAudioProfile(int localPlatform, int peerPlatform) {
        int profile = nativeCallAudioProfile(localPlatform, peerPlatform);
        if (profile < 1) throw new IllegalArgumentException("Shared call audio profile was unavailable.");
        return profile;
    }

    static int callAudioFrameBytes(int profile) {
        int bytes = nativeCallAudioFrameBytes(profile);
        if (bytes < 0) throw new IllegalArgumentException("Call audio profile is out of range.");
        return bytes;
    }

    static final int VIDEO_PROFILE_VP8 = 1;
    static final int VIDEO_PROFILE_H264_AVCC = 2;
    static final int VIDEO_CAP_VP8 = 1;
    static final int VIDEO_CAP_H264_AVCC = 2;

    static int callMediaProfiles(int localPlatform, int peerPlatform, int localVideoCapabilities, int peerVideoCapabilities) {
        requireLoaded();
        int packed = nativeCallMediaProfiles(localPlatform, peerPlatform, localVideoCapabilities, peerVideoCapabilities);
        if (packed == 0) throw new IllegalArgumentException("Invalid call media capabilities.");
        return packed;
    }

    static int callMediaAudioProfile(int packed) { requireLoaded(); return nativeCallMediaAudioProfile(packed); }
    static int callMediaVideoProfile(int packed) { requireLoaded(); return nativeCallMediaVideoProfile(packed); }

    /** Frames an encoded payload; H.264 AVCC validation is performed in Rust. */
    static byte[] encodeVideoFrame(int profile, boolean keyframe, byte[] payload) {
        requireLoaded();
        if (payload == null) throw new IllegalArgumentException("A video payload is required.");
        byte[] frame = nativeEncodeVideoFrame(profile, keyframe, payload);
        if (frame == null) throw new IllegalArgumentException("Shared core rejected the video payload.");
        return frame;
    }

    static VideoReceiver createVideoReceiver(int profile) {
        requireLoaded();
        long handle = nativeNewVideoReceiver(profile);
        if (handle == 0) throw new IllegalArgumentException("Unsupported video profile.");
        return new VideoReceiver(handle);
    }

    static final class VideoFrame {
        final boolean keyframe;
        final byte[] payload;
        private VideoFrame(boolean keyframe, byte[] payload) { this.keyframe = keyframe; this.payload = payload; }
    }

    static final class VideoReceiver implements AutoCloseable {
        private long handle;
        private VideoReceiver(long value) { handle = value; }
        private void requireOpen() {
            if (handle == 0) throw new IllegalStateException("Video receiver is closed.");
        }
        /** Gate an authenticated, decrypted video frame. Null means waiting for a keyframe. */
        synchronized VideoFrame accept(byte[] frame) {
            requireOpen();
            if (frame == null) throw new IllegalArgumentException("A video frame is required.");
            byte[] result = nativeAcceptVideoFrame(handle, frame);
            if (result == null) throw new IllegalArgumentException("Shared core rejected the video frame.");
            if (result.length == 0) return null;
            try { return new VideoFrame(result[0] == 1, java.util.Arrays.copyOfRange(result, 1, result.length)); }
            finally { java.util.Arrays.fill(result, (byte) 0); }
        }
        synchronized int demand() { requireOpen(); return nativeVideoDemand(handle); }
        synchronized void noteDecodeFailure() {
            requireOpen();
            if (nativeVideoNoteDecodeFailure(handle) != 1) throw new IllegalStateException("Video failure report rejected.");
        }
        @Override public synchronized void close() {
            if (handle != 0) { nativeFreeVideoReceiver(handle); handle = 0; }
        }
    }

    static final class CallLifecycle implements AutoCloseable {
        private long handle;
        private CallLifecycle(long value) { handle = value; }
        private void open() { if (handle == 0) throw new IllegalStateException("Call lifecycle is closed."); }
        private void device(int operation, byte[] deviceId) {
            open(); if (deviceId == null || deviceId.length != 16) throw new IllegalArgumentException("Call device ID must be 16 bytes.");
            check(nativeCallLifecycleDevice(handle, operation, deviceId), operation == 1 ? "Invite delivery" : "Answer winner");
        }
        private void transition(int operation, long expectedEpoch, long peerEpoch, int endReason) {
            open(); check((int)nativeCallLifecycleTransition(handle, operation, expectedEpoch, peerEpoch, endReason, monotonicMs()), "Call lifecycle transition");
        }
        private static void check(int status, String action) {
            if (status == 1) return;
            switch (status) {
                case -1: throw new IllegalArgumentException(action + " received invalid input.");
                case -2: throw new IllegalStateException(action + " is not valid in this call state.");
                case -3: throw new SecurityException("The answer came from a device that was not invited.");
                case -4: throw new IllegalStateException("Authenticated setup or actual media readiness is incomplete.");
                case -5: throw new IllegalStateException("The bounded invited-device limit was reached.");
                default: throw new IllegalStateException(action + " failed in shared core.");
            }
        }
        synchronized int phase() { open(); return nativeCallLifecyclePhase(handle); }
        synchronized Long connectedElapsedMs() { open(); long value=nativeCallLifecycleTransition(handle,0,0,0,0,monotonicMs()); return value < 0 ? null : value; }
        synchronized void inviteDelivered(byte[] deviceId) { device(1, deviceId); }
        synchronized void answerWon(byte[] deviceId) { device(2, deviceId); }
        synchronized void peerIdentityVerified() { transition(1,0,0,0); }
        synchronized void verifyMembershipEpoch(long expected, long peer) { transition(2,expected,peer,0); }
        synchronized void confirmLayer1() { transition(3,0,0,0); }
        synchronized void confirmLayer2() { transition(4,0,0,0); }
        synchronized void mediaReady() { transition(5,0,0,0); }
        /** Record the peer's signed mutual media-readiness proof for this session. */
        synchronized void confirmMutualMedia() { transition(9,0,0,0); }
        /** True only when the mutual media proof is held for the current session. */
        synchronized boolean mutualMediaReady() { open(); return nativeCallLifecycleMutualMediaReady(handle) == 1; }
        synchronized void beginReconnect() { transition(6,0,0,0); }
        /** Reconnect resume; the shared core refuses it unless every gate was re-armed. */
        synchronized void resumeConnected() { transition(8,0,0,0); }
        synchronized void end(int reason) { transition(7,0,0,reason); }
        @Override public synchronized void close() { if (handle != 0) { nativeFreeCallLifecycle(handle); handle=0; } }
    }

    private static native long nativeNewCallLifecycle(byte[] callId, byte[] localDeviceId);
    private static native int nativeCallMediaRejoinTag(long handle, byte[] nonce, byte[] output);
    private static native int nativeCallMediaVerifyRejoin(long handle, byte[] nonce, byte[] peerTag);
    private static native int nativeCallAudioProfile(int localPlatform, int peerPlatform);
    private static native int nativeCallAudioFrameBytes(int profile);
    private static native int nativeCallMediaProfiles(int localPlatform, int peerPlatform, int localVideoCapabilities, int peerVideoCapabilities);
    private static native int nativeCallMediaAudioProfile(int packed);
    private static native int nativeCallMediaVideoProfile(int packed);
    private static native byte[] nativeEncodeVideoFrame(int profile, boolean keyframe, byte[] payload);
    private static native long nativeNewVideoReceiver(int profile);
    private static native byte[] nativeAcceptVideoFrame(long handle, byte[] frame);
    private static native int nativeVideoDemand(long handle);
    private static native int nativeVideoNoteDecodeFailure(long handle);
    private static native void nativeFreeVideoReceiver(long handle);
    private static native int nativeCallLifecycleMutualMediaReady(long handle);
    private static native int nativeCallLifecyclePhase(long handle);
    private static native int nativeCallLifecycleDevice(long handle, int operation, byte[] deviceId);
    private static native long nativeCallLifecycleTransition(long handle, int operation, long expectedEpoch, long peerEpoch, int endReason, long monotonicMs);
    private static native void nativeFreeCallLifecycle(long handle);

    private static native byte[] nativeCallControlSigningBytes(int kind, byte[] callId, long epoch, byte[] sender, byte[] recipient, byte[] nonce, byte[] body);
    private static native byte[] nativeEncodeCallControl(int kind, byte[] callId, long epoch, byte[] sender, byte[] recipient, byte[] nonce, byte[] body, byte[] signatureDer);
    private static native long nativeNewCallControlGuard(byte[] callId, long epoch, byte[] localDevice, byte[] peerDevice);
    private static native byte[] nativeVerifyCallControl(long guard, byte[] wire, byte[] senderPublicSec1, byte[] pinnedFingerprint);
    private static native void nativeFreeCallControlGuard(long guard);
    /* Mutual media readiness (RFC-independent, Serein protocol kind 11). */
    private static native long nativeMediaReadinessNew(int profile, int sampleRate, int frameBytes, byte[] nonce);
    private static native void nativeMediaReadinessFree(long handle);
    private static native byte[] nativeMediaReadinessDeclareBody(long handle);
    private static native byte[] nativeMediaReadinessProofBody(long handle, int decodedFrames);
    private static native int nativeMediaReadinessLocalReady(long handle, boolean encoderStarted, boolean decoderReady);
    private static native int nativeMediaReadinessAccept(long handle, int phase, byte[] payload);
    private static native int nativeMediaReadinessStatus(long handle);
    private static native byte[] nativeMediaReadinessNonce(long handle);

    static MediaReadiness createMediaReadiness(int profile, int sampleRate, int frameBytes, byte[] nonce) {
        requireLoaded();
        if (nonce == null || nonce.length != 32) throw new IllegalArgumentException("Media readiness nonce must be 32 bytes.");
        long handle = nativeMediaReadinessNew(profile, sampleRate, frameBytes, nonce);
        if (handle == 0) throw new IllegalArgumentException("Shared core rejected the media profile or nonce.");
        return new MediaReadiness(handle);
    }

    /**
     * One side of the mutual media-readiness handshake. Both endpoints declare the
     * audio profile they actually run, then each proves it decoded the other's audio.
     * Media keys never cross this boundary and nothing here can fabricate readiness:
     * the shared core decides, and `mediaReady()` in the lifecycle refuses to reach
     * Connected until {@link CallLifecycle#confirmMutualMedia()} was accepted.
     */
    static final class MediaReadiness implements AutoCloseable {
        static final int STATUS_LOCAL = 1;
        static final int STATUS_PEER_PROVEN = 2;
        static final int STATUS_MUTUAL = 4;
        private long handle;
        private MediaReadiness(long value) { handle = value; }
        private void open() { if (handle == 0) throw new IllegalStateException("Media readiness attempt is closed."); }
        private static void check(int status) {
            if (status > 0) return;
            switch (status) {
                case -1: throw new IllegalArgumentException("Media readiness received invalid input.");
                case -2: throw new SecurityException("The endpoints are running different audio profiles.");
                case -3: throw new IllegalStateException("A media-readiness message arrived out of order.");
                case -4: throw new IllegalStateException("Duplicate media-readiness message.");
                case -5: throw new SecurityException("A media-readiness proof echoed the wrong nonce.");
                case -6: throw new IllegalStateException("Media readiness is not ready yet.");
                case -7: throw new IllegalStateException("Media readiness already failed for this call.");
                default: throw new IllegalStateException("Media readiness failed in shared core.");
            }
        }
        synchronized int status() { open(); return nativeMediaReadinessStatus(handle); }
        synchronized boolean localReady() { return (status() & STATUS_LOCAL) != 0; }
        synchronized boolean peerProven() { return (status() & STATUS_PEER_PROVEN) != 0; }
        synchronized boolean mutual() { return (status() & STATUS_MUTUAL) != 0; }
        synchronized byte[] declareBody() { open(); return nativeMediaReadinessDeclareBody(handle); }
        synchronized byte[] proofBody(int decodedFrames) {
            open();
            if (decodedFrames < 1) throw new IllegalArgumentException("A readiness proof needs at least one decoded frame.");
            return nativeMediaReadinessProofBody(handle, decodedFrames);
        }
        synchronized void noteLocalReady(boolean encoderStarted, boolean decoderReady) {
            open(); check(nativeMediaReadinessLocalReady(handle, encoderStarted, decoderReady));
        }
        synchronized void accept(int phase, byte[] payload) {
            open(); check(nativeMediaReadinessAccept(handle, phase, payload));
        }
        synchronized byte[] nonce() { open(); return nativeMediaReadinessNonce(handle); }
        @Override public synchronized void close() { if (handle != 0) { nativeMediaReadinessFree(handle); handle=0; } }
    }

    private static native long nativeCreateCallTranscriptForRoom(byte[] callId, long epoch, byte[] relayNonce, int mediaProfile,
            byte[] roomCommitment, byte[] initiatorDevice, byte[] initiatorLayer1, byte[] initiatorLayer2, byte[] initiatorSigning,
            byte[] responderDevice, byte[] responderLayer1, byte[] responderLayer2, byte[] responderSigning);
    private static native long nativeCreateCallTranscript(byte[] callId, long epoch, byte[] relayNonce, int mediaProfile,
            byte[] initiatorDevice, byte[] initiatorLayer1, byte[] initiatorLayer2, byte[] initiatorSigning,
            byte[] responderDevice, byte[] responderLayer1, byte[] responderLayer2, byte[] responderSigning);
    private static native byte[] nativeCopyCallTranscript(long handle);
    private static native void nativeFreeCallTranscript(long handle);
    private static native long nativeCreateCallEphemeral(byte[] layer1Private, byte[] layer2Private);
    private static native byte[] nativeCallEphemeralPublic(long handle);
    private static native void nativeFreeCallEphemeral(long handle);
    private static native long nativeEstablishCallHandshake(long ephemeral, long transcript, int role, byte[] localDevice,
            byte[] initiatorSigning, byte[] initiatorSignature, byte[] responderSigning, byte[] responderSignature);
    private static native byte[] nativeMakeCallConfirmation(long handle);
    private static native boolean nativeVerifyCallConfirmation(long handle, byte[] confirmation);
    private static native long nativeCreateConfirmedCallMedia(long handshake, byte[] sender, byte[] recipient, int direction, int mediaKind);
    private static native void nativeFreeCallHandshake(long handle);
    private static native byte[] nativeEncryptCallMedia(long handle, byte[] encodedFrame);
    private static native byte[] nativeDecryptCallMedia(long handle, byte[] wireFrame);
    private static native void nativeFreeCallMedia(long handle);

    static final class CallMediaObject {
        final long objectId;
        final byte[] payload;
        CallMediaObject(long objectId, byte[] payload) { this.objectId = objectId; this.payload = payload; }
    }

    static CallMediaObject[] packetizeCallFrame(byte[] encryptedFrame, long firstObjectId) {
        requireLoaded();
        if (encryptedFrame == null || encryptedFrame.length < 101 || encryptedFrame.length > 2 * 1024 * 1024)
            throw new IllegalArgumentException("Encrypted call frame is outside packet bounds.");
        byte[] records = nativePacketizeCallFrame(encryptedFrame, firstObjectId);
        if (records == null) throw new IllegalArgumentException("Call frame packetization failed.");
        java.util.ArrayList<CallMediaObject> packets = new java.util.ArrayList<>();
        for (int offset = 0; offset < records.length;) {
            if (offset + 10 > records.length) throw new IllegalStateException("Truncated packet records.");
            long objectId = 0;
            for (int i = 0; i < 8; i++) objectId = (objectId << 8) | (records[offset + i] & 255L);
            offset += 8;
            int size = ((records[offset] & 255) << 8) | (records[offset + 1] & 255); offset += 2;
            if (size < 90 || size > 900 || offset + size > records.length) throw new IllegalStateException("Malformed packet record.");
            packets.add(new CallMediaObject(objectId, java.util.Arrays.copyOfRange(records, offset, offset + size))); offset += size;
        }
        return packets.toArray(new CallMediaObject[0]);
    }

    private static native byte[] nativeFrameMediaObjects(byte[] frame, long firstId, int mediaKind, byte[] call, long epoch, byte[] sender);
    private static native byte[] nativeExtractMediaObject(byte[] object, int mediaKind, byte[] call, long epoch, byte[] sender);
    private static native byte[] nativeFrameRoomMediaObjects(byte[] frame, long firstId, int mediaKind, int codecProfile, byte[] call, long epoch, byte[] sender);
    private static native byte[] nativeExtractRoomMediaObject(byte[] object, int mediaKind, int codecProfile, byte[] call, long epoch, byte[] sender);
    private static native long nativeNewRoomPacketReassembler();
    private static native byte[] nativePushRoomPacket(long handle, byte[] packet, long objectId, long monotonicMs);
    private static native void nativeFreeRoomPacketReassembler(long handle);

    static CallMediaObject[] frameRoomMediaObjects(byte[] frame, long firstId, int mediaKind, int codecProfile, java.util.UUID call, long epoch, java.util.UUID sender) {
        requireLoaded();
        byte[] records = nativeFrameRoomMediaObjects(frame, firstId, mediaKind, codecProfile, callUuidBytes(call), epoch, callUuidBytes(sender));
        if (records == null) throw new IllegalArgumentException("Shared-core room media object framing failed.");
        java.util.ArrayList<CallMediaObject> result = new java.util.ArrayList<>();
        try {
            for (int offset = 0; offset < records.length;) {
                if (offset + 10 > records.length) throw new IllegalStateException("Truncated room media object record.");
                long id = 0; for (int i = 0; i < 8; i++) id = (id << 8) | (records[offset + i] & 255L);
                offset += 8; int size = ((records[offset] & 255) << 8) | (records[offset + 1] & 255); offset += 2;
                if (size <= 48 || size > 948 || offset + size > records.length) throw new IllegalStateException("Invalid room media object record.");
                result.add(new CallMediaObject(id, java.util.Arrays.copyOfRange(records, offset, offset + size))); offset += size;
            }
            return result.toArray(new CallMediaObject[0]);
        } finally { java.util.Arrays.fill(records, (byte) 0); }
    }

    static byte[] extractRoomMediaObject(byte[] object, int mediaKind, int codecProfile, java.util.UUID call, long epoch, java.util.UUID sender) {
        requireLoaded();
        byte[] fragment = nativeExtractRoomMediaObject(object, mediaKind, codecProfile, callUuidBytes(call), epoch, callUuidBytes(sender));
        if (fragment == null) throw new SecurityException("Room media object did not match the subscribed room track.");
        return fragment;
    }

    static final class RoomPacketReassembler implements AutoCloseable {
        private long handle;
        RoomPacketReassembler() { requireLoaded(); handle = nativeNewRoomPacketReassembler(); if (handle == 0) throw new IllegalStateException("Room packet reassembler allocation failed."); }
        synchronized byte[] push(CallMediaObject object) {
            if (handle == 0) throw new IllegalStateException("Room packet reassembler is closed.");
            if (object == null || object.payload == null || object.payload.length == 0 || object.payload.length > 900)
                throw new IllegalArgumentException("Room object packet is invalid.");
            byte[] frame = nativePushRoomPacket(handle, object.payload, object.objectId, android.os.SystemClock.elapsedRealtime());
            if (frame == null) throw new IllegalArgumentException("Room packet reassembly failed.");
            return frame.length == 0 ? null : frame;
        }
        @Override public synchronized void close() { if (handle != 0) { nativeFreeRoomPacketReassembler(handle); handle = 0; } }
    }
    private static byte[] callUuidBytes(java.util.UUID value) {
        return java.nio.ByteBuffer.allocate(16).putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits()).array();
    }
    static CallMediaObject[] frameCallMediaObjects(byte[] frame, long firstId, java.util.UUID call, long epoch, java.util.UUID sender) {
        return frameCallMediaObjects(frame, firstId, 1, call, epoch, sender);
    }
    static CallMediaObject[] frameCallMediaObjects(byte[] frame, long firstId, int mediaKind, java.util.UUID call, long epoch, java.util.UUID sender) {
        requireLoaded();
        byte[] records = nativeFrameMediaObjects(frame, firstId, mediaKind, callUuidBytes(call), epoch, callUuidBytes(sender));
        if (records == null) throw new IllegalArgumentException("Shared-core media object framing failed.");
        java.util.ArrayList<CallMediaObject> result = new java.util.ArrayList<>();
        try {
            for (int offset = 0; offset < records.length;) {
                if (offset + 10 > records.length) throw new IllegalStateException("Truncated media object record.");
                long id = 0; for (int i = 0; i < 8; i++) id = (id << 8) | (records[offset + i] & 255L);
                offset += 8; int size = ((records[offset] & 255) << 8) | (records[offset + 1] & 255); offset += 2;
                if (size < 136 || size > 946 || offset + size > records.length) throw new IllegalStateException("Invalid media object record.");
                result.add(new CallMediaObject(id, java.util.Arrays.copyOfRange(records, offset, offset + size))); offset += size;
            }
            return result.toArray(new CallMediaObject[0]);
        } finally { java.util.Arrays.fill(records, (byte) 0); }
    }
    static byte[] extractCallMediaObject(byte[] object, java.util.UUID call, long epoch, java.util.UUID sender) {
        return extractCallMediaObject(object, 1, call, epoch, sender);
    }
    static byte[] extractCallMediaObject(byte[] object, int mediaKind, java.util.UUID call, long epoch, java.util.UUID sender) {
        requireLoaded();
        byte[] fragment = nativeExtractMediaObject(object, mediaKind, callUuidBytes(call), epoch, callUuidBytes(sender));
        if (fragment == null) throw new SecurityException("Media object did not match the subscribed call track.");
        return fragment;
    }

    static final class CallPacketReassembler implements AutoCloseable {
        private long handle;
        CallPacketReassembler() { requireLoaded(); handle = nativeNewCallPacketReassembler(); if (handle == 0) throw new IllegalStateException("Call packet reassembler allocation failed."); }
        synchronized byte[] push(CallMediaObject object) {
            if (handle == 0) throw new IllegalStateException("Call packet reassembler is closed.");
            if (object == null || object.payload == null || object.payload.length < 90 || object.payload.length > 900)
                throw new IllegalArgumentException("Call object packet is invalid.");
            byte[] frame = nativePushCallPacket(handle, object.payload, object.objectId, android.os.SystemClock.elapsedRealtime());
            if (frame == null) throw new IllegalArgumentException("Call packet reassembly failed.");
            return frame.length == 0 ? null : frame;
        }
        @Override public synchronized void close() { if (handle != 0) { nativeFreeCallPacketReassembler(handle); handle = 0; } }
    }

    private static native byte[] nativePacketizeCallFrame(byte[] encryptedFrame, long firstObjectId);
    private static native long nativeNewCallPacketReassembler();
    private static native byte[] nativePushCallPacket(long handle, byte[] packet, long objectId, long monotonicMs);
    private static native void nativeFreeCallPacketReassembler(long handle);

    private static native long nativeNewCallRoom(byte[] callId, byte[] localDeviceId, long epoch, byte[] commitment);
    private static native byte[] nativeCallRoomTip(long handle);
    private static native byte[] nativeCallRoomStage(long handle, byte[] candidateBody, byte[] pinBlock,
            byte[] layer1Private, byte[] layer2Private);
    private static native byte[] nativeCallRoomWrapFor(long handle, byte[] peerDeviceId, long handshakeHandle,
            byte[] nonce1, byte[] nonce2);
    private static native int nativeCallRoomInstallFrom(long handle, byte[] peerDeviceId, long handshakeHandle,
            byte[] envelope);
    private static native byte[] nativeCallRoomReadySigningBytes(long handle);
    private static native int nativeCallRoomAbort(long handle, long epoch, byte[] commitment);
    private static native int nativeCallRoomCommit(long handle, long epoch, byte[] commitment, byte[] proofBlock);
    private static native byte[] nativeCallRoomP256FixedSignature(byte[] derSignature);
    private static native byte[] nativeCallRoomSealForSignature(long handle, int mediaKind, int codecProfile,
            byte[] plaintext);
    private static native byte[] nativeCallRoomAttachSignature(long handle, byte[] sealedFrame, byte[] signatureDer);
    private static native byte[] nativeCallRoomOpen(long handle, int mediaKind, int codecProfile,
            byte[] senderDeviceId, byte[] frame);
    private static native void nativeFreeCallRoom(long handle);

    private static native byte[] nativeCallRoomCandidateEncode(long predecessorEpoch, byte[] predecessorCommitment,
            long targetEpoch, byte[] rosterBlock, byte[] routeBlock);
    private static native byte[] nativeCallRoomBootstrapCommitment(byte[] callId, long epoch, byte[] rosterBlock);
    private static native byte[] nativeCallRoomKeyEnvelopeEncode(long targetEpoch, byte[] commitment,
            byte[] senderDeviceId, byte[] sealedEnvelope);
    private static native byte[] nativeCallRoomReadyEncode(long targetEpoch, byte[] commitment,
            byte[] fixedSignature);
    private static native byte[] nativeCallRoomCommitEncode(long predecessorEpoch, byte[] predecessorCommitment,
            long targetEpoch, byte[] targetCommitment);
    private static native int nativeCallRoomControlPhase(byte[] body);
    private static native byte[] nativeCallRoomCandidateInspect(byte[] body);
    private static native byte[] nativeCallRoomCandidateRosterCopy(byte[] body, int index);
    private static native byte[] nativeCallRoomCandidateRouteMeta(byte[] body, int index);
    private static native byte[] nativeCallRoomCandidateRouteRecipientCopy(byte[] body, int routeIndex,
            int recipientIndex);
    private static native byte[] nativeCallRoomKeyEnvelopeInspect(byte[] body);
    private static native byte[] nativeCallRoomReadyInspect(byte[] body);
    private static native byte[] nativeCallRoomCommitInspect(byte[] body);

    /**
     * Staged endpoint sender-key room runtime. All wrapping, epoch gating and
     * media sealing stay inside shared core; sender keys never cross this bridge.
     */
    static final class CallRoomRuntime implements AutoCloseable {
        private long handle;
        private CallRoomRuntime(long value) { handle = value; }
        private void open() { if (handle == 0) throw new IllegalStateException("Room media runtime is closed."); }
        synchronized int cipherSuite() { open(); return nativeCallRoomSuite(handle); }
        synchronized long epoch() { open(); return readLong(nativeCallRoomTip(handle), 0); }
        synchronized byte[] commitment() { open(); byte[] packed = nativeCallRoomTip(handle); return java.util.Arrays.copyOfRange(packed, 8, 40); }
        synchronized byte[] stage(byte[] candidateBody, byte[] pinBlock, byte[] layer1Private, byte[] layer2Private) {
            open();
            byte[] packed = nativeCallRoomStage(handle, candidateBody, pinBlock, layer1Private, layer2Private);
            if (packed == null || packed.length != 40) throw new IllegalStateException("Room candidate staging failed.");
            return packed;
        }
        synchronized byte[] wrapFor(byte[] peerDeviceId, EstablishedCallHandshake pair, byte[] nonce1, byte[] nonce2) {
            open();
            if (pair == null || pair.handle == 0) throw new IllegalArgumentException("Confirmed pair handshake is required.");
            byte[] envelope = nativeCallRoomWrapFor(handle, peerDeviceId, pair.handle, nonce1, nonce2);
            if (envelope == null || envelope.length != 177) throw new IllegalStateException("Room sender-key wrap failed.");
            return envelope;
        }
        synchronized void installFrom(byte[] peerDeviceId, EstablishedCallHandshake pair, byte[] envelope) {
            open();
            if (pair == null || pair.handle == 0) throw new IllegalArgumentException("Confirmed pair handshake is required.");
            int status = nativeCallRoomInstallFrom(handle, peerDeviceId, pair.handle, envelope);
            if (status != 1) throw new IllegalStateException("Room sender-key install failed (" + status + ").");
        }
        synchronized byte[] readySigningBytes() {
            open();
            byte[] out = nativeCallRoomReadySigningBytes(handle);
            if (out == null) throw new IllegalStateException("Room readiness bytes are not ready.");
            return out;
        }
        synchronized boolean abort(long epoch, byte[] commitment) {
            open(); return nativeCallRoomAbort(handle, epoch, commitment) == 1;
        }
        synchronized void commit(long epoch, byte[] commitment, byte[] proofBlock) {
            open();
            int status = nativeCallRoomCommit(handle, epoch, commitment, proofBlock);
            if (status != 1) throw new IllegalStateException("Room commit was rejected (" + status + ").");
        }
        synchronized byte[] sealForSignature(int mediaKind, int codecProfile, byte[] plaintext) {
            open();
            byte[] packed = nativeCallRoomSealForSignature(handle, mediaKind, codecProfile, plaintext);
            if (packed == null || packed.length < 5) throw new IllegalStateException("Room frame sealing failed.");
            return packed;
        }
        synchronized byte[] attachSignature(byte[] sealedFrame, byte[] signatureDer) {
            open();
            byte[] signed = nativeCallRoomAttachSignature(handle, sealedFrame, signatureDer);
            if (signed == null) throw new IllegalStateException("Room frame signature was rejected.");
            return signed;
        }
        synchronized byte[] open(int mediaKind, int codecProfile, byte[] senderDeviceId, byte[] frame) {
            open();
            byte[] plaintext = nativeCallRoomOpen(handle, mediaKind, codecProfile, senderDeviceId, frame);
            if (plaintext == null) throw new SecurityException("Room frame authentication or authorization failed.");
            return plaintext;
        }
        @Override public synchronized void close() { if (handle != 0) { nativeFreeCallRoom(handle); handle = 0; } }
    }

    static CallRoomRuntime createCallRoom(byte[] callId, byte[] localDeviceId, long epoch, byte[] commitment) {
        return createCallRoomWithSuite(callId, localDeviceId, epoch, commitment,
                CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305);
    }

    static CallRoomRuntime createCallRoomWithSuite(byte[] callId, byte[] localDeviceId, long epoch,
            byte[] commitment, int cipherSuite) {
        requireLoaded();
        if (callId == null || callId.length != 16 || localDeviceId == null || localDeviceId.length != 16
                || epoch <= 0 || commitment == null || commitment.length != 32
                || !isCallSuiteImplemented(cipherSuite))
            throw new IllegalArgumentException("Room runtime identity, epoch tip, or cipher suite is invalid.");
        long handle = nativeNewCallRoomWithSuite(callId, localDeviceId, epoch, commitment, cipherSuite);
        if (handle == 0) throw new IllegalArgumentException("Shared core rejected the room runtime.");
        return new CallRoomRuntime(handle);
    }

    static byte[] callRoomCandidateEncode(long predecessorEpoch, byte[] predecessorCommitment, long targetEpoch,
            byte[] rosterBlock, byte[] routeBlock) {
        requireLoaded();
        byte[] out = nativeCallRoomCandidateEncode(predecessorEpoch, predecessorCommitment, targetEpoch,
                rosterBlock, routeBlock);
        if (out == null) throw new IllegalArgumentException("Room candidate encoding failed.");
        return out;
    }
    static byte[] callRoomBootstrapCommitment(byte[] callId, long epoch, byte[] rosterBlock) {
        requireLoaded();
        byte[] out = nativeCallRoomBootstrapCommitment(callId, epoch, rosterBlock);
        if (out == null || out.length != 32) throw new IllegalArgumentException("Room bootstrap commitment failed.");
        return out;
    }
    static byte[] callRoomKeyEnvelopeEncode(long targetEpoch, byte[] commitment, byte[] senderDeviceId,
            byte[] sealedEnvelope) {
        requireLoaded();
        byte[] out = nativeCallRoomKeyEnvelopeEncode(targetEpoch, commitment, senderDeviceId, sealedEnvelope);
        if (out == null) throw new IllegalArgumentException("Room key-envelope encoding failed.");
        return out;
    }
    static byte[] callRoomReadyEncode(long targetEpoch, byte[] commitment, byte[] fixedSignature) {
        requireLoaded();
        byte[] out = nativeCallRoomReadyEncode(targetEpoch, commitment, fixedSignature);
        if (out == null) throw new IllegalArgumentException("Room readiness encoding failed.");
        return out;
    }
    static byte[] callRoomCommitEncode(long predecessorEpoch, byte[] predecessorCommitment, long targetEpoch,
            byte[] targetCommitment) {
        requireLoaded();
        byte[] out = nativeCallRoomCommitEncode(predecessorEpoch, predecessorCommitment, targetEpoch, targetCommitment);
        if (out == null) throw new IllegalArgumentException("Room commit encoding failed.");
        return out;
    }
    static int callRoomControlPhase(byte[] body) { requireLoaded(); return nativeCallRoomControlPhase(body); }
    static byte[] callRoomCandidateInspect(byte[] body) { requireLoaded(); return nativeCallRoomCandidateInspect(body); }
    static byte[] callRoomCandidateRosterCopy(byte[] body, int index) { requireLoaded(); return nativeCallRoomCandidateRosterCopy(body, index); }
    static byte[] callRoomCandidateRouteMeta(byte[] body, int index) { requireLoaded(); return nativeCallRoomCandidateRouteMeta(body, index); }
    static byte[] callRoomCandidateRouteRecipientCopy(byte[] body, int routeIndex, int recipientIndex) {
        requireLoaded(); return nativeCallRoomCandidateRouteRecipientCopy(body, routeIndex, recipientIndex);
    }
    static byte[] callRoomKeyEnvelopeInspect(byte[] body) { requireLoaded(); return nativeCallRoomKeyEnvelopeInspect(body); }
    static byte[] callRoomReadyInspect(byte[] body) { requireLoaded(); return nativeCallRoomReadyInspect(body); }
    static byte[] callRoomCommitInspect(byte[] body) { requireLoaded(); return nativeCallRoomCommitInspect(body); }
    static byte[] callRoomP256FixedSignature(byte[] derSignature) {
        requireLoaded();
        byte[] out = nativeCallRoomP256FixedSignature(derSignature);
        if (out == null || out.length != 64) throw new IllegalArgumentException("P-256 signature conversion failed.");
        return out;
    }
    static final int CALL_SUITE_LEGACY_V1_AES256GCM_DUAL = 1;
    static final int CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 = 2;

    static int callSuiteSupportedMask() { requireLoaded(); return nativeCallSuiteSupportedMask(); }
    static int callSuiteKnownMask() { requireLoaded(); return nativeCallSuiteKnownMask(); }
    static boolean isCallSuiteImplemented(int suiteId) { requireLoaded(); return nativeCallSuiteIsImplemented(suiteId); }
    static boolean callSuiteDistinctAlgorithms(int suiteId) { requireLoaded(); return nativeCallSuiteDistinctAlgorithms(suiteId); }
    static int negotiateCallSuite(int localMask, int peerMask) {
        requireLoaded();
        int selected = nativeCallSuiteNegotiate(localMask, peerMask);
        if (selected <= 0) throw new IllegalArgumentException("Call cipher-suite negotiation failed closed (" + selected + ").");
        return selected;
    }

    static CallHandshakeTranscript createCallHandshakeTranscriptWithSuite(byte[] callId, long membershipEpoch, byte[] relayNonce,
            int mediaProfile, int cipherSuite, byte[] initiatorDeviceId, byte[] initiatorLayer1Public, byte[] initiatorLayer2Public,
            byte[] initiatorSigningPublicSec1, byte[] responderDeviceId, byte[] responderLayer1Public,
            byte[] responderLayer2Public, byte[] responderSigningPublicSec1) {
        requireLoaded();
        if (!isCallSuiteImplemented(cipherSuite))
            throw new IllegalArgumentException("Requested call cipher suite is reserved, unknown, or unimplemented.");
        long handle = nativeCreateCallTranscriptWithSuite(callId, membershipEpoch, relayNonce, mediaProfile, cipherSuite,
                initiatorDeviceId, initiatorLayer1Public, initiatorLayer2Public, initiatorSigningPublicSec1,
                responderDeviceId, responderLayer1Public, responderLayer2Public, responderSigningPublicSec1);
        if (handle == 0) throw new IllegalArgumentException("Shared core rejected suite-bound call transcript.");
        return new CallHandshakeTranscript(handle);
    }

    static CallHandshakeTranscript createCallHandshakeTranscriptForRoomWithSuite(byte[] callId, long membershipEpoch, byte[] relayNonce,
            int mediaProfile, int cipherSuite, byte[] roomCommitment, byte[] initiatorDeviceId, byte[] initiatorLayer1Public, byte[] initiatorLayer2Public,
            byte[] initiatorSigningPublicSec1, byte[] responderDeviceId, byte[] responderLayer1Public,
            byte[] responderLayer2Public, byte[] responderSigningPublicSec1) {
        requireLoaded();
        if (!isCallSuiteImplemented(cipherSuite))
            throw new IllegalArgumentException("Requested call cipher suite is reserved, unknown, or unimplemented.");
        long handle = nativeCreateCallTranscriptForRoomWithSuite(callId, membershipEpoch, relayNonce, mediaProfile, cipherSuite, roomCommitment,
                initiatorDeviceId, initiatorLayer1Public, initiatorLayer2Public, initiatorSigningPublicSec1,
                responderDeviceId, responderLayer1Public, responderLayer2Public, responderSigningPublicSec1);
        if (handle == 0) throw new IllegalArgumentException("Shared core rejected suite-bound room call transcript.");
        return new CallHandshakeTranscript(handle);
    }

    private static native int nativeCallSuiteSupportedMask();
    private static native int nativeCallSuiteKnownMask();
    private static native boolean nativeCallSuiteIsImplemented(int suiteId);
    private static native boolean nativeCallSuiteDistinctAlgorithms(int suiteId);
    private static native int nativeCallSuiteNegotiate(int localMask, int peerMask);
    private static native long nativeCreateCallTranscriptWithSuite(byte[] callId, long epoch, byte[] relayNonce, int mediaProfile, int cipherSuite,
            byte[] initiatorDevice, byte[] initiatorLayer1, byte[] initiatorLayer2, byte[] initiatorSigning,
            byte[] responderDevice, byte[] responderLayer1, byte[] responderLayer2, byte[] responderSigning);
    private static native long nativeCreateCallTranscriptForRoomWithSuite(byte[] callId, long epoch, byte[] relayNonce, int mediaProfile, int cipherSuite, byte[] commitment,
            byte[] initiatorDevice, byte[] initiatorLayer1, byte[] initiatorLayer2, byte[] initiatorSigning,
            byte[] responderDevice, byte[] responderLayer1, byte[] responderLayer2, byte[] responderSigning);
    private static native int nativeCallTranscriptSuite(long handle);
    private static native int nativeCallHandshakeSuite(long handle);
    private static native int nativeCallMediaSuite(long handle);
    private static native int nativeCallRoomSuite(long handle);
    private static native long nativeNewCallRoomWithSuite(byte[] callId, byte[] localDeviceId, long epoch,
            byte[] commitment, int cipherSuite);

    private static long readLong(byte[] packed, int offset) {
        long value = 0; for (int i = 0; i < 8; i++) value = (value << 8) | (packed[offset + i] & 255L);
        return value;
    }
}
