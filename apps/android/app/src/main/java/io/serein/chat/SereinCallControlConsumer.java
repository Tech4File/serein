package io.serein.chat;

import org.json.JSONObject;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Client-side verifier for server-routed QUIC/MOQT call-control events.
 * The transport supplies CallEvent objects; this class never opens HTTP or
 * WebSocket paths and never persists call keys or replay state.
 */
final class SereinCallControlConsumer implements AutoCloseable {
    private static final int MAX_WIRE_BYTES = 65_536;
    private static final int MAX_GUARDS = 64;

    interface PinnedIdentityResolver {
        PinnedDevice resolve(UUID userId, UUID deviceId) throws Exception;
    }

    static final class PinnedDevice {
        final UUID userId;
        final UUID deviceId;
        final byte[] signingPublicSec1;
        final byte[] signingFingerprint;
        final boolean pinned;

        PinnedDevice(UUID userId, UUID deviceId, byte[] signingPublicSec1,
                     byte[] signingFingerprint, boolean pinned) {
            this.userId = userId;
            this.deviceId = deviceId;
            this.signingPublicSec1 = signingPublicSec1 == null ? null : signingPublicSec1.clone();
            this.signingFingerprint = signingFingerprint == null ? null : signingFingerprint.clone();
            this.pinned = pinned;
        }
    }

    static final class VerifiedControl {
        final UUID callId;
        final long membershipEpoch;
        final UUID senderUserId;
        final UUID senderDeviceId;
        final UUID recipientDeviceId;
        final int kind;
        final int phase;
        final byte[] payload;

        VerifiedControl(UUID callId, long membershipEpoch, UUID senderUserId,
                        UUID senderDeviceId, UUID recipientDeviceId, int kind,
                        int phase, byte[] payload) {
            this.callId = callId;
            this.membershipEpoch = membershipEpoch;
            this.senderUserId = senderUserId;
            this.senderDeviceId = senderDeviceId;
            this.recipientDeviceId = recipientDeviceId;
            this.kind = kind;
            this.phase = phase;
            this.payload = payload.clone();
        }
    }

    private final UUID localDeviceId;
    private final byte[] localDeviceBytes;
    private final PinnedIdentityResolver identities;
    private final Map<String, SereinCoreNative.CallControlReplayGuard> guards = new HashMap<>();
    private boolean closed;

    SereinCallControlConsumer(UUID localDeviceId, PinnedIdentityResolver identities) {
        if (localDeviceId == null || identities == null) throw new IllegalArgumentException("Call-control consumer identity is required.");
        this.localDeviceId = localDeviceId;
        this.localDeviceBytes = uuidBytes(localDeviceId);
        this.identities = identities;
    }

    /** Returns null for ordinary lifecycle events; throws for untrusted controls. */
    synchronized VerifiedControl consume(JSONObject event) throws Exception {
        if (closed) throw new IllegalStateException("Call-control consumer is closed.");
        if (event == null || !"control".equals(event.optString("kind", ""))) return null;
        UUID callId = canonicalUuid(event.optString("call_id", null), "call ID");
        UUID senderUserId = canonicalUuid(event.optString("sender_user_id", null), "sender account ID");
        UUID senderDeviceId = canonicalUuid(event.optString("sender_device_id", null), "sender device ID");
        Object rawEpoch = event.opt("membership_epoch");
        if (!(rawEpoch instanceof Number)) throw new IllegalArgumentException("Call-control event epoch is missing.");
        long epoch = ((Number) rawEpoch).longValue();
        if (epoch <= 0 || senderDeviceId.equals(localDeviceId)) throw new IllegalArgumentException("Call-control event context is invalid.");

        PinnedDevice pinned = identities.resolve(senderUserId, senderDeviceId);
        if (pinned == null || !pinned.pinned || !senderUserId.equals(pinned.userId)
                || !senderDeviceId.equals(pinned.deviceId) || pinned.signingPublicSec1 == null
                || pinned.signingPublicSec1.length != 65 || pinned.signingFingerprint == null
                || pinned.signingFingerprint.length != 32) {
            throw new SecurityException("Call-control sender is not a locally pinned device identity.");
        }

        String payloadB64 = event.optString("control_payload_b64", "");
        byte[] wire;
        try { wire = java.util.Base64.getUrlDecoder().decode(payloadB64); }
        catch (IllegalArgumentException error) { throw new IllegalArgumentException("Call-control payload is not canonical base64url.", error); }
        if (wire.length == 0 || wire.length > MAX_WIRE_BYTES
                || !java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(wire).equals(payloadB64)) {
            Arrays.fill(wire, (byte) 0);
            throw new IllegalArgumentException("Call-control payload exceeds bounds or is noncanonical.");
        }

        String key = callId + "/" + epoch + "/" + senderDeviceId;
        SereinCoreNative.CallControlReplayGuard guard = guards.get(key);
        if (guard == null) {
            if (guards.size() >= MAX_GUARDS) { Arrays.fill(wire, (byte) 0); throw new IllegalStateException("Call-control replay guard capacity is exhausted."); }
            guard = SereinCoreNative.createCallControlReplayGuard(uuidBytes(callId), epoch,
                    localDeviceBytes, uuidBytes(senderDeviceId));
            guards.put(key, guard);
        }
        SereinCoreNative.CallControlEnvelope envelope = null;
        SereinCoreNative.CallSetupBody setup = null;
        byte[] expectedCall = uuidBytes(callId), expectedSender = uuidBytes(senderDeviceId);
        try {
            envelope = guard.verifyAndAccept(wire, pinned.signingPublicSec1, pinned.signingFingerprint);
            if (!Arrays.equals(envelope.callId, expectedCall) || envelope.membershipEpoch != epoch
                    || !Arrays.equals(envelope.senderDeviceId, expectedSender)
                    || !Arrays.equals(envelope.recipientDeviceId, localDeviceBytes)) {
                throw new SecurityException("Signed control metadata does not match its routed event.");
            }
            if (envelope.kind != 1 && envelope.kind != 2 && envelope.kind != 3 && envelope.kind != 9 && envelope.kind != 11 && envelope.kind != 12)
                throw new SecurityException("Unexpected call-control kind.");
            if (envelope.kind == 3) {
                if (envelope.body == null || envelope.body.length < 2 || envelope.body.length > 8192
                        || envelope.body[0] != 1 || envelope.body[1] < 1 || envelope.body[1] > 4)
                    throw new SecurityException("Unsupported room-control version, phase, or size.");
                return new VerifiedControl(callId, epoch, senderUserId, senderDeviceId,
                        localDeviceId, 3, envelope.body[1] & 255, envelope.body);
            }
            setup = SereinCoreNative.decodeCallSetupBody(envelope.kind, envelope.body);
            if ((envelope.kind == 1 && setup.phase != 1 && setup.phase != 2)
                    || (envelope.kind == 1 && setup.phase == 1
                        && ((setup.payload.length != 64 && setup.payload.length != 65)
                            || (setup.payload.length == 65 && ((setup.payload[64] & 0xff) == 0 || ((setup.payload[64] & 0xff) & ~3) != 0))))
                    || (envelope.kind == 2 && setup.phase != 1)
                    || (envelope.kind == 12 && (setup.phase != 1 || setup.payload.length != 2
                        || (setup.payload[0] != 1 && setup.payload[0] != 2)
                        || setup.payload[1] < 1 || setup.payload[1] > 4))
                    || (envelope.kind == 11 && ((setup.phase != 1 && setup.phase != 2) || setup.payload.length > 200))
                    || (envelope.kind == 9 && (setup.phase != 1
                        || setup.payload.length != SereinCallRejoinDriver.PAYLOAD_BYTES
                        || (setup.payload[0] & 0xff) != (SereinCallRejoinDriver.BODY_TAG & 0xff))))
                throw new SecurityException("Unsupported call setup phase.");
            return new VerifiedControl(callId, epoch, senderUserId, senderDeviceId,
                    localDeviceId, envelope.kind, setup.phase, setup.payload);
        } finally {
            Arrays.fill(wire, (byte) 0); Arrays.fill(expectedCall, (byte) 0); Arrays.fill(expectedSender, (byte) 0);
            Arrays.fill(pinned.signingPublicSec1, (byte) 0); Arrays.fill(pinned.signingFingerprint, (byte) 0);
            if (setup != null) Arrays.fill(setup.payload, (byte) 0);
            if (envelope != null) { Arrays.fill(envelope.callId, (byte) 0); Arrays.fill(envelope.senderDeviceId, (byte) 0); Arrays.fill(envelope.recipientDeviceId, (byte) 0); Arrays.fill(envelope.nonce, (byte) 0); Arrays.fill(envelope.body, (byte) 0); }
        }
    }

    synchronized void forgetCall(UUID callId) {
        if (callId == null) throw new IllegalArgumentException("Call ID is required.");
        String prefix = callId + "/";
        java.util.Iterator<Map.Entry<String, SereinCoreNative.CallControlReplayGuard>> iterator = guards.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<String, SereinCoreNative.CallControlReplayGuard> entry = iterator.next();
            if (entry.getKey().startsWith(prefix)) { entry.getValue().close(); iterator.remove(); }
        }
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        for (SereinCoreNative.CallControlReplayGuard guard : guards.values()) guard.close();
        guards.clear();
        Arrays.fill(localDeviceBytes, (byte) 0);
    }

    private static UUID canonicalUuid(String value, String label) {
        if (value == null) throw new IllegalArgumentException("Call event " + label + " is missing.");
        UUID parsed;
        try { parsed = UUID.fromString(value); }
        catch (IllegalArgumentException error) { throw new IllegalArgumentException("Call event " + label + " is invalid.", error); }
        if (!parsed.toString().equals(value.toLowerCase(Locale.ROOT))) throw new IllegalArgumentException("Call event " + label + " is not canonical.");
        return parsed;
    }

    private static byte[] uuidBytes(UUID value) {
        java.nio.ByteBuffer buffer = java.nio.ByteBuffer.allocate(16);
        buffer.putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits());
        return buffer.array();
    }
}
