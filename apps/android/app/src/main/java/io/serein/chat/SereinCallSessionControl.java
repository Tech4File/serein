package io.serein.chat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/** Signed lifecycle controls over the authenticated QUIC/MOQT session only. */
final class SereinCallSessionControl implements AutoCloseable {
    static final long HUB_EVENT_TYPE = 0x3f02L;
    private static final String UUID_RE = "(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
    private static final int MAX_EVENT_BYTES = 65_536;

    private final KeyPair signingPair;
    private final byte[] localDevice;
    private final SereinCallNativeTransport transport;
    private boolean closed;
    private String lastRecipientDeviceId;

    synchronized String lastRecipientDeviceId() { return lastRecipientDeviceId; }

    SereinCallSessionControl(KeyPair signingPair, String localDeviceId, SereinCallNativeTransport transport) {
        if (signingPair == null || localDeviceId == null || transport == null) throw new IllegalArgumentException("Call control identity and QUIC transport are required.");
        this.signingPair = signingPair;
        this.localDevice = uuidBytes(localDeviceId, "local device ID");
        this.transport = transport;
    }

    synchronized UUID createOneToOne(UUID callId, String recipientUserId, List<String> recipientDeviceIds, int mediaMode) throws Exception {
        requireOpen();
        if (callId == null || mediaMode != 1 && mediaMode != 2) throw new IllegalArgumentException("Call ID or media mode is invalid.");
        byte[] user = uuidBytes(recipientUserId, "recipient account ID");
        if (recipientDeviceIds == null || recipientDeviceIds.isEmpty() || recipientDeviceIds.size() > 32) {
            Arrays.fill(user, (byte) 0);
            throw new IllegalArgumentException("No active recipient device is available.");
        }
        List<String> sorted = new ArrayList<>(recipientDeviceIds);
        sorted.sort(String.CASE_INSENSITIVE_ORDER);
        Set<String> unique = new HashSet<>();
        for (String id : sorted) {
            uuidBytes(id, "recipient device ID");
            if (!unique.add(id.toLowerCase(Locale.ROOT)) || id.equalsIgnoreCase(uuidString(localDevice))) {
                Arrays.fill(user, (byte) 0);
                throw new IllegalArgumentException("Recipient devices must be unique remote devices.");
            }
        }
        byte[] body = new byte[19];
        body[0] = 1; body[1] = (byte) mediaMode; body[2] = 1;
        System.arraycopy(user, 0, body, 3, 16);
        try {
            lastRecipientDeviceId = sorted.get(0);
            send(4, callId, 1, lastRecipientDeviceId, body);
            return callId;
        } finally { Arrays.fill(user, (byte) 0); Arrays.fill(body, (byte) 0); }
    }

    synchronized void answerInvite(JSONObject event, boolean video) throws Exception { sendInviteAction(5, event, video); }
    synchronized void declineInvite(JSONObject event) throws Exception { sendInviteAction(6, event, false); }
    synchronized void endCall(UUID callId, long epoch, String remoteDeviceId) throws Exception {
        send(8, callId, epoch, remoteDeviceId, new byte[] { 1 });
    }
    synchronized void leaveCall(UUID callId, long epoch, String remoteDeviceId) throws Exception {
        send(7, callId, epoch, remoteDeviceId, new byte[] { 1 });
    }

    /**
     * Relay one reconnect proof (kind 9) to the peer device. The body is the shared
     * core's canonical {@code [1, 1, 0x52, nonce32, tag32]} and is never built here.
     */
    synchronized void sendRejoinProof(UUID callId, long epoch, String remoteDeviceId, byte[] body) throws Exception {
        requireOpen();
        if (body == null || body.length != SereinCallRejoinDriver.PAYLOAD_BYTES + 2
                || body[0] != 1 || body[1] != SereinCallRejoinDriver.PHASE_REJOIN_PROOF
                || (body[2] & 0xff) != (SereinCallRejoinDriver.BODY_TAG & 0xff))
            throw new IllegalArgumentException("Reconnect proof body must be the shared core's canonical kind-9 payload.");
        send(9, callId, epoch, remoteDeviceId, body);
    }

    synchronized void sendVideoKeyframeRequest(UUID callId, long epoch, UUID remoteDeviceId, int reason) throws Exception {
        byte[] body = SereinCoreNative.encodeCallSetupBody(12, 1, new byte[] {
                (byte) SereinCoreNative.VIDEO_PROFILE_H264_AVCC, (byte) reason });
        try { send(12, callId, epoch, remoteDeviceId.toString(), body); }
        finally { Arrays.fill(body, (byte) 0); }
    }

    synchronized void sendMediaReadiness(UUID callId, long epoch, String remoteDeviceId, byte[] body) throws Exception {
        if (body == null || body.length < 3 || body.length > 202 || body[0] != 1 || (body[1] != 1 && body[1] != 2))
            throw new IllegalArgumentException("Invalid shared-core media readiness body.");
        send(11, callId, epoch, remoteDeviceId, body);
    }

    synchronized void addMember(UUID callId, long epoch, String targetUserId, String recipientDeviceId) throws Exception {
        requireOpen();
        byte[] target = uuidBytes(targetUserId, "target account ID");
        byte[] body = new byte[17];
        body[0] = 1;
        System.arraycopy(target, 0, body, 1, 16);
        try { send(10, callId, epoch, recipientDeviceId, body); }
        finally { Arrays.fill(target, (byte) 0); Arrays.fill(body, (byte) 0); }
    }

    synchronized void sendRoomControl(UUID callId, long epoch, String recipientDeviceId, byte[] body) throws Exception {
        requireOpen();
        if (body == null || body.length < 2 || body.length > 8192 || body[0] != 1 || body[1] < 1 || body[1] > 4)
            throw new IllegalArgumentException("Invalid room-control body.");
        send(3, callId, epoch, recipientDeviceId, body);
    }

    synchronized void sendSignedControlWire(byte[] signedWire) throws Exception {
        requireOpen();
        if (signedWire == null || signedWire.length == 0 || signedWire.length > 45 * 1024)
            throw new IllegalArgumentException("Signed control wire is invalid.");
        transport.sendCallControl(signedWire);
    }

    private static final int ACCEPT_AS_REQUESTED = 1;
    private static final int ACCEPT_AUDIO_ONLY = 2;

    private void sendInviteAction(int kind, JSONObject event, boolean video) throws Exception {
        requireOpen();
        if (event == null || !"invite".equals(event.optString("kind")) || !UUID_RE.matches(event.optString("caller_device_id")))
            throw new IllegalArgumentException("Incoming invite route is invalid.");
        UUID callId = UUID.fromString(event.getString("call_id"));
        long epoch = event.getLong("membership_epoch");
        int intent = kind == 5 && !video && "video".equals(event.optString("media_mode"))
                ? ACCEPT_AUDIO_ONLY : ACCEPT_AS_REQUESTED;
        send(kind, callId, epoch, event.getString("caller_device_id"), new byte[] { (byte) intent });
    }

    private void send(int kind, UUID callId, long epoch, String recipientDeviceId, byte[] body) throws Exception {
        requireOpen();
        // 4..12: create/accept/decline/leave/end, rejoin proof, add member, media
        // readiness, video keyframe request. The shared core validates every body; this
        // guard must never be narrower than the kind space or whole features die
        // silently on Android.
        if (!(kind == 3 || (kind >= 4 && kind <= 12)) || callId == null || epoch < 1 || body == null || body.length < 1 || body.length > 65_536)
            throw new IllegalArgumentException("Signed call-control fields are invalid.");
        byte[] call = uuidBytes(callId.toString(), "call ID");
        byte[] recipient = uuidBytes(recipientDeviceId, "recipient device ID");
        byte[] nonce = new byte[32], signingBytes = null, signature = null, wire = null;
        try {
            if (Arrays.equals(localDevice, recipient)) throw new IllegalArgumentException("Call controls cannot target this device.");
            SereinDeviceCrypto.secureRandomBytes(nonce);
            signingBytes = SereinCoreNative.callControlSigningBytes(kind, call, epoch, localDevice, recipient, nonce, body);
            signature = SereinDeviceCrypto.signCallHandshakeTranscript(signingPair.getPrivate(), signingBytes);
            wire = SereinCoreNative.encodeSignedCallControl(kind, call, epoch, localDevice, recipient, nonce, body, signature);
            transport.sendCallControl(wire);
        } finally {
            Arrays.fill(call, (byte) 0); Arrays.fill(recipient, (byte) 0); Arrays.fill(nonce, (byte) 0);
            if (signingBytes != null) Arrays.fill(signingBytes, (byte) 0);
            if (signature != null) Arrays.fill(signature, (byte) 0);
            if (wire != null) Arrays.fill(wire, (byte) 0);
        }
    }

    /** Decode only the exact bounded private hub-event MOQT message type. */
    static JSONObject decodeHubEvent(JSONObject raw) throws Exception {
        if (raw == null || !"control".equals(raw.optString("kind")) || raw.optLong("message_type", -1) != HUB_EVENT_TYPE) return null;
        String encoded = raw.optString("body_b64", "");
        byte[] bytes = decodeCanonicalBase64Url(encoded, MAX_EVENT_BYTES);
        try {
            String text = SereinDeviceCrypto.decodeUtf8Strict(bytes);
            JSONObject event = new JSONObject(text);
            validateHubEvent(event);
            return event;
        } finally { Arrays.fill(bytes, (byte) 0); }
    }

    private static void validateHubEvent(JSONObject event) throws Exception {
        if (!UUID_RE.matches(event.optString("call_id")) || !UUID_RE.matches(event.optString("caller_user_id"))
                || !UUID_RE.matches(event.optString("caller_device_id")) || event.optLong("membership_epoch", 0) < 1
                || !("audio".equals(event.optString("media_mode")) || "video".equals(event.optString("media_mode"))))
            throw new IllegalArgumentException("Authenticated call event context is malformed.");
        // Every kind the hub can emit; pinned to the server's EventKind enum by
        // tests/call-hub-event-kind-parity.test.cjs. A narrowed list silently drops
        // events, and a dropped security_ended leaves a call running on a dead room.
        String[] kinds = { "invite", "calling", "control", "declined", "participant_connecting", "participant_joined", "setup_failed", "participant_left", "participant_invited", "participant_reconnecting", "participant_reconnected", "seat_taken", "invite_withdrawn", "call_refused", "security_ended", "ended", "expired" };
        boolean known = false; for (String kind : kinds) if (kind.equals(event.optString("kind"))) known = true;
        JSONArray participants = event.optJSONArray("participants");
        if (!known || participants == null || participants.length() < 1 || participants.length() > 32)
            throw new IllegalArgumentException("Authenticated call event schema is unsupported.");
        Set<String> users = new HashSet<>();
        for (int i = 0; i < participants.length(); i++) {
            JSONObject participant = participants.optJSONObject(i);
            if (participant == null || !UUID_RE.matches(participant.optString("user_id")) || !participant.has("device_id")
                    || !(participant.isNull("device_id") || UUID_RE.matches(participant.optString("device_id")))
                    || !participant.has("joined") || !(participant.opt("joined") instanceof Boolean)
                    || !users.add(participant.getString("user_id"))) throw new IllegalArgumentException("Call event participant roster is malformed.");
        }
        byte[] nonce = decodeCanonicalBase64Url(event.optString("relay_nonce_b64", ""), 32);
        try { if (nonce.length != 32) throw new IllegalArgumentException("Call relay nonce must be 32 bytes."); }
        finally { Arrays.fill(nonce, (byte) 0); }
        if ("control".equals(event.optString("kind"))) {
            if (!UUID_RE.matches(event.optString("sender_user_id")) || !UUID_RE.matches(event.optString("sender_device_id")))
                throw new IllegalArgumentException("Relayed control sender is malformed.");
            byte[] payload = decodeCanonicalBase64Url(event.optString("control_payload_b64", ""), MAX_EVENT_BYTES);
            Arrays.fill(payload, (byte) 0);
        }
    }

    private static byte[] decodeCanonicalBase64Url(String value, int maximum) {
        if (value == null || value.isEmpty() || value.length() > ((maximum + 2) / 3) * 4 || !value.matches("[A-Za-z0-9_-]+") || value.length() % 4 == 1)
            throw new IllegalArgumentException("Call event is not canonical base64url.");
        byte[] bytes;
        try { bytes = android.util.Base64.decode(value, android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING); }
        catch (IllegalArgumentException invalid) { throw new IllegalArgumentException("Call event base64url is invalid.", invalid); }
        String canonical = android.util.Base64.encodeToString(bytes, android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING);
        if (bytes.length == 0 || bytes.length > maximum || !canonical.equals(value)) {
            Arrays.fill(bytes, (byte) 0); throw new IllegalArgumentException("Call event payload exceeds bounds or is noncanonical.");
        }
        return bytes;
    }

    private static byte[] uuidBytes(String value, String label) {
        if (value == null || !UUID_RE.matches(value)) throw new IllegalArgumentException(label + " is invalid.");
        UUID parsed = UUID.fromString(value);
        ByteBuffer buffer = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN);
        buffer.putLong(parsed.getMostSignificantBits()).putLong(parsed.getLeastSignificantBits());
        return buffer.array();
    }
    private static byte[] uuidBytes(UUID value, String label) { return uuidBytes(value.toString(), label); }
    private static String uuidString(byte[] value) {
        ByteBuffer buffer = ByteBuffer.wrap(value).order(ByteOrder.BIG_ENDIAN);
        return new UUID(buffer.getLong(), buffer.getLong()).toString();
    }
    private void requireOpen() { if (closed) throw new IllegalStateException("Call session control is closed."); }
    @Override public synchronized void close() { if (closed) return; closed = true; Arrays.fill(localDevice, (byte) 0); lastRecipientDeviceId = null; }
}
