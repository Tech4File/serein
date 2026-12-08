package io.serein.chat;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import java.io.ByteArrayOutputStream;

/**
 * The Android half of a call wake-up: turn a push delivery into a ring, and nothing else.
 *
 * <p>This receiver is deliberately <em>distributor-agnostic</em>. It does not link the Firebase
 * SDK, the UnifiedPush connector or any push library, because the product must be able to ring a
 * phone without a Google account — and because a receiver that depends on one vendor's types
 * cannot be replaced by the other. Whatever carries the message hands it here as an ordered or
 * unordered broadcast with the raw payload in an extra, which is the shape every distributor
 * (UnifiedPush, an embedded ntfy/NextPush distributor, or a future FCM wrapper that unpacks to
 * the same extra) can produce without the app depending on it.
 *
 * <p>Three rules, each one pinned by a test:
 *
 * <ol>
 *   <li><b>Only the fixed envelope rings.</b> {@value #PAYLOAD_BYTES} bytes, a known version, a
 *       known kind, a non-zero nonce. A payload from a newer server is ignored quietly rather
 *       than crashing or showing a phantom call.</li>
 *   <li><b>The wake-up carries no call.</b> Nothing here knows who is calling. The nonce is
 *       stored and the app redeems it over the device's own authenticated session, exactly as
 *       the web client does. A stolen payload is worthless without that session.</li>
 *   <li><b>No notification without permission, no ring without a claim path.</b> On Android 13+
 *       a missing {@code POST_NOTIFICATIONS} grant is reported, not swallowed: a receiver that
 *       throws is a receiver the OS unregisters.</li>
 * </ol>
 */
public final class SereinRingReceiver extends BroadcastReceiver {
    /** The intent action a distributor uses. Stable, because it is part of the app contract. */
    public static final String ACTION_RING_PUSH = "io.serein.chat.RING_PUSH";
    /** Where the raw envelope travels. A byte array; never a string, never base64 in the wire. */
    public static final String EXTRA_PAYLOAD = "io.serein.chat.RING_PAYLOAD";
    /** Where the redeemed-once nonce travels from the notification to the activity. */
    public static final String EXTRA_NONCE = "io.serein.chat.RING_NONCE";

    private static String firstNonEmpty(String first, String second) {
        if (first != null && !first.trim().isEmpty()) return first;
        return second;
    }

    /** A distributor may hand the payload over as a base64url string instead of bytes. */
    static byte[] decodeBase64Url(String value) {
        if (value == null) return null;
        String clean = value.trim();
        if (clean.isEmpty() || clean.length() > 64) return null;
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        int accumulator = 0;
        int bits = 0;
        for (int index = 0; index < clean.length(); index++) {
            char character = clean.charAt(index);
            int value6 = base64Value(character);
            if (value6 < 0) return null;
            accumulator = (accumulator << 6) | value6;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.write((accumulator >> bits) & 0xFF);
            }
        }
        return out.size() == 0 ? null : out.toByteArray();
    }

    private static int base64Value(char character) {
        if (character >= 'A' && character <= 'Z') return character - 'A';
        if (character >= 'a' && character <= 'z') return character - 'a' + 26;
        if (character >= '0' && character <= '9') return character - '0' + 52;
        if (character == '-') return 62;
        if (character == '_') return 63;
        return -1;
    }

    /** Mirrors {@code RING_PUSH_BYTES} in the shared core (18). */
    static final int PAYLOAD_BYTES = 18;
    static final int VERSION = 1;
    static final int KIND_INVITE = 1;
    static final int NONCE_BYTES = 16;

    /** The decoded ring, or null when the payload is not a wake-up this build understands. */
    static final class WakeUp {
        final byte[] nonce;
        final String nonceB64;

        WakeUp(byte[] nonce, String nonceB64) {
            this.nonce = nonce;
            this.nonceB64 = nonceB64;
        }
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        // A distributor answers a registration with the triple a Web Push sender needs, and
        // delivers a message as an opaque payload. Both arrive here because this receiver is the
        // only component the distributor is told about; nothing here imports its classes.
        if (SereinPushRegistration.ACTION_REGISTRATION.equals(action)) {
            // `extra` names differ between distributor versions for the *endpoint*, so both are
            // accepted rather than guessing: a mis-read registration is a phone that never rings.
            String endpoint = firstNonEmpty(
                    intent.getStringExtra(SereinPushRegistration.EXTRA_ENDPOINT),
                    intent.getStringExtra("endpoint"));
            SereinPushRegistration.storeEndpoint(
                    context,
                    endpoint,
                    intent.getStringExtra(SereinPushRegistration.EXTRA_P256DH),
                    intent.getStringExtra(SereinPushRegistration.EXTRA_AUTH));
            return;
        }
        if (SereinPushRegistration.ACTION_MESSAGE.equals(action)) {
            // Ordered broadcast or a plain extra: accept both, because the payload format is the
            // same 18-byte envelope either way and refusing one of them is a missed ring.
            byte[] payload = intent.getByteArrayExtra(SereinPushRegistration.EXTRA_PAYLOAD);
            if (payload == null) {
                String text = intent.getStringExtra(SereinPushRegistration.EXTRA_PAYLOAD);
                payload = decodeBase64Url(text);
            }
            WakeUp wakeUp = decode(payload);
            if (wakeUp != null) SereinCallRinger.onWakeUp(context, wakeUp.nonceB64);
            return;
        }
        if (!ACTION_RING_PUSH.equals(action)) return;
        byte[] payload = intent.getByteArrayExtra(EXTRA_PAYLOAD);
        WakeUp wakeUp = decode(payload);
        if (wakeUp == null) return; // not a wake-up this build understands: silence is correct
        // The ring itself is the app's decision, not the receiver's: a background receiver has no
        // session, no user and no idea whether this account is already in a call. It hands the
        // nonce to the one component that does, and the app claims it.
        SereinCallRinger.onWakeUp(context, wakeUp.nonceB64);
    }

    /**
     * Decode one envelope.
     *
     * <p>Returns null rather than throwing for every malformed shape, because a broadcast receiver
     * that throws is a receiver the operating system may stop delivering to.
     */
    static WakeUp decode(byte[] payload) {
        if (payload == null || payload.length != PAYLOAD_BYTES) return null;
        if ((payload[0] & 0xFF) != VERSION) return null;
        if ((payload[1] & 0xFF) != KIND_INVITE) return null;
        byte[] nonce = new byte[NONCE_BYTES];
        System.arraycopy(payload, 2, nonce, 0, NONCE_BYTES);
        boolean allZero = true;
        for (byte value : nonce) {
            if (value != 0) {
                allZero = false;
                break;
            }
        }
        // A zero nonce can never be redeemed, so a call shown for it would ring forever and
        // resolve to nothing.
        if (allZero) return null;
        return new WakeUp(nonce, base64Url(nonce));
    }

    /**
     * URL-safe base64 without padding: the shape the claim endpoint validates.
     *
     * <p>Written by hand rather than through {@code android.util.Base64} so this class stays
     * compilable and testable without the Android SDK — the same reason the reconnect driver is
     * pure Java.
     */
    static String base64Url(byte[] bytes) {
        final char[] alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();
        StringBuilder out = new StringBuilder((bytes.length * 4 + 2) / 3);
        int index = 0;
        while (index < bytes.length) {
            int first = bytes[index++] & 0xFF;
            int second = index < bytes.length ? bytes[index++] & 0xFF : -1;
            int third = index < bytes.length ? bytes[index++] & 0xFF : -1;
            out.append(alphabet[first >>> 2]);
            if (second < 0) {
                out.append(alphabet[(first & 0x03) << 4]);
                break;
            }
            out.append(alphabet[((first & 0x03) << 4) | (second >>> 4)]);
            if (third < 0) {
                out.append(alphabet[(second & 0x0F) << 2]);
                break;
            }
            out.append(alphabet[((second & 0x0F) << 2) | (third >>> 6)]);
            out.append(alphabet[third & 0x3F]);
        }
        return out.toString();
    }

    /**
     * The registration body a distributor's endpoint produces.
     *
     * <p>UnifiedPush (and Web Push, which it speaks) hand the app an endpoint plus the two keys a
     * sender needs. This is the same body the web client posts, so the server has one shape to
     * validate. It returns null when any part is missing, because a half-subscription can never
     * receive a message and storing it would make the phone look reachable when it is not.
     */
    static String subscriptionJson(String endpoint, String p256dh, String auth) {
        if (endpoint == null || p256dh == null || auth == null) return null;
        String trimmedEndpoint = endpoint.trim();
        if (trimmedEndpoint.isEmpty() || p256dh.trim().isEmpty() || auth.trim().isEmpty()) return null;
        // Built by hand: org.json is available on Android, but keeping this free of Android types
        // is what lets the pure-Java compile gate check it.
        return "{\"platform\":\"android\",\"webpush\":{\"endpoint\":"
                + quote(trimmedEndpoint) + ",\"p256dh\":" + quote(p256dh.trim())
                + ",\"auth\":" + quote(auth.trim()) + "}}";
    }

    /** Minimal JSON string escaping for the values the caller controls. */
    static String quote(String value) {
        StringBuilder out = new StringBuilder(value.length() + 2);
        out.append('"');
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            switch (character) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (character < 0x20) {
                        out.append(String.format("\\u%04x", (int) character));
                    } else {
                        out.append(character);
                    }
            }
        }
        return out.append('"').toString();
    }

    /** Exposed for the compile gate: keeps ByteArrayOutputStream imported and the intent honest. */
    static byte[] envelopeForTest(byte[] payload) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(payload.length);
        out.write(payload, 0, payload.length);
        return out.toByteArray();
    }
}
