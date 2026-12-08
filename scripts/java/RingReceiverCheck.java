import java.lang.reflect.Method;
import java.util.Arrays;

/**
 * Behavioural gate for the Android wake-up receiver, runnable without the Android SDK.
 *
 * <p>The receiver's decision logic — what counts as a wake-up, how a nonce is encoded, what a
 * registration body looks like — is the part that can be wrong in a way nobody notices until a
 * phone does not ring. It is checked here against the same constants the Rust core and the web
 * service worker use, and against the shapes the server validates.
 *
 * <p>This is not a substitute for an instrumented test on a device: it proves the decisions, not
 * that Android delivers the broadcast.
 */
public final class RingReceiverCheck {
    private static int failures = 0;

    public static void main(String[] args) throws Exception {
        Class<?> receiver = Class.forName("io.serein.chat.SereinRingReceiver");

        // 1. The constants must agree with the shared core (18 bytes, version 1, kind 1, 16-byte nonce).
        expect("PAYLOAD_BYTES", 18, constant(receiver, "PAYLOAD_BYTES"));
        expect("VERSION", 1, constant(receiver, "VERSION"));
        expect("KIND_INVITE", 1, constant(receiver, "KIND_INVITE"));
        expect("NONCE_BYTES", 16, constant(receiver, "NONCE_BYTES"));

        Method decode = receiver.getDeclaredMethod("decode", byte[].class);
        decode.setAccessible(true);
        Method base64Url = receiver.getDeclaredMethod("base64Url", byte[].class);
        base64Url.setAccessible(true);
        Method subscriptionJson =
                receiver.getDeclaredMethod("subscriptionJson", String.class, String.class, String.class);
        subscriptionJson.setAccessible(true);

        // 2. A well-formed envelope decodes, and its nonce is URL-safe base64 of 16 bytes.
        byte[] nonce = new byte[16];
        for (int index = 0; index < nonce.length; index++) nonce[index] = (byte) (index + 1);
        byte[] good = envelope((byte) 1, (byte) 1, nonce);
        Object wakeUp = decode.invoke(null, (Object) good);
        check("a valid envelope decodes", wakeUp != null);
        String encoded = (String) base64Url.invoke(null, (Object) nonce);
        check("the nonce is 22 characters of base64url", encoded.length() == 22);
        check("the nonce uses - and _ rather than + and /",
                encoded.indexOf('+') < 0 && encoded.indexOf('/') < 0);
        // Byte-for-byte against a known value: 01..10 in URL-safe base64 without padding.
        expect("nonce encoding", "AQIDBAUGBwgJCgsMDQ4PEA", encoded);

        // 3. Every malformed shape is ignored, not thrown. A receiver that throws is a receiver
        //    Android may stop delivering to, which is the worst possible failure for a wake-up.
        check("null payload is ignored", decode.invoke(null, (Object) null) == null);
        check("a short payload is ignored",
                decode.invoke(null, (Object) Arrays.copyOf(good, 17)) == null);
        check("a long payload is ignored",
                decode.invoke(null, (Object) Arrays.copyOf(good, 19)) == null);
        check("a different version is ignored",
                decode.invoke(null, (Object) envelope((byte) 2, (byte) 1, nonce)) == null);
        check("a different kind is ignored",
                decode.invoke(null, (Object) envelope((byte) 1, (byte) 7, nonce)) == null);
        check("an all-zero nonce is ignored",
                decode.invoke(null, (Object) envelope((byte) 1, (byte) 1, new byte[16])) == null);

        // 4. The registration body is the same shape the web client posts, so the server has one
        //    validator rather than two.
        String body = (String) subscriptionJson.invoke(null, "https://up.example/abc", "BPkey", "auth");
        check("a full subscription produces a body", body != null);
        check("the body names the platform", body.contains("\"platform\":\"android\""));
        check("the body nests the three values",
                body.contains("\"endpoint\":\"https://up.example/abc\"")
                        && body.contains("\"p256dh\":\"BPkey\"")
                        && body.contains("\"auth\":\"auth\""));
        check("a missing endpoint is refused",
                subscriptionJson.invoke(null, null, "BPkey", "auth") == null);
        check("a blank auth secret is refused",
                subscriptionJson.invoke(null, "https://up.example", "BPkey", "   ") == null);
        // A quote in a value must not be able to break out of the JSON string.
        String escaped = (String) subscriptionJson.invoke(null, "https://a/\"x", "k", "a");
        check("a quote in a value is escaped", escaped.contains("\\\""));

        // 5. The claim half: what is worth posting, and what a response means.
        Class<?> claim = Class.forName("io.serein.chat.SereinRingClaim");
        Method claimable = claim.getDeclaredMethod("claimable", String.class);
        claimable.setAccessible(true);
        Method requestBody = claim.getDeclaredMethod("requestBody", String.class);
        requestBody.setAccessible(true);
        Method interpret = claim.getDeclaredMethod("interpret", int.class, String.class);
        interpret.setAccessible(true);

        check("a 22-character nonce is claimable", (Boolean) claimable.invoke(null, encoded));
        check("a null nonce is not claimable", !(Boolean) claimable.invoke(null, (Object) null));
        check("a short nonce is not claimable", !(Boolean) claimable.invoke(null, "AAAA"));
        check("a nonce with a slash in it is not claimable",
                !(Boolean) claimable.invoke(null, "AQIDBAUGBwgJCgsMDQ4PE/"));
        check("a padded nonce is not claimable",
                !(Boolean) claimable.invoke(null, "AQIDBAUGBwgJCgsMDQ4PEA=="));
        expect("the claim body",
                "{\"nonce\":\"AQIDBAUGBwgJCgsMDQ4PEA\"}",
                requestBody.invoke(null, encoded));
        check("a non-claimable nonce produces no body",
                requestBody.invoke(null, "nope") == null);

        // The live invitation: a call id means ring, and the media mode is not needed to decide.
        Object ring = interpret.invoke(null, 200,
                "{\"call_id\":\"7d1f9a3c-0000-4000-8000-000000000001\",\"media_mode\":\"audio\"}");
        check("a 200 with a call id rings",
                ring != null && readInt(ring, "kind") == 1);
        check("the call id is carried through",
                "7d1f9a3c-0000-4000-8000-000000000001".equals(readString(ring, "callId")));
        // A spent nonce is a 404 from the server: the call is over or another device won the race.
        check("a 404 shows nothing", readInt(interpret.invoke(null, 404,
                "{\"error\":\"no ringing invitation\"}"), "kind") == 0);
        check("a 400 shows nothing", readInt(interpret.invoke(null, 400,
                "{\"error\":\"invalid ring nonce\"}"), "kind") == 0);
        check("a 200 without a call id shows nothing", readInt(interpret.invoke(null, 200, "{}"), "kind") == 0);
        check("a non-string call id shows nothing", readInt(interpret.invoke(null, 200,
                "{\"call_id\":7}"), "kind") == 0);
        check("a malformed body shows nothing", readInt(interpret.invoke(null, 200, "not json"), "kind") == 0);
        check("a 500 shows nothing", readInt(interpret.invoke(null, 500, null), "kind") == 0);

        // 6. The claim itself: a woken device must come away with an invitation it can answer,
        //    and every failure mode must be distinguishable from success.
        Class<?> transport = Class.forName("io.serein.chat.SereinRingClaim$Transport");
        Class<?> reply = Class.forName("io.serein.chat.SereinRingClaim$Reply");
        java.lang.reflect.Constructor<?> replyCtor =
                reply.getDeclaredConstructor(int.class, String.class);
        replyCtor.setAccessible(true);
        Method claimCall = claim.getDeclaredMethod("claim", String.class, transport);
        claimCall.setAccessible(true);
        Class<?> outcomeType = Class.forName("io.serein.chat.SereinRingClaim$Outcome");

        String invitation = "{\"kind\":\"invite\",\"call_id\":\"7d1f9a3c-0000-4000-8000-000000000001\","
                + "\"caller_user_id\":\"11111111-1111-4111-8111-111111111111\",\"media_mode\":\"audio\"}";
        String full = "{\"call_id\":\"7d1f9a3c-0000-4000-8000-000000000001\",\"media_mode\":\"audio\","
                + "\"invitation\":" + invitation + "}";

        final String[] posted = new String[2];
        Object accepted = java.lang.reflect.Proxy.newProxyInstance(
                transport.getClassLoader(), new Class<?>[] { transport },
                (proxy, method, callArgs) -> {
                    posted[0] = (String) callArgs[0];
                    posted[1] = (String) callArgs[1];
                    return replyCtor.newInstance(200, full);
                });
        Object claimed = claimCall.invoke(null, encoded, accepted);
        expect("the claim posts to the route the server serves",
                "/api/v1/push/ring/claim", posted[0]);
        expect("the claim posts one nonce and nothing else",
                "{\"nonce\":\"" + encoded + "\"}", posted[1]);
        check("a claimed ring is a ring", readInt(claimed, "kind") == 1);
        check("the invitation travels with it",
                invitation.equals(readString(claimed, "invitation")));

        Object spent = java.lang.reflect.Proxy.newProxyInstance(
                transport.getClassLoader(), new Class<?>[] { transport },
                (proxy, method, callArgs) -> replyCtor.newInstance(404, "{\"error\":\"no ringing invitation\"}"));
        check("a spent nonce shows nothing", readInt(claimCall.invoke(null, encoded, spent), "kind") == 0);

        Object signedOut = java.lang.reflect.Proxy.newProxyInstance(
                transport.getClassLoader(), new Class<?>[] { transport },
                (proxy, method, callArgs) -> replyCtor.newInstance(401, "{\"error\":\"sign in required\"}"));
        // Not the same as "no call": the nonce is kept for after a sign-in.
        check("a missing session is its own outcome",
                readInt(claimCall.invoke(null, encoded, signedOut), "kind") == 2);
        check("a 401 does not look like a spent nonce",
                !java.util.Objects.equals(readInt(claimCall.invoke(null, encoded, signedOut), "kind"),
                        readInt(claimCall.invoke(null, encoded, spent), "kind")));

        Object brokenRadio = java.lang.reflect.Proxy.newProxyInstance(
                transport.getClassLoader(), new Class<?>[] { transport },
                (proxy, method, callArgs) -> { throw new java.io.IOException("connection reset"); });
        check("a dropped connection shows nothing", readInt(claimCall.invoke(null, encoded, brokenRadio), "kind") == 0);
        check("an unclaimable nonce never opens a connection",
                readInt(claimCall.invoke(null, "nope", accepted), "kind") == 0);

        // The invitation is extracted as raw JSON so the activity can hand it straight to the
        // dialog it already has; a non-object value must read as absent, not as a guess.
        Method jsonObject = claim.getDeclaredMethod("jsonObject", String.class, String.class);
        jsonObject.setAccessible(true);
        check("a nested invitation object is extracted whole",
                invitation.equals(jsonObject.invoke(null, full, "invitation")));
        check("a string field is not mistaken for the invitation",
                jsonObject.invoke(null, "{\"invitation\":\"nope\"}", "invitation") == null);
        check("a missing invitation is absent",
                jsonObject.invoke(null, "{\"call_id\":\"x\"}", "invitation") == null);

        // 7. Distributor deliveries. A UnifiedPush distributor may hand the payload over as a
        //    base64url string rather than a byte array; both must decode to the same nonce, and
        //    a malformed string must not be "repaired" into a ring.
        Method decodeBase64Url = receiver.getDeclaredMethod("decodeBase64Url", String.class);
        decodeBase64Url.setAccessible(true);
        byte[] fromString = (byte[]) decodeBase64Url.invoke(null, encoded);
        check("a base64url payload decodes to the same 16 bytes",
                fromString != null && Arrays.equals(fromString, nonce));
        check("an invalid base64url payload is refused",
                decodeBase64Url.invoke(null, "not base64!") == null);
        check("an empty payload is refused", decodeBase64Url.invoke(null, "") == null);
        check("a padded payload is refused", decodeBase64Url.invoke(null, encoded + "==") == null);

        // 8. Distributor registration. No distributor installed is a normal state, not a crash,
        //    and a partial subscription is never stored: half a triple can never receive a push.
        Class<?> registration = Class.forName("io.serein.chat.SereinPushRegistration");
        Method findDistributor = registration.getDeclaredMethod("findDistributor",
                Class.forName("android.content.Context"));
        findDistributor.setAccessible(true);
        Method storeEndpoint = registration.getDeclaredMethod("storeEndpoint",
                Class.forName("android.content.Context"), String.class, String.class, String.class);
        storeEndpoint.setAccessible(true);
        Method pendingBody = registration.getDeclaredMethod("pendingBody",
                Class.forName("android.content.Context"));
        pendingBody.setAccessible(true);
        check("no distributor is a null answer, not an exception",
                findDistributor.invoke(null, (Object) null) == null);
        check("no pending endpoint before a distributor answers",
                pendingBody.invoke(null, (Object) null) == null);
        check("a partial subscription is refused",
                !(Boolean) storeEndpoint.invoke(null, null, "https://up.example/1", null, "auth"));
        check("a blank subscription is refused",
                !(Boolean) storeEndpoint.invoke(null, null, " ", " ", " "));
        // The contract the distributor must implement: the same action names the manifest declares.
        expect("registration action", "org.unifiedpush.android.distributor.REGISTRATION",
                constantString(registration, "ACTION_REGISTRATION"));
        expect("message action", "org.unifiedpush.android.distributor.MESSAGE",
                constantString(registration, "ACTION_MESSAGE"));
        expect("register action", "org.unifiedpush.android.distributor.REGISTER",
                constantString(registration, "ACTION_REGISTER"));

        if (failures > 0) {
            System.err.println(failures + " wake-up receiver check(s) failed");
            System.exit(1);
        }
        System.out.println("Android wake-up receiver: envelope, nonce encoding and registration body verified.");
    }

    private static byte[] envelope(byte version, byte kind, byte[] nonce) {
        byte[] payload = new byte[18];
        payload[0] = version;
        payload[1] = kind;
        System.arraycopy(nonce, 0, payload, 2, 16);
        return payload;
    }

    private static int readInt(Object target, String name) throws Exception {
        java.lang.reflect.Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.getInt(target);
    }

    private static String readString(Object target, String name) throws Exception {
        java.lang.reflect.Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return (String) field.get(target);
    }

    private static String constantString(Class<?> type, String name) throws Exception {
        java.lang.reflect.Field field = type.getDeclaredField(name);
        field.setAccessible(true);
        return (String) field.get(null);
    }

    private static int constant(Class<?> type, String name) throws Exception {
        java.lang.reflect.Field field = type.getDeclaredField(name);
        field.setAccessible(true);
        return field.getInt(null);
    }

    private static void expect(String label, Object expected, Object actual) {
        check(label + " (expected " + expected + ", got " + actual + ")",
                expected.equals(actual));
    }

    private static void check(String label, boolean condition) {
        if (!condition) {
            failures++;
            System.err.println("FAIL: " + label);
        }
    }
}
