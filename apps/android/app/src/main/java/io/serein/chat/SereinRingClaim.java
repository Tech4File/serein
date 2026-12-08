package io.serein.chat;

/**
 * The claim half of an Android wake-up: prove this device is allowed to look at the invitation.
 *
 * <p>A wake-up deliberately carries no caller, no call id and no video flag. Redeeming its nonce
 * over the device's own authenticated session is what turns "something happened" into "a call is
 * ringing for this account".
 *
 * <p>The response carries the invitation itself, in the same shape the hub queues for a connected
 * device. That is not a convenience: a phone that was woken was asleep, so the `invite` event was
 * queued for a device nobody was reading and is gone. Without the snapshot the phone would ring
 * and the app would have nothing to show, which is indistinguishable from a bug to the person
 * holding it.
 *
 * <p>Everything here is pure Java — no Android types, no HTTP library — so the decisions can be
 * compiled and checked without the SDK. {@link #claim} is the one method that touches the
 * network, and it takes the caller's transport so the app keeps owning its session cookie.
 */
final class SereinRingClaim {
    /** The path a woken device posts to. Mirrors the router in {@code backend/src/main.rs}. */
    static final String CLAIM_PATH = "/api/v1/push/ring/claim";

    private SereinRingClaim() { }

    /**
     * Whether a nonce is worth posting.
     *
     * <p>Short-circuits before the network: a null, empty, over-long or non-base64url value can
     * never be a nonce this app received, and spending a request on it only gives a server log a
     * line it did not need.
     */
    static boolean claimable(String nonce) {
        if (nonce == null) return false;
        String trimmed = nonce.trim();
        if (trimmed.length() != 22) return false; // 16 bytes, base64url, unpadded
        for (int index = 0; index < trimmed.length(); index++) {
            char character = trimmed.charAt(index);
            boolean digit = character >= '0' && character <= '9';
            boolean upper = character >= 'A' && character <= 'Z';
            boolean lower = character >= 'a' && character <= 'z';
            if (!digit && !upper && !lower && character != '-' && character != '_') return false;
        }
        return true;
    }

    /** Performs the POST. Supplied by the app so this class never handles the session. */
    interface Transport {
        /**
         * POST the body to the claim path and hand back the parsed reply.
         *
         * <p>Throws on a transport failure. A 4xx is not thrown: it is reported through
         * {@link Reply#status} so a spent nonce can be told apart from a broken radio.
         */
        Reply post(String path, String body) throws Exception;
    }

    /** One HTTP result: the status, and the parsed body when there was one. */
    static final class Reply {
        final int status;
        final String body;

        Reply(int status, String body) {
            this.status = status;
            this.body = body;
        }
    }

    /** The JSON body: the nonce under the key the route reads, and nothing else. */
    static String requestBody(String nonce) {
        if (!claimable(nonce)) return null;
        return "{\"nonce\":" + SereinRingReceiver.quote(nonce.trim()) + "}";
    }

    /**
     * What a response means to the phone.
     *
     * <p>Three outcomes, and the middle one is the one that matters: a call id means the
     * invitation is still live and the app should surface it. A 2xx without a call id is a
     * wake-up that arrived after the call ended — silence is correct, and showing anything would
     * be a phantom ring. Anything else (including a replay) is nothing to show.
     */
    static final class Outcome {
        static final int NOTHING = 0;
        static final int RING = 1;
        /** The device has no usable session, so the nonce is kept for after a sign-in. */
        static final int NOT_SIGNED_IN = 2;

        final int kind;
        final String callId;
        /** The invitation snapshot, verbatim, or null when the server sent none. */
        final String invitation;

        private Outcome(int kind, String callId, String invitation) {
            this.kind = kind;
            this.callId = callId;
            this.invitation = invitation;
        }

        static Outcome ring(String callId, String invitation) {
            return new Outcome(RING, callId, invitation);
        }

        static final Outcome NOTHING_TO_SHOW = new Outcome(NOTHING, null, null);
        static final Outcome SIGN_IN_FIRST = new Outcome(NOT_SIGNED_IN, null, null);
    }

    /** Parse the claim response. Never throws: a malformed body is worth no ring. */
    static Outcome interpret(int status, String body) {
        // 401 is not "no invitation": the nonce may still be live and worth keeping.
        if (status == 401) return Outcome.SIGN_IN_FIRST;
        if (status < 200 || status > 299) return Outcome.NOTHING_TO_SHOW;
        String callId = jsonString(body, "call_id");
        if (callId == null || callId.isEmpty()) return Outcome.NOTHING_TO_SHOW;
        return Outcome.ring(callId, jsonObject(body, "invitation"));
    }

    /** Claim one nonce. Blocking, so the caller runs it off the main thread. */
    static Outcome claim(String nonce, Transport transport) {
        String body = requestBody(nonce);
        if (body == null || transport == null) return Outcome.NOTHING_TO_SHOW;
        try {
            Reply reply = transport.post(CLAIM_PATH, body);
            return reply == null ? Outcome.NOTHING_TO_SHOW : interpret(reply.status, reply.body);
        } catch (Exception transportFailure) {
            // A radio that dropped is not a spent nonce. Nothing is shown, and the pending
            // nonce survives so the next resume can try again.
            return Outcome.NOTHING_TO_SHOW;
        }
    }

    /**
     * Pull one string field out of a flat JSON object without a JSON dependency.
     *
     * <p>Good enough for the one field this needs and deliberately not a general parser: it only
     * accepts a string value, and a nested or non-string value reads as absent rather than as a
     * guess.
     */
    /** The raw JSON text of one object-valued field, or null when it is absent. */
    static String jsonObject(String body, String key) {
        if (body == null || key == null) return null;
        String needle = "\"" + key + "\"";
        int at = body.indexOf(needle);
        if (at < 0) return null;
        int index = at + needle.length();
        while (index < body.length() && Character.isWhitespace(body.charAt(index))) index++;
        if (index >= body.length() || body.charAt(index) != ':') return null;
        index++;
        while (index < body.length() && Character.isWhitespace(body.charAt(index))) index++;
        if (index >= body.length() || body.charAt(index) != '{') return null;
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        int start = index;
        for (; index < body.length(); index++) {
            char character = body.charAt(index);
            if (inString) {
                if (escaped) escaped = false;
                else if (character == '\\') escaped = true;
                else if (character == '"') inString = false;
                continue;
            }
            if (character == '"') inString = true;
            else if (character == '{') depth++;
            else if (character == '}') {
                depth--;
                if (depth == 0) return body.substring(start, index + 1);
            }
        }
        return null; // unterminated object
    }

    static String jsonString(String body, String key) {
        if (body == null || key == null) return null;
        String needle = "\"" + key + "\"";
        int at = body.indexOf(needle);
        if (at < 0) return null;
        int index = at + needle.length();
        while (index < body.length() && Character.isWhitespace(body.charAt(index))) index++;
        if (index >= body.length() || body.charAt(index) != ':') return null;
        index++;
        while (index < body.length() && Character.isWhitespace(body.charAt(index))) index++;
        if (index >= body.length() || body.charAt(index) != '"') return null;
        index++;
        StringBuilder value = new StringBuilder();
        while (index < body.length()) {
            char character = body.charAt(index++);
            if (character == '"') return value.toString();
            if (character == '\\' && index < body.length()) {
                char escaped = body.charAt(index++);
                if (escaped == 'n') value.append('\n');
                else if (escaped == 't') value.append('\t');
                else if (escaped == 'r') value.append('\r');
                // A quote, a backslash or a slash all mean the character itself. A unicode
                // escape would need four hex digits and is not produced by this server's JSON.
                else value.append(escaped);
                continue;
            }
            value.append(character);
        }
        return null; // unterminated string
    }
}
