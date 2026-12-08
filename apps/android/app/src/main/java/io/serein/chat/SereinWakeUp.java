package io.serein.chat;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * What a woken phone does when the user taps the call notification.
 *
 * <p>The receiver posted a notification and put the nonce on the launch intent; nothing was
 * claimed there because a broadcast receiver has no session and no UI. This is the other half:
 * take the nonce off the intent, redeem it over the device's own session, and hand the resulting
 * invitation to {@link MainActivity}, which opens the conversation and shows the same dialog a
 * connected device would have received.
 *
 * <p>Three rules, and each one exists to stop a specific wrong behaviour:
 *
 * <ul>
 *   <li><b>Claimed once per nonce.</b> The intent is consumed as it is read, so a rotation or a
 *       resume cannot claim twice or re-open a dialog the user already answered.</li>
 *   <li><b>Nothing is shown before the claim succeeds.</b> A nonce alone is not a call. If the
 *       invitation ended while the phone was waking, the notification is cancelled and the user
 *       is told the call is gone — never left with a dialog for a call that cannot connect.</li>
 *   <li><b>A missing session keeps the nonce.</b> The phone may have been woken before the vault
 *       was unlocked. The nonce survives a sign-in and is retried on the next resume, because
 *       making the user ask for a second call would be worse than holding a public value.</li>
 * </ul>
 */
final class SereinWakeUp {
    /** Held across a sign-in; a nonce is public, so persisting it leaks nothing. */
    private static final String PREFS = "serein";
    private static final String PENDING_NONCE = "pending_ring_nonce";
    private static final int CLAIM_TIMEOUT_MS = 15_000;

    private SereinWakeUp() { }

    /**
     * Take the nonce off an intent, exactly once.
     *
     * <p>Returns null when the intent carries none, and clears it from the intent when it does.
     * That is what makes this safe to call from both `onCreate` and `onNewIntent`.
     */
    static String takeNonce(Intent intent) {
        if (intent == null) return null;
        String nonce = intent.getStringExtra(SereinRingReceiver.EXTRA_NONCE);
        if (nonce == null) return null;
        // A notification that is still in the shade must not survive the tap either.
        intent.removeExtra(SereinRingReceiver.EXTRA_NONCE);
        if (!SereinRingClaim.claimable(nonce)) return null;
        return nonce;
    }

    /** Remember a nonce that could not be claimed yet (no session). */
    static void hold(Context context, String nonce) {
        if (context == null || !SereinRingClaim.claimable(nonce)) return;
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(PENDING_NONCE, nonce).apply();
    }

    static String held(Context context) {
        if (context == null) return null;
        String nonce = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(PENDING_NONCE, null);
        return SereinRingClaim.claimable(nonce) ? nonce : null;
    }

    static void forget(Context context) {
        if (context == null) return;
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().remove(PENDING_NONCE).apply();
    }

    /**
     * Redeem a nonce off the main thread and deliver the outcome there.
     *
     * <p>The transport is built here rather than in the claim class so the session stays the
     * app's business: this is the only place a cookie is attached, and it attaches the same one
     * every other request uses.
     */
    static void claim(Activity activity, String nonce, SereinApi api, Result result) {
        if (activity == null || api == null || result == null) return;
        if (!SereinRingClaim.claimable(nonce)) {
            result.done(SereinRingClaim.Outcome.NOTHING_TO_SHOW);
            return;
        }
        String baseUrl = api.baseUrl();
        new Thread(() -> {
            SereinRingClaim.Outcome outcome;
            try {
                SereinRingClaim.Transport transport =
                        (path, body) -> post(baseUrl, api.sessionCookieForClaims(), path, body);
                outcome = SereinRingClaim.claim(nonce, transport);
            } catch (Exception failure) {
                outcome = SereinRingClaim.Outcome.NOTHING_TO_SHOW;
            }
            SereinRingClaim.Outcome delivered = outcome;
            activity.runOnUiThread(() -> result.done(delivered));
        }, "serein-ring-claim").start();
    }

    /** One POST on the main connection, with the session cookie the app already holds. */
    private static SereinRingClaim.Reply post(String baseUrl, String sessionToken, String path, String body)
            throws Exception {
        if (baseUrl == null || !baseUrl.startsWith("https://")) {
            throw new java.net.MalformedURLException("The API origin must be HTTPS.");
        }
        HttpURLConnection connection = null;
        try {
            URL url = new URL(baseUrl + path);
            if (!"https".equalsIgnoreCase(url.getProtocol())) {
                throw new java.net.MalformedURLException("Refusing a non-HTTPS claim.");
            }
            connection = (HttpURLConnection) url.openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(CLAIM_TIMEOUT_MS);
            connection.setReadTimeout(CLAIM_TIMEOUT_MS);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            if (sessionToken != null && !sessionToken.isEmpty()) {
                connection.setRequestProperty("Cookie", "serein_session=" + sessionToken);
            }
            connection.setDoOutput(true);
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            try (OutputStream out = connection.getOutputStream()) {
                out.write(bytes);
            }
            int status = connection.getResponseCode();
            InputStream stream = status >= 200 && status < 400
                    ? connection.getInputStream()
                    : connection.getErrorStream();
            return new SereinRingClaim.Reply(status, stream == null ? "" : readFully(stream));
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private static String readFully(InputStream stream) throws java.io.IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        int total = 0;
        while ((read = stream.read(chunk)) > 0) {
            total += read;
            // A claim reply is a small JSON object; anything large is not it.
            if (total > 64 * 1024) break;
            buffer.write(chunk, 0, read);
        }
        return buffer.toString("UTF-8");
    }

    /** The invitation, if the claim produced one, as the object the activity already understands. */
    static JSONObject invitation(SereinRingClaim.Outcome outcome) {
        if (outcome == null || outcome.kind != SereinRingClaim.Outcome.RING) return null;
        if (outcome.invitation == null) return null;
        try {
            return new JSONObject(outcome.invitation);
        } catch (Exception malformed) {
            return null;
        }
    }

    interface Result {
        void done(SereinRingClaim.Outcome outcome);
    }
}
