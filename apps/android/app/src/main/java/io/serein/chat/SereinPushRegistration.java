package io.serein.chat;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;

import java.security.SecureRandom;
import java.util.List;

/**
 * Register this phone with an installed UnifiedPush distributor — without linking one.
 *
 * <p>A UnifiedPush distributor is an *app* (ntfy, NextPush, …). It is discovered through the
 * platform, asked for an endpoint with a broadcast, and it answers with a broadcast. Nothing here
 * imports a distributor's classes, which is what keeps the dependency list empty and lets the user
 * replace the distributor with another one, or with none.
 *
 * <p>The endpoint it hands back is a Web Push subscription ({@code endpoint}, {@code p256dh},
 * {@code auth}) — the same triple a browser posts. So the server needs no distributor-specific
 * branch, and this app needs no distributor-specific body: {@link SereinRingReceiver#subscriptionJson}
 * builds it and {@code POST /api/v1/devices/push} accepts it.
 *
 * <p>Two honesty rules:
 *
 * <ul>
 *   <li><b>No distributor is a normal state, not an error.</b> The app keeps working; the ring is
 *       then only reachable while the app runs, and the settings text says so.</li>
 *   <li><b>The endpoint is stored, not uploaded from a broadcast.</b> A broadcast arrives in a
 *       process with no session; holding the triple until the next signed-in moment is what stops
 *       a registration from silently failing at the only moment it mattered.</li>
 * </ul>
 */
final class SereinPushRegistration {
    /** The UnifiedPush distributor contract. These names are the whole interface. */
    static final String ACTION_REGISTER = "org.unifiedpush.android.distributor.REGISTER";
    static final String ACTION_UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER";
    /** A distributor answers a registration here. */
    static final String ACTION_REGISTRATION = "org.unifiedpush.android.distributor.REGISTRATION";
    /** A distributor delivers a message here. */
    static final String ACTION_MESSAGE = "org.unifiedpush.android.distributor.MESSAGE";

    static final String EXTRA_TOKEN = "token";
    static final String EXTRA_APPLICATION = "application";
    static final String EXTRA_FEATURES = "features";
    static final String EXTRA_ENDPOINT = "endpoint";
    static final String EXTRA_P256DH = "p256dh";
    static final String EXTRA_AUTH = "auth";
    static final String EXTRA_PAYLOAD = "payload";

    private static final String PREFS = "serein";
    private static final String PENDING_ENDPOINT = "push_endpoint";
    private static final String PENDING_P256DH = "push_p256dh";
    private static final String PENDING_AUTH = "push_auth";
    private static final String INSTANCE = "push_instance";

    private SereinPushRegistration() { }

    /**
     * Ask an installed distributor for an endpoint.
     *
     * <p>Returns false when no distributor is installed — the caller must then say that a ring
     * only arrives while the app is running, rather than showing a switch that cannot work.
     */
    static boolean requestRegistration(Context context) {
        if (context == null) return false;
        String distributor = findDistributor(context);
        if (distributor == null) return false;
        Intent intent = new Intent(ACTION_REGISTER);
        intent.setPackage(distributor);
        intent.putExtra(EXTRA_TOKEN, instance(context));
        intent.putExtra(EXTRA_APPLICATION, context.getPackageName());
        // "webpush" is the only feature this app understands: it needs the three values a Web
        // Push sender signs and encrypts for. Claiming more would invite a message shape the
        // receiver cannot decode.
        intent.putExtra(EXTRA_FEATURES, "webpush");
        try {
            context.sendBroadcast(intent);
            return true;
        } catch (RuntimeException refused) {
            // A distributor that will not accept the broadcast is not a distributor we can use.
            return false;
        }
    }

    /** Tell the distributor to forget this instance. Safe to call when none is installed. */
    static void requestUnregistration(Context context) {
        if (context == null) return;
        String distributor = findDistributor(context);
        if (distributor == null) return;
        Intent intent = new Intent(ACTION_UNREGISTER);
        intent.setPackage(distributor);
        intent.putExtra(EXTRA_TOKEN, instance(context));
        intent.putExtra(EXTRA_APPLICATION, context.getPackageName());
        try {
            context.sendBroadcast(intent);
        } catch (RuntimeException ignored) {
            // Nothing to undo if the distributor is gone.
        }
    }

    /** The package of an installed distributor, or null. Discovery only: no classes are loaded. */
    static String findDistributor(Context context) {
        if (context == null) return null;
        PackageManager manager = context.getPackageManager();
        if (manager == null) return null;
        Intent probe = new Intent(ACTION_REGISTER);
        List<ResolveInfo> receivers;
        try {
            receivers = manager.queryBroadcastReceivers(probe, 0);
        } catch (RuntimeException unreadable) {
            return null;
        }
        if (receivers == null) return null;
        for (ResolveInfo info : receivers) {
            if (info != null && info.activityInfo != null && info.activityInfo.packageName != null) {
                String name = info.activityInfo.packageName;
                // A distributor cannot be us: our own receiver declares the message and
                // registration actions, and a device that registers with itself never rings.
                if (!name.equals(context.getPackageName())) return name;
            }
        }
        return null;
    }

    /**
     * Remember an endpoint a distributor just handed over.
     *
     * <p>Rejects a partial triple: half a subscription can never receive a message, and storing it
     * would make this phone look reachable when it is not.
     */
    static boolean storeEndpoint(Context context, String endpoint, String p256dh, String auth) {
        if (context == null) return false;
        if (SereinRingReceiver.subscriptionJson(endpoint, p256dh, auth) == null) return false;
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (prefs == null) return false;
        prefs.edit()
                .putString(PENDING_ENDPOINT, endpoint.trim())
                .putString(PENDING_P256DH, p256dh.trim())
                .putString(PENDING_AUTH, auth.trim())
                .apply();
        return true;
    }

    /** The body to upload, or null when no distributor has answered yet. */
    static String pendingBody(Context context) {
        if (context == null) return null;
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        // Preferences are absent before the first write on a fresh install, and that is simply
        // "no distributor has answered yet" — not an error worth a crash.
        if (prefs == null) return null;
        return SereinRingReceiver.subscriptionJson(
                prefs.getString(PENDING_ENDPOINT, null),
                prefs.getString(PENDING_P256DH, null),
                prefs.getString(PENDING_AUTH, null));
    }

    /** Forget a pending endpoint once the server has accepted it. */
    static void clearPending(Context context) {
        if (context == null) return;
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .remove(PENDING_ENDPOINT).remove(PENDING_P256DH).remove(PENDING_AUTH).apply();
    }

    /**
     * This installation's registration token.
     *
     * <p>Random and stable for the life of the install: it is the distributor's name for this
     * registration, not a secret, and reusing it is what lets a reinstall replace its own endpoint
     * instead of leaving an orphan behind.
     */
    static String instance(Context context) {
        if (context == null) return null;
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (prefs == null) return null;
        String existing = prefs.getString(INSTANCE, null);
        if (existing != null && existing.matches("[A-Za-z0-9_-]{22,64}")) return existing;
        byte[] raw = new byte[16];
        new SecureRandom().nextBytes(raw);
        String token = SereinRingReceiver.base64Url(raw);
        if (prefs.edit() != null) prefs.edit().putString(INSTANCE, token).apply();
        return token;
    }
}
