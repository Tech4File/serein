package io.serein.chat;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.media.AudioAttributes;
import android.media.AudioManager;
import android.media.Ringtone;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.os.VibratorManager;

/**
 * Incoming-call presentation that behaves like a phone call instead of a chat
 * alert: the operating system's own ringtone (via RingtoneManager, so the user's
 * device ringtone and volume rules apply), the system vibration pattern, and a
 * high-importance {@code CATEGORY_CALL} notification with a full-screen intent.
 *
 * <p>We do not bundle or synthesise an audio tone. The OS owns the sound, the
 * ringer mode (silent / vibrate / normal), and the lock-screen presentation.
 * The invitation itself is only a hint that a call is pending — nothing is
 * connected until the signed two-layer endpoint setup completes, which is why
 * the notification text never says "connected".
 *
 * <p>Ringing is bounded to the same 120-second window the call lifecycle uses,
 * and every terminal path (answer, decline, answered elsewhere, expiry,
 * teardown, activity destruction) stops the ringtone, the vibration and the
 * notification.
 */
final class SereinCallRinger {
    private static final String CHANNEL_CALLS = "serein_calls_v1";
    private static final int CALL_NOTIFICATION_ID = 9102;
    private static final long MAX_RING_MS = 120_000L;
    private static final long[] VIBRATION_PATTERN = { 0L, 800L, 600L };

    private final Context context;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable deadline = () -> stop("deadline");
    private Ringtone ringtone;
    private Vibrator vibrator;
    private boolean ringing;
    private String reason = "idle";

    SereinCallRinger(Context context) {
        this.context = context.getApplicationContext();
    }

    static void ensureChannel(Context context) {
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;
        NotificationChannel channel = new NotificationChannel(CHANNEL_CALLS, "Incoming calls",
                NotificationManager.IMPORTANCE_HIGH);
        channel.setDescription("Incoming Serein audio calls. The ringtone is played by the operating system.");
        // The ringtone is played by RingtoneManager so volume/ringer-mode rules apply; the channel must stay silent
        // or the user would hear two overlapping ringtones.
        channel.setSound(null, null);
        channel.enableVibration(false);
        channel.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        channel.setBypassDnd(false);
        manager.createNotificationChannel(channel);
    }

    /**
     * A wake-up arrived while no activity was running.
     *
     * <p>A broadcast receiver has no account, no session and no idea whether this device is
     * already in a call, so it cannot ring on its own and it must not show a caller name it does
     * not have. What it can do is make the device reachable: post the call-category notification
     * that a locked phone shows, with an intent that opens the app, which then claims the nonce
     * over its own authenticated session and rings for real.
     *
     * <p>Deliberately not a ringtone: the OS notification is what wakes a locked screen, and the
     * ringtone belongs to the activity that can actually show who is calling.
     */
    static void onWakeUp(Context context, String nonceB64) {
        if (context == null || nonceB64 == null || nonceB64.isEmpty()) return;
        Context app = context.getApplicationContext();
        if (!SereinNotifications.permissionGranted(app)) return; // reported by the app instead
        ensureChannel(app);
        NotificationManager manager = (NotificationManager) app.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;
        Intent intent = new Intent(app, MainActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_NEW_TASK);
        // The nonce rides on the intent so the app can claim it on open. It is not a secret that
        // survives: the server redeems it once and refuses a second use.
        intent.putExtra(SereinRingReceiver.EXTRA_NONCE, nonceB64);
        PendingIntent pending = PendingIntent.getActivity(app, CALL_NOTIFICATION_ID, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = new Notification.Builder(app, CHANNEL_CALLS)
                .setSmallIcon(android.R.drawable.sym_action_call)
                .setContentTitle("Incoming Serein call")
                .setContentText("Tap to open Serein. Nothing is connected until both devices confirm the call keys.")
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOngoing(true)
                .setAutoCancel(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setFullScreenIntent(pending, true)
                // The invitation itself expires in 120 s; a ring that outlives it would offer a
                // call that no longer exists.
                .setTimeoutAfter(MAX_RING_MS)
                .setContentIntent(pending);
        try { manager.notify(CALL_NOTIFICATION_ID, builder.build()); } catch (SecurityException ignored) { }
    }

    /**
     * Drop a wake-up notification that has been redeemed (or whose call is gone).
     *
     * <p>Kept next to {@link #onWakeUp} so the notification id has one owner: a cancelled id in
     * two files is a notification that comes back the next time the other path posts.
     */
    static void cancelWakeUp(Context context) {
        if (context == null) return;
        NotificationManager manager = (NotificationManager) context.getApplicationContext()
                .getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager != null) {
            try { manager.cancel(CALL_NOTIFICATION_ID); } catch (SecurityException ignored) { }
        }
    }

    boolean isRinging() { return ringing; }

    String reason() { return reason; }

    /**
     * Start call-style ringing. Safe to call twice; the second call only refreshes
     * the notification text. Never throws: a device that denies notifications or
     * has no ringtone still gets the in-app dialog from the activity.
     */
    synchronized void start(String callerName, boolean video) {
        if (ringing) { postNotification(callerName, video); return; }
        ringing = true;
        reason = "ringing";
        handler.removeCallbacks(deadline);
        handler.postDelayed(deadline, MAX_RING_MS);
        playRingtone();
        startVibration();
        postNotification(callerName, video);
    }

    /** Stop everything. `reason` is kept only for diagnostics/tests. */
    synchronized void stop(String reason) {
        handler.removeCallbacks(deadline);
        this.reason = reason == null ? "stopped" : reason;
        ringing = false;
        stopRingtone();
        stopVibration();
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager != null) {
            try { manager.cancel(CALL_NOTIFICATION_ID); } catch (SecurityException ignored) { }
        }
    }

    private int ringerMode() {
        AudioManager manager = (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
        return manager == null ? AudioManager.RINGER_MODE_NORMAL : manager.getRingerMode();
    }

    private void playRingtone() {
        if (ringerMode() != AudioManager.RINGER_MODE_NORMAL) return;
        Uri uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
        if (uri == null) uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION);
        if (uri == null) return;
        try {
            Ringtone candidate = RingtoneManager.getRingtone(context, uri);
            if (candidate == null) return;
            candidate.setAudioAttributes(new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build());
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) candidate.setLooping(true);
            candidate.play();
            ringtone = candidate;
        } catch (RuntimeException ignored) {
            // A device without a usable ringtone still rings visually and vibrates.
        }
    }

    private void stopRingtone() {
        Ringtone current = ringtone;
        ringtone = null;
        if (current == null) return;
        try { if (current.isPlaying()) current.stop(); } catch (RuntimeException ignored) { }
    }

    private void startVibration() {
        int mode = ringerMode();
        if (mode == AudioManager.RINGER_MODE_SILENT) return;
        try {
            Vibrator device;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                VibratorManager manager = (VibratorManager) context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE);
                device = manager == null ? null : manager.getDefaultVibrator();
            } else {
                device = (Vibrator) context.getSystemService(Context.VIBRATOR_SERVICE);
            }
            if (device == null || !device.hasVibrator()) return;
            vibrator = device;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                device.vibrate(VibrationEffect.createWaveform(VIBRATION_PATTERN, 0));
            } else {
                device.vibrate(VIBRATION_PATTERN, 0);
            }
        } catch (RuntimeException ignored) {
            vibrator = null;
        }
    }

    private void stopVibration() {
        Vibrator device = vibrator;
        vibrator = null;
        if (device == null) return;
        try { device.cancel(); } catch (RuntimeException ignored) { }
    }

    private void postNotification(String callerName, boolean video) {
        if (!SereinNotifications.permissionGranted(context)) return;
        ensureChannel(context);
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;
        Intent intent = new Intent(context, MainActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent pending = PendingIntent.getActivity(context, CALL_NOTIFICATION_ID, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        String safeName = callerName == null || callerName.isEmpty() ? "A contact" : callerName;
        Notification.Builder builder = new Notification.Builder(context, CHANNEL_CALLS)
                .setSmallIcon(android.R.drawable.sym_action_call)
                .setContentTitle("Incoming " + (video ? "video" : "audio") + " call")
                .setContentText(safeName + " · answer in Serein to start the encrypted call")
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOngoing(true)
                .setAutoCancel(false)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setFullScreenIntent(pending, true)
                .setTimeoutAfter(MAX_RING_MS)
                .setContentIntent(pending);
        try { manager.notify(CALL_NOTIFICATION_ID, builder.build()); } catch (SecurityException ignored) { }
    }
}
