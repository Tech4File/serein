package io.serein.chat;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

/**
 * Keeps an accepted, media-confirmed call alive while the app is not in front.
 *
 * Android kills background microphone capture unless the process holds a foreground
 * service of type {@code microphone}; that is the only reason this service exists.
 * It carries no call state, keys or media: those stay in the volatile in-process call
 * lifecycle, and stopping it never ends the call by itself.
 *
 * The service is started only from the conversation screen after the user enabled
 * encrypted audio and the microphone grant exists, which is what Android requires for
 * a microphone-typed foreground service started from a visible app.
 */
public final class SereinCallForegroundService extends Service {
    static final String ACTION_START = "io.serein.chat.action.CALL_FOREGROUND_START";
    static final String ACTION_STOP = "io.serein.chat.action.CALL_FOREGROUND_STOP";
    static final String EXTRA_PEER_NAME = "io.serein.chat.extra.CALL_PEER_NAME";
    static final String CHANNEL_ID = "serein_active_call";
    private static final int NOTIFICATION_ID = 0x5E1E;

    /** Start the foreground call notification; safe to call repeatedly. */
    static void start(Context context, String peerName) { start(context, peerName, false, null); }
    static void start(Context context, String peerName, boolean video) { start(context, peerName, video, null); }
    static void start(Context context, String peerName, boolean video, String userId) {
        if (context == null) return;
        Intent intent = new Intent(context, SereinCallForegroundService.class)
                .setAction(ACTION_START)
                .putExtra("video", video)
                .putExtra(EXTRA_PEER_NAME, peerName == null ? "" : peerName)
                .putExtra("user_id", userId == null ? "" : userId);
        startSafely(context, intent);
    }

    /** Remove the foreground call notification; never ends the call. */
    static void stop(Context context) {
        if (context == null) return;
        context.stopService(new Intent(context, SereinCallForegroundService.class));
    }

    private static void startSafely(Context context, Intent intent) {
        try {
            // minSdk is 28, so startForegroundService is always available here.
            context.startForegroundService(intent);
        } catch (RuntimeException restricted) {
            // Background start restrictions: never crash a live call over the notification.
        }
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (!ACTION_START.equals(action)) {
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }
        try {
            Notification notification = buildNotification(intent.getStringExtra(EXTRA_PEER_NAME),
                    intent.getStringExtra("user_id"));
            // Microphone and camera foreground-service type constants start at API 30.
            // Android 14+ rejects a foreground service whose type does not match its work.
            if (Build.VERSION.SDK_INT >= 30) {
                int types = ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE;
                if (Build.VERSION.SDK_INT >= 30 && intent.getBooleanExtra("video", false)
                        && checkSelfPermission(android.Manifest.permission.CAMERA) == android.content.pm.PackageManager.PERMISSION_GRANTED)
                    types |= ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA;
                startForeground(NOTIFICATION_ID, notification, types);
            } else {
                startForeground(NOTIFICATION_ID, notification);
            }
        } catch (RuntimeException refused) {
            // Never leave a half-started service behind.
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private Notification buildNotification(String peerName, String userId) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (manager != null && manager.getNotificationChannel(CHANNEL_ID) == null) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID, "Active calls",
                    NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("Shown while an encrypted call is connected.");
            channel.setSound(null, null);
            channel.enableVibration(false);
            manager.createNotificationChannel(channel);
        }
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle(peerName == null || peerName.isEmpty() ? "Serein call" : peerName)
                .setContentText("Serein is keeping your encrypted call audio running in the background.")
                .setSmallIcon(android.R.drawable.stat_sys_phone_call)
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PRIVATE);
        Intent reopen = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        if (userId != null && userId.matches("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"))
            reopen.putExtra("return_to_call_user_id", userId);
        PendingIntent open = PendingIntent.getActivity(this, 0, reopen,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        builder.setContentIntent(open);
        return builder.build();
    }

    @Override public IBinder onBind(Intent intent) { return null; }
}
