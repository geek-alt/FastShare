package com.fastshare.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

/**
 * Keeps the process in the foreground service state while a transfer runs.
 *
 * <p>Without this, Android moves a screen-off activity to {@code TOP_SLEEPING}
 * and applies the background network firewall, which drops the transfer's
 * packets. The service holds the {@code connectedDevice} foreground type
 * required by API 34+.
 *
 * <p>A transfer can fail before Android delivers this service's first
 * onStartCommand(). MainActivity asks the lifecycle to stop; this service then
 * calls startForeground() and immediately stops itself instead of letting the
 * caller stopService() before startForeground() has run.
 */
public class TransferGuardService extends Service {
    private static final String CHANNEL_ID = "fastshare-transfer";
    private static final int NOTIFICATION_ID = 1;
    static final TransferGuardLifecycle LIFECYCLE = new TransferGuardLifecycle();

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "FastShare transfers", NotificationManager.IMPORTANCE_LOW);
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        Notification notification = builder
                .setContentTitle("FastShare")
                .setContentText("Transfer in progress")
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setOngoing(true)
                .build();
        startForeground(NOTIFICATION_ID, notification);
        if (LIFECYCLE.started()) {
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
