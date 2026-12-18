package com.flux.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

/**
 * Keeps the app process running while the browser is in front during Google sign-in. Without it Android freezes
 * the backgrounded app, so the loopback listener never answers the browser's redirect (the page just spins).
 */
public class SignInService extends Service {
    private static final String CHANNEL = "rrc-signin";

    static void start(Context c) {
        Intent i = new Intent(c, SignInService.class);
        if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(i);
        else c.startService(i);
    }

    static void stop(Context c) { c.stopService(new Intent(c, SignInService.class)); }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26)
            nm.createNotificationChannel(new NotificationChannel(CHANNEL, "Google 登入", NotificationManager.IMPORTANCE_LOW));
        Notification.Builder b = Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(this, CHANNEL) : new Notification.Builder(this);
        Notification n = b.setSmallIcon(R.drawable.ic_launcher).setContentTitle("RRC").setContentText("正在等待 Google 登入…")
                .setOngoing(true).build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE);
        else startForeground(1, n);
        return START_NOT_STICKY;
    }

    // shortService: the system allows ~3 minutes, the same as the sign-in timeout.
    @Override public void onTimeout(int startId) { stopSelf(); }

    @Override public IBinder onBind(Intent intent) { return null; }
}
