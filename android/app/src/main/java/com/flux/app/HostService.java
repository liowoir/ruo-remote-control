package com.flux.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.SystemClock;
import android.view.Surface;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/**
 * Controlled mode: this phone is a host. The screen is captured with MediaProjection, encoded to H.264 with MediaCodec
 * and sent through the shared core (same protocol, encryption and account lock as a PC host). Touches and system
 * buttons from the PC are performed by {@link RemoteInputService}.
 */
public final class HostService extends Service {
    static volatile HostService inst;
    static final String EXTRA_CODE = "code", EXTRA_DATA = "data";

    private MediaProjection proj;
    private VirtualDisplay vd;
    private MediaCodec enc;
    private Surface surf;
    private Thread outThread;
    private volatile boolean running;
    private HandlerThread ht;
    private Handler h;
    private WifiManager.MulticastLock mcast;

    private int encW, encH, dpi, devW, devH, fps = 60, kbps = 20000;
    private byte[] csd = new byte[0];
    private long lastSyncMs;
    private volatile boolean wantSync;
    private final List<Integer> videoClients = new ArrayList<>();
    private volatile long trustFetchMs;
    private boolean fetchingTrust;

    // ------------------------------------------------------------ static entry points (called from native threads)

    static void onClient(int connId, String name, boolean video) {
        HostService s = inst;
        if (s != null) s.h.post(() -> s.clientEvent(connId, name, video));
    }

    static void onMessage(int connId, byte[] m) {
        HostService s = inst;
        if (s != null) s.handle(connId, m);
    }

    static void onLoss() {
        HostService s = inst;
        if (s != null) s.requestSync();
    }

    static void onBitrate(int k) {
        HostService s = inst;
        if (s != null) s.h.post(() -> s.setBitrate(k));
    }

    static void onUntrusted() {
        HostService s = inst;
        if (s != null) s.h.post(s::refreshTrust);
    }

    static void onInputServiceChanged() {
        HostService s = inst;
        if (s != null) s.h.post(() -> s.sendInfo(0));
    }

    static void onForegroundChanged(String pkg) {
        HostService s = inst;
        if (s != null) s.h.post(() -> s.sendInfo(0));
    }

    public static boolean isRunning() { return inst != null; }

    public static void stop(Context c) { c.stopService(new Intent(c, HostService.class)); }

    // ------------------------------------------------------------ lifecycle

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (inst != null || intent == null) return START_NOT_STICKY;
        Intent data = intent.getParcelableExtra(EXTRA_DATA);
        int code = intent.getIntExtra(EXTRA_CODE, 0);
        if (data == null) {
            stopSelf();
            return START_NOT_STICKY;
        }
        startForegroundNow();
        ht = new HandlerThread("rrc-host");
        ht.start();
        h = new Handler(ht.getLooper());
        inst = this;
        MediaProjectionManager mpm = (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);
        try {
            proj = mpm.getMediaProjection(code, data);
        } catch (Exception e) {
            proj = null;
        }
        if (proj == null) {
            stopSelf();
            return START_NOT_STICKY;
        }
        proj.registerCallback(new MediaProjection.Callback() {
            @Override public void onStop() { h.post(() -> stopSelf()); }
        }, h);
        WifiManager wm = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
        if (wm != null) {
            mcast = wm.createMulticastLock("rrc-host");
            mcast.setReferenceCounted(false);
            mcast.acquire();  // LAN discovery probes are broadcasts
        }
        h.post(this::startHost);
        return START_NOT_STICKY;
    }

    private void startForegroundNow() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        nm.createNotificationChannel(new NotificationChannel("host", "手機被控制", NotificationManager.IMPORTANCE_LOW));
        PendingIntent pi = PendingIntent.getActivity(this, 0, new Intent(this, HostSetupActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(this, "host")
                .setContentTitle("RRC：這支手機可以被你的電腦控制")
                .setContentText("點一下開啟設定／停止")
                .setSmallIcon(android.R.drawable.ic_menu_view)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 29) startForeground(77, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION);
        else startForeground(77, n);
    }

    private void startHost() {
        Flux app = Flux.get();
        String name = app.deviceName();
        String id = app.prefs.getString("host_id", "");
        if (id.length() != 9) {
            id = String.valueOf(100000000 + new SecureRandom().nextInt(900000000));
            app.prefs.edit().putString("host_id", id).apply();
        }
        String seedHex = app.prefs.getString("host_seed", "");
        if (seedHex.length() != 64) {
            byte[] s = new byte[32];
            new SecureRandom().nextBytes(s);
            seedHex = Hex.of(s);
            app.prefs.edit().putString("host_seed", seedHex).apply();
        }
        List<String> trusted = trustedControllers();
        if (trusted == null) trusted = new ArrayList<>();
        trustFetchMs = SystemClock.uptimeMillis();
        boolean ok = Native.hostStart(Hex.parse(seedHex), name, id, app.prefs.getString("server", ""), BuildConfig.VERSION_NAME, trusted.toArray(new String[0]));
        if (!ok) {
            stopSelf();
            return;
        }
        int[] sz = RemoteInputService.realSize(this);
        devW = sz[0];
        devH = sz[1];
        dpi = sz[2];
        startEncoder();
        running = true;
    }

    @Override public void onDestroy() {
        running = false;
        inst = null;
        if (h != null) h.removeCallbacksAndMessages(null);
        stopEncoder();
        if (vd != null) vd.release();
        vd = null;
        if (proj != null) {
            try { proj.stop(); } catch (Exception ignored) {}
        }
        Native.hostStop();
        if (mcast != null && mcast.isHeld()) mcast.release();
        if (ht != null) ht.quitSafely();
        super.onDestroy();
    }

    // ------------------------------------------------------------ capture + encode

    private static int even(int v) { return v & ~1; }

    private void startEncoder() {
        // Long side at most 1920 px: plenty for a phone screen at a PC window's size, and every encoder copes with it.
        float sc = Math.min(1f, 1920f / Math.max(devW, devH));
        encW = even(Math.round(devW * sc));
        encH = even(Math.round(devH * sc));
        try {
            MediaFormat f = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, encW, encH);
            f.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
            f.setInteger(MediaFormat.KEY_BIT_RATE, kbps * 1000);
            f.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
            f.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 5);
            f.setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR);
            f.setLong("repeat-previous-frame-after", 150000);  // a still screen still produces frames (keyframe requests work)
            if (Build.VERSION.SDK_INT >= 23) f.setInteger(MediaFormat.KEY_PRIORITY, 0);
            if (Build.VERSION.SDK_INT >= 30) f.setInteger(MediaFormat.KEY_LATENCY, 1);
            enc = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
            enc.configure(f, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            surf = enc.createInputSurface();
            enc.start();
        } catch (Exception e) {
            android.util.Log.e("Flux", "encoder: " + e);
            stopSelf();
            return;
        }
        csd = new byte[0];
        if (vd == null) {
            vd = proj.createVirtualDisplay("rrc", encW, encH, dpi, DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, surf, null, h);
        } else {
            vd.resize(encW, encH, dpi);
            vd.setSurface(surf);
        }
        final MediaCodec codec = enc;
        outThread = new Thread(() -> drain(codec), "rrc-host-out");
        outThread.start();
        for (int id : videoClients) sendConfig(id);
        requestSync();
    }

    private void stopEncoder() {
        MediaCodec c = enc;
        enc = null;
        if (c != null) {
            try { c.stop(); } catch (Exception ignored) {}
            try { c.release(); } catch (Exception ignored) {}
        }
        if (outThread != null) {
            try { outThread.join(500); } catch (InterruptedException ignored) {}
            outThread = null;
        }
        if (surf != null) surf.release();
        surf = null;
    }

    private void drain(MediaCodec codec) {
        MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
        byte[] buf = new byte[1 << 20];
        while (true) {
            int i;
            try {
                i = codec.dequeueOutputBuffer(info, 20000);
            } catch (Exception e) {
                return;  // stopped
            }
            if (i < 0) continue;
            try {
                ByteBuffer bb = codec.getOutputBuffer(i);
                if (bb != null && info.size > 0) {
                    bb.position(info.offset);
                    bb.limit(info.offset + info.size);
                    if ((info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                        csd = new byte[info.size];
                        bb.get(csd);
                    } else {
                        boolean key = (info.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0;
                        int total = info.size + (key ? csd.length : 0);
                        if (total > buf.length) buf = new byte[total * 2];
                        int at = 0;
                        if (key) {
                            System.arraycopy(csd, 0, buf, 0, csd.length);
                            at = csd.length;
                        }
                        bb.get(buf, at, info.size);
                        Native.hostVideo(buf, total, key);
                    }
                }
            } catch (Exception ignored) {
            }
            try {
                codec.releaseOutputBuffer(i, false);
            } catch (Exception e) {
                return;
            }
            if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) return;
        }
    }

    private void requestSync() {
        MediaCodec c = enc;
        long now = SystemClock.uptimeMillis();
        if (c == null || now - lastSyncMs < 100) return;
        lastSyncMs = now;
        try {
            Bundle b = new Bundle();
            b.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
            c.setParameters(b);
        } catch (Exception ignored) {
        }
    }

    private void setBitrate(int k) {
        k = Math.max(3000, Math.min(60000, k));
        if (Math.abs(k - kbps) < 500) return;
        kbps = k;
        MediaCodec c = enc;
        if (c == null) return;
        try {
            Bundle b = new Bundle();
            b.putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, kbps * 1000);
            c.setParameters(b);
        } catch (Exception ignored) {
        }
    }

    // ------------------------------------------------------------ the protocol side

    private static ByteBuffer msg(int type, int cap) {
        ByteBuffer b = ByteBuffer.allocate(cap).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort((short) type);
        return b;
    }

    private static byte[] bytes(ByteBuffer b) {
        byte[] out = new byte[b.position()];
        System.arraycopy(b.array(), 0, out, 0, out.length);
        return out;
    }

    private void clientEvent(int connId, String name, boolean video) {
        if (name == null) {  // left
            videoClients.remove((Integer) connId);
            return;
        }
        // MSG_HOST_INFO [str8 version][u8 remoteUpdateAllowed]
        ByteBuffer b = msg(33, 64);
        byte[] v = BuildConfig.VERSION_NAME.getBytes(StandardCharsets.UTF_8);
        b.put((byte) v.length).put(v).put((byte) 0);
        Native.hostControl(connId, bytes(b));
        sendInfo(connId);
        if (video) {
            videoClients.add(connId);
            sendConfig(connId);
            requestSync();
        }
    }

    // MSG_CONFIG [u8 codec 0=h264][u16 w][u16 h][u16 fps][u8 display][u8 displayCount] + per display [u16 w][u16 h][str8 name]
    private void sendConfig(int connId) {
        ByteBuffer b = msg(3, 64);
        b.put((byte) 0).putShort((short) encW).putShort((short) encH).putShort((short) fps).put((byte) 0).put((byte) 1);
        byte[] nm = "*1".getBytes(StandardCharsets.UTF_8);
        b.putShort((short) devW).putShort((short) devH).put((byte) nm.length).put(nm);
        Native.hostControl(connId, bytes(b));
    }

    // MSG_PHONE_INFO [u8 flags bit0 = input service on][str8 foreground package]
    private void sendInfo(int connId) {
        ByteBuffer b = msg(19, 300);
        b.put((byte) (RemoteInputService.inst != null ? 1 : 0));
        byte[] p = RemoteInputService.foreground.getBytes(StandardCharsets.UTF_8);
        int n = Math.min(p.length, 200);
        b.put((byte) n).put(p, 0, n);
        Native.hostControl(connId, bytes(b));
    }

    /** Who may control this phone: signed controllers once the account root is pinned, else (old accounts) the
     *  account's device list. Network: call off the UI thread. Returns null on a network error. */
    private List<String> trustedControllers() {
        Flux app = Flux.get();
        Trust.refresh(this, Hex.of(app.devicePublicKey()), app.deviceName());
        List<String> t = new ArrayList<>();
        if (Trust.pinned(this)) {
            for (String s : Trust.controllers(this)) t.add(s);
            return t;
        }
        return GoogleAuth.listDevices(this, t) == null ? t : null;
    }

    private void refreshTrust() {
        long now = SystemClock.uptimeMillis();
        if (fetchingTrust || now - trustFetchMs < 3000) return;
        fetchingTrust = true;
        trustFetchMs = now;
        new Thread(() -> {
            List<String> t = trustedControllers();
            if (t != null) Native.hostSetTrusted(t.toArray(new String[0]));
            fetchingTrust = false;
        }, "rrc-trust").start();
    }

    private float lastX, lastY;
    private boolean mouseDown;

    private void handle(int connId, byte[] m) {
        ByteBuffer b = ByteBuffer.wrap(m).order(ByteOrder.LITTLE_ENDIAN);
        int type = b.getShort() & 0xffff;
        RemoteInputService in = RemoteInputService.inst;
        int[] sz = {devW, devH};
        switch (type) {
            case 12: {  // MSG_MOUSE_ABS [u16 x][u16 y]
                if (b.remaining() < 4) return;
                lastX = (b.getShort() & 0xffff) / 65535f * sz[0];
                lastY = (b.getShort() & 0xffff) / 65535f * sz[1];
                if (mouseDown && in != null) in.touch(0, 1, lastX, lastY);
                break;
            }
            case 11: {  // MSG_MOUSE_BTN [u8 button][u8 down]
                if (b.remaining() < 2) return;
                int btn = b.get() & 0xff;
                boolean down = b.get() != 0;
                if (in == null) return;
                if (btn == 1) {
                    mouseDown = down;
                    in.touch(0, down ? 0 : 2, lastX, lastY);
                } else if (btn == 2 && down) {
                    in.action(1);  // right click = Back, like an emulator
                } else if (btn == 3 && down) {
                    in.action(2);  // middle click = Home
                }
                break;
            }
            case 14: {  // MSG_WHEEL [s16 vertical][s16 horizontal]
                if (b.remaining() < 4 || in == null) return;
                short v = b.getShort(), hz = b.getShort();
                in.swipe(lastX, lastY, -hz / 120f * 240, v / 120f * 240);
                break;
            }
            case 17: {  // MSG_TOUCH [u8 pointer][u8 action][u16 x][u16 y]
                if (b.remaining() < 6 || in == null) return;
                int id = b.get() & 0xff, act = b.get() & 0xff;
                float x = (b.getShort() & 0xffff) / 65535f * sz[0], y = (b.getShort() & 0xffff) / 65535f * sz[1];
                in.touch(id + 1, act, x, y);  // id 0 is the mouse
                break;
            }
            case 18: {  // MSG_PHONE_KEY [u8 key]
                if (b.remaining() < 1 || in == null) {
                    if (b.remaining() >= 1) {  // volume works without the input service
                        int k = b.get() & 0xff;
                        android.media.AudioManager am = (android.media.AudioManager) getSystemService(AUDIO_SERVICE);
                        if (am != null && k >= 8 && k <= 10)
                            am.adjustStreamVolume(android.media.AudioManager.STREAM_MUSIC,
                                    k == 8 ? android.media.AudioManager.ADJUST_RAISE : k == 9 ? android.media.AudioManager.ADJUST_LOWER
                                            : android.media.AudioManager.ADJUST_TOGGLE_MUTE, android.media.AudioManager.FLAG_SHOW_UI);
                    }
                    return;
                }
                in.action(b.get() & 0xff);
                break;
            }
            case 15: {  // MSG_TEXT utf8
                if (in == null) return;
                byte[] t = new byte[b.remaining()];
                b.get(t);
                in.text(new String(t, StandardCharsets.UTF_8));
                break;
            }
            case 10: {  // MSG_KEY [u16 scancode][u8 flags]: Esc = Back
                if (b.remaining() < 3 || in == null) return;
                int sc = b.getShort() & 0xffff, fl = b.get() & 0xff;
                if (sc == 0x01 && (fl & 1) != 0) in.action(1);
                break;
            }
            case 31: {  // MSG_SET_QUALITY [u32 maxKbps]...
                if (b.remaining() < 4) return;
                int k = b.getInt();
                h.post(() -> setBitrate(Math.min(k, 40000)));
                break;
            }
            default:
                break;
        }
    }
}
