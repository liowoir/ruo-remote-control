package com.flux.app;

/** JNI surface of libflux (shared C++ core + MediaCodec decoder). Callbacks arrive on native threads. */
public final class Native {
    static { System.loadLibrary("flux"); }

    // ClientState / FailReason values from core/client.h
    public static final int ST_IDLE = 0, ST_CONTACTING = 1, ST_PUNCHING = 2, ST_HANDSHAKING = 3, ST_AUTHENTICATING = 4,
            ST_CONNECTED = 5, ST_FAILED = 6, ST_CLOSED = 7;
    public static final int FAIL_PASSWORD_REQUIRED = 4, FAIL_WRONG_PASSWORD = 5, FAIL_HOST_KEY_CHANGED = 6,
            FAIL_ACCOUNT_REJECTED = 12, FAIL_DEVICE_KIND_OFF = 13;

    public static native boolean init(byte[] seed, String deviceName, String server);
    // flags: QF_FIXED_BITRATE 1, QF_NO_AUDIO 4 (core/protocol.h); mode 0 low latency 1 balanced 2 quality; codecPref 0 auto 1 H.264 2 HEVC
    public static native void setQuality(int maxW, int maxH, int fps, int maxKbps, int minKbps, int mode, int codecPref, int flags);
    public static native byte[] publicKey(byte[] seed);
    public static native boolean hevcSupported();
    public static native void discover();
    public static native void connect(String hostId, String direct, String password, boolean remember, boolean forceRelay, byte[] pinnedKey);
    public static native void disconnect();
    public static native void refresh();  // ask the host for a fresh full picture (app came back to the front)
    public static native void setSurface(android.view.Surface s);

    public static native void key(int scancode, boolean extended, boolean down);
    public static native void text(String s);
    public static native void mouseAbs(int x, int y);
    public static native void mouseRel(int dx, int dy);
    public static native void mouseButton(int button, boolean down);
    public static native void wheel(int vertical, int horizontal);
    public static native void setDisplay(int index);
    public static native void ctrlAltDel();

    // ---- signed control (core/trust.h); certs / revokes are the hex payloads of the account's notes
    public static native boolean trustValid(String rootHex, String[] certs, String[] revokes, String subjectHex, int role);
    public static native String[] trustSubjects(String rootHex, String[] certs, String[] revokes, int role);
    public static native String[] trustPrune(String rootHex, String[] certs, String[] revokes);  // "c <hex>" / "v <hex>"
    public static native String[] trustRootNote(String note);  // {root, signer} or null
    public static native String trustCode(int kind, String subjectHex, String hostHex, String rootHex);
    public static native String trustOwnerHash(String sub);
    /** Builds this device's certificate bundle and keeps it for the next connect(). */
    public static native String trustBundle(String rootHex, String[] certs, String[] revokes, String subjectHex);
    public static native void gamepadAttach(int pad, boolean attached);
    public static native void gamepad(int pad, int buttons, int lt, int rt, int lx, int ly, int rx, int ry);

    public static native void offerText(String text);
    public static native boolean pushFiles(String[] names, long[] sizes, int[] tokens);
    public static native boolean download(int clipId, int index, long size, int fd);
    public static native void pushDone(int clipId);
    public static native double[] stats();  // fps, Mbps, rtt ms, latency ms, loss %, decode ms, relayed
    public static native String path();

    // ---- controlled mode: this phone is a host (cpp/android_host.cpp)
    public static native boolean hostStart(byte[] seed, String name, String hostId, String server, String version, String[] trustedPk);
    public static native void hostSetTrusted(String[] trustedPk);
    public static native void hostStop();
    public static native int hostPort();
    public static native void hostVideo(byte[] data, int len, boolean key);
    public static native void hostControl(int connId, byte[] msg);
    public static native void hostSetQuality(int connId, int maxKbps);
    static void onHostClient(int connId, String name, boolean video) { HostService.onClient(connId, name, video); }
    static void onHostMsg(int connId, byte[] msg) { HostService.onMessage(connId, msg); }
    static void onHostLoss(int first) { HostService.onLoss(); }
    static void onHostBitrate(int kbps) { HostService.onBitrate(kbps); }
    static void onHostUntrusted() { HostService.onUntrusted(); }

    // ---- callbacks from native threads
    static void onState(int state, int reason, String text) { Flux.get().nativeState(state, reason, text); }
    static void onDiscovered(String id, String name, String addr, byte[] identity) { Flux.get().nativeDiscovered(id, name, addr, identity); }
    static void onHostKey(byte[] key) { Flux.get().nativeHostKey(key); }
    static void onConfig(boolean hevc, int w, int h, int fps, int display, int displayCount) { Flux.get().nativeConfig(hevc, w, h, fps, display, displayCount); }
    static void onCursorPos(int x, int y, boolean visible) { Flux.get().nativeCursorPos(x, y, visible); }
    static void onCursorShape(int id, int w, int h, int hotX, int hotY, int[] argb) { Flux.get().nativeCursorShape(id, w, h, hotX, hotY, argb); }
    static void onCursorUse(int id) { Flux.get().nativeCursorUse(id); }
    static void onClipText(String text) { Flux.get().nativeClipText(text); }
    static void onClipFiles(int clipId, String[] paths, long[] sizes, boolean[] dirs, boolean push) { Flux.get().nativeClipFiles(clipId, paths, sizes, dirs, push); }
    static int readFile(int token, long offset, byte[] buf, int len) { return Flux.get().readFile(token, offset, buf, len); }
}
