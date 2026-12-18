package com.flux.app;

import android.app.Application;
import android.content.ContentValues;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.database.Cursor;
import android.util.DisplayMetrics;
import android.view.WindowManager;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** App-wide state: settings, saved/discovered hosts, the native session, file bridging. */
public class Flux extends Application {
    private static Flux inst;
    public static Flux get() { return inst; }

    public static class Host {
        public String identity = "", name = "", id = "", addr = "";
        public boolean lan, saved;
        // Computers found through the Google account (they may be on another network, e.g. Tailscale).
        public boolean account, reachable = true;
        public String tag = "";
    }

    /** Implemented by whichever activity is in front. All calls arrive on the UI thread. */
    public interface Listener {
        default void onState(int state, int reason, String text) {}
        default void onHostsChanged() {}
        default void onConfig(boolean hevc, int w, int h, int display, int displayCount) {}
        default void onCursorPos(int x, int y, boolean visible) {}
        default void onCursorShape(Bitmap bmp, int hotX, int hotY) {}
        default void onClipFiles(int clipId, String[] paths, long[] sizes, boolean[] dirs) {}
        default void onToast(String text) {}
    }

    public final Handler ui = new Handler(Looper.getMainLooper());
    public SharedPreferences prefs;
    public final List<Host> lanHosts = new ArrayList<>();
    public final List<Host> savedHosts = new ArrayList<>();
    public volatile int state = Native.ST_IDLE;
    public int videoW, videoH, display, displayCount = 1;
    public boolean hevc;
    private Listener listener;
    private String nativeServer = null;
    private byte[] seed;
    // what we are connecting to, for pinning / saving
    private String targetName = "", targetId = "", targetAddr = "";
    private final Map<Integer, Bitmap> cursors = new HashMap<>();
    private final Map<Integer, int[]> cursorHot = new HashMap<>();
    public String lastClipText = "";
    public boolean forceRelay;  // testing: skip hole punching

    @Override public void onCreate() {
        super.onCreate();
        inst = this;
        prefs = getSharedPreferences("flux", MODE_PRIVATE);
        String hex = prefs.getString("identity", "");
        if (hex.length() != 64) {
            byte[] s = new byte[32];
            new SecureRandom().nextBytes(s);
            hex = Hex.of(s);
            prefs.edit().putString("identity", hex).apply();
        }
        seed = Hex.parse(hex);
        loadSaved();
    }

    // ------------------------------------------------------------ the account's computers (LAN or Tailscale)

    public final List<GoogleAuth.RemoteHost> accountHosts = new ArrayList<>();
    public String acctError = "";
    private long acctFetchedMs;
    private boolean acctFetching;

    /** Re-reads the account's computer list in the background (at most every 20 s unless forced). */
    public void refreshAccountHosts(boolean force) {
        if (GoogleAuth.signedIn(this) == null || acctFetching) return;
        long now = android.os.SystemClock.uptimeMillis();
        if (!force && acctFetchedMs != 0 && now - acctFetchedMs < 20000) return;
        acctFetching = true;
        new Thread(() -> {
            Trust.refresh(this, Hex.of(devicePublicKey()), deviceName());  // signed control: certificates, own approval
            List<GoogleAuth.RemoteHost> out = new ArrayList<>();
            String err = GoogleAuth.listHosts(this, out);
            post(() -> {
                acctFetching = false;
                acctFetchedMs = android.os.SystemClock.uptimeMillis();
                acctError = err == null ? "" : err;
                if (err == null) {
                    accountHosts.clear();
                    accountHosts.addAll(out);
                }
                if (listener != null) listener.onHostsChanged();
            });
        }, "rrc-acct-hosts").start();
    }

    public static class Pick { public String addr = "", tag = ""; public boolean reachable; }

    private static int ip4(String s) {  // "a.b.c.d[:port]" -> int, 0 if not an address
        try {
            String[] p = s.split(":")[0].split("\\.");
            if (p.length != 4) return 0;
            return (Integer.parseInt(p[0]) << 24) | (Integer.parseInt(p[1]) << 16) | (Integer.parseInt(p[2]) << 8) | Integer.parseInt(p[3]);
        } catch (Exception e) { return 0; }
    }

    private static boolean isTailscale(int ip) { return (ip >>> 24) == 100 && ((ip >>> 16) & 0xFF) >= 64 && ((ip >>> 16) & 0xFF) <= 127; }

    /** Which of the host's addresses this phone can reach right now: same Wi-Fi first, else Tailscale (if it is on). */
    public Pick pick(GoogleAuth.RemoteHost h) {
        List<int[]> locals = new ArrayList<>();  // {ip, prefix}
        boolean tsLocal = false;
        try {
            for (java.net.NetworkInterface ni : java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (java.net.InterfaceAddress ia : ni.getInterfaceAddresses()) {
                    if (!(ia.getAddress() instanceof java.net.Inet4Address)) continue;
                    byte[] b = ia.getAddress().getAddress();
                    int ip = ((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16) | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF);
                    locals.add(new int[]{ip, ia.getNetworkPrefixLength()});
                    if (isTailscale(ip)) tsLocal = true;
                }
            }
        } catch (Exception ignored) {}
        String lan = null, ts = null;
        for (String a : h.addrs) {
            int ip = ip4(a);
            if (ip == 0) continue;
            if (isTailscale(ip)) {
                if (ts == null) ts = a;
                continue;
            }
            for (int[] l : locals) {
                int mask = l[1] <= 0 ? 0 : -1 << (32 - l[1]);
                if (!isTailscale(l[0]) && (ip & mask) == (l[0] & mask) && lan == null) lan = a;
            }
        }
        Pick p = new Pick();
        if (lan != null) { p.addr = lan; p.tag = "區網"; p.reachable = true; }
        else if (ts != null && tsLocal) { p.addr = ts; p.tag = "Tailscale"; p.reachable = true; }
        else if (ts != null) { p.addr = ts; p.tag = "要先開啟 Tailscale"; p.reachable = false; }
        else { p.addr = h.addrs.isEmpty() ? "" : h.addrs.get(0); p.tag = "不在同一個網路"; p.reachable = false; }
        return p;
    }

    /** Connect straight to a listed computer's chosen address, pinned to the identity it published. */
    public void connectHost(Host h, String password, boolean remember, String server) {
        ensureNative(server);
        targetName = h.name;
        targetId = "";
        targetAddr = h.addr;
        byte[] pin = h.identity.length() == 64 ? Hex.parse(h.identity) : null;
        Trust.prepareBundle(this, Hex.of(devicePublicKey()));
        Native.connect("", h.addr, password, remember, forceRelay, pin);
    }

    public byte[] devicePublicKey() { return Native.publicKey(seed); }
    public String deviceName() { return prefs.getString("device_name", Build.MANUFACTURER + " " + Build.MODEL); }

    public void setListener(Listener l) { listener = l; }
    public void clearListener(Listener l) { if (listener == l) listener = null; }

    private void post(Runnable r) { ui.post(r); }

    // ------------------------------------------------------------ native session

    // ------------------------------------------------------------ quality settings (same choices as the PC app)

    public static final int[] FPS = {0, 30, 60, 90, 120};
    public static final String[] FPS_NAMES = {"跟隨這支手機的螢幕", "30", "60", "90", "120"};
    public static final int[][] RES = {{-1, -1}, {0, 0}, {3840, 2160}, {2560, 1440}, {1920, 1080}, {1280, 720}};
    public static final String[] RES_NAMES = {"跟隨這支手機的螢幕", "不縮放（主機原始解析度）", "3840 × 2160 (4K)", "2560 × 1440", "1920 × 1080", "1280 × 720"};
    public static final String[] MODE_NAMES = {"低延遲（畫質較差）", "平衡（建議）", "高畫質（延遲稍高）"};
    public static final String[] CODEC_NAMES = {"自動（優先 HEVC）", "H.264", "HEVC (H.265)"};

    public int qFps() { return prefs.getInt("q_fps", 0); }
    public int qRes() { return prefs.getInt("q_res", 0); }
    public int qMode() { return prefs.getInt("q_mode", 1); }
    public int qCodec() { return prefs.getInt("q_codec", 0); }
    public int qMaxMbps() { return prefs.getInt("q_max_mbps", 50); }
    public int qMinMbps() { return prefs.getInt("q_min_mbps", 10); }
    public boolean qFixed() { return prefs.getBoolean("q_fixed", false); }
    public boolean qAudio() { return prefs.getBoolean("q_audio", true); }

    /** Pushes the quality settings to the native side (next connection + the live one). */
    public void applyQuality() {
        WindowManager wm = (WindowManager) getSystemService(WINDOW_SERVICE);
        DisplayMetrics dm = new DisplayMetrics();
        wm.getDefaultDisplay().getRealMetrics(dm);
        int sw = Math.max(dm.widthPixels, dm.heightPixels), sh = Math.min(dm.widthPixels, dm.heightPixels);
        int[] r = RES[Math.max(0, Math.min(RES.length - 1, qRes()))];
        int w = r[0] < 0 ? sw : r[0], h = r[1] < 0 ? sh : r[1];
        int fps = qFps() > 0 ? qFps() : (int) Math.min(120, Math.max(30, wm.getDefaultDisplay().getRefreshRate()));
        int max = qMaxMbps(), min = Math.min(qMinMbps(), max);
        int flags = (qFixed() ? 1 : 0) | (qAudio() ? 0 : 4);
        Native.setQuality(w, h, fps, max * 1000, min * 1000, qMode(), qCodec(), flags);
    }

    /** (Re)creates the native endpoint when the server setting changes. */
    public void ensureNative(String server) {
        if (server.equals(nativeServer)) return;
        applyQuality();
        Native.init(seed, deviceName(), server);
        nativeServer = server;
    }

    public void connect(String target, String password, boolean remember, String server) {
        ensureNative(server);
        boolean isId = target.matches("\\d{6,12}");
        String direct = isId ? "" : target;
        byte[] pin = null;
        targetName = target;
        for (Host h : lanHosts) if (h.addr.equals(target) || h.id.equals(target)) { targetName = h.name; if (!isId) direct = h.addr; }
        for (Host h : savedHosts)
            if ((isId && h.id.equals(target)) || (!isId && h.addr.equals(direct))) { pin = Hex.parse(h.identity); targetName = h.name; }
        // A computer of the signed-in account publishes its current identity: that is the trusted one, so a stale pin
        // from an earlier pairing (reinstalled host) never blocks the connection.
        for (GoogleAuth.RemoteHost a : accountHosts) {
            boolean match = isId ? a.hostId.equals(target) : a.addrs.contains(direct);
            if (match && a.identity.length() == 64) { pin = Hex.parse(a.identity); if (!a.name.isEmpty()) targetName = a.name; break; }
        }
        targetId = isId ? target : "";
        targetAddr = direct;
        Trust.prepareBundle(this, Hex.of(devicePublicKey()));
        Native.connect(isId ? target : "", direct, password, remember, forceRelay, pin);
    }

    void nativeState(int st, int reason, String text) {
        state = st;
        post(() -> { if (listener != null) listener.onState(st, reason, text); });
    }

    void nativeDiscovered(String id, String name, String addr, byte[] identity) {
        post(() -> {
            String key = Hex.of(identity);
            for (Host h : lanHosts) if (h.identity.equals(key)) { h.addr = addr; return; }
            Host h = new Host();
            h.identity = key; h.name = name; h.id = id; h.addr = addr; h.lan = true;
            lanHosts.add(h);
            if (listener != null) listener.onHostsChanged();
        });
    }

    /** Identity of the computer we are connected to (verified by the handshake). */
    private volatile String connectedHostKey = "";

    void nativeHostKey(byte[] key) {
        connectedHostKey = Hex.of(key);
        post(() -> {
            String hex = Hex.of(key);
            Host found = null;
            for (Host h : savedHosts) if (h.identity.equals(hex)) found = h;
            if (found == null) { found = new Host(); found.identity = hex; found.saved = true; savedHosts.add(found); }
            found.name = targetName;
            if (!targetId.isEmpty()) found.id = targetId;
            if (!targetAddr.isEmpty()) found.addr = targetAddr;
            storeSaved();
        });
    }

    void nativeConfig(boolean hevc, int w, int h, int fps, int disp, int count) {
        post(() -> {
            this.hevc = hevc; videoW = w; videoH = h; display = disp; displayCount = count;
            if (listener != null) listener.onConfig(hevc, w, h, disp, count);
        });
    }

    void nativeCursorPos(int x, int y, boolean visible) {
        post(() -> { if (listener != null) listener.onCursorPos(x, y, visible); });
    }

    void nativeCursorShape(int id, int w, int h, int hx, int hy, int[] argb) {
        Bitmap b = Bitmap.createBitmap(argb, w, h, Bitmap.Config.ARGB_8888);
        post(() -> {
            cursors.put(id, b);
            cursorHot.put(id, new int[]{hx, hy});
            if (listener != null) listener.onCursorShape(b, hx, hy);
        });
    }

    void nativeCursorUse(int id) {
        post(() -> {
            Bitmap b = cursors.get(id);
            int[] hot = cursorHot.get(id);
            if (b != null && listener != null) listener.onCursorShape(b, hot[0], hot[1]);
        });
    }

    void nativeClipText(String text) {
        post(() -> {
            lastClipText = text;
            android.content.ClipboardManager cm = (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            cm.setPrimaryClip(android.content.ClipData.newPlainText("RRC", text));
            if (listener != null) listener.onToast("已同步主機的剪貼簿文字");
        });
    }

    void nativeClipFiles(int clipId, String[] paths, long[] sizes, boolean[] dirs, boolean push) {
        post(() -> {
            if (push && Trust.pinned(this) && !Trust.valid(this, connectedHostKey, Trust.ROLE_FULL_HOST)) {
                // Signed control: only an approved FULL computer may push files to this phone (never a one-way one).
                android.widget.Toast.makeText(this, "已拒收：這台電腦（單純執行端）不能主動傳檔案過來", android.widget.Toast.LENGTH_LONG).show();
                return;
            }
            if (push) { downloadAll(clipId, paths, sizes, dirs, true); return; }
            if (listener != null) listener.onClipFiles(clipId, paths, sizes, dirs);
        });
    }

    // ------------------------------------------------------------ files

    private final Map<Integer, Uri> readTokens = new HashMap<>();
    private final Map<Integer, FileChannel> openChannels = new HashMap<>();
    private int nextToken = 1;

    /** Sends picked/shared files to the host (saved there in Downloads\Flux). */
    public boolean pushUris(List<Uri> uris) {
        List<String> names = new ArrayList<>();
        List<Long> sizes = new ArrayList<>();
        List<Integer> tokens = new ArrayList<>();
        for (Uri u : uris) {
            String name = "file";
            long size = -1;
            try (Cursor c = getContentResolver().query(u, null, null, null, null)) {
                if (c != null && c.moveToFirst()) {
                    int ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME), si = c.getColumnIndex(OpenableColumns.SIZE);
                    if (ni >= 0 && c.getString(ni) != null) name = c.getString(ni);
                    if (si >= 0 && !c.isNull(si)) size = c.getLong(si);
                }
            } catch (Exception ignored) {}
            if (size < 0) {
                try (ParcelFileDescriptor pfd = getContentResolver().openFileDescriptor(u, "r")) { size = pfd.getStatSize(); } catch (Exception e) { continue; }
            }
            name = name.replace('/', '_').replace('\\', '_').replace(':', '_');
            int tok;
            synchronized (readTokens) { tok = nextToken++; readTokens.put(tok, u); }
            names.add(name); sizes.add(size); tokens.add(tok);
        }
        if (names.isEmpty()) return false;
        long[] s = new long[sizes.size()];
        int[] t = new int[tokens.size()];
        for (int i = 0; i < s.length; i++) { s[i] = sizes.get(i); t[i] = tokens.get(i); }
        return Native.pushFiles(names.toArray(new String[0]), s, t);
    }

    /** Called by native code on its transfer thread: positional read from a content Uri. */
    int readFile(int token, long offset, byte[] buf, int len) {
        try {
            FileChannel ch;
            synchronized (readTokens) {
                ch = openChannels.get(token);
                if (ch == null) {
                    Uri u = readTokens.get(token);
                    if (u == null) return -1;
                    ParcelFileDescriptor pfd = getContentResolver().openFileDescriptor(u, "r");
                    ch = new FileInputStream(pfd.getFileDescriptor()).getChannel();
                    openChannels.put(token, ch);
                }
            }
            int got = ch.read(ByteBuffer.wrap(buf, 0, len), offset);
            return Math.max(got, 0);
        } catch (IOException e) {
            return -1;
        }
    }

    /** Downloads files the host offered into Downloads/Flux. */
    public void downloadAll(int clipId, String[] paths, long[] sizes, boolean[] dirs, boolean push) {
        if (listener != null) listener.onToast("正在下載 " + paths.length + " 個項目…");
        new Thread(() -> {
            int ok = 0;
            for (int i = 0; i < paths.length; i++) {
                if (dirs[i]) continue;
                String rel = paths[i];
                String name = rel.substring(rel.lastIndexOf('/') + 1);
                String sub = rel.contains("/") ? rel.substring(0, rel.lastIndexOf('/')) : "";
                try {
                    ParcelFileDescriptor pfd;
                    Uri item = null;
                    if (Build.VERSION.SDK_INT >= 29) {
                        ContentValues v = new ContentValues();
                        v.put(MediaStore.Downloads.DISPLAY_NAME, name);
                        v.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/RRC" + (sub.isEmpty() ? "" : "/" + sub));
                        v.put(MediaStore.Downloads.IS_PENDING, 1);
                        item = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                        pfd = getContentResolver().openFileDescriptor(item, "w");
                    } else {
                        File dir = new File(getExternalFilesDir(null), "RRC/" + sub);
                        dir.mkdirs();
                        pfd = ParcelFileDescriptor.open(new File(dir, name), ParcelFileDescriptor.MODE_CREATE | ParcelFileDescriptor.MODE_TRUNCATE | ParcelFileDescriptor.MODE_WRITE_ONLY);
                    }
                    boolean done = Native.download(clipId, i, sizes[i], pfd.getFd());
                    pfd.close();
                    if (item != null) {
                        if (done) {
                            ContentValues v = new ContentValues();
                            v.put(MediaStore.Downloads.IS_PENDING, 0);
                            getContentResolver().update(item, v, null, null);
                        } else {
                            getContentResolver().delete(item, null, null);
                        }
                    }
                    if (done) ok++;
                } catch (Exception e) {
                    android.util.Log.w("Flux", "download failed", e);
                }
            }
            if (push) Native.pushDone(clipId);
            int count = ok;
            post(() -> { if (listener != null) listener.onToast("已下載 " + count + " 個檔案到 下載/RRC"); });
        }, "flux-download").start();
    }

    // ------------------------------------------------------------ saved hosts

    private void loadSaved() {
        savedHosts.clear();
        for (String line : prefs.getString("hosts", "").split("\n")) {
            String[] p = line.split("\\|", -1);
            if (p.length < 4 || p[0].length() != 64) continue;
            Host h = new Host();
            h.identity = p[0]; h.name = p[1]; h.id = p[2]; h.addr = p[3]; h.saved = true;
            savedHosts.add(h);
        }
    }

    private void storeSaved() {
        StringBuilder sb = new StringBuilder();
        for (Host h : savedHosts) sb.append(h.identity).append('|').append(h.name.replace("|", " ")).append('|').append(h.id).append('|').append(h.addr).append('\n');
        prefs.edit().putString("hosts", sb.toString()).apply();
        if (listener != null) listener.onHostsChanged();
    }

    public void forget(Host h) {
        savedHosts.remove(h);
        storeSaved();
    }
}
