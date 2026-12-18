package com.flux.app;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;
import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * Self-update from the GitHub repo's releases, like the PC app (win/ghupdate.cpp): the same fine-grained
 * read-only token (pasted once, kept encrypted with the Android Keystore), asset "RRC-Android.apk" of the latest
 * release, installed through PackageInstaller (Android asks the user to confirm). Without a token the app can't
 * see the private repo, so "檢查更新" opens the releases page in the browser instead.
 */
public final class Updater {
    public static final String REPO = "liowoir/ruo-remote-control";
    public static final String RELEASES_PAGE = "https://github.com/" + REPO + "/releases/latest";
    private static final String ASSET = "RRC-Android.apk";

    public static final class Release { public String version = "", assetUrl = ""; }
    public interface Checked { void checked(Release newer, String error); }  // newer == null: up to date (or error)
    public interface Progress { void progress(int percent); }

    private static SharedPreferences prefs(Context c) { return c.getSharedPreferences("flux", Context.MODE_PRIVATE); }

    public static boolean hasToken(Context c) { return !prefs(c).getString("gh_token", "").isEmpty(); }

    public static void setToken(Context c, String token) throws Exception {
        token = token.trim();
        if (token.isEmpty()) prefs(c).edit().remove("gh_token").apply();
        else prefs(c).edit().putString("gh_token", GoogleAuth.seal(token)).apply();
    }

    private static String token(Context c) {
        String s = prefs(c).getString("gh_token", "");
        return s.isEmpty() ? null : GoogleAuth.unseal(s);
    }

    /** "0.9.16" < "0.9.17" (numeric, dotted). */
    static boolean newer(String a, String b) {
        String[] x = a.replaceAll("^v", "").split("\\."), y = b.replaceAll("^v", "").split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int p = i < x.length ? parse(x[i]) : 0, q = i < y.length ? parse(y[i]) : 0;
            if (p != q) return p > q;
        }
        return false;
    }

    private static int parse(String s) {
        try { return Integer.parseInt(s.replaceAll("\\D.*$", "")); } catch (Exception e) { return 0; }
    }

    /** Background thread; callback on that thread. */
    public static void check(Context c, Checked cb) {
        Context app = c.getApplicationContext();
        new Thread(() -> {
            try {
                String tok = token(app);
                // No token is fine once the project is public; a token still works for the private one.
                HttpURLConnection h = open("https://api.github.com/repos/" + REPO + "/releases/latest", tok, "application/vnd.github+json");
                int code = h.getResponseCode();
                if (code == 401) { cb.checked(null, "GitHub 權杖無效或已過期"); return; }
                if (code == 404) { cb.checked(null, tok == null ? "GitHub 上的 RRC 還是私人專案：要先設定 GitHub 更新權杖" : "權杖沒有讀取這個專案的權限，或專案還沒有任何版本"); return; }
                if (code == 403 && tok == null) { cb.checked(null, "GitHub 暫時限制了查詢次數，請過一陣子再試"); return; }
                if (code != 200) { cb.checked(null, "GitHub 回應錯誤（" + code + "）"); return; }
                JSONObject rel = new JSONObject(readAll(h.getInputStream()));
                Release r = new Release();
                r.version = rel.optString("tag_name", "").replaceAll("^v", "");
                JSONArray assets = rel.optJSONArray("assets");
                for (int i = 0; assets != null && i < assets.length(); i++) {
                    JSONObject a = assets.getJSONObject(i);
                    if (ASSET.equals(a.optString("name"))) r.assetUrl = a.optString("url");
                }
                if (!newer(r.version, BuildConfig.VERSION_NAME)) { cb.checked(null, null); return; }
                if (r.assetUrl.isEmpty()) { cb.checked(null, "v" + r.version + " 沒有附上手機版安裝檔"); return; }
                cb.checked(r, null);
            } catch (Exception e) {
                cb.checked(null, "連不上 GitHub（" + e.getMessage() + "）");
            }
        }, "rrc-update-check").start();
    }

    /** Downloads the APK and hands it to PackageInstaller (which asks the user). Returns an error text or null. */
    public static String downloadAndInstall(Context c, Release r, Progress p) {
        Context app = c.getApplicationContext();
        java.io.File apk = new java.io.File(app.getCacheDir(), "update.apk");
        try {
            String tok = token(app);
            // The asset API answers with a redirect to signed storage, which must NOT get our Authorization header.
            HttpURLConnection h = open(r.assetUrl, tok, "application/octet-stream");
            h.setInstanceFollowRedirects(false);
            int code = h.getResponseCode();
            if (code / 100 == 3) {
                String loc = h.getHeaderField("Location");
                h.disconnect();
                h = (HttpURLConnection) new URL(loc).openConnection();
                h.setConnectTimeout(15_000);
                h.setReadTimeout(30_000);
                code = h.getResponseCode();
            }
            if (code != 200) return "下載失敗（" + code + "）";
            long total = h.getContentLengthLong();
            try (InputStream in = h.getInputStream(); OutputStream out = new FileOutputStream(apk)) {
                byte[] buf = new byte[64 * 1024];
                long got = 0;
                int n, last = -1;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    got += n;
                    int pct = total > 0 ? (int) (got * 100 / total) : 0;
                    if (pct != last && p != null) p.progress(last = pct);
                }
            }
            PackageInstaller pi = app.getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams sp = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            sp.setAppPackageName(app.getPackageName());
            int id = pi.createSession(sp);
            try (PackageInstaller.Session s = pi.openSession(id)) {
                try (OutputStream o = s.openWrite("rrc.apk", 0, apk.length()); InputStream in = new FileInputStream(apk)) {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) o.write(buf, 0, n);
                    s.fsync(o);
                }
                Intent done = new Intent(app, InstallReceiver.class);
                PendingIntent pend = PendingIntent.getBroadcast(app, id, done, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
                s.commit(pend.getIntentSender());
            }
            return null;
        } catch (Exception e) {
            return "更新失敗（" + e.getMessage() + "）";
        }
    }

    public static Intent releasesPage() { return new Intent(Intent.ACTION_VIEW, Uri.parse(RELEASES_PAGE)); }

    private static HttpURLConnection open(String url, String token, String accept) throws Exception {
        HttpURLConnection h = (HttpURLConnection) new URL(url).openConnection();
        h.setConnectTimeout(15_000);
        h.setReadTimeout(30_000);
        if (token != null && !token.isEmpty()) h.setRequestProperty("Authorization", "Bearer " + token);
        h.setRequestProperty("Accept", accept);
        h.setRequestProperty("X-GitHub-Api-Version", "2022-11-28");
        h.setRequestProperty("User-Agent", "RRC-Android");
        return h;
    }

    private static String readAll(InputStream in) throws Exception {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        return b.toString("UTF-8");
    }
}
