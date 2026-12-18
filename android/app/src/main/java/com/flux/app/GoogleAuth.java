package com.flux.app;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Google sign-in for the phone, compatible with the PC app (win/googleauth.cpp): the same OAuth "desktop" client,
 * browser + loopback redirect + PKCE, scopes openid email drive.appdata. Signing in registers this phone's device
 * public key as "dev-<hex>" in the account's Drive app-data folder -- which is exactly the list an owner-locked host
 * admits. The refresh token is kept encrypted with an Android Keystore key.
 */
public final class GoogleAuth {
    public static final class Account { public String sub = "", email = ""; }
    public interface Done { void done(Account acc, String error); }  // called on a background thread

    private static final String SCOPE = "openid email https://www.googleapis.com/auth/drive.appdata";
    private static final String KEY_ALIAS = "rrc-google";

    public static boolean configured() { return !BuildConfig.GOOGLE_CLIENT_ID.isEmpty() && !BuildConfig.GOOGLE_CLIENT_SECRET.isEmpty(); }

    public static Account signedIn(Context c) {
        SharedPreferences p = prefs(c);
        if (p.getString("g_refresh", "").isEmpty()) return null;
        Account a = new Account();
        a.sub = p.getString("g_sub", "");
        a.email = p.getString("g_email", "");
        return a;
    }

    public static void signOut(Context c) {
        prefs(c).edit().remove("g_refresh").remove("g_sub").remove("g_email").apply();
    }

    /** Opens the browser for Google sign-in; registers the device key once the account is known. */
    public static void signIn(Context c, byte[] devicePk, String deviceName, Done whenDone) {
        Context app = c.getApplicationContext();
        SignInService.start(app);  // stay alive (not frozen) while the browser is in front
        Done done = (acc, err) -> {
            SignInService.stop(app);
            whenDone.done(acc, err);
        };
        new Thread(() -> {
            try (ServerSocket srv = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                if (!configured()) { done.done(null, "這個版本沒有設定 Google 用戶端"); return; }
                String redirect = "http://127.0.0.1:" + srv.getLocalPort();
                SecureRandom rnd = new SecureRandom();
                byte[] v = new byte[32], st = new byte[16];
                rnd.nextBytes(v);
                rnd.nextBytes(st);
                String verifier = b64url(v), state = b64url(st);
                String challenge = b64url(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
                String url = "https://accounts.google.com/o/oauth2/v2/auth?response_type=code"
                        + "&client_id=" + enc(BuildConfig.GOOGLE_CLIENT_ID) + "&redirect_uri=" + enc(redirect)
                        + "&scope=" + enc(SCOPE) + "&code_challenge=" + challenge + "&code_challenge_method=S256"
                        + "&access_type=offline&prompt=consent&state=" + state;
                Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                app.startActivity(i);

                srv.setSoTimeout(180_000);
                String req;
                try (Socket s = srv.accept()) {
                    s.setSoTimeout(10_000);
                    req = readRequestLine(s.getInputStream());
                    String page = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n"
                            + "<html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'></head>"
                            + "<body style='font-family:sans-serif;text-align:center;margin-top:60px;background:#101418;color:#e6edf3'>"
                            + "<h2>RRC 已完成 Google 登入</h2>"
                            + "<p><a href='rrc://google-done' style='display:inline-block;padding:14px 28px;border-radius:24px;"
                            + "background:#4fc3f7;color:#000;text-decoration:none;font-size:18px'>回到 RRC</a></p></body></html>";
                    OutputStream out = s.getOutputStream();
                    out.write(page.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                }
                String code = param(req, "code"), gotState = param(req, "state");
                if (code.isEmpty()) { done.done(null, "Google 登入被取消或未授權"); return; }
                if (!state.equals(gotState)) { done.done(null, "登入校驗失敗（state 不符）"); return; }

                JSONObject tok = post("https://oauth2.googleapis.com/token",
                        "grant_type=authorization_code&code=" + enc(code) + "&client_id=" + enc(BuildConfig.GOOGLE_CLIENT_ID)
                                + "&client_secret=" + enc(BuildConfig.GOOGLE_CLIENT_SECRET) + "&redirect_uri=" + enc(redirect)
                                + "&code_verifier=" + enc(verifier));
                String refresh = tok.optString("refresh_token", ""), idToken = tok.optString("id_token", "");
                if (refresh.isEmpty()) { done.done(null, "Google 未回傳更新權杖（請在同意畫面允許離線存取）"); return; }
                String[] parts = idToken.split("\\.");
                if (parts.length < 2) { done.done(null, "Google 回應缺少帳號識別"); return; }
                JSONObject claims = new JSONObject(new String(Base64.decode(parts[1], Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING), StandardCharsets.UTF_8));
                Account a = new Account();
                a.sub = claims.optString("sub", "");
                a.email = claims.optString("email", "");
                if (a.sub.isEmpty()) { done.done(null, "Google 回應缺少帳號識別"); return; }
                prefs(app).edit().putString("g_refresh", seal(refresh)).putString("g_sub", a.sub).putString("g_email", a.email).apply();
                String err = registerDevice(app, Hex.of(devicePk), deviceName);
                done.done(a, err);
            } catch (java.net.SocketTimeoutException e) {
                done.done(null, "等待 Google 登入逾時");
            } catch (Exception e) {
                done.done(null, "Google 登入失敗：" + e.getMessage());
            }
        }, "rrc-google-signin").start();
    }

    /** Adds this device's key to the account's device list (no-op if it's there). Returns an error text or null. */
    public static String registerDevice(Context c, String pkHex, String name) {
        try {
            String access = accessToken(c);
            if (access == null) return "尚未登入 Google";
            String q = enc("name = 'dev-" + pkHex + "'");
            JSONObject list = get("https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&fields=files(id,name)&q=" + q, access);
            JSONArray files = list.optJSONArray("files");
            if (files != null && files.length() > 0) return null;
            JSONObject meta = new JSONObject();
            meta.put("name", "dev-" + pkHex);
            meta.put("parents", new JSONArray().put("appDataFolder"));
            meta.put("description", name);
            request("https://www.googleapis.com/drive/v3/files", "POST", meta.toString(), "application/json; charset=UTF-8", access);
            return null;
        } catch (HttpError e) {
            if (e.code == 401) return "Google 登入已失效，請重新登入";
            if (e.code == 403 && (e.body.contains("accessNotConfigured") || e.body.contains("SERVICE_DISABLED")))
                return "Google Cloud 專案還沒啟用 Google Drive API";
            if (e.code == 403) return "Google 拒絕存取 Drive（登入時沒有同意「應用程式資料」權限？請重新登入）";
            return "Google Drive 回應錯誤 " + e.code;
        } catch (Exception e) {
            return "連不上 Google（" + e.getMessage() + "）";
        }
    }

    /** Fills `out` with the public keys (hex) of every device registered in the account's list ("dev-<hex>" files). */
    public static String listDevices(Context c, java.util.List<String> out) {
        try {
            String access = accessToken(c);
            if (access == null) return "尚未登入 Google";
            String pageToken = "";
            do {
                JSONObject list = get("https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&pageSize=200&fields="
                        + enc("nextPageToken,files(name)") + "&q=" + enc("name contains 'dev-'")
                        + (pageToken.isEmpty() ? "" : "&pageToken=" + enc(pageToken)), access);
                JSONArray files = list.optJSONArray("files");
                for (int i = 0; files != null && i < files.length(); i++) {
                    String name = files.getJSONObject(i).optString("name", "");
                    if (name.startsWith("dev-") && name.length() == 68) out.add(name.substring(4));
                }
                pageToken = list.optString("nextPageToken", "");
            } while (!pageToken.isEmpty());
            return null;
        } catch (HttpError e) {
            if (e.code == 401) return "Google 登入已失效，請重新登入";
            return "Google Drive 回應錯誤 " + e.code;
        } catch (Exception e) {
            return "連不上 Google（" + e.getMessage() + "）";
        }
    }

    /** A computer of this account, as it published itself ("host-<id>" file in the account's Drive folder). */
    public static final class RemoteHost {
        public String hostId = "", name = "", identity = "", version = "";
        public long updated;  // unix seconds
        public final java.util.List<String> addrs = new java.util.ArrayList<>();  // "ip:port"
    }

    /** Fills `out` with the account's computers. Returns an error text, or null. */
    public static String listHosts(Context c, java.util.List<RemoteHost> out) {
        try {
            String access = accessToken(c);
            if (access == null) return "尚未登入 Google";
            JSONObject list = get("https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&pageSize=100&fields="
                    + enc("files(id,name,description)") + "&q=" + enc("name contains 'host-'"), access);
            JSONArray files = list.optJSONArray("files");
            for (int i = 0; files != null && i < files.length(); i++) {
                JSONObject f = files.getJSONObject(i);
                String name = f.optString("name", "");
                if (!name.startsWith("host-")) continue;
                JSONObject d = new JSONObject(f.optString("description", "{}"));
                RemoteHost h = new RemoteHost();
                h.hostId = name.substring(5);
                h.name = d.optString("n", "");
                h.identity = d.optString("i", "");
                h.version = d.optString("v", "");
                h.updated = d.optLong("t", 0);
                JSONArray a = d.optJSONArray("a");
                for (int k = 0; a != null && k < a.length(); k++) h.addrs.add(a.getString(k));
                out.add(h);
            }
            return null;
        } catch (HttpError e) {
            if (e.code == 401) return "Google 登入已失效，請重新登入";
            return "Google Drive 回應錯誤 " + e.code;
        } catch (Exception e) {
            return "連不上 Google（" + e.getMessage() + "）";
        }
    }

    /** Small notes of signed control (core/trust.h): fills `out` with {name, description} of files whose name starts
     *  with `prefix`. Anything here may have been written by any device of the account: verify before believing. */
    public static String listNotes(Context c, String prefix, java.util.List<String[]> out) {
        try {
            String access = accessToken(c);
            if (access == null) return "尚未登入 Google";
            String pageToken = "";
            do {
                JSONObject list = get("https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&pageSize=500&fields="
                        + enc("nextPageToken,files(name,description)") + "&q=" + enc("name contains '" + prefix + "'")
                        + (pageToken.isEmpty() ? "" : "&pageToken=" + enc(pageToken)), access);
                JSONArray files = list.optJSONArray("files");
                for (int i = 0; files != null && i < files.length(); i++) {
                    JSONObject f = files.getJSONObject(i);
                    String name = f.optString("name", "");
                    if (name.startsWith(prefix)) out.add(new String[]{name, f.optString("description", "")});
                }
                pageToken = list.optString("nextPageToken", "");
            } while (!pageToken.isEmpty());
            return null;
        } catch (HttpError e) {
            return e.code == 401 ? "Google 登入已失效，請重新登入" : "Google Drive 回應錯誤 " + e.code;
        } catch (Exception e) {
            return "連不上 Google（" + e.getMessage() + "）";
        }
    }

    /** Creates or replaces a note. Returns an error text, or null. */
    public static String putNote(Context c, String name, String text) {
        try {
            String access = accessToken(c);
            if (access == null) return "尚未登入 Google";
            JSONObject list = get("https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&fields=files(id)&q=" + enc("name = '" + name + "'"), access);
            JSONArray files = list.optJSONArray("files");
            JSONObject meta = new JSONObject();
            meta.put("description", text);
            if (files != null && files.length() > 0) {
                request("https://www.googleapis.com/drive/v3/files/" + enc(files.getJSONObject(0).optString("id", "")), "PATCH",
                        meta.toString(), "application/json; charset=UTF-8", access);
            } else {
                meta.put("name", name);
                meta.put("parents", new JSONArray().put("appDataFolder"));
                request("https://www.googleapis.com/drive/v3/files", "POST", meta.toString(), "application/json; charset=UTF-8", access);
            }
            return null;
        } catch (HttpError e) {
            return e.code == 401 ? "Google 登入已失效，請重新登入" : "Google Drive 回應錯誤 " + e.code;
        } catch (Exception e) {
            return "連不上 Google（" + e.getMessage() + "）";
        }
    }

    // ------------------------------------------------------------ plumbing

    private static String accessToken(Context c) throws Exception {
        String refresh = unseal(prefs(c).getString("g_refresh", ""));
        if (refresh == null || refresh.isEmpty()) return null;
        JSONObject t = post("https://oauth2.googleapis.com/token", "grant_type=refresh_token&refresh_token=" + enc(refresh)
                + "&client_id=" + enc(BuildConfig.GOOGLE_CLIENT_ID) + "&client_secret=" + enc(BuildConfig.GOOGLE_CLIENT_SECRET));
        String a = t.optString("access_token", "");
        return a.isEmpty() ? null : a;
    }

    private static final class HttpError extends Exception {
        final int code;
        final String body;
        HttpError(int code, String body) { super("HTTP " + code); this.code = code; this.body = body; }
    }

    private static JSONObject post(String url, String form) throws Exception {
        return request(url, "POST", form, "application/x-www-form-urlencoded", null);
    }

    private static JSONObject get(String url, String access) throws Exception { return request(url, "GET", null, null, access); }

    private static JSONObject request(String url, String method, String body, String type, String access) throws Exception {
        HttpURLConnection h = (HttpURLConnection) new URL(url).openConnection();
        h.setConnectTimeout(15_000);
        h.setReadTimeout(20_000);
        if ("PATCH".equals(method)) {  // HttpURLConnection has no PATCH; Google APIs honour the override header
            h.setRequestMethod("POST");
            h.setRequestProperty("X-HTTP-Method-Override", "PATCH");
        } else {
            h.setRequestMethod(method);
        }
        if (access != null) h.setRequestProperty("Authorization", "Bearer " + access);
        if (body != null) {
            h.setDoOutput(true);
            h.setRequestProperty("Content-Type", type);
            try (OutputStream o = h.getOutputStream()) { o.write(body.getBytes(StandardCharsets.UTF_8)); }
        }
        int code = h.getResponseCode();
        InputStream in = code >= 400 ? h.getErrorStream() : h.getInputStream();
        String text = in == null ? "" : readAll(in);
        h.disconnect();
        if (code < 200 || code >= 300) throw new HttpError(code, text);
        return text.isEmpty() ? new JSONObject() : new JSONObject(text);
    }

    private static String readAll(InputStream in) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        return b.toString("UTF-8");
    }

    private static String readRequestLine(InputStream in) throws Exception {
        StringBuilder sb = new StringBuilder();
        int ch;
        while ((ch = in.read()) >= 0 && ch != '\n' && sb.length() < 8192) sb.append((char) ch);
        return sb.toString();  // "GET /?state=...&code=... HTTP/1.1"
    }

    private static String param(String requestLine, String name) {
        int q = requestLine.indexOf('?');
        if (q < 0) return "";
        int end = requestLine.indexOf(' ', q);
        String query = requestLine.substring(q + 1, end < 0 ? requestLine.length() : end);
        for (String kv : query.split("&")) {
            int eq = kv.indexOf('=');
            if (eq > 0 && kv.substring(0, eq).equals(name)) return Uri.decode(kv.substring(eq + 1));
        }
        return "";
    }

    private static String enc(String s) {
        try { return URLEncoder.encode(s, "UTF-8"); } catch (Exception e) { return s; }
    }

    private static String b64url(byte[] b) { return Base64.encodeToString(b, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING); }

    private static SharedPreferences prefs(Context c) { return c.getSharedPreferences("flux", Context.MODE_PRIVATE); }

    // AES-GCM with a non-exportable Android Keystore key (the phone's equivalent of DPAPI on the PC).
    private static SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return g.generateKey();
    }

    static String seal(String plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = c.getIV(), ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        return Base64.encodeToString(iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
    }

    static String unseal(String sealed) {
        try {
            int i = sealed.indexOf(':');
            if (i < 0) return null;
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, Base64.decode(sealed.substring(0, i), Base64.NO_WRAP)));
            return new String(c.doFinal(Base64.decode(sealed.substring(i + 1), Base64.NO_WRAP)), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }
}
