package com.flux.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

/** Host list (LAN + paired) and the connect form. */
public class MainActivity extends Activity implements Flux.Listener {
    private static final int BG = 0xFF101418, CARD = 0xFF1B2229, ACCENT = 0xFF4FC3F7, TEXT = 0xFFE6EDF3, DIM = 0xFF8B98A5;
    private Flux app;
    private EditText target, password, server;
    private LinearLayout advBox;
    private CheckBox remember;
    private TextView status, googleStatus;
    private Button connect, googleButton;
    private ArrayAdapter<String> adapter;
    private final List<Flux.Host> rows = new ArrayList<>();
    private final Runnable discoverTick = new Runnable() {
        @Override public void run() {
            Native.discover();
            app.refreshAccountHosts(false);  // (throttled) so the list follows Tailscale / Wi-Fi coming and going
            app.ui.postDelayed(this, 2000);
        }
    };

    private int dp(float v) { return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()); }

    private EditText field(String hint, int type) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setHintTextColor(DIM);
        e.setTextColor(TEXT);
        e.setSingleLine(true);
        e.setInputType(type);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(CARD);
        bg.setCornerRadius(dp(10));
        e.setBackground(bg);
        e.setPadding(dp(14), dp(12), dp(14), dp(12));
        return e;
    }

    private LinearLayout.LayoutParams margins(int top) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(top);
        return lp;
    }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        app = Flux.get();
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setPadding(dp(20), dp(24), dp(20), dp(16));

        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText("Ruo Remote Control");
        title.setTextColor(TEXT);
        title.setTextSize(26);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        titleRow.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        PawView more = new PawView(this);
        more.setOnTap(this::showMenu);
        titleRow.addView(more, new LinearLayout.LayoutParams(dp(46), dp(46)));
        root.addView(titleRow);
        TextView sub = new TextView(this);
        sub.setText("你的 Google 帳號下的電腦（同一個 Wi-Fi，或開著 Tailscale 時在外面）");
        sub.setTextColor(DIM);
        root.addView(sub, margins(6));

        // Google account: hosts bound to an account only admit that account's devices.
        LinearLayout acct = new LinearLayout(this);
        acct.setGravity(Gravity.CENTER_VERTICAL);
        googleStatus = new TextView(this);
        googleStatus.setTextColor(DIM);
        acct.addView(googleStatus, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        googleButton = new Button(this);
        googleButton.setTextColor(TEXT);
        GradientDrawable gb = new GradientDrawable();
        gb.setColor(CARD);
        gb.setCornerRadius(dp(18));
        googleButton.setBackground(gb);
        googleButton.setPadding(dp(16), 0, dp(16), 0);
        googleButton.setOnClickListener(v -> onGoogleButton());
        acct.addView(googleButton, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(38)));
        root.addView(acct, margins(10));
        showGoogle();

        Button rescan = new Button(this);
        rescan.setText("重新偵測");
        rescan.setTextColor(TEXT);
        GradientDrawable rb = new GradientDrawable();
        rb.setColor(CARD);
        rb.setCornerRadius(dp(18));
        rescan.setBackground(rb);
        rescan.setPadding(dp(16), 0, dp(16), 0);
        rescan.setOnClickListener(v -> rescan());
        LinearLayout.LayoutParams rl = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(38));
        rl.gravity = Gravity.END;
        rl.topMargin = dp(8);
        root.addView(rescan, rl);

        ListView list = new ListView(this);
        adapter = new ArrayAdapter<String>(this, android.R.layout.simple_list_item_2, android.R.id.text1, new ArrayList<>()) {
            @Override public View getView(int pos, View v, ViewGroup parent) {
                View row = super.getView(pos, v, parent);
                Flux.Host h = rows.get(pos);
                TextView t1 = row.findViewById(android.R.id.text1), t2 = row.findViewById(android.R.id.text2);
                t1.setText(h.name.isEmpty() ? h.id : h.name);
                t1.setTextColor(TEXT);
                if (h.account) {
                    t2.setText(h.addr + "　" + h.tag + (h.saved ? "　已配對" : ""));
                    t2.setTextColor(h.reachable ? ACCENT : 0xFFE0A050);
                } else {
                    t2.setText((h.id.isEmpty() ? h.addr : h.id) + (h.lan ? "　區網" : "") + (h.saved ? "　已配對" : ""));
                    t2.setTextColor(h.lan ? ACCENT : DIM);
                }
                return row;
            }
        };
        list.setAdapter(adapter);
        list.setOnItemClickListener((p, v, pos, id) -> {
            Flux.Host h = rows.get(pos);
            if (h.account) {  // straight to the address this phone can reach, pinned to the identity the host published
                if (!h.reachable) {
                    status.setText("「" + h.name + "」" + (h.addr.startsWith("100.") ? "在 Tailscale 上，請先開啟手機的 Tailscale" : "和這支手機不在同一個網路"));
                    return;
                }
                target.setText(h.addr);
                String srv = server.getText().toString().trim();
                app.prefs.edit().putString("last", h.addr).putString("server", srv).apply();
                connect.setEnabled(false);
                status.setText("連線到 " + h.name + "（" + h.tag + "）…");
                app.connectHost(h, password.getText().toString(), remember.isChecked(), srv);
                return;
            }
            target.setText(h.lan ? h.addr : (h.id.isEmpty() ? h.addr : h.id));
            if (h.saved || GoogleAuth.signedIn(this) != null) doConnect();
        });
        list.setOnItemLongClickListener((p, v, pos, id) -> {
            Flux.Host h = rows.get(pos);
            if (!h.saved) return false;
            new AlertDialog.Builder(this).setTitle("忘記「" + h.name + "」？").setMessage("下次連線需要重新輸入密碼。")
                    .setPositiveButton("忘記", (d, w) -> app.forget(h)).setNegativeButton("取消", null).show();
            return true;
        });
        GradientDrawable listBg = new GradientDrawable();
        listBg.setColor(CARD);
        listBg.setCornerRadius(dp(12));
        list.setBackground(listBg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        lp.topMargin = dp(10);
        root.addView(list, lp);

        // Signed in: the account plus Tailscale / the same Wi-Fi is the whole authentication -- tap a computer in the
        // list. The manual fields (ID / IP, password, signalling server) only exist under "進階".
        TextView adv = new TextView(this);
        adv.setTextColor(DIM);
        adv.setPadding(0, dp(10), 0, dp(6));
        root.addView(adv, margins(8));
        advBox = new LinearLayout(this);
        advBox.setOrientation(LinearLayout.VERTICAL);
        target = field("主機 ID（9 碼）或 IP 位址", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        target.setText(app.prefs.getString("last", ""));
        advBox.addView(target, margins(4));
        password = field("密碼（沒有綁帳號的電腦才需要）", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        advBox.addView(password, margins(8));
        remember = new CheckBox(this);
        remember.setText("記住這支手機（之後不用再輸入密碼）");
        remember.setTextColor(DIM);
        remember.setChecked(true);
        advBox.addView(remember, margins(4));
        server = field("信令伺服器（外網連線用，可留空）", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        server.setText(app.prefs.getString("server", ""));
        advBox.addView(server, margins(4));
        root.addView(advBox);
        boolean signedIn = GoogleAuth.signedIn(this) != null;
        advBox.setVisibility(signedIn ? View.GONE : View.VISIBLE);
        Runnable advText = () -> adv.setText(advBox.getVisibility() == View.VISIBLE ? "進階連線（手動輸入）▴" : "進階連線（手動輸入）▾");
        advText.run();
        adv.setOnClickListener(v -> {
            advBox.setVisibility(advBox.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE);
            advText.run();
        });

        LinearLayout bottom = new LinearLayout(this);
        bottom.setGravity(Gravity.CENTER_VERTICAL);
        status = new TextView(this);
        status.setTextColor(DIM);
        bottom.addView(status, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        connect = new Button(this);
        connect.setText("連線");
        connect.setTextColor(Color.BLACK);
        GradientDrawable btn = new GradientDrawable();
        btn.setColor(ACCENT);
        btn.setCornerRadius(dp(22));
        connect.setBackground(btn);
        connect.setPadding(dp(28), 0, dp(28), 0);
        connect.setOnClickListener(v -> doConnect());
        connect.setVisibility(advBox.getVisibility());
        adv.setOnClickListener(v -> {
            advBox.setVisibility(advBox.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE);
            connect.setVisibility(advBox.getVisibility());
            advText.run();
        });
        bottom.addView(connect, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(46)));
        root.addView(bottom, margins(12));
        setContentView(root);
        // Android 15+ draws edge to edge and no longer resizes the window for the keyboard (adjustResize does
        // nothing): make room for the status bar, the navigation bar and the keyboard ourselves, so the input
        // fields at the bottom stay above the keyboard (the host list in the middle gives up the space).
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            int insL, insT, insR, insB;
            if (Build.VERSION.SDK_INT >= 30) {
                Insets sys = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                Insets ime = insets.getInsets(WindowInsets.Type.ime());
                insL = sys.left; insT = sys.top; insR = sys.right; insB = Math.max(sys.bottom, ime.bottom);
            } else {
                insL = insets.getSystemWindowInsetLeft(); insT = insets.getSystemWindowInsetTop();
                insR = insets.getSystemWindowInsetRight(); insB = insets.getSystemWindowInsetBottom();
            }
            v.setPadding(dp(20) + insL, dp(24) + insT, dp(20) + insR, dp(16) + insB);
            return insets;
        });
        root.requestApplyInsets();
        app.ensureNative(app.prefs.getString("server", ""));
        refresh();
        // adb shell am start -n com.ruoruo.rrc/com.flux.app.MainActivity --es connect <id|ip> [--es password <pw>]
        String auto = getIntent().getStringExtra("connect");
        if (auto != null) {
            target.setText(auto);
            String pw = getIntent().getStringExtra("password");
            if (pw != null) password.setText(pw);
            String srv = getIntent().getStringExtra("server");
            if (srv != null) server.setText(srv);
            app.forceRelay = getIntent().getBooleanExtra("relay", false);
            app.ui.postDelayed(this::doConnect, 300);
        }
    }

    private void doConnect() {
        String t = target.getText().toString().trim();
        if (t.isEmpty()) { status.setText("請輸入主機 ID 或 IP，或從清單選一台"); return; }
        String srv = server.getText().toString().trim();
        app.prefs.edit().putString("last", t).putString("server", srv).apply();
        connect.setEnabled(false);
        status.setText("連線中…");
        app.connect(t, password.getText().toString(), remember.isChecked(), srv);
    }

    private void showGoogle() {
        GoogleAuth.Account a = GoogleAuth.signedIn(this);
        googleStatus.setText(a == null ? "Google 帳號：未登入（已綁帳號的主機只接受同帳號裝置）" : "Google 帳號：" + a.email);
        googleButton.setText(a == null ? "Google 登入" : "登出");
    }

    private void onGoogleButton() {
        if (GoogleAuth.signedIn(this) != null) {
            new AlertDialog.Builder(this).setTitle("登出 Google？")
                    .setMessage("登出後，已綁帳號的主機仍認得這支手機；要讓它失去權限，請從那個帳號的裝置清單移除。")
                    .setPositiveButton("登出", (d, w) -> { GoogleAuth.signOut(this); showGoogle(); })
                    .setNegativeButton("取消", null).show();
            return;
        }
        googleButton.setEnabled(false);
        googleStatus.setText("請在瀏覽器完成 Google 登入，完成後按「回到 RRC」…");
        GoogleAuth.signIn(this, app.devicePublicKey(), app.deviceName(), (acc, err) -> app.ui.post(() -> {
            googleButton.setEnabled(true);
            showGoogle();
            if (acc != null) app.refreshAccountHosts(true);
            if (acc == null) status.setText(err);
            else if (err != null) status.setText("已登入，但登記這支手機失敗：" + err);
            else status.setText("已登入 " + acc.email + "，這支手機已加入帳號的裝置清單（主機約 1 分鐘內認得）");
        }));
    }

    // ------------------------------------------------------------ updates (GitHub releases, like the PC app)

    private void showMenu(View anchor) {
        android.widget.PopupMenu m = new android.widget.PopupMenu(this, anchor);
        m.getMenu().add(0, 4, 0, "畫質、流量與聲音設定…");
        m.getMenu().add(0, 5, 0, "讓這支手機可被電腦控制…");
        m.getMenu().add(0, 1, 0, "檢查更新（目前 v" + BuildConfig.VERSION_NAME + "）");
        m.getMenu().add(0, 2, 0, Updater.hasToken(this) ? "更換 GitHub 更新權杖…" : "設定 GitHub 更新權杖…");
        m.getMenu().add(0, 3, 0, "開啟 GitHub 下載頁");
        m.setOnMenuItemClickListener(item -> {
            switch (item.getItemId()) {
                case 1: checkUpdates(true); break;
                case 2: askToken(); break;
                case 3: openReleases(); break;
                case 4: QualityDialog.show(this, () -> status.setText("設定已儲存，下次連線套用")); break;
                case 5: startActivity(new android.content.Intent(this, HostSetupActivity.class)); break;
            }
            return true;
        });
        m.show();
    }

    private void openReleases() {
        try { startActivity(Updater.releasesPage()); } catch (Exception e) { status.setText(Updater.RELEASES_PAGE); }
    }

    private void askToken() {
        EditText e = field("貼上 GitHub 唯讀權杖（github_pat_…）", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        new AlertDialog.Builder(this).setTitle("GitHub 更新權杖")
                .setMessage("跟電腦版設定頁「GitHub 更新權杖」用同一組（只需要讀取這個專案的權限）。連線到電腦時，在電腦上複製權杖，剪貼簿會同步到手機。")
                .setView(e)
                .setPositiveButton("儲存", (d, w) -> {
                    try {
                        Updater.setToken(this, e.getText().toString());
                        status.setText(Updater.hasToken(this) ? "已儲存權杖" : "已清除權杖");
                        if (Updater.hasToken(this)) checkUpdates(true);
                    } catch (Exception ex) {
                        status.setText("無法儲存權杖：" + ex.getMessage());
                    }
                })
                .setNegativeButton("取消", null).show();
    }

    private void checkUpdates(boolean manual) {
        app.prefs.edit().putLong("update_checked", System.currentTimeMillis()).apply();
        if (manual) status.setText("正在檢查更新…");
        Updater.check(this, (r, err) -> app.ui.post(() -> {
            if (r == null) {
                if (manual) status.setText(err != null ? err : "已是最新版 v" + BuildConfig.VERSION_NAME);
                return;
            }
            new AlertDialog.Builder(this).setTitle("有新版本")
                    .setMessage("RRC v" + r.version + " 可以更新了（目前 v" + BuildConfig.VERSION_NAME + "）。")
                    .setPositiveButton("更新", (d, w) -> install(r))
                    .setNegativeButton("稍後", null).show();
        }));
    }

    private void install(Updater.Release r) {
        status.setText("正在下載 v" + r.version + "…");
        new Thread(() -> {
            String err = Updater.downloadAndInstall(this, r, pct -> app.ui.post(() -> status.setText("正在下載 v" + r.version + "… " + pct + "%")));
            app.ui.post(() -> status.setText(err != null ? err : "下載完成，請在系統視窗按「安裝」（第一次可能要允許 RRC 安裝應用程式）"));
        }, "rrc-update").start();
    }

    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);  // "回到 RRC" after Google sign-in just brings us back; the sign-in thread updates the UI
    }

    /** 重新偵測: forget what was found, search this network again and re-read the account's computer list. */
    private void rescan() {
        app.lanHosts.clear();
        refresh();
        boolean signedIn = GoogleAuth.signedIn(this) != null;
        status.setText(signedIn ? "正在重新偵測區網與帳號下的電腦…" : "正在搜尋同一個網路上的電腦…（登入 Google 後才找得到外面的電腦）");
        Native.discover();
        app.refreshAccountHosts(true);
        app.ui.postDelayed(() -> {
            if (isFinishing()) return;
            if (!rows.isEmpty()) { status.setText("找到 " + rows.size() + " 台電腦"); return; }
            if (!app.acctError.isEmpty()) status.setText("沒找到電腦：" + app.acctError);
            else status.setText(signedIn ? "沒找到電腦：請確認電腦有開著 RRC 並分享，手機在同一個 Wi-Fi，或已開啟 Tailscale"
                                         : "沒找到電腦：請確認手機和電腦在同一個 Wi-Fi，或先登入 Google");
        }, 3500);
    }

    private void refresh() {
        rows.clear();
        rows.addAll(app.lanHosts);
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Flux.Host l : app.lanHosts) seen.add(l.identity);
        // The account's computers (published by the hosts themselves): reachable from anywhere there is a route to
        // one of their addresses -- the same Wi-Fi, or Tailscale.
        long monthAgo = System.currentTimeMillis() / 1000 - 45L * 86400;
        for (GoogleAuth.RemoteHost r : app.accountHosts) {
            if (seen.contains(r.identity) || (r.updated != 0 && r.updated < monthAgo)) continue;
            Flux.Pick p = app.pick(r);
            Flux.Host h = new Flux.Host();
            h.identity = r.identity; h.name = r.name; h.id = r.hostId; h.addr = p.addr;
            h.account = true; h.tag = p.tag; h.reachable = p.reachable;
            for (Flux.Host s : app.savedHosts) if (s.identity.equals(r.identity)) h.saved = true;
            rows.add(h);
            seen.add(r.identity);
        }
        for (Flux.Host s : app.savedHosts) {
            boolean dup = false;
            for (Flux.Host l : app.lanHosts) if (l.identity.equals(s.identity)) { l.saved = true; dup = true; }
            if (seen.contains(s.identity)) dup = true;
            if (!dup) rows.add(s);
        }
        adapter.clear();
        for (Flux.Host h : rows) adapter.add(h.name);
        adapter.notifyDataSetChanged();
    }

    @Override protected void onResume() {
        super.onResume();
        app.setListener(this);
        connect.setEnabled(true);
        if (app.state == Native.ST_CONNECTED) startActivity(new Intent(this, StreamActivity.class));
        app.ui.post(discoverTick);
        refresh();
        if (System.currentTimeMillis() - app.prefs.getLong("update_checked", 0) > 6 * 3600_000L) checkUpdates(false);
    }

    @Override protected void onPause() {
        super.onPause();
        app.ui.removeCallbacks(discoverTick);
        app.clearListener(this);
    }

    @Override public void onHostsChanged() { refresh(); }

    @Override public void onState(int st, int reason, String text) {
        switch (st) {
            case Native.ST_CONTACTING: status.setText("向伺服器查詢主機…"); break;
            case Native.ST_PUNCHING: status.setText("建立點對點連線…"); break;
            case Native.ST_HANDSHAKING: status.setText("交換金鑰…"); break;
            case Native.ST_AUTHENTICATING: status.setText("驗證中…"); break;
            case Native.ST_CONNECTED:
                status.setText("已連線");
                password.setText("");
                startActivity(new Intent(this, StreamActivity.class));
                break;
            case Native.ST_FAILED:
                connect.setEnabled(true);
                status.setText(reason == Native.FAIL_ACCOUNT_REJECTED
                        ? (GoogleAuth.signedIn(this) == null ? "這台主機只接受同一個 Google 帳號的裝置：請先按上面的「Google 登入」"
                                                             : "這台主機的擁有者不是目前登入的帳號，或剛登入還沒同步（約 1 分鐘）")
                        : text);
                if (reason == Native.FAIL_PASSWORD_REQUIRED) password.requestFocus();
                break;
            case Native.ST_CLOSED:
                connect.setEnabled(true);
                status.setText("已中斷連線");
                break;
        }
    }
}
