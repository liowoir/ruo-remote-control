package com.flux.app;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.media.projection.MediaProjectionManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** "讓這支手機可被電腦控制": the two one-time switches (input service, screen capture) and start / stop. */
public final class HostSetupActivity extends Activity {
    private static final int REQ_CAPTURE = 41, REQ_NOTIF = 42;
    private TextView status, a11yText;
    private Button a11yBtn, startBtn;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override public void run() {
            refresh();
            ui.postDelayed(this, 700);
        }
    };

    private static boolean a11yOn(Context c) {
        String s = Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        return s != null && s.contains(new ComponentName(c, RemoteInputService.class).flattenToString());
    }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.rgb(24, 25, 30));
        root.setPadding(pad, pad * 2, pad, pad);
        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        setContentView(sv);

        TextView title = new TextView(this);
        title.setText("讓這支手機可被電腦控制");
        title.setTextColor(Color.WHITE);
        title.setTextSize(22);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView info = new TextView(this);
        info.setText("不需要 USB 或無線偵錯。同一個 Google 帳號登入的電腦，會在 RRC 的「遠端」清單裡（前面有手機圖示）看到這支手機，連進來就能看到並操作手機畫面。\n\n"
                + "需要兩件事（只有第 1 項是一次性的）：\n"
                + "1. 開啟「RRC 輸入服務」（無障礙服務），電腦的點擊、拖曳、返回／主畫面按鈕才有作用。\n"
                + "2. 按「開始」並允許螢幕錄製，電腦才看得到畫面。每次開始都要允許一次，這是 Android 的規定。\n\n"
                + "用 WiFi 就會自動出現；想用 USB 線連的話，把手機的「USB 網路共用」打開，電腦也會自動找到。\n\n"
                + "要先在 RRC 主畫面登入 Google 帳號，否則沒有電腦被允許連進來。");
        info.setTextColor(Color.rgb(200, 203, 210));
        info.setPadding(0, pad, 0, pad);
        root.addView(info);

        a11yText = new TextView(this);
        a11yText.setTextColor(Color.WHITE);
        a11yText.setTextSize(16);
        root.addView(a11yText);
        a11yBtn = new Button(this);
        a11yBtn.setText("開啟無障礙設定…");
        a11yBtn.setOnClickListener(v -> startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)));
        root.addView(a11yBtn);

        startBtn = new Button(this);
        startBtn.setOnClickListener(v -> onStartStop());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = pad;
        root.addView(startBtn, lp);

        status = new TextView(this);
        status.setTextColor(Color.rgb(200, 203, 210));
        status.setPadding(0, pad, 0, 0);
        status.setGravity(Gravity.START);
        root.addView(status);

        if (android.os.Build.VERSION.SDK_INT >= 33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != 0)
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
    }

    @Override protected void onResume() {
        super.onResume();
        ui.post(tick);
    }

    @Override protected void onPause() {
        super.onPause();
        ui.removeCallbacks(tick);
    }

    private void refresh() {
        boolean on = a11yOn(this) || RemoteInputService.inst != null;
        a11yText.setText(on ? "✅ 輸入服務：已開啟" : "⚠ 輸入服務：尚未開啟（在「已安裝的服務」裡找「RRC 遠端」）");
        a11yBtn.setVisibility(on ? View.GONE : View.VISIBLE);
        boolean run = HostService.isRunning();
        startBtn.setText(run ? "停止被控制" : "開始（允許螢幕錄製）");
        status.setText(run ? "✅ 執行中。\n裝置名稱：" + Flux.get().deviceName() + "\n主機 ID：" + Flux.get().prefs.getString("host_id", "")
                + "\n電腦的 RRC 會在區網裡自動找到它；在外面可以用這支手機的 IP（例如 Tailscale 的 100.x.x.x）連線。" : "目前沒有在被控制。");
    }

    private void onStartStop() {
        if (HostService.isRunning()) {
            HostService.stop(this);
            return;
        }
        if (GoogleAuth.signedIn(this) == null) {
            status.setText("⚠ 請先回到 RRC 主畫面登入 Google 帳號。");
            return;
        }
        MediaProjectionManager mpm = (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);
        startActivityForResult(mpm.createScreenCaptureIntent(), REQ_CAPTURE);
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != REQ_CAPTURE) return;
        if (res != RESULT_OK || data == null) {
            status.setText("沒有允許螢幕錄製，所以沒有開始。");
            return;
        }
        Intent i = new Intent(this, HostService.class);
        i.putExtra(HostService.EXTRA_CODE, res);
        i.putExtra(HostService.EXTRA_DATA, data);
        startForegroundService(i);
        ui.postDelayed(this::refresh, 500);
    }
}
