package com.flux.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.text.InputType;
import android.util.TypedValue;
import android.widget.ArrayAdapter;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

/** 畫質 / 流量 / 聲音 settings, the same choices as the PC app's settings page. Applies to a live connection too. */
public final class QualityDialog {
    public static void show(Activity a, Runnable onApplied) {
        Flux app = Flux.get();
        int pad = (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, 18, a.getResources().getDisplayMetrics());
        LinearLayout box = new LinearLayout(a);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, pad / 2, pad, 0);

        Spinner fps = spinner(a, box, "每秒畫格（FPS）", Flux.FPS_NAMES, indexOf(Flux.FPS, app.qFps()));
        Spinner res = spinner(a, box, "解析度上限", Flux.RES_NAMES, app.qRes());
        Spinner mode = spinner(a, box, "畫質模式", Flux.MODE_NAMES, app.qMode());
        Spinner codec = spinner(a, box, "影像編碼", Flux.CODEC_NAMES, app.qCodec());
        EditText max = number(a, box, "流量上限（Mbps）", app.qMaxMbps());
        EditText min = number(a, box, "最低流量（Mbps，畫面靜止也不降畫質）", app.qMinMbps());
        CheckBox fixed = new CheckBox(a);
        fixed.setText("固定流量（不自動調降；網路不穩時可能卡頓）");
        fixed.setChecked(app.qFixed());
        box.addView(fixed);
        CheckBox audio = new CheckBox(a);
        audio.setText("播放電腦的聲音");
        audio.setChecked(app.qAudio());
        box.addView(audio);
        TextView hint = new TextView(a);
        hint.setText("用行動網路時建議流量上限 10–20 Mbps；Wi-Fi 下 30–80 Mbps。");
        hint.setTextSize(12);
        box.addView(hint);

        ScrollView sv = new ScrollView(a);
        sv.addView(box);
        new AlertDialog.Builder(a).setTitle("畫質與流量設定").setView(sv)
                .setPositiveButton("套用", (d, w) -> {
                    int mx = clamp(parse(max, app.qMaxMbps()), 2, 1000);
                    app.prefs.edit()
                            .putInt("q_fps", Flux.FPS[fps.getSelectedItemPosition()])
                            .putInt("q_res", res.getSelectedItemPosition())
                            .putInt("q_mode", mode.getSelectedItemPosition())
                            .putInt("q_codec", codec.getSelectedItemPosition())
                            .putInt("q_max_mbps", mx)
                            .putInt("q_min_mbps", clamp(parse(min, app.qMinMbps()), 0, mx))
                            .putBoolean("q_fixed", fixed.isChecked())
                            .putBoolean("q_audio", audio.isChecked())
                            .apply();
                    app.applyQuality();
                    if (onApplied != null) onApplied.run();
                })
                .setNegativeButton("取消", null).show();
    }

    private static Spinner spinner(Activity a, LinearLayout box, String label, String[] items, int sel) {
        TextView t = new TextView(a);
        t.setText(label);
        t.setPadding(0, 18, 0, 0);
        box.addView(t);
        Spinner s = new Spinner(a);
        ArrayAdapter<String> ad = new ArrayAdapter<>(a, android.R.layout.simple_spinner_dropdown_item, items);
        s.setAdapter(ad);
        s.setSelection(Math.max(0, Math.min(items.length - 1, sel)));
        box.addView(s);
        return s;
    }

    private static EditText number(Activity a, LinearLayout box, String label, int value) {
        TextView t = new TextView(a);
        t.setText(label);
        t.setPadding(0, 18, 0, 0);
        box.addView(t);
        EditText e = new EditText(a);
        e.setInputType(InputType.TYPE_CLASS_NUMBER);
        e.setText(String.valueOf(value));
        box.addView(e);
        return e;
    }

    private static int indexOf(int[] arr, int v) {
        for (int i = 0; i < arr.length; i++) if (arr[i] == v) return i;
        return 0;
    }

    private static int parse(EditText e, int def) {
        try { return Integer.parseInt(e.getText().toString().trim()); } catch (Exception ex) { return def; }
    }

    private static int clamp(int v, int lo, int hi) { return Math.max(lo, Math.min(hi, v)); }
}
