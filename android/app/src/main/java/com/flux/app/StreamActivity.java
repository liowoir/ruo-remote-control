package com.flux.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Full-screen stream: video, touch/mouse/keyboard/gamepad input, host cursor, clipboard and files. */
public class StreamActivity extends Activity implements Flux.Listener, SurfaceHolder.Callback {
    private static final int PICK_FILES = 1;
    private Flux app;
    private FrameLayout root;
    private SurfaceView video;
    private ImageView cursor;
    private TextView stats, toast;
    private LinearLayout clipBar;
    private TextView clipText;
    private EditText ime;
    private boolean touchpad, showStats, hostCursorVisible = true;
    private int vx, vy, vw = 1, vh = 1;  // video rect inside root (unzoomed)
    private float zoom = 1, panX, panY;   // local pinch-zoom of the video: screen = v + pan + local * zoom
    private float curX = 32768, curY = 32768;  // host cursor, normalized 0..65535 over the shown display
    private PawView paw;
    private int hotX, hotY;
    private Bitmap cursorBmp;
    private long lastLocalMove;
    private long backPressedAt;

    private float dp(float v) { return TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()); }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        app = Flux.get();
        touchpad = app.prefs.getBoolean("touchpad", true);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        getWindow().getAttributes().layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;

        root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        video = new SurfaceView(this);
        video.getHolder().addCallback(this);
        root.addView(video, new FrameLayout.LayoutParams(1, 1));

        cursor = new ImageView(this);
        cursor.setVisibility(View.GONE);
        root.addView(cursor, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        stats = label(13);
        stats.setVisibility(View.GONE);
        FrameLayout.LayoutParams sp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP | Gravity.START);
        sp.setMargins((int) dp(14), (int) dp(10), 0, 0);
        root.addView(stats, sp);

        toast = label(14);
        toast.setVisibility(View.GONE);
        FrameLayout.LayoutParams tp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        tp.bottomMargin = (int) dp(24);
        root.addView(toast, tp);

        clipBar = new LinearLayout(this);
        clipBar.setGravity(Gravity.CENTER_VERTICAL);
        clipBar.setPadding((int) dp(14), (int) dp(6), (int) dp(6), (int) dp(6));
        clipBar.setBackground(round(0xE0202830));
        clipText = new TextView(this);
        clipText.setTextColor(0xFFE6EDF3);
        clipBar.addView(clipText);
        Button dl = new Button(this);
        dl.setText("下載");
        clipBar.addView(dl);
        Button close = new Button(this);
        close.setText("✕");
        close.setOnClickListener(v -> clipBar.setVisibility(View.GONE));
        clipBar.addView(close);
        clipBar.setVisibility(View.GONE);
        FrameLayout.LayoutParams cp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        cp.topMargin = (int) dp(12);
        root.addView(clipBar, cp);
        dl.setOnClickListener(v -> {
            clipBar.setVisibility(View.GONE);
            if (pendingClip != null) app.downloadAll(pendingClip.id, pendingClip.paths, pendingClip.sizes, pendingClip.dirs, false);
        });

        // Paw-print menu button: drag it anywhere so it doesn't cover the remote screen; tap for the menu.
        paw = new PawView(this);
        paw.setAlpha(0.85f);
        FrameLayout.LayoutParams mp = new FrameLayout.LayoutParams((int) dp(50), (int) dp(50), Gravity.TOP | Gravity.START);
        root.addView(paw, mp);
        paw.setDraggable(app.prefs, "paw", dp(8));
        paw.setOnTap(this::showMenu);
        // Hold the paw, slide onto a bubble, let go: ✕ closes, numbers switch screens, the row beside it sends key combos.
        paw.setOnHold(new PawView.OnHold() {
            @Override public boolean start() { return showScreenPicker(); }
            @Override public void move(float x, float y) { hoverScreen(x, y); }
            @Override public void end(float x, float y, boolean cancel) { pickScreen(x, y, cancel); }
        });

        ime = new EditText(this);
        ime.setAlpha(0f);
        ime.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        ime.setImeOptions(EditorInfo.IME_FLAG_NO_FULLSCREEN | EditorInfo.IME_FLAG_NO_EXTRACT_UI | EditorInfo.IME_ACTION_NONE);
        ime.addTextChangedListener(imeWatcher);
        ime.setOnEditorActionListener((v, id, ev) -> { tapKey(0x1C, false); return true; });
        root.addView(ime, new FrameLayout.LayoutParams(1, 1));

        root.setOnTouchListener(this::onTouch);
        root.addOnLayoutChangeListener((v, l, t, r, bt, ol, ot, or, ob) -> layoutVideo());
        setContentView(root);

        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        cm.addPrimaryClipChangedListener(this::checkClipboard);
    }

    private GradientDrawable round(int color) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(10));
        return g;
    }

    private TextView label(int size) {
        TextView t = new TextView(this);
        t.setTextColor(0xFFFFFFFF);
        t.setTextSize(size);
        t.setBackground(round(0xA0000000));
        t.setPadding((int) dp(10), (int) dp(6), (int) dp(10), (int) dp(6));
        return t;
    }

    // ------------------------------------------------------------ lifecycle

    private final Runnable statTick = new Runnable() {
        @Override public void run() {
            if (showStats) {
                double[] s = Native.stats();
                stats.setText(String.format("%dx%d %s · %.0f fps · %.1f Mbps\n延遲 %.1f ms（解碼 %.1f）· RTT %.1f ms\n掉包 %.1f%% · %s",
                        app.videoW, app.videoH, app.hevc ? "HEVC" : "H.264", s[0], s[1], s[3], s[5], s[2], s[4], Native.path()));
            }
            app.ui.postDelayed(this, 500);
        }
    };
    private final Runnable disconnectLater = () -> { Native.disconnect(); finish(); };
    private final Runnable padRefresh = new Runnable() {
        @Override public void run() {
            for (Pad p : pads.values()) p.send();  // unreliable channel: refresh so a lost packet can't leave a stuck stick
            app.ui.postDelayed(this, 100);
        }
    };

    @Override protected void onStart() {
        super.onStart();
        app.ui.removeCallbacks(disconnectLater);
    }

    @Override protected void onResume() {
        super.onResume();
        app.setListener(this);
        immersive();
        layoutVideo();
        app.ui.post(statTick);
        app.ui.post(padRefresh);
        ((android.hardware.input.InputManager) getSystemService(INPUT_SERVICE)).registerInputDeviceListener(padListener, app.ui);
        // Controllers already connected: tell the host now, not at the first button press (its virtual pad then
        // exists before you need it).
        for (int id : InputDevice.getDeviceIds()) attachIfPad(id);
        if (app.state != Native.ST_CONNECTED) finish();
    }

    @Override protected void onPause() {
        super.onPause();
        app.clearListener(this);
        app.ui.removeCallbacks(statTick);
        app.ui.removeCallbacks(padRefresh);
        ((android.hardware.input.InputManager) getSystemService(INPUT_SERVICE)).unregisterInputDeviceListener(padListener);
    }

    @Override protected void onStop() {
        super.onStop();
        // Stay connected for a minute in the background (e.g. to share a photo to the PC), then hang up.
        if (!isFinishing()) app.ui.postDelayed(disconnectLater, 60000);
    }

    @Override protected void onDestroy() {
        super.onDestroy();
        if (isFinishing() && app.state == Native.ST_CONNECTED) Native.disconnect();
    }

    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (focus) {
            immersive();
            checkClipboard();  // Android only lets the focused app read the clipboard
            Native.refresh();  // back in front: fresh picture now, not at the host's next screen change
        }
    }

    private void immersive() {
        WindowInsetsController c = getWindow().getInsetsController();
        if (c != null) {
            c.hide(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
            c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
        }
    }

    @Override public void surfaceCreated(SurfaceHolder h) {
        Native.setSurface(h.getSurface());
        Native.refresh();  // a new surface starts black until the next keyframe
    }
    @Override public void surfaceChanged(SurfaceHolder h, int f, int w, int hh) {}
    @Override public void surfaceDestroyed(SurfaceHolder h) { Native.setSurface(null); }

    private void layoutVideo() {
        int rw = root.getWidth(), rh = root.getHeight();
        if (rw == 0 || rh == 0) return;
        int w = app.videoW > 0 ? app.videoW : 16, h = app.videoH > 0 ? app.videoH : 9;
        if ((long) rw * h > (long) rh * w) { vh = rh; vw = (int) ((long) rh * w / h); }
        else { vw = rw; vh = (int) ((long) rw * h / w); }
        vx = (rw - vw) / 2;
        vy = (rh - vh) / 2;
        FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) video.getLayoutParams();
        if (lp.width != vw || lp.height != vh || lp.leftMargin != vx || lp.topMargin != vy) {
            lp.width = vw;
            lp.height = vh;
            lp.leftMargin = vx;
            lp.topMargin = vy;
            video.setLayoutParams(lp);
        }
        applyZoom();
    }

    /** Applies the local zoom/pan to the video (SurfaceView transforms work from API 24) and the cursor overlay. */
    private void applyZoom() {
        if (zoom <= 1.001f) { zoom = 1; panX = panY = 0; }
        else {
            panX = clampPan(panX, root.getWidth(), vx, vw);
            panY = clampPan(panY, root.getHeight(), vy, vh);
        }
        video.setPivotX(0);
        video.setPivotY(0);
        video.setScaleX(zoom);
        video.setScaleY(zoom);
        video.setTranslationX(panX);
        video.setTranslationY(panY);
        placeCursor();
    }

    // Zoomed content bigger than the screen may slide until its edge meets the screen edge; smaller, until it touches one.
    private float clampPan(float pan, int screen, int origin, int size) {
        float c = size * zoom, lo = Math.min(screen - c, 0) - origin, hi = Math.max(screen - c, 0) - origin;
        return Math.max(lo, Math.min(hi, pan));
    }

    // ------------------------------------------------------------ Flux.Listener

    @Override public void onState(int st, int reason, String text) {
        if (st == Native.ST_FAILED || st == Native.ST_CLOSED) {
            if (text != null && !text.isEmpty()) android.widget.Toast.makeText(this, text, android.widget.Toast.LENGTH_LONG).show();
            finish();
        }
    }

    @Override public void onConfig(boolean hevc, int w, int h, int display, int count) { layoutVideo(); }

    @Override public void onCursorPos(int x, int y, boolean visible) {
        if (visible != hostCursorVisible) {
            hostCursorVisible = visible;
            // Game hid the cursor: capture a physical mouse for relative motion (FPS games).
            if (!visible) root.requestPointerCapture();
            else root.releasePointerCapture();
        }
        // Our own touchpad prediction wins for a moment; afterwards the host position is the truth.
        if (SystemClock.uptimeMillis() - lastLocalMove > 120) { curX = x; curY = y; }
        placeCursor();
    }

    @Override public void onCursorShape(Bitmap bmp, int hx, int hy) {
        cursorBmp = bmp;
        hotX = hx;
        hotY = hy;
        cursor.setImageBitmap(bmp);
        placeCursor();
    }

    private void placeCursor() {
        boolean show = hostCursorVisible && cursorBmp != null && app.videoW > 0;
        cursor.setVisibility(show ? View.VISIBLE : View.GONE);
        if (!show) return;
        float scale = (float) vw / app.videoW * zoom;
        ViewGroup.LayoutParams lp = cursor.getLayoutParams();
        int cw = Math.max(1, Math.round(cursorBmp.getWidth() * scale * 1.4f)), ch = Math.max(1, Math.round(cursorBmp.getHeight() * scale * 1.4f));
        if (lp.width != cw || lp.height != ch) { lp.width = cw; lp.height = ch; cursor.setLayoutParams(lp); }
        cursor.setScaleType(ImageView.ScaleType.FIT_XY);
        cursor.setTranslationX(vx + panX + curX / 65535f * vw * zoom - hotX * scale * 1.4f);
        cursor.setTranslationY(vy + panY + curY / 65535f * vh * zoom - hotY * scale * 1.4f);
    }

    private static class Clip { int id; String[] paths; long[] sizes; boolean[] dirs; }
    private Clip pendingClip;

    @Override public void onClipFiles(int clipId, String[] paths, long[] sizes, boolean[] dirs) {
        pendingClip = new Clip();
        pendingClip.id = clipId; pendingClip.paths = paths; pendingClip.sizes = sizes; pendingClip.dirs = dirs;
        long total = 0;
        int files = 0;
        for (int i = 0; i < sizes.length; i++) if (!dirs[i]) { total += sizes[i]; files++; }
        clipText.setText("主機複製了 " + files + " 個檔案（" + human(total) + "）");
        clipBar.setVisibility(View.VISIBLE);
    }

    private static String human(long b) {
        if (b < 1024) return b + " B";
        if (b < 1 << 20) return String.format("%.1f KB", b / 1024.0);
        if (b < 1 << 30) return String.format("%.1f MB", b / 1048576.0);
        return String.format("%.2f GB", b / 1073741824.0);
    }

    private final Runnable hideToast = () -> toast.setVisibility(View.GONE);

    @Override public void onToast(String text) {
        toast.setText(text);
        toast.setVisibility(View.VISIBLE);
        app.ui.removeCallbacks(hideToast);
        app.ui.postDelayed(hideToast, 3500);
    }

    // ------------------------------------------------------------ menu, files, clipboard

    // ------------------------------------------------------------ paw hold: picker

    // Hold the paw and slide onto a bubble. Down the column: ✕ (close the connection), then the host's screens (when it
    // has more than one). Across, toward the middle of the screen: quick key combos.
    private static final int PICK_CLOSE = -1, PICK_COMBO = 100;
    private static final String[] COMBOS = {"Alt+Tab", "Win", "Esc", "Ctrl+Alt+Del"};
    private LinearLayout screenPicker, comboRow;
    private final List<TextView> pickViews = new ArrayList<>();
    private final List<Integer> pickIds = new ArrayList<>();
    private int hoveredScreen = -1;  // index into pickViews

    private TextView pickBubble(String text, int id, boolean pill) {
        TextView b = new TextView(this);
        b.setText(text);
        b.setTextSize(pill ? 15 : (id == PICK_CLOSE ? 22 : 20));
        b.setGravity(Gravity.CENTER);
        b.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        if (pill) b.setPadding((int) dp(14), 0, (int) dp(14), 0);
        pickViews.add(b);
        pickIds.add(id);
        return b;
    }

    private void removePicker() {
        if (screenPicker != null) root.removeView(screenPicker);
        if (comboRow != null) root.removeView(comboRow);
        screenPicker = comboRow = null;
        pickViews.clear();
        pickIds.clear();
        hoveredScreen = -1;
    }

    private boolean showScreenPicker() {
        removePicker();
        int size = (int) dp(50), gap = (int) dp(8);
        screenPicker = new LinearLayout(this);
        screenPicker.setOrientation(LinearLayout.VERTICAL);
        int screens = app.displayCount > 1 ? app.displayCount : 0;
        for (int i = -1; i < screens; i++) {
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(size, size);
            lp.topMargin = gap;
            screenPicker.addView(pickBubble(i < 0 ? "✕" : String.valueOf(i + 1), i < 0 ? PICK_CLOSE : i, false), lp);
        }
        // Below the paw (slide down); above it when the paw sits near the bottom edge.
        float need = (screens + 1) * (size + gap);
        float x = paw.getX() + paw.getWidth() / 2f - size / 2f;
        float y = paw.getY() + paw.getHeight() + gap;
        if (y + need > root.getHeight()) y = Math.max(0, paw.getY() - need - gap);
        screenPicker.setX(Math.max(0, Math.min(root.getWidth() - size, x)));
        screenPicker.setY(y);
        root.addView(screenPicker, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // The combo row, level with the paw, growing toward the middle of the screen.
        boolean pawLeft = paw.getX() + paw.getWidth() / 2f < root.getWidth() / 2f;
        comboRow = new LinearLayout(this);
        comboRow.setOrientation(LinearLayout.HORIZONTAL);
        for (int k = 0; k < COMBOS.length; k++) {
            int idx = pawLeft ? k : COMBOS.length - 1 - k;  // the first combo always sits next to the paw
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, (int) dp(44));
            if (k > 0) lp.leftMargin = gap;
            comboRow.addView(pickBubble(COMBOS[idx], PICK_COMBO + idx, true), lp);
        }
        comboRow.measure(View.MeasureSpec.UNSPECIFIED, View.MeasureSpec.UNSPECIFIED);
        int rw = comboRow.getMeasuredWidth(), rh = comboRow.getMeasuredHeight();
        float rx = pawLeft ? paw.getX() + paw.getWidth() + gap : paw.getX() - gap - rw;
        float ry = paw.getY() + paw.getHeight() / 2f - rh / 2f;
        comboRow.setX(Math.max(0, Math.min(root.getWidth() - rw, rx)));
        comboRow.setY(Math.max(0, Math.min(root.getHeight() - rh, ry)));
        root.addView(comboRow, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        styleScreens();
        return true;
    }

    private void styleScreens() {
        for (int i = 0; i < pickViews.size(); i++) {
            TextView b = pickViews.get(i);
            int id = pickIds.get(i);
            boolean hover = i == hoveredScreen, close = id == PICK_CLOSE, pill = id >= PICK_COMBO;
            boolean current = id >= 0 && id < PICK_COMBO && id == app.display;
            GradientDrawable bg = new GradientDrawable();
            if (pill) bg.setCornerRadius(dp(22));
            else bg.setShape(GradientDrawable.OVAL);
            bg.setColor(hover ? (close ? 0xFFFF6B6B : 0xFFFFB3C8) : (close ? 0xD0602030 : pill ? 0xD0303850 : 0xD0202830));
            bg.setStroke((int) dp(current ? 3 : 1), current ? 0xFFFFB3C8 : 0x66FFFFFF);
            b.setBackground(bg);
            b.setTextColor(hover ? 0xFF202830 : 0xFFFFFFFF);
            b.setScaleX(hover ? 1.15f : 1f);
            b.setScaleY(hover ? 1.15f : 1f);
        }
    }

    /** Which bubble is under the finger (raw screen coordinates): an index into pickViews, or -1. */
    private int screenAt(float rawX, float rawY) {
        int[] loc = new int[2];
        float pad = dp(8);  // a little forgiving around each bubble
        for (int i = 0; i < pickViews.size(); i++) {
            View b = pickViews.get(i);
            b.getLocationOnScreen(loc);
            if (rawX >= loc[0] - pad / 2 && rawX <= loc[0] + b.getWidth() + pad / 2 && rawY >= loc[1] - pad
                    && rawY <= loc[1] + b.getHeight() + pad) return i;
        }
        return -1;
    }

    private void hoverScreen(float rawX, float rawY) {
        int i = screenAt(rawX, rawY);
        if (i == hoveredScreen) return;
        hoveredScreen = i;
        if (i >= 0) pickViews.get(i).performHapticFeedback(android.view.HapticFeedbackConstants.CLOCK_TICK);
        styleScreens();
        if (i >= 0 && pickIds.get(i) == PICK_CLOSE) onToast("放開就關閉連線");
    }

    private void pickScreen(float rawX, float rawY, boolean cancel) {
        int i = cancel ? -1 : screenAt(rawX, rawY);
        int id = i >= 0 ? pickIds.get(i) : Integer.MIN_VALUE;
        removePicker();
        if (id == Integer.MIN_VALUE) return;
        if (id == PICK_CLOSE) {
            Native.disconnect();
            finish();
            return;
        }
        if (id >= PICK_COMBO) {
            sendCombo(id - PICK_COMBO);
            return;
        }
        if (id == app.display) return;
        Native.setDisplay(id);
        onToast("切換到主機螢幕 " + (id + 1));
    }

    private void sendCombo(int k) {
        switch (k) {
            case 0:  // Alt+Tab: back to the previous window
                Native.key(0x38, false, true);
                tapKey(0x0F, false);
                Native.key(0x38, false, false);
                break;
            case 1: tapKey(0x5B, true); break;  // Windows key
            case 2: tapKey(0x01, false); break;  // Esc
            case 3: Native.ctrlAltDel(); break;  // only the host's SYSTEM service can press this one
        }
        onToast("已送出 " + COMBOS[k]);
    }

    private void pickDisplay() {
        String[] names = new String[app.displayCount];
        for (int i = 0; i < names.length; i++) names[i] = "螢幕 " + (i + 1) + (i == app.display ? "（目前）" : "");
        new android.app.AlertDialog.Builder(this).setTitle("要看主機的哪個螢幕？")
                .setItems(names, (d, which) -> { if (which != app.display) Native.setDisplay(which); })
                .show();
    }

    private void showMenu(View anchor) {
        PopupMenu m = new PopupMenu(this, anchor);
        m.getMenu().add(0, 6, 0, "中斷連線");  // first, so it never needs scrolling
        m.getMenu().add(0, 1, 0, "鍵盤");
        m.getMenu().add(0, 2, 0, (touchpad ? "　 " : "✓ ") + "觸控模式（點哪裡就按哪裡）");
        m.getMenu().add(0, 7, 0, (touchpad ? "✓ " : "　 ") + "拖動游標模式（像觸控板）");
        m.getMenu().add(0, 8, 0, "手勢設定…");
        m.getMenu().add(0, 10, 0, "畫質、流量與聲音設定…");
        if (zoom > 1) m.getMenu().add(0, 9, 0, "取消放大");
        if (app.displayCount > 1) m.getMenu().add(0, 3, 0, "切換主機螢幕（" + (app.display + 1) + "/" + app.displayCount + "）");
        m.getMenu().add(0, 4, 0, "傳送檔案到電腦");
        m.getMenu().add(0, 5, 0, showStats ? "隱藏連線狀態" : "顯示連線狀態");
        m.setOnMenuItemClickListener(item -> {
            switch (item.getItemId()) {
                case 1: showKeyboard(); break;
                case 2:
                case 7:
                    touchpad = item.getItemId() == 7;
                    app.prefs.edit().putBoolean("touchpad", touchpad).apply();
                    onToast(touchpad ? "拖動游標模式：滑動移動游標（不會跑出目前的螢幕），點一下左鍵，點兩下按住拖曳"
                                     : "觸控模式：點哪裡就按哪裡，按住拖曳就是拖曳");
                    break;
                case 8: gestureSettings(); break;
                case 10: QualityDialog.show(this, () -> onToast("已套用（這次連線也已更新）")); break;
                case 9: zoom = 1; applyZoom(); break;
                case 3: pickDisplay(); break;
                case 4: {
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    i.setType("*/*");
                    i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                    startActivityForResult(i, PICK_FILES);
                    break;
                }
                case 5: showStats = !showStats; stats.setVisibility(showStats ? View.VISIBLE : View.GONE); break;
                case 6: Native.disconnect(); finish(); break;
            }
            return true;
        });
        m.show();
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != PICK_FILES || res != RESULT_OK || data == null) return;
        List<Uri> uris = new ArrayList<>();
        if (data.getClipData() != null) for (int i = 0; i < data.getClipData().getItemCount(); i++) uris.add(data.getClipData().getItemAt(i).getUri());
        else if (data.getData() != null) uris.add(data.getData());
        onToast(app.pushUris(uris) ? "正在傳送 " + uris.size() + " 個檔案，電腦上存到 下載\\RRC" : "傳送失敗");
    }

    private void checkClipboard() {
        if (app.state != Native.ST_CONNECTED || !hasWindowFocus()) return;
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        ClipData c = cm.getPrimaryClip();
        if (c == null || c.getItemCount() == 0) return;
        CharSequence t = c.getItemAt(0).coerceToText(this);
        if (t == null) return;
        String s = t.toString();
        if (s.isEmpty() || s.equals(app.lastClipText)) return;
        app.lastClipText = s;
        Native.offerText(s);
    }

    // ------------------------------------------------------------ keyboard

    private void showKeyboard() {
        ime.requestFocus();
        ime.setText("  ");
        ime.setSelection(2);
        ((InputMethodManager) getSystemService(INPUT_METHOD_SERVICE)).showSoftInput(ime, InputMethodManager.SHOW_FORCED);
    }

    private void tapKey(int scan, boolean ext) {
        Native.key(scan, ext, true);
        Native.key(scan, ext, false);
    }

    // The hidden field always holds two spaces: a shorter text means backspace, extra text is typed text.
    private boolean resetting;
    private final TextWatcher imeWatcher = new TextWatcher() {
        @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
        @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
        @Override public void afterTextChanged(Editable e) {
            if (resetting) return;
            if (BaseInputConnection.getComposingSpanStart(e) != -1) return;  // CJK input still composing
            String s = e.toString();
            if (s.length() < 2) for (int i = s.length(); i < 2; i++) tapKey(0x0E, false);
            else if (s.length() > 2) {
                String typed = s.substring(2);
                if (typed.equals("\n")) tapKey(0x1C, false);
                else Native.text(typed);
            }
            resetting = true;
            e.replace(0, e.length(), "  ");
            ime.setSelection(2);
            resetting = false;
        }
    };

    @Override public boolean dispatchKeyEvent(KeyEvent ev) {
        int code = ev.getKeyCode();
        boolean down = ev.getAction() == KeyEvent.ACTION_DOWN;
        if (ev.getAction() == KeyEvent.ACTION_MULTIPLE) return super.dispatchKeyEvent(ev);
        if (isPad(ev.getSource()) && KeyEvent.isGamepadButton(code)) {
            pad(ev.getDeviceId()).button(code, down);
            return true;
        }
        if (code == KeyEvent.KEYCODE_VOLUME_UP || code == KeyEvent.KEYCODE_VOLUME_DOWN || code == KeyEvent.KEYCODE_VOLUME_MUTE)
            return super.dispatchKeyEvent(ev);
        if (code == KeyEvent.KEYCODE_BACK) {
            if (!down) return true;
            if (SystemClock.uptimeMillis() - backPressedAt < 2000) { Native.disconnect(); finish(); }
            else { backPressedAt = SystemClock.uptimeMillis(); onToast("再按一次返回鍵中斷連線（點貓掌有更多選項，貓掌可以拖到任何位置）"); }
            return true;
        }
        int sc = KeyMap.scancode(code);
        if (sc == 0) return super.dispatchKeyEvent(ev);
        if (down && ev.getRepeatCount() > 0) { Native.key(sc & 0xff, (sc & KeyMap.EXT) != 0, true); return true; }
        Native.key(sc & 0xff, (sc & KeyMap.EXT) != 0, down);
        return true;
    }

    // ------------------------------------------------------------ gamepads (-> XInput layout)

    private static boolean isPad(int src) {
        return (src & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD || (src & InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK;
    }

    private final Map<Integer, Pad> pads = new HashMap<>();

    private final android.hardware.input.InputManager.InputDeviceListener padListener =
            new android.hardware.input.InputManager.InputDeviceListener() {
        @Override public void onInputDeviceAdded(int id) { attachIfPad(id); }
        @Override public void onInputDeviceChanged(int id) {}
        @Override public void onInputDeviceRemoved(int id) {
            Pad p = pads.remove(id);
            if (p == null) return;
            Native.gamepadAttach(p.index, false);
            onToast("手把 " + (p.index + 1) + " 已移除");
        }
    };

    private void attachIfPad(int id) {
        InputDevice d = InputDevice.getDevice(id);
        if (d != null && !d.isVirtual() && isPad(d.getSources()) && app.state == Native.ST_CONNECTED) pad(id);
    }

    private Pad pad(int deviceId) {
        Pad p = pads.get(deviceId);
        if (p == null) {
            boolean[] used = new boolean[4];
            for (Pad q : pads.values()) used[q.index] = true;
            int idx = 0;
            while (idx < 3 && used[idx]) idx++;
            p = new Pad(idx);
            pads.put(deviceId, p);
            Native.gamepadAttach(p.index, true);
            onToast("已連接手把 " + (p.index + 1) + "（主機上會出現一支 Xbox 手把）");
        }
        return p;
    }

    private static class Pad {
        final int index;
        int buttons, lt, rt, lx, ly, rx, ry, hat;
        Pad(int i) { index = i; }
        void send() { Native.gamepad(index, buttons | hat, lt, rt, lx, ly, rx, ry); }
        void button(int code, boolean down) {
            int bit;
            switch (code) {
                case KeyEvent.KEYCODE_BUTTON_A: bit = 0x1000; break;
                case KeyEvent.KEYCODE_BUTTON_B: bit = 0x2000; break;
                case KeyEvent.KEYCODE_BUTTON_X: bit = 0x4000; break;
                case KeyEvent.KEYCODE_BUTTON_Y: bit = 0x8000; break;
                case KeyEvent.KEYCODE_BUTTON_L1: bit = 0x0100; break;
                case KeyEvent.KEYCODE_BUTTON_R1: bit = 0x0200; break;
                case KeyEvent.KEYCODE_BUTTON_THUMBL: bit = 0x0040; break;
                case KeyEvent.KEYCODE_BUTTON_THUMBR: bit = 0x0080; break;
                case KeyEvent.KEYCODE_BUTTON_START: bit = 0x0010; break;
                case KeyEvent.KEYCODE_BUTTON_SELECT: bit = 0x0020; break;
                case KeyEvent.KEYCODE_BUTTON_MODE: bit = 0x0400; break;
                case KeyEvent.KEYCODE_DPAD_UP: bit = 0x0001; break;
                case KeyEvent.KEYCODE_DPAD_DOWN: bit = 0x0002; break;
                case KeyEvent.KEYCODE_DPAD_LEFT: bit = 0x0004; break;
                case KeyEvent.KEYCODE_DPAD_RIGHT: bit = 0x0008; break;
                case KeyEvent.KEYCODE_BUTTON_L2: lt = down ? 255 : 0; send(); return;
                case KeyEvent.KEYCODE_BUTTON_R2: rt = down ? 255 : 0; send(); return;
                default: return;
            }
            buttons = down ? buttons | bit : buttons & ~bit;
            send();
        }
    }

    private static int axis(MotionEvent e, int a) {
        float v = e.getAxisValue(a);
        if (Math.abs(v) < 0.08f) v = 0;  // dead zone
        return Math.max(-32768, Math.min(32767, Math.round(v * 32767)));
    }

    @Override public boolean dispatchGenericMotionEvent(MotionEvent e) {
        if (isPad(e.getSource()) && e.getAction() == MotionEvent.ACTION_MOVE) {
            Pad p = pad(e.getDeviceId());
            p.lx = axis(e, MotionEvent.AXIS_X);
            p.ly = -axis(e, MotionEvent.AXIS_Y);
            InputDevice d = e.getDevice();
            boolean rxry = d != null && d.getMotionRange(MotionEvent.AXIS_RX) != null && d.getMotionRange(MotionEvent.AXIS_Z) == null;
            p.rx = axis(e, rxry ? MotionEvent.AXIS_RX : MotionEvent.AXIS_Z);
            p.ry = -axis(e, rxry ? MotionEvent.AXIS_RY : MotionEvent.AXIS_RZ);
            p.lt = Math.round(255 * Math.max(e.getAxisValue(MotionEvent.AXIS_LTRIGGER), e.getAxisValue(MotionEvent.AXIS_BRAKE)));
            p.rt = Math.round(255 * Math.max(e.getAxisValue(MotionEvent.AXIS_RTRIGGER), e.getAxisValue(MotionEvent.AXIS_GAS)));
            float hx = e.getAxisValue(MotionEvent.AXIS_HAT_X), hy = e.getAxisValue(MotionEvent.AXIS_HAT_Y);
            p.hat = (hy < -0.5f ? 0x0001 : 0) | (hy > 0.5f ? 0x0002 : 0) | (hx < -0.5f ? 0x0004 : 0) | (hx > 0.5f ? 0x0008 : 0);
            p.send();
            return true;
        }
        if (e.isFromSource(InputDevice.SOURCE_MOUSE)) {
            switch (e.getActionMasked()) {
                case MotionEvent.ACTION_HOVER_MOVE: sendAbs(e.getX(), e.getY()); return true;
                case MotionEvent.ACTION_SCROLL:
                    Native.wheel(Math.round(e.getAxisValue(MotionEvent.AXIS_VSCROLL) * 120), Math.round(e.getAxisValue(MotionEvent.AXIS_HSCROLL) * 120));
                    return true;
                case MotionEvent.ACTION_BUTTON_PRESS: mouseButton(e.getActionButton(), true); return true;
                case MotionEvent.ACTION_BUTTON_RELEASE: mouseButton(e.getActionButton(), false); return true;
            }
        }
        return super.dispatchGenericMotionEvent(e);
    }

    private static void mouseButton(int androidButton, boolean down) {
        int b = androidButton == MotionEvent.BUTTON_PRIMARY ? 1 : androidButton == MotionEvent.BUTTON_SECONDARY ? 2
                : androidButton == MotionEvent.BUTTON_TERTIARY ? 3 : androidButton == MotionEvent.BUTTON_BACK ? 4
                : androidButton == MotionEvent.BUTTON_FORWARD ? 5 : 0;
        if (b != 0) Native.mouseButton(b, down);
    }

    // Physical mouse while the game has hidden the cursor (pointer capture = raw relative motion).
    @Override public void onAttachedToWindow() {
        super.onAttachedToWindow();
        root.setOnCapturedPointerListener((v, e) -> {
            if (e.getActionMasked() == MotionEvent.ACTION_MOVE) Native.mouseRel(Math.round(e.getX()), Math.round(e.getY()));
            else if (e.getActionMasked() == MotionEvent.ACTION_BUTTON_PRESS) mouseButton(e.getActionButton(), true);
            else if (e.getActionMasked() == MotionEvent.ACTION_BUTTON_RELEASE) mouseButton(e.getActionButton(), false);
            else if (e.getActionMasked() == MotionEvent.ACTION_SCROLL) Native.wheel(Math.round(e.getAxisValue(MotionEvent.AXIS_VSCROLL) * 120), 0);
            return true;
        });
    }

    // ------------------------------------------------------------ touch
    // Two modes, both confined to the display being shown (absolute coordinates, never relative):
    //  touch    -- the finger is the pointer: tap = click there, drag = left-drag there
    //  touchpad -- slide to move a pointer that stays inside the shown display; tap = click, double-tap-hold = drag
    // Gestures (configurable in 手勢設定): 2-finger tap, 3-finger tap, long press, 2-finger pinch/drag, 3-finger slide.

    private static final int ACT_NONE = 0, ACT_RIGHT = 1, ACT_MIDDLE = 2, ACT_KEYBOARD = 3, ACT_MENU = 4, ACT_ZOOM = 5, ACT_SCROLL = 6;
    private static final String[] ACT_NAMES = {"不做任何事", "右鍵", "中鍵", "顯示鍵盤", "開啟選單", "放大縮小 / 移動畫面", "滾輪捲動"};
    private static final String[] G_KEYS = {"g_tap2", "g_tap3", "g_long", "g_two", "g_three"};
    private static final String[] G_NAMES = {"雙指點一下", "三指點一下", "長按", "雙指捏合 / 拖曳", "三指滑動"};
    private static final int[][] G_CHOICES = {
            {ACT_RIGHT, ACT_MIDDLE, ACT_KEYBOARD, ACT_MENU, ACT_NONE},
            {ACT_KEYBOARD, ACT_RIGHT, ACT_MIDDLE, ACT_MENU, ACT_NONE},
            {ACT_RIGHT, ACT_MIDDLE, ACT_KEYBOARD, ACT_MENU, ACT_NONE},
            {ACT_ZOOM, ACT_SCROLL, ACT_NONE},
            {ACT_SCROLL, ACT_ZOOM, ACT_NONE}};

    private int gesture(int i) { return app.prefs.getInt(G_KEYS[i], G_CHOICES[i][0]); }

    private void gestureSettings() {
        String[] rows = new String[G_KEYS.length];
        for (int i = 0; i < rows.length; i++) rows[i] = G_NAMES[i] + "：" + ACT_NAMES[gesture(i)];
        new android.app.AlertDialog.Builder(this).setTitle("手勢設定").setItems(rows, (d, which) -> {
            int[] choices = G_CHOICES[which];
            String[] names = new String[choices.length];
            int sel = 0;
            for (int i = 0; i < choices.length; i++) {
                names[i] = ACT_NAMES[choices[i]];
                if (choices[i] == gesture(which)) sel = i;
            }
            new android.app.AlertDialog.Builder(this).setTitle(G_NAMES[which]).setSingleChoiceItems(names, sel, (d2, w) -> {
                app.prefs.edit().putInt(G_KEYS[which], choices[w]).apply();
                d2.dismiss();
                gestureSettings();
            }).show();
        }).setNegativeButton("完成", null).show();
    }

    private void doAction(int act) {
        switch (act) {
            case ACT_RIGHT: click(2); break;
            case ACT_MIDDLE: click(3); break;
            case ACT_KEYBOARD: showKeyboard(); break;
            case ACT_MENU: showMenu(paw); break;
        }
    }

    private static void click(int b) {
        Native.mouseButton(b, true);
        Native.mouseButton(b, false);
    }

    /** Screen point -> pointer on the shown display (accounts for the local zoom). */
    private void sendAbs(float x, float y) {
        curX = Math.max(0, Math.min(65535, (x - vx - panX) / (vw * zoom) * 65535));
        curY = Math.max(0, Math.min(65535, (y - vy - panY) / (vh * zoom) * 65535));
        sendCursor();
    }

    private void sendCursor() {
        lastLocalMove = SystemClock.uptimeMillis();
        placeCursor();
        Native.mouseAbs(Math.round(curX), Math.round(curY));
    }

    /** Touchpad mode: move the pointer by a finger delta, clamped to the shown display. */
    private void moveCursorBy(float dx, float dy) {
        float k = 1.5f / zoom;
        curX = Math.max(0, Math.min(65535, curX + dx * k / vw * 65535));
        curY = Math.max(0, Math.min(65535, curY + dy * k / vh * 65535));
        followCursor();
        sendCursor();
    }

    /** When zoomed in, slide the view so the touchpad pointer never leaves the screen. */
    private void followCursor() {
        if (zoom <= 1) return;
        float sx = vx + panX + curX / 65535f * vw * zoom, sy = vy + panY + curY / 65535f * vh * zoom, m = dp(40);
        int w = root.getWidth(), h = root.getHeight();
        if (sx < m) panX += m - sx;
        if (sx > w - m) panX -= sx - (w - m);
        if (sy < m) panY += m - sy;
        if (sy > h - m) panY -= sy - (h - m);
        applyZoom();
    }

    private void zoomAt(float fx, float fy, float factor) {
        float nz = Math.max(1f, Math.min(5f, zoom * factor)), k = nz / zoom;
        panX = (fx - vx) - ((fx - vx) - panX) * k;  // keep the point between the fingers in place
        panY = (fy - vy) - ((fy - vy) - panY) * k;
        zoom = nz;
        applyZoom();
    }

    private float scrollX, scrollY;

    private void scroll(float dx, float dy) {
        scrollX += dx;
        scrollY += dy;
        float notch = dp(30);
        while (Math.abs(scrollY) >= notch) {  // natural scrolling: the content follows the fingers
            int dir = scrollY > 0 ? 1 : -1;
            Native.wheel(dir * 120, 0);
            scrollY -= dir * notch;
        }
        while (Math.abs(scrollX) >= notch) {
            int dir = scrollX > 0 ? 1 : -1;
            Native.wheel(0, -dir * 120);
            scrollX -= dir * notch;
        }
    }

    private float startX, startY, lastX, lastY, lastCx, lastCy, lastDist, gStartCx, gStartCy, gStartDist;
    private long downAt, lastTapAt;
    private int maxFingers;
    private boolean moved, multiMoved, pressed, pending, longDone;

    private void press(boolean down) {
        Native.mouseButton(1, down);
        pressed = down;
    }

    private final Runnable longPress = () -> {
        if (maxFingers != 1 || moved || pressed) return;
        int act = gesture(2);
        if (act == ACT_NONE) return;  // holding still then lifting stays a plain click
        longDone = true;
        pending = false;
        if (!touchpad) sendAbs(startX, startY);
        video.performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS);
        doAction(act);
    };

    private boolean onTouch(View v, MotionEvent e) {
        if (e.isFromSource(InputDevice.SOURCE_MOUSE)) {  // physical mouse clicks arrive as touches too
            sendAbs(e.getX(), e.getY());
            return true;
        }
        float slop = dp(8);
        int n = e.getPointerCount();
        long now = SystemClock.uptimeMillis();
        switch (e.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                maxFingers = 1;
                moved = multiMoved = longDone = false;
                startX = lastX = e.getX();
                startY = lastY = e.getY();
                downAt = now;
                if (touchpad && now - lastTapAt < 260) {
                    press(true);  // double-tap-and-hold = drag with the left button
                } else {
                    pending = !touchpad;  // touch mode: tap or drag is decided by whether the finger moves
                    app.ui.postDelayed(longPress, 450);
                }
                return true;
            case MotionEvent.ACTION_POINTER_DOWN:
                maxFingers = Math.max(maxFingers, n);
                app.ui.removeCallbacks(longPress);
                pending = false;
                if (pressed) press(false);
                gStartCx = lastCx = avg(e, true, -1);
                gStartCy = lastCy = avg(e, false, -1);
                gStartDist = lastDist = spread(e, -1);
                scrollX = scrollY = 0;
                return true;
            case MotionEvent.ACTION_MOVE:
                if (n >= 2) {
                    multiTouch(e, n, slop);
                    return true;
                }
                if (maxFingers > 1) return true;  // the last finger of a multi-finger gesture
                if (!moved && Math.hypot(e.getX() - startX, e.getY() - startY) > slop) {
                    moved = true;
                    app.ui.removeCallbacks(longPress);
                }
                if (touchpad) {
                    moveCursorBy(e.getX() - lastX, e.getY() - lastY);
                } else {
                    if (pending && moved) {
                        pending = false;
                        sendAbs(startX, startY);
                        press(true);
                    }
                    if (pressed) sendAbs(e.getX(), e.getY());
                }
                lastX = e.getX();
                lastY = e.getY();
                return true;
            case MotionEvent.ACTION_POINTER_UP: {
                int gone = e.getActionIndex();  // re-base on the fingers still down
                lastCx = avg(e, true, gone);
                lastCy = avg(e, false, gone);
                lastDist = spread(e, gone);
                return true;
            }
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL: {
                app.ui.removeCallbacks(longPress);
                boolean cancel = e.getActionMasked() == MotionEvent.ACTION_CANCEL;
                long dt = now - downAt;
                if (pressed) {
                    if (!touchpad) sendAbs(e.getX(), e.getY());
                    press(false);
                } else if (!cancel && maxFingers == 2 && !multiMoved && dt < 350) {
                    if (!touchpad) sendAbs(gStartCx, gStartCy);
                    doAction(gesture(0));
                } else if (!cancel && maxFingers >= 3 && !multiMoved && dt < 400) {
                    doAction(gesture(1));
                } else if (!cancel && maxFingers == 1 && !longDone) {
                    if (pending) {
                        sendAbs(startX, startY);
                        click(1);
                    } else if (touchpad && !moved && dt < 250) {
                        click(1);
                        lastTapAt = now;
                    }
                }
                pending = false;
                maxFingers = 0;
                return true;
            }
        }
        return true;
    }

    private void multiTouch(MotionEvent e, int n, float slop) {
        float cx = avg(e, true, -1), cy = avg(e, false, -1), dist = spread(e, -1);
        if (Math.hypot(cx - gStartCx, cy - gStartCy) > slop || Math.abs(dist - gStartDist) > slop) multiMoved = true;
        int act = gesture(n == 2 ? 3 : 4);
        if (multiMoved) {
            if (act == ACT_ZOOM) {
                if (lastDist > 0 && dist > 0) zoomAt(cx, cy, dist / lastDist);
                panX += cx - lastCx;
                panY += cy - lastCy;
                applyZoom();
            } else if (act == ACT_SCROLL) {
                scroll(cx - lastCx, cy - lastCy);
            }
        }
        lastCx = cx;
        lastCy = cy;
        lastDist = dist;
    }

    /** Average x (or y) of the fingers down, leaving out pointer index `skip` (-1 = none). */
    private static float avg(MotionEvent e, boolean x, int skip) {
        float s = 0;
        int c = 0;
        for (int i = 0; i < e.getPointerCount(); i++) {
            if (i == skip) continue;
            s += x ? e.getX(i) : e.getY(i);
            c++;
        }
        return c > 0 ? s / c : 0;
    }

    /** Mean distance of the fingers from their centre (pinch size). */
    private static float spread(MotionEvent e, int skip) {
        float cx = avg(e, true, skip), cy = avg(e, false, skip), s = 0;
        int c = 0;
        for (int i = 0; i < e.getPointerCount(); i++) {
            if (i == skip) continue;
            s += (float) Math.hypot(e.getX(i) - cx, e.getY(i) - cy);
            c++;
        }
        return c > 0 ? s / c : 0;
    }
}
