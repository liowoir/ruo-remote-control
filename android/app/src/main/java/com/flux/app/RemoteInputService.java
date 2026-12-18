package com.flux.app;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.GestureDescription;
import android.graphics.Path;
import android.graphics.Rect;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.DisplayMetrics;
import android.util.SparseArray;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import java.util.ArrayList;

/**
 * Controlled mode, input side: touches, swipes and system buttons coming from the PC are performed here as
 * accessibility gestures. No debugging mode / shell access is involved -- this is a normal accessibility service the
 * user switches on once in Android's settings.
 *
 * Fingers are kept alive across gestures with "continued strokes", so a drag is one long touch (not a pile of taps)
 * and several fingers can be down at once (movement stick + camera / skills for a mapped game).
 */
public final class RemoteInputService extends AccessibilityService {
    public static volatile RemoteInputService inst;
    public static volatile String foreground = "";

    private final Handler main = new Handler(Looper.getMainLooper());
    private final SparseArray<Ptr> ptrs = new SparseArray<>();
    private boolean inflight;
    private long inflightSince;

    private static final class Ptr {
        float x, y, tx, ty;        // where the finger is / should go
        boolean started, ending;   // stroke begun / finger lifted (final segment pending)
        GestureDescription.StrokeDescription stroke;
        long lastMs;
    }

    @Override protected void onServiceConnected() {
        inst = this;
        HostService.onInputServiceChanged();
    }

    @Override public boolean onUnbind(android.content.Intent i) {
        inst = null;
        HostService.onInputServiceChanged();
        return super.onUnbind(i);
    }

    @Override public void onInterrupt() {}

    @Override public void onAccessibilityEvent(AccessibilityEvent e) {
        if (e.getEventType() != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED || e.getPackageName() == null) return;
        String pkg = e.getPackageName().toString();
        if (pkg.equals("com.android.systemui") || pkg.equals(getPackageName()) || pkg.contains("inputmethod")) return;
        if (!pkg.equals(foreground)) {
            foreground = pkg;
            HostService.onForegroundChanged(pkg);
        }
    }

    // ------------------------------------------------------------ system actions

    public void action(int key) {
        main.post(() -> {
            switch (key) {
                case 1: performGlobalAction(GLOBAL_ACTION_BACK); break;
                case 2: performGlobalAction(GLOBAL_ACTION_HOME); break;
                case 3: performGlobalAction(GLOBAL_ACTION_RECENTS); break;
                case 4: performGlobalAction(GLOBAL_ACTION_NOTIFICATIONS); break;
                case 5: performGlobalAction(GLOBAL_ACTION_QUICK_SETTINGS); break;
                case 6: performGlobalAction(GLOBAL_ACTION_POWER_DIALOG); break;
                case 7: if (Build.VERSION.SDK_INT >= 28) performGlobalAction(GLOBAL_ACTION_LOCK_SCREEN); break;
                case 8: volume(android.media.AudioManager.ADJUST_RAISE); break;
                case 9: volume(android.media.AudioManager.ADJUST_LOWER); break;
                case 10: volume(android.media.AudioManager.ADJUST_TOGGLE_MUTE); break;
            }
        });
    }

    private void volume(int dir) {
        android.media.AudioManager am = (android.media.AudioManager) getSystemService(AUDIO_SERVICE);
        if (am != null) am.adjustStreamVolume(android.media.AudioManager.STREAM_MUSIC, dir, android.media.AudioManager.FLAG_SHOW_UI);
    }

    /** Types text into the focused input field (appends to what is there). */
    public void text(String t) {
        main.post(() -> {
            AccessibilityNodeInfo n = findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if (n == null) return;
            CharSequence cur = n.getText();
            String base = cur == null || n.isShowingHintText() ? "" : cur.toString();
            Bundle b = new Bundle();
            b.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, base + t);
            n.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, b);
        });
    }

    // ------------------------------------------------------------ touch

    /** x, y: pixels of the real display. action: 0 down, 1 move, 2 up. */
    public void touch(int id, int action, float x, float y) {
        main.post(() -> {
            Ptr p = ptrs.get(id);
            if (action == 0) {
                if (p != null) return;
                p = new Ptr();
                p.x = p.tx = x;
                p.y = p.ty = y;
                ptrs.put(id, p);
            } else if (p == null) {
                return;
            } else {
                p.tx = x;
                p.ty = y;
                if (action == 2) p.ending = true;
            }
            pump();
        });
    }

    public void swipe(float x, float y, float dx, float dy) {  // mouse wheel
        main.post(() -> {
            Path path = new Path();
            path.moveTo(x, y);
            path.lineTo(x + dx, y + dy);
            GestureDescription.Builder b = new GestureDescription.Builder();
            b.addStroke(new GestureDescription.StrokeDescription(path, 0, 120));
            dispatchGesture(b.build(), null, null);
        });
    }

    private void pump() {
        if (inflight && SystemClock.uptimeMillis() - inflightSince > 1500) inflight = false;  // lost callback: don't hang
        if (inflight) return;
        long now = SystemClock.uptimeMillis();
        GestureDescription.Builder g = new GestureDescription.Builder();
        ArrayList<Integer> done = new ArrayList<>();
        int strokes = 0;
        for (int i = 0; i < ptrs.size() && strokes < 9; i++) {
            Ptr p = ptrs.valueAt(i);
            GestureDescription.StrokeDescription s;
            if (!p.started) {
                Path path = new Path();
                path.moveTo(p.x, p.y);
                boolean moved = p.tx != p.x || p.ty != p.y;
                if (p.ending && !moved) {
                    s = new GestureDescription.StrokeDescription(path, 0, 40, false);  // a tap
                    done.add(ptrs.keyAt(i));
                } else {
                    s = new GestureDescription.StrokeDescription(path, 0, 10, true);
                    p.started = true;
                }
                p.stroke = s;
                p.lastMs = now;
            } else {
                boolean moved = p.tx != p.x || p.ty != p.y;
                if (!moved && !p.ending) continue;  // nothing new for this finger
                Path path = new Path();
                path.moveTo(p.x, p.y);
                path.lineTo(p.tx, p.ty);
                long dur = Math.max(8, Math.min(100, now - p.lastMs));
                try {
                    s = p.stroke.continueStroke(path, 0, dur, !p.ending);
                } catch (Exception e) {
                    done.add(ptrs.keyAt(i));
                    continue;
                }
                p.stroke = s;
                p.x = p.tx;
                p.y = p.ty;
                p.lastMs = now;
                if (p.ending) done.add(ptrs.keyAt(i));
            }
            g.addStroke(s);
            strokes++;
        }
        for (int id : done) ptrs.remove(id);
        if (strokes == 0) return;
        inflight = true;
        inflightSince = now;
        boolean ok = dispatchGesture(g.build(), new GestureResultCallback() {
            @Override public void onCompleted(GestureDescription d) {
                inflight = false;
                pump();
            }

            @Override public void onCancelled(GestureDescription d) {
                inflight = false;
                ptrs.clear();  // the system dropped our fingers; start clean
            }
        }, main);
        if (!ok) {
            inflight = false;
            ptrs.clear();
        }
    }

    static int[] realSize(android.content.Context c) {
        DisplayMetrics dm = new DisplayMetrics();
        ((WindowManager) c.getSystemService(WINDOW_SERVICE)).getDefaultDisplay().getRealMetrics(dm);
        return new int[]{dm.widthPixels, dm.heightPixels, dm.densityDpi};
    }
}
