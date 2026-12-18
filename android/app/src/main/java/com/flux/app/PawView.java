package com.flux.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;

/**
 * A paw-print menu button. Tap = onTap. Draggable (when a prefs key is given): drag it anywhere over the remote
 * screen so it never covers what you need; where it was left is remembered (as a fraction of the screen, so it
 * survives rotation).
 */
public class PawView extends View {
    public interface OnTap { void tap(View v); }

    /** Press-and-hold without moving: a picker under the finger (raw screen coordinates). */
    public interface OnHold {
        boolean start();                                   // false: nothing to pick, behave as a normal press
        void move(float rawX, float rawY);
        void end(float rawX, float rawY, boolean cancel);
    }

    private static final long HOLD_MS = 350;
    private OnHold onHold;
    private boolean holding;
    private final Runnable holdStart = () -> {
        if (this.dragging || this.onHold == null || !this.onHold.start()) return;
        this.holding = true;
        performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS);
    };

    public void setOnHold(OnHold h) { onHold = h; }

    private final Paint bg = new Paint(Paint.ANTI_ALIAS_FLAG), ring = new Paint(Paint.ANTI_ALIAS_FLAG),
            pad = new Paint(Paint.ANTI_ALIAS_FLAG), shine = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF r = new RectF();
    private final int slop;
    private OnTap onTap;
    private SharedPreferences prefs;
    private String key;
    private float downX, downY, startX, startY, margin;
    private boolean dragging;

    public PawView(Context c) {
        super(c);
        slop = ViewConfiguration.get(c).getScaledTouchSlop();
        bg.setColor(0xA6202830);
        ring.setStyle(Paint.Style.STROKE);
        ring.setColor(0x55FFFFFF);
        pad.setColor(0xFFFFB3C8);
        shine.setColor(0x99FFFFFF);
        setContentDescription("選單");
        setClickable(true);
    }

    public void setOnTap(OnTap t) { onTap = t; }

    /** Makes it draggable and remembers its spot under this key ("" = fixed). */
    public void setDraggable(SharedPreferences p, String key, float margin) {
        prefs = p;
        this.key = key;
        this.margin = margin;
        addOnLayoutChangeListener((v, l, t, rr, b, ol, ot, orr, ob) -> place());
    }

    private ViewGroup parentGroup() { return getParent() instanceof ViewGroup ? (ViewGroup) getParent() : null; }

    /** Puts the paw where it was left (default: top-right corner), kept inside the parent. */
    private void place() {
        ViewGroup p = parentGroup();
        if (p == null || prefs == null || p.getWidth() == 0) return;
        float fx = prefs.getFloat(key + "_x", 1f), fy = prefs.getFloat(key + "_y", 0f);
        float maxX = p.getWidth() - getWidth() - 2 * margin, maxY = p.getHeight() - getHeight() - 2 * margin;
        setX(margin + fx * Math.max(0, maxX));
        setY(margin + fy * Math.max(0, maxY));
    }

    @Override public boolean onTouchEvent(MotionEvent e) {
        ViewGroup p = parentGroup();
        switch (e.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                downX = e.getRawX();
                downY = e.getRawY();
                startX = getX();
                startY = getY();
                dragging = holding = false;
                setScaleX(0.92f);
                setScaleY(0.92f);
                if (onHold != null) postDelayed(holdStart, HOLD_MS);
                return true;
            case MotionEvent.ACTION_MOVE: {
                if (holding) {
                    onHold.move(e.getRawX(), e.getRawY());
                    return true;
                }
                float dx = e.getRawX() - downX, dy = e.getRawY() - downY;
                if (prefs != null && !dragging && Math.hypot(dx, dy) > slop) {
                    dragging = true;
                    removeCallbacks(holdStart);  // moved right away: this is repositioning, not a hold
                }
                if (dragging && p != null) {
                    setX(clamp(startX + dx, margin, p.getWidth() - getWidth() - margin));
                    setY(clamp(startY + dy, margin, p.getHeight() - getHeight() - margin));
                }
                return true;
            }
            case MotionEvent.ACTION_UP:
                setScaleX(1f);
                setScaleY(1f);
                removeCallbacks(holdStart);
                if (holding) {
                    holding = false;
                    onHold.end(e.getRawX(), e.getRawY(), false);
                    return true;
                }
                if (dragging && p != null) {
                    float maxX = p.getWidth() - getWidth() - 2 * margin, maxY = p.getHeight() - getHeight() - 2 * margin;
                    prefs.edit().putFloat(key + "_x", maxX > 0 ? (getX() - margin) / maxX : 1f)
                            .putFloat(key + "_y", maxY > 0 ? (getY() - margin) / maxY : 0f).apply();
                } else if (onTap != null) {
                    performClick();
                    onTap.tap(this);
                }
                return true;
            case MotionEvent.ACTION_CANCEL:
                setScaleX(1f);
                setScaleY(1f);
                removeCallbacks(holdStart);
                if (holding) {
                    holding = false;
                    onHold.end(e.getRawX(), e.getRawY(), true);
                }
                return true;
        }
        return super.onTouchEvent(e);
    }

    @Override public boolean performClick() { return super.performClick(); }

    private static float clamp(float v, float lo, float hi) { return Math.max(lo, Math.min(Math.max(lo, hi), v)); }

    @Override protected void onDraw(Canvas c) {
        float w = getWidth(), h = getHeight(), s = Math.min(w, h);
        float cx = w / 2, cy = h / 2;
        c.drawCircle(cx, cy, s / 2 - 1, bg);
        ring.setStrokeWidth(Math.max(1, s * 0.03f));
        c.drawCircle(cx, cy, s / 2 - ring.getStrokeWidth(), ring);
        // main pad: a soft rounded heart-ish blob made of three overlapping ovals
        float py = cy + s * 0.13f;
        oval(c, cx - s * 0.09f, py - s * 0.01f, s * 0.13f, s * 0.12f);
        oval(c, cx + s * 0.09f, py - s * 0.01f, s * 0.13f, s * 0.12f);
        oval(c, cx, py + s * 0.04f, s * 0.15f, s * 0.11f);
        // four toe beans
        oval(c, cx - s * 0.235f, cy - s * 0.045f, s * 0.068f, s * 0.085f);
        oval(c, cx - s * 0.09f, cy - s * 0.175f, s * 0.072f, s * 0.09f);
        oval(c, cx + s * 0.09f, cy - s * 0.175f, s * 0.072f, s * 0.09f);
        oval(c, cx + s * 0.235f, cy - s * 0.045f, s * 0.068f, s * 0.085f);
        // a little shine on the big pad
        r.set(cx - s * 0.12f, py - s * 0.07f, cx - s * 0.04f, py - s * 0.02f);
        c.drawOval(r, shine);
    }

    private void oval(Canvas c, float x, float y, float rx, float ry) {
        r.set(x - rx, y - ry, x + rx, y + ry);
        c.drawOval(r, pad);
    }
}
