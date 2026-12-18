package com.flux.app;

import android.util.SparseIntArray;
import android.view.KeyEvent;

/** Android key codes -> PC set-1 scan codes (what Windows games read). */
final class KeyMap {
    static final int EXT = 0x100;
    private static final SparseIntArray MAP = new SparseIntArray();

    private static void put(int key, int scan) { MAP.put(key, scan); }

    static {
        int[] letters = {0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C};
        for (int i = 0; i < 26; i++) put(KeyEvent.KEYCODE_A + i, letters[i]);
        put(KeyEvent.KEYCODE_0, 0x0B);
        for (int i = 1; i <= 9; i++) put(KeyEvent.KEYCODE_0 + i, 0x01 + i);
        int[] fkeys = {0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x57, 0x58};
        for (int i = 0; i < 12; i++) put(KeyEvent.KEYCODE_F1 + i, fkeys[i]);
        put(KeyEvent.KEYCODE_ESCAPE, 0x01);
        put(KeyEvent.KEYCODE_ENTER, 0x1C);
        put(KeyEvent.KEYCODE_DEL, 0x0E);
        put(KeyEvent.KEYCODE_FORWARD_DEL, 0x53 | EXT);
        put(KeyEvent.KEYCODE_TAB, 0x0F);
        put(KeyEvent.KEYCODE_SPACE, 0x39);
        put(KeyEvent.KEYCODE_MINUS, 0x0C);
        put(KeyEvent.KEYCODE_EQUALS, 0x0D);
        put(KeyEvent.KEYCODE_LEFT_BRACKET, 0x1A);
        put(KeyEvent.KEYCODE_RIGHT_BRACKET, 0x1B);
        put(KeyEvent.KEYCODE_BACKSLASH, 0x2B);
        put(KeyEvent.KEYCODE_SEMICOLON, 0x27);
        put(KeyEvent.KEYCODE_APOSTROPHE, 0x28);
        put(KeyEvent.KEYCODE_GRAVE, 0x29);
        put(KeyEvent.KEYCODE_COMMA, 0x33);
        put(KeyEvent.KEYCODE_PERIOD, 0x34);
        put(KeyEvent.KEYCODE_SLASH, 0x35);
        put(KeyEvent.KEYCODE_CAPS_LOCK, 0x3A);
        put(KeyEvent.KEYCODE_SHIFT_LEFT, 0x2A);
        put(KeyEvent.KEYCODE_SHIFT_RIGHT, 0x36);
        put(KeyEvent.KEYCODE_CTRL_LEFT, 0x1D);
        put(KeyEvent.KEYCODE_CTRL_RIGHT, 0x1D | EXT);
        put(KeyEvent.KEYCODE_ALT_LEFT, 0x38);
        put(KeyEvent.KEYCODE_ALT_RIGHT, 0x38 | EXT);
        put(KeyEvent.KEYCODE_META_LEFT, 0x5B | EXT);
        put(KeyEvent.KEYCODE_META_RIGHT, 0x5C | EXT);
        put(KeyEvent.KEYCODE_MENU, 0x5D | EXT);
        put(KeyEvent.KEYCODE_DPAD_UP, 0x48 | EXT);
        put(KeyEvent.KEYCODE_DPAD_DOWN, 0x50 | EXT);
        put(KeyEvent.KEYCODE_DPAD_LEFT, 0x4B | EXT);
        put(KeyEvent.KEYCODE_DPAD_RIGHT, 0x4D | EXT);
        put(KeyEvent.KEYCODE_INSERT, 0x52 | EXT);
        put(KeyEvent.KEYCODE_MOVE_HOME, 0x47 | EXT);
        put(KeyEvent.KEYCODE_MOVE_END, 0x4F | EXT);
        put(KeyEvent.KEYCODE_PAGE_UP, 0x49 | EXT);
        put(KeyEvent.KEYCODE_PAGE_DOWN, 0x51 | EXT);
        put(KeyEvent.KEYCODE_SYSRQ, 0x37 | EXT);
        put(KeyEvent.KEYCODE_SCROLL_LOCK, 0x46);
        put(KeyEvent.KEYCODE_NUM_LOCK, 0x45);
        int[] num = {0x52, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49};
        for (int i = 0; i < 10; i++) put(KeyEvent.KEYCODE_NUMPAD_0 + i, num[i]);
        put(KeyEvent.KEYCODE_NUMPAD_DIVIDE, 0x35 | EXT);
        put(KeyEvent.KEYCODE_NUMPAD_MULTIPLY, 0x37);
        put(KeyEvent.KEYCODE_NUMPAD_SUBTRACT, 0x4A);
        put(KeyEvent.KEYCODE_NUMPAD_ADD, 0x4E);
        put(KeyEvent.KEYCODE_NUMPAD_DOT, 0x53);
        put(KeyEvent.KEYCODE_NUMPAD_ENTER, 0x1C | EXT);
    }

    static int scancode(int keyCode) { return MAP.get(keyCode, 0); }
}
