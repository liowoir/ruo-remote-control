/// USB HID keyboard usages (UIKey.keyCode) -> PC set-1 scancodes, which is what the host injects.
/// `ext` = the scancode needs the E0 prefix (KEYEVENTF_EXTENDEDKEY).
enum KeyMap {
    struct Code { let scan: Int, ext: Bool }

    static func code(hid: Int) -> Code? {
        switch hid {
        case 4...29:  // a..z
            let letters: [Int] = [0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32,
                                  0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C]
            return Code(scan: letters[hid - 4], ext: false)
        case 30...38: return Code(scan: 0x02 + (hid - 30), ext: false)  // 1..9
        case 39: return Code(scan: 0x0B, ext: false)  // 0
        case 58...67: return Code(scan: 0x3B + (hid - 58), ext: false)  // F1..F10
        case 68: return Code(scan: 0x57, ext: false)  // F11
        case 69: return Code(scan: 0x58, ext: false)  // F12
        default: break
        }
        let table: [Int: Code] = [
            40: Code(scan: 0x1C, ext: false),  // Enter
            41: Code(scan: 0x01, ext: false),  // Esc
            42: Code(scan: 0x0E, ext: false),  // Backspace
            43: Code(scan: 0x0F, ext: false),  // Tab
            44: Code(scan: 0x39, ext: false),  // Space
            45: Code(scan: 0x0C, ext: false),  // -
            46: Code(scan: 0x0D, ext: false),  // =
            47: Code(scan: 0x1A, ext: false),  // [
            48: Code(scan: 0x1B, ext: false),  // ]
            49: Code(scan: 0x2B, ext: false),  // backslash
            50: Code(scan: 0x2B, ext: false),  // non-US #
            51: Code(scan: 0x27, ext: false),  // ;
            52: Code(scan: 0x28, ext: false),  // '
            53: Code(scan: 0x29, ext: false),  // `
            54: Code(scan: 0x33, ext: false),  // ,
            55: Code(scan: 0x34, ext: false),  // .
            56: Code(scan: 0x35, ext: false),  // /
            57: Code(scan: 0x3A, ext: false),  // Caps Lock
            70: Code(scan: 0x37, ext: true),   // Print Screen
            71: Code(scan: 0x46, ext: false),  // Scroll Lock
            73: Code(scan: 0x52, ext: true),   // Insert
            74: Code(scan: 0x47, ext: true),   // Home
            75: Code(scan: 0x49, ext: true),   // Page Up
            76: Code(scan: 0x53, ext: true),   // Delete
            77: Code(scan: 0x4F, ext: true),   // End
            78: Code(scan: 0x51, ext: true),   // Page Down
            79: Code(scan: 0x4D, ext: true),   // Right
            80: Code(scan: 0x4B, ext: true),   // Left
            81: Code(scan: 0x50, ext: true),   // Down
            82: Code(scan: 0x48, ext: true),   // Up
            83: Code(scan: 0x45, ext: false),  // Num Lock
            84: Code(scan: 0x35, ext: true),   // keypad /
            85: Code(scan: 0x37, ext: false),  // keypad *
            86: Code(scan: 0x4A, ext: false),  // keypad -
            87: Code(scan: 0x4E, ext: false),  // keypad +
            88: Code(scan: 0x1C, ext: true),   // keypad Enter
            89: Code(scan: 0x4F, ext: false), 90: Code(scan: 0x50, ext: false), 91: Code(scan: 0x51, ext: false),  // keypad 1-3
            92: Code(scan: 0x4B, ext: false), 93: Code(scan: 0x4C, ext: false), 94: Code(scan: 0x4D, ext: false),  // keypad 4-6
            95: Code(scan: 0x47, ext: false), 96: Code(scan: 0x48, ext: false), 97: Code(scan: 0x49, ext: false),  // keypad 7-9
            98: Code(scan: 0x52, ext: false),  // keypad 0
            99: Code(scan: 0x53, ext: false),  // keypad .
            100: Code(scan: 0x56, ext: false), // non-US backslash
            101: Code(scan: 0x5D, ext: true),  // Application (menu)
            224: Code(scan: 0x1D, ext: false), // Left Ctrl
            225: Code(scan: 0x2A, ext: false), // Left Shift
            226: Code(scan: 0x38, ext: false), // Left Alt (Option)
            227: Code(scan: 0x5B, ext: true),  // Left GUI (Command) -> Windows key
            228: Code(scan: 0x1D, ext: true),  // Right Ctrl
            229: Code(scan: 0x36, ext: false), // Right Shift
            230: Code(scan: 0x38, ext: true),  // Right Alt
            231: Code(scan: 0x5C, ext: true),  // Right GUI
        ]
        return table[hid]
    }
}
