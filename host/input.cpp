#include "input.h"
#include "../core/bytes.h"
#include "../core/protocol.h"
#include "secureinput.h"
#include <algorithm>
#include <string>
#include <vector>

namespace flux {

namespace {
constexpr uint16_t kMsgReleaseAll = 0xFFFF;  // internal queue item: release everything this client holds
}

void InputInjector::SetTarget(RECT r) {
    std::lock_guard<std::mutex> lk(mu_);
    target_ = r;
}

void InputInjector::Key(uint32_t conn, uint16_t scan, bool ext, bool down) {
    // Shift (0x2A/0x36) and NumLock (0x45) are never E0-extended on a real keyboard, but Windows low-level hooks
    // report Right Shift / NumLock with the extended flag. Injecting "E0 36" produces no Shift at all, so an IME
    // then sees a bare "," (Bopomofo: ㄝ instead of "，").
    if (scan == 0x2A || scan == 0x36 || scan == 0x45) ext = false;
    if (debugInput_) FLOG("inject key scan=0x%02x ext=%d %s", scan, ext ? 1 : 0, down ? "down" : "up");
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wScan = scan;
    in.ki.dwFlags = KEYEVENTF_SCANCODE | (ext ? KEYEVENTF_EXTENDEDKEY : 0) | (down ? 0 : KEYEVENTF_KEYUP);
    SendInput(1, &in, sizeof in);
    auto id = std::make_pair(conn, (uint32_t)scan | (ext ? 0x10000u : 0));
    std::lock_guard<std::mutex> lk(mu_);
    if (down) keys_.insert(id);
    else keys_.erase(id);
}

void InputInjector::Button(uint32_t conn, int b, bool down) {
    INPUT in{};
    in.type = INPUT_MOUSE;
    switch (b) {
    case 1: in.mi.dwFlags = down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP; break;
    case 2: in.mi.dwFlags = down ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP; break;
    case 3: in.mi.dwFlags = down ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP; break;
    case 4:
    case 5:
        in.mi.dwFlags = down ? MOUSEEVENTF_XDOWN : MOUSEEVENTF_XUP;
        in.mi.mouseData = b == 4 ? XBUTTON1 : XBUTTON2;
        break;
    default: return;
    }
    SendInput(1, &in, sizeof in);
    std::lock_guard<std::mutex> lk(mu_);
    if (down) buttons_.insert({conn, b});
    else buttons_.erase({conn, b});
}

void InputInjector::NoteCost(uint16_t type, uint64_t us) {
    if (type != proto::MSG_MOUSE_ABS && type != proto::MSG_MOUSE_REL) return;
    costEwmaUs_ = costEwmaUs_ * 0.8 + us * 0.2;
    // Also: many cheap calls add up. More than a quarter of each second spent injecting means the direct path can't
    // keep up with the mouse (a busy PC running many game clients) and moves start to queue behind each other.
    uint64_t now = NowUs();
    if (now - busyWindowUs_ > 1000000) {
        busyFrac_ = busyWindowUs_ ? (double)busyUs_ / (now - busyWindowUs_) : 0;
        busyWindowUs_ = now;
        busyUs_ = 0;
    }
    busyUs_ += us;
    if (!neverQueue_ && !queued_ && (us > 15000 || costEwmaUs_ > 1500 || busyFrac_ > 0.25)) {
        queued_ = true;
        fastSinceUs_ = 0;
        FLOG("input: direct injection can't keep up (avg %.1f ms, last %.1f ms, %.0f%% of the time) -- queued input on",
             costEwmaUs_ / 1000, us / 1000.0, busyFrac_ * 100);
    }
}

bool InputInjector::UseCursorPos() const {
    if (!absCursorAllowed_) return false;
    if (queued_) return true;  // known hooking program, or SendInput measured slow
    uint64_t s = lastSlowUs_;
    return s && NowUs() - s < 1800ull * 1000000;  // a stalled call in the last 30 minutes
}

void InputInjector::Enqueue(uint32_t conn, const uint8_t* m, size_t n) {
    {
        std::lock_guard<std::mutex> lk(qmu_);
        if (!threadStarted_) {  // (not thread_.joinable(): a detached thread is never joinable, which started one
            threadStarted_ = true;  //  new Run() thread per message -- hundreds of thousands of them after a day)
            std::thread([this] { Run(); }).detach();
        }
        queue_.push_back({conn, std::vector<uint8_t>(m, m + n), NowUs()});
    }
    qcv_.notify_one();
}

void InputInjector::Handle(uint32_t conn, const uint8_t* m, size_t n) {
    if (n < 2) return;
    uint16_t type = Get16(m);
    // The secure desktop (UAC prompt, Ctrl+Alt+Del) is a different desktop object that only LocalSystem can
    // inject into. If it's up right now and the SYSTEM helper is reachable, send it there instead -- our own
    // SendInput below would otherwise silently do nothing.
    if (secure_ && secure_->Active() && secure_->Forward(conn, m, n)) return;
    // Relative (game camera) moves are injected right here whenever nothing is queued ahead of them (so the order
    // stays exactly as sent). If the queue thread is busy -- e.g. stuck in a SendInput a mouse hook is slow to
    // answer -- they queue behind it instead of making the network thread wait.
    if (queued_ && type == proto::MSG_MOUSE_REL) {
        bool idle;
        {
            std::lock_guard<std::mutex> lk(qmu_);
            idle = queue_.empty() && !executing_;
        }
        if (idle) {
            uint64_t t0 = NowUs();
            if (TryExecute(conn, m, n)) {
                NoteCost(type, NowUs() - t0);
                return;
            }
        }
    }
    if (!queued_) {  // the original path
        uint64_t t0 = NowUs();
        Execute(conn, m, n);
        NoteCost(type, NowUs() - t0);
        return;
    }
    Enqueue(conn, m, n);
}

void InputInjector::Run() {
    RealtimeThread();
    for (;;) {
        std::deque<Item> batch;
        {
            std::unique_lock<std::mutex> lk(qmu_);
            qcv_.wait(lk, [&] { return !queue_.empty(); });
            batch.swap(queue_);
            executing_ = true;
        }
        // Normally every message is replayed exactly, in order (games with a right-drag camera need every
        // move). Only when injection has fallen behind -- other programs hooking the mouse make SendInput slow --
        // are stale moves dropped / merged so the pointer catches up instead of lagging by seconds.
        // Pointer (ABS) moves may always be merged here. Relative (game camera) moves only when really behind:
        // a right-drag game camera stops turning when it gets merged moves.
        for (size_t i = 0; i < batch.size(); i++) {
            auto& it = batch[i];
            uint16_t type = Get16(it.msg.data());
            if (type == kMsgReleaseAll) {
                ReleaseNow(it.conn, false);
                continue;
            }
            bool behind = NowUs() - it.queuedUs > 30000;
            if (i + 1 < batch.size() && batch[i + 1].conn == it.conn) {
                auto& next = batch[i + 1];
                uint16_t nt = Get16(next.msg.data());
                if (type == proto::MSG_MOUSE_ABS && nt == proto::MSG_MOUSE_ABS) continue;
                if (behind && type == proto::MSG_MOUSE_REL && nt == proto::MSG_MOUSE_REL && it.msg.size() >= 6 && next.msg.size() >= 6) {
                    int dx = (int16_t)Get16(it.msg.data() + 2) + (int16_t)Get16(next.msg.data() + 2);
                    int dy = (int16_t)Get16(it.msg.data() + 4) + (int16_t)Get16(next.msg.data() + 4);
                    Put16(next.msg.data() + 2, (uint16_t)(int16_t)std::clamp(dx, -32768, 32767));
                    Put16(next.msg.data() + 4, (uint16_t)(int16_t)std::clamp(dy, -32768, 32767));
                    continue;
                }
            }
            uint64_t t0 = NowUs();
            Execute(it.conn, it.msg.data(), it.msg.size());
            NoteCost(type, NowUs() - t0);
        }
        {
            std::lock_guard<std::mutex> lk(qmu_);
            executing_ = false;
        }
        // Fast again for a minute (the hooking program closed): back to the original direct path.
        uint64_t now = NowUs();
        if (costEwmaUs_ < 500 && busyFrac_ < 0.1) {
            if (!fastSinceUs_) fastSinceUs_ = now;
        } else {
            fastSinceUs_ = 0;
        }
        if (fastSinceUs_ && now - fastSinceUs_ > 60000000 && !forced_) {
            std::lock_guard<std::mutex> lk(qmu_);
            if (queue_.empty()) {
                queued_ = false;
                fastSinceUs_ = 0;
                FLOG("input: SendInput fast again -- direct input");
            }
        }
    }
}

void InputInjector::Execute(uint32_t conn, const uint8_t* m, size_t n) {
    std::lock_guard<std::mutex> lk(injectMu_);
    ExecuteLocked(conn, m, n);
}

bool InputInjector::TryExecute(uint32_t conn, const uint8_t* m, size_t n) {
    std::unique_lock<std::mutex> lk(injectMu_, std::try_to_lock);
    if (!lk.owns_lock()) return false;
    ExecuteLocked(conn, m, n);
    return true;
}

void InputInjector::ExecuteLocked(uint32_t conn, const uint8_t* m, size_t n) {
    if (n < 2) return;
    Reader r(m + 2, n - 2);
    uint16_t type = Get16(m);
    uint64_t t0 = NowUs();
    switch (type) {
    case proto::MSG_KEY: {
        uint16_t scan = r.U16();
        uint8_t f = r.U8();
        if (r.ok()) Key(conn, scan, f & 2, f & 1);
        break;
    }
    case proto::MSG_MOUSE_BTN: {
        uint8_t b = r.U8(), d = r.U8();
        if (r.ok()) Button(conn, b, d != 0);
        break;
    }
    case proto::MSG_MOUSE_ABS: {
        uint16_t x = r.U16(), y = r.U16();
        if (!r.ok()) break;
        RECT t;
        bool dragging;
        {
            std::lock_guard<std::mutex> lk(mu_);
            t = target_;
            dragging = !buttons_.empty();
        }
        int w = t.right - t.left, h = t.bottom - t.top;
        int px = t.left + (int)((int64_t)x * (w - 1) / 65535);
        int py = t.top + (int)((int64_t)y * (h - 1) / 65535);
        // SetCursorPos is not an input event, so no low-level mouse hook has to answer first -- but for the same
        // reason apps that follow mouse input while a button is held (drawing a line, a snipping/selection rectangle,
        // dragging) never see the motion: they only get the press and the release (a dot). Hover moves only.
        if (UseCursorPos() && !dragging) {
            SetCursorPos(px, py);
            break;
        }
        int vx = GetSystemMetrics(SM_XVIRTUALSCREEN), vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN), vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        INPUT in{};
        in.type = INPUT_MOUSE;
        in.mi.dx = (LONG)((int64_t)(px - vx) * 65535 / std::max(1, vw - 1));
        in.mi.dy = (LONG)((int64_t)(py - vy) * 65535 / std::max(1, vh - 1));
        in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
        SendInput(1, &in, sizeof in);
        break;
    }
    case proto::MSG_MOUSE_REL: {
        int16_t dx = r.I16(), dy = r.I16();
        if (!r.ok()) break;
        INPUT in{};
        in.type = INPUT_MOUSE;
        in.mi.dx = dx;
        in.mi.dy = dy;
        in.mi.dwFlags = MOUSEEVENTF_MOVE;
        SendInput(1, &in, sizeof in);
        break;
    }
    case proto::MSG_WHEEL: {
        int16_t v = r.I16(), hz = r.I16();
        if (!r.ok()) break;
        INPUT in[2]{};
        int c = 0;
        if (v) {
            in[c].type = INPUT_MOUSE;
            in[c].mi.dwFlags = MOUSEEVENTF_WHEEL;
            in[c++].mi.mouseData = (DWORD)(int)v;
        }
        if (hz) {
            in[c].type = INPUT_MOUSE;
            in[c].mi.dwFlags = MOUSEEVENTF_HWHEEL;
            in[c++].mi.mouseData = (DWORD)(int)hz;
        }
        if (c) SendInput(c, in, sizeof(INPUT));
        break;
    }
    case proto::MSG_TEXT: {
        // Soft keyboards send text, not key codes: type it as Unicode characters.
        std::string s = r.Rest();
        int wn = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
        std::wstring w(wn, 0);
        MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), wn);
        std::vector<INPUT> ins;
        for (wchar_t ch : w) {
            if (ch == L'\n' || ch == L'\r') {
                INPUT k[2]{};
                k[0].type = k[1].type = INPUT_KEYBOARD;
                k[0].ki.wVk = k[1].ki.wVk = VK_RETURN;
                k[1].ki.dwFlags = KEYEVENTF_KEYUP;
                ins.push_back(k[0]);
                ins.push_back(k[1]);
                continue;
            }
            INPUT k[2]{};
            k[0].type = k[1].type = INPUT_KEYBOARD;
            k[0].ki.wScan = k[1].ki.wScan = ch;
            k[0].ki.dwFlags = KEYEVENTF_UNICODE;
            k[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
            ins.push_back(k[0]);
            ins.push_back(k[1]);
        }
        if (!ins.empty()) SendInput((UINT)ins.size(), ins.data(), sizeof(INPUT));
        break;
    }
    }
    // A call that takes this long is waiting for somebody else's low-level keyboard/mouse hook. Say so (1-5 s
    // pointer lags are exactly this) and, from now on, keep pointer moves out of the hook chain.
    uint64_t us = NowUs() - t0;
    if (us > 100000) {
        static std::atomic<uint64_t> lastLogUs{0};
        uint64_t now = NowUs();
        if (now - lastLogUs > 2000000) {
            lastLogUs = now;
            FWARN("input: injecting message type %u took %.0f ms -- a mouse/keyboard hook on this PC was slow to answer%s", type,
                  us / 1000.0, UseCursorPos() ? " (pointer moves already bypass the hooks)" : "");
        }
    }
    if (us > 150000) lastSlowUs_ = NowUs();
}

void InputInjector::ReleaseNow(uint32_t conn, bool everyone) {
    std::vector<std::pair<uint32_t, uint32_t>> keys;
    std::vector<std::pair<uint32_t, int>> buttons;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& k : keys_)
            if (everyone || k.first == conn) keys.push_back(k);
        for (auto& b : buttons_)
            if (everyone || b.first == conn) buttons.push_back(b);
    }
    std::lock_guard<std::mutex> ilk(injectMu_);
    for (auto& [c, id] : keys) Key(c, (uint16_t)(id & 0xffff), (id & 0x10000) != 0, false);
    for (auto& [c, b] : buttons) Button(c, b, false);
}

void InputInjector::ReleaseEverything() { ReleaseNow(0, true); }

void InputInjector::ReleaseAll(uint32_t conn) {
    if (secure_) secure_->ReleaseConn(conn);  // harmless if it was never holding anything for this connection
    if (queued_) {  // the queue thread owns injection here: don't make the caller wait behind a stalled call
        uint8_t msg[2];
        Put16(msg, kMsgReleaseAll);
        Enqueue(conn, msg, 2);
        return;
    }
    ReleaseNow(conn, false);
}

}  // namespace flux
