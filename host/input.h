#pragma once
#include "../core/platform.h"
#include <windows.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

namespace flux {

class SecureInputClient;  // secureinput.h; forward-declared so input.h doesn't need to drag in <wtsapi32.h> etc.

// Replays client keyboard/mouse with SendInput. Remembers what is held so a client that vanishes
// mid-keypress never leaves a key stuck on the host.
class InputInjector {
public:
    void SetTarget(RECT r);
    // CONTROL stream message. Normally injected right here, in order -- the original behaviour games are played
    // with. Only if this PC makes SendInput slow (anti-cheat / network-accelerator mouse hooks) does it
    // switch to a queue on its own thread that catches up instead of lagging by seconds; back after 60 s fast.
    void Handle(uint32_t connId, const uint8_t* msg, size_t n);
    void ReleaseAll(uint32_t connId);
    void ReleaseEverything();  // every key/button any client holds (the secure desktop took over the input)
    void SetDebug(bool on) { debugInput_ = on; }  // log every injected key code (codes only, never text)
    // A program known to hook the mouse is running (anti-cheat, network accelerator): use the queued path from the
    // start instead of waiting to measure slow SendInput calls.
    void SetForceQueued(bool on, const char* why) {
        if (on && !forced_) FLOG("input: %s is running -- queued input on", why);
        forced_ = on;
        if (on) queued_ = true;
    }
    // Pointer (absolute) moves on a PC with mouse hooks go through SetCursorPos instead of SendInput: low-level mouse
    // hooks (network accelerators...) see every SendInput move and can hold each one for seconds when their process is starved of
    // CPU; SetCursorPos is not an input event, so it never waits for them. host.ini abs_cursorpos=0 turns this off.
    void SetAbsViaCursorPos(bool allow) { absCursorAllowed_ = allow; }
    // When set, every message is first offered to the secure desktop helper (UAC prompts, Ctrl+Alt+Del): if that
    // desktop is active and the helper is reachable, it injects there instead and SendInput here is skipped.
    void SetSecureInputClient(SecureInputClient* c) { secure_ = c; }

    // Queued (slow-PC) mode is on: the client is told to send mouse moves at most 250 times a second.
    bool Queued() const { return queued_; }
    void NeverQueue() { neverQueue_ = true; }  // the secure-desktop helper injects on a thread attached to that desktop

private:
    void Run();
    void Enqueue(uint32_t connId, const uint8_t* msg, size_t n);
    // Executing = actually calling SendInput & co. injectMu_ keeps the queue thread and the direct path in order; it
    // is held across the (possibly stalled) calls, bookkeeping state is under mu_ only briefly.
    void Execute(uint32_t connId, const uint8_t* msg, size_t n);
    bool TryExecute(uint32_t connId, const uint8_t* msg, size_t n);  // false = someone else is injecting
    void ExecuteLocked(uint32_t connId, const uint8_t* msg, size_t n);
    void ReleaseNow(uint32_t connId, bool everyone);
    bool UseCursorPos() const;
    struct Item {
        uint32_t conn;
        std::vector<uint8_t> msg;
        uint64_t queuedUs;
    };
    std::mutex qmu_;
    std::condition_variable qcv_;
    bool executing_ = false;  // the queue thread is replaying a batch (guarded by qmu_)
    std::deque<Item> queue_;
    bool threadStarted_ = false;  // the single queue thread (guarded by qmu_)
    std::atomic<bool> queued_{false}, forced_{false}, neverQueue_{false}, absCursorAllowed_{true};
    std::atomic<uint64_t> lastSlowUs_{0};  // when a SendInput last took > 150 ms
    double costEwmaUs_ = 0, busyFrac_ = 0;
    uint64_t busyWindowUs_ = 0, busyUs_ = 0;
    uint64_t fastSinceUs_ = 0;
    void NoteCost(uint16_t type, uint64_t us);
    void Key(uint32_t conn, uint16_t scan, bool ext, bool down);
    void Button(uint32_t conn, int b, bool down);
    std::mutex injectMu_;
    std::mutex mu_;  // target_, keys_, buttons_ -- never held across SendInput
    RECT target_{0, 0, 1920, 1080};
    bool debugInput_ = false;
    std::set<std::pair<uint32_t, uint32_t>> keys_;  // (conn, scan|ext)
    std::set<std::pair<uint32_t, int>> buttons_;
    SecureInputClient* secure_ = nullptr;
};

}  // namespace flux
