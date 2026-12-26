// Secure-desktop input: a small LocalSystem service ("RRCSecureInput") plus a helper it spawns into the console
// session, so a connected client's mouse/keyboard can reach the UAC elevation prompt. Both sides of the protocol
// (SecureInputClient here, the helper's pipe loop below) live in this one file; the wire format between them is
// private to this file -- only the already-authenticated CONTROL message bytes cross it.
#include "secureinput.h"
#include "securedesk.h"
#include "../core/bytes.h"
#include "../core/platform.h"
#include "../core/protocol.h"
#include "../win/winutil.h"
#include <algorithm>
#include <dwmapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <set>
#include <userenv.h>
#include <vector>
#include <wtsapi32.h>

namespace flux {

namespace {
constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\RRCSecureInput";
constexpr wchar_t kServiceName[] = L"RRCSecureInput";
constexpr wchar_t kSasEvent[] = L"Global\\RRCSecureInputSAS";  // helper -> service: "press Ctrl+Alt+Del now"
// A regular process (even elevated) can't OpenInputDesktop the secure desktop while it's up -- only LocalSystem
// can. So the SYSTEM helper below is the one that detects it, and publishes the result here for the host process
// (SecureInputClient::Active) to read, rather than the host trying to probe it directly.
constexpr wchar_t kActiveEventName[] = L"Global\\RRCSecureInputActive";

bool TokenIntegrityRid(HANDLE tok, DWORD* rid) {
    DWORD need = 0;
    GetTokenInformation(tok, TokenIntegrityLevel, nullptr, 0, &need);
    if (!need) return false;
    std::vector<uint8_t> buf(need);
    if (!GetTokenInformation(tok, TokenIntegrityLevel, buf.data(), need, &need)) return false;
    PSID sid = ((TOKEN_MANDATORY_LABEL*)buf.data())->Label.Sid;
    *rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1);
    return true;
}

DWORD OwnIntegrityRid() {
    static DWORD rid = [] {
        DWORD r = SECURITY_MANDATORY_MEDIUM_RID;
        HANDLE tok;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            TokenIntegrityRid(tok, &r);
            CloseHandle(tok);
        }
        return r;
    }();
    return rid;
}

// A UAC elevation prompt (hosted by consent.exe, which runs at System integrity) blocks our SendInput via UIPI
// even when Windows *isn't* switching to the secure desktop for it (that switch is a separate, policy-controlled
// setting) -- so the secure-desktop check above can miss it entirely. Catch that case too: if whatever currently
// has the foreground belongs to a higher-integrity process than us, route to the SYSTEM helper regardless.
// Confirmed on a real UAC prompt: OpenProcess on consent.exe itself FAILS for us (it's protected), so "we have a
// real foreground window but can't query it" is treated as elevated too, not as "couldn't tell, assume no" --
// an ordinary desktop window is always queryable with PROCESS_QUERY_LIMITED_INFORMATION; one that refuses that is
// exactly the case this exists for.
// Out params are for diagnostics only (what we saw, and why) -- callers that don't care pass null.
bool ForegroundIsHigherIntegrity(std::wstring* exeOut = nullptr, DWORD* ridOut = nullptr, const wchar_t** whyNotOut = nullptr) {
    auto fail = [&](const wchar_t* why) { if (whyNotOut) *whyNotOut = why; return false; };
    auto assumeElevated = [&](const wchar_t* why) { if (whyNotOut) *whyNotOut = why; return true; };
    HWND fg = GetForegroundWindow();
    if (!fg) return fail(L"no foreground window");
    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    if (!pid) return assumeElevated(L"foreground window's pid is unqueryable");
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) return assumeElevated(L"OpenProcess failed (protected/elevated process)");
    if (exeOut) {
        wchar_t path[MAX_PATH]{};
        DWORD n = MAX_PATH;
        if (QueryFullProcessImageNameW(proc, 0, path, &n)) *exeOut = path;
    }
    bool higher = false;
    HANDLE tok = nullptr;
    if (OpenProcessToken(proc, TOKEN_QUERY, &tok)) {
        DWORD rid = 0;
        if (TokenIntegrityRid(tok, &rid)) {
            if (ridOut) *ridOut = rid;
            higher = rid > OwnIntegrityRid();
            if (!higher) fail(L"not higher integrity than us");
        } else {
            higher = true;
            assumeElevated(L"GetTokenInformation failed");
        }
        CloseHandle(tok);
    } else {
        higher = true;
        assumeElevated(L"OpenProcessToken failed (protected/elevated process)");
    }
    CloseHandle(proc);
    return higher;
}

// With "dim the desktop" off the UAC prompt is an ordinary window on the user's desktop that does NOT always take the
// foreground, so the foreground check above never sees it -- yet its SYSTEM-integrity process still blocks our
// SendInput. Find it by what it is: a visible, uncloaked top-level window of the UAC consent UI.
// desc lists every visible top-level window whose process we cannot open (UAC candidates), for the log.
bool UacPromptWindowPresent(std::wstring* desc) {
    struct Ctx { bool found = false; std::wstring desc; } ctx;
    EnumWindows(
        [](HWND w, LPARAM lp) -> BOOL {
            auto* c = (Ctx*)lp;
            if (!IsWindowVisible(w)) return TRUE;
            BOOL cloaked = FALSE;
            DwmGetWindowAttribute(w, DWMWA_CLOAKED, &cloaked, sizeof cloaked);
            if (cloaked) return TRUE;
            wchar_t cls[128]{}, title[128]{};
            GetClassNameW(w, cls, 128);
            GetWindowTextW(w, title, 128);
            DWORD pid = 0;
            GetWindowThreadProcessId(w, &pid);
            bool uacClass = !wcscmp(cls, L"Credential Dialog Xaml Host") || !wcscmp(cls, L"$$$Secure UAP Dummy Window Class For Interactive Input Desktop");
            bool uacTitle = wcsstr(title, L"使用者帳戶控制") || wcsstr(title, L"User Account Control");
            HANDLE p = pid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : nullptr;
            if (p) CloseHandle(p);
            else if (pid) {
                RECT r{};
                GetWindowRect(w, &r);
                if (r.right - r.left > 50 && r.bottom - r.top > 50) {
                    c->desc += L"[" + std::wstring(cls) + L"|" + title + L"] ";
                    // A dialog box (e.g. an "Application Error" from a SYSTEM-owned process) that we cannot open is just
                    // as unreachable for SendInput as the UAC prompt: the user must be able to click it from the client.
                    if (!wcscmp(cls, L"#32770")) c->found = true;
                }
            }
            if (uacClass || uacTitle) c->found = true;
            return TRUE;
        },
        (LPARAM)&ctx);
    if (desc) *desc = ctx.desc;
    return ctx.found;
}
}  // namespace

// ==================================================================== SecureInputClient (host process side)

SecureInputClient::~SecureInputClient() {
    stop_ = true;
    if (pollThread_.joinable()) pollThread_.join();
    if (pipe_ != INVALID_HANDLE_VALUE) CloseHandle(pipe_);
}

bool SecureInputClient::Active() {
    if (!pollStarted_.exchange(true)) {
        pollThread_ = std::thread([this] {
            bool loggedMissingEvent = false;
            bool last = false;
            std::wstring lastExe, lastProtected;
            while (!stop_) {
                bool secure = false;
                if (HANDLE ev = OpenEventW(SYNCHRONIZE, FALSE, kActiveEventName)) {
                    secure = WaitForSingleObject(ev, 0) == WAIT_OBJECT_0;
                    CloseHandle(ev);
                    loggedMissingEvent = false;
                } else if (!loggedMissingEvent) {
                    loggedMissingEvent = true;
                    FWARN("secure-input: can't see the helper's desktop-state event (%lu) -- is the RRCSecureInput service running?",
                          GetLastError());
                }
                std::wstring exe;
                DWORD rid = 0;
                const wchar_t* whyNot = L"?";
                bool foregroundHigher = ForegroundIsHigherIntegrity(&exe, &rid, &whyNot);
                // Diagnostics: show what's actually in the foreground, its integrity RID, and ours, every time the
                // foreground window changes -- not just when it flips us into "secure" mode.
                if (exe != lastExe) {
                    lastExe = exe;
                    FLOG("secure-input: foreground is now '%ls' (rid %lu vs ours %lu, %ls -> %s)", exe.c_str(), rid, OwnIntegrityRid(),
                         whyNot, foregroundHigher ? "routing" : "local");
                }
                std::wstring protectedWins;
                bool promptWindow = UacPromptWindowPresent(&protectedWins);
                if (protectedWins != lastProtected) {
                    lastProtected = protectedWins;
                    FLOG("secure-input: visible windows we cannot open: %ls-> %s", protectedWins.empty() ? L"(none) " : protectedWins.c_str(),
                         promptWindow ? "UAC prompt" : "not UAC");
                }
                desktopSecure_ = secure;  // just the helper's event: the input desktop is not the user's
                secure = secure || foregroundHigher || promptWindow;
                if (secure != last) {
                    last = secure;
                    FLOG("secure-input: %s", !secure ? "back to local input" : promptWindow ? "routing to the helper (UAC prompt window)" : foregroundHigher ? "routing to the helper (higher-integrity foreground window)" : "routing to the helper (secure desktop)");
                }
                active_ = secure;
                std::this_thread::sleep_for(std::chrono::milliseconds(150));
            }
        });
    }
    return active_;
}

static bool OwnedByAdminOrSystem(HANDLE h) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS) return false;
    bool ok = owner && (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
    LocalFree(sd);
    return ok;
}

void SecureInputClient::Connect() {
    uint64_t now = NowUs();
    if (now - lastConnectAttemptUs_ < 1000000) return;  // the helper/service may not be installed: don't spin
    lastConnectAttemptUs_ = now;
    // Identification only: whoever serves the pipe must not be able to act with this (elevated) process's rights.
    HANDLE p = CreateFileW(kPipeName, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (p != INVALID_HANDLE_VALUE) {
        if (!OwnedByAdminOrSystem(p)) {  // a program without admin rights took the name first: it would see the keystrokes
            FWARN("secure-input: the pipe was not made by the helper -- not using it");
            CloseHandle(p);
            return;
        }
        pipe_ = p;
        FLOG("secure-input: connected to the helper's pipe");
    } else {
        FWARN("secure-input: CreateFile on the helper's pipe failed (%lu)", GetLastError());
    }
}

bool SecureInputClient::Send(const uint8_t* frame, size_t n) {
    std::lock_guard<std::mutex> lk(pipeMu_);
    if (pipe_ == INVALID_HANDLE_VALUE) Connect();
    if (pipe_ == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    if (!WriteFile(pipe_, frame, (DWORD)n, &written, nullptr)) {
        FWARN("secure-input: WriteFile to the helper's pipe failed (%lu)", GetLastError());
        CloseHandle(pipe_);
        pipe_ = INVALID_HANDLE_VALUE;
        return false;
    }
    return true;
}

bool SecureInputClient::Forward(uint32_t connId, const uint8_t* msg, size_t n) {
    if (n > 500) return false;  // nothing the CONTROL stream sends us is this big
    uint8_t buf[560];
    Put32(buf, connId);
    if (haveTarget_) {
        buf[4] = 3;  // cmd 3 = inject, with the display rectangle in front (stateless: survives a helper restart)
        Put32(buf + 5, (uint32_t)tl_.load());
        Put32(buf + 9, (uint32_t)tt_.load());
        Put32(buf + 13, (uint32_t)tr_.load());
        Put32(buf + 17, (uint32_t)tb_.load());
        memcpy(buf + 21, msg, n);
        return Send(buf, 21 + n);
    }
    buf[4] = 0;  // cmd 0 = inject
    memcpy(buf + 5, msg, n);
    return Send(buf, 5 + n);
}

bool SecureInputClient::RequestSas(uint32_t connId) {
    uint8_t buf[5];
    Put32(buf, connId);
    buf[4] = 4;  // cmd 4 = Ctrl+Alt+Del
    return Send(buf, 5);
}

bool SecureInputClient::ReleaseConn(uint32_t connId) {
    uint8_t buf[5];
    Put32(buf, connId);
    buf[4] = 1;  // cmd 1 = release everything this connection holds
    return Send(buf, 5);
}

// ==================================================================== helper (SYSTEM, in the console session)

namespace {

struct HeldState {
    std::set<std::pair<uint32_t, uint32_t>> keys;  // (conn, scan|ext)
    std::set<std::pair<uint32_t, int>> buttons;    // (conn, button)
};

bool SwitchToInputDesktop() {
    // The desktop a thread is on cannot be closed: keep its handle and close the one before it instead. (Closing the
    // new one right away failed silently and leaked a handle for every single input message.)
    static HDESK current = nullptr;  // only the helper's pipe thread injects
    HDESK d = OpenInputDesktop(0, FALSE, GENERIC_ALL);
    if (!d) return false;
    if (!SetThreadDesktop(d)) {
        CloseDesktop(d);
        return false;
    }
    if (current) CloseDesktop(current);
    current = d;
    return true;
}

void InjectKey(uint32_t conn, uint16_t scan, bool ext, bool down, HeldState& hs) {
    if (scan == 0x2A || scan == 0x36 || scan == 0x45) ext = false;  // see InputInjector::Key
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wScan = scan;
    in.ki.dwFlags = KEYEVENTF_SCANCODE | (ext ? KEYEVENTF_EXTENDEDKEY : 0) | (down ? 0 : KEYEVENTF_KEYUP);
    SendInput(1, &in, sizeof in);
    auto id = std::make_pair(conn, (uint32_t)scan | (ext ? 0x10000u : 0));
    if (down) hs.keys.insert(id);
    else hs.keys.erase(id);
}

void InjectButton(uint32_t conn, int b, bool down, HeldState& hs) {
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
    if (down) hs.buttons.insert({conn, b});
    else hs.buttons.erase({conn, b});
}

void ReleaseHeld(const std::vector<std::pair<uint32_t, uint32_t>>& keys, const std::vector<std::pair<uint32_t, int>>& buttons,
                  HeldState& hs) {
    if (keys.empty() && buttons.empty()) return;
    if (!SwitchToInputDesktop()) return;
    for (auto& k : keys) InjectKey(k.first, (uint16_t)(k.second & 0xffff), (k.second & 0x10000) != 0, false, hs);
    for (auto& b : buttons) InjectButton(b.first, b.second, false, hs);
}

void ReleaseConnLocal(uint32_t conn, HeldState& hs) {
    std::vector<std::pair<uint32_t, uint32_t>> keys;
    std::vector<std::pair<uint32_t, int>> buttons;
    for (auto& k : hs.keys) if (k.first == conn) keys.push_back(k);
    for (auto& b : hs.buttons) if (b.first == conn) buttons.push_back(b);
    ReleaseHeld(keys, buttons, hs);
}

void ReleaseEverythingLocal(HeldState& hs) {
    std::vector<std::pair<uint32_t, uint32_t>> keys(hs.keys.begin(), hs.keys.end());
    std::vector<std::pair<uint32_t, int>> buttons(hs.buttons.begin(), hs.buttons.end());
    ReleaseHeld(keys, buttons, hs);
}

// Mirrors InputInjector::ExecuteLocked, but always targets the current input desktop (whatever OpenInputDesktop
// says, secure or not) instead of a capture-region RECT -- the secure desktop has no "stream region" of its own.
void InjectRaw(uint32_t conn, const uint8_t* m, size_t n, HeldState& hs, const RECT* target = nullptr) {
    if (n < 2) return;
    if (!SwitchToInputDesktop()) {
        static uint64_t lastWarnUs = 0;
        uint64_t now = NowUs();
        if (now - lastWarnUs > 2000000) {  // this would otherwise log once per input message
            lastWarnUs = now;
            FWARN("secinput: SwitchToInputDesktop failed (%lu) -- can't reach whatever desktop is up right now", GetLastError());
        }
        return;
    }
    Reader r(m + 2, n - 2);
    uint16_t type = Get16(m);
    switch (type) {
    case proto::MSG_KEY: {
        uint16_t scan = r.U16();
        uint8_t f = r.U8();
        if (r.ok()) InjectKey(conn, scan, f & 2, f & 1, hs);
        break;
    }
    case proto::MSG_MOUSE_BTN: {
        uint8_t b = r.U8(), d = r.U8();
        if (r.ok()) InjectButton(conn, b, d != 0, hs);
        break;
    }
    case proto::MSG_MOUSE_ABS: {
        uint16_t x = r.U16(), y = r.U16();
        if (!r.ok()) break;
        int vx = GetSystemMetrics(SM_XVIRTUALSCREEN), vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN), vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        // 0..65535 is a fraction of the display being streamed (the host sends that display's rectangle along), not of
        // the whole virtual desktop -- on a multi-monitor PC the two differ and the pointer would land elsewhere.
        int px, py;
        if (target && target->right - target->left > 1 && target->bottom - target->top > 1) {
            px = target->left + (int)((int64_t)x * (target->right - target->left - 1) / 65535);
            py = target->top + (int)((int64_t)y * (target->bottom - target->top - 1) / 65535);
        } else {
            px = vx + (int)((int64_t)x * (vw - 1) / 65535);
            py = vy + (int)((int64_t)y * (vh - 1) / 65535);
        }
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
        if (v) { in[c].type = INPUT_MOUSE; in[c].mi.dwFlags = MOUSEEVENTF_WHEEL; in[c++].mi.mouseData = (DWORD)(int)v; }
        if (hz) { in[c].type = INPUT_MOUSE; in[c].mi.dwFlags = MOUSEEVENTF_HWHEEL; in[c++].mi.mouseData = (DWORD)(int)hz; }
        if (c) SendInput(c, in, sizeof(INPUT));
        break;
    }
    default: break;
    }
}

}  // namespace

// Running as SYSTEM in the console session, this CAN see the secure desktop (unlike the host process), so it owns
// detecting it and publishes the result via a named event the host process reads (SecureInputClient::Active).
void RunDesktopStatePublisher() {
    PSECURITY_DESCRIPTOR sd = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr);
    SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};
    HANDLE ev = CreateEventW(&sa, TRUE, FALSE, kActiveEventName);
    if (sd) LocalFree(sd);
    if (!ev) {
        FWARN("secinput: CreateEvent(%ls) failed (%lu) -- secure-desktop detection disabled", kActiveEventName, GetLastError());
        return;
    }
    FLOG("secinput: publishing desktop state as %ls", kActiveEventName);
    bool last = false;
    for (;;) {
        bool secure = false;
        wchar_t name[64]{};
        if (HDESK d = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS)) {
            DWORD need = 0;
            if (GetUserObjectInformationW(d, UOI_NAME, name, sizeof name, &need)) secure = _wcsicmp(name, L"Default") != 0;
            CloseDesktop(d);
        } else {
            static uint64_t lastWarnUs = 0;
            uint64_t now = NowUs();
            if (now - lastWarnUs > 5000000) {
                lastWarnUs = now;
                FWARN("secinput: OpenInputDesktop failed (%lu)", GetLastError());
            }
        }
        if (secure != last) {
            last = secure;
            FLOG("secinput: input desktop is now '%ls' -> %s", name, secure ? "secure" : "normal");
        }
        if (secure) SetEvent(ev); else ResetEvent(ev);
        Sleep(150);
    }
}

int RunSecureInputHelperMain() {
    win::InitLogging("secinput", false);
    FLOG("RRC secure-input helper starting (pid %lu, session %lu)", GetCurrentProcessId(), WTSGetActiveConsoleSessionId());
    std::thread(RunDesktopStatePublisher).detach();
    std::thread(RunSecureFrameCapture).detach();  // pictures of the secure desktop for the host (securedesk.h)
    // Only SYSTEM (the service that spawned us) or a local administrator (the host process, which already runs
    // elevated) may open this pipe -- nothing else on the PC can ask us to inject input.
    PSECURITY_DESCRIPTOR sd = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr);
    SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};
    HeldState hs;
    // One pipe for the helper's whole life, and it must be the first of that name: nobody can put their own in between.
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (;;) {
        if (pipe == INVALID_HANDLE_VALUE) {
            pipe = CreateNamedPipeW(kPipeName, PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 0, 4096, 0, &sa);
            if (pipe == INVALID_HANDLE_VALUE) {
                FWARN("secinput: CreateNamedPipe failed (%lu)", GetLastError());
                Sleep(2000);
                continue;
            }
        }
        BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            uint8_t buf[1024];
            for (;;) {
                DWORD got = 0;
                if (!ReadFile(pipe, buf, sizeof buf, &got, nullptr) || got < 5) break;
                uint32_t conn = Get32(buf);
                uint8_t cmd = buf[4];
                if (cmd == 0) {
                    InjectRaw(conn, buf + 5, got - 5, hs);
                } else if (cmd == 3 && got >= 5 + 16 + 2) {  // inject, with the rectangle of the display being streamed
                    RECT t{(LONG)Get32(buf + 5), (LONG)Get32(buf + 9), (LONG)Get32(buf + 13), (LONG)Get32(buf + 17)};
                    InjectRaw(conn, buf + 21, got - 21, hs, &t);
                } else if (cmd == 1) {
                    ReleaseConnLocal(conn, hs);
                } else if (cmd == 4) {
                    // SendSAS only works from a service process: wake the service that spawned us.
                    HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, kSasEvent);
                    if (ev) {
                        SetEvent(ev);
                        CloseHandle(ev);
                        FLOG("secinput: Ctrl+Alt+Del requested by connection %u", conn);
                    } else {
                        FWARN("secinput: Ctrl+Alt+Del: the service's event is missing (%lu) -- old service build?", GetLastError());
                    }
                }
            }
            // The host process vanished (closed, crashed, updated itself) -- never leave a key or button stuck
            // down on someone's secure desktop because the connection that was holding it went away.
            ReleaseEverythingLocal(hs);
        } else {
            Sleep(100);  // never spin on a pipe that cannot be connected
        }
        DisconnectNamedPipe(pipe);
    }
}

// ==================================================================== service (LocalSystem, session 0)

namespace {

void EnablePrivilege(const wchar_t* name) {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid);
    AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, nullptr, nullptr);
    CloseHandle(tok);
}

// The "psexec -s -i" trick: our own token is already LocalSystem (session 0); duplicate it, retarget it at the
// session on the console, and start the helper with it. That process ends up SYSTEM, but living in that
// session's window station -- which is what lets it reach that session's Winlogon secure desktop.
HANDLE SpawnHelperInSession(DWORD sessionId, const std::wstring& exePath) {
    HANDLE procToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &procToken)) {
        FWARN("secureinput: OpenProcessToken failed (%lu)", GetLastError());
        return nullptr;
    }
    HANDLE dupToken = nullptr;
    BOOL dup = DuplicateTokenEx(procToken, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &dupToken);
    CloseHandle(procToken);
    if (!dup) {
        FWARN("secureinput: DuplicateTokenEx failed (%lu)", GetLastError());
        return nullptr;
    }
    DWORD sid = sessionId;
    if (!SetTokenInformation(dupToken, TokenSessionId, &sid, sizeof sid)) {
        FWARN("secureinput: SetTokenInformation(session %lu) failed (%lu)", sessionId, GetLastError());
        CloseHandle(dupToken);
        return nullptr;
    }
    LPVOID env = nullptr;
    CreateEnvironmentBlock(&env, dupToken, FALSE);
    STARTUPINFOW si{sizeof si};
    si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exePath + L"\" --secure-input-helper";
    BOOL ok = CreateProcessAsUserW(dupToken, nullptr, cmd.data(), nullptr, nullptr, FALSE,
                                    CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, env, nullptr, &si, &pi);
    if (env) DestroyEnvironmentBlock(env);
    CloseHandle(dupToken);
    if (!ok) {
        FWARN("secureinput: CreateProcessAsUser into session %lu failed (%lu)", sessionId, GetLastError());
        return nullptr;
    }
    CloseHandle(pi.hThread);
    FLOG("secureinput: helper started in session %lu (pid %lu)", sessionId, pi.dwProcessId);
    return pi.hProcess;
}

SERVICE_STATUS gStatus{};
SERVICE_STATUS_HANDLE gStatusHandle = nullptr;
HANDLE gStopEvent = nullptr;

// SendSAS is refused unless the SoftwareSASGeneration policy lets services generate it (absent = nobody may).
// Allow services (keeping an existing "Ease of Access apps" grant), the same thing other remote-desktop tools set.
void AllowServiceSas() {
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", 0, nullptr, 0,
                        KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return;
    DWORD v = 0, size = sizeof v;
    if (RegQueryValueExW(k, L"SoftwareSASGeneration", nullptr, nullptr, (BYTE*)&v, &size) != ERROR_SUCCESS) v = 0;
    if (!(v & 1)) {
        DWORD nv = v | 1;
        RegSetValueExW(k, L"SoftwareSASGeneration", 0, REG_DWORD, (const BYTE*)&nv, sizeof nv);
        FLOG("secsvc: SoftwareSASGeneration %lu -> %lu (services may send Ctrl+Alt+Del)", v, nv);
    }
    RegCloseKey(k);
}

void SendCtrlAltDel() {
    AllowServiceSas();
    using SendSasFn = VOID(WINAPI*)(BOOL);
    static HMODULE sas = LoadLibraryExW(L"sas.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    auto fn = sas ? (SendSasFn)GetProcAddress(sas, "SendSAS") : nullptr;
    if (!fn) {
        FWARN("secsvc: sas.dll / SendSAS unavailable (%lu)", GetLastError());
        return;
    }
    fn(FALSE);  // FALSE: we are a service
    FLOG("secsvc: Ctrl+Alt+Del sent");
}

void WINAPI ServiceCtrlHandler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        gStatus.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(gStatusHandle, &gStatus);
        if (gStopEvent) SetEvent(gStopEvent);
    }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    gStatusHandle = RegisterServiceCtrlHandlerW(kServiceName, ServiceCtrlHandler);
    if (!gStatusHandle) return;
    gStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    gStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    gStatus.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(gStatusHandle, &gStatus);
    gStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    win::InitLogging("secsvc", false);
    FLOG("RRC secure-input service starting");
    EnablePrivilege(SE_ASSIGNPRIMARYTOKEN_NAME);
    EnablePrivilege(SE_INCREASE_QUOTA_NAME);

    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring exePath = exe;

    // Only SYSTEM (our helper) may signal it.
    PSECURITY_DESCRIPTOR sasSd = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;SY)", SDDL_REVISION_1, &sasSd, nullptr);
    SECURITY_ATTRIBUTES sasSa{sizeof sasSa, sasSd, FALSE};
    HANDLE sasEvent = CreateEventW(&sasSa, FALSE, FALSE, kSasEvent);
    DWORD curSession = 0xFFFFFFFF;
    HANDLE helperProc = nullptr;
    for (;;) {
        DWORD active = WTSGetActiveConsoleSessionId();
        bool helperDead = helperProc && WaitForSingleObject(helperProc, 0) == WAIT_OBJECT_0;
        if (active != 0xFFFFFFFF && (active != curSession || helperDead)) {
            if (helperProc) { TerminateProcess(helperProc, 0); CloseHandle(helperProc); helperProc = nullptr; }
            helperProc = SpawnHelperInSession(active, exePath);
            curSession = active;
        }
        HANDLE waits[2] = {gStopEvent, sasEvent};
        DWORD w = WaitForMultipleObjects(sasEvent ? 2 : 1, waits, FALSE, 2000);
        if (w == WAIT_OBJECT_0) break;
        if (w == WAIT_OBJECT_0 + 1) SendCtrlAltDel();
    }
    if (sasEvent) CloseHandle(sasEvent);
    if (sasSd) LocalFree(sasSd);
    if (helperProc) { TerminateProcess(helperProc, 0); CloseHandle(helperProc); }
    FLOG("secure-input service stopping");
    win::FlushLogs();
    gStatus.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(gStatusHandle, &gStatus);
}

}  // namespace

int RunSecureInputServiceMain() {
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(kServiceName), ServiceMain}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) {
        FWARN("secureinput: StartServiceCtrlDispatcher failed (%lu) -- not launched by the SCM?", GetLastError());
        return 1;
    }
    return 0;
}

bool InstallSecureInputService(const std::wstring& exePath) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        FWARN("secureinput: OpenSCManager failed (%lu) -- need admin rights", GetLastError());
        return false;
    }
    std::wstring cmd = L"\"" + exePath + L"\" --secure-input-svc";
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    bool ok;
    bool existed = svc != nullptr;
    if (svc) {
        ok = ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_NO_CHANGE, cmd.c_str(), nullptr, nullptr,
                                   nullptr, nullptr, nullptr, nullptr) != 0;
    } else {
        svc = CreateServiceW(scm, kServiceName, L"RRC Secure Input (UAC)", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                              SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, cmd.c_str(), nullptr, nullptr, nullptr, nullptr /* LocalSystem */,
                              nullptr);
        ok = svc != nullptr;
    }
    if (ok) {
        // This is only called once per host-process start (on the off->on edge), which is also exactly when an
        // --update may have just dropped a new RRC.exe on disk -- restart any already-running instance of the
        // service so it reloads that binary instead of carrying on with whatever was in memory from before.
        SERVICE_STATUS st{};
        QueryServiceStatus(svc, &st);
        if (existed && (st.dwCurrentState == SERVICE_RUNNING || st.dwCurrentState == SERVICE_START_PENDING)) {
            ControlService(svc, SERVICE_CONTROL_STOP, &st);
            for (int i = 0; i < 30; i++) {
                if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break;
                Sleep(100);
            }
        }
        if (st.dwCurrentState != SERVICE_RUNNING && st.dwCurrentState != SERVICE_START_PENDING) {
            if (!StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
                FWARN("secureinput: StartService failed (%lu)", GetLastError());
        }
    } else {
        FWARN("secureinput: service install failed (%lu)", GetLastError());
    }
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

void UninstallSecureInputService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | DELETE);
    if (svc) {
        SERVICE_STATUS st{};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 30; i++) {
            if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(100);
        }
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

}  // namespace flux
