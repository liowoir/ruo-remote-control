// Flux host: shares this PC's screen with paired clients, replays their input, syncs clipboard/files.
#include "../core/host.h"
#include "../win/winutil.h"
#include "../win/sysmon.h"
#include "../win/googleauth.h"
#include "../win/trustsync.h"
#include "../win/ghupdate.h"
#include "../core/sysstats.h"
#include "capture.h"
#include "audio_capture.h"
#include <opus.h>
#include "input.h"
#include "secureinput.h"
#include "securedesk.h"
#include "gamepad.h"
#include "nvenc.h"
#include "host_clipboard.h"
#include "webgate.h"
#include "../app/app.h"
#include <algorithm>
#include <cwctype>
#include <set>
#include <tlhelp32.h>
#include <deque>
#include <timeapi.h>
#include <shellapi.h>

using namespace flux;

static std::atomic<bool> g_running{true};
static HostEndpoint g_host;
static InputInjector g_input;
static SecureInputClient g_secureInput;
static GamepadHub g_pads;
static std::unique_ptr<HostClipboard> g_clip;
static WebGate g_web;
static std::string g_webUrl;  // https address of this PC's web page over the tailnet ("" until Tailscale serves it)
static std::mutex g_webUrlMu;
static std::atomic<uint32_t> g_udpKbps{0}, g_webKbps{0};
static std::atomic<bool> g_secureOn{false};  // secure-desktop input + pictures are set up (owned PC, helper service installed)

// ---------------------------------------------------------------- config / trust store

struct Settings {
    HostConfig cfg;
    bool clipSend = true, clipRecv = true;  // host clipboard -> clients, clients -> host clipboard
    bool allowUpdate = true;                // paired / LAN clients may push a new Flux.exe
    std::wstring dir, iniPath, trustPath;
};
static Settings g_set;
static std::mutex g_trustMu;
static win::Ini g_trusted;  // hex public key -> device name

static std::string RandomDigits(int n) {
    std::string s;
    for (int i = 0; i < n; i++) s += char('0' + (i == 0 ? 1 + RandomU32() % 9 : RandomU32() % 10));
    return s;
}

static std::string RandomPassword() {
    const char* a = "abcdefghjkmnpqrstuvwxyz23456789";
    std::string s;
    for (int i = 0; i < 10; i++) s += a[RandomU32() % 31];
    return s;
}

static void LoadSettings(int argc, wchar_t** argv) {
    g_set.dir = win::AppDataDir();
    g_set.cfg.version = kFluxVersion;
    g_set.iniPath = g_set.dir + L"\\host.ini";
    g_set.trustPath = g_set.dir + L"\\trusted-devices.ini";
    win::Ini ini = win::LoadIni(g_set.iniPath);
    auto arg = [&](const wchar_t* name) -> std::string {
        for (int i = 1; i + 1 < argc; i++)
            if (!wcscmp(argv[i], name)) return win::Utf8(argv[i + 1]);
        return {};
    };
    if (ini["id"].empty()) ini["id"] = RandomDigits(9);
    if (ini["name"].empty()) ini["name"] = win::ComputerName();
    uint8_t seed[32];
    if (!FromHex(ini["identity"], seed, 32)) {
        RandomBytes(seed, 32);
        ini["identity"] = Hex(seed, 32);
    }
    if (!arg(L"--password").empty()) ini["password"] = arg(L"--password");
    if (ini["password"].empty()) ini["password"] = RandomPassword();
    uint8_t salt[16];
    if (!FromHex(ini["salt"], salt, 16) || !arg(L"--password").empty()) {
        RandomBytes(salt, 16);  // new password -> new salt: old pairings stay, old password proofs die
        ini["salt"] = Hex(salt, 16);
    }
    if (!arg(L"--server").empty()) ini["server"] = arg(L"--server") == "none" ? "" : arg(L"--server");
    if (!arg(L"--bitrate").empty()) ini["start_mbps"] = arg(L"--bitrate");
    if (!arg(L"--max-bitrate").empty()) ini["max_mbps"] = arg(L"--max-bitrate");
    // v2 defaults: LAN links take far more than the old 80 Mbps cap; clients pick their own limit below this.
    if (ini["cfg_version"].empty()) {
        if (ini["start_mbps"].empty() || ini["start_mbps"] == "30") ini["start_mbps"] = "50";
        if (ini["max_mbps"].empty() || ini["max_mbps"] == "80") ini["max_mbps"] = "300";
        ini["cfg_version"] = "2";
    }
    // Off for new installs: with it on, every device on the same network gets in without a password. (PCs installed
    // before 0.9.56 have a stored "1" and keep it.)
    if (ini["lan_trust"].empty()) ini["lan_trust"] = "0";
    if (!arg(L"--lan-trust").empty()) ini["lan_trust"] = arg(L"--lan-trust");
    win::SaveIni(g_set.iniPath, ini);

    auto& c = g_set.cfg;
    c.hostId = ini["id"];
    c.name = ini["name"];
    c.identity = Identity::FromSeed(seed);
    c.password = ini["password"];
    memcpy(c.pwSalt, salt, 16);
    c.server = ini["server"];
    auto num = [](const std::string& s, int def, int lo, int hi) {  // a damaged host.ini must not stop the host
        int v = std::atoi(s.c_str());
        return v < lo || v > hi ? def : v;
    };
    c.port = (uint16_t)num(arg(L"--port"), proto::kHostPort, 1, 65535);
    c.startKbps = (uint32_t)num(ini["start_mbps"], 50, 1, 2000) * 1000;
    c.maxKbps = (uint32_t)num(ini["max_mbps"], 300, 1, 2000) * 1000;
    // Once an owner Google account is bound (host.ini owner_sub), strangers get in only by proving that account:
    // LAN trust and password logins are off.
    bool owned = !ini["owner_sub"].empty();
    c.lanTrust = ini["lan_trust"] == "1" && !owned;
    c.allowPassword = !owned;
    g_set.clipSend = ini["clip_send"] != "0";
    g_set.clipRecv = ini["clip_recv"] != "0";
    g_input.SetDebug(ini["debug_input"] == "1");
    g_input.SetAbsViaCursorPos(ini["abs_cursorpos"] != "0");  // pointer moves bypass mouse hooks on hooked PCs
    g_set.allowUpdate = ini["allow_remote_update"] != "0";
    g_trusted = win::LoadIni(g_set.trustPath);
}

// ---------------------------------------------------------------- streaming

struct ClientState {
    uint32_t id;
    ClientCaps caps;
    bool needsConfig = true;
};
static std::mutex g_cmu;
static std::atomic<int> g_stallLogMs{0};
static std::map<uint32_t, ClientState> g_clients;
static std::atomic<int> g_display{-1};
static std::atomic<bool> g_rebuild{false};
static std::atomic<uint32_t> g_targetKbps{0};
static std::mutex g_lossMu;
static std::deque<uint32_t> g_losses;  // first-lost frame ids reported by clients

// The encoder runs at the lowest target of the UDP clients and the browsers (0 = that kind is not connected).
static void RecomputeTargetKbps() {
    uint32_t a = g_udpKbps, b = g_webKbps;
    g_targetKbps = a && b ? std::min(a, b) : (a ? a : b);
}

// Rescue actions for a PC whose foreground program hangs (the client's paw menu -> 快速指令). Done by the host itself,
// not as keystrokes, so they work even when the frozen full-screen program swallows every key.
static std::string HostAction(uint32_t connId, uint8_t a) {
    if (a == proto::HA_TASK_MANAGER) {
        FLOG("client %u: open Task Manager", connId);
        SHELLEXECUTEINFOW se{sizeof se};
        se.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        std::wstring exe = win::SystemCommand(L"taskmgr.exe");
        exe = exe.substr(1, exe.size() - 2);  // without the quotes
        se.lpFile = exe.c_str();
        se.nShow = SW_SHOWNORMAL;
        if (!ShellExecuteExW(&se)) {
            FWARN("Task Manager: ShellExecuteEx failed (%lu)", GetLastError());
            return "工作管理員開不起來（錯誤 " + std::to_string(GetLastError()) + "）";
        }
        return "已在遠端開啟工作管理員";
    }
    if (a == proto::HA_KILL_FOREGROUND) {
        HWND fg = GetForegroundWindow();
        if (!fg) return "遠端目前沒有前景視窗";
        DWORD pid = 0;
        GetWindowThreadProcessId(fg, &pid);
        auto nameOf = [](DWORD p) {
            std::wstring n;
            if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p)) {
                wchar_t exe[MAX_PATH];
                DWORD len = MAX_PATH;
                if (QueryFullProcessImageNameW(h, 0, exe, &len)) {
                    n = exe;
                    n = n.substr(n.find_last_of(L'\\') + 1);
                }
                CloseHandle(h);
            }
            return n;
        };
        std::wstring name = nameOf(pid);
        // A hung window is shown through a "ghost" window owned by dwm.exe: find the real (hung) one behind it.
        if (_wcsicmp(name.c_str(), L"dwm.exe") == 0) {
            using GhostFn = HWND(WINAPI*)(HWND);
            auto f = (GhostFn)GetProcAddress(GetModuleHandleW(L"user32.dll"), "HungWindowFromGhostWindow");
            if (HWND real = f ? f(fg) : nullptr) {
                GetWindowThreadProcessId(real, &pid);
                name = nameOf(pid);
            }
        }
        static const wchar_t* kNever[] = {L"dwm.exe", L"csrss.exe", L"winlogon.exe", L"lsass.exe", L"services.exe",
                                          L"smss.exe", L"wininit.exe", L"explorer.exe", L"System"};
        for (auto n : kNever)
            if (_wcsicmp(name.c_str(), n) == 0 || name.empty())
                return "前景是系統程式（" + win::Utf8(name.empty() ? L"未知" : name) + "），不能強制關閉";
        if (pid == GetCurrentProcessId()) return "前景是 RRC 自己，不關閉";
        FLOG("client %u: force-close the foreground program %s (pid %lu)", connId, win::Utf8(name).c_str(), pid);
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        bool ok = h && TerminateProcess(h, 1);
        DWORD err = GetLastError();
        if (h) CloseHandle(h);
        if (!ok) {
            FWARN("force-close %s failed (%lu)", win::Utf8(name).c_str(), err);
            return "關不掉 " + win::Utf8(name) + "（錯誤 " + std::to_string(err) + "）";
        }
        return "已強制關閉 " + win::Utf8(name);
    }
    return "這台主機不認得這個指令（請更新 RRC）";
}

static void SendConfig(uint32_t connId, bool hevc, int w, int h, int fps, int display) {
    auto displays = EnumDisplays();
    Writer m;
    m.U16(proto::MSG_CONFIG).U8(hevc ? 1 : 0).U16((uint16_t)w).U16((uint16_t)h).U16((uint16_t)fps).U8((uint8_t)display)
        .U8((uint8_t)displays.size());
    for (auto& d : displays) {
        char name[64];
        snprintf(name, sizeof name, "%s%d", d.primary ? "*" : "", d.index + 1);
        m.U16((uint16_t)(d.rect.right - d.rect.left)).U16((uint16_t)(d.rect.bottom - d.rect.top)).Str8(name);
    }
    g_host.SendMessage(connId, proto::STREAM_CONTROL, m);
}

struct ShapeCache {
    std::map<uint64_t, uint32_t> ids;
    uint32_t next = 1, current = 0;
    CursorShape last;
    bool have = false;
};

static uint64_t HashBytes(const std::vector<uint8_t>& b, const CursorShape& s) {
    uint8_t h[8];
    Writer w;
    w.U16((uint16_t)s.w).U16((uint16_t)s.h).U8(s.kind).Bytes(b.data(), b.size());
    Hash(w.data(), w.size(), h, 8);
    return Get64(h);
}

// The cursor Windows is using right now, in the capture's shape format. For when the capture does not report the
// pointer (it is drawn into the picture): the viewer's own cursor then still matches the one in the picture.
static bool ShapeFromHcursor(HCURSOR hc, CursorShape* out) {
    ICONINFO ii{};
    if (!hc || !GetIconInfo(hc, &ii)) return false;
    bool ok = false;
    BITMAP bm{};
    if (ii.hbmColor && GetObjectW(ii.hbmColor, sizeof bm, &bm) && bm.bmWidth > 0 && bm.bmHeight > 0 && bm.bmWidth <= 256 &&
        bm.bmHeight <= 256) {
        int w = bm.bmWidth, h = bm.bmHeight;
        BITMAPINFO bi{};
        bi.bmiHeader = {sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB};
        std::vector<uint8_t> px((size_t)w * h * 4), mask((size_t)w * h * 4);
        HDC dc = GetDC(nullptr);
        bool gotColor = GetDIBits(dc, ii.hbmColor, 0, h, px.data(), &bi, DIB_RGB_COLORS) == h;
        bi.bmiHeader = {sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB};
        bool gotMask = ii.hbmMask && GetDIBits(dc, ii.hbmMask, 0, h, mask.data(), &bi, DIB_RGB_COLORS) == h;
        ReleaseDC(nullptr, dc);
        if (gotColor) {
            bool anyAlpha = false;
            for (size_t i = 3; i < px.size(); i += 4) anyAlpha |= px[i] != 0;
            if (!anyAlpha)  // old-style colour cursor: transparency comes from the AND mask
                for (size_t i = 0; i < px.size(); i += 4) px[i + 3] = gotMask && mask[i] ? 0 : 255;
            out->kind = 2;
            out->w = w;
            out->h = h;
            out->pitch = w * 4;
            out->bits = std::move(px);
            ok = true;
        }
    } else if (ii.hbmMask && GetObjectW(ii.hbmMask, sizeof bm, &bm) && bm.bmWidth > 0 && bm.bmHeight >= 2 && bm.bmWidth <= 256 &&
               bm.bmHeight <= 512) {
        // Monochrome: AND mask on top, XOR mask below -- the same layout as the capture's monochrome shapes.
        int pitch = ((bm.bmWidth + 15) / 16) * 2;
        std::vector<uint8_t> bits((size_t)pitch * bm.bmHeight);
        if (GetBitmapBits(ii.hbmMask, (LONG)bits.size(), bits.data()) == (LONG)bits.size()) {
            out->kind = 1;
            out->w = bm.bmWidth;
            out->h = bm.bmHeight;  // both masks, like DXGI
            out->pitch = pitch;
            out->bits = std::move(bits);
            ok = true;
        }
    }
    if (ok) {
        out->hotX = (int)ii.xHotspot;
        out->hotY = (int)ii.yHotspot;
    }
    if (ii.hbmColor) DeleteObject(ii.hbmColor);
    if (ii.hbmMask) DeleteObject(ii.hbmMask);
    return ok;
}

static void SendShape(uint32_t connId, ShapeCache& sc, bool forceFull) {
    if (!sc.have) return;
    uint64_t key = HashBytes(sc.last.bits, sc.last);
    auto it = sc.ids.find(key);
    if (it != sc.ids.end() && !forceFull) {
        if (sc.current == it->second) return;
        sc.current = it->second;
        Writer m;
        m.U16(proto::MSG_CURSOR_USE).U32(it->second);
        g_host.SendMessage(connId, proto::STREAM_CONTROL, m);
        return;
    }
    uint32_t id = it != sc.ids.end() ? it->second : sc.next++;
    sc.ids[key] = id;
    sc.current = id;
    Writer m;
    m.U16(proto::MSG_CURSOR_SHAPE).U32(id).U8(sc.last.kind).U16((uint16_t)sc.last.w).U16((uint16_t)sc.last.h)
        .U16((uint16_t)sc.last.pitch).U16((uint16_t)sc.last.hotX).U16((uint16_t)sc.last.hotY)
        .Bytes(sc.last.bits.data(), sc.last.bits.size());
    g_host.SendMessage(connId, proto::STREAM_CONTROL, m);
}

static std::atomic<uint64_t> g_streamBeat{0};  // stream loop iterations (stall watchdog)

// Notices when this PC stops running RRC (the whole machine freezing, or the stream loop stuck) and logs what the
// machine was doing, so a "連線逾時" can be explained afterwards from the logs (--get-logs).
// Programs that hook keyboard/mouse input system-wide and make every injected move slow.
static const char* InputHookingProgram() {
    static const wchar_t* kNames[] = {L"BlackCipher64.aes", L"BlackCipher.aes", L"BlackCall64.aes", L"BlackCall.aes",
                                      L"ExitLag.exe", L"GameMon.des", L"GameMon64.des"};
    static const char* kLabels[] = {"BlackCipher (NEXON anti-cheat)", "BlackCipher (NEXON anti-cheat)", "BlackCall (NEXON anti-cheat)",
                                    "BlackCall (NEXON anti-cheat)", "ExitLag", "GameGuard", "GameGuard"};
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return nullptr;
    PROCESSENTRY32W pe{sizeof pe};
    const char* found = nullptr;
    for (BOOL ok = Process32FirstW(snap, &pe); ok && !found; ok = Process32NextW(snap, &pe))
        for (size_t i = 0; i < std::size(kNames); i++)
            if (!_wcsicmp(pe.szExeFile, kNames[i])) found = kLabels[i];
    CloseHandle(snap);
    return found;
}

static std::atomic<bool> g_inputSlowSent{false};
static void SendInputMode(uint32_t connId) {
    Writer m;
    m.U16(proto::MSG_INPUT_MODE).U8(g_inputSlowSent ? 1 : 0);
    g_host.SendMessage(connId, proto::STREAM_CONTROL, m);
}
static void BroadcastInputMode() {
    std::vector<uint32_t> ids;
    {
        std::lock_guard<std::mutex> lk(g_cmu);
        for (auto& c : g_clients) ids.push_back(c.first);
    }
    for (uint32_t id : ids) SendInputMode(id);
}

// ---- the owner's device list (Google Drive app-data folder) ----
// A PC bound to a Google account (host.ini owner_sub) pairs exactly the devices that signed in to the same account and
// registered their key there. The list is cached in memory and in owner-devices.txt, so connecting never waits for
// Google and the LAN keeps working offline.
static std::atomic<bool> g_owned{false};
static std::mutex g_regMu;
static std::set<std::string> g_registry;  // hex device public keys
static std::atomic<bool> g_regRefresh{true};
static std::atomic<uint64_t> g_regAskedMs{0};
static std::wstring RegistryCachePath() { return win::AppDataDir() + L"\\owner-devices.txt"; }

static void LoadRegistryCache() {
    FILE* fp = _wfopen(RegistryCachePath().c_str(), L"rb");
    if (!fp) return;
    std::string all;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, fp)) > 0) all.append(buf, n);
    fclose(fp);
    std::lock_guard<std::mutex> lk(g_regMu);
    size_t p = 0;
    while (p < all.size()) {
        size_t e = all.find('\n', p);
        std::string line = all.substr(p, e == std::string::npos ? std::string::npos : e - p);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.size() == 64) g_registry.insert(line);
        if (e == std::string::npos) break;
        p = e + 1;
    }
}

// Publishes this PC (name + every address it listens on, Tailscale ones included) to the account's Drive, so a phone
// signed in to the same account finds it from anywhere. Rewritten when the addresses change, else once a day.
static void PublishSelf(uint64_t now, uint64_t* lastMs, std::string* lastKey, uint64_t* lastErrLog) {
    gauth::HostEntry h;
    h.hostId = g_set.cfg.hostId;
    h.name = g_set.cfg.name;
    h.identityHex = Hex(g_set.cfg.identity.pk, 32);
    h.version = kFluxVersion;
    for (auto& a : LocalAddrs(g_host.Port())) h.addrs.push_back(a.Str());
    std::string key = h.name + "|" + h.identityHex + "|" + h.version;
    for (auto& a : h.addrs) key += "|" + a;
    if (key == *lastKey && now - *lastMs < 24ull * 3600 * 1000) return;
    h.updated = (uint64_t)time(nullptr);
    std::wstring err;
    if (gauth::PublishHost(h, &err)) {
        *lastKey = key;
        *lastMs = now;
        FLOG("account: published this PC (%zu address(es), for phones signed in to the same account)", h.addrs.size());
    } else if (now - *lastErrLog > 600000) {
        *lastErrLog = now;
        FWARN("account: could not publish this PC: %s", win::Utf8(err).c_str());
    }
}

// Signed control: sync certificates; a one-way PC keeps asking to be approved until it is.
static void TrustTick(uint64_t now) {
    static uint64_t lastReqMs = 0, lastErrLog = 0;
    std::wstring err;
    if (!trustsync::Refresh(&err)) {
        if (now - lastErrLog > 600000) {
            lastErrLog = now;
            FWARN("trust: %s", win::Utf8(err).c_str());
        }
        return;
    }
    if (kOwsBuild && trustsync::Pinned() && !trustsync::Valid(g_set.cfg.identity.pk, trust::ROLE_OWS_HOST) &&
        (lastReqMs == 0 || now - lastReqMs > 600000)) {
        lastReqMs = now;
        static const uint8_t zero[32]{};
        std::string code = trustsync::Request(trustsync::KIND_OWS, g_set.cfg.identity.pk, zero, g_set.cfg.name, &err);
        if (!code.empty()) FLOG("trust: waiting for approval as a one-way PC (code %s)", code.c_str());
    }
}

// One-way PC: the connection code shown in its window (ows-code.ini) until a controller pairs with it. The window
// asks for a new code / a reset through ows-req.ini. No Google account involved anywhere.
static void OwsPairThread() {
    const std::wstring codeIni = win::AppDataDir() + L"\\ows-code.ini", reqIni = win::AppDataDir() + L"\\ows-req.ini";
    // A code is made at start and when the window asks for one -- never automatically after it expired or was
    // guessed at (5 wrong tries): an unattended, unpaired PC then offers nothing to guess.
    uint64_t until = 0;
    bool want = true;
    std::string shown = "?", why;
    while (g_running) {
        win::Ini req = win::LoadIni(reqIni);
        if (!req.empty()) {
            DeleteFileW(reqIni.c_str());
            if (req["reset"] == "1") trustsync::ResetPairing();
            want = true;
        }
        uint64_t now = NowMs();
        std::string code;
        if (trustsync::Pinned()) {
            g_host.SetPairSecret(0);  // paired: certified controllers just connect, no code any more
            want = false;
            why.clear();
        } else {
            if (want) {
                uint32_t secret = 0;
                while (!secret) secret = RandomU32() & 0xFFFFF;
                g_host.SetPairSecret(secret);
                until = now + 30 * 60 * 1000;
                want = false;
                why.clear();
                FLOG("ows: new connection code (valid 30 minutes)");
            } else if (g_host.PairSecret() && now > until) {
                g_host.SetPairSecret(0);
                why = "expired";
            } else if (!g_host.PairSecret() && why.empty()) {
                why = "guessed";  // the host cleared it after 5 wrong tries
            }
            if (g_host.PairSecret()) code = trust::MakePairCode(g_set.cfg.identity.pk, g_host.PairSecret());
        }
        std::string addrs;
        for (auto& a : LocalAddrs(g_host.Port())) addrs += (addrs.empty() ? "" : "  ") + a.Str();
        std::string state = code + "|" + g_set.cfg.hostId + "|" + why + "|" + addrs;
        if (state != shown) {
            shown = state;
            win::Ini ini;
            ini["code"] = code;
            ini["id"] = g_set.cfg.hostId;
            ini["paired"] = trustsync::Pinned() ? "1" : "0";
            ini["why"] = why;
            ini["addrs"] = addrs;
            ini["server"] = g_set.cfg.server.empty() ? "0" : "1";
            win::SaveIni(codeIni, ini);
        }
        SleepUs(1000000);
    }
}

static void RegistryThread() {
    LoadRegistryCache();
    uint64_t last = 0;
    uint64_t lastErrLog = 0, lastPubMs = 0, lastPubErr = 0, lastPubCheck = 0;
    std::string lastPubKey;
    while (g_running) {
        SleepUs(500000);
        uint64_t now = NowMs();
        if (!g_owned) continue;
        if (now - lastPubCheck > 60000) {
            lastPubCheck = now;
            if (gauth::Configured() && gauth::SignedIn().ok()) PublishSelf(now, &lastPubMs, &lastPubKey, &lastPubErr);
        }
        if (!(g_regRefresh.exchange(false) || now - last > 60000)) continue;
        last = now;
        if (!gauth::Configured() || !gauth::SignedIn().ok()) continue;
        TrustTick(now);
        if (kOwsBuild) continue;  // a one-way PC never uses the plain Drive list
        std::vector<gauth::DeviceEntry> devs;
        std::wstring err;
        if (!gauth::ListDevices(&devs, &err)) {
            if (now - lastErrLog > 600000) {
                lastErrLog = now;
                FWARN("owner's device list: %s", win::Utf8(err).c_str());
            }
            continue;
        }
        std::set<std::string> fresh;
        std::string text;
        for (auto& d : devs) {
            fresh.insert(d.pkHex);
            text += d.pkHex + "\n";
        }
        bool changed;
        {
            std::lock_guard<std::mutex> lk(g_regMu);
            changed = fresh != g_registry;
            g_registry = fresh;
        }
        if (changed) {
            FLOG("owner's device list: %zu device(s)", fresh.size());
            if (FILE* fp = _wfopen(RegistryCachePath().c_str(), L"wb")) {
                fwrite(text.data(), 1, text.size(), fp);
                fclose(fp);
            }
        }
    }
}

// A connected client can ask this PC not to lock or sleep from lack of use (QF_KEEP_AWAKE). Called from the watchdog
// thread (a stable thread: ES_CONTINUOUS belongs to the calling thread). The execution state stops the display
// timeout / screen saver / sleep; the occasional F15 press also resets the idle timer that "lock after N minutes"
// policies look at, and only fires when nobody has touched the PC for a while.
static void KeepAwakeTick() {
    bool want;
    {
        std::lock_guard<std::mutex> lk(g_cmu);
        want = std::any_of(g_clients.begin(), g_clients.end(), [](auto& c) { return c.second.caps.flags & proto::QF_KEEP_AWAKE; });
    }
    static bool have = false;
    static uint64_t lastNudgeMs = 0;
    if (want != have) {
        have = want;
        SetThreadExecutionState(want ? (ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED) : ES_CONTINUOUS);
        FLOG("keep awake: %s", want ? "ON (a client asked this PC not to lock or sleep)" : "off");
    }
    if (!want) return;
    uint64_t nowMs = GetTickCount64();
    if (nowMs - lastNudgeMs < 30000) return;
    LASTINPUTINFO li{sizeof li};
    if (!GetLastInputInfo(&li) || GetTickCount() - li.dwTime < 25000) return;
    lastNudgeMs = nowMs;
    INPUT in[2]{};
    in[0].type = in[1].type = INPUT_KEYBOARD;
    in[0].ki.wVk = in[1].ki.wVk = VK_F15;
    in[1].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(2, in, sizeof(INPUT));
}

// Re-reads host.ini: who owns this PC (Google account) decides whether LAN trust / password logins still work.
static void ApplyAccessPolicy() {
    g_pads.Tick();  // (every 5 s) unplug virtual pads parked for too long
    win::Ini ini = win::LoadIni(g_set.iniPath);
    bool owned = !ini["owner_sub"].empty();
    g_owned = owned;
    static int last = -1;
    if (last != (int)owned) {
        last = owned;
        FLOG("access: %s", owned ? "locked to the owner's Google account (no LAN trust, no password logins)"
                                 : "no owner account yet: LAN trust / password logins as configured");
    }
    if (kOwsBuild) g_host.SetAccessPolicy(false, false);  // one-way: never LAN trust or passwords, only signed controllers
    else g_host.SetAccessPolicy(ini["lan_trust"] == "1" && !owned, !owned);
    {
        const std::string& gp = ini["gpu_priority"];  // takes effect the next time capture starts (a client connects)
        g_gpuPriorityMode = gp == "normal" ? 0 : gp == "high" ? 1 : 2;
    }
    {
        // host.ini stall_log_ms: log every hitch longer than that many ms (default 200, 0 = off)
        int ms = ini["stall_log_ms"].empty() ? 200 : atoi(ini["stall_log_ms"].c_str());
        ms = ms > 0 ? std::clamp(ms, 50, 1000) : 0;
        if (ms != g_stallLogMs.exchange(ms)) FLOG("hitch log: %s", ms ? ("on, threshold " + std::to_string(ms) + " ms").c_str() : "off");
    }
    bool allowPc = ini["allow_pc_clients"] != "0", allowMobile = ini["allow_mobile_clients"] != "0";
    g_host.SetAllowedDeviceKinds(allowPc, allowMobile);
    static int lastKinds = -1;
    if (lastKinds != (allowPc ? 1 : 0) + (allowMobile ? 2 : 0)) {
        lastKinds = (allowPc ? 1 : 0) + (allowMobile ? 2 : 0);
        FLOG("access: PC clients %s, phone/tablet clients %s", allowPc ? "allowed" : "OFF", allowMobile ? "allowed" : "OFF");
    }
    // Letting a client's mouse/keyboard reach the UAC prompt only makes sense once every client here has already
    // proven it's the same Google account as this PC (REJ_ACCOUNT otherwise) -- i.e. only on an owned host.
    bool wantSecure = owned && ini["secure_desktop_input"] == "1";  // re-read live so the settings-page toggle takes effect without a restart
    static bool haveSecure = false;
    if (wantSecure != haveSecure) {
        haveSecure = wantSecure;
        if (wantSecure) {
            wchar_t exe[MAX_PATH];
            GetModuleFileNameW(nullptr, exe, MAX_PATH);
            // Always (re)install, not just when missing: this runs once per host startup, which is also exactly
            // when an --update may have just replaced this exe on disk -- InstallSecureInputService restarts an
            // already-running service so it picks up that new binary instead of keeping the old one in memory.
            InstallSecureInputService(exe);
            g_input.SetSecureInputClient(&g_secureInput);
            g_secureOn = true;
            FLOG("secure-input: on (owner account required and present) -- UAC prompts reachable from this account's devices");
        } else {
            g_input.SetSecureInputClient(nullptr);
            g_secureOn = false;
            FLOG("secure-input: off (%s)", owned ? "secure_desktop_input=0 in host.ini" : "no owner account bound yet");
        }
    }
}

// Leak guard: this process normally has ~15 threads and a few hundred handles. If either runs away (a leak, like the
// 350,000 threads a queued-input bug once made), say so in the log and restart instead of dragging the whole PC down.
static void ProcessCounts(DWORD* threads, DWORD* handles) {
    *threads = *handles = 0;
    GetProcessHandleCount(GetCurrentProcess(), handles);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{sizeof pe};
    DWORD me = GetCurrentProcessId();
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (pe.th32ProcessID == me) {
            *threads = pe.cntThreads;
            break;
        }
    CloseHandle(snap);
}

static void RestartSelf(const char* why) {
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    STARTUPINFOW si{sizeof si};
    PROCESS_INFORMATION pi{};
    std::wstring line = L"\"" + std::wstring(self) + L"\" --background --restarted " + std::to_wstring(GetCurrentProcessId());
    FWARN("restarting the host: %s", why);
    if (CreateProcessW(self, line.data(), nullptr, nullptr, FALSE, DETACHED_PROCESS, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        g_running = false;
    }
}

static void BroadcastStall(uint32_t ms, uint8_t kind) {
    std::vector<uint32_t> ids;
    {
        std::lock_guard<std::mutex> lk(g_cmu);
        for (auto& c : g_clients) ids.push_back(c.first);
    }
    Writer w;
    w.U16(proto::MSG_HOST_STALL).U32(ms).U8(kind);
    for (uint32_t id : ids) g_host.SendMessage(id, proto::STREAM_CONTROL, w);
}

static void StallWatch() {
    RealtimeThread();
    uint64_t lastHookCheck = 0, lastPolicy = 0, lastCounts = 0;
    win::StallReporter rep;
    rep.Prime();
    uint64_t lastTick = NowUs(), lastPrime = lastTick, lastBeat = 0, beatSince = lastTick;
    while (g_running) {
        SleepUs(250000);
        uint64_t now = NowUs();
        if (now - lastCounts > 10000000) {
            lastCounts = now;
            DWORD threads, handles;
            ProcessCounts(&threads, &handles);
            static uint64_t lastLogUs = 0;
            if (now - lastLogUs > 300000000) {  // a line every 5 minutes: makes any slow leak visible in the log
                lastLogUs = now;
                FLOG("resources: %lu threads, %lu handles", threads, handles);
            }
            if (threads > 1500 || handles > 20000) {
                char why[160];
                snprintf(why, sizeof why, "resource leak guard: %lu threads, %lu handles", threads, handles);
                RestartSelf(why);
            }
        }
        KeepAwakeTick();
        if (now - lastPolicy > 5000000) {
            lastPolicy = now;
            ApplyAccessPolicy();
        }
        if (now - lastHookCheck > 5000000) {
            lastHookCheck = now;
            const char* hook = InputHookingProgram();
            g_input.SetForceQueued(hook != nullptr, hook ? hook : "");
        }
        if (g_input.Queued() != g_inputSlowSent) {
            g_inputSlowSent = g_input.Queued();
            BroadcastInputMode();
        }
        uint64_t late = now - lastTick > 250000 ? now - lastTick - 250000 : 0;
        lastTick = NowUs();  // after this thread's own periodic work (process counts, policy...), so that is not counted as "the PC was late"
        bool streaming;
        {
            std::lock_guard<std::mutex> lk(g_cmu);
            streaming = std::any_of(g_clients.begin(), g_clients.end(), [](auto& c) { return !(c.second.caps.flags & proto::QF_NO_VIDEO); });
        }
        uint64_t beat = g_streamBeat.load();
        if (beat != lastBeat || !streaming) lastBeat = beat, beatSince = now;
        if (int t = g_stallLogMs.load(); t > 0 && late >= (uint64_t)t * 1000 && late <= 1000000)
            FLOG("HITCH: this PC ran RRC's watch thread %.0f ms late (it wakes every 250 ms)", late / 1000.0);
        if (late > 1000000) {
            FWARN("STALL: this PC did not run RRC for %.1f s -- %s", late / 1e6, rep.Report().c_str());
            BroadcastStall((uint32_t)(late / 1000), 0);
        } else if (now - beatSince > 3000000) {
            FWARN("STALL: stream loop stuck for %.1f s -- %s", (now - beatSince) / 1e6, rep.Report().c_str());
            BroadcastStall((uint32_t)((now - beatSince) / 1000), 1);
            beatSince = now;
        } else if (now - lastPrime > 10000000) {
            rep.Prime();
            lastPrime = now;
            continue;
        } else {
            continue;
        }
        rep.Prime();
        lastPrime = NowUs();
    }
}

static void StreamThread() {
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    RealtimeThread();
    DesktopCapture cap;
    Converter conv;
    NvEncoder enc;
    bool ready = false;
    int fps = 60, encW = 0, encH = 0, mode = -1, curMaxW = 0, curMaxH = 0;
    bool hevc = true;
    uint64_t frameIndex = 0, lastEncodeUs = 0, lastIdrUs = 0, lastInitMs = 0, lastSlowLogUs = 0;
    bool initFailed = false;
    // The secure desktop (UAC, lock screen, shutdown screen) cannot be duplicated by this process: its pictures come from the
    // SYSTEM helper through shared memory (securedesk.h) while it is up.
    SecureFrameSource secFrames;
    bool secureMode = false, capSecure = false;
    POINT secCursor{0, 0};
    bool secVisible = true;
    bool newImage = false;  // the capture texture holds a desktop image not converted yet
    bool dirty = false, forceIdr = true;
    uint32_t recoverFrom = 0;
    uint32_t lastLossHandled = 0;
    uint64_t lastLossUs = 0;
    std::vector<uint8_t> bits;
    ShapeCache shapes;
    int cursorX = -1, cursorY = -1, cursorVis = -1;
    // Hidden cursor: a mouse-look game keeps it parked (right-drag cameras, shooters recentre it) -> relative mouse.
    // A game that only hides the Windows cursor and draws its own (many cozy/strategy games) lets it wander
    // all over the screen -- that is still a pointer game and must stay absolute, or the viewer's mouse gets locked
    // inside the stream window for no reason.
    bool hiddenTracking = false, hiddenFree = false;
    int lastVisLogged = -1;
    HWND hideOwner = nullptr;  // the foreground window when the cursor went hidden
    // vis 2 with a Windows cursor: the capture sends no shape, so the shape comes from Windows (ownCur); the
    // capture's last shape is kept to put back when it reports the pointer again.
    HCURSOR ownCur = nullptr;
    bool ownShape = false, haveCapShape = false;
    CursorShape capShape;
    POINT hiddenStart{};
    uint64_t statStart = NowUs(), statBytes = 0, statFrames = 0, statEncUs = 0;

    while (g_running) {
        g_streamBeat++;
        std::vector<ClientState> clients;
        {
            std::lock_guard<std::mutex> lk(g_cmu);
            for (auto& [id, c] : g_clients)
                if (!(c.caps.flags & proto::QF_NO_VIDEO)) clients.push_back(c);  // file-transfer-only clients need no capture
        }
        if (clients.empty()) {
            if (ready) {
                enc.Shutdown();
                // Let go of the desktop duplication too, not just the encoder: while one exists DWM keeps extra
                // video memory for it, even with nobody watching.
                conv.Release();
                cap.Release();
                ready = false;
                FLOG("no clients: capture stopped (desktop duplication released)");
            }
            Sleep(30);
            continue;
        }
        // Negotiate: the most demanding fps, the smallest screen limit, HEVC only if every client decodes it.
        int wantFps = 30, wantMode = 0;
        int maxW = 0, maxH = 0;
        bool wantHevc = true;
        for (auto& c : clients) {
            wantFps = std::max<int>(wantFps, c.caps.fps ? c.caps.fps : 60);
            if (c.caps.maxW) maxW = maxW ? std::min<int>(maxW, c.caps.maxW) : c.caps.maxW;
            if (c.caps.maxH) maxH = maxH ? std::min<int>(maxH, c.caps.maxH) : c.caps.maxH;
            if (!(c.caps.codecs & proto::CODEC_HEVC) || c.caps.codecPref == proto::PREF_H264) wantHevc = false;
            wantMode = std::max<int>(wantMode, c.caps.mode);
        }
        wantFps = std::min(wantFps, 240);
        bool changed = wantFps != fps || wantHevc != hevc || wantMode != mode || maxW != curMaxW || maxH != curMaxH;
        bool wantSecure = g_secureOn && g_secureInput.DesktopSecure();
        if (wantSecure != secureMode) {
            secureMode = wantSecure;
            initFailed = false;  // retry capture right away, whichever way we are going
            FLOG("secure desktop: %s", secureMode ? "showing it from the helper's pictures" : "back to normal capture");
        }
        if (ready && (g_rebuild.exchange(false) || changed || secureMode != capSecure || cap.Index() != g_display.load() && g_display >= 0)) {
            if (changed) FLOG("stream settings changed: %d fps, %s, mode %d, limit %dx%d", wantFps, wantHevc ? "HEVC" : "H.264",
                              wantMode, maxW, maxH);
            enc.Shutdown();
            ready = false;
        }
        if (!ready) {
            // Back off only after a failed attempt; a settings change (a viewer joining with other caps) rebuilds
            // right away -- the old unconditional 1 s wait showed up as a 1.4 s freeze.
            if (initFailed && NowMs() - lastInitMs < 1000) {
                Sleep(50);
                continue;
            }
            lastInitMs = NowMs();
            initFailed = true;
            if (!cap.Init(g_display, secureMode)) continue;
            capSecure = secureMode;
            if (capSecure && !secFrames.Open(cap.Rect())) continue;
            g_display = cap.Index();
            g_input.SetTarget(cap.Rect());
            g_secureInput.SetTarget(cap.Rect());
            // Fit inside what the smallest client screen can use, keep aspect, even dimensions.
            double s = 1.0;
            if (maxW > 0) s = std::min(s, (double)maxW / cap.Width());
            if (maxH > 0) s = std::min(s, (double)maxH / cap.Height());
            encW = std::max(64, (int)(cap.Width() * s)) & ~1;
            encH = std::max(64, (int)(cap.Height() * s)) & ~1;
            if (!conv.Init(cap.Device(), cap.Frame(), cap.FrameWidth(), cap.FrameHeight(), encW, encH, cap.Rotation())) {
                FWARN("color converter setup failed");
                continue;
            }
            ID3D11Texture2D* ring[Converter::kRing];
            for (int i = 0; i < Converter::kRing; i++) ring[i] = conv.Texture(i);
            fps = wantFps;
            mode = wantMode;
            curMaxW = maxW;
            curMaxH = maxH;
            uint32_t kbps = g_targetKbps ? g_targetKbps.load() : g_set.cfg.startKbps;
            NvEncoder::Params p{encW, encH, fps, kbps, wantHevc, wantMode};
            if (!enc.Init(cap.Device(), p, ring, Converter::kRing)) {
                if (wantHevc) {
                    p.hevc = false;
                    if (!enc.Init(cap.Device(), p, ring, Converter::kRing)) continue;
                } else {
                    FWARN("no usable NVENC encoder (non-NVIDIA GPUs are not supported yet)");
                    continue;
                }
            }
            hevc = wantHevc;
            ready = true;
            initFailed = false;
            newImage = true;
            dirty = forceIdr = true;
            cursorVis = -1;
            std::lock_guard<std::mutex> lk(g_cmu);
            for (auto& [id, c] : g_clients) c.needsConfig = true;
        }
        // New (or re-configured) clients get CONFIG, the cursor, and a keyframe.
        {
            std::lock_guard<std::mutex> lk(g_cmu);
            for (auto& [id, c] : g_clients)
                if (c.needsConfig && !(c.caps.flags & proto::QF_NO_VIDEO)) {
                    c.needsConfig = false;
                    SendConfig(id, enc.Hevc(), encW, encH, fps, cap.Index());
                    SendShape(id, shapes, true);
                    forceIdr = true;
                    cursorVis = -1;
                }
        }
        if (uint32_t k = g_targetKbps.load(); k && k != enc.GetParams().kbps) enc.SetBitrate(k);
        {
            std::lock_guard<std::mutex> lk(g_lossMu);
            while (!g_losses.empty()) {
                uint32_t lost = g_losses.front();
                g_losses.pop_front();
                uint64_t now = NowUs();
                if (lost == lastLossHandled && now - lastLossUs < 80000) continue;  // answer already in flight
                lastLossHandled = lost;
                lastLossUs = now;
                if (lost == 0xffffffffu || lost > frameIndex) forceIdr = true;
                else if (enc.Invalidate(lost, frameIndex)) recoverFrom = lost;
                else forceIdr = true;
                dirty = true;  // re-encode even if the desktop is static
            }
        }

        // Wait for a new desktop frame, but never past the next frame deadline when work is pending.
        uint64_t now = NowUs();
        uint64_t interval = 1000000 / fps;
        uint64_t due = lastEncodeUs + interval - 1000;
        int timeout = (dirty || forceIdr) ? (now >= due ? 0 : (int)std::min<uint64_t>(16, (due - now) / 1000 + 1)) : 16;
        uint64_t tAcq0 = NowUs();
        int r = capSecure ? secFrames.Acquire(cap, timeout, &secCursor, &secVisible) : cap.Acquire(timeout);
        uint64_t acqUs = NowUs() - tAcq0;  // asked to wait <= 16 ms: much more means the driver/GPU did not answer
        if (r < 0) {
            enc.Shutdown();
            ready = false;
            continue;
        }
        if (r == 1) dirty = newImage = true;
        CursorShape shape;
        if (cap.TakeShape(&shape)) {
            capShape = shape;
            haveCapShape = true;
            if (!ownShape) {
                shapes.last = shape;
                shapes.have = true;
                SendShape(0, shapes, false);
            }
        }
        CURSORINFO ci{sizeof ci};
        bool showing = GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING) && ci.hCursor;
        // 1 = normal cursor (the viewer draws it). 0 = a game hid the Windows cursor (mouse-look camera): the
        // viewer may lock its mouse for mouse-look. 2 = no cursor for the viewer to draw, but no lock either: Windows
        // shows a cursor that the capture does not report separately (it is already in the picture -- Unity games,
        // emulators, Tk apps), or the window that hid it is not in front any more (Alt+Tab out of the game).
        int vis;
        if (!showing) {
            vis = 0;
            HWND fgNow = GetForegroundWindow();
            if (!hideOwner) hideOwner = fgNow;
            if (!fgNow || fgNow != hideOwner) vis = 2;
        } else {
            hideOwner = nullptr;
            vis = cap.PointerVisible() ? 1 : 2;
        }
        if (vis == 2 && showing) {
            if (ci.hCursor != ownCur) {
                ownCur = ci.hCursor;
                CursorShape cs;
                if (ShapeFromHcursor(ci.hCursor, &cs)) {
                    shapes.last = std::move(cs);
                    shapes.have = true;
                    SendShape(0, shapes, false);
                }
            }
            ownShape = true;
        } else if (ownShape) {
            ownShape = false;
            ownCur = nullptr;
            if (haveCapShape) {
                shapes.last = capShape;
                SendShape(0, shapes, false);
            }
        }
        // Why the cursor counts as hidden (each change puts the viewer's mouse into / out of game mode): who is in
        // front, which of the two signals said "hidden", whether something confined the cursor. At most 30 lines a minute.
        if (vis != lastVisLogged) {
            static uint64_t winStart = 0;
            static int inWin = 0, dropped = 0;
            uint64_t t = NowUs();
            if (t - winStart > 60000000ull) {
                if (dropped) FLOG("cursor: %d more show/hide changes not logged in the last minute", dropped);
                winStart = t;
                inWin = dropped = 0;
            }
            if (inWin++ < 30) {
                HWND fg = GetForegroundWindow();
                DWORD pid = 0;
                GetWindowThreadProcessId(fg, &pid);
                wchar_t exe[MAX_PATH] = L"?", cls[128] = L"";
                if (HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
                    DWORD n = MAX_PATH;
                    if (QueryFullProcessImageNameW(ph, 0, exe, &n)) {
                        const wchar_t* b = wcsrchr(exe, L'\\');
                        if (b) memmove(exe, b + 1, (wcslen(b + 1) + 1) * sizeof(wchar_t));
                    }
                    CloseHandle(ph);
                }
                GetClassNameW(fg, cls, 128);
                RECT clip{};
                GetClipCursor(&clip);
                RECT vs{GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN), 0, 0};
                vs.right = vs.left + GetSystemMetrics(SM_CXVIRTUALSCREEN);
                vs.bottom = vs.top + GetSystemMetrics(SM_CYVIRTUALSCREEN);
                bool clipped = clip.left > vs.left || clip.top > vs.top || clip.right < vs.right || clip.bottom < vs.bottom;
                FLOG("cursor %s: windows says %s%s, capture says %s | front: %s [%s] | at %ld,%ld%s",
                     vis == 1 ? "SHOWN" : vis == 2 ? (showing ? "IN PICTURE (viewer hides its own, no lock)" : "HIDDEN, not the front window (no lock)") : "HIDDEN (game mouse)", showing ? "showing" : "hidden",
                     (ci.flags & CURSOR_SUPPRESSED) ? " (suppressed: touch/pen)" : "", cap.PointerVisible() ? "visible" : "invisible",
                     win::Utf8(exe).c_str(), win::Utf8(cls).c_str(), ci.ptScreenPos.x, ci.ptScreenPos.y,
                     clipped ? (" | cursor confined to " + std::to_string(clip.left) + "," + std::to_string(clip.top) + "-" +
                                std::to_string(clip.right) + "," + std::to_string(clip.bottom)).c_str()
                             : "");
            } else {
                dropped++;
            }
            lastVisLogged = vis;
        }
        if (vis) {
            hiddenTracking = hiddenFree = false;
        } else if (GetCursorInfo(&ci)) {
            if (!hiddenTracking) {
                hiddenTracking = true;
                hiddenFree = false;
                hiddenStart = ci.ptScreenPos;
            } else if (!hiddenFree) {
                int farPx = std::max(200, cap.Width() / 8);
                if (std::abs(ci.ptScreenPos.x - hiddenStart.x) > farPx || std::abs(ci.ptScreenPos.y - hiddenStart.y) > farPx) {
                    hiddenFree = true;
                    FLOG("hidden cursor moves freely (the game may draw its own pointer)");
                }
            }
            // (0.9.40 sent vis=2 here to keep such games in absolute mouse; that made the pointer drift on games run in
            // an emulator, so a hidden cursor is again always reported as hidden. The detection stays for the log.)
        }
        // The real cursor position (the duplication's pointer info only updates with some frames / drivers).
        POINT pp = cap.PointerPos();
        if (showing) {
            RECT cr = cap.Rect();
            pp = {ci.ptScreenPos.x - cr.left, ci.ptScreenPos.y - cr.top};
        }
        if (capSecure) {  // the secure desktop: the pointer position comes from the helper; shown, so clients stay in absolute-mouse mode
            pp = secCursor;
            vis = secVisible ? 1 : 0;
        }
        int cx = (int)std::clamp<int64_t>((int64_t)pp.x * 65535 / std::max(1, cap.Width() - 1), 0, 65535);
        int cy = (int)std::clamp<int64_t>((int64_t)pp.y * 65535 / std::max(1, cap.Height() - 1), 0, 65535);
        if (vis != cursorVis || cx != cursorX || cy != cursorY) {
            cursorVis = vis;
            cursorX = cx;
            cursorY = cy;
            Writer fw;
            fw.U8(proto::FAST_CURSOR).U16((uint16_t)cx).U16((uint16_t)cy).U8((uint8_t)vis);
            g_host.SendFast(0, fw);
        }

        now = NowUs();
        if (now < due || (!dirty && !forceIdr)) continue;
        bool idr = forceIdr && now - lastIdrUs > 200000;
        if (forceIdr && !idr && !dirty) continue;
        // Convert whenever the desktop changed since the last conversion -- not only when that change arrived in this
        // very iteration. (It used to be "r == 1": a frame that came in before the encode deadline was copied but
        // never converted, so the previous picture was encoded again; at 30 fps most frames were stale and the
        // viewer saw 1-2 real updates per second.)
        uint64_t tConv0 = NowUs();
        int slot = newImage || conv.Last() < 0 ? conv.Convert() : conv.Last();
        uint64_t convUs = NowUs() - tConv0;
        newImage = false;
        if (slot < 0) {
            ready = false;
            continue;
        }
        uint64_t captureUs = now;
        frameIndex++;
        bool gotIdr = false;
        uint64_t t0 = NowUs();
        if (!enc.Encode(slot, frameIndex, idr, bits, &gotIdr)) {
            enc.Shutdown();
            ready = false;
            continue;
        }
        uint64_t encUs = NowUs() - t0;
        statEncUs += encUs;
        if (idr) {
            lastIdrUs = now;
            forceIdr = false;
        }
        uint8_t flags = (enc.Hevc() ? proto::VF_HEVC : 0) | (gotIdr ? proto::VF_KEY : 0);
        uint32_t rf = 0;
        if (recoverFrom && !gotIdr) {
            flags |= proto::VF_RECOVERY;
            rf = recoverFrom;
        }
        recoverFrom = 0;
        uint64_t tSend0 = NowUs();
        g_host.SendVideo(EncodedFrame{bits.data(), bits.size(), (uint32_t)frameIndex, flags, rf, captureUs});
        uint64_t sendUs = NowUs() - tSend0;
        // Which stage ate the time? Only slow frames are logged (at most ~3 per second), so this stays quiet normally.
        if ((acqUs > 60000 || convUs > 30000 || encUs > 40000 || sendUs > 20000) && NowUs() - lastSlowLogUs > 300000) {
            lastSlowLogUs = NowUs();
            FLOG("SLOWFRAME #%llu: wait-for-capture %.0f ms, convert %.0f ms, encode %.0f ms, send %.0f ms (%zu bytes%s)",
                 (unsigned long long)frameIndex, acqUs / 1000.0, convUs / 1000.0, encUs / 1000.0, sendUs / 1000.0, bits.size(),
                 gotIdr ? ", keyframe" : "");
        }
        dirty = false;
        lastEncodeUs = now;
        statBytes += bits.size();
        statFrames++;
        if (now - statStart > 30000000) {
            double secs = (now - statStart) / 1e6;
            FLOG("stream: %.0f fps, %.1f Mbps (target %u), encode %.2f ms", statFrames / secs, statBytes * 8 / 1e6 / secs,
                 enc.GetParams().kbps / 1000, statFrames ? statEncUs / 1000.0 / statFrames : 0);
            statStart = now;
            statBytes = statFrames = statEncUs = 0;
        }
    }
    enc.Shutdown();
}

// ---------------------------------------------------------------- audio: what this PC plays -> Opus -> viewers

static void AudioThread() {
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    RealtimeThread(true);
    AudioCapture cap;
    OpusEncoder* enc = nullptr;
    bool on = false;
    std::vector<float> pcm;
    uint32_t seq = 0;
    uint64_t lastDevCheck = 0, lastFail = 0, lastMuteWant = 0;
    SpeakerMute speakers(win::AppDataDir() + L"\\muted-output.dat");
    speakers.Recover();
    while (g_running) {
        std::vector<uint32_t> to;
        bool mute = false, anyone = false;
        {
            std::lock_guard<std::mutex> lk(g_cmu);
            for (auto& [id, c] : g_clients)
                if (!(c.caps.flags & proto::QF_NO_VIDEO)) {
                    anyone = true;
                    if (c.caps.flags & proto::QF_NO_AUDIO) continue;
                    to.push_back(id);
                    if (c.caps.flags & proto::QF_MUTE_HOST) mute = true;
                }
        }
        // A viewer that dropped out may be back in a moment: don't let the speakers blare in between.
        if (mute) lastMuteWant = NowMs();
        else if (!anyone && speakers.Active() && NowMs() - lastMuteWant < 10000) mute = true;
        speakers.Set(mute);
        if (to.empty()) {  // nobody listening: don't touch the audio device at all
            if (on) {
                cap.Stop();
                on = false;
                FLOG("audio: no listeners, capture stopped");
            }
            Sleep(100);
            continue;
        }
        if (!on) {
            if (NowMs() - lastFail < 3000) {
                Sleep(100);
                continue;
            }
            if (!cap.Start()) {
                lastFail = NowMs();
                FWARN("audio: cannot capture the output device (none connected?)");
                continue;
            }
            on = true;
            pcm.clear();
            lastDevCheck = NowMs();
            if (!enc) {
                int err = 0;
                // Restricted low delay: CELT only, 2.5 ms lookahead -- game audio, not phone calls.
                enc = opus_encoder_create(48000, 2, OPUS_APPLICATION_RESTRICTED_LOWDELAY, &err);
                if (enc) {
                    opus_encoder_ctl(enc, OPUS_SET_BITRATE(128000));
                    opus_encoder_ctl(enc, OPUS_SET_COMPLEXITY(5));
                }
            }
        }
        bool devChanged = NowMs() - lastDevCheck > 3000 && (lastDevCheck = NowMs(), cap.DefaultDeviceChanged());
        if (!cap.Read(&pcm) || devChanged) {
            cap.Stop();
            on = false;
            speakers.Set(false);  // (muted again on the new device in the next round)
            FLOG("audio: output device changed or lost, reopening");
            continue;
        }
        size_t used = 0;
        while (enc && pcm.size() - used >= 960) {
            uint8_t pkt[1200];
            int n = opus_encode_float(enc, pcm.data() + used, 480, pkt, (opus_int32)sizeof pkt);
            used += 960;
            if (n <= 0) continue;
            Writer w;
            w.U8(proto::FAST_AUDIO).U32(seq++).Bytes(pkt, n);
            for (uint32_t id : to) g_host.SendFast(id, w);
        }
        pcm.erase(pcm.begin(), pcm.begin() + used);
        SleepUs(4000);
    }
    cap.Stop();
    speakers.Set(false);
    if (enc) opus_encoder_destroy(enc);
    CoUninitialize();
}

// ---------------------------------------------------------------- endpoint callbacks

// ---------------------------------------------------------------- resource monitor (sampled only while someone watches)

static std::mutex g_statMu;
static std::map<uint32_t, int> g_statSubs;  // connId -> level
static std::unique_ptr<win::SysMonitor> g_mon;

static void UpdateMonitorLevel() {
    int level = 0;
    for (auto& [id, l] : g_statSubs) level = std::max(level, l);
    if (g_mon) g_mon->SetLevel(level);
}

static void SendStats(uint16_t type, int minLevel, const Writer& body) {
    std::vector<uint32_t> to;
    {
        std::lock_guard<std::mutex> lk(g_statMu);
        for (auto& [id, l] : g_statSubs)
            if (l >= minLevel) to.push_back(id);
    }
    Writer w;
    w.U16(type).Bytes(body.data(), body.size());
    for (uint32_t id : to) g_host.SendMessage(id, proto::STREAM_CONTROL, w);
}

static void OnMessage(uint32_t connId, uint8_t stream, const uint8_t* m, size_t n) {
    if (stream == proto::STREAM_BULK) {
        if (g_clip) g_clip->OnBulk(connId, m, n);
        return;
    }
    if (n < 2) return;
    uint16_t type = Get16(m);
    Reader r(m + 2, n - 2);
    switch (type) {
    case proto::MSG_GET_LOGS: {  // remote diagnosis: newest logs + any crash dump of the last 2 days
        std::vector<std::pair<FILETIME, std::wstring>> found;
        std::wstring dir = win::LogDir();
        WIN32_FIND_DATAW fd;
        HANDLE f = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (f != INVALID_HANDLE_VALUE) {
            do {
                std::wstring n = fd.cFileName;
                bool log = n.size() > 4 && n.substr(n.size() - 4) == L".log", dmp = n.size() > 4 && n.substr(n.size() - 4) == L".dmp";
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && (log || dmp)) found.push_back({fd.ftLastWriteTime, dir + L"\\" + n});
            } while (FindNextFileW(f, &fd));
            FindClose(f);
        }
        std::sort(found.begin(), found.end(), [](auto& a, auto& b) { return CompareFileTime(&a.first, &b.first) > 0; });
        std::vector<std::wstring> send;
        int logs = 0;
        for (auto& [t, p] : found) {
            bool dmp = p.substr(p.size() - 4) == L".dmp";
            if ((dmp && send.size() < 12) || (!dmp && logs++ < 6)) send.push_back(p);
        }
        FLOG("client %u asked for logs: sending %zu file(s)", connId, send.size());
        if (g_clip && !send.empty()) g_clip->PushFiles(connId, send);
        break;
    }
    case proto::MSG_REQUEST_UPDATE: {  // another PC's 檢查更新 found us newer: send our exe
        wchar_t self[MAX_PATH];
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        FLOG("client %u asked for RRC %s, sending it", connId, kFluxVersion);
        if (g_clip) g_clip->PushUpdate(connId, self);
        break;
    }
    case proto::MSG_STATS_SUB: {
        int level = std::min<int>(r.U8(), 2);
        if (!r.ok()) break;
        std::lock_guard<std::mutex> lk(g_statMu);
        if (level) g_statSubs[connId] = level;
        else g_statSubs.erase(connId);
        UpdateMonitorLevel();
        break;
    }
    case proto::MSG_GAMEPAD_ATTACH: {
        uint8_t pad = r.U8(), on = r.U8();
        if (r.ok()) g_pads.Attach(connId, pad, on != 0);
        break;
    }
    case proto::MSG_HOST_ACTION: {
        uint8_t a = r.U8();
        if (!r.ok()) break;
        std::string msg = HostAction(connId, a);
        Writer m;
        m.U16(proto::MSG_ACTION_RESULT).Str16(msg);
        g_host.SendMessage(connId, proto::STREAM_CONTROL, m);
        break;
    }
    case proto::MSG_CTRL_ALT_DEL:
        FLOG("client %u: Ctrl+Alt+Del", connId);
        if (!g_secureInput.RequestSas(connId)) FWARN("Ctrl+Alt+Del: the secure-input helper is not reachable");
        break;
    case proto::MSG_SET_DISPLAY: {
        int d = r.U8();
        if (r.ok() && d < (int)EnumDisplays().size()) {
            FLOG("client %u switched to display %d", connId, d + 1);
            g_display = d;
            g_rebuild = true;
        }
        break;
    }
    case proto::MSG_SET_QUALITY: {
        uint32_t maxKbps = r.U32();
        uint16_t fps = r.U16();
        if (!r.ok()) break;
        uint16_t maxW = r.U16(), maxH = r.U16();
        uint8_t qmode = r.U8(), flags = r.U8(), pref = r.U8();
        bool full = r.ok();  // older clients only send bitrate + fps
        uint32_t minKbps = full && r.left() >= 4 ? r.U32() : 0;
        g_host.SetQuality(connId, maxKbps, full && (flags & proto::QF_FIXED_BITRATE), minKbps);
        std::lock_guard<std::mutex> lk(g_cmu);
        auto it = g_clients.find(connId);
        if (it == g_clients.end()) break;
        auto& caps = it->second.caps;
        if (fps) caps.fps = fps;
        caps.maxKbps = maxKbps;
        if (full) {
            caps.maxW = maxW;
            caps.maxH = maxH;
            caps.mode = qmode;
            caps.flags = flags;
            caps.codecPref = pref;
        }
        FLOG("client %u asks for %u fps, max %u kbps, limit %ux%u, mode %u, codec pref %u", connId, caps.fps, maxKbps, caps.maxW,
             caps.maxH, caps.mode, caps.codecPref);
        break;
    }
    default:
        g_input.Handle(connId, m, n);
    }
}

// ---------------------------------------------------------------- tray icon + notifications

static constexpr UINT WM_TRAY = WM_APP + 50, WM_TRAY_RECEIVED = WM_APP + 51;
static HWND g_tray;
static int g_promoteTries = 0;
static NOTIFYICONDATAW g_nid{sizeof(NOTIFYICONDATAW)};
static std::mutex g_namesMu;
static std::map<uint32_t, std::string> g_clientNames;
static std::map<uint32_t, uint64_t> g_connectStartMs;  // for the connections.log duration on disconnect

static std::wstring InboxDir() { return win::InboxDir(); }

static bool AddTrayIcon() {
    g_nid.hWnd = g_tray;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    g_nid.uCallbackMessage = WM_TRAY;
    g_nid.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
    std::wstring tip = L"RRC：正在分享「" + win::Wide(g_set.cfg.name) + L"」";
    wcsncpy_s(g_nid.szTip, tip.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    bool ok = Shell_NotifyIconW(NIM_ADD, &g_nid) != FALSE;
    if (!ok) FWARN("tray icon not added yet (taskbar not ready?), retrying");
    return ok;
}

// Windows 11 puts new tray icons in the "^" overflow. Show ours on the taskbar once; if the user hides it later,
// that choice stays (we only do this the first time, remembered in HKCU\Software\RRC).
static bool PromoteTrayIcon() {
    HKEY rrc;
    DWORD done = 0, sz = sizeof done;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\RRC", 0, nullptr, 0, KEY_READ | KEY_WRITE, nullptr, &rrc, nullptr)) return true;
    if (!RegQueryValueExW(rrc, L"TrayPromoted", nullptr, nullptr, (BYTE*)&done, &sz) && done) {
        RegCloseKey(rrc);
        return true;
    }
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    bool found = false;
    HKEY root;
    if (!RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\NotifyIconSettings", 0, KEY_READ, &root)) {
        wchar_t name[256];
        for (DWORD i = 0;; i++) {
            DWORD n = 256;
            if (RegEnumKeyExW(root, i, name, &n, nullptr, nullptr, nullptr, nullptr)) break;
            HKEY k;
            if (RegOpenKeyExW(root, name, 0, KEY_READ | KEY_WRITE, &k)) continue;
            wchar_t path[MAX_PATH * 2] = {};
            DWORD ps = sizeof path;
            if (!RegQueryValueExW(k, L"ExecutablePath", nullptr, nullptr, (BYTE*)path, &ps)) {
                // ExecutablePath may use a known-folder GUID prefix; compare the file name and the folder tail.
                std::wstring p = path;
                if (p.size() >= 7 && _wcsicmp(p.c_str() + p.size() - 7, L"RRC.exe") == 0) {
                    DWORD one = 1;
                    RegSetValueExW(k, L"IsPromoted", 0, REG_DWORD, (BYTE*)&one, sizeof one);
                    found = true;
                }
            }
            RegCloseKey(k);
        }
        RegCloseKey(root);
    }
    if (found) {
        DWORD one = 1;
        RegSetValueExW(rrc, L"TrayPromoted", 0, REG_DWORD, (BYTE*)&one, sizeof one);
        FLOG("tray icon pinned to the taskbar");
    }
    RegCloseKey(rrc);
    return found;
}

// The main program (launcher) owns the tray icon while it runs; the host's own icon only covers the time it doesn't.
static HWND LauncherWindow() { return win::FindMainWindow(); }

static bool LauncherRunning() {
    HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\RRCLauncher");
    if (!m) return false;
    CloseHandle(m);
    return true;
}

static bool g_iconShown = false;

static void SyncTrayIcon() {
    bool want = !LauncherRunning();
    if (want && !g_iconShown) g_iconShown = AddTrayIcon();
    if (!want && g_iconShown) {
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        g_iconShown = false;
    }
}

static void OpenLauncherUnelevated() {
    // The host runs elevated; a launcher started directly from it would be elevated too (and then Explorer
    // can't drag files into it). Explorer starts it as the normal user.
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    wchar_t windir[MAX_PATH];
    UINT n = GetSystemWindowsDirectoryW(windir, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    ShellExecuteW(nullptr, L"open", (std::wstring(windir) + L"\\explorer.exe").c_str(), (L"\"" + std::wstring(self) + L"\"").c_str(), nullptr, SW_SHOWNORMAL);
}

static LRESULT CALLBACK TrayProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    static UINT taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    if (msg == taskbarCreated) {  // Explorer (re)started
        g_iconShown = false;
        SyncTrayIcon();
        return 0;
    }
    switch (msg) {
    case WM_TIMER:
        if (wp == 1) {  // every 2 s: icon present exactly when the main program isn't (also retries a failed add)
            bool before = g_iconShown;
            SyncTrayIcon();
            if (g_iconShown && !before) SetTimer(h, 2, 5000, nullptr);  // Explorer records the icon's settings shortly after
        }
        if (wp == 2 && (PromoteTrayIcon() || ++g_promoteTries > 12)) KillTimer(h, 2);
        return 0;
    case WM_TRAY:
        if (LOWORD(lp) == NIN_BALLOONUSERCLICK) {
            ShellExecuteW(nullptr, L"open", InboxDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (LOWORD(lp) == WM_RBUTTONUP || LOWORD(lp) == WM_LBUTTONUP) {
            HMENU m = CreatePopupMenu();
            AppendMenuW(m, MF_STRING, 1, L"開啟 Ruo Remote Control");
            AppendMenuW(m, MF_STRING, 2, L"開啟接收檔案的資料夾");
            AppendMenuW(m, MF_STRING, 4, (L"檢查更新（目前 v" + win::Wide(kFluxVersion) + L"）").c_str());
            AppendMenuW(m, MF_STRING, 5, L"複製網頁連線網址（iPad / 瀏覽器）");
            AppendMenuW(m, MF_STRING | (win::LoadIni(g_set.iniPath)["web_enabled"] != "0" ? MF_CHECKED : 0), 6, L"允許用瀏覽器連線");
            AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(m, MF_STRING, 3, L"停止分享這台電腦");
            POINT pt;
            GetCursorPos(&pt);
            SetForegroundWindow(h);
            int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, h, nullptr);
            DestroyMenu(m);
            wchar_t self[MAX_PATH];
            GetModuleFileNameW(nullptr, self, MAX_PATH);
            if (cmd == 1) OpenLauncherUnelevated();
            if (cmd == 4) {  // open the main window (as the normal user), then ask it to check
                OpenLauncherUnelevated();
                std::thread([] {
                    for (int i = 0; i < 50; i++, Sleep(200))
                        if (HWND w = win::FindMainWindow()) {
                            Sleep(500);
                            PostMessageW(w, RegisterWindowMessageW(L"RRC_CheckUpdate"), 0, 0);
                            return;
                        }
                }).detach();
            }
            if (cmd == 2) {
                CreateDirectoryW(InboxDir().c_str(), nullptr);
                ShellExecuteW(nullptr, L"open", InboxDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            if (cmd == 3) g_running = false;
            if (cmd == 5) {
                std::string u = win::ReadWebUrl();
                if (u.empty()) MessageBoxW(nullptr, L"網頁連線還沒準備好。需要這台電腦裝了 Tailscale 並已登入；稍等一下再試。", L"RRC", MB_OK | MB_ICONINFORMATION);
                else if (win::CopyTextToClipboard(win::Wide(u))) MessageBoxW(nullptr, (L"已複製：\n" + win::Wide(u) + L"\n\n在 iPad（開著 Tailscale）的 Safari 貼上這個網址。").c_str(), L"RRC", MB_OK | MB_ICONINFORMATION);
            }
            if (cmd == 6) {
                win::Ini ini = win::LoadIni(g_set.iniPath);
                ini["web_enabled"] = ini["web_enabled"] == "0" ? "1" : "0";
                win::SaveIni(g_set.iniPath, ini);
            }
        }
        return 0;
    case WM_TRAY_RECEIVED: {
        std::unique_ptr<std::wstring> text((std::wstring*)lp);
        if (HWND l = LauncherWindow(); l && !g_iconShown) {  // the main program shows it on its icon
            COPYDATASTRUCT cd{0x52524331 /*'RRC1'*/, (DWORD)(text->size() * sizeof(wchar_t)), (void*)text->data()};
            DWORD_PTR r = 0;
            SendMessageTimeoutW(l, WM_COPYDATA, (WPARAM)h, (LPARAM)&cd, SMTO_ABORTIFHUNG, 2000, &r);
            return 0;
        }
        g_nid.uFlags = NIF_INFO;
        wcsncpy_s(g_nid.szInfoTitle, L"RRC：收到檔案", _TRUNCATE);
        wcsncpy_s(g_nid.szInfo, text->c_str(), _TRUNCATE);
        g_nid.dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON;
        Shell_NotifyIconW(NIM_MODIFY, &g_nid);
        g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
        return 0;
    }
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void CreateTray() {
    WNDCLASSW wc{};
    wc.lpfnWndProc = TrayProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"FluxHostTray";
    RegisterClassW(&wc);
    g_tray = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, nullptr, nullptr, wc.hInstance, nullptr);
    // The host is elevated and Explorer is not: let Explorer's tray callbacks and its "TaskbarCreated" broadcast
    // through UIPI, or clicks on the icon do nothing and the icon never comes back after Explorer restarts.
    ChangeWindowMessageFilterEx(g_tray, WM_TRAY, MSGFLT_ALLOW, nullptr);
    ChangeWindowMessageFilterEx(g_tray, RegisterWindowMessageW(L"TaskbarCreated"), MSGFLT_ALLOW, nullptr);
    // Right after logon the taskbar may not exist yet: keep trying until the icon is in.
    SyncTrayIcon();
    SetTimer(g_tray, 1, 2000, nullptr);
    if (g_iconShown) SetTimer(g_tray, 2, 5000, nullptr);
}

static void OnFilesReceived(uint32_t peer, const std::vector<std::wstring>& items) {
    std::string from;
    {
        std::lock_guard<std::mutex> lk(g_namesMu);
        from = g_clientNames.count(peer) ? g_clientNames[peer] : "遠端裝置";
    }
    std::wstring text = L"來自「" + win::Wide(from) + L"」：" + std::to_wstring(items.size()) + L" 個項目";
    if (items.size() == 1) text += L"\n" + items[0].substr(items[0].find_last_of(L'\\') + 1);
    std::wstring in = InboxDir();
    text += L"\n已存到「" + in.substr(in.find_last_of(L'\\') + 1) + L"」（點這裡開啟）";
    if (g_tray) PostMessageW(g_tray, WM_TRAY_RECEIVED, 0, (LPARAM) new std::wstring(text));
}

// ---------------------------------------------------------------- remote update

static bool LooksLikeFlux(const std::wstring& path) {
    DWORD dummy = 0, size = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!size) return false;
    std::vector<uint8_t> buf(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, buf.data())) return false;
    wchar_t* product = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\StringFileInfo\\040404b0\\ProductName", (void**)&product, &len) || !product) return false;
    // A one-way PC only ever takes the one-way build, and a full PC never turns into one by a push.
    if (kOwsBuild) return wcscmp(product, L"RRC_ows") == 0;
    return wcscmp(product, L"RRC") == 0 || wcscmp(product, L"Flux") == 0;
}

// A client pushed a new Flux.exe: swap it in (a running exe can be renamed, not overwritten) and restart.
static bool AllowRemoteUpdate() { return win::LoadIni(g_set.iniPath)["allow_remote_update"] != "0"; }

static void ApplyUpdate(uint32_t peer, const std::wstring& newExe) {
    auto status = [peer](uint8_t st, const char* msg) {
        Writer w;
        w.U16(proto::MSG_UPDATE_STATUS).U8(st).Str16(msg);
        g_host.SendMessage(peer, proto::STREAM_CONTROL, w);
    };
    if (!AllowRemoteUpdate()) {
        FWARN("update rejected: remote update is turned off on this PC");
        DeleteFileW(newExe.c_str());
        Writer w;
        w.U16(proto::MSG_UPDATE_STATUS).U8(2).Str16("這台電腦關閉了遠端更新");
        g_host.SendMessage(peer, proto::STREAM_CONTROL, w);
        return;
    }
    if (!LooksLikeFlux(newExe)) {
        FWARN("update rejected: not an RRC executable");
        DeleteFileW(newExe.c_str());
        status(2, "收到的檔案不是 RRC 程式，已拒絕");
        return;
    }
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring old = std::wstring(self) + L".old";
    // The previous backup may still be running (an RRC window opened before the last update): pick a new name.
    if (!DeleteFileW(old.c_str()) && GetFileAttributesW(old.c_str()) != INVALID_FILE_ATTRIBUTES)
        old += L"-" + std::to_wstring(GetTickCount64());
    if (!MoveFileExW(self, old.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        FWARN("update: cannot move the running exe aside (%lu)", GetLastError());
        status(2, "無法替換執行檔（權限不足？）");
        return;
    }
    if (!MoveFileExW(newExe.c_str(), self, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        FWARN("update: cannot put the new exe in place (%lu), rolling back", GetLastError());
        MoveFileExW(old.c_str(), self, MOVEFILE_REPLACE_EXISTING);
        status(2, "無法放入新版本，已還原");
        return;
    }
    FLOG("update installed by client %u, restarting", peer);
    status(1, "更新完成，主機正在重新啟動（幾秒後重新連線即可）");
    Sleep(500);
    STARTUPINFOW si{sizeof si};
    PROCESS_INFORMATION pi{};
    std::wstring line = L"\"" + std::wstring(self) + L"\" --background --restarted " + std::to_wstring(GetCurrentProcessId());
    if (CreateProcessW(self, line.data(), nullptr, nullptr, FALSE, DETACHED_PROCESS, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    g_running = false;
}

static BOOL WINAPI OnCtrl(DWORD) {
    g_running = false;
    return TRUE;
}

static void OnClientJoined(const HostEndpoint::ClientInfo& ci) {
    {
        std::lock_guard<std::mutex> lk(g_cmu);
        g_clients[ci.connId] = ClientState{ci.connId, ci.caps, true};
    }
    if (g_clip) g_clip->AddClient(ci.connId);
    {
        std::lock_guard<std::mutex> lk(g_namesMu);
        g_clientNames[ci.connId] = ci.name;
        g_connectStartMs[ci.connId] = (uint64_t)GetTickCount64();
    }
    win::AppendAudit("客體(被控制) <- '" + ci.name + "' 連線");
    Writer info;
    info.U16(proto::MSG_HOST_INFO).Str8(kFluxVersion).U8(AllowRemoteUpdate() ? 1 : 0);
    g_host.SendMessage(ci.connId, proto::STREAM_CONTROL, info);
    SendInputMode(ci.connId);
    FLOG("client '%s' caps: %u fps, limit %ux%u, max %u kbps, mode %u, codecs %u pref %u", ci.name.c_str(), ci.caps.fps,
         ci.caps.maxW, ci.caps.maxH, ci.caps.maxKbps, ci.caps.mode, ci.caps.codecs, ci.caps.codecPref);
}

static void OnClientLeft(uint32_t id) {
    {
        std::lock_guard<std::mutex> lk(g_statMu);
        g_statSubs.erase(id);
        UpdateMonitorLevel();
    }
    g_input.ReleaseAll(id);
    g_pads.ReleaseConn(id);
    if (g_clip) g_clip->RemoveClient(id);
    {
        std::lock_guard<std::mutex> lk(g_namesMu);
        auto nit = g_clientNames.find(id);
        auto tit = g_connectStartMs.find(id);
        if (nit != g_clientNames.end()) {
            uint64_t secs = tit != g_connectStartMs.end() ? (GetTickCount64() - tit->second) / 1000 : 0;
            win::AppendAudit("客體(被控制) <- '" + nit->second + "' 斷線 (連線 " + std::to_string(secs) + " 秒)");
        }
        g_clientNames.erase(id);
        g_connectStartMs.erase(id);
    }
    std::lock_guard<std::mutex> lk(g_cmu);
    g_clients.erase(id);
}

// ---------------------------------------------------------------- web gateway (browsers, e.g. an iPad's Safari)

static std::vector<std::string> SplitList(const std::string& v) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : v + ",") {
        if (c == ',' || c == ';' || c == ' ') {
            if (!cur.empty()) out.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    return out;
}

static void StartWeb() {
    win::Ini ini = win::LoadIni(g_set.iniPath);
    if (ini["web_enabled"] == "0") {
        FLOG("web: off (web_enabled=0 in host.ini)");
        return;
    }
    uint16_t port = (uint16_t)std::atoi(ini["web_port"].empty() ? "47902" : ini["web_port"].c_str());
    uint16_t httpsPort = (uint16_t)std::atoi(ini["web_https_port"].empty() ? "8443" : ini["web_https_port"].c_str());
    HostEndpoint::VirtualSink sink;
    sink.video = [](const EncodedFrame& f) { g_web.OnVideo(f); };
    sink.message = [](uint32_t id, uint8_t stream, const Writer& w) { g_web.OnMessage(id, stream, w); };
    sink.fast = [](uint32_t id, const Writer& w) { g_web.OnFast(id, w); };
    g_host.SetVirtualSink(sink);
    WebGate::Hooks h;
    h.policy = [] {
        win::Ini i = win::LoadIni(g_set.iniPath);
        WebGate::Policy p;
        p.enabled = i["web_enabled"] != "0";
        p.owned = !i["owner_sub"].empty();
        p.ownerEmail = i["owner_email"];
        p.users = SplitList(i["web_users"]);
        p.password = i["password"];
        return p;
    };
    h.info = [] { return WebGate::Info{g_set.cfg.name, g_set.cfg.hostId, kFluxVersion}; };
    h.join = [](uint32_t id, const std::string& name) {
        if (win::LoadIni(g_set.iniPath)["allow_mobile_clients"] == "0") return false;  // browsers count as phones/tablets
        HostEndpoint::ClientInfo ci;
        ci.connId = id;
        ci.name = name;
        ci.path = "web";
        ci.caps.codecs = proto::CODEC_H264;  // WebCodecs in Safari: H.264 is the one that always works
        ci.caps.fps = 60;
        ci.caps.maxKbps = 20000;
        ci.caps.mode = proto::MODE_BALANCED;
        ci.caps.deviceKind = proto::DEVICE_MOBILE;
        OnClientJoined(ci);
        return true;
    };
    h.leave = [](uint32_t id) { OnClientLeft(id); };
    h.message = [](uint32_t id, uint8_t stream, const uint8_t* m, size_t n) { OnMessage(id, stream, m, n); };
    h.fast = [](uint32_t id, const uint8_t* p, size_t n) { g_pads.Update(id, p, n); };
    h.requestKey = [] {
        std::lock_guard<std::mutex> lk(g_lossMu);
        g_losses.push_back(0xffffffffu);
    };
    h.bitrate = [](uint32_t kbps) {
        g_webKbps = kbps;
        RecomputeTargetKbps();
    };
    h.browser = [](const std::string& token, const std::string& user, std::string* code) -> int {
        if (!trustsync::Active()) return kOwsBuild ? 7 : 0;  // a one-way PC takes nobody before it is approved itself
        uint8_t subj[32];
        trustsync::WebSubject(token, g_set.cfg.identity.pk, subj);
        if (token.size() >= 32 && trustsync::Valid(subj, trust::ROLE_WEB)) return 0;
        if (token.size() < 32) return 7;  // an old cached page: no token, nothing to approve
        // Ask the owner's controllers to approve this browser (at most once per 10 minutes per browser).
        static std::mutex mu;
        static std::map<std::string, std::pair<uint64_t, std::string>> asked;
        std::lock_guard<std::mutex> lk(mu);
        uint64_t now = NowMs();
        if (!asked.count(token) && asked.size() >= 32) {  // every new token writes a request to the account: limit them
            for (auto it = asked.begin(); it != asked.end();) it = now - it->second.first > 600000 ? asked.erase(it) : std::next(it);
            if (asked.size() >= 32) return 7;
        }
        auto& a = asked[token];
        if (a.second.empty() || now - a.first > 600000) {
            std::wstring err;
            std::string c = trustsync::Request(trustsync::KIND_WEB, subj, g_set.cfg.identity.pk, "網頁 · " + user + " → " + g_set.cfg.name, &err);
            if (c.empty()) FWARN("web: could not ask for approval: %s", win::Utf8(err).c_str());
            else a = {now, c};
        }
        *code = a.second;
        g_regRefresh = true;  // pick up the certificate soon after it is approved
        return 7;
    };
    h.oneWay = kOwsBuild;
    std::thread([port, httpsPort, h] {
        // Right after an update the old process may still be letting go of the port: keep trying.
        while (g_running && !g_web.Start(port, h)) Sleep(5000);
        if (!g_running) return;
        FLOG("web: listening on 127.0.0.1:%u (published to the tailnet with `tailscale serve`, https port %u)", port, httpsPort);
        bool logged = false;
        std::string lastWhy;
        while (g_running) {
            std::string why;
            std::string url = WebGate::EnsureTailscaleServe(port, httpsPort, &why);
            if (!url.empty()) {
                {
                    std::lock_guard<std::mutex> lk(g_webUrlMu);
                    g_webUrl = url;
                }
                win::WriteWebUrl(url);
                FLOG("web: iPad / browser address: %s", url.c_str());
                break;
            }
            if (!logged || why != lastWhy) FWARN("web: not published to the tailnet yet (%s); retrying every minute", why.c_str());
            logged = true;
            lastWhy = why;
            for (int i = 0; i < 60 && g_running; i++) Sleep(1000);
        }
    }).detach();
}

int HostMain(int argc, wchar_t** argv) {
    // Windows-subsystem exe: no console unless run interactively (auto-start runs with --background).
    bool background = false;
    for (int i = 1; i < argc; i++)
        if (!wcscmp(argv[i], L"--background")) background = true;
    if (!background && AllocConsole()) {
        freopen("CONOUT$", "w", stdout);
        freopen("CONOUT$", "w", stderr);
    }
    bool restarted = false;
    DWORD oldPid = 0;
    for (int i = 1; i < argc; i++)
        if (!wcscmp(argv[i], L"--restarted")) {
            restarted = true;
            if (i + 1 < argc && iswdigit(argv[i + 1][0])) oldPid = (DWORD)_wtoi(argv[i + 1]);
        }
    // After a remote update the old process is still shutting down. Wait for it; if it is stuck (still busy with
    // something), end it -- giving up here used to leave the PC with no host at all until the next logon.
    if (restarted && oldPid) {
        if (HANDLE old = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, FALSE, oldPid)) {
            if (WaitForSingleObject(old, 15000) == WAIT_TIMEOUT) TerminateProcess(old, 0);
            WaitForSingleObject(old, 5000);
            CloseHandle(old);
        }
    }
    bool already = false;
    HANDLE instance = win::CreateHostMutex(&already);
    for (int i = 0; restarted && already && i < 150; i++) {
        CloseHandle(instance);
        Sleep(200);
        instance = win::CreateHostMutex(&already);
    }
    if (!already) win::InitLogging("host", !background);  // (a second instance must not truncate the log)
    if (!already) win::CleanupOldVersions(restarted);  // update backups, Flux-era leftovers; settings stay
    if (!already) FLOG("RRC %s host starting%s", kFluxVersion, restarted ? " (after update)" : "");
    if (!already) {
        // Diagnostic for the secure-input feature: if this is 0, UAC doesn't switch to the secure desktop here at
        // all (a local policy choice), which is why that detection path alone can miss it -- see secureinput.cpp.
        DWORD v = 1, sz = sizeof v, type = REG_DWORD;
        LSTATUS st = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                                   L"PromptOnSecureDesktop", RRF_RT_REG_DWORD, &type, &v, &sz);
        FLOG("UAC secure desktop switch: %s", st == ERROR_SUCCESS ? (v ? "on" : "OFF (policy disabled)") : "on (default; no policy override)");
    }
    if (already) {
        if (!background) {
            printf("\n  RRC 主機已經在背景執行中（這台電腦已在分享）。\n  要停止請在 RRC 主控介面取消「分享這台電腦」。\n\n  按 Enter 關閉…");
            getchar();
        }
        return 0;
    }
    HANDLE quit = win::CreateHostQuitEvent();
    ResetEvent(quit);  // a stop request aimed at a previous instance must not stop us
    std::thread([quit] {
        WaitForSingleObject(quit, INFINITE);
        FLOG("stop requested");
        g_running = false;
    }).detach();
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    win::RealtimeTiming();
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);  // keep up with a game at 100% CPU
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    NetInit();
    LoadSettings(argc, argv);
    if (!NvEncoder::Available()) FWARN("NVENC unavailable: this build needs an NVIDIA GPU to stream");

    HostEndpoint::Callbacks cb;
    cb.onTrustBundle = [](const uint8_t pk[32], const std::string& bundle, bool pairing) {
        // Pairing (connection code) exists only on a one-way PC; a full PC takes certificates under its own root only.
        return trustsync::AcceptBundle(pk, bundle, pairing && kOwsBuild);
    };
    cb.isTrusted = [](const uint8_t pk[32]) {
        std::string hex = Hex(pk, 32);
        if (!trustsync::Active()) {  // (under signed control a password / LAN pairing proves nothing on its own)
            std::lock_guard<std::mutex> lk(g_trustMu);
            if (g_trusted.count(hex)) return true;
        }
        if (trustsync::Active()) {
            // Signed control: only a device with a valid controller certificate (chain to the pinned account root).
            // Being listed in the account's Drive proves nothing -- a one-way PC can write there too.
            if (trustsync::Valid(pk, trust::ROLE_CONTROLLER)) return true;
            uint64_t now = NowMs();
            if (now - g_regAskedMs > 3000) {
                g_regAskedMs = now;
                g_regRefresh = true;
            }
            FWARN("access: device %s... has no controller certificate -- refused", hex.substr(0, 8).c_str());
            return false;
        }
        if (kOwsBuild) return false;  // a one-way PC that is not approved yet accepts nobody
        if (g_owned) {
            {
                std::lock_guard<std::mutex> lk(g_regMu);
                if (g_registry.count(hex)) return true;
            }
            // Unknown device on a locked host: look at the owner's device list again soon (it may just have registered).
            uint64_t now = NowMs();
            if (now - g_regAskedMs > 3000) {
                g_regAskedMs = now;
                g_regRefresh = true;
            }
        }
        return false;
    };
    cb.addTrusted = [](const uint8_t pk[32], const std::string& name) {
        std::lock_guard<std::mutex> lk(g_trustMu);
        std::string clean = name;
        std::replace(clean.begin(), clean.end(), '\n', ' ');
        g_trusted[Hex(pk, 32)] = clean;
        win::SaveIni(g_set.trustPath, g_trusted);
        FLOG("paired new device '%s'", clean.c_str());
    };
    cb.onClientJoined = OnClientJoined;
    cb.onClientLeft = OnClientLeft;
    cb.onMessage = OnMessage;
    cb.onLoss = [](uint32_t, uint32_t first) {
        std::lock_guard<std::mutex> lk(g_lossMu);
        g_losses.push_back(first);
    };
    cb.onBitrate = [](uint32_t kbps) {
        g_udpKbps = kbps;
        RecomputeTargetKbps();
    };
    cb.onFast = [](uint32_t conn, const uint8_t* p, size_t n) { g_pads.Update(conn, p, n); };

    g_clip = std::make_unique<HostClipboard>(&g_host);
    g_clip->SetDirections(g_set.clipSend, g_set.clipRecv);
    g_clip->SetUpdateHandler(ApplyUpdate);  // checks the (live) setting itself
    g_clip->SetReceivedHandler(OnFilesReceived);
    if (!g_host.Start(g_set.cfg, cb)) {
        FWARN("cannot open the network socket");
        return 1;
    }
    ApplyAccessPolicy();
    if (!kOwsBuild) StartWeb();  // a one-way PC has no browser access (it has no account to approve browsers with)
    std::string lan;
    for (auto& a : LocalAddrs(g_host.Port())) lan += (lan.empty() ? "" : "  ") + a.Str();
    FLOG("sharing as '%s' (ID %s), LAN %s, LAN trust %s", g_set.cfg.name.c_str(), g_set.cfg.hostId.c_str(), lan.c_str(),
         g_set.cfg.lanTrust ? "on" : "off");
    if (!background) {
        printf("\n  ┌──────────────────────────────────────────────┐\n");
        printf("  │  Ruo Remote Control 主機                     │\n");
        printf("  │  主機 ID : %-34s│\n", g_set.cfg.hostId.c_str());
        printf("  │  密碼    : %-34s│\n", g_set.cfg.password.c_str());
        printf("  └──────────────────────────────────────────────┘\n");
        printf("  區網位址 : %s\n  區網信任 : %s\n  信令伺服器: %s\n  設定檔   : %s\n\n", lan.c_str(),
               g_set.cfg.lanTrust ? "開（同一網段的裝置免密碼）" : "關",
               g_set.cfg.server.empty() ? "（未設定，只能區網或直連）" : g_set.cfg.server.c_str(), win::Utf8(g_set.iniPath).c_str());
        SetConsoleCtrlHandler(OnCtrl, TRUE);
    }
    win::SysMonitor::Callbacks mcb;
    mcb.onSummary = [](const SysSummary& s) {
        Writer w;
        WriteSummary(w, s);
        SendStats(proto::MSG_STATS, 1, w);
    };
    mcb.onDetail = [](const SysDetail& d) {
        Writer w;
        WriteDetail(w, d);
        SendStats(proto::MSG_STATS_DETAIL, 2, w);
    };
    g_mon = std::make_unique<win::SysMonitor>(mcb);
    CreateTray();
    std::thread stream(StreamThread);
    std::thread audio(AudioThread);
    std::thread watch(StallWatch);
    std::thread registry(RegistryThread);
    if (kOwsBuild) std::thread(OwsPairThread).detach();
    if (kOwsBuild) {
        // A one-way PC has no launcher to update it and refuses pushed full builds: it fetches RRC_ows.exe itself.
        std::thread([] {
            uint64_t next = NowMs() + 120000;
            while (g_running) {
                SleepUs(1000000);
                if (NowMs() < next) continue;
                next = NowMs() + 6ull * 3600 * 1000;
                win::gh::Release rel;
                std::wstring err;
                if (!win::gh::Latest(win::gh::LoadToken(), &rel, &err, "RRC_ows.exe")) {
                    FWARN("update check: %s", win::Utf8(err).c_str());
                    continue;
                }
                if (!win::VersionNewer(rel.version, kFluxVersion)) continue;
                std::wstring path = win::ExeDir() + L"\\RRC.update.exe";
                if (!win::gh::Download(win::gh::LoadToken(), rel, path, &err)) {
                    FWARN("update download: %s", win::Utf8(err).c_str());
                    continue;
                }
                FLOG("update: RRC_ows %s downloaded, installing", rel.version.c_str());
                ApplyUpdate(0, path);
            }
        }).detach();
    }
    g_clip->RunMessageLoop(g_running);  // clipboard listener needs a window + message loop on this thread
    stream.join();
    audio.join();
    watch.join();
    registry.join();
    g_mon.reset();
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    g_clip.reset();
    g_web.Stop();
    g_host.Stop();
    CloseHandle(instance);
    return 0;
}
