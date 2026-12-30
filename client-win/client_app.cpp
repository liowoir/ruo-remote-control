// Flux Windows client: launcher (LAN discovery, saved hosts, settings) + any number of remote sessions,
// each in its own window with its own connection, decoder and renderer.
#include "../core/client.h"
#include "../win/clipboard_sync.h"
#include "../win/darkui.h"
#include "../win/ghupdate.h"
#include "../win/googleauth.h"
#include "../win/trustsync.h"
#include "../win/sysmon.h"
#include "../win/winutil.h"
#include "../host/webgate.h"
#include "../core/sysstats.h"
#include "client_app.h"
#include "resmon_view.h"
#include "audio_out.h"
#include "decoder.h"
#include "renderer.h"
#include <algorithm>
#include <commctrl.h>
#include <condition_variable>
#include <deque>
#include <set>
#include <shellapi.h>
#include <shobjidl.h>
#include <timeapi.h>
#include <uxtheme.h>
#include <windowsx.h>
#include <xinput.h>

using namespace flux;

// trust_ui.cpp; sample: only show what a request looks like (--ui-test)
void TrustUiStart(HINSTANCE inst, const flux::Identity& device, const std::wstring& hostIniPath, HWND mainWnd, int panelTop, bool sample);
std::wstring TrustUiStatus();

namespace {

// Hosts that may push files / updates to us: approved FULL computers (signed control), or anyone while the account
// does not use signed control yet. A one-way computer is never in here. Filled when a connection's host key is verified.
std::mutex g_pushOkMu;
std::set<uint32_t> g_pushOk;

enum : UINT {
    WM_FLUX_STATE = WM_APP + 10,  // launcher: wParam session, lParam state | reason << 8
    WM_FLUX_FOUND,                // launcher: lParam DiscoveredHost*
    WM_FLUX_MSG,                  // launcher: wParam session, lParam std::vector<uint8_t>* control message
    WM_FLUX_CURSOR,               // launcher: wParam session, lParam visible
    WM_FLUX_HOSTKEY,              // launcher: wParam session, lParam std::array<uint8_t,32>*
    WM_FLUX_TOAST,                // stream window: lParam std::wstring*
    WM_FLUX_TRAYICON,             // launcher: tray icon callback
    WM_FLUX_SHOW,                 // launcher: a second start asked us to come forward
    WM_FLUX_SELFUPDATE,           // launcher: lParam std::wstring* downloaded RRC.update.exe (檢查更新)
    WM_FLUX_GHRESULT,             // launcher: lParam GhResult* (GitHub update check finished)
    WM_FLUX_GOOGLE,               // launcher: lParam GoogleResult* (Google sign-in finished)
};
enum {
    IDC_LIST = 100, IDC_TARGET, IDC_PASSWORD, IDC_REMEMBER, IDC_CONNECT, IDC_SERVER, IDC_STATUS, IDC_SHARE, IDC_SETTINGS,
    IDC_LOGS, IDC_INSTALL, IDC_DROP, IDC_SENDTO, IDC_SENDTEXT, IDC_PROGRESS, IDC_LOCALRES, IDC_TAB_REMOTE, IDC_TAB_SETTINGS, IDC_TAB_PHONE,
    // settings dialog
    IDS_FPS = 200, IDS_RES, IDS_MBPS, IDS_FIXED, IDS_MODE, IDS_CODEC, IDS_CLIPSEND, IDS_CLIPRECV, IDS_SYSKEYS, IDS_AUDIO, IDS_APPLY, IDS_CLOSE, IDS_NAME,
    IDS_INBOX, IDS_INBOX_PICK, IDS_INBOX_DEFAULT, IDS_INBOX_OPEN, IDS_AUTOSTART, IDS_SHARE2, IDS_ALLOWUPD, IDS_STATUS, IDS_CHECKUPD, IDS_MINMBPS, IDS_GHTOKEN, IDS_GHSAVE,
    IDS_GHLABEL, IDS_GSTATUS, IDS_GSIGNIN, IDS_GOWNER, IDS_SECUREUAC,
    IDS_HK_FULL, IDS_HK_MOUSE, IDS_HK_STATS, IDS_HK_DISP, IDS_HK_SET, IDS_HK_DISC, IDS_ALLOWPC, IDS_ALLOWMOBILE, IDS_MULTIWIN,
};

// ---------------------------------------------------------------- settings

struct Settings {
    int fps = 60;     // 0 = follow this monitor
    int res = 0;      // index into kRes
    int maxMbps = 150;
    bool fixed = false;
    int mode = proto::MODE_BALANCED;
    int codec = proto::PREF_AUTO;
    bool clipSend = true, clipRecv = true;
    bool sysKeys = true;  // Alt+Tab / Win / Ctrl+Esc go to the remote while its window is in front
    bool audio = true;    // play the remote PC's sound
    bool multiWindow = false;  // allow several windows to the same PC (off: 連線 again brings the open one forward)
    int minMbps = 20;     // adaptive bitrate never goes below this
    // Ctrl+Alt+Shift+<letter> shortcuts. This is a setting of the PC you're sitting at (the one running the
    // keyboard hook below), not of whatever host you're connected to -- every remote session on this PC shares it.
    wchar_t hkFullscreen = L'F', hkMouse = L'M', hkStats = L'S', hkDisplay = L'D', hkSettings = L'O', hkDisconnect = L'Q';
};
const int kFps[] = {0, 30, 60, 90, 120, 144, 165, 240};
const wchar_t* kFpsNames[] = {L"跟隨這台螢幕", L"30", L"60", L"90", L"120", L"144", L"165", L"240"};
struct Res { const wchar_t* name; int w, h; };
const Res kRes[] = {{L"跟隨這台螢幕", -1, -1}, {L"不縮放（主機原始解析度）", 0, 0}, {L"3840 × 2160 (4K)", 3840, 2160},
                    {L"2560 × 1440", 2560, 1440}, {L"1920 × 1080", 1920, 1080}, {L"1280 × 720", 1280, 720}};
const wchar_t* kModeNames[] = {L"低延遲（畫質較差）", L"平衡（建議）", L"高畫質（延遲稍高）"};
const wchar_t* kCodecNames[] = {L"自動（優先 HEVC）", L"H.264", L"HEVC (H.265)"};

struct SavedHost {
    std::string identity, name, id, addr;
    int kind = 0;  // 0 = PC, 1 = phone
};

HINSTANCE g_inst;
HWND g_launcher, g_list, g_status, g_settingsWnd;
win::Ini g_ini;
std::wstring g_iniPath, g_hostsPath;
std::vector<SavedHost> g_saved;
Identity g_identity;
Settings g_set;
std::atomic<bool> g_hevcOk{false};
std::unique_ptr<win::ClipboardSync> g_clip;
ClientEndpoint g_disco;  // LAN discovery only
std::vector<DiscoveredHost> g_found;
std::map<std::string, uint64_t> g_foundSeen;
std::mutex g_tsMu;
std::vector<std::string> g_tsPeers;  // the tailnet's other online computers (asked directly when connecting by ID)
HHOOK g_kbHook;
std::thread g_padThread;
std::atomic<bool> g_appRunning{true};
bool g_autoUpdate = false;  // --update <target>: push our exe after connecting, then quit
std::unique_ptr<flux::AudioOut> g_audio;  // remote sound
std::wstring g_uiTest;
std::string g_uiStream;  // --ui-test <prefix> <ip>: also stream from <ip> into an off-screen window (muted)
bool g_startHidden = false;  // --tray: started at logon, stay in the tray
bool g_balloonOpensInbox = false;
HWND g_settingsPage = nullptr;
HWND g_phonePage = nullptr;
std::vector<HWND> g_remotePage;  // the 「遠端電腦」 tab's controls
int g_tab = 0;
NOTIFYICONDATAW g_nidL{sizeof(NOTIFYICONDATAW)};
bool g_quitting = false;  // true: WM_CLOSE really exits (tray 「結束」, helpers); false: it hides to the tray
bool g_trayHintShown = false;
HANDLE g_single = nullptr;     // single-instance mutex (released when restarting into a new version)
bool g_selfUpdating = false;   // closing to restart as the new version: no "還有連線" question
uint32_t g_updateFrom = 0;     // the session we asked for an update; only its file is accepted
void CheckForUpdates(bool quietIfNone);
void StartGitHubCheck(bool manual);
void RegisterThisDevice();
struct GoogleResult {  // Google sign-in finished (worker thread -> launcher)
    gauth::Account acc;
    std::wstring err;
    bool regOk = false;  // this PC's device key is now in the account's Drive device list
    std::wstring regErr;
};
std::atomic<bool> g_googleBusy{false};
std::wstring HostIniPath();
void SetPageStatus(const std::wstring& t);
bool StreamWindowOpen();
void InstallSelfUpdate(const std::wstring& path);

bool HasArg(const wchar_t* arg) {
    int n = 0;
    wchar_t** v = CommandLineToArgvW(GetCommandLineW(), &n);
    bool found = false;
    for (int i = 1; i < n; i++)
        if (!wcscmp(v[i], arg)) found = true;
    LocalFree(v);
    return found;
}      // --ui-test <prefix>: run off-screen (never activated), save screenshots, quit

void HideForTest(HWND w) {
    SetWindowLongPtrW(w, GWL_EXSTYLE, GetWindowLongPtrW(w, GWL_EXSTYLE) | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE);
    SetWindowPos(w, HWND_BOTTOM, -7000, -7000, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
}

void SaveWindowBmp(HWND w, const std::wstring& path) {
    RECT rc;
    GetWindowRect(w, &rc);
    int W = rc.right - rc.left, H = rc.bottom - rc.top;
    HDC wdc = GetDC(nullptr), dc = CreateCompatibleDC(wdc);
    HBITMAP bmp = CreateCompatibleBitmap(wdc, W, H);
    SelectObject(dc, bmp);
    PrintWindow(w, dc, PW_RENDERFULLCONTENT);
    BITMAPINFOHEADER bi{sizeof bi, W, -H, 1, 32, BI_RGB};
    std::vector<uint8_t> px((size_t)W * H * 4);
    GetDIBits(dc, bmp, 0, H, px.data(), (BITMAPINFO*)&bi, DIB_RGB_COLORS);
    BITMAPFILEHEADER fh{0x4d42, (DWORD)(sizeof fh + sizeof bi + px.size()), 0, 0, sizeof fh + sizeof bi};
    if (FILE* f = _wfopen(path.c_str(), L"wb")) {
        fwrite(&fh, sizeof fh, 1, f);
        fwrite(&bi, sizeof bi, 1, f);
        fwrite(px.data(), 1, px.size(), f);
        fclose(f);
    }
    DeleteObject(bmp);
    DeleteDC(dc);
    ReleaseDC(nullptr, wdc);
}
bool g_exitWhenSent = false;  // --send ... --exit-when-done
std::vector<std::string> g_sendTargets;  // send-to combo index -> "id or ip"
HWND g_sendCombo, g_sendText, g_sendBar;

void LoadSettings() {
    std::wstring dir = win::AppDataDir();
    g_iniPath = dir + L"\\client.ini";
    g_hostsPath = dir + L"\\hosts.ini";
    g_ini = win::LoadIni(g_iniPath);
    uint8_t seed[32];
    if (!FromHex(g_ini["identity"], seed, 32)) {
        RandomBytes(seed, 32);
        g_ini["identity"] = Hex(seed, 32);
    }
    if (g_ini["device_name"].empty()) g_ini["device_name"] = win::ComputerName();
    auto num = [&](const char* k, int def) { return g_ini.count(k) && !g_ini[k].empty() ? atoi(g_ini[k].c_str()) : def; };
    g_set.fps = num("fps", 60);
    g_set.res = std::clamp(num("res", 0), 0, (int)std::size(kRes) - 1);
    g_set.maxMbps = std::clamp(num("max_mbps", 150), 2, 1000);
    g_set.fixed = num("fixed_bitrate", 0) != 0;
    g_set.mode = std::clamp(num("mode", 1), 0, 2);
    g_set.codec = std::clamp(num("codec", 0), 0, 2);
    g_set.clipSend = num("clip_send", 1) != 0;
    g_set.clipRecv = num("clip_recv", 1) != 0;
    g_set.sysKeys = num("sys_keys", 1) != 0;
    g_set.audio = num("audio", 1) != 0;
    g_set.multiWindow = num("multi_window", 0) != 0;
    g_set.minMbps = std::clamp(num("min_mbps", 20), 0, 1000);
    auto key = [&](const char* k, wchar_t def) {
        if (!g_ini.count(k) || g_ini[k].empty()) return def;
        wchar_t c = (wchar_t)towupper((wint_t)(unsigned char)g_ini[k][0]);
        return (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') ? c : def;
    };
    g_set.hkFullscreen = key("hotkey_fullscreen", L'F');
    g_set.hkMouse = key("hotkey_mouse", L'M');
    g_set.hkStats = key("hotkey_stats", L'S');
    g_set.hkDisplay = key("hotkey_display", L'D');
    g_set.hkSettings = key("hotkey_settings", L'O');
    g_set.hkDisconnect = key("hotkey_disconnect", L'Q');
    win::SaveIni(g_iniPath, g_ini);
    g_identity = Identity::FromSeed(seed);
    for (auto& [k, v] : win::LoadIni(g_hostsPath)) {
        SavedHost h{k};
        size_t a = v.find('|'), b = v.find('|', a + 1);
        if (a == std::string::npos || b == std::string::npos) continue;
        h.name = v.substr(0, a);
        h.id = v.substr(a + 1, b - a - 1);
        size_t c = v.find('|', b + 1);
        h.addr = v.substr(b + 1, c == std::string::npos ? std::string::npos : c - b - 1);
        if (c != std::string::npos) h.kind = atoi(v.c_str() + c + 1);
        g_saved.push_back(h);
    }
}

void SaveSettings() {
    g_ini["fps"] = std::to_string(g_set.fps);
    g_ini["res"] = std::to_string(g_set.res);
    g_ini["max_mbps"] = std::to_string(g_set.maxMbps);
    g_ini["fixed_bitrate"] = g_set.fixed ? "1" : "0";
    g_ini["mode"] = std::to_string(g_set.mode);
    g_ini["codec"] = std::to_string(g_set.codec);
    g_ini["clip_send"] = g_set.clipSend ? "1" : "0";
    g_ini["clip_recv"] = g_set.clipRecv ? "1" : "0";
    g_ini["sys_keys"] = g_set.sysKeys ? "1" : "0";
    g_ini["audio"] = g_set.audio ? "1" : "0";
    g_ini["multi_window"] = g_set.multiWindow ? "1" : "0";
    g_ini["min_mbps"] = std::to_string(g_set.minMbps);
    g_ini["hotkey_fullscreen"] = std::string(1, (char)g_set.hkFullscreen);
    g_ini["hotkey_mouse"] = std::string(1, (char)g_set.hkMouse);
    g_ini["hotkey_stats"] = std::string(1, (char)g_set.hkStats);
    g_ini["hotkey_display"] = std::string(1, (char)g_set.hkDisplay);
    g_ini["hotkey_settings"] = std::string(1, (char)g_set.hkSettings);
    g_ini["hotkey_disconnect"] = std::string(1, (char)g_set.hkDisconnect);
    win::SaveIni(g_iniPath, g_ini);
}

void SaveHosts() {
    win::Ini out;
    for (auto& h : g_saved) out[h.identity] = h.name + "|" + h.id + "|" + h.addr + "|" + std::to_string(h.kind);
    win::SaveIni(g_hostsPath, out);
}

ClientCaps MakeCaps(HMONITOR mon, bool keepAwake = false) {
    MONITORINFOEXW mi{};
    mi.cbSize = sizeof mi;
    GetMonitorInfoW(mon ? mon : MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY), &mi);
    DEVMODEW dm{};
    dm.dmSize = sizeof dm;
    EnumDisplaySettingsW(mi.szDevice, ENUM_CURRENT_SETTINGS, &dm);
    ClientCaps c;
    c.codecs = proto::CODEC_H264 | (g_hevcOk ? proto::CODEC_HEVC : 0);
    c.fps = (uint16_t)(g_set.fps ? g_set.fps : std::clamp<DWORD>(dm.dmDisplayFrequency, 30, 240));
    const Res& r = kRes[g_set.res];
    c.maxW = (uint16_t)(r.w < 0 ? dm.dmPelsWidth : r.w);
    c.maxH = (uint16_t)(r.h < 0 ? dm.dmPelsHeight : r.h);
    c.maxKbps = (uint32_t)g_set.maxMbps * 1000;
    c.minKbps = (uint32_t)std::min(g_set.minMbps, g_set.maxMbps) * 1000;
    c.mode = (uint8_t)g_set.mode;
    c.flags = (g_set.fixed ? proto::QF_FIXED_BITRATE : 0) | (g_set.audio ? 0 : proto::QF_NO_AUDIO) |
              (keepAwake ? proto::QF_KEEP_AWAKE : 0);
    c.codecPref = (uint8_t)g_set.codec;
    return c;
}

// ---------------------------------------------------------------- sessions

struct Pending {
    std::vector<uint8_t> data;
    bool key;
    uint64_t captureUs;
};

struct Session {
    uint32_t id = 0;
    std::string name;
    ConnectTarget target;
    ClientEndpoint ep;
    HWND wnd = nullptr;
    Renderer* render = nullptr;
    std::thread renderThread;
    std::mutex qmu;
    std::condition_variable qcv;
    std::deque<Pending> queue;
    std::atomic<bool> streaming{false}, resize{false};
    std::atomic<int> videoW{0}, videoH{0};
    std::atomic<bool> hevc{false};
    std::atomic<int> latencyUs{0}, decodeUs{0};
    int display = 0, displayCount = 1;
    bool connected = false, closing = false;
    // The host stopped answering (rebooting, frozen, cable out): this PC gets its mouse and keyboard back until it is back.
    std::atomic<bool> stalled{false};
    uint64_t stallStartMs = 0, hostStallAtMs = 0, classifyAtMs = 0;  // telling "the remote PC froze" from "the link broke"
    uint32_t hostStallMs = 0;
    // input state (UI thread)
    bool hostCursorVisible = true, hostCursorInPicture = false, captured = false, released = false, fullscreen = false, showStats = false;
    std::map<uint32_t, HCURSOR> cursors;
    HCURSOR cursor = nullptr;
    WINDOWPLACEMENT place{sizeof(WINDOWPLACEMENT)};
    std::set<uint32_t> keysDown;
    int buttons = 0;
    POINT lastAbs{-1, -1};
    std::atomic<uint8_t> padsAttached{0};
    std::string hostVersion;  // empty = host too old to report it
    bool transferOnly = false;  // file-send connection: no window, no video
    std::vector<std::wstring> pendingFiles;
    bool hostAllowsUpdate = false;
    uint64_t lastStatLogMs = 0;
    // resource monitor
    bool monitorOnly = false;  // background connection that only carries resource numbers (no window, no clipboard)
    int statsLevel = 0;        // what we subscribed to (MSG_STATS_SUB)
    std::unique_ptr<SysSummary> stats;
    uint64_t statsMs = 0, connectedMs = 0;
    std::string hostIdentity;  // hex, once known: the key for remembering this host's window position
    uint64_t lastShownMs = 0;
    std::atomic<int> framesDropped{0};  // received but skipped before display (waiting for a keyframe)
    bool wasMinimized = false;          // UI thread: restoring asks the host for a fresh picture
    bool mouseInside = false;           // UI thread: the pointer is over this window (entering asks for a fresh picture)
    bool keepAwake = false;             // 鎖定畫面睡眠: the host must not lock/sleep from idleness (remembered per host)
    std::atomic<bool> sendPads{false};  // this PC's gamepads go to the host (off unless turned on; remembered per host)
    bool noWinKey = false;              // 關閉傳送 Windows 鍵: Win (and Win+key) stay on this PC (remembered per host)
    HWND fab = nullptr;                 // floating paw button over the picture
    bool isPhone = false;               // the host is a phone (controlled mode): touch + system buttons
    bool phoneInputOn = false;          // its input service is switched on
    std::string phonePkg;               // foreground app on the phone
    bool fabDown = false, fabMoved = false;
    POINT fabStart{}, fabOrigin{};
    bool selfUpdate = false;   // 檢查更新: connection that asks this host for its (newer) RRC.exe
    bool getLogs = false;      // --get-logs: connection that asks the host for its logs
    int reconnects = 0;        // automatic reconnect attempts of a stream window (host stalled / restarted)
    // Input latency diagnosis: mouse positions we sent, matched against the host's reported cursor position.
    std::mutex echoMu;
    std::deque<std::tuple<uint16_t, uint16_t, uint64_t>> echoSent;
    double echoSumMs = 0, echoMaxMs = 0;
    int echoN = 0;
    std::atomic<int> inputQueueMaxMs{0};  // how long mouse messages waited in this window's queue
    std::atomic<int> relSent{0}, btnSent{0};  // relative (game camera) moves / button events sent since the last stats line
    // Mouse motion waiting to be sent (FlushMoves sends it at once: every move goes out, as always).
    uint64_t lastMoveSendUs = 0;
    std::atomic<bool> slowInput{false};  // host PC slows injected input (MSG_INPUT_MODE): send moves <=250 Hz, like 0.7.8
    bool absPending = false;
    uint16_t pendX = 0, pendY = 0;
    int relDx = 0, relDy = 0;
    uint8_t btnMask = 0;    // host buttons we sent down and not yet up (bit b)
    bool relHintShown = false;
    bool forceRelative = false;  // unused (kept false): relative mode follows the host cursor only
    bool pointerLocked = false;  // relative mode pinned the local pointer at lockPt
    POINT lockPt{};
    std::atomic<int> hostCurX{-1}, hostCurY{-1};  // host pointer, 0..65535 over the stream (FAST_CURSOR)
};

std::mutex g_sessMu;  // guards the map itself; sessions are only created/destroyed on the UI thread
std::map<uint32_t, std::unique_ptr<Session>> g_sessions;
uint32_t g_nextSession = 1;

Session* FindSession(uint32_t id) {
    std::lock_guard<std::mutex> lk(g_sessMu);
    auto it = g_sessions.find(id);
    return it == g_sessions.end() ? nullptr : it->second.get();
}

Session* SessionForWindow(HWND h) {
    if (!h) return nullptr;
    std::lock_guard<std::mutex> lk(g_sessMu);
    for (auto& [id, s] : g_sessions)
        if (s->wnd == h) return s.get();
    return nullptr;
}

void SetStatus(const std::wstring& s) {
    SetWindowTextW(g_status, s.c_str());
    InvalidateRect(g_status, nullptr, TRUE);  // colour depends on the text (warnings are orange)
}
void RefreshList();

// ---------------------------------------------------------------- resource monitor bookkeeping

std::string SessionKey(const Session* s) { return s->target.direct.empty() ? s->target.hostId : s->target.direct; }

bool VersionAtLeast(const std::string& v, int a, int b, int c) {
    int x = 0, y = 0, z = 0;
    if (sscanf(v.c_str(), "%d.%d.%d", &x, &y, &z) < 2) return false;
    return x != a ? x > a : y != b ? y > b : z >= c;
}

struct ResWindow {
    HWND wnd;
    std::string target;  // list "where"; empty = this PC
};
std::vector<ResWindow> g_resWins;
std::unique_ptr<win::SysMonitor> g_localMon;      // this PC, only while its window is open
std::map<std::string, uint64_t> g_monRetryMs;     // target -> no monitor connection attempts before this time
std::map<std::string, std::wstring> g_monNote;    // target -> why there are no numbers
std::map<std::string, std::string> g_hostVer;     // target -> RRC version it reported ("" = too old to say)

HWND ResWindowFor(const std::string& target) {
    for (auto& r : g_resWins)
        if (r.target == target) return r.wnd;
    return nullptr;
}
void UpdateResourceCells();
void ReconcileMonitors();

void Toast(Session* s, const std::wstring& t) {
    if (s && s->render) s->render->Toast(t);
    if (s) s->qcv.notify_one();
}

void RenderThread(Session* s) {
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    RealtimeThread();  // decode + present must not starve when this PC is busy
    VideoDecoder dec;
    bool decHevc = false, needKey = true;
    int decW = 0, decH = 0;
    int64_t latSum = 0, latN = 0;
    uint64_t latStart = NowUs(), lastSkipUs = 0;
    int skips = 0;
    while (s->streaming) {
        Pending f;
        bool have = false;
        size_t backlog = 0;
        {
            std::unique_lock<std::mutex> lk(s->qmu);
            s->qcv.wait_for(lk, std::chrono::milliseconds(50), [&] { return !s->queue.empty() || !s->streaming || s->resize; });
            if (!s->queue.empty()) {
                f = std::move(s->queue.front());
                s->queue.pop_front();
                have = true;
            }
            backlog = s->queue.size();
        }
        // Decoding fell behind (this PC's GPU is busy with something else): a backlog would otherwise grow into
        // seconds of delay. Drop to live -- throw the queue away and resume at the next keyframe.
        if (have && !needKey && backlog >= 3 && s->videoW) {
            uint64_t now = NowUs();
            int64_t ageUs = (int64_t)now - s->ep.HostToLocalUs(f.captureUs);
            if (ageUs > 150000 && now - lastSkipUs > 1000000) {
                {
                    std::lock_guard<std::mutex> lk(s->qmu);
                    s->framesDropped += (int)s->queue.size() + 1;
                    s->queue.clear();
                }
                needKey = true;
                s->ep.RequestKeyframe();
                lastSkipUs = now;
                if (++skips <= 3 || skips % 50 == 0)
                    FWARN("[%s] video %d ms behind (decode %.1f ms): skipped to live (%d time(s))", s->name.c_str(),
                          (int)(ageUs / 1000), s->decodeUs / 1000.0, skips);
                continue;
            }
        }
        if (s->resize.exchange(false)) {
            s->render->Resize();
            if (!have) s->render->Redraw();
        }
        if (!have) {
            if (s->render->OverlayDirty()) s->render->Redraw();
            continue;
        }
        if (s->videoW == 0) continue;  // CONFIG not here yet
        if (!dec.Ready() || decHevc != s->hevc || decW != s->videoW || decH != s->videoH) {
            decHevc = s->hevc;
            decW = s->videoW;
            decH = s->videoH;
            if (!dec.Init(s->render->Device(), decHevc, decW, decH)) {
                PostMessageW(s->wnd, WM_FLUX_TOAST, 0, (LPARAM) new std::wstring(L"無法初始化視訊解碼器"));
                Sleep(500);
                continue;
            }
            needKey = true;
        }
        if (needKey && !f.key) {
            s->framesDropped++;
            s->ep.RequestKeyframe();
            continue;
        }
        needKey = false;
        uint64_t t0 = NowUs();
        bool shown = false;
        bool ok = dec.Decode(f.data.data(), f.data.size(), f.key, (int64_t)(f.captureUs * 10), [&](ID3D11Texture2D* t, UINT sl) {
            s->render->SubmitFrame(t, sl, s->videoW, s->videoH);
            shown = true;
        });
        uint64_t t1 = NowUs();
        s->decodeUs = (int)(t1 - t0);
        s->ep.ReportDecodeTime((uint32_t)(t1 - t0));
        if (!ok) {
            FWARN("[%s] decode error, asking for a keyframe", s->name.c_str());
            dec.Flush();
            s->ep.RequestKeyframe();
        }
        if (shown) {
            latSum += (int64_t)t1 - s->ep.HostToLocalUs(f.captureUs);
            latN++;
        }
        if (t1 - latStart > 1000000 && latN) {
            s->latencyUs = (int)(latSum / latN);
            latSum = latN = 0;
            latStart = t1;
        }
    }
}

// Controllers go to whichever stream window is in front.
void PadThread() {
    XINPUT_STATE last[4]{};
    uint32_t seq = 0;
    uint64_t lastSend[4]{}, lastScan = 0;
    bool present[4]{};
    while (g_appRunning) {
        Sleep(4);
        HWND fg = GetForegroundWindow();
        if (!SessionForWindow(fg)) continue;
        // XInputGetState on an empty slot is slow (it re-enumerates devices): look for newly plugged pads once a
        // second, and never while holding the session lock -- the keyboard hook needs it on every key press.
        uint64_t now = NowUs();
        bool scan = now - lastScan > 1000000;
        if (scan) lastScan = now;
        XINPUT_STATE states[4]{};
        for (DWORD i = 0; i < 4; i++)
            if (present[i] || scan) present[i] = XInputGetState(i, &states[i]) == ERROR_SUCCESS;
        std::lock_guard<std::mutex> lk(g_sessMu);  // the session can't be torn down while we use it
        Session* s = nullptr;
        for (auto& [id, x] : g_sessions)
            if (x->wnd && x->wnd == fg) s = x.get();
        if (!s || !s->connected || s->closing) continue;
        for (DWORD i = 0; i < 4; i++) {
            XINPUT_STATE st = states[i];
            bool on = present[i] && s->sendPads;  // turned off: the ones the host has are unplugged
            bool was = (s->padsAttached >> i) & 1;
            if (on != was) {
                s->padsAttached = on ? (s->padsAttached | (1 << i)) : (s->padsAttached & ~(1 << i));
                Writer w;
                w.U16(proto::MSG_GAMEPAD_ATTACH).U8((uint8_t)i).U8(on ? 1 : 0);
                s->ep.SendMessage(proto::STREAM_CONTROL, w);
            }
            if (!on) continue;
            if (st.dwPacketNumber == last[i].dwPacketNumber && now - lastSend[i] < 100000) continue;
            last[i] = st;
            lastSend[i] = now;
            auto& g = st.Gamepad;
            Writer w;
            w.U8(proto::FAST_GAMEPAD).U8((uint8_t)i).U32(++seq).U16(g.wButtons).U8(g.bLeftTrigger).U8(g.bRightTrigger)
                .I16(g.sThumbLX).I16(g.sThumbLY).I16(g.sThumbRX).I16(g.sThumbRY);
            s->ep.SendFast(w);
        }
    }
}

// ---------------------------------------------------------------- stream window input

// The local mouse is never confined by default. It is pinned (relative "game" mouse) only
//   - while a button is held over a game that hid its cursor (e.g. a right-drag camera): let go and it is free at once, or
//   - when the user turned 鎖定滑鼠 on for this window (Ctrl+Alt+Shift+M / paw menu) for mouse-look games.
// A game that hides the Windows cursor but draws its own pointer (host reports it moving freely) is always absolute.
bool Relative(Session* s) {
    return s->connected && !s->stalled && (!s->hostCursorVisible || s->forceRelative) && s->captured && !s->released &&
           GetForegroundWindow() == s->wnd;
}

void UpdateClip(Session* s);
void ApplyCursor(Session* s);
bool CursorInClient(Session* s);

// The host cursor became visible / hidden: absolute or relative (game) mouse.
// vis: 1 = normal cursor, 0 = a game hid it (mouse-look: lock on click), 2 = the host's pointer is already in the
// picture (or hidden by a window that is not in front): never lock; our cursor stays (instant, same shape -- the
// host sends the Windows cursor's shape), the user chose that over seeing only the picture's 30 fps one.
void ApplyHostCursor(Session* s, int vis) {
    bool visible = vis != 0;
    s->hostCursorVisible = visible;
    s->hostCursorInPicture = vis == 2;
    s->captured = (!visible || s->forceRelative) && GetForegroundWindow() == s->wnd && CursorInClient(s);
    FLOG("[%s] host cursor %s -> %s mouse", s->name.c_str(), vis == 1 ? "shown" : vis == 2 ? "in the picture" : "hidden", Relative(s) ? "relative (game)" : "absolute");
    UpdateClip(s);
    ApplyCursor(s);
}

// Relative (game) mouse: the local pointer is pinned where it was -- a right-drag camera turn in a game
// moves nothing on this screen, only the motion goes to the game. Leaving relative mode puts the local pointer
// where the host's pointer actually is, so the two never drift apart and the next move does not jump.
void UpdateClip(Session* s) {
    if (Relative(s)) {
        if (!s->pointerLocked) {
            GetCursorPos(&s->lockPt);
            s->pointerLocked = true;
            if (!s->relHintShown) {  // once per session: how to get the mouse back
                s->relHintShown = true;
                Toast(s, L"遊戲滑鼠模式：滑鼠鎖在畫面裡。Ctrl+Alt+Shift+" + std::wstring(1, g_set.hkMouse) + L" 放開滑鼠，Ctrl+Alt+Shift+" +
                             std::wstring(1, g_set.hkDisconnect) + L" 強制中斷");
            }
        }
        RECT pin{s->lockPt.x, s->lockPt.y, s->lockPt.x + 1, s->lockPt.y + 1};
        ClipCursor(&pin);
        return;
    }
    ClipCursor(nullptr);
    if (!s->pointerLocked) return;
    s->pointerLocked = false;
    POINT p = s->lockPt;
    int hx = s->hostCurX, hy = s->hostCurY;
    RECT vr = s->render ? s->render->VideoRect() : RECT{};
    if (hx >= 0 && vr.right - vr.left > 1 && vr.bottom - vr.top > 1) {
        POINT c{vr.left + (int)((int64_t)hx * (vr.right - vr.left - 1) / 65535), vr.top + (int)((int64_t)hy * (vr.bottom - vr.top - 1) / 65535)};
        s->lastAbs = c;  // already there: don't send it back
        p = c;
        ClientToScreen(s->wnd, &p);
    }
    if (GetForegroundWindow() == s->wnd) SetCursorPos(p.x, p.y);
}

bool CursorInClient(Session* s) {
    POINT pt;
    GetCursorPos(&pt);
    if (WindowFromPoint(pt) != s->wnd) return false;
    ScreenToClient(s->wnd, &pt);
    RECT rc;
    GetClientRect(s->wnd, &rc);
    return PtInRect(&rc, pt) != 0;
}

void ApplyCursor(Session* s) {
    // A game drawing its own pointer: hide ours, or two cursors chase each other over the picture.
    if (CursorInClient(s)) SetCursor(Relative(s) ? nullptr : s->cursor ? s->cursor : LoadCursor(nullptr, IDC_ARROW));
}

void FlushMoves(Session* s, bool force);

void SendKey(Session* s, uint16_t scan, bool ext, bool down) {
    if (s->slowInput) FlushMoves(s, true);
    if (g_ini["debug_input"] == "1") FLOG("[%s] key scan=0x%02x ext=%d %s", s->name.c_str(), scan, ext ? 1 : 0, down ? "down" : "up");
    Writer w;
    w.U16(proto::MSG_KEY).U16(scan).U8((down ? 1 : 0) | (ext ? 2 : 0));
    s->ep.SendMessage(proto::STREAM_CONTROL, w);
    uint32_t id = scan | (ext ? 0x10000u : 0);
    if (down) s->keysDown.insert(id);
    else s->keysDown.erase(id);
}

void ReleaseKeys(Session* s) {
    auto keys = s->keysDown;
    for (uint32_t id : keys) SendKey(s, (uint16_t)id, (id & 0x10000) != 0, false);
}

void FlushMoves(Session* s, bool force);

void SendAbs(Session* s, int x, int y) {
    RECT vr = s->render ? s->render->VideoRect() : RECT{};
    int w = vr.right - vr.left, h = vr.bottom - vr.top;
    if (w <= 1 || h <= 1) return;
    x = std::clamp(x, (int)vr.left, (int)vr.right - 1);
    y = std::clamp(y, (int)vr.top, (int)vr.bottom - 1);
    if (x == s->lastAbs.x && y == s->lastAbs.y) return;
    s->lastAbs = {x, y};
    uint16_t nx = (uint16_t)((int64_t)(x - vr.left) * 65535 / (w - 1)), ny = (uint16_t)((int64_t)(y - vr.top) * 65535 / (h - 1));
    s->pendX = nx;
    s->pendY = ny;
    s->absPending = true;
    FlushMoves(s, false);
}

// Sends the pending mouse motion if 4 ms passed since the last send (or always with force); otherwise a short timer
// flushes it, so the final position always arrives.
void FlushMoves(Session* s, bool force) {
    // Normally every move goes out at once (games need each one). Only for a host whose PC makes injected input slow
    // (anti-cheat / network-accelerator mouse hooks) are moves merged to at most one per 4 ms, flushed before clicks/keys/wheel.
    uint64_t now = NowUs();
    // Relative (game camera) motion is never merged: a right-drag game camera stops turning when it gets merged moves.
    if (s->slowInput && !force && !(s->relDx || s->relDy) && now - s->lastMoveSendUs < 4000) {
        SetTimer(s->wnd, 8, 4, nullptr);
        return;
    }
    if (s->absPending) {
        s->absPending = false;
        s->lastMoveSendUs = now;
        uint16_t nx = s->pendX, ny = s->pendY;
        {
        std::lock_guard<std::mutex> lk(s->echoMu);
        s->echoSent.emplace_back(nx, ny, NowUs());
        if (s->echoSent.size() > 128) s->echoSent.pop_front();
    }
        Writer m;
        m.U16(proto::MSG_MOUSE_ABS).U16(nx).U16(ny);
        s->ep.SendMessage(proto::STREAM_CONTROL, m);
    }
    if (s->relDx || s->relDy) {
        s->lastMoveSendUs = now;
        Writer w;
        w.U16(proto::MSG_MOUSE_REL).I16((int16_t)std::clamp(s->relDx, -32768, 32767)).I16((int16_t)std::clamp(s->relDy, -32768, 32767));
        s->relDx = s->relDy = 0;
        s->relSent++;
        s->ep.SendMessage(proto::STREAM_CONTROL, w);
    }
}

void FlushMoves(Session* s, bool force);

void SendButton(Session* s, int b, bool down, LPARAM lp) {
    if (s->slowInput) FlushMoves(s, true);
    if (down) {
        if ((!s->hostCursorVisible || s->forceRelative) && !s->released && !s->captured) {
            s->captured = true;
            UpdateClip(s);
            ApplyCursor(s);
        }
        if (!Relative(s)) SendAbs(s, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        if (s->buttons++ == 0) SetCapture(s->wnd);
    }
    if (!down && s->buttons > 0 && --s->buttons == 0) ReleaseCapture();
    if (down) s->btnMask |= (uint8_t)(1u << b);
    else s->btnMask &= (uint8_t)~(1u << b);
    Writer m;
    m.U16(proto::MSG_MOUSE_BTN).U8((uint8_t)b).U8(down ? 1 : 0);
    s->btnSent++;
    s->ep.SendMessage(proto::STREAM_CONTROL, m);
}

void SaveWindowPos(Session* s);
void PlaceFab(Session* s);

void ToggleFullscreen(Session* s) {
    DWORD style = GetWindowLongW(s->wnd, GWL_STYLE);
    if (!s->fullscreen) {
        MONITORINFO mi{sizeof mi};
        GetWindowPlacement(s->wnd, &s->place);
        GetMonitorInfoW(MonitorFromWindow(s->wnd, MONITOR_DEFAULTTONEAREST), &mi);
        SetWindowLongW(s->wnd, GWL_STYLE, style & ~WS_OVERLAPPEDWINDOW);
        SetWindowPos(s->wnd, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right - mi.rcMonitor.left,
                     mi.rcMonitor.bottom - mi.rcMonitor.top, SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
    } else {
        SetWindowLongW(s->wnd, GWL_STYLE, style | WS_OVERLAPPEDWINDOW);
        SetWindowPlacement(s->wnd, &s->place);
        SetWindowPos(s->wnd, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
    }
    s->fullscreen = !s->fullscreen;
}

void OpenSettings(HWND owner);
void ShowMain(int tab);  // tab -1 = keep the current one
void ShowTab(int tab);
void TrayMenu();
void AddLauncherTray();
void TrayBalloon(const std::wstring& title, const std::wstring& text);
void SetSharing(bool on);
void CreateSettingsPage(int top);
void LoadSettingsPage();
extern bool g_quitting;
extern int g_tab;
void CloseSession(uint32_t id, const std::wstring& reason);

bool HotKey(Session* s, DWORD vk) {
    if (vk == (DWORD)g_set.hkFullscreen) {
        ToggleFullscreen(s);
        SaveWindowPos(s);
        return true;
    }
    if (vk == (DWORD)g_set.hkMouse) {
        s->released = !s->released;
        s->captured = false;
        UpdateClip(s);
        ApplyCursor(s);
        Toast(s, s->released ? (L"滑鼠已放開（再按一次 Ctrl+Alt+Shift+" + std::wstring(1, g_set.hkMouse) + L" 鎖回）").c_str()
                              : L"滑鼠已鎖回");
        return true;
    }
    if (vk == (DWORD)g_set.hkStats) {
        s->showStats = !s->showStats;
        if (!s->showStats && s->render) s->render->SetStats(L"");
        return true;
    }
    if (vk == (DWORD)g_set.hkDisplay) {
        if (s->displayCount < 2) {
            Toast(s, L"主機只有一個螢幕");
            return true;
        }
        Writer w;
        w.U16(proto::MSG_SET_DISPLAY).U8((uint8_t)((s->display + 1) % s->displayCount));
        s->ep.SendMessage(proto::STREAM_CONTROL, w);
        return true;
    }
    if (vk == (DWORD)g_set.hkSettings) {
        OpenSettings(s->wnd);
        return true;
    }
    if (vk == (DWORD)g_set.hkDisconnect) {
        PostMessageW(s->wnd, WM_CLOSE, 0, 0);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------- floating paw button over a stream window
// A small owned popup (never takes focus, so the keyboard stays with the remote) that can be dragged anywhere over the
// picture; a click opens a menu with the session's settings. Its place is remembered as a fraction of the picture.

constexpr int kFabSize = 44;
enum { FAB_KEEP = 1, FAB_STATS, FAB_FULL, FAB_MOUSE, FAB_SETTINGS, FAB_DISC, FAB_NOWIN, FAB_PADS, FAB_PK0 = 50, FAB_QK0 = 70, FAB_DISP0 = 100 };

// 快速指令 (PC hosts). Host actions are done by the remote RRC itself; the rest are key combos sent as keystrokes.
struct QuickCmd {
    const wchar_t* text;
    uint8_t hostAction;          // proto::HA_*, or 0 = key combo
    uint16_t keys[3];            // scancodes, 0x100 bit = extended key; pressed in order, released in reverse
};
const QuickCmd kQuick[] = {
    {L"開啟工作管理員（由遠端直接開啟）", proto::HA_TASK_MANAGER, {}},
    {L"強制關閉遠端前景程式…（當機時用）", proto::HA_KILL_FOREGROUND, {}},
    {L"Ctrl＋Alt＋Del", 0xFF, {}},
    {nullptr, 0, {}},
    {L"Ctrl＋Shift＋Esc（工作管理員快捷鍵）", 0, {0x1D, 0x2A, 0x01}},
    {L"Alt＋Tab（切換視窗）", 0, {0x38, 0x0F}},
    {L"Alt＋F4（關閉視窗）", 0, {0x38, 0x3E}},
    {L"Esc", 0, {0x01}},
    {L"Windows 鍵", 0, {0x15B}},
    {L"Win＋D（顯示桌面）", 0, {0x15B, 0x20}},
    {L"Win＋R（執行）", 0, {0x15B, 0x13}},
};

void PlaceFab(Session* s) {
    if (!s || !s->fab || !s->wnd) return;
    bool show = s->connected && IsWindowVisible(s->wnd) && !IsIconic(s->wnd);
    if (!show) {
        ShowWindow(s->fab, SW_HIDE);
        return;
    }
    int sz = MulDiv(kFabSize, GetDpiForWindow(s->wnd), 96);
    RECT rc;
    GetClientRect(s->wnd, &rc);
    POINT o{0, 0};
    ClientToScreen(s->wnd, &o);
    double fx = 0.97, fy = 0.5;
    if (auto it = g_ini.find("fab_pos"); it != g_ini.end()) sscanf(it->second.c_str(), "%lf,%lf", &fx, &fy);
    int x = o.x + (int)(std::clamp(fx, 0.0, 1.0) * std::max<LONG>(0, rc.right - sz));
    int y = o.y + (int)(std::clamp(fy, 0.0, 1.0) * std::max<LONG>(0, rc.bottom - sz));
    SetWindowPos(s->fab, nullptr, x, y, sz, sz, SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    SetWindowRgn(s->fab, CreateEllipticRgn(0, 0, sz + 1, sz + 1), TRUE);
}

void SetKeepAwake(Session* s, bool on) {
    s->keepAwake = on;
    g_ini["keepawake_" + (s->hostIdentity.empty() ? "name_" + s->name : s->hostIdentity)] = on ? "1" : "0";
    win::SaveIni(g_iniPath, g_ini);
    if (s->connected) s->ep.SendQuality(MakeCaps(MonitorFromWindow(s->wnd, MONITOR_DEFAULTTONEAREST), on));
    if (s->fab) InvalidateRect(s->fab, nullptr, FALSE);
    Toast(s, on ? L"已鎖定畫面睡眠：遠端電腦不會因為閒置而鎖定或睡眠" : L"已關閉鎖定畫面睡眠");
}

void SetNoWinKey(Session* s, bool on) {
    s->noWinKey = on;
    g_ini["nowinkey_" + (s->hostIdentity.empty() ? "name_" + s->name : s->hostIdentity)] = on ? "1" : "0";
    win::SaveIni(g_iniPath, g_ini);
    Toast(s, on ? L"已關閉傳送 Windows 鍵：按 Windows 鍵（含 Win＋其他鍵）只作用在這台電腦，不會傳到遠端"
                : L"Windows 鍵恢復傳送到遠端");
}

void SetSendPads(Session* s, bool on) {
    s->sendPads = on;
    g_ini["pads_" + (s->hostIdentity.empty() ? "name_" + s->name : s->hostIdentity)] = on ? "1" : "0";
    win::SaveIni(g_iniPath, g_ini);
    Toast(s, on ? L"這台電腦的手把會傳到遠端（這個視窗在最前面時）" : L"已停止傳送手把：手把只作用在這台電腦");
}

void FabMenu(Session* s) {
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, FAB_DISC, L"中斷連線");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    if (s->isPhone) {
        static const std::pair<int, const wchar_t*> kKeys[] = {{proto::PK_BACK, L"◁ 返回"},        {proto::PK_HOME, L"○ 主畫面"},
                                                              {proto::PK_RECENTS, L"□ 最近工作"},    {proto::PK_NOTIFICATIONS, L"通知列"},
                                                              {proto::PK_QUICK_SETTINGS, L"快速設定"}, {proto::PK_POWER_MENU, L"電源選單"},
                                                              {proto::PK_LOCK, L"鎖定手機螢幕"},      {proto::PK_VOL_UP, L"手機音量＋"},
                                                              {proto::PK_VOL_DOWN, L"手機音量－"}};
        for (auto& [k, text] : kKeys) AppendMenuW(m, MF_STRING, FAB_PK0 + k, text);
        AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    } else {
        HMENU q = CreatePopupMenu();
        for (int i = 0; i < (int)(sizeof kQuick / sizeof kQuick[0]); i++)
            AppendMenuW(q, kQuick[i].text ? MF_STRING : MF_SEPARATOR, kQuick[i].text ? FAB_QK0 + i : 0, kQuick[i].text);
        AppendMenuW(m, MF_POPUP, (UINT_PTR)q, L"快速指令");
        AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    }
    AppendMenuW(m, MF_STRING | (s->keepAwake ? MF_CHECKED : 0), FAB_KEEP, L"鎖定畫面睡眠（遠端不因閒置鎖定／睡眠）");
    if (!s->isPhone)
        AppendMenuW(m, MF_STRING | (s->noWinKey ? MF_CHECKED : 0), FAB_NOWIN, L"關閉傳送 Windows 鍵（Windows 鍵不傳到遠端）");
    AppendMenuW(m, MF_STRING | (s->sendPads ? MF_CHECKED : 0), FAB_PADS, L"把這台電腦的手把傳到遠端");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    if (s->displayCount > 1) {
        HMENU d = CreatePopupMenu();
        for (int i = 0; i < s->displayCount; i++)
            AppendMenuW(d, MF_STRING | (i == s->display ? MF_CHECKED : 0), FAB_DISP0 + i, (L"螢幕 " + std::to_wstring(i + 1)).c_str());
        AppendMenuW(m, MF_POPUP, (UINT_PTR)d, L"切換螢幕");
    }
    AppendMenuW(m, MF_STRING | (s->showStats ? MF_CHECKED : 0), FAB_STATS, L"顯示連線狀態");
    AppendMenuW(m, MF_STRING | (s->fullscreen ? MF_CHECKED : 0), FAB_FULL, L"全螢幕");
    AppendMenuW(m, MF_STRING | (s->released ? MF_CHECKED : 0), FAB_MOUSE, L"放開滑鼠");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, FAB_SETTINGS, L"設定…");
    RECT r;
    GetWindowRect(s->fab, &r);
    // owned by the stream window: it is the foreground window, so a click elsewhere closes the menu as usual
    int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, r.left, r.bottom, 0, s->wnd, nullptr);
    DestroyMenu(m);
    switch (cmd) {
    case FAB_KEEP: SetKeepAwake(s, !s->keepAwake); break;
    case FAB_NOWIN: SetNoWinKey(s, !s->noWinKey); break;
    case FAB_PADS: SetSendPads(s, !s->sendPads); break;
    case FAB_STATS: HotKey(s, g_set.hkStats); break;
    case FAB_FULL: HotKey(s, g_set.hkFullscreen); break;
    case FAB_MOUSE: HotKey(s, g_set.hkMouse); break;
    case FAB_SETTINGS: OpenSettings(s->wnd); break;
    case FAB_DISC: PostMessageW(s->wnd, WM_CLOSE, 0, 0); break;
    default:
        if (cmd >= FAB_QK0 && cmd < FAB_DISP0) {
            const QuickCmd& q = kQuick[cmd - FAB_QK0];
            if (q.hostAction == 0xFF) {
                Writer w;
                w.U16(proto::MSG_CTRL_ALT_DEL);
                s->ep.SendMessage(proto::STREAM_CONTROL, w);
                Toast(s, L"已送出 Ctrl＋Alt＋Del");
            } else if (q.hostAction) {
                if (q.hostAction == proto::HA_KILL_FOREGROUND &&
                    MessageBoxW(s->wnd, L"強制關閉遠端目前在最前面的程式？\n\n它沒存檔的資料會遺失。系統程式和桌面（檔案總管）不會被關閉。",
                                L"強制關閉前景程式", MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2) != IDOK)
                    break;
                Writer w;
                w.U16(proto::MSG_HOST_ACTION).U8(q.hostAction);
                s->ep.SendMessage(proto::STREAM_CONTROL, w);
            } else {
                int n = 0;
                while (n < 3 && q.keys[n]) n++;
                for (int i = 0; i < n; i++) SendKey(s, q.keys[i] & 0xFF, (q.keys[i] & 0x100) != 0, true);
                for (int i = n - 1; i >= 0; i--) SendKey(s, q.keys[i] & 0xFF, (q.keys[i] & 0x100) != 0, false);
            }
        } else if (cmd >= FAB_PK0 && cmd < FAB_DISP0) {
            Writer w;
            w.U16(proto::MSG_PHONE_KEY).U8((uint8_t)(cmd - FAB_PK0));
            s->ep.SendMessage(proto::STREAM_CONTROL, w);
        } else if (cmd >= FAB_DISP0) {
            Writer w;
            w.U16(proto::MSG_SET_DISPLAY).U8((uint8_t)(cmd - FAB_DISP0));
            s->ep.SendMessage(proto::STREAM_CONTROL, w);
        }
    }
}

LRESULT CALLBACK FabProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_NCCREATE) SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW*)lp)->lpCreateParams);
    auto* s = (Session*)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (!s) return DefWindowProcW(h, msg, wp, lp);
    switch (msg) {
    case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        RECT rc;
        GetClientRect(h, &rc);
        HBRUSH b = CreateSolidBrush(s->keepAwake ? RGB(214, 140, 30) : RGB(96, 74, 160));
        FillRect(dc, &rc, b);
        DeleteObject(b);
        HFONT f = CreateFontW(rc.bottom * 11 / 20, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI Emoji");
        HGDIOBJ old = SelectObject(dc, f);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        DrawTextW(dc, s->keepAwake ? L"🔒" : L"🐾", -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SelectObject(dc, old);
        DeleteObject(f);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_SETCURSOR:
        SetCursor(LoadCursor(nullptr, IDC_HAND));
        return TRUE;
    case WM_LBUTTONDOWN:
        s->fabDown = true;
        s->fabMoved = false;
        GetCursorPos(&s->fabStart);
        {
            RECT r;
            GetWindowRect(h, &r);
            s->fabOrigin = {r.left, r.top};
        }
        SetCapture(h);
        return 0;
    case WM_MOUSEMOVE:
        if (s->fabDown && (wp & MK_LBUTTON)) {
            POINT p;
            GetCursorPos(&p);
            int dx = p.x - s->fabStart.x, dy = p.y - s->fabStart.y;
            if (!s->fabMoved && abs(dx) + abs(dy) < 6) return 0;
            s->fabMoved = true;
            RECT cr, r;
            GetClientRect(s->wnd, &cr);
            GetWindowRect(h, &r);
            POINT o{0, 0};
            ClientToScreen(s->wnd, &o);
            int sz = r.right - r.left;
            int x = std::clamp<int>(s->fabOrigin.x + dx, o.x, o.x + std::max<LONG>(0, cr.right - sz));
            int y = std::clamp<int>(s->fabOrigin.y + dy, o.y, o.y + std::max<LONG>(0, cr.bottom - sz));
            SetWindowPos(h, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
        return 0;
    case WM_LBUTTONUP:
        if (s->fabDown) {
            s->fabDown = false;
            ReleaseCapture();
            if (s->fabMoved) {
                RECT cr, r;
                GetClientRect(s->wnd, &cr);
                GetWindowRect(h, &r);
                POINT o{0, 0};
                ClientToScreen(s->wnd, &o);
                int sz = r.right - r.left;
                double fx = cr.right > sz ? double(r.left - o.x) / (cr.right - sz) : 1.0;
                double fy = cr.bottom > sz ? double(r.top - o.y) / (cr.bottom - sz) : 0.5;
                char v[48];
                snprintf(v, sizeof v, "%.4f,%.4f", std::clamp(fx, 0.0, 1.0), std::clamp(fy, 0.0, 1.0));
                g_ini["fab_pos"] = v;
                win::SaveIni(g_iniPath, g_ini);
            } else {
                FabMenu(s);
            }
        }
        return 0;
    case WM_CAPTURECHANGED:
        s->fabDown = false;
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

void CreateFab(Session* s) {
    s->fab = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_LAYERED, L"FluxFab", L"", WS_POPUP, 0, 0, kFabSize, kFabSize,
                             s->wnd, nullptr, g_inst, s);
    if (s->fab) SetLayeredWindowAttributes(s->fab, 0, 215, LWA_ALPHA);
}

bool g_altHandedBack = false;  // a physical Alt now belongs to this PC (local Alt+Tab); its key-up must pass through

// Alt was already sent to the remote (and hidden from this PC) when Tab arrives for a local Alt+Tab: release it on
// the remote and press it here instead, so Windows sees a real Alt+Tab. The user's own Alt key-up then ends it.
void HandAltToLocal(Session* s) {
    for (bool ext : {false, true})
        if (s->keysDown.count(0x38u | (ext ? 0x10000u : 0))) SendKey(s, 0x38, ext, false);
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = VK_MENU;
    in.ki.wScan = 0x38;
    SendInput(1, &in, sizeof in);
    g_altHandedBack = true;
}

// Low-level hook: keys typed into a stream window go to that window's host.
// The physical modifier keys, tracked from the hook's own events. GetAsyncKeyState can't be used here: keys this hook
// swallows (everything typed into a stream window goes to the remote) never reach this PC's key state, so Ctrl+Alt+Shift
// looked "not held" and the RRC hotkeys -- force disconnect, release mouse -- did nothing while a stream window had focus.
static bool g_modDown[6];  // LCtrl RCtrl LAlt RAlt LShift RShift
static void TrackModifier(DWORD vk, bool down) {
    int i = vk == VK_LCONTROL ? 0 : vk == VK_RCONTROL ? 1 : vk == VK_LMENU ? 2 : vk == VK_RMENU ? 3 : vk == VK_LSHIFT ? 4
          : vk == VK_RSHIFT ? 5 : -1;
    if (i >= 0) g_modDown[i] = down;
}
static bool HotModifiersHeld() {
    return (g_modDown[0] || g_modDown[1]) && (g_modDown[2] || g_modDown[3]) && (g_modDown[4] || g_modDown[5]);
}

LRESULT CALLBACK KeyboardHook(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION) {
        auto* k = (KBDLLHOOKSTRUCT*)lp;
        bool down = wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN;
        if (!(k->flags & LLKHF_INJECTED)) TrackModifier(k->vkCode, down);
        bool isAlt = k->vkCode == VK_LMENU || k->vkCode == VK_RMENU || k->vkCode == VK_MENU;
        if (isAlt && g_altHandedBack && !(k->flags & LLKHF_INJECTED) && (wp == WM_KEYUP || wp == WM_SYSKEYUP)) {
            g_altHandedBack = false;
            return CallNextHookEx(nullptr, code, wp, lp);
        }
        Session* s = SessionForWindow(GetForegroundWindow());
        // Force disconnect works in every state of a stream window -- connected, frozen or reconnecting -- so a
        // session can always be left from the keyboard alone.
        if (s && down && !(k->flags & LLKHF_INJECTED) && HotModifiersHeld() && k->vkCode == (DWORD)g_set.hkDisconnect) {
            FLOG("[%s] force-disconnect hotkey", s->name.c_str());
            PostMessageW(s->wnd, WM_CLOSE, 0, 0);
            return 1;
        }
        if (s && s->connected && !s->stalled && !(k->flags & LLKHF_INJECTED)) {
            bool hot = HotModifiersHeld();
            if (down && hot && HotKey(s, k->vkCode)) return 1;
            bool alt = (k->flags & LLKHF_ALTDOWN) != 0, ctrl = g_modDown[0] || g_modDown[1];
            bool system = k->vkCode == VK_LWIN || k->vkCode == VK_RWIN || (k->vkCode == VK_TAB && alt) ||
                          (k->vkCode == VK_ESCAPE && ctrl);
            uint16_t scan = (uint16_t)k->scanCode;
            bool ext = (k->flags & LLKHF_EXTENDED) != 0;
            // Low-level hooks flag Right Shift and NumLock as extended; real keyboards never send E0 for them.
            if (k->vkCode == VK_RSHIFT || k->vkCode == VK_LSHIFT || k->vkCode == VK_SHIFT || k->vkCode == VK_NUMLOCK) ext = false;
            uint32_t id = scan | (ext ? 0x10000u : 0);
            // Win / Alt+Tab / Ctrl+Esc go to the remote (setting, default on; always in fullscreen). Otherwise they
            // stay with this PC -- and Alt, already sent to the remote, has to come back here for Alt+Tab to work.
            // 關閉傳送 Windows 鍵: Win, and anything pressed while it is held (Win+R, Win+D...), stays on this PC.
            bool isWin = k->vkCode == VK_LWIN || k->vkCode == VK_RWIN;
            bool winHeld = (GetAsyncKeyState(VK_LWIN) | GetAsyncKeyState(VK_RWIN)) & 0x8000;
            if (s->noWinKey && !s->isPhone && (isWin || winHeld) && !(!down && s->keysDown.count(id)))
                return CallNextHookEx(nullptr, code, wp, lp);
            if (system && !g_set.sysKeys && !s->fullscreen && !(!down && s->keysDown.count(id))) {
                if (down && k->vkCode == VK_TAB && alt && !g_altHandedBack) HandAltToLocal(s);
                return CallNextHookEx(nullptr, code, wp, lp);
            }
            if (scan) SendKey(s, scan, ext, down);
            return 1;
        }
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

HCURSOR BuildCursor(const uint8_t* m, size_t n) {
    Reader r(m, n);
    r.U32();
    int kind = r.U8(), w = r.U16(), h = r.U16(), pitch = r.U16(), hx = r.U16(), hy = r.U16();
    const uint8_t* bits = r.cur();
    if (!r.ok() || w <= 0 || h <= 0 || w > 1024 || h > 1024 || r.left() < (size_t)pitch * h) return nullptr;
    if (kind != 1 && pitch < w * 4) return nullptr;  // rows would be read past the end of the message
    if (kind == 1) {
        int h2 = h / 2, row = ((w + 15) / 16) * 2;
        std::vector<uint8_t> andP(row * h2, 0xff), xorP(row * h2, 0);
        for (int y = 0; y < h2; y++) {
            memcpy(&andP[y * row], bits + y * pitch, std::min(row, pitch));
            memcpy(&xorP[y * row], bits + (y + h2) * pitch, std::min(row, pitch));
        }
        return CreateCursor(g_inst, hx, hy, w, h2, andP.data(), xorP.data());
    }
    BITMAPV5HEADER bh{};
    bh.bV5Size = sizeof bh;
    bh.bV5Width = w;
    bh.bV5Height = -h;
    bh.bV5Planes = 1;
    bh.bV5BitCount = 32;
    bh.bV5Compression = BI_BITFIELDS;
    bh.bV5RedMask = 0x00ff0000;
    bh.bV5GreenMask = 0x0000ff00;
    bh.bV5BlueMask = 0x000000ff;
    bh.bV5AlphaMask = 0xff000000;
    void* dib = nullptr;
    HDC dc = GetDC(nullptr);
    HBITMAP color = CreateDIBSection(dc, (BITMAPINFO*)&bh, DIB_RGB_COLORS, &dib, nullptr, 0);
    ReleaseDC(nullptr, dc);
    if (!color) return nullptr;
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++) {
            uint32_t px = ((const uint32_t*)(bits + y * pitch))[x];
            if (kind == 3) px = (px & 0xffffff) | (((px >> 24) && !(px & 0xffffff)) ? 0 : 0xff000000u);
            ((uint32_t*)dib)[y * w + x] = px;
        }
    HBITMAP mask = CreateBitmap(w, h, 1, 1, nullptr);
    ICONINFO ii{FALSE, (DWORD)hx, (DWORD)hy, mask, color};
    HCURSOR c = (HCURSOR)CreateIconIndirect(&ii);
    DeleteObject(mask);
    DeleteObject(color);
    return c;
}

void OnControl(Session* s, const std::vector<uint8_t>& msg) {
    const uint8_t* m = msg.data();
    size_t n = msg.size();
    Reader r(m + 2, n - 2);
    switch (Get16(m)) {
    case proto::MSG_CONFIG: {
        bool hevc = r.U8() != 0;
        int w = r.U16(), h = r.U16(), fps = r.U16();
        s->display = r.U8();
        s->displayCount = std::max(1, (int)r.U8());
        s->videoW = w;
        s->videoH = h;
        s->hevc = hevc;
        FLOG("[%s] stream %dx%d@%d %s, display %d/%d", s->name.c_str(), w, h, fps, hevc ? "HEVC" : "H.264", s->display + 1,
             s->displayCount);
        break;
    }
    case proto::MSG_CURSOR_SHAPE: {
        if (HCURSOR c = BuildCursor(m + 2, n - 2)) {
            uint32_t id = Get32(m + 2);
            if (s->cursors.count(id)) DestroyCursor(s->cursors[id]);
            s->cursors[id] = c;
            s->cursor = c;
            if (s->wnd) ApplyCursor(s);
        }
        break;
    }
    case proto::MSG_STATS: {
        auto st = std::make_unique<SysSummary>();
        if (!ReadSummary(r, st.get())) break;
        s->statsMs = NowMs();
        g_monNote.erase(SessionKey(s));
        if (HWND w = ResWindowFor(SessionKey(s))) resview::PostSummary(w, *st);
        s->stats = std::move(st);
        UpdateResourceCells();
        break;
    }
    case proto::MSG_STATS_DETAIL: {
        SysDetail d;
        if (ReadDetail(r, &d))
            if (HWND w = ResWindowFor(SessionKey(s))) resview::PostDetail(w, d);
        break;
    }
    case proto::MSG_INPUT_MODE: {
        bool slow = r.U8() != 0;
        if (slow != s->slowInput) FLOG("[%s] host input mode: %s", s->name.c_str(), slow ? "slow PC (moves <=250 Hz)" : "direct (every move)");
        s->slowInput = slow;
        break;
    }
    case proto::MSG_ACTION_RESULT: {
        std::string text = r.Str16();
        FLOG("[%s] quick command: %s", s->name.c_str(), text.c_str());
        Toast(s, win::Wide(text));
        break;
    }
    case proto::MSG_HOST_STALL: {
        uint32_t ms = r.U32();
        uint8_t kind = r.U8();
        s->hostStallAtMs = NowMs();
        s->hostStallMs = ms;
        FLOG("[%s] the remote PC reports: %s for %u ms", s->name.c_str(), kind ? "its stream loop was stuck" : "it did not run RRC", ms);
        break;
    }
    case proto::MSG_HOST_INFO:
        s->hostVersion = r.Str8();
        s->hostAllowsUpdate = r.U8() != 0;
        g_hostVer[SessionKey(s)] = s->hostVersion;
        if (!VersionAtLeast(s->hostVersion, 0, 6, 0)) {
            std::string key = SessionKey(s);
            g_monNote[key] = L"對方是 RRC v" + win::Wide(s->hostVersion) + L"，更新到 v0.6 以上才看得到資源";
            if (HWND w = ResWindowFor(key)) resview::SetNote(w, g_monNote[key]);
            if (s->monitorOnly) {
                g_monRetryMs[key] = NowMs() + 600000;
                CloseSession(s->id, L"");
                return;
            }
        }
        FLOG("[%s] host runs RRC %s%s", s->name.c_str(), s->hostVersion.c_str(), s->hostAllowsUpdate ? "" : " (remote update off)");
        RefreshList();
        if (g_autoUpdate && !s->hostAllowsUpdate && !s->monitorOnly) {
            FWARN("[%s] --update: the host does not accept remote updates", s->name.c_str());
            PostMessageW(g_launcher, WM_CLOSE, 0, 0);
        }
        if (g_autoUpdate && s->hostAllowsUpdate && !s->monitorOnly) {
            wchar_t self[MAX_PATH];
            GetModuleFileNameW(nullptr, self, MAX_PATH);
            FLOG("[%s] --update: pushing %s", s->name.c_str(), kFluxVersion);
            g_clip->PushUpdate(s->id, self);
        }
        break;
    case proto::MSG_UPDATE_STATUS: {
        uint8_t st = r.U8();
        std::wstring text = win::Wide(r.Str16());
        FLOG("[%s] update status %u: %s", s->name.c_str(), st, win::Utf8(text).c_str());
        SetStatus(win::Wide(s->name) + L"：" + text);
        Toast(s, text);
        if (g_autoUpdate && st != 0) PostMessageW(g_launcher, WM_CLOSE, 0, 0);
        break;
    }
    case proto::MSG_PHONE_INFO: {
        uint8_t fl = r.U8();
        s->phonePkg = r.Str8();
        s->isPhone = true;
        bool on = fl & 1;
        if (!on && s->isPhone && s->phoneInputOn != on) Toast(s, L"手機還沒開啟「RRC 輸入服務」（無障礙），電腦的點擊暫時沒有作用");
        s->phoneInputOn = on;
        for (auto& sv : g_saved)
            if (!s->hostIdentity.empty() && sv.identity == s->hostIdentity && sv.kind != 1) {
                sv.kind = 1;
                SaveHosts();
                RefreshList();
            }
        break;
    }
    case proto::MSG_CURSOR_USE: {
        auto it = s->cursors.find(r.U32());
        if (it != s->cursors.end()) {
            s->cursor = it->second;
            if (s->wnd) ApplyCursor(s);
        }
        break;
    }
    }
}

LRESULT CALLBACK StreamProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_NCCREATE) SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW*)lp)->lpCreateParams);
    auto* s = (Session*)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (!s) return DefWindowProcW(h, msg, wp, lp);
    switch (msg) {
    case WM_KEYDOWN: case WM_KEYUP: case WM_SYSKEYDOWN: case WM_SYSKEYUP: case WM_SYSCHAR: case WM_CHAR:
        return 0;  // sent by the low-level hook
    case WM_MOUSEMOVE: {
        if (!s->mouseInside) {
            // The pointer just came over this window (no click needed): a static host desktop sends nothing new and
            // Windows doesn't show what arrived while it was covered, so ask for a fresh full picture right away.
            s->mouseInside = true;
            TRACKMOUSEEVENT tme{sizeof tme, TME_LEAVE, h, 0};
            TrackMouseEvent(&tme);
            if (s->connected) {
                s->ep.RequestKeyframe();
                s->resize = true;
                s->qcv.notify_one();
            }
        }
        int waited = (int)(GetTickCount() - (DWORD)GetMessageTime());
        if (waited > s->inputQueueMaxMs) s->inputQueueMaxMs = waited;
        if (!Relative(s)) SendAbs(s, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        return 0;
    }
    case WM_MOUSELEAVE:
        s->mouseInside = false;
        return 0;
    case WM_INPUT:
        if (Relative(s)) {
            RAWINPUT ri;
            UINT size = sizeof ri;
            if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, &ri, &size, sizeof(RAWINPUTHEADER)) != (UINT)-1 &&
                ri.header.dwType == RIM_TYPEMOUSE && !(ri.data.mouse.usFlags & MOUSE_MOVE_ABSOLUTE) &&
                (ri.data.mouse.lLastX || ri.data.mouse.lLastY)) {
                s->relDx += ri.data.mouse.lLastX;
                s->relDy += ri.data.mouse.lLastY;
                FlushMoves(s, false);
            }
        }
        return DefWindowProcW(h, msg, wp, lp);
    case WM_LBUTTONDOWN: SendButton(s, 1, true, lp); return 0;
    case WM_LBUTTONUP: SendButton(s, 1, false, lp); return 0;
    case WM_RBUTTONDOWN: SendButton(s, 2, true, lp); return 0;
    case WM_RBUTTONUP: SendButton(s, 2, false, lp); return 0;
    case WM_MBUTTONDOWN: SendButton(s, 3, true, lp); return 0;
    case WM_MBUTTONUP: SendButton(s, 3, false, lp); return 0;
    case WM_XBUTTONDOWN: SendButton(s, GET_XBUTTON_WPARAM(wp) == XBUTTON1 ? 4 : 5, true, lp); return TRUE;
    case WM_XBUTTONUP: SendButton(s, GET_XBUTTON_WPARAM(wp) == XBUTTON1 ? 4 : 5, false, lp); return TRUE;
    case WM_MOUSEWHEEL:
    case WM_MOUSEHWHEEL: {
        int16_t d = GET_WHEEL_DELTA_WPARAM(wp);
        if (s->slowInput) FlushMoves(s, true);
        Writer w;
        w.U16(proto::MSG_WHEEL).I16(msg == WM_MOUSEWHEEL ? d : 0).I16(msg == WM_MOUSEHWHEEL ? d : 0);
        s->ep.SendMessage(proto::STREAM_CONTROL, w);
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            SetCursor(Relative(s) ? nullptr : s->cursor ? s->cursor : LoadCursor(nullptr, IDC_ARROW));
            return TRUE;
        }
        break;
    case WM_DROPFILES: {
        HDROP drop = (HDROP)wp;
        std::vector<std::wstring> paths;
        UINT n = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
        for (UINT i = 0; i < n; i++) {
            wchar_t p[MAX_PATH * 4];
            if (DragQueryFileW(drop, i, p, (UINT)std::size(p))) paths.push_back(p);
        }
        DragFinish(drop);
        if (g_clip && !paths.empty()) g_clip->PushFiles(s->id, paths);
        return 0;
    }
    case WM_ACTIVATE:
        if (LOWORD(wp) != WA_INACTIVE && g_audio) g_audio->SetActive(s->id);  // the window in front is the one heard
        if (LOWORD(wp) != WA_INACTIVE && s->connected) {
            // Brought to the front: a static host desktop sends no new frames, and while this window was covered
            // Windows didn't show its updates -- ask for a fresh full picture right away instead of waiting for a change.
            s->ep.RequestKeyframe();
            s->resize = true;
            s->qcv.notify_one();
        }
        if (LOWORD(wp) == WA_INACTIVE) {
            ReleaseKeys(s);
            s->captured = false;
            // A drag that lost the window (Alt+Tab mid-drag) never sees its button-up: forget it, or coming back
            // would find a "held" button and pin the pointer.
            if (s->buttons) {
                s->buttons = 0;
                ReleaseCapture();
            }
            for (int b = 1; b <= 5; b++)  // and let go of them on the host too
                if (s->connected && (s->btnMask & (1u << b))) {
                    Writer m;
                    m.U16(proto::MSG_MOUSE_BTN).U8((uint8_t)b).U8(0);
                    s->ep.SendMessage(proto::STREAM_CONTROL, m);
                }
            s->btnMask = 0;
        }
        UpdateClip(s);
        break;
    case WM_EXITSIZEMOVE:
        SaveWindowPos(s);
        break;
    case WM_SIZE:
        if (wp == SIZE_MAXIMIZED || (wp == SIZE_RESTORED && IsWindowVisible(h))) SaveWindowPos(s);  // maximize button
        if (wp != SIZE_MINIMIZED && s->connected && s->wasMinimized) s->ep.RequestKeyframe();  // restored: fresh picture now
        s->wasMinimized = wp == SIZE_MINIMIZED;
        [[fallthrough]];
    case WM_MOVE:
        s->resize = true;
        s->qcv.notify_one();
        UpdateClip(s);
        PlaceFab(s);
        break;
    case WM_ERASEBKGND:
        return 1;
    case WM_TIMER: {
        if (wp == 8) {  // coalesced mouse motion
            KillTimer(h, 8);
            FlushMoves(s, true);
            return 0;
        }
        if (wp == 7) {  // automatic reconnect
            KillTimer(h, 7);
            if (!s->connected && !s->closing) s->ep.Connect(s->target);
            return 0;
        }
        if (s->fab && s->connected && !IsWindowVisible(s->fab) && IsWindowVisible(h) && !IsIconic(h)) PlaceFab(s);  // first frame / restored
        auto st = s->ep.GetStats();
        bool stalledNow = s->connected && st.silentMs > 1500;
        if (stalledNow != s->stalled) {
            s->stalled = stalledNow;
            if (stalledNow) {  // give the pointer and the keys back right away: Alt+Tab, Win and the mouse work here again
                s->captured = false;
                if (s->buttons) {
                    s->buttons = 0;
                    ReleaseCapture();
                }
                UpdateClip(s);
                ApplyCursor(s);
                s->stallStartMs = NowMs() - st.silentMs;
                s->classifyAtMs = 0;
                Toast(s, L"遠端沒有回應（重開機或斷線？）— 滑鼠和鍵盤已交還這台電腦，恢復後自動接回");
                FLOG("[%s] no packets for %u ms: input handed back to this PC", s->name.c_str(), st.silentMs);
            } else {
                ReleaseKeys(s);  // keys we sent down before the stall (their key-ups never reached the host)
                Toast(s, L"遠端恢復了");
                FLOG("[%s] link answering again", s->name.c_str());
                s->classifyAtMs = NowMs() + 800;  // the host's own report (MSG_HOST_STALL) follows right behind the first packets
            }
        }
        if (s->classifyAtMs && NowMs() >= s->classifyAtMs) {
            s->classifyAtMs = 0;
            uint64_t silentFor = NowMs() - s->stallStartMs;
            if (s->hostStallAtMs >= s->stallStartMs) {
                wchar_t b[200];
                swprintf(b, 200, L"判定：遠端電腦自己卡住了 %.1f 秒（不是網路）", s->hostStallMs / 1000.0);
                Toast(s, b);
                FLOG("[%s] verdict: the REMOTE PC froze (%u ms); client saw %llu ms of silence", s->name.c_str(), s->hostStallMs, (unsigned long long)silentFor);
            } else {
                Toast(s, L"判定：網路／連線中斷（遠端電腦沒有卡住）");
                FLOG("[%s] verdict: the LINK broke (remote PC reported no stall); %llu ms of silence", s->name.c_str(), (unsigned long long)silentFor);
            }
        }
        wchar_t buf[320];
        swprintf(buf, 320, L"%s%s%s  ·  %dx%d %s  ·  %.0f fps  ·  %.1f Mbps  ·  延遲 %.1f ms  ·  RTT %.1f ms",
                 s->keepAwake ? L"🔒 鎖定畫面睡眠中 · " : L"", s->sendPads ? L"🎮 手把傳送中 · " : L"", win::Wide(s->name).c_str(),
                 (int)s->videoW, (int)s->videoH, s->hevc ? L"HEVC" : L"H.264", st.fps, st.mbps, s->latencyUs / 1000.0,
                 st.rttUs / 1000.0);
        if (!s->fullscreen) SetWindowTextW(h, buf);
        if (s->showStats && s->render) {
            swprintf(buf, 320, L"%dx%d %s · %.0f fps · %.1f Mbps\n延遲 %.1f ms（解碼 %.1f ms）· RTT %.1f ms\n掉包 %.1f%% · %s",
                     (int)s->videoW, (int)s->videoH, s->hevc ? L"HEVC" : L"H.264", st.fps, st.mbps, s->latencyUs / 1000.0,
                     s->decodeUs / 1000.0, st.rttUs / 1000.0, st.lossPct, win::Wide(st.path).c_str());
            std::wstring text = buf;
            if (s->stats && NowMs() - s->statsMs < 5000) text += L"\n遠端 " + resview::Short(*s->stats);
            s->render->SetStats(text);
            s->qcv.notify_one();
        }
        uint64_t now = NowMs();
        if (now - s->lastStatLogMs >= 10000) {  // debug log: one line of session health every 10 s
            s->lastStatLogMs = now;
            int shown = 0;
            double presAvg = 0, presMax = 0;
            if (s->render) s->render->TakePresentStats(&shown, &presAvg, &presMax);
            double secs = s->lastShownMs ? (now - s->lastShownMs) / 1000.0 : 10.0;
            s->lastShownMs = now;
            FLOG("[%s] %dx%d %s %.0f fps %.1f Mbps latency %.1f ms decode %.1f ms rtt %.1f ms loss %.2f%% via %s | on screen %.1f fps, "
                 "present avg %.1f max %.1f ms, dropped %d",
                 s->name.c_str(), (int)s->videoW, (int)s->videoH, s->hevc ? "HEVC" : "H.264", st.fps, st.mbps, s->latencyUs / 1000.0,
                 s->decodeUs / 1000.0, st.rttUs / 1000.0, st.lossPct, st.path.c_str(), shown / secs, presAvg, presMax,
                 s->framesDropped.exchange(0));
            {
                std::lock_guard<std::mutex> lk(s->echoMu);
                int rel = s->relSent.exchange(0), btn = s->btnSent.exchange(0);
                if (s->echoN || s->inputQueueMaxMs || rel || btn)
                    FLOG("[%s] input: mouse round trip avg %.0f max %.0f ms (%d samples), mouse queue wait max %d ms; sent %d relative moves, "
                         "%d button events (%s mouse)",
                         s->name.c_str(), s->echoN ? s->echoSumMs / s->echoN : 0.0, s->echoMaxMs, s->echoN, s->inputQueueMaxMs.load(), rel,
                         btn, Relative(s) ? "relative" : "absolute");
                s->echoSumMs = s->echoMaxMs = 0;
                s->echoN = 0;
                s->inputQueueMaxMs = 0;
            }
        }
        return 0;
    }
    case WM_FLUX_TOAST: {
        std::unique_ptr<std::wstring> t((std::wstring*)lp);
        Toast(s, *t);
        return 0;
    }
    case WM_CLOSE:
        CloseSession(s->id, L"");
        return 0;
    case WM_DESTROY:
        ClipCursor(nullptr);
        KillTimer(h, 1);
        s->fab = nullptr;
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

// Each host's stream window comes back where it was last time (position, size, maximized, fullscreen).
std::string WindowPosKey(Session* s) { return "winpos_" + (s->hostIdentity.empty() ? "name_" + s->name : s->hostIdentity); }

void SaveWindowPos(Session* s) {
    if (!s->wnd) return;
    WINDOWPLACEMENT wp{sizeof wp};
    if (s->fullscreen) wp = s->place;  // the windowed placement from before going fullscreen
    else GetWindowPlacement(s->wnd, &wp);
    RECT& r = wp.rcNormalPosition;
    char v[96];
    snprintf(v, sizeof v, "%ld,%ld,%ld,%ld,%d,%d", r.left, r.top, r.right, r.bottom, wp.showCmd == SW_SHOWMAXIMIZED ? 1 : 0,
             s->fullscreen ? 1 : 0);
    if (g_ini[WindowPosKey(s)] == v) return;
    g_ini[WindowPosKey(s)] = v;
    win::SaveIni(g_iniPath, g_ini);
}

// Returns the show command to use; applies the saved placement if it is still on a connected monitor.
int RestoreWindowPos(Session* s, bool* fullscreen) {
    *fullscreen = false;
    auto it = g_ini.find(WindowPosKey(s));
    if (it == g_ini.end()) return SW_SHOW;
    RECT r;
    int max = 0, fs = 0;
    if (sscanf(it->second.c_str(), "%ld,%ld,%ld,%ld,%d,%d", &r.left, &r.top, &r.right, &r.bottom, &max, &fs) != 6) return SW_SHOW;
    if (r.right - r.left < 200 || r.bottom - r.top < 150 || !MonitorFromRect(&r, MONITOR_DEFAULTTONULL)) return SW_SHOW;
    WINDOWPLACEMENT wp{sizeof wp};
    wp.rcNormalPosition = r;
    wp.showCmd = SW_HIDE;
    SetWindowPlacement(s->wnd, &wp);
    *fullscreen = fs != 0;
    return max ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL;
}

void OpenStreamWindow(Session* s) {
    UINT dpi = GetDpiForWindow(g_launcher);
    RECT rc{0, 0, MulDiv(1280, dpi, 96), MulDiv(720, dpi, 96)};
    AdjustWindowRectExForDpi(&rc, WS_OVERLAPPEDWINDOW, FALSE, 0, dpi);
    s->wnd = CreateWindowExW(0, L"FluxStream", win::Wide(s->name).c_str(), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                             rc.right - rc.left, rc.bottom - rc.top, nullptr, nullptr, g_inst, s);
    win::dark::TitleBar(s->wnd);
    s->render = new Renderer();
    if (!s->render->Init(s->wnd)) {
        MessageBoxW(g_launcher, L"無法初始化 Direct3D 11", L"RRC", MB_ICONERROR);
        return;
    }
    // Raw mouse input (the relative motion of a right-drag camera) can be registered for ONE window per process: the
    // one passed last. Registering each stream window here took it away from the others (open a second remote, and
    // the first one's camera stopped turning while its absolute pointer still worked). No target window = it follows
    // the keyboard focus, so whichever stream window you are using gets it.
    RAWINPUTDEVICE rid{0x01, 0x02, 0, nullptr};
    if (!RegisterRawInputDevices(&rid, 1, sizeof rid)) FWARN("[%s] cannot register raw mouse input (%lu)", s->name.c_str(), GetLastError());
    if (g_uiTest.empty()) CreateFab(s);
    DragAcceptFiles(s->wnd, TRUE);
    ChangeWindowMessageFilterEx(s->wnd, WM_DROPFILES, MSGFLT_ALLOW, nullptr);
    ChangeWindowMessageFilterEx(s->wnd, WM_COPYDATA, MSGFLT_ALLOW, nullptr);
    ChangeWindowMessageFilterEx(s->wnd, 0x0049 /*WM_COPYGLOBALDATA*/, MSGFLT_ALLOW, nullptr);
    s->streaming = true;
    s->renderThread = std::thread(RenderThread, s);
    SetTimer(s->wnd, 1, 500, nullptr);
    bool fs = false;
    if (g_audio) g_audio->SetActive(s->id);
    if (!g_uiTest.empty()) HideForTest(s->wnd);
    else {
        ShowWindow(s->wnd, RestoreWindowPos(s, &fs));
        if (fs) ToggleFullscreen(s);
    }
    Toast(s, (L"快捷鍵 Ctrl+Alt+Shift + " + std::wstring(1, g_set.hkFullscreen) + L" 全螢幕 · " + std::wstring(1, g_set.hkMouse) +
              L" 放開滑鼠 · " + std::wstring(1, g_set.hkStats) + L" 狀態 · " + std::wstring(1, g_set.hkDisplay) + L" 切換螢幕 · " +
              std::wstring(1, g_set.hkSettings) + L" 設定 · " + std::wstring(1, g_set.hkDisconnect) + L" 中斷")
                 .c_str());
}

// Tears a session down completely (UI thread only).
void CloseSession(uint32_t id, const std::wstring& reason) {
    Session* s = FindSession(id);
    if (!s || s->closing) return;
    s->closing = true;
    FLOG("[%s] closing session%s%s", s->name.c_str(), reason.empty() ? "" : ": ", win::Utf8(reason).c_str());
    // Only the genuine "sat down and operated this PC" case, not a file push, a log pull, a self-update check or
    // the background resource-monitor link -- those aren't someone controlling the remote machine.
    if (s->connected && !s->monitorOnly && !s->transferOnly && !s->getLogs && !s->selfUpdate) {
        uint64_t secs = s->connectedMs ? (NowMs() - s->connectedMs) / 1000 : 0;
        win::AppendAudit("主體(操作) -> '" + s->name + "' 斷線 (連線 " + std::to_string(secs) + " 秒)");
    }
    if (s->connected) ReleaseKeys(s);
    s->streaming = false;
    if (g_audio && g_audio->Active() == id) g_audio->SetActive(0);
    s->qcv.notify_all();
    if (s->renderThread.joinable()) s->renderThread.join();
    if (s->wnd) {
        SaveWindowPos(s);
        HWND w = s->wnd;
        s->wnd = nullptr;
        DestroyWindow(w);
    }
    delete s->render;
    s->render = nullptr;
    s->ep.Stop();
    if (g_clip) g_clip->RemovePeer(id);
    for (auto& [cid, c] : s->cursors) DestroyCursor(c);
    std::unique_ptr<Session> dead;
    {
        std::lock_guard<std::mutex> lk(g_sessMu);
        auto it = g_sessions.find(id);
        if (it != g_sessions.end()) {
            dead = std::move(it->second);
            g_sessions.erase(it);
        }
    }
    // Not a modal box (it blocked everything): a warning in the main window's status line, or a tray notice when
    // the main window is hidden.
    if (!reason.empty()) {
        SetStatus(L"⚠ " + reason);
        if (!IsWindowVisible(g_launcher) || IsIconic(g_launcher)) TrayBalloon(L"RRC", reason);
        FlashWindow(g_launcher, FALSE);
    }
    RefreshList();
}

// ---------------------------------------------------------------- launcher

std::wstring GetText(int id) {
    wchar_t buf[512];
    GetDlgItemTextW(g_launcher, id, buf, 512);
    std::wstring s = buf;
    while (!s.empty() && s.back() == L' ') s.pop_back();
    while (!s.empty() && s.front() == L' ') s.erase(s.begin());
    return s;
}

bool OlderThanMine(const std::string& v) {
    int a = 0, b = 0, c = 0;
    sscanf(kFluxVersion, "%d.%d.%d", &a, &b, &c);
    return v.empty() || !VersionAtLeast(v, a, b, c);
}

// ---------------------------------------------------------------- custom names (keyed by the host's identity)

std::vector<std::string> g_rowIdentity;  // list row -> host identity hex ("" if unknown)
bool g_renaming = false;

std::string DisplayName(const std::string& identity, const std::string& name) {
    auto it = g_ini.find("alias_" + identity);
    return identity.empty() || it == g_ini.end() || it->second.empty() ? name : it->second;
}

std::wstring SessionTag(const std::string& addrOrId) {
    std::lock_guard<std::mutex> lk(g_sessMu);
    for (auto& [id, s] : g_sessions)
        if (!s->transferOnly && (s->target.direct == addrOrId || s->target.hostId == addrOrId)) {
            if (!s->connected) return L"連線中…";
            std::wstring v = s->hostVersion.empty() ? L"舊版" : L"v" + win::Wide(s->hostVersion);
            bool older = OlderThanMine(s->hostVersion);
            return L"已連線 · " + v + (older ? L"（可更新）" : L"");
        }
    return L"";
}

void RefreshList() {
    ListView_DeleteAllItems(g_list);
    g_rowIdentity.clear();
    int row = 0;
    std::string rowId;
    int rowKind = 0;
    auto add = [&](const std::wstring& name, const std::wstring& where, std::wstring tag) {
        g_rowIdentity.push_back(rowId);
        std::wstring live = SessionTag(win::Utf8(where));
        if (!live.empty()) tag = live + (tag.empty() ? L"" : L" · " + tag);
        else if (auto v = g_hostVer.find(win::Utf8(where)); v != g_hostVer.end())
            tag += v->second.empty() ? L" · 舊版" : L" · v" + win::Wide(v->second) + (OlderThanMine(v->second) ? L"（可更新）" : L"");
        LVITEMW it{LVIF_TEXT | LVIF_IMAGE, row};
        it.iImage = rowKind;
        it.pszText = (LPWSTR)name.c_str();
        ListView_InsertItem(g_list, &it);
        ListView_SetItemText(g_list, row, 1, (LPWSTR)where.c_str());
        ListView_SetItemText(g_list, row, 2, (LPWSTR)tag.c_str());
        row++;
    };
    std::set<std::string> seen;
    for (auto& f : g_found) {
        std::string key = Hex(f.identity, 32);
        seen.insert(key);
        rowId = key;
        rowKind = f.kind;
        add(win::Wide(DisplayName(key, f.name)), win::Wide(f.addr.Str()), f.kind ? L"手機 · 區網／USB" : L"區網");
    }
    for (auto& s : g_saved)
        if (!seen.count(s.identity)) {
            rowId = s.identity;
            rowKind = s.kind;
            add(win::Wide(DisplayName(s.identity, s.name)), win::Wide(s.id.empty() ? s.addr : s.id), s.kind ? L"手機 · 已配對" : L"已配對");
        }
    UpdateResourceCells();
    // Same machines in the "send to" picker; keep the current choice.
    if (g_sendCombo) {
        int cur = (int)SendMessageW(g_sendCombo, CB_GETCURSEL, 0, 0);
        std::string keep = cur >= 0 && cur < (int)g_sendTargets.size() ? g_sendTargets[cur] : g_ini["send_to"];
        SendMessageW(g_sendCombo, CB_RESETCONTENT, 0, 0);
        g_sendTargets.clear();
        int pick = -1;
        for (int i = 0; i < row; i++) {
            wchar_t nm[128], wh[128];
            ListView_GetItemText(g_list, i, 0, nm, 128);
            ListView_GetItemText(g_list, i, 1, wh, 128);
            std::wstring label = std::wstring(nm) + L"　" + wh;
            SendMessageW(g_sendCombo, CB_ADDSTRING, 0, (LPARAM)label.c_str());
            g_sendTargets.push_back(win::Utf8(wh));
            if (g_sendTargets.back() == keep) pick = i;
        }
        SendMessageW(g_sendCombo, CB_SETCURSEL, pick >= 0 ? pick : (row ? 0 : -1), 0);
    }
}

// "ID or ip[:port]" -> connect target with the pinned key and a display name we know for it.
ConnectTarget MakeTarget(const std::string& target, std::string* name) {
    bool isId = std::all_of(target.begin(), target.end(), ::isdigit) && target.size() >= 6;
    ConnectTarget t;
    if (isId) t.hostId = target;
    else t.direct = target;
    *name = target;
    std::string identity;
    for (auto& f : g_found)
        if (f.addr.Str() == target || f.hostId == target) {
            if (!isId) t.direct = f.addr.Str();
            *name = f.name;
            identity = Hex(f.identity, 32);
        }
    for (auto& sv : g_saved)
        if ((isId && sv.id == target) || (!isId && sv.addr == t.direct)) {
            t.hasPinnedKey = FromHex(sv.identity, t.pinnedKey, 32);
            *name = sv.name;
            identity = sv.identity;
        }
    *name = DisplayName(identity, *name);
    // Signed control: our certificate chain travels with every connection (a one-way PC has no other way to learn it).
    t.trustBundle = trustsync::MyBundle(g_identity.pk);
    // By ID: besides the broadcast on every local / virtual-machine network, ask the addresses where we last saw it and
    // every Tailscale peer directly (broadcasts do not cross Tailscale). A server, if set, is asked at the same time.
    if (isId) {
        for (auto& sv : g_saved)
            if (sv.id == target && !sv.addr.empty()) t.hints.push_back(sv.addr);
        for (auto& f : g_found)
            if (f.hostId == target) t.hints.push_back(f.addr.Str());
        std::lock_guard<std::mutex> lk(g_tsMu);
        t.hints.insert(t.hints.end(), g_tsPeers.begin(), g_tsPeers.end());
    }
    return t;
}

bool SameTarget(const ConnectTarget& a, const ConnectTarget& b) {
    return (!a.hostId.empty() && a.hostId == b.hostId) || (!a.direct.empty() && a.direct == b.direct);
}

Session* CreateSession(const ConnectTarget& t, const std::string& name, bool transferOnly, bool monitorOnly = false);

void StartConnect() {
    std::string target = win::Utf8(GetText(IDC_TARGET));
    if (target.empty()) {
        SetStatus(L"請輸入主機 ID，或從清單選一台電腦");
        return;
    }
    g_ini["server"] = win::Utf8(GetText(IDC_SERVER));
    g_ini["last"] = target;
    win::SaveIni(g_iniPath, g_ini);
    std::string name;
    ConnectTarget t = MakeTarget(target, &name);
    // Already viewing (or connecting to) it: just bring that window forward -- unless the user allows several
    // windows to one PC. Same PC = same identity key, whether it was typed as an ID, an IP or IP:port.
    if (!g_set.multiWindow) {
        auto norm = [](std::string a) { return a.empty() || a.find(':') != std::string::npos ? a : a + ":" + std::to_string(proto::kHostPort); };
        std::string ident = t.hasPinnedKey ? Hex(t.pinnedKey, 32) : "";
        for (auto& f : g_found)
            if (ident.empty() && ((!t.hostId.empty() && f.hostId == t.hostId) || (!t.direct.empty() && f.addr.Str() == norm(t.direct))))
                ident = Hex(f.identity, 32);
        HWND show = nullptr;
        {
            std::lock_guard<std::mutex> lk(g_sessMu);
            for (auto& [id, s] : g_sessions)
                if (!s->transferOnly && !s->monitorOnly && !s->closing && s->wnd &&
                    (SameTarget(s->target, t) || (!ident.empty() && s->hostIdentity == ident) ||
                     (!t.direct.empty() && norm(s->target.direct) == norm(t.direct)))) {
                    show = s->wnd;
                    break;
                }
        }
        if (show) {
            if (IsIconic(show)) ShowWindow(show, SW_RESTORE);
            SetForegroundWindow(show);
            SetStatus(L"已經開著這台的視窗，已叫到最前面（要同時開多個，請到設定打開「同一台電腦可以開多個視窗」）");
            return;
        }
    }
    t.password = win::Utf8(GetText(IDC_PASSWORD));
    t.rememberDevice = IsDlgButtonChecked(g_launcher, IDC_REMEMBER) == BST_CHECKED;
    CreateSession(t, name, false);
}

Session* CreateSession(const ConnectTarget& t, const std::string& name, bool transferOnly, bool monitorOnly) {
    auto sess = std::make_unique<Session>();
    Session* s = sess.get();
    s->id = g_nextSession++;
    s->name = name;
    s->target = t;
    s->transferOnly = transferOnly || monitorOnly;
    s->monitorOnly = monitorOnly;
    if (t.hasPinnedKey) s->hostIdentity = Hex(t.pinnedKey, 32);
    for (auto& f : g_found)
        if (!t.direct.empty() && f.addr.Str() == t.direct) s->hostIdentity = Hex(f.identity, 32);
    {
        auto it = g_ini.find("keepawake_" + (s->hostIdentity.empty() ? "name_" + s->name : s->hostIdentity));
        s->keepAwake = !s->transferOnly && it != g_ini.end() && it->second == "1";
        auto nw = g_ini.find("nowinkey_" + (s->hostIdentity.empty() ? "name_" + s->name : s->hostIdentity));
        s->noWinKey = nw != g_ini.end() && nw->second == "1";
        auto pd = g_ini.find("pads_" + (s->hostIdentity.empty() ? "name_" + s->name : s->hostIdentity));
        s->sendPads = pd != g_ini.end() && pd->second == "1";
    }
    uint32_t sid = s->id;
    ClientEndpoint::Callbacks cb;
    cb.onState = [sid](ClientState st, FailReason r) {
        PostMessageW(g_launcher, WM_FLUX_STATE, sid, (LPARAM)((int)st | ((int)r << 8)));
    };
    cb.onHostKey = [sid](const uint8_t k[32]) {
        bool ok = !trustsync::Active() || trustsync::Valid(k, trust::ROLE_FULL_HOST);
        {
            std::lock_guard<std::mutex> lk(g_pushOkMu);
            if (ok) g_pushOk.insert(sid);
            else g_pushOk.erase(sid);
        }
        if (!ok) FLOG("session %u: host is not an approved full computer -- its pushes / updates are refused", sid);
        auto* a = new std::array<uint8_t, 32>;
        memcpy(a->data(), k, 32);
        PostMessageW(g_launcher, WM_FLUX_HOSTKEY, sid, (LPARAM)a);
    };
    cb.onMessage = [sid](uint8_t stream, const uint8_t* m, size_t n) {
        if (stream == proto::STREAM_BULK) {
            if (g_clip) g_clip->OnBulk(sid, m, n);
        } else if (n >= 2) {
            PostMessageW(g_launcher, WM_FLUX_MSG, sid, (LPARAM) new std::vector<uint8_t>(m, m + n));
        }
    };
    cb.onFrame = [s](VideoAssembler::Frame&& f) {
        std::lock_guard<std::mutex> lk(s->qmu);
        s->queue.push_back({std::move(f.data), (f.flags & proto::VF_KEY) != 0, f.captureUs});
        s->qcv.notify_one();
    };
    cb.onFast = [sid, s](const uint8_t* p, size_t n) {
        if (n >= 6 && p[0] == proto::FAST_AUDIO && g_audio) g_audio->OnPacket(sid, p + 1, n - 1);
        if (n >= 6 && p[0] == proto::FAST_CURSOR) {  // the host's cursor reached a position we sent: input round trip
            int cx = Get16(p + 1), cy = Get16(p + 3);
            if (p[5] != 0) s->hostCurX = cx, s->hostCurY = cy;  // not while a game hid it (hidden = the game parked it)
            uint64_t now = NowUs();
            std::lock_guard<std::mutex> lk(s->echoMu);
            for (size_t i = s->echoSent.size(); i-- > 0;) {
                auto [x, y, t] = s->echoSent[i];
                if (std::abs(x - cx) <= 150 && std::abs(y - cy) <= 150) {
                    double ms = (now - t) / 1000.0;
                    s->echoSumMs += ms;
                    s->echoMaxMs = std::max(s->echoMaxMs, ms);
                    s->echoN++;
                    s->echoSent.erase(s->echoSent.begin(), s->echoSent.begin() + i + 1);
                    break;
                }
            }
        }
        if (n >= 6 && p[0] == proto::FAST_CURSOR) PostMessageW(g_launcher, WM_FLUX_CURSOR, sid, p[5]);  // 0/1/2
    };
    {
        std::lock_guard<std::mutex> lk(g_sessMu);
        g_sessions[sid] = std::move(sess);
    }
    ClientCaps caps = MakeCaps(MonitorFromWindow(g_launcher, MONITOR_DEFAULTTOPRIMARY), s->keepAwake);
    if (s->transferOnly) caps.flags |= proto::QF_NO_VIDEO;  // the host won't capture or encode for us
    if (!s->ep.Start(g_identity, g_ini["device_name"], g_ini["server"], caps, cb)) {
        CloseSession(sid, L"無法建立網路連線");
        return nullptr;
    }
    FLOG("[%s] connecting to %s%s", name.c_str(), t.hostId.empty() ? t.direct.c_str() : ("ID " + t.hostId).c_str(),
         monitorOnly ? " (resource monitor only)" : transferOnly ? " (file transfer only)" : "");
    if (!s->transferOnly) SetStatus(L"正在連線到 " + win::Wide(name) + L"…");
    s->ep.Connect(t);
    RefreshList();
    return s;
}

// ---------------------------------------------------------------- file sending

struct SendJob {
    uint32_t sid, clip;
    std::string name;
    bool closeWhenDone;
    uint64_t startMs;
};
std::vector<SendJob> g_sends;

void SetSendText(const std::wstring& t) { SetWindowTextW(g_sendText, t.c_str()); }

void BeginPush(Session* s, const std::vector<std::wstring>& paths, bool closeWhenDone) {
    uint32_t clip = g_clip ? g_clip->PushFiles(s->id, paths, true) : 0;
    if (!clip) {
        SetSendText(L"傳送失敗：沒有可傳送的檔案");
        if (closeWhenDone) CloseSession(s->id, L"");
        return;
    }
    g_sends.push_back({s->id, clip, s->name, closeWhenDone, NowMs()});
    SetSendText(L"正在傳送到 " + win::Wide(s->name) + L"…");
}

void SendFiles(const std::string& where, const std::vector<std::wstring>& paths) {
    if (paths.empty()) return;
    if (where.empty()) {
        SetSendText(L"請先在「傳送到」選一台電腦");
        return;
    }
    std::string name;
    ConnectTarget t = MakeTarget(where, &name);
    // Reuse a live connection to that machine; BeginPush runs outside the lock (the push callbacks take it).
    Session* live = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_sessMu);
        for (auto& [id, s] : g_sessions)
            if (s->connected && !s->closing && !s->monitorOnly && SameTarget(s->target, t)) live = s.get();
    }
    if (live) {
        BeginPush(live, paths, false);
        return;
    }
    t.rememberDevice = true;
    Session* s = CreateSession(t, name, true);
    if (!s) return;
    s->pendingFiles = paths;
    SetSendText(L"正在連線到 " + win::Wide(name) + L" 以傳送檔案…");
}

void UpdateSends() {
    for (size_t i = 0; i < g_sends.size();) {
        auto& j = g_sends[i];
        uint64_t sent = 0, total = 0;
        bool done = false;
        bool known = g_clip && g_clip->PushProgress(j.clip, &sent, &total, &done);
        Session* s = FindSession(j.sid);
        if (!known || !s) {
            SetSendText(L"傳送到 " + win::Wide(j.name) + L" 中斷了");
            g_sends.erase(g_sends.begin() + i);
            continue;
        }
        int pct = total ? (int)(std::min<uint64_t>(sent, total) * 100 / total) : (done ? 100 : 0);
        if (done) pct = 100;
        SendMessageW(g_sendBar, PBM_SETPOS, pct, 0);
        double secs = std::max<uint64_t>(1, NowMs() - j.startMs) / 1000.0;
        wchar_t buf[256];
        if (done) {
            swprintf(buf, 256, L"✓ 已傳送到 %s（%.1f MB，%.1f 秒）— 存在對方的 下載\\RRC", win::Wide(j.name).c_str(), total / 1048576.0, secs);
            SetSendText(buf);
            FLOG("[%s] file send finished: %llu bytes in %.1f s", j.name.c_str(), (unsigned long long)total, secs);
            if (j.closeWhenDone) CloseSession(j.sid, L"");
            g_sends.erase(g_sends.begin() + i);
            if (g_exitWhenSent && g_sends.empty()) PostMessageW(g_launcher, WM_CLOSE, 0, 0);
            continue;
        }
        swprintf(buf, 256, L"正在傳送到 %s：%d%%（%.1f / %.1f MB，%.1f MB/s）", win::Wide(j.name).c_str(), pct, sent / 1048576.0,
                 total / 1048576.0, sent / 1048576.0 / secs);
        SetSendText(buf);
        i++;
    }
}

std::vector<std::wstring> PickFiles(HWND owner) {
    std::vector<std::wstring> out;
    Microsoft::WRL::ComPtr<IFileOpenDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) return out;
    DWORD opt = 0;
    dlg->GetOptions(&opt);
    dlg->SetOptions(opt | FOS_ALLOWMULTISELECT | FOS_FORCEFILESYSTEM);
    dlg->SetTitle(L"選擇要傳送的檔案");
    if (FAILED(dlg->Show(owner))) return out;
    Microsoft::WRL::ComPtr<IShellItemArray> items;
    if (FAILED(dlg->GetResults(&items))) return out;
    DWORD n = 0;
    items->GetCount(&n);
    for (DWORD i = 0; i < n; i++) {
        Microsoft::WRL::ComPtr<IShellItem> it;
        PWSTR p = nullptr;
        if (SUCCEEDED(items->GetItemAt(i, &it)) && SUCCEEDED(it->GetDisplayName(SIGDN_FILESYSPATH, &p))) out.push_back(p);
        CoTaskMemFree(p);
    }
    return out;
}

// ---------------------------------------------------------------- resource monitor (launcher side)

bool LauncherVisible() { return g_launcher && IsWindowVisible(g_launcher) && !IsIconic(g_launcher); }

// The list's "資源" column: numbers from whichever connection to that machine carries them.
void UpdateResourceCells() {
    if (!g_list) return;
    uint64_t now = NowMs();
    int rows = ListView_GetItemCount(g_list);
    for (int i = 0; i < rows; i++) {
        wchar_t wh[128], cur[512];
        ListView_GetItemText(g_list, i, 1, wh, 128);
        std::string key = win::Utf8(wh);
        std::wstring text;
        bool trying = false;
        {
            std::lock_guard<std::mutex> lk(g_sessMu);
            for (auto& [id, s] : g_sessions) {
                if (s->closing || SessionKey(s.get()) != key || (s->transferOnly && !s->monitorOnly)) continue;
                if (s->stats && now - s->statsMs < 5000) text = resview::Short(*s->stats);
                else trying = true;
            }
        }
        if (text.empty()) text = g_monNote.count(key) ? g_monNote[key] : trying ? L"…" : L"";
        ListView_GetItemText(g_list, i, 3, cur, 512);
        if (text != cur) ListView_SetItemText(g_list, i, 3, (LPWSTR)text.c_str());
    }
}

// Keeps one connection per machine that should report resources: every machine in the list while the launcher
// is on screen, plus any machine whose 資源監視 window is open. A streaming session doubles as that connection;
// otherwise a "monitor only" connection is opened (no video, no clipboard). Each connection then subscribes at
// the level it needs: 2 with a detail window open, 1 for the list / the stream overlay, 0 for nothing.
void ReconcileMonitors() {
    uint64_t now = NowMs();
    std::set<std::string> want;
    if (LauncherVisible() && g_list && !g_autoUpdate && !g_exitWhenSent) {  // not in the --update / --send helpers
        int rows = ListView_GetItemCount(g_list);
        for (int i = 0; i < rows; i++) {
            wchar_t wh[128];
            ListView_GetItemText(g_list, i, 1, wh, 128);
            want.insert(win::Utf8(wh));
        }
    }
    for (auto& r : g_resWins)
        if (!r.target.empty()) want.insert(r.target);

    std::vector<uint32_t> closeIds;
    std::set<std::string> covered;
    {
        std::lock_guard<std::mutex> lk(g_sessMu);
        std::set<std::string> streamed;
        for (auto& [id, s] : g_sessions)
            if (!s->transferOnly && !s->closing) streamed.insert(SessionKey(s.get()));
        for (auto& [id, s] : g_sessions) {
            if (s->closing) continue;
            std::string key = SessionKey(s.get());
            // Hosts before v0.5 never say their version (nor honour "no video"): leave them alone for a while.
            if (s->monitorOnly && s->connected && s->hostVersion.empty() && now - s->connectedMs > 3000) {
                g_monNote[key] = L"對方是舊版 RRC，更新到 v0.6 以上才看得到資源";
                g_hostVer[key] = "";
                g_monRetryMs[key] = now + 600000;
                closeIds.push_back(id);
                continue;
            }
            if (s->monitorOnly && (!want.count(key) || streamed.count(key))) closeIds.push_back(id);
            else if (!s->transferOnly || s->monitorOnly) covered.insert(key);
        }
    }
    for (uint32_t id : closeIds) CloseSession(id, L"");
    for (auto& where : want) {
        if (covered.count(where) || now < g_monRetryMs[where]) continue;
        std::string name;
        ConnectTarget t = MakeTarget(where, &name);
        if (!t.hasPinnedKey && t.direct.empty()) continue;  // never paired over the internet: nothing to monitor silently
        t.rememberDevice = false;
        g_monRetryMs[where] = now + 30000;  // CreateSession may fail synchronously; don't hammer
        CreateSession(t, name, false, true);
    }
    std::lock_guard<std::mutex> lk(g_sessMu);
    for (auto& [id, s] : g_sessions) {
        if (!s->connected || s->closing || (s->transferOnly && !s->monitorOnly)) continue;
        std::string key = SessionKey(s.get());
        int level = ResWindowFor(key) ? 2 : (want.count(key) || s->showStats) ? 1 : 0;
        if (s->hostVersion.empty() || !VersionAtLeast(s->hostVersion, 0, 6, 0)) level = 0;  // older hosts don't know it
        if (level == s->statsLevel) continue;
        Writer w;
        w.U16(proto::MSG_STATS_SUB).U8((uint8_t)level);
        s->ep.SendMessage(proto::STREAM_CONTROL, w);
        s->statsLevel = level;
    }
}

void OpenResWindow(const std::string& target, const std::wstring& name) {
    if (HWND w = ResWindowFor(target)) {
        ShowWindow(w, SW_RESTORE);
        SetForegroundWindow(w);
        return;
    }
    HWND w = resview::Open(g_launcher, name, [target] {
        g_resWins.erase(std::remove_if(g_resWins.begin(), g_resWins.end(), [&](auto& r) { return r.target == target; }),
                        g_resWins.end());
        if (target.empty()) g_localMon.reset();
        else ReconcileMonitors();
    }, g_uiTest.empty());
    if (!g_uiTest.empty()) HideForTest(w);
    g_resWins.push_back({w, target});
    if (target.empty()) {
        win::SysMonitor::Callbacks cb;
        cb.onSummary = [w](const SysSummary& s) { resview::PostSummary(w, s); };
        cb.onDetail = [w](const SysDetail& d) { resview::PostDetail(w, d); };
        g_localMon = std::make_unique<win::SysMonitor>(cb);
        g_localMon->SetLevel(2);
        return;
    }
    g_monRetryMs.erase(target);  // the user asked: try now
    if (g_monNote.count(target)) resview::SetNote(w, g_monNote[target]);
    {
        std::lock_guard<std::mutex> lk(g_sessMu);
        for (auto& [id, s] : g_sessions)
            if (SessionKey(s.get()) == target && s->stats) resview::PostSummary(w, *s->stats);
    }
    ReconcileMonitors();
}

// ---------------------------------------------------------------- 檢查更新 (pull the newest RRC from the LAN)

// Every RRC on the LAN announces its version in discovery; if one is newer than us, ask it for its RRC.exe.
void CheckForUpdates(bool quietIfNone) {
    const DiscoveredHost* best = nullptr;
    for (auto& f : g_found)
        if (!f.version.empty() && win::VersionNewer(f.version, kFluxVersion) && (!best || win::VersionNewer(f.version, best->version)))
            best = &f;
    if (!best) {
        std::wstring msg = L"已是最新版本（v" + win::Wide(kFluxVersion) + L"）：區網中沒有比這台更新的 RRC";
        SetStatus(msg);
        if (!quietIfNone) MessageBoxW(g_launcher, msg.c_str(), L"RRC 檢查更新", MB_ICONINFORMATION);
        return;
    }
    std::string ident = Hex(best->identity, 32);
    std::wstring who = win::Wide(DisplayName(ident, best->name));
    std::wstring q = L"「" + who + L"」有 RRC v" + win::Wide(best->version) + L"（這台是 v" + win::Wide(kFluxVersion) +
                     L"）。\n\n要更新這台嗎？更新後會自動重新啟動 RRC（連線中的遠端會先中斷）。";
    if (MessageBoxW(g_launcher, q.c_str(), L"RRC 檢查更新", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    std::string name;
    ConnectTarget t = MakeTarget(best->addr.Str(), &name);
    t.rememberDevice = false;
    if (Session* s = CreateSession(t, name, true)) s->selfUpdate = true;
}

// ---------------------------------------------------------------- updates from GitHub (private repository)

struct GhResult {
    bool manual = false;
    std::string version;
    std::wstring path, err;  // path set = a newer RRC.exe was downloaded there
};
std::atomic<bool> g_ghBusy{false};
std::wstring g_pendingUpdate;

bool StreamWindowOpen() {
    std::lock_guard<std::mutex> lk(g_sessMu);
    for (auto& [id, s] : g_sessions)
        if (!s->transferOnly && s->wnd) return true;
    return false;
}

// Asks GitHub for the newest release on a background thread; the result comes back as WM_FLUX_GHRESULT.
// manual (檢查更新): asks before installing, and falls back to the LAN if GitHub can't be used.
void StartGitHubCheck(bool manual) {
    if (g_ghBusy.exchange(true)) return;
    if (manual) SetStatus(L"正在向 GitHub 檢查更新…");
    std::thread([manual] {
        auto* r = new GhResult;
        r->manual = manual;
        std::string token = win::gh::LoadToken();
        win::gh::Release rel;
        if (win::gh::Latest(token, &rel, &r->err)) {
            r->version = rel.version;
            if (win::VersionNewer(rel.version, kFluxVersion)) {
                wchar_t tmp[MAX_PATH];
                GetTempPathW(MAX_PATH, tmp);
                std::wstring path = std::wstring(tmp) + L"RRC.update-" + win::Wide(rel.version) + L".exe";
                if (win::gh::Download(token, rel, path, &r->err)) {
                    FLOG("github: downloaded RRC %s", rel.version.c_str());
                    r->path = path;
                }
            }
        }
        if (!PostMessageW(g_launcher, WM_FLUX_GHRESULT, 0, (LPARAM)r)) {
            g_ghBusy = false;
            delete r;
        }
    }).detach();
}

void InstallSelfUpdate(const std::wstring& path) {
    std::wstring product;
    std::string version;
    if (!win::ExeInfo(path, &product, &version) || product != L"RRC" || !win::VersionNewer(version, kFluxVersion)) {
        DeleteFileW(path.c_str());
        SetStatus(L"收到的檔案不是較新的 RRC，已忽略");
        return;
    }
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring old = std::wstring(self) + L".old-" + std::to_wstring(GetTickCount64());
    if (!MoveFileExW(self, old.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        SetStatus(L"無法更新：RRC.exe 換不掉（權限不足？）");
        return;
    }
    if (!MoveFileExW(path.c_str(), self, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        MoveFileExW(old.c_str(), self, MOVEFILE_REPLACE_EXISTING);
        SetStatus(L"無法放入新版本，已還原");
        return;
    }
    FLOG("updated this PC to RRC %s, restarting", version.c_str());
    // The background host runs the same file: restart it so it is the new version too.
    if (win::HostRunning()) {
        win::SignalHostQuit();
        for (int i = 0; i < 50 && win::HostRunning(); i++) Sleep(100);
        win::StartHostBackground();
    }
    // Restart this window as the new version.
    if (g_single) CloseHandle(g_single), g_single = nullptr;
    STARTUPINFOW si{sizeof si};
    PROCESS_INFORMATION pi{};
    std::wstring line = L"\"" + std::wstring(self) + L"\"";
    if (CreateProcessW(self, line.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    g_quitting = g_selfUpdating = true;
    PostMessageW(g_launcher, WM_CLOSE, 0, 0);
}

void ApplySettingsToSessions() {
    if (g_clip) g_clip->SetDirections(g_set.clipSend, g_set.clipRecv);
    if (g_audio) g_audio->SetEnabled(g_set.audio);
    std::lock_guard<std::mutex> lk(g_sessMu);
    for (auto& [id, s] : g_sessions)
        if (s->connected) s->ep.SendQuality(MakeCaps(MonitorFromWindow(s->wnd, MONITOR_DEFAULTTONEAREST), s->keepAwake));
}

LRESULT CALLBACK LauncherProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    static UINT taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    static UINT checkUpdate = RegisterWindowMessageW(L"RRC_CheckUpdate");  // from the host's tray menu
    if (msg == checkUpdate) {
        ShowMain(-1);
        SetTimer(h, 11, 2500, nullptr);  // give LAN discovery a moment to hear every PC's version
        return 0;
    }
    if (msg == taskbarCreated && !g_quitting) {  // Explorer restarted: put the icon back
        AddLauncherTray();
        return 0;
    }
    switch (msg) {
    case WM_FLUX_TRAYICON:
        if (LOWORD(lp) == WM_LBUTTONUP || LOWORD(lp) == WM_LBUTTONDBLCLK) ShowMain(-1);
        else if (LOWORD(lp) == WM_RBUTTONUP) TrayMenu();
        else if (LOWORD(lp) == NIN_BALLOONUSERCLICK && g_balloonOpensInbox)
            ShellExecuteW(nullptr, L"open", win::InboxDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        return 0;
    case WM_FLUX_SHOW: {
        // Starting RRC again is also how a stuck user tries to get out: let go of every pointer lock and grabbed key
        // first, then bring the main window up (from where 中斷連線 is one click away).
        std::vector<Session*> all;
        {
            std::lock_guard<std::mutex> lk(g_sessMu);
            for (auto& [id, sp] : g_sessions) all.push_back(sp.get());
        }
        for (Session* s : all) {
            if (!s->wnd) continue;
            if (s->connected) ReleaseKeys(s);
            s->captured = false;
            UpdateClip(s);
            ApplyCursor(s);
        }
        ClipCursor(nullptr);
        ShowMain(-1);
        return 0;
    }
    case WM_FLUX_GHRESULT: {
        std::unique_ptr<GhResult> r((GhResult*)lp);
        g_ghBusy = false;
        if (!r->path.empty()) {
            if (r->manual) {
                std::wstring q = L"GitHub 上有 RRC v" + win::Wide(r->version) + L"（這台是 v" + win::Wide(kFluxVersion) +
                                 L"）。\n\n要更新這台嗎？更新後會自動重新啟動 RRC（連線中的遠端會先中斷）。";
                if (MessageBoxW(g_launcher, q.c_str(), L"RRC 檢查更新", MB_YESNO | MB_ICONQUESTION) == IDYES) InstallSelfUpdate(r->path);
                else DeleteFileW(r->path.c_str());
            } else if (StreamWindowOpen()) {
                // Don't cut a game session: install once every remote window is closed.
                g_pendingUpdate = r->path;
                SetStatus(L"已下載 RRC v" + win::Wide(r->version) + L"，關閉遠端視窗後自動更新");
                SetTimer(h, 14, 30000, nullptr);
            } else {
                InstallSelfUpdate(r->path);
            }
        } else if (r->manual) {
            if (!r->err.empty()) SetStatus(L"GitHub：" + r->err + L"；改查區網");
            if (r->err.empty()) {
                std::wstring msg = L"已是最新版本（v" + win::Wide(kFluxVersion) + L"，GitHub）";
                SetStatus(msg);
                MessageBoxW(g_launcher, msg.c_str(), L"RRC 檢查更新", MB_ICONINFORMATION);
            } else {
                CheckForUpdates(false);  // no token / GitHub unreachable: the LAN way
            }
        } else if (!r->err.empty()) {
            FWARN("github update check: %s", win::Utf8(r->err).c_str());
        }
        return 0;
    }
    case WM_FLUX_GOOGLE: {
        std::unique_ptr<GoogleResult> r((GoogleResult*)lp);
        g_googleBusy = false;
        if (!r->acc.ok()) {
            SetPageStatus(L"Google 登入失敗：" + r->err);
            LoadSettingsPage();
            return 0;
        }
        win::Ini ini = win::LoadIni(HostIniPath());
        if (!ini["owner_sub"].empty() && ini["owner_sub"] != r->acc.sub) {
            gauth::SignOut();
            SetPageStatus(L"這台電腦的擁有者是另一個 Google 帳號，登入已取消。要換帳號請先按「更換擁有者…」");
        } else if (!r->regOk) {
            SetPageStatus(L"Google 登入成功，但無法建立裝置名單（" + r->regErr + L"），所以先不鎖定這台");
        } else {
            ini["owner_sub"] = r->acc.sub;
            ini["owner_email"] = r->acc.email;
            win::SaveIni(HostIniPath(), ini);
            SetPageStatus(L"已登入 " + win::Wide(r->acc.email) + L"，這台現在只接受這個帳號");
        }
        LoadSettingsPage();
        return 0;
    }
    case WM_FLUX_SELFUPDATE: {
        std::unique_ptr<std::wstring> p((std::wstring*)lp);
        bool fromFull;
        {
            std::lock_guard<std::mutex> lk(g_pushOkMu);
            fromFull = g_pushOk.count((uint32_t)wp) != 0;
        }
        if (wp == g_updateFrom && g_updateFrom && fromFull) InstallSelfUpdate(*p);
        else DeleteFileW(p->c_str());  // nobody asked for it
        return 0;
    }
    case WM_COPYDATA: {
        // The (elevated, iconless) host asks us to show its "files received" notice.
        auto* cd = (COPYDATASTRUCT*)lp;
        if (cd->dwData == 0x52524331 /*'RRC1'*/ && cd->cbData >= 2) {
            std::wstring text((const wchar_t*)cd->lpData, cd->cbData / 2);
            g_balloonOpensInbox = true;
            TrayBalloon(L"RRC：收到檔案", text);
            return TRUE;
        }
        if (cd->dwData == 0x52524332 /*'RRC2': another RRC.exe --connect <target>*/ && cd->cbData >= 2 && cd->cbData < 1024) {
            std::wstring target((const wchar_t*)cd->lpData, cd->cbData / 2);
            SetDlgItemTextW(h, IDC_TARGET, target.c_str());
            PostMessageW(h, WM_COMMAND, IDC_CONNECT, 0);
            return TRUE;
        }
        break;
    }
    case WM_SIZE:
        // Minimized: stop the list's background monitor connections (open 資源監視 windows keep theirs).
        if (wp == SIZE_MINIMIZED || wp == SIZE_RESTORED) PostMessageW(h, WM_TIMER, 3, 0);
        break;
    case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT: case WM_CTLCOLORBTN: case WM_CTLCOLORLISTBOX: {
        LRESULT br = win::dark::CtlColor(msg, wp, lp);
        if ((HWND)lp == g_status) {  // warnings ("⚠ ...") in orange
            wchar_t first[2] = {};
            GetWindowTextW(g_status, first, 2);
            if (first[0] == L'⚠') SetTextColor((HDC)wp, RGB(255, 167, 38));
        }
        return br;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_CONNECT: StartConnect(); break;
        case IDC_TAB_REMOTE: ShowTab(0); break;
        case IDC_TAB_SETTINGS: ShowTab(1); break;
        case IDC_TAB_PHONE: ShowTab(2); break;
        case IDC_SETTINGS: OpenSettings(h); break;
        case IDC_DROP:
            if (HIWORD(wp) == STN_CLICKED) {
                int sel = (int)SendMessageW(g_sendCombo, CB_GETCURSEL, 0, 0);
                std::string to = sel >= 0 && sel < (int)g_sendTargets.size() ? g_sendTargets[sel] : "";
                if (to.empty()) SetSendText(L"清單裡還沒有電腦可以傳送");
                else SendFiles(to, PickFiles(h));
            }
            break;
        case IDC_SENDTO:
            if (HIWORD(wp) == CBN_SELCHANGE) {
                int sel = (int)SendMessageW(g_sendCombo, CB_GETCURSEL, 0, 0);
                if (sel >= 0 && sel < (int)g_sendTargets.size()) {
                    g_ini["send_to"] = g_sendTargets[sel];
                    win::SaveIni(g_iniPath, g_ini);
                }
            }
            break;
        case IDC_LOGS: ShellExecuteW(nullptr, L"open", win::LogDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL); break;
        case IDC_LOCALRES: OpenResWindow("", L"這台電腦（" + win::Wide(win::ComputerName()) + L"）"); break;
        case IDC_INSTALL:
            if (InstallElevated()) SetStatus(L"安裝完成：這台電腦登入後會自動分享，桌面也有「Ruo Remote Control」捷徑");
            else SetStatus(L"沒有安裝（取消了系統管理員權限，或安裝失敗，詳見記錄）");
            ShowWindow(GetDlgItem(h, IDC_INSTALL), IsInstalled() ? SW_HIDE : SW_SHOW);
            break;
        case IDC_SHARE:
            SetSharing(IsDlgButtonChecked(h, IDC_SHARE) == BST_CHECKED);
            break;
        }
        return 0;
    case WM_NOTIFY: {
        auto* nm = (NMHDR*)lp;
        if (nm->idFrom == IDC_LIST && (nm->code == NM_CLICK || nm->code == NM_DBLCLK)) {
            int sel = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
            if (sel >= 0) {
                wchar_t where[128];
                ListView_GetItemText(g_list, sel, 1, where, 128);
                SetDlgItemTextW(h, IDC_TARGET, where);
                if (nm->code == NM_DBLCLK) StartConnect();
            }
        }
        if (nm->idFrom == IDC_LIST && nm->code == LVN_BEGINLABELEDITW) {
            bool allow = g_renaming;  // only through the menu, not by clicking a selected row
            g_renaming = false;
            if (allow)
                if (HWND e = ListView_GetEditControl(g_list)) win::dark::Control(e);
            return allow ? FALSE : TRUE;
        }
        if (nm->idFrom == IDC_LIST && nm->code == LVN_ENDLABELEDITW) {
            auto* di = (NMLVDISPINFOW*)lp;
            int row = di->item.iItem;
            if (!di->item.pszText || row < 0 || row >= (int)g_rowIdentity.size() || g_rowIdentity[row].empty()) return FALSE;
            std::string id = g_rowIdentity[row], alias = win::Utf8(di->item.pszText);
            while (!alias.empty() && alias.back() == ' ') alias.pop_back();
            if (alias.empty()) g_ini.erase("alias_" + id);  // empty = back to the computer's own name
            else g_ini["alias_" + id] = alias;
            win::SaveIni(g_iniPath, g_ini);
            FLOG("renamed host %s to '%s'", id.substr(0, 8).c_str(), alias.c_str());
            std::vector<Session*> renamed;
            {
                std::lock_guard<std::mutex> lk(g_sessMu);
                for (auto& [sid, s] : g_sessions)
                    if (s->hostIdentity == id) renamed.push_back(s.get());
            }
            for (Session* s : renamed) {
                std::string shown;
                MakeTarget(SessionKey(s), &shown);
                s->name = shown;
                if (s->wnd) SetWindowTextW(s->wnd, win::Wide(shown).c_str());
            }
            PostMessageW(h, WM_TIMER, 4, 0);  // rebuild the list after the edit box is gone
            return FALSE;
        }
        if (nm->idFrom == IDC_LIST && nm->code == NM_RCLICK) {
            int sel = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
            if (sel < 0) return 0;
            wchar_t whereW[128];
            ListView_GetItemText(g_list, sel, 1, whereW, 128);
            std::string where = win::Utf8(whereW);
            Session* s = nullptr;     // the stream session, if any
            Session* info = nullptr;  // any live connection that told us the host's version (stream or monitor)
            {
                std::lock_guard<std::mutex> lk(g_sessMu);
                for (auto& [id, x] : g_sessions)
                    if (x->connected && !x->closing && (x->target.direct == where || x->target.hostId == where)) {
                        if (!x->transferOnly) s = x.get();
                        if (!x->transferOnly || x->monitorOnly) info = info && !info->transferOnly ? info : x.get();
                    }
            }
            auto saved = std::find_if(g_saved.begin(), g_saved.end(), [&](auto& x) { return x.id == where || x.addr == where; });
            HMENU menu = CreatePopupMenu();
            std::wstring upd = L"推送更新到這台（本機 v" + win::Wide(kFluxVersion) + L"）";
            UINT updFlags = MF_STRING;
            if (!info) updFlags |= MF_GRAYED, upd += L"　— 先連線";
            else if (info->hostVersion.empty()) updFlags |= MF_GRAYED, upd += L"　— 對方是舊版，請手動安裝一次";
            else if (!info->hostAllowsUpdate) updFlags |= MF_GRAYED, upd += L"　— 對方關閉了遠端更新";
            else upd += L"　（對方 v" + win::Wide(info->hostVersion) + L"）";
            AppendMenuW(menu, updFlags, 1, upd.c_str());
            AppendMenuW(menu, MF_STRING | (s ? 0 : MF_GRAYED), 2, L"中斷連線");
            AppendMenuW(menu, MF_STRING | (saved != g_saved.end() ? 0 : MF_GRAYED), 3, L"忘記這台（下次重新配對）");
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(menu, MF_STRING, 4, L"資源監視…（CPU、記憶體、GPU、磁碟、誰在吃資源）");
            AppendMenuW(menu, MF_STRING | (sel < (int)g_rowIdentity.size() && !g_rowIdentity[sel].empty() ? 0 : MF_GRAYED), 5,
                        L"重新命名…");
            POINT pt;
            GetCursorPos(&pt);
            int cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, h, nullptr);
            DestroyMenu(menu);
            if (cmd == 1 && s) {
                wchar_t self[MAX_PATH];
                GetModuleFileNameW(nullptr, self, MAX_PATH);
                FLOG("[%s] pushing update %s -> %s", s->name.c_str(), kFluxVersion, s->hostVersion.c_str());
                g_clip->PushUpdate(s->id, self);
                SetStatus(L"正在把 RRC v" + win::Wide(kFluxVersion) + L" 傳給 " + win::Wide(s->name) + L"…");
            } else if (cmd == 1 && info) {
                // Not viewing it: the --update helper connects for the transfer only (no video) and exits.
                wchar_t self[MAX_PATH];
                GetModuleFileNameW(nullptr, self, MAX_PATH);
                FLOG("[%s] pushing update %s -> %s via the --update helper", info->name.c_str(), kFluxVersion,
                     info->hostVersion.c_str());
                ShellExecuteW(nullptr, L"open", self, (std::wstring(L"--update ") + whereW).c_str(), nullptr, SW_SHOWMINNOACTIVE);
                SetStatus(L"正在把 RRC v" + win::Wide(kFluxVersion) + L" 傳給 " + win::Wide(info->name) + L"…（完成後對方會自動重新啟動分享）");
            } else if (cmd == 2 && s) {
                CloseSession(s->id, L"");
            } else if (cmd == 5) {
                g_renaming = true;
                SetFocus(g_list);
                ListView_EditLabel(g_list, sel);
            } else if (cmd == 4) {
                wchar_t nm[128];
                ListView_GetItemText(g_list, sel, 0, nm, 128);
                OpenResWindow(where, nm);
            } else if (cmd == 3 && saved != g_saved.end()) {
                g_saved.erase(saved);
                SaveHosts();
                RefreshList();
            }
        }
        return 0;
    }
    case WM_TIMER: {
        if (wp == 2) {
            UpdateSends();
            return 0;
        }
        if (wp == 3) {
            ReconcileMonitors();
            return 0;
        }
        if (wp == 4) {
            RefreshList();
            return 0;
        }
        if (wp == 12) {
            PostMessageW(h, WM_CLOSE, 0, 0);
            return 0;
        }
        if (wp == 11) {
            KillTimer(h, 11);
            StartGitHubCheck(true);
            return 0;
        }
        if (wp == 13) {  // automatic GitHub update check: first a minute after start, then every 6 hours
            SetTimer(h, 13, 6 * 3600 * 1000, nullptr);
            StartGitHubCheck(false);
            return 0;
        }
        if (wp == 14) {  // a downloaded update waits until no remote window is open
            if (!StreamWindowOpen()) {
                KillTimer(h, 14);
                std::wstring p = g_pendingUpdate;
                g_pendingUpdate.clear();
                if (!p.empty()) InstallSelfUpdate(p);
            }
            return 0;
        }
        if (wp == 9 || wp == 10) {
            KillTimer(h, wp);
            if (wp == 9 && !g_uiStream.empty()) {
                std::string name;
                ConnectTarget t = MakeTarget(g_uiStream, &name);
                CreateSession(t, name, false);
            } else if (wp == 9) OpenResWindow("127.0.0.1", L"本機主機（測試）");
            else {
                SaveWindowBmp(h, g_uiTest + L"-launcher.bmp");
                if (!g_uiStream.empty()) {  // a few frames of the remote picture, 300 ms apart
                    HWND sw = nullptr;
                    {
                        std::lock_guard<std::mutex> lk(g_sessMu);
                        for (auto& [id, x] : g_sessions)
                            if (x->wnd) sw = x->wnd;
                    }
                    for (int i = 0; sw && i < 12; i++) {
                        SaveWindowBmp(sw, g_uiTest + L"-stream" + std::to_wstring(i) + L".bmp");
                        Sleep(40);
                    }
                }
                ShowTab(1);
                UpdateWindow(h);
                RedrawWindow(h, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
                SaveWindowBmp(h, g_uiTest + L"-settings.bmp");
                if (!g_resWins.empty()) SaveWindowBmp(g_resWins.back().wnd, g_uiTest + L"-resmon.bmp");
                PostMessageW(h, WM_CLOSE, 0, 0);
            }
            return 0;
        }
        g_disco.Discover();
        // Keep this PC shared: if sharing is on but the host is gone (crashed, or a restart after an update failed),
        // start it again. Checked every ~15 s; helpers (--update / --send) never do this.
        static int hostCheck = 0;
        if (++hostCheck % 8 == 0 && !g_autoUpdate && !g_exitWhenSent && g_uiTest.empty() && g_ini["share"] != "0" &&
            !win::HostRunning()) {
            FLOG("sharing is on but the host is not running: starting it");
            win::StartHostBackground();
        }
        ReconcileMonitors();
        UpdateResourceCells();
        uint64_t now = NowMs();
        size_t before = g_found.size();
        g_found.erase(std::remove_if(g_found.begin(), g_found.end(),
                                     [&](auto& f) { return now - g_foundSeen[Hex(f.identity, 32)] > 7000; }),
                      g_found.end());
        if (g_found.size() != before) RefreshList();
        CheckDlgButton(h, IDC_SHARE, win::HostRunning() ? BST_CHECKED : BST_UNCHECKED);
        if (g_settingsPage) CheckDlgButton(g_settingsPage, IDS_SHARE2, win::HostRunning() ? BST_CHECKED : BST_UNCHECKED);
        return 0;
    }
    case WM_DRAWITEM: {
        auto* di = (DRAWITEMSTRUCT*)lp;
        if (di->CtlID == IDC_TAB_REMOTE || di->CtlID == IDC_TAB_SETTINGS || di->CtlID == IDC_TAB_PHONE) {
            bool on = g_tab == (di->CtlID == IDC_TAB_SETTINGS ? 1 : di->CtlID == IDC_TAB_PHONE ? 2 : 0);
            HBRUSH bg = CreateSolidBrush(on ? RGB(43, 45, 52) : win::dark::kBg);
            FillRect(di->hDC, &di->rcItem, bg);
            DeleteObject(bg);
            if (on) {
                RECT u = di->rcItem;
                u.top = u.bottom - MulDiv(3, GetDpiForWindow(h), 96);
                HBRUSH a = CreateSolidBrush(win::dark::kAccent);
                FillRect(di->hDC, &u, a);
                DeleteObject(a);
            }
            wchar_t text[32];
            GetWindowTextW(di->hwndItem, text, 32);
            SetBkMode(di->hDC, TRANSPARENT);
            SetTextColor(di->hDC, on ? win::dark::kText : win::dark::kDim);
            DrawTextW(di->hDC, text, -1, &di->rcItem, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            return TRUE;
        }
        if (di->CtlID != IDC_DROP) break;
        HDC dc = di->hDC;
        RECT r = di->rcItem;
        HBRUSH bg = CreateSolidBrush(RGB(36, 38, 44));
        FillRect(dc, &r, bg);
        DeleteObject(bg);
        HPEN pen = CreatePen(PS_DOT, 1, win::dark::kAccent);
        HGDIOBJ op = SelectObject(dc, pen), ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
        RoundRect(dc, r.left + 1, r.top + 1, r.right - 1, r.bottom - 1, 14, 14);
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(pen);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, win::dark::kText);
        HGDIOBJ of = SelectObject(dc, (HFONT)SendMessageW(GetDlgItem(h, IDC_STATUS), WM_GETFONT, 0, 0));
        DrawTextW(dc, L"⬆  把檔案或資料夾拖到這裡，或點一下選擇檔案", -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SelectObject(dc, of);
        return TRUE;
    }
    case WM_DROPFILES: {
        HDROP drop = (HDROP)wp;
        std::vector<std::wstring> paths;
        UINT n = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
        for (UINT i = 0; i < n; i++) {
            wchar_t p[MAX_PATH * 4];
            if (DragQueryFileW(drop, i, p, (UINT)std::size(p))) paths.push_back(p);
        }
        POINT pt;
        DragQueryPoint(drop, &pt);
        DragFinish(drop);
        // Dropped onto a machine in the list: send there; anywhere else: the "send to" choice.
        std::string to;
        MapWindowPoints(h, g_list, &pt, 1);
        LVHITTESTINFO hit{};
        hit.pt = pt;
        int row = ListView_HitTest(g_list, &hit);
        if (row >= 0) {
            wchar_t wh[128];
            ListView_GetItemText(g_list, row, 1, wh, 128);
            to = win::Utf8(wh);
        } else {
            int sel = (int)SendMessageW(g_sendCombo, CB_GETCURSEL, 0, 0);
            if (sel >= 0 && sel < (int)g_sendTargets.size()) to = g_sendTargets[sel];
        }
        SendFiles(to, paths);
        return 0;
    }
    case WM_FLUX_FOUND: {
        std::unique_ptr<DiscoveredHost> d((DiscoveredHost*)lp);
        for (auto& a : LocalAddrs(0))
            if (a.ip == d->addr.ip) return 0;  // this PC's own host
        g_foundSeen[Hex(d->identity, 32)] = NowMs();
        auto it = std::find_if(g_found.begin(), g_found.end(), [&](auto& f) { return !memcmp(f.identity, d->identity, 32); });
        if (!d->version.empty()) g_hostVer[d->addr.Str()] = d->version;
        if (it == g_found.end()) {
            g_found.push_back(*d);
            RefreshList();
        } else if (it->addr != d->addr || it->version != d->version) {
            it->addr = d->addr;
            it->version = d->version;
            RefreshList();
        }
        return 0;
    }
    case WM_FLUX_MSG: {
        std::unique_ptr<std::vector<uint8_t>> m((std::vector<uint8_t>*)lp);
        if (Session* s = FindSession((uint32_t)wp)) OnControl(s, *m);
        return 0;
    }
    case WM_FLUX_CURSOR: {
        // The original behaviour: follow the host cursor at once.
        Session* s = FindSession((uint32_t)wp);
        // 1 = shown, 0 = hidden by a game (lock on click), 2 = in the picture / hidden by a background window (no lock).
        int vis = lp == 1 ? 1 : lp == 2 ? 2 : 0;
        int cur = !s || !s->hostCursorVisible ? 0 : s->hostCursorInPicture ? 2 : 1;
        if (s && s->wnd && vis != cur) ApplyHostCursor(s, vis);
        return 0;
    }
    case WM_FLUX_HOSTKEY: {
        std::unique_ptr<std::array<uint8_t, 32>> k((std::array<uint8_t, 32>*)lp);
        Session* s = FindSession((uint32_t)wp);
        if (!s) return 0;
        std::string id = Hex(k->data(), 32);
        s->hostIdentity = id;
        auto it = std::find_if(g_saved.begin(), g_saved.end(), [&](auto& x) { return x.identity == id; });
        if (it == g_saved.end() && s->monitorOnly) return 0;  // just looking, not pairing
        if (it == g_saved.end()) {
            g_saved.push_back({id});
            it = g_saved.end() - 1;
        }
        if (it->name.empty() || g_ini.count("alias_" + id) == 0) it->name = s->name;  // keep the computer's own name
        if (!s->target.hostId.empty()) it->id = s->target.hostId;
        if (!s->target.direct.empty()) it->addr = s->target.direct;
        SaveHosts();
        return 0;
    }
    case WM_FLUX_STATE: {
        Session* s = FindSession((uint32_t)wp);
        if (!s || s->closing) return 0;
        auto st = (ClientState)(lp & 0xff);
        auto r = (FailReason)(lp >> 8);
        std::wstring who = win::Wide(s->name);
        if (s->monitorOnly && st != ClientState::Connected && st != ClientState::Failed) return 0;  // silent background link
        switch (st) {
        case ClientState::Contacting: SetStatus(who + L"：向伺服器查詢主機…"); break;
        case ClientState::Punching: SetStatus(who + L"：建立點對點連線…"); break;
        case ClientState::Handshaking: SetStatus(who + L"：交換金鑰…"); break;
        case ClientState::Authenticating: SetStatus(who + L"：驗證中…"); break;
        case ClientState::Connected:
            if (s->monitorOnly) {
                s->connected = true;
                s->connectedMs = NowMs();
                FLOG("[%s] resource monitor connected via %s", s->name.c_str(), s->ep.GetStats().path.c_str());
                ReconcileMonitors();
                break;
            }
            if (s->getLogs) {
                s->connected = true;
                if (g_clip) g_clip->AddPeer(s->id);
                Writer w;
                w.U16(proto::MSG_GET_LOGS);
                s->ep.SendMessage(proto::STREAM_CONTROL, w);
                break;
            }
            if (s->selfUpdate) {
                s->connected = true;
                if (g_clip) g_clip->AddPeer(s->id);
                g_updateFrom = s->id;
                Writer w;
                w.U16(proto::MSG_REQUEST_UPDATE);
                s->ep.SendMessage(proto::STREAM_CONTROL, w);
                SetStatus(L"正在從 " + who + L" 下載新版本…");
                FLOG("[%s] asking for its RRC.exe", s->name.c_str());
                break;
            }
            if (s->transferOnly) {
                s->connected = true;
                if (g_clip) g_clip->AddPeer(s->id);
                if (g_autoUpdate) break;  // MSG_HOST_INFO triggers the push
                auto files = std::move(s->pendingFiles);
                BeginPush(s, files, true);
                break;
            }
            if (s->reconnects) {
                Toast(s, L"已重新連線");
                FLOG("[%s] reconnected after %d attempt(s)", s->name.c_str(), s->reconnects);
                s->reconnects = 0;
            }
            SetStatus(L"已連線到 " + who + L"（可以再連其他電腦）");
            SetDlgItemTextW(h, IDC_PASSWORD, L"");
            s->connected = true;
            s->connectedMs = NowMs();
            FLOG("[%s] connected via %s", s->name.c_str(), s->ep.GetStats().path.c_str());
            win::AppendAudit("主體(操作) -> '" + s->name + "' 連線");
            if (g_clip) g_clip->AddPeer(s->id);
            if (!s->wnd) OpenStreamWindow(s);
            RefreshList();
            break;
        case ClientState::Failed: {
            std::wstring why = win::Wide(FailReasonText(r));
            if (s->monitorOnly) {
                std::string key = SessionKey(s);
                bool keyChanged = r == FailReason::HostKeyChanged;
                g_monRetryMs[key] = NowMs() + (keyChanged ? 600000 : 30000);
                g_monNote[key] = keyChanged ? L"這台的身分金鑰和配對紀錄不同（重灌過？連線一次確認後就會恢復）" : L"連不上（" + why + L"）";
                if (HWND w = ResWindowFor(key)) resview::SetNote(w, g_monNote[key]);
                CloseSession(s->id, L"");
                UpdateResourceCells();
                break;
            }
            if (s->selfUpdate) {
                SetStatus(L"無法從 " + who + L" 下載新版本：" + why);
                CloseSession(s->id, L"");
                break;
            }
            if (s->transferOnly) {
                if (g_autoUpdate) PostMessageW(h, WM_CLOSE, 0, 0);
                SetSendText(L"無法傳送到 " + who + L"：" + why);
                CloseSession(s->id, L"");
                break;
            }
            // A stream window whose host went quiet or restarted (busy PC, update): keep the window and reconnect.
            bool lostLink = r == FailReason::Timeout || r == FailReason::HostClosed || r == FailReason::HostUnreachable;
            if (s->wnd && lostLink && s->reconnects < 40) {
                s->reconnects++;
                s->connected = false;
                s->stalled = false;
                s->statsLevel = 0;
                // Let go of the pointer lock / grabbed keys the dead link was holding (a new connection starts clean).
                s->captured = false;
                s->keysDown.clear();
                if (s->buttons) {
                    s->buttons = 0;
                    ReleaseCapture();
                }
                UpdateClip(s);
                ApplyCursor(s);
                Toast(s, L"連線中斷（" + why + L"），正在重新連線…" + (s->reconnects > 1 ? L"（第 " + std::to_wstring(s->reconnects) + L" 次）" : L""));
                SetStatus(L"⚠ " + who + L"：" + why + L"，正在重新連線…");
                SetTimer(s->wnd, 7, 3000, nullptr);
                FLOG("[%s] link lost (%s), reconnecting (attempt %d)", s->name.c_str(), win::Utf8(why).c_str(), s->reconnects);
                break;
            }
            SetStatus(who + L"：" + why);
            bool hadWindow = s->wnd != nullptr;
            ConnectTarget t = s->target;
            CloseSession(s->id, hadWindow ? who + L"：" + why : L"");
            if (r == FailReason::PasswordRequired) SetFocus(GetDlgItem(h, IDC_PASSWORD));
            if (r == FailReason::AccountRejected) ShowMain(1);  // the Google sign-in is on the settings page
            if (r == FailReason::HostKeyChanged &&
                MessageBoxW(h, (who + L" 的身分金鑰和上次記錄的不同。\n\n如果那台電腦重新安裝過 RRC，這是正常的，可以信任新的金鑰。"
                                      L"\n如果沒有，可能有人在冒充它。\n\n要信任新的金鑰並重新連線嗎？").c_str(),
                            L"RRC", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES) {
                std::string pinned = Hex(t.pinnedKey, 32);
                g_saved.erase(std::remove_if(g_saved.begin(), g_saved.end(), [&](auto& x) { return x.identity == pinned; }), g_saved.end());
                SaveHosts();
                FLOG("[%s] user accepted a new host identity", win::Utf8(who).c_str());
                StartConnect();
            }
            break;
        }
        default: break;
        }
        return 0;
    }
    case WM_CLOSE: {
        if (!g_quitting) {  // the X button: keep running in the tray (sessions stay open)
            ShowWindow(h, SW_HIDE);
            ReconcileMonitors();
            if (!g_trayHintShown) {
                g_trayHintShown = true;
                g_balloonOpensInbox = false;
                TrayBalloon(L"RRC 仍在執行", L"已縮到系統列。點圖示打開，右鍵選「結束 RRC」才會完全關閉。");
            }
            return 0;
        }
        std::vector<uint32_t> ids;
        {
            std::lock_guard<std::mutex> lk(g_sessMu);
            for (auto& [id, s] : g_sessions) ids.push_back(id);
        }
        size_t real = 0;
        for (uint32_t id : ids)
            if (Session* s = FindSession(id); s && !s->monitorOnly) real++;
        if (real && !g_autoUpdate && !g_exitWhenSent && !g_selfUpdating && g_uiTest.empty() && (IsWindowVisible(h) || (ShowMain(-1), true)) &&
            MessageBoxW(h, (L"還有 " + std::to_wstring(real) + L" 個遠端連線，關閉主控介面會一起中斷，確定嗎？").c_str(),
                        L"RRC", MB_OKCANCEL | MB_ICONQUESTION) != IDOK) {
            g_quitting = false;
            return 0;
        }
        while (!g_resWins.empty()) DestroyWindow(g_resWins.back().wnd);
        for (uint32_t id : ids) CloseSession(id, L"");
        DestroyWindow(h);
        return 0;
    }
    case WM_DESTROY:
        PhoneShutdown();
        Shell_NotifyIconW(NIM_DELETE, &g_nidL);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

HFONT UiFont(UINT dpi) {
    return CreateFontW(-MulDiv(15, dpi, 96), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0,
                       L"Microsoft JhengHei UI");
}

void CreateLauncher() {
    UINT dpi = GetDpiForSystem();
    auto S = [&](int v) { return MulDiv(v, dpi, 96); };
    const int kTop = 48;  // tab buttons above the pages
    RECT rc{0, 0, S(1000), S(720 + kTop)};
    AdjustWindowRectExForDpi(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE, 0, dpi);
    std::wstring title = L"Ruo Remote Control (RRC)  v" + win::Wide(kFluxVersion);
    g_launcher = CreateWindowExW(0, L"FluxLauncher", title.c_str(), WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                 CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top, nullptr, nullptr, g_inst, nullptr);
    win::dark::TitleBar(g_launcher);
    HFONT font = UiFont(dpi);
    auto make = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int hh, int id, DWORD ex = 0) {
        HWND c = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y + kTop), S(w), S(hh), g_launcher,
                                 (HMENU)(INT_PTR)id, g_inst, nullptr);
        SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE);
        win::dark::Control(c);
        g_remotePage.push_back(c);
        return c;
    };
    for (auto [id, x, text] : {std::tuple{IDC_TAB_REMOTE, 16, L"遠端"}, std::tuple{IDC_TAB_SETTINGS, 136, L"設定"},
                                 std::tuple{IDC_TAB_PHONE, 256, L"手機"}}) {
        HWND b = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, S(x), S(8), S(112), S(34), g_launcher,
                                 (HMENU)(INT_PTR)id, g_inst, nullptr);
        SendMessageW(b, WM_SETFONT, (WPARAM)font, TRUE);
    }
    make(L"STATIC", L"區網中裝了 RRC 的電腦和手機，與已配對的遠端（圖示：螢幕＝電腦、手機＝手機；點兩下連線，可以同時連多台）", 0, 16, 12, 968, 22, 0);
    g_list = make(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_EDITLABELS | WS_TABSTOP, 16, 38, 968, 190, IDC_LIST,
                  WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    {  // 0 = computer, 1 = phone: drawn here so there are no icon files to ship
        int sz = S(18);
        HIMAGELIST il = ImageList_Create(sz, sz, ILC_COLOR24 | ILC_MASK, 2, 0);
        HDC sdc = GetDC(nullptr);
        for (int kind = 0; kind < 2; kind++) {
            HDC dc = CreateCompatibleDC(sdc);
            HBITMAP bmp = CreateCompatibleBitmap(sdc, sz, sz);
            HGDIOBJ old = SelectObject(dc, bmp);
            HBRUSH key = CreateSolidBrush(RGB(255, 0, 255));
            RECT all{0, 0, sz, sz};
            FillRect(dc, &all, key);
            DeleteObject(key);
            HPEN pen = CreatePen(PS_SOLID, std::max(1, sz / 12), win::dark::kText);
            HGDIOBJ op = SelectObject(dc, pen);
            HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
            if (kind == 0) {
                Rectangle(dc, sz / 8, sz / 6, sz - sz / 8, sz * 2 / 3);
                MoveToEx(dc, sz / 2, sz * 2 / 3, nullptr);
                LineTo(dc, sz / 2, sz * 5 / 6);
                MoveToEx(dc, sz / 4, sz * 5 / 6, nullptr);
                LineTo(dc, sz * 3 / 4, sz * 5 / 6);
            } else {
                RoundRect(dc, sz * 5 / 16, sz / 12, sz * 11 / 16, sz * 11 / 12, sz / 6, sz / 6);
                MoveToEx(dc, sz * 7 / 16, sz * 5 / 6, nullptr);
                LineTo(dc, sz * 9 / 16, sz * 5 / 6);
            }
            SelectObject(dc, ob);
            SelectObject(dc, op);
            DeleteObject(pen);
            SelectObject(dc, old);
            ImageList_AddMasked(il, bmp, RGB(255, 0, 255));
            DeleteObject(bmp);
            DeleteDC(dc);
        }
        ReleaseDC(nullptr, sdc);
        ListView_SetImageList(g_list, il, LVSIL_SMALL);
    }
    LVCOLUMNW col{LVCF_TEXT | LVCF_WIDTH};
    col.cx = S(150);
    col.pszText = (LPWSTR)L"名稱";
    ListView_InsertColumn(g_list, 0, &col);
    col.cx = S(140);
    col.pszText = (LPWSTR)L"ID / 位址";
    ListView_InsertColumn(g_list, 1, &col);
    col.cx = S(190);
    col.pszText = (LPWSTR)L"狀態";
    ListView_InsertColumn(g_list, 2, &col);
    col.cx = S(480);
    col.pszText = (LPWSTR)L"資源（右鍵 → 資源監視 看詳細）";
    ListView_InsertColumn(g_list, 3, &col);
    make(L"STATIC", L"主機 ID 或 IP：", 0, 16, 246, 120, 22, 0);
    make(L"EDIT", win::Wide(g_ini["last"]).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, 140, 242, 844, 26, IDC_TARGET, WS_EX_CLIENTEDGE);
    make(L"STATIC", L"密碼（區網免填）：", 0, 16, 282, 124, 22, 0);
    make(L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL | WS_TABSTOP, 140, 278, 844, 26, IDC_PASSWORD, WS_EX_CLIENTEDGE);
    HWND rem = make(L"BUTTON", L"記住這台裝置（之後不用再輸入密碼）", BS_AUTOCHECKBOX | WS_TABSTOP, 140, 312, 844, 24, IDC_REMEMBER);
    SendMessageW(rem, BM_SETCHECK, BST_CHECKED, 0);
    make(L"STATIC", L"信令伺服器：", 0, 16, 352, 120, 22, 0);
    make(L"EDIT", win::Wide(g_ini["server"]).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, 140, 348, 844, 26, IDC_SERVER, WS_EX_CLIENTEDGE);
    make(L"BUTTON", L"設定…", WS_TABSTOP, 16, 392, 90, 34, IDC_SETTINGS);
    make(L"BUTTON", L"記錄資料夾", WS_TABSTOP, 114, 392, 110, 34, IDC_LOGS);
    make(L"BUTTON", L"本機資源", WS_TABSTOP, 232, 392, 100, 34, IDC_LOCALRES);
    HWND inst = make(L"BUTTON", L"安裝到這台電腦…", WS_TABSTOP, 340, 392, 150, 34, IDC_INSTALL);
    if (IsInstalled()) ShowWindow(inst, SW_HIDE);
    make(L"BUTTON", L"連線", BS_DEFPUSHBUTTON | WS_TABSTOP, 884, 392, 100, 34, IDC_CONNECT);
    g_status = make(L"STATIC", g_hevcOk ? L"區網中裝了 RRC 的電腦會自動出現在上面" : L"這台電腦沒有 HEVC 解碼器，將使用 H.264", 0, 16,
                    436, 968, 40, IDC_STATUS);
    // ---- file transfer
    make(L"STATIC", L"傳送檔案", 0, 16, 484, 200, 22, 0);
    make(L"STATIC", L"", SS_OWNERDRAW | SS_NOTIFY, 16, 510, 968, 74, IDC_DROP);
    make(L"STATIC", L"傳送到：", 0, 16, 598, 70, 22, 0);
    g_sendCombo = make(WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 90, 594, 894, 300, IDC_SENDTO);
    g_sendBar = make(PROGRESS_CLASSW, L"", 0, 16, 630, 968, 8, IDC_PROGRESS);
    SetWindowTheme(g_sendBar, L"", L"");  // unthemed so the colours below apply
    SendMessageW(g_sendBar, PBM_SETBARCOLOR, 0, (LPARAM)win::dark::kAccent);
    SendMessageW(g_sendBar, PBM_SETBKCOLOR, 0, (LPARAM)RGB(43, 45, 52));
    g_sendText = make(L"STATIC", L"把檔案拖到上面的框框，或拖到清單上的某台電腦，就會直接傳過去", 0, 16, 644, 968, 22, IDC_SENDTEXT);
    make(L"BUTTON", L"分享這台電腦（同一個網路的其他裝置可以連進來、傳檔案給這台）", BS_AUTOCHECKBOX | WS_TABSTOP, 16, 682, 968, 26,
         IDC_SHARE);
    DragAcceptFiles(g_launcher, TRUE);
    ChangeWindowMessageFilterEx(g_launcher, WM_DROPFILES, MSGFLT_ALLOW, nullptr);
    ChangeWindowMessageFilterEx(g_launcher, WM_COPYDATA, MSGFLT_ALLOW, nullptr);
    ChangeWindowMessageFilterEx(g_launcher, 0x0049 /*WM_COPYGLOBALDATA*/, MSGFLT_ALLOW, nullptr);
    if (g_ini["share"] != "0" && !win::HostRunning() && !g_autoUpdate && !g_exitWhenSent) win::StartHostBackground();
    CheckDlgButton(g_launcher, IDC_SHARE, g_ini["share"] != "0" ? BST_CHECKED : BST_UNCHECKED);
    RefreshList();
    CreateSettingsPage(kTop);
    g_phonePage = PhoneCreatePage(g_launcher, g_inst, kTop, &g_ini, g_iniPath);
    ShowTab(0);
    SetTimer(g_launcher, 1, 2000, nullptr);
    SetTimer(g_launcher, 2, 300, nullptr);  // file send progress
    bool helper = g_autoUpdate || g_exitWhenSent || !g_uiTest.empty();
    if (helper) {
        g_quitting = true;  // helpers close for real
        SetWindowTextW(g_launcher, L"RRC helper");
    } else {
        AddLauncherTray();
        SetTimer(g_launcher, 13, 60000, nullptr);  // GitHub update check
        RegisterThisDevice();                      // (no-op unless signed in to Google)
        TrustUiStart(g_inst, g_identity, HostIniPath(), g_launcher, S(kTop), false);  // signed control: approvals, this PC's own request
    }
    if (!g_uiTest.empty()) TrustUiStart(g_inst, g_identity, HostIniPath(), g_launcher, S(kTop), true);
    if (!g_uiTest.empty()) HideForTest(g_launcher);
    else if (helper) ShowWindow(g_launcher, SW_SHOWMINNOACTIVE);  // helpers stay out of the way
    else if (!g_startHidden) ShowWindow(g_launcher, SW_SHOW);
}

// ---------------------------------------------------------------- settings page (the 「設定」 tab of the main window)


void SetSharing(bool on) {
    g_ini["share"] = on ? "1" : "0";
    win::SaveIni(g_iniPath, g_ini);
    if (on) SetStatus(win::StartHostBackground() ? L"這台電腦開始分享，區網其他裝置可以連進來" : L"無法啟動分享");
    else {
        win::SignalHostQuit();
        SetStatus(L"已停止分享這台電腦");
    }
}

std::wstring HostIniPath() { return win::AppDataDir() + L"\\host.ini"; }

// Puts this PC's device key into the signed-in account's device list, so the account's other PCs accept us.
void RegisterThisDevice() {
    if (!gauth::Configured() || !gauth::SignedIn().ok()) return;
    std::string hex = Hex(g_identity.pk, 32), name = g_ini["device_name"];
    std::thread([hex, name] {
        std::wstring err;
        if (!gauth::RegisterDevice(hex, name, &err)) FWARN("google: could not register this device: %s", win::Utf8(err).c_str());
    }).detach();
}

std::wstring GoogleStatusText() {
    if (!gauth::Configured()) return L"這個版本沒有內建 Google 用戶端";
    win::Ini ini = win::LoadIni(HostIniPath());
    std::string owner = ini["owner_sub"], email = ini["owner_email"];
    if (owner.empty()) return L"尚未綁定：這台目前仍可被區網裝置連入。請登入 Google 來鎖定。";
    std::wstring who = email.empty() ? std::wstring(L"（已綁定）") : win::Wide(email);
    gauth::Account acc = gauth::SignedIn();
    std::wstring trust = TrustUiStatus();
    if (acc.ok() && acc.sub == owner)
        return trust.empty() ? L"已登入 " + who + L"：這台只接受這個帳號，第一次連其他電腦也用它證明身分" : L"已登入 " + who + L"\n" + trust;
    return L"擁有者是 " + who + L"，但這台目前沒有登入；連到其他電腦前請重新登入";
}

void SetPageStatus(const std::wstring& t) { SetDlgItemTextW(g_settingsPage, IDS_STATUS, t.c_str()); }

// Fills the page from the current settings (also "還原").
void LoadSettingsPage() {
    HWND h = g_settingsPage;
    if (!h) return;
    SetDlgItemTextW(h, IDS_GSTATUS, GoogleStatusText().c_str());
    SetDlgItemTextW(h, IDS_GHLABEL, win::gh::LoadToken().empty() ? L"GitHub 更新權杖（尚未設定）：" : L"GitHub 更新權杖（已設定，要更換才填）：");
    int fpsSel = 0;
    for (int i = 0; i < (int)std::size(kFps); i++)
        if (kFps[i] == g_set.fps) fpsSel = i;
    SendDlgItemMessageW(h, IDS_FPS, CB_SETCURSEL, fpsSel, 0);
    SendDlgItemMessageW(h, IDS_RES, CB_SETCURSEL, g_set.res, 0);
    SendDlgItemMessageW(h, IDS_MODE, CB_SETCURSEL, g_set.mode, 0);
    SendDlgItemMessageW(h, IDS_CODEC, CB_SETCURSEL, g_set.codec, 0);
    SetDlgItemTextW(h, IDS_MBPS, std::to_wstring(g_set.maxMbps).c_str());
    SetDlgItemTextW(h, IDS_MINMBPS, std::to_wstring(g_set.minMbps).c_str());
    CheckDlgButton(h, IDS_FIXED, g_set.fixed ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDS_CLIPSEND, g_set.clipSend ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDS_CLIPRECV, g_set.clipRecv ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDS_SYSKEYS, g_set.sysKeys ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDS_AUDIO, g_set.audio ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDS_MULTIWIN, g_set.multiWindow ? BST_CHECKED : BST_UNCHECKED);
    SetDlgItemTextW(h, IDS_HK_FULL, std::wstring(1, g_set.hkFullscreen).c_str());
    SetDlgItemTextW(h, IDS_HK_MOUSE, std::wstring(1, g_set.hkMouse).c_str());
    SetDlgItemTextW(h, IDS_HK_STATS, std::wstring(1, g_set.hkStats).c_str());
    SetDlgItemTextW(h, IDS_HK_DISP, std::wstring(1, g_set.hkDisplay).c_str());
    SetDlgItemTextW(h, IDS_HK_SET, std::wstring(1, g_set.hkSettings).c_str());
    SetDlgItemTextW(h, IDS_HK_DISC, std::wstring(1, g_set.hkDisconnect).c_str());
    SetDlgItemTextW(h, IDS_NAME, win::Wide(g_ini["device_name"]).c_str());
    SetDlgItemTextW(h, IDS_INBOX, win::InboxDir().c_str());
    CheckDlgButton(h, IDS_AUTOSTART, AutostartEnabled() ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDS_SHARE2, win::HostRunning() ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDS_ALLOWUPD, win::LoadIni(HostIniPath())["allow_remote_update"] != "0" ? BST_CHECKED : BST_UNCHECKED);
    win::Ini hostIni = win::LoadIni(HostIniPath());
    bool owned = !hostIni["owner_sub"].empty();
    CheckDlgButton(h, IDS_SECUREUAC, owned && hostIni["secure_desktop_input"] == "1" ? BST_CHECKED : BST_UNCHECKED);
    EnableWindow(GetDlgItem(h, IDS_SECUREUAC), owned);
    CheckDlgButton(h, IDS_ALLOWPC, hostIni["allow_pc_clients"] != "0" ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDS_ALLOWMOBILE, hostIni["allow_mobile_clients"] != "0" ? BST_CHECKED : BST_UNCHECKED);
}

std::wstring PickFolder(HWND owner, const std::wstring& start) {
    std::wstring out;
    IFileOpenDialog* d = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&d)))) return out;
    DWORD opt = 0;
    d->GetOptions(&opt);
    d->SetOptions(opt | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    d->SetTitle(L"選擇其他裝置傳來的檔案要存到哪裡");
    IShellItem* at = nullptr;
    if (SUCCEEDED(SHCreateItemFromParsingName(start.c_str(), nullptr, IID_PPV_ARGS(&at)))) {
        d->SetFolder(at);
        at->Release();
    }
    if (SUCCEEDED(d->Show(owner))) {
        IShellItem* it = nullptr;
        if (SUCCEEDED(d->GetResult(&it))) {
            PWSTR p = nullptr;
            if (SUCCEEDED(it->GetDisplayName(SIGDN_FILESYSPATH, &p))) out = p, CoTaskMemFree(p);
            it->Release();
        }
    }
    d->Release();
    return out;
}

LRESULT CALLBACK SettingsProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT: case WM_CTLCOLORBTN: case WM_CTLCOLORLISTBOX:
        return win::dark::CtlColor(msg, wp, lp);
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDS_APPLY: {
            g_set.fps = kFps[std::max(0, (int)SendDlgItemMessageW(h, IDS_FPS, CB_GETCURSEL, 0, 0))];
            g_set.res = std::max(0, (int)SendDlgItemMessageW(h, IDS_RES, CB_GETCURSEL, 0, 0));
            wchar_t buf[64];
            GetDlgItemTextW(h, IDS_MBPS, buf, 64);
            g_set.maxMbps = std::clamp(_wtoi(buf), 2, 1000);
            GetDlgItemTextW(h, IDS_MINMBPS, buf, 64);
            g_set.minMbps = std::clamp(_wtoi(buf), 0, g_set.maxMbps);
            g_set.fixed = IsDlgButtonChecked(h, IDS_FIXED) == BST_CHECKED;
            g_set.mode = std::max(0, (int)SendDlgItemMessageW(h, IDS_MODE, CB_GETCURSEL, 0, 0));
            g_set.codec = std::max(0, (int)SendDlgItemMessageW(h, IDS_CODEC, CB_GETCURSEL, 0, 0));
            g_set.clipSend = IsDlgButtonChecked(h, IDS_CLIPSEND) == BST_CHECKED;
            g_set.clipRecv = IsDlgButtonChecked(h, IDS_CLIPRECV) == BST_CHECKED;
            g_set.sysKeys = IsDlgButtonChecked(h, IDS_SYSKEYS) == BST_CHECKED;
            g_set.audio = IsDlgButtonChecked(h, IDS_AUDIO) == BST_CHECKED;
            g_set.multiWindow = IsDlgButtonChecked(h, IDS_MULTIWIN) == BST_CHECKED;
            // Ctrl+Alt+Shift+<letter>: one letter per box, A-Z/0-9 only, no two actions sharing one letter -- a
            // duplicate leaves every one of these untouched rather than silently picking something for the user.
            bool hkDup = false;
            {
                wchar_t hk[6] = {g_set.hkFullscreen, g_set.hkMouse, g_set.hkStats, g_set.hkDisplay, g_set.hkSettings, g_set.hkDisconnect};
                int ids[6] = {IDS_HK_FULL, IDS_HK_MOUSE, IDS_HK_STATS, IDS_HK_DISP, IDS_HK_SET, IDS_HK_DISC};
                wchar_t want[6];
                for (int i = 0; i < 6; i++) {
                    wchar_t b[8]{};
                    GetDlgItemTextW(h, ids[i], b, 8);
                    wchar_t c = towupper(b[0]);
                    want[i] = ((c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9')) ? c : hk[i];
                }
                for (int i = 0; i < 6 && !hkDup; i++)
                    for (int j = i + 1; j < 6; j++)
                        if (want[i] == want[j]) hkDup = true;
                if (!hkDup) {
                    g_set.hkFullscreen = want[0];
                    g_set.hkMouse = want[1];
                    g_set.hkStats = want[2];
                    g_set.hkDisplay = want[3];
                    g_set.hkSettings = want[4];
                    g_set.hkDisconnect = want[5];
                }
            }
            GetDlgItemTextW(h, IDS_NAME, buf, 64);
            if (buf[0]) g_ini["device_name"] = win::Utf8(buf);
            SaveSettings();
            ApplySettingsToSessions();
            LoadSettingsPage();
            SetPageStatus(hkDup ? L"已套用；但快捷鍵不能重複，那部分沒有變更" : L"已套用（連線中的遠端也已更新）");
            ShowTab(0);
            SetStatus(L"設定已套用");
            FLOG("settings: fps %d, res %d, max %d Mbps%s, mode %d, codec %d, clipboard send %d recv %d, audio %d", g_set.fps,
                 g_set.res, g_set.maxMbps, g_set.fixed ? " fixed" : "", g_set.mode, g_set.codec, g_set.clipSend, g_set.clipRecv,
                 g_set.audio);
            break;
        }
        case IDS_CLOSE:
            LoadSettingsPage();
            SetPageStatus(L"已還原成目前的設定");
            break;
        // These take effect right away (no 套用 needed).
        case IDS_AUTOSTART:
            SetAutostart(IsDlgButtonChecked(h, IDS_AUTOSTART) == BST_CHECKED);
            g_ini["autostart"] = AutostartEnabled() ? "1" : "0";
            win::SaveIni(g_iniPath, g_ini);
            SetPageStatus(AutostartEnabled() ? L"開機時會自動啟動，常駐在系統列" : L"開機時不會自動啟動");
            break;
        case IDS_SHARE2:
            SetSharing(IsDlgButtonChecked(h, IDS_SHARE2) == BST_CHECKED);
            CheckDlgButton(g_launcher, IDC_SHARE, IsDlgButtonChecked(h, IDS_SHARE2));
            break;
        case IDS_ALLOWUPD: {
            win::Ini ini = win::LoadIni(HostIniPath());
            ini["allow_remote_update"] = IsDlgButtonChecked(h, IDS_ALLOWUPD) == BST_CHECKED ? "1" : "0";
            win::SaveIni(HostIniPath(), ini);
            SetPageStatus(ini["allow_remote_update"] == "1" ? L"其他電腦可以推送更新到這台" : L"已關閉遠端更新");
            break;
        }
        case IDS_ALLOWPC:
        case IDS_ALLOWMOBILE: {
            bool pc = LOWORD(wp) == IDS_ALLOWPC;
            bool on = IsDlgButtonChecked(h, LOWORD(wp)) == BST_CHECKED;
            win::Ini ini = win::LoadIni(HostIniPath());
            ini[pc ? "allow_pc_clients" : "allow_mobile_clients"] = on ? "1" : "0";
            win::SaveIni(HostIniPath(), ini);
            SetPageStatus(std::wstring(pc ? L"其他電腦" : L"手機 / 平板") + (on ? L"現在可以連線到這台（幾秒內生效）" : L"已不能再連線到這台（已連著的不受影響）"));
            break;
        }
        case IDS_SECUREUAC: {
            win::Ini ini = win::LoadIni(HostIniPath());
            if (ini["owner_sub"].empty()) {  // greyed out normally; guard anyway against a stale click
                CheckDlgButton(h, IDS_SECUREUAC, BST_UNCHECKED);
                break;
            }
            ini["secure_desktop_input"] = IsDlgButtonChecked(h, IDS_SECUREUAC) == BST_CHECKED ? "1" : "0";
            win::SaveIni(HostIniPath(), ini);
            SetPageStatus(ini["secure_desktop_input"] == "1" ? L"已開啟：同帳號裝置的滑鼠鍵盤可以操作這台的 UAC 視窗（幾秒內生效）"
                                                              : L"已關閉：UAC 視窗只能在這台本機操作");
            break;
        }
        case IDS_INBOX_PICK: {
            std::wstring d = PickFolder(g_launcher, win::InboxDir());
            if (!d.empty()) {
                win::SetInboxDir(d);
                SetDlgItemTextW(h, IDS_INBOX, win::InboxDir().c_str());
                SetPageStatus(L"之後收到的檔案會存到這個資料夾");
            }
            break;
        }
        case IDS_INBOX_DEFAULT:
            win::SetInboxDir(L"");
            SetDlgItemTextW(h, IDS_INBOX, win::InboxDir().c_str());
            SetPageStatus(L"收到的檔案存到「下載」資料夾");
            break;
        case IDS_CHECKUPD:
            StartGitHubCheck(true);
            break;
        case IDS_GSIGNIN: {
            if (!gauth::Configured()) {
                SetPageStatus(L"這個版本沒有內建 Google 用戶端");
                break;
            }
            win::Ini ini = win::LoadIni(HostIniPath());
            if (ini["owner_sub"].empty() &&
                MessageBoxW(g_launcher,
                            L"登入 Google 後，這台電腦只接受「同一個 Google 帳號」的裝置連入。\n\n區網免密碼和密碼登入都會關閉；"
                            L"其他電腦第一次連這台時，也必須登入同一個帳號。\n\n要繼續嗎？",
                            L"RRC", MB_YESNO | MB_ICONQUESTION) != IDYES)
                break;
            if (g_googleBusy.exchange(true)) break;
            SetPageStatus(L"正在開啟瀏覽器，請在 3 分鐘內完成 Google 登入…");
            std::string hex = Hex(g_identity.pk, 32), devName = g_ini["device_name"];
            std::thread([hex, devName] {
                auto* r = new GoogleResult;
                r->acc = gauth::SignIn(&r->err);
                // Lock only if the device list works: otherwise a locked host would turn everybody away.
                if (r->acc.ok()) r->regOk = gauth::RegisterDevice(hex, devName, &r->regErr);
                if (!PostMessageW(g_launcher, WM_FLUX_GOOGLE, 0, (LPARAM)r)) {
                    g_googleBusy = false;
                    delete r;
                }
            }).detach();
            break;
        }
        case IDS_GOWNER: {
            if (MessageBoxW(g_launcher,
                            L"要解除這台的 Google 擁有者綁定嗎？\n\n解除後，新裝置只能用「主機密碼」配對（區網免密碼會維持關閉），"
                            L"直到你重新登入 Google。已經配對過的裝置不受影響。",
                            L"RRC", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                break;
            win::Ini ini = win::LoadIni(HostIniPath());
            ini.erase("owner_sub");
            ini.erase("owner_email");
            ini["lan_trust"] = "0";
            win::SaveIni(HostIniPath(), ini);
            gauth::SignOut();
            SetPageStatus(L"已解除擁有者綁定；可以重新登入另一個 Google 帳號");
            LoadSettingsPage();
            break;
        }
        case IDS_GHSAVE: {
            wchar_t buf[512];
            GetDlgItemTextW(h, IDS_GHTOKEN, buf, 512);
            std::string t = win::Utf8(buf);
            while (!t.empty() && (t.back() == ' ' || t.back() == '\r' || t.back() == '\n')) t.pop_back();
            while (!t.empty() && t.front() == ' ') t.erase(t.begin());
            SetDlgItemTextW(h, IDS_GHTOKEN, L"");
            if (win::gh::SaveToken(t)) {
                SetPageStatus(t.empty() ? L"已移除 GitHub 權杖（改用區網更新）" : L"GitHub 權杖已加密儲存，正在檢查更新…");
                if (!t.empty()) StartGitHubCheck(true);
            } else {
                SetPageStatus(L"權杖儲存失敗");
            }
            LoadSettingsPage();
            break;
        }
        case IDS_INBOX_OPEN:
            ShellExecuteW(nullptr, L"open", win::InboxDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            break;
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

void CreateSettingsPage(int top) {
    UINT dpi = GetDpiForWindow(g_launcher);
    auto S = [&](int v) { return MulDiv(v, dpi, 96); };
    RECT rc;
    GetClientRect(g_launcher, &rc);
    g_settingsPage = CreateWindowExW(WS_EX_CONTROLPARENT, L"FluxSettings", L"", WS_CHILD | WS_CLIPCHILDREN, 0, S(top), rc.right,
                                     rc.bottom - S(top), g_launcher, nullptr, g_inst, nullptr);
    HWND h = g_settingsPage;
    HFONT font = UiFont(dpi);
    auto make = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int hh, int id) {
        HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(hh), h, (HMENU)(INT_PTR)id, g_inst, nullptr);
        SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE);
        win::dark::Control(c);
        return c;
    };
    auto combo = [&](int id, int x, int y, const wchar_t* label, const wchar_t* const* items, int count) {
        make(L"STATIC", label, 0, x, y + 4, 150, 22, 0);
        HWND c = make(WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, x + 154, y, 290, 300, id);
        for (int i = 0; i < count; i++) SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)items[i]);
    };
    // Left column: what the remote session looks and behaves like.
    int L = 16;
    make(L"STATIC", L"── 畫面 ──", 0, L, 8, 440, 22, 0);
    combo(IDS_FPS, L, 36, L"每秒畫格（FPS）：", kFpsNames, (int)std::size(kFps));
    const wchar_t* resNames[std::size(kRes)];
    for (size_t i = 0; i < std::size(kRes); i++) resNames[i] = kRes[i].name;
    combo(IDS_RES, L, 72, L"解析度上限：", resNames, (int)std::size(kRes));
    combo(IDS_MODE, L, 108, L"畫質模式：", kModeNames, 3);
    combo(IDS_CODEC, L, 144, L"影像編碼：", kCodecNames, 3);
    make(L"STATIC", L"流量上限（Mbps）：", 0, L, 186, 150, 22, 0);
    make(L"EDIT", L"", ES_NUMBER | WS_BORDER | WS_TABSTOP, L + 154, 182, 90, 26, IDS_MBPS);
    make(L"STATIC", L"最低：", 0, L + 254, 186, 60, 22, 0);
    make(L"EDIT", L"", ES_NUMBER | WS_BORDER | WS_TABSTOP, L + 304, 182, 70, 26, IDS_MINMBPS);
    make(L"STATIC", L"Mbps", 0, L + 380, 186, 60, 22, 0);
    make(L"BUTTON", L"固定流量（不自動調降；網路不穩時可能卡頓）", BS_AUTOCHECKBOX | WS_TABSTOP, L, 216, 450, 24, IDS_FIXED);
    make(L"STATIC", L"最低＝保底流量，畫面靜止也不降畫質（建議 20）", 0, L, 240, 470, 18, 0);
    make(L"STATIC", L"── 剪貼簿 ──", 0, L, 258, 440, 22, 0);
    make(L"BUTTON", L"本機 → 遠端（這台複製的文字/檔案可以在遠端貼上）", BS_AUTOCHECKBOX | WS_TABSTOP, L, 284, 450, 24, IDS_CLIPSEND);
    make(L"BUTTON", L"遠端 → 本機（遠端複製的文字/檔案可以在這台貼上）", BS_AUTOCHECKBOX | WS_TABSTOP, L, 310, 450, 24, IDS_CLIPRECV);
    make(L"STATIC", L"── 鍵盤、聲音與視窗 ──", 0, L, 340, 440, 22, 0);
    make(L"BUTTON", L"Alt+Tab、Win 鍵、Ctrl+Esc 送到遠端（關閉時只有全螢幕才送）", BS_AUTOCHECKBOX | WS_TABSTOP, L, 364, 460, 24,
         IDS_SYSKEYS);
    make(L"BUTTON", L"播放遠端的聲音（同時開多台時，播放最前面那台）", BS_AUTOCHECKBOX | WS_TABSTOP, L, 390, 460, 24, IDS_AUDIO);
    make(L"BUTTON", L"同一台電腦可以開多個視窗（關閉時：再按連線會叫出已開的視窗）", BS_AUTOCHECKBOX | WS_TABSTOP, L, 416, 470, 24,
         IDS_MULTIWIN);
    make(L"STATIC", L"── 快捷鍵（Ctrl+Alt+Shift + 字母；這是這台電腦的設定，跟連去哪台無關）──", 0, L, 444, 470, 22, 0);
    auto hkbox = [&](int id, int x, int y, const wchar_t* label) {
        make(L"STATIC", label, 0, x, y + 4, 100, 22, 0);
        HWND c = make(L"EDIT", L"", ES_AUTOHSCROLL | ES_UPPERCASE | WS_BORDER | WS_TABSTOP, x + 104, y, 34, 26, id);
        SendMessageW(c, EM_SETLIMITTEXT, 1, 0);
    };
    hkbox(IDS_HK_FULL, L, 468, L"全螢幕：");
    hkbox(IDS_HK_MOUSE, L + 150, 468, L"放開滑鼠：");
    hkbox(IDS_HK_STATS, L + 300, 468, L"顯示資訊：");
    hkbox(IDS_HK_DISP, L, 496, L"切換螢幕：");
    hkbox(IDS_HK_SET, L + 150, 496, L"開啟設定：");
    hkbox(IDS_HK_DISC, L + 300, 496, L"強制中斷：");
    make(L"BUTTON", L"套用", BS_DEFPUSHBUTTON | WS_TABSTOP, L, 532, 96, 32, IDS_APPLY);
    make(L"BUTTON", L"還原", WS_TABSTOP, L + 104, 532, 96, 32, IDS_CLOSE);
    make(L"STATIC", L"上面的設定按「套用」後生效；右邊「這台電腦」的選項改了就立即生效", 0, L, 574, 900, 22, IDS_STATUS);
    // Right column: this PC.
    int R = 520;
    make(L"STATIC", L"── 這台電腦 ──", 0, R, 8, 460, 22, 0);
    make(L"STATIC", L"顯示名稱：", 0, R, 40, 150, 22, 0);
    make(L"EDIT", L"", ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, R + 154, 36, 290, 26, IDS_NAME);
    make(L"STATIC", L"其他裝置傳來的檔案存到：", 0, R, 80, 400, 22, 0);
    make(L"EDIT", L"", ES_AUTOHSCROLL | ES_READONLY | WS_BORDER, R, 106, 444, 26, IDS_INBOX);
    make(L"BUTTON", L"變更…", WS_TABSTOP, R, 140, 90, 30, IDS_INBOX_PICK);
    make(L"BUTTON", L"用預設（下載）", WS_TABSTOP, R + 98, 140, 140, 30, IDS_INBOX_DEFAULT);
    make(L"BUTTON", L"開啟資料夾", WS_TABSTOP, R + 246, 140, 110, 30, IDS_INBOX_OPEN);
    make(L"BUTTON", L"開機時自動啟動 RRC（常駐在系統列）", BS_AUTOCHECKBOX | WS_TABSTOP, R, 192, 460, 24, IDS_AUTOSTART);
    make(L"BUTTON", L"分享這台電腦（其他裝置可以連進來、傳檔案給這台）", BS_AUTOCHECKBOX | WS_TABSTOP, R, 218, 460, 24, IDS_SHARE2);
    make(L"BUTTON", L"允許其他電腦遠端更新這台的 RRC", BS_AUTOCHECKBOX | WS_TABSTOP, R, 244, 460, 24, IDS_ALLOWUPD);
    make(L"BUTTON", L"允許同帳號裝置操作這台的 UAC 視窗（需系統服務；僅已綁定帳號可開）", BS_AUTOCHECKBOX | WS_TABSTOP, R, 270,
         460, 24, IDS_SECUREUAC);
    make(L"BUTTON", L"允許其他電腦連線到這台", BS_AUTOCHECKBOX | WS_TABSTOP, R, 296, 460, 24, IDS_ALLOWPC);
    make(L"BUTTON", L"允許手機 / 平板連線到這台", BS_AUTOCHECKBOX | WS_TABSTOP, R, 322, 460, 24, IDS_ALLOWMOBILE);
    make(L"STATIC", L"── 版本 ──", 0, R, 352, 460, 22, 0);
    make(L"STATIC", (L"目前版本：v" + win::Wide(kFluxVersion)).c_str(), 0, R, 382, 200, 22, 0);
    make(L"BUTTON", L"檢查更新", WS_TABSTOP, R + 210, 376, 120, 32, IDS_CHECKUPD);
    make(L"STATIC", L"── Google 帳號（只有同一個帳號能連這台）──", 0, R, 522, 460, 22, 0);
    make(L"STATIC", L"", 0, R, 550, 460, 44, IDS_GSTATUS);
    make(L"BUTTON", L"Google 登入", WS_TABSTOP, R, 600, 130, 32, IDS_GSIGNIN);
    make(L"BUTTON", L"更換擁有者…", WS_TABSTOP, R + 140, 600, 130, 32, IDS_GOWNER);
    make(L"STATIC", L"", 0, R, 418, 460, 22, IDS_GHLABEL);
    make(L"EDIT", L"", ES_AUTOHSCROLL | ES_PASSWORD | WS_BORDER | WS_TABSTOP, R, 444, 340, 26, IDS_GHTOKEN);
    make(L"BUTTON", L"儲存權杖", WS_TABSTOP, R + 348, 442, 96, 30, IDS_GHSAVE);
    make(L"STATIC", L"更新從 GitHub 私人專案下載（每 6 小時自動檢查）", 0, R, 478, 460, 22, 0);
    LoadSettingsPage();
}

void ShowTab(int tab) {
    g_tab = tab;
    for (HWND c : g_remotePage) ShowWindow(c, tab == 0 ? SW_SHOW : SW_HIDE);
    if (tab == 0 && IsInstalled()) ShowWindow(GetDlgItem(g_launcher, IDC_INSTALL), SW_HIDE);
    if (g_settingsPage) {
        if (tab == 1) LoadSettingsPage();
        ShowWindow(g_settingsPage, tab == 1 ? SW_SHOW : SW_HIDE);
    }
    if (g_phonePage) {
        if (tab == 2) PhoneRefresh();
        ShowWindow(g_phonePage, tab == 2 ? SW_SHOW : SW_HIDE);
    }
    InvalidateRect(GetDlgItem(g_launcher, IDC_TAB_REMOTE), nullptr, TRUE);
    InvalidateRect(GetDlgItem(g_launcher, IDC_TAB_SETTINGS), nullptr, TRUE);
    InvalidateRect(GetDlgItem(g_launcher, IDC_TAB_PHONE), nullptr, TRUE);
}

void ShowMain(int tab) {
    if (tab >= 0) ShowTab(tab);
    ShowWindow(g_launcher, IsIconic(g_launcher) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(g_launcher);
    ReconcileMonitors();
}

void OpenSettings(HWND) { ShowMain(1); }

// ---------------------------------------------------------------- tray icon (the main program lives here)


void AddLauncherTray() {
    g_nidL.hWnd = g_launcher;
    g_nidL.uID = 1;
    g_nidL.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    g_nidL.uCallbackMessage = WM_FLUX_TRAYICON;
    g_nidL.hIcon = LoadIconW(g_inst, MAKEINTRESOURCEW(1));
    wcsncpy_s(g_nidL.szTip, L"Ruo Remote Control", _TRUNCATE);
    Shell_NotifyIconW(NIM_DELETE, &g_nidL);
    Shell_NotifyIconW(NIM_ADD, &g_nidL);
}

void TrayBalloon(const std::wstring& title, const std::wstring& text) {
    NOTIFYICONDATAW n = g_nidL;
    n.uFlags = NIF_INFO;
    wcsncpy_s(n.szInfoTitle, title.c_str(), _TRUNCATE);
    wcsncpy_s(n.szInfo, text.c_str(), _TRUNCATE);
    n.dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON;
    Shell_NotifyIconW(NIM_MODIFY, &n);
}

void TrayMenu() {
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, 1, L"開啟 Ruo Remote Control");
    AppendMenuW(m, MF_STRING, 2, L"設定…");
    AppendMenuW(m, MF_STRING, 3, L"開啟接收檔案的資料夾");
    AppendMenuW(m, MF_STRING, 7, (L"檢查更新（目前 v" + win::Wide(kFluxVersion) + L"）").c_str());
    AppendMenuW(m, MF_STRING, 8, L"複製網頁連線網址（iPad / 瀏覽器）");
    AppendMenuW(m, MF_STRING | (win::LoadIni(HostIniPath())["web_enabled"] != "0" ? MF_CHECKED : 0), 9, L"允許用瀏覽器連線");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | (win::HostRunning() ? MF_CHECKED : 0), 4, L"分享這台電腦");
    AppendMenuW(m, MF_STRING | (AutostartEnabled() ? MF_CHECKED : 0), 5, L"開機時自動啟動");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, 6, L"結束 RRC");
    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(g_launcher);
    int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_launcher, nullptr);
    DestroyMenu(m);
    switch (cmd) {
    case 1: ShowMain(0); break;
    case 2: ShowMain(1); break;
    case 3: ShellExecuteW(nullptr, L"open", win::InboxDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL); break;
    case 8: {
        std::string u = win::ReadWebUrl();
        if (u.empty()) MessageBoxW(g_launcher, L"網頁連線還沒準備好。需要這台電腦裝了 Tailscale 並已登入；稍等一下再試。", L"RRC", MB_OK | MB_ICONINFORMATION);
        else if (win::CopyTextToClipboard(win::Wide(u)))
            MessageBoxW(g_launcher, (L"已複製：\n" + win::Wide(u) + L"\n\n在 iPad（開著 Tailscale）的 Safari 貼上這個網址。").c_str(), L"RRC", MB_OK | MB_ICONINFORMATION);
        break;
    }
    case 9: {
        win::Ini ini = win::LoadIni(HostIniPath());
        ini["web_enabled"] = ini["web_enabled"] == "0" ? "1" : "0";
        win::SaveIni(HostIniPath(), ini);
        break;
    }
    case 4:
        SetSharing(!win::HostRunning());
        CheckDlgButton(g_launcher, IDC_SHARE, g_ini["share"] == "1" ? BST_CHECKED : BST_UNCHECKED);
        LoadSettingsPage();
        break;
    case 5:
        SetAutostart(!AutostartEnabled());
        g_ini["autostart"] = AutostartEnabled() ? "1" : "0";
        win::SaveIni(g_iniPath, g_ini);
        LoadSettingsPage();
        break;
    case 7: CheckForUpdates(false); break;
    case 6:
        g_quitting = true;
        PostMessageW(g_launcher, WM_CLOSE, 0, 0);
        break;
    }
}

}  // namespace

// ---------------------------------------------------------------- entry

int ClientMain(HINSTANCE inst) {
    g_inst = inst;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    win::RealtimeTiming();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    MFStartup(MF_VERSION);
    NetInit();
    win::InitLogging("client", false);
    win::dark::InitApp();
    INITCOMMONCONTROLSEX icc{sizeof icc, ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    LoadSettings();
    g_hevcOk = VideoDecoder::HevcAvailable();
    FLOG("RRC %s client starting, HEVC decoder %s, log folder %s", kFluxVersion, g_hevcOk ? "available" : "not available",
         win::Utf8(win::LogDir()).c_str());

    HICON icon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    WNDCLASSEXW wc{sizeof wc};
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = icon;
    wc.hIconSm = icon;
    wc.lpfnWndProc = LauncherProc;
    wc.hbrBackground = win::dark::BgBrush();
    wc.lpszClassName = L"FluxLauncher";
    RegisterClassExW(&wc);
    wc.lpfnWndProc = StreamProc;
    wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    wc.lpszClassName = L"FluxStream";
    RegisterClassExW(&wc);
    wc.lpfnWndProc = FabProc;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"FluxFab";
    RegisterClassExW(&wc);
    wc.lpfnWndProc = SettingsProc;
    wc.hbrBackground = win::dark::BgBrush();
    wc.lpszClassName = L"FluxSettings";
    RegisterClassExW(&wc);
    resview::Register(inst);

    g_clip = std::make_unique<win::ClipboardSync>(
        [](uint32_t peer, const Writer& w) {
            std::lock_guard<std::mutex> lk(g_sessMu);
            auto it = g_sessions.find(peer);
            if (it != g_sessions.end()) it->second->ep.SendMessage(proto::STREAM_BULK, w);
        },
        [](uint32_t peer) {
            std::lock_guard<std::mutex> lk(g_sessMu);
            auto it = g_sessions.find(peer);
            return it != g_sessions.end() ? it->second->ep.BulkQueued() : (size_t)0;
        },
        [](const std::wstring& t) {
            // Show the notice in whichever stream window is in front (or the launcher status line).
            Session* s = SessionForWindow(GetForegroundWindow());
            if (s && s->wnd) PostMessageW(s->wnd, WM_FLUX_TOAST, 0, (LPARAM) new std::wstring(t));
            else if (g_status) SetWindowTextW(g_status, t.c_str());
        });
    g_clip->SetDirections(g_set.clipSend, g_set.clipRecv);
    g_clip->StartThread();
    // 檢查更新: the RRC.exe we asked a newer PC for arrives here (only accepted from the session that asked).
    g_clip->SetPushFilter([](uint32_t peer) {
        std::lock_guard<std::mutex> lk(g_pushOkMu);
        return g_pushOk.count(peer) != 0;
    });
    g_clip->SetUpdateHandler([](uint32_t peer, const std::wstring& path) {
        PostMessageW(g_launcher, WM_FLUX_SELFUPDATE, peer, (LPARAM) new std::wstring(path));
    });
    g_audio = std::make_unique<AudioOut>();
    g_audio->SetEnabled(g_set.audio);
    {
        int ac = 0;
        wchar_t** av = CommandLineToArgvW(GetCommandLineW(), &ac);
        for (int i = 1; i < ac; i++) {
            if (!wcscmp(av[i], L"--update")) g_autoUpdate = true;
            if (!wcscmp(av[i], L"--exit-when-done")) g_exitWhenSent = true;
            if (!wcscmp(av[i], L"--ui-test") && i + 1 < ac) g_uiTest = av[i + 1];
            if (!wcscmp(av[i], L"--ui-test") && i + 2 < ac && av[i + 2][0] != L'-') g_uiStream = win::Utf8(av[i + 2]);
            if (!wcscmp(av[i], L"--tray")) g_startHidden = true;
            if (!wcscmp(av[i], L"--get-logs")) g_exitWhenSent = true;  // a helper: no tray, closes when done
        }
        LocalFree(av);
    }
    // One main window per user: starting RRC again (desktop shortcut, tray autostart) brings it forward.
    HANDLE single = nullptr;
    if (!g_autoUpdate && !g_exitWhenSent && g_uiTest.empty() && !HasArg(L"--send")) {
        single = g_single = CreateMutexW(nullptr, TRUE, L"Local\\RRCLauncher");
        if (GetLastError() == ERROR_ALREADY_EXISTS) {
            if (HWND other = win::FindMainWindow()) {
                DWORD pid = 0;
                GetWindowThreadProcessId(other, &pid);
                AllowSetForegroundWindow(pid);
                // RRC.exe --connect <id|ip> while RRC runs: the running one opens that window (one call per host).
                std::wstring connectTo;
                {
                    int ac = 0;
                    LPWSTR* av = CommandLineToArgvW(GetCommandLineW(), &ac);
                    for (int i = 1; av && i + 1 < ac; i++)
                        if (!wcscmp(av[i], L"--connect")) connectTo = av[i + 1];
                    if (av) LocalFree(av);
                }
                if (!connectTo.empty()) {
                    COPYDATASTRUCT cd{0x52524332 /*'RRC2'*/, (DWORD)(connectTo.size() * sizeof(wchar_t)), (void*)connectTo.data()};
                    SendMessageTimeoutW(other, WM_COPYDATA, 0, (LPARAM)&cd, SMTO_ABORTIFHUNG, 5000, nullptr);
                } else if (!g_startHidden) {
                    PostMessageW(other, WM_FLUX_SHOW, 0, 0);
                }
            }
            CloseHandle(single);
            return 0;
        }
        // Default: start with Windows (only for the installed copy, so test builds never register themselves).
        if (g_ini["autostart"].empty() && IsInstalled()) {
            SetAutostart(true);
            g_ini["autostart"] = "1";
            win::SaveIni(g_iniPath, g_ini);
        }
    }
    CreateLauncher();
    if (!g_uiTest.empty()) {
        SetTimer(g_launcher, 9, 1500, nullptr);    // open a 資源監視 window for the local host
        SetTimer(g_launcher, 10, g_uiStream.empty() ? 12000 : 25000, nullptr);  // screenshots, then quit
        if (g_audio) g_audio->SetEnabled(false);
    }
    g_kbHook = SetWindowsHookExW(WH_KEYBOARD_LL, KeyboardHook, inst, 0);
    g_padThread = std::thread(PadThread);

    {
        ClientEndpoint::Callbacks cb;
        cb.onDiscovered = [](const DiscoveredHost& h) { PostMessageW(g_launcher, WM_FLUX_FOUND, 0, (LPARAM) new DiscoveredHost(h)); };
        g_disco.Start(g_identity, g_ini["device_name"], "", ClientCaps{}, cb);
        g_disco.Discover();
    }
    std::thread([] {
        for (;;) {
            auto ips = TailscalePeerIps();
            {
                std::lock_guard<std::mutex> lk(g_tsMu);
                g_tsPeers = std::move(ips);
            }
            Sleep(3 * 60 * 1000);
        }
    }).detach();

    // Optional: Flux.exe --connect <id|ip> [--password <pw>]
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool autoConnect = false;
    std::string updateTo;
    for (int i = 1; i + 1 < argc; i++) {
        if (!wcscmp(argv[i], L"--connect")) SetDlgItemTextW(g_launcher, IDC_TARGET, argv[i + 1]), autoConnect = true;
        if (!wcscmp(argv[i], L"--password")) SetDlgItemTextW(g_launcher, IDC_PASSWORD, argv[i + 1]);
        if (!wcscmp(argv[i], L"--update")) updateTo = win::Utf8(argv[i + 1]), g_autoUpdate = true;
    }
    // RRC.exe --get-logs <id|ip> <folder>: fetch a host's recent logs and crash dumps into <folder>, then quit.
    for (int i = 1; i + 2 < argc; i++)
        if (!wcscmp(argv[i], L"--get-logs")) {
            win::SetInboxOverride(argv[i + 2]);
            CreateDirectoryW(argv[i + 2], nullptr);
            g_clip->SetPutReceivedOnClipboard(false);
            g_clip->SetReceivedHandler([](uint32_t, const std::vector<std::wstring>&) { PostMessageW(g_launcher, WM_CLOSE, 0, 0); });
            std::string name;
            ConnectTarget t = MakeTarget(win::Utf8(argv[i + 1]), &name);
            if (Session* s = CreateSession(t, name, true)) s->getLogs = true;
            SetTimer(g_launcher, 12, 90000, nullptr);  // give up after 90 s
        }
    // RRC.exe --send <id|ip> <file or folder>... [--exit-when-done]
    std::string sendTo;
    std::vector<std::wstring> sendPaths;
    for (int i = 1; i < argc; i++) {
        if (!wcscmp(argv[i], L"--send") && i + 1 < argc) {
            sendTo = win::Utf8(argv[++i]);
            while (i + 1 < argc && wcsncmp(argv[i + 1], L"--", 2) != 0) sendPaths.push_back(argv[++i]);
        }
        if (!wcscmp(argv[i], L"--exit-when-done")) g_exitWhenSent = true;
    }
    LocalFree(argv);
    if (autoConnect) PostMessageW(g_launcher, WM_COMMAND, IDC_CONNECT, 0);
    if (!updateTo.empty()) {
        // RRC.exe --update <id|ip>: transfer-only connection (no video, no window); OnControl pushes this exe once
        // the host says it accepts updates, and the launcher closes when the host reports the result.
        std::string name;
        ConnectTarget t = MakeTarget(updateTo, &name);
        t.rememberDevice = true;
        CreateSession(t, name, true);
    }
    if (!sendTo.empty() && !sendPaths.empty()) SendFiles(sendTo, sendPaths);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(g_launcher, &m)) continue;
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    g_appRunning = false;
    if (g_padThread.joinable()) g_padThread.join();
    if (g_kbHook) UnhookWindowsHookEx(g_kbHook);
    g_disco.Stop();
    g_clip.reset();
    g_audio.reset();
    FLOG("client exit");
    MFShutdown();
    return 0;
}
