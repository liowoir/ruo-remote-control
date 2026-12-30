// Launcher side of signed control (core/trust.h, win/trustsync.h):
//   * keeps the certificate cache fresh,
//   * a NEW device (never trusted before) asks the account's controllers for approval and shows its code,
//   * an approved controller shows each open request (new PC / phone, one-way PC, browser) in a panel at the top of
//     the main window, which flashes but does not take focus; the owner compares the code with the asking device and
//     approves or rejects.
#include "../app/app.h"
#include "../core/platform.h"
#include "../win/googleauth.h"
#include "../win/trustsync.h"
#include "../win/darkui.h"
#include "../win/winutil.h"
#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <map>
#include <set>
#include <thread>
#include <vector>

using namespace flux;

namespace {

constexpr UINT WM_TRUST_REQUESTS = WM_APP + 1;  // lParam std::vector<trustsync::Pending>*
constexpr UINT WM_TRUST_DONE = WM_APP + 2;      // lParam Answer*
HWND g_msgWnd, g_main, g_panel, g_text;
int g_panelTop = 0;  // where the panel goes in the main window (below the tab buttons)
HINSTANCE g_inst;
Identity g_dev;
std::wstring g_hostIni;
struct Item {
    trustsync::Pending p;
    bool sameCode = false;
};
struct Answer {
    std::string note;
    bool ok = false;
    std::wstring text;
};
std::vector<Item> g_items;               // open requests; the panel shows the first one
std::map<std::string, uint64_t> g_quiet;  // request note -> don't show it before this time (answered, or 「稍後」)
bool g_busy = false, g_result = false, g_open = false;
std::atomic<bool> g_run{true};
HFONT g_font;
int g_dpi = 96;

int S(int x) { return MulDiv(x, g_dpi, 96); }

std::wstring KindText(uint8_t k) {
    return k == trustsync::KIND_FULL ? L"要成為控制端（可以控制你的電腦、手機）"
           : k == trustsync::KIND_OWS ? L"要加入為「單純執行端」（只能被控制）"
                                      : L"要用網頁（瀏覽器）連線控制";
}

constexpr int kPanelH = 176;
constexpr UINT_PTR kTimerArm = 1, kTimerNext = 2;
const COLORREF kPanelBg = RGB(58, 50, 32);

// Opens / closes the panel: the main window gets taller and everything below the tab buttons moves.
void OpenPanel(bool open) {
    if (open == g_open) return;
    g_open = open;
    int d = open ? S(kPanelH) : -S(kPanelH);
    if (!open) ShowWindow(g_panel, SW_HIDE);
    bool visible = IsWindowVisible(g_main);  // (WM_SETREDRAW TRUE would make a hidden window half visible)
    if (visible) SendMessageW(g_main, WM_SETREDRAW, FALSE, 0);
    for (HWND c = GetWindow(g_main, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
        if (c == g_panel) continue;
        RECT r;
        GetWindowRect(c, &r);
        MapWindowPoints(nullptr, g_main, (POINT*)&r, 2);
        if (r.top < g_panelTop) continue;  // the tab buttons
        SetWindowPos(c, nullptr, r.left, r.top + d, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    }
    if (IsIconic(g_main)) {
        WINDOWPLACEMENT wp{sizeof wp};
        GetWindowPlacement(g_main, &wp);
        wp.rcNormalPosition.bottom += d;
        wp.showCmd = SW_SHOWMINNOACTIVE;
        SetWindowPlacement(g_main, &wp);
    } else {
        RECT r;
        GetWindowRect(g_main, &r);
        int h = r.bottom - r.top + d, y = r.top;
        MONITORINFO mi{sizeof mi};
        if (open && GetMonitorInfoW(MonitorFromWindow(g_main, MONITOR_DEFAULTTONEAREST), &mi) && y + h > mi.rcWork.bottom)
            y = std::max((int)mi.rcWork.top, (int)mi.rcWork.bottom - h);  // keep all of it on the screen
        SetWindowPos(g_main, nullptr, r.left, y, r.right - r.left, h, SWP_NOZORDER | SWP_NOACTIVATE);
    }
    if (visible) SendMessageW(g_main, WM_SETREDRAW, TRUE, 0);
    if (open) SetWindowPos(g_panel, HWND_TOP, 0, g_panelTop, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    RedrawWindow(g_main, nullptr, nullptr, RDW_ERASE | RDW_FRAME | RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void Buttons(bool show, bool enable) {
    for (int id : {1, 2, 3}) {
        ShowWindow(GetDlgItem(g_panel, id), show ? SW_SHOW : SW_HIDE);
        EnableWindow(GetDlgItem(g_panel, id), enable);
    }
}

// Flashes the main window (and its taskbar button) until the user comes to it. Never takes focus: a game may be running.
void Attention() {
    if (!IsWindowVisible(g_main)) ShowWindow(g_main, SW_SHOWNOACTIVATE);  // it was only a tray icon
    bool front = GetForegroundWindow() == g_main;
    FLASHWINFO fi{sizeof fi, g_main, front ? (DWORD)FLASHW_ALL : (DWORD)(FLASHW_ALL | FLASHW_TIMERNOFG), front ? 6u : 0u, 0};
    FlashWindowEx(&fi);
}

// Shows the first open request, or closes the panel when there is none.
void ShowNext() {
    KillTimer(g_panel, kTimerNext);
    g_result = false;
    if (g_items.empty()) return OpenPanel(false);
    const Item& it = g_items.front();
    const trustsync::Pending& p = it.p;
    bool web = p.kind == trustsync::KIND_WEB;
    std::wstring text = it.sameCode ? L"⚠ 有兩個要求的確認碼一樣，其中一個可能是假冒的：兩個都按「拒絕」，再重新申請。\r\n" : L"";
    text += (web ? L"一個瀏覽器（" + win::Wide(p.name.substr(0, p.name.find(" →"))) + L"）" : L"「" + win::Wide(p.name) + L"」") +
            KindText(p.kind) + (web ? L"：" + win::Wide(p.hostLabel) : L"") + L"。";
    if (g_items.size() > 1) text += L"（還有 " + std::to_wstring(g_items.size() - 1) + L" 個要求）";
    text += L"\r\n確認碼：" + win::Wide(p.code) + L"\r\n和那台裝置（或瀏覽器）上顯示的完全相同才按「核准」，不認得就按「拒絕」。";
    if (p.kind == trustsync::KIND_FULL) text += L"\r\n⚠ 核准後它能控制你所有的電腦和手機。只核准你自己剛裝好的那台；只顯示 6 位數字的是舊版，請先更新。";
    SetWindowTextW(g_text, text.c_str());
    // The panel moves things around: a click that was meant for something else must not land on 「核准」.
    Buttons(true, false);
    SetTimer(g_panel, kTimerArm, 1200, nullptr);
    OpenPanel(true);
    InvalidateRect(g_panel, nullptr, TRUE);
}

LRESULT CALLBACK PanelProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id < 1 || id > 3 || g_busy || g_result || g_items.empty()) return 0;
        trustsync::Pending p = g_items.front().p;
        if (p.note.empty()) return 0;  // the sample of --ui-test
        if (id == 3) {  // later
            g_quiet[p.note] = NowMs() + 600000;
            g_items.erase(g_items.begin());
            ShowNext();
            return 0;
        }
        g_busy = true;
        Buttons(false, false);
        SetWindowTextW(g_text, id == 1 ? L"核准中…" : L"拒絕中…");
        std::thread([id, p] {
            std::wstring err;
            bool ok = id == 1 ? trustsync::Approve(p, g_dev, &err) : trustsync::Reject(p, &err);
            auto* a = new Answer{p.note, ok,
                                 ok ? (id == 1 ? L"✅ 已核准「" + win::Wide(p.name) + L"」，對方約 1 分鐘內就能連線。" : L"已拒絕「" + win::Wide(p.name) + L"」")
                                    : L"⚠ 沒有完成：" + err};
            if (!PostMessageW(g_msgWnd, WM_TRUST_DONE, 0, (LPARAM)a)) delete a;
        }).detach();
        return 0;
    }
    case WM_TIMER:
        KillTimer(h, wp);
        if (wp == kTimerArm && !g_busy && !g_result) Buttons(true, true);
        if (wp == kTimerNext) {
            ShowNext();
            if (!g_items.empty() && !g_items.front().p.note.empty()) Attention();
        }
        return 0;
    case WM_CTLCOLORSTATIC: case WM_CTLCOLORBTN: {
        static HBRUSH bg = CreateSolidBrush(kPanelBg);
        SetTextColor((HDC)wp, win::dark::kText);
        SetBkColor((HDC)wp, kPanelBg);
        return (LRESULT)bg;
    }
    case WM_ERASEBKGND: {
        RECT r;
        GetClientRect(h, &r);
        HBRUSH bg = CreateSolidBrush(kPanelBg), bar = CreateSolidBrush(RGB(255, 167, 38));
        FillRect((HDC)wp, &r, bg);
        r.right = S(5);
        FillRect((HDC)wp, &r, bar);
        DeleteObject(bg);
        DeleteObject(bar);
        return 1;
    }
    }
    return DefWindowProcW(h, m, wp, lp);
}

// The open requests as the account has them now (requests answered on another device disappear).
void SetRequests(const std::vector<trustsync::Pending>& v) {
    if (g_busy) return;
    uint64_t now = NowMs();
    std::map<std::string, int> codes;
    for (auto& p : v) codes[p.code.substr(0, 7)]++;  // the six digits are all an older version shows
    std::set<std::string> before;
    for (auto& it : g_items) before.insert(it.p.note);
    std::string first = g_items.empty() ? "" : g_items.front().p.note;
    bool firstSame = !g_items.empty() && g_items.front().sameCode;
    std::vector<Item> next;
    bool fresh = false;
    for (int pass = 0; pass < 2; pass++)  // keep what is on the screen in its place, new ones go behind it
        for (auto& p : v) {
            bool old = p.note == first;
            if (old != (pass == 0)) continue;
            auto q = g_quiet.find(p.note);
            if (q != g_quiet.end() && now < q->second) continue;
            next.push_back({p, codes[p.code.substr(0, 7)] > 1});
            if (before.count(p.note)) continue;
            fresh = true;
            FLOG("trust: approval request from '%s' (kind %d) shown", p.name.c_str(), p.kind);
        }
    bool changed = next.size() != g_items.size() || fresh || (!next.empty() && (next[0].p.note != first || next[0].sameCode != firstSame));
    g_items = std::move(next);
    if (changed && !g_result) ShowNext();
    if (fresh) Attention();
}

void CreatePanel() {
    RECT rc;
    GetClientRect(g_main, &rc);
    WNDCLASSEXW pc{sizeof pc};
    pc.lpfnWndProc = PanelProc;
    pc.hInstance = g_inst;
    pc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    pc.lpszClassName = L"RRCTrustPanel";
    RegisterClassExW(&pc);
    g_panel = CreateWindowExW(WS_EX_CONTROLPARENT, pc.lpszClassName, L"", WS_CHILD | WS_CLIPCHILDREN, 0, g_panelTop, rc.right, S(kPanelH - 8),
                              g_main, nullptr, g_inst, nullptr);
    auto mk = [&](const wchar_t* cls, const wchar_t* t, DWORD style, int x, int y, int w, int hh, int id) {
        HWND c = CreateWindowExW(0, cls, t, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(hh), g_panel, (HMENU)(INT_PTR)id, g_inst, nullptr);
        SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
        win::dark::Control(c);
        return c;
    };
    g_text = mk(L"STATIC", L"", SS_NOPREFIX, 20, 8, 964, 112, 10);
    mk(L"BUTTON", L"核准", WS_TABSTOP, 20, 124, 120, 34, 1);
    mk(L"BUTTON", L"拒絕", WS_TABSTOP, 150, 124, 120, 34, 2);
    mk(L"BUTTON", L"稍後", WS_TABSTOP, 280, 124, 120, 34, 3);
}

LRESULT CALLBACK MsgProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_TRUST_REQUESTS) {
        std::unique_ptr<std::vector<trustsync::Pending>> v((std::vector<trustsync::Pending>*)lp);
        SetRequests(*v);
        return 0;
    }
    if (m == WM_TRUST_DONE) {
        std::unique_ptr<Answer> an((Answer*)lp);
        g_busy = false;
        g_result = true;
        // Answered: the account needs a moment to forget the request. Not done: it comes back with the next check.
        g_quiet[an->note] = NowMs() + (an->ok ? 60000 : 5000);
        g_items.erase(std::remove_if(g_items.begin(), g_items.end(), [&](const Item& i) { return i.p.note == an->note; }), g_items.end());
        SetWindowTextW(g_text, an->text.c_str());
        SetTimer(g_panel, kTimerNext, an->ok ? 4000 : 9000, nullptr);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

void Worker() {
    uint64_t lastReq = 0;
    while (g_run) {
        for (int i = 0; i < 20 && g_run; i++) SleepUs(1000000);
        if (!g_run) break;
        if (!gauth::Configured() || !gauth::SignedIn().ok()) continue;
        if (win::LoadIni(g_hostIni)["owner_sub"].empty()) continue;
        std::wstring err;
        if (!trustsync::Refresh(&err)) continue;
        if (!trustsync::Pinned()) continue;  // signed control is not on for this account / build
        if (!trustsync::Valid(g_dev.pk, trust::ROLE_CONTROLLER)) {
            // A PC the account has not approved yet: ask (again every 10 minutes while waiting).
            uint64_t now = NowMs();
            if (lastReq && now - lastReq < 600000) continue;
            lastReq = now;
            uint8_t host[32]{}, seed[32];
            if (FromHex(win::LoadIni(g_hostIni)["identity"], seed, 32)) memcpy(host, Identity::FromSeed(seed).pk, 32);
            win::Ini ci = win::LoadIni(win::AppDataDir() + L"\\client.ini");
            std::string name = ci["device_name"].empty() ? win::ComputerName() : ci["device_name"];
            std::string code = trustsync::Request(trustsync::KIND_FULL, g_dev.pk, host, name, &err);
            if (!code.empty()) FLOG("trust: asked the account to approve this PC (code %s)", code.c_str());
            continue;
        }
        if (!trustsync::Valid(g_dev.pk, trust::ROLE_CONTROLLER)) continue;  // only controllers approve
        auto* v = new std::vector<trustsync::Pending>;
        if (!trustsync::ListRequests(v, &err) || !PostMessageW(g_msgWnd, WM_TRUST_REQUESTS, 0, (LPARAM)v)) delete v;
    }
}

}  // namespace

void TrustUiStart(HINSTANCE inst, const Identity& device, const std::wstring& hostIniPath, HWND mainWnd, int panelTop, bool sample) {
    g_main = mainWnd;
    g_panelTop = panelTop;
    g_inst = inst;
    g_dev = device;
    g_hostIni = hostIniPath;
    g_dpi = (int)GetDpiForWindow(mainWnd);
    g_font = CreateFontW(-MulDiv(15, g_dpi, 96), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Microsoft JhengHei UI");
    WNDCLASSEXW wc{sizeof wc};
    wc.lpfnWndProc = MsgProc;
    wc.hInstance = inst;
    wc.lpszClassName = L"RRCTrustMsg";
    RegisterClassExW(&wc);
    g_msgWnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, inst, nullptr);
    CreatePanel();
    if (sample) {  // --ui-test: what the panel looks like, without the account
        trustsync::Pending p;
        p.kind = trustsync::KIND_WEB;
        p.name = "網頁 · someone@example.com → PC";
        p.hostLabel = "PC";
        p.code = "123 456 7K3M QX9D";
        trustsync::Pending full = p;  // the longest text there is
        full.kind = trustsync::KIND_FULL;
        full.name = "PC";
        g_items = {{full, true}, {p, false}};
        ShowNext();
        OpenPanel(false);
        SetTimer(g_panel, kTimerNext, 4000, nullptr);  // opens again while the window is showing
        return;
    }
    std::thread(Worker).detach();
}

void TrustUiStop() { g_run = false; }

// One line for the settings page.
std::wstring TrustUiStatus() {
    if (!trustsync::Pinned()) return L"";
    if (trustsync::Valid(g_dev.pk, trust::ROLE_CONTROLLER)) return L"🔒 簽章控制已啟用：這台是已核准的控制端";
    std::string code = trustsync::PendingCode();
    return L"⏳ 這台還沒被核准，暫時不能控制其他電腦。在已核准的電腦上按「核准」" +
           (code.empty() ? std::wstring() : L"（確認碼 " + win::Wide(code) + L"）");
}
