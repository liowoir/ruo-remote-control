// Launcher side of signed control (core/trust.h, win/trustsync.h):
//   * keeps the certificate cache fresh,
//   * a NEW device (never trusted before) asks the account's controllers for approval and shows its code,
//   * an approved controller shows each open request (new PC / phone, one-way PC, browser) in a small window that does
//     not take focus; the owner compares the code with the asking device and approves or rejects.
#include "../app/app.h"
#include "../core/platform.h"
#include "../win/googleauth.h"
#include "../win/trustsync.h"
#include "../win/winutil.h"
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
constexpr UINT WM_TRUST_DONE = WM_APP + 2;      // lParam std::wstring* (result text), wParam HWND of the popup
HWND g_msgWnd;
HINSTANCE g_inst;
Identity g_dev;
std::wstring g_hostIni;
std::set<std::string> g_shown;  // request notes with a popup open (or answered) in this run
std::atomic<bool> g_run{true};
HFONT g_font;
int g_dpi = 96;

int S(int x) { return MulDiv(x, g_dpi, 96); }

std::wstring KindText(uint8_t k) {
    return k == trustsync::KIND_FULL ? L"要成為控制端（可以控制你的電腦、手機）"
           : k == trustsync::KIND_OWS ? L"要加入為「單純執行端」（只能被控制）"
                                      : L"要用網頁（瀏覽器）連線控制";
}

struct Popup {
    trustsync::Pending p;
    bool busy = false, done = false;
};

LRESULT CALLBACK PopupProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    auto* pp = (Popup*)GetWindowLongPtrW(h, GWLP_USERDATA);
    switch (m) {
    case WM_COMMAND: {
        if (!pp) return 0;
        int id = LOWORD(wp);
        if (pp->done) {  // answered: only "關閉" is left
            if (id == 3) DestroyWindow(h);
            return 0;
        }
        if (pp->busy) return 0;
        if (id == 3) {  // later
            g_shown.erase(pp->p.note);
            DestroyWindow(h);
            return 0;
        }
        pp->busy = true;
        SetDlgItemTextW(h, 10, id == 1 ? L"核准中…" : L"拒絕中…");
        trustsync::Pending p = pp->p;
        std::thread([h, id, p] {
            std::wstring err;
            bool ok = id == 1 ? trustsync::Approve(p, g_dev, &err) : trustsync::Reject(p, &err);
            std::wstring text = ok ? (id == 1 ? L"已核准「" + win::Wide(p.name) + L"」" : L"已拒絕「" + win::Wide(p.name) + L"」")
                                   : L"沒有完成：" + err;
            PostMessageW(g_msgWnd, WM_TRUST_DONE, (WPARAM)h, (LPARAM) new std::wstring(text));
        }).detach();
        return 0;
    }
    case WM_CLOSE:
        if (pp && !pp->done) g_shown.erase(pp->p.note);  // closed without answering: ask again later
        DestroyWindow(h);
        return 0;
    case WM_NCDESTROY:
        delete pp;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

void ShowPopup(const trustsync::Pending& p, bool sameCode) {
    auto* pp = new Popup{p};
    HWND h = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_APPWINDOW, L"RRCTrustPopup", L"RRC：新裝置要求核准",
                             WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, CW_USEDEFAULT, CW_USEDEFAULT, S(540), S(390), nullptr, nullptr, g_inst, nullptr);
    SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)pp);
    std::wstring who = p.kind == trustsync::KIND_WEB ? L"一個瀏覽器（" + win::Wide(p.name.substr(0, p.name.find(" →"))) + L"）"
                                                      : L"「" + win::Wide(p.name) + L"」";
    std::wstring target = p.kind == trustsync::KIND_WEB ? L"\r\n要控制的電腦：" + win::Wide(p.hostLabel) : L"";
    std::wstring text = sameCode ? L"⚠ 有兩個要求的確認碼一樣，其中一個可能是假冒的：兩個都按「拒絕」，再重新申請。\r\n\r\n" : L"";
    text += who + KindText(p.kind) + L"。" + target + L"\r\n\r\n確認碼：" + win::Wide(p.code) +
                        L"\r\n\r\n只有在那台裝置（或瀏覽器）上顯示的確認碼和這裡完全相同時才按「核准」。不認得就按「拒絕」。";
    if (p.kind == trustsync::KIND_FULL)
        text += L"\r\n⚠ 核准後它能控制你所有的電腦和手機。只核准你自己剛裝好、正在等核准的那台。";
    text += L"（對方只顯示前 6 位數字的話，是舊版 RRC：請先把它更新到最新版再核准。）";

    auto mk = [&](const wchar_t* cls, const wchar_t* t, DWORD style, int x, int y, int w, int hh, int id) {
        HWND c = CreateWindowExW(0, cls, t, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(hh), h, (HMENU)(INT_PTR)id, g_inst, nullptr);
        SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    };
    mk(L"STATIC", text.c_str(), 0, 16, 14, 500, 266, 10);
    mk(L"BUTTON", L"核准", WS_TABSTOP, 16, 292, 120, 36, 1);
    mk(L"BUTTON", L"拒絕", WS_TABSTOP, 146, 292, 120, 36, 2);
    mk(L"BUTTON", L"稍後", WS_TABSTOP, 276, 292, 120, 36, 3);
    // Never steal focus (a game may be running): show without activating and flash the taskbar button. Always on top
    // and in the middle of the main screen, or it opens behind the other windows and nobody sees it.
    RECT wa{}, wr{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    GetWindowRect(h, &wr);
    static int cascade = 0;  // several requests at once: don't cover one with the other
    int off = S(28) * (cascade++ % 6);
    SetWindowPos(h, HWND_TOPMOST, wa.left + (wa.right - wa.left - (wr.right - wr.left)) / 2 + off,
                 wa.top + (wa.bottom - wa.top - (wr.bottom - wr.top)) / 2 + off, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    FLASHWINFO fi{sizeof fi, h, FLASHW_ALL | FLASHW_TIMERNOFG, 0, 0};
    FlashWindowEx(&fi);
    FLOG("trust: approval request from '%s' (kind %d) shown", p.name.c_str(), p.kind);
}

LRESULT CALLBACK MsgProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_TRUST_REQUESTS) {
        std::unique_ptr<std::vector<trustsync::Pending>> v((std::vector<trustsync::Pending>*)lp);
        std::map<std::string, int> codes;
        for (auto& p : *v) codes[p.code.substr(0, 7)]++;  // the six digits are all an older version shows
        for (auto& p : *v)
            if (g_shown.insert(p.note).second) ShowPopup(p, codes[p.code.substr(0, 7)] > 1);
        return 0;
    }
    if (m == WM_TRUST_DONE) {
        std::unique_ptr<std::wstring> t((std::wstring*)lp);
        HWND pw = (HWND)wp;
        if (IsWindow(pw)) {
            SetDlgItemTextW(pw, 10, t->c_str());
            for (int id : {1, 2}) EnableWindow(GetDlgItem(pw, id), FALSE);
            SetDlgItemTextW(pw, 3, L"關閉");
            if (auto* pp = (Popup*)GetWindowLongPtrW(pw, GWLP_USERDATA)) {
                pp->busy = false;
                pp->done = true;
            }
        }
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
        if (trustsync::ListRequests(v, &err) && !v->empty()) PostMessageW(g_msgWnd, WM_TRUST_REQUESTS, 0, (LPARAM)v);
        else delete v;
    }
}

}  // namespace

void TrustUiStart(HINSTANCE inst, const Identity& device, const std::wstring& hostIniPath) {
    g_inst = inst;
    g_dev = device;
    g_hostIni = hostIniPath;
    HDC dc = GetDC(nullptr);
    g_dpi = GetDeviceCaps(dc, LOGPIXELSY);
    ReleaseDC(nullptr, dc);
    g_font = CreateFontW(-MulDiv(10, g_dpi, 72), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Microsoft JhengHei UI");
    WNDCLASSEXW wc{sizeof wc};
    wc.lpfnWndProc = MsgProc;
    wc.hInstance = inst;
    wc.lpszClassName = L"RRCTrustMsg";
    RegisterClassExW(&wc);
    WNDCLASSEXW pc{sizeof pc};
    pc.lpfnWndProc = PopupProc;
    pc.hInstance = inst;
    pc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    pc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    pc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    pc.lpszClassName = L"RRCTrustPopup";
    RegisterClassExW(&pc);
    g_msgWnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, inst, nullptr);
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
