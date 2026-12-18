// RRC_ows.exe's only window: install, and the ID + one-time connection code to pair it with. No Google account here.
// There is no client either -- this PC can only be controlled. (Even a modified copy could not control anything: the
// other PCs accept only controllers with a signed certificate, see core/trust.h, and this PC never gets one.)
#include "app.h"
#include "../core/platform.h"
#include "../core/protocol.h"
#include "../win/googleauth.h"
#include "../win/trustsync.h"
#include "../win/winutil.h"
#include <objbase.h>
#include <commctrl.h>
#include <thread>

using namespace flux;

namespace {

enum { IDC_STATUS = 100, IDC_INSTALL, IDC_NEWCODE, IDC_RESET, IDC_CODE };
HWND g_wnd, g_status, g_code;
HFONT g_font, g_big, g_mono;
int g_dpi = 96;

std::wstring CodeIni() { return win::AppDataDir() + L"\\ows-code.ini"; }
std::wstring ReqIni() { return win::AppDataDir() + L"\\ows-req.ini"; }

std::wstring Spaced(const std::string& id) {  // 123456789 -> 123 456 789
    std::wstring w;
    for (size_t i = 0; i < id.size(); i++) {
        if (i && i % 3 == 0) w += L' ';
        w += (wchar_t)id[i];
    }
    return w;
}

void Refresh() {
    win::Ini ci = win::LoadIni(CodeIni());
    std::wstring big, t;
    t += IsInstalled() ? L"✅ 已安裝：登入 Windows 後會自動在背景分享這台電腦\r\n"
                       : L"⬜ 尚未安裝：按「安裝到這台電腦…」\r\n";
    bool paired = trustsync::Pinned();
    if (paired) {
        big = L"ID  " + Spaced(ci["id"]);
        t += L"✅ 已綁定（由「" + win::Wide(trustsync::PairedBy()) + L"」綁定）：你帳號裡已核准的電腦／手機，"
             L"連這台的位址就能控制（不需要密碼）\r\n";
    } else if (ci["id"].empty()) {
        big = L"（等待背景分享啟動…）";
        t += L"⏳ 背景分享還沒開：先按「安裝到這台電腦…」\r\n";
    } else if (ci["code"].empty()) {
        big = L"ID  " + Spaced(ci["id"]) + L"\r\n連接碼  （已停用）";
        t += ci["why"] == "guessed" ? L"⚠ 有人猜錯連接碼 5 次，已停用。要綁定時按「換一組連接碼」。\r\n"
                                    : L"連接碼已過期（30 分鐘）。要綁定時按「換一組連接碼」。\r\n";
    } else {
        big = L"ID  " + Spaced(ci["id"]) + L"\r\n連接碼  " + win::Wide(ci["code"]);
        t += L"在你已核准的電腦上按「連線」，輸入這台的位址（見下方），密碼欄填連接碼。\r\n"
             L"連接碼 30 分鐘內有效、只能綁定一次，猜錯 5 次就停用。綁定後就不再需要它。\r\n";
    }
    if (!ci["addrs"].empty())
        t += L"\r\n這台的位址：" + win::Wide(ci["addrs"]) +
             (ci["server"] == "1" ? L"\r\n（不在同一個網路也能用 ID 連線）"
                                  : L"\r\n同一個網路或 Tailscale：直接連上面的位址。不在同一個網路：路由器要轉送 UDP " +
                                        std::to_wstring(proto::kHostPort) + L" 到這台。");
    t += L"\r\n\r\n這是「單純執行端」：只能被控制，不能控制其他電腦，也不能傳檔案給其他電腦。不需要登入 Google。";
    SetWindowTextW(g_code, big.c_str());
    SetWindowTextW(g_status, t.c_str());
    EnableWindow(GetDlgItem(g_wnd, IDC_NEWCODE), !paired);
    EnableWindow(GetDlgItem(g_wnd, IDC_RESET), paired);
}

void Ask(const char* key) {
    win::Ini r;
    r[key] = "1";
    win::SaveIni(ReqIni(), r);
}

LRESULT CALLBACK Proc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        g_wnd = h;
        auto mk = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int hh, int id, HFONT f) {
            HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, MulDiv(x, g_dpi, 96), MulDiv(y, g_dpi, 96),
                                     MulDiv(w, g_dpi, 96), MulDiv(hh, g_dpi, 96), h, (HMENU)(INT_PTR)id, nullptr, nullptr);
            SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
            return c;
        };
        mk(L"STATIC", L"RRC 單純執行端", 0, 20, 14, 500, 34, 0, g_big);
        g_code = mk(L"STATIC", L"", 0, 20, 56, 600, 80, IDC_CODE, g_mono);
        g_status = mk(L"STATIC", L"", 0, 20, 144, 600, 150, IDC_STATUS, g_font);
        mk(L"BUTTON", L"安裝到這台電腦…", WS_TABSTOP, 20, 304, 170, 36, IDC_INSTALL, g_font);
        mk(L"BUTTON", L"換一組連接碼", WS_TABSTOP, 200, 304, 150, 36, IDC_NEWCODE, g_font);
        mk(L"BUTTON", L"解除綁定…", WS_TABSTOP, 360, 304, 130, 36, IDC_RESET, g_font);
        Refresh();
        SetTimer(h, 1, 1500, nullptr);
        return 0;
    }
    case WM_TIMER: Refresh(); return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_INSTALL:
            SetWindowTextW(g_status, L"安裝中…（請在 Windows 的權限視窗按「是」）");
            if (!InstallElevated()) MessageBoxW(h, L"安裝沒有完成（取消了系統管理員權限？）", L"RRC 執行端", MB_OK | MB_ICONWARNING);
            Refresh();
            return 0;
        case IDC_NEWCODE: Ask("new"); return 0;
        case IDC_RESET:
            if (MessageBoxW(h, L"解除綁定後，所有電腦／手機都不能再控制這台，直到用新的連接碼重新綁定。\r\n確定要解除？",
                            L"RRC 執行端", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES)
                Ask("reset");
            return 0;
        }
        break;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

}  // namespace

int OwsMain(HINSTANCE inst) {
    win::InitLogging("ows", false);
    NetInit();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    HDC dc = GetDC(nullptr);
    int dpi = g_dpi = GetDeviceCaps(dc, LOGPIXELSY);
    ReleaseDC(nullptr, dc);
    g_font = CreateFontW(-MulDiv(10, dpi, 72), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Microsoft JhengHei UI");
    g_big = CreateFontW(-MulDiv(15, dpi, 72), 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Microsoft JhengHei UI");
    g_mono = CreateFontW(-MulDiv(20, dpi, 72), 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    WNDCLASSEXW wc{sizeof wc};
    wc.lpfnWndProc = Proc;
    wc.hInstance = inst;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"RRCOws";
    RegisterClassExW(&wc);
    CreateWindowExW(0, wc.lpszClassName, L"RRC 執行端", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                            CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(660, dpi, 96), MulDiv(400, dpi, 96), nullptr, nullptr, inst, nullptr);
    ShowWindow(g_wnd, SW_SHOW);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(g_wnd, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

void OwsFreshIdentity() {
    std::wstring dir = win::AppDataDir();
    win::Ini mark = win::LoadIni(dir + L"\\ows.ini");
    if (mark["fresh"] == "1") return;
    // The full app's device key (client.ini) and saved connections must not survive on a one-way PC.
    DeleteFileW((dir + L"\\client.ini").c_str());
    DeleteFileW((dir + L"\\phone-keys.ini").c_str());
    // A new computer identity (the old one may be certified as a full computer). Keep the other settings.
    win::Ini host = win::LoadIni(dir + L"\\host.ini");
    uint8_t seed[32];
    RandomBytes(seed, 32);
    host["identity"] = Hex(seed, 32);
    host.erase("id");
    host.erase("owner_sub");  // a one-way PC is not bound to any Google account
    host.erase("owner_email");
    win::SaveIni(dir + L"\\host.ini", host);
    // Trust state of the full app (its pending requests etc.).
    DeleteFileW((dir + L"\\trust.ini").c_str());
    DeleteFileW((dir + L"\\trust-certs.txt").c_str());
    gauth::SignOut();  // no Google token of the owner stays on a one-way PC
    // The full RRC.exe next to us (the same install folder) would still be a controller program on this PC.
    // (only in the install folder: a full RRC.exe the user keeps elsewhere is theirs)
    if (!_wcsicmp(win::ExeDir().c_str(), InstallFolder().c_str())) DeleteFileW((InstallFolder() + L"\\RRC.exe").c_str());
    mark["fresh"] = "1";
    win::SaveIni(dir + L"\\ows.ini", mark);
    FLOG("ows: first run -- started with a new identity (no keys of a full RRC kept)");
}
