// RRC_ows.exe's only window: install, Google sign-in, and the approval code. There is no client here -- this PC can
// only be controlled. (Even a modified copy could not control anything: the other PCs accept only controllers with a
// signed certificate, see core/trust.h, and this PC never gets one.)
#include "app.h"
#include "../core/platform.h"
#include "../win/googleauth.h"
#include "../win/google_config.h"
#include "../win/trustsync.h"
#include "../win/winutil.h"
#include <objbase.h>
#include <commctrl.h>
#include <thread>

using namespace flux;

namespace {

enum { IDC_STATUS = 100, IDC_INSTALL, IDC_SIGNIN, IDC_REFRESH };
constexpr UINT WM_OWS_SIGNED = WM_APP + 1;
HWND g_wnd, g_status;
HFONT g_font, g_big;
bool g_busy = false;
int g_dpi = 96;

std::wstring HostIni() { return win::AppDataDir() + L"\\host.ini"; }

std::wstring StatusText() {
    std::wstring t;
    t += IsInstalled() ? L"✅ 已安裝：登入 Windows 後會自動在背景分享這台電腦\r\n"
                       : L"⬜ 尚未安裝：按「安裝到這台電腦…」\r\n";
    win::Ini ini = win::LoadIni(HostIni());
    auto acc = gauth::SignedIn();
    if (!acc.ok() || ini["owner_sub"].empty()) {
        t += L"⬜ 尚未登入 Google：按「Google 登入」，用你的帳號登入\r\n";
    } else {
        t += L"✅ Google 帳號：" + win::Wide(acc.email) + L"\r\n";
        if (trustsync::Pinned()) {
            t += L"✅ 簽章控制已啟用：只有你核准過的電腦／手機能控制這台\r\n";
            std::string code = trustsync::PendingCode();
            if (!code.empty())
                t += L"⏳ 已向帳號登記這台（確認碼 " + win::Wide(code) + L"），在已核准的電腦上按「核准」即可顯示名稱\r\n";
        } else if (!*gauth::kTrustRoot) {
            t += L"⚠ 這個版本沒有內建帳號金鑰，無法啟用簽章控制\r\n";
        } else {
            t += L"⏳ 正在啟用簽章控制（需要登入擁有者的 Google 帳號）\r\n";
        }
    }
    t += L"\r\n這是「單純執行端」：只能被控制，不能控制其他電腦，也不能傳檔案給其他電腦。";
    return t;
}

void Refresh() { SetWindowTextW(g_status, StatusText().c_str()); }

LRESULT CALLBACK Proc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        auto mk = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int hh, int id, HFONT f) {
            HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, MulDiv(x, g_dpi, 96), MulDiv(y, g_dpi, 96),
                                     MulDiv(w, g_dpi, 96), MulDiv(hh, g_dpi, 96), h, (HMENU)(INT_PTR)id, nullptr, nullptr);
            SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
            return c;
        };
        mk(L"STATIC", L"RRC 單純執行端", 0, 20, 14, 500, 34, 0, g_big);
        g_status = mk(L"STATIC", L"", 0, 20, 56, 600, 170, IDC_STATUS, g_font);
        mk(L"BUTTON", L"安裝到這台電腦…", WS_TABSTOP, 20, 236, 170, 36, IDC_INSTALL, g_font);
        mk(L"BUTTON", L"Google 登入", WS_TABSTOP, 200, 236, 140, 36, IDC_SIGNIN, g_font);
        mk(L"BUTTON", L"重新整理", WS_TABSTOP, 350, 236, 110, 36, IDC_REFRESH, g_font);
        Refresh();
        SetTimer(h, 1, 3000, nullptr);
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
        case IDC_SIGNIN:
            if (g_busy) return 0;
            g_busy = true;
            SetWindowTextW(g_status, L"請在瀏覽器完成 Google 登入…");
            std::thread([] {
                std::wstring err;
                auto acc = gauth::SignIn(&err);
                PostMessageW(g_wnd, WM_OWS_SIGNED, 0, (LPARAM) new std::pair<gauth::Account, std::wstring>(acc, err));
            }).detach();
            return 0;
        case IDC_REFRESH: Refresh(); return 0;
        }
        break;
    case WM_OWS_SIGNED: {
        std::unique_ptr<std::pair<gauth::Account, std::wstring>> r((std::pair<gauth::Account, std::wstring>*)lp);
        g_busy = false;
        if (!r->first.ok()) {
            MessageBoxW(h, (L"Google 登入失敗：" + r->second).c_str(), L"RRC 執行端", MB_OK | MB_ICONWARNING);
        } else {
            win::Ini ini = win::LoadIni(HostIni());
            if (!ini["owner_sub"].empty() && ini["owner_sub"] != r->first.sub) {
                gauth::SignOut();
                MessageBoxW(h, L"這台電腦已綁定另一個 Google 帳號，登入已取消。", L"RRC 執行端", MB_OK | MB_ICONWARNING);
            } else {
                // Owner binding only. A one-way PC never registers a device key: it has nothing to control with.
                ini["owner_sub"] = r->first.sub;
                ini["owner_email"] = r->first.email;
                win::SaveIni(HostIni(), ini);
            }
        }
        Refresh();
        return 0;
    }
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
    WNDCLASSEXW wc{sizeof wc};
    wc.lpfnWndProc = Proc;
    wc.hInstance = inst;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"RRCOws";
    RegisterClassExW(&wc);
    g_wnd = CreateWindowExW(0, wc.lpszClassName, L"RRC 執行端", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                            CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(660, dpi, 96), MulDiv(340, dpi, 96), nullptr, nullptr, inst, nullptr);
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
    win::SaveIni(dir + L"\\host.ini", host);
    // Trust state of the full app (its pending requests etc.).
    DeleteFileW((dir + L"\\trust.ini").c_str());
    // The full RRC.exe next to us (the same install folder) would still be a controller program on this PC.
    DeleteFileW((win::ExeDir() + L"\\RRC.exe").c_str());
    mark["fresh"] = "1";
    win::SaveIni(dir + L"\\ows.ini", mark);
    FLOG("ows: first run -- started with a new identity (no keys of a full RRC kept)");
}
