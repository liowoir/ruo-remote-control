#include "darkui.h"
#include <commctrl.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <cwchar>

namespace flux::win::dark {

void InitApp() {
    // uxtheme ordinal 135 = SetPreferredAppMode (Windows 10 1903+): 2 = force dark for menus etc.
    if (HMODULE ux = LoadLibraryExW(L"uxtheme.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        using SetMode = int(WINAPI*)(int);
        if (auto fn = (SetMode)GetProcAddress(ux, MAKEINTRESOURCEA(135))) fn(2);
        using Flush = void(WINAPI*)();
        if (auto fl = (Flush)GetProcAddress(ux, MAKEINTRESOURCEA(136))) fl();
    }
}

void TitleBar(HWND top) {
    BOOL on = TRUE;
    if (FAILED(DwmSetWindowAttribute(top, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &on, sizeof on)))
        DwmSetWindowAttribute(top, 19, &on, sizeof on);  // pre-20H1 value
}

HBRUSH BgBrush() {
    static HBRUSH b = CreateSolidBrush(kBg);
    return b;
}

static HBRUSH PanelBrush() {
    static HBRUSH b = CreateSolidBrush(kPanel);
    return b;
}

// The dark header theme darkens the background but keeps black text; the header asks its parent list view how
// to draw each item, so the list view is subclassed to answer "white". Same for the label-edit box (rename).
static LRESULT CALLBACK ListSubclass(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
    if (msg == WM_NOTIFY) {
        auto* nm = (NMHDR*)lp;
        if (nm->hwndFrom == ListView_GetHeader(h) && nm->code == NM_CUSTOMDRAW) {
            auto* cd = (NMCUSTOMDRAW*)lp;
            if (cd->dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
            if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
                SetTextColor(cd->hdc, kText);
                return CDRF_DODEFAULT;
            }
        }
    }
    if (msg == WM_CTLCOLOREDIT) return CtlColor(msg, wp, lp);
    return DefSubclassProc(h, msg, wp, lp);
}

void Control(HWND c) {
    wchar_t cls[64];
    GetClassNameW(c, cls, 64);
    if (!_wcsicmp(cls, WC_LISTVIEWW)) {
        SetWindowTheme(c, L"DarkMode_Explorer", nullptr);
        ListView_SetBkColor(c, kPanel);
        ListView_SetTextBkColor(c, kPanel);
        ListView_SetTextColor(c, kText);
        if (HWND hdr = ListView_GetHeader(c)) SetWindowTheme(hdr, L"DarkMode_ItemsView", nullptr);
        SetWindowSubclass(c, ListSubclass, 1, 0);
    } else if (!_wcsicmp(cls, WC_COMBOBOXW) || !_wcsicmp(cls, L"Edit")) {
        SetWindowTheme(c, L"DarkMode_CFD", nullptr);
    } else if (!_wcsicmp(cls, L"Button")) {
        LONG style = GetWindowLongW(c, GWL_STYLE) & BS_TYPEMASK;
        bool check = style == BS_AUTOCHECKBOX || style == BS_CHECKBOX || style == BS_AUTORADIOBUTTON || style == BS_RADIOBUTTON;
        // Themed check boxes ignore text colours; unthemed ones honour WM_CTLCOLORSTATIC.
        if (check) SetWindowTheme(c, L"", L"");
        else SetWindowTheme(c, L"DarkMode_Explorer", nullptr);
    }
}

LRESULT CtlColor(UINT msg, WPARAM wp, LPARAM) {
    HDC dc = (HDC)wp;
    switch (msg) {
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORDLG:
        SetTextColor(dc, kText);
        SetBkColor(dc, kBg);
        return (LRESULT)BgBrush();
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        SetTextColor(dc, kText);
        SetBkColor(dc, kPanel);
        return (LRESULT)PanelBrush();
    }
    return 0;
}

}  // namespace flux::win::dark
