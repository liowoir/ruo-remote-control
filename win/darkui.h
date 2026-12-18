// Dark theme for plain Win32 windows: dark title bar, dark-themed common controls, dark colour messages.
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace flux::win::dark {

constexpr COLORREF kBg = RGB(30, 31, 36);       // window background
constexpr COLORREF kPanel = RGB(43, 45, 52);    // edit boxes, list
constexpr COLORREF kText = RGB(230, 232, 236);
constexpr COLORREF kDim = RGB(150, 156, 168);
constexpr COLORREF kAccent = RGB(79, 195, 247);

void InitApp();                                 // dark popup menus / scrollbars for the whole process
void TitleBar(HWND top);                        // immersive dark title bar
void Control(HWND c);                           // pick the dark visual style for this control's class
HBRUSH BgBrush();
// Call from WM_CTLCOLOR*; returns the brush to use (0 if not handled).
LRESULT CtlColor(UINT msg, WPARAM wp, LPARAM lp);

}  // namespace flux::win::dark
