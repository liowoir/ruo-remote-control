#include "securedesk.h"
#include "capture.h"
#include <sddl.h>
#include <algorithm>
#include <cstring>

namespace flux {

// ==================================================================== host process side

bool SecureFrameSource::Open(const RECT& r) {
    int w = r.right - r.left, h = r.bottom - r.top;
    if (w <= 0 || h <= 0 || (size_t)w * h * 4 > kSecureFrameMax) {
        FWARN("secure desktop: display %dx%d is too large to mirror", w, h);
        return false;
    }
    if (!map_) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr);
        SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};
        uint64_t size = kSecureFramePixelOffset + kSecureFrameMax;
        map_ = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, (DWORD)(size >> 32), (DWORD)size, kSecureFrameName);
        if (sd) LocalFree(sd);
        if (!map_) {
            FWARN("secure desktop: CreateFileMapping failed (%lu)", GetLastError());
            return false;
        }
        view_ = (uint8_t*)MapViewOfFile(map_, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (!view_) {
            FWARN("secure desktop: MapViewOfFile failed (%lu)", GetLastError());
            Close();
            return false;
        }
    }
    auto* hd = (SecureFrameHeader*)view_;
    hd->left = r.left;
    hd->top = r.top;
    hd->right = r.right;
    hd->bottom = r.bottom;
    lastSeq_ = hd->seq;
    w_ = w;
    h_ = h;
    return true;
}

void SecureFrameSource::Close() {
    if (view_) UnmapViewOfFile(view_);
    view_ = nullptr;
    if (map_) CloseHandle(map_);
    map_ = nullptr;
}

int SecureFrameSource::Acquire(DesktopCapture& cap, int timeoutMs, POINT* cursor, bool* visible) {
    if (!view_) return -1;
    auto* hd = (SecureFrameHeader*)view_;
    uint64_t t0 = NowMs();
    for (;;) {
        LONG s1 = hd->seq;
        if (!(s1 & 1) && s1 != lastSeq_ && hd->width == w_ && hd->height == h_ && hd->pitch >= w_ * 4) {
            size_t bytes = (size_t)hd->pitch * h_;
            tmp_.resize(bytes);
            memcpy(tmp_.data(), view_ + kSecureFramePixelOffset, bytes);
            POINT c{hd->cursorX, hd->cursorY};
            bool vis = hd->cursorVisible != 0;
            if (hd->seq == s1) {  // the helper did not start another frame while we copied
                lastSeq_ = s1;
                cap.PutPixels(tmp_.data(), hd->pitch);
                if (cursor) *cursor = c;
                if (visible) *visible = vis;
                return 1;
            }
        }
        if (NowMs() - t0 >= (uint64_t)timeoutMs) return 0;
        Sleep(2);
    }
}

// ==================================================================== helper side (SYSTEM)

namespace {

// Name of the desktop that currently receives input ("" if it cannot be opened).
std::wstring InputDesktopName() {
    std::wstring out;
    if (HDESK d = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS)) {
        wchar_t name[64]{};
        DWORD need = 0;
        if (GetUserObjectInformationW(d, UOI_NAME, name, sizeof name, &need)) out = name;
        CloseDesktop(d);
    }
    return out;
}

}  // namespace

void RunSecureFrameCapture() {
    using SetCtx = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
    if (auto fn = (SetCtx)GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetProcessDpiAwarenessContext"))
        fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);  // physical pixels, like the host's DXGI rectangle
    HANDLE map = nullptr;
    uint8_t* view = nullptr;
    HDESK cur = nullptr;
    std::wstring curName;
    HDC mem = nullptr;
    HBITMAP dib = nullptr, oldBmp = nullptr;
    void* bits = nullptr;
    int dibW = 0, dibH = 0;
    bool logged = false;
    uint64_t lastWarnUs = 0;
    auto dropGdi = [&] {
        if (mem && oldBmp) SelectObject(mem, oldBmp);
        if (dib) DeleteObject(dib);
        if (mem) DeleteDC(mem);
        dib = nullptr;
        mem = nullptr;
        oldBmp = nullptr;
        bits = nullptr;
        dibW = dibH = 0;
    };
    for (;;) {
        std::wstring name = InputDesktopName();
        if (name.empty() || !_wcsicmp(name.c_str(), L"Default")) {
            if (logged) {
                FLOG("secure desktop capture: back on the normal desktop");
                logged = false;
            }
            dropGdi();
            if (view) { UnmapViewOfFile(view); view = nullptr; }
            if (map) { CloseHandle(map); map = nullptr; }
            Sleep(150);
            continue;
        }
        uint64_t t0 = NowUs();
        if (!view) {
            map = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, kSecureFrameName);
            if (map) view = (uint8_t*)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
            if (!view) {  // the host has not asked for pictures (nobody connected, or an old host)
                if (map) { CloseHandle(map); map = nullptr; }
                Sleep(200);
                continue;
            }
        }
        auto* hd = (SecureFrameHeader*)view;
        RECT r{hd->left, hd->top, hd->right, hd->bottom};
        int w = r.right - r.left, h = r.bottom - r.top;
        if (w <= 0 || h <= 0 || (size_t)w * h * 4 > kSecureFrameMax) {
            Sleep(100);
            continue;
        }
        if (name != curName || !cur) {  // follow the input desktop (Winlogon, the UAC desktop, ...)
            HDESK d = OpenInputDesktop(0, FALSE, GENERIC_ALL);
            if (d && SetThreadDesktop(d)) {
                if (cur) CloseDesktop(cur);
                cur = d;
                curName = name;
                dropGdi();
            } else {
                if (d) CloseDesktop(d);
                if (NowUs() - lastWarnUs > 5000000) {
                    lastWarnUs = NowUs();
                    FWARN("secure desktop capture: cannot attach to desktop '%ls' (%lu)", name.c_str(), GetLastError());
                }
                Sleep(200);
                continue;
            }
        }
        HDC screen = GetDC(nullptr);
        if (!screen) {
            Sleep(100);
            continue;
        }
        if (!mem || dibW != w || dibH != h) {
            dropGdi();
            BITMAPINFO bi{};
            bi.bmiHeader.biSize = sizeof bi.bmiHeader;
            bi.bmiHeader.biWidth = w;
            bi.bmiHeader.biHeight = -h;  // top-down
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            mem = CreateCompatibleDC(screen);
            dib = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
            if (mem && dib) {
                oldBmp = (HBITMAP)SelectObject(mem, dib);
                dibW = w;
                dibH = h;
            } else {
                dropGdi();
                ReleaseDC(nullptr, screen);
                Sleep(200);
                continue;
            }
        }
        bool ok = BitBlt(mem, 0, 0, w, h, screen, r.left, r.top, SRCCOPY | CAPTUREBLT) != 0;
        CURSORINFO ci{sizeof ci};
        POINT pt{};
        bool showing = GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING);
        if (showing) pt = ci.ptScreenPos;
        else GetCursorPos(&pt);
        ReleaseDC(nullptr, screen);
        if (ok) {
            InterlockedIncrement(&hd->seq);  // odd: writing
            auto* dst = (uint32_t*)(view + kSecureFramePixelOffset);
            auto* src = (const uint32_t*)bits;
            size_t n = (size_t)w * h;
            for (size_t i = 0; i < n; i++) dst[i] = src[i] | 0xff000000u;  // BitBlt leaves alpha 0
            hd->width = w;
            hd->height = h;
            hd->pitch = w * 4;
            hd->cursorX = std::clamp<LONG>(pt.x - r.left, 0, w - 1);
            hd->cursorY = std::clamp<LONG>(pt.y - r.top, 0, h - 1);
            hd->cursorVisible = 1;  // the host's client draws the pointer; always shown so it stays an absolute mouse
            hd->helperTick = (LONG)GetTickCount();
            InterlockedIncrement(&hd->seq);  // even: done
            if (!logged) {
                logged = true;
                FLOG("secure desktop capture: '%ls' %dx%d -> shared frame", name.c_str(), w, h);
            }
        } else if (NowUs() - lastWarnUs > 5000000) {
            lastWarnUs = NowUs();
            FWARN("secure desktop capture: BitBlt failed (%lu) on '%ls'", GetLastError(), name.c_str());
        }
        uint64_t spent = NowUs() - t0;
        if (spent < 50000) Sleep((DWORD)((50000 - spent) / 1000));  // ~20 fps is plenty for a dialog
    }
}

}  // namespace flux
