// "資源監視" window: one machine's resources (remote via MSG_STATS / MSG_STATS_DETAIL, or this PC).
#pragma once
#include "../core/sysstats.h"
#include <functional>
#include <string>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace flux::resview {

void Register(HINSTANCE inst);
// onClosed runs on the UI thread when the user closes the window.
HWND Open(HWND owner, const std::wstring& machine, std::function<void()> onClosed, bool show = true);
// Thread-safe: copies the data and posts it to the window.
void PostSummary(HWND w, const SysSummary& s);
void PostDetail(HWND w, const SysDetail& d);
void SetNote(HWND w, const std::wstring& note);  // e.g. "連線中…" / "對方需要更新到 v0.6"

// One-line summary for the launcher list.
std::wstring Short(const SysSummary& s);
std::wstring Bytes(uint64_t b);
std::wstring Rate(uint64_t bytesPerSec);

}  // namespace flux::resview
