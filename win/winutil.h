// Small Windows helpers shared by the host and the Windows client.
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <map>
#include <string>
#include <vector>

namespace flux::win {

std::wstring Wide(const std::string& s);
std::string Utf8(const std::wstring& s);
std::string Utf8(const wchar_t* s);

// %APPDATA%\Flux\<sub>, created on demand.
std::wstring AppDataDir();
std::wstring ExeDir();
// "tool.exe args" -> "\"C:\\Windows\\System32\\tool.exe\" args". An elevated process must never look a tool up by its
// bare name: the search starts in our own folder, which the normal user can write to.
std::wstring SystemCommand(const std::wstring& cmd);
std::string ComputerName();
std::wstring DownloadsDir();
// Where this PC saves files other devices send it ("inbox" in host.ini; default: the Downloads folder).
std::wstring InboxDir();
void SetInboxDir(const std::wstring& dir);
void SetInboxOverride(const std::wstring& dir);  // this process only (e.g. --get-logs <folder>)
// Removes what older versions left behind (update backups, Flux-era files and folders); settings are kept.
// afterUpdate also clears old logs, so a freshly updated install starts clean.
void CleanupOldVersions(bool afterUpdate);

// Flat "key=value" utf-8 file.
using Ini = std::map<std::string, std::string>;
// The https address of this PC's web page (written by the host once `tailscale serve` publishes it).
std::string ReadWebUrl();
void WriteWebUrl(const std::string& url);
bool CopyTextToClipboard(const std::wstring& text);
Ini LoadIni(const std::wstring& path);
bool SaveIni(const std::wstring& path, const Ini& ini);

// 1 ms timers that Windows 11 doesn't take away when the process has no visible window (background host,
// minimized client), and no EcoQoS / efficiency-core demotion. Without this, waits round up to 15.6 ms.
void RealtimeTiming();

// Console + log file sink for flux::Logf. Files go to <exe folder>\logs\<tag>-<date>-<time>.log
// (fallback %LOCALAPPDATA%\Flux\logs when that is read-only); files older than 7 days are removed;
// a crash writes a minidump next to the logs.
void InitLogging(const char* tag, bool console);
std::wstring LogDir();
void FlushLogs();  // write out queued lines now (before exiting, or in the crash handler)

// A separate, append-only record of every remote-control connection this PC was part of, on either end (as the
// one controlling, or the one being controlled) -- kept apart from logs\ so it's never pruned by CleanupOldVersions
// or the log-rotation cleanup, and survives across updates/reinstalls. One line per event, UTF-8, newest at the end.
// %APPDATA%\RRC\connections.log
void AppendAudit(const std::string& line);

// Host process presence + stop signal. The host may run elevated (auto-start task) while the client
// does not, so these named objects get a DACL/label that lets normal processes use them.
HANDLE CreateHostMutex(bool* alreadyRunning);
HANDLE CreateHostQuitEvent();
bool HostRunning();
// The RRC main window (class FluxLauncher, title "Ruo Remote Control (RRC) vX.Y.Z"), not --update/--send helpers.
HWND FindMainWindow();
// ProductName / ProductVersion of an executable ("RRC", "0.6.6"); false if it has no version resource.
bool ExeInfo(const std::wstring& path, std::wstring* product, std::string* version);
bool VersionNewer(const std::string& a, const std::string& b);  // a > b, "x.y.z"
bool SignalHostQuit();
// Starts the background host: via the auto-start task if installed (elevated, no UAC prompt), else directly.
bool StartHostBackground();

}  // namespace flux::win
