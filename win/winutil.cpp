#include "winutil.h"
#include "../core/platform.h"
#include <cstdio>
#include <fstream>
#include <knownfolders.h>
#include <algorithm>
#include <dbghelp.h>
#include <shlobj.h>
#include <sddl.h>
#include <timeapi.h>
#include <filesystem>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

namespace flux::win {

std::wstring Wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string Utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::string Utf8(const wchar_t* w) { return w ? Utf8(std::wstring(w)) : std::string(); }

static std::wstring KnownFolder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::wstring out;
    if (SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_CREATE, nullptr, &p))) out = p;
    CoTaskMemFree(p);
    return out;
}

std::wstring AppDataDir() {
    std::wstring base = KnownFolder(FOLDERID_RoamingAppData);
    std::wstring d = base + L"\\RRC";
    // Renamed from Flux: carry identity, pairings and settings over once.
    if (GetFileAttributesW(d.c_str()) == INVALID_FILE_ATTRIBUTES) {
        CreateDirectoryW(d.c_str(), nullptr);
        for (const wchar_t* f : {L"host.ini", L"client.ini", L"hosts.ini", L"trusted-devices.ini"})
            CopyFileW((base + L"\\Flux\\" + f).c_str(), (d + L"\\" + f).c_str(), TRUE);
    }
    CreateDirectoryW(d.c_str(), nullptr);
    return d;
}

std::string ReadWebUrl() {
    std::wstring p = AppDataDir() + L"\\web-url.txt";
    HANDLE f = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};
    char b[512];
    DWORD n = 0;
    ReadFile(f, b, sizeof b - 1, &n, nullptr);
    CloseHandle(f);
    std::string s(b, n);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

void WriteWebUrl(const std::string& url) {
    std::wstring p = AppDataDir() + L"\\web-url.txt";
    HANDLE f = CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD n = 0;
    WriteFile(f, url.data(), (DWORD)url.size(), &n, nullptr);
    CloseHandle(f);
}

bool CopyTextToClipboard(const std::wstring& text) {
    if (!OpenClipboard(nullptr)) return false;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, bytes);
    bool ok = false;
    if (g) {
        memcpy(GlobalLock(g), text.c_str(), bytes);
        GlobalUnlock(g);
        ok = SetClipboardData(CF_UNICODETEXT, g) != nullptr;
        if (!ok) GlobalFree(g);
    }
    CloseClipboard();
    return ok;
}

std::wstring DownloadsDir() { return KnownFolder(FOLDERID_Downloads); }

std::wstring ExeDir() {
    wchar_t path[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring p(path, n);
    return p.substr(0, p.find_last_of(L"\\/"));
}

std::string ComputerName() {
    wchar_t name[256];
    DWORD n = 256;
    if (!GetComputerNameExW(ComputerNamePhysicalDnsHostname, name, &n)) return "PC";
    return Utf8(std::wstring(name, n));
}

Ini LoadIni(const std::wstring& path) {
    Ini ini;
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t eq = line.find('=');
        if (eq != std::string::npos && line[0] != '#') ini[line.substr(0, eq)] = line.substr(eq + 1);
    }
    return ini;
}

bool SaveIni(const std::wstring& path, const Ini& ini) {
    std::wstring tmp = path + L".tmp";
    {
        std::ofstream f(tmp, std::ios::trunc);
        if (!f) return false;
        for (auto& [k, v] : ini) f << k << "=" << v << "\n";
    }
    return MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}

static const wchar_t* kHostMutex = L"Local\\FluxHostRunning";
static const wchar_t* kHostQuit = L"Local\\FluxHostQuit";

static SECURITY_ATTRIBUTES* OpenSecurity() {
    // Everyone: full access; mandatory label low, so a non-elevated client can open what an elevated host made.
    static SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, FALSE};
    static bool init = false;
    if (!init) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)S:(ML;;NW;;;LW)", SDDL_REVISION_1, &sd, nullptr))
            sa.lpSecurityDescriptor = sd;
        init = true;
    }
    return &sa;
}

HANDLE CreateHostMutex(bool* alreadyRunning) {
    HANDLE h = CreateMutexW(OpenSecurity(), FALSE, kHostMutex);
    *alreadyRunning = h && GetLastError() == ERROR_ALREADY_EXISTS;
    return h;
}

HANDLE CreateHostQuitEvent() { return CreateEventW(OpenSecurity(), TRUE, FALSE, kHostQuit); }

bool HostRunning() {
    HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, kHostMutex);
    if (h) CloseHandle(h);
    return h != nullptr;
}

bool SignalHostQuit() {
    HANDLE h = OpenEventW(EVENT_MODIFY_STATE, FALSE, kHostQuit);
    if (!h) return false;
    SetEvent(h);
    CloseHandle(h);
    return true;
}

std::wstring SystemCommand(const std::wstring& cmd) {
    wchar_t dir[MAX_PATH];
    UINT n = GetSystemDirectoryW(dir, MAX_PATH);
    if (!n || n >= MAX_PATH) return cmd;
    size_t sp = cmd.find(L' ');
    std::wstring tool = cmd.substr(0, sp), args = sp == std::wstring::npos ? L"" : cmd.substr(sp);
    return L"\"" + std::wstring(dir) + L"\\" + tool + L"\"" + args;
}

bool StartHostBackground() {
    // Installed: the scheduled task runs the host elevated without a UAC prompt.
    STARTUPINFOW si{sizeof si};
    PROCESS_INFORMATION pi{};
    std::wstring cmd = SystemCommand(L"schtasks.exe /run /tn \"RRC Host\"");
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        if (code == 0) return true;
    }
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring exe = self;  // RRC.exe shares this PC when started with --background
    std::wstring line = L"\"" + exe + L"\" --background";
    if (!CreateProcessW(exe.c_str(), line.data(), nullptr, nullptr, FALSE, DETACHED_PROCESS, nullptr, ExeDir().c_str(), &si, &pi))
        return false;
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return true;
}

static bool Writable(const std::wstring& dir) {
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring probe = dir + L"\\.write-test";
    HANDLE h = CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

std::wstring LogDir() {
    static std::wstring dir;
    if (!dir.empty()) return dir;
    dir = ExeDir() + L"\\logs";
    if (!Writable(dir)) {  // e.g. installed under Program Files
        PWSTR p = nullptr;
        SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &p);
        std::wstring base = std::wstring(p ? p : L".") + L"\\RRC";
        CoTaskMemFree(p);
        CreateDirectoryW(base.c_str(), nullptr);
        dir = base + L"\\logs";
        CreateDirectoryW(dir.c_str(), nullptr);
    }
    return dir;
}

// Old logs/dumps: drop anything older than 7 days and keep at most 60 files.
static void CleanLogs(const std::wstring& dir) {
    struct F {
        std::wstring path;
        uint64_t time;
    };
    std::vector<F> files;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring n = fd.cFileName;
        if (n.size() < 4 || (n.substr(n.size() - 4) != L".log" && n.substr(n.size() - 4) != L".dmp")) continue;
        files.push_back({dir + L"\\" + n, ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime});
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    uint64_t cutoff = (((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime) - 7ull * 24 * 3600 * 10000000;
    std::sort(files.begin(), files.end(), [](const F& a, const F& b) { return a.time > b.time; });
    for (size_t i = 0; i < files.size(); i++)
        if (files[i].time < cutoff || i >= 60) DeleteFileW(files[i].path.c_str());
}

static std::wstring g_dumpPrefix;
static LONG WINAPI CrashHandler(EXCEPTION_POINTERS* ep) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t name[MAX_PATH];
    swprintf(name, MAX_PATH, L"%s-crash-%04d%02d%02d-%02d%02d%02d.dmp", g_dumpPrefix.c_str(), st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond);
    HANDLE f = CreateFileW(name, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f != INVALID_HANDLE_VALUE) {
        MINIDUMP_EXCEPTION_INFORMATION mei{GetCurrentThreadId(), ep, FALSE};
        MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), f, MiniDumpWithThreadInfo, &mei, nullptr, nullptr);
        CloseHandle(f);
    }
    Logf(LogLevel::Error, "CRASH 0x%08lx at %p, dump written to %s", ep->ExceptionRecord->ExceptionCode,
         ep->ExceptionRecord->ExceptionAddress, Utf8(name).c_str());
    FlushLogs();
    return EXCEPTION_CONTINUE_SEARCH;
}

static std::mutex g_logQMu, g_logWriteMu;
static std::condition_variable g_logQCv;
static std::deque<std::string> g_logQ;
static FILE** g_logFile = nullptr;
static bool* g_logConsole = nullptr;

static void WriteLines(const std::deque<std::string>& lines, FILE* file, bool console) {
    std::lock_guard<std::mutex> lk(g_logWriteMu);
    for (auto& l : lines) {
        if (console) fputs(l.c_str(), stdout);
        if (file) fputs(l.c_str(), file);
    }
    if (console) fflush(stdout);
    if (file) fflush(file);
}

static std::wstring g_inboxOverride;
void SetInboxOverride(const std::wstring& dir) { g_inboxOverride = dir; }

std::wstring InboxDir() {
    if (!g_inboxOverride.empty()) return g_inboxOverride;
    std::string v = LoadIni(AppDataDir() + L"\\host.ini")["inbox"];
    std::wstring d = Wide(v);
    if (d.empty() || !(GetFileAttributesW(d.c_str()) & FILE_ATTRIBUTE_DIRECTORY) ||
        GetFileAttributesW(d.c_str()) == INVALID_FILE_ATTRIBUTES)
        return DownloadsDir();
    return d;
}

void SetInboxDir(const std::wstring& dir) {
    std::wstring path = AppDataDir() + L"\\host.ini";
    Ini ini = LoadIni(path);
    ini["inbox"] = Utf8(dir);
    SaveIni(path, ini);
}

static void DeleteMatching(const std::wstring& dir, const wchar_t* pattern, const std::wstring& keep = L"", int olderThanHours = 0) {
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((dir + L"\\" + pattern).c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring p = dir + L"\\" + fd.cFileName;
        if (!keep.empty() && _wcsicmp(p.c_str(), keep.c_str()) == 0) continue;
        if (olderThanHours) {
            FILETIME now;
            GetSystemTimeAsFileTime(&now);
            uint64_t age = (((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime) -
                           (((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime);
            if (age < (uint64_t)olderThanHours * 3600 * 10000000ull) continue;
        }
        DeleteFileW(p.c_str());  // in use (an old window still open): stays until next time
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}

static std::wstring g_currentLog;

void CleanupOldVersions(bool afterUpdate) {
    std::wstring exe = ExeDir();
    // Backups and downloads left by remote updates, and the executables of the Flux era.
    DeleteMatching(exe, L"RRC.exe.old*");
    DeleteMatching(exe, L"RRC.update.exe*");
    for (const wchar_t* f : {L"Flux.exe", L"flux-host.exe", L"flux-client.exe"}) DeleteFileW((exe + L"\\" + f).c_str());
    // Settings were copied to %APPDATA%\RRC on first start; the old Flux folders are just leftovers now.
    std::error_code ec;
    std::wstring roaming = KnownFolder(FOLDERID_RoamingAppData), local = KnownFolder(FOLDERID_LocalAppData);
    if (GetFileAttributesW((roaming + L"\\RRC\\client.ini").c_str()) != INVALID_FILE_ATTRIBUTES ||
        GetFileAttributesW((roaming + L"\\RRC\\host.ini").c_str()) != INVALID_FILE_ATTRIBUTES)
        std::filesystem::remove_all(roaming + L"\\Flux", ec);
    std::filesystem::remove_all(local + L"\\Flux", ec);
    std::filesystem::remove_all(local + L"\\Programs\\Flux", ec);
    DeleteFileW((KnownFolder(FOLDERID_Desktop) + L"\\Flux 遠端.lnk").c_str());
    DeleteFileW((KnownFolder(FOLDERID_Programs) + L"\\Flux 遠端.lnk").c_str());
    if (afterUpdate) {
        // Old versions' logs go; the last day's stay so a problem right before the update can still be diagnosed.
        std::wstring logs = LogDir();
        DeleteMatching(logs, L"*.log", g_currentLog, 24);
        DeleteMatching(logs, L"*.dmp", L"", 24);
        DeleteMatching(logs, L"*.txt", L"", 24);
    }
}

bool ExeInfo(const std::wstring& path, std::wstring* product, std::string* version) {
    DWORD dummy = 0, size = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!size) return false;
    std::vector<uint8_t> buf(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, buf.data())) return false;
    wchar_t* v = nullptr;
    UINT len = 0;
    if (product && VerQueryValueW(buf.data(), L"\\StringFileInfo\\040404b0\\ProductName", (void**)&v, &len) && v) *product = v;
    if (version && VerQueryValueW(buf.data(), L"\\StringFileInfo\\040404b0\\ProductVersion", (void**)&v, &len) && v)
        *version = Utf8(v);
    return true;
}

bool VersionNewer(const std::string& a, const std::string& b) {
    int x[3] = {}, y[3] = {};
    sscanf(a.c_str(), "%d.%d.%d", &x[0], &x[1], &x[2]);
    sscanf(b.c_str(), "%d.%d.%d", &y[0], &y[1], &y[2]);
    for (int i = 0; i < 3; i++)
        if (x[i] != y[i]) return x[i] > y[i];
    return false;
}

HWND FindMainWindow() {
    HWND found = nullptr;
    EnumWindows(
        [](HWND w, LPARAM p) -> BOOL {
            wchar_t cls[32], title[64];
            if (!GetClassNameW(w, cls, 32) || wcscmp(cls, L"FluxLauncher")) return TRUE;
            GetWindowTextW(w, title, 64);
            if (wcsncmp(title, L"Ruo Remote Control", 18)) return TRUE;
            *(HWND*)p = w;
            return FALSE;
        },
        (LPARAM)&found);
    return found;
}

void RealtimeTiming() {
    PROCESS_POWER_THROTTLING_STATE st{};
    st.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    st.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
    st.StateMask = 0;  // controlled, and off: never throttle, always honor the timer resolution we ask for
    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &st, sizeof st);
    timeBeginPeriod(1);
}

void InitLogging(const char* tag, bool console) {
    SetConsoleOutputCP(CP_UTF8);
    static FILE* file = nullptr;
    std::wstring dir = LogDir();
    CleanLogs(dir);
    SYSTEMTIME now;
    GetLocalTime(&now);
    wchar_t fname[128];
    swprintf(fname, 128, L"\\%s-%04d%02d%02d-%02d%02d%02d.log", Wide(tag).c_str(), now.wYear, now.wMonth, now.wDay, now.wHour,
             now.wMinute, now.wSecond);
    file = _wfopen((dir + fname).c_str(), L"a");
    g_currentLog = dir + fname;
    g_dumpPrefix = dir + L"\\" + Wide(tag);
    SetUnhandledExceptionFilter(CrashHandler);
    static std::string t = tag;
    static bool toConsole = console;
    // Lines are written by a background thread: the capture, encode, network and render threads all log, and a
    // synchronous flush (antivirus scanning the file, a busy disk) used to freeze the stream for tens of ms.
    g_logFile = &file;
    g_logConsole = &toConsole;
    std::thread([] {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        for (;;) {
            std::deque<std::string> batch;
            {
                std::unique_lock<std::mutex> lk(g_logQMu);
                g_logQCv.wait(lk, [] { return !g_logQ.empty(); });
                batch.swap(g_logQ);
            }
            WriteLines(batch, file, toConsole);
        }
    }).detach();
    SetLogSink([](LogLevel lvl, const char* msg) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        const char* lv = lvl == LogLevel::Warn ? "W" : lvl == LogLevel::Error ? "E" : lvl == LogLevel::Debug ? "D" : "I";
        char line[2300];
        snprintf(line, sizeof line, "%02d:%02d:%02d.%03d %s [%s] %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, lv,
                 t.c_str(), msg);
        {
            std::lock_guard<std::mutex> lk(g_logQMu);
            if (g_logQ.size() < 10000) g_logQ.emplace_back(line);
        }
        g_logQCv.notify_one();
    });
}

void FlushLogs() {
    std::deque<std::string> batch;
    {
        std::lock_guard<std::mutex> lk(g_logQMu);
        batch.swap(g_logQ);
    }
    if (g_logFile) WriteLines(batch, *g_logFile, g_logConsole && *g_logConsole);
}

static std::mutex g_auditMu;
void AppendAudit(const std::string& line) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char ts[32];
    snprintf(ts, sizeof ts, "%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::lock_guard<std::mutex> lk(g_auditMu);
    if (FILE* f = _wfopen((AppDataDir() + L"\\connections.log").c_str(), L"a")) {
        std::string text = line;  // names come from the other side: one record stays one line
        for (char& c : text)
            if ((unsigned char)c < 0x20 || c == 0x7f) c = ' ';
        fprintf(f, "%s  %s\n", ts, text.c_str());
        fclose(f);
    }
}

}  // namespace flux::win
