// Per-user install: %LOCALAPPDATA%\Programs\Flux\Flux.exe (writable, so logs\ can live next to the exe),
// "RRC Host" logon task (elevated, no window), private-network firewall rule, desktop + Start menu shortcuts.
#include "app.h"
#include "../core/platform.h"
#include "../host/secureinput.h"
#include "../win/winutil.h"
#include <filesystem>
#include <shlobj.h>
#include <shellapi.h>
#include <string>
#include <wrl/client.h>

using Microsoft::WRL::ComPtr;
using namespace flux;

static std::wstring SelfPath() {
    wchar_t p[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, p, MAX_PATH);
    return std::wstring(p, n);
}

static std::wstring Folder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::wstring out;
    if (SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_CREATE, nullptr, &p))) out = p;
    CoTaskMemFree(p);
    return out;
}

static std::wstring InstallDir() { return Folder(FOLDERID_LocalAppData) + L"\\Programs\\RRC"; }
std::wstring InstallFolder() { return InstallDir(); }

// Runs a console tool hidden; returns its exit code.
static DWORD Run(const std::wstring& cmd) {
    STARTUPINFOW si{sizeof si};
    PROCESS_INFORMATION pi{};
    std::wstring line = win::SystemCommand(cmd);
    if (!CreateProcessW(nullptr, line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return (DWORD)-1;
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}

static const wchar_t* kRunKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";

bool AutostartEnabled() {
    wchar_t v[MAX_PATH * 2];
    DWORD n = sizeof v;
    return RegGetValueW(HKEY_CURRENT_USER, kRunKey, L"RRC", RRF_RT_REG_SZ, nullptr, v, &n) == ERROR_SUCCESS;
}

void SetAutostart(bool on) {
    HKEY k;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_SET_VALUE, &k)) return;
    if (on) {
        std::wstring exe = InstallDir() + L"\\" + std::wstring(kExeName);
        if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) exe = SelfPath();
        std::wstring cmd = L"\"" + exe + L"\" --tray";
        RegSetValueExW(k, L"RRC", 0, REG_SZ, (const BYTE*)cmd.c_str(), (DWORD)((cmd.size() + 1) * sizeof(wchar_t)));
    } else {
        RegDeleteValueW(k, L"RRC");
    }
    RegCloseKey(k);
}

bool IsInstalled() {
    return GetFileAttributesW((InstallDir() + L"\\" + std::wstring(kExeName)).c_str()) != INVALID_FILE_ATTRIBUTES &&
           Run(L"schtasks.exe /query /tn \"RRC Host\"") == 0;
}

bool InstallElevated() {
    std::wstring self = SelfPath();
    SHELLEXECUTEINFOW ei{sizeof ei};
    ei.fMask = SEE_MASK_NOCLOSEPROCESS;
    ei.lpVerb = L"runas";
    ei.lpFile = self.c_str();
    ei.lpParameters = L"--install";
    ei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&ei) || !ei.hProcess) return false;  // user declined UAC
    WaitForSingleObject(ei.hProcess, 60000);
    DWORD code = 1;
    GetExitCodeProcess(ei.hProcess, &code);
    CloseHandle(ei.hProcess);
    return code == 0;
}

static bool Shortcut(const std::wstring& lnk, const std::wstring& target) {
    ComPtr<IShellLinkW> sl;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&sl)))) return false;
    sl->SetPath(target.c_str());
    sl->SetWorkingDirectory(target.substr(0, target.find_last_of(L'\\')).c_str());
    sl->SetIconLocation(target.c_str(), 0);
    sl->SetDescription(L"Ruo Remote Control");
    ComPtr<IPersistFile> pf;
    sl.As(&pf);
    return pf && SUCCEEDED(pf->Save(lnk.c_str(), TRUE));
}

static void StopEverything() {
    win::SignalHostQuit();
    Run(L"schtasks.exe /end /tn \"RRC Host\"");
    Run(L"schtasks.exe /end /tn \"Flux Host\"");
    for (int i = 0; i < 30 && win::HostRunning(); i++) Sleep(100);
    // Leftovers of the earlier .bat-based install.
    Run(L"taskkill.exe /f /im flux-host.exe");
    Run(L"taskkill.exe /f /im flux-client.exe");
}

static void RemoveOldBatInstall() {
    std::error_code ec;
    // v0.4 "Flux" install (same app, old name)
    Run(L"schtasks.exe /delete /f /tn \"Flux Host\"");
    Run(L"netsh.exe advfirewall firewall delete rule name=\"Flux\"");
    DeleteFileW((Folder(FOLDERID_Desktop) + L"\\Flux 遠端.lnk").c_str());
    DeleteFileW((Folder(FOLDERID_Programs) + L"\\Flux 遠端.lnk").c_str());
    std::filesystem::remove_all(Folder(FOLDERID_LocalAppData) + L"\\Programs\\Flux", ec);
    std::filesystem::remove_all(Folder(FOLDERID_ProgramFiles) + L"\\Flux", ec);
    Run(L"netsh.exe advfirewall firewall delete rule name=\"Flux Host\"");
    Run(L"netsh.exe advfirewall firewall delete rule name=\"Flux Client\"");
}

int InstallMain(bool uninstall) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    win::InitLogging(uninstall ? "uninstall" : "install", false);
    std::wstring dir = InstallDir(), exe = dir + L"\\" + std::wstring(kExeName), self = SelfPath();
    std::wstring lnkName = kOwsBuild ? L"\\RRC 執行端.lnk" : L"\\Ruo Remote Control.lnk";
    StopEverything();
    if (uninstall) {
        flux::UninstallSecureInputService();
        Run(L"schtasks.exe /delete /f /tn \"RRC Host\"");
        Run(L"netsh.exe advfirewall firewall delete rule name=\"RRC\"");
        DeleteFileW((Folder(FOLDERID_Desktop) + lnkName).c_str());
        DeleteFileW((Folder(FOLDERID_Programs) + lnkName).c_str());
        SetAutostart(false);
        RemoveOldBatInstall();
        if (_wcsicmp(self.c_str(), exe.c_str()) == 0) MoveFileExW(exe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        else DeleteFileW(exe.c_str());
        FLOG("uninstalled");
        return 0;
    }
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (_wcsicmp(self.c_str(), exe.c_str()) != 0 && !CopyFileW(self.c_str(), exe.c_str(), FALSE)) {
        FWARN("cannot copy RRC.exe to %s (error %lu)", win::Utf8(exe).c_str(), GetLastError());
        return 1;
    }
    RemoveOldBatInstall();
    Run(L"netsh.exe advfirewall firewall delete rule name=\"RRC\"");
    DWORD fw = Run(L"netsh.exe advfirewall firewall add rule name=\"RRC\" dir=in action=allow enable=yes profile=private,domain program=\"" +
                   exe + L"\"");
    wchar_t user[256], domain[256];
    DWORD un = 256, dn = 256;
    GetEnvironmentVariableW(L"USERNAME", user, un);
    GetEnvironmentVariableW(L"USERDOMAIN", domain, dn);
    DWORD task = Run(L"schtasks.exe /create /f /tn \"RRC Host\" /sc onlogon /rl highest /it /ru \"" + std::wstring(domain) + L"\\" +
                     user + L"\" /tr \"\\\"" + exe + L"\\\" --background\"");
    bool l1 = Shortcut(Folder(FOLDERID_Desktop) + lnkName, exe);
    bool l2 = Shortcut(Folder(FOLDERID_Programs) + lnkName, exe);
    Run(L"schtasks.exe /run /tn \"RRC Host\"");
    if (!kOwsBuild) SetAutostart(true);  // the main window lives in the tray from logon (can be turned off in 設定)
    else SetAutostart(false);            // a one-way PC has no tray window: the logon task alone shares it
    FLOG("installed to %s: firewall %s, logon task %s, shortcuts %s/%s", win::Utf8(dir).c_str(), fw == 0 ? "ok" : "FAILED",
         task == 0 ? "ok" : "FAILED", l1 ? "ok" : "FAILED", l2 ? "ok" : "FAILED");
    return task == 0 ? 0 : 1;
}
