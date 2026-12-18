// Flux.exe: one executable with three roles (launcher/client, background host, installer).
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <string>

extern const char* kFluxVersion;

int ClientMain(HINSTANCE inst);              // client_app.cpp: launcher + remote sessions
#include <map>
#include <string>
// phone_ctl.cpp: the launcher's 手機 tab (control an adb-connected phone with scrcpy + a keyboard-driven virtual pad)
HWND PhoneCreatePage(HWND parent, HINSTANCE inst, int top, std::map<std::string, std::string>* ini, const std::wstring& iniPath);
void PhoneRefresh();
void PhoneShutdown();
int HostMain(int argc, wchar_t** argv);      // host/main.cpp: share this PC
bool IsInstalled();                          // installer.cpp
bool AutostartEnabled();                     // installer.cpp: HKCU Run entry "RRC" (starts in the tray at logon)
void SetAutostart(bool on);
bool InstallElevated();                      // asks for admin, runs "Flux.exe --install", waits
int InstallMain(bool uninstall);             // the elevated part
int SysmonTestMain();
int ProbeInputMain(const std::wstring& where);  // probe.cpp: --probe-input <ip>
int ResmonShotMain(const std::wstring& outPath);  // probe.cpp: --resmon-shot <file.bmp>                       // probe.cpp: --sysmon-test
int ProbeMain(const std::wstring& where, int seconds);  // probe.cpp: --probe <ip> [seconds]
