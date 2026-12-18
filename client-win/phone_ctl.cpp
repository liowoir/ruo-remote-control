// RRC.exe --phone: control an Android phone that is connected to this PC over adb (USB or wireless debugging).
// The picture / touch / sound come from scrcpy (tools\scrcpy); this window starts it with the PC's gamepads forwarded to
// the phone as a real HID gamepad (--gamepad=uhid), and adds a keyboard -> virtual Xbox 360 pad mapper (ViGEmBus):
// while the scrcpy window has the focus, the mapped keys drive a virtual pad that scrcpy then forwards to the phone,
// so the phone sees one more gamepad with sticks and buttons laid out on the keyboard (%APPDATA%\RRC\phone-keys.ini).
#include "../app/app.h"
#include "../core/platform.h"
#include "../win/darkui.h"
#include "../win/winutil.h"
#include <windows.h>
#include <shellapi.h>
#include <ViGEm/Client.h>
#include <audiopolicy.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <mmdeviceapi.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

using flux::win::Utf8;
using flux::win::Wide;

// ------------------------------------------------------------ key map (phone-keys.ini)

enum Act {
    A_NONE, LS_UP, LS_DOWN, LS_LEFT, LS_RIGHT, RS_UP, RS_DOWN, RS_LEFT, RS_RIGHT, B_A, B_B, B_X, B_Y, B_LB, B_RB, B_LT, B_RT,
    B_BACK, B_START, B_L3, B_R3, D_UP, D_DOWN, D_LEFT, D_RIGHT, B_GUIDE
};

const std::map<std::string, Act> kActs = {
    {"LS_UP", LS_UP}, {"LS_DOWN", LS_DOWN}, {"LS_LEFT", LS_LEFT}, {"LS_RIGHT", LS_RIGHT},
    {"RS_UP", RS_UP}, {"RS_DOWN", RS_DOWN}, {"RS_LEFT", RS_LEFT}, {"RS_RIGHT", RS_RIGHT},
    {"A", B_A}, {"B", B_B}, {"X", B_X}, {"Y", B_Y}, {"LB", B_LB}, {"RB", B_RB}, {"LT", B_LT}, {"RT", B_RT},
    {"BACK", B_BACK}, {"START", B_START}, {"L3", B_L3}, {"R3", B_R3},
    {"DPAD_UP", D_UP}, {"DPAD_DOWN", D_DOWN}, {"DPAD_LEFT", D_LEFT}, {"DPAD_RIGHT", D_RIGHT}, {"GUIDE", B_GUIDE}};

// key name -> virtual-key codes (a name can cover both the left and right key)
std::vector<DWORD> KeyVks(const std::string& n) {
    if (n.size() == 1 && ((n[0] >= 'A' && n[0] <= 'Z') || (n[0] >= '0' && n[0] <= '9'))) return {(DWORD)n[0]};
    static const std::map<std::string, std::vector<DWORD>> names = {
        {"SPACE", {VK_SPACE}}, {"ENTER", {VK_RETURN}}, {"TAB", {VK_TAB}}, {"ESC", {VK_ESCAPE}}, {"BACKSPACE", {VK_BACK}},
        {"SHIFT", {VK_LSHIFT, VK_RSHIFT}}, {"LSHIFT", {VK_LSHIFT}}, {"RSHIFT", {VK_RSHIFT}},
        {"CTRL", {VK_LCONTROL, VK_RCONTROL}}, {"LCTRL", {VK_LCONTROL}}, {"RCTRL", {VK_RCONTROL}},
        {"ALT", {VK_LMENU, VK_RMENU}}, {"LALT", {VK_LMENU}}, {"RALT", {VK_RMENU}},
        {"UP", {VK_UP}}, {"DOWN", {VK_DOWN}}, {"LEFT", {VK_LEFT}}, {"RIGHT", {VK_RIGHT}},
        {"HOME", {VK_HOME}}, {"END", {VK_END}}, {"PGUP", {VK_PRIOR}}, {"PGDN", {VK_NEXT}}, {"INSERT", {VK_INSERT}}, {"DELETE", {VK_DELETE}},
        {"[", {VK_OEM_4}}, {"]", {VK_OEM_6}}, {";", {VK_OEM_1}}, {"'", {VK_OEM_7}}, {",", {VK_OEM_COMMA}}, {".", {VK_OEM_PERIOD}},
        {"/", {VK_OEM_2}}, {"`", {VK_OEM_3}}, {"-", {VK_OEM_MINUS}}, {"=", {VK_OEM_PLUS}}, {"\\", {VK_OEM_5}}};
    auto it = names.find(n);
    if (it != names.end()) return it->second;
    if (n.size() >= 2 && n[0] == 'F') {
        int f = atoi(n.c_str() + 1);
        if (f >= 1 && f <= 12) return {(DWORD)(VK_F1 + f - 1)};
    }
    if (n.size() > 3 && n.compare(0, 3, "NUM") == 0) {
        int d = atoi(n.c_str() + 3);
        if (d >= 0 && d <= 9) return {(DWORD)(VK_NUMPAD0 + d)};
    }
    return {};
}

const char* kDefaultKeys =
    "# 鍵盤 -> 虛擬手把（給 RRC 手機控制用）。格式：  按鍵 = 動作\n"
    "# 動作：LS_UP LS_DOWN LS_LEFT LS_RIGHT（左搖桿）  RS_UP RS_DOWN RS_LEFT RS_RIGHT（右搖桿）\n"
    "#       A B X Y LB RB LT RT BACK START L3 R3 GUIDE  DPAD_UP DPAD_DOWN DPAD_LEFT DPAD_RIGHT\n"
    "# 按鍵：A-Z 0-9 F1-F12 SPACE ENTER TAB ESC SHIFT CTRL ALT UP DOWN LEFT RIGHT NUM0-NUM9 HOME END PGUP PGDN INSERT DELETE 和符號 [ ] ; ' , . / - =\n"
    "# 一個動作可以綁多個按鍵；改完存檔，下次按「開始」生效。Pause 鍵可隨時暫停／恢復鍵盤對應。\n"
    "W = LS_UP\nS = LS_DOWN\nA = LS_LEFT\nD = LS_RIGHT\n"
    "UP = RS_UP\nDOWN = RS_DOWN\nLEFT = RS_LEFT\nRIGHT = RS_RIGHT\n"
    "SPACE = A\nF = B\nQ = X\nR = Y\n"
    "Z = LB\nC = RB\nSHIFT = LT\nE = RT\n"
    "TAB = BACK\nENTER = START\nV = L3\nB = R3\n"
    "1 = DPAD_UP\n2 = DPAD_DOWN\n3 = DPAD_LEFT\n4 = DPAD_RIGHT\n";

std::wstring KeysPath() { return flux::win::AppDataDir() + L"\\phone-keys.ini"; }

std::map<DWORD, Act> g_keys;  // vk -> action (hook thread reads, UI thread writes only while the hook is off)

int LoadKeys() {
    std::wstring path = KeysPath();
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        FILE* f = _wfopen(path.c_str(), L"wb");
        if (f) {
            fwrite(kDefaultKeys, 1, strlen(kDefaultKeys), f);
            fclose(f);
        }
    }
    g_keys.clear();
    FILE* f = _wfopen(path.c_str(), L"rb");
    if (!f) return 0;
    std::string text;
    char buf[1024];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) text.append(buf, n);
    fclose(f);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t e = text.find('\n', pos);
        std::string line = text.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
        pos = e == std::string::npos ? text.size() : e + 1;
        if (line.empty() || line[0] == '#') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        auto trim = [](std::string s) {
            while (!s.empty() && (s.back() == ' ' || s.back() == '\r' || s.back() == '\t')) s.pop_back();
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.erase(s.begin());
            for (auto& c : s) c = (char)toupper((unsigned char)c);
            return s;
        };
        std::string k = trim(line.substr(0, eq)), a = trim(line.substr(eq + 1));
        auto it = kActs.find(a);
        if (it == kActs.end()) continue;
        for (DWORD vk : KeyVks(k)) g_keys[vk] = it->second;
    }
    return (int)g_keys.size();
}

// ------------------------------------------------------------ virtual pad + keyboard hook

PVIGEM_CLIENT g_vigem = nullptr;
PVIGEM_TARGET g_pad = nullptr;
std::mutex g_mu;
std::set<DWORD> g_down;             // mapped keys currently held
std::atomic<DWORD> g_scrcpyPid{0};  // keys only count while this process's window is in front
std::atomic<bool> g_paused{false}, g_mapOn{false};
HHOOK g_hook = nullptr;
HWND g_wnd = nullptr;
constexpr UINT WM_PH_STATE = WM_APP + 1;

void Submit() {  // g_mu held
    if (!g_pad) return;
    XUSB_REPORT r{};
    int lx = 0, ly = 0, rx = 0, ry = 0;
    for (DWORD vk : g_down) {
        switch (g_keys[vk]) {
        case LS_UP: ly += 32767; break;
        case LS_DOWN: ly -= 32767; break;
        case LS_LEFT: lx -= 32767; break;
        case LS_RIGHT: lx += 32767; break;
        case RS_UP: ry += 32767; break;
        case RS_DOWN: ry -= 32767; break;
        case RS_LEFT: rx -= 32767; break;
        case RS_RIGHT: rx += 32767; break;
        case B_A: r.wButtons |= XUSB_GAMEPAD_A; break;
        case B_B: r.wButtons |= XUSB_GAMEPAD_B; break;
        case B_X: r.wButtons |= XUSB_GAMEPAD_X; break;
        case B_Y: r.wButtons |= XUSB_GAMEPAD_Y; break;
        case B_LB: r.wButtons |= XUSB_GAMEPAD_LEFT_SHOULDER; break;
        case B_RB: r.wButtons |= XUSB_GAMEPAD_RIGHT_SHOULDER; break;
        case B_LT: r.bLeftTrigger = 255; break;
        case B_RT: r.bRightTrigger = 255; break;
        case B_BACK: r.wButtons |= XUSB_GAMEPAD_BACK; break;
        case B_START: r.wButtons |= XUSB_GAMEPAD_START; break;
        case B_L3: r.wButtons |= XUSB_GAMEPAD_LEFT_THUMB; break;
        case B_R3: r.wButtons |= XUSB_GAMEPAD_RIGHT_THUMB; break;
        case B_GUIDE: r.wButtons |= XUSB_GAMEPAD_GUIDE; break;
        case D_UP: r.wButtons |= XUSB_GAMEPAD_DPAD_UP; break;
        case D_DOWN: r.wButtons |= XUSB_GAMEPAD_DPAD_DOWN; break;
        case D_LEFT: r.wButtons |= XUSB_GAMEPAD_DPAD_LEFT; break;
        case D_RIGHT: r.wButtons |= XUSB_GAMEPAD_DPAD_RIGHT; break;
        default: break;
        }
    }
    r.sThumbLX = (SHORT)std::clamp(lx, -32767, 32767);
    r.sThumbLY = (SHORT)std::clamp(ly, -32767, 32767);
    r.sThumbRX = (SHORT)std::clamp(rx, -32767, 32767);
    r.sThumbRY = (SHORT)std::clamp(ry, -32767, 32767);
    vigem_target_x360_update(g_vigem, g_pad, r);
}

void ReleaseAll() {
    std::lock_guard<std::mutex> lk(g_mu);
    if (g_down.empty()) return;
    g_down.clear();
    Submit();
}

bool ScrcpyInFront() {
    DWORD want = g_scrcpyPid;
    if (!want) return false;
    HWND fg = GetForegroundWindow();
    DWORD pid = 0;
    if (fg) GetWindowThreadProcessId(fg, &pid);
    return pid == want;
}

LRESULT CALLBACK KbHook(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && g_mapOn) {
        auto* k = (KBDLLHOOKSTRUCT*)lp;
        if (!(k->flags & LLKHF_INJECTED)) {
            bool down = wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN, up = wp == WM_KEYUP || wp == WM_SYSKEYUP;
            if (k->vkCode == VK_PAUSE && down && ScrcpyInFront()) {
                g_paused = !g_paused;
                if (g_paused) ReleaseAll();
                PostMessageW(g_wnd, WM_PH_STATE, 0, 0);
                return 1;
            }
            if (g_keys.count(k->vkCode) && (down || up)) {
                std::lock_guard<std::mutex> lk(g_mu);
                if (up && g_down.erase(k->vkCode)) {  // a held key's release is always ours, even after losing focus
                    Submit();
                    return 1;
                }
                if (down && !g_paused && ScrcpyInFront()) {
                    g_down.insert(k->vkCode);
                    Submit();
                    return 1;
                }
            }
        }
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

bool StartMapper(std::wstring* err) {
    if (LoadKeys() == 0) {
        *err = L"鍵位檔是空的或讀不到：" + KeysPath();
        return false;
    }
    g_vigem = vigem_alloc();
    VIGEM_ERROR e = g_vigem ? vigem_connect(g_vigem) : VIGEM_ERROR_BUS_NOT_FOUND;
    if (!VIGEM_SUCCESS(e)) {
        if (g_vigem) vigem_free(g_vigem);
        g_vigem = nullptr;
        *err = L"找不到 ViGEmBus 驅動程式（鍵盤搖桿需要它，遠端手把功能也用同一個）";
        return false;
    }
    g_pad = vigem_target_x360_alloc();
    if (!VIGEM_SUCCESS(vigem_target_add(g_vigem, g_pad))) {
        vigem_target_free(g_pad);
        g_pad = nullptr;
        vigem_disconnect(g_vigem);
        vigem_free(g_vigem);
        g_vigem = nullptr;
        *err = L"無法建立虛擬手把";
        return false;
    }
    g_paused = false;
    g_mapOn = true;
    g_hook = SetWindowsHookExW(WH_KEYBOARD_LL, KbHook, GetModuleHandleW(nullptr), 0);
    return true;
}

void StopMapper() {
    g_mapOn = false;
    if (g_hook) UnhookWindowsHookEx(g_hook);
    g_hook = nullptr;
    ReleaseAll();
    if (g_pad) {
        vigem_target_remove(g_vigem, g_pad);
        vigem_target_free(g_pad);
        g_pad = nullptr;
    }
    if (g_vigem) {
        vigem_disconnect(g_vigem);
        vigem_free(g_vigem);
        g_vigem = nullptr;
    }
}

// ------------------------------------------------------------ adb / scrcpy

std::wstring FindScrcpyDir() {
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir = self;
    dir.resize(dir.find_last_of(L'\\'));
    std::vector<std::wstring> roots = {dir + L"\\scrcpy", dir + L"\\tools\\scrcpy", dir + L"\\..\\tools\\scrcpy", dir + L"\\..\\scrcpy"};
    for (auto& r : roots) {
        if (GetFileAttributesW((r + L"\\scrcpy.exe").c_str()) != INVALID_FILE_ATTRIBUTES) return r;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((r + L"\\bin\\*").c_str(), &fd);  // tools\scrcpy\bin\scrcpy-win64-vX\scrcpy.exe
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && fd.cFileName[0] != L'.') {
                std::wstring c = r + L"\\bin\\" + fd.cFileName;
                if (GetFileAttributesW((c + L"\\scrcpy.exe").c_str()) != INVALID_FILE_ATTRIBUTES) {
                    FindClose(h);
                    return c;
                }
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return L"";
}

std::string RunCapture(const std::wstring& cmd, const std::wstring& cwd) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return "";
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{sizeof si};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    std::wstring c = cmd;
    BOOL ok = CreateProcessW(nullptr, c.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, cwd.c_str(), &si, &pi);
    CloseHandle(wr);
    std::string out;
    if (ok) {
        char buf[2048];
        DWORD n;
        while (ReadFile(rd, buf, sizeof buf, &n, nullptr) && n) out.append(buf, n);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(rd);
    return out;
}

// ------------------------------------------------------------ the window

enum { ID_DEV = 100, ID_REFRESH, ID_GAMEPAD, ID_KEYS, ID_NOAUDIO, ID_SCREENOFF, ID_AWAKE, ID_EXTRA, ID_START, ID_EDITKEYS, ID_STATUS, ID_VOL, ID_VOLTXT,
       ID_BAR = 300 };

HWND g_vol, g_volTxt, g_bar = nullptr;
int g_volume = 100;  // 0..100: the phone's sound as heard on this PC (scrcpy's own volume in the Windows mixer)
HWND g_dev, g_chkPad, g_chkKeys, g_chkNoAudio, g_chkOff, g_chkAwake, g_extra, g_btnStart, g_status;
std::vector<std::string> g_serials;
HANDLE g_proc = nullptr;
std::wstring g_scrcpyDir;
flux::win::Ini* g_iniPtr = nullptr;  // the launcher's own client.ini map (shared: one writer, no lost settings)
std::wstring g_iniPath;

void SetStatus(const std::wstring& t) { SetWindowTextW(g_status, t.c_str()); }

void RefreshDevices() {
    SendMessageW(g_dev, CB_RESETCONTENT, 0, 0);
    g_serials.clear();
    if (g_scrcpyDir.empty()) {
        SetStatus(L"找不到 scrcpy：請把它放在 RRC.exe 旁的 scrcpy 資料夾，或 tools\\scrcpy 底下");
        return;
    }
    std::string out = RunCapture(L"\"" + g_scrcpyDir + L"\\adb.exe\" devices -l", g_scrcpyDir);
    size_t pos = 0;
    int pick = 0;
    std::string want = (*g_iniPtr)["phone_serial"];
    while (pos < out.size()) {
        size_t e = out.find('\n', pos);
        std::string line = out.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
        pos = e == std::string::npos ? out.size() : e + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        size_t sp = line.find_first_of(" \t");
        if (sp == std::string::npos || line.compare(0, 4, "List") == 0) continue;
        std::string serial = line.substr(0, sp), rest = line.substr(sp);
        if (rest.find("device") == std::string::npos || rest.find("offline") != std::string::npos ||
            rest.find("unauthorized") != std::string::npos)
            continue;
        std::string model;
        size_t m = rest.find("model:");
        if (m != std::string::npos) model = rest.substr(m + 6, rest.find(' ', m) - m - 6);
        if (serial == want) pick = (int)g_serials.size();
        g_serials.push_back(serial);
        SendMessageW(g_dev, CB_ADDSTRING, 0, (LPARAM)Wide((model.empty() ? serial : model + "  (" + serial + ")")).c_str());
    }
    if (g_serials.empty()) SetStatus(L"沒有找到手機：請確認手機已用 USB 或無線偵錯連到這台電腦，並按「重新偵測」");
    else {
        SendMessageW(g_dev, CB_SETCURSEL, pick, 0);
        SetStatus(L"找到 " + std::to_wstring(g_serials.size()) + L" 支手機。按「開始」連線");
    }
}

bool Checked(HWND h) { return SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED; }

void SaveUi() {
    int sel = (int)SendMessageW(g_dev, CB_GETCURSEL, 0, 0);
    if (sel >= 0 && sel < (int)g_serials.size()) (*g_iniPtr)["phone_serial"] = g_serials[sel];
    (*g_iniPtr)["phone_gamepad"] = Checked(g_chkPad) ? "1" : "0";
    (*g_iniPtr)["phone_keys"] = Checked(g_chkKeys) ? "1" : "0";
    (*g_iniPtr)["phone_noaudio"] = Checked(g_chkNoAudio) ? "1" : "0";
    (*g_iniPtr)["phone_screenoff"] = Checked(g_chkOff) ? "1" : "0";
    (*g_iniPtr)["phone_awake"] = Checked(g_chkAwake) ? "1" : "0";
    (*g_iniPtr)["phone_volume"] = std::to_string(g_volume);
    wchar_t buf[512];
    GetWindowTextW(g_extra, buf, 512);
    (*g_iniPtr)["phone_extra"] = Utf8(buf);
    flux::win::SaveIni(g_iniPath, (*g_iniPtr));
}

void UpdateState() {
    bool running = g_proc && WaitForSingleObject(g_proc, 0) == WAIT_TIMEOUT;
    if (!running && g_proc) {
        CloseHandle(g_proc);
        g_proc = nullptr;
        g_scrcpyPid = 0;
        if (g_bar) ShowWindow(g_bar, SW_HIDE);
        StopMapper();
        SetStatus(L"手機連線已結束");
    }
    SetWindowTextW(g_btnStart, running ? L"停止" : L"開始");
    if (running) {
        std::wstring s = L"連線中。";
        if (g_mapOn) s += g_paused ? L"鍵盤搖桿：已暫停（Pause 恢復）" : L"鍵盤搖桿：啟用中（在手機視窗按 Pause 暫停）";
        SetStatus(s);
    }
}


// ------------------------------------------------------------ the phone sound's own volume (Windows per-app mixer)

// Sets the volume of the audio session(s) that belong to process pid on the default output device. scrcpy's session
// only exists once sound is playing, so this is repeated while the phone is connected.
void SetProcessVolume(DWORD pid, int percent) {
    IMMDeviceEnumerator* en = nullptr;
    if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL, __uuidof(IMMDeviceEnumerator), (void**)&en))) return;
    IMMDevice* dev = nullptr;
    IAudioSessionManager2* mgr = nullptr;
    IAudioSessionEnumerator* list = nullptr;
    if (SUCCEEDED(en->GetDefaultAudioEndpoint(eRender, eMultimedia, &dev)) &&
        SUCCEEDED(dev->Activate(__uuidof(IAudioSessionManager2), CLSCTX_ALL, nullptr, (void**)&mgr)) &&
        SUCCEEDED(mgr->GetSessionEnumerator(&list))) {
        int n = 0;
        list->GetCount(&n);
        for (int i = 0; i < n; i++) {
            IAudioSessionControl* c = nullptr;
            if (FAILED(list->GetSession(i, &c))) continue;
            IAudioSessionControl2* c2 = nullptr;
            if (SUCCEEDED(c->QueryInterface(__uuidof(IAudioSessionControl2), (void**)&c2))) {
                DWORD sp = 0;
                if (SUCCEEDED(c2->GetProcessId(&sp)) && sp == pid) {
                    ISimpleAudioVolume* v = nullptr;
                    if (SUCCEEDED(c->QueryInterface(__uuidof(ISimpleAudioVolume), (void**)&v))) {
                        v->SetMasterVolume(percent / 100.0f, nullptr);
                        v->Release();
                    }
                }
                c2->Release();
            }
            c->Release();
        }
    }
    if (list) list->Release();
    if (mgr) mgr->Release();
    if (dev) dev->Release();
    en->Release();
}

// ------------------------------------------------------------ navigation bar under the phone window

struct BarBtn {
    const wchar_t* text;
    int key;  // Android KEYCODE_*
};
const BarBtn kBar[] = {{L"◁ 返回", 4},   {L"○ 主畫面", 3}, {L"□ 最近", 187}, {L"≡ 選單", 82},
                       {L"⏻ 電源", 26},  {L"音量－", 25},   {L"音量＋", 24}};

void SendKeyToPhone(int key) {  // adb shell input keyevent N, off the UI thread
    int sel = (int)SendMessageW(g_dev, CB_GETCURSEL, 0, 0);
    if (sel < 0 || sel >= (int)g_serials.size()) return;
    std::wstring cmd = L"\"" + g_scrcpyDir + L"\adb.exe\" -s " + Wide(g_serials[sel]) + L" shell input keyevent " + std::to_wstring(key);
    std::wstring dir = g_scrcpyDir;
    std::thread([cmd, dir] { RunCapture(cmd, dir); }).detach();
}

HWND ScrcpyWindow() {
    struct Ctx { DWORD pid; HWND best = nullptr; int area = 0; } c{g_scrcpyPid};
    EnumWindows(
        [](HWND w, LPARAM lp) -> BOOL {
            auto* c = (Ctx*)lp;
            DWORD pid = 0;
            GetWindowThreadProcessId(w, &pid);
            if (pid != c->pid || !IsWindowVisible(w) || GetWindow(w, GW_OWNER)) return TRUE;
            RECT r;
            GetWindowRect(w, &r);
            int a = (r.right - r.left) * (r.bottom - r.top);
            if (a > c->area) {
                c->area = a;
                c->best = w;
            }
            return TRUE;
        },
        (LPARAM)&c);
    return c.best;
}

LRESULT CALLBACK BarProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_COMMAND:
        if (LOWORD(wp) >= ID_BAR && LOWORD(wp) < ID_BAR + (int)std::size(kBar)) SendKeyToPhone(kBar[LOWORD(wp) - ID_BAR].key);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

void CreateBar(HINSTANCE inst, HFONT font, int dpi) {
    if (g_bar) return;
    g_bar = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST, L"RRCPhoneBar", L"", WS_POPUP | WS_BORDER, 0, 0, 100, 40, nullptr,
                            nullptr, inst, nullptr);
    for (int i = 0; i < (int)std::size(kBar); i++) {
        HWND b = CreateWindowExW(0, L"BUTTON", kBar[i].text, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 10, 10, g_bar, (HMENU)(INT_PTR)(ID_BAR + i), inst,
                                 nullptr);
        SendMessageW(b, WM_SETFONT, (WPARAM)font, TRUE);
    }
    (void)dpi;
}

// Keeps the bar glued under the phone window; only shown while that window (or the bar) is what you're using.
void PlaceBar() {
    if (!g_bar) return;
    HWND sc = g_scrcpyPid ? ScrcpyWindow() : nullptr;
    HWND fg = GetForegroundWindow();
    if (!sc || IsIconic(sc) || (fg != sc && fg != g_bar && fg != GetAncestor(g_wnd, GA_ROOT))) {
        ShowWindow(g_bar, SW_HIDE);
        return;
    }
    RECT r;
    if (FAILED(DwmGetWindowAttribute(sc, DWMWA_EXTENDED_FRAME_BOUNDS, &r, sizeof r))) GetWindowRect(sc, &r);
    UINT dpi = GetDpiForWindow(sc);
    int h = MulDiv(38, dpi, 96), w = r.right - r.left;
    MONITORINFO mi{sizeof mi};
    GetMonitorInfoW(MonitorFromWindow(sc, MONITOR_DEFAULTTONEAREST), &mi);
    int y = r.bottom;
    if (y + h > mi.rcWork.bottom) y = r.bottom - h;  // no room below: sit over the window's bottom edge
    SetWindowPos(g_bar, HWND_TOPMOST, r.left, y, w, h, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    int n = (int)std::size(kBar), bw = w / n;
    for (int i = 0; i < n; i++)
        SetWindowPos(GetDlgItem(g_bar, ID_BAR + i), nullptr, i * bw, 0, i == n - 1 ? w - i * bw : bw, h - 2, SWP_NOZORDER | SWP_NOACTIVATE);
}

void Start() {
    int sel = (int)SendMessageW(g_dev, CB_GETCURSEL, 0, 0);
    if (sel < 0 || sel >= (int)g_serials.size()) {
        SetStatus(L"請先選一支手機（或按「重新偵測」）");
        return;
    }
    SaveUi();
    if (Checked(g_chkKeys)) {
        std::wstring err;
        if (!StartMapper(&err)) {
            SetStatus(L"⚠ " + err);
            return;
        }
    }
    std::wstring cmd = L"\"" + g_scrcpyDir + L"\\scrcpy.exe\" -s " + Wide(g_serials[sel]) + L" --window-title \"手機控制\"";
    if (Checked(g_chkPad) || Checked(g_chkKeys)) cmd += L" --gamepad=uhid";
    if (Checked(g_chkNoAudio)) cmd += L" --no-audio";
    if (Checked(g_chkOff)) cmd += L" --turn-screen-off";
    if (Checked(g_chkAwake)) cmd += L" --stay-awake";
    wchar_t extra[512];
    GetWindowTextW(g_extra, extra, 512);
    if (*extra) cmd += L" " + std::wstring(extra);
    FLOG("phone: %s", Utf8(cmd).c_str());
    STARTUPINFOW si{sizeof si};
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, g_scrcpyDir.c_str(), &si, &pi)) {
        StopMapper();
        SetStatus(L"⚠ 無法啟動 scrcpy");
        return;
    }
    CloseHandle(pi.hThread);
    g_proc = pi.hProcess;
    g_scrcpyPid = pi.dwProcessId;
    CreateBar(GetModuleHandleW(nullptr), (HFONT)SendMessageW(g_btnStart, WM_GETFONT, 0, 0), 96);
    UpdateState();
}

void Stop() {
    if (g_proc) TerminateProcess(g_proc, 0);
    UpdateState();
}

LRESULT CALLBACK PhoneProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT: case WM_CTLCOLORBTN: case WM_CTLCOLORLISTBOX:
        return flux::win::dark::CtlColor(msg, wp, lp);
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_REFRESH: RefreshDevices(); break;
        case ID_START:
            if (g_proc && WaitForSingleObject(g_proc, 0) == WAIT_TIMEOUT) Stop();
            else Start();
            break;
        case ID_EDITKEYS:
            LoadKeys();  // writes the default file if missing
            ShellExecuteW(h, L"open", L"notepad.exe", (L"\"" + KeysPath() + L"\"").c_str(), nullptr, SW_SHOW);
            break;
        case ID_GAMEPAD: case ID_KEYS: case ID_NOAUDIO: case ID_SCREENOFF: case ID_AWAKE: SaveUi(); break;
        case ID_EXTRA:
            if (HIWORD(wp) == EN_KILLFOCUS) SaveUi();
            break;
        }
        return 0;
    case WM_PH_STATE:
        UpdateState();
        return 0;
    case WM_HSCROLL:
        if ((HWND)lp == g_vol) {
            g_volume = (int)SendMessageW(g_vol, TBM_GETPOS, 0, 0);
            SetWindowTextW(g_volTxt, (L"手機聲音在電腦上的音量：" + std::to_wstring(g_volume) + L"%").c_str());
            if (g_scrcpyPid) SetProcessVolume(g_scrcpyPid, g_volume);
            if (LOWORD(wp) == SB_ENDSCROLL) SaveUi();
        }
        return 0;
    case WM_TIMER:
        if (wp == 2) {  // scrcpy's sound session only appears once audio plays: keep applying the chosen volume
            if (g_scrcpyPid) SetProcessVolume(g_scrcpyPid, g_volume);
            return 0;
        }
        PlaceBar();
        UpdateState();
        if (g_mapOn && !ScrcpyInFront()) ReleaseAll();  // focus left the phone window: nothing stays held
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

}  // namespace

// The "手機" tab of the launcher: a page window created over the launcher's client area (below the tab buttons).
HWND PhoneCreatePage(HWND parent, HINSTANCE inst, int top, flux::win::Ini* ini, const std::wstring& iniPath) {
    g_iniPtr = ini;
    g_iniPath = iniPath;
    g_scrcpyDir = FindScrcpyDir();
    WNDCLASSEXW wc{sizeof wc};
    wc.lpfnWndProc = PhoneProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = flux::win::dark::BgBrush();
    wc.lpszClassName = L"RRCPhonePage";
    RegisterClassExW(&wc);
    wc.lpfnWndProc = BarProc;
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"RRCPhoneBar";
    RegisterClassExW(&wc);
    INITCOMMONCONTROLSEX icc{sizeof icc, ICC_BAR_CLASSES};
    InitCommonControlsEx(&icc);
    UINT dpi = GetDpiForWindow(parent);
    auto S = [&](int v) { return MulDiv(v, dpi, 96); };
    RECT rc;
    GetClientRect(parent, &rc);
    g_wnd = CreateWindowExW(WS_EX_CONTROLPARENT, L"RRCPhonePage", L"", WS_CHILD | WS_CLIPCHILDREN, 0, S(top), rc.right, rc.bottom - S(top), parent, nullptr,
                            inst, nullptr);
    HFONT font = CreateFontW(-S(15), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    auto mk = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int hh, int id) {
        HWND c = CreateWindowExW(cls[0] == L'E' ? WS_EX_CLIENTEDGE : 0, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(hh), g_wnd,
                                 (HMENU)(INT_PTR)id, inst, nullptr);
        SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE);
        flux::win::dark::Control(c);
        return c;
    };
    mk(L"STATIC", L"用這台電腦控制手機（手機要先用 USB 或無線偵錯連到這台電腦）", 0, 16, 12, 968, 22, 0);
    g_dev = mk(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 16, 40, 780, 300, ID_DEV);
    mk(L"BUTTON", L"重新偵測", BS_PUSHBUTTON | WS_TABSTOP, 806, 38, 178, 30, ID_REFRESH);
    g_chkPad = mk(L"BUTTON", L"把這台電腦上的手把轉給手機（手機會看到真的手把）", BS_AUTOCHECKBOX | WS_TABSTOP, 16, 88, 968, 24, ID_GAMEPAD);
    g_chkKeys = mk(L"BUTTON", L"用鍵盤當虛擬搖桿（在手機視窗內按鍵才會生效，Pause 暫停／恢復）", BS_AUTOCHECKBOX | WS_TABSTOP, 16, 118, 968, 24, ID_KEYS);
    mk(L"BUTTON", L"編輯鍵位…", BS_PUSHBUTTON | WS_TABSTOP, 36, 150, 130, 30, ID_EDITKEYS);
    mk(L"STATIC", L"預設：WASD 左搖桿、方向鍵右搖桿、空白=A、F=B、Q=X、R=Y、Shift/E=左右板機", 0, 180, 156, 800, 22, 0);
    g_chkNoAudio = mk(L"BUTTON", L"不要把手機的聲音傳到電腦", BS_AUTOCHECKBOX | WS_TABSTOP, 16, 200, 968, 24, ID_NOAUDIO);
    g_chkOff = mk(L"BUTTON", L"連線時關掉手機螢幕（省電、防誤觸）", BS_AUTOCHECKBOX | WS_TABSTOP, 16, 230, 968, 24, ID_SCREENOFF);
    g_chkAwake = mk(L"BUTTON", L"連線時保持手機不休眠", BS_AUTOCHECKBOX | WS_TABSTOP, 16, 260, 968, 24, ID_AWAKE);
    g_volTxt = mk(L"STATIC", L"", 0, 16, 300, 968, 22, ID_VOLTXT);
    g_vol = mk(L"msctls_trackbar32", L"", TBS_AUTOTICKS | WS_TABSTOP, 16, 324, 600, 32, ID_VOL);
    SendMessageW(g_vol, TBM_SETRANGE, TRUE, MAKELPARAM(0, 100));
    SendMessageW(g_vol, TBM_SETTICFREQ, 10, 0);
    mk(L"STATIC", L"額外的 scrcpy 參數（進階，可留空）：", 0, 16, 370, 968, 22, 0);
    g_extra = mk(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, 16, 396, 968, 26, ID_EXTRA);
    g_btnStart = mk(L"BUTTON", L"開始", BS_DEFPUSHBUTTON | WS_TABSTOP, 16, 440, 130, 38, ID_START);
    g_status = mk(L"STATIC", L"", 0, 164, 448, 820, 44, ID_STATUS);
    auto chk = [&](HWND c, const char* key, bool def) {
        auto it = (*g_iniPtr).find(key);
        SendMessageW(c, BM_SETCHECK, (it == (*g_iniPtr).end() ? def : it->second == "1") ? BST_CHECKED : BST_UNCHECKED, 0);
    };
    chk(g_chkPad, "phone_gamepad", true);
    chk(g_chkKeys, "phone_keys", true);
    chk(g_chkNoAudio, "phone_noaudio", false);
    chk(g_chkOff, "phone_screenoff", false);
    chk(g_chkAwake, "phone_awake", true);
    SetWindowTextW(g_extra, Wide((*g_iniPtr)["phone_extra"]).c_str());
    if (!(*g_iniPtr)["phone_volume"].empty()) g_volume = std::clamp(atoi((*g_iniPtr)["phone_volume"].c_str()), 0, 100);
    SendMessageW(g_vol, TBM_SETPOS, TRUE, g_volume);
    SetWindowTextW(g_volTxt, (L"手機聲音在電腦上的音量：" + std::to_wstring(g_volume) + L"%").c_str());
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    RefreshDevices();
    SetTimer(g_wnd, 1, 150, nullptr);
    SetTimer(g_wnd, 2, 1000, nullptr);
    return g_wnd;
}

void PhoneRefresh() {  // the tab was opened: look for phones again
    if (g_wnd && !(g_proc && WaitForSingleObject(g_proc, 0) == WAIT_TIMEOUT)) RefreshDevices();
}

void PhoneShutdown() {
    SaveUi();
    Stop();
    StopMapper();
}
