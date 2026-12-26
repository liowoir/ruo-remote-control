#pragma once
#include <windows.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>

namespace flux {

// Lets the host's mouse/keyboard reach the secure desktop (the UAC elevation prompt, Ctrl+Alt+Del, the lock
// screen): desktops only LocalSystem may inject input into. A small always-on service ("RRCSecureInput") spawns
// a helper into whichever session is on the console, running as SYSTEM; this class is the host process's (normal
// user, no special rights) client to that helper. If the service was never installed, or the helper is briefly
// unreachable, Forward()/ReleaseConn() just return false -- same behaviour as before this feature existed.
class SecureInputClient {
public:
    ~SecureInputClient();
    // True if the desktop currently receiving input is the secure desktop, not the user's normal one. Starts a
    // lightweight poller (checked every ~150 ms) on first call.
    bool Active();
    // True only while the INPUT DESKTOP itself is not the user's (UAC secure desktop, lock screen, shutdown screen) -- the
    // moments the screen can no longer be captured by this process (securedesk.h). Not true for a UAC window that is
    // merely owned by a higher-integrity process on the normal desktop.
    bool DesktopSecure() {
        Active();  // starts the poller
        return desktopSecure_;
    }
    // Sends one already-decoded CONTROL input message (same wire format as InputInjector::Handle) to the helper
    // for injection on the secure desktop. False = not connected; caller should fall back to its own SendInput
    // (harmless no-op there, same as before this feature).
    bool Forward(uint32_t connId, const uint8_t* msg, size_t n);
    bool ReleaseConn(uint32_t connId);  // release every key/button this connection holds, via the helper
    // Ctrl+Alt+Del: SendInput can't produce it, only SendSAS from a LocalSystem service. Helper -> service.
    bool RequestSas(uint32_t connId);
    // The display being streamed (desktop coordinates): absolute pointer positions are a fraction of THIS, as in
    // InputInjector::SetTarget -- not of the whole virtual desktop.
    void SetTarget(const RECT& r) {
        tl_ = r.left; tt_ = r.top; tr_ = r.right; tb_ = r.bottom;
        haveTarget_ = true;
    }

private:
    void Connect();
    bool Send(const uint8_t* frame, size_t n);
    std::atomic<bool> desktopSecure_{false}, stop_{false}, active_{false}, pollStarted_{false}, haveTarget_{false};
    std::atomic<LONG> tl_{0}, tt_{0}, tr_{0}, tb_{0};
    std::thread pollThread_;
    std::mutex pipeMu_;  // input arrives on the network, queue and web threads
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    uint64_t lastConnectAttemptUs_ = 0;
};

bool InstallSecureInputService(const std::wstring& exePath);  // idempotent; (re)points it at exePath and starts it
void UninstallSecureInputService();

int RunSecureInputServiceMain();  // --secure-input-svc: SCM entry point, runs as LocalSystem
int RunSecureInputHelperMain();   // --secure-input-helper: spawned by the service into the console session

}  // namespace flux
