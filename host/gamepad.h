// Remote gamepads -> virtual Xbox 360 controllers on this PC, through the ViGEmBus driver.
#pragma once
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

namespace flux {

class GamepadHub {
public:
    ~GamepadHub();
    // MSG_GAMEPAD_ATTACH: a client plugged a pad in (or pulled it out).
    void Attach(uint32_t conn, uint8_t pad, bool on);
    // A FAST_GAMEPAD datagram, starting with its type byte.
    void Update(uint32_t conn, const uint8_t* p, size_t n);
    // The client left: its pads go neutral (no stuck stick/button) and are parked for reuse.
    void ReleaseConn(uint32_t conn);
    // Unplugs parked pads nobody reused for a while (call every few seconds).
    void Tick();

private:
    struct Pad {
        void* target = nullptr;  // PVIGEM_TARGET
        uint32_t lastSeq = 0;
    };
    bool Connect();                          // mu_ held
    bool Plug(uint32_t conn, uint8_t pad);   // mu_ held; true if the pad exists (now)
    void Unplug(Pad& p);                     // mu_ held
    std::mutex mu_;
    void* client_ = nullptr;  // PVIGEM_CLIENT
    bool missingLogged_ = false;
    uint64_t lastConnectTryMs_ = 0;
    std::map<std::pair<uint32_t, uint8_t>, Pad> pads_;
    // Plugging a new virtual pad means Windows enumerating a new device (seconds, every connection). A pad whose
    // client left stays plugged in -- neutral -- for a while, and the next client's pad takes it over at once.
    struct Spare {
        uint8_t pad;
        void* target;
        uint64_t sinceMs;
    };
    std::vector<Spare> spares_;
    void Park(uint8_t pad, Pad& p);  // mu_ held
};

}  // namespace flux
