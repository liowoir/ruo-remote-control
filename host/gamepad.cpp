#include "gamepad.h"
#include "../core/bytes.h"
#include "../core/platform.h"
#include "../core/protocol.h"
#include <windows.h>
#include <ViGEm/Client.h>

namespace flux {

namespace {
constexpr uint64_t kSpareMs = 10 * 60 * 1000;  // parked pads stay plugged in this long
}

GamepadHub::~GamepadHub() {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [k, p] : pads_) Unplug(p);
    pads_.clear();
    for (auto& s : spares_) {
        Pad p{s.target, 0};
        Unplug(p);
    }
    spares_.clear();
    if (client_) {
        vigem_disconnect((PVIGEM_CLIENT)client_);
        vigem_free((PVIGEM_CLIENT)client_);
    }
}

bool GamepadHub::Connect() {
    if (client_) return true;
    uint64_t now = GetTickCount64();
    if (lastConnectTryMs_ && now - lastConnectTryMs_ < 10000) return false;  // driver missing: don't retry per packet
    lastConnectTryMs_ = now;
    PVIGEM_CLIENT c = vigem_alloc();
    if (!c) return false;
    VIGEM_ERROR e = vigem_connect(c);
    if (!VIGEM_SUCCESS(e)) {
        vigem_free(c);
        if (!missingLogged_) {
            missingLogged_ = true;
            FWARN("gamepad: ViGEmBus driver %s (0x%08x) -- remote gamepads can't be used on this PC until it is installed",
                  e == VIGEM_ERROR_BUS_NOT_FOUND ? "not installed" : "not usable", (unsigned)e);
        }
        return false;
    }
    client_ = c;
    FLOG("gamepad: connected to the ViGEmBus driver");
    return true;
}

void GamepadHub::Unplug(Pad& p) {
    if (!p.target) return;
    vigem_target_remove((PVIGEM_CLIENT)client_, (PVIGEM_TARGET)p.target);
    vigem_target_free((PVIGEM_TARGET)p.target);
    p.target = nullptr;
}

void GamepadHub::Park(uint8_t pad, Pad& p) {
    if (!p.target) return;
    XUSB_REPORT neutral{};  // nothing pressed, sticks centred
    vigem_target_x360_update((PVIGEM_CLIENT)client_, (PVIGEM_TARGET)p.target, neutral);
    spares_.push_back(Spare{pad, p.target, GetTickCount64()});
    p.target = nullptr;
}

bool GamepadHub::Plug(uint32_t conn, uint8_t pad) {
    auto key = std::make_pair(conn, pad);
    if (pads_.count(key)) return true;
    // A parked pad (same slot number first) is already known to Windows and to running games: take it over.
    if (!spares_.empty()) {
        size_t pick = 0;
        for (size_t i = 0; i < spares_.size(); i++)
            if (spares_[i].pad == pad) pick = i;
        pads_[key] = Pad{spares_[pick].target, 0};
        spares_.erase(spares_.begin() + pick);
        FLOG("gamepad: client %u pad %u reuses an already plugged-in virtual Xbox 360 controller", conn, pad);
        return true;
    }
    if (!Connect()) return false;
    PVIGEM_TARGET t = vigem_target_x360_alloc();
    VIGEM_ERROR e = vigem_target_add((PVIGEM_CLIENT)client_, t);
    if (!VIGEM_SUCCESS(e)) {
        vigem_target_free(t);
        FWARN("gamepad: adding a virtual Xbox 360 pad failed (0x%08x)", (unsigned)e);
        return false;
    }
    pads_[key] = Pad{t, 0};
    FLOG("gamepad: client %u pad %u plugged in as a virtual Xbox 360 controller", conn, pad);
    return true;
}

void GamepadHub::Attach(uint32_t conn, uint8_t pad, bool on) {
    std::lock_guard<std::mutex> lk(mu_);
    if (on) {
        Plug(conn, pad);
        return;
    }
    auto it = pads_.find(std::make_pair(conn, pad));
    if (it == pads_.end()) return;
    Park(pad, it->second);
    pads_.erase(it);
    FLOG("gamepad: client %u pad %u unplugged (virtual pad parked)", conn, pad);
}

void GamepadHub::Update(uint32_t conn, const uint8_t* p, size_t n) {
    // [u8 FAST_GAMEPAD][u8 pad][u32 seq][u16 buttons][u8 lt][u8 rt][s16 lx][s16 ly][s16 rx][s16 ry]
    Reader r(p, n);
    if (r.U8() != proto::FAST_GAMEPAD) return;
    uint8_t pad = r.U8();
    uint32_t seq = r.U32();
    XUSB_REPORT rep{};
    rep.wButtons = r.U16();
    rep.bLeftTrigger = r.U8();
    rep.bRightTrigger = r.U8();
    rep.sThumbLX = r.I16();
    rep.sThumbLY = r.I16();
    rep.sThumbRX = r.I16();
    rep.sThumbRY = r.I16();
    if (!r.ok()) return;
    std::lock_guard<std::mutex> lk(mu_);
    // The attach message travels on the reliable stream and normally comes first; if this datagram won the race,
    // plug the pad in now rather than dropping input.
    if (pad >= 16 || !Plug(conn, pad)) return;
    Pad& state = pads_[std::make_pair(conn, pad)];
    // Datagrams can arrive out of order: never let an older state overwrite a newer one.
    if (state.lastSeq && (int32_t)(seq - state.lastSeq) <= 0) return;
    state.lastSeq = seq;
    vigem_target_x360_update((PVIGEM_CLIENT)client_, (PVIGEM_TARGET)state.target, rep);
}

void GamepadHub::ReleaseConn(uint32_t conn) {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = pads_.begin(); it != pads_.end();) {
        if (it->first.first == conn) {
            Park(it->first.second, it->second);
            FLOG("gamepad: client %u left, its pad %u is parked for the next connection", conn, it->first.second);
            it = pads_.erase(it);
        } else {
            ++it;
        }
    }
}

void GamepadHub::Tick() {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t now = GetTickCount64();
    for (auto it = spares_.begin(); it != spares_.end();) {
        if (now - it->sinceMs > kSpareMs) {
            Pad p{it->target, 0};
            Unplug(p);
            FLOG("gamepad: unplugged a parked virtual pad nobody reused");
            it = spares_.erase(it);
        } else {
            ++it;
        }
    }
}

}  // namespace flux
