#pragma once
#include "platform.h"
#include <functional>
#include <map>
#include <string>

namespace flux {

// Where a peer's packets go: straight to a UDP address, or through the server's relay session.
struct Path {
    bool valid = false;
    bool relay = false;
    Addr addr;
    uint32_t session = 0;
    bool operator==(const Path& o) const {
        return valid == o.valid && relay == o.relay && (relay ? session == o.session : addr == o.addr);
    }
    std::string Str() const { return !valid ? "-" : relay ? "relay#" + std::to_string(session) : addr.Str(); }
    static Path Direct(Addr a) { Path p; p.valid = true; p.addr = a; return p; }
    static Path Relay(uint32_t s) { Path p; p.valid = true; p.relay = true; p.session = s; return p; }
};

using KV = std::map<std::string, std::string>;
KV ParseKV(const std::string& s);
std::string KVGet(const KV& kv, const char* key);

// One UDP socket shared by signaling, discovery, hole punching, relay and media: the NAT mapping
// the server sees must be the one peers punch through.
class Transport {
public:
    bool Open(uint16_t port, bool broadcast);
    uint16_t Port() const { return sock_.Port(); }
    void Close() { sock_.Close(); }
    void SetServer(const Addr& a) { server_ = a; }
    const Addr& Server() const { return server_; }
    bool HasServer() const { return server_.Valid(); }

    void SendRaw(const Addr& to, const void* p, size_t n) { sock_.SendTo(to, p, n); }
    void SendPath(const Path& path, const void* p, size_t n);
    void SendSignal(const std::string& text);

    struct Handlers {
        std::function<void(const Path& from, const uint8_t* p, size_t n)> onPeer;
        std::function<void(const KV& msg)> onSignal;
    };
    // Waits up to timeoutMs for a datagram and dispatches it. Returns false on timeout.
    bool Poll(int timeoutMs, const Handlers& h);

private:
    UdpSocket sock_;
    Addr server_;
    uint8_t buf_[2048];
};

}  // namespace flux
