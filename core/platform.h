// Thin OS layer so the core compiles unchanged on Windows (host + client) and Android (NDK).
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using socket_t = SOCKET;
constexpr socket_t kBadSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
using socket_t = int;
constexpr socket_t kBadSocket = -1;
#endif

namespace flux {

// ---- logging: the app installs a sink (console, file, logcat)
enum class LogLevel { Debug, Info, Warn, Error };
void SetLogSink(std::function<void(LogLevel, const char*)> sink);
void Logf(LogLevel lvl, const char* fmt, ...);
#define FLOG(...) ::flux::Logf(::flux::LogLevel::Info, __VA_ARGS__)
#define FWARN(...) ::flux::Logf(::flux::LogLevel::Warn, __VA_ARGS__)
#define FDBG(...) ::flux::Logf(::flux::LogLevel::Debug, __VA_ARGS__)

// ---- time / randomness
uint64_t NowUs();  // monotonic microseconds
inline uint64_t NowMs() { return NowUs() / 1000; }
void RandomBytes(void* p, size_t n);
uint32_t RandomU32();
void SleepUs(uint64_t us);  // precise short sleeps (used by the pacer)
void RealtimeThread(bool audio = false);       // raise this thread's priority (network / pacer threads must not starve under game load)

// ---- addresses (IPv4)
struct Addr {
    uint32_t ip = 0;    // network byte order
    uint16_t port = 0;  // host byte order
    bool operator==(const Addr& o) const { return ip == o.ip && port == o.port; }
    bool operator!=(const Addr& o) const { return !(*this == o); }
    bool Valid() const { return ip != 0 && port != 0; }
    std::string Str() const;
    sockaddr_in Sock() const;
    static Addr From(const sockaddr_in& s);
};
bool ResolveAddr(const std::string& hostport, uint16_t defaultPort, Addr* out);
std::vector<Addr> LocalAddrs(uint16_t port);
std::vector<Addr> BroadcastAddrs(uint16_t port);  // per-interface subnet broadcasts + 255.255.255.255
// Every other host address of each local subnet with at most maxPerSubnet hosts (unicast "broadcast" for platforms
// that forbid real broadcasts: iOS without the multicast entitlement).
std::vector<Addr> SubnetHostAddrs(uint16_t port, size_t maxPerSubnet);
// True if ip (network order) is this machine or sits inside one of this machine's interface subnets.
bool OnLocalSubnet(uint32_t ip);
// True for private, link-local, loopback and carrier-NAT / Tailscale (100.64/10) addresses (network order).
bool IsPrivateIp(uint32_t ip);

bool NetInit();

class UdpSocket {
public:
    ~UdpSocket() { Close(); }
    bool Open(uint16_t port, bool broadcast = false);
    uint16_t Port() const;
    bool SendTo(const Addr& to, const void* data, size_t n);
    // Waits up to timeoutMs; returns bytes received or -1.
    int RecvFrom(void* buf, size_t cap, Addr* from, int timeoutMs);
    void Close();
    bool IsOpen() const { return s_ != kBadSocket; }

private:
    socket_t s_ = kBadSocket;
};

}  // namespace flux
