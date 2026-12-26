#include "platform.h"
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <mutex>
#include <thread>

#ifdef _WIN32
#include <bcrypt.h>
#include <iphlpapi.h>
#include <mstcpip.h>
#include <windows.h>
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#else
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <unistd.h>
#if !defined(__ANDROID__) && !defined(__APPLE__)
#include <sys/random.h>
#endif
#endif

namespace flux {

static std::mutex g_logMu;
static std::function<void(LogLevel, const char*)> g_sink;

void SetLogSink(std::function<void(LogLevel, const char*)> sink) {
    std::lock_guard<std::mutex> lk(g_logMu);
    g_sink = std::move(sink);
}

void Logf(LogLevel lvl, const char* fmt, ...) {
    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    std::lock_guard<std::mutex> lk(g_logMu);
    if (g_sink) g_sink(lvl, msg);
    else fprintf(stderr, "%s\n", msg);
}

uint64_t NowUs() {
    using namespace std::chrono;
    return (uint64_t)duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count();
}

void RandomBytes(void* p, size_t n) {
#ifdef _WIN32
    // Never go on with predictable keys.
    if (BCryptGenRandom(nullptr, (PUCHAR)p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) abort();
#elif defined(__ANDROID__) || defined(__APPLE__)
    arc4random_buf(p, n);  // bionic / Apple libc: kernel-seeded CSPRNG (Apple has no getrandom)
#else
    uint8_t* b = (uint8_t*)p;
    while (n > 0) {
        ssize_t r = getrandom(b, n, 0);
        if (r <= 0) continue;
        b += r;
        n -= (size_t)r;
    }
#endif
}

uint32_t RandomU32() {
    uint32_t v;
    RandomBytes(&v, sizeof v);
    return v;
}

void RealtimeThread(bool audio) {
#ifdef _WIN32
    SetThreadPriority(GetCurrentThread(), audio ? THREAD_PRIORITY_TIME_CRITICAL : THREAD_PRIORITY_HIGHEST);
    // Games register their threads with MMCSS and run far above a plain "highest" thread; when one pegs the CPU,
    // ours (capture, encode, network, pacer) would starve and the session would time out. Join the same service.
    using SetChar = HANDLE(WINAPI*)(LPCWSTR, LPDWORD);
    using SetPrio = BOOL(WINAPI*)(HANDLE, int);
    static HMODULE avrt = LoadLibraryExW(L"avrt.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!avrt) return;
    static auto setChar = (SetChar)GetProcAddress(avrt, "AvSetMmThreadCharacteristicsW");
    static auto setPrio = (SetPrio)GetProcAddress(avrt, "AvSetMmThreadPriority");
    DWORD task = 0;
    if (HANDLE h = setChar ? setChar(audio ? L"Pro Audio" : L"Games", &task) : nullptr)
        if (setPrio) setPrio(h, 1 /*AVRT_PRIORITY_HIGH*/);
#endif
}

void SleepUs(uint64_t us) {
    uint64_t end = NowUs() + us;
#ifdef _WIN32
    // Plain sleeps round up to the system timer tick, which is 15.6 ms for a background process on Windows 11
    // whatever timeBeginPeriod asked for. A high-resolution waitable timer wakes within ~0.5 ms regardless.
    static thread_local HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                                              TIMER_ALL_ACCESS);
    if (us > 700 && timer) {
        LARGE_INTEGER due;
        due.QuadPart = -(LONGLONG)((us - 500) * 10);  // relative, 100 ns units
        if (SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE)) WaitForSingleObject(timer, INFINITE);
    }
#else
    if (us > 1500) std::this_thread::sleep_for(std::chrono::microseconds(us - 1200));
#endif
    while (NowUs() < end) std::this_thread::yield();
}

std::string Addr::Str() const {
    char buf[32];
    const uint8_t* b = (const uint8_t*)&ip;
    snprintf(buf, sizeof buf, "%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3], port);
    return buf;
}

sockaddr_in Addr::Sock() const {
    sockaddr_in s{};
    s.sin_family = AF_INET;
    s.sin_addr.s_addr = ip;
    s.sin_port = htons(port);
    return s;
}

Addr Addr::From(const sockaddr_in& s) {
    Addr a;
    a.ip = s.sin_addr.s_addr;
    a.port = ntohs(s.sin_port);
    return a;
}

bool ResolveAddr(const std::string& hp, uint16_t defPort, Addr* out) {
    std::string host = hp;
    uint16_t port = defPort;
    size_t c = hp.rfind(':');
    if (c != std::string::npos) {
        host = hp.substr(0, c);
        port = (uint16_t)atoi(hp.c_str() + c + 1);
    }
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) return false;
    out->ip = ((sockaddr_in*)res->ai_addr)->sin_addr.s_addr;
    out->port = port;
    freeaddrinfo(res);
    return true;
}

static bool UsableIp(uint32_t ip) {
    const uint8_t* b = (const uint8_t*)&ip;
    if (b[0] == 127 || b[0] == 0) return false;
    if (b[0] == 169 && b[1] == 254) return false;
    return true;
}

#ifdef _WIN32
template <typename F>
static void ForEachIfAddr(F f) {  // f(ip, mask)
    ULONG size = 32 * 1024;
    std::vector<uint8_t> buf(size);
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG r = GetAdaptersAddresses(AF_INET, flags, nullptr, (IP_ADAPTER_ADDRESSES*)buf.data(), &size);
    if (r == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        r = GetAdaptersAddresses(AF_INET, flags, nullptr, (IP_ADAPTER_ADDRESSES*)buf.data(), &size);
    }
    if (r != NO_ERROR) return;
    for (auto* a = (IP_ADAPTER_ADDRESSES*)buf.data(); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            auto* sa = (sockaddr_in*)u->Address.lpSockaddr;
            if (sa->sin_family != AF_INET) continue;
            uint32_t mask = u->OnLinkPrefixLength == 0 ? 0 : htonl(0xffffffffu << (32 - u->OnLinkPrefixLength));
            f(sa->sin_addr.s_addr, mask);
        }
    }
}
#else
template <typename F>
static void ForEachIfAddr(F f) {
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0) return;
    for (ifaddrs* i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK))
            continue;
        uint32_t mask = i->ifa_netmask ? ((sockaddr_in*)i->ifa_netmask)->sin_addr.s_addr : 0;
        f(((sockaddr_in*)i->ifa_addr)->sin_addr.s_addr, mask);
    }
    freeifaddrs(list);
}
#endif

std::vector<Addr> LocalAddrs(uint16_t port) {
    std::vector<Addr> out;
    ForEachIfAddr([&](uint32_t ip, uint32_t) {
        if (UsableIp(ip)) out.push_back(Addr{ip, port});
    });
    return out;
}

std::vector<Addr> BroadcastAddrs(uint16_t port) {
    std::vector<Addr> out;
    ForEachIfAddr([&](uint32_t ip, uint32_t mask) {
        if (UsableIp(ip) && mask) out.push_back(Addr{ip | ~mask, port});
    });
    out.push_back(Addr{0xffffffffu, port});
    return out;
}

std::vector<Addr> SubnetHostAddrs(uint16_t port, size_t maxPerSubnet) {
    std::vector<Addr> out;
    ForEachIfAddr([&](uint32_t ip, uint32_t mask) {
        if (!UsableIp(ip) || !mask) return;
        uint32_t m = ntohl(mask), net = ntohl(ip) & m, count = ~m;  // count = host part size (e.g. 255 for /24)
        if (count < 2 || count - 1 > maxPerSubnet) return;
        for (uint32_t h = 1; h < count; h++)
            if ((net | h) != ntohl(ip)) out.push_back(Addr{htonl(net | h), port});
    });
    return out;
}

bool OnLocalSubnet(uint32_t ip) {
    if (((const uint8_t*)&ip)[0] == 127) return true;
    bool hit = false;
    ForEachIfAddr([&](uint32_t ifIp, uint32_t mask) {
        if (UsableIp(ifIp) && mask && (ip & mask) == (ifIp & mask)) hit = true;
    });
    return hit;
}

bool IsPrivateIp(uint32_t ip) {
    const uint8_t* b = (const uint8_t*)&ip;
    return b[0] == 127 || b[0] == 10 || (b[0] == 172 && (b[1] & 0xf0) == 16) || (b[0] == 192 && b[1] == 168) ||
           (b[0] == 169 && b[1] == 254) || (b[0] == 100 && (b[1] & 0xc0) == 64);
}

bool NetInit() {
#ifdef _WIN32
    WSADATA w;
    return WSAStartup(MAKEWORD(2, 2), &w) == 0;
#else
    return true;
#endif
}

bool UdpSocket::Open(uint16_t port, bool broadcast) {
    s_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s_ == kBadSocket) return false;
    int bufSize = 8 << 20;
    setsockopt(s_, SOL_SOCKET, SO_RCVBUF, (const char*)&bufSize, sizeof bufSize);
    setsockopt(s_, SOL_SOCKET, SO_SNDBUF, (const char*)&bufSize, sizeof bufSize);
    if (broadcast) {
        int on = 1;
        setsockopt(s_, SOL_SOCKET, SO_BROADCAST, (const char*)&on, sizeof on);
    }
#ifdef _WIN32
    BOOL off = FALSE;
    DWORD ret = 0;
    WSAIoctl(s_, SIO_UDP_CONNRESET, &off, sizeof off, nullptr, 0, &ret, nullptr, nullptr);
#endif
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = INADDR_ANY;
    if (bind(s_, (sockaddr*)&a, sizeof a) != 0) {
        Close();
        return false;
    }
    return true;
}

uint16_t UdpSocket::Port() const {
    sockaddr_in a{};
    socklen_t len = sizeof a;
    getsockname(s_, (sockaddr*)&a, &len);
    return ntohs(a.sin_port);
}

bool UdpSocket::SendTo(const Addr& to, const void* data, size_t n) {
    if (s_ == kBadSocket) return false;
    sockaddr_in s = to.Sock();
    return sendto(s_, (const char*)data, (int)n, 0, (const sockaddr*)&s, sizeof s) == (int)n;
}

int UdpSocket::RecvFrom(void* buf, size_t cap, Addr* from, int timeoutMs) {
    if (s_ == kBadSocket) return -1;
#ifdef _WIN32
    WSAPOLLFD pfd{s_, POLLRDNORM, 0};
    if (WSAPoll(&pfd, 1, timeoutMs) <= 0) return -1;
#else
    pollfd pfd{s_, POLLIN, 0};
    if (poll(&pfd, 1, timeoutMs) <= 0) return -1;
#endif
    sockaddr_in s{};
    socklen_t len = sizeof s;
    int n = (int)recvfrom(s_, (char*)buf, (int)cap, 0, (sockaddr*)&s, &len);
    if (n <= 0) return -1;
    *from = Addr::From(s);
    return n;
}

void UdpSocket::Close() {
    if (s_ == kBadSocket) return;
#ifdef _WIN32
    closesocket(s_);
#else
    close(s_);
#endif
    s_ = kBadSocket;
}

}  // namespace flux
