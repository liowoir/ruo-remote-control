// Web gateway: lets a browser (an iPad's Safari) be a client of this host.
//
// The host listens on 127.0.0.1 only (plain HTTP + WebSocket); `tailscale serve` puts HTTPS with a real certificate in
// front of it and tells us which tailnet user is calling (Tailscale-User-Login header). A browser is a "virtual
// client": it gets video (H.264 re-wrapped as AVCC for WebCodecs), the host's sound (decoded to PCM), the same
// CONTROL / BULK messages as every other client, and its input arrives as those same messages.
#pragma once
#include "../core/host.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

struct OpusDecoder;

namespace flux {

class WebGate {
public:
    struct Policy {
        bool enabled = true;
        bool owned = false;               // the PC is bound to a Google account: only that account's tailnet login may enter
        std::string ownerEmail;           // lower case
        std::vector<std::string> users;   // extra tailnet logins that may enter (host.ini web_users, comma separated)
        std::string password;             // password login (only while the PC is not bound to an account)
    };
    struct Info { std::string name, id, version; };
    struct Hooks {
        std::function<Policy()> policy;
        std::function<Info()> info;
        std::function<bool(uint32_t id, const std::string& name)> join;  // register as a client; false = refuse
        std::function<void(uint32_t id)> leave;
        std::function<void(uint32_t id, uint8_t stream, const uint8_t* m, size_t n)> message;
        std::function<void(uint32_t id, const uint8_t* p, size_t n)> fast;
        std::function<void()> requestKey;
        std::function<void(uint32_t kbps)> bitrate;  // lowest target over the browsers (0 = none connected)
        // Signed control (core/trust.h): is this browser (its random token) approved? Returns 0 = yes / not in use,
        // 7 = not yet (an approval request was made; *code is what both screens show).
        std::function<int(const std::string& token, const std::string& user, std::string* code)> browser;
        bool oneWay = false;  // RRC_ows: no list of the other computers
    };

    bool Start(uint16_t port, Hooks h);
    void Stop();
    size_t Count();
    // The sink side (HostEndpoint::SetVirtualSink).
    void OnVideo(const EncodedFrame& f);
    void OnMessage(uint32_t id, uint8_t stream, const Writer& w);
    void OnFast(uint32_t id, const Writer& w);

    // Publishes the local port over the tailnet with HTTPS (`tailscale serve`); returns the https URL ('' if Tailscale
    // is not there / not ready, or HTTPS certificates are not enabled for the tailnet).
    static std::string EnsureTailscaleServe(uint16_t localPort, uint16_t httpsPort, std::string* why);
    static bool IsWebId(uint32_t id) { return (id & 0xff000000u) == 0x7e000000u; }

private:
    struct Client;
    struct Msg {
        std::vector<uint8_t> data;
        bool video = false;
        uint8_t op = 2;  // WebSocket opcode (2 = binary, 9 = ping, 8 = close)
    };
    struct Client {
        ~Client();  // the sound decoder goes with the last user of the client
        uint32_t id = 0;
        uintptr_t sock = ~(uintptr_t)0;
        std::string user, remote;
        std::atomic<bool> authed{false}, dead{false}, audio{true};
        std::mutex mu;
        std::condition_variable cv;
        std::deque<Msg> q;
        size_t videoBytes = 0, videoFrames = 0, queuedBytes = 0;
        std::vector<uint8_t> cursor;  // latest cursor position datagram (latest wins)
        bool cursorDirty = false;
        bool needKey = true;          // drop deltas until a key frame (new client / after a drop)
        std::vector<uint8_t> sentAvcc;
        uint32_t maxKbps = 20000, kbps = 20000;
        uint64_t lastCalmUs = 0, lastDropUs = 0, lastKeyAskUs = 0;
        uint64_t lastRxUs = 0;
        OpusDecoder* opus = nullptr;
        std::thread writer;
    };

    void AcceptLoop();
    void Serve(std::shared_ptr<Client> c);
    bool Authorize(const std::string& tsUser, const std::string& password, int* reason);
    void Enqueue(Client& c, std::vector<uint8_t>&& data, bool video);
    void WriterLoop(std::shared_ptr<Client> c);
    void UpdateBitrate();
    std::vector<std::shared_ptr<Client>> Snapshot(uint32_t id);

    Hooks h_;
    uintptr_t listen_ = ~(uintptr_t)0;
    std::atomic<bool> running_{false};
    std::thread accept_;
    std::mutex mu_;
    std::map<uint32_t, std::shared_ptr<Client>> clients_;
    std::atomic<int> active_{0};
    std::atomic<uint32_t> nextId_{1};
    std::mutex avMu_;
    std::vector<uint8_t> sps_, pps_;
    // password login brake
    std::mutex failMu_;
    std::vector<uint64_t> failUs_;
    uint64_t blockedUntilUs_ = 0;
};

// IPv4 addresses (100.x) of the other computers on this PC's tailnet that are online; empty without Tailscale.
std::vector<std::string> TailscalePeerIps();

}  // namespace flux
