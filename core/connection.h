#pragma once
#include "bytes.h"
#include "crypto.h"
#include "protocol.h"
#include "stream.h"
#include "transport.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <thread>

namespace flux {

// Bitrate + FEC decisions from the client's CH_FEEDBACK (delay-based, loss-aware).
class RateController {
public:
    void Init(uint32_t startKbps, uint32_t maxKbps);
    void SetMax(uint32_t maxKbps);
    // Floor the adaptation never goes under (user setting): a static screen sends little, and the bitrate must
    // still be there the moment something moves -- otherwise the picture smears and "pumps" back into focus.
    void SetMin(uint32_t minKbps);
    void SetFixed(bool fixed) { fixed_ = fixed; if (fixed) target_ = max_; }
    bool OnFeedback(const proto::Feedback& fb, uint64_t nowUs);  // true if the target changed
    uint32_t TargetKbps() const { return target_; }
    double FecRatio() const { return fec_; }

private:
    uint32_t target_ = 20000, max_ = 50000, min_ = 1500, userMin_ = 0;
    double lossEwma_ = 0, fec_ = 0.10;
    bool fixed_ = false;
    uint64_t lastDecreaseUs_ = 0, lastIncreaseUs_ = 0;
};

// One encrypted session with a peer. Shared by host and client.
class Connection {
public:
    struct Callbacks {
        std::function<void(uint8_t stream, const uint8_t* msg, size_t n)> onMessage;
        std::function<void(uint8_t channel, const uint8_t* p, size_t n)> onPacket;  // video, feedback, loss, fast...
    };

    Connection(Transport* tr, bool isHost, uint32_t connId, const uint8_t sendKey[32], const uint8_t recvKey[32], const Path& path);
    ~Connection();
    void SetCallbacks(Callbacks cb) { cb_ = std::move(cb); }
    // Host side: a peer that has not logged in yet may only make us buffer what a login message needs.
    void SetLoggedIn(bool yes) {
        for (auto& s : streams_) s->SetReceiveLimits(yes ? 64u << 20 : 128u << 10, yes ? 16384 : 256);
    }

    void Send(uint8_t channel, const void* p, size_t n);  // sealed and sent now
    void SendPaced(uint8_t channel, std::vector<uint8_t> payload);
    void SendMessage(uint8_t stream, const void* p, size_t n);
    void SendMessage(uint8_t stream, const Writer& w) { SendMessage(stream, w.data(), w.size()); }
    size_t BulkQueued() { return streams_[proto::STREAM_BULK]->QueuedBytes(); }
    void SetPaceRate(uint64_t bytesPerSec) { paceRate_ = bytesPerSec; }
    size_t PacerBacklog();

    // Network thread. Returns false if the packet did not authenticate.
    bool OnSealed(const uint8_t* pkt, size_t n, const Path& from, uint64_t nowUs);
    void Tick(uint64_t nowUs);

    uint32_t Id() const { return id_; }
    Path GetPath();
    void SetPath(const Path& p) { std::lock_guard<std::mutex> lk(pathMu_); path_ = p; }
    uint32_t RttUs() const { return srttUs_; }
    int64_t ClockOffsetUs() const { return offsetUs_; }  // peer clock minus our clock
    uint64_t LastRecvUs() const { return lastRecvUs_; }

    RateController rate;  // host side only

private:
    void PacerLoop();

    Transport* tr_;
    const bool isHost_;
    const uint32_t id_;
    SealBox box_;
    std::mutex pathMu_;
    Path path_;
    Callbacks cb_;
    std::unique_ptr<ReliableStream> streams_[proto::kStreamCount];

    std::atomic<uint64_t> lastRecvUs_{0};
    std::atomic<uint32_t> srttUs_{30000};
    std::atomic<int64_t> offsetUs_{0};
    uint32_t minRttUs_ = UINT32_MAX;
    uint64_t lastPingUs_ = 0;

    std::thread pacer_;
    std::mutex pmu_;
    std::condition_variable pcv_;
    std::deque<std::pair<uint8_t, std::vector<uint8_t>>> pq_;
    std::atomic<uint64_t> paceRate_{40'000'000 / 8 * 3};
    bool stop_ = false;
};

}  // namespace flux
