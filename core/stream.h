// Reliable, ordered message stream over the sealed UDP channel.
// Selective ACKs, fast retransmit and RTO; the bulk stream adds AIMD congestion control so a
// big file copy backs off instead of starving the video.
#pragma once
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <vector>

namespace flux {

class ReliableStream {
public:
    // Sends one sealed packet on CH_STREAM / CH_ACK; payload already starts with the stream id.
    using RawSend = std::function<void(uint8_t channel, const uint8_t* payload, size_t n)>;
    using Deliver = std::function<void(const uint8_t* msg, size_t n)>;

    ReliableStream(uint8_t id, bool bulk, RawSend send) : id_(id), bulk_(bulk), send_(std::move(send)) {}

    void Send(const void* msg, size_t n);
    size_t QueuedBytes();  // not yet acknowledged; the file engine uses this for backpressure
    void OnData(const uint8_t* p, size_t n, const Deliver& deliver);  // p points after the stream byte
    void OnAck(const uint8_t* p, size_t n);
    void Tick(uint64_t nowUs, uint32_t rttUs);
    // How much an incoming peer may make us hold: the longest message, and how many packets past a gap are kept.
    // A longer message is skipped (never delivered); the stream itself goes on. Small until the peer has logged in.
    void SetReceiveLimits(size_t maxMessage, uint32_t window) {
        maxMessage_ = maxMessage;
        window_ = window;
    }
    double Cwnd() const { return cwnd_; }

private:
    struct Pkt {
        std::vector<uint8_t> data;  // [stream][seq][flags][payload]
        uint64_t sentUs = 0;
        int sends = 0;
    };
    void PumpLocked(uint64_t nowUs);
    void OnLossLocked(uint64_t nowUs);
    void SendAckLocked();

    const uint8_t id_;
    const bool bulk_;
    RawSend send_;

    std::mutex mu_;
    // sender
    uint32_t nextSeq_ = 0;
    std::deque<std::pair<uint32_t, Pkt>> queue_;  // not sent yet
    std::map<uint32_t, Pkt> inflight_;
    size_t queuedBytes_ = 0;
    double cwnd_ = 32;
    bool slowStart_ = true;
    double rttEwma_ = 0, minRtt_ = 1e12;
    uint64_t minRttResetUs_ = 0, lastDelayCheckUs_ = 0;
    uint64_t lastCutUs_ = 0;
    uint32_t rttUs_ = 50000;
    uint32_t highestAcked_ = 0;
    bool anyAcked_ = false;
    // receiver
    uint32_t expected_ = 0;
    std::map<uint32_t, std::vector<uint8_t>> pending_;  // [flags][payload]
    std::vector<uint8_t> assembling_;
    bool skipping_ = false;  // the current message is over the limit: drop the rest of it
    std::atomic<size_t> maxMessage_{64u << 20};
    std::atomic<uint32_t> window_{16384};
    int unacked_ = 0;
    uint64_t lastAckUs_ = 0;
};

}  // namespace flux
