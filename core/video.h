#pragma once
#include "protocol.h"
#include <cstdint>
#include <functional>
#include <map>
#include <vector>

namespace flux {

// Host side: cut one encoded frame into FEC-protected shards (unencrypted CH_VIDEO payloads).
struct EncodedFrame {
    const uint8_t* data;
    size_t len;
    uint32_t frameId;
    uint8_t flags;         // proto::VideoFlags
    uint32_t recoverFrom;  // with VF_RECOVERY
    uint64_t captureUs;
};
std::vector<std::vector<uint8_t>> PacketizeFrame(const EncodedFrame& f, double fecRatio);

// Client side: collect shards, repair with FEC, hand out frames in order and decide what is safe to decode.
class VideoAssembler {
public:
    struct Frame {
        uint32_t id = 0;
        std::vector<uint8_t> data;
        uint8_t flags = 0;
        uint64_t captureUs = 0, completeUs = 0;
    };
    struct Callbacks {
        std::function<void(Frame&&)> onFrame;            // decodable, in order
        std::function<void(uint32_t firstLost)> onLoss;  // send CH_LOSS (called again while not recovered)
    };
    explicit VideoAssembler(Callbacks cb) : cb_(std::move(cb)) {}

    void OnShard(const uint8_t* p, size_t n, uint64_t nowUs);
    void Tick(uint64_t nowUs, uint32_t rttUs);
    void RequestKeyframe();  // e.g. after a decoder error
    // Interval stats for CH_FEEDBACK; resets the counters.
    proto::Feedback TakeFeedback(uint64_t nowUs);
    bool Broken() const { return broken_; }

private:
    struct Block {
        uint8_t k = 0, m = 0;
        uint16_t shardSize = 0;
        std::vector<uint8_t> buf;  // (k+m) * shardSize
        std::vector<bool> have;
        int got = 0;
        bool done = false;
    };
    struct Partial {
        uint32_t len = 0;
        uint8_t flags = 0;
        uint32_t recoverFrom = 0;
        uint64_t captureUs = 0, firstUs = 0, completeUs = 0;
        std::vector<Block> blocks;
        int blocksDone = 0;
        std::vector<uint8_t> data;
        bool complete = false, delivered = false;
    };
    void Flush(uint64_t nowUs);
    void Deliver(uint32_t id, Partial& p);
    void Finish(Partial& p);
    void MarkLost(uint32_t id, uint64_t nowUs);

    Callbacks cb_;
    std::map<uint32_t, Partial> frames_;
    bool started_ = false;
    uint32_t lastDone_ = 0;  // newest frame delivered or given up on
    bool broken_ = true;     // nothing decodable until a keyframe
    uint32_t brokenFrom_ = 0xffffffffu;
    uint64_t lastLossSentUs_ = 0;
    uint32_t rttUs_ = 30000;

    // feedback accounting
    uint32_t lastComplete_ = 0;
    uint32_t shardsExpected_ = 0, shardsLost_ = 0, bytes_ = 0;
    uint16_t dropped_ = 0;
    int64_t delaySum_ = 0;
    uint32_t delayCount_ = 0;
    int64_t minDelay_ = INT64_MAX, nextMin_ = INT64_MAX;
    uint64_t minWindowStartUs_ = 0, lastFeedbackUs_ = 0;
};

}  // namespace flux
