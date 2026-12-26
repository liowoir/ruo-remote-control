#include "video.h"
#include "bytes.h"
#include "fec.h"
#include "platform.h"
#include <algorithm>
#include <cmath>
#include <memory>

namespace flux {

static constexpr int kMaxK = 180;

static void WriteHeader(uint8_t* h, const proto::VideoShardHeader& v) {
    Put32(h, v.frameId);
    Put32(h + 4, v.frameLen);
    h[8] = v.block;
    h[9] = v.blocks;
    h[10] = v.shard;
    h[11] = v.k;
    h[12] = v.m;
    h[13] = v.flags;
    Put16(h + 14, v.shardSize);
    Put32(h + 16, v.recoverFrom);
    Put64(h + 20, v.captureUs);
}

static bool ReadHeader(const uint8_t* h, size_t n, proto::VideoShardHeader* v) {
    if (n < proto::kVideoHdr) return false;
    v->frameId = Get32(h);
    v->frameLen = Get32(h + 4);
    v->block = h[8];
    v->blocks = h[9];
    v->shard = h[10];
    v->k = h[11];
    v->m = h[12];
    v->flags = h[13];
    v->shardSize = Get16(h + 14);
    v->recoverFrom = Get32(h + 16);
    v->captureUs = Get64(h + 20);
    return v->blocks > 0 && v->block < v->blocks && v->k > 0 && v->shard < v->k + v->m && v->shardSize > 0 &&
           v->shardSize <= proto::kMaxShard && (int)v->k + v->m <= 255 &&
           v->frameLen <= (uint32_t)v->blocks * 255u * (uint32_t)proto::kMaxShard;  // can't be longer than its packets
}

std::vector<std::vector<uint8_t>> PacketizeFrame(const EncodedFrame& f, double fec) {
    std::vector<std::vector<uint8_t>> out;
    size_t totalShards = (f.len + proto::kMaxShard - 1) / proto::kMaxShard;
    if (totalShards == 0) totalShards = 1;
    size_t blocks = (totalShards + kMaxK - 1) / kMaxK;
    size_t blockLen = (f.len + blocks - 1) / blocks;
    proto::VideoShardHeader h{};
    h.frameId = f.frameId;
    h.frameLen = (uint32_t)f.len;
    h.blocks = (uint8_t)blocks;
    h.flags = f.flags;
    h.recoverFrom = f.recoverFrom;
    h.captureUs = f.captureUs;
    std::vector<uint8_t> pad;
    for (size_t b = 0; b < blocks; b++) {
        size_t off = b * blockLen;
        size_t len = std::min(blockLen, f.len - std::min(off, f.len));
        int k = (int)std::max<size_t>(1, (len + proto::kMaxShard - 1) / proto::kMaxShard);
        size_t shardSize = std::max<size_t>(1, (len + k - 1) / k);
        // At least 2 parity shards: with only 1, a small frame dies whenever two of its few packets do.
        int m = std::max(2, (int)std::ceil(k * fec));
        m = std::min(m, 255 - k);
        h.block = (uint8_t)b;
        h.k = (uint8_t)k;
        h.m = (uint8_t)m;
        h.shardSize = (uint16_t)shardSize;
        // Data shards point into the frame; the (short) last one is zero padded.
        pad.assign((size_t)k * shardSize, 0);
        memcpy(pad.data(), f.data + off, len);
        std::vector<const uint8_t*> data(k);
        for (int i = 0; i < k; i++) data[i] = pad.data() + (size_t)i * shardSize;
        size_t base = out.size();
        out.resize(base + k + m);
        std::vector<uint8_t*> parity(m);
        for (int i = 0; i < k + m; i++) {
            auto& pkt = out[base + i];
            pkt.resize(proto::kVideoHdr + shardSize);
            h.shard = (uint8_t)i;
            WriteHeader(pkt.data(), h);
            if (i < k) memcpy(pkt.data() + proto::kVideoHdr, data[i], shardSize);
            else parity[i - k] = pkt.data() + proto::kVideoHdr;
        }
        ReedSolomon::Encode(k, m, shardSize, data.data(), parity.data());
    }
    // Interleave blocks so a burst loss spreads across blocks instead of wiping one out.
    if (blocks > 1) {
        std::vector<std::vector<uint8_t>> mixed;
        mixed.reserve(out.size());
        std::vector<size_t> start, count;
        size_t pos = 0;
        for (size_t b = 0; b < blocks; b++) {
            proto::VideoShardHeader v;
            ReadHeader(out[pos].data(), out[pos].size(), &v);
            start.push_back(pos);
            count.push_back((size_t)v.k + v.m);
            pos += (size_t)v.k + v.m;
        }
        for (size_t i = 0; mixed.size() < out.size(); i++)
            for (size_t b = 0; b < blocks; b++)
                if (i < count[b]) mixed.push_back(std::move(out[start[b] + i]));
        out.swap(mixed);
    }
    return out;
}

void VideoAssembler::OnShard(const uint8_t* p, size_t n, uint64_t nowUs) {
    proto::VideoShardHeader h;
    if (!ReadHeader(p, n, &h) || n - proto::kVideoHdr < h.shardSize) return;
    bytes_ += (uint32_t)n;
    if (started_ && (int32_t)(h.frameId - lastDone_) <= 0) {
        // Late shard of a frame already handed out: only note it for the loss statistics.
        auto it = frames_.find(h.frameId);
        if (it != frames_.end() && h.block < it->second.blocks.size()) {
            Block& b = it->second.blocks[h.block];
            if (h.shard < b.have.size()) b.have[h.shard] = true;
        }
        return;
    }
    if (started_ && h.frameId - lastDone_ > 1000) return;           // nonsense
    if (frames_.size() >= 400 && !frames_.count(h.frameId)) frames_.erase(frames_.begin());  // never hoard
    Partial& f = frames_[h.frameId];
    if (f.blocks.empty()) {
        f.len = h.frameLen;
        f.flags = h.flags;
        f.recoverFrom = h.recoverFrom;
        f.captureUs = h.captureUs;
        f.firstUs = nowUs;
        f.blocks.resize(h.blocks);
    }
    if (h.blocks != f.blocks.size() || h.frameLen != f.len) return;
    Block& b = f.blocks[h.block];
    if (b.buf.empty()) {
        b.k = h.k;
        b.m = h.m;
        b.shardSize = h.shardSize;
        b.buf.resize((size_t)(h.k + h.m) * h.shardSize);
        b.have.assign(h.k + h.m, false);
    }
    if (b.k != h.k || b.m != h.m || b.shardSize != h.shardSize || b.have[h.shard]) return;
    if (b.done) {  // parity arriving after the block was already rebuilt: not lost, just not needed
        b.have[h.shard] = true;
        return;
    }
    memcpy(&b.buf[(size_t)h.shard * b.shardSize], p + proto::kVideoHdr, b.shardSize);
    b.have[h.shard] = true;
    if (++b.got < b.k) return;

    std::vector<uint8_t*> ptrs(b.k + b.m);
    for (int i = 0; i < b.k + b.m; i++) ptrs[i] = &b.buf[(size_t)i * b.shardSize];
    std::unique_ptr<bool[]> present(new bool[b.k + b.m]);
    for (int i = 0; i < b.k + b.m; i++) present[i] = b.have[i];
    if (!ReedSolomon::Reconstruct(b.k, b.m, b.shardSize, ptrs.data(), present.get())) return;
    size_t blockLen = (f.len + f.blocks.size() - 1) / f.blocks.size();
    size_t off = (size_t)h.block * blockLen;
    size_t len = std::min(blockLen, (size_t)f.len - std::min<size_t>(off, f.len));
    if (len > (size_t)b.k * b.shardSize) return;  // the header claims more than was sent: never complete
    if (f.data.empty()) f.data.resize(f.len);     // only once real data is there
    if (len) memcpy(f.data.data() + off, b.buf.data(), len);
    b.done = true;
    if (++f.blocksDone < (int)f.blocks.size()) return;
    f.complete = true;
    f.completeUs = nowUs;
    if (!started_ || (int32_t)(h.frameId - lastComplete_) > 0) lastComplete_ = h.frameId;
    // One-way delay (plus an unknown constant clock offset) -> queueing delay above the running minimum.
    int64_t d = (int64_t)nowUs - (int64_t)f.captureUs;
    if (nowUs - minWindowStartUs_ > 5000000) {
        minDelay_ = std::min(nextMin_, d);
        nextMin_ = INT64_MAX;
        minWindowStartUs_ = nowUs;
    }
    nextMin_ = std::min(nextMin_, d);
    minDelay_ = std::min(minDelay_, d);
    delaySum_ += d - minDelay_;
    delayCount_++;
    Flush(nowUs);
}

void VideoAssembler::Finish(Partial& p) {
    for (auto& b : p.blocks) {
        if (b.have.empty()) continue;  // never saw it: counted through the frame gap instead
        shardsExpected_ += b.k + b.m;
        int got = 0;
        for (bool x : b.have) got += x;
        shardsLost_ += (b.k + b.m) - got;
    }
}

void VideoAssembler::Deliver(uint32_t id, Partial& p) {
    // Keep the block bookkeeping ~100 ms (see Tick) so late shards still count as received; drop the payload.
    p.delivered = true;
    for (auto& b : p.blocks) std::vector<uint8_t>().swap(b.buf);
    bool key = p.flags & proto::VF_KEY;
    bool recovery = (p.flags & proto::VF_RECOVERY) && broken_ && brokenFrom_ != 0xffffffffu &&
                    (int32_t)(p.recoverFrom - brokenFrom_) <= 0;
    if (broken_ && !key && !recovery) return;  // would decode garbage; keep waiting
    if (broken_) FDBG("video recovered at frame %u (%s)", id, key ? "keyframe" : "reference invalidation");
    broken_ = false;
    brokenFrom_ = 0xffffffffu;
    Frame out;
    out.id = id;
    out.data = std::move(p.data);
    out.flags = p.flags;
    out.captureUs = p.captureUs;
    out.completeUs = p.completeUs;
    if (cb_.onFrame) cb_.onFrame(std::move(out));
}

void VideoAssembler::MarkLost(uint32_t id, uint64_t nowUs) {
    dropped_++;
    if (!broken_) {
        broken_ = true;
        brokenFrom_ = id;
        lastLossSentUs_ = nowUs;
        if (cb_.onLoss) cb_.onLoss(id);
    }
}

void VideoAssembler::Flush(uint64_t nowUs) {
    for (;;) {
        if (!started_) {
            // Start at the first completed frame; it must be a keyframe to be shown.
            auto it = std::find_if(frames_.begin(), frames_.end(), [](auto& kv) { return kv.second.complete; });
            if (it == frames_.end()) return;
            started_ = true;
            lastDone_ = it->first - 1;
        }
        uint32_t next = lastDone_ + 1;
        auto it = frames_.find(next);
        if (it != frames_.end() && it->second.complete) {
            Deliver(next, it->second);
            lastDone_ = next;
            continue;
        }
        // Is a later frame complete? Then 'next' is lost unless it is still trickling in (small reorder grace).
        auto later = std::find_if(frames_.upper_bound(next), frames_.end(), [](auto& kv) { return kv.second.complete; });
        if (later == frames_.end()) return;
        bool young = it != frames_.end() && nowUs - later->second.completeUs < 6000;
        if (young) return;
        if (it != frames_.end()) {
            Finish(it->second);
            frames_.erase(it);
        }
        MarkLost(next, nowUs);
        lastDone_ = next;
    }
}

void VideoAssembler::Tick(uint64_t nowUs, uint32_t rttUs) {
    rttUs_ = rttUs;
    Flush(nowUs);
    for (auto it = frames_.begin(); it != frames_.end();) {
        auto& f = it->second;
        bool old = (int32_t)(it->first - lastDone_) <= 0;
        if (old && f.delivered && nowUs - f.completeUs > 100000) {  // stats window over: account and forget
            Finish(f);
            it = frames_.erase(it);
        } else if (old && !f.delivered && nowUs - f.firstUs > 500000) {  // partial that can never finish
            it = frames_.erase(it);
        } else {
            ++it;
        }
    }
    if (broken_ && cb_.onLoss && nowUs - lastLossSentUs_ > std::max<uint64_t>(rttUs_ + 10000, 30000)) {
        lastLossSentUs_ = nowUs;
        cb_.onLoss(brokenFrom_);
    }
}

void VideoAssembler::RequestKeyframe() {
    broken_ = true;
    brokenFrom_ = 0xffffffffu;  // host answers 0xffffffff with an IDR
    lastLossSentUs_ = 0;
}

proto::Feedback VideoAssembler::TakeFeedback(uint64_t nowUs) {
    proto::Feedback fb{};
    fb.lastFrame = lastComplete_;
    fb.shardsExpected = shardsExpected_;
    fb.shardsLost = shardsLost_;
    fb.framesDropped = dropped_;
    fb.bytesRecv = bytes_;
    fb.queueDelayUs = delayCount_ ? (int32_t)(delaySum_ / delayCount_) : 0;
    fb.intervalMs = (uint16_t)std::min<uint64_t>(65535, lastFeedbackUs_ ? (nowUs - lastFeedbackUs_) / 1000 : 100);
    lastFeedbackUs_ = nowUs;
    shardsExpected_ = shardsLost_ = bytes_ = 0;
    dropped_ = 0;
    delaySum_ = 0;
    delayCount_ = 0;
    return fb;
}

}  // namespace flux
