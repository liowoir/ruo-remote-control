#include "stream.h"
#include "bytes.h"
#include "platform.h"
#include "protocol.h"
#include <algorithm>

namespace flux {

static constexpr size_t kFrag = 1100;

void ReliableStream::Send(const void* msg, size_t n) {
    const uint8_t* p = (const uint8_t*)msg;
    std::lock_guard<std::mutex> lk(mu_);
    size_t off = 0;
    do {
        size_t take = std::min(kFrag, n - off);
        Pkt pkt;
        pkt.data.resize(6 + take);
        pkt.data[0] = id_;
        Put32(&pkt.data[1], nextSeq_);
        pkt.data[5] = (off == 0 ? 1 : 0) | (off + take == n ? 2 : 0);
        memcpy(&pkt.data[6], p + off, take);
        queuedBytes_ += take;
        queue_.emplace_back(nextSeq_++, std::move(pkt));
        off += take;
    } while (off < n);
    PumpLocked(NowUs());
}

size_t ReliableStream::QueuedBytes() {
    std::lock_guard<std::mutex> lk(mu_);
    return queuedBytes_;
}

void ReliableStream::PumpLocked(uint64_t nowUs) {
    size_t limit = bulk_ ? (size_t)cwnd_ : 4096;
    while (!queue_.empty() && inflight_.size() < limit) {
        auto [seq, pkt] = std::move(queue_.front());
        queue_.pop_front();
        pkt.sentUs = nowUs;
        pkt.sends = 1;
        send_(proto::CH_STREAM, pkt.data.data(), pkt.data.size());
        inflight_.emplace(seq, std::move(pkt));
    }
}

void ReliableStream::OnLossLocked(uint64_t nowUs) {
    // Wi-Fi drops packets without congestion, so loss only trims the window gently (once per RTT);
    // the real congestion signal is queueing delay, see OnAck.
    if (!bulk_ || nowUs - lastCutUs_ < rttUs_) return;
    lastCutUs_ = nowUs;
    slowStart_ = false;
    cwnd_ = std::max(8.0, cwnd_ * 0.85);
}

void ReliableStream::OnAck(const uint8_t* p, size_t n) {
    if (n < 12) return;
    uint32_t cum = Get32(p);
    uint64_t bits = Get64(p + 4);
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t now = NowUs();
    auto acked = [&](std::map<uint32_t, Pkt>::iterator it) {
        queuedBytes_ -= std::min(queuedBytes_, it->second.data.size() - 6);
        if (bulk_) {
            if (it->second.sends == 1) {  // RTT sample (Karn: never from retransmitted packets)
                double s = (double)(now - it->second.sentUs);
                rttEwma_ = rttEwma_ == 0 ? s : rttEwma_ * 0.9 + s * 0.1;
                if (now - minRttResetUs_ > 10000000) {
                    minRtt_ = s;
                    minRttResetUs_ = now;
                }
                minRtt_ = std::min(minRtt_, s);
            }
            cwnd_ += slowStart_ ? 1.0 : 2.0 / cwnd_;
        }
        if (!anyAcked_ || (int32_t)(it->first - highestAcked_) > 0) highestAcked_ = it->first;
        anyAcked_ = true;
        return inflight_.erase(it);
    };
    for (auto it = inflight_.begin(); it != inflight_.end() && (int32_t)(it->first - cum) < 0;) it = acked(it);
    for (int i = 0; i < 64 && bits; i++, bits >>= 1)
        if (bits & 1) {
            auto it = inflight_.find(cum + 1 + i);
            if (it != inflight_.end()) acked(it);
        }
    // Fast retransmit: anything 3+ packets behind the newest acknowledged one is presumed lost.
    bool lost = false;
    for (auto& [seq, pkt] : inflight_) {
        if ((int32_t)(highestAcked_ - seq) < 3) break;
        if (now - pkt.sentUs < rttUs_ + 5000) continue;
        pkt.sentUs = now;
        pkt.sends++;
        send_(proto::CH_STREAM, pkt.data.data(), pkt.data.size());
        lost = true;
    }
    if (lost) OnLossLocked(now);
    // LEDBAT-style: hold extra queueing delay under ~15 ms so file copies yield to the video stream.
    if (bulk_ && rttEwma_ > 0 && now - lastDelayCheckUs_ > std::max<double>(rttEwma_, 5000)) {
        lastDelayCheckUs_ = now;
        if (rttEwma_ - minRtt_ > 15000) {
            slowStart_ = false;
            cwnd_ = std::max(8.0, cwnd_ * 0.85);
        }
    }
    if (bulk_) cwnd_ = std::min(cwnd_, 8192.0);
    PumpLocked(now);
}

void ReliableStream::Tick(uint64_t nowUs, uint32_t rttUs) {
    std::lock_guard<std::mutex> lk(mu_);
    rttUs_ = std::max<uint32_t>(rttUs, 2000);
    uint64_t rto = std::min<uint64_t>(1000000, rttUs_ * 2 + 20000);
    int budget = 256;
    bool timedOut = false;
    for (auto& [seq, pkt] : inflight_) {
        uint64_t backoff = rto << std::min(pkt.sends - 1, 4);
        if (nowUs - pkt.sentUs < backoff) continue;
        pkt.sentUs = nowUs;
        pkt.sends++;
        send_(proto::CH_STREAM, pkt.data.data(), pkt.data.size());
        timedOut = true;
        if (--budget == 0) break;
    }
    if (timedOut) OnLossLocked(nowUs);
    PumpLocked(nowUs);
    if (unacked_ > 0 && nowUs - lastAckUs_ > 2000) SendAckLocked();
}

void ReliableStream::SendAckLocked() {
    uint8_t ack[13];
    ack[0] = id_;
    uint64_t bits = 0;
    for (auto& [s, _] : pending_) {
        uint32_t d = s - expected_ - 1;
        if (d >= 64) break;
        bits |= 1ull << d;
    }
    Put32(ack + 1, expected_);
    Put64(ack + 5, bits);
    send_(proto::CH_ACK, ack, sizeof ack);
    unacked_ = 0;
    lastAckUs_ = NowUs();
}

void ReliableStream::OnData(const uint8_t* p, size_t n, const Deliver& deliver) {
    if (n < 5) return;
    uint32_t seq = Get32(p);
    std::vector<std::vector<uint8_t>> ready;
    {
        std::lock_guard<std::mutex> lk(mu_);
        uint32_t ahead = seq - expected_;
        bool inOrder = seq == expected_;
        const uint32_t window = window_;
        if (ahead < window && !pending_.count(seq)) pending_[seq].assign(p + 4, p + n);
        for (auto it = pending_.find(expected_); it != pending_.end(); it = pending_.find(expected_)) {
            uint8_t flags = it->second[0];
            if (flags & 1) {
                assembling_.clear();
                skipping_ = false;
            }
            if (!skipping_ && assembling_.size() + it->second.size() > maxMessage_) {
                skipping_ = true;
                std::vector<uint8_t>().swap(assembling_);
            }
            if (!skipping_) assembling_.insert(assembling_.end(), it->second.begin() + 1, it->second.end());
            if (flags & 2) {
                if (!skipping_) ready.push_back(std::move(assembling_));
                assembling_.clear();
            }
            pending_.erase(it);
            expected_++;
        }
        unacked_++;
        // Control traffic is acked at once; bulk acks every 8 packets (or 2 ms, see Tick) unless out of order.
        if (!bulk_ || !inOrder || unacked_ >= 8 || ahead >= window) SendAckLocked();
    }
    for (auto& m : ready) deliver(m.data(), m.size());
}

}  // namespace flux
