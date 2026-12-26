#include "connection.h"
#include <algorithm>

namespace flux {

// ---------------------------------------------------------------- RateController

void RateController::Init(uint32_t startKbps, uint32_t maxKbps) {
    max_ = maxKbps;
    target_ = std::max(std::min(startKbps, maxKbps), min_);
}

void RateController::SetMax(uint32_t maxKbps) {
    max_ = std::max<uint32_t>(1500, maxKbps);
    SetMin(userMin_);
    target_ = std::min(target_, max_);
}

void RateController::SetMin(uint32_t minKbps) {
    userMin_ = minKbps;
    min_ = std::clamp<uint32_t>(minKbps, 1500, max_);
    target_ = std::max(target_, min_);
}

bool RateController::OnFeedback(const proto::Feedback& fb, uint64_t now) {
    double loss = fb.shardsExpected ? (double)fb.shardsLost / fb.shardsExpected : 0;
    lossEwma_ = lossEwma_ * 0.7 + loss * 0.3;
    // Random (Wi-Fi) loss is cheaper to cover with parity than with a lower bitrate.
    fec_ = std::clamp(lossEwma_ * 3.0 + 0.10, 0.10, 0.5);

    uint32_t old = target_;
    if (fixed_) {  // user asked for a constant bitrate: only FEC adapts
        target_ = max_;
        return target_ != old;
    }
    uint32_t recvKbps = fb.intervalMs ? (uint32_t)((uint64_t)fb.bytesRecv * 8 / fb.intervalMs) : 0;
    bool queueing = fb.queueDelayUs > 25000;
    bool dropping = fb.framesDropped > 0 || loss > 0.2;
    if ((queueing || dropping) && now - lastDecreaseUs_ > 300000) {
        // Congestion: fall below what actually got through, quickly. But a static screen simply has little to send:
        // when far less arrived than the target allows, the source was idle, not the network full -- don't follow it
        // down (that is what used to drop the bitrate to ~1 Mbps and smear the next moving frame).
        bool appLimited = recvKbps < target_ * 0.6;
        double base = queueing && !appLimited && recvKbps > min_ ? std::min<double>(target_, recvKbps) : target_;
        target_ = (uint32_t)std::max<double>(min_, base * (queueing ? 0.75 : 0.9));
        lastDecreaseUs_ = now;
    } else if (fb.queueDelayUs < 8000 && loss < 0.05 && now - lastDecreaseUs_ > 2000000 && now - lastIncreaseUs_ > 250000) {
        // Climb faster when far below the cap (recovering after a congestion event).
        target_ = std::min<uint32_t>(max_, (uint32_t)(target_ * (target_ * 3 < max_ ? 1.15 : 1.06)) + 100);
        lastIncreaseUs_ = now;
    }
    return target_ != old;
}

// ---------------------------------------------------------------- Connection

Connection::Connection(Transport* tr, bool isHost, uint32_t connId, const uint8_t sendKey[32],
                       const uint8_t recvKey[32], const Path& path)
    : tr_(tr), isHost_(isHost), id_(connId), path_(path) {
    box_.Init(sendKey, recvKey, connId, isHost);
    for (uint8_t s = 0; s < proto::kStreamCount; s++)
        streams_[s] = std::make_unique<ReliableStream>(s, s == proto::STREAM_BULK,
                                                       [this](uint8_t ch, const uint8_t* p, size_t n) { Send(ch, p, n); });
    lastRecvUs_ = NowUs();
    pacer_ = std::thread([this] { PacerLoop(); });
}

Connection::~Connection() {
    {
        std::lock_guard<std::mutex> lk(pmu_);
        stop_ = true;
    }
    pcv_.notify_all();
    if (pacer_.joinable()) pacer_.join();
}

Path Connection::GetPath() {
    std::lock_guard<std::mutex> lk(pathMu_);
    return path_;
}

void Connection::Send(uint8_t channel, const void* p, size_t n) {
    uint8_t buf[proto::kMaxDatagram + 32];
    size_t len = box_.Seal(channel, p, n, buf);
    if (!len) return;
    Path path = GetPath();
    tr_->SendPath(path, buf, len);
}

void Connection::SendPaced(uint8_t channel, std::vector<uint8_t> payload) {
    {
        std::lock_guard<std::mutex> lk(pmu_);
        pq_.emplace_back(channel, std::move(payload));
    }
    pcv_.notify_one();
}

size_t Connection::PacerBacklog() {
    std::lock_guard<std::mutex> lk(pmu_);
    return pq_.size();
}

void Connection::PacerLoop() {
    RealtimeThread();
    // Token bucket refilled at paceRate_. Spreading a frame's shards out keeps router queues short,
    // which is what avoids the burst losses that make game streams stutter.
    double tokens = 0;
    uint64_t last = NowUs();
    for (;;) {
        std::pair<uint8_t, std::vector<uint8_t>> item;
        {
            std::unique_lock<std::mutex> lk(pmu_);
            pcv_.wait(lk, [&] { return stop_ || !pq_.empty(); });
            if (stop_) return;
            item = std::move(pq_.front());
            pq_.pop_front();
        }
        uint64_t now = NowUs();
        double rate = (double)paceRate_.load();
        double burst = std::max(16.0 * 1200, rate / 1000.0);  // ~1 ms worth, at least 16 packets
        tokens = std::min(burst, tokens + rate * (now - last) / 1e6);
        last = now;
        if (tokens < item.second.size()) {
            double waitUs = (item.second.size() - tokens) / rate * 1e6;
            SleepUs((uint64_t)std::max(250.0, waitUs));
            now = NowUs();
            tokens = std::min(burst, tokens + rate * (now - last) / 1e6);
            last = now;
        }
        tokens -= item.second.size();
        Send(item.first, item.second.data(), item.second.size());
    }
}

void Connection::SendMessage(uint8_t stream, const void* p, size_t n) {
    if (stream < proto::kStreamCount) streams_[stream]->Send(p, n);
}

bool Connection::OnSealed(const uint8_t* pkt, size_t n, const Path& from, uint64_t now) {
    uint8_t ch;
    uint8_t pl[proto::kMaxDatagram];
    bool newest = false;
    int len = box_.Open(pkt, n, &ch, pl, &newest);
    if (len < 0) return false;
    lastRecvUs_ = now;
    if (newest) {
        // Roaming: authenticated traffic from a new address (phone switched Wi-Fi -> 4G) moves the path. Only the
        // newest packet counts: an old one, delayed or passed on by somebody else, must not move it back.
        std::lock_guard<std::mutex> lk(pathMu_);
        if (!(path_ == from)) {
            FLOG("connection %u moved %s -> %s", id_, path_.Str().c_str(), from.Str().c_str());
            path_ = from;
        }
    }
    switch (ch) {
    case proto::CH_STREAM:
        if (len >= 1 && pl[0] < proto::kStreamCount) {
            uint8_t s = pl[0];
            streams_[s]->OnData(pl + 1, len - 1, [&](const uint8_t* m, size_t mn) {
                if (cb_.onMessage) cb_.onMessage(s, m, mn);
            });
        }
        break;
    case proto::CH_ACK:
        if (len >= 1 && pl[0] < proto::kStreamCount) streams_[pl[0]]->OnAck(pl + 1, len - 1);
        break;
    case proto::CH_PING: {
        if (len < 8) break;
        uint8_t pong[16];
        memcpy(pong, pl, 8);
        Put64(pong + 8, NowUs());
        Send(proto::CH_PONG, pong, 16);
        break;
    }
    case proto::CH_PONG: {
        if (len < 16) break;
        uint64_t sent = Get64(pl), peer = Get64(pl + 8);
        uint32_t rtt = (uint32_t)std::min<uint64_t>(now - sent, 10000000);
        srttUs_ = (uint32_t)(srttUs_ * 0.8 + rtt * 0.2);
        // Clock offset from the lowest-RTT samples (least queueing, most symmetric).
        if (rtt <= minRttUs_ * 1.25 + 500) {
            minRttUs_ = std::min(minRttUs_, rtt);
            int64_t off = (int64_t)peer - (int64_t)(sent + rtt / 2);
            offsetUs_ = offsetUs_ == 0 ? off : (offsetUs_ * 7 + off) / 8;
        }
        break;
    }
    default:
        if (cb_.onPacket) cb_.onPacket(ch, pl, len);
    }
    return true;
}

void Connection::Tick(uint64_t now) {
    if (now - lastPingUs_ >= 250000) {
        uint8_t t[8];
        Put64(t, now);
        Send(proto::CH_PING, t, 8);
        lastPingUs_ = now;
        // Let the min-RTT estimate drift up slowly so a route change is noticed.
        if (minRttUs_ != UINT32_MAX) minRttUs_ += 50;
    }
    for (auto& s : streams_) s->Tick(now, srttUs_);
}

}  // namespace flux
