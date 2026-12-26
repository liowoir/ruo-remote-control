#include "transfer.h"
#include "platform.h"
#include "protocol.h"
#include <algorithm>

namespace flux {

static constexpr uint64_t kWindow = 4 << 20;          // receiver read-ahead
static constexpr size_t kSendBacklog = 2 << 20;       // sender stops reading files while this much is unacked
static constexpr size_t kKeepClipboardOffers = 4;

// ---------------------------------------------------------------- RemoteFileReader

RemoteFileReader::RemoteFileReader(Transfer* t, uint32_t clipId, uint32_t index, uint64_t size)
    : t_(t), clip_(clipId), index_(index), size_(size) {}

RemoteFileReader::~RemoteFileReader() { t_->Unregister(this); }

void RemoteFileReader::RequestMore() {
    // mu_ held. Keep up to kWindow requested beyond what has been consumed.
    while (requestedEnd_ < size_ && requestedEnd_ - bufStart_ < kWindow) {
        uint64_t len = std::min<uint64_t>(kWindow / 2, size_ - requestedEnd_);
        t_->Get(clip_, index_, requestedEnd_, (uint32_t)len);
        requestedEnd_ += len;
    }
}

int64_t RemoteFileReader::Read(uint64_t offset, uint8_t* out, size_t n, int timeoutMs) {
    if (offset >= size_) return 0;
    n = (size_t)std::min<uint64_t>(n, size_ - offset);
    std::unique_lock<std::mutex> lk(mu_);
    if (offset < bufStart_ || offset > requestedEnd_ || offset > bufStart_ + buf_.size() + kWindow) {
        // Seek: drop the window and restart from here (late data for the old window is ignored).
        buf_.clear();
        bufStart_ = requestedEnd_ = offset;
    }
    // Skip what the caller jumped over.
    while (bufStart_ < offset && !buf_.empty()) {
        size_t drop = (size_t)std::min<uint64_t>(offset - bufStart_, buf_.size());
        buf_.erase(buf_.begin(), buf_.begin() + drop);
        bufStart_ += drop;
    }
    if (bufStart_ < offset) {  // still short: the skipped bytes are in flight
        bufStart_ = requestedEnd_ = offset;
        buf_.clear();
    }
    if (requestedEnd_ == offset && offset != 0) t_->Cancel(clip_, index_);  // seek: stop the old read-ahead
    RequestMore();
    if (!cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return error_ || cancelled_ || !buf_.empty(); }))
        return -1;
    if (error_ || cancelled_) return -1;
    size_t take = std::min(n, buf_.size());
    std::copy(buf_.begin(), buf_.begin() + take, out);
    buf_.erase(buf_.begin(), buf_.begin() + take);
    bufStart_ += take;
    RequestMore();
    return (int64_t)take;
}

void RemoteFileReader::OnData(uint64_t offset, const uint8_t* p, size_t n) {
    std::lock_guard<std::mutex> lk(mu_);
    if (offset != bufStart_ + buf_.size() || offset >= requestedEnd_) return;  // stale data from before a seek
    n = (size_t)std::min<uint64_t>(n, requestedEnd_ - offset);                // never more than was asked for
    buf_.insert(buf_.end(), p, p + n);
    cv_.notify_all();
}

void RemoteFileReader::OnError() {
    std::lock_guard<std::mutex> lk(mu_);
    error_ = true;
    cv_.notify_all();
}

void RemoteFileReader::Cancel() {
    std::lock_guard<std::mutex> lk(mu_);
    cancelled_ = true;
    cv_.notify_all();
}

// ---------------------------------------------------------------- Transfer

Transfer::Transfer(std::function<void(const Writer&)> sendBulk, std::function<size_t()> bulkQueued, Callbacks cb)
    : send_(std::move(sendBulk)), queued_(std::move(bulkQueued)), cb_(std::move(cb)) {
    worker_ = std::thread([this] { Worker(); });
}

Transfer::~Transfer() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        stop_ = true;
        for (auto& [k, r] : readers_) r->Cancel();
    }
    cv_.notify_all();
    if (worker_.joinable()) worker_.join();
}

void Transfer::OfferText(const std::string& text) {
    Writer w;
    w.U16(proto::BULK_CLIP_TEXT).U32(RandomU32()).Bytes(text.data(), text.size());
    send_(w);
}

uint32_t Transfer::OfferFiles(std::vector<OutFile> files, bool push) { return Offer(std::move(files), push ? 1 : 0); }

uint32_t Transfer::OfferUpdate(OutFile exe) {
    std::vector<OutFile> v;
    v.push_back(std::move(exe));
    return Offer(std::move(v), 2);
}

uint32_t Transfer::Offer(std::vector<OutFile> files, uint8_t mode) {
    uint32_t id;
    do id = RandomU32();
    while (id == 0);
    Writer w;
    w.U16(proto::BULK_CLIP_FILES).U32(id).U8(mode).U16((uint16_t)files.size());
    for (auto& f : files) w.U64(f.size).U64(f.mtime).U8(f.isDir ? 1 : 0).Str16(f.relPath);
    {
        std::lock_guard<std::mutex> lk(mu_);
        offers_[id] = std::move(files);
        offerOrder_.push_back(id);
        // A new clipboard replaces old ones; keep a few in case a paste of the previous one is still running.
        while (offerOrder_.size() > kKeepClipboardOffers + 8) {
            offers_.erase(offerOrder_.front());
            offerOrder_.pop_front();
        }
    }
    send_(w);
    return id;
}

void Transfer::Get(uint32_t clipId, uint32_t index, uint64_t offset, uint32_t length) {
    Writer w;
    w.U16(proto::BULK_FILE_GET).U32(clipId).U32(index).U64(offset).U32(length);
    send_(w);
}

void Transfer::Cancel(uint32_t clipId, uint32_t index) {
    Writer w;
    w.U16(proto::BULK_FILE_CANCEL).U32(clipId).U32(index);
    send_(w);
}

uint64_t Transfer::SentBytes(uint32_t clipId) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = sent_.find(clipId);
    return it == sent_.end() ? 0 : it->second;
}

void Transfer::CancelAll() {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [k, r] : readers_) r->Cancel();
}

void Transfer::NotifyPushDone(uint32_t clipId) {
    Writer w;
    w.U16(proto::BULK_FILE_DONE).U32(clipId);
    send_(w);
}

std::shared_ptr<RemoteFileReader> Transfer::Open(uint32_t clipId, uint32_t index, uint64_t size) {
    std::shared_ptr<RemoteFileReader> r(new RemoteFileReader(this, clipId, index, size));
    std::lock_guard<std::mutex> lk(mu_);
    readers_.emplace(std::make_pair(clipId, index), r.get());
    return r;
}

void Transfer::Unregister(RemoteFileReader* r) {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = readers_.begin(); it != readers_.end(); ++it)
        if (it->second == r) {
            readers_.erase(it);
            return;
        }
}

bool Transfer::Download(uint32_t clipId, uint32_t index, uint64_t size, const std::function<bool(const uint8_t*, size_t)>& sink,
                        const std::function<void(uint64_t)>& progress) {
    auto r = Open(clipId, index, size);
    std::vector<uint8_t> buf(256 * 1024);
    uint64_t off = 0;
    while (off < size) {
        int64_t got = r->Read(off, buf.data(), buf.size());
        if (got <= 0) return false;
        if (!sink(buf.data(), (size_t)got)) return false;
        off += got;
        if (progress) progress(off);
    }
    return true;
}

void Transfer::OnMessage(const uint8_t* m, size_t n) {
    Reader r(m, n);
    uint16_t type = r.U16();
    switch (type) {
    case proto::BULK_CLIP_TEXT: {
        r.U32();
        std::string text = r.Rest();
        if (r.ok() && cb_.onClipText) cb_.onClipText(text);
        break;
    }
    case proto::BULK_CLIP_FILES: {
        uint32_t id = r.U32();
        uint8_t mode = r.U8();
        bool push = mode == 1;
        uint16_t count = r.U16();
        std::vector<RemoteFile> files;
        for (uint16_t i = 0; i < count && r.ok(); i++) {
            RemoteFile f;
            f.size = r.U64();
            f.mtime = r.U64();
            f.isDir = r.U8() != 0;
            f.relPath = r.Str16();
            // Never let a peer write outside the target folder.
            if (f.relPath.empty() || f.relPath[0] == '/' || f.relPath.find("..") != std::string::npos ||
                f.relPath.find(':') != std::string::npos || f.relPath.find('\\') != std::string::npos)
                return;
            files.push_back(std::move(f));
        }
        if (!r.ok()) break;
        if (mode == 2) {  // a new Flux.exe for this machine
            if (files.size() == 1 && !files[0].isDir && cb_.onUpdate) cb_.onUpdate(id, files[0]);
            break;
        }
        if (cb_.onClipFiles) cb_.onClipFiles(id, files, push);
        break;
    }
    case proto::BULK_FILE_GET: {
        Req q;
        q.clip = r.U32();
        q.index = r.U32();
        q.offset = r.U64();
        q.remaining = r.U32();
        if (!r.ok()) return;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (reqs_.size() >= 4096) return;  // a sane receiver has a handful open
            q.id = nextReqId_++;
            reqs_.push_back(q);
        }
        cv_.notify_all();
        break;
    }
    case proto::BULK_FILE_DATA: {
        uint32_t clip = r.U32(), index = r.U32();
        uint64_t off = r.U64();
        if (!r.ok()) return;
        std::lock_guard<std::mutex> lk(mu_);
        auto range = readers_.equal_range({clip, index});
        for (auto it = range.first; it != range.second; ++it) it->second->OnData(off, r.cur(), r.left());
        break;
    }
    case proto::BULK_FILE_ERROR: {
        uint32_t clip = r.U32(), index = r.U32();
        std::lock_guard<std::mutex> lk(mu_);
        auto range = readers_.equal_range({clip, index});
        for (auto it = range.first; it != range.second; ++it) it->second->OnError();
        break;
    }
    case proto::BULK_FILE_CANCEL: {
        uint32_t clip = r.U32(), index = r.U32();
        std::lock_guard<std::mutex> lk(mu_);
        reqs_.erase(std::remove_if(reqs_.begin(), reqs_.end(), [&](const Req& q) { return q.clip == clip && q.index == index; }),
                    reqs_.end());
        break;
    }
    case proto::BULK_FILE_DONE: {
        uint32_t clip = r.U32();
        {
            std::lock_guard<std::mutex> lk(mu_);
            offers_.erase(clip);
            offerOrder_.erase(std::remove(offerOrder_.begin(), offerOrder_.end(), clip), offerOrder_.end());
        }
        if (cb_.onPushDone) cb_.onPushDone(clip);
        break;
    }
    }
}

void Transfer::Worker() {
    std::vector<uint8_t> buf(proto::kFileChunk);
    for (;;) {
        Req q;
        std::function<int64_t(uint64_t, uint8_t*, size_t)> read;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [&] { return stop_ || !reqs_.empty(); });
            if (stop_) return;
            q = reqs_.front();
            auto it = offers_.find(q.clip);
            if (it != offers_.end() && q.index < it->second.size()) read = it->second[q.index].read;
        }
        if (queued_() > kSendBacklog) {  // let the network drain first (backpressure)
            SleepUs(2000);
            continue;
        }
        size_t want = (size_t)std::min<uint64_t>(q.remaining, proto::kFileChunk);
        int64_t got = read ? read(q.offset, buf.data(), want) : -1;
        if (got <= 0) {
            Writer w;
            w.U16(proto::BULK_FILE_ERROR).U32(q.clip).U32(q.index).U8(read ? 2 : 1);
            send_(w);
            std::lock_guard<std::mutex> lk(mu_);
            reqs_.erase(std::remove_if(reqs_.begin(), reqs_.end(), [&](const Req& x) { return x.id == q.id; }), reqs_.end());
            continue;
        }
        Writer w;
        w.U16(proto::BULK_FILE_DATA).U32(q.clip).U32(q.index).U64(q.offset).Bytes(buf.data(), (size_t)got);
        send_(w);
        // The request may have been cancelled (receiver seeked) while we were reading: find it by id.
        std::lock_guard<std::mutex> lk(mu_);
        sent_[q.clip] += (uint64_t)got;
        auto it = std::find_if(reqs_.begin(), reqs_.end(), [&](const Req& x) { return x.id == q.id; });
        if (it == reqs_.end()) continue;
        it->offset += got;
        it->remaining -= std::min<uint64_t>(it->remaining, (uint64_t)got);
        if (it->remaining == 0) reqs_.erase(it);
    }
}

}  // namespace flux
