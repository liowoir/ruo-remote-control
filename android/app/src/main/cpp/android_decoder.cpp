#include "android_decoder.h"
#include "platform.h"
#include <android/log.h>
#include <cstring>
#include <media/NdkMediaFormat.h>

using flux::NowUs;

bool AndroidDecoder::HevcSupported() {
    AMediaCodec* c = AMediaCodec_createDecoderByType("video/hevc");
    if (!c) return false;
    AMediaCodec_delete(c);
    return true;
}

void AndroidDecoder::Start() {
    if (running_) return;
    running_ = true;
    in_ = std::thread([this] { InputLoop(); });
    out_ = std::thread([this] { OutputLoop(); });
}

void AndroidDecoder::Stop() {
    running_ = false;
    cv_.notify_all();
    if (in_.joinable()) in_.join();
    if (out_.joinable()) out_.join();
    std::unique_lock<std::shared_mutex> lk(codecMu_);
    Release();
    if (window_) ANativeWindow_release(window_);
    window_ = nullptr;
}

void AndroidDecoder::Release() {
    if (codec_) {
        AMediaCodec_stop(codec_);
        AMediaCodec_delete(codec_);
        codec_ = nullptr;
    }
    needKey_ = true;
}

void AndroidDecoder::SetWindow(ANativeWindow* w) {
    std::unique_lock<std::shared_mutex> lk(codecMu_);
    Release();
    if (window_) ANativeWindow_release(window_);
    window_ = w;
    dirty_ = true;
    if (w && onNeedKeyframe) onNeedKeyframe();
}

void AndroidDecoder::SetFormat(bool hevc, int w, int h) {
    std::unique_lock<std::shared_mutex> lk(codecMu_);
    if (hevc == hevc_ && w == w_ && h == h_ && codec_) return;
    hevc_ = hevc;
    w_ = w;
    h_ = h;
    Release();
    dirty_ = true;
}

void AndroidDecoder::Submit(std::vector<uint8_t>&& au, bool key, uint64_t captureUs) {
    std::lock_guard<std::mutex> lk(mu_);
    if (queue_.size() > 30) queue_.clear();  // decoder stalled (e.g. no surface): don't hoard frames
    queue_.push_back({std::move(au), key, captureUs});
    cv_.notify_one();
}

// Collect the parameter-set NAL units (VPS/SPS/PPS) that MediaCodec wants as codec-specific data.
static std::vector<uint8_t> ParamSets(const std::vector<uint8_t>& d, bool hevc, std::vector<uint8_t>* pps) {
    std::vector<uint8_t> out;
    size_t i = 0, n = d.size();
    auto next = [&](size_t from) {
        for (size_t j = from; j + 3 <= n; j++)
            if (d[j] == 0 && d[j + 1] == 0 && d[j + 2] == 1) return j;
        return n;
    };
    i = next(0);
    while (i < n) {
        size_t start = i + 3;
        size_t end = next(start);
        size_t nalEnd = end;
        while (nalEnd > start && d[nalEnd - 1] == 0) nalEnd--;  // trailing zero of a 4-byte start code
        if (start < n) {
            int type = hevc ? (d[start] >> 1) & 0x3f : d[start] & 0x1f;
            bool param = hevc ? (type >= 32 && type <= 34) : (type == 7 || type == 8);
            if (param) {
                std::vector<uint8_t>& dst = (!hevc && type == 8 && pps) ? *pps : out;
                static const uint8_t sc[4] = {0, 0, 0, 1};
                dst.insert(dst.end(), sc, sc + 4);
                dst.insert(dst.end(), d.begin() + start, d.begin() + nalEnd);
            }
        }
        i = end;
    }
    return out;
}

bool AndroidDecoder::Configure(const Unit& key) {
    // codecMu_ held.
    Release();
    if (!window_ || w_ <= 0 || h_ <= 0) return false;
    const char* mime = hevc_ ? "video/hevc" : "video/avc";
    codec_ = AMediaCodec_createDecoderByType(mime);
    if (!codec_) {
        FWARN("no %s decoder", mime);
        return false;
    }
    AMediaFormat* f = AMediaFormat_new();
    AMediaFormat_setString(f, AMEDIAFORMAT_KEY_MIME, mime);
    AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_WIDTH, w_);
    AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_HEIGHT, h_);
    AMediaFormat_setInt32(f, AMEDIAFORMAT_KEY_MAX_INPUT_SIZE, w_ * h_);
    std::vector<uint8_t> pps;
    std::vector<uint8_t> csd = ParamSets(key.data, hevc_, hevc_ ? nullptr : &pps);
    if (!csd.empty()) AMediaFormat_setBuffer(f, "csd-0", csd.data(), csd.size());
    if (!pps.empty()) AMediaFormat_setBuffer(f, "csd-1", pps.data(), pps.size());
    // Low latency everywhere it is understood; unknown keys are ignored by other vendors.
    AMediaFormat_setInt32(f, "low-latency", 1);                                    // Android 11+
    AMediaFormat_setInt32(f, "vendor.qti-ext-dec-low-latency.enable", 1);          // Qualcomm
    AMediaFormat_setInt32(f, "vendor.qti-ext-dec-picture-order.enable", 1);
    AMediaFormat_setInt32(f, "vendor.rtc-ext-dec-low-latency.enable", 1);          // Samsung Exynos
    AMediaFormat_setInt32(f, "vendor.hisi-ext-low-latency-video-dec.video-scene-for-low-latency-req", 1);  // HiSilicon
    AMediaFormat_setInt32(f, "vendor.hisi-ext-low-latency-video-dec.video-scene-for-low-latency-rdy", -1);
    AMediaFormat_setInt32(f, "priority", 0);           // realtime
    AMediaFormat_setInt32(f, "operating-rate", 32767);  // run the decoder at full clocks
    media_status_t st = AMediaCodec_configure(codec_, f, window_, nullptr, 0);
    AMediaFormat_delete(f);
    if (st != AMEDIA_OK || AMediaCodec_start(codec_) != AMEDIA_OK) {
        FWARN("decoder configure failed (%d)", (int)st);
        AMediaCodec_delete(codec_);
        codec_ = nullptr;
        return false;
    }
    FLOG("decoder: %s %dx%d low-latency", mime, w_, h_);
    dirty_ = false;
    needKey_ = false;
    return true;
}

void AndroidDecoder::InputLoop() {
    while (running_) {
        Unit u;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait_for(lk, std::chrono::milliseconds(20), [&] { return !running_ || !queue_.empty(); });
            if (!running_) return;
            if (queue_.empty()) continue;
            u = std::move(queue_.front());
            queue_.pop_front();
        }
        bool needConfig;
        {
            std::shared_lock<std::shared_mutex> sl(codecMu_);
            needConfig = !codec_ || dirty_;
        }
        if (needConfig) {
            std::unique_lock<std::shared_mutex> ul(codecMu_);
            if (!codec_ || dirty_) {
                if (!u.key) {  // a new decoder has to start at a keyframe
                    needKey_ = true;
                    if (onNeedKeyframe) onNeedKeyframe();
                    continue;
                }
                if (!Configure(u)) continue;
            }
        }
        bool failed = false;
        {
            std::shared_lock<std::shared_mutex> sl(codecMu_);
            if (!codec_) continue;
            ssize_t idx = AMediaCodec_dequeueInputBuffer(codec_, 20000);
            if (idx < 0) {
                failed = idx != AMEDIACODEC_INFO_TRY_AGAIN_LATER;
            } else {
                size_t cap = 0;
                uint8_t* buf = AMediaCodec_getInputBuffer(codec_, idx, &cap);
                if (!buf || cap < u.data.size()) {
                    AMediaCodec_queueInputBuffer(codec_, idx, 0, 0, u.pts, 0);
                    continue;
                }
                memcpy(buf, u.data.data(), u.data.size());
                {
                    std::lock_guard<std::mutex> tl(tsMu_);
                    queuedAt_.emplace_back(u.pts, NowUs());
                    if (queuedAt_.size() > 64) queuedAt_.pop_front();
                }
                failed = AMediaCodec_queueInputBuffer(codec_, idx, 0, u.data.size(), u.pts, u.key ? 1 /*KEY_FRAME*/ : 0) != AMEDIA_OK;
            }
        }
        if (failed) {
            std::unique_lock<std::shared_mutex> ul(codecMu_);
            Release();
            dirty_ = true;
            if (onNeedKeyframe) onNeedKeyframe();
        }
    }
}

void AndroidDecoder::OutputLoop() {
    while (running_) {
        AMediaCodecBufferInfo info;
        ssize_t idx = -1;
        {
            std::shared_lock<std::shared_mutex> sl(codecMu_);
            if (codec_) {
                idx = AMediaCodec_dequeueOutputBuffer(codec_, &info, 4000);
                if (idx >= 0) AMediaCodec_releaseOutputBuffer(codec_, idx, true);  // render now, no vsync scheduling
            }
        }
        if (idx < 0) {
            if (idx == -1) std::this_thread::sleep_for(std::chrono::milliseconds(2));
            continue;
        }
        uint64_t now = NowUs();
        {
            std::lock_guard<std::mutex> tl(tsMu_);
            while (!queuedAt_.empty() && queuedAt_.front().first != (uint64_t)info.presentationTimeUs) queuedAt_.pop_front();
            if (!queuedAt_.empty()) {
                decodeUs_ = (uint32_t)(now - queuedAt_.front().second);
                queuedAt_.pop_front();
            }
        }
        if (onRendered) onRendered((uint64_t)info.presentationTimeUs);
    }
}
