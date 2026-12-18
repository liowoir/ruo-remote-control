#include "android_audio.h"
#include "bytes.h"
#include "platform.h"
#include <opus.h>
#include <algorithm>
#include <thread>

using namespace flux;

namespace {
constexpr int kFrame = 480;           // 10 ms at 48 kHz
constexpr size_t kStart = 2 * 1440;   // start playing once 30 ms are buffered
constexpr size_t kMax = 2 * 4800;     // more than 100 ms queued: drop down to kTrim (catch up after a stall)
constexpr size_t kTrim = 2 * 1920;
}  // namespace

AndroidAudio::~AndroidAudio() {
    Close();
    if (dec_) opus_decoder_destroy(dec_);
}

void AndroidAudio::SetEnabled(bool on) {
    enabled_ = on;
    if (!on) {
        Close();
        Reset();
    }
}

void AndroidAudio::Reset() {
    std::lock_guard<std::mutex> lk(mu_);
    ring_.clear();
    playing_ = false;
    haveSeq_ = false;
}

void AndroidAudio::Open() {
    AAudioStreamBuilder* b = nullptr;
    if (AAudio_createStreamBuilder(&b) != AAUDIO_OK) return;
    AAudioStreamBuilder_setFormat(b, AAUDIO_FORMAT_PCM_FLOAT);
    AAudioStreamBuilder_setChannelCount(b, 2);
    AAudioStreamBuilder_setSampleRate(b, 48000);
    AAudioStreamBuilder_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
    AAudioStreamBuilder_setSharingMode(b, AAUDIO_SHARING_MODE_SHARED);
    AAudioStreamBuilder_setDataCallback(b, &AndroidAudio::Callback, this);
    AAudioStreamBuilder_setErrorCallback(b, &AndroidAudio::ErrorCallback, this);
    AAudioStream* s = nullptr;
    aaudio_result_t r = AAudioStreamBuilder_openStream(b, &s);
    AAudioStreamBuilder_delete(b);
    if (r != AAUDIO_OK || !s) {
        FWARN("audio: AAudio open failed (%d)", (int)r);
        return;
    }
    // Two bursts of device buffer: lowest latency that doesn't underrun on most phones.
    AAudioStream_setBufferSizeInFrames(s, AAudioStream_getFramesPerBurst(s) * 2);
    if (AAudioStream_requestStart(s) != AAUDIO_OK) {
        AAudioStream_close(s);
        return;
    }
    stream_ = s;
    FLOG("audio: playing (burst %d frames)", (int)AAudioStream_getFramesPerBurst(s));
}

void AndroidAudio::Close() {
    if (!stream_) return;
    AAudioStream_requestStop(stream_);
    AAudioStream_close(stream_);
    stream_ = nullptr;
}

void AndroidAudio::ErrorCallback(AAudioStream*, void* user, aaudio_result_t) {
    // Headphones unplugged / output switched: reopen on the next packet (not from this callback's thread).
    static_cast<AndroidAudio*>(user)->reopen_ = true;
}

aaudio_data_callback_result_t AndroidAudio::Callback(AAudioStream*, void* user, void* data, int32_t frames) {
    auto* self = static_cast<AndroidAudio*>(user);
    float* out = static_cast<float*>(data);
    int32_t have = 0;
    {
        std::lock_guard<std::mutex> lk(self->mu_);
        if (!self->playing_ && self->ring_.size() >= kStart) self->playing_ = true;
        if (self->playing_) {
            have = (int32_t)std::min<size_t>((size_t)frames, self->ring_.size() / 2);
            std::copy(self->ring_.begin(), self->ring_.begin() + have * 2, out);
            self->ring_.erase(self->ring_.begin(), self->ring_.begin() + have * 2);
            if (self->ring_.empty()) self->playing_ = false;  // ran dry: rebuffer before resuming
        }
    }
    std::fill(out + have * 2, out + frames * 2, 0.0f);
    return AAUDIO_CALLBACK_RESULT_CONTINUE;
}

void AndroidAudio::Append(const float* pcm, int frames) {
    ring_.insert(ring_.end(), pcm, pcm + frames * 2);
    if (ring_.size() > kMax) ring_.erase(ring_.begin(), ring_.begin() + (ring_.size() - kTrim));
}

void AndroidAudio::OnPacket(const uint8_t* p, size_t n) {
    if (!enabled_ || n < 5) return;
    if (reopen_.exchange(false)) Close();
    if (!stream_) Open();
    uint32_t seq = Get32(p);
    std::lock_guard<std::mutex> lk(mu_);
    if (!dec_) {
        int err = 0;
        dec_ = opus_decoder_create(48000, 2, &err);
        if (!dec_) return;
    }
    float pcm[kFrame * 2 * 6];
    if (haveSeq_) {
        int32_t gap = (int32_t)(seq - lastSeq_ - 1);
        if (gap < 0) return;  // late or duplicate
        if (gap > 0 && gap <= 3)  // a few lost packets: let Opus conceal them; a long gap was silence on the host
            for (int i = 0; i < gap; i++) {
                int got = opus_decode_float(dec_, nullptr, 0, pcm, kFrame, 0);
                if (got > 0) Append(pcm, got);
            }
    }
    lastSeq_ = seq;
    haveSeq_ = true;
    int got = opus_decode_float(dec_, p + 4, (opus_int32)(n - 4), pcm, kFrame * 6, 0);
    if (got > 0) Append(pcm, got);
}
