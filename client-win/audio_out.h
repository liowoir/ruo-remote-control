// Remote audio playback: FAST_AUDIO packets (Opus, 10 ms) -> small jitter buffer -> default output device.
#pragma once
#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <thread>

struct OpusDecoder;

namespace flux {

class AudioOut {
public:
    AudioOut();
    ~AudioOut();
    // Only one session is heard at a time (the stream window in front); packets from others are dropped.
    void SetActive(uint32_t session);
    uint32_t Active() const { return active_; }
    void SetEnabled(bool on) { enabled_ = on; }
    // Network thread.
    void OnPacket(uint32_t session, const uint8_t* p, size_t n);

private:
    void Run();
    void Append(const float* pcm, int frames);
    std::atomic<bool> stop_{false}, enabled_{true};
    std::atomic<uint32_t> active_{0};
    std::mutex mu_;
    std::deque<float> ring_;  // interleaved stereo, 48 kHz
    OpusDecoder* dec_ = nullptr;
    uint32_t decSession_ = 0, lastSeq_ = 0;
    bool haveSeq_ = false;
    std::thread thread_;
};

}  // namespace flux
