#pragma once
#include <aaudio/AAudio.h>
#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>

struct OpusDecoder;

// Remote audio: FAST_AUDIO packets (Opus, 10 ms, 48 kHz stereo) -> small jitter buffer -> AAudio (low latency).
// Same buffering rules as the PC player (client-win/audio_out.cpp).
class AndroidAudio {
public:
    ~AndroidAudio();
    void SetEnabled(bool on);
    void OnPacket(const uint8_t* p, size_t n);  // [u32 seq][opus]
    void Reset();                               // new session: forget sequence + buffered sound

private:
    static aaudio_data_callback_result_t Callback(AAudioStream* s, void* user, void* data, int32_t frames);
    static void ErrorCallback(AAudioStream* s, void* user, aaudio_result_t err);
    void Open();
    void Close();
    void Append(const float* pcm, int frames);

    std::mutex mu_;
    std::deque<float> ring_;
    bool playing_ = false;
    OpusDecoder* dec_ = nullptr;
    bool haveSeq_ = false;
    uint32_t lastSeq_ = 0;
    std::atomic<bool> enabled_{false};
    std::atomic<bool> reopen_{false};
    AAudioStream* stream_ = nullptr;
};
