#pragma once
#include <android/native_window.h>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <media/NdkMediaCodec.h>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <vector>

// Hardware H.264/HEVC decoding straight onto a Surface with every low-latency switch the platform offers.
class AndroidDecoder {
public:
    std::function<void(uint64_t captureUs)> onRendered;
    std::function<void()> onNeedKeyframe;

    static bool HevcSupported();
    void Start();
    void Stop();
    void SetWindow(ANativeWindow* w);  // takes ownership of one reference; nullptr detaches
    void SetFormat(bool hevc, int w, int h);
    void Submit(std::vector<uint8_t>&& au, bool key, uint64_t captureUs);
    uint32_t DecodeUs() const { return decodeUs_; }

private:
    struct Unit {
        std::vector<uint8_t> data;
        bool key;
        uint64_t pts;
    };
    void InputLoop();
    void OutputLoop();
    bool Configure(const Unit& key);
    void Release();

    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Unit> queue_;
    std::atomic<bool> running_{false};
    std::thread in_, out_;

    std::shared_mutex codecMu_;  // shared: feeding/draining in parallel; exclusive: (re)configure
    AMediaCodec* codec_ = nullptr;
    ANativeWindow* window_ = nullptr;
    bool hevc_ = true, dirty_ = true, needKey_ = true;
    int w_ = 0, h_ = 0;
    std::atomic<uint32_t> decodeUs_{0};
    std::mutex tsMu_;
    std::deque<std::pair<uint64_t, uint64_t>> queuedAt_;  // pts -> time queued (decode latency)
};
