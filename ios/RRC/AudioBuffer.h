#pragma once
#include <algorithm>
#include <array>
#include <cstddef>

namespace rrc {
// Interleaved stereo PCM. The caller serializes access; the audio callback uses try_lock, never waits.
class AudioBuffer {
public:
    static constexpr size_t kStart = 1440, kMax = 4800, kTrim = 1920; // frames at 48 kHz
    void Reset() { head_ = size_ = 0; playing_ = false; }
    void Append(const float* pcm, size_t frames) {
        for (size_t f = 0; f < frames; ++f) {
            if (size_ == kCapacity) { head_ = (head_ + 1) % kCapacity; --size_; }
            const size_t tail = (head_ + size_) % kCapacity;
            data_[tail * 2] = pcm[f * 2]; data_[tail * 2 + 1] = pcm[f * 2 + 1];
            ++size_;
        }
        if (size_ > kMax) { head_ = (head_ + size_ - kTrim) % kCapacity; size_ = kTrim; }
    }
    size_t Render(float* left, float* right, size_t frames) {
        if (!playing_ && size_ >= kStart) playing_ = true;
        size_t count = playing_ ? std::min(frames, size_) : 0;
        for (size_t f = 0; f < count; ++f) {
            left[f] = data_[head_ * 2]; right[f] = data_[head_ * 2 + 1];
            head_ = (head_ + 1) % kCapacity; --size_;
        }
        std::fill(left + count, left + frames, 0.0f);
        std::fill(right + count, right + frames, 0.0f);
        if (!size_) playing_ = false;
        return count;
    }
    size_t Size() const { return size_; }
private:
    static constexpr size_t kCapacity = 8192;
    std::array<float, kCapacity * 2> data_{};
    size_t head_ = 0, size_ = 0;
    bool playing_ = false;
};
}
