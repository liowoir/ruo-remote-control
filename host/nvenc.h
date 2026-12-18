#pragma once
#include "../core/platform.h"
#include <d3d11.h>
#include <vector>

namespace flux {

// NVIDIA NVENC driven directly through nvEncodeAPI64.dll (ships with the driver).
// Tuned like a game streamer: ultra-low-latency preset, CBR with a one-frame VBV (every frame is about
// the same size, so no frame stalls the link), no B-frames, infinite GOP, and reference-frame
// invalidation so a lost frame is repaired without a big keyframe.
class NvEncoder {
public:
    struct Params {
        int w = 0, h = 0, fps = 60;
        uint32_t kbps = 20000;
        bool hevc = true;
        int mode = 1;  // proto::MODE_*: 0 low latency, 1 balanced, 2 quality
    };
    ~NvEncoder() { Shutdown(); }
    static bool Available();
    bool Init(ID3D11Device* dev, const Params& p, ID3D11Texture2D* const* inputs, int inputCount);
    // Encodes inputs[slot]; frameIndex doubles as the NVENC timestamp used for invalidation.
    bool Encode(int slot, uint64_t frameIndex, bool forceIdr, std::vector<uint8_t>& out, bool* idr);
    // Stop referencing frames [first, last]. False if they are older than the DPB (caller must force an IDR).
    bool Invalidate(uint64_t first, uint64_t last);
    void SetBitrate(uint32_t kbps);
    void Shutdown();
    bool Hevc() const { return params_.hevc; }
    const Params& GetParams() const { return params_; }

private:
    bool Reconfigure();
    void* enc_ = nullptr;
    void* bitstream_ = nullptr;
    std::vector<void*> registered_;
    Params params_;
    bool rfi_ = false;
    GUID preset_{};
    int tuning_ = 0, vbvFrames_ = 1;
    std::vector<uint8_t> initParams_, config_;  // NV_ENC_INITIALIZE_PARAMS / NV_ENC_CONFIG kept for reconfigure
};

}  // namespace flux
