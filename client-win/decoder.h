#pragma once
#include "../core/platform.h"
#include <d3d11.h>
#include <functional>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <wrl/client.h>

namespace flux {
using Microsoft::WRL::ComPtr;

// Media Foundation H.264/HEVC decoder with DXVA: pictures come out as NV12 slices of a GPU texture array.
class VideoDecoder {
public:
    using FrameFn = std::function<void(ID3D11Texture2D* tex, UINT slice)>;
    static bool HevcAvailable();
    bool Init(ID3D11Device* dev, bool hevc, int w, int h);
    bool Decode(const uint8_t* data, size_t n, bool key, int64_t pts100ns, const FrameFn& onFrame);
    void Flush();
    bool Hevc() const { return hevc_; }
    bool Ready() const { return mft_ != nullptr; }

private:
    bool SetOutputNV12();
    bool Drain(const FrameFn& onFrame);
    ComPtr<IMFTransform> mft_;
    ComPtr<IMFDXGIDeviceManager> devMgr_;
    bool hevc_ = false;
};

}  // namespace flux
