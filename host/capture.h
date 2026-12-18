#pragma once
#include "../core/platform.h"
#include <d3d11.h>
#include <dxgi1_6.h>
#include <atomic>
#include <string>
#include <vector>
#include <wrl/client.h>

namespace flux {
using Microsoft::WRL::ComPtr;

struct DisplayInfo {
    int index;
    std::wstring device;
    RECT rect;
    bool primary;
};
std::vector<DisplayInfo> EnumDisplays();

struct CursorShape {
    uint8_t kind = 0;  // 1 mono, 2 color, 3 masked color
    int w = 0, h = 0, pitch = 0, hotX = 0, hotY = 0;
    std::vector<uint8_t> bits;
};

// DXGI Desktop Duplication of one display; the desktop never leaves the GPU.
// host.ini gpu_priority = realtime (default) | high | normal. Read when the capture device is (re)built.
inline std::atomic<int> g_gpuPriorityMode{2};  // 2 realtime, 1 high, 0 leave the GPU scheduler alone

class DesktopCapture {
public:
    // -1 = primary. noDuplication: only the device and the frame texture (the secure-desktop image comes from the
    // system helper instead of DXGI, see securedesk.h).
    bool Init(int displayIndex, bool noDuplication = false);
    // Drops the duplication and the device. While a duplication exists, DWM keeps extra per-frame surfaces for it
    // (its video memory grows), so nothing may be held while nobody is watching.
    void Release();
    bool PutPixels(const uint8_t* bgra, int pitch);              // upload an image into Frame()
    bool ReadBack(std::vector<uint8_t>* bgra);                   // Frame() -> tightly packed BGRA
    // 1 = new image in Frame(), 0 = nothing new (cursor-only update or timeout), -1 = lost, call Init again.
    int Acquire(int timeoutMs);
    bool TakeShape(CursorShape* out);
    bool PointerVisible() const { return pointerVisible_; }
    POINT PointerPos() const { return pointerPos_; }  // relative to the display

    ID3D11Device* Device() const { return dev_.Get(); }
    ID3D11DeviceContext* Context() const { return ctx_.Get(); }
    ID3D11Texture2D* Frame() const { return frame_.Get(); }
    // Width()/Height(): the display as the user sees it. Frame() holds the image as DXGI hands it over, which for a
    // rotated (portrait) display is unrotated: FrameWidth() x FrameHeight(), turned upright by the Converter.
    int Width() const { return w_; }
    int Height() const { return h_; }
    int FrameWidth() const { return fw_; }
    int FrameHeight() const { return fh_; }
    DXGI_MODE_ROTATION Rotation() const { return rot_; }
    RECT Rect() const { return rect_; }
    int Index() const { return index_; }

private:
    ComPtr<ID3D11Device> dev_;
    ComPtr<ID3D11DeviceContext> ctx_;
    ComPtr<IDXGIOutputDuplication> dup_;
    ComPtr<ID3D11Texture2D> frame_, staging_;
    int w_ = 0, h_ = 0, fw_ = 0, fh_ = 0, index_ = -1;
    DXGI_MODE_ROTATION rot_ = DXGI_MODE_ROTATION_IDENTITY;
    bool sizeWarned_ = false;
    RECT rect_{};
    bool shapeDirty_ = false, pointerVisible_ = true;
    POINT pointerPos_{};
    CursorShape shape_;
};

// BGRA desktop -> NV12 (BT.709 limited) with scaling, on the GPU's video processor.
class Converter {
public:
    static constexpr int kRing = 4;
    // inW x inH: the input texture as stored; rot turns it upright (a portrait display's duplication is unrotated).
    bool Init(ID3D11Device* dev, ID3D11Texture2D* input, int inW, int inH, int outW, int outH,
              DXGI_MODE_ROTATION rot = DXGI_MODE_ROTATION_IDENTITY);
    void Release();  // drops every view/texture (they keep the capture device alive)
    int Convert();  // returns ring slot written, -1 on failure
    ID3D11Texture2D* Texture(int slot) const { return ring_[slot].Get(); }
    int Last() const { return last_; }

private:
    ComPtr<ID3D11VideoDevice> vdev_;
    ComPtr<ID3D11VideoContext> vctx_;
    ComPtr<ID3D11VideoProcessorEnumerator> en_;
    ComPtr<ID3D11VideoProcessor> vp_;
    ComPtr<ID3D11VideoProcessorInputView> in_;
    ComPtr<ID3D11Texture2D> ring_[kRing];
    ComPtr<ID3D11VideoProcessorOutputView> out_[kRing];
    int next_ = 0, last_ = -1;
};

}  // namespace flux
