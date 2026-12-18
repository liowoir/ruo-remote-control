#pragma once
#include "../core/platform.h"
#include <d2d1_1.h>
#include <d3d11.h>
#include <dwrite.h>
#include <dxgi1_5.h>
#include <atomic>
#include <mutex>
#include <string>
#include <wrl/client.h>

namespace flux {
using Microsoft::WRL::ComPtr;

// Shows decoded NV12 frames immediately (flip model + tearing: no vsync wait), scaled and letterboxed
// by the D3D11 video processor, with a small Direct2D overlay for stats and notifications.
// Everything except the Set*/VideoRect methods runs on the render thread.
class Renderer {
public:
    bool Init(HWND hwnd);
    ID3D11Device* Device() const { return dev_.Get(); }
    void SubmitFrame(ID3D11Texture2D* tex, UINT slice, int videoW, int videoH);
    void Redraw();
    void Resize();
    RECT VideoRect();
    void SetStats(const std::wstring& s);   // empty = hidden
    void Toast(const std::wstring& s);      // shown for a few seconds
    bool OverlayDirty();

    // Frames actually put on screen since the last call, and how long Present took (diagnostics).
    void TakePresentStats(int* frames, double* avgMs, double* maxMs);

private:
    std::atomic<int> presents_{0};
    std::atomic<int64_t> presentUs_{0}, presentMaxUs_{0};
    bool EnsureProcessor(int inW, int inH);
    void Draw();
    void DrawOverlay();

    HWND hwnd_ = nullptr;
    ComPtr<ID3D11Device> dev_;
    ComPtr<ID3D11DeviceContext> ctx_;
    ComPtr<ID3D11VideoDevice> vdev_;
    ComPtr<ID3D11VideoContext> vctx_;
    ComPtr<IDXGISwapChain1> swap_;
    bool tearing_ = false;
    int winW_ = 1, winH_ = 1;

    ComPtr<ID3D11Texture2D> frame_;
    int texW_ = 0, texH_ = 0, videoW_ = 0, videoH_ = 0;
    ComPtr<ID3D11VideoProcessorEnumerator> en_;
    ComPtr<ID3D11VideoProcessor> vp_;
    ComPtr<ID3D11VideoProcessorInputView> inView_;
    int vpInW_ = 0, vpInH_ = 0, vpOutW_ = 0, vpOutH_ = 0;

    ComPtr<ID2D1Factory1> d2dFactory_;
    ComPtr<ID2D1DeviceContext> d2d_;
    ComPtr<IDWriteFactory> dwrite_;
    ComPtr<IDWriteTextFormat> font_;
    ComPtr<ID2D1SolidColorBrush> textBrush_, bgBrush_;

    std::mutex mu_;
    RECT videoRect_{};
    std::wstring stats_, toast_;
    uint64_t toastUntilUs_ = 0;
    bool overlayDirty_ = false, overlayShown_ = false;
};

}  // namespace flux
