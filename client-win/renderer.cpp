#include "renderer.h"
#include <algorithm>

namespace flux {

bool Renderer::Init(HWND hwnd) {
    hwnd_ = hwnd;
    D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0};
    HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
                                   D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT, levels, 2,
                                   D3D11_SDK_VERSION, &dev_, nullptr, &ctx_);
    if (FAILED(hr)) return false;
    ComPtr<ID3D10Multithread> mt;
    if (SUCCEEDED(dev_.As(&mt))) mt->SetMultithreadProtected(TRUE);
    dev_.As(&vdev_);
    ctx_.As(&vctx_);
    ComPtr<IDXGIDevice> dxgi;
    dev_.As(&dxgi);
    ComPtr<IDXGIAdapter> adapter;
    dxgi->GetAdapter(&adapter);
    ComPtr<IDXGIFactory2> factory;
    adapter->GetParent(IID_PPV_ARGS(&factory));
    ComPtr<IDXGIFactory5> f5;
    BOOL allow = FALSE;
    if (SUCCEEDED(factory.As(&f5)) && SUCCEEDED(f5->CheckFeatureSupport(DXGI_FEATURE_PRESENT_ALLOW_TEARING, &allow, sizeof allow)))
        tearing_ = allow;
    RECT rc;
    GetClientRect(hwnd, &rc);
    winW_ = std::max<int>(1, rc.right);
    winH_ = std::max<int>(1, rc.bottom);
    DXGI_SWAP_CHAIN_DESC1 sd{};
    sd.Width = winW_;
    sd.Height = winH_;
    sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.SampleDesc.Count = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    sd.Flags = tearing_ ? DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING : 0;
    if (FAILED(factory->CreateSwapChainForHwnd(dev_.Get(), hwnd, &sd, nullptr, nullptr, &swap_))) return false;
    factory->MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);
    // Low-latency hint: never queue more than one frame.
    ComPtr<IDXGIDevice1> d1;
    if (SUCCEEDED(dev_.As(&d1))) d1->SetMaximumFrameLatency(1);

    D2D1_FACTORY_OPTIONS fo{};
    if (SUCCEEDED(D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, __uuidof(ID2D1Factory1), &fo, (void**)d2dFactory_.GetAddressOf()))) {
        ComPtr<ID2D1Device> d2dDev;
        if (SUCCEEDED(d2dFactory_->CreateDevice(dxgi.Get(), &d2dDev)))
            d2dDev->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &d2d_);
    }
    DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)dwrite_.GetAddressOf());
    if (dwrite_)
        dwrite_->CreateTextFormat(L"Microsoft JhengHei UI", nullptr, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_FONT_STYLE_NORMAL,
                                  DWRITE_FONT_STRETCH_NORMAL, 15.0f * GetDpiForWindow(hwnd) / 96.0f, L"zh-tw", &font_);
    if (d2d_) {
        d2d_->CreateSolidColorBrush(D2D1::ColorF(1, 1, 1, 1), &textBrush_);
        d2d_->CreateSolidColorBrush(D2D1::ColorF(0, 0, 0, 0.62f), &bgBrush_);
    }
    DXGI_ADAPTER_DESC ad;
    adapter->GetDesc(&ad);
    FLOG("render GPU: %ls, tearing %s", ad.Description, tearing_ ? "on" : "off");
    return true;
}

bool Renderer::EnsureProcessor(int inW, int inH) {
    if (vp_ && inW == vpInW_ && inH == vpInH_ && winW_ == vpOutW_ && winH_ == vpOutH_) return true;
    vp_.Reset();
    en_.Reset();
    inView_.Reset();
    D3D11_VIDEO_PROCESSOR_CONTENT_DESC cd{};
    cd.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    cd.InputFrameRate = cd.OutputFrameRate = {60, 1};
    cd.InputWidth = inW;
    cd.InputHeight = inH;
    cd.OutputWidth = winW_;
    cd.OutputHeight = winH_;
    cd.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;
    if (FAILED(vdev_->CreateVideoProcessorEnumerator(&cd, &en_)) || FAILED(vdev_->CreateVideoProcessor(en_.Get(), 0, &vp_)))
        return false;
    D3D11_VIDEO_PROCESSOR_COLOR_SPACE inCs{}, outCs{};
    inCs.YCbCr_Matrix = 1;
    inCs.Nominal_Range = D3D11_VIDEO_PROCESSOR_NOMINAL_RANGE_16_235;
    vctx_->VideoProcessorSetStreamColorSpace(vp_.Get(), 0, &inCs);
    vctx_->VideoProcessorSetOutputColorSpace(vp_.Get(), &outCs);
    vctx_->VideoProcessorSetStreamFrameFormat(vp_.Get(), 0, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);
    vctx_->VideoProcessorSetStreamAutoProcessingMode(vp_.Get(), 0, FALSE);
    D3D11_VIDEO_COLOR black{};
    black.RGBA.A = 1;
    vctx_->VideoProcessorSetOutputBackgroundColor(vp_.Get(), FALSE, &black);
    vpInW_ = inW;
    vpInH_ = inH;
    vpOutW_ = winW_;
    vpOutH_ = winH_;
    return true;
}

void Renderer::SubmitFrame(ID3D11Texture2D* tex, UINT slice, int videoW, int videoH) {
    D3D11_TEXTURE2D_DESC td;
    tex->GetDesc(&td);
    if (!frame_ || (int)td.Width != texW_ || (int)td.Height != texH_) {
        frame_.Reset();
        inView_.Reset();
        texW_ = td.Width;
        texH_ = td.Height;
        // Which bind flags a video-processor input view accepts varies by driver; use the first that works.
        const UINT binds[] = {(UINT)D3D11_BIND_DECODER, (UINT)D3D11_BIND_RENDER_TARGET, (UINT)D3D11_BIND_SHADER_RESOURCE, 0u};
        for (UINT bind : binds) {
            D3D11_TEXTURE2D_DESC nd{};
            nd.Width = td.Width;
            nd.Height = td.Height;
            nd.MipLevels = nd.ArraySize = 1;
            nd.Format = td.Format;
            nd.SampleDesc.Count = 1;
            nd.BindFlags = bind;
            frame_.Reset();
            if (FAILED(dev_->CreateTexture2D(&nd, nullptr, &frame_)) || !EnsureProcessor(texW_, texH_)) continue;
            D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC iv{};
            iv.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
            if (SUCCEEDED(vdev_->CreateVideoProcessorInputView(frame_.Get(), en_.Get(), &iv, &inView_))) break;
        }
        if (!inView_) {
            frame_.Reset();
            return;
        }
    }
    // Copy out of the decoder's pool so it can reuse the surface right away (and we can redraw on resize).
    ctx_->CopySubresourceRegion(frame_.Get(), 0, 0, 0, 0, tex, slice, nullptr);
    videoW_ = std::min(videoW > 0 ? videoW : texW_, texW_);
    videoH_ = std::min(videoH > 0 ? videoH : texH_, texH_);
    Draw();
}

void Renderer::Redraw() { Draw(); }

void Renderer::Resize() {
    RECT rc;
    GetClientRect(hwnd_, &rc);
    int w = std::max<int>(1, rc.right), h = std::max<int>(1, rc.bottom);
    if (w == winW_ && h == winH_) return;
    if (d2d_) d2d_->SetTarget(nullptr);
    ctx_->ClearState();
    ctx_->Flush();
    swap_->ResizeBuffers(0, w, h, DXGI_FORMAT_UNKNOWN, tearing_ ? DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING : 0);
    winW_ = w;
    winH_ = h;
}

RECT Renderer::VideoRect() {
    std::lock_guard<std::mutex> lk(mu_);
    return videoRect_;
}

void Renderer::SetStats(const std::wstring& s) {
    std::lock_guard<std::mutex> lk(mu_);
    if (s != stats_) overlayDirty_ = true;
    stats_ = s;
}

void Renderer::Toast(const std::wstring& s) {
    std::lock_guard<std::mutex> lk(mu_);
    toast_ = s;
    toastUntilUs_ = NowUs() + 4000000;
    overlayDirty_ = true;
}

bool Renderer::OverlayDirty() {
    std::lock_guard<std::mutex> lk(mu_);
    bool expired = overlayShown_ && toastUntilUs_ && NowUs() > toastUntilUs_ && stats_.empty();
    return overlayDirty_ || expired;
}

void Renderer::Draw() {
    ComPtr<ID3D11Texture2D> back;
    swap_->GetBuffer(0, IID_PPV_ARGS(&back));
    if (frame_ && inView_ && EnsureProcessor(texW_, texH_)) {
        if (!inView_) {
            D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC iv{};
            iv.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
            vdev_->CreateVideoProcessorInputView(frame_.Get(), en_.Get(), &iv, &inView_);
        }
        ComPtr<ID3D11VideoProcessorOutputView> out;
        D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ov{};
        ov.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
        vdev_->CreateVideoProcessorOutputView(back.Get(), en_.Get(), &ov, &out);
        RECT dst;
        if ((int64_t)winW_ * videoH_ > (int64_t)winH_ * videoW_) {
            int w = (int)((int64_t)winH_ * videoW_ / videoH_);
            dst = {(winW_ - w) / 2, 0, (winW_ - w) / 2 + w, winH_};
        } else {
            int h = (int)((int64_t)winW_ * videoH_ / videoW_);
            dst = {0, (winH_ - h) / 2, winW_, (winH_ - h) / 2 + h};
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            videoRect_ = dst;
        }
        RECT src{0, 0, videoW_, videoH_}, full{0, 0, winW_, winH_};
        vctx_->VideoProcessorSetStreamSourceRect(vp_.Get(), 0, TRUE, &src);
        vctx_->VideoProcessorSetStreamDestRect(vp_.Get(), 0, TRUE, &dst);
        vctx_->VideoProcessorSetOutputTargetRect(vp_.Get(), TRUE, &full);
        D3D11_VIDEO_PROCESSOR_STREAM st{};
        st.Enable = TRUE;
        st.pInputSurface = inView_.Get();
        if (out) vctx_->VideoProcessorBlt(vp_.Get(), out.Get(), 0, 1, &st);
    } else {
        ComPtr<ID3D11RenderTargetView> rtv;
        dev_->CreateRenderTargetView(back.Get(), nullptr, &rtv);
        float black[4] = {0, 0, 0, 1};
        if (rtv) ctx_->ClearRenderTargetView(rtv.Get(), black);
    }
    DrawOverlay();
    uint64_t t0 = NowUs();
    swap_->Present(0, tearing_ ? DXGI_PRESENT_ALLOW_TEARING : 0);
    int64_t us = (int64_t)(NowUs() - t0);
    presents_++;
    presentUs_ += us;
    if (us > presentMaxUs_) presentMaxUs_ = us;
}

void Renderer::TakePresentStats(int* frames, double* avgMs, double* maxMs) {
    int n = presents_.exchange(0);
    int64_t sum = presentUs_.exchange(0), mx = presentMaxUs_.exchange(0);
    *frames = n;
    *avgMs = n ? sum / 1000.0 / n : 0;
    *maxMs = mx / 1000.0;
}

void Renderer::DrawOverlay() {
    std::wstring stats, toast;
    {
        std::lock_guard<std::mutex> lk(mu_);
        stats = stats_;
        if (NowUs() < toastUntilUs_) toast = toast_;
        overlayDirty_ = false;
        overlayShown_ = !stats.empty() || !toast.empty();
    }
    if (!d2d_ || !font_ || (stats.empty() && toast.empty())) return;
    ComPtr<IDXGISurface> surf;
    swap_->GetBuffer(0, IID_PPV_ARGS(&surf));
    D2D1_BITMAP_PROPERTIES1 bp = D2D1::BitmapProperties1(D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
                                                         D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE));
    ComPtr<ID2D1Bitmap1> target;
    if (FAILED(d2d_->CreateBitmapFromDxgiSurface(surf.Get(), &bp, &target))) return;
    d2d_->SetTarget(target.Get());
    d2d_->BeginDraw();
    float scale = GetDpiForWindow(hwnd_) / 96.0f;
    auto box = [&](const std::wstring& text, float x, float y, bool center) {
        ComPtr<IDWriteTextLayout> layout;
        dwrite_->CreateTextLayout(text.c_str(), (UINT32)text.size(), font_.Get(), winW_ * 0.8f, 400, &layout);
        DWRITE_TEXT_METRICS m;
        layout->GetMetrics(&m);
        float pad = 10 * scale;
        if (center) x = (winW_ - m.width) / 2;
        D2D1_ROUNDED_RECT rr{D2D1::RectF(x - pad, y - pad, x + m.width + pad, y + m.height + pad), 8 * scale, 8 * scale};
        d2d_->FillRoundedRectangle(rr, bgBrush_.Get());
        d2d_->DrawTextLayout(D2D1::Point2F(x, y), layout.Get(), textBrush_.Get());
    };
    if (!stats.empty()) box(stats, 18 * scale, 18 * scale, false);
    if (!toast.empty()) box(toast, 0, winH_ - 70 * scale, true);
    d2d_->EndDraw();
    d2d_->SetTarget(nullptr);
}

}  // namespace flux
