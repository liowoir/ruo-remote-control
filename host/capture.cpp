#include "capture.h"

namespace flux {

std::vector<DisplayInfo> EnumDisplays() {
    std::vector<DisplayInfo> out;
    ComPtr<IDXGIFactory1> f;
    if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&f)))) return out;
    ComPtr<IDXGIAdapter1> a;
    int idx = 0;
    for (UINT ai = 0; f->EnumAdapters1(ai, &a) != DXGI_ERROR_NOT_FOUND; ai++) {
        ComPtr<IDXGIOutput> o;
        for (UINT oi = 0; a->EnumOutputs(oi, &o) != DXGI_ERROR_NOT_FOUND; oi++) {
            DXGI_OUTPUT_DESC d;
            o->GetDesc(&d);
            if (!d.AttachedToDesktop) continue;
            out.push_back({idx++, d.DeviceName, d.DesktopCoordinates,
                           d.DesktopCoordinates.left == 0 && d.DesktopCoordinates.top == 0});
        }
    }
    return out;
}

static void RaiseGpuPriority(ID3D11Device* dev) {
    // Without this a GPU-bound game delays our capture/encode work by whole frames.
    int mode = g_gpuPriorityMode.load();
    if (mode <= 0) {
        FLOG("GPU scheduling priority: left at normal (gpu_priority=normal in host.ini)");
        return;
    }
    ComPtr<IDXGIDevice> dxgi;
    if (SUCCEEDED(dev->QueryInterface(IID_PPV_ARGS(&dxgi)))) dxgi->SetGPUThreadPriority(7);
    using SetClass = LONG(APIENTRY*)(HANDLE, int);
    auto fn = (SetClass)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTSetProcessSchedulingPriorityClass");
    if (!fn) return;
    if (mode >= 2 && fn(GetCurrentProcess(), 5 /*REALTIME, needs admin*/) == 0) FLOG("GPU scheduling priority: realtime");
    else if (fn(GetCurrentProcess(), 4 /*HIGH*/) == 0) FLOG("GPU scheduling priority: high (run as admin for realtime)");
}

bool DesktopCapture::Init(int displayIndex, bool noDuplication) {
    dup_.Reset();
    frame_.Reset();
    staging_.Reset();
    ctx_.Reset();
    dev_.Reset();
    ComPtr<IDXGIFactory1> f;
    if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&f)))) return false;
    ComPtr<IDXGIAdapter1> pickA;
    ComPtr<IDXGIOutput> pickO;
    int idx = 0;
    ComPtr<IDXGIAdapter1> a;
    for (UINT ai = 0; f->EnumAdapters1(ai, &a) != DXGI_ERROR_NOT_FOUND && !pickO; ai++) {
        ComPtr<IDXGIOutput> o;
        for (UINT oi = 0; a->EnumOutputs(oi, &o) != DXGI_ERROR_NOT_FOUND; oi++) {
            DXGI_OUTPUT_DESC d;
            o->GetDesc(&d);
            if (!d.AttachedToDesktop) continue;
            bool primary = d.DesktopCoordinates.left == 0 && d.DesktopCoordinates.top == 0;
            if ((displayIndex < 0 && primary) || displayIndex == idx) {
                pickA = a;
                pickO = o;
                index_ = idx;
                break;
            }
            idx++;
        }
    }
    if (!pickO) return false;

    D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0};
    HRESULT hr = D3D11CreateDevice(pickA.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr,
                                   D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT, levels, 2,
                                   D3D11_SDK_VERSION, &dev_, nullptr, &ctx_);
    if (FAILED(hr)) {
        FWARN("D3D11CreateDevice failed 0x%08lx", hr);
        return false;
    }
    ComPtr<ID3D10Multithread> mt;
    if (SUCCEEDED(dev_.As(&mt))) mt->SetMultithreadProtected(TRUE);
    RaiseGpuPriority(dev_.Get());

    DXGI_OUTPUT_DESC od;
    pickO->GetDesc(&od);
    rect_ = od.DesktopCoordinates;
    rot_ = DXGI_MODE_ROTATION_IDENTITY;

    if (noDuplication) {
        w_ = rect_.right - rect_.left;
        h_ = rect_.bottom - rect_.top;
    } else {
        // DuplicateOutput1 lets the OS hand us 8-bit BGRA even when the desktop is HDR / FP16.
        ComPtr<IDXGIOutput5> o5;
        if (SUCCEEDED(pickO.As(&o5))) {
            DXGI_FORMAT fmts[] = {DXGI_FORMAT_B8G8R8A8_UNORM};
            hr = o5->DuplicateOutput1(dev_.Get(), 0, 1, fmts, &dup_);
        } else {
            ComPtr<IDXGIOutput1> o1;
            pickO.As(&o1);
            hr = o1->DuplicateOutput(dev_.Get(), &dup_);
        }
        if (FAILED(hr)) {
            // E_ACCESSDENIED: secure desktop (UAC / lock screen) is showing.
            FWARN("DuplicateOutput failed 0x%08lx", hr);
            return false;
        }
        DXGI_OUTDUPL_DESC dd;
        dup_->GetDesc(&dd);
        w_ = (int)dd.ModeDesc.Width;
        h_ = (int)dd.ModeDesc.Height;
        rot_ = dd.Rotation;
        if (rot_ == DXGI_MODE_ROTATION_ROTATE90 || rot_ == DXGI_MODE_ROTATION_ROTATE270) {
            // A portrait display: the duplicated image comes unrotated (landscape). Copying it into a portrait texture
            // silently fails and the stream stays black, so keep it as it comes and let the Converter turn it.
            w_ = rect_.right - rect_.left;
            h_ = rect_.bottom - rect_.top;
        } else if (rot_ != DXGI_MODE_ROTATION_ROTATE180) {
            rot_ = DXGI_MODE_ROTATION_IDENTITY;
        }
    }
    bool sideways = rot_ == DXGI_MODE_ROTATION_ROTATE90 || rot_ == DXGI_MODE_ROTATION_ROTATE270;
    fw_ = sideways ? h_ : w_;
    fh_ = sideways ? w_ : h_;
    D3D11_TEXTURE2D_DESC td{};
    td.Width = fw_;
    td.Height = fh_;
    td.MipLevels = td.ArraySize = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
    if (FAILED(dev_->CreateTexture2D(&td, nullptr, &frame_))) return false;
    FLOG("capturing display %d (%ls) %dx%d%s%s", index_, od.DeviceName, w_, h_,
         rot_ == DXGI_MODE_ROTATION_ROTATE90 ? ", rotated 90" : rot_ == DXGI_MODE_ROTATION_ROTATE180 ? ", rotated 180"
         : rot_ == DXGI_MODE_ROTATION_ROTATE270 ? ", rotated 270" : "",
         noDuplication ? " (secure desktop: images come from the helper)" : "");
    return true;
}

void DesktopCapture::Release() {
    dup_.Reset();
    frame_.Reset();
    staging_.Reset();
    if (ctx_) {
        ctx_->ClearState();
        ctx_->Flush();
    }
    ctx_.Reset();
    dev_.Reset();
}

void Converter::Release() {
    for (int i = 0; i < kRing; i++) {
        out_[i].Reset();
        ring_[i].Reset();
    }
    in_.Reset();
    vp_.Reset();
    en_.Reset();
    vctx_.Reset();
    vdev_.Reset();
    next_ = 0;
    last_ = -1;
}

bool DesktopCapture::PutPixels(const uint8_t* bgra, int pitch) {
    if (!frame_ || !bgra) return false;
    ctx_->UpdateSubresource(frame_.Get(), 0, nullptr, bgra, (UINT)pitch, 0);
    return true;
}

bool DesktopCapture::ReadBack(std::vector<uint8_t>* out) {
    if (!frame_) return false;
    if (!staging_) {
        D3D11_TEXTURE2D_DESC td{};
        frame_->GetDesc(&td);
        td.Usage = D3D11_USAGE_STAGING;
        td.BindFlags = 0;
        td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        td.MiscFlags = 0;
        if (FAILED(dev_->CreateTexture2D(&td, nullptr, &staging_))) return false;
    }
    ctx_->CopyResource(staging_.Get(), frame_.Get());
    D3D11_MAPPED_SUBRESOURCE m;
    if (FAILED(ctx_->Map(staging_.Get(), 0, D3D11_MAP_READ, 0, &m))) return false;
    out->resize((size_t)fw_ * fh_ * 4);
    for (int y = 0; y < fh_; y++) memcpy(out->data() + (size_t)y * fw_ * 4, (const uint8_t*)m.pData + (size_t)y * m.RowPitch, (size_t)fw_ * 4);
    ctx_->Unmap(staging_.Get(), 0);
    return true;
}

int DesktopCapture::Acquire(int timeoutMs) {
    if (!dup_) return -1;
    DXGI_OUTDUPL_FRAME_INFO fi;
    ComPtr<IDXGIResource> res;
    HRESULT hr = dup_->AcquireNextFrame(timeoutMs, &fi, &res);
    if (hr == DXGI_ERROR_WAIT_TIMEOUT) return 0;
    if (FAILED(hr)) return -1;
    if (fi.LastMouseUpdateTime.QuadPart) {
        pointerVisible_ = fi.PointerPosition.Visible != 0;
        pointerPos_ = fi.PointerPosition.Position;
    }
    if (fi.PointerShapeBufferSize) {
        std::vector<uint8_t> buf(fi.PointerShapeBufferSize);
        UINT need = 0;
        DXGI_OUTDUPL_POINTER_SHAPE_INFO si;
        if (SUCCEEDED(dup_->GetFramePointerShape((UINT)buf.size(), buf.data(), &need, &si))) {
            shape_.kind = si.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME ? 1
                        : si.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR      ? 2 : 3;
            shape_.w = si.Width;
            shape_.h = si.Height;
            shape_.pitch = si.Pitch;
            shape_.hotX = si.HotSpot.x;
            shape_.hotY = si.HotSpot.y;
            shape_.bits = std::move(buf);
            shapeDirty_ = true;
        }
    }
    bool image = fi.LastPresentTime.QuadPart != 0;
    if (image) {
        ComPtr<ID3D11Texture2D> tex;
        res.As(&tex);
        D3D11_TEXTURE2D_DESC sd;
        tex->GetDesc(&sd);
        if ((int)sd.Width != fw_ || (int)sd.Height != fh_) {
            // CopyResource would silently do nothing (a black stream); start over with the size DXGI really uses.
            if (!sizeWarned_) FWARN("duplicated image is %ux%u, expected %dx%d: restarting capture", sd.Width, sd.Height, fw_, fh_);
            sizeWarned_ = true;
            dup_->ReleaseFrame();
            return -1;
        }
        ctx_->CopyResource(frame_.Get(), tex.Get());
    }
    dup_->ReleaseFrame();
    return image ? 1 : 0;
}

bool DesktopCapture::TakeShape(CursorShape* out) {
    if (!shapeDirty_) return false;
    *out = shape_;
    shapeDirty_ = false;
    return true;
}

bool Converter::Init(ID3D11Device* dev, ID3D11Texture2D* input, int inW, int inH, int outW, int outH, DXGI_MODE_ROTATION rot) {
    if (FAILED(dev->QueryInterface(IID_PPV_ARGS(&vdev_)))) return false;
    ComPtr<ID3D11DeviceContext> ctx;
    dev->GetImmediateContext(&ctx);
    if (FAILED(ctx.As(&vctx_))) return false;
    D3D11_VIDEO_PROCESSOR_CONTENT_DESC cd{};
    cd.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    cd.InputFrameRate = {60, 1};
    cd.InputWidth = inW;
    cd.InputHeight = inH;
    cd.OutputFrameRate = {60, 1};
    cd.OutputWidth = outW;
    cd.OutputHeight = outH;
    cd.Usage = D3D11_VIDEO_USAGE_OPTIMAL_SPEED;
    if (FAILED(vdev_->CreateVideoProcessorEnumerator(&cd, &en_)) || FAILED(vdev_->CreateVideoProcessor(en_.Get(), 0, &vp_)))
        return false;
    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC iv{};
    iv.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
    if (FAILED(vdev_->CreateVideoProcessorInputView(input, en_.Get(), &iv, &in_))) return false;
    for (int i = 0; i < kRing; i++) {
        D3D11_TEXTURE2D_DESC td{};
        td.Width = outW;
        td.Height = outH;
        td.MipLevels = td.ArraySize = 1;
        td.Format = DXGI_FORMAT_NV12;
        td.SampleDesc.Count = 1;
        td.BindFlags = D3D11_BIND_RENDER_TARGET;
        if (FAILED(dev->CreateTexture2D(&td, nullptr, &ring_[i]))) return false;
        D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ov{};
        ov.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
        if (FAILED(vdev_->CreateVideoProcessorOutputView(ring_[i].Get(), en_.Get(), &ov, &out_[i]))) return false;
    }
    D3D11_VIDEO_PROCESSOR_COLOR_SPACE inCs{}, outCs{};
    outCs.YCbCr_Matrix = 1;  // BT.709
    outCs.Nominal_Range = D3D11_VIDEO_PROCESSOR_NOMINAL_RANGE_16_235;
    vctx_->VideoProcessorSetStreamColorSpace(vp_.Get(), 0, &inCs);
    vctx_->VideoProcessorSetOutputColorSpace(vp_.Get(), &outCs);
    vctx_->VideoProcessorSetStreamFrameFormat(vp_.Get(), 0, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);
    vctx_->VideoProcessorSetStreamAutoProcessingMode(vp_.Get(), 0, FALSE);
    if (rot != DXGI_MODE_ROTATION_IDENTITY && rot != DXGI_MODE_ROTATION_UNSPECIFIED) {
        // DXGI ROTATEn = the scanned-out image is the desktop turned by n; turning it back is the same clockwise turn.
        D3D11_VIDEO_PROCESSOR_ROTATION r = rot == DXGI_MODE_ROTATION_ROTATE90    ? D3D11_VIDEO_PROCESSOR_ROTATION_90
                                           : rot == DXGI_MODE_ROTATION_ROTATE180 ? D3D11_VIDEO_PROCESSOR_ROTATION_180
                                                                                 : D3D11_VIDEO_PROCESSOR_ROTATION_270;
        D3D11_VIDEO_PROCESSOR_CAPS caps{};
        if (FAILED(en_->GetVideoProcessorCaps(&caps)) || !(caps.FeatureCaps & D3D11_VIDEO_PROCESSOR_FEATURE_CAPS_ROTATION))
            FWARN("video processor has no rotation support: a rotated display will stream sideways");
        else
            vctx_->VideoProcessorSetStreamRotation(vp_.Get(), 0, TRUE, r);
    }
    RECT src{0, 0, inW, inH}, dst{0, 0, outW, outH};
    vctx_->VideoProcessorSetStreamSourceRect(vp_.Get(), 0, TRUE, &src);
    vctx_->VideoProcessorSetStreamDestRect(vp_.Get(), 0, TRUE, &dst);
    vctx_->VideoProcessorSetOutputTargetRect(vp_.Get(), TRUE, &dst);
    return true;
}

int Converter::Convert() {
    D3D11_VIDEO_PROCESSOR_STREAM st{};
    st.Enable = TRUE;
    st.pInputSurface = in_.Get();
    int slot = next_;
    if (FAILED(vctx_->VideoProcessorBlt(vp_.Get(), out_[slot].Get(), 0, 1, &st))) return -1;
    next_ = (next_ + 1) % kRing;
    last_ = slot;
    return slot;
}

}  // namespace flux
