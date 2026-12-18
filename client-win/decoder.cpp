#include "decoder.h"
#include <mferror.h>
#include <wmcodecdsp.h>

namespace flux {

// {420A51A3-D605-430C-B4FC-45274FA6C562} Microsoft HEVC decoder (needs the HEVC Video Extension on some PCs).
static const GUID kHevcDecoder = {0x420a51a3, 0xd605, 0x430c, {0xb4, 0xfc, 0x45, 0x27, 0x4f, 0xa6, 0xc5, 0x62}};

static ComPtr<IMFTransform> Create(bool hevc) {
    ComPtr<IMFTransform> t;
    if (!hevc) {
        CoCreateInstance(CLSID_CMSH264DecoderMFT, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&t));
        return t;
    }
    // The store-installed HEVC extension registers through MFTEnumEx rather than a fixed CLSID.
    MFT_REGISTER_TYPE_INFO in{MFMediaType_Video, MFVideoFormat_HEVC};
    IMFActivate** acts = nullptr;
    UINT32 n = 0;
    if (SUCCEEDED(MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER, &in, nullptr,
                            &acts, &n)) && n > 0) {
        acts[0]->ActivateObject(IID_PPV_ARGS(&t));
        for (UINT32 i = 0; i < n; i++) acts[i]->Release();
        CoTaskMemFree(acts);
    }
    if (!t) CoCreateInstance(kHevcDecoder, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&t));
    return t;
}

bool VideoDecoder::HevcAvailable() {
    auto t = Create(true);
    if (!t) return false;
    ComPtr<IMFMediaType> in;
    MFCreateMediaType(&in);
    in->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    in->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_HEVC);
    return SUCCEEDED(t->SetInputType(0, in.Get(), 0));
}

bool VideoDecoder::Init(ID3D11Device* dev, bool hevc, int w, int h) {
    mft_.Reset();
    hevc_ = hevc;
    mft_ = Create(hevc);
    if (!mft_) {
        FWARN("no %s decoder on this PC", hevc ? "HEVC" : "H.264");
        return false;
    }
    ComPtr<IMFAttributes> attr;
    mft_->GetAttributes(&attr);
    UINT32 aware = 0;
    if (attr) {
        attr->GetUINT32(MF_SA_D3D11_AWARE, &aware);
        attr->SetUINT32(MF_LOW_LATENCY, TRUE);  // output each picture immediately, no reorder buffering
    }
    if (!aware) {
        FWARN("decoder is not D3D11-aware");
        mft_.Reset();
        return false;
    }
    UINT token = 0;
    MFCreateDXGIDeviceManager(&token, &devMgr_);
    devMgr_->ResetDevice(dev, token);
    if (FAILED(mft_->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)devMgr_.Get()))) {
        FWARN("decoder: no hardware acceleration");
        mft_.Reset();
        return false;
    }
    ComPtr<IMFMediaType> in;
    MFCreateMediaType(&in);
    in->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    in->SetGUID(MF_MT_SUBTYPE, hevc ? MFVideoFormat_HEVC : MFVideoFormat_H264);
    in->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (w > 0 && h > 0) MFSetAttributeSize(in.Get(), MF_MT_FRAME_SIZE, w, h);
    HRESULT hr = mft_->SetInputType(0, in.Get(), 0);
    if (FAILED(hr)) {
        FWARN("decoder SetInputType failed 0x%08lx", hr);
        mft_.Reset();
        return false;
    }
    if (!SetOutputNV12()) {
        FWARN("decoder offers no NV12 output");
        mft_.Reset();
        return false;
    }
    mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
    FLOG("decoder: %s, DXVA", hevc ? "HEVC" : "H.264");
    return true;
}

bool VideoDecoder::SetOutputNV12() {
    ComPtr<IMFMediaType> t;
    for (DWORD i = 0; SUCCEEDED(mft_->GetOutputAvailableType(0, i, &t)); i++) {
        GUID sub{};
        t->GetGUID(MF_MT_SUBTYPE, &sub);
        if (sub == MFVideoFormat_NV12) return SUCCEEDED(mft_->SetOutputType(0, t.Get(), 0));
        t.Reset();
    }
    return false;
}

bool VideoDecoder::Drain(const FrameFn& onFrame) {
    for (;;) {
        MFT_OUTPUT_STREAM_INFO si{};
        mft_->GetOutputStreamInfo(0, &si);
        MFT_OUTPUT_DATA_BUFFER ob{};
        ComPtr<IMFSample> own;
        if (!(si.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))) {
            MFCreateSample(&own);
            ComPtr<IMFMediaBuffer> b;
            MFCreateMemoryBuffer(si.cbSize, &b);
            own->AddBuffer(b.Get());
            ob.pSample = own.Get();
        }
        DWORD status = 0;
        HRESULT hr = mft_->ProcessOutput(0, 1, &ob, &status);
        if (ob.pEvents) ob.pEvents->Release();
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) return true;
        if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
            if (!SetOutputNV12()) return false;
            continue;
        }
        if (FAILED(hr)) return false;
        ComPtr<IMFMediaBuffer> buf;
        ComPtr<IMFDXGIBuffer> dx;
        if (SUCCEEDED(ob.pSample->GetBufferByIndex(0, &buf)) && SUCCEEDED(buf.As(&dx))) {
            ComPtr<ID3D11Texture2D> tex;
            UINT slice = 0;
            if (SUCCEEDED(dx->GetResource(IID_PPV_ARGS(&tex))) && SUCCEEDED(dx->GetSubresourceIndex(&slice))) onFrame(tex.Get(), slice);
        }
        if (!own) ob.pSample->Release();
    }
}

bool VideoDecoder::Decode(const uint8_t* data, size_t n, bool key, int64_t pts, const FrameFn& onFrame) {
    if (!mft_) return false;
    ComPtr<IMFMediaBuffer> buf;
    if (FAILED(MFCreateMemoryBuffer((DWORD)n, &buf))) return false;
    BYTE* p = nullptr;
    buf->Lock(&p, nullptr, nullptr);
    memcpy(p, data, n);
    buf->Unlock();
    buf->SetCurrentLength((DWORD)n);
    ComPtr<IMFSample> s;
    MFCreateSample(&s);
    s->AddBuffer(buf.Get());
    s->SetSampleTime(pts);
    if (key) s->SetUINT32(MFSampleExtension_CleanPoint, TRUE);
    HRESULT hr = mft_->ProcessInput(0, s.Get(), 0);
    if (hr == MF_E_NOTACCEPTING) {
        if (!Drain(onFrame)) return false;
        hr = mft_->ProcessInput(0, s.Get(), 0);
    }
    if (FAILED(hr)) return false;
    return Drain(onFrame);
}

void VideoDecoder::Flush() {
    if (mft_) mft_->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
}

}  // namespace flux
