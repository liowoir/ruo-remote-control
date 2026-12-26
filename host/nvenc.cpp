#include "nvenc.h"
#include "../third_party/nvenc/nvEncodeAPI.h"
#include <algorithm>

namespace flux {

static constexpr uint32_t kDpb = 5;

static NV_ENCODE_API_FUNCTION_LIST g_nv;
static bool g_loaded = false;

static bool LoadApi() {
    if (g_loaded) return true;
    HMODULE lib = LoadLibraryExW(L"nvEncodeAPI64.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!lib) return false;
    using GetMax = NVENCSTATUS(NVENCAPI*)(uint32_t*);
    using Create = NVENCSTATUS(NVENCAPI*)(NV_ENCODE_API_FUNCTION_LIST*);
    auto getMax = (GetMax)GetProcAddress(lib, "NvEncodeAPIGetMaxSupportedVersion");
    auto create = (Create)GetProcAddress(lib, "NvEncodeAPICreateInstance");
    if (!getMax || !create) return false;
    uint32_t ver = 0;
    getMax(&ver);
    uint32_t need = (NVENCAPI_MAJOR_VERSION << 4) | NVENCAPI_MINOR_VERSION;
    if (ver < need) {
        FWARN("NVIDIA driver too old for NVENC API %d.%d", NVENCAPI_MAJOR_VERSION, NVENCAPI_MINOR_VERSION);
        return false;
    }
    memset(&g_nv, 0, sizeof g_nv);
    g_nv.version = NV_ENCODE_API_FUNCTION_LIST_VER;
    if (create(&g_nv) != NV_ENC_SUCCESS) return false;
    g_loaded = true;
    return true;
}

bool NvEncoder::Available() { return LoadApi(); }

bool NvEncoder::Init(ID3D11Device* dev, const Params& p, ID3D11Texture2D* const* inputs, int inputCount) {
    Shutdown();
    if (!LoadApi()) return false;
    params_ = p;
    NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS op{NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER};
    op.device = dev;
    op.deviceType = NV_ENC_DEVICE_TYPE_DIRECTX;
    op.apiVersion = NVENCAPI_VERSION;
    if (g_nv.nvEncOpenEncodeSessionEx(&op, &enc_) != NV_ENC_SUCCESS) {
        FWARN("NVENC: cannot open a session on this GPU");
        enc_ = nullptr;
        return false;
    }
    GUID codec = p.hevc ? NV_ENC_CODEC_HEVC_GUID : NV_ENC_CODEC_H264_GUID;
    // Is the codec there at all?
    uint32_t count = 0;
    g_nv.nvEncGetEncodeGUIDCount(enc_, &count);
    std::vector<GUID> guids(count);
    g_nv.nvEncGetEncodeGUIDs(enc_, guids.data(), count, &count);
    if (std::find(guids.begin(), guids.end(), codec) == guids.end()) {
        FWARN("NVENC: %s not supported on this GPU", p.hevc ? "HEVC" : "H.264");
        Shutdown();
        return false;
    }
    NV_ENC_CAPS_PARAM cp{NV_ENC_CAPS_PARAM_VER};
    cp.capsToQuery = NV_ENC_CAPS_SUPPORT_REF_PIC_INVALIDATION;
    int v = 0;
    g_nv.nvEncGetEncodeCaps(enc_, codec, &cp, &v);
    rfi_ = v != 0;

    // Quality mode -> preset speed, tuning and how many frames of VBV a frame may borrow.
    //   low latency: P1, 1 frame VBV   balanced: P3, 2 frames + spatial AQ   quality: P5, 3 frames + AQ
    const GUID presets[] = {NV_ENC_PRESET_P1_GUID, NV_ENC_PRESET_P3_GUID, NV_ENC_PRESET_P5_GUID};
    int mode = std::clamp(p.mode, 0, 2);
    preset_ = presets[mode];
    tuning_ = mode == 2 ? NV_ENC_TUNING_INFO_LOW_LATENCY : NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY;
    vbvFrames_ = mode + 1;
    NV_ENC_PRESET_CONFIG pc{NV_ENC_PRESET_CONFIG_VER, 0, {NV_ENC_CONFIG_VER}};
    if (g_nv.nvEncGetEncodePresetConfigEx(enc_, codec, preset_, (NV_ENC_TUNING_INFO)tuning_, &pc) != NV_ENC_SUCCESS) {
        Shutdown();
        return false;
    }
    config_.assign((uint8_t*)&pc.presetCfg, (uint8_t*)&pc.presetCfg + sizeof(NV_ENC_CONFIG));
    auto& cfg = *(NV_ENC_CONFIG*)config_.data();
    cfg.version = NV_ENC_CONFIG_VER;
    cfg.profileGUID = p.hevc ? NV_ENC_HEVC_PROFILE_MAIN_GUID : NV_ENC_H264_PROFILE_HIGH_GUID;
    cfg.gopLength = NVENC_INFINITE_GOPLENGTH;
    cfg.frameIntervalP = 1;
    auto& rc = cfg.rcParams;
    rc.rateControlMode = NV_ENC_PARAMS_RC_CBR;
    rc.multiPass = NV_ENC_TWO_PASS_QUARTER_RESOLUTION;  // better CBR decisions for ~0.3 ms
    rc.averageBitRate = rc.maxBitRate = p.kbps * 1000;
    rc.vbvBufferSize = rc.vbvInitialDelay = (uint32_t)((uint64_t)p.kbps * 1000 * vbvFrames_ / p.fps);
    rc.zeroReorderDelay = 1;
    if (mode >= 1) rc.enableAQ = 1;  // spatial AQ: more bits where the eye looks (text edges, faces)
    if (p.hevc) {
        auto& h = cfg.encodeCodecConfig.hevcConfig;
        h.idrPeriod = NVENC_INFINITE_GOPLENGTH;
        h.repeatSPSPPS = 1;
        h.maxNumRefFramesInDPB = kDpb;
        h.chromaFormatIDC = 1;
        auto& vui = h.hevcVUIParameters;
        vui.videoSignalTypePresentFlag = 1;
        vui.videoFormat = NV_ENC_VUI_VIDEO_FORMAT_UNSPECIFIED;
        vui.videoFullRangeFlag = 0;
        vui.colourDescriptionPresentFlag = 1;
        vui.colourPrimaries = NV_ENC_VUI_COLOR_PRIMARIES_BT709;
        vui.transferCharacteristics = NV_ENC_VUI_TRANSFER_CHARACTERISTIC_BT709;
        vui.colourMatrix = NV_ENC_VUI_MATRIX_COEFFS_BT709;
    } else {
        auto& h = cfg.encodeCodecConfig.h264Config;
        h.idrPeriod = NVENC_INFINITE_GOPLENGTH;
        h.repeatSPSPPS = 1;
        h.maxNumRefFrames = kDpb;
        h.chromaFormatIDC = 1;
        auto& vui = h.h264VUIParameters;
        vui.videoSignalTypePresentFlag = 1;
        vui.videoFormat = NV_ENC_VUI_VIDEO_FORMAT_UNSPECIFIED;
        vui.videoFullRangeFlag = 0;
        vui.colourDescriptionPresentFlag = 1;
        vui.colourPrimaries = NV_ENC_VUI_COLOR_PRIMARIES_BT709;
        vui.transferCharacteristics = NV_ENC_VUI_TRANSFER_CHARACTERISTIC_BT709;
        vui.colourMatrix = NV_ENC_VUI_MATRIX_COEFFS_BT709;
    }

    initParams_.assign(sizeof(NV_ENC_INITIALIZE_PARAMS), 0);
    auto& ip = *(NV_ENC_INITIALIZE_PARAMS*)initParams_.data();
    ip.version = NV_ENC_INITIALIZE_PARAMS_VER;
    ip.encodeGUID = codec;
    ip.presetGUID = preset_;
    ip.tuningInfo = (NV_ENC_TUNING_INFO)tuning_;
    ip.encodeWidth = ip.darWidth = ip.maxEncodeWidth = p.w;
    ip.encodeHeight = ip.darHeight = ip.maxEncodeHeight = p.h;
    ip.frameRateNum = p.fps;
    ip.frameRateDen = 1;
    ip.enablePTD = 1;
    ip.encodeConfig = &cfg;
    NVENCSTATUS st = g_nv.nvEncInitializeEncoder(enc_, &ip);
    if (st != NV_ENC_SUCCESS) {
        FWARN("NVENC initialize failed (%d)", st);
        Shutdown();
        return false;
    }
    NV_ENC_CREATE_BITSTREAM_BUFFER bb{NV_ENC_CREATE_BITSTREAM_BUFFER_VER};
    if (g_nv.nvEncCreateBitstreamBuffer(enc_, &bb) != NV_ENC_SUCCESS) {
        Shutdown();
        return false;
    }
    bitstream_ = bb.bitstreamBuffer;
    for (int i = 0; i < inputCount; i++) {
        NV_ENC_REGISTER_RESOURCE rr{NV_ENC_REGISTER_RESOURCE_VER};
        rr.resourceType = NV_ENC_INPUT_RESOURCE_TYPE_DIRECTX;
        rr.resourceToRegister = inputs[i];
        rr.width = p.w;
        rr.height = p.h;
        rr.bufferFormat = NV_ENC_BUFFER_FORMAT_NV12;
        rr.bufferUsage = NV_ENC_INPUT_IMAGE;
        if (g_nv.nvEncRegisterResource(enc_, &rr) != NV_ENC_SUCCESS) {
            FWARN("NVENC: cannot register input texture");
            Shutdown();
            return false;
        }
        registered_.push_back(rr.registeredResource);
    }
    FLOG("NVENC %s %dx%d@%d %u kbps CBR, ultra-low-latency, ref-invalidation %s", p.hevc ? "HEVC" : "H.264", p.w, p.h,
         p.fps, p.kbps, rfi_ ? "on" : "off");
    return true;
}

bool NvEncoder::Encode(int slot, uint64_t frameIndex, bool forceIdr, std::vector<uint8_t>& out, bool* idr) {
    if (!enc_ || slot < 0 || slot >= (int)registered_.size()) return false;
    NV_ENC_MAP_INPUT_RESOURCE mr{NV_ENC_MAP_INPUT_RESOURCE_VER};
    mr.registeredResource = registered_[slot];
    if (g_nv.nvEncMapInputResource(enc_, &mr) != NV_ENC_SUCCESS) return false;
    NV_ENC_PIC_PARAMS pp{NV_ENC_PIC_PARAMS_VER};
    pp.inputBuffer = mr.mappedResource;
    pp.bufferFmt = mr.mappedBufferFmt;
    pp.inputWidth = params_.w;
    pp.inputHeight = params_.h;
    pp.outputBitstream = bitstream_;
    pp.pictureStruct = NV_ENC_PIC_STRUCT_FRAME;
    pp.inputTimeStamp = frameIndex;
    if (forceIdr) pp.encodePicFlags = NV_ENC_PIC_FLAG_FORCEIDR | NV_ENC_PIC_FLAG_OUTPUT_SPSPPS;
    NVENCSTATUS st = g_nv.nvEncEncodePicture(enc_, &pp);
    bool ok = st == NV_ENC_SUCCESS;
    if (ok) {
        NV_ENC_LOCK_BITSTREAM lb{NV_ENC_LOCK_BITSTREAM_VER};
        lb.outputBitstream = bitstream_;
        ok = g_nv.nvEncLockBitstream(enc_, &lb) == NV_ENC_SUCCESS;
        if (ok) {
            out.assign((uint8_t*)lb.bitstreamBufferPtr, (uint8_t*)lb.bitstreamBufferPtr + lb.bitstreamSizeInBytes);
            *idr = lb.pictureType == NV_ENC_PIC_TYPE_IDR;
            g_nv.nvEncUnlockBitstream(enc_, bitstream_);
        }
    } else {
        FWARN("NVENC encode failed (%d)", st);
    }
    g_nv.nvEncUnmapInputResource(enc_, mr.mappedResource);
    return ok;
}

bool NvEncoder::Invalidate(uint64_t first, uint64_t last) {
    if (!enc_ || !rfi_ || last < first || last - first + 1 >= kDpb) return false;
    for (uint64_t f = first; f <= last; f++)
        if (g_nv.nvEncInvalidateRefFrames(enc_, f) != NV_ENC_SUCCESS) return false;
    return true;
}

bool NvEncoder::Reconfigure() {
    auto& ip = *(NV_ENC_INITIALIZE_PARAMS*)initParams_.data();
    ip.encodeConfig = (NV_ENC_CONFIG*)config_.data();
    NV_ENC_RECONFIGURE_PARAMS rp{NV_ENC_RECONFIGURE_PARAMS_VER};
    rp.reInitEncodeParams = ip;
    rp.resetEncoder = 0;
    rp.forceIDR = 0;
    return g_nv.nvEncReconfigureEncoder(enc_, &rp) == NV_ENC_SUCCESS;
}

void NvEncoder::SetBitrate(uint32_t kbps) {
    if (!enc_ || kbps == params_.kbps) return;
    auto& rc = ((NV_ENC_CONFIG*)config_.data())->rcParams;
    rc.averageBitRate = rc.maxBitRate = kbps * 1000;
    rc.vbvBufferSize = rc.vbvInitialDelay = (uint32_t)((uint64_t)kbps * 1000 * vbvFrames_ / params_.fps);
    if (Reconfigure()) params_.kbps = kbps;
    else FWARN("NVENC bitrate change to %u kbps failed", kbps);
}

void NvEncoder::Shutdown() {
    if (!enc_) return;
    for (void* r : registered_) g_nv.nvEncUnregisterResource(enc_, r);
    registered_.clear();
    if (bitstream_) g_nv.nvEncDestroyBitstreamBuffer(enc_, bitstream_);
    bitstream_ = nullptr;
    g_nv.nvEncDestroyEncoder(enc_);
    enc_ = nullptr;
}

}  // namespace flux
