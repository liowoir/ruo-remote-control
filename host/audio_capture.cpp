#include "audio_capture.h"
#include "../core/platform.h"
#include <mmreg.h>
#include <algorithm>

using Microsoft::WRL::ComPtr;

namespace flux {

bool AudioCapture::Start() {
    Stop();
    if (!enumr_ && FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL, IID_PPV_ARGS(&enumr_)))) return false;
    ComPtr<IMMDevice> dev;
    if (FAILED(enumr_->GetDefaultAudioEndpoint(eRender, eConsole, &dev))) return false;  // no speakers / headphones
    LPWSTR id = nullptr;
    if (SUCCEEDED(dev->GetId(&id))) {
        deviceId_ = id;
        CoTaskMemFree(id);
    }
    if (FAILED(dev->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr, &client_))) return false;
    // Ask the audio engine for 48 kHz stereo float directly; it resamples / downmixes for us.
    WAVEFORMATEX want{};
    want.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
    want.nChannels = 2;
    want.nSamplesPerSec = 48000;
    want.wBitsPerSample = 32;
    want.nBlockAlign = 8;
    want.nAvgBytesPerSec = 48000 * 8;
    const REFERENCE_TIME buffer = 200000;  // 20 ms
    HRESULT hr = client_->Initialize(AUDCLNT_SHAREMODE_SHARED,
                                     AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
                                         AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
                                     buffer, 0, &want, nullptr);
    converted_ = SUCCEEDED(hr);
    if (!converted_) {
        // Older systems: take the mix format and convert here.
        client_.Reset();
        if (FAILED(dev->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr, &client_))) return false;
        WAVEFORMATEX* mix = nullptr;
        if (FAILED(client_->GetMixFormat(&mix))) return false;
        channels_ = mix->nChannels;
        rate_ = mix->nSamplesPerSec;
        bits_ = mix->wBitsPerSample;
        isFloat_ = mix->wFormatTag == WAVE_FORMAT_IEEE_FLOAT ||
                   (mix->wFormatTag == WAVE_FORMAT_EXTENSIBLE &&
                    ((WAVEFORMATEXTENSIBLE*)mix)->SubFormat.Data1 == WAVE_FORMAT_IEEE_FLOAT);  // {0003-0000-0010-...}
        hr = client_->Initialize(AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, buffer, 0, mix, nullptr);
        CoTaskMemFree(mix);
        if (FAILED(hr)) return false;
    }
    if (FAILED(client_->GetService(IID_PPV_ARGS(&capture_))) || FAILED(client_->Start())) return false;
    resamplePos_ = 0;
    FLOG("audio: capturing the default output device (%s)",
         converted_ ? "48 kHz stereo" : ("converting " + std::to_string(rate_) + " Hz, " + std::to_string(channels_) + " ch").c_str());
    return true;
}

void AudioCapture::Stop() {
    if (client_) client_->Stop();
    capture_.Reset();
    client_.Reset();
}

bool AudioCapture::DefaultDeviceChanged() {
    ComPtr<IMMDevice> dev;
    if (!enumr_ || FAILED(enumr_->GetDefaultAudioEndpoint(eRender, eConsole, &dev))) return !deviceId_.empty();
    LPWSTR id = nullptr;
    if (FAILED(dev->GetId(&id))) return false;
    bool changed = deviceId_ != id;
    CoTaskMemFree(id);
    return changed;
}

bool AudioCapture::Read(std::vector<float>* out) {
    if (!capture_) return false;
    for (;;) {
        UINT32 next = 0;
        HRESULT hr = capture_->GetNextPacketSize(&next);
        if (FAILED(hr)) return false;  // AUDCLNT_E_DEVICE_INVALIDATED and friends
        if (!next) return true;
        BYTE* data = nullptr;
        UINT32 frames = 0;
        DWORD flags = 0;
        if (FAILED(capture_->GetBuffer(&data, &frames, &flags, nullptr, nullptr))) return false;
        Convert(data, frames, (flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0, out);
        capture_->ReleaseBuffer(frames);
    }
}

void AudioCapture::Convert(const BYTE* data, UINT32 frames, bool silent, std::vector<float>* out) {
    if (converted_) {
        size_t at = out->size();
        out->resize(at + frames * 2);
        if (silent) std::fill(out->begin() + at, out->end(), 0.0f);
        else memcpy(out->data() + at, data, frames * 8);
        return;
    }
    // Generic path: first two channels (mono duplicated), linear resampling to 48 kHz.
    auto sample = [&](UINT32 f, int ch) -> float {
        if (silent) return 0;
        int c = std::min(ch, channels_ - 1);
        const BYTE* p = data + ((size_t)f * channels_ + c) * (bits_ / 8);
        if (isFloat_) return *(const float*)p;
        if (bits_ == 16) return *(const int16_t*)p / 32768.0f;
        if (bits_ == 32) return *(const int32_t*)p / 2147483648.0f;
        if (bits_ == 24) return ((int32_t)((p[0] << 8) | (p[1] << 16) | (p[2] << 24)) >> 8) / 8388608.0f;
        return 0;
    };
    double step = (double)rate_ / 48000.0;
    while (resamplePos_ < frames) {
        UINT32 i = (UINT32)resamplePos_;
        double t = resamplePos_ - i;
        for (int ch = 0; ch < 2; ch++) {
            float a = i == 0 ? last_[ch] : sample(i - 1, ch), b = sample(i, ch);
            out->push_back((float)(a + (b - a) * t));
        }
        resamplePos_ += step;
    }
    resamplePos_ -= frames;
    if (frames) {
        last_[0] = sample(frames - 1, 0);
        last_[1] = sample(frames - 1, 1);
    }
}

ComPtr<IAudioEndpointVolume> SpeakerMute::Volume(const std::wstring& id, std::wstring* defaultId) {
    ComPtr<IMMDeviceEnumerator> e;
    ComPtr<IMMDevice> d;
    ComPtr<IAudioEndpointVolume> v;
    if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL, IID_PPV_ARGS(&e)))) return v;
    if (FAILED(id.empty() ? e->GetDefaultAudioEndpoint(eRender, eConsole, &d) : e->GetDevice(id.c_str(), &d))) return v;
    LPWSTR s = nullptr;
    if (defaultId && SUCCEEDED(d->GetId(&s))) {
        *defaultId = s;
        CoTaskMemFree(s);
    }
    d->Activate(__uuidof(IAudioEndpointVolume), CLSCTX_ALL, nullptr, &v);
    return v;
}

void SpeakerMute::Recover() {
    FILE* f = _wfopen(note_.c_str(), L"rb");
    if (!f) return;
    wchar_t id[512]{};
    fread(id, sizeof(wchar_t), 511, f);
    fclose(f);
    if (id[0]) {
        auto v = Volume(id, nullptr);
        if (!v) return;  // the device is not there right now (switched-off headset): keep the note, try at the next start
        v->SetMute(FALSE, nullptr);
        FLOG("audio: speakers back on (the last run ended while they were muted for a viewer)");
    }
    _wremove(note_.c_str());
}

void SpeakerMute::Set(bool want) {
    if (want == active_) return;
    if (want) {
        if (GetTickCount64() - lastTryMs_ < 3000) return;
        lastTryMs_ = GetTickCount64();
        std::wstring id;
        auto v = Volume(L"", &id);
        BOOL was = FALSE;
        if (!v || id.empty() || FAILED(v->GetMute(&was))) return;
        mine_ = !was;
        device_ = id;
        if (mine_) {
            FILE* f = _wfopen(note_.c_str(), L"wb");  // first the note, then the mute: a crash in between does no harm
            if (!f) return;
            fwrite(id.c_str(), sizeof(wchar_t), id.size(), f);
            fclose(f);
            if (FAILED(v->SetMute(TRUE, nullptr))) {
                _wremove(note_.c_str());
                return;
            }
        }
        active_ = true;
        FLOG("audio: speakers muted, a viewer wants the sound only on its side%s", mine_ ? "" : " (they already were)");
        return;
    }
    active_ = false;
    lastTryMs_ = 0;
    if (!mine_) return;
    mine_ = false;
    auto v = Volume(device_, nullptr);
    if (!v || FAILED(v->SetMute(FALSE, nullptr))) return;  // device gone: the note stays for the next start
    _wremove(note_.c_str());
    FLOG("audio: speakers back on");
}

}  // namespace flux
