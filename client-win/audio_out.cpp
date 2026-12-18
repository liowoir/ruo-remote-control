#include "audio_out.h"
#include "../core/bytes.h"
#include "../core/platform.h"
#include "../core/protocol.h"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <audioclient.h>
#include <mmdeviceapi.h>
#include <wrl/client.h>
#include <opus.h>
#include <algorithm>
#include <vector>

using Microsoft::WRL::ComPtr;

namespace flux {

namespace {
constexpr int kFrame = 480;              // 10 ms at 48 kHz
constexpr size_t kStart = 2 * 1440;      // start playing once 30 ms are buffered
constexpr size_t kMax = 2 * 4800;        // more than 100 ms queued: drop down to kTrim (catch up after a stall)
constexpr size_t kTrim = 2 * 1920;
}  // namespace

AudioOut::AudioOut() { thread_ = std::thread([this] { Run(); }); }

AudioOut::~AudioOut() {
    stop_ = true;
    if (thread_.joinable()) thread_.join();
    if (dec_) opus_decoder_destroy(dec_);
}

void AudioOut::SetActive(uint32_t session) { active_ = session; }

void AudioOut::Append(const float* pcm, int frames) {
    ring_.insert(ring_.end(), pcm, pcm + frames * 2);
    if (ring_.size() > kMax) ring_.erase(ring_.begin(), ring_.begin() + (ring_.size() - kTrim));
}

void AudioOut::OnPacket(uint32_t session, const uint8_t* p, size_t n) {
    if (!enabled_ || session != active_ || n < 5) return;
    uint32_t seq = Get32(p);
    std::lock_guard<std::mutex> lk(mu_);
    if (!dec_ || decSession_ != session) {
        if (dec_) opus_decoder_destroy(dec_);
        int err = 0;
        dec_ = opus_decoder_create(48000, 2, &err);
        decSession_ = session;
        haveSeq_ = false;
        ring_.clear();
        if (!dec_) return;
    }
    float pcm[kFrame * 2 * 6];
    if (haveSeq_) {
        int32_t gap = (int32_t)(seq - lastSeq_ - 1);
        if (gap < 0) return;  // late or duplicate
        // A few lost packets: let Opus conceal them so there is no click; a long gap was silence on the host.
        if (gap > 0 && gap <= 3)
            for (int i = 0; i < gap; i++) {
                int got = opus_decode_float(dec_, nullptr, 0, pcm, kFrame, 0);
                if (got > 0) Append(pcm, got);
            }
    }
    lastSeq_ = seq;
    haveSeq_ = true;
    int got = opus_decode_float(dec_, p + 4, (opus_int32)(n - 4), pcm, kFrame * 6, 0);
    if (got > 0) Append(pcm, got);
}

void AudioOut::Run() {
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    RealtimeThread(true);
    HANDLE ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    while (!stop_) {
        if (!active_ || !enabled_) {  // no remote sound to play: keep the output device closed
            Sleep(100);
            continue;
        }
        ComPtr<IMMDeviceEnumerator> en;
        ComPtr<IMMDevice> dev;
        ComPtr<IAudioClient> client;
        ComPtr<IAudioRenderClient> render;
        WAVEFORMATEX fmt{WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0};
        UINT32 bufFrames = 0;
        if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL, IID_PPV_ARGS(&en))) ||
            FAILED(en->GetDefaultAudioEndpoint(eRender, eConsole, &dev)) ||
            FAILED(dev->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr, &client)) ||
            FAILED(client->Initialize(AUDCLNT_SHAREMODE_SHARED,
                                      AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
                                          AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
                                      200000, 0, &fmt, nullptr)) ||
            FAILED(client->SetEventHandle(ev)) || FAILED(client->GetBufferSize(&bufFrames)) ||
            FAILED(client->GetService(IID_PPV_ARGS(&render))) || FAILED(client->Start())) {
            Sleep(1000);  // no output device right now; try again
            continue;
        }
        LPWSTR id = nullptr;
        std::wstring devId;
        if (SUCCEEDED(dev->GetId(&id))) devId = id, CoTaskMemFree(id);
        FLOG("audio out: playing on the default output device (%u frame buffer)", bufFrames);
        bool playing = false;
        uint64_t lastCheck = NowMs();
        // Keep ~20 ms in the device; everything else waits in the ring so a late packet doesn't click.
        const UINT32 target = std::min<UINT32>(bufFrames, 960);
        while (!stop_ && active_ && enabled_) {
            WaitForSingleObject(ev, 50);
            UINT32 pad = 0;
            if (FAILED(client->GetCurrentPadding(&pad))) break;  // device gone
            if (pad >= target) continue;
            UINT32 want = target - pad;
            BYTE* buf = nullptr;
            if (FAILED(render->GetBuffer(want, &buf))) break;
            float* out = (float*)buf;
            UINT32 have = 0;
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (!playing && ring_.size() >= kStart) playing = true;
                if (playing) {
                    have = (UINT32)std::min<size_t>(want, ring_.size() / 2);
                    std::copy(ring_.begin(), ring_.begin() + have * 2, out);
                    ring_.erase(ring_.begin(), ring_.begin() + have * 2);
                    if (ring_.empty()) playing = false;  // ran dry: rebuffer before resuming
                }
            }
            std::fill(out + have * 2, out + want * 2, 0.0f);
            render->ReleaseBuffer(want, 0);
            if (NowMs() - lastCheck > 3000) {  // headphones plugged in / default device switched
                lastCheck = NowMs();
                ComPtr<IMMDevice> now;
                LPWSTR nid = nullptr;
                if (SUCCEEDED(en->GetDefaultAudioEndpoint(eRender, eConsole, &now)) && SUCCEEDED(now->GetId(&nid))) {
                    bool changed = devId != nid;
                    CoTaskMemFree(nid);
                    if (changed) break;
                }
            }
        }
        client->Stop();
    }
    CloseHandle(ev);
    CoUninitialize();
}

}  // namespace flux
