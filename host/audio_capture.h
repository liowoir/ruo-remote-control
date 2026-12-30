// What this PC is playing (WASAPI loopback of the default output device), as 48 kHz stereo float.
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <mmdeviceapi.h>
#include <wrl/client.h>
#include <string>
#include <vector>

namespace flux {

class AudioCapture {
public:
    ~AudioCapture() { Stop(); }
    bool Start();  // default render device; call on a COM (MTA) thread
    void Stop();
    // Appends whatever arrived since the last call (interleaved L/R, 48 kHz). Returns false if the device went
    // away (unplugged, default device changed): Stop() and Start() again.
    bool Read(std::vector<float>* out);
    bool DefaultDeviceChanged();  // cheap; checked every few seconds

private:
    void Convert(const BYTE* data, UINT32 frames, bool silent, std::vector<float>* out);
    Microsoft::WRL::ComPtr<IMMDeviceEnumerator> enumr_;
    Microsoft::WRL::ComPtr<IAudioClient> client_;
    Microsoft::WRL::ComPtr<IAudioCaptureClient> capture_;
    std::wstring deviceId_;
    // source format when Windows could not convert for us
    bool converted_ = true;  // stream already 48 kHz stereo float
    int channels_ = 2, rate_ = 48000, bits_ = 32;
    bool isFloat_ = true;
    double resamplePos_ = 0;
    float last_[2] = {0, 0};
};

// Silences this PC's speakers while a viewer wants the sound only on its side: mutes the default output device (loopback
// capture taps the sound before the mute, so the viewer still hears it). Never leaves the PC silent: undone when the
// viewer goes, the default device changes or the host ends; a note on disk undoes it at the next start after a crash.
class SpeakerMute {
public:
    explicit SpeakerMute(std::wstring noteFile) : note_(std::move(noteFile)) {}
    ~SpeakerMute() { Set(false); }
    void Recover();       // at start: undo what a killed host left behind
    void Set(bool want);  // call on a COM (MTA) thread, as often as you like
    bool Active() const { return active_; }

private:
    static Microsoft::WRL::ComPtr<IAudioEndpointVolume> Volume(const std::wstring& id, std::wstring* defaultId);
    std::wstring note_, device_;
    bool active_ = false, mine_ = false;  // mine_: it was not muted before
    ULONGLONG lastTryMs_ = 0;
};

}  // namespace flux
