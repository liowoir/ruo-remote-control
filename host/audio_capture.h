// What this PC is playing (WASAPI loopback of the default output device), as 48 kHz stereo float.
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <audioclient.h>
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

}  // namespace flux
