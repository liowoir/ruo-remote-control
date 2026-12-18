// Seeing the secure desktop (UAC prompt, lock screen, the "these programs are still open" shutdown screen).
//
// The host process cannot capture it: DXGI Desktop Duplication fails with E_ACCESSDENIED while the input desktop is not
// the user's. The secure-input helper (SYSTEM, attached to whatever desktop is receiving input) can, so while the
// secure desktop is up it takes screenshots (GDI) and drops them into a shared-memory section; the host feeds those into
// its normal convert -> encode path instead of the duplication frames. Input already goes the same way (secureinput.h).
#pragma once
#include <windows.h>
#include <cstdint>
#include <vector>

namespace flux {

class DesktopCapture;

inline constexpr wchar_t kSecureFrameName[] = L"Global\\RRCSecureFrame";
inline constexpr size_t kSecureFrameMax = 5120ull * 2880 * 4;  // pixels the section can carry (one display)

struct SecureFrameHeader {
    volatile LONG seq;                      // helper: odd while writing, even when a frame is complete
    LONG left, top, right, bottom;          // host: the display rectangle it wants (desktop coordinates)
    LONG width, height, pitch;              // helper: what it captured
    LONG cursorX, cursorY, cursorVisible;   // helper: the pointer, relative to the rectangle
    LONG helperTick;                        // helper: GetTickCount() of the last frame
    LONG reserved[4];
};
static_assert(sizeof(SecureFrameHeader) <= 64, "header must fit in front of the pixels");
inline constexpr size_t kSecureFramePixelOffset = 64;

// Host process side.
class SecureFrameSource {
public:
    ~SecureFrameSource() { Close(); }
    bool Open(const RECT& displayRect);  // creates the section (once) and tells the helper which rectangle to capture
    void Close();
    // Waits up to timeoutMs for a newer picture; 1 = it was uploaded into cap.Frame(), 0 = nothing new, -1 = unusable.
    // cursor: the pointer relative to the display, visible: whether it is shown.
    int Acquire(DesktopCapture& cap, int timeoutMs, POINT* cursor, bool* visible);

private:
    HANDLE map_ = nullptr;
    uint8_t* view_ = nullptr;
    LONG lastSeq_ = 0;
    int w_ = 0, h_ = 0;
    std::vector<uint8_t> tmp_;
};

// Helper (SYSTEM) side: runs forever on its own thread; captures only while the input desktop is not "Default".
void RunSecureFrameCapture();

}  // namespace flux
