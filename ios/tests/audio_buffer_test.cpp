#include "../RRC/AudioBuffer.h"
#include <cassert>
#include <iostream>
#include <vector>

int main() {
    rrc::AudioBuffer buffer;
    std::vector<float> pcm(12000 * 2);
    for (size_t i = 0; i < 12000; ++i) { pcm[i * 2] = float(i); pcm[i * 2 + 1] = -float(i); }
    std::vector<float> l(4800), r(4800);
    assert(buffer.Render(l.data(), r.data(), 480) == 0);
    buffer.Append(pcm.data(), 960);
    assert(buffer.Render(l.data(), r.data(), 480) == 0); // wait for 30 ms, don't drain during prebuffer
    assert(buffer.Size() == 960);
    buffer.Append(pcm.data() + 960 * 2, 480);
    assert(buffer.Render(l.data(), r.data(), 480) == 480);
    for (size_t i = 0; i < 480; ++i) { assert(l[i] == float(i)); assert(r[i] == -float(i)); }
    assert(buffer.Render(l.data(), r.data(), 1440) == 960);
    for (size_t i = 960; i < 1440; ++i) assert(l[i] == 0 && r[i] == 0);
    buffer.Append(pcm.data(), 480);
    assert(buffer.Render(l.data(), r.data(), 480) == 0); // underrun resumes only after prebuffering
    buffer.Reset();
    buffer.Append(pcm.data(), 4800);
    assert(buffer.Size() == 4800); // exactly 100 ms: retain
    buffer.Append(pcm.data() + 4800 * 2, 480);
    assert(buffer.Size() == 1920); // >100 ms: trim to newest 40 ms
    assert(buffer.Render(l.data(), r.data(), 480) == 480);
    assert(l[0] == 3360 && r[0] == -3360);
    buffer.Reset();
    assert(buffer.Size() == 0 && buffer.Render(l.data(), r.data(), 480) == 0);
    // Repeated ring wrap: preserve channel order and the latest samples, with no heap growth.
    for (size_t cycle = 0; cycle < 50; ++cycle) {
        buffer.Append(pcm.data(), 1440);
        assert(buffer.Render(l.data(), r.data(), 1440) == 1440);
        assert(l[1439] == 1439 && r[1439] == -1439);
    }
    buffer.Append(pcm.data(), 12000);
    assert(buffer.Size() == 1920);
    assert(buffer.Render(l.data(), r.data(), 480) == 480);
    assert(l[0] == 10080 && r[0] == -10080);
    std::cout << "PASS: prebuffer, stereo order, underrun, latency trim, reset, wrap and capacity\n";
}
