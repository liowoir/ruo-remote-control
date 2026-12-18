// RRC.exe --probe <ip> [seconds]: headless stutter diagnosis. Connects like a viewer (no window, no input),
// records every frame's host capture time and local arrival time, and writes a report to logs\probe-*.txt:
// gaps in capture time = the host stalled; gaps only in arrival time = the network or this PC's receive path.
#include "app.h"
#include "../core/bytes.h"
#include "../core/client.h"
#include "../core/platform.h"
#include "../win/sysmon.h"
#include "../core/sysstats.h"
#include "../client-win/resmon_view.h"
#include "../win/trustsync.h"
#include "../win/winutil.h"
#include <algorithm>
#include <cmath>
#include <opus.h>
#include <cstdio>

#include <mutex>
#include <string>
#include <vector>

using namespace flux;

// The diagnostic clients use this PC's real device identity (client.ini), not a throw-away one: a locked-down host
// only accepts devices that proved the owner's Google account. Never creates client.ini.
static Identity PersistentIdentity() {
    win::Ini ini = win::LoadIni(win::AppDataDir() + L"\\client.ini");
    uint8_t seed[32];
    char env[80];
    // --forge-test: a throw-away identity that only sits in the account's Drive list (no certificate)
    if (GetEnvironmentVariableA("RRC_PROBE_SEED", env, sizeof env) && FromHex(env, seed, 32)) return Identity::FromSeed(seed);
    if (!FromHex(ini["identity"], seed, 32)) RandomBytes(seed, 32);
    return Identity::FromSeed(seed);
}

namespace {

struct Rec {
    uint32_t id;
    uint64_t captureUs, completeUs;
    uint32_t bytes;
    bool key;
};

double Pct(std::vector<double> v, double p) {
    if (v.empty()) return 0;
    std::sort(v.begin(), v.end());
    return v[std::min(v.size() - 1, (size_t)(p * (v.size() - 1) + 0.5))];
}

}  // namespace

int ProbeMain(const std::wstring& where, int seconds) {
    win::InitLogging("probe", false);
    NetInit();
    win::RealtimeTiming();
    std::mutex mu;
    std::vector<Rec> recs;
    std::vector<std::string> notes;
    std::vector<uint32_t> rtts;
    std::string version = "(舊版主機，未回報)";
    int statsN = 0, detailN = 0;
    uint32_t detailProcs = 0;
    std::string lastStats;
    SysDetail lastDetail;
    uint64_t t0 = NowUs();

    Identity id = PersistentIdentity();
    ClientEndpoint ep;
    ClientEndpoint::Callbacks cb;
    cb.onFrame = [&](VideoAssembler::Frame&& f) {
        std::lock_guard<std::mutex> lk(mu);
        recs.push_back({f.id, f.captureUs, f.completeUs, (uint32_t)f.data.size(), (f.flags & proto::VF_KEY) != 0});
    };
    cb.onMessage = [&](uint8_t stream, const uint8_t* m, size_t n) {
        if (stream != proto::STREAM_CONTROL || n < 2) return;
        Reader r(m + 2, n - 2);
        std::lock_guard<std::mutex> lk(mu);
        char buf[160];
        switch (Get16(m)) {
        case proto::MSG_CONFIG: {
            int codec = r.U8(), w = r.U16(), h = r.U16(), fps = r.U16();
            snprintf(buf, sizeof buf, "%.1fs config %dx%d@%d %s", (NowUs() - t0) / 1e6, w, h, fps, codec ? "HEVC" : "H.264");
            notes.push_back(buf);
            break;
        }
        case proto::MSG_HOST_INFO: version = r.Str8(); break;
        case proto::MSG_STATS: {
            SysSummary s;
            if (ReadSummary(r, &s)) statsN++, lastStats = win::Utf8(resview::Short(s));
            break;
        }
        case proto::MSG_STATS_DETAIL: {
            SysDetail d;
            if (ReadDetail(r, &d)) {
                detailN++, detailProcs = d.processes;
                lastDetail = d;
            }
            break;
        }
        }
    };
    int audioN = 0, audioLost = 0;
    uint32_t audioLast = 0;
    double audioEnergy = 0;
    uint64_t audioSamples = 0, audioPrevUs = 0;
    std::vector<double> audioGaps;
    int oerr = 0;
    OpusDecoder* odec = opus_decoder_create(48000, 2, &oerr);
    cb.onFast = [&](const uint8_t* p, size_t n) {
        if (n < 6 || p[0] != proto::FAST_AUDIO || !odec) return;
        uint32_t seq = Get32(p + 1);
        float pcm[480 * 2 * 6];
        int got = opus_decode_float(odec, p + 5, (opus_int32)(n - 5), pcm, 480 * 6, 0);
        std::lock_guard<std::mutex> lk(mu);
        uint64_t now = NowUs();
        if (audioN && seq != audioLast + 1) audioLost += (int)(seq - audioLast - 1);
        if (audioPrevUs) audioGaps.push_back((now - audioPrevUs) / 1000.0);
        audioPrevUs = now;
        audioLast = seq;
        audioN++;
        for (int i = 0; i < got * 2; i++) audioEnergy += pcm[i] * pcm[i];
        audioSamples += got > 0 ? got * 2 : 0;
    };
    ClientCaps caps;
    caps.codecs = proto::CODEC_H264 | proto::CODEC_HEVC;
    caps.fps = 60;
    caps.maxKbps = 150000;
    win::Ini ci = win::LoadIni(win::AppDataDir() + L"\\client.ini");  // signaling server, for connecting by ID
    if (!ep.Start(id, "RRC 測試探針", ci["server"], caps, cb)) return 1;
    ConnectTarget t;
    std::string w8 = win::Utf8(where);
    if (w8.size() >= 6 && std::all_of(w8.begin(), w8.end(), ::isdigit)) t.hostId = w8;  // by ID, through the server
    else t.direct = w8;
    t.rememberDevice = false;
    char pw[64];
    if (GetEnvironmentVariableA("RRC_PROBE_PASSWORD", pw, sizeof pw)) t.password = pw;  // e.g. a connection code
    t.trustBundle = trustsync::MyBundle(id.pk);
    t.forceRelay = GetEnvironmentVariableA("RRC_PROBE_RELAY", pw, sizeof pw) > 0;
    ep.Connect(t);
    for (int i = 0; i < 150 && ep.State() != ClientState::Connected; i++) {
        if (ep.State() == ClientState::Failed) break;
        Sleep(100);
    }
    if (ep.State() != ClientState::Connected) {
        FWARN("probe: could not connect to %s", w8.c_str());
        return 2;
    }
    Writer sub;
    sub.U16(proto::MSG_STATS_SUB).U8(2);
    ep.SendMessage(proto::STREAM_CONTROL, sub);
    uint64_t start = NowUs();
    while (NowUs() - start < (uint64_t)seconds * 1000000) {
        Sleep(250);
        rtts.push_back(ep.GetStats().rttUs);
    }
    ep.Disconnect();
    Sleep(200);
    ep.Stop();

    std::lock_guard<std::mutex> lk(mu);
    std::wstring safe = where;
    for (auto& c : safe)
        if (c == L':') c = L'_';
    std::wstring path = win::LogDir() + L"\\probe-" + safe + L".txt";
    FILE* f = _wfopen(path.c_str(), L"wb");
    if (!f) {
        FWARN("probe: cannot write %s (errno %d)", win::Utf8(path).c_str(), errno);
        return 3;
    }
    auto out = [&](const char* fmt, auto... a) {
        char b[512];
        snprintf(b, sizeof b, fmt, a...);
        fputs(b, f);
    };
    out("RRC probe → %s, %d s, host version %s\n", t.direct.c_str(), seconds, version.c_str());
    for (auto& n : notes) out("  %s\n", n.c_str());
    out("resource stats: %d summaries, %d process tables (%u processes); last: %s\n", statsN, detailN, detailProcs,
        lastStats.c_str());
    out("audio: %d packets (%.1f s of sound), %d lost, level %.1f dBFS, packet gap p50 %.1f p99 %.1f max %.1f ms\n", audioN,
        audioN * 0.01, audioLost, audioSamples ? 10 * std::log10(audioEnergy / audioSamples + 1e-12) : -120.0, Pct(audioGaps, .5),
        Pct(audioGaps, .99), Pct(audioGaps, 1));
    if (odec) opus_decoder_destroy(odec);
    auto top = [&](const char* title, const std::vector<ProcRow>& rows) {
        out("%s\n", title);
        for (size_t i = 0; i < rows.size() && i < 6; i++)
            out("   %-32s cpu %5.1f%%  gpu %5.1f%%  vram %6.0f MB  mem %6.0f MB\n", rows[i].name.c_str(), rows[i].cpu, rows[i].gpu,
                rows[i].vram / 1e6, rows[i].mem / 1e6);
    };
    if (detailN) {
        out("host interrupts/DPC %.1f%%\n", lastDetail.dpc);
        top("host top CPU:", lastDetail.byCpu);
        top("host top GPU:", lastDetail.byGpu);
        out("host top memory (by program; mem = private working set, commit = private bytes):\n");
        for (size_t i = 0; i < lastDetail.byMem.size() && i < 10; i++)
            out("   %-32s x%-3u mem %7.0f MB  commit %7.0f MB\n", lastDetail.byMem[i].name.c_str(), lastDetail.byMem[i].count,
                lastDetail.byMem[i].mem / 1e6, lastDetail.byMem[i].commit / 1e6);
    }
    // Skip the first second (connection warm-up, first keyframe).
    std::vector<Rec> v;
    for (auto& r : recs)
        if (r.completeUs > start + 1000000) v.push_back(r);
    out("frames: %zu (%.1f fps)\n", v.size(), v.size() / std::max(1.0, seconds - 1.0));
    std::vector<double> capGap, arrGap, transit, size;
    int64_t minTransit = INT64_MAX;
    for (size_t i = 0; i < v.size(); i++) {
        int64_t tr = (int64_t)v[i].completeUs - ep.HostToLocalUs(v[i].captureUs);
        minTransit = std::min(minTransit, tr);
        size.push_back(v[i].bytes / 1024.0);
        if (i) {
            capGap.push_back((v[i].captureUs - v[i - 1].captureUs) / 1000.0);
            arrGap.push_back(((int64_t)v[i].completeUs - (int64_t)v[i - 1].completeUs) / 1000.0);
        }
    }
    for (auto& r : v) transit.push_back((((int64_t)r.completeUs - ep.HostToLocalUs(r.captureUs)) - minTransit) / 1000.0);
    out("capture gap ms   p50 %.1f  p99 %.1f  max %.1f\n", Pct(capGap, .5), Pct(capGap, .99), Pct(capGap, 1));
    out("arrival gap ms   p50 %.1f  p99 %.1f  max %.1f\n", Pct(arrGap, .5), Pct(arrGap, .99), Pct(arrGap, 1));
    out("extra transit ms p50 %.1f  p99 %.1f  max %.1f   (capture→fully received, above the minimum)\n", Pct(transit, .5),
        Pct(transit, .99), Pct(transit, 1));
    out("frame size KB    p50 %.1f  p99 %.1f  max %.1f\n", Pct(size, .5), Pct(size, .99), Pct(size, 1));
    std::vector<double> rt;
    for (auto r : rtts) rt.push_back(r / 1000.0);
    out("rtt ms           p50 %.1f  p99 %.1f  max %.1f\n", Pct(rt, .5), Pct(rt, .99), Pct(rt, 1));
    out("\nhitches (gap > 34 ms, i.e. 2+ frames at 60 fps):\n");
    out("  time_s   capture_gap  arrival_gap  transit  frame_KB  key  id\n");
    for (size_t i = 1; i < v.size(); i++) {
        double cg = (v[i].captureUs - v[i - 1].captureUs) / 1000.0;
        double ag = ((int64_t)v[i].completeUs - (int64_t)v[i - 1].completeUs) / 1000.0;
        if (cg > 34 || ag > 34)
            out("  %6.2f   %9.1f    %9.1f   %6.1f   %7.1f   %s   %u\n", (v[i].completeUs - start) / 1e6, cg, ag,
                transit[i], v[i].bytes / 1024.0, v[i].key ? "K" : " ", v[i].id);
    }
    fclose(f);
    FLOG("probe report: %s", win::Utf8(path).c_str());
    return 0;
}

// RRC.exe --sysmon-test: print what the resource monitor measures (logs\sysmon-test.txt) and how long it takes.
static uint64_t Ft2(FILETIME f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; }

int SysmonTestMain() {
    win::InitLogging("sysmon", false);
    std::mutex mu;
    std::string text;
    auto add = [&](const std::string& s) {
        std::lock_guard<std::mutex> lk(mu);
        text += s;
    };
    win::SysMonitor::Callbacks cb;
    cb.onSummary = [&](const SysSummary& s) {
        char b[512];
        snprintf(b, sizeof b, "cpu %.1f%% (%u cores) ram %.2f/%.2f GB commit %.2f/%.2f GB gpu %.1f%% vram %.2f/%.2f GB [%s] net rx %.1f tx %.1f KB/s\n",
                 s.cpu, s.cores, s.ramUsed / 1e9, s.ramTotal / 1e9, s.commitUsed / 1e9, s.commitLimit / 1e9, s.gpu, s.vramUsed / 1e9,
                 s.vramTotal / 1e9, s.gpuName.c_str(), s.netRx / 1e3, s.netTx / 1e3);
        std::string o = b;
        for (auto& d : s.disks) {
            snprintf(b, sizeof b, "   disk %s read %.1f write %.1f KB/s active %.1f%%\n", d.label.c_str(), d.readBps / 1e3, d.writeBps / 1e3, d.active);
            o += b;
        }
        for (auto& v : s.volumes) {
            snprintf(b, sizeof b, "   %c: %.1f / %.1f GB free\n", v.letter, v.free / 1e9, v.total / 1e9);
            o += b;
        }
        add(o);
    };
    cb.onDetail = [&](const SysDetail& d) {
        char b[512];
        snprintf(b, sizeof b, "detail: %u processes, dpc %.2f%%\n", d.processes, d.dpc);
        std::string o = b;
        auto list = [&](const char* title, const std::vector<ProcRow>& rows) {
            o += title;
            o += "\n";
            for (size_t i = 0; i < rows.size() && i < 6; i++) {
                auto& r = rows[i];
                snprintf(b, sizeof b, "   %-28s pid %6u x%-3u cpu %5.1f%% mem %7.1f MB commit %7.1f MB gpu %5.1f%% vram %7.1f MB io %.1f/%.1f KB/s\n",
                         r.name.c_str(), r.pid, r.count, r.cpu, r.mem / 1e6, r.commit / 1e6, r.gpu, r.vram / 1e6, r.ioRead / 1e3, r.ioWrite / 1e3);
                o += b;
            }
        };
        list(" by cpu", d.byCpu);
        list(" by mem", d.byMem);
        list(" by gpu", d.byGpu);
        list(" by io", d.byIo);
        add(o);
    };
    FILETIME c, e, k0, u0, k1, u1;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k0, &u0);
    {
        win::SysMonitor mon(cb);
        mon.SetLevel(1);
        Sleep(1500);
        GetProcessTimes(GetCurrentProcess(), &c, &e, &k0, &u0);
        Sleep(3000);
        GetProcessTimes(GetCurrentProcess(), &c, &e, &k1, &u1);
        char m[160];
        snprintf(m, sizeof m, "summary only: %.1f ms CPU per second", (Ft2(k1) + Ft2(u1) - Ft2(k0) - Ft2(u0)) / 1e4 / 3);
        add(std::string(m) + "\n");
        mon.SetLevel(2);
        Sleep(1500);
        GetProcessTimes(GetCurrentProcess(), &c, &e, &k0, &u0);
        Sleep(4000);
    }
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k1, &u1);
    auto ft = [](FILETIME f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; };
    char b[160];
    snprintf(b, sizeof b, "\nwith process tables: %.1f ms CPU per second\n", (ft(k1) + ft(u1) - ft(k0) - ft(u0)) / 1e4 / 4);
    text += b;
    FILE* f = _wfopen((win::LogDir() + L"\\sysmon-test.txt").c_str(), L"wb");
    if (f) {
        fputs(text.c_str(), f);
        fclose(f);
    }
    return 0;
}

// RRC.exe --resmon-shot <file.bmp>: render the 資源監視 window for this PC off-screen (never activated) and save it.
int ResmonShotMain(const std::wstring& outPath) {
    win::InitLogging("shot", false);
    resview::Register(GetModuleHandleW(nullptr));
    HWND w = resview::Open(nullptr, L"這台電腦（測試）", [] {}, false);
    SetWindowLongPtrW(w, GWL_EXSTYLE, GetWindowLongPtrW(w, GWL_EXSTYLE) | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE);
    SetWindowPos(w, HWND_BOTTOM, -6000, -6000, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    win::SysMonitor::Callbacks cb;
    cb.onSummary = [w](const SysSummary& s) { resview::PostSummary(w, s); };
    cb.onDetail = [w](const SysDetail& d) { resview::PostDetail(w, d); };
    auto mon = std::make_unique<win::SysMonitor>(cb);
    mon->SetLevel(2);
    uint64_t end = NowUs() + 9000000;
    MSG m;
    while (NowUs() < end) {
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(20);
    }
    mon.reset();
    while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    RECT rc;
    GetClientRect(w, &rc);
    HDC wdc = GetDC(w), dc = CreateCompatibleDC(wdc);
    HBITMAP bmp = CreateCompatibleBitmap(wdc, rc.right, rc.bottom);
    SelectObject(dc, bmp);
    PrintWindow(w, dc, PW_CLIENTONLY | PW_RENDERFULLCONTENT);
    BITMAPINFOHEADER bi{sizeof bi, rc.right, -rc.bottom, 1, 32, BI_RGB};
    std::vector<uint8_t> px((size_t)rc.right * rc.bottom * 4);
    GetDIBits(dc, bmp, 0, rc.bottom, px.data(), (BITMAPINFO*)&bi, DIB_RGB_COLORS);
    BITMAPFILEHEADER fh{0x4d42, (DWORD)(sizeof fh + sizeof bi + px.size()), 0, 0, sizeof fh + sizeof bi};
    FILE* f = _wfopen(outPath.c_str(), L"wb");
    if (f) {
        fwrite(&fh, sizeof fh, 1, f);
        fwrite(&bi, sizeof bi, 1, f);
        fwrite(px.data(), 1, px.size(), f);
        fclose(f);
    }
    ReleaseDC(w, wdc);
    DestroyWindow(w);
    return f ? 0 : 1;
}
// RRC.exe --probe-input <ip>: moves the host's mouse in a small square around the screen centre (~8 s) and measures
// how long each move takes until the host reports its cursor there (input path: send -> inject -> cursor).
int ProbeInputMain(const std::wstring& where) {
    win::InitLogging("probe", false);
    NetInit();
    win::RealtimeTiming();
    std::mutex mu;
    std::vector<std::tuple<uint16_t, uint16_t, uint64_t>> sent;  // (x, y, time)
    std::vector<double> lat;
    std::vector<std::string> samples;
    Identity id = PersistentIdentity();
    ClientEndpoint ep;
    ClientEndpoint::Callbacks cb;
    cb.onFrame = [](VideoAssembler::Frame&&) {};
    cb.onFast = [&](const uint8_t* p, size_t n) {
        if (n < 6 || p[0] != proto::FAST_CURSOR) return;
        int cx = Get16(p + 1), cy = Get16(p + 3);
        uint64_t now = NowUs();
        std::lock_guard<std::mutex> lk(mu);
        if (samples.size() < 12) samples.push_back(std::to_string(cx) + "," + std::to_string(cy) + (p[5] ? "" : " (hidden)"));
        for (size_t i = sent.size(); i-- > 0;) {
            auto [x, y, t] = sent[i];
            if (std::abs(x - cx) <= 200 && std::abs(y - cy) <= 200) {
                lat.push_back((now - t) / 1000.0);
                sent.erase(sent.begin(), sent.begin() + i + 1);
                break;
            }
        }
    };
    ClientCaps caps;
    caps.codecs = proto::CODEC_H264 | proto::CODEC_HEVC;
    caps.flags = proto::QF_NO_AUDIO;
    if (!ep.Start(id, "RRC 輸入測試", "", caps, cb)) return 1;
    ConnectTarget t;
    t.direct = win::Utf8(where);
    t.rememberDevice = false;
    ep.Connect(t);
    for (int i = 0; i < 100 && ep.State() != ClientState::Connected; i++) Sleep(100);
    if (ep.State() != ClientState::Connected) return 2;
    Sleep(1500);  // stream + cursor reports running
    std::vector<std::string> sentLog;
    // Like a real 1000 Hz mouse: a move every millisecond for 3 s around a 6% square at the centre.
    const int kMoves = 3000;
    for (int i = 0; i < kMoves; i++) {
        int side = (i / 250) % 4, k = (i % 250) / 25;
        int dx = side == 0 ? k : side == 1 ? 10 : side == 2 ? 10 - k : 0;
        int dy = side == 0 ? 0 : side == 1 ? k : side == 2 ? 10 : 10 - k;
        uint16_t x = (uint16_t)(30768 + dx * 400), y = (uint16_t)(30768 + dy * 400);
        {
            std::lock_guard<std::mutex> lk(mu);
            sent.emplace_back(x, y, NowUs());
            if (sentLog.size() < 6) sentLog.push_back(std::to_string(x) + "," + std::to_string(y));
        }
        Writer w;
        w.U16(proto::MSG_MOUSE_ABS).U16(x).U16(y);
        ep.SendMessage(proto::STREAM_CONTROL, w);
        SleepUs(1000);
    }
    Sleep(1500);
    ep.Disconnect();
    Sleep(200);
    ep.Stop();
    std::lock_guard<std::mutex> lk(mu);
    std::wstring safe = where;
    for (auto& c : safe)
        if (c == L':') c = L'_';
    FILE* f = _wfopen((win::LogDir() + L"\\input-" + safe + L".txt").c_str(), L"wb");
    if (!f) return 3;
    std::sort(lat.begin(), lat.end());
    auto pct = [&](double q) { return lat.empty() ? 0.0 : lat[std::min(lat.size() - 1, (size_t)(q * (lat.size() - 1)))]; };
    fprintf(f, "input round trip to %s (1000 Hz for 3 s): %zu of %d moves confirmed; p50 %.1f ms, p90 %.1f ms, max %.1f ms\n",
            win::Utf8(where).c_str(), lat.size(), kMoves, pct(.5), pct(.9), pct(1));
    fprintf(f, "first sent:");
    for (auto& s : sentLog) fprintf(f, " %s", s.c_str());
    fprintf(f, "\nfirst cursor reports:");
    for (auto& s : samples) fprintf(f, " %s", s.c_str());
    fprintf(f, "\n");
    fclose(f);
    return 0;
}