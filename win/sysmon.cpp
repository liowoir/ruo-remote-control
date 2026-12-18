#include "sysmon.h"
#include "winutil.h"
#include "../core/platform.h"
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <winternl.h>
#include <d3dkmthk.h>
#include <dxgi.h>
#include <psapi.h>
#include <winioctl.h>
#include <algorithm>
#include <map>
#include <unordered_map>

namespace flux::win {

namespace {

uint64_t Ft(const FILETIME& f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; }

template <class T>
std::vector<T> Top(std::vector<T> v, size_t n, bool (*less)(const T&, const T&)) {
    if (v.size() > n) {
        std::partial_sort(v.begin(), v.begin() + n, v.end(), [&](const T& a, const T& b) { return less(b, a); });
        v.resize(n);
    } else {
        std::sort(v.begin(), v.end(), [&](const T& a, const T& b) { return less(b, a); });
    }
    return v;
}

// ---------------------------------------------------------------- CPU / memory

class Cpu {
public:
    float Sample() {
        FILETIME idle, kern, user;
        if (!GetSystemTimes(&idle, &kern, &user)) return 0;
        uint64_t i = Ft(idle), t = Ft(kern) + Ft(user);  // kernel time includes idle
        float pct = 0;
        if (lastTotal_ && t > lastTotal_) pct = 100.0f * (1.0f - (float)(i - lastIdle_) / (float)(t - lastTotal_));
        lastIdle_ = i;
        lastTotal_ = t;
        return std::clamp(pct, 0.0f, 100.0f);
    }

private:
    uint64_t lastIdle_ = 0, lastTotal_ = 0;
};

// ---------------------------------------------------------------- NVIDIA: NVML (ships with the driver) is far cheaper
// than the D3DKMT engine counters for the once-a-second summary.

class Nvml {
public:
    bool Init() {
        HMODULE m = LoadLibraryExW(L"nvml.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!m) return false;
        auto init = (int(*)())GetProcAddress(m, "nvmlInit_v2");
        auto byIndex = (int(*)(unsigned, void**))GetProcAddress(m, "nvmlDeviceGetHandleByIndex_v2");
        util_ = (int(*)(void*, Util*))GetProcAddress(m, "nvmlDeviceGetUtilizationRates");
        mem_ = (int(*)(void*, Mem*))GetProcAddress(m, "nvmlDeviceGetMemoryInfo");
        if (!init || !byIndex || !util_ || !mem_ || init() != 0 || byIndex(0, &dev_) != 0) return false;
        return true;
    }
    bool Sample(SysSummary* out) {
        Util u{};
        Mem mm{};
        if (util_(dev_, &u) != 0 || mem_(dev_, &mm) != 0) return false;
        out->gpu = (float)u.gpu;
        out->vramUsed = mm.used;
        out->vramTotal = mm.total;
        return true;
    }

private:
    struct Util {
        unsigned gpu, memory;
    };
    struct Mem {
        unsigned long long total, free, used;
    };
    void* dev_ = nullptr;
    int (*util_)(void*, Util*) = nullptr;
    int (*mem_)(void*, Mem*) = nullptr;
};

// ---------------------------------------------------------------- GPU (the counters Task Manager uses, any vendor)

using QueryStatsFn = NTSTATUS(APIENTRY*)(const D3DKMT_QUERYSTATISTICS*);

class Gpu {
public:
    struct ProcUse {
        float gpu = 0;
        uint64_t vram = 0;
    };

    bool Init() {
        q_ = (QueryStatsFn)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTQueryStatistics");
        if (!q_) return false;
        IDXGIFactory1* f = nullptr;
        if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&f)))) return false;
        IDXGIAdapter1* a = nullptr;
        SIZE_T best = 0;
        for (UINT i = 0; f->EnumAdapters1(i, &a) != DXGI_ERROR_NOT_FOUND; i++) {
            DXGI_ADAPTER_DESC1 d;
            if (SUCCEEDED(a->GetDesc1(&d)) && !(d.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) && d.DedicatedVideoMemory > best) {
                best = d.DedicatedVideoMemory;
                luid_ = d.AdapterLuid;
                name_ = Utf8(d.Description);
            }
            a->Release();
        }
        f->Release();
        if (!best) return false;
        D3DKMT_QUERYSTATISTICS s{};
        s.Type = D3DKMT_QUERYSTATISTICS_ADAPTER;
        if (!Query(s)) return false;
        nodes_ = s.QueryResult.AdapterInformation.NodeCount;
        for (ULONG i = 0; i < s.QueryResult.AdapterInformation.NbSegments; i++) {
            D3DKMT_QUERYSTATISTICS g{};
            g.Type = D3DKMT_QUERYSTATISTICS_SEGMENT;
            g.QuerySegment.SegmentId = i;
            if (Query(g) && !g.QueryResult.SegmentInformation.Aperture) local_.push_back(i);  // dedicated VRAM
        }
        lastNode_.assign(nodes_, -1);
        ok_ = true;
        nvmlOk_ = name_.find("NVIDIA") != std::string::npos && nvml_.Init();
        return true;
    }
    bool Ok() const { return ok_; }
    const std::string& Name() const { return name_; }

    void Sample(SysSummary* out, uint64_t nowUs) {
        out->gpuName = name_;
        if (nvmlOk_ && nvml_.Sample(out)) return;
        if (!ok_) return;
        // Busiest engine, like Task Manager: a game maxing 3D shows 100% even with the copy/video engines idle.
        float busiest = 0;
        uint64_t dt = nowUs - lastUs_;
        for (ULONG n = 0; n < nodes_; n++) {
            D3DKMT_QUERYSTATISTICS s{};
            s.Type = D3DKMT_QUERYSTATISTICS_NODE;
            s.QueryNode.NodeId = n;
            if (!Query(s)) continue;
            int64_t rt = s.QueryResult.NodeInformation.GlobalInformation.RunningTime.QuadPart;  // 100 ns units
            if (lastNode_[n] >= 0 && lastUs_ && dt > 0) busiest = std::max(busiest, (float)(rt - lastNode_[n]) / (dt * 10.0f) * 100);
            lastNode_[n] = rt;
        }
        lastUs_ = nowUs;
        out->gpu = std::clamp(busiest, 0.0f, 100.0f);
        for (ULONG seg : local_) {
            D3DKMT_QUERYSTATISTICS s{};
            s.Type = D3DKMT_QUERYSTATISTICS_SEGMENT;
            s.QuerySegment.SegmentId = seg;
            if (!Query(s)) continue;
            out->vramTotal += s.QueryResult.SegmentInformation.CommitLimit;
            out->vramUsed += s.QueryResult.SegmentInformation.BytesResident;
        }
    }

    // Per-process engine time and dedicated memory. Only processes holding video memory get their engines read,
    // which keeps this to roughly one query per process.
    ProcUse SampleProcess(uint32_t pid, uint64_t createTime, uint64_t nowUs, bool fullSweep) {
        ProcUse u;
        if (!ok_) return u;
        auto& p = procs_[pid];
        p.seen = nowUs;
        if (!fullSweep && p.create == createTime && p.noGpu) return u;  // re-checked on the next full sweep
        if (p.create != createTime) {
            if (p.h) CloseHandle(p.h);
            p = Proc{};
            p.seen = nowUs;
            p.create = createTime;
            p.h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
            if (!p.h) p.h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            p.node.assign(nodes_, -1);
        }
        if (!p.h) return u;
        DWORD code = 0;
        if (GetExitCodeProcess(p.h, &code) && code != STILL_ACTIVE) {  // exited between the list and now: let it go
            CloseHandle(p.h);
            p.h = nullptr;
            return u;
        }
        for (ULONG seg : local_) {
            D3DKMT_QUERYSTATISTICS s{};
            s.Type = D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT;
            s.hProcess = p.h;
            s.QueryProcessSegment.SegmentId = seg;
            s.AdapterLuid = luid_;
            NTSTATUS st = q_(&s);
            if (st >= 0) u.vram += s.QueryResult.ProcessSegmentInformation.BytesCommitted;
            // (fails with STATUS_INVALID_PARAMETER for processes that never touched this GPU)
        }
        p.noGpu = !u.vram;
        if (!u.vram) {
            p.node.assign(nodes_, -1);
            return u;
        }
        uint64_t dt = nowUs - p.lastUs;
        for (ULONG n = 0; n < nodes_; n++) {
            D3DKMT_QUERYSTATISTICS s{};
            s.Type = D3DKMT_QUERYSTATISTICS_PROCESS_NODE;
            s.hProcess = p.h;
            s.QueryProcessNode.NodeId = n;
            if (!Query(s)) continue;
            int64_t rt = s.QueryResult.ProcessNodeInformation.RunningTime.QuadPart;
            if (p.node[n] >= 0 && p.lastUs && dt > 0) u.gpu = std::max(u.gpu, (float)(rt - p.node[n]) / (dt * 10.0f) * 100);
            p.node[n] = rt;
        }
        p.lastUs = nowUs;
        u.gpu = std::clamp(u.gpu, 0.0f, 100.0f);
        return u;
    }

    void ForgetGone(uint64_t nowUs) {
        for (auto it = procs_.begin(); it != procs_.end();)
            if (it->second.seen != nowUs) {
                if (it->second.h) CloseHandle(it->second.h);
                it = procs_.erase(it);
            } else {
                ++it;
            }
    }

    // An open process handle keeps an exited process (its PEB, memory accounting, the PID) alive as a zombie, so
    // nothing may stay open between samples that are far apart (stall reports) or once nobody watches the table.
    void ForgetAll() {
        for (auto& [pid, p] : procs_)
            if (p.h) CloseHandle(p.h);
        procs_.clear();
    }

    ~Gpu() { ForgetAll(); }

private:
    bool Query(D3DKMT_QUERYSTATISTICS& s) {
        s.AdapterLuid = luid_;
        return q_(&s) >= 0;
    }
    struct Proc {
        HANDLE h = nullptr;
        uint64_t create = 0, lastUs = 0, seen = 0;
        bool noGpu = false;
        std::vector<int64_t> node;
    };
    QueryStatsFn q_ = nullptr;
    LUID luid_{};
    std::string name_;
    ULONG nodes_ = 0;
    std::vector<ULONG> local_;
    std::vector<int64_t> lastNode_;
    uint64_t lastUs_ = 0;
    bool ok_ = false;
    Nvml nvml_;
    bool nvmlOk_ = false;
    std::unordered_map<uint32_t, Proc> procs_;
};

// ---------------------------------------------------------------- network (physical adapters only: no double counting)

class Net {
public:
    void Rescan() {
        luids_.clear();
        MIB_IF_TABLE2* t = nullptr;
        if (GetIfTable2(&t) != NO_ERROR) return;
        for (ULONG i = 0; i < t->NumEntries; i++) {
            auto& r = t->Table[i];
            if (r.InterfaceAndOperStatusFlags.HardwareInterface && !r.InterfaceAndOperStatusFlags.FilterInterface &&
                r.OperStatus == IfOperStatusUp && r.Type != IF_TYPE_SOFTWARE_LOOPBACK)
                luids_.push_back(r.InterfaceLuid);
        }
        FreeMibTable(t);
        lastUs_ = 0;
    }
    void Sample(SysSummary* out, uint64_t nowUs) {
        uint64_t rx = 0, tx = 0;
        for (auto& l : luids_) {
            MIB_IF_ROW2 r{};
            r.InterfaceLuid = l;
            if (GetIfEntry2(&r) != NO_ERROR) continue;
            rx += r.InOctets;
            tx += r.OutOctets;
        }
        if (lastUs_ && nowUs > lastUs_ && rx >= lastRx_ && tx >= lastTx_) {
            double s = (nowUs - lastUs_) / 1e6;
            out->netRx = (uint64_t)((rx - lastRx_) / s);
            out->netTx = (uint64_t)((tx - lastTx_) / s);
        }
        lastRx_ = rx;
        lastTx_ = tx;
        lastUs_ = nowUs;
    }

private:
    std::vector<NET_LUID> luids_;
    uint64_t lastRx_ = 0, lastTx_ = 0, lastUs_ = 0;
};

// ---------------------------------------------------------------- disks: I/O per physical disk, space per volume

class Disks {
public:
    ~Disks() { Close(); }
    void Rescan() {
        Close();
        std::map<DWORD, std::string> letters;
        DWORD mask = GetLogicalDrives();
        letterList_.clear();
        for (int i = 0; i < 26; i++) {
            if (!(mask & (1u << i))) continue;
            wchar_t root[] = {(wchar_t)(L'A' + i), L':', L'\\', 0};
            if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
            letterList_.push_back((char)('A' + i));
            wchar_t dev[] = {L'\\', L'\\', L'.', L'\\', (wchar_t)(L'A' + i), L':', 0};
            HANDLE v = CreateFileW(dev, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (v == INVALID_HANDLE_VALUE) continue;
            union {
                VOLUME_DISK_EXTENTS ext;
                uint8_t raw[sizeof(VOLUME_DISK_EXTENTS) + 7 * sizeof(DISK_EXTENT)];
            } u;
            DWORD got = 0;
            if (DeviceIoControl(v, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, &u, sizeof u, &got, nullptr))
                for (DWORD e = 0; e < u.ext.NumberOfDiskExtents && e < 8; e++) {
                    auto& s = letters[u.ext.Extents[e].DiskNumber];
                    s += (s.empty() ? "" : " ") + std::string(1, (char)('A' + i)) + ":";
                }
            CloseHandle(v);
        }
        for (DWORD n = 0; n < 32; n++) {
            std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(n);
            HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (h == INVALID_HANDLE_VALUE) continue;
            Disk d;
            d.h = h;
            d.label = std::to_string(n) + (letters.count(n) ? " (" + letters[n] + ")" : "");
            disks_.push_back(d);
        }
    }
    void Sample(SysSummary* out) {
        for (auto& d : disks_) {
            DISK_PERFORMANCE p{};
            DWORD got = 0;
            if (!DeviceIoControl(d.h, IOCTL_DISK_PERFORMANCE, nullptr, 0, &p, sizeof p, &got, nullptr)) continue;
            SysSummary::Disk o;
            o.label = d.label;
            int64_t dq = p.QueryTime.QuadPart - d.query;  // 100 ns
            if (d.query && dq > 0) {
                double s = dq / 1e7;
                o.readBps = (uint64_t)std::max<int64_t>(0, p.BytesRead.QuadPart - d.read) / s;
                o.writeBps = (uint64_t)std::max<int64_t>(0, p.BytesWritten.QuadPart - d.written) / s;
                o.active = std::clamp(100.0f * (1.0f - (float)(p.IdleTime.QuadPart - d.idle) / (float)dq), 0.0f, 100.0f);
            }
            d.read = p.BytesRead.QuadPart;
            d.written = p.BytesWritten.QuadPart;
            d.idle = p.IdleTime.QuadPart;
            d.query = p.QueryTime.QuadPart;
            out->disks.push_back(o);
        }
    }
    void Space(std::vector<SysSummary::Volume>* out) {
        out->clear();
        for (char c : letterList_) {
            wchar_t root[] = {(wchar_t)c, L':', L'\\', 0};
            ULARGE_INTEGER total{}, freeB{};
            if (!GetDiskFreeSpaceExW(root, nullptr, &total, &freeB)) continue;
            out->push_back({c, total.QuadPart, freeB.QuadPart});
        }
    }

private:
    struct Disk {
        HANDLE h = nullptr;
        std::string label;
        int64_t read = 0, written = 0, idle = 0, query = 0;
    };
    void Close() {
        for (auto& d : disks_) CloseHandle(d.h);
        disks_.clear();
    }
    std::vector<Disk> disks_;
    std::vector<char> letterList_;
};

// ---------------------------------------------------------------- processes (one NtQuerySystemInformation per sample)

struct SpiEntry {  // SYSTEM_PROCESS_INFORMATION, full layout (winternl.h hides most of it)
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
};

struct ProcPerf {  // SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION
    LARGE_INTEGER IdleTime, KernelTime, UserTime, DpcTime, InterruptTime;
    ULONG InterruptCount;
};

using NtQsiFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

class Procs {
public:
    Procs() { q_ = (NtQsiFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"); }

    void Sample(SysDetail* out, Gpu& gpu, int cores, uint64_t nowUs) {
        if (!q_) return;
        ULONG need = 0;
        if (buf_.empty()) buf_.resize(1 << 20);
        LONG st;
        while ((st = q_(5 /*SystemProcessInformation*/, buf_.data(), (ULONG)buf_.size(), &need)) == (LONG)0xC0000004)
            buf_.resize(std::max<size_t>(need + 65536, buf_.size() * 2));
        if (st < 0) return;
        double dt = lastUs_ ? (nowUs - lastUs_) / 1e6 : 0;
        std::unordered_map<uint32_t, Prev> next;
        std::vector<ProcRow> rows;
        std::map<std::string, ProcRow> byName;
        for (size_t off = 0;;) {
            auto* e = (SpiEntry*)(buf_.data() + off);
            uint32_t pid = (uint32_t)(uintptr_t)e->UniqueProcessId;
            // Skip the idle process, and exited processes something still holds open (zombies: no threads). Treating
            // a zombie as alive would make us keep our own handle to it forever (ForgetGone only drops unlisted ones).
            if (pid && e->NumberOfThreads) {
                ProcRow r;
                r.pid = pid;
                r.name = e->ImageName.Buffer ? Utf8(std::wstring(e->ImageName.Buffer, e->ImageName.Length / 2))
                                             : (pid == 4 ? "System" : "?");
                r.mem = e->WorkingSetPrivateSize.QuadPart;
                r.commit = e->PrivatePageCount;
                Prev p{(uint64_t)e->CreateTime.QuadPart, (uint64_t)(e->UserTime.QuadPart + e->KernelTime.QuadPart),
                       (uint64_t)e->ReadTransferCount.QuadPart, (uint64_t)e->WriteTransferCount.QuadPart};
                auto it = prev_.find(pid);
                if (dt > 0 && it != prev_.end() && it->second.create == p.create) {
                    r.cpu = (float)((p.cpu - it->second.cpu) / (dt * 1e7 * cores) * 100);
                    r.ioRead = (uint64_t)((p.read - it->second.read) / dt);
                    r.ioWrite = (uint64_t)((p.write - it->second.write) / dt);
                }
                next[pid] = p;
                auto g = gpu.SampleProcess(pid, p.create, nowUs, sweep_ % 5 == 0);
                r.gpu = g.gpu;
                r.vram = g.vram;
                auto& n = byName[r.name];
                if (n.name.empty()) {
                    n.name = r.name;
                    n.count = 0;
                }
                n.count++;
                n.cpu += r.cpu;
                n.mem += r.mem;
                n.commit += r.commit;
                rows.push_back(std::move(r));
            }
            if (!e->NextEntryOffset) break;
            off += e->NextEntryOffset;
        }
        gpu.ForgetGone(nowUs);
        sweep_++;
        prev_.swap(next);
        lastUs_ = nowUs;
        out->processes = (uint32_t)rows.size();
        out->byCpu = Top<ProcRow>(rows, 15, [](const ProcRow& a, const ProcRow& b) { return a.cpu < b.cpu; });
        std::vector<ProcRow> named;
        for (auto& [k, v] : byName) named.push_back(v);
        out->byMem = Top<ProcRow>(named, 15, [](const ProcRow& a, const ProcRow& b) { return a.mem < b.mem; });
        std::vector<ProcRow> gpuRows;
        for (auto& r : rows)
            if (r.vram || r.gpu > 0) gpuRows.push_back(r);
        out->byGpu = Top<ProcRow>(gpuRows, 15, [](const ProcRow& a, const ProcRow& b) {
            return a.gpu != b.gpu ? a.gpu < b.gpu : a.vram < b.vram;
        });
        out->byIo = Top<ProcRow>(rows, 15, [](const ProcRow& a, const ProcRow& b) { return a.ioRead + a.ioWrite < b.ioRead + b.ioWrite; });
        out->dpc = Dpc();
    }

private:
    float Dpc() {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        std::vector<ProcPerf> p(si.dwNumberOfProcessors);
        ULONG got = 0;
        if (q_(8 /*SystemProcessorPerformanceInformation*/, p.data(), (ULONG)(p.size() * sizeof(ProcPerf)), &got) < 0) return 0;
        uint64_t busy = 0, total = 0;
        for (auto& c : p) {
            busy += c.DpcTime.QuadPart + c.InterruptTime.QuadPart;
            total += c.KernelTime.QuadPart + c.UserTime.QuadPart;
        }
        float pct = 0;
        if (lastDpcTotal_ && total > lastDpcTotal_) pct = (float)(busy - lastDpcBusy_) / (float)(total - lastDpcTotal_) * 100;
        lastDpcBusy_ = busy;
        lastDpcTotal_ = total;
        return std::clamp(pct, 0.0f, 100.0f);
    }
    struct Prev {
        uint64_t create, cpu, read, write;
    };
    NtQsiFn q_ = nullptr;
    std::vector<uint8_t> buf_;
    std::unordered_map<uint32_t, Prev> prev_;
    uint64_t lastUs_ = 0, lastDpcBusy_ = 0, lastDpcTotal_ = 0;
    uint32_t sweep_ = 0;  // processes without GPU memory are re-checked every 5th sample (10 s)
};

// ---------------------------------------------------------------- everything together

class Sampler {
public:
    Sampler() {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        cores_ = (int)si.dwNumberOfProcessors;
        gpu_.Init();
    }
    void Summary(SysSummary* s, uint64_t nowUs) {
        if (nowUs - lastRescanUs_ > 30000000) {  // adapters / disks come and go rarely
            net_.Rescan();
            disks_.Rescan();
            lastRescanUs_ = nowUs;
            lastSpaceUs_ = 0;
        }
        s->cores = (uint16_t)cores_;
        s->cpu = cpu_.Sample();
        // GlobalMemoryStatusEx's "page file" fields are the commit charge and limit; GetPerformanceInfo would also
        // count every process, thread and handle in the system just to fill fields we don't use.
        MEMORYSTATUSEX m{sizeof m};
        if (GlobalMemoryStatusEx(&m)) {
            s->ramTotal = m.ullTotalPhys;
            s->ramUsed = m.ullTotalPhys - m.ullAvailPhys;
            s->commitLimit = m.ullTotalPageFile;
            s->commitUsed = m.ullTotalPageFile - m.ullAvailPageFile;
        }
        gpu_.Sample(s, nowUs);
        net_.Sample(s, nowUs);
        disks_.Sample(s);
        if (nowUs - lastSpaceUs_ > 15000000 || !lastSpaceUs_) {
            disks_.Space(&volumes_);
            lastSpaceUs_ = nowUs;
        }
        s->volumes = volumes_;
    }
    void Detail(SysDetail* d, uint64_t nowUs) { procs_.Sample(d, gpu_, cores_, nowUs); }
    void DropProcessHandles() { gpu_.ForgetAll(); }

private:
    int cores_ = 1;
    Cpu cpu_;
    Gpu gpu_;
    Net net_;
    Disks disks_;
    Procs procs_;
    std::vector<SysSummary::Volume> volumes_;
    uint64_t lastRescanUs_ = 0, lastSpaceUs_ = 0;
};

}  // namespace

struct StallReporter::Impl {
    Sampler s;
};
StallReporter::StallReporter() : impl_(std::make_unique<Impl>()) {}
StallReporter::~StallReporter() = default;

void StallReporter::Prime() {
    SysSummary sum;
    SysDetail d;
    uint64_t now = NowUs();
    impl_->s.Summary(&sum, now);
    impl_->s.Detail(&d, now);
    impl_->s.DropProcessHandles();  // reports can be hours apart: don't hold every game that was running back then
}

std::string StallReporter::Report() {
    SysSummary sum;
    SysDetail d;
    uint64_t now = NowUs();
    impl_->s.Summary(&sum, now);
    impl_->s.Detail(&d, now);
    impl_->s.DropProcessHandles();
    char b[512];
    snprintf(b, sizeof b, "CPU %.0f%%, interrupts/DPC %.1f%%, RAM %.1f/%.1f GB, commit %.1f/%.1f GB, GPU %.0f%%", sum.cpu, d.dpc,
             sum.ramUsed / 1e9, sum.ramTotal / 1e9, sum.commitUsed / 1e9, sum.commitLimit / 1e9, sum.gpu);
    std::string out = b;
    for (auto& disk : sum.disks)
        if (disk.active > 50) {
            snprintf(b, sizeof b, "; disk %s %.0f%% busy", disk.label.c_str(), disk.active);
            out += b;
        }
    out += "; most memory:";
    std::vector<ProcRow> byCommit = d.byMem;
    std::sort(byCommit.begin(), byCommit.end(), [](auto& a, auto& b) { return a.commit > b.commit; });
    for (size_t i = 0; i < byCommit.size() && i < 5; i++) {
        snprintf(b, sizeof b, " %s x%u %.1f GB", byCommit[i].name.c_str(), byCommit[i].count, byCommit[i].commit / 1e9);
        out += b;
    }
    out += "; busiest:";
    for (size_t i = 0; i < d.byCpu.size() && i < 6; i++) {
        snprintf(b, sizeof b, " %s %.0f%%", d.byCpu[i].name.c_str(), d.byCpu[i].cpu);
        out += b;
    }
    return out;
}

SysMonitor::SysMonitor(Callbacks cb) : cb_(std::move(cb)) { thread_ = std::thread([this] { Run(); }); }

SysMonitor::~SysMonitor() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        stop_ = true;
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
}

void SysMonitor::SetLevel(int level) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        level_ = level;
    }
    cv_.notify_all();
}

void SysMonitor::Run() {
    // The sampler itself should be invisible: low priority and EcoQoS (efficiency cores, low clocks).
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    THREAD_POWER_THROTTLING_STATE eco{THREAD_POWER_THROTTLING_CURRENT_VERSION, THREAD_POWER_THROTTLING_EXECUTION_SPEED,
                                      THREAD_POWER_THROTTLING_EXECUTION_SPEED};
    SetThreadInformation(GetCurrentThread(), ThreadPowerThrottling, &eco, sizeof eco);
    std::unique_ptr<Sampler> s;
    uint64_t nextSummary = 0, nextDetail = 0;
    bool primed = false, primeDetail = false;
    for (;;) {
        {
            std::unique_lock<std::mutex> lk(mu_);
            if (level_ == 0) primed = false;
            cv_.wait(lk, [&] { return stop_ || level_ > 0; });
            if (stop_) return;
        }
        if (!s) s = std::make_unique<Sampler>();
        uint64_t now = NowUs();
        if (!primed) {
            // Counters are deltas: take a baseline so the first numbers shown cover one second, not the idle gap.
            SysSummary skip;
            s->Summary(&skip, now);
            if (level_ >= 2) {
                SysDetail d;
                s->Detail(&d, now);
            }
            primed = true;
            nextSummary = now + 1000000;
            nextDetail = now + 1000000;
        } else {
            if (primeDetail && level_ >= 2) {
                SysDetail d;
                s->Detail(&d, now);
                nextDetail = now + 1000000;
            }
            primeDetail = false;
            if (now >= nextSummary) {
                SysSummary sum;
                s->Summary(&sum, now);
                if (cb_.onSummary) cb_.onSummary(sum);
                nextSummary = now + 1000000;
            }
            if (level_ >= 2 && now >= nextDetail) {
                SysDetail d;
                s->Detail(&d, now);
                if (cb_.onDetail) cb_.onDetail(d);
                nextDetail = now + 2000000;
            }
        }
        uint64_t wake = level_ >= 2 ? std::min(nextSummary, nextDetail) : nextSummary;
        uint64_t t = NowUs();
        std::unique_lock<std::mutex> lk(mu_);
        int was = level_;
        cv_.wait_for(lk, std::chrono::microseconds(wake > t ? wake - t : 0), [&] { return stop_ || level_ != was; });
        if (stop_) return;
        if (level_ < 2 && was >= 2 && s) {
            lk.unlock();
            s->DropProcessHandles();  // the process table closed: let go of every process it was watching
            lk.lock();
        }
        if (level_ >= 2 && was < 2) primeDetail = true;  // detail window just opened: baseline now, first table in 1 s
    }
}

}  // namespace flux::win
