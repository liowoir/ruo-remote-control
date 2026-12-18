// Resource monitor data shared by the host (which measures) and the clients (which show it).
// Sent on the CONTROL stream: MSG_STATS (summary, every second) and MSG_STATS_DETAIL (processes, every 2 s).
#pragma once
#include "bytes.h"
#include <cstdint>
#include <string>
#include <vector>

namespace flux {

struct SysSummary {
    float cpu = 0;  // percent of all cores
    uint16_t cores = 0;
    uint64_t ramUsed = 0, ramTotal = 0;
    uint64_t commitUsed = 0, commitLimit = 0;  // when this fills up, allocations fail even with free RAM
    float gpu = -1;                            // busiest GPU engine, percent; -1 = unknown
    uint64_t vramUsed = 0, vramTotal = 0;
    std::string gpuName;
    uint64_t netRx = 0, netTx = 0;  // bytes/s, physical adapters
    struct Disk {
        std::string label;  // "0 (C: D:)"
        uint64_t readBps = 0, writeBps = 0;
        float active = 0;  // percent of time busy
    };
    std::vector<Disk> disks;
    struct Volume {
        char letter = 0;
        uint64_t total = 0, free = 0;
    };
    std::vector<Volume> volumes;
};

struct ProcRow {
    std::string name;
    uint32_t pid = 0;    // 0 when rows are merged by name
    uint16_t count = 1;  // processes merged into this row
    float cpu = 0;       // percent of all cores
    uint64_t mem = 0;    // private working set
    uint64_t commit = 0; // private bytes
    float gpu = 0;       // busiest engine, percent
    uint64_t vram = 0;   // dedicated
    uint64_t ioRead = 0, ioWrite = 0;  // bytes/s
};

struct SysDetail {
    float dpc = 0;  // interrupts + DPCs, percent of all cores (time no process is charged for)
    uint32_t processes = 0;
    std::vector<ProcRow> byCpu, byMem, byGpu, byIo;
};

void WriteSummary(Writer& w, const SysSummary& s);
bool ReadSummary(Reader& r, SysSummary* s);
void WriteDetail(Writer& w, const SysDetail& d);
bool ReadDetail(Reader& r, SysDetail* d);

}  // namespace flux
