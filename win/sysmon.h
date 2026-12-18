// Lightweight resource sampler (successor of 若若資源監視器, native instead of Python + psutil + nvidia-smi).
//
// Cost model -- monitoring must not become load itself:
//   level 0  nothing runs; the thread sleeps on a condition variable.
//   level 1  once a second: ~10 cheap kernel queries (system times, memory status, GPU engine counters,
//            per-adapter network counters, per-disk performance counters). No process enumeration, no
//            WMI/PDH, no child processes. Disk space every 15 s, device lists every 30 s.
//   level 2  adds one NtQuerySystemInformation snapshot every 2 s for the process tables; per-process GPU
//            statistics are only read for processes that actually hold video memory.
#pragma once
#include "../core/sysstats.h"
#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <memory>
#include <string>
#include <thread>

namespace flux::win {

class SysMonitor {
public:
    struct Callbacks {
        std::function<void(const SysSummary&)> onSummary;  // monitor thread
        std::function<void(const SysDetail&)> onDetail;    // monitor thread
    };
    explicit SysMonitor(Callbacks cb);
    ~SysMonitor();
    void SetLevel(int level);  // 0 off, 1 summary, 2 summary + processes
    int Level() const { return level_; }

private:
    void Run();
    Callbacks cb_;
    std::atomic<int> level_{0};
    std::atomic<bool> stop_{false};
    std::mutex mu_;
    std::condition_variable cv_;
    std::thread thread_;
};

// Stall diagnosis: Prime() every few seconds (cheap baseline); Report() then describes what the machine did since
// -- CPU, memory, interrupts/DPCs and the busiest processes -- as one log line block.
class StallReporter {
public:
    StallReporter();
    ~StallReporter();
    void Prime();
    std::string Report();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace flux::win
