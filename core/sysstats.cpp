#include "sysstats.h"
#include <algorithm>

namespace flux {

namespace {
constexpr uint8_t kVersion = 1;

// Percentages travel as tenths of a percent; 0xffff = unknown.
uint16_t Pct(float v) { return v < 0 ? 0xffff : (uint16_t)std::min(6000.0f, v * 10 + 0.5f); }
float Pct(uint16_t v) { return v == 0xffff ? -1.0f : v / 10.0f; }

void WriteRows(Writer& w, const std::vector<ProcRow>& rows) {
    w.U8((uint8_t)std::min<size_t>(rows.size(), 255));
    for (size_t i = 0; i < rows.size() && i < 255; i++) {
        auto& p = rows[i];
        w.Str8(p.name).U32(p.pid).U16(p.count).U16(Pct(p.cpu)).U64(p.mem).U64(p.commit).U16(Pct(p.gpu)).U64(p.vram)
            .U64(p.ioRead).U64(p.ioWrite);
    }
}

void ReadRows(Reader& r, std::vector<ProcRow>* rows) {
    rows->resize(r.U8());
    for (auto& p : *rows) {
        p.name = r.Str8();
        p.pid = r.U32();
        p.count = r.U16();
        p.cpu = Pct(r.U16());
        p.mem = r.U64();
        p.commit = r.U64();
        p.gpu = Pct(r.U16());
        p.vram = r.U64();
        p.ioRead = r.U64();
        p.ioWrite = r.U64();
    }
}
}  // namespace

void WriteSummary(Writer& w, const SysSummary& s) {
    w.U8(kVersion).U16(Pct(s.cpu)).U16(s.cores).U64(s.ramUsed).U64(s.ramTotal).U64(s.commitUsed).U64(s.commitLimit)
        .U16(Pct(s.gpu)).U64(s.vramUsed).U64(s.vramTotal).Str8(s.gpuName).U64(s.netRx).U64(s.netTx);
    w.U8((uint8_t)std::min<size_t>(s.disks.size(), 32));
    for (size_t i = 0; i < s.disks.size() && i < 32; i++)
        w.Str8(s.disks[i].label).U64(s.disks[i].readBps).U64(s.disks[i].writeBps).U16(Pct(s.disks[i].active));
    w.U8((uint8_t)std::min<size_t>(s.volumes.size(), 26));
    for (size_t i = 0; i < s.volumes.size() && i < 26; i++)
        w.U8((uint8_t)s.volumes[i].letter).U64(s.volumes[i].total).U64(s.volumes[i].free);
}

bool ReadSummary(Reader& r, SysSummary* s) {
    if (r.U8() != kVersion) return false;
    s->cpu = Pct(r.U16());
    s->cores = r.U16();
    s->ramUsed = r.U64();
    s->ramTotal = r.U64();
    s->commitUsed = r.U64();
    s->commitLimit = r.U64();
    s->gpu = Pct(r.U16());
    s->vramUsed = r.U64();
    s->vramTotal = r.U64();
    s->gpuName = r.Str8();
    s->netRx = r.U64();
    s->netTx = r.U64();
    s->disks.resize(r.U8());
    for (auto& d : s->disks) {
        d.label = r.Str8();
        d.readBps = r.U64();
        d.writeBps = r.U64();
        d.active = Pct(r.U16());
    }
    s->volumes.resize(r.U8());
    for (auto& v : s->volumes) {
        v.letter = (char)r.U8();
        v.total = r.U64();
        v.free = r.U64();
    }
    return r.ok();
}

void WriteDetail(Writer& w, const SysDetail& d) {
    w.U8(kVersion).U16(Pct(d.dpc)).U32(d.processes);
    WriteRows(w, d.byCpu);
    WriteRows(w, d.byMem);
    WriteRows(w, d.byGpu);
    WriteRows(w, d.byIo);
}

bool ReadDetail(Reader& r, SysDetail* d) {
    if (r.U8() != kVersion) return false;
    d->dpc = Pct(r.U16());
    d->processes = r.U32();
    ReadRows(r, &d->byCpu);
    ReadRows(r, &d->byMem);
    ReadRows(r, &d->byGpu);
    ReadRows(r, &d->byIo);
    return r.ok();
}

}  // namespace flux
