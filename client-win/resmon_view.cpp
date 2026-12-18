#include "resmon_view.h"
#include "../win/darkui.h"
#include "../win/winutil.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <deque>
#include <memory>

namespace flux::resview {

namespace {

constexpr UINT WM_RV_SUMMARY = WM_APP + 41, WM_RV_DETAIL = WM_APP + 42, WM_RV_NOTE = WM_APP + 43;
constexpr COLORREF kGood = RGB(102, 187, 106), kWarn = RGB(255, 167, 38), kBad = RGB(239, 83, 80);
constexpr COLORREF kTrack = RGB(52, 55, 63), kGpuLine = RGB(171, 132, 255);

COLORREF Level(float pct) { return pct < 60 ? kGood : pct < 85 ? kWarn : kBad; }

struct State {
    std::wstring machine, note;
    std::unique_ptr<SysSummary> sum;
    std::unique_ptr<SysDetail> det;
    std::deque<float> cpuHist, gpuHist;
    std::function<void()> onClosed;
    HFONT font = nullptr, small = nullptr, big = nullptr, bold = nullptr;
    UINT dpi = 96;
    int S(int v) const { return MulDiv(v, dpi, 96); }
};

std::wstring Fmt(const wchar_t* f, double a) {
    wchar_t b[64];
    swprintf(b, 64, f, a);
    return b;
}

void Text(HDC dc, int x, int y, int w, int h, const std::wstring& t, COLORREF c, HFONT f, UINT fmt = DT_LEFT) {
    SelectObject(dc, f);
    SetTextColor(dc, c);
    RECT r{x, y, x + w, y + h};
    DrawTextW(dc, t.c_str(), -1, &r, fmt | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS);
}

void Fill(HDC dc, int x, int y, int w, int h, COLORREF c) {
    HBRUSH b = CreateSolidBrush(c);
    RECT r{x, y, x + w, y + h};
    FillRect(dc, &r, b);
    DeleteObject(b);
}

void Bar(HDC dc, int x, int y, int w, int h, float pct, COLORREF c) {
    Fill(dc, x, y, w, h, kTrack);
    int fw = (int)std::lround(w * std::clamp(pct, 0.0f, 100.0f) / 100);
    if (fw > 0) Fill(dc, x, y, fw, h, c);
}

// One gauge: title, big value, detail line, bar.
void Gauge(State* st, HDC dc, int x, int y, int w, const wchar_t* title, const std::wstring& value, const std::wstring& sub,
           float pct, COLORREF c) {
    Fill(dc, x, y, w, st->S(92), win::dark::kPanel);
    Text(dc, x + st->S(10), y + st->S(6), w - st->S(20), st->S(20), title, win::dark::kDim, st->small);
    Text(dc, x + st->S(10), y + st->S(24), w - st->S(20), st->S(32), value, win::dark::kText, st->big);
    Text(dc, x + st->S(10), y + st->S(56), w - st->S(20), st->S(18), sub, win::dark::kDim, st->small);
    Bar(dc, x + st->S(10), y + st->S(78), w - st->S(20), st->S(6), pct, c);
}

void History(State* st, HDC dc, int x, int y, int w, int h) {
    Fill(dc, x, y, w, h, win::dark::kPanel);
    for (int i = 1; i < 4; i++) Fill(dc, x, y + h * i / 4, w, 1, kTrack);
    auto line = [&](const std::deque<float>& v, COLORREF c) {
        if (v.size() < 2) return;
        HPEN pen = CreatePen(PS_SOLID, std::max(1, st->S(2)), c);
        HGDIOBJ old = SelectObject(dc, pen);
        size_t n = v.size();
        for (size_t i = 0; i < n; i++) {
            int px = x + w - 1 - (int)((n - 1 - i) * (double)(w - 2) / 59);
            int py = y + h - 2 - (int)(std::clamp(v[i], 0.0f, 100.0f) / 100 * (h - 4));
            if (i == 0) MoveToEx(dc, px, py, nullptr);
            else LineTo(dc, px, py);
        }
        SelectObject(dc, old);
        DeleteObject(pen);
    };
    line(st->gpuHist, kGpuLine);
    line(st->cpuHist, win::dark::kAccent);
    Text(dc, x + st->S(8), y + st->S(4), st->S(90), st->S(18), L"最近 60 秒", win::dark::kDim, st->small);
    Fill(dc, x + st->S(90), y + st->S(12), st->S(14), st->S(3), win::dark::kAccent);
    Text(dc, x + st->S(108), y + st->S(4), st->S(40), st->S(18), L"CPU", win::dark::kDim, st->small);
    Fill(dc, x + st->S(146), y + st->S(12), st->S(14), st->S(3), kGpuLine);
    Text(dc, x + st->S(164), y + st->S(4), st->S(40), st->S(18), L"GPU", win::dark::kDim, st->small);
}

using Value = std::function<double(const ProcRow&)>;
using Label = std::function<std::wstring(const ProcRow&)>;

void Table(State* st, HDC dc, int x, int y, int w, int h, const wchar_t* title, const std::vector<ProcRow>& rows,
           const Value& value, const Label& label, COLORREF c) {
    Fill(dc, x, y, w, h, win::dark::kPanel);
    Text(dc, x + st->S(10), y + st->S(4), w - st->S(20), st->S(22), title, win::dark::kText, st->bold);
    int rowH = st->S(20), top = y + st->S(30);
    double maxV = 0;
    for (auto& r : rows) maxV = std::max(maxV, value(r));
    int shown = std::min<int>((int)rows.size(), (h - st->S(34)) / rowH);
    for (int i = 0; i < shown; i++) {
        auto& r = rows[i];
        int ry = top + i * rowH;
        std::wstring name = win::Wide(r.name);
        if (r.count > 1) name += L" ×" + std::to_wstring(r.count);
        int nameW = w * 46 / 100, valW = w * 26 / 100;
        Text(dc, x + st->S(10), ry, nameW - st->S(10), rowH, name, win::dark::kText, st->font);
        Text(dc, x + nameW, ry, valW, rowH, label(r), win::dark::kText, st->font, DT_RIGHT);
        int bx = x + nameW + valW + st->S(10), bw = w - nameW - valW - st->S(20);
        Bar(dc, bx, ry + rowH / 2 - st->S(3), bw, st->S(6), maxV > 0 ? (float)(value(r) / maxV * 100) : 0, c);
    }
    if (rows.empty()) Text(dc, x + st->S(10), top, w - st->S(20), rowH, L"（目前沒有）", win::dark::kDim, st->font);
}

void Paint(HWND h, State* st) {
    PAINTSTRUCT ps;
    HDC wdc = BeginPaint(h, &ps);
    RECT rc;
    GetClientRect(h, &rc);
    int W = rc.right, H = rc.bottom;
    HDC dc = CreateCompatibleDC(wdc);
    HBITMAP bmp = CreateCompatibleBitmap(wdc, W, H);
    HGDIOBJ oldBmp = SelectObject(dc, bmp);
    SetBkMode(dc, TRANSPARENT);
    Fill(dc, 0, 0, W, H, win::dark::kBg);
    int m = st->S(14), x = m, y = st->S(10), cw = W - 2 * m;

    std::wstring head = st->machine;
    if (st->sum && !st->sum->gpuName.empty()) head += L"　·　" + win::Wide(st->sum->gpuName);
    Text(dc, x, y, cw, st->S(28), head, win::dark::kText, st->bold);
    if (st->det) {
        wchar_t b[128];
        swprintf(b, 128, L"%u 個處理程序　·　中斷/DPC %.1f%%", st->det->processes, st->det->dpc);
        Text(dc, x, y, cw, st->S(28), b, win::dark::kDim, st->font, DT_RIGHT);
    }
    y += st->S(34);
    if (!st->sum) {
        Text(dc, x, y, cw, st->S(30), st->note.empty() ? L"正在取得資料…" : st->note, win::dark::kDim, st->font);
        BitBlt(wdc, 0, 0, W, H, dc, 0, 0, SRCCOPY);
        SelectObject(dc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(dc);
        EndPaint(h, &ps);
        return;
    }
    const SysSummary& s = *st->sum;
    int gap = st->S(8), gw = (cw - 5 * gap) / 6;
    auto pct = [](uint64_t a, uint64_t b) { return b ? (float)(100.0 * a / b) : 0.0f; };
    Gauge(st, dc, x, y, gw, L"CPU", Fmt(L"%.0f%%", s.cpu), std::to_wstring(s.cores) + L" 執行緒", s.cpu, Level(s.cpu));
    float ram = pct(s.ramUsed, s.ramTotal);
    Gauge(st, dc, x + (gw + gap), y, gw, L"記憶體", Fmt(L"%.0f%%", ram), Bytes(s.ramUsed) + L" / " + Bytes(s.ramTotal), ram, Level(ram));
    float com = pct(s.commitUsed, s.commitLimit);
    Gauge(st, dc, x + 2 * (gw + gap), y, gw, L"認可（滿了會當）", Fmt(L"%.0f%%", com), Bytes(s.commitUsed) + L" / " + Bytes(s.commitLimit),
          com, Level(com));
    Gauge(st, dc, x + 3 * (gw + gap), y, gw, L"GPU", s.gpu < 0 ? L"—" : Fmt(L"%.0f%%", s.gpu), L"最忙的引擎", std::max(0.0f, s.gpu),
          Level(s.gpu));
    float vr = pct(s.vramUsed, s.vramTotal);
    Gauge(st, dc, x + 4 * (gw + gap), y, gw, L"顯示記憶體", s.vramTotal ? Fmt(L"%.0f%%", vr) : L"—",
          s.vramTotal ? Bytes(s.vramUsed) + L" / " + Bytes(s.vramTotal) : L"", vr, Level(vr));
    float net = (float)std::min(100.0, (s.netRx + s.netTx) / 1.25e8 * 100);  // of a gigabit link
    Gauge(st, dc, x + 5 * (gw + gap), y, gw, L"網路", L"↓" + Rate(s.netRx), L"↑" + Rate(s.netTx), net, win::dark::kAccent);
    y += st->S(92) + gap;

    History(st, dc, x, y, cw, st->S(70));
    y += st->S(70) + gap;

    // Disks: activity per physical disk, space per drive letter.
    int half = (cw - gap) / 2;
    int diskRows = std::max<int>((int)s.disks.size(), (int)s.volumes.size());
    int diskH = st->S(30) + diskRows * st->S(20) + st->S(6);
    Fill(dc, x, y, half, diskH, win::dark::kPanel);
    Fill(dc, x + half + gap, y, half, diskH, win::dark::kPanel);
    Text(dc, x + st->S(10), y + st->S(4), half, st->S(22), L"磁碟讀寫", win::dark::kText, st->bold);
    Text(dc, x + half + gap + st->S(10), y + st->S(4), half, st->S(22), L"磁碟空間", win::dark::kText, st->bold);
    for (size_t i = 0; i < s.disks.size(); i++) {
        auto& d = s.disks[i];
        int ry = y + st->S(30) + (int)i * st->S(20);
        Text(dc, x + st->S(10), ry, half * 34 / 100, st->S(20), L"磁碟 " + win::Wide(d.label), win::dark::kText, st->font);
        Text(dc, x + half * 34 / 100, ry, half * 40 / 100, st->S(20), L"讀 " + Rate(d.readBps) + L"　寫 " + Rate(d.writeBps),
             win::dark::kText, st->font, DT_RIGHT);
        Bar(dc, x + half * 76 / 100, ry + st->S(7), half * 24 / 100 - st->S(10), st->S(6), d.active, Level(d.active));
    }
    for (size_t i = 0; i < s.volumes.size(); i++) {
        auto& v = s.volumes[i];
        int ry = y + st->S(30) + (int)i * st->S(20), vx = x + half + gap;
        float used = v.total ? (float)(100.0 * (v.total - v.free) / v.total) : 0;
        Text(dc, vx + st->S(10), ry, st->S(40), st->S(20), std::wstring(1, (wchar_t)v.letter) + L":", win::dark::kText, st->font);
        Text(dc, vx + st->S(40), ry, half * 46 / 100, st->S(20), L"剩 " + Bytes(v.free) + L" / " + Bytes(v.total), win::dark::kText,
             st->font, DT_RIGHT);
        Bar(dc, vx + half * 56 / 100, ry + st->S(7), half * 44 / 100 - st->S(10), st->S(6), used,
            used < 80 ? kGood : used < 92 ? kWarn : kBad);
    }
    y += diskH + gap;

    // What is using it.
    int tableH = (H - y - m - gap) / 2;
    if (tableH > st->S(60)) {
        static const std::vector<ProcRow> none;
        const SysDetail* d = st->det.get();
        auto pctLabel = [](float v) { return Fmt(L"%.1f%%", v); };
        Table(st, dc, x, y, half, tableH, L"CPU（每個處理程序）", d ? d->byCpu : none, [](const ProcRow& r) { return (double)r.cpu; },
              [&](const ProcRow& r) { return pctLabel(r.cpu); }, win::dark::kAccent);
        Table(st, dc, x + half + gap, y, half, tableH, L"記憶體（同名程式合計）", d ? d->byMem : none,
              [](const ProcRow& r) { return (double)r.mem; }, [](const ProcRow& r) { return Bytes(r.mem); }, kGood);
        Table(st, dc, x, y + tableH + gap, half, tableH, L"GPU（使用率 · 顯示記憶體）", d ? d->byGpu : none,
              [](const ProcRow& r) { return (double)r.gpu * 1e12 + (double)r.vram; },
              [&](const ProcRow& r) { return pctLabel(r.gpu) + L" · " + Bytes(r.vram); }, kGpuLine);
        Table(st, dc, x + half + gap, y + tableH + gap, half, tableH, L"磁碟 I/O（讀 + 寫）", d ? d->byIo : none,
              [](const ProcRow& r) { return (double)(r.ioRead + r.ioWrite); },
              [](const ProcRow& r) { return Rate(r.ioRead + r.ioWrite); }, kWarn);
        if (!d) Text(dc, x, y + tableH - st->S(24), cw, st->S(20), L"處理程序清單載入中…", win::dark::kDim, st->small, DT_CENTER);
    }

    BitBlt(wdc, 0, 0, W, H, dc, 0, 0, SRCCOPY);
    SelectObject(dc, oldBmp);
    DeleteObject(bmp);
    DeleteDC(dc);
    EndPaint(h, &ps);
}

HFONT MakeFont(UINT dpi, int px, int weight) {
    return CreateFontW(-MulDiv(px, dpi, 96), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0,
                       L"Microsoft JhengHei UI");
}

LRESULT CALLBACK Proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = (State*)GetWindowLongPtrW(h, GWLP_USERDATA);
    switch (msg) {
    case WM_NCCREATE:
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW*)lp)->lpCreateParams);
        break;
    case WM_RV_SUMMARY: {
        std::unique_ptr<SysSummary> s((SysSummary*)lp);
        if (!st) return 0;
        st->cpuHist.push_back(s->cpu);
        st->gpuHist.push_back(std::max(0.0f, s->gpu));
        while (st->cpuHist.size() > 60) st->cpuHist.pop_front();
        while (st->gpuHist.size() > 60) st->gpuHist.pop_front();
        st->sum = std::move(s);
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    }
    case WM_RV_DETAIL: {
        std::unique_ptr<SysDetail> d((SysDetail*)lp);
        if (!st) return 0;
        st->det = std::move(d);
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    }
    case WM_RV_NOTE: {
        std::unique_ptr<std::wstring> n((std::wstring*)lp);
        if (!st) return 0;
        st->note = *n;
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_SIZE:
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mm = (MINMAXINFO*)lp;
        UINT dpi = GetDpiForWindow(h);
        mm->ptMinTrackSize = {MulDiv(860, dpi, 96), MulDiv(600, dpi, 96)};
        return 0;
    }
    case WM_PAINT:
        if (st) Paint(h, st);
        return 0;
    case WM_DESTROY:
        if (st) {
            if (st->onClosed) st->onClosed();
            for (HFONT f : {st->font, st->small, st->big, st->bold}) DeleteObject(f);
            delete st;
            SetWindowLongPtrW(h, GWLP_USERDATA, 0);
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

}  // namespace

void Register(HINSTANCE inst) {
    WNDCLASSEXW wc{sizeof wc};
    wc.lpfnWndProc = Proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    wc.hbrBackground = win::dark::BgBrush();
    wc.lpszClassName = L"RRCResmon";
    RegisterClassExW(&wc);
}

HWND Open(HWND owner, const std::wstring& machine, std::function<void()> onClosed, bool show) {
    auto* st = new State;
    st->machine = machine;
    st->onClosed = std::move(onClosed);
    UINT dpi = GetDpiForWindow(owner ? owner : GetDesktopWindow());
    st->dpi = dpi;
    st->font = MakeFont(dpi, 14, FW_NORMAL);
    st->small = MakeFont(dpi, 12, FW_NORMAL);
    st->big = MakeFont(dpi, 24, FW_SEMIBOLD);
    st->bold = MakeFont(dpi, 15, FW_SEMIBOLD);
    RECT rc{0, 0, MulDiv(1040, dpi, 96), MulDiv(860, dpi, 96)};
    AdjustWindowRectExForDpi(&rc, WS_OVERLAPPEDWINDOW, FALSE, 0, dpi);
    HWND h = CreateWindowExW(0, L"RRCResmon", (L"資源監視 — " + machine).c_str(), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                             rc.right - rc.left, rc.bottom - rc.top, nullptr, nullptr, GetModuleHandleW(nullptr), st);
    win::dark::TitleBar(h);
    if (show) ShowWindow(h, SW_SHOW);
    return h;
}

void PostSummary(HWND w, const SysSummary& s) {
    auto* c = new SysSummary(s);
    if (!PostMessageW(w, WM_RV_SUMMARY, 0, (LPARAM)c)) delete c;
}

void PostDetail(HWND w, const SysDetail& d) {
    auto* c = new SysDetail(d);
    if (!PostMessageW(w, WM_RV_DETAIL, 0, (LPARAM)c)) delete c;
}

void SetNote(HWND w, const std::wstring& note) {
    auto* c = new std::wstring(note);
    if (!PostMessageW(w, WM_RV_NOTE, 0, (LPARAM)c)) delete c;
}

std::wstring Bytes(uint64_t b) {
    if (b >= 1000ull * 1000 * 1000 * 1000) return Fmt(L"%.1f TB", b / 1e12);
    if (b >= 1000ull * 1000 * 1000) return Fmt(b >= 100e9 ? L"%.0f GB" : L"%.1f GB", b / 1e9);
    if (b >= 1000ull * 1000) return Fmt(L"%.0f MB", b / 1e6);
    return Fmt(L"%.0f KB", b / 1e3);
}

std::wstring Rate(uint64_t bps) {
    if (bps >= 1000ull * 1000) return Fmt(bps >= 100e6 ? L"%.0f MB/s" : L"%.1f MB/s", bps / 1e6);
    return Fmt(L"%.0f KB/s", bps / 1e3);
}

std::wstring Short(const SysSummary& s) {
    wchar_t b[128];
    std::wstring gpu = s.gpu < 0 ? L"—" : Fmt(L"%.0f%%", s.gpu);
    swprintf(b, 128, L"CPU %.0f%%　GPU %s　RAM %.0f / %.0f GB", s.cpu, gpu.c_str(), s.ramUsed / 1e9, s.ramTotal / 1e9);
    return b;
}

}  // namespace flux::resview
