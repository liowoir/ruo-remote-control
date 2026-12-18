#include "clipboard_sync.h"
#include "../core/platform.h"
#include "winutil.h"
#include <ole2.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wrl/client.h>
#include <shellapi.h>

using Microsoft::WRL::ComPtr;

namespace flux::win {

static constexpr UINT WM_APPLY_TEXT = WM_APP + 1;
static constexpr UINT WM_APPLY_FILES = WM_APP + 2;
static constexpr UINT WM_APPLY_HDROP = WM_APP + 3;
static constexpr size_t kMaxText = 8 << 20;

// ---------------------------------------------------------------- local files we offer

struct LocalFile {
    std::wstring path;
    std::mutex mu;
    HANDLE h = INVALID_HANDLE_VALUE;
    ~LocalFile() {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    int64_t Read(uint64_t off, uint8_t* buf, size_t n) {
        std::lock_guard<std::mutex> lk(mu);
        if (h == INVALID_HANDLE_VALUE)
            h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                            OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h == INVALID_HANDLE_VALUE) return -1;
        OVERLAPPED ov{};
        ov.Offset = (DWORD)off;
        ov.OffsetHigh = (DWORD)(off >> 32);
        DWORD got = 0;
        if (!ReadFile(h, buf, (DWORD)n, &got, &ov)) return GetLastError() == ERROR_HANDLE_EOF ? 0 : -1;
        return got;
    }
};

static uint64_t ToUnix(const FILETIME& ft) {
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return t / 10000000ULL - 11644473600ULL;
}

static FILETIME FromUnix(uint64_t s) {
    uint64_t t = (s + 11644473600ULL) * 10000000ULL;
    return FILETIME{(DWORD)t, (DWORD)(t >> 32)};
}

static void AddPath(const std::wstring& path, const std::string& rel, std::vector<OutFile>& out) {
    if (out.size() > 20000) return;
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &a)) return;
    OutFile f;
    f.relPath = rel;
    f.mtime = ToUnix(a.ftLastWriteTime);
    if (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        f.isDir = true;
        out.push_back(f);
        WIN32_FIND_DATAW fd;
        HANDLE fh = FindFirstFileW((path + L"\\*").c_str(), &fd);
        if (fh == INVALID_HANDLE_VALUE) return;
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            AddPath(path + L"\\" + fd.cFileName, rel + "/" + Utf8(fd.cFileName), out);
        } while (FindNextFileW(fh, &fd));
        FindClose(fh);
        return;
    }
    f.size = ((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow;
    auto lf = std::make_shared<LocalFile>();
    lf->path = path;
    f.read = [lf](uint64_t off, uint8_t* buf, size_t n) { return lf->Read(off, buf, n); };
    out.push_back(std::move(f));
}

std::vector<OutFile> ClipboardSync::Collect(const std::vector<std::wstring>& paths) {
    std::vector<OutFile> out;
    for (auto& p : paths) {
        std::wstring name = p.substr(p.find_last_of(L"\\/") + 1);
        AddPath(p, Utf8(name), out);
    }
    return out;
}

// ---------------------------------------------------------------- virtual files for paste

// IStream over a RemoteFileReader. Free-threaded so Explorer's copy threads call it directly
// instead of queueing on our clipboard thread.
class RemoteStream : public IStream {
public:
    RemoteStream(std::shared_ptr<RemoteFileReader> r) : r_(std::move(r)) { CoCreateFreeThreadedMarshaler(this, &ftm_); }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** pv) override {
        if (iid == IID_IUnknown || iid == IID_ISequentialStream || iid == IID_IStream) {
            *pv = static_cast<IStream*>(this);
            AddRef();
            return S_OK;
        }
        if (iid == IID_IMarshal && ftm_) return ftm_->QueryInterface(iid, pv);
        *pv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (!r) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE Read(void* pv, ULONG cb, ULONG* read) override {
        std::lock_guard<std::mutex> lk(mu_);
        ULONG done = 0;
        while (done < cb && pos_ < r_->Size()) {
            int64_t got = r_->Read(pos_, (uint8_t*)pv + done, cb - done, 60000);
            if (got < 0) {
                if (read) *read = done;
                return done ? S_OK : STG_E_READFAULT;
            }
            if (got == 0) break;
            done += (ULONG)got;
            pos_ += got;
        }
        if (read) *read = done;
        return done < cb ? S_FALSE : S_OK;
    }
    HRESULT STDMETHODCALLTYPE Write(const void*, ULONG, ULONG*) override { return STG_E_ACCESSDENIED; }
    HRESULT STDMETHODCALLTYPE Seek(LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER* newPos) override {
        std::lock_guard<std::mutex> lk(mu_);
        int64_t base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (int64_t)pos_ : (int64_t)r_->Size();
        int64_t p = base + move.QuadPart;
        if (p < 0) return STG_E_INVALIDFUNCTION;
        pos_ = (uint64_t)p;
        if (newPos) newPos->QuadPart = pos_;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Stat(STATSTG* st, DWORD) override {
        memset(st, 0, sizeof *st);
        st->type = STGTY_STREAM;
        st->cbSize.QuadPart = r_->Size();
        st->grfMode = STGM_READ;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetSize(ULARGE_INTEGER) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CopyTo(IStream*, ULARGE_INTEGER, ULARGE_INTEGER*, ULARGE_INTEGER*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Commit(DWORD) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE Revert() override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE LockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE UnlockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Clone(IStream**) override { return E_NOTIMPL; }

private:
    std::atomic<ULONG> ref_{1};
    ComPtr<IUnknown> ftm_;
    std::shared_ptr<RemoteFileReader> r_;
    std::mutex mu_;
    uint64_t pos_ = 0;
};

class VirtualFiles : public IDataObject, public IDataObjectAsyncCapability {
public:
    VirtualFiles(std::weak_ptr<Transfer> t, uint32_t clipId, std::vector<RemoteFile> files)
        : t_(std::move(t)), clip_(clipId), files_(std::move(files)) {
        cfDesc_ = (CLIPFORMAT)RegisterClipboardFormatW(CFSTR_FILEDESCRIPTORW);
        cfContents_ = (CLIPFORMAT)RegisterClipboardFormatW(CFSTR_FILECONTENTS);
        cfEffect_ = (CLIPFORMAT)RegisterClipboardFormatW(CFSTR_PREFERREDDROPEFFECT);
    }
    ~VirtualFiles() {
        for (auto& [f, m] : extra_) ReleaseStgMedium(&m);
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** pv) override {
        if (iid == IID_IUnknown || iid == IID_IDataObject) *pv = static_cast<IDataObject*>(this);
        else if (iid == IID_IDataObjectAsyncCapability) *pv = static_cast<IDataObjectAsyncCapability*>(this);
        else {
            *pv = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (!r) delete this;
        return r;
    }

    HRESULT STDMETHODCALLTYPE GetData(FORMATETC* fe, STGMEDIUM* m) override {
        memset(m, 0, sizeof *m);
        if (fe->cfFormat == cfDesc_ && (fe->tymed & TYMED_HGLOBAL)) {
            size_t bytes = sizeof(FILEGROUPDESCRIPTORW) + (files_.size() ? files_.size() - 1 : 0) * sizeof(FILEDESCRIPTORW);
            HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes);
            auto* d = (FILEGROUPDESCRIPTORW*)GlobalLock(g);
            d->cItems = (UINT)files_.size();
            for (size_t i = 0; i < files_.size(); i++) {
                auto& f = files_[i];
                auto& fd = d->fgd[i];
                fd.dwFlags = FD_ATTRIBUTES | FD_FILESIZE | FD_WRITESTIME | FD_PROGRESSUI | FD_UNICODE;
                fd.dwFileAttributes = f.isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
                fd.nFileSizeLow = (DWORD)f.size;
                fd.nFileSizeHigh = (DWORD)(f.size >> 32);
                fd.ftLastWriteTime = FromUnix(f.mtime);
                std::wstring name = Wide(f.relPath);
                for (auto& c : name)
                    if (c == L'/') c = L'\\';
                wcsncpy_s(fd.cFileName, name.c_str(), _TRUNCATE);
            }
            GlobalUnlock(g);
            m->tymed = TYMED_HGLOBAL;
            m->hGlobal = g;
            return S_OK;
        }
        if (fe->cfFormat == cfContents_ && (fe->tymed & TYMED_ISTREAM)) {
            if (fe->lindex < 0 || fe->lindex >= (LONG)files_.size() || files_[fe->lindex].isDir) return DV_E_LINDEX;
            auto t = t_.lock();
            if (!t) return E_FAIL;  // the remote side disconnected
            m->tymed = TYMED_ISTREAM;
            m->pstm = new RemoteStream(t->Open(clip_, (uint32_t)fe->lindex, files_[fe->lindex].size));
            return S_OK;
        }
        if (fe->cfFormat == cfEffect_ && (fe->tymed & TYMED_HGLOBAL)) {
            HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
            *(DWORD*)GlobalLock(g) = DROPEFFECT_COPY;
            GlobalUnlock(g);
            m->tymed = TYMED_HGLOBAL;
            m->hGlobal = g;
            return S_OK;
        }
        auto it = extra_.find(fe->cfFormat);
        if (it != extra_.end() && it->second.tymed == TYMED_HGLOBAL) {
            SIZE_T sz = GlobalSize(it->second.hGlobal);
            HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sz);
            memcpy(GlobalLock(g), GlobalLock(it->second.hGlobal), sz);
            GlobalUnlock(it->second.hGlobal);
            GlobalUnlock(g);
            m->tymed = TYMED_HGLOBAL;
            m->hGlobal = g;
            return S_OK;
        }
        return DV_E_FORMATETC;
    }
    HRESULT STDMETHODCALLTYPE GetDataHere(FORMATETC*, STGMEDIUM*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE QueryGetData(FORMATETC* fe) override {
        if (fe->cfFormat == cfDesc_ || fe->cfFormat == cfEffect_) return (fe->tymed & TYMED_HGLOBAL) ? S_OK : DV_E_TYMED;
        if (fe->cfFormat == cfContents_) return (fe->tymed & TYMED_ISTREAM) ? S_OK : DV_E_TYMED;
        return extra_.count(fe->cfFormat) ? S_OK : DV_E_FORMATETC;
    }
    HRESULT STDMETHODCALLTYPE GetCanonicalFormatEtc(FORMATETC*, FORMATETC* out) override {
        out->ptd = nullptr;
        return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE SetData(FORMATETC* fe, STGMEDIUM* m, BOOL release) override {
        // The shell stores bookkeeping formats (performed drop effect, paste succeeded) here.
        if (m->tymed != TYMED_HGLOBAL) return E_NOTIMPL;
        STGMEDIUM copy{};
        copy.tymed = TYMED_HGLOBAL;
        SIZE_T sz = GlobalSize(m->hGlobal);
        copy.hGlobal = GlobalAlloc(GMEM_MOVEABLE, sz);
        memcpy(GlobalLock(copy.hGlobal), GlobalLock(m->hGlobal), sz);
        GlobalUnlock(m->hGlobal);
        GlobalUnlock(copy.hGlobal);
        if (release) ReleaseStgMedium(m);
        auto it = extra_.find(fe->cfFormat);
        if (it != extra_.end()) ReleaseStgMedium(&it->second);
        extra_[fe->cfFormat] = copy;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE EnumFormatEtc(DWORD dir, IEnumFORMATETC** e) override {
        if (dir != DATADIR_GET) return E_NOTIMPL;
        FORMATETC f[3] = {{cfDesc_, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL},
                          {cfContents_, nullptr, DVASPECT_CONTENT, -1, TYMED_ISTREAM},
                          {cfEffect_, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL}};
        return SHCreateStdEnumFmtEtc(3, f, e);
    }
    HRESULT STDMETHODCALLTYPE DAdvise(FORMATETC*, DWORD, IAdviseSink*, DWORD*) override { return OLE_E_ADVISENOTSUPPORTED; }
    HRESULT STDMETHODCALLTYPE DUnadvise(DWORD) override { return OLE_E_ADVISENOTSUPPORTED; }
    HRESULT STDMETHODCALLTYPE EnumDAdvise(IEnumSTATDATA**) override { return OLE_E_ADVISENOTSUPPORTED; }

    // Async capability: Explorer then copies on a background thread with its progress dialog.
    HRESULT STDMETHODCALLTYPE SetAsyncMode(BOOL f) override { async_ = f; return S_OK; }
    HRESULT STDMETHODCALLTYPE GetAsyncMode(BOOL* f) override { *f = async_; return S_OK; }
    HRESULT STDMETHODCALLTYPE StartOperation(IBindCtx*) override { inOp_ = TRUE; return S_OK; }
    HRESULT STDMETHODCALLTYPE InOperation(BOOL* f) override { *f = inOp_; return S_OK; }
    HRESULT STDMETHODCALLTYPE EndOperation(HRESULT, IBindCtx*, DWORD) override { inOp_ = FALSE; return S_OK; }

private:
    std::atomic<ULONG> ref_{1};
    std::weak_ptr<Transfer> t_;
    uint32_t clip_;
    std::vector<RemoteFile> files_;
    CLIPFORMAT cfDesc_, cfContents_, cfEffect_;
    std::map<CLIPFORMAT, STGMEDIUM> extra_;
    BOOL async_ = TRUE, inOp_ = FALSE;
};

// ---------------------------------------------------------------- ClipboardSync

struct PendingFiles {
    uint32_t peer, clip;
    std::vector<RemoteFile> files;
};

ClipboardSync::ClipboardSync(SendFn send, QueuedFn queued, StatusFn status)
    : send_(std::move(send)), queued_(std::move(queued)), status_(std::move(status)) {}

ClipboardSync::~ClipboardSync() {
    threadRun_ = false;
    if (thread_.joinable()) thread_.join();
    std::lock_guard<std::mutex> lk(mu_);
    peers_.clear();
}

void ClipboardSync::AddPeer(uint32_t peer) {
    auto t = std::make_shared<Transfer>(
        [this, peer](const Writer& w) { send_(peer, w); }, [this, peer] { return queued_(peer); },
        Transfer::Callbacks{
            [this](const std::string& text) {
                if (!enabled_ || !allowRecv_ || text.size() > kMaxText || !hwnd_) return;
                PostMessageW(hwnd_, WM_APPLY_TEXT, 0, (LPARAM) new std::string(text));
            },
            [this, peer](uint32_t clip, const std::vector<RemoteFile>& files, bool push) {
                if (!enabled_) return;
                if (push && pushFilter_ && !pushFilter_(peer)) {
                    FWARN("refused files pushed by peer %u (not an approved full computer)", peer);
                    if (status_) status_(L"已拒收：這台電腦（單純執行端）不能主動傳檔案過來");
                    return;
                }
                if (push) {
                    std::thread([this, peer, clip, files] { ReceivePush(peer, clip, files); }).detach();
                } else if (hwnd_ && allowRecv_) {
                    PostMessageW(hwnd_, WM_APPLY_FILES, 0, (LPARAM) new PendingFiles{peer, clip, files});
                }
            },
            [this](uint32_t clip) {  // the receiver has everything
                std::lock_guard<std::mutex> lk(mu_);
                auto it = pushes_.find(clip);
                if (it != pushes_.end()) it->second.done = true;
            },
            [this, peer](uint32_t clip, const RemoteFile& exe) {
                if (!updateFn_) {
                    FWARN("peer %u offered an update, but remote updates are off here", peer);
                    return;
                }
                if (pushFilter_ && !pushFilter_(peer)) {
                    FWARN("refused an update offered by peer %u (not an approved full computer)", peer);
                    return;
                }
                std::thread([this, peer, clip, exe] { ReceiveUpdate(peer, clip, exe); }).detach();
            }});
    std::lock_guard<std::mutex> lk(mu_);
    peers_[peer] = std::move(t);
}

void ClipboardSync::ReceiveUpdate(uint32_t peer, uint32_t clip, RemoteFile exe) {
    std::shared_ptr<Transfer> t;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(peer);
        if (it == peers_.end()) return;
        t = it->second;
    }
    if (exe.size < 64 * 1024 || exe.size > 64ull << 20) {
        FWARN("update rejected: implausible size %llu", (unsigned long long)exe.size);
        return;
    }
    std::wstring path = ExeDir() + L"\\RRC.update.exe";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        FWARN("update: cannot write %s", Utf8(path).c_str());
        return;
    }
    FLOG("receiving update from peer %u (%llu bytes)", peer, (unsigned long long)exe.size);
    bool ok = t->Download(clip, 0, exe.size, [&](const uint8_t* p, size_t n) {
        DWORD w = 0;
        return WriteFile(h, p, (DWORD)n, &w, nullptr) && w == n;
    });
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(path.c_str());
        FWARN("update download failed");
        return;
    }
    t->NotifyPushDone(clip);
    updateFn_(peer, path);
}

void ClipboardSync::PushUpdate(uint32_t peer, const std::wstring& exePath) {
    auto files = Collect({exePath});
    std::shared_ptr<Transfer> t;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(peer);
        if (it != peers_.end()) t = it->second;
    }
    if (!t || files.size() != 1) return;
    files[0].relPath = "RRC.exe";
    t->OfferUpdate(std::move(files[0]));
}

void ClipboardSync::RemovePeer(uint32_t peer) {
    std::shared_ptr<Transfer> t;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(peer);
        if (it == peers_.end()) return;
        t = it->second;
        peers_.erase(it);
    }
    t->CancelAll();
}

Transfer* ClipboardSync::Peer(uint32_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = peers_.find(id);
    return it == peers_.end() ? nullptr : it->second.get();
}

void ClipboardSync::OnBulk(uint32_t peer, const uint8_t* m, size_t n) {
    std::shared_ptr<Transfer> t;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(peer);
        if (it != peers_.end()) t = it->second;
    }
    if (t) t->OnMessage(m, n);
}

uint32_t ClipboardSync::PushFiles(uint32_t peer, const std::vector<std::wstring>& paths, bool quiet) {
    auto files = Collect(paths);
    if (files.empty()) return 0;
    std::shared_ptr<Transfer> t;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(peer);
        if (it != peers_.end()) t = it->second;
    }
    if (!t) return 0;
    uint64_t total = 0;
    for (auto& f : files) total += f.size;
    uint32_t clip = t->OfferFiles(std::move(files), true);
    {
        std::lock_guard<std::mutex> lk(mu_);
        pushes_[clip] = PushInfo{peer, total, false};
    }
    FLOG("pushing %zu item(s), %llu bytes to peer %u", paths.size(), (unsigned long long)total, peer);
    if (status_ && !quiet) status_(L"正在傳送 " + std::to_wstring(paths.size()) + L" 個項目（" + std::to_wstring(total >> 20) + L" MB）");
    return clip;
}

bool ClipboardSync::PushProgress(uint32_t clip, uint64_t* sent, uint64_t* total, bool* done) {
    std::shared_ptr<Transfer> t;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = pushes_.find(clip);
        if (it == pushes_.end()) return false;
        *total = it->second.total;
        *done = it->second.done;
        auto pt = peers_.find(it->second.peer);
        if (pt != peers_.end()) t = pt->second;
    }
    *sent = t ? t->SentBytes(clip) : 0;
    return true;
}

void ClipboardSync::ReceivePush(uint32_t peer, uint32_t clip, std::vector<RemoteFile> files) {
    std::shared_ptr<Transfer> t;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(peer);
        if (it == peers_.end()) return;
        t = it->second;
    }
    std::wstring inbox = InboxDir();
    CreateDirectoryW(inbox.c_str(), nullptr);
    // Avoid overwriting: rename clashing top-level items, and apply the same rename to their children.
    std::map<std::string, std::string> rename;
    std::vector<std::wstring> topLevel;
    uint64_t total = 0, done = 0;
    for (auto& f : files) total += f.size;
    auto status = [&](const std::wstring& s) {
        if (status_) status_(s);
    };
    status(L"正在接收 " + std::to_wstring(files.size()) + L" 個項目…");
    bool ok = true;
    for (uint32_t i = 0; i < files.size() && ok; i++) {
        auto& f = files[i];
        std::string top = f.relPath.substr(0, f.relPath.find('/'));
        if (!rename.count(top)) {
            std::string name = top;
            for (int n = 2; GetFileAttributesW((inbox + L"\\" + Wide(name)).c_str()) != INVALID_FILE_ATTRIBUTES; n++) {
                size_t dot = top.find_last_of('.');
                bool ext = dot != std::string::npos && dot > 0 && top.find('/') == std::string::npos;
                name = ext ? top.substr(0, dot) + " (" + std::to_string(n) + ")" + top.substr(dot)
                           : top + " (" + std::to_string(n) + ")";
            }
            rename[top] = name;
            topLevel.push_back(inbox + L"\\" + Wide(name));
        }
        std::wstring path = inbox + L"\\" + Wide(rename[top] + f.relPath.substr(top.size()));
        for (auto& c : path)
            if (c == L'/') c = L'\\';
        if (f.isDir) {
            SHCreateDirectoryExW(nullptr, path.c_str(), nullptr);
            continue;
        }
        std::wstring parent = path.substr(0, path.find_last_of(L'\\'));
        SHCreateDirectoryExW(nullptr, parent.c_str(), nullptr);
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            ok = false;
            break;
        }
        uint64_t lastShown = 0;
        ok = t->Download(clip, i, f.size,
                         [&](const uint8_t* p, size_t n) {
                             DWORD w = 0;
                             return WriteFile(h, p, (DWORD)n, &w, nullptr) && w == n;
                         },
                         [&](uint64_t d) {
                             uint64_t all = done + d;
                             if (total > (8 << 20) && all - lastShown > total / 20) {
                                 lastShown = all;
                                 status(L"接收中 " + std::to_wstring(all * 100 / total) + L"%");
                             }
                         });
        FILETIME ft = FromUnix(f.mtime);
        SetFileTime(h, nullptr, nullptr, &ft);
        CloseHandle(h);
        if (!ok) DeleteFileW(path.c_str());
        done += f.size;
    }
    if (!ok) {
        status(L"檔案接收失敗（連線中斷或磁碟寫入錯誤）");
        return;
    }
    t->NotifyPushDone(clip);
    status(L"已收到 " + std::to_wstring(topLevel.size()) + L" 個項目，存在「" + inbox.substr(inbox.find_last_of(L'\\') + 1) + L"」，也已放進剪貼簿");
    FLOG("received %zu item(s) from peer %u into %s", topLevel.size(), peer, Utf8(inbox).c_str());
    if (receivedFn_) receivedFn_(peer, topLevel);
    if (hwnd_ && receivedToClipboard_) PostMessageW(hwnd_, WM_APPLY_HDROP, 0, (LPARAM) new std::vector<std::wstring>(topLevel));
}

// Right after a copy, other programs (clipboard history, the copying app itself) often hold the clipboard open
// for a moment. Try a few times; the callers schedule a later retry if it is still busy.
static bool OpenClipboardRetry(HWND h) {
    for (int tries = 0; tries < 8; tries++) {
        if (OpenClipboard(h)) return true;
        Sleep(15);
    }
    return false;
}

void ClipboardSync::ApplyRemoteText(const std::string& text) {
    std::wstring w = Wide(text);
    if (!OpenClipboardRetry(hwnd_)) {
        if (applyRetries_++ < 6) {
            pendingApply_ = text;
            SetTimer(hwnd_, 2, 150, nullptr);
        } else {
            FWARN("clipboard: busy, could not apply %zu chars from the other side", text.size());
        }
        return;
    }
    applyRetries_ = 0;
    if (!EmptyClipboard()) {
        CloseClipboard();
        FWARN("clipboard: EmptyClipboard failed");
        return;
    }
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(wchar_t));
    memcpy(GlobalLock(g), w.c_str(), (w.size() + 1) * sizeof(wchar_t));
    GlobalUnlock(g);
    SetClipboardData(CF_UNICODETEXT, g);
    CloseClipboard();
    ownSeq_ = GetClipboardSequenceNumber();
    lastText_ = text;
    lastTextMs_ = GetTickCount64();
    FLOG("clipboard: received %zu chars", text.size());
}

void ClipboardSync::ApplyRemoteFiles(uint32_t peer, uint32_t clip, const std::vector<RemoteFile>& files) {
    std::weak_ptr<Transfer> wt;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(peer);
        if (it == peers_.end()) return;
        wt = it->second;
    }
    lastText_.clear();  // the other side copied files: a later text copy here is new again
    auto* obj = new VirtualFiles(wt, clip, files);
    HRESULT hr = OleSetClipboard(obj);
    if (current_) current_->Release();
    current_ = obj;  // keep our reference until exit
    ownSeq_ = GetClipboardSequenceNumber();
    if (FAILED(hr)) FWARN("OleSetClipboard failed 0x%08lx", hr);
    else if (status_) status_(L"對方複製了 " + std::to_wstring(files.size()) + L" 個項目，在這裡貼上即可（貼上時才傳輸）");
}

void ClipboardSync::OnLocalChange() {
    if (!enabled_ || !allowSend_ || GetClipboardSequenceNumber() == ownSeq_) return;
    std::vector<std::shared_ptr<Transfer>> peers;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& [id, t] : peers_) peers.push_back(t);
    }
    if (peers.empty()) return;
    if (IsClipboardFormatAvailable(CF_HDROP)) {
        std::vector<std::wstring> paths;
        if (!OpenClipboardRetry(hwnd_)) {
            if (localRetries_++ < 6) SetTimer(hwnd_, 1, 150, nullptr);
            return;
        }
        {
            if (HDROP drop = (HDROP)GetClipboardData(CF_HDROP)) {
                UINT n = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
                for (UINT i = 0; i < n; i++) {
                    wchar_t p[MAX_PATH * 4];
                    if (DragQueryFileW(drop, i, p, (UINT)std::size(p))) paths.push_back(p);
                }
            }
            CloseClipboard();
        }
        if (paths.empty()) return;
        auto files = Collect(paths);
        for (auto& t : peers) t->OfferFiles(files, false);
        FLOG("clipboard: offered %zu file entries", files.size());
        return;
    }
    if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        std::string text;
        if (!OpenClipboardRetry(hwnd_)) {
            if (localRetries_++ < 6) SetTimer(hwnd_, 1, 150, nullptr);
            else FWARN("clipboard: busy, a copy could not be read");
            return;
        }
        {
            if (HANDLE h = GetClipboardData(CF_UNICODETEXT)) {
                if (auto* p = (const wchar_t*)GlobalLock(h)) {
                    text = Utf8(p);
                    GlobalUnlock(h);
                }
            }
            CloseClipboard();
        }
        localRetries_ = 0;
        uint64_t now = GetTickCount64();
        // The same text again is not a new copy (some programs re-copy the same thing every few seconds); copying
        // something on the other side resets this (ApplyRemoteText), so copying it here again then does go out.
        if (text.empty() || text.size() > kMaxText || text == lastText_) return;
        lastText_ = text;
        lastTextMs_ = now;
        for (auto& t : peers) t->OfferText(text);
        FLOG("clipboard: sent %zu chars to %zu peer(s)", text.size(), peers.size());
    }
}

LRESULT CALLBACK ClipboardSync::WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    auto* self = (ClipboardSync*)GetWindowLongPtrW(h, GWLP_USERDATA);
    switch (msg) {
    case WM_CLIPBOARDUPDATE:
        if (self) {
            self->localRetries_ = 0;
            self->OnLocalChange();
        }
        return 0;
    case WM_TIMER:
        KillTimer(h, wp);
        if (self && wp == 1) self->OnLocalChange();
        if (self && wp == 2) {
            std::string t = std::move(self->pendingApply_);
            if (!t.empty()) self->ApplyRemoteText(t);
        }
        return 0;
    case WM_APPLY_TEXT: {
        std::unique_ptr<std::string> t((std::string*)lp);
        if (self) self->ApplyRemoteText(*t);
        return 0;
    }
    case WM_APPLY_FILES: {
        std::unique_ptr<PendingFiles> p((PendingFiles*)lp);
        if (self) self->ApplyRemoteFiles(p->peer, p->clip, p->files);
        return 0;
    }
    case WM_APPLY_HDROP: {
        std::unique_ptr<std::vector<std::wstring>> paths((std::vector<std::wstring>*)lp);
        if (!self || paths->empty()) return 0;
        size_t chars = 1;
        for (auto& p : *paths) chars += p.size() + 1;
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DROPFILES) + chars * sizeof(wchar_t));
        auto* df = (DROPFILES*)GlobalLock(g);
        df->pFiles = sizeof(DROPFILES);
        df->fWide = TRUE;
        wchar_t* dst = (wchar_t*)((uint8_t*)df + sizeof(DROPFILES));
        for (auto& p : *paths) {
            memcpy(dst, p.c_str(), (p.size() + 1) * sizeof(wchar_t));
            dst += p.size() + 1;
        }
        GlobalUnlock(g);
        if (OpenClipboard(h)) {
            EmptyClipboard();
            SetClipboardData(CF_HDROP, g);
            CloseClipboard();
            self->ownSeq_ = GetClipboardSequenceNumber();
        } else {
            GlobalFree(g);
        }
        return 0;
    }
    }
    return DefWindowProcW(h, msg, wp, lp);
}

void ClipboardSync::CreateWindowAndListen() {
    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"FluxClipboard";
    RegisterClassW(&wc);
    hwnd_ = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    SetWindowLongPtrW(hwnd_, GWLP_USERDATA, (LONG_PTR)this);
    AddClipboardFormatListener(hwnd_);
    ownSeq_ = GetClipboardSequenceNumber();  // whatever is on the clipboard at startup is not "new"
}

void ClipboardSync::RunMessageLoop(const std::atomic<bool>& running) {
    OleInitialize(nullptr);
    CreateWindowAndListen();
    while (running) {
        MsgWaitForMultipleObjects(0, nullptr, FALSE, 100, QS_ALLINPUT);
        MSG m;
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    // Never let OLE "flush" our virtual files at exit: that would download everything.
    if (current_) {
        if (OleIsCurrentClipboard(current_) == S_OK) OleSetClipboard(nullptr);
        current_->Release();
        current_ = nullptr;
    }
    RemoveClipboardFormatListener(hwnd_);
    DestroyWindow(hwnd_);
    hwnd_ = nullptr;
    OleUninitialize();
}

void ClipboardSync::StartThread() {
    threadRun_ = true;
    thread_ = std::thread([this] { RunMessageLoop(threadRun_); });
}

}  // namespace flux::win
