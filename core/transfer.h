// Clipboard text + file transfer over the BULK stream. Files are pulled by the receiver in ranges,
// so a clipboard "paste" streams only what is actually read, and pushes (drag-drop, phone share)
// reuse the same path.
#pragma once
#include "bytes.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace flux {

struct OutFile {
    std::string relPath;  // '/' separated, utf-8
    uint64_t size = 0, mtime = 0;
    bool isDir = false;
    // Reads up to n bytes at offset; returns bytes read (0 at EOF) or -1 on error. Called on the transfer thread.
    std::function<int64_t(uint64_t offset, uint8_t* buf, size_t n)> read;
};

struct RemoteFile {
    std::string relPath;
    uint64_t size = 0, mtime = 0;
    bool isDir = false;
};

class Transfer;

// Blocking sequential reader of a file the peer offered (read-ahead window, seek = restart).
class RemoteFileReader {
public:
    // Returns bytes read, 0 at EOF, -1 on error/timeout/cancel.
    int64_t Read(uint64_t offset, uint8_t* buf, size_t n, int timeoutMs = 30000);
    void Cancel();
    uint64_t Size() const { return size_; }
    ~RemoteFileReader();

private:
    friend class Transfer;
    RemoteFileReader(Transfer* t, uint32_t clipId, uint32_t index, uint64_t size);
    void OnData(uint64_t offset, const uint8_t* p, size_t n);
    void OnError();
    void RequestMore();

    Transfer* t_;
    uint32_t clip_, index_;
    uint64_t size_;
    std::mutex mu_;
    std::condition_variable cv_;
    uint64_t bufStart_ = 0, requestedEnd_ = 0;
    std::deque<uint8_t> buf_;
    bool error_ = false, cancelled_ = false;
};

class Transfer {
public:
    struct Callbacks {
        std::function<void(const std::string& text)> onClipText;
        std::function<void(uint32_t clipId, const std::vector<RemoteFile>& files, bool push)> onClipFiles;
        std::function<void(uint32_t clipId)> onPushDone;  // peer finished downloading our push
        std::function<void(uint32_t clipId, const RemoteFile& exe)> onUpdate;  // peer offers a new Flux.exe
    };
    Transfer(std::function<void(const Writer&)> sendBulk, std::function<size_t()> bulkQueued, Callbacks cb);
    ~Transfer();

    void OfferText(const std::string& text);
    uint32_t OfferFiles(std::vector<OutFile> files, bool push);
    uint32_t OfferUpdate(OutFile exe);  // pushes a new Flux.exe; the peer installs it if it allows remote updates
    void OnMessage(const uint8_t* m, size_t n);  // a BULK stream message from the peer

    std::shared_ptr<RemoteFileReader> Open(uint32_t clipId, uint32_t index, uint64_t size);
    // Download a whole remote file; sink(data, n) returns false to abort. progress(bytesDone).
    bool Download(uint32_t clipId, uint32_t index, uint64_t size, const std::function<bool(const uint8_t*, size_t)>& sink,
                  const std::function<void(uint64_t)>& progress = {});
    void NotifyPushDone(uint32_t clipId);
    void CancelAll();  // wake every blocked reader with an error (peer went away)
    uint64_t SentBytes(uint32_t clipId);  // file bytes served for one of our offers (send progress)

private:
    friend class RemoteFileReader;
    uint32_t Offer(std::vector<OutFile> files, uint8_t mode);
    void Get(uint32_t clipId, uint32_t index, uint64_t offset, uint32_t length);
    void Cancel(uint32_t clipId, uint32_t index);
    void Unregister(RemoteFileReader* r);
    void Worker();

    std::function<void(const Writer&)> send_;
    std::function<size_t()> queued_;
    Callbacks cb_;

    std::mutex mu_;
    std::condition_variable cv_;
    std::map<uint32_t, std::vector<OutFile>> offers_;
    std::deque<uint32_t> offerOrder_;
    struct Req { uint32_t clip, index; uint64_t offset, remaining, id; };
    uint64_t nextReqId_ = 1;
    std::deque<Req> reqs_;
    std::map<uint32_t, uint64_t> sent_;
    std::multimap<std::pair<uint32_t, uint32_t>, RemoteFileReader*> readers_;
    bool stop_ = false;
    std::thread worker_;
};

}  // namespace flux
