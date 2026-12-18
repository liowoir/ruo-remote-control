#pragma once
#include "../core/host.h"
#include "../win/clipboard_sync.h"
#include "../win/winutil.h"

namespace flux {

// Clipboard/file sync between this host and every connected client.
class HostClipboard {
public:
    explicit HostClipboard(HostEndpoint* host)
        : host_(host),
          sync_([host](uint32_t peer, const Writer& w) { host->SendMessage(peer, proto::STREAM_BULK, w); },
                [host](uint32_t peer) {
                    auto c = host->Get(peer);
                    return c ? c->BulkQueued() : (size_t)0;
                },
                [](const std::wstring& s) { FLOG("%s", win::Utf8(s).c_str()); }) {}

    void AddClient(uint32_t id) { sync_.AddPeer(id); }
    void RemoveClient(uint32_t id) { sync_.RemovePeer(id); }
    void PushUpdate(uint32_t id, const std::wstring& exe) { sync_.PushUpdate(id, exe); }
    uint32_t PushFiles(uint32_t id, const std::vector<std::wstring>& paths) { return sync_.PushFiles(id, paths, true); }
    void OnBulk(uint32_t id, const uint8_t* m, size_t n) { sync_.OnBulk(id, m, n); }
    void RunMessageLoop(const std::atomic<bool>& running) { sync_.RunMessageLoop(running); }
    void SetDirections(bool send, bool recv) { sync_.SetDirections(send, recv); }
    void SetUpdateHandler(std::function<void(uint32_t, const std::wstring&)> fn) { sync_.SetUpdateHandler(std::move(fn)); }
    void SetReceivedHandler(std::function<void(uint32_t, const std::vector<std::wstring>&)> fn) { sync_.SetReceivedHandler(std::move(fn)); }

private:
    HostEndpoint* host_;
    win::ClipboardSync sync_;
};

}  // namespace flux
