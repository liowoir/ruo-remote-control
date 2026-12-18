// Windows clipboard <-> Flux transfer engine. Used by both the host and the Windows client.
//  - local copy of text  -> peer clipboard text
//  - local copy of files -> peer gets "virtual files": pasting in Explorer streams them over on demand
//  - files pushed to us (drag-drop / phone share) -> saved to Downloads\Flux and put on the clipboard
#pragma once
#include "../core/transfer.h"
#include <atomic>
#include <map>
#include <memory>
#include <string>
#include <windows.h>
#include <objidl.h>

namespace flux::win {

class ClipboardSync {
public:
    using SendFn = std::function<void(uint32_t peer, const Writer& w)>;
    using QueuedFn = std::function<size_t(uint32_t peer)>;
    using StatusFn = std::function<void(const std::wstring& text)>;

    ClipboardSync(SendFn send, QueuedFn queued, StatusFn status);
    ~ClipboardSync();

    void AddPeer(uint32_t peer);
    void RemovePeer(uint32_t peer);
    void OnBulk(uint32_t peer, const uint8_t* m, size_t n);  // any thread
    // Sends files/folders to a peer (saved in its Downloads\Flux). Returns a transfer id for PushProgress (0 = failed).
    uint32_t PushFiles(uint32_t peer, const std::vector<std::wstring>& paths, bool quiet = false);
    bool PushProgress(uint32_t clip, uint64_t* sent, uint64_t* total, bool* done);
    // Files pushed to us were saved: top-level paths (for a notification).
    void SetReceivedHandler(std::function<void(uint32_t peer, const std::vector<std::wstring>& items)> fn) { receivedFn_ = std::move(fn); }
    // Remote update: send our Flux.exe to a peer / accept one (handler gets the downloaded file).
    void PushUpdate(uint32_t peer, const std::wstring& exePath);
    void SetUpdateHandler(std::function<void(uint32_t peer, const std::wstring& newExe)> fn) { updateFn_ = std::move(fn); }
    // Who may PUSH to us (files arriving unasked, update offers). Unset = everyone. Pulling (paste) is not affected.
    void SetPushFilter(std::function<bool(uint32_t peer)> fn) { pushFilter_ = std::move(fn); }
    void SetEnabled(bool on) { enabled_ = on; }
    void SetPutReceivedOnClipboard(bool on) { receivedToClipboard_ = on; }
    // Clipboard direction: send = our copies go to peers, recv = peers' copies land on our clipboard.
    // (Explicit pushes - drag-drop, phone share - are not affected.)
    void SetDirections(bool send, bool recv) { allowSend_ = send; allowRecv_ = recv; }

    // Runs the clipboard window + message loop on the calling thread until running == false.
    void RunMessageLoop(const std::atomic<bool>& running);
    // Or run it on an internal thread.
    void StartThread();

private:
    static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
    void CreateWindowAndListen();
    void OnLocalChange();
    void ApplyRemoteText(const std::string& text);
    void ApplyRemoteFiles(uint32_t peer, uint32_t clipId, const std::vector<RemoteFile>& files);
    void ReceivePush(uint32_t peer, uint32_t clipId, std::vector<RemoteFile> files);
    void ReceiveUpdate(uint32_t peer, uint32_t clipId, RemoteFile exe);
    std::function<void(uint32_t peer, const std::wstring& newExe)> updateFn_;
    std::function<bool(uint32_t peer)> pushFilter_;
    std::function<void(uint32_t peer, const std::vector<std::wstring>& items)> receivedFn_;
    struct PushInfo { uint32_t peer; uint64_t total; bool done; };
    std::map<uint32_t, PushInfo> pushes_;
    std::vector<OutFile> Collect(const std::vector<std::wstring>& paths);
    Transfer* Peer(uint32_t id);

    SendFn send_;
    QueuedFn queued_;
    StatusFn status_;
    std::atomic<bool> enabled_{true}, allowSend_{true}, allowRecv_{true};
    HWND hwnd_ = nullptr;
    DWORD ownSeq_ = 0;
    std::mutex mu_;
    std::map<uint32_t, std::shared_ptr<Transfer>> peers_;
    IDataObject* current_ = nullptr;  // our virtual-files object while it is on the clipboard
    std::thread thread_;
    std::atomic<bool> threadRun_{false};
    bool receivedToClipboard_ = true;
    std::string lastText_;
    uint64_t lastTextMs_ = 0;  // a repeat of the same text within 2 s is the same copy (several update events)
    int localRetries_ = 0;     // clipboard was busy (another app reading it): try again shortly
    int applyRetries_ = 0;
    std::string pendingApply_;
};

}  // namespace flux::win
