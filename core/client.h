// Client side of the protocol, shared by the Windows and Android apps.
#pragma once
#include "connection.h"
#include "host.h"
#include "video.h"
#include <array>
#include <memory>

namespace flux {

struct DiscoveredHost {
    std::string hostId, name;
    std::string version;  // empty: host older than 0.6.6
    uint8_t kind = 0;     // 0 = PC, 1 = phone
    Addr addr;
    uint8_t identity[32];
};

struct ConnectTarget {
    std::string hostId;     // via signaling server
    std::string direct;     // or "ip[:port]"
    std::string password;   // only needed for the first (pairing) connection; or a one-way PC's connection code
    std::string trustBundle;  // signed control: root + this device's certificate chain (trust::MakeBundle)
    std::vector<std::string> hints;  // ID targets: extra "ip[:port]" to ask directly (last address, Tailscale peers)
    bool rememberDevice = true;
    bool forceRelay = false;
    bool hasPinnedKey = false;
    uint8_t pinnedKey[32]{};  // host identity seen before (trust on first use)
};

enum class ClientState { Idle, Contacting, Punching, Handshaking, Authenticating, Connected, Failed, Closed };

enum class FailReason { None, ServerUnreachable, HostNotFound, HostUnreachable, PasswordRequired, WrongPassword,
                        HostKeyChanged, Rejected, RateLimited, Timeout, HostClosed, BadAddress,
                        AccountRejected,  // the host only accepts devices of its owner's Google account
                        DeviceKindOff,    // the host has PC or phone/tablet connections turned off
                        PairCodeWrong,    // connection code wrong / expired, or it belongs to another computer
                        NotFoundNearby    // ID not answering on any local / virtual / Tailscale network, and no server set
};

class ClientEndpoint {
public:
    struct Callbacks {
        std::function<void(ClientState, FailReason)> onState;
        std::function<void(const uint8_t hostKey[32])> onHostKey;  // after a verified connection: pin it
        std::function<void(const DiscoveredHost&)> onDiscovered;
        std::function<void(uint8_t stream, const uint8_t* msg, size_t n)> onMessage;
        std::function<void(VideoAssembler::Frame&&)> onFrame;  // network thread: queue it, don't decode here
        std::function<void(const uint8_t* p, size_t n)> onFast;
    };
    struct Stats {
        uint32_t rttUs = 0;
        double fps = 0, mbps = 0, lossPct = 0;
        uint32_t silentMs = 0;  // time since anything at all arrived from the host (it pings every 250 ms: >1.5 s = link dead)
        std::string path;
    };

    bool Start(const Identity& id, const std::string& deviceName, const std::string& server, const ClientCaps& caps, Callbacks cb);
    void Stop();
    ~ClientEndpoint() { Stop(); }

    void Discover();  // broadcast a LAN search now; replies arrive via onDiscovered
    void Connect(const ConnectTarget& t);
    void SetCaps(const ClientCaps& caps) {  // used by the next Connect()
        std::lock_guard<std::mutex> lk(mu_);
        caps_ = caps;
    }
    // Applies quality settings to the live session too (MSG_SET_QUALITY).
    void SendQuality(const ClientCaps& caps);
    void Disconnect();

    void SendMessage(uint8_t stream, const Writer& w);
    void SendFast(const Writer& w);
    size_t BulkQueued();
    void RequestKeyframe();
    void ReportDecodeTime(uint32_t us) { decodeUs_ = us; }
    int64_t HostToLocalUs(uint64_t hostUs);  // map a host timestamp onto our clock
    Stats GetStats();
    ClientState State() const { return state_; }
    bool Paired() const { return paired_; }

private:
    void Run();
    void SetState(ClientState s, FailReason r = FailReason::None);
    void OnPeer(const Path& from, const uint8_t* p, size_t n);
    void OnSignal(const KV& kv);
    void OnHelloAck(const Path& from, const uint8_t* p, size_t n);
    void OnMessage(uint8_t stream, const uint8_t* m, size_t n);
    void SendHello();

    Identity id_;
    std::string name_;
    ClientCaps caps_;
    Callbacks cb_;
    Transport tr_;
    std::thread thread_;
    std::atomic<bool> running_{false};

    std::mutex mu_;
    ConnectTarget nextTarget_;  // set by Connect(), taken over by the network thread
    ConnectTarget target_;      // network thread only
    std::atomic<ClientState> state_{ClientState::Idle};
    bool connectRequested_ = false;
    uint64_t phaseStartUs_ = 0, lastSendUs_ = 0, lastPunchUs_ = 0, punchUntilUs_ = 0;
    uint32_t session_ = 0;
    std::vector<Addr> candidates_;
    bool relayRequested_ = false;
    bool localSearch_ = false;   // ID target: still asking the nearby networks (in parallel with the server)
    uint64_t lastSearchUs_ = 0;
    void SearchNearby();
    Path path_;
    EphemeralKey eph_;
    uint8_t nonce_[16]{};
    std::vector<uint8_t> helloBody_;
    std::shared_ptr<Connection> conn_;
    std::unique_ptr<VideoAssembler> video_;
    std::atomic<bool> paired_{false};
    uint8_t authMethod_ = 0;  // what we sent in MSG_AUTH (to explain a rejection)
    std::atomic<uint32_t> decodeUs_{0};
    std::atomic<bool> wantKey_{false};
    uint64_t lastFeedbackUs_ = 0;

    // stats
    std::mutex statMu_;
    uint64_t statStartUs_ = 0;
    uint32_t statFrames_ = 0;
    uint64_t statBytes_ = 0;
    uint32_t statExpected_ = 0, statLost_ = 0;
    Stats stats_;
};

const char* FailReasonText(FailReason r);  // zh-TW, for UIs

}  // namespace flux
