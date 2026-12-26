// Host side of the protocol: everything between the UDP socket and the app's capture/encode/input code.
#pragma once
#include "connection.h"
#include "video.h"
#include <map>
#include <memory>

namespace flux {

struct HostConfig {
    std::string hostId;  // 9 digits, what people type to connect
    std::string name;    // shown in LAN discovery
    Identity identity;
    std::string password;
    uint8_t pwSalt[16]{};
    std::string server;  // signaling server "host[:port]", optional
    uint16_t port = proto::kHostPort;
    uint32_t startKbps = 30000, maxKbps = 80000;
    // Testing convenience: devices connecting directly from this machine's own subnet count as paired
    // (no password). Relayed / internet connections still need the password.
    bool lanTrust = false;
    // Password logins (method 2). The app turns this off (SetAccessPolicy) once the host is bound to a Google account.
    bool allowPassword = true;
    std::string version;  // RRC version, announced in LAN discovery
    uint8_t kind = 0;     // 0 = PC, 1 = phone (controlled mode), announced in LAN discovery
};

struct ClientCaps {
    uint8_t codecs = proto::CODEC_H264;
    uint16_t maxW = 0, maxH = 0, fps = 60;  // 0 = no limit
    uint32_t maxKbps = 0;                   // 0 = host default
    uint8_t mode = proto::MODE_BALANCED;
    uint8_t flags = 0;
    uint8_t codecPref = proto::PREF_AUTO;
    uint32_t minKbps = 0;  // never adapt below this (0 = built-in floor); optional trailing field, 0.7.0+
    uint8_t deviceKind = proto::DEVICE_PC;  // optional trailing field, 0.9.16+ (older clients are PCs)
};

class HostEndpoint {
public:
    struct ClientInfo {
        uint32_t connId;
        std::string name;
        ClientCaps caps;
        std::string path;
    };
    struct Callbacks {
        std::function<bool(const uint8_t pk[32])> isTrusted;
        std::function<void(const uint8_t pk[32], const std::string& name)> addTrusted;
        // Signed control: the certificate bundle a connecting device handed over (trust::MakeBundle), before the
        // trust check. `pairing` = it proved the one-time connection code (the app may pin the bundle's root then).
        // Return false to refuse a pairing.
        std::function<bool(const uint8_t pk[32], const std::string& bundle, bool pairing)> onTrustBundle;
        std::function<void(const ClientInfo&)> onClientJoined;
        std::function<void(uint32_t connId)> onClientLeft;
        std::function<void(uint32_t connId, uint8_t stream, const uint8_t* msg, size_t n)> onMessage;
        std::function<void(uint32_t connId, const uint8_t* p, size_t n)> onFast;
        std::function<void(uint32_t connId, uint32_t firstLost)> onLoss;
        std::function<void(uint32_t kbps)> onBitrate;  // lowest target over all clients
    };

    bool Start(const HostConfig& cfg, Callbacks cb);
    // Live change of how strangers may get in (the host app flips this when an owner Google account is bound).
    // allowPassword == false means "locked to the owner's account": password logins are refused and a device that is
    // not trusted is told REJ_ACCOUNT (the app's isTrusted callback is what admits the owner's devices).
    // One-way PC: the secret of the connection code it shows (trust::MakePairCode); 0 = no code. Five wrong tries in a
    // row clear it (the app shows that; a new code only on the user's request).
    void SetPairSecret(uint32_t secret) {
        pairSecret_ = secret;
        pairFails_ = 0;
    }
    uint32_t PairSecret() const { return pairSecret_; }
    void SetAccessPolicy(bool lanTrust, bool allowPassword) {
        lanTrust_ = lanTrust;
        allowPassword_ = allowPassword;
    }
    // Which kinds of client may connect at all (checked after authentication, REJ_DEVICE_KIND otherwise).
    void SetAllowedDeviceKinds(bool pc, bool mobile) {
        allowPc_ = pc;
        allowMobile_ = mobile;
    }
    // Virtual clients (the web gateway): everything this host sends -- video, control/bulk messages, fast datagrams --
    // is also handed to the sink, which keeps what is meant for the ids it owns (connId 0 = every client).
    struct VirtualSink {
        std::function<void(const EncodedFrame&)> video;
        std::function<void(uint32_t connId, uint8_t stream, const Writer&)> message;
        std::function<void(uint32_t connId, const Writer&)> fast;
    };
    void SetVirtualSink(VirtualSink s) { sink_ = std::move(s); }
    void Stop();
    ~HostEndpoint() { Stop(); }

    void SendVideo(const EncodedFrame& f);
    void SendMessage(uint32_t connId, uint8_t stream, const Writer& w);  // connId 0 = every client
    void SendFast(uint32_t connId, const Writer& w);
    void Kick(uint32_t connId);
    void SetQuality(uint32_t connId, uint32_t maxKbps, bool fixed, uint32_t minKbps = 0);  // live bitrate change
    std::shared_ptr<Connection> Get(uint32_t connId);
    std::vector<uint32_t> Clients();
    uint32_t TargetKbps();
    uint16_t Port() { return tr_.Port(); }
    std::string PublicEndpoint();

private:
    struct Peer {
        std::shared_ptr<Connection> conn;
        bool authed = false;
        bool tried = false;    // sent its one login attempt
        bool keyOnly = false;  // let in during a lock-out: device key only, no password / code
        uint8_t transcript[32]{};
        uint8_t clientPk[32]{};
        uint8_t clientNonce[16]{};
        std::string name;
        std::vector<uint8_t> helloAck;
        uint64_t createdUs = 0;
        bool noVideo = false;  // transfer-only client
    };
    struct PunchJob {
        uint32_t session;
        std::vector<Addr> candidates;
        uint64_t untilUs, lastUs;
    };

    void Run();
    void OnPeer(const Path& from, const uint8_t* p, size_t n);
    void OnSignal(const KV& kv);
    void OnHello(const Path& from, const uint8_t* p, size_t n);
    void OnAuth(uint32_t connId, const uint8_t* m, size_t n);
    void OnPacket(uint32_t connId, uint8_t ch, const uint8_t* p, size_t n);
    void Remove(uint32_t connId, const char* why);
    void UpdateBitrate();
    std::string LocalList();
    bool LanTrusted(const Path& p) const;
    std::atomic<bool> lanTrust_{false}, allowPassword_{true};
    std::atomic<uint32_t> pairSecret_{0};
    std::atomic<int> pairFails_{0};
    std::atomic<bool> allowPc_{true}, allowMobile_{true};

    HostConfig cfg_;
    Callbacks cb_;
    VirtualSink sink_;
    Transport tr_;
    uint8_t pwKey_[32]{};
    std::thread thread_;
    std::atomic<bool> running_{false};

    std::mutex mu_;
    std::map<uint32_t, Peer> peers_;
    std::vector<PunchJob> punch_;
    std::vector<std::pair<uint64_t, uint32_t>> helloTimes_;  // time, sender IP
    std::vector<uint64_t> failTimes_;
    uint64_t blockedUntilUs_ = 0;
    std::string publicEp_;
    uint32_t lastKbps_ = 0;
};

}  // namespace flux
