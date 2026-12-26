#include "host.h"
#include "trust.h"
#include "handshake.h"
#include <algorithm>

namespace flux {

static constexpr uint64_t kIdleTimeoutUs = 30000000;  // a busy viewer PC can stall for many seconds
static constexpr uint64_t kAuthTimeoutUs = 15000000;

bool HostEndpoint::Start(const HostConfig& cfg, Callbacks cb) {
    cfg_ = cfg;
    cb_ = std::move(cb);
    lanTrust_ = cfg_.lanTrust;
    allowPassword_ = cfg_.allowPassword;
    if (!tr_.Open(cfg_.port, true)) {
        FWARN("UDP port %u busy, using a random port (LAN discovery will not find this host)", cfg_.port);
        if (!tr_.Open(0, true)) return false;
    }
    if (!cfg_.server.empty()) {
        Addr a;
        if (ResolveAddr(cfg_.server, proto::kServerPort, &a)) tr_.SetServer(a);
        else FWARN("cannot resolve server %s", cfg_.server.c_str());
    }
    PasswordKey(cfg_.password, cfg_.pwSalt, pwKey_);
    running_ = true;
    thread_ = std::thread([this] { Run(); });
    return true;
}

void HostEndpoint::Stop() {
    if (!running_) return;
    Writer bye;
    bye.U16(proto::MSG_BYE);
    SendMessage(0, proto::STREAM_CONTROL, bye);
    SleepUs(30000);
    running_ = false;
    if (thread_.joinable()) thread_.join();
    std::lock_guard<std::mutex> lk(mu_);
    peers_.clear();
    tr_.Close();
}

// Bytes/s the pacer may send at. Over the internet a frame is spread out (3x the video bitrate) so it doesn't
// overflow router queues. A LAN has gigabit headroom, and spreading there only delays every frame: a 150 KB frame
// at 3x 25 Mbps took 16 ms to leave, which is visible as stutter. On a LAN frames go out at line rate.
static uint64_t PaceRate(Connection& c) {
    Path p = c.GetPath();
    bool lan = p.valid && !p.relay && OnLocalSubnet(p.addr.ip);
    uint32_t kbps = std::max<uint32_t>(c.rate.TargetKbps() * 3, lan ? 600000 : 30000);
    return (uint64_t)kbps * 1000 / 8;
}

bool HostEndpoint::LanTrusted(const Path& p) const {
    return lanTrust_ && p.valid && !p.relay && OnLocalSubnet(p.addr.ip);
}

std::string HostEndpoint::LocalList() {
    std::string s;
    for (auto& a : LocalAddrs(tr_.Port())) s += (s.empty() ? "" : ",") + a.Str();
    return s;
}

std::string HostEndpoint::PublicEndpoint() {
    std::lock_guard<std::mutex> lk(mu_);
    return publicEp_;
}

std::shared_ptr<Connection> HostEndpoint::Get(uint32_t connId) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = peers_.find(connId);
    return it == peers_.end() ? nullptr : it->second.conn;
}

std::vector<uint32_t> HostEndpoint::Clients() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<uint32_t> out;
    for (auto& [id, p] : peers_)
        if (p.authed) out.push_back(id);
    return out;
}

uint32_t HostEndpoint::TargetKbps() {
    std::lock_guard<std::mutex> lk(mu_);
    uint32_t k = 0;
    for (auto& [id, p] : peers_)
        if (p.authed) k = k ? std::min(k, p.conn->rate.TargetKbps()) : p.conn->rate.TargetKbps();
    return k ? k : cfg_.startKbps;
}

void HostEndpoint::SendVideo(const EncodedFrame& f) {
    if (sink_.video) sink_.video(f);
    std::vector<std::shared_ptr<Connection>> conns;
    double fec = 0.10;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& [id, p] : peers_)
            if (p.authed && !p.noVideo) {
                conns.push_back(p.conn);
                fec = std::max(fec, p.conn->rate.FecRatio());
            }
    }
    if (conns.empty()) return;
    auto shards = PacketizeFrame(f, fec);
    for (size_t c = 0; c < conns.size(); c++)
        for (auto& s : shards) conns[c]->SendPaced(proto::CH_VIDEO, c + 1 == conns.size() ? std::move(s) : s);
}

void HostEndpoint::SendMessage(uint32_t connId, uint8_t stream, const Writer& w) {
    if (sink_.message) sink_.message(connId, stream, w);
    std::vector<std::shared_ptr<Connection>> conns;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& [id, p] : peers_)
            if (p.authed && (connId == 0 || id == connId)) conns.push_back(p.conn);
    }
    for (auto& c : conns) c->SendMessage(stream, w);
}

void HostEndpoint::SendFast(uint32_t connId, const Writer& w) {
    if (sink_.fast) sink_.fast(connId, w);
    std::vector<std::shared_ptr<Connection>> conns;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& [id, p] : peers_)
            if (p.authed && (connId == 0 || id == connId)) conns.push_back(p.conn);
    }
    for (auto& c : conns) c->Send(proto::CH_FAST, w.data(), w.size());
}

void HostEndpoint::SetQuality(uint32_t connId, uint32_t maxKbps, bool fixed, uint32_t minKbps) {
    auto c = Get(connId);
    if (!c) return;
    uint32_t cap = maxKbps ? std::min(maxKbps, cfg_.maxKbps) : cfg_.maxKbps;
    c->rate.SetMax(cap);
    c->rate.SetMin(minKbps);
    c->rate.SetFixed(fixed);
    if (fixed) c->rate.Init(cap, cap);
    c->SetPaceRate(PaceRate(*c));
    FLOG("client %u quality: max %u kbps, min %u kbps%s", connId, cap, minKbps, fixed ? " (fixed)" : " (adaptive)");
    UpdateBitrate();
}

void HostEndpoint::Kick(uint32_t connId) {
    Writer bye;
    bye.U16(proto::MSG_BYE);
    SendMessage(connId, proto::STREAM_CONTROL, bye);
    Remove(connId, "kicked");
}

void HostEndpoint::Remove(uint32_t connId, const char* why) {
    std::shared_ptr<Connection> conn;
    bool wasAuthed = false;
    std::string name;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(connId);
        if (it == peers_.end()) return;
        conn = it->second.conn;
        wasAuthed = it->second.authed;
        name = it->second.name;
        peers_.erase(it);
    }
    if (wasAuthed) {
        FLOG("client '%s' (%u) left: %s", name.c_str(), connId, why);
        if (cb_.onClientLeft) cb_.onClientLeft(connId);
        UpdateBitrate();
    }
}

void HostEndpoint::UpdateBitrate() {
    uint32_t k = TargetKbps();
    if (k != lastKbps_) {
        lastKbps_ = k;
        if (cb_.onBitrate) cb_.onBitrate(k);
    }
}

void HostEndpoint::OnHello(const Path& from, const uint8_t* p, size_t n) {
    const uint8_t* body = p + 1;
    size_t bodyLen = n - 1;
    Reader r(body, bodyLen);
    uint8_t ver = r.U8();
    uint8_t eph[32], nonce[16], idPk[32];
    r.Bytes(eph, 32);
    r.Bytes(nonce, 16);
    r.Bytes(idPk, 32);
    std::string name = r.Str8();
    bool blocked = false;
    for (char& c : name)  // it ends up in logs, the connection record and dialogs: no line breaks or control codes
        if ((unsigned char)c < 0x20 || c == 0x7f) c = ' ';
    if (!r.ok()) return;
    if (ver != proto::kVersion) {
        uint8_t rej[2] = {proto::PKT_REJECT, proto::REJ_VERSION};
        tr_.SendPath(from, rej, 2);
        return;
    }
    uint64_t now = NowUs();
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& [id, peer] : peers_)
            if (!peer.authed && peer.conn->GetPath() == from && !memcmp(peer.clientNonce, nonce, 16)) {
                tr_.SendPath(from, peer.helloAck.data(), peer.helloAck.size());  // our ACK was lost
                return;
            }
        helloTimes_.erase(std::remove_if(helloTimes_.begin(), helloTimes_.end(), [&](auto& t) { return now - t.first > 10000000; }),
                          helloTimes_.end());
        // One noisy address must not use up everybody's share.
        size_t same = 0;
        for (auto& t : helloTimes_) same += t.second == from.addr.ip;
        blocked = now < blockedUntilUs_;
        if (same >= 30 || helloTimes_.size() >= 60) {
            uint8_t rej[2] = {proto::PKT_REJECT, proto::REJ_RATE};
            tr_.SendPath(from, rej, 2);
            return;
        }
        helloTimes_.push_back({now, from.addr.ip});
    }
    // Only now, behind the limit: this asks the app, which reads files and checks signatures.
    bool trusted = (cb_.isTrusted && cb_.isTrusted(idPk)) || LanTrusted(from);
    // Somebody guessing passwords must not lock the owner out: devices we know may still come in, by key only.
    if (blocked && !trusted) {
        uint8_t rej[2] = {proto::PKT_REJECT, proto::REJ_RATE};
        tr_.SendPath(from, rej, 2);
        return;
    }

    uint32_t connId;
    do connId = RandomU32();
    while (connId == 0 || Get(connId));
    EphemeralKey hk;
    hk.Generate();
    uint8_t hostNonce[16];
    RandomBytes(hostNonce, 16);
    Writer ack;
    ack.U8(proto::PKT_HELLO_ACK).U8(proto::kVersion).U32(connId).Bytes(hk.pk, 32).Bytes(hostNonce, 16)
        .Bytes(cfg_.identity.pk, 32).U8(trusted ? 1 : 0).Bytes(cfg_.pwSalt, 16);
    Peer peer;
    Transcript(body, bodyLen, ack.data() + 1, ack.size() - 1, peer.transcript);
    uint8_t sig[64];
    cfg_.identity.Sign(peer.transcript, 32, sig);
    ack.Bytes(sig, 64);

    uint8_t shared[32], c2h[32], h2c[32];
    hk.Shared(eph, shared);
    SessionKeys(shared, peer.transcript, c2h, h2c);
    Wipe(shared, 32);
    peer.conn = std::make_shared<Connection>(&tr_, true, connId, h2c, c2h, from);
    Wipe(c2h, 32);
    Wipe(h2c, 32);
    peer.conn->SetLoggedIn(false);
    peer.keyOnly = blocked;
    peer.conn->SetCallbacks({
        [this, connId](uint8_t s, const uint8_t* m, size_t mn) {
            bool authed;
            {
                std::lock_guard<std::mutex> lk(mu_);
                auto it = peers_.find(connId);
                if (it == peers_.end()) return;
                authed = it->second.authed;
            }
            if (!authed) {
                if (s == proto::STREAM_CONTROL && mn >= 2 && Get16(m) == proto::MSG_AUTH) OnAuth(connId, m, mn);
                return;
            }
            if (s == proto::STREAM_CONTROL && mn >= 2 && Get16(m) == proto::MSG_BYE) {
                Remove(connId, "client closed");
                return;
            }
            if (cb_.onMessage) cb_.onMessage(connId, s, m, mn);
        },
        [this, connId](uint8_t ch, const uint8_t* d, size_t dn) { OnPacket(connId, ch, d, dn); },
    });
    memcpy(peer.clientPk, idPk, 32);
    memcpy(peer.clientNonce, nonce, 16);
    peer.name = name;
    peer.helloAck = ack.buf;
    peer.createdUs = now;
    {
        std::lock_guard<std::mutex> lk(mu_);
        peers_[connId] = std::move(peer);
    }
    tr_.SendPath(from, ack.data(), ack.size());
    FLOG("handshake from '%s' at %s (%s)", name.c_str(), from.Str().c_str(), trusted ? "paired device" : "needs password");
}

void HostEndpoint::OnAuth(uint32_t connId, const uint8_t* m, size_t n) {
    Reader r(m, n);
    r.U16();
    uint8_t method = r.U8();
    uint8_t sig[64], proof[32]{};
    r.Bytes(sig, 64);
    if (method == 2 || method == 3) r.Bytes(proof, 32);
    bool remember = r.U8() != 0;
    ClientCaps caps;
    caps.codecs = r.U8();
    caps.maxW = r.U16();
    caps.maxH = r.U16();
    caps.fps = r.U16();
    caps.maxKbps = r.U32();
    if (r.ok() && r.left() >= 3) {  // newer clients: quality preferences
        caps.mode = r.U8();
        caps.flags = r.U8();
        caps.codecPref = r.U8();
    }
    if (r.ok() && r.left() >= 4) caps.minKbps = r.U32();
    if (r.ok() && r.left() >= 1) caps.deviceKind = r.U8();
    std::string bundle;
    if (r.ok() && r.left() >= 4) {
        uint32_t bn = r.U32();
        if (bn <= 64 * 1024 && r.left() >= bn) {
            bundle.resize(bn);
            r.Bytes((uint8_t*)bundle.data(), bn);
        }
    }

    uint8_t t[32], pk[32];
    std::string name;
    std::shared_ptr<Connection> conn;
    bool keyOnly;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(connId);
        // One attempt per handshake: more of them would be guesses the lock-out below never sees.
        if (it == peers_.end() || it->second.tried) return;
        it->second.tried = true;
        keyOnly = it->second.keyOnly || NowUs() < blockedUntilUs_;
        memcpy(t, it->second.transcript, 32);
        memcpy(pk, it->second.clientPk, 32);
        name = it->second.name;
        conn = it->second.conn;
    }
    auto devMsg = AuthMessage("flux-auth-dev", t);
    bool ok = r.ok() && VerifySig(pk, sig, devMsg.data(), devMsg.size()) && (method == 1 || !keyOnly);
    if (ok && method == 3) {  // a one-way PC's connection code
        uint8_t expect[32];
        uint32_t secret = pairSecret_;
        if (secret) trust::PairProof(secret, t, expect);
        ok = secret && Equal32(expect, proof);
        if (!ok && secret && ++pairFails_ >= 5) {
            pairSecret_ = 0;
            FWARN("connection code: 5 wrong tries -- a new code will be made");
        }
        if (ok) {
            pairFails_ = 0;
            ok = cb_.onTrustBundle && cb_.onTrustBundle(pk, bundle, true);
            if (!ok) FWARN("'%s' knew the connection code but did not prove a valid controller certificate", name.c_str());
        }
    } else if (ok && !bundle.empty() && cb_.onTrustBundle) {
        cb_.onTrustBundle(pk, bundle, false);
    }
    bool paired = (cb_.isTrusted && cb_.isTrusted(pk)) || LanTrusted(conn->GetPath());
    if (ok && method == 3) {
        ok = paired;
        paired = true;
    } else if (ok && method == 1) ok = paired;
    else if (ok && method == 2) {
        uint8_t expect[32];
        PasswordProof(pwKey_, t, expect);
        ok = allowPassword_ && Equal32(expect, proof);
    } else ok = false;
    // Locked to an account: say so, instead of "wrong password" (there is no password to try).
    uint8_t rejectReason = !allowPassword_ ? proto::REJ_ACCOUNT : proto::REJ_AUTH;
    // A device that did prove who it is, but is a kind this host has switched off (PCs / phones-tablets).
    bool mobile = caps.deviceKind == proto::DEVICE_MOBILE;
    if (ok && !(mobile ? allowMobile_.load() : allowPc_.load())) {
        ok = false;
        rejectReason = proto::REJ_DEVICE_KIND;
    }

    Writer res;
    if (!ok) {
        res.U16(proto::MSG_AUTH_RESULT).U8(0).U8(rejectReason).U8(0);
        conn->SendMessage(proto::STREAM_CONTROL, res);
        if (rejectReason == proto::REJ_DEVICE_KIND) {  // a legitimate device, not a guess: no lock-out counting
            FLOG("'%s' refused: %s connections are turned off on this host", name.c_str(), mobile ? "phone/tablet" : "PC");
            return;
        }
        uint64_t now = NowUs();
        std::lock_guard<std::mutex> lk(mu_);
        failTimes_.erase(std::remove_if(failTimes_.begin(), failTimes_.end(), [&](uint64_t x) { return now - x > 60000000; }),
                         failTimes_.end());
        failTimes_.push_back(now);
        if (failTimes_.size() >= 5) {
            blockedUntilUs_ = now + 60000000;
            FWARN("5 failed logins in a minute: refusing new connections for 60 s");
        }
        // Let the result go out, then the unauthenticated peer simply times out.
        FWARN("'%s' failed to authenticate (%s)", name.c_str(),
              method == 1   ? (allowPassword_ ? "device not paired" : "device is not one of the owner's Google account devices")
              : method == 3 ? "wrong / expired connection code"
                            : "wrong password / password login off");
        return;
    }
    if (method == 2 && remember && cb_.addTrusted) cb_.addTrusted(pk, name);
    uint32_t maxKbps = caps.maxKbps ? std::min(caps.maxKbps, cfg_.maxKbps) : cfg_.maxKbps;
    bool fixed = caps.flags & proto::QF_FIXED_BITRATE;
    conn->rate.Init(fixed ? maxKbps : std::min(cfg_.startKbps, maxKbps), maxKbps);
    conn->rate.SetFixed(fixed);
    conn->rate.SetMin(caps.minKbps);
    conn->SetPaceRate(PaceRate(*conn));
    std::string path;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(connId);
        if (it == peers_.end()) return;
        it->second.authed = true;
        conn->SetLoggedIn(true);
        it->second.noVideo = (caps.flags & proto::QF_NO_VIDEO) != 0;
        path = it->second.conn->GetPath().Str();
    }
    res.U16(proto::MSG_AUTH_RESULT).U8(1).U8(0).U8(paired || (method == 2 && remember) ? 1 : 0);
    conn->SendMessage(proto::STREAM_CONTROL, res);
    FLOG("client '%s' (%u) connected via %s", name.c_str(), connId, path.c_str());
    if (cb_.onClientJoined) cb_.onClientJoined(ClientInfo{connId, name, caps, path});
    UpdateBitrate();
}

void HostEndpoint::OnPacket(uint32_t connId, uint8_t ch, const uint8_t* p, size_t n) {
    std::shared_ptr<Connection> conn;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(connId);
        if (it == peers_.end() || !it->second.authed) return;
        conn = it->second.conn;
    }
    switch (ch) {
    case proto::CH_FEEDBACK: {
        Reader r(p, n);
        proto::Feedback fb;
        fb.lastFrame = r.U32();
        fb.shardsExpected = r.U32();
        fb.shardsLost = r.U32();
        fb.framesDropped = r.U16();
        fb.bytesRecv = r.U32();
        fb.queueDelayUs = (int32_t)r.U32();
        fb.decodeUs = r.U16();
        fb.intervalMs = r.U16();
        if (!r.ok()) return;
        if (conn->rate.OnFeedback(fb, NowUs())) {
            conn->SetPaceRate(PaceRate(*conn));
            UpdateBitrate();
        }
        break;
    }
    case proto::CH_LOSS:
        if (n >= 4 && cb_.onLoss) cb_.onLoss(connId, Get32(p));
        break;
    case proto::CH_FAST:
        if (cb_.onFast) cb_.onFast(connId, p, n);
        break;
    }
}

void HostEndpoint::OnPeer(const Path& from, const uint8_t* p, size_t n) {
    switch (p[0]) {
    case proto::PKT_PUNCH:
        if (n >= 6 && p[5] == 0 && !from.relay) {
            uint8_t pong[6];
            memcpy(pong, p, 5);
            pong[5] = 1;
            tr_.SendRaw(from.addr, pong, 6);
        }
        break;
    case proto::PKT_DISCOVER:
        // Only answer the local / virtual / Tailscale networks: the name and ID are nobody else's business, and a
        // forged source address must not turn this PC into a reflector.
        if (n >= 5 && !memcmp(p + 1, proto::kMagic, 4) && !from.relay &&
            (IsPrivateIp(from.addr.ip) || OnLocalSubnet(from.addr.ip))) {
            Writer w;
            w.U8(proto::PKT_DISCOVER_REPLY).Bytes(proto::kMagic, 4).U16(tr_.Port()).Str8(cfg_.hostId).Str8(cfg_.name)
                .Bytes(cfg_.identity.pk, 32).Str8(cfg_.version).U8(cfg_.kind);
            tr_.SendRaw(from.addr, w.data(), w.size());
        }
        break;
    case proto::PKT_HELLO:
        OnHello(from, p, n);
        break;
    case proto::PKT_SEALED:
        if (n > 5) {
            auto conn = Get(Get32(p + 1));
            if (conn) conn->OnSealed(p, n, from, NowUs());
        }
        break;
    }
}

void HostEndpoint::OnSignal(const KV& kv) {
    std::string op = KVGet(kv, "op");
    if (op == "registered") {
        std::string pub = KVGet(kv, "public");
        std::lock_guard<std::mutex> lk(mu_);
        if (pub != publicEp_) FLOG("registered with signaling server, public endpoint %s", pub.c_str());
        publicEp_ = pub;
    } else if (op == "incoming") {
        PunchJob j;
        j.session = (uint32_t)strtoul(KVGet(kv, "session").c_str(), nullptr, 10);
        Addr a;
        if (ResolveAddr(KVGet(kv, "public"), 0, &a)) j.candidates.push_back(a);
        std::string local = KVGet(kv, "local");
        size_t i = 0;
        while (i < local.size()) {
            size_t c = local.find(',', i);
            if (c == std::string::npos) c = local.size();
            if (ResolveAddr(local.substr(i, c - i), 0, &a)) j.candidates.push_back(a);
            i = c + 1;
        }
        j.untilUs = NowUs() + 12000000;
        j.lastUs = 0;
        FLOG("connection request via server (session %u, %zu candidate addresses)", j.session, j.candidates.size());
        std::lock_guard<std::mutex> lk(mu_);
        punch_.push_back(j);
    } else if (op == "error") {
        FWARN("signaling server: %s", KVGet(kv, "msg").c_str());
    }
}

void HostEndpoint::Run() {
    RealtimeThread();
    Transport::Handlers h;
    h.onPeer = [this](const Path& f, const uint8_t* p, size_t n) { OnPeer(f, p, n); };
    h.onSignal = [this](const KV& kv) { OnSignal(kv); };
    uint64_t lastTick = 0, lastRegister = 0;
    while (running_) {
        tr_.Poll(1, h);
        uint64_t now = NowUs();
        if (now - lastTick < 1000) continue;
        lastTick = now;

        if (tr_.HasServer() && now - lastRegister > 15000000) {
            tr_.SendSignal("op=register id=" + cfg_.hostId + " local=" + LocalList());
            lastRegister = now;
        }
        std::vector<std::shared_ptr<Connection>> conns;
        std::vector<std::pair<uint32_t, const char*>> dead;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (auto& j : punch_) {
                if (now - j.lastUs < 100000) continue;
                j.lastUs = now;
                uint8_t ping[6] = {proto::PKT_PUNCH};
                Put32(ping + 1, j.session);
                for (auto& c : j.candidates) tr_.SendRaw(c, ping, 6);
            }
            punch_.erase(std::remove_if(punch_.begin(), punch_.end(), [&](const PunchJob& j) { return now > j.untilUs; }), punch_.end());
            for (auto& [id, p] : peers_) {
                conns.push_back(p.conn);
                if (p.authed && now - p.conn->LastRecvUs() > kIdleTimeoutUs) dead.push_back({id, "timed out"});
                if (!p.authed && now - p.createdUs > kAuthTimeoutUs) dead.push_back({id, "never authenticated"});
            }
        }
        for (auto& c : conns) c->Tick(now);
        for (auto& [id, why] : dead) Remove(id, why);
    }
}

}  // namespace flux
