#include "client.h"
#include "trust.h"
#include "handshake.h"
#include <algorithm>

namespace flux {

const char* FailReasonText(FailReason r) {
    switch (r) {
    case FailReason::None: return "";
    case FailReason::ServerUnreachable: return "連不到信令伺服器";
    case FailReason::HostNotFound: return "找不到這個主機 ID（主機沒開，或沒連上伺服器）";
    case FailReason::HostUnreachable: return "主機沒有回應（防火牆或網路擋住了）";
    case FailReason::PasswordRequired: return "第一次連線需要輸入主機密碼";
    case FailReason::WrongPassword: return "密碼錯誤";
    case FailReason::HostKeyChanged: return "主機的身分金鑰和上次不同，可能被冒充（如果主機重灌過，請刪除舊的配對紀錄）";
    case FailReason::Rejected: return "主機拒絕連線";
    case FailReason::RateLimited: return "嘗試太多次，主機暫時拒絕連線，請稍後再試";
    case FailReason::Timeout: return "連線逾時";
    case FailReason::HostClosed: return "主機已中斷連線";
    case FailReason::BadAddress: return "主機位址格式錯誤";
    case FailReason::AccountRejected:
        return "這台主機只接受已核准的裝置：請在這台電腦登入同一個 Google 帳號，並在已核准的裝置上按「核准」"
               "（單純執行端：第一次連線請在密碼欄輸入它畫面上的連接碼）";
    case FailReason::PairCodeWrong:
        return "連接碼不對、已過期，或不是這台電腦的：請看單純執行端畫面上目前的連接碼和 ID";
    case FailReason::NotFoundNearby:
        return "在區域網路、虛擬機網路和 Tailscale 上都找不到這個 ID（主機沒開，或在別的網路）。"
               "要從外部網路用 ID 連線，需要在設定裡填連線伺服器；也可以直接輸入對方的 IP";
    case FailReason::DeviceKindOff:
        return "這台主機沒有開放這類裝置連線：請到主機的 RRC 設定頁，打開「允許其他電腦連線」或「允許手機/平板連線」";
    }
    return "?";
}

bool ClientEndpoint::Start(const Identity& id, const std::string& deviceName, const std::string& server,
                           const ClientCaps& caps, Callbacks cb) {
    id_ = id;
    name_ = deviceName;
    caps_ = caps;
    cb_ = std::move(cb);
    if (!tr_.Open(0, true)) return false;
    if (!server.empty()) {
        Addr a;
        if (ResolveAddr(server, proto::kServerPort, &a)) tr_.SetServer(a);
        else FWARN("cannot resolve server %s", server.c_str());
    }
    running_ = true;
    thread_ = std::thread([this] { Run(); });
    return true;
}

void ClientEndpoint::Stop() {
    if (!running_) return;
    Disconnect();
    SleepUs(30000);
    running_ = false;
    if (thread_.joinable()) thread_.join();
    tr_.Close();
}

void ClientEndpoint::SetState(ClientState s, FailReason r) {
    if (state_ == s && r == FailReason::None) return;
    state_ = s;
    if (s == ClientState::Failed) FWARN("connection failed: %s", FailReasonText(r));
    if (cb_.onState) cb_.onState(s, r);
}

void ClientEndpoint::Discover() {
    uint8_t pkt[5] = {proto::PKT_DISCOVER};
    memcpy(pkt + 1, proto::kMagic, 4);
#ifdef __APPLE__
    // iOS blocks broadcasts unless the app has Apple's multicast entitlement (not available to sideloaded apps);
    // asking each address of the local subnet directly finds the same hosts.
    for (auto& a : SubnetHostAddrs(proto::kHostPort, 1024)) tr_.SendRaw(a, pkt, sizeof pkt);
#else
    for (auto& a : BroadcastAddrs(proto::kHostPort)) tr_.SendRaw(a, pkt, sizeof pkt);
#endif
}

void ClientEndpoint::SearchNearby() {
    uint8_t pkt[5] = {proto::PKT_DISCOVER};
    memcpy(pkt + 1, proto::kMagic, 4);
    Discover();
    for (auto& h : target_.hints) {
        Addr a;
        if (ResolveAddr(h, proto::kHostPort, &a)) tr_.SendRaw(a, pkt, sizeof pkt);
    }
}

void ClientEndpoint::Connect(const ConnectTarget& t) {
    std::lock_guard<std::mutex> lk(mu_);
    nextTarget_ = t;
    connectRequested_ = true;
}

void ClientEndpoint::Disconnect() {
    std::shared_ptr<Connection> c;
    {
        std::lock_guard<std::mutex> lk(mu_);
        c = conn_;
        connectRequested_ = false;
    }
    if (c && state_ == ClientState::Connected) {
        Writer bye;
        bye.U16(proto::MSG_BYE);
        c->SendMessage(proto::STREAM_CONTROL, bye);
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        conn_.reset();
    }
    if (state_ != ClientState::Failed && state_ != ClientState::Idle) SetState(ClientState::Closed);
}

void ClientEndpoint::SendMessage(uint8_t stream, const Writer& w) {
    std::shared_ptr<Connection> c;
    {
        std::lock_guard<std::mutex> lk(mu_);
        c = conn_;
    }
    if (c && state_ == ClientState::Connected) c->SendMessage(stream, w);
}

void ClientEndpoint::SendFast(const Writer& w) {
    std::shared_ptr<Connection> c;
    {
        std::lock_guard<std::mutex> lk(mu_);
        c = conn_;
    }
    if (c && state_ == ClientState::Connected) c->Send(proto::CH_FAST, w.data(), w.size());
}

void ClientEndpoint::SendQuality(const ClientCaps& c) {
    SetCaps(c);
    Writer w;
    w.U16(proto::MSG_SET_QUALITY).U32(c.maxKbps).U16(c.fps).U16(c.maxW).U16(c.maxH).U8(c.mode).U8(c.flags).U8(c.codecPref)
        .U32(c.minKbps);
    SendMessage(proto::STREAM_CONTROL, w);
}

size_t ClientEndpoint::BulkQueued() {
    std::lock_guard<std::mutex> lk(mu_);
    return conn_ ? conn_->BulkQueued() : 0;
}

void ClientEndpoint::RequestKeyframe() { wantKey_ = true; }  // handled on the network thread

int64_t ClientEndpoint::HostToLocalUs(uint64_t hostUs) {
    std::shared_ptr<Connection> c;
    {
        std::lock_guard<std::mutex> lk(mu_);
        c = conn_;
    }
    return (int64_t)hostUs - (c ? c->ClockOffsetUs() : 0);
}

ClientEndpoint::Stats ClientEndpoint::GetStats() {
    std::shared_ptr<Connection> c;
    {
        std::lock_guard<std::mutex> lk(mu_);
        c = conn_;
    }
    std::lock_guard<std::mutex> lk(statMu_);
    uint64_t now = NowUs();
    double secs = statStartUs_ ? (now - statStartUs_) / 1e6 : 0;
    if (secs >= 0.5) {
        stats_.fps = statFrames_ / secs;
        stats_.mbps = statBytes_ * 8 / 1e6 / secs;
        stats_.lossPct = statExpected_ ? 100.0 * statLost_ / statExpected_ : 0;
        statFrames_ = 0;
        statBytes_ = 0;
        statExpected_ = statLost_ = 0;
        statStartUs_ = now;
    } else if (!statStartUs_) {
        statStartUs_ = now;
    }
    if (c) {
        stats_.rttUs = c->RttUs();
        uint64_t last = c->LastRecvUs();
        stats_.silentMs = last && now > last ? (uint32_t)std::min<uint64_t>((now - last) / 1000, 3600000) : 0;
        stats_.path = c->GetPath().Str();
        if (c->GetPath().relay) stats_.path += "（中繼）";
    }
    return stats_;
}

void ClientEndpoint::SendHello() {
    uint8_t pkt[256];
    pkt[0] = proto::PKT_HELLO;
    memcpy(pkt + 1, helloBody_.data(), helloBody_.size());
    tr_.SendPath(path_, pkt, 1 + helloBody_.size());
}

void ClientEndpoint::OnHelloAck(const Path& from, const uint8_t* p, size_t n) {
    const uint8_t* body = p + 1;
    size_t bodyLen = n - 1;
    if (bodyLen != 1 + 4 + 32 + 16 + 32 + 1 + 16 + 64) return;
    Reader r(body, bodyLen);
    r.U8();
    uint32_t connId = r.U32();
    uint8_t heph[32], hnonce[16], hid[32], salt[16], sig[64];
    r.Bytes(heph, 32);
    r.Bytes(hnonce, 16);
    r.Bytes(hid, 32);
    bool paired = r.U8() != 0;
    r.Bytes(salt, 16);
    r.Bytes(sig, 64);
    uint8_t t[32];
    Transcript(helloBody_.data(), helloBody_.size(), body, bodyLen - 64, t);
    if (!VerifySig(hid, sig, t, 32)) return;  // forged or corrupted: ignore
    // A one-way PC's connection code carries its identity fingerprint: check it before telling the host anything.
    uint8_t codeFp[5];
    uint32_t codeSecret = 0;
    bool pairCode = trust::ParsePairCode(target_.password, codeFp, &codeSecret);
    if (pairCode && !trust::PairCodeMatchesHost(codeFp, hid)) {
        FWARN("connection code does not belong to this computer -- not answering");
        SetState(ClientState::Failed, FailReason::PairCodeWrong);
        return;
    }
    if (!pairCode && target_.hasPinnedKey && !Equal32(hid, target_.pinnedKey)) {
        SetState(ClientState::Failed, FailReason::HostKeyChanged);
        return;
    }
    // Unpaired and no password: still present the device key. A host bound to a Google account may know this device
    // (it is in the owner's device list) even though its pairing flag was stale; if not, the host's answer tells us why.
    uint8_t shared[32], c2h[32], h2c[32];
    eph_.Shared(heph, shared);
    SessionKeys(shared, t, c2h, h2c);
    Wipe(shared, 32);
    auto conn = std::make_shared<Connection>(&tr_, false, connId, c2h, h2c, from);
    Wipe(c2h, 32);
    Wipe(h2c, 32);
    auto video = std::make_unique<VideoAssembler>(VideoAssembler::Callbacks{
        [this](VideoAssembler::Frame&& f) {
            {
                std::lock_guard<std::mutex> lk(statMu_);
                statFrames_++;
            }
            if (cb_.onFrame) cb_.onFrame(std::move(f));
        },
        [wc = std::weak_ptr<Connection>(conn)](uint32_t firstLost) {
            uint8_t b[4];
            Put32(b, firstLost);
            if (auto c = wc.lock()) c->Send(proto::CH_LOSS, b, 4);
        },
    });
    VideoAssembler* vp = video.get();
    conn->SetCallbacks({
        [this](uint8_t s, const uint8_t* m, size_t mn) { OnMessage(s, m, mn); },
        [this, vp](uint8_t ch, const uint8_t* d, size_t dn) {
            if (ch == proto::CH_VIDEO) {
                {
                    std::lock_guard<std::mutex> lk(statMu_);
                    statBytes_ += dn;
                }
                vp->OnShard(d, dn, NowUs());
            } else if (ch == proto::CH_FAST && cb_.onFast) {
                cb_.onFast(d, dn);
            }
        },
    });

    Writer w;
    uint8_t method = paired || target_.password.empty() ? 1 : pairCode ? 3 : 2;  // (already known there: no code needed)
    authMethod_ = method;
    w.U16(proto::MSG_AUTH).U8(method);
    auto devMsg = AuthMessage("flux-auth-dev", t);
    uint8_t devSig[64];
    id_.Sign(devMsg.data(), devMsg.size(), devSig);
    w.Bytes(devSig, 64);
    if (method == 2) {
        uint8_t pwKey[32], proof[32];
        PasswordKey(target_.password, salt, pwKey);  // Argon2: deliberately slow
        PasswordProof(pwKey, t, proof);
        Wipe(pwKey, 32);
        w.Bytes(proof, 32);
    } else if (method == 3) {
        uint8_t proof[32];
        trust::PairProof(codeSecret, t, proof);
        w.Bytes(proof, 32);
    }
    w.U8(target_.rememberDevice ? 1 : 0);
    ClientCaps caps;
    {
        std::lock_guard<std::mutex> lk(mu_);
        caps = caps_;
    }
    w.U8(caps.codecs).U16(caps.maxW).U16(caps.maxH).U16(caps.fps).U32(caps.maxKbps).U8(caps.mode).U8(caps.flags).U8(caps.codecPref)
        .U32(caps.minKbps).U8(caps.deviceKind);
    // Signed control: hand the host our certificate chain (it may have no other way to learn it).
    w.U32((uint32_t)target_.trustBundle.size()).Bytes(target_.trustBundle.data(), target_.trustBundle.size());

    {
        std::lock_guard<std::mutex> lk(mu_);
        conn_ = conn;
        video_ = std::move(video);
        memcpy(target_.pinnedKey, hid, 32);  // remembered for onHostKey after auth succeeds
    }
    conn->SendMessage(proto::STREAM_CONTROL, w);
    phaseStartUs_ = NowUs();
    SetState(ClientState::Authenticating);
}

void ClientEndpoint::OnMessage(uint8_t stream, const uint8_t* m, size_t n) {
    if (stream == proto::STREAM_CONTROL && n >= 2) {
        uint16_t type = Get16(m);
        if (type == proto::MSG_AUTH_RESULT && state_ == ClientState::Authenticating) {
            Reader r(m + 2, n - 2);
            bool ok = r.U8() != 0;
            uint8_t reason = r.U8();
            paired_ = r.U8() != 0;
            if (!ok) {
                SetState(ClientState::Failed, authMethod_ == 3 && reason != proto::REJ_DEVICE_KIND ? FailReason::PairCodeWrong
                                              : reason == proto::REJ_ACCOUNT       ? FailReason::AccountRejected
                                              : reason == proto::REJ_DEVICE_KIND ? FailReason::DeviceKindOff
                                              : target_.password.empty()         ? FailReason::PasswordRequired
                                                                                 : FailReason::WrongPassword);
                std::lock_guard<std::mutex> lk(mu_);
                conn_.reset();
                return;
            }
            FLOG("connected via %s%s", path_.Str().c_str(), paired_ ? " (device paired)" : "");
            if (cb_.onHostKey) cb_.onHostKey(target_.pinnedKey);
            SetState(ClientState::Connected);
            return;
        }
        if (type == proto::MSG_BYE) {
            SetState(ClientState::Failed, FailReason::HostClosed);
            std::lock_guard<std::mutex> lk(mu_);
            conn_.reset();
            return;
        }
    }
    if (state_ == ClientState::Connected && cb_.onMessage) cb_.onMessage(stream, m, n);
}

void ClientEndpoint::OnPeer(const Path& from, const uint8_t* p, size_t n) {
    switch (p[0]) {
    case proto::PKT_PUNCH: {
        if (n < 6 || from.relay || session_ == 0 || Get32(p + 1) != session_) return;
        if (p[5] == 0) {
            uint8_t pong[6];
            memcpy(pong, p, 5);
            pong[5] = 1;
            tr_.SendRaw(from.addr, pong, 6);
        }
        if (target_.forceRelay) return;
        if (state_ == ClientState::Punching) {
            path_ = from;
            FLOG("hole punched: direct path to host %s", from.Str().c_str());
            phaseStartUs_ = NowUs();
            SetState(ClientState::Handshaking);
            SendHello();
        } else if (state_ == ClientState::Connected) {
            std::shared_ptr<Connection> c;  // Disconnect() may drop it from another thread at any time
            {
                std::lock_guard<std::mutex> lk(mu_);
                c = conn_;
            }
            if (c && c->GetPath().relay) {
                // Late punch success: leave the relay. The host follows when it sees our direct packets.
                FLOG("upgrading from relay to direct path %s", from.Str().c_str());
                c->SetPath(from);
                uint8_t t[8];
                Put64(t, NowUs());
                c->Send(proto::CH_PING, t, 8);
            }
        }
        break;
    }
    case proto::PKT_DISCOVER_REPLY: {
        Reader r(p + 1, n - 1);
        uint8_t magic[4];
        r.Bytes(magic, 4);
        DiscoveredHost h;
        uint16_t port = r.U16();
        h.hostId = r.Str8();
        h.name = r.Str8();
        r.Bytes(h.identity, 32);
        if (!r.ok() || memcmp(magic, proto::kMagic, 4) || from.relay) return;
        if (r.left()) h.version = r.Str8();  // optional (0.6.6+)
        if (r.left()) h.kind = r.U8();       // optional (0.9.31+)
        h.addr = Addr{from.addr.ip, port};
        if (localSearch_ && (state_ == ClientState::Contacting || state_ == ClientState::Punching) &&
            !target_.hostId.empty() && h.hostId == target_.hostId &&
            (!target_.hasPinnedKey || !memcmp(h.identity, target_.pinnedKey, 32))) {
            // Found it on a nearby network: go straight there (the handshake still proves who it is).
            localSearch_ = false;
            path_ = Path::Direct(h.addr);
            FLOG("host %s found nearby at %s", h.hostId.c_str(), h.addr.Str().c_str());
            phaseStartUs_ = NowUs();
            lastSendUs_ = 0;
            SetState(ClientState::Handshaking);
        }
        if (cb_.onDiscovered) cb_.onDiscovered(h);
        break;
    }
    case proto::PKT_HELLO_ACK:
        if (state_ == ClientState::Handshaking && from == path_) OnHelloAck(from, p, n);
        break;
    case proto::PKT_REJECT:
        if (n >= 2 && from == path_ && (state_ == ClientState::Handshaking || state_ == ClientState::Authenticating))
            SetState(ClientState::Failed, p[1] == proto::REJ_RATE ? FailReason::RateLimited : FailReason::Rejected);
        break;
    case proto::PKT_SEALED: {
        std::shared_ptr<Connection> c;
        {
            std::lock_guard<std::mutex> lk(mu_);
            c = conn_;
        }
        if (c) c->OnSealed(p, n, from, NowUs());
        break;
    }
    }
}

void ClientEndpoint::OnSignal(const KV& kv) {
    std::string op = KVGet(kv, "op");
    if (op == "peer" && state_ == ClientState::Contacting) {
        session_ = (uint32_t)strtoul(KVGet(kv, "session").c_str(), nullptr, 10);
        candidates_.clear();
        Addr a;
        if (ResolveAddr(KVGet(kv, "public"), 0, &a)) candidates_.push_back(a);
        std::string local = KVGet(kv, "local");
        size_t i = 0;
        while (i < local.size()) {
            size_t c = local.find(',', i);
            if (c == std::string::npos) c = local.size();
            if (ResolveAddr(local.substr(i, c - i), 0, &a)) candidates_.push_back(a);
            i = c + 1;
        }
        FLOG("host found via server, punching %zu candidate address(es)", candidates_.size());
        phaseStartUs_ = NowUs();
        punchUntilUs_ = phaseStartUs_ + 15000000;
        relayRequested_ = false;
        SetState(ClientState::Punching);
    } else if (op == "relay_ok" && state_ == ClientState::Punching) {
        path_ = Path::Relay(session_);
        FLOG("using the server relay");
        phaseStartUs_ = NowUs();
        SetState(ClientState::Handshaking);
        SendHello();
    } else if (op == "error") {
        std::string msg = KVGet(kv, "msg");
        if (state_ == ClientState::Contacting || state_ == ClientState::Punching)
            SetState(ClientState::Failed, msg == "not_found" ? FailReason::HostNotFound : FailReason::Rejected);
    }
}

void ClientEndpoint::Run() {
    RealtimeThread();
    Transport::Handlers h;
    h.onPeer = [this](const Path& f, const uint8_t* p, size_t n) { OnPeer(f, p, n); };
    h.onSignal = [this](const KV& kv) { OnSignal(kv); };
    uint64_t lastTick = 0;
    while (running_) {
        tr_.Poll(1, h);
        uint64_t now = NowUs();
        if (now - lastTick < 1000) continue;
        lastTick = now;

        bool start = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (connectRequested_) {
                connectRequested_ = false;
                target_ = nextTarget_;
                start = true;
            }
        }
        if (start) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                conn_.reset();
                video_.reset();
            }
            session_ = 0;
            eph_.Generate();
            RandomBytes(nonce_, 16);
            Writer hb;
            hb.U8(proto::kVersion).Bytes(eph_.pk, 32).Bytes(nonce_, 16).Bytes(id_.pk, 32).Str8(name_);
            helloBody_ = hb.buf;
            phaseStartUs_ = now;
            lastSendUs_ = 0;
            if (!target_.direct.empty()) {
                Addr a;
                if (!ResolveAddr(target_.direct, proto::kHostPort, &a)) {
                    SetState(ClientState::Failed, FailReason::BadAddress);
                    continue;
                }
                path_ = Path::Direct(a);
                FLOG("connecting directly to %s", a.Str().c_str());
                SetState(ClientState::Handshaking);
            } else {
                // Ask every nearby network first (LAN, virtual-machine switches, Tailscale peers); a server, when one
                // is set, is asked at the same time and whichever answers first wins.
                localSearch_ = true;
                lastSearchUs_ = 0;
                if (tr_.HasServer()) FLOG("looking for host %s nearby and via the server", target_.hostId.c_str());
                else FLOG("looking for host %s on the nearby networks (no server set)", target_.hostId.c_str());
                SetState(ClientState::Contacting);
            }
        }

        uint64_t age = now - phaseStartUs_;
        switch (state_.load()) {
        case ClientState::Contacting:
            if (localSearch_ && now - lastSearchUs_ > 500000) {
                SearchNearby();
                lastSearchUs_ = now;
            }
            if (!tr_.HasServer()) {
                if (age > 2500000) {
                    localSearch_ = false;
                    SetState(ClientState::Failed, FailReason::NotFoundNearby);
                }
                break;
            }
            if (now - lastSendUs_ > 1000000) {
                std::string local;
                for (auto& a : LocalAddrs(tr_.Port())) local += (local.empty() ? "" : ",") + a.Str();
                tr_.SendSignal("op=connect id=" + target_.hostId + " local=" + local);
                lastSendUs_ = now;
            }
            if (age > 12000000) SetState(ClientState::Failed, FailReason::ServerUnreachable);
            break;
        case ClientState::Punching:
            if (age > (target_.forceRelay ? 0 : 2500000) && (!relayRequested_ || now - lastSendUs_ > 2000000)) {
                if (!relayRequested_) FLOG("hole punching has not got through yet, asking for the relay");
                relayRequested_ = true;
                tr_.SendSignal("op=relay session=" + std::to_string(session_));
                lastSendUs_ = now;
            }
            if (age > 15000000) SetState(ClientState::Failed, FailReason::HostUnreachable);
            break;
        case ClientState::Handshaking:
            if (now - lastSendUs_ > 300000) {
                SendHello();
                lastSendUs_ = now;
            }
            if (age > 10000000) SetState(ClientState::Failed, FailReason::HostUnreachable);
            break;
        case ClientState::Authenticating:
            {
                std::shared_ptr<Connection> c;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    c = conn_;
                }
                if (c) c->Tick(now);
            }
            if (age > 20000000) SetState(ClientState::Failed, FailReason::Timeout);
            break;
        case ClientState::Connected: {
            std::shared_ptr<Connection> c;
            {
                std::lock_guard<std::mutex> lk(mu_);
                c = conn_;
            }
            if (!c) break;
            c->Tick(now);
            if (video_ && wantKey_.exchange(false)) video_->RequestKeyframe();
            if (video_) video_->Tick(now, c->RttUs());
            if (now - lastFeedbackUs_ >= 100000 && video_) {
                proto::Feedback fb = video_->TakeFeedback(now);
                {
                    std::lock_guard<std::mutex> lk(statMu_);
                    statExpected_ += fb.shardsExpected;
                    statLost_ += fb.shardsLost;
                }
                Writer w;
                w.U32(fb.lastFrame).U32(fb.shardsExpected).U32(fb.shardsLost).U16(fb.framesDropped).U32(fb.bytesRecv)
                    .U32((uint32_t)fb.queueDelayUs).U16((uint16_t)std::min<uint32_t>(65535, decodeUs_)).U16(fb.intervalMs);
                c->Send(proto::CH_FEEDBACK, w.data(), w.size());
                lastFeedbackUs_ = now;
            }
            // Keep punching for a while when relayed: a late success upgrades the session to direct.
            if (c->GetPath().relay && session_ && !target_.forceRelay && now < punchUntilUs_ && now - lastPunchUs_ > 200000) {
                uint8_t ping[6] = {proto::PKT_PUNCH};
                Put32(ping + 1, session_);
                for (auto& a : candidates_) tr_.SendRaw(a, ping, 6);
                lastPunchUs_ = now;
            }
            if (now - c->LastRecvUs() > 10000000) {
                SetState(ClientState::Failed, FailReason::Timeout);
                std::lock_guard<std::mutex> lk(mu_);
                conn_.reset();
            }
            break;
        }
        default:
            break;
        }
        if (state_ == ClientState::Punching && !target_.forceRelay && now - lastPunchUs_ > 50000) {
            uint8_t ping[6] = {proto::PKT_PUNCH};
            Put32(ping + 1, session_);
            for (auto& a : candidates_) tr_.SendRaw(a, ping, 6);
            lastPunchUs_ = now;
        }
    }
}

}  // namespace flux
