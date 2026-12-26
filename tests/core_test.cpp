// Core tests: FEC, sealing, video FEC/loss handling, and a full host<->client session through a
// lossy UDP proxy (pairing, video, clipboard text, file push, random-access remote reads).
#include "../core/client.h"
#include "../core/fec.h"
#include "../core/handshake.h"
#include "../core/host.h"
#include "../core/transfer.h"
#include "../core/trust.h"
#include <atomic>
#include <cstdio>
#include <random>
#include <set>

using namespace flux;

static int g_failures = 0;
#define CHECK(cond, ...)                                  \
    do {                                                  \
        if (!(cond)) {                                    \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__); \
            printf(__VA_ARGS__);                          \
            printf("\n");                                 \
            g_failures++;                                 \
        }                                                 \
    } while (0)

static std::mt19937 rng(12345);

static void TestFec() {
    printf("[fec]\n");
    for (int trial = 0; trial < 300; trial++) {
        int k = 1 + rng() % 180, m = 1 + rng() % std::min(60, 255 - k);
        size_t sz = 1 + rng() % 1137;
        std::vector<std::vector<uint8_t>> shards(k + m, std::vector<uint8_t>(sz));
        for (int i = 0; i < k; i++)
            for (auto& b : shards[i]) b = (uint8_t)rng();
        auto orig = shards;
        std::vector<const uint8_t*> d(k);
        std::vector<uint8_t*> p(m), all(k + m);
        for (int i = 0; i < k; i++) d[i] = shards[i].data();
        for (int j = 0; j < m; j++) p[j] = shards[k + j].data();
        ReedSolomon::Encode(k, m, sz, d.data(), p.data());
        std::unique_ptr<bool[]> present(new bool[k + m]);
        for (int i = 0; i < k + m; i++) present[i] = true;
        int lose = rng() % (m + 1);
        for (int x = 0; x < lose; x++) {
            int i = rng() % (k + m);
            present[i] = false;
            std::fill(shards[i].begin(), shards[i].end(), 0xAA);
        }
        for (int i = 0; i < k + m; i++) all[i] = shards[i].data();
        bool ok = ReedSolomon::Reconstruct(k, m, sz, all.data(), present.get());
        CHECK(ok, "reconstruct k=%d m=%d", k, m);
        for (int i = 0; i < k && ok; i++) CHECK(shards[i] == orig[i], "shard %d differs (k=%d m=%d)", i, k, m);
    }
}

// Signed control: a device listed nowhere but holding a forged / self-issued certificate must not count.
static void TestTrust() {
    using namespace flux::trust;
    Identity root = Identity::Generate(), ctl = Identity::Generate(), ows = Identity::Generate(), newPc = Identity::Generate();
    auto make = [](const Identity& issuer, const uint8_t* subject, uint8_t role, const char* name) {
        Cert c;
        memcpy(c.subject, subject, 32);
        c.role = role;
        memcpy(c.issuer, issuer.pk, 32);
        c.issued = 1000;
        c.name = name;
        auto m = c.Signed();
        issuer.Sign(m.data(), m.size(), c.sig);
        return c;
    };
    Store st;
    st.SetRoot(root.pk);
    st.Add(make(root, ctl.pk, ROLE_CONTROLLER, "main"));
    st.Add(make(root, ows.pk, ROLE_OWS_HOST, "oneway"));
    CHECK(st.Valid(ctl.pk, ROLE_CONTROLLER), "root-issued controller");
    CHECK(st.Valid(ows.pk, ROLE_OWS_HOST), "one-way host");
    CHECK(!st.Valid(ows.pk, ROLE_CONTROLLER), "one-way host counted as controller");
    // The one-way PC certifies itself, and a key of its own, as controllers: both worthless.
    Identity fake = Identity::Generate();
    st.Add(make(ows, ows.pk, ROLE_CONTROLLER, "self"));
    st.Add(make(ows, fake.pk, ROLE_CONTROLLER, "minion"));
    st.Add(make(fake, ows.pk, ROLE_CONTROLLER, "loop"));
    CHECK(!st.Valid(ows.pk, ROLE_CONTROLLER) && !st.Valid(fake.pk, ROLE_CONTROLLER), "self-issued controller accepted");
    // A forged signature never enters the store.
    Cert bad = make(root, fake.pk, ROLE_CONTROLLER, "forged");
    bad.sig[5] ^= 1;
    CHECK(!st.Add(bad) && !st.Valid(fake.pk, ROLE_CONTROLLER), "forged root signature accepted");
    // A real controller approves a new PC (chain), round trip through the text cache.
    st.Add(make(ctl, newPc.pk, ROLE_CONTROLLER, "new"));
    Store st2;
    st2.SetRoot(root.pk);
    st2.Load(st.Save());
    CHECK(st2.Valid(newPc.pk, ROLE_CONTROLLER), "approved by a controller (after reload)");
    CHECK(!st2.Valid(fake.pk, ROLE_CONTROLLER), "reload let the minion in");
    // Another root (what a one-way PC could announce in Drive) validates nothing here.
    Store other;
    Identity evil = Identity::Generate();
    other.SetRoot(evil.pk);
    other.Load(st.Save());
    CHECK(!other.Valid(ctl.pk, ROLE_CONTROLLER), "wrong root accepted");
    // Revocation by a controller removes the new PC; one issued by the one-way PC does nothing.
    Revoke rvOws;
    memcpy(rvOws.subject, ctl.pk, 32);
    rvOws.role = ROLE_CONTROLLER;
    memcpy(rvOws.issuer, ows.pk, 32);
    auto m1 = rvOws.Signed();
    ows.Sign(m1.data(), m1.size(), rvOws.sig);
    st2.AddRevoke(rvOws);
    CHECK(st2.Valid(ctl.pk, ROLE_CONTROLLER), "one-way PC revoked a controller");
    Revoke rv;
    memcpy(rv.subject, newPc.pk, 32);
    rv.role = ROLE_CONTROLLER;
    memcpy(rv.issuer, ctl.pk, 32);
    auto m2 = rv.Signed();
    ctl.Sign(m2.data(), m2.size(), rv.sig);
    CHECK(st2.AddRevoke(rv) && !st2.Valid(newPc.pk, ROLE_CONTROLLER), "revocation ignored");
    // Encode / decode and the approval code.
    Cert back;
    Cert orig = make(root, ctl.pk, ROLE_FULL_HOST, "中文名稱");
    CHECK(Cert::Decode(orig.Encode(), &back) && back.name == orig.name && !memcmp(back.sig, orig.sig, 64), "cert round trip");
    uint8_t z[32]{};
    std::string c1 = ApprovalCode(1, ctl.pk, z, root.pk), c2 = ApprovalCode(1, ctl.pk, z, evil.pk);
    CHECK(c1.size() == 17 && c1 != c2, "approval code binds the root (%s / %s)", c1.c_str(), c2.c_str());
    printf("trust ok\n");
}

static void TestSeal() {
    printf("[seal]\n");
    uint8_t k1[32], k2[32];
    RandomBytes(k1, 32);
    RandomBytes(k2, 32);
    SealBox host, client;
    host.Init(k2, k1, 77, true);
    client.Init(k1, k2, 77, false);
    uint8_t pkt[1500], out[1500], ch;
    const char* msg = "hello flux";
    size_t n = client.Seal(5, msg, strlen(msg), pkt);
    int len = host.Open(pkt, n, &ch, out);
    CHECK(len == (int)strlen(msg) && ch == 5 && !memcmp(out, msg, len), "roundtrip");
    CHECK(host.Open(pkt, n, &ch, out) < 0, "replay accepted");
    n = client.Seal(5, msg, strlen(msg), pkt);
    pkt[20] ^= 1;
    CHECK(host.Open(pkt, n, &ch, out) < 0, "tampered packet accepted");
    // Out of order within the window is fine, far behind is not.
    std::vector<std::vector<uint8_t>> pk;
    for (int i = 0; i < 200; i++) {
        pk.emplace_back(1500);
        pk.back().resize(client.Seal(1, msg, 3, pk.back().data()));
    }
    CHECK(host.Open(pk[199].data(), pk[199].size(), &ch, out) >= 0, "newest");
    CHECK(host.Open(pk[150].data(), pk[150].size(), &ch, out) >= 0, "49 behind");
    CHECK(host.Open(pk[10].data(), pk[10].size(), &ch, out) < 0, "189 behind accepted");
}

static void TestVideoLoss() {
    printf("[video fec + recovery]\n");
    int delivered = 0, losses = 0;
    uint32_t pendingRecovery = 0;  // what a host does: next frame avoids references to the lost one
    std::set<uint32_t> got;
    VideoAssembler va({[&](VideoAssembler::Frame&& f) {
                           delivered++;
                           got.insert(f.id);
                           CHECK(f.data.size() == 5000 + (f.id % 7) * 30000, "frame %u size %zu", f.id, f.data.size());
                           CHECK(f.data[f.data.size() / 2] == (uint8_t)f.id, "frame %u content", f.id);
                       },
                       [&](uint32_t first) { losses++; pendingRecovery = first; }});
    uint64_t t = 1000000;
    // 5% random loss with 15% parity: nearly everything is repaired; the rest recovers in a frame or two.
    for (uint32_t id = 1; id <= 300; id++) {
        std::vector<uint8_t> data(5000 + (id % 7) * 30000, (uint8_t)id);
        uint8_t flags = id == 1 ? proto::VF_KEY : 0;
        uint32_t recoverFrom = 0;
        if (pendingRecovery && pendingRecovery != 0xffffffffu) {
            flags |= proto::VF_RECOVERY;
            recoverFrom = pendingRecovery;
            pendingRecovery = 0;
        }
        EncodedFrame f{data.data(), data.size(), id, flags, recoverFrom, t};
        auto shards = PacketizeFrame(f, 0.15);
        for (auto& s : shards)
            if (rng() % 100 >= 5) va.OnShard(s.data(), s.size(), t);
        t += 16000;
        va.Tick(t, 20000);
    }
    CHECK(delivered >= 290, "delivered %d/300 with 5%% loss", delivered);
    printf("  5%% loss, 15%% FEC: %d/300 frames intact, %d loss reports\n", delivered, losses);

    // A frame that loses everything: client must stop decoding until a recovery/key frame.
    delivered = 0;
    losses = 0;
    uint32_t lostReported = 0;
    VideoAssembler vb({[&](VideoAssembler::Frame&& f) { delivered++; got.insert(f.id); },
                       [&](uint32_t first) { losses++; lostReported = first; }});
    for (uint32_t id = 1; id <= 20; id++) {
        std::vector<uint8_t> data(20000, (uint8_t)id);
        uint8_t flags = id == 1 ? proto::VF_KEY : (id == 15 ? proto::VF_RECOVERY : 0);
        EncodedFrame f{data.data(), data.size(), id, flags, id == 15 ? 10u : 0u, t};
        auto shards = PacketizeFrame(f, 0.1);
        if (id != 10)
            for (auto& s : shards) vb.OnShard(s.data(), s.size(), t);
        t += 16000;
        vb.Tick(t, 20000);
    }
    CHECK(lostReported == 10, "first lost frame reported as %u", lostReported);
    CHECK(delivered == 9 + 6, "delivered %d (expected 1-9 and 15-20)", delivered);
}

// UDP proxy between client and host that drops and delays packets.
struct LossyProxy {
    UdpSocket sock;
    Addr host, client;
    std::atomic<bool> run{true};
    std::atomic<int> dropPct{3};
    std::thread th;
    std::mt19937 r{999};
    void Start(uint16_t hostPort) {
        sock.Open(0);
        host = Addr{htonl(0x7f000001), hostPort};
        th = std::thread([this] {
            uint8_t buf[2048];
            std::vector<std::pair<Addr, std::vector<uint8_t>>> held;
            while (run) {
                Addr from;
                int n = sock.RecvFrom(buf, sizeof buf, &from, 1);
                if (n > 0) {
                    bool fromHost = from == host;
                    if (!fromHost) client = from;
                    Addr to = fromHost ? client : host;
                    if ((int)(r() % 100) < dropPct) continue;
                    if (r() % 100 < 3) {  // reorder: hold back a little
                        held.emplace_back(to, std::vector<uint8_t>(buf, buf + n));
                        continue;
                    }
                    sock.SendTo(to, buf, n);
                }
                if (!held.empty() && r() % 4 == 0) {
                    sock.SendTo(held.front().first, held.front().second.data(), held.front().second.size());
                    held.erase(held.begin());
                }
            }
        });
    }
    void Stop() {
        run = false;
        th.join();
    }
};

static bool WaitFor(const std::function<bool()>& f, int ms) {
    for (int i = 0; i < ms / 10; i++) {
        if (f()) return true;
        SleepUs(10000);
    }
    return f();
}

static void TestSession() {
    printf("[session through a lossy link]\n");
    HostConfig hc;
    hc.hostId = "123456789";
    hc.name = "test-host";
    hc.identity = Identity::Generate();
    hc.password = "correct horse";
    RandomBytes(hc.pwSalt, 16);
    hc.port = 47990;
    std::mutex tmu;
    std::vector<std::array<uint8_t, 32>> trusted;
    std::atomic<uint32_t> joinedConn{0};
    std::atomic<int> hostTextCount{0};
    std::string hostText;
    std::unique_ptr<Transfer> hostXfer;
    std::vector<uint8_t> pushed;
    std::atomic<bool> pushDone{false};
    HostEndpoint host;
    HostEndpoint::Callbacks hcb;
    hcb.isTrusted = [&](const uint8_t pk[32]) {
        std::lock_guard<std::mutex> lk(tmu);
        for (auto& t : trusted)
            if (!memcmp(t.data(), pk, 32)) return true;
        return false;
    };
    hcb.addTrusted = [&](const uint8_t pk[32], const std::string&) {
        std::lock_guard<std::mutex> lk(tmu);
        std::array<uint8_t, 32> a;
        memcpy(a.data(), pk, 32);
        trusted.push_back(a);
    };
    hcb.onClientJoined = [&](const HostEndpoint::ClientInfo& ci) {
        joinedConn = ci.connId;
        uint32_t id = ci.connId;
        hostXfer = std::make_unique<Transfer>(
            [&host, id](const Writer& w) { host.SendMessage(id, proto::STREAM_BULK, w); },
            [&host, id] { auto c = host.Get(id); return c ? c->BulkQueued() : (size_t)0; },
            Transfer::Callbacks{
                [&](const std::string& t) { hostText = t; hostTextCount++; },
                [&](uint32_t clip, const std::vector<RemoteFile>& files, bool push) {
                    // Host receives a push: download it on a thread like the real app.
                    std::thread([&, clip, files, push] {
                        if (!push || files.empty()) return;
                        std::vector<uint8_t> data;
                        bool ok = hostXfer->Download(clip, 0, files[0].size, [&](const uint8_t* p, size_t n) {
                            data.insert(data.end(), p, p + n);
                            return true;
                        });
                        if (ok) {
                            pushed = std::move(data);
                            hostXfer->NotifyPushDone(clip);
                        }
                        pushDone = true;
                    }).detach();
                },
                {}});
    };
    hcb.onMessage = [&](uint32_t, uint8_t stream, const uint8_t* m, size_t n) {
        if (stream == proto::STREAM_BULK && hostXfer) hostXfer->OnMessage(m, n);
    };
    std::atomic<int> lossReports{0};
    std::atomic<uint32_t> recoverFrom{0};  // like the real host: next frame avoids the lost reference
    hcb.onLoss = [&](uint32_t, uint32_t first) {
        lossReports++;
        if (first != 0xffffffffu) recoverFrom = first;
    };
    CHECK(host.Start(hc, hcb), "host start");

    LossyProxy proxy;
    proxy.Start(hc.port);
    proxy.dropPct = 3;
    std::string proxyAddr = "127.0.0.1:" + std::to_string(proxy.sock.Port());

    Identity cid = Identity::Generate();
    std::atomic<int> state{0}, reason{0};
    std::atomic<int> frames{0};
    std::atomic<uint32_t> lastFrameId{0};
    uint8_t pinned[32]{};
    ClientEndpoint client;
    ClientEndpoint::Callbacks ccb;
    ccb.onState = [&](ClientState s, FailReason r) { state = (int)s; reason = (int)r; };
    ccb.onHostKey = [&](const uint8_t k[32]) { memcpy(pinned, k, 32); };
    ccb.onFrame = [&](VideoAssembler::Frame&& f) {
        frames++;
        lastFrameId = f.id;
        CHECK(f.data.size() == 30000 && f.data[29999] == (uint8_t)f.id, "frame content");
    };
    std::unique_ptr<Transfer> clientXfer;
    ccb.onMessage = [&](uint8_t stream, const uint8_t* m, size_t n) {
        if (stream == proto::STREAM_BULK && clientXfer) clientXfer->OnMessage(m, n);
    };
    ClientCaps caps;
    caps.codecs = proto::CODEC_H264 | proto::CODEC_HEVC;
    CHECK(client.Start(cid, "test-client", "", caps, ccb), "client start");
    clientXfer = std::make_unique<Transfer>([&](const Writer& w) { client.SendMessage(proto::STREAM_BULK, w); },
                                            [&] { return client.BulkQueued(); }, Transfer::Callbacks{});

    // 1) No password on an unpaired device -> PasswordRequired.
    ConnectTarget t;
    t.direct = proxyAddr;
    client.Connect(t);
    WaitFor([&] { return state == (int)ClientState::Failed; }, 8000);
    CHECK(reason == (int)FailReason::PasswordRequired, "expected PasswordRequired, got %d", (int)reason);

    // 2) Wrong password.
    t.password = "wrong";
    client.Connect(t);
    WaitFor([&] { return state == (int)ClientState::Failed && reason == (int)FailReason::WrongPassword; }, 8000);
    CHECK(reason == (int)FailReason::WrongPassword, "expected WrongPassword, got %d", (int)reason);

    // 3) Right password, remember device.
    t.password = "correct horse";
    uint64_t t0 = NowUs();
    client.Connect(t);
    WaitFor([&] { return state == (int)ClientState::Connected; }, 10000);
    CHECK(state == (int)ClientState::Connected, "connect with password (state %d reason %d)", (int)state, (int)reason);
    printf("  paired + connected in %.0f ms\n", (NowUs() - t0) / 1000.0);
    CHECK(!memcmp(pinned, hc.identity.pk, 32), "host key reported for pinning");

    // Video: 120 frames, first one key.
    for (uint32_t id = 1; id <= 120; id++) {
        std::vector<uint8_t> data(30000, (uint8_t)id);
        uint8_t flags = id == 1 ? proto::VF_KEY : 0;
        uint32_t rf = recoverFrom.exchange(0);
        if (rf) flags |= proto::VF_RECOVERY;
        host.SendVideo(EncodedFrame{data.data(), data.size(), id, flags, rf, NowUs()});
        SleepUs(8000);
    }
    WaitFor([&] { return lastFrameId == 120; }, 3000);
    printf("  video: %d/120 frames through 3%% loss, %d loss reports, rtt %.1f ms\n", (int)frames, (int)lossReports,
           client.GetStats().rttUs / 1000.0);
    CHECK(frames >= 110, "too many frames lost: %d", (int)frames);

    // Clipboard text, client -> host.
    clientXfer->OfferText("剪貼簿測試 clipboard ✓");
    WaitFor([&] { return hostTextCount > 0; }, 3000);
    CHECK(hostText == "剪貼簿測試 clipboard ✓", "clipboard text: '%s'", hostText.c_str());

    // File push, client -> host, 24 MB through the lossy link.
    std::vector<uint8_t> file(24 << 20);
    for (auto& b : file) b = (uint8_t)rng();
    OutFile of;
    of.relPath = "資料夾/big.bin";
    of.size = file.size();
    of.read = [&](uint64_t off, uint8_t* buf, size_t n) -> int64_t {
        size_t take = (size_t)std::min<uint64_t>(n, file.size() - off);
        memcpy(buf, file.data() + off, take);
        return (int64_t)take;
    };
    t0 = NowUs();
    uint32_t clip = clientXfer->OfferFiles({of}, true);
    WaitFor([&] { return pushDone.load(); }, 60000);
    double secs = (NowUs() - t0) / 1e6;
    CHECK(pushed == file, "pushed file differs (%zu bytes received)", pushed.size());
    printf("  file push: 24 MB in %.2f s (%.0f Mbps) through 3%% loss\n", secs, 24 * 8.388608 / secs);

    // Random-access reads of the same offer (what a paste into Explorer does), host -> client direction reversed:
    // here the host reads the client's offer at random offsets.
    proxy.dropPct = 1;
    clip = clientXfer->OfferFiles({of}, false);  // clipboard-style (lazy) offer, never "done"
    SleepUs(100000);
    auto reader = hostXfer->Open(clip, 0, file.size());
    bool allOk = true;
    for (int i = 0; i < 20; i++) {
        uint64_t off = rng() % (file.size() - 5000);
        uint8_t buf[5000];
        size_t done = 0;
        int64_t got = 0;
        uint64_t t1 = NowUs();
        while (done < sizeof buf) {
            got = reader->Read(off + done, buf + done, sizeof buf - done, 10000);
            if (got <= 0) break;
            done += got;
        }
        bool same = done == sizeof buf && !memcmp(buf, file.data() + off, sizeof buf);
        if (!same) {
            size_t firstBad = 0;
            while (firstBad < done && buf[firstBad] == file[off + firstBad]) firstBad++;
            printf("  read %d at %llu: done=%zu last=%lld firstBad=%zu (%.0f ms)\n", i, (unsigned long long)off, done,
                   (long long)got, firstBad, (NowUs() - t1) / 1000.0);
            allOk = false;
        }
    }
    CHECK(allOk, "random-access remote reads");
    reader.reset();

    // 4) Reconnect without a password: the device is paired now.
    client.Disconnect();
    SleepUs(200000);
    t.password.clear();
    t.hasPinnedKey = true;
    memcpy(t.pinnedKey, pinned, 32);
    client.Connect(t);
    WaitFor([&] { return state == (int)ClientState::Connected; }, 8000);
    CHECK(state == (int)ClientState::Connected, "reconnect as paired device (state %d reason %d)", (int)state, (int)reason);
    CHECK(client.Paired(), "client should report paired");

    // 5) A different host identity at the same address is refused (pinning).
    client.Disconnect();
    SleepUs(100000);
    t.pinnedKey[0] ^= 1;
    client.Connect(t);
    WaitFor([&] { return state == (int)ClientState::Failed; }, 8000);
    CHECK(reason == (int)FailReason::HostKeyChanged, "pinned key mismatch must fail (reason %d)", (int)reason);

    clientXfer.reset();
    client.Stop();
    hostXfer.reset();
    host.Stop();
    proxy.Stop();

    // 6) LAN trust: a brand-new device on the local subnet gets in without a password.
    printf("[lan trust]\n");
    HostEndpoint lanHost;
    hc.lanTrust = true;
    hc.port = 47991;
    HostEndpoint::Callbacks lcb;
    lcb.isTrusted = [](const uint8_t*) { return false; };
    std::atomic<bool> joined{false};
    lcb.onClientJoined = [&](const HostEndpoint::ClientInfo&) { joined = true; };
    CHECK(lanHost.Start(hc, lcb), "lan host start");
    ClientEndpoint fresh;
    std::atomic<int> fstate{0}, freason{0};
    ClientEndpoint::Callbacks fcb;
    fcb.onState = [&](ClientState s, FailReason r) { fstate = (int)s; freason = (int)r; };
    CHECK(fresh.Start(Identity::Generate(), "new-device", "", caps, fcb), "fresh client start");
    ConnectTarget lt;
    lt.direct = "127.0.0.1:47991";
    fresh.Connect(lt);
    WaitFor([&] { return fstate == (int)ClientState::Connected || fstate == (int)ClientState::Failed; }, 8000);
    CHECK(fstate == (int)ClientState::Connected && joined, "LAN-trusted connect without password (state %d reason %d)",
          (int)fstate, (int)freason);
    fresh.Stop();
    lanHost.Stop();
}

// A one-way PC (no Google account): paired once with its connection code by a certified controller of the account;
// afterwards any certified controller gets in with its certificate bundle, nobody else does.
static void TestOwsPairing() {
    printf("[one-way pairing]\n");
    using namespace flux::trust;
    auto make = [](const Identity& issuer, const uint8_t* subject, uint8_t role) {
        Cert c;
        memcpy(c.subject, subject, 32);
        c.role = role;
        memcpy(c.issuer, issuer.pk, 32);
        c.issued = 1000;
        c.name = "d";
        auto m = c.Signed();
        issuer.Sign(m.data(), m.size(), c.sig);
        return c;
    };
    Identity root = Identity::Generate(), ctl = Identity::Generate(), ctl2 = Identity::Generate();
    Store account;  // what the controllers know (from the account's Drive)
    account.SetRoot(root.pk);
    account.Add(make(root, ctl.pk, ROLE_CONTROLLER));
    account.Add(make(ctl, ctl2.pk, ROLE_CONTROLLER));  // approved later by the first one
    Identity evilRoot = Identity::Generate(), evil = Identity::Generate();
    Store evilAcc;  // a stranger's own "account"
    evilAcc.SetRoot(evilRoot.pk);
    evilAcc.Add(make(evilRoot, evil.pk, ROLE_CONTROLLER));

    std::mutex mu;
    Store ows;  // the one-way PC's local store (no root until paired)
    HostConfig hc;
    hc.hostId = "777777777";
    hc.name = "ows";
    hc.identity = Identity::Generate();
    RandomBytes(hc.pwSalt, 16);
    hc.port = 47993;
    HostEndpoint host;
    HostEndpoint::Callbacks hcb;
    hcb.onTrustBundle = [&](const uint8_t pk[32], const std::string& b, bool pairing) {
        Store theirs;
        if (!ReadBundle(b, &theirs) || !theirs.Valid(pk, ROLE_CONTROLLER)) return false;
        std::lock_guard<std::mutex> lk(mu);
        if (!ows.HasRoot()) {
            if (!pairing) return false;
            ows.SetRoot(theirs.Root());
        } else if (memcmp(ows.Root(), theirs.Root(), 32)) return false;
        for (auto& c : theirs.All()) ows.Add(c);
        for (auto& r : theirs.Revokes()) ows.AddRevoke(r);
        return ows.Valid(pk, ROLE_CONTROLLER);
    };
    hcb.isTrusted = [&](const uint8_t pk[32]) {
        std::lock_guard<std::mutex> lk(mu);
        return ows.Valid(pk, ROLE_CONTROLLER);
    };
    CHECK(host.Start(hc, hcb), "ows host start");
    host.SetAccessPolicy(false, false);
    host.SetPairSecret(0x5A5A5);
    std::string code = MakePairCode(hc.identity.pk, 0x5A5A5);
    ClientCaps caps;
    auto attempt = [&](const Identity& id, const Store& st, const std::string& pw, int* why) {
        ClientEndpoint c;
        std::atomic<int> s{0}, r{0};
        ClientEndpoint::Callbacks cb;
        cb.onState = [&](ClientState x, FailReason y) { s = (int)x; r = (int)y; };
        c.Start(id, "c", "", caps, cb);
        ConnectTarget t;
        t.direct = "127.0.0.1:47993";
        t.password = pw;
        t.trustBundle = MakeBundle(st, id.pk);
        c.Connect(t);
        WaitFor([&] { return s == (int)ClientState::Connected || s == (int)ClientState::Failed; }, 8000);
        *why = r;
        bool ok = s == (int)ClientState::Connected;
        c.Stop();
        return ok;
    };
    int why = 0;
    uint8_t fp[5];
    uint32_t sec = 0;
    CHECK(ParsePairCode(code, fp, &sec) && sec == 0x5A5A5 && code.size() == 14, "code format %s", code.c_str());
    std::string lower = code;
    for (auto& ch : lower) ch = (char)tolower(ch);
    CHECK(ParsePairCode(lower, fp, &sec) && sec == 0x5A5A5, "code is case-insensitive");
    CHECK(!attempt(ctl, account, "", &why), "unpaired: a certified controller without the code is refused");
    std::string wrong = MakePairCode(hc.identity.pk, 0x12345);
    CHECK(!attempt(ctl, account, wrong, &why) && why == (int)FailReason::PairCodeWrong, "wrong code refused (%d)", why);
    Identity other = Identity::Generate();
    CHECK(!attempt(ctl, account, MakePairCode(other.pk, 0x5A5A5), &why) && why == (int)FailReason::PairCodeWrong,
          "a code for another computer is refused before answering (%d)", why);
    CHECK(attempt(ctl, account, code, &why), "right code + certified controller pairs (%d)", why);
    CHECK(attempt(ctl, account, code, &why), "reconnect with the old code text still works (already known)");
    host.SetPairSecret(0);  // the app clears the code once paired
    CHECK(attempt(ctl2, account, "", &why), "another certified controller gets in with its bundle only (%d)", why);
    // By ID without any server: found by asking the nearby addresses (here the hint), wrong ID -> NotFoundNearby.
    auto byId = [&](const std::string& id, int* why) {
        ClientEndpoint c;
        std::atomic<int> s{0}, r{0};
        ClientEndpoint::Callbacks cb;
        cb.onState = [&](ClientState x, FailReason y) { s = (int)x; r = (int)y; };
        c.Start(ctl, "c", "", caps, cb);
        ConnectTarget t;
        t.hostId = id;
        t.hints.push_back("127.0.0.1:47993");
        t.trustBundle = MakeBundle(account, ctl.pk);
        c.Connect(t);
        WaitFor([&] { return s == (int)ClientState::Connected || s == (int)ClientState::Failed; }, 8000);
        *why = r;
        bool ok = s == (int)ClientState::Connected;
        c.Stop();
        return ok;
    };
    CHECK(byId(hc.hostId, &why), "connect by ID with no server: found nearby (%d)", why);
    CHECK(!byId("123123123", &why) && why == (int)FailReason::NotFoundNearby, "unknown ID: not found nearby (%d)", why);
    CHECK(!attempt(evil, evilAcc, "", &why), "a stranger's self-made account is refused");
    host.SetPairSecret(0x11111);  // even with a fresh code, another account cannot take over a paired PC
    CHECK(!attempt(evil, evilAcc, MakePairCode(hc.identity.pk, 0x11111), &why), "re-pairing to another account refused");
    // Revocation delivered by a controller.
    Revoke rv;
    memcpy(rv.subject, ctl2.pk, 32);
    rv.role = ROLE_CONTROLLER;
    memcpy(rv.issuer, ctl.pk, 32);
    auto m = rv.Signed();
    ctl.Sign(m.data(), m.size(), rv.sig);
    account.AddRevoke(rv);
    CHECK(attempt(ctl, account, "", &why), "controller connects and delivers the revocation");
    CHECK(!attempt(ctl2, account, "", &why), "revoked controller refused afterwards");
    Identity loose = Identity::Generate();  // (last: the host locks out for 60 s after 5 failures in a minute)
    CHECK(!attempt(loose, account, "", &why), "a device without certificate is refused");
    host.Stop();
    printf("one-way pairing ok\n");
}

// A host bound to a Google account: only devices in the owner's device list (the app's isTrusted callback) get in;
// LAN trust and password logins are off, and the client is told why (AccountRejected).
static void TestAccount() {
    printf("[google account lock]\n");
    HostConfig hc;
    hc.hostId = "555555555";
    hc.name = "acct-host";
    hc.identity = Identity::Generate();
    hc.password = "pw";
    RandomBytes(hc.pwSalt, 16);
    hc.port = 47992;
    hc.lanTrust = true;
    std::mutex tmu;
    std::vector<std::array<uint8_t, 32>> ownerDevices;  // stands in for the account's Drive device list
    HostEndpoint host;
    HostEndpoint::Callbacks hcb;
    hcb.isTrusted = [&](const uint8_t pk[32]) {
        std::lock_guard<std::mutex> lk(tmu);
        for (auto& t : ownerDevices)
            if (!memcmp(t.data(), pk, 32)) return true;
        return false;
    };
    hcb.addTrusted = [](const uint8_t*, const std::string&) {};
    CHECK(host.Start(hc, hcb), "account host start");
    host.SetAccessPolicy(false, false);  // owner bound: no LAN trust, no password logins

    ClientCaps caps;
    auto attempt = [&](const Identity& id, const std::string& password, int* reasonOut) {
        ClientEndpoint c;
        std::atomic<int> st{0}, why{0};
        ClientEndpoint::Callbacks cb;
        cb.onState = [&](ClientState s, FailReason r) { st = (int)s; why = (int)r; };
        CHECK(c.Start(id, "acct-client", "", caps, cb), "account client start");
        ConnectTarget t;
        t.direct = "127.0.0.1:47992";
        t.password = password;
        c.Connect(t);
        WaitFor([&] { return st == (int)ClientState::Connected || st == (int)ClientState::Failed; }, 8000);
        bool ok = st == (int)ClientState::Connected;
        if (reasonOut) *reasonOut = why;
        c.Stop();
        return ok;
    };
    int why = 0;
    Identity stranger = Identity::Generate();
    CHECK(!attempt(stranger, "", &why) && why == (int)FailReason::AccountRejected,
          "a device that is not in the owner's list is rejected with AccountRejected (reason %d)", why);
    CHECK(!attempt(stranger, "pw", &why) && why == (int)FailReason::AccountRejected,
          "...even with the right password: password logins are off (reason %d)", why);
    Identity mine = Identity::Generate();
    {
        std::lock_guard<std::mutex> lk(tmu);
        std::array<uint8_t, 32> a;
        memcpy(a.data(), mine.pk, 32);
        ownerDevices.push_back(a);  // "signed in to the same account and registered the device key"
    }
    CHECK(attempt(mine, "", &why), "a device of the owner's account connects without a password (reason %d)", why);
    CHECK(attempt(mine, "", &why), "...and again");
    CHECK(!attempt(stranger, "", &why), "the stranger is still out");

    // PCs and phones/tablets can be allowed separately; a refused kind is told so, and isn't a failed login.
    host.SetAllowedDeviceKinds(true, false);
    caps.deviceKind = proto::DEVICE_MOBILE;
    for (int i = 0; i < 6; i++)  // 6 > the 5-failures lock-out: must not trip it
        CHECK(!attempt(mine, "", &why) && why == (int)FailReason::DeviceKindOff,
              "the owner's phone is refused while phone/tablet connections are off (reason %d)", why);
    caps.deviceKind = proto::DEVICE_PC;
    CHECK(attempt(mine, "", &why), "...the same device as a PC still gets in, no lock-out (reason %d)", why);
    host.SetAllowedDeviceKinds(false, true);
    CHECK(!attempt(mine, "", &why) && why == (int)FailReason::DeviceKindOff, "PCs off: a PC is refused (reason %d)", why);
    caps.deviceKind = proto::DEVICE_MOBILE;
    CHECK(attempt(mine, "", &why), "...while a phone gets in (reason %d)", why);
    host.Stop();
}

// ---------------------------------------------------------------- hardening (0.9.56)

// A hand-made client: does the handshake itself and can then misbehave.
struct RawPeer {
    Transport tr;
    std::shared_ptr<Connection> c;
    uint8_t t[32]{}, salt[16]{};
    std::vector<uint8_t> results;  // MSG_AUTH_RESULT: 1 = accepted, 0 = refused
    int rejected = -1;             // PKT_REJECT reason
    bool Hello(const Identity& id, uint16_t port) {
        tr.Open(0, false);
        EphemeralKey e;
        e.Generate();
        uint8_t nonce[16];
        RandomBytes(nonce, 16);
        Writer b;
        b.U8(proto::kVersion).Bytes(e.pk, 32).Bytes(nonce, 16).Bytes(id.pk, 32).Str8("raw");
        std::vector<uint8_t> pkt{proto::PKT_HELLO};
        pkt.insert(pkt.end(), b.buf.begin(), b.buf.end());
        Addr to{htonl(0x7f000001), port};
        Transport::Handlers h;
        h.onPeer = [&](const Path& from, const uint8_t* p, size_t n) {
            if (p[0] == proto::PKT_REJECT && n >= 2) rejected = p[1];
            if (p[0] != proto::PKT_HELLO_ACK || c) return;
            const uint8_t* body = p + 1;
            size_t bl = n - 1;
            Reader r(body, bl);
            r.U8();
            uint32_t conn = r.U32();
            uint8_t heph[32];
            r.Bytes(heph, 32);
            r.Skip(16 + 32 + 1);
            r.Bytes(salt, 16);
            Transcript(b.data(), b.size(), body, bl - 64, t);
            uint8_t sh[32], c2h[32], h2c[32];
            e.Shared(heph, sh);
            SessionKeys(sh, t, c2h, h2c);
            c = std::make_shared<Connection>(&tr, false, conn, c2h, h2c, from);
            c->SetCallbacks({[this](uint8_t, const uint8_t* m, size_t mn) {
                                 if (mn >= 3 && Get16(m) == proto::MSG_AUTH_RESULT) results.push_back(m[2]);
                             },
                             [](uint8_t, const uint8_t*, size_t) {}});
        };
        for (int i = 0; i < 40 && !c && rejected < 0; i++) {
            if (i % 10 == 0) tr.SendRaw(to, pkt.data(), pkt.size());
            tr.Poll(20, h);
        }
        return c != nullptr;
    }
    void Pump(int ms) {
        Transport::Handlers h;
        h.onPeer = [&](const Path& from, const uint8_t* p, size_t n) {
            if (p[0] == proto::PKT_SEALED) c->OnSealed(p, n, from, NowUs());
        };
        uint64_t end = NowUs() + (uint64_t)ms * 1000;
        while (NowUs() < end) {
            tr.Poll(2, h);
            c->Tick(NowUs());
        }
    }
    void Auth(const Identity& id, const std::string& pw) {
        Writer w;
        w.U16(proto::MSG_AUTH).U8(pw.empty() ? 1 : 2);
        auto m = AuthMessage("flux-auth-dev", t);
        uint8_t sig[64];
        id.Sign(m.data(), m.size(), sig);
        w.Bytes(sig, 64);
        if (!pw.empty()) {
            uint8_t k[32], proof[32];
            PasswordKey(pw, salt, k);
            PasswordProof(k, t, proof);
            w.Bytes(proof, 32);
        }
        w.U8(0).U8(proto::CODEC_H264).U16(0).U16(0).U16(60).U32(0);
        c->SendMessage(proto::STREAM_CONTROL, w);
    }
};

static void TestAuthLimits() {
    printf("[login limits]\n");
    HostConfig hc;
    hc.hostId = "888888888";
    hc.name = "limits";
    hc.identity = Identity::Generate();
    hc.password = "right";
    RandomBytes(hc.pwSalt, 16);
    hc.port = 47994;
    Identity friendly = Identity::Generate(), stranger = Identity::Generate();
    std::atomic<int> joined{0};
    HostEndpoint host;
    HostEndpoint::Callbacks cb;
    std::atomic<int> asked{0};
    cb.isTrusted = [&](const uint8_t pk[32]) { asked++; return !memcmp(pk, friendly.pk, 32); };
    cb.onClientJoined = [&](const HostEndpoint::ClientInfo&) { joined++; };
    CHECK(host.Start(hc, cb), "limits host start");
    {
        // Several guesses over ONE handshake: only the first may count, or the lock-out below never triggers.
        RawPeer p;
        CHECK(p.Hello(stranger, hc.port), "raw handshake");
        p.Auth(stranger, "guess1");
        p.Auth(stranger, "guess2");
        p.Auth(stranger, "right");
        p.Pump(500);
        CHECK(joined == 0, "a second password guess on the same connection was evaluated");
        CHECK(p.results.size() == 1 && p.results[0] == 0, "expected exactly one refusal, got %zu answers", p.results.size());
    }
    for (int i = 0; i < 4; i++) {
        RawPeer p;
        CHECK(p.Hello(stranger, hc.port), "handshake %d", i);
        if (!p.c) continue;
        p.Auth(stranger, "bad");
        p.Pump(200);
    }
    {
        RawPeer p;
        CHECK(!p.Hello(stranger, hc.port) && p.rejected == proto::REJ_RATE, "locked out after 5 failures (%d)", p.rejected);
    }
    {
        // ...but guessing must not lock the owner's own devices out, and a device key alone is all they may use.
        RawPeer p;
        CHECK(p.Hello(friendly, hc.port), "a paired device is let through during the lock-out (%d)", p.rejected);
        if (p.c) {
            p.Auth(friendly, "");
            p.Pump(300);
            CHECK(joined == 1, "paired device joined during the lock-out");
        }
        RawPeer q;  // somebody only CLAIMING the paired key, to keep guessing passwords
        if (q.Hello(friendly, hc.port)) {
            q.Auth(stranger, "right");
            q.Pump(300);
        }
        RawPeer s;
        if (s.Hello(friendly, hc.port)) {
            s.Auth(friendly, "right");
            s.Pump(300);
        }
        CHECK(joined == 1, "a password login was evaluated during the lock-out");
    }
    {
        // A flood of handshakes: the costly question "do we know this device?" is only asked behind the limit.
        UdpSocket s;
        s.Open(0);
        int before = asked;
        for (int i = 0; i < 200; i++) {
            Identity x = Identity::Generate();
            uint8_t rnd[48];
            RandomBytes(rnd, sizeof rnd);
            Writer w;
            w.U8(proto::PKT_HELLO).U8(proto::kVersion).Bytes(rnd, 48).Bytes(x.pk, 32).Str8("flood");
            s.SendTo(Addr{htonl(0x7f000001), hc.port}, w.data(), w.size());
        }
        SleepUs(500000);
        CHECK(asked > before && asked - before <= 30, "200 handshakes asked the app %d times", (int)asked - before);
    }
    host.Stop();
}

static void TestTrustJunk() {
    printf("[trust: planted junk]\n");
    using namespace flux::trust;
    auto cert = [](const Identity& issuer, const uint8_t* subject, uint8_t role, const char* name) {
        Cert c;
        memcpy(c.subject, subject, 32);
        c.role = role;
        memcpy(c.issuer, issuer.pk, 32);
        c.issued = 1000;
        c.name = name;
        auto m = c.Signed();
        issuer.Sign(m.data(), m.size(), c.sig);
        return c;
    };
    auto revoke = [](const Identity& issuer, const uint8_t* subject, uint8_t role) {
        Revoke r;
        memcpy(r.subject, subject, 32);
        r.role = role;
        memcpy(r.issuer, issuer.pk, 32);
        auto m = r.Signed();
        issuer.Sign(m.data(), m.size(), r.sig);
        return r;
    };
    Identity root = Identity::Generate(), a = Identity::Generate(), b = Identity::Generate(), junk = Identity::Generate(),
             kid = Identity::Generate();
    Store st;
    st.SetRoot(root.pk);
    st.Add(cert(junk, b.pk, ROLE_CONTROLLER, "planted name"));
    st.Add(cert(root, a.pk, ROLE_CONTROLLER, "a"));
    st.Add(cert(root, b.pk, ROLE_CONTROLLER, "b"));
    st.Add(cert(a, kid.pk, ROLE_CONTROLLER, "kid"));
    CHECK(st.Name(b.pk, ROLE_CONTROLLER) == "b", "name taken from a worthless certificate: '%s'", st.Name(b.pk, ROLE_CONTROLLER).c_str());
    // The stolen device (b) plants a worthless revocation of itself first; the real one must still count.
    st.AddRevoke(revoke(junk, b.pk, ROLE_CONTROLLER));
    CHECK(st.Valid(b.pk, ROLE_CONTROLLER), "worthless revocation counted");
    // A device approved by `a` cannot throw `a` out.
    st.AddRevoke(revoke(kid, a.pk, ROLE_CONTROLLER));
    CHECK(st.Valid(a.pk, ROLE_CONTROLLER) && st.Valid(kid.pk, ROLE_CONTROLLER), "a device revoked the one that approved it");
    st.AddRevoke(revoke(a, b.pk, ROLE_CONTROLLER));
    CHECK(!st.Valid(b.pk, ROLE_CONTROLLER), "planted revocation blocked the real one");
    // Two controllers revoking each other: both out, and the answer does not depend on who is asked first.
    {
        Identity c = Identity::Generate(), d = Identity::Generate();
        Store s2;
        s2.SetRoot(root.pk);
        s2.Add(cert(root, c.pk, ROLE_CONTROLLER, "c"));
        s2.Add(cert(root, d.pk, ROLE_CONTROLLER, "d"));
        s2.AddRevoke(revoke(c, d.pk, ROLE_CONTROLLER));
        s2.AddRevoke(revoke(d, c.pk, ROLE_CONTROLLER));
        CHECK(!s2.Valid(c.pk, ROLE_CONTROLLER) && !s2.Valid(d.pk, ROLE_CONTROLLER), "mutual revocation");
    }
    // Worthless entries never travel: an old peer keeps only the first revocation it sees.
    std::string bundle = MakeBundle(st, a.pk);
    CHECK(!bundle.empty() && bundle.find(Hex(junk.pk, 32)) == std::string::npos, "junk went into the bundle");
    Store got;
    CHECK(ReadBundle(bundle, &got) && got.Valid(a.pk, ROLE_CONTROLLER) && !got.Valid(b.pk, ROLE_CONTROLLER), "bundle round trip");
    // Thousands of planted certificates must not make lookups explode.
    std::vector<Identity> ids;
    for (int i = 0; i < 14; i++) ids.push_back(Identity::Generate());
    for (auto& x : ids)
        for (auto& y : ids)
            if (&x != &y) st.Add(cert(x, y.pk, ROLE_CONTROLLER, "web"));
    uint64_t t0 = NowUs();
    CHECK(!st.Valid(ids[0].pk, ROLE_CONTROLLER), "junk web accepted");
    size_t before = st.All().size();
    st.Prune();
    CHECK(before > 180 && st.All().size() == 3 && st.Valid(kid.pk, ROLE_CONTROLLER) && !st.Valid(b.pk, ROLE_CONTROLLER),
          "prune kept %zu of %zu", st.All().size(), before);
    CHECK(NowUs() - t0 < 100000, "lookup through planted certificates took %.0f ms", (NowUs() - t0) / 1000.0);
}

// What a peer that never logs in can make the host hold.
static void TestStreamLimits() {
    printf("[stream limits]\n");
    std::vector<std::vector<uint8_t>> wire;
    ReliableStream tx(0, false, [&](uint8_t ch, const uint8_t* p, size_t n) {
        if (ch == proto::CH_STREAM) wire.emplace_back(p, p + n);
    });
    ReliableStream rx(0, false, [&](uint8_t, const uint8_t*, size_t) {});
    rx.SetReceiveLimits(128 << 10, 256);
    std::vector<uint8_t> big(1 << 20, 1), fits(64 << 10, 2), small(10, 3);
    tx.Send(big.data(), big.size());
    tx.Send(fits.data(), fits.size());
    tx.Send(small.data(), small.size());
    std::vector<size_t> got;
    for (auto& w : wire) rx.OnData(w.data() + 1, w.size() - 1, [&](const uint8_t*, size_t n) { got.push_back(n); });
    CHECK(got.size() == 2 && got[0] == fits.size() && got[1] == small.size(),
          "a message over the limit is skipped, the ones after it arrive (%zu)", got.size());
}

static void TestVideoBogus() {
    printf("[video: bogus frame length]\n");
    int frames = 0;
    VideoAssembler va({[&](VideoAssembler::Frame&&) { frames++; }, [](uint32_t) {}});
    std::vector<uint8_t> data(100, 7);
    auto shards = PacketizeFrame(EncodedFrame{data.data(), data.size(), 1, proto::VF_KEY, 0, 0}, 0.1);
    for (auto& s : shards) {
        Put32(&s[4], 0x60000000);  // claims 1.5 GB
        va.OnShard(s.data(), s.size(), 1000);
    }
    CHECK(frames == 0, "a frame longer than its own packets was handed out");
}

// core_test            everything, one after the other
// core_test <group>    basic | session | account | pairing | limits  (separate ports: groups can run side by side)
int main(int argc, char** argv) {
    std::string only = argc > 1 ? argv[1] : "";
    auto want = [&](const char* g) { return only.empty() || only == g; };
    setvbuf(stdout, nullptr, _IONBF, 0);
    NetInit();
    SetLogSink([](LogLevel l, const char* m) {
        if (l != LogLevel::Debug) printf("    · %s\n", m);
    });
    if (want("basic")) {
        TestFec();
        TestSeal();
        TestTrust();
        TestVideoLoss();
        TestTrustJunk();
        TestVideoBogus();
        TestStreamLimits();
    }
    if (want("session")) TestSession();
    if (want("account")) TestAccount();
    if (want("pairing")) TestOwsPairing();
    if (want("limits")) TestAuthLimits();
    printf(g_failures ? "\n%d FAILURE(S)\n" : "\nALL TESTS PASSED\n", g_failures);
    return g_failures ? 1 : 0;
}
