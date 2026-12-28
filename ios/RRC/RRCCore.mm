// Bridge: shared Flux core (C++) -> Swift. Video: Annex-B access units -> AVCC CMSampleBuffers -> an
// AVSampleBufferDisplayLayer (hardware decode, "display immediately", no clock). Mirrors android/.../flux_jni.cpp.
#import "RRCCore.h"
#import "RRCAudio.h"
#import <VideoToolbox/VideoToolbox.h>

#include "client.h"
#include "crypto.h"
#include "transfer.h"
#include "trust.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

using namespace flux;

static __weak id<RRCCoreDelegate> g_delegate;
// The endpoint is replaced when the app comes back from the background; whoever uses it holds its own reference.
static std::mutex g_clientMu;
static std::shared_ptr<ClientEndpoint> g_client;
static std::shared_ptr<ClientEndpoint> Client() {
    std::lock_guard<std::mutex> lk(g_clientMu);
    return g_client;
}
static std::string g_bundle;  // main queue: this iPad's certificate chain for the next connection (trust::MakeBundle)
struct HostCursor { CGImageRef img; int hx, hy; };
static std::map<uint32_t, HostCursor> g_cursors;  // main queue: shapes the host sent, by id
static ClientCaps g_caps;
static std::mutex g_xferMu;
static std::shared_ptr<Transfer> g_xfer;
static std::atomic<uint32_t> g_padSeq{0};

static void OnMain(dispatch_block_t b) { dispatch_async(dispatch_get_main_queue(), b); }

static NSString* NS(const std::string& s) {
    return [[NSString alloc] initWithBytes:s.data() length:s.size() encoding:NSUTF8StringEncoding] ?: @"";
}

static std::string Std(NSString* s) { return s ? std::string(s.UTF8String ?: "") : std::string(); }

// ---------------------------------------------------------------- video

namespace {

class VideoSink {
public:
    VideoSink() { q_ = dispatch_queue_create("rrc.video", DISPATCH_QUEUE_SERIAL); }

    void SetLayer(AVSampleBufferDisplayLayer* layer) {
        dispatch_async(q_, ^{
            layer_ = layer;
            needKey_ = true;
            RequestKey(true);
        });
    }

    void SetLayerRefresh() {
        dispatch_async(q_, ^{
            if (layer_.status == AVQueuedSampleBufferRenderingStatusFailed) [layer_ flush];
            needKey_ = true;
            RequestKey(true);
        });
    }

    void SetHevc(bool hevc) {
        dispatch_async(q_, ^{
            if (hevc == hevc_) return;
            hevc_ = hevc;
            ResetFormat();
        });
    }

    void Submit(std::shared_ptr<std::vector<uint8_t>> au, bool key) {
        dispatch_async(q_, ^{ Decode(*au, key); });
    }

private:
    void ResetFormat() {
        if (fmt_) CFRelease(fmt_);
        fmt_ = nullptr;
        params_.clear();
        needKey_ = true;
    }

    void RequestKey(bool force = false) {
        uint64_t now = NowUs();
        if (!force && now - lastKeyReqUs_ < 300000) return;
        lastKeyReqUs_ = now;
        if (auto c = Client()) c->RequestKeyframe();
    }

    // Splits an Annex-B access unit (00 00 01 / 00 00 00 01 start codes) into NAL units.
    static void Split(const uint8_t* p, size_t n, std::vector<std::pair<const uint8_t*, size_t>>& out) {
        size_t i = 0, start = SIZE_MAX;
        while (i + 3 <= n) {
            if (p[i] == 0 && p[i + 1] == 0 && p[i + 2] == 1) {
                if (start != SIZE_MAX) {
                    size_t end = i;
                    while (end > start && p[end - 1] == 0) end--;  // the extra zero of a 4-byte start code
                    out.push_back({p + start, end - start});
                }
                i += 3;
                start = i;
            } else {
                i++;
            }
        }
        if (start != SIZE_MAX && start < n) out.push_back({p + start, n - start});
    }

    void Decode(const std::vector<uint8_t>& au, bool key) {
        AVSampleBufferDisplayLayer* layer = layer_;
        if (!layer) return;
        if (layer.status == AVQueuedSampleBufferRenderingStatusFailed) {
            [layer flush];
            needKey_ = true;
        }
        std::vector<std::pair<const uint8_t*, size_t>> nals;
        Split(au.data(), au.size(), nals);
        const uint8_t *vps = nullptr, *sps = nullptr, *pps = nullptr;
        size_t vn = 0, sn = 0, pn = 0;
        std::vector<uint8_t> avcc;
        avcc.reserve(au.size() + 32);
        for (auto& [p, n] : nals) {
            if (!n) continue;
            if (hevc_) {
                int t = (p[0] >> 1) & 0x3f;
                if (t == 32) { vps = p; vn = n; continue; }
                if (t == 33) { sps = p; sn = n; continue; }
                if (t == 34) { pps = p; pn = n; continue; }
                if (t == 35) continue;  // access unit delimiter
            } else {
                int t = p[0] & 0x1f;
                if (t == 7) { sps = p; sn = n; continue; }
                if (t == 8) { pps = p; pn = n; continue; }
                if (t == 9) continue;
            }
            uint8_t len[4] = {(uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
            avcc.insert(avcc.end(), len, len + 4);
            avcc.insert(avcc.end(), p, p + n);
        }
        if (sps && pps && (!hevc_ || vps)) UpdateFormat(layer, vps, vn, sps, sn, pps, pn);
        if (!fmt_ || (needKey_ && !key)) {
            RequestKey();
            return;
        }
        needKey_ = false;
        if (avcc.empty()) return;

        void* mem = malloc(avcc.size());
        memcpy(mem, avcc.data(), avcc.size());
        CMBlockBufferRef block = nullptr;
        if (CMBlockBufferCreateWithMemoryBlock(kCFAllocatorDefault, mem, avcc.size(), kCFAllocatorMalloc, nullptr, 0, avcc.size(),
                                               0, &block) != noErr) {
            free(mem);
            return;
        }
        CMSampleBufferRef sample = nullptr;
        size_t size = avcc.size();
        OSStatus st = CMSampleBufferCreateReady(kCFAllocatorDefault, block, fmt_, 1, 0, nullptr, 1, &size, &sample);
        CFRelease(block);
        if (st != noErr || !sample) return;
        CFArrayRef atts = CMSampleBufferGetSampleAttachmentsArray(sample, true);
        if (atts && CFArrayGetCount(atts) > 0) {
            auto d = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(atts, 0);
            CFDictionarySetValue(d, kCMSampleAttachmentKey_DisplayImmediately, kCFBooleanTrue);
            if (!key) CFDictionarySetValue(d, kCMSampleAttachmentKey_NotSync, kCFBooleanTrue);
        }
        [layer enqueueSampleBuffer:sample];
        CFRelease(sample);
    }

    void UpdateFormat(AVSampleBufferDisplayLayer* layer, const uint8_t* vps, size_t vn, const uint8_t* sps, size_t sn,
                      const uint8_t* pps, size_t pn) {
        std::vector<uint8_t> all;
        if (vps) all.insert(all.end(), vps, vps + vn);
        all.insert(all.end(), sps, sps + sn);
        all.insert(all.end(), pps, pps + pn);
        if (fmt_ && all == params_) return;
        CMVideoFormatDescriptionRef f = nullptr;
        OSStatus st;
        if (hevc_) {
            const uint8_t* ps[3] = {vps, sps, pps};
            size_t sz[3] = {vn, sn, pn};
            st = CMVideoFormatDescriptionCreateFromHEVCParameterSets(kCFAllocatorDefault, 3, ps, sz, 4, nullptr, &f);
        } else {
            const uint8_t* ps[2] = {sps, pps};
            size_t sz[2] = {sn, pn};
            st = CMVideoFormatDescriptionCreateFromH264ParameterSets(kCFAllocatorDefault, 2, ps, sz, 4, &f);
        }
        if (st != noErr || !f) {
            FWARN("video: bad %s parameter sets (%d)", hevc_ ? "HEVC" : "H.264", (int)st);
            return;
        }
        bool hadFormat = fmt_ != nullptr;
        if (fmt_) CFRelease(fmt_);
        fmt_ = f;
        params_ = std::move(all);
        if (hadFormat) [layer flush];  // new resolution / codec settings: drop frames queued for the old one
    }

    dispatch_queue_t q_;
    AVSampleBufferDisplayLayer* layer_ = nil;
    CMVideoFormatDescriptionRef fmt_ = nullptr;
    std::vector<uint8_t> params_;
    bool hevc_ = false, needKey_ = true;
    uint64_t lastKeyReqUs_ = 0;
};

VideoSink* g_video = new VideoSink();

// Cursor shapes from the host (same formats as the Windows/Android clients) -> straight-alpha BGRA CGImage.
CGImageRef CursorImage(int kind, int w, int h, int pitch, const uint8_t* bits) {
    std::vector<uint32_t> px;
    if (kind == 1) {  // monochrome: AND mask rows, then XOR mask rows
        h /= 2;
        px.resize((size_t)w * h);
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++) {
                bool a = (bits[y * pitch + x / 8] >> (7 - x % 8)) & 1;
                bool xr = (bits[(y + h) * pitch + x / 8] >> (7 - x % 8)) & 1;
                px[(size_t)y * w + x] = !a ? (xr ? 0xFFFFFFFFu : 0xFF000000u) : (xr ? 0xC0000000u : 0);
            }
    } else {
        px.resize((size_t)w * h);
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++) {
                uint32_t v;
                memcpy(&v, bits + (size_t)y * pitch + (size_t)x * 4, 4);
                if (kind == 3) v = (v & 0xffffff) | (((v >> 24) && !(v & 0xffffff)) ? 0 : 0xff000000u);
                px[(size_t)y * w + x] = v;
            }
    }
    NSData* data = [NSData dataWithBytes:px.data() length:px.size() * 4];
    CGDataProviderRef prov = CGDataProviderCreateWithCFData((__bridge CFDataRef)data);
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGImageRef img = CGImageCreate(w, h, 8, 32, (size_t)w * 4, cs, kCGBitmapByteOrder32Little | kCGImageAlphaFirst, prov, nullptr,
                                   false, kCGRenderingIntentDefault);
    CGColorSpaceRelease(cs);
    CGDataProviderRelease(prov);
    return img;
}

void ClearCursors() {
    for (auto& [cid, c] : g_cursors) CGImageRelease(c.img);
    g_cursors.clear();
}

trust::Store StoreOf(NSString* rootHex, NSString* cache) {
    trust::Store st;
    uint8_t r[32];
    if (FromHex(Std(rootHex), r, 32)) st.SetRoot(r);
    st.Load(Std(cache));  // verifies every signature
    return st;
}

void OnControl(const uint8_t* m, size_t n) {
    Reader r(m + 2, n - 2);
    switch (Get16(m)) {
    case proto::MSG_CONFIG: {
        bool hevc = r.U8() != 0;
        int w = r.U16(), h = r.U16();
        r.U16();  // fps
        int disp = r.U8(), count = r.U8();
        g_video->SetHevc(hevc);
        OnMain(^{ [g_delegate rrcConfigWidth:w height:h display:disp displayCount:std::max(1, count)]; });
        break;
    }
    case proto::MSG_CURSOR_SHAPE: {
        uint32_t cid = r.U32();
        int kind = r.U8(), w = r.U16(), h = r.U16(), pitch = r.U16(), hx = r.U16(), hy = r.U16();
        if (!r.ok() || w <= 0 || h <= 0 || w > 256 || h > 512 || r.left() < (size_t)pitch * h) break;
        if (pitch < (kind == 1 ? (w + 7) / 8 : w * 4) || (kind == 1 && h < 2)) break;  // rows past the end of the message
        CGImageRef img = CursorImage(kind, w, h, pitch, r.cur());
        if (!img) break;
        OnMain(^{
            if (g_cursors.size() >= 256) ClearCursors();
            auto old = g_cursors.find(cid);
            if (old != g_cursors.end()) CGImageRelease(old->second.img);
            g_cursors[cid] = HostCursor{img, hx, hy};
            [g_delegate rrcCursorImage:img hotX:hx hotY:hy];
        });
        break;
    }
    case proto::MSG_CURSOR_USE: {
        uint32_t cid = r.U32();
        OnMain(^{
            auto it = g_cursors.find(cid);
            if (it != g_cursors.end()) [g_delegate rrcCursorImage:it->second.img hotX:it->second.hx hotY:it->second.hy];
        });
        break;
    }
    }
}

void MakeTransfer() {
    auto t = std::make_shared<Transfer>(
        [](const Writer& w) { if (auto c = Client()) c->SendMessage(proto::STREAM_BULK, w); },
        []() -> size_t { auto c = Client(); return c ? c->BulkQueued() : 0; },
        Transfer::Callbacks{[](const std::string& text) {
                                NSString* s = NS(text);
                                OnMain(^{ [g_delegate rrcClipText:s]; });
                            },
                            [](uint32_t, const std::vector<RemoteFile>&, bool) {},  // files: not on the iPad yet
                            {},
                            {}});
    std::lock_guard<std::mutex> lk(g_xferMu);
    g_xfer = t;
}

std::shared_ptr<Transfer> Xfer() {
    std::lock_guard<std::mutex> lk(g_xferMu);
    return g_xfer;
}

void SendControl(const Writer& w) {
    if (auto c = Client()) c->SendMessage(proto::STREAM_CONTROL, w);
}

}  // namespace

// ---------------------------------------------------------------- RRCCore

@implementation RRCCore

+ (void)initialize {
    if (self != [RRCCore class]) return;
    SetLogSink([](LogLevel l, const char* m) {
        if (l != LogLevel::Debug) NSLog(@"[rrc] %s", m);
    });
    NetInit();
}

+ (void)setDelegate:(id<RRCCoreDelegate>)delegate { g_delegate = delegate; }

+ (NSData*)publicKeyForSeed:(NSData*)seed {
    uint8_t s[32]{};
    memcpy(s, seed.bytes, std::min<size_t>(32, seed.length));
    Identity id = Identity::FromSeed(s);
    Wipe(s, 32);
    return [NSData dataWithBytes:id.pk length:32];
}

+ (BOOL)hevcSupported { return VTIsHardwareDecodeSupported(kCMVideoCodecType_HEVC); }

+ (BOOL)startWithSeed:(NSData*)seed deviceName:(NSString*)name server:(NSString*)server maxWidth:(NSInteger)w
            maxHeight:(NSInteger)h fps:(NSInteger)fps maxKbps:(NSInteger)kbps {
    if (auto old = Client()) {
        old->Stop();  // joins the network thread, so the last reference is never dropped there
        std::lock_guard<std::mutex> lk(g_clientMu);
        g_client.reset();
    }
    uint8_t s[32]{};
    memcpy(s, seed.bytes, std::min<size_t>(32, seed.length));
    Identity id = Identity::FromSeed(s);
    Wipe(s, 32);
    ClientCaps caps;
    caps.codecs = proto::CODEC_H264 | ([self hevcSupported] ? proto::CODEC_HEVC : 0);
    caps.maxW = (uint16_t)w;
    caps.maxH = (uint16_t)h;
    caps.fps = (uint16_t)fps;
    caps.maxKbps = (uint32_t)kbps;
    caps.flags = 0;
    [RRCAudio.shared reset];
    caps.deviceKind = proto::DEVICE_MOBILE;
    g_caps = caps;
    ClientEndpoint::Callbacks cb;
    cb.onState = [](ClientState st, FailReason r) {
        if (st == ClientState::Connected) MakeTransfer();
        if (st == ClientState::Failed || st == ClientState::Closed) {
            std::shared_ptr<Transfer> t;
            {
                std::lock_guard<std::mutex> lk(g_xferMu);
                t.swap(g_xfer);
            }
            if (t) t->CancelAll();
        }
        NSString* text = NS(FailReasonText(r));
        NSInteger state = (NSInteger)st, reason = (NSInteger)r;
        OnMain(^{
            if (state == RRCStateConnected) {
                [RRCAudio.shared reset];
                ClearCursors();
            }
            if (state == RRCStateFailed || state == RRCStateClosed) [RRCAudio.shared setActive:NO];
            [g_delegate rrcState:state reason:reason text:text];
        });
    };
    cb.onDiscovered = [](const DiscoveredHost& d) {
        NSString *hid = NS(d.hostId), *nm = NS(d.name), *addr = NS(d.addr.Str());
        NSData* key = [NSData dataWithBytes:d.identity length:32];
        OnMain(^{ [g_delegate rrcDiscoveredHostId:hid name:nm address:addr identity:key]; });
    };
    cb.onHostKey = [](const uint8_t k[32]) {
        NSData* key = [NSData dataWithBytes:k length:32];
        OnMain(^{ [g_delegate rrcHostKey:key]; });
    };
    cb.onMessage = [](uint8_t stream, const uint8_t* m, size_t n) {
        if (stream == proto::STREAM_BULK) {
            if (auto t = Xfer()) t->OnMessage(m, n);
        } else if (n >= 2) {
            OnControl(m, n);
        }
    };
    cb.onFrame = [](VideoAssembler::Frame&& f) {
        bool key = (f.flags & proto::VF_KEY) != 0;
        g_video->Submit(std::make_shared<std::vector<uint8_t>>(std::move(f.data)), key);
    };
    cb.onFast = [](const uint8_t* p, size_t n) {
        if (n >= 6 && p[0] == proto::FAST_AUDIO) {
            [RRCAudio.shared submit:p + 1 length:n - 1];
        } else if (n >= 6 && p[0] == proto::FAST_CURSOR) {
            NSInteger x = Get16(p + 1), y = Get16(p + 3);
            BOOL vis = p[5] != 0;
            OnMain(^{ [g_delegate rrcCursorX:x y:y visible:vis]; });
        }
    };
    auto c = std::make_shared<ClientEndpoint>();
    {
        std::lock_guard<std::mutex> lk(g_clientMu);
        g_client = c;
    }
    return c->Start(id, Std(name), Std(server), caps, cb);
}

+ (void)setQualityWidth:(NSInteger)width height:(NSInteger)height fps:(NSInteger)fps
                maxKbps:(NSInteger)maxKbps minKbps:(NSInteger)minKbps mode:(NSInteger)mode
                  codec:(NSInteger)codec flags:(NSInteger)flags {
    g_caps.codecs = proto::CODEC_H264 | ([self hevcSupported] ? proto::CODEC_HEVC : 0);
    g_caps.maxW = (uint16_t)std::clamp<NSInteger>(width, 0, 65535);
    g_caps.maxH = (uint16_t)std::clamp<NSInteger>(height, 0, 65535);
    g_caps.fps = (uint16_t)std::clamp<NSInteger>(fps, 30, 120);
    g_caps.maxKbps = (uint32_t)std::clamp<NSInteger>(maxKbps, 2000, 1000000);
    g_caps.minKbps = (uint32_t)std::clamp<NSInteger>(minKbps, 0, g_caps.maxKbps);
    g_caps.mode = (uint8_t)std::clamp<NSInteger>(mode, 0, 2);
    g_caps.codecPref = (uint8_t)std::clamp<NSInteger>(codec, 0, 2);
    if (g_caps.codecPref == proto::PREF_HEVC && ![self hevcSupported]) g_caps.codecPref = proto::PREF_H264;
    g_caps.flags = (uint8_t)(flags & (proto::QF_FIXED_BITRATE | proto::QF_NO_AUDIO));
    g_caps.deviceKind = proto::DEVICE_MOBILE;
    [RRCAudio.shared setEnabled:(g_caps.flags & proto::QF_NO_AUDIO) == 0];
    if (auto c = Client()) c->SendQuality(g_caps);
}

+ (void)setPlaybackActive:(BOOL)active { [RRCAudio.shared setActive:active]; }
+ (void)refresh { g_video->SetLayerRefresh(); }

+ (void)discover {
    if (auto c = Client()) c->Discover();
}

+ (void)connectHostId:(NSString*)hostId direct:(NSString*)direct password:(NSString*)password remember:(BOOL)remember
            pinnedKey:(NSData*)pinnedKey hints:(NSArray<NSString*>*)hints {
    auto c = Client();
    if (!c) return;
    ConnectTarget t;
    t.hostId = Std(hostId);
    t.direct = Std(direct);
    t.password = Std(password);
    t.trustBundle = g_bundle;
    for (NSString* h in hints) t.hints.push_back(Std(h));
    t.rememberDevice = remember;
    if (pinnedKey.length == 32) {
        t.hasPinnedKey = true;
        memcpy(t.pinnedKey, pinnedKey.bytes, 32);
    }
    c->Connect(t);
}

+ (void)disconnect {
    [RRCAudio.shared setActive:NO];
    if (auto c = Client()) c->Disconnect();
}

+ (void)setDisplayLayer:(AVSampleBufferDisplayLayer*)layer { g_video->SetLayer(layer); }

+ (void)key:(NSInteger)scancode extended:(BOOL)extended down:(BOOL)down {
    Writer w;
    w.U16(proto::MSG_KEY).U16((uint16_t)scancode).U8((down ? 1 : 0) | (extended ? 2 : 0));
    SendControl(w);
}

+ (void)text:(NSString*)text {
    std::string t = Std(text);
    if (t.empty()) return;
    Writer w;
    w.U16(proto::MSG_TEXT).Bytes(t.data(), t.size());
    SendControl(w);
}

+ (void)mouseAbsX:(NSInteger)x y:(NSInteger)y {
    Writer w;
    w.U16(proto::MSG_MOUSE_ABS).U16((uint16_t)std::clamp<NSInteger>(x, 0, 65535)).U16((uint16_t)std::clamp<NSInteger>(y, 0, 65535));
    SendControl(w);
}

+ (void)mouseRelX:(NSInteger)dx y:(NSInteger)dy {
    Writer w;
    w.U16(proto::MSG_MOUSE_REL).I16((int16_t)std::clamp<NSInteger>(dx, -32768, 32767)).I16((int16_t)std::clamp<NSInteger>(dy, -32768, 32767));
    SendControl(w);
}

+ (void)mouseButton:(NSInteger)button down:(BOOL)down {
    Writer w;
    w.U16(proto::MSG_MOUSE_BTN).U8((uint8_t)button).U8(down ? 1 : 0);
    SendControl(w);
}

+ (void)wheelVertical:(NSInteger)vertical horizontal:(NSInteger)horizontal {
    Writer w;
    w.U16(proto::MSG_WHEEL).I16((int16_t)std::clamp<NSInteger>(vertical, -32768, 32767)).I16((int16_t)std::clamp<NSInteger>(horizontal, -32768, 32767));
    SendControl(w);
}

+ (void)ctrlAltDel {
    Writer w;
    w.U16(proto::MSG_CTRL_ALT_DEL);
    SendControl(w);
}

+ (NSString*)mergeTrustWithRoot:(NSString*)root cache:(NSString*)cache {
    trust::Store st = StoreOf(root, cache);
    st.Prune();
    return NS(st.Save());
}

+ (BOOL)trustedWithRoot:(NSString*)root cache:(NSString*)cache subject:(NSString*)subject role:(NSInteger)role {
    return StoreOf(root, cache).ValidHex(Std(subject), (uint8_t)role);
}

+ (NSString*)approvalCodeWithSubject:(NSString*)subject root:(NSString*)root {
    uint8_t s[32]{}, h[32]{}, r[32]{};
    if (!FromHex(Std(subject), s, 32) || !FromHex(Std(root), r, 32)) return @"";
    return NS(trust::ApprovalCode(1, s, h, r));
}

// Hash("rrc-owner-v1" + Google sub): which account the packaged trust root belongs to.
+ (NSString*)ownerHashOfAccount:(NSString*)sub {
    std::string m = "rrc-owner-v1" + Std(sub);
    uint8_t h[32];
    Hash(m.data(), m.size(), h, 32);
    return NS(Hex(h, 32));
}

+ (void)useBundleWithRoot:(NSString*)root cache:(NSString*)cache subject:(NSString*)subject {
    uint8_t s[32];
    g_bundle = FromHex(Std(subject), s, 32) ? trust::MakeBundle(StoreOf(root, cache), s) : std::string();
}

+ (NSArray<NSString*>*)localAddresses {
    NSMutableArray<NSString*>* out = [NSMutableArray array];
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0) return out;
    for (ifaddrs* i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask || !(i->ifa_flags & IFF_UP) ||
            (i->ifa_flags & IFF_LOOPBACK))
            continue;
        uint32_t ip = ntohl(((sockaddr_in*)i->ifa_addr)->sin_addr.s_addr);
        uint32_t mask = ntohl(((sockaddr_in*)i->ifa_netmask)->sin_addr.s_addr);
        [out addObject:[NSString stringWithFormat:@"%u/%u", ip, mask]];
    }
    freeifaddrs(list);
    return out;
}

+ (void)setDisplay:(NSInteger)index {
    Writer w;
    w.U16(proto::MSG_SET_DISPLAY).U8((uint8_t)index);
    SendControl(w);
}

+ (void)gamepadAttach:(NSInteger)pad attached:(BOOL)attached {
    Writer w;
    w.U16(proto::MSG_GAMEPAD_ATTACH).U8((uint8_t)pad).U8(attached ? 1 : 0);
    SendControl(w);
}

+ (void)gamepad:(NSInteger)pad buttons:(NSInteger)buttons lt:(NSInteger)lt rt:(NSInteger)rt lx:(NSInteger)lx ly:(NSInteger)ly
             rx:(NSInteger)rx ry:(NSInteger)ry {
    auto c = Client();
    if (!c) return;
    Writer w;
    w.U8(proto::FAST_GAMEPAD).U8((uint8_t)pad).U32(++g_padSeq).U16((uint16_t)buttons).U8((uint8_t)lt).U8((uint8_t)rt)
        .I16((int16_t)lx).I16((int16_t)ly).I16((int16_t)rx).I16((int16_t)ry);
    c->SendFast(w);
}

+ (void)offerText:(NSString*)text {
    if (auto t = Xfer()) t->OfferText(Std(text));
}

+ (NSArray<NSNumber*>*)stats {
    auto c = Client();
    if (!c) return @[ @0, @0, @0, @0, @0 ];
    auto s = c->GetStats();
    return @[ @(s.fps), @(s.mbps), @(s.rttUs / 1000.0), @(s.lossPct), @(s.path.find("relay") != std::string::npos ? 1 : 0) ];
}

+ (void)loopbackOnceWithTimeout:(NSTimeInterval)timeout ready:(void (^)(NSInteger))ready done:(void (^)(NSString*))done {
    void (^doneCopy)(NSString*) = [done copy];
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof a;
    if (s < 0 || bind(s, (sockaddr*)&a, sizeof a) != 0 || listen(s, 8) != 0 || getsockname(s, (sockaddr*)&a, &alen) != 0) {
        if (s >= 0) close(s);
        OnMain(^{ doneCopy(nil); });
        return;
    }
    NSInteger port = ntohs(a.sin_port);
    OnMain(^{ ready(port); });
    int ms = (int)(timeout * 1000);
    std::thread([s, ms, doneCopy] {
        NSString* line = nil;
        uint64_t deadline = NowUs() + (uint64_t)ms * 1000;
        // Browsers may open spare connections or ask for an icon first: wait for the request that carries the answer.
        while (!line && NowUs() < deadline) {
            pollfd p{s, POLLIN, 0};
            if (poll(&p, 1, 1000) <= 0) continue;
            int c = accept(s, nullptr, nullptr);
            if (c >= 0) {
                timeval tv{2, 0};
                int one = 1;
                setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
                std::string req;
                char buf[8192];
                while (req.size() < 32768 && req.find('\n') == std::string::npos) {
                    ssize_t n = recv(c, buf, sizeof buf, 0);
                    if (n <= 0) break;
                    req.append(buf, (size_t)n);
                }
                req = req.substr(0, req.find('\n'));
                if (req.find("code=") == std::string::npos && req.find("error=") == std::string::npos) {
                    const char* none = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    send(c, none, strlen(none), 0);
                    close(c);
                    continue;
                }
                const char* page =
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n"
                    "<html><head><meta charset=utf-8><meta name=viewport content='width=device-width'></head>"
                    "<body style='font-family:-apple-system;text-align:center;margin-top:60px'>"
                    "<h2>RRC 已完成 Google 登入</h2><p>這個視窗會自動關閉。</p></body></html>";
                send(c, page, strlen(page), 0);
                close(c);
                line = NS(req);
            }
        }
        close(s);
        OnMain(^{ doneCopy(line); });
    }).detach();
}

@end
