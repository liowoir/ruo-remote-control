// Bridge: shared Flux core (C++) -> Swift. Video: Annex-B access units -> AVCC CMSampleBuffers -> an
// AVSampleBufferDisplayLayer (hardware decode, "display immediately", no clock). Mirrors android/.../flux_jni.cpp.
#import "RRCCore.h"
#import "RRCAudio.h"
#import <VideoToolbox/VideoToolbox.h>

#include "client.h"
#include "transfer.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <thread>

using namespace flux;

static __weak id<RRCCoreDelegate> g_delegate;
static ClientEndpoint* g_client;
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
        if (g_client) g_client->RequestKeyframe();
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
                uint32_t v = ((const uint32_t*)(bits + (size_t)y * pitch))[x];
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
        r.U32();  // id
        int kind = r.U8(), w = r.U16(), h = r.U16(), pitch = r.U16(), hx = r.U16(), hy = r.U16();
        if (!r.ok() || w <= 0 || h <= 0 || w > 256 || h > 512 || r.left() < (size_t)pitch * h) break;
        CGImageRef img = CursorImage(kind, w, h, pitch, r.cur());
        if (!img) break;
        OnMain(^{
            [g_delegate rrcCursorImage:img hotX:hx hotY:hy];
            CGImageRelease(img);
        });
        break;
    }
    }
}

void MakeTransfer() {
    auto t = std::make_shared<Transfer>(
        [](const Writer& w) { g_client->SendMessage(proto::STREAM_BULK, w); }, [] { return g_client->BulkQueued(); },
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
    if (g_client) g_client->SendMessage(proto::STREAM_CONTROL, w);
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
    if (g_client) {
        g_client->Stop();
        delete g_client;
        g_client = nullptr;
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
            if (state == RRCStateConnected) [RRCAudio.shared reset];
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
    g_client = new ClientEndpoint();
    return g_client->Start(id, Std(name), Std(server), caps, cb);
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
    if (g_client) g_client->SendQuality(g_caps);
}

+ (void)setPlaybackActive:(BOOL)active { [RRCAudio.shared setActive:active]; }
+ (void)refresh { g_video->SetLayerRefresh(); }

+ (void)discover {
    if (g_client) g_client->Discover();
}

+ (void)connectHostId:(NSString*)hostId direct:(NSString*)direct password:(NSString*)password remember:(BOOL)remember
            pinnedKey:(NSData*)pinnedKey {
    if (!g_client) return;
    ConnectTarget t;
    t.hostId = Std(hostId);
    t.direct = Std(direct);
    t.password = Std(password);
    t.rememberDevice = remember;
    if (pinnedKey.length == 32) {
        t.hasPinnedKey = true;
        memcpy(t.pinnedKey, pinnedKey.bytes, 32);
    }
    g_client->Connect(t);
}

+ (void)disconnect {
    [RRCAudio.shared setActive:NO];
    if (g_client) g_client->Disconnect();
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
    if (!g_client) return;
    Writer w;
    w.U8(proto::FAST_GAMEPAD).U8((uint8_t)pad).U32(++g_padSeq).U16((uint16_t)buttons).U8((uint8_t)lt).U8((uint8_t)rt)
        .I16((int16_t)lx).I16((int16_t)ly).I16((int16_t)rx).I16((int16_t)ry);
    g_client->SendFast(w);
}

+ (void)offerText:(NSString*)text {
    if (auto t = Xfer()) t->OfferText(Std(text));
}

+ (NSArray<NSNumber*>*)stats {
    if (!g_client) return @[ @0, @0, @0, @0, @0 ];
    auto s = g_client->GetStats();
    return @[ @(s.fps), @(s.mbps), @(s.rttUs / 1000.0), @(s.lossPct), @(s.path.find("relay") != std::string::npos ? 1 : 0) ];
}

+ (void)loopbackOnceWithTimeout:(NSTimeInterval)timeout ready:(void (^)(NSInteger))ready done:(void (^)(NSString*))done {
    void (^doneCopy)(NSString*) = [done copy];
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof a;
    if (s < 0 || bind(s, (sockaddr*)&a, sizeof a) != 0 || listen(s, 1) != 0 || getsockname(s, (sockaddr*)&a, &alen) != 0) {
        if (s >= 0) close(s);
        OnMain(^{ doneCopy(nil); });
        return;
    }
    NSInteger port = ntohs(a.sin_port);
    OnMain(^{ ready(port); });
    int ms = (int)(timeout * 1000);
    std::thread([s, ms, doneCopy] {
        NSString* line = nil;
        pollfd p{s, POLLIN, 0};
        if (poll(&p, 1, ms) > 0) {
            int c = accept(s, nullptr, nullptr);
            if (c >= 0) {
                std::string req;
                char buf[8192];
                ssize_t n = recv(c, buf, sizeof buf, 0);
                if (n > 0) req.assign(buf, (size_t)n);
                const char* page =
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n"
                    "<html><head><meta charset=utf-8><meta name=viewport content='width=device-width'></head>"
                    "<body style='font-family:-apple-system;text-align:center;margin-top:60px'>"
                    "<h2>RRC 已完成 Google 登入</h2><p>這個視窗會自動關閉。</p></body></html>";
                send(c, page, strlen(page), 0);
                close(c);
                line = NS(req.substr(0, req.find('\n')));
            }
        }
        close(s);
        OnMain(^{ doneCopy(line); });
    }).detach();
}

@end
