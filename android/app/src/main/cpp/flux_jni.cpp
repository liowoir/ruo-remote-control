// JNI bridge: the shared Flux core + native decoder, exposed to com.flux.app.Native.
#include "android_audio.h"
#include "android_decoder.h"
#include "client.h"
#include "transfer.h"
#include <android/log.h>
#include <android/native_window_jni.h>
#include <jni.h>
#include <pthread.h>
#include <unistd.h>
#include <algorithm>

using namespace flux;

static JavaVM* g_vm;
static jclass g_cls;
static jmethodID m_onState, m_onDiscovered, m_onHostKey, m_onConfig, m_onCursorPos, m_onCursorShape, m_onCursorUse,
    m_onClipText, m_onClipFiles, m_readFile;
static pthread_key_t g_detachKey;

static ClientEndpoint* g_client;
static AndroidDecoder* g_decoder;
static std::mutex g_xferMu;
static std::shared_ptr<Transfer> g_xfer;
static std::atomic<int> g_latencyUs{0};
static int64_t g_latSum = 0, g_latN = 0;
static uint64_t g_latStart = 0;
static std::atomic<bool> g_hevcSupported{false};
static AndroidAudio g_audio;
static std::mutex g_capsMu;
static ClientCaps g_caps;  // quality settings from the app (setQuality), used for the next connection and live

static JNIEnv* Env() {
    JNIEnv* env = nullptr;
    if (g_vm->GetEnv((void**)&env, JNI_VERSION_1_6) == JNI_OK) return env;
    g_vm->AttachCurrentThread(&env, nullptr);
    pthread_setspecific(g_detachKey, env);  // detach when this native thread exits
    return env;
}

static jstring JStr(JNIEnv* e, const std::string& s) {
    // NewStringUTF wants modified UTF-8; go through a byte[] -> String(bytes, "UTF-8") to be safe with emoji.
    jbyteArray b = e->NewByteArray((jsize)s.size());
    e->SetByteArrayRegion(b, 0, (jsize)s.size(), (const jbyte*)s.data());
    jclass strCls = e->FindClass("java/lang/String");
    jmethodID ctor = e->GetMethodID(strCls, "<init>", "([BLjava/lang/String;)V");
    jstring enc = e->NewStringUTF("UTF-8");
    jstring out = (jstring)e->NewObject(strCls, ctor, b, enc);
    e->DeleteLocalRef(b);
    e->DeleteLocalRef(enc);
    e->DeleteLocalRef(strCls);
    return out;
}

static std::string CStr(JNIEnv* e, jstring s) {
    if (!s) return {};
    jclass strCls = e->FindClass("java/lang/String");
    jmethodID getBytes = e->GetMethodID(strCls, "getBytes", "(Ljava/lang/String;)[B");
    jstring enc = e->NewStringUTF("UTF-8");
    jbyteArray b = (jbyteArray)e->CallObjectMethod(s, getBytes, enc);
    jsize n = e->GetArrayLength(b);
    std::string out(n, 0);
    e->GetByteArrayRegion(b, 0, n, (jbyte*)out.data());
    e->DeleteLocalRef(b);
    e->DeleteLocalRef(enc);
    e->DeleteLocalRef(strCls);
    return out;
}

static void CheckEx(JNIEnv* e) {
    if (e->ExceptionCheck()) {
        e->ExceptionDescribe();
        e->ExceptionClear();
    }
}

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*) {
    g_vm = vm;
    pthread_key_create(&g_detachKey, [](void*) { g_vm->DetachCurrentThread(); });
    JNIEnv* e;
    vm->GetEnv((void**)&e, JNI_VERSION_1_6);
    jclass c = e->FindClass("com/flux/app/Native");
    g_cls = (jclass)e->NewGlobalRef(c);
    m_onState = e->GetStaticMethodID(c, "onState", "(IILjava/lang/String;)V");
    m_onDiscovered = e->GetStaticMethodID(c, "onDiscovered", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[B)V");
    m_onHostKey = e->GetStaticMethodID(c, "onHostKey", "([B)V");
    m_onConfig = e->GetStaticMethodID(c, "onConfig", "(ZIIIII)V");
    m_onCursorPos = e->GetStaticMethodID(c, "onCursorPos", "(IIZ)V");
    m_onCursorShape = e->GetStaticMethodID(c, "onCursorShape", "(IIIII[I)V");
    m_onCursorUse = e->GetStaticMethodID(c, "onCursorUse", "(I)V");
    m_onClipText = e->GetStaticMethodID(c, "onClipText", "(Ljava/lang/String;)V");
    m_onClipFiles = e->GetStaticMethodID(c, "onClipFiles", "(I[Ljava/lang/String;[J[ZZ)V");
    m_readFile = e->GetStaticMethodID(c, "readFile", "(IJ[BI)I");
    SetLogSink([](LogLevel l, const char* m) {
        __android_log_write(l == LogLevel::Warn ? ANDROID_LOG_WARN : l == LogLevel::Debug ? ANDROID_LOG_DEBUG : ANDROID_LOG_INFO,
                            "Flux", m);
    });
    return JNI_VERSION_1_6;
}

// ---------------------------------------------------------------- cursor shapes -> ARGB

static std::vector<int32_t> ToArgb(int kind, int w, int h, int pitch, const uint8_t* bits) {
    std::vector<int32_t> out((size_t)w * h, 0);
    if (kind == 1) {  // monochrome: AND mask rows then XOR mask rows
        int h2 = h / 2;
        out.resize((size_t)w * h2);
        for (int y = 0; y < h2; y++)
            for (int x = 0; x < w; x++) {
                bool a = (bits[y * pitch + x / 8] >> (7 - x % 8)) & 1;
                bool xr = (bits[(y + h2) * pitch + x / 8] >> (7 - x % 8)) & 1;
                // and=0 -> paint xor colour; and=1,xor=1 -> invert (draw dark with a light edge feel)
                out[y * w + x] = !a ? (xr ? (int32_t)0xFFFFFFFF : (int32_t)0xFF000000) : (xr ? (int32_t)0xC0000000 : 0);
            }
        return out;
    }
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++) {
            uint32_t px = ((const uint32_t*)(bits + y * pitch))[x];  // BGRA bytes == 0xAARRGGBB
            if (kind == 3) px = (px & 0xffffff) | (((px >> 24) && !(px & 0xffffff)) ? 0 : 0xff000000u);
            out[(size_t)y * w + x] = (int32_t)px;
        }
    return out;
}

// ---------------------------------------------------------------- core callbacks

static void OnControl(const uint8_t* m, size_t n) {
    JNIEnv* e = Env();
    Reader r(m + 2, n - 2);
    switch (Get16(m)) {
    case proto::MSG_CONFIG: {
        bool hevc = r.U8() != 0;
        int w = r.U16(), h = r.U16(), fps = r.U16(), disp = r.U8(), count = r.U8();
        g_decoder->SetFormat(hevc, w, h);
        e->CallStaticVoidMethod(g_cls, m_onConfig, (jboolean)hevc, w, h, fps, disp, count);
        break;
    }
    case proto::MSG_CURSOR_SHAPE: {
        uint32_t id = r.U32();
        int kind = r.U8(), w = r.U16(), h = r.U16(), pitch = r.U16(), hx = r.U16(), hy = r.U16();
        if (!r.ok() || w <= 0 || h <= 0 || w > 256 || h > 512 || r.left() < (size_t)pitch * h) break;
        if (pitch < (kind == 1 ? (w + 7) / 8 : w * 4) || (kind == 1 && h < 2)) break;  // rows past the end of the message
        auto argb = ToArgb(kind, w, h, pitch, r.cur());
        int outH = (int)(argb.size() / w);
        jintArray arr = e->NewIntArray((jsize)argb.size());
        e->SetIntArrayRegion(arr, 0, (jsize)argb.size(), argb.data());
        e->CallStaticVoidMethod(g_cls, m_onCursorShape, (jint)id, w, outH, hx, hy, arr);
        e->DeleteLocalRef(arr);
        break;
    }
    case proto::MSG_CURSOR_USE:
        e->CallStaticVoidMethod(g_cls, m_onCursorUse, (jint)r.U32());
        break;
    }
    CheckEx(e);
}

static void MakeTransfer() {
    auto t = std::make_shared<Transfer>(
        [](const Writer& w) { g_client->SendMessage(proto::STREAM_BULK, w); }, [] { return g_client->BulkQueued(); },
        Transfer::Callbacks{
            [](const std::string& text) {
                JNIEnv* e = Env();
                jstring s = JStr(e, text);
                e->CallStaticVoidMethod(g_cls, m_onClipText, s);
                e->DeleteLocalRef(s);
                CheckEx(e);
            },
            [](uint32_t clip, const std::vector<RemoteFile>& files, bool push) {
                JNIEnv* e = Env();
                jclass strCls = e->FindClass("java/lang/String");
                jobjectArray paths = e->NewObjectArray((jsize)files.size(), strCls, nullptr);
                jlongArray sizes = e->NewLongArray((jsize)files.size());
                jbooleanArray dirs = e->NewBooleanArray((jsize)files.size());
                for (size_t i = 0; i < files.size(); i++) {
                    jstring s = JStr(e, files[i].relPath);
                    e->SetObjectArrayElement(paths, (jsize)i, s);
                    e->DeleteLocalRef(s);
                    jlong sz = (jlong)files[i].size;
                    jboolean d = files[i].isDir;
                    e->SetLongArrayRegion(sizes, (jsize)i, 1, &sz);
                    e->SetBooleanArrayRegion(dirs, (jsize)i, 1, &d);
                }
                e->CallStaticVoidMethod(g_cls, m_onClipFiles, (jint)clip, paths, sizes, dirs, (jboolean)push);
                e->DeleteLocalRef(paths);
                e->DeleteLocalRef(sizes);
                e->DeleteLocalRef(dirs);
                e->DeleteLocalRef(strCls);
                CheckEx(e);
            },
            {}});
    std::lock_guard<std::mutex> lk(g_xferMu);
    g_xfer = t;
}

static std::shared_ptr<Transfer> Xfer() {
    std::lock_guard<std::mutex> lk(g_xferMu);
    return g_xfer;
}

// ---------------------------------------------------------------- natives

#define JFN(ret, name) extern "C" JNIEXPORT ret JNICALL Java_com_flux_app_Native_##name

// The device public key for a seed: what gets registered in the Google account's device list.
JFN(jbyteArray, publicKey)(JNIEnv* e, jclass, jbyteArray seed) {
    uint8_t s[32];
    e->GetByteArrayRegion(seed, 0, 32, (jbyte*)s);
    Identity id = Identity::FromSeed(s);
    Wipe(s, 32);
    jbyteArray out = e->NewByteArray(32);
    e->SetByteArrayRegion(out, 0, 32, (const jbyte*)id.pk);
    return out;
}

static ClientCaps CurrentCaps() {
    std::lock_guard<std::mutex> lk(g_capsMu);
    ClientCaps c = g_caps;
    c.codecs = proto::CODEC_H264 | (g_hevcSupported ? proto::CODEC_HEVC : 0);
    c.deviceKind = proto::DEVICE_MOBILE;  // hosts can allow phones/tablets separately from PCs
    return c;
}

// Quality settings (設定 page): stored for the next connection and applied to a live one right away.
JFN(void, setQuality)(JNIEnv*, jclass, jint maxW, jint maxH, jint fps, jint maxKbps, jint minKbps, jint mode, jint codecPref,
                      jint flags) {
    {
        std::lock_guard<std::mutex> lk(g_capsMu);
        g_caps.maxW = (uint16_t)maxW;
        g_caps.maxH = (uint16_t)maxH;
        g_caps.fps = (uint16_t)fps;
        g_caps.maxKbps = (uint32_t)maxKbps;
        g_caps.minKbps = (uint32_t)minKbps;
        g_caps.mode = (uint8_t)mode;
        g_caps.codecPref = (uint8_t)codecPref;
        g_caps.flags = (uint8_t)flags;
    }
    g_audio.SetEnabled(!(flags & proto::QF_NO_AUDIO));
    if (g_client) {
        ClientCaps c = CurrentCaps();
        g_client->SetCaps(c);
        if (g_client->State() == ClientState::Connected) g_client->SendQuality(c);
    }
}

JFN(jboolean, init)(JNIEnv* e, jclass, jbyteArray seed, jstring deviceName, jstring server) {
    if (g_client) {
        g_client->Stop();
        delete g_client;
    }
    NetInit();
    uint8_t s[32];
    e->GetByteArrayRegion(seed, 0, 32, (jbyte*)s);
    Identity id = Identity::FromSeed(s);
    if (!g_decoder) {
        g_decoder = new AndroidDecoder();
        g_hevcSupported = AndroidDecoder::HevcSupported();
        g_decoder->onNeedKeyframe = [] {
            if (g_client) g_client->RequestKeyframe();
        };
        g_decoder->onRendered = [](uint64_t captureUs) {
            uint64_t now = NowUs();
            g_latSum += (int64_t)now - g_client->HostToLocalUs(captureUs);
            g_latN++;
            if (now - g_latStart > 1000000) {
                if (g_latN) g_latencyUs = (int)(g_latSum / g_latN);
                g_latSum = g_latN = 0;
                g_latStart = now;
                g_client->ReportDecodeTime(g_decoder->DecodeUs());
            }
        };
        g_decoder->Start();
    }
    ClientCaps caps = CurrentCaps();
    ClientEndpoint::Callbacks cb;
    cb.onState = [](ClientState st, FailReason r) {
        if (st == ClientState::Connected) {
            MakeTransfer();
            g_audio.Reset();
        }
        if (st == ClientState::Failed || st == ClientState::Closed) {
            std::shared_ptr<Transfer> t;
            {
                std::lock_guard<std::mutex> lk(g_xferMu);
                t.swap(g_xfer);
            }
            if (t) t->CancelAll();
        }
        JNIEnv* e = Env();
        jstring s = JStr(e, FailReasonText(r));
        e->CallStaticVoidMethod(g_cls, m_onState, (jint)st, (jint)r, s);
        e->DeleteLocalRef(s);
        CheckEx(e);
    };
    cb.onDiscovered = [](const DiscoveredHost& h) {
        JNIEnv* e = Env();
        jstring a = JStr(e, h.hostId), b = JStr(e, h.name), c = JStr(e, h.addr.Str());
        jbyteArray k = e->NewByteArray(32);
        e->SetByteArrayRegion(k, 0, 32, (const jbyte*)h.identity);
        e->CallStaticVoidMethod(g_cls, m_onDiscovered, a, b, c, k);
        e->DeleteLocalRef(a);
        e->DeleteLocalRef(b);
        e->DeleteLocalRef(c);
        e->DeleteLocalRef(k);
        CheckEx(e);
    };
    cb.onHostKey = [](const uint8_t key[32]) {
        JNIEnv* e = Env();
        jbyteArray k = e->NewByteArray(32);
        e->SetByteArrayRegion(k, 0, 32, (const jbyte*)key);
        e->CallStaticVoidMethod(g_cls, m_onHostKey, k);
        e->DeleteLocalRef(k);
        CheckEx(e);
    };
    cb.onMessage = [](uint8_t stream, const uint8_t* m, size_t n) {
        if (stream == proto::STREAM_BULK) {
            if (auto t = Xfer()) t->OnMessage(m, n);
        } else if (n >= 2) {
            OnControl(m, n);
        }
    };
    cb.onFrame = [](VideoAssembler::Frame&& f) { g_decoder->Submit(std::move(f.data), (f.flags & proto::VF_KEY) != 0, f.captureUs); };
    cb.onFast = [](const uint8_t* p, size_t n) {
        if (n >= 6 && p[0] == proto::FAST_AUDIO) {
            g_audio.OnPacket(p + 1, n - 1);
            return;
        }
        if (n >= 6 && p[0] == proto::FAST_CURSOR) {
            JNIEnv* e = Env();
            e->CallStaticVoidMethod(g_cls, m_onCursorPos, (jint)Get16(p + 1), (jint)Get16(p + 3), (jboolean)(p[5] != 0));
            CheckEx(e);
        }
    };
    g_client = new ClientEndpoint();
    return g_client->Start(id, CStr(e, deviceName), CStr(e, server), caps, cb);
}

JFN(jboolean, hevcSupported)(JNIEnv*, jclass) { return g_hevcSupported; }
JFN(void, discover)(JNIEnv*, jclass) {
    if (g_client) g_client->Discover();
}

// Signed control: this phone's certificate bundle, handed to every computer it connects to (set before connect()).
static std::mutex g_bundleMu;
static std::string g_bundle;

JFN(void, connect)(JNIEnv* e, jclass, jstring hostId, jstring direct, jstring password, jboolean remember, jboolean forceRelay, jbyteArray pinned) {
    if (!g_client) return;
    ConnectTarget t;
    t.hostId = CStr(e, hostId);
    t.direct = CStr(e, direct);
    t.password = CStr(e, password);
    {
        std::lock_guard<std::mutex> lk(g_bundleMu);
        t.trustBundle = g_bundle;
    }
    t.rememberDevice = remember;
    t.forceRelay = forceRelay;
    if (pinned && e->GetArrayLength(pinned) == 32) {
        t.hasPinnedKey = true;
        e->GetByteArrayRegion(pinned, 0, 32, (jbyte*)t.pinnedKey);
    }
    g_client->Connect(t);
}

// Back in front: a static host desktop sends nothing new, so ask for a fresh full picture now.
JFN(void, refresh)(JNIEnv*, jclass) {
    if (g_client && g_client->State() == ClientState::Connected) g_client->RequestKeyframe();
}

JFN(void, disconnect)(JNIEnv*, jclass) {
    if (g_client) g_client->Disconnect();
}

JFN(void, setSurface)(JNIEnv* e, jclass, jobject surface) {
    if (g_decoder) g_decoder->SetWindow(surface ? ANativeWindow_fromSurface(e, surface) : nullptr);
}

static void SendControl(const Writer& w) {
    if (g_client) g_client->SendMessage(proto::STREAM_CONTROL, w);
}

JFN(void, key)(JNIEnv*, jclass, jint scan, jboolean ext, jboolean down) {
    Writer w;
    w.U16(proto::MSG_KEY).U16((uint16_t)scan).U8((down ? 1 : 0) | (ext ? 2 : 0));
    SendControl(w);
}
JFN(void, text)(JNIEnv* e, jclass, jstring s) {
    Writer w;
    std::string t = CStr(e, s);
    w.U16(proto::MSG_TEXT).Bytes(t.data(), t.size());
    SendControl(w);
}
JFN(void, mouseAbs)(JNIEnv*, jclass, jint x, jint y) {
    Writer w;
    w.U16(proto::MSG_MOUSE_ABS).U16((uint16_t)x).U16((uint16_t)y);
    SendControl(w);
}
JFN(void, mouseRel)(JNIEnv*, jclass, jint dx, jint dy) {
    Writer w;
    w.U16(proto::MSG_MOUSE_REL).I16((int16_t)dx).I16((int16_t)dy);
    SendControl(w);
}
JFN(void, mouseButton)(JNIEnv*, jclass, jint b, jboolean down) {
    Writer w;
    w.U16(proto::MSG_MOUSE_BTN).U8((uint8_t)b).U8(down ? 1 : 0);
    SendControl(w);
}
JFN(void, wheel)(JNIEnv*, jclass, jint v, jint h) {
    Writer w;
    w.U16(proto::MSG_WHEEL).I16((int16_t)v).I16((int16_t)h);
    SendControl(w);
}
JFN(void, ctrlAltDel)(JNIEnv*, jclass) {
    Writer w;
    w.U16(proto::MSG_CTRL_ALT_DEL);
    SendControl(w);
}
JFN(void, setDisplay)(JNIEnv*, jclass, jint d) {
    Writer w;
    w.U16(proto::MSG_SET_DISPLAY).U8((uint8_t)d);
    SendControl(w);
}
JFN(void, gamepadAttach)(JNIEnv*, jclass, jint pad, jboolean on) {
    Writer w;
    w.U16(proto::MSG_GAMEPAD_ATTACH).U8((uint8_t)pad).U8(on ? 1 : 0);
    SendControl(w);
}
static std::atomic<uint32_t> g_padSeq{0};
JFN(void, gamepad)(JNIEnv*, jclass, jint pad, jint buttons, jint lt, jint rt, jint lx, jint ly, jint rx, jint ry) {
    if (!g_client) return;
    Writer w;
    w.U8(proto::FAST_GAMEPAD).U8((uint8_t)pad).U32(++g_padSeq).U16((uint16_t)buttons).U8((uint8_t)lt).U8((uint8_t)rt)
        .I16((int16_t)lx).I16((int16_t)ly).I16((int16_t)rx).I16((int16_t)ry);
    g_client->SendFast(w);
}

JFN(void, offerText)(JNIEnv* e, jclass, jstring s) {
    if (auto t = Xfer()) t->OfferText(CStr(e, s));
}

// Push files from the phone: Java reads them (content:// URIs) through readFile(token, ...).
JFN(jboolean, pushFiles)(JNIEnv* e, jclass, jobjectArray names, jlongArray sizes, jintArray tokens) {
    auto t = Xfer();
    if (!t) return false;
    jsize n = e->GetArrayLength(names);
    std::vector<OutFile> files;
    for (jsize i = 0; i < n; i++) {
        OutFile f;
        f.relPath = CStr(e, (jstring)e->GetObjectArrayElement(names, i));
        jlong sz;
        jint tok;
        e->GetLongArrayRegion(sizes, i, 1, &sz);
        e->GetIntArrayRegion(tokens, i, 1, &tok);
        f.size = (uint64_t)sz;
        f.mtime = (uint64_t)time(nullptr);
        f.read = [tok](uint64_t off, uint8_t* buf, size_t len) -> int64_t {
            JNIEnv* env = Env();
            jbyteArray arr = env->NewByteArray((jsize)len);
            jint got = env->CallStaticIntMethod(g_cls, m_readFile, tok, (jlong)off, arr, (jint)len);
            CheckEx(env);
            if (got > 0) env->GetByteArrayRegion(arr, 0, got, (jbyte*)buf);
            env->DeleteLocalRef(arr);
            return got;
        };
        files.push_back(std::move(f));
    }
    t->OfferFiles(std::move(files), true);
    return true;
}

// Blocking: download one file the host offered into an already-open file descriptor.
JFN(jboolean, download)(JNIEnv*, jclass, jint clip, jint index, jlong size, jint fd) {
    auto t = Xfer();
    if (!t) return false;
    bool ok = t->Download((uint32_t)clip, (uint32_t)index, (uint64_t)size, [fd](const uint8_t* p, size_t n) {
        while (n > 0) {
            ssize_t w = write(fd, p, n);
            if (w <= 0) return false;
            p += w;
            n -= (size_t)w;
        }
        return true;
    });
    return ok;
}

JFN(void, pushDone)(JNIEnv*, jclass, jint clip) {
    if (auto t = Xfer()) t->NotifyPushDone((uint32_t)clip);
}

JFN(jdoubleArray, stats)(JNIEnv* e, jclass) {
    double v[7]{};
    if (g_client) {
        auto s = g_client->GetStats();
        v[0] = s.fps;
        v[1] = s.mbps;
        v[2] = s.rttUs / 1000.0;
        v[3] = g_latencyUs / 1000.0;
        v[4] = s.lossPct;
        v[5] = g_decoder ? g_decoder->DecodeUs() / 1000.0 : 0;
        v[6] = s.path.find("relay") != std::string::npos ? 1 : 0;
    }
    jdoubleArray arr = e->NewDoubleArray(7);
    e->SetDoubleArrayRegion(arr, 0, 7, v);
    return arr;
}

JFN(jstring, path)(JNIEnv* e, jclass) { return JStr(e, g_client ? g_client->GetStats().path : std::string()); }

// ---------------------------------------------------------------- signed control (core/trust.h)
#include "trust.h"

static trust::Store TrustStoreOf(JNIEnv* e, jstring rootHex, jobjectArray certs, jobjectArray revokes) {
    trust::Store st;
    uint8_t r[32];
    if (rootHex && FromHex(CStr(e, rootHex), r, 32)) st.SetRoot(r);
    std::string text;
    for (int i = 0; certs && i < e->GetArrayLength(certs); i++) {
        auto s = (jstring)e->GetObjectArrayElement(certs, i);
        text += "c " + CStr(e, s) + "\n";
        e->DeleteLocalRef(s);
    }
    for (int i = 0; revokes && i < e->GetArrayLength(revokes); i++) {
        auto s = (jstring)e->GetObjectArrayElement(revokes, i);
        text += "v " + CStr(e, s) + "\n";
        e->DeleteLocalRef(s);
    }
    st.Load(text);  // verifies every signature
    return st;
}

// Is `subjectHex` validly certified for `role` under the pinned root?
JFN(jboolean, trustValid)(JNIEnv* e, jclass, jstring rootHex, jobjectArray certs, jobjectArray revokes, jstring subjectHex, jint role) {
    trust::Store st = TrustStoreOf(e, rootHex, certs, revokes);
    return st.ValidHex(CStr(e, subjectHex), (uint8_t)role) ? JNI_TRUE : JNI_FALSE;
}

// Every subject validly certified for `role` (e.g. the controllers a phone in controlled mode accepts).
JFN(jobjectArray, trustSubjects)(JNIEnv* e, jclass, jstring rootHex, jobjectArray certs, jobjectArray revokes, jint role) {
    trust::Store st = TrustStoreOf(e, rootHex, certs, revokes);
    std::vector<std::string> out;
    for (auto& c : st.All())
        if (c.role == role && st.Valid(c.subject, c.role)) {
            std::string h = Hex(c.subject, 32);
            if (std::find(out.begin(), out.end(), h) == out.end()) out.push_back(h);
        }
    jobjectArray a = e->NewObjectArray((jsize)out.size(), e->FindClass("java/lang/String"), nullptr);
    for (size_t i = 0; i < out.size(); i++) {
        jstring s = e->NewStringUTF(out[i].c_str());
        e->SetObjectArrayElement(a, (jsize)i, s);
        e->DeleteLocalRef(s);
    }
    return a;
}

// The certificates and revocations worth keeping (some chain from the root leads to their issuer), as "c <hex>" / "v <hex>".
JFN(jobjectArray, trustPrune)(JNIEnv* e, jclass, jstring rootHex, jobjectArray certs, jobjectArray revokes) {
    trust::Store st = TrustStoreOf(e, rootHex, certs, revokes);
    st.Prune();
    std::vector<std::string> out;
    for (auto& c : st.All()) out.push_back("c " + c.Encode());
    for (auto& r : st.Revokes()) out.push_back("v " + r.Encode());
    jobjectArray a = e->NewObjectArray((jsize)out.size(), e->FindClass("java/lang/String"), nullptr);
    for (size_t i = 0; i < out.size(); i++) {
        jstring s = e->NewStringUTF(out[i].c_str());
        e->SetObjectArrayElement(a, (jsize)i, s);
        e->DeleteLocalRef(s);
    }
    return a;
}

// A root announcement: {root hex, signer hex} if its signature is valid, else null.
JFN(jobjectArray, trustRootNote)(JNIEnv* e, jclass, jstring note) {
    trust::RootNote n;
    if (!trust::RootNote::Decode(CStr(e, note), &n) || !n.Valid()) return nullptr;
    jobjectArray a = e->NewObjectArray(2, e->FindClass("java/lang/String"), nullptr);
    jstring r = e->NewStringUTF(Hex(n.root, 32).c_str()), s = e->NewStringUTF(Hex(n.signer, 32).c_str());
    e->SetObjectArrayElement(a, 0, r);
    e->SetObjectArrayElement(a, 1, s);
    return a;
}

JFN(jstring, trustCode)(JNIEnv* e, jclass, jint kind, jstring subjectHex, jstring hostHex, jstring rootHex) {
    uint8_t s[32]{}, h[32]{}, r[32]{};
    FromHex(CStr(e, subjectHex), s, 32);
    FromHex(CStr(e, hostHex), h, 32);
    FromHex(CStr(e, rootHex), r, 32);
    return e->NewStringUTF(trust::ApprovalCode((uint8_t)kind, s, h, r).c_str());
}

// Hash("rrc-owner-v1" + Google sub): which account a build's compiled-in trust root belongs to.
JFN(jstring, trustOwnerHash)(JNIEnv* e, jclass, jstring sub) {
    std::string m = "rrc-owner-v1" + CStr(e, sub);
    uint8_t h[32];
    Hash(m.data(), m.size(), h, 32);
    return e->NewStringUTF(Hex(h, 32).c_str());
}

// root + this device's certificate chain + revocations (trust::MakeBundle), "" if it is no controller; and remember it
// for the next connect().
JFN(jstring, trustBundle)(JNIEnv* e, jclass, jstring rootHex, jobjectArray certs, jobjectArray revokes, jstring subjectHex) {
    std::string b;
    uint8_t s[32];
    if (FromHex(CStr(e, subjectHex), s, 32)) {
        trust::Store st = TrustStoreOf(e, rootHex, certs, revokes);
        b = trust::MakeBundle(st, s);
    }
    {
        std::lock_guard<std::mutex> lk(g_bundleMu);
        g_bundle = b;
    }
    return e->NewStringUTF(b.c_str());
}
