// JNI bridge for "controlled mode": this phone is a host. The Java side captures the screen (MediaProjection),
// encodes it (MediaCodec) and hands the frames here; the shared core host does the networking, FEC, encryption
// and authentication exactly as on a PC. Controls coming back are handed to Java as raw CONTROL messages.
#include "host.h"
#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <set>

using namespace flux;

static JavaVM* g_hvm;
static jclass g_hcls;
static jmethodID m_hClient, m_hMsg, m_hLoss, m_hBitrate, m_hUntrusted;
static pthread_key_t g_hDetachKey;
static pthread_once_t g_hOnce = PTHREAD_ONCE_INIT;

static HostEndpoint* g_host;
static std::mutex g_hostMu;
static std::mutex g_trustMu;
static std::set<std::string> g_trust;  // hex public keys of the account's registered devices
static std::atomic<uint32_t> g_frameId{0};

static void MakeKey() { pthread_key_create(&g_hDetachKey, [](void*) { g_hvm->DetachCurrentThread(); }); }

static JNIEnv* HEnv() {
    pthread_once(&g_hOnce, MakeKey);
    JNIEnv* env = nullptr;
    if (g_hvm->GetEnv((void**)&env, JNI_VERSION_1_6) == JNI_OK) return env;
    g_hvm->AttachCurrentThread(&env, nullptr);
    pthread_setspecific(g_hDetachKey, env);
    return env;
}

static std::string HexOf(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

static std::string JS(JNIEnv* e, jstring s) {
    if (!s) return {};
    const char* c = e->GetStringUTFChars(s, nullptr);
    std::string out = c ? c : "";
    if (c) e->ReleaseStringUTFChars(s, c);
    return out;
}

static void SetTrust(JNIEnv* e, jobjectArray arr) {
    std::lock_guard<std::mutex> lk(g_trustMu);
    g_trust.clear();
    jsize n = arr ? e->GetArrayLength(arr) : 0;
    for (jsize i = 0; i < n; i++) {
        jstring s = (jstring)e->GetObjectArrayElement(arr, i);
        g_trust.insert(JS(e, s));
        e->DeleteLocalRef(s);
    }
}

extern "C" {

JNIEXPORT jboolean JNICALL Java_com_flux_app_Native_hostStart(JNIEnv* e, jclass cls, jbyteArray seed, jstring name, jstring hostId,
                                                              jstring server, jstring version, jobjectArray trusted) {
    e->GetJavaVM(&g_hvm);
    if (!g_hcls) {
        g_hcls = (jclass)e->NewGlobalRef(cls);
        m_hClient = e->GetStaticMethodID(cls, "onHostClient", "(ILjava/lang/String;Z)V");
        m_hMsg = e->GetStaticMethodID(cls, "onHostMsg", "(I[B)V");
        m_hLoss = e->GetStaticMethodID(cls, "onHostLoss", "(I)V");
        m_hBitrate = e->GetStaticMethodID(cls, "onHostBitrate", "(I)V");
        m_hUntrusted = e->GetStaticMethodID(cls, "onHostUntrusted", "()V");
    }
    std::lock_guard<std::mutex> lk(g_hostMu);
    if (g_host) return JNI_TRUE;
    uint8_t s[32];
    if (e->GetArrayLength(seed) != 32) return JNI_FALSE;
    e->GetByteArrayRegion(seed, 0, 32, (jbyte*)s);
    SetTrust(e, trusted);

    HostConfig cfg;
    cfg.hostId = JS(e, hostId);
    cfg.name = JS(e, name);
    cfg.identity = Identity::FromSeed(s);
    RandomBytes((uint8_t*)&cfg.pwSalt, sizeof cfg.pwSalt);
    cfg.password = "";
    cfg.server = JS(e, server);
    cfg.allowPassword = false;  // always locked to the signed-in account's devices
    cfg.lanTrust = false;
    cfg.startKbps = 20000;
    cfg.maxKbps = 60000;
    cfg.version = JS(e, version);
    cfg.kind = 1;

    HostEndpoint::Callbacks cb;
    cb.isTrusted = [](const uint8_t pk[32]) {
        std::string hex = HexOf(pk, 32);
        {
            std::lock_guard<std::mutex> lk(g_trustMu);
            if (g_trust.count(hex)) return true;
        }
        JNIEnv* env = HEnv();  // unknown device: the account's list may have just changed -- have Java refresh it
        env->CallStaticVoidMethod(g_hcls, m_hUntrusted);
        if (env->ExceptionCheck()) env->ExceptionClear();
        return false;
    };
    cb.addTrusted = [](const uint8_t*, const std::string&) {};
    cb.onClientJoined = [](const HostEndpoint::ClientInfo& ci) {
        JNIEnv* env = HEnv();
        // The name comes from the other side: NewStringUTF aborts the app on bytes that are not valid (modified) UTF-8.
        std::string safe;
        for (size_t i = 0; i < ci.name.size();) {
            unsigned char c = (unsigned char)ci.name[i];
            size_t len = c >= 0x20 && c < 0x7f ? 1 : c >= 0xc2 && c < 0xe0 ? 2 : c >= 0xe0 && c < 0xf0 ? 3 : 0;
            bool ok = len && i + len <= ci.name.size();
            for (size_t k = 1; ok && k < len; k++) ok = ((unsigned char)ci.name[i + k] & 0xc0) == 0x80;
            if (ok) safe.append(ci.name, i, len);
            else safe += '?';
            i += ok ? len : 1;
        }
        jstring n = env->NewStringUTF(safe.c_str());
        env->CallStaticVoidMethod(g_hcls, m_hClient, (jint)ci.connId, n, (jboolean)((ci.caps.flags & proto::QF_NO_VIDEO) == 0));
        env->DeleteLocalRef(n);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };
    cb.onClientLeft = [](uint32_t id) {
        JNIEnv* env = HEnv();
        env->CallStaticVoidMethod(g_hcls, m_hClient, (jint)id, (jstring) nullptr, (jboolean)JNI_FALSE);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };
    cb.onMessage = [](uint32_t id, uint8_t stream, const uint8_t* m, size_t n) {
        if (stream != proto::STREAM_CONTROL || n < 2) return;
        JNIEnv* env = HEnv();
        jbyteArray a = env->NewByteArray((jsize)n);
        env->SetByteArrayRegion(a, 0, (jsize)n, (const jbyte*)m);
        env->CallStaticVoidMethod(g_hcls, m_hMsg, (jint)id, a);
        env->DeleteLocalRef(a);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };
    cb.onLoss = [](uint32_t, uint32_t first) {
        JNIEnv* env = HEnv();
        env->CallStaticVoidMethod(g_hcls, m_hLoss, (jint)first);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };
    cb.onBitrate = [](uint32_t kbps) {
        JNIEnv* env = HEnv();
        env->CallStaticVoidMethod(g_hcls, m_hBitrate, (jint)kbps);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };
    cb.onFast = [](uint32_t, const uint8_t*, size_t) {};

    auto* h = new HostEndpoint();
    h->SetAccessPolicy(false, false);
    h->SetAllowedDeviceKinds(true, true);
    if (!h->Start(cfg, cb)) {
        delete h;
        return JNI_FALSE;
    }
    g_host = h;
    __android_log_print(ANDROID_LOG_INFO, "Flux", "phone host started on port %u", (unsigned)h->Port());
    return JNI_TRUE;
}

JNIEXPORT void JNICALL Java_com_flux_app_Native_hostSetTrusted(JNIEnv* e, jclass, jobjectArray trusted) { SetTrust(e, trusted); }

JNIEXPORT void JNICALL Java_com_flux_app_Native_hostStop(JNIEnv*, jclass) {
    HostEndpoint* h;
    {
        std::lock_guard<std::mutex> lk(g_hostMu);
        h = g_host;
        g_host = nullptr;  // callbacks running on the host thread may call back in: don't hold the lock while it stops
    }
    if (!h) return;
    h->Stop();
    delete h;
}

JNIEXPORT jint JNICALL Java_com_flux_app_Native_hostPort(JNIEnv*, jclass) {
    std::lock_guard<std::mutex> lk(g_hostMu);
    return g_host ? g_host->Port() : 0;
}

// One encoded access unit (Annex-B H.264, SPS/PPS already in front of every key frame).
JNIEXPORT void JNICALL Java_com_flux_app_Native_hostVideo(JNIEnv* e, jclass, jbyteArray data, jint len, jboolean key) {
    std::lock_guard<std::mutex> lk(g_hostMu);
    if (!g_host) return;
    std::vector<uint8_t> buf((size_t)len);
    e->GetByteArrayRegion(data, 0, len, (jbyte*)buf.data());
    uint8_t flags = key ? proto::VF_KEY : 0;
    g_host->SendVideo(EncodedFrame{buf.data(), buf.size(), ++g_frameId, flags, 0, NowUs()});
}

// A ready-made CONTROL message ([u16 type][...], little endian) to one client (connId 0 = all).
JNIEXPORT void JNICALL Java_com_flux_app_Native_hostControl(JNIEnv* e, jclass, jint connId, jbyteArray msg) {
    std::lock_guard<std::mutex> lk(g_hostMu);
    if (!g_host) return;
    jsize n = e->GetArrayLength(msg);
    std::vector<uint8_t> buf((size_t)n);
    e->GetByteArrayRegion(msg, 0, n, (jbyte*)buf.data());
    Writer w;
    w.Bytes(buf.data(), buf.size());
    g_host->SendMessage((uint32_t)connId, proto::STREAM_CONTROL, w);
}

JNIEXPORT void JNICALL Java_com_flux_app_Native_hostSetQuality(JNIEnv*, jclass, jint connId, jint maxKbps) {
    std::lock_guard<std::mutex> lk(g_hostMu);
    if (g_host) g_host->SetQuality((uint32_t)connId, (uint32_t)maxKbps, false, 0);
}

}  // extern "C"
