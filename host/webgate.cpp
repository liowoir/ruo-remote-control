#include "webgate.h"
#include "../core/platform.h"
#include "../win/winutil.h"
#include <algorithm>
#include <opus.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

namespace flux {

namespace {

constexpr int kResIndex = 301, kResIcon180 = 302, kResIcon512 = 303;
constexpr size_t kMaxClients = 4;
constexpr size_t kMaxMessage = 8 * 1024 * 1024;
constexpr size_t kMaxLogin = 4096;  // the first message (browser token + password)
constexpr int kMaxConnections = 64;  // open connections of any kind

// ---------------------------------------------------------------- SHA-1 + base64 (WebSocket handshake only)
struct Sha1 {
    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    uint8_t buf[64];
    size_t n = 0;
    uint64_t total = 0;
    static uint32_t rol(uint32_t v, int b) { return (v << b) | (v >> (32 - b)); }
    void block(const uint8_t* p) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[i * 4] << 24 | p[i * 4 + 1] << 16 | p[i * 4 + 2] << 8 | p[i * 4 + 3];
        for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            uint32_t t = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30); b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    void add(const uint8_t* p, size_t len) {
        total += len;
        while (len) {
            size_t take = std::min(len, 64 - n);
            memcpy(buf + n, p, take);
            n += take; p += take; len -= take;
            if (n == 64) { block(buf); n = 0; }
        }
    }
    void finish(uint8_t out[20]) {
        uint64_t bits = total * 8;
        uint8_t pad = 0x80;
        add(&pad, 1);
        uint8_t z = 0;
        while (n != 56) add(&z, 1);
        uint8_t l[8];
        for (int i = 0; i < 8; i++) l[i] = (uint8_t)(bits >> (56 - 8 * i));
        add(l, 8);
        for (int i = 0; i < 5; i++) { out[i * 4] = h[i] >> 24; out[i * 4 + 1] = h[i] >> 16; out[i * 4 + 2] = h[i] >> 8; out[i * 4 + 3] = (uint8_t)h[i]; }
    }
};

std::string Base64(const uint8_t* p, size_t n) {
    static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string o;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = p[i] << 16 | (i + 1 < n ? p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        o += t[v >> 18 & 63];
        o += t[v >> 12 & 63];
        o += i + 1 < n ? t[v >> 6 & 63] : '=';
        o += i + 2 < n ? t[v & 63] : '=';
    }
    return o;
}

std::string Lower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

std::string Trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}

std::string JsonEsc(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}

bool SendAll(SOCKET s, const void* data, size_t n) {
    const char* p = (const char*)data;
    while (n) {
        int r = send(s, p, (int)std::min<size_t>(n, 1 << 20), 0);
        if (r <= 0) return false;
        p += r;
        n -= (size_t)r;
    }
    return true;
}

bool RecvAll(SOCKET s, void* data, size_t n) {
    char* p = (char*)data;
    while (n) {
        int r = recv(s, p, (int)n, 0);
        if (r <= 0) return false;
        p += r;
        n -= (size_t)r;
    }
    return true;
}

// One WebSocket frame header (server -> client, unmasked).
size_t FrameHeader(uint8_t op, size_t len, uint8_t* h) {
    h[0] = 0x80 | op;
    if (len < 126) { h[1] = (uint8_t)len; return 2; }
    if (len <= 0xffff) { h[1] = 126; h[2] = (uint8_t)(len >> 8); h[3] = (uint8_t)len; return 4; }
    h[1] = 127;
    for (int i = 0; i < 8; i++) h[2 + i] = (uint8_t)((uint64_t)len >> (56 - 8 * i));
    return 10;
}

// Reads one complete WebSocket message (reassembling fragments, answering pings is the caller's business via op).
// Returns false on close / error. op = 2 binary, 1 text, 9 ping, 10 pong, 8 close.
bool ReadMessage(SOCKET s, uint8_t* op, std::vector<uint8_t>* out, bool* timedOut, size_t maxLen = kMaxMessage) {
    out->clear();
    *timedOut = false;
    bool first = true;
    for (;;) {
        uint8_t h[2];
        int r = recv(s, (char*)h, 1, 0);
        if (r <= 0) {
            *timedOut = WSAGetLastError() == WSAETIMEDOUT;
            return false;
        }
        if (!RecvAll(s, h + 1, 1)) return false;
        bool fin = h[0] & 0x80;
        uint8_t o = h[0] & 15;
        bool masked = h[1] & 0x80;
        uint64_t len = h[1] & 0x7f;
        if (len == 126) { uint8_t b[2]; if (!RecvAll(s, b, 2)) return false; len = b[0] << 8 | b[1]; }
        else if (len == 127) { uint8_t b[8]; if (!RecvAll(s, b, 8)) return false; len = 0; for (int i = 0; i < 8; i++) len = len << 8 | b[i]; }
        uint8_t mask[4] = {};
        if (masked && !RecvAll(s, mask, 4)) return false;
        if (len > maxLen || out->size() + len > maxLen) return false;
        size_t at = out->size();
        out->resize(at + (size_t)len);
        if (len && !RecvAll(s, out->data() + at, (size_t)len)) return false;
        if (masked)
            for (size_t i = 0; i < len; i++) (*out)[at + i] ^= mask[i & 3];
        if (first) *op = o;
        if (o >= 8) {  // control frames are never fragmented; they may interleave, but we only keep this one
            *op = o;
            return true;
        }
        first = false;
        if (fin) return true;
    }
}

std::wstring TailscaleExe() {
    const wchar_t* c[] = {L"C:\\Program Files\\Tailscale\\tailscale.exe", L"C:\\Program Files (x86)\\Tailscale\\tailscale.exe"};
    for (auto p : c)
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) return p;
    return L"";  // never by bare name: this process is elevated and its own folder is searched first
}

// "https://pc.tailnet.ts.net:8443" / "pc.tailnet.ts.net:8443" -> is it a tailnet name?
bool TailnetName(std::string s) {
    s = Lower(s);
    if (s.compare(0, 8, "https://") == 0) s = s.substr(8);
    s = s.substr(0, s.find(':'));
    for (char c : s)
        if (!isalnum((unsigned char)c) && c != '.' && c != '-') return false;
    return s.size() > 7 && s.compare(s.size() - 7, 7, ".ts.net") == 0;
}

// Runs the Tailscale CLI hidden and returns its stdout (empty on failure).
std::string RunTailscale(const std::wstring& args, DWORD timeoutMs, DWORD* exitCode = nullptr) {
    std::wstring exe = TailscaleExe();
    if (exe.empty()) return {};
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return {};
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{sizeof si};
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    std::wstring line = L"\"" + exe + L"\" " + args;
    if (!CreateProcessW(nullptr, line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return {};
    }
    CloseHandle(wr);
    std::string out;
    std::thread reader([&] {
        char b[4096];
        DWORD n;
        while (ReadFile(rd, b, sizeof b, &n, nullptr) && n) out.append(b, n);
    });
    DWORD w = WaitForSingleObject(pi.hProcess, timeoutMs);
    if (w == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    if (exitCode) *exitCode = code;
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    reader.join();
    CloseHandle(rd);
    return out;
}

bool LoadRes(int id, const void** p, DWORD* n) {
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!r) return false;
    HGLOBAL g = LoadResource(nullptr, r);
    if (!g) return false;
    *p = LockResource(g);
    *n = SizeofResource(nullptr, r);
    return *p && *n;
}

// ---------------------------------------------------------------- H.264: Annex-B -> AVCC
struct Au {
    std::vector<uint8_t> avcc;  // 4-byte length prefixed NAL units, without SPS/PPS/AUD
    std::vector<uint8_t> sps, pps;
    bool idr = false;
};

Au ParseAnnexB(const uint8_t* d, size_t n) {
    Au au;
    std::vector<std::pair<size_t, size_t>> nals;  // offset, length
    size_t i = 0, start = 0;
    bool have = false;
    while (i + 2 < n) {
        if (d[i] == 0 && d[i + 1] == 0 && d[i + 2] == 1) {
            if (have) {
                size_t end = i;
                while (end > start && d[end - 1] == 0) end--;  // trailing zero of a 4-byte start code
                nals.push_back({start, end - start});
            }
            start = i + 3;
            have = true;
            i += 3;
        } else {
            i++;
        }
    }
    if (have && start < n) nals.push_back({start, n - start});
    for (auto& [off, len] : nals) {
        if (!len) continue;
        int t = d[off] & 31;
        if (t == 7) au.sps.assign(d + off, d + off + len);
        else if (t == 8) au.pps.assign(d + off, d + off + len);
        else if (t == 9) continue;
        else {
            if (t == 5) au.idr = true;
            uint8_t l[4] = {(uint8_t)(len >> 24), (uint8_t)(len >> 16), (uint8_t)(len >> 8), (uint8_t)len};
            au.avcc.insert(au.avcc.end(), l, l + 4);
            au.avcc.insert(au.avcc.end(), d + off, d + off + len);
        }
    }
    return au;
}

}  // namespace

// ================================================================ WebGate

WebGate::Client::~Client() {
    if (opus) opus_decoder_destroy(opus);
}

bool WebGate::Start(uint16_t port, Hooks h) {
    h_ = std::move(h);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    BOOL yes = TRUE;
    // (SO_REUSEADDR on Windows would let another program bind the same port and take the browsers over.)
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&yes, sizeof yes);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);  // only `tailscale serve` (and this PC) can reach it
    if (bind(s, (sockaddr*)&a, sizeof a) != 0 || listen(s, 16) != 0) {
        FWARN("web: cannot listen on 127.0.0.1:%u (%d)", port, WSAGetLastError());
        closesocket(s);
        return false;
    }
    listen_ = s;
    running_ = true;
    accept_ = std::thread([this] { AcceptLoop(); });
    return true;
}

void WebGate::Stop() {
    if (!running_.exchange(false)) return;
    if (listen_ != ~(uintptr_t)0) closesocket((SOCKET)listen_);
    if (accept_.joinable()) accept_.join();
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& [id, c] : clients_) {
            c->dead = true;
            c->cv.notify_all();
            if (c->sock != ~(uintptr_t)0) shutdown((SOCKET)c->sock, SD_BOTH);
        }
    }
    for (int i = 0; i < 100 && active_ > 0; i++) Sleep(50);
}

size_t WebGate::Count() {
    std::lock_guard<std::mutex> lk(mu_);
    size_t n = 0;
    for (auto& [id, c] : clients_)
        if (c->authed) n++;
    return n;
}

void WebGate::AcceptLoop() {
    while (running_) {
        sockaddr_in from{};
        int fl = sizeof from;
        SOCKET s = accept((SOCKET)listen_, (sockaddr*)&from, &fl);
        if (s == INVALID_SOCKET) {
            if (!running_) break;
            Sleep(20);
            continue;
        }
        if (active_ >= kMaxConnections) {
            closesocket(s);
            continue;
        }
        auto c = std::make_shared<Client>();
        c->sock = s;
        active_++;
        std::thread([this, c] {
            Serve(c);
            active_--;
        }).detach();
    }
}

std::vector<std::shared_ptr<WebGate::Client>> WebGate::Snapshot(uint32_t id) {
    std::vector<std::shared_ptr<Client>> out;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [cid, c] : clients_)
        if (c->authed && !c->dead && (id == 0 || id == cid)) out.push_back(c);
    return out;
}

bool WebGate::Authorize(const std::string& tsUserRaw, const std::string& password, int* reason) {
    Policy p = h_.policy ? h_.policy() : Policy{};
    if (!p.enabled) { *reason = 5; return false; }
    std::string u = Lower(Trim(tsUserRaw));
    bool tsOk = false;
    if (!u.empty()) {
        if (p.owned && u == Lower(p.ownerEmail)) tsOk = true;
        for (auto& x : p.users)
            if (Lower(Trim(x)) == u) tsOk = true;
    }
    if (tsOk) return true;
    if (p.owned || p.password.empty()) {  // a PC locked to an account never takes passwords
        *reason = p.owned ? 2 : 1;
        return false;
    }
    if (password.empty()) { *reason = 1; return false; }
    uint64_t now = NowUs();
    {
        std::lock_guard<std::mutex> lk(failMu_);
        if (now < blockedUntilUs_) { *reason = 3; return false; }
    }
    bool ok = password.size() == p.password.size();
    unsigned diff = 0;
    for (size_t i = 0; i < password.size() && i < p.password.size(); i++) diff |= (unsigned char)(password[i] ^ p.password[i]);
    ok = ok && diff == 0;
    if (!ok) {
        std::lock_guard<std::mutex> lk(failMu_);
        failUs_.push_back(now);
        failUs_.erase(std::remove_if(failUs_.begin(), failUs_.end(), [&](uint64_t t) { return now - t > 600000000ull; }), failUs_.end());
        if (failUs_.size() >= 5) blockedUntilUs_ = now + 60000000ull;
        *reason = 1;
        return false;
    }
    return true;
}

void WebGate::Enqueue(Client& c, std::vector<uint8_t>&& data, bool video) {
    {
        std::lock_guard<std::mutex> lk(c.mu);
        c.queuedBytes += data.size();
        if (video) { c.videoBytes += data.size(); c.videoFrames++; }
        c.q.push_back(Msg{std::move(data), video, 2});
    }
    c.cv.notify_one();
}

void WebGate::WriterLoop(std::shared_ptr<Client> c) {
    SOCKET s = (SOCKET)c->sock;
    uint8_t hdr[10];
    while (!c->dead) {
        Msg m;
        bool haveMsg = false;
        std::vector<uint8_t> cur;
        {
            std::unique_lock<std::mutex> lk(c->mu);
            c->cv.wait_for(lk, std::chrono::milliseconds(500), [&] { return c->dead || !c->q.empty() || c->cursorDirty; });
            if (c->dead) break;
            if (c->cursorDirty) {
                cur = std::move(c->cursor);
                c->cursorDirty = false;
            } else if (!c->q.empty()) {
                m = std::move(c->q.front());
                c->q.pop_front();
                c->queuedBytes -= std::min(c->queuedBytes, m.data.size());
                if (m.video) {
                    c->videoBytes -= std::min(c->videoBytes, m.data.size());
                    if (c->videoFrames) c->videoFrames--;
                }
                haveMsg = true;
            } else {
                continue;
            }
        }
        const std::vector<uint8_t>& d = haveMsg ? m.data : cur;
        uint8_t op = haveMsg ? m.op : 2;
        size_t hl = FrameHeader(op, d.size(), hdr);
        if (!SendAll(s, hdr, hl) || (!d.empty() && !SendAll(s, d.data(), d.size()))) {
            c->dead = true;
            shutdown(s, SD_BOTH);
            break;
        }
        if (op == 8) break;
    }
}

void WebGate::UpdateBitrate() {
    uint32_t k = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& [id, c] : clients_)
            if (c->authed && !c->dead) k = k ? std::min(k, c->kbps) : c->kbps;
    }
    if (h_.bitrate) h_.bitrate(k);
}

void WebGate::Serve(std::shared_ptr<Client> c) {
    SOCKET s = (SOCKET)c->sock;
    BOOL nodelay = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof nodelay);
    DWORD to = 10000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof to);
    auto fail = [&] {
        shutdown(s, SD_BOTH);
        closesocket(s);
        c->sock = ~(uintptr_t)0;
    };

    // ---- HTTP request head
    std::string head;
    char buf[2048];
    uint64_t headBy = NowUs() + 15000000;
    while (head.find("\r\n\r\n") == std::string::npos) {
        int r = recv(s, buf, sizeof buf, 0);
        if (r <= 0 || head.size() >= 16384 || NowUs() > headBy) return fail();
        head.append(buf, (size_t)r);
    }
    size_t eol = head.find("\r\n");
    std::string reqLine = head.substr(0, eol);
    std::map<std::string, std::string> hd;
    for (size_t pos = eol + 2; pos < head.size();) {
        size_t e = head.find("\r\n", pos);
        if (e == std::string::npos || e == pos) break;
        std::string line = head.substr(pos, e - pos);
        size_t colon = line.find(':');
        if (colon != std::string::npos) hd[Lower(line.substr(0, colon))] = Trim(line.substr(colon + 1));
        pos = e + 2;
    }
    std::string method = reqLine.substr(0, reqLine.find(' '));
    size_t p1 = reqLine.find(' '), p2 = reqLine.find(' ', p1 + 1);
    std::string path = p1 == std::string::npos ? "/" : reqLine.substr(p1 + 1, (p2 == std::string::npos ? reqLine.size() : p2) - p1 - 1);
    size_t q = path.find('?');
    if (q != std::string::npos) path.resize(q);
    // Who is calling, as `tailscale serve` says -- which always comes with the tailnet name the browser asked for.
    std::string tsUser = TailnetName(hd["host"]) ? hd["tailscale-user-login"] : "";

    auto respond = [&](int code, const char* type, const void* body, size_t n, const char* extra = "") {
        char h[1024];
        int hl = snprintf(h, sizeof h,
                          "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\n"
                          "Connection: close\r\n%s\r\n",
                          code, code == 200 ? "OK" : code == 404 ? "Not Found" : code == 403 ? "Forbidden" : "Bad Request", type, n, extra);
        SendAll(s, h, (size_t)hl);
        if (n && method != "HEAD") SendAll(s, body, n);
        shutdown(s, SD_SEND);
        Sleep(30);
        fail();
    };
    auto respondStr = [&](int code, const char* type, const std::string& body, const char* extra = "") { respond(code, type, body.data(), body.size(), extra); };

    bool upgrade = Lower(hd["upgrade"]) == "websocket" && hd.count("sec-websocket-key");
    if (!upgrade) {
        if (path == "/" || path == "/index.html") {
            const void* p;
            DWORD n;
            if (!LoadRes(kResIndex, &p, &n)) return respondStr(404, "text/plain", "no page");
            return respond(200, "text/html; charset=utf-8", p, n);
        }
        if (path == "/icon-180.png" || path == "/icon-512.png") {
            const void* p;
            DWORD n;
            if (!LoadRes(path == "/icon-180.png" ? kResIcon180 : kResIcon512, &p, &n)) return respondStr(404, "text/plain", "no icon");
            return respond(200, "image/png", p, n);
        }
        if (path == "/manifest.webmanifest") {
            Info inf = h_.info ? h_.info() : Info{};
            std::string name = inf.name.empty() ? "RRC" : inf.name;
            return respondStr(200, "application/manifest+json",
                              "{\"name\":\"RRC · " + JsonEsc(name) + "\",\"short_name\":\"RRC\",\"start_url\":\"/\",\"display\":\"fullscreen\","
                              "\"background_color\":\"#0e1014\",\"theme_color\":\"#0e1014\",\"orientation\":\"any\","
                              "\"icons\":[{\"src\":\"/icon-180.png\",\"sizes\":\"180x180\",\"type\":\"image/png\"},"
                              "{\"src\":\"/icon-512.png\",\"sizes\":\"512x512\",\"type\":\"image/png\"}]}");
        }
        if (path == "/api/hello") {  // other RRC pages probe this to show which computers are reachable
            Info inf = h_.info ? h_.info() : Info{};
            Policy pol = h_.policy ? h_.policy() : Policy{};
            // Readable for the pages of the tailnet's other computers only, not for any web site that is open.
            std::string origin = hd["origin"], cors = "Vary: Origin\r\n";
            if (origin.size() < 300 && Lower(origin).compare(0, 8, "https://") == 0 && TailnetName(origin))
                cors += "Access-Control-Allow-Origin: " + origin + "\r\n";
            return respondStr(200, "application/json",
                              "{\"name\":\"" + JsonEsc(inf.name) + "\",\"id\":\"" + JsonEsc(inf.id) + "\",\"version\":\"" + JsonEsc(inf.version) +
                                  "\",\"owned\":" + (pol.owned ? "true" : "false") + ",\"web\":" + (pol.enabled ? "true" : "false") + "}",
                              cors.c_str());
        }
        if (path == "/api/peers") {  // the tailnet's computers (for the page's "switch computer" list); tailnet members only
            if (h_.oneWay) return respondStr(403, "application/json", "{\"error\":\"not allowed\"}");
            int why = 0;
            if (!Authorize(tsUser, "", &why)) return respondStr(403, "application/json", "{\"error\":\"not allowed\"}");
            std::string js = RunTailscale(L"status --json", 8000);
            if (js.empty()) return respondStr(404, "application/json", "{\"error\":\"tailscale unavailable\"}");
            return respondStr(200, "application/json", js);
        }
        return respondStr(404, "text/plain", "not found");
    }

    // ---- WebSocket upgrade
    // Browsers let every web site open a WebSocket anywhere (with the visitor's identity): take only our own page.
    {
        std::string origin = Lower(hd["origin"]), host = Lower(hd["host"]);
        if (host.empty() || (origin != "https://" + host && origin != "http://" + host)) {
            FWARN("web: refused a connection from another page (origin '%s')", origin.substr(0, 100).c_str());
            return respondStr(403, "text/plain", "wrong origin");
        }
    }
    {
        Sha1 sh;
        std::string key = hd["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        sh.add((const uint8_t*)key.data(), key.size());
        uint8_t dig[20];
        sh.finish(dig);
        std::string resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + Base64(dig, 20) +
                           "\r\n\r\n";
        if (!SendAll(s, resp.data(), resp.size())) return fail();
    }
    c->remote = "web";
    c->user = tsUser;
    c->lastRxUs = NowUs();

    // First message: [0x01][password utf8]. Anything else (or silence) and we hang up.
    uint8_t op = 0;
    std::vector<uint8_t> msg;
    bool timedOut = false;
    auto reject = [&](int reason, const std::string& code = std::string()) {
        std::vector<uint8_t> m = {1, 0, (uint8_t)reason, (uint8_t)code.size(), (uint8_t)(code.size() >> 8)};
        m.insert(m.end(), code.begin(), code.end());
        uint8_t hdr[10];
        size_t hl = FrameHeader(2, m.size(), hdr);
        SendAll(s, hdr, hl);
        SendAll(s, m.data(), m.size());
        Sleep(50);
        fail();
    };
    // [0x01][password] (older pages) or [0x03][u8 n][browser token, n bytes][password]
    if (!ReadMessage(s, &op, &msg, &timedOut, kMaxLogin) || op != 2 || msg.empty() || (msg[0] != 0x01 && msg[0] != 0x03)) return fail();
    std::string token, pw;
    if (msg[0] == 0x03) {
        size_t n = msg.size() > 1 ? msg[1] : 0;
        if (msg.size() < 2 + n) return fail();
        token.assign((const char*)msg.data() + 2, n);
        pw.assign((const char*)msg.data() + 2 + n, msg.size() - 2 - n);
    } else {
        pw.assign((const char*)msg.data() + 1, msg.size() - 1);
    }
    int reason = 0;
    if (!Authorize(tsUser, pw, &reason)) {
        FWARN("web: login refused (%s, reason %d)", tsUser.empty() ? "no tailnet identity" : tsUser.c_str(), reason);
        return reject(reason);
    }
    if (h_.browser) {
        std::string code;
        int r = h_.browser(token, tsUser, &code);
        if (r) {
            FWARN("web: browser of '%s' is not approved yet (code %s)", tsUser.c_str(), code.c_str());
            return reject(r, code);
        }
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (clients_.size() >= kMaxClients) reason = 4;
    }
    if (reason) return reject(reason);
    c->id = 0x7e000000u | (nextId_++ & 0xffffff);
    std::string label = "網頁 · " + (tsUser.empty() ? std::string("密碼") : tsUser);
    if (h_.join && !h_.join(c->id, label)) return reject(6);
    {
        std::lock_guard<std::mutex> lk(mu_);
        clients_[c->id] = c;
    }
    c->authed = true;
    FLOG("web: '%s' connected (id %08x)", label.c_str(), c->id);
    Info inf = h_.info ? h_.info() : Info{};
    {
        Writer w;
        w.U8(1).U8(1).U8(0).U32(c->id).Str16(label).Str16(inf.version).Str16(inf.id).Str16(inf.name);
        Enqueue(*c, std::move(w.buf), false);
    }
    c->writer = std::thread([this, c] { WriterLoop(c); });
    DWORD to2 = 15000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to2, sizeof to2);
    UpdateBitrate();

    // ---- messages from the browser
    int idle = 0;
    while (!c->dead && running_) {
        if (!ReadMessage(s, &op, &msg, &timedOut)) {
            if (timedOut && ++idle < 3) {  // nothing for 15 s: ping; two silent rounds more and it is gone
                std::lock_guard<std::mutex> lk(c->mu);
                c->q.push_back(Msg{{}, false, 9});
                c->cv.notify_one();
                continue;
            }
            break;
        }
        idle = 0;
        c->lastRxUs = NowUs();
        if (op == 8) {  // answer the close handshake
            std::lock_guard<std::mutex> lk(c->mu);
            c->q.push_back(Msg{{msg.begin(), msg.begin() + std::min<size_t>(msg.size(), 2)}, false, 8});
            c->cv.notify_one();
            Sleep(80);
            break;
        }
        if (op == 9) {  // ping from the browser: pong
            std::lock_guard<std::mutex> lk(c->mu);
            c->q.push_back(Msg{msg, false, 10});
            c->cv.notify_one();
            continue;
        }
        if (op != 2 || msg.empty()) continue;
        const uint8_t* body = msg.data() + 1;
        size_t bn = msg.size() - 1;
        switch (msg[0]) {
        case 0x10:  // CONTROL message ([u16 type][...]): input, quality, display, ...
            if (bn >= 2) {
                if (Get16(body) == proto::MSG_SET_QUALITY && bn >= 6) {
                    uint32_t k = Get32(body + 2);
                    {
                        std::lock_guard<std::mutex> lk(c->mu);
                        c->maxKbps = std::clamp<uint32_t>(k ? k : 20000, 2000, 80000);
                        c->kbps = c->maxKbps;
                    }
                    UpdateBitrate();
                }
                if (h_.message) h_.message(c->id, proto::STREAM_CONTROL, body, bn);
            }
            break;
        case 0x11:  // BULK message (clipboard / files)
            if (bn >= 2 && h_.message) h_.message(c->id, proto::STREAM_BULK, body, bn);
            break;
        case 0x12:  // gamepad datagram
            if (bn && h_.fast) h_.fast(c->id, body, bn);
            break;
        case 0x13:  // key frame please
            if (h_.requestKey) h_.requestKey();
            break;
        case 0x14:  // ping: echo the token
            if (bn >= 4) {
                Writer w;
                w.U8(7).Bytes(body, 4);
                Enqueue(*c, std::move(w.buf), false);
            }
            break;
        case 0x15:  // sound on / off
            if (bn >= 1) c->audio = body[0] != 0;
            break;
        }
    }

    // ---- gone
    bool was = c->authed.exchange(false);
    c->dead = true;
    c->cv.notify_all();
    shutdown(s, SD_BOTH);  // a writer stuck in send() on a stalled link must let go
    if (c->writer.joinable()) c->writer.join();
    {
        std::lock_guard<std::mutex> lk(mu_);
        clients_.erase(c->id);
    }
    if (was) {
        FLOG("web: '%s' left (id %08x)", label.c_str(), c->id);
        if (h_.leave) h_.leave(c->id);
        UpdateBitrate();
    }
    fail();
}

// ---------------------------------------------------------------- sink side (called from the host's own threads)

void WebGate::OnVideo(const EncodedFrame& f) {
    auto list = Snapshot(0);
    if (list.empty()) return;
    if (f.flags & proto::VF_HEVC) return;  // browsers get H.264 only (they never ask for more)
    Au au = ParseAnnexB(f.data, f.len);
    bool key = au.idr || (f.flags & proto::VF_KEY);
    if (!au.sps.empty() && !au.pps.empty()) {
        std::lock_guard<std::mutex> lk(avMu_);
        sps_ = au.sps;
        pps_ = au.pps;
    }
    std::vector<uint8_t> sps, pps;
    {
        std::lock_guard<std::mutex> lk(avMu_);
        sps = sps_;
        pps = pps_;
    }
    if (au.avcc.empty()) return;
    std::vector<uint8_t> avcc;
    char codec[16] = "avc1.640028";
    if (key && sps.size() >= 4 && !pps.empty()) {
        avcc = {1, sps[1], sps[2], sps[3], 0xff, 0xe1, (uint8_t)(sps.size() >> 8), (uint8_t)sps.size()};
        avcc.insert(avcc.end(), sps.begin(), sps.end());
        avcc.push_back(1);
        avcc.push_back((uint8_t)(pps.size() >> 8));
        avcc.push_back((uint8_t)pps.size());
        avcc.insert(avcc.end(), pps.begin(), pps.end());
        snprintf(codec, sizeof codec, "avc1.%02x%02x%02x", sps[1], sps[2], sps[3]);
    }
    uint64_t now = NowUs();
    bool bitrateChanged = false;
    for (auto& c : list) {
        std::unique_lock<std::mutex> lk(c->mu);
        size_t limit = std::max<size_t>(600 * 1024, (size_t)c->kbps * 125 * 4 / 10);  // ~0.4 s of video at the target rate
        bool overloaded = c->videoBytes > limit || c->videoFrames > 12;
        if (overloaded) {
            // The browser (or the link) can't keep up: drop what is waiting, go back to a key frame, slow the encoder down.
            for (auto it = c->q.begin(); it != c->q.end();) {
                if (it->video) { c->queuedBytes -= std::min(c->queuedBytes, it->data.size()); it = c->q.erase(it); }
                else ++it;
            }
            c->videoBytes = 0;
            c->videoFrames = 0;
            c->needKey = true;
            c->lastDropUs = now;
            uint32_t nk = std::max<uint32_t>(2500, c->kbps * 3 / 4);
            if (nk != c->kbps) { c->kbps = nk; bitrateChanged = true; }
        }
        if (c->needKey && !key) {
            bool ask = now - c->lastKeyAskUs > 500000;
            if (ask) c->lastKeyAskUs = now;
            lk.unlock();
            if (ask && h_.requestKey) h_.requestKey();
            continue;
        }
        if (key && avcc.empty()) continue;  // no SPS/PPS seen yet
        if (key) c->needKey = false;
        std::vector<uint8_t> out;
        if (key && c->sentAvcc != avcc) {
            c->sentAvcc = avcc;
            Writer w;
            w.U8(2).U8((uint8_t)strlen(codec)).Bytes(codec, strlen(codec)).Bytes(avcc.data(), avcc.size());
            c->queuedBytes += w.size();
            c->q.push_back(Msg{std::move(w.buf), false, 2});
        }
        {
            Writer w;
            w.U8(3).U8(key ? 1 : 0).U32(f.frameId).U32((uint32_t)(f.captureUs / 1000)).Bytes(au.avcc.data(), au.avcc.size());
            c->queuedBytes += w.size();
            c->videoBytes += w.size();
            c->videoFrames++;
            c->q.push_back(Msg{std::move(w.buf), true, 2});
        }
        // Calm for a while: give a little bitrate back.
        if (now - c->lastDropUs > 8000000 && now - c->lastCalmUs > 4000000 && c->kbps < c->maxKbps) {
            c->lastCalmUs = now;
            c->kbps = std::min(c->maxKbps, c->kbps + c->kbps / 10 + 200);
            bitrateChanged = true;
        }
        lk.unlock();
        c->cv.notify_one();
    }
    if (bitrateChanged) UpdateBitrate();
}

void WebGate::OnMessage(uint32_t id, uint8_t stream, const Writer& w) {
    if (id != 0 && !IsWebId(id)) return;
    auto list = Snapshot(id);
    if (list.empty()) return;
    for (auto& c : list) {
        std::vector<uint8_t> d;
        d.reserve(w.size() + 1);
        d.push_back(stream == proto::STREAM_BULK ? 8 : 4);
        d.insert(d.end(), w.data(), w.data() + w.size());
        Enqueue(*c, std::move(d), false);
    }
}

void WebGate::OnFast(uint32_t id, const Writer& w) {
    if ((id != 0 && !IsWebId(id)) || w.size() < 1) return;
    auto list = Snapshot(id);
    if (list.empty()) return;
    uint8_t kind = w.data()[0];
    for (auto& c : list) {
        if (kind == proto::FAST_CURSOR) {
            std::lock_guard<std::mutex> lk(c->mu);
            c->cursor.assign(1, 5);
            c->cursor.insert(c->cursor.end(), w.data(), w.data() + w.size());
            c->cursorDirty = true;
            c->cv.notify_one();
        } else if (kind == proto::FAST_AUDIO && w.size() > 5) {
            if (!c->audio) continue;
            {
                std::lock_guard<std::mutex> lk(c->mu);
                if (c->queuedBytes > 400 * 1024) continue;  // sound is not worth latency: drop it while backed up
            }
            if (!c->opus) {
                int err = 0;
                c->opus = opus_decoder_create(48000, 2, &err);
                if (!c->opus) continue;
            }
            int16_t pcm[480 * 2];
            int n = opus_decode(c->opus, w.data() + 5, (opus_int32)(w.size() - 5), pcm, 480, 0);
            if (n <= 0) continue;
            std::vector<uint8_t> d(1 + (size_t)n * 4);
            d[0] = 6;
            memcpy(d.data() + 1, pcm, (size_t)n * 4);
            Enqueue(*c, std::move(d), false);
        }
    }
}

// ---------------------------------------------------------------- Tailscale

std::string WebGate::EnsureTailscaleServe(uint16_t localPort, uint16_t httpsPort, std::string* why) {
    auto fail = [&](const char* m) {
        if (why) *why = m;
        return std::string();
    };
    if (GetFileAttributesW(TailscaleExe().c_str()) == INVALID_FILE_ATTRIBUTES) return fail("tailscale is not installed");
    std::string status = RunTailscale(L"status --json", 8000);
    size_t self = status.find("\"Self\"");
    if (status.empty() || self == std::string::npos) return fail("tailscale is not running");
    if (status.find("\"BackendState\": \"Running\"") == std::string::npos && status.find("\"BackendState\":\"Running\"") == std::string::npos)
        return fail("tailscale is not connected");
    size_t d = status.find("\"DNSName\"", self);
    if (d == std::string::npos) return fail("tailscale has no DNS name (turn on MagicDNS)");
    size_t q1 = status.find('"', status.find(':', d) + 1), q2 = status.find('"', q1 + 1);
    std::string dns = status.substr(q1 + 1, q2 - q1 - 1);
    while (!dns.empty() && dns.back() == '.') dns.pop_back();
    if (dns.empty()) return fail("tailscale has no DNS name");
    char target[64];
    snprintf(target, sizeof target, "http://127.0.0.1:%u", localPort);
    std::string cur = RunTailscale(L"serve status", 8000);
    char port[16];
    snprintf(port, sizeof port, ":%u", httpsPort);
    // Already published for this port (and pointing at us)?
    bool have = false;
    size_t at = cur.find(dns + port);
    if (at != std::string::npos) {
        size_t nl = cur.find("\n\n", at);
        std::string block = cur.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
        have = block.find(target) != std::string::npos;
    }
    if (!have) {
        wchar_t args[256];
        swprintf_s(args, L"serve --bg --https=%u http://127.0.0.1:%u", httpsPort, localPort);
        DWORD code = 0;
        std::string out = RunTailscale(args, 20000, &code);
        if (code != 0) {
            if (why) *why = "tailscale serve failed: " + Trim(out).substr(0, 300);
            return {};
        }
    }
    char url[256];
    snprintf(url, sizeof url, "https://%s%s/", dns.c_str(), httpsPort == 443 ? "" : port);
    return url;
}

std::vector<std::string> TailscalePeerIps() {
    std::vector<std::string> out;
    std::string js = RunTailscale(L"status --json", 8000);
    size_t peer = js.find("\"Peer\"");
    if (peer == std::string::npos) return out;
    // Each peer object has "TailscaleIPs": ["100.x.y.z", "fd7a:..."] and "Online": true/false.
    for (size_t at = js.find("\"TailscaleIPs\"", peer); at != std::string::npos; at = js.find("\"TailscaleIPs\"", at + 1)) {
        size_t q1 = js.find('"', js.find('[', at) + 1);
        size_t q2 = q1 == std::string::npos ? q1 : js.find('"', q1 + 1);
        if (q2 == std::string::npos) break;
        std::string ip = js.substr(q1 + 1, q2 - q1 - 1);
        size_t next = js.find("\"TailscaleIPs\"", at + 1);
        size_t on = js.find("\"Online\"", at);
        bool online = on != std::string::npos && (next == std::string::npos || on < next) && js.find_first_not_of(" :\t\r\n", on + 8) == js.find("true", on + 8);
        if (online && ip.find('.') != std::string::npos) out.push_back(ip);
    }
    return out;
}

}  // namespace flux
