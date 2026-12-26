#include "googleauth.h"
#include "google_config.h"
#include "winutil.h"
#include "../core/platform.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <shellapi.h>
#include <algorithm>
#include <mutex>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace flux::gauth {

namespace {

std::mutex g_mu;  // the stored refresh token and the cached access token

std::string ClientId() {
    char env[512];
    if (GetEnvironmentVariableA("RRC_GOOGLE_CLIENT_ID", env, sizeof env)) return env;
    return kClientId;
}
std::string ClientSecret() {
    char env[512];
    if (GetEnvironmentVariableA("RRC_GOOGLE_CLIENT_SECRET", env, sizeof env)) return env;
    return kClientSecret;
}

std::wstring TokenPath() { return win::AppDataDir() + L"\\google.bin"; }

// ---- base64url ----
std::string B64Url(const uint8_t* p, size_t n) {
    static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string s;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = p[i] << 16;
        if (i + 1 < n) v |= p[i + 1] << 8;
        if (i + 2 < n) v |= p[i + 2];
        s += a[(v >> 18) & 63];
        s += a[(v >> 12) & 63];
        if (i + 1 < n) s += a[(v >> 6) & 63];
        if (i + 2 < n) s += a[v & 63];
    }
    return s;
}
std::vector<uint8_t> B64UrlDecode(const std::string& in) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    uint32_t buf = 0;
    int bits = 0;
    for (char c : in) {
        int v = val(c);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((uint8_t)(buf >> bits));
        }
    }
    return out;
}

bool Sha256(const uint8_t* data, size_t n, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    BCRYPT_HASH_HANDLE h = nullptr;
    bool ok = BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0 &&
              BCryptHashData(h, (PUCHAR)data, (ULONG)n, 0) == 0 && BCryptFinishHash(h, out, 32, 0) == 0;
    if (h) BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// ---- minimal JSON ----
// Reads the JSON string starting at j[p] == '"', decoding escapes (incl. \uXXXX). Leaves p after the closing quote.
std::string ReadString(const std::string& j, size_t& p) {
    std::string out;
    if (p >= j.size() || j[p] != '"') return out;
    p++;
    while (p < j.size() && j[p] != '"') {
        char c = j[p++];
        if (c != '\\' || p >= j.size()) {
            out += c;
            continue;
        }
        char e = j[p++];
        switch (e) {
        case 'n': out += '\n'; break;
        case 't': out += '\t'; break;
        case 'r': out += '\r'; break;
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'u': {
            if (p + 4 > j.size()) break;
            unsigned cp = (unsigned)strtoul(j.substr(p, 4).c_str(), nullptr, 16);
            p += 4;
            if (cp >= 0xD800 && cp < 0xDC00 && p + 6 <= j.size() && j[p] == '\\' && j[p + 1] == 'u') {  // surrogate pair
                unsigned lo = (unsigned)strtoul(j.substr(p + 2, 4).c_str(), nullptr, 16);
                if (lo >= 0xDC00 && lo < 0xE000) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    p += 6;
                }
            }
            if (cp < 0x80) out += (char)cp;
            else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
            else if (cp < 0x10000) { out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
            else { out += (char)(0xF0 | (cp >> 18)); out += (char)(0x80 | ((cp >> 12) & 0x3F)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
            break;
        }
        default: out += e; break;
        }
    }
    if (p < j.size()) p++;  // closing quote
    return out;
}

// Value of the first "key" at or after `from` (string, or a bare number / token).
std::string JsonVal(const std::string& j, const char* key, size_t from = 0) {
    std::string k = std::string("\"") + key + "\"";
    size_t p = j.find(k, from);
    if (p == std::string::npos) return {};
    p = j.find(':', p + k.size());
    if (p == std::string::npos) return {};
    p = j.find_first_not_of(" \t\r\n", p + 1);
    if (p == std::string::npos) return {};
    if (j[p] == '"') return ReadString(j, p);
    size_t e = j.find_first_of(",}\r\n ", p);
    return j.substr(p, e == std::string::npos ? std::string::npos : e - p);
}

std::string JsonEscape(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}

// One WinHTTP session for the whole process. A session per call made Windows start ~45 extra threads (proxy detection,
// worker pool) on a host that checks the owner's device list every minute.
HINTERNET HttpSession() {
    static HINTERNET s = [] {
        HINTERNET h = WinHttpOpen(L"RRC-google", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (h) WinHttpSetTimeouts(h, 5000, 5000, 8000, 15000);
        return h;
    }();
    return s;
}

// ---- WinHTTP (HTTPS only). Returns the HTTP status (0 = network error). ----
int Http(const wchar_t* host, const std::wstring& path, const wchar_t* verb, const std::string& body, const std::wstring& headers,
         std::string* out) {
    int status = 0;
    HINTERNET s = HttpSession();
    if (!s) return 0;
    HINTERNET c = WinHttpConnect(s, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET r = c ? WinHttpOpenRequest(c, verb, path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         WINHTTP_FLAG_SECURE)
                    : nullptr;
    if (r) {
        const wchar_t* hdr = headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str();
        bool hasBody = !body.empty();
        if (WinHttpSendRequest(r, hdr, (DWORD)-1, hasBody ? (void*)body.data() : nullptr, hasBody ? (DWORD)body.size() : 0,
                               hasBody ? (DWORD)body.size() : 0, 0) &&
            WinHttpReceiveResponse(r, nullptr)) {
            DWORD code = 0, len = sizeof code;
            WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &len,
                                WINHTTP_NO_HEADER_INDEX);
            status = (int)code;
            std::vector<char> buf(65536);
            for (;;) {
                DWORD got = 0;
                if (!WinHttpReadData(r, buf.data(), (DWORD)buf.size(), &got) || !got) break;
                out->append(buf.data(), got);
                if (out->size() > (4u << 20)) break;
            }
        }
        WinHttpCloseHandle(r);
    }
    if (c) WinHttpCloseHandle(c);
    return status;
}

std::string UrlEncode(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string o;
    for (unsigned char c : s) {
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') o += (char)c;
        else { o += '%'; o += hex[c >> 4]; o += hex[c & 15]; }
    }
    return o;
}

// ---- refresh-token store (DPAPI). Blob = "sub\nemail\nrefresh_token". ----
std::string LoadStore() {
    FILE* f = _wfopen(TokenPath().c_str(), L"rb");
    if (!f) return {};
    std::vector<BYTE> enc;
    BYTE b[4096];
    size_t n;
    while ((n = fread(b, 1, sizeof b, f)) > 0) enc.insert(enc.end(), b, b + n);
    fclose(f);
    DATA_BLOB in{(DWORD)enc.size(), enc.data()}, out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return {};
    std::string t((const char*)out.pbData, out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return t;
}
void SaveStore(const std::string& blob) {
    if (blob.empty()) { DeleteFileW(TokenPath().c_str()); return; }
    DATA_BLOB in{(DWORD)blob.size(), (BYTE*)blob.data()}, out{};
    if (!CryptProtectData(&in, L"RRC Google", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return;
    FILE* f = _wfopen(TokenPath().c_str(), L"wb");
    if (f) { fwrite(out.pbData, 1, out.cbData, f); fclose(f); }
    LocalFree(out.pbData);
}
std::string Field(const std::string& blob, int idx) {
    size_t start = 0;
    for (int i = 0; i < idx; i++) {
        start = blob.find('\n', start);
        if (start == std::string::npos) return {};
        start++;
    }
    size_t end = blob.find('\n', start);
    return blob.substr(start, end == std::string::npos ? std::string::npos : end - start);
}

// Token endpoint POST. Any of the out pointers may be null.
bool TokenPost(const std::string& form, std::string* idToken, std::string* refresh, std::string* access, int* expiresIn,
               std::wstring* err) {
    std::string body;
    int st = Http(L"oauth2.googleapis.com", L"/token", L"POST", form, L"Content-Type: application/x-www-form-urlencoded\r\n", &body);
    if (st != 200) {
        std::string e = JsonVal(body, "error_description");
        if (e.empty()) e = JsonVal(body, "error");
        *err = st == 0 ? std::wstring(L"連不上 Google（網路問題？）")
                       : L"Google 回應錯誤（" + std::to_wstring(st) + L"）" + (e.empty() ? L"" : L"：" + win::Wide(e));
        return false;
    }
    if (idToken) *idToken = JsonVal(body, "id_token");
    if (refresh) { std::string rt = JsonVal(body, "refresh_token"); if (!rt.empty()) *refresh = rt; }
    if (access) *access = JsonVal(body, "access_token");
    if (expiresIn) *expiresIn = atoi(JsonVal(body, "expires_in").c_str());
    return true;
}

// A valid access token (cached until shortly before it expires).
std::string AccessToken(std::wstring* err) {
    static std::string cached;
    static uint64_t expiresMs = 0;
    std::string refresh;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        if (!cached.empty() && NowMs() < expiresMs) return cached;
        refresh = Field(LoadStore(), 2);
    }
    if (refresh.empty()) { *err = L"尚未登入 Google"; return {}; }
    std::string form = "grant_type=refresh_token&refresh_token=" + UrlEncode(refresh) + "&client_id=" + UrlEncode(ClientId()) +
                       "&client_secret=" + UrlEncode(ClientSecret());
    std::string access;
    int expires = 0;
    if (!TokenPost(form, nullptr, nullptr, &access, &expires, err)) return {};
    if (access.empty()) { *err = L"Google 未回傳存取權杖"; return {}; }
    std::lock_guard<std::mutex> lk(g_mu);
    cached = access;
    expiresMs = NowMs() + (uint64_t)std::max(60, expires - 90) * 1000;
    return cached;
}

std::wstring DriveError(int st, const std::string& body) {
    if (st == 0) return L"連不上 Google Drive（網路問題？）";
    if (st == 401) return L"Google 登入已失效，請重新登入";
    if (st == 403 && (body.find("accessNotConfigured") != std::string::npos || body.find("SERVICE_DISABLED") != std::string::npos))
        return L"Google Cloud 專案還沒啟用 Google Drive API（到 API 程式庫啟用「Google Drive API」）";
    if (st == 403) return L"Google 拒絕存取 Drive（登入時沒有同意「應用程式資料」權限？請重新登入）";
    return L"Google Drive 回應錯誤 " + std::to_wstring(st);
}

struct DriveFile {
    std::string id, name, description;
};

// One page of the listing; *page = the token of the next one ("" = that was the last).
bool DrivePage(const std::string& access, std::vector<DriveFile>* out, std::wstring* err, const char* prefix, std::string* page) {
    std::string q = UrlEncode(std::string("name contains '") + prefix + "'");
    std::wstring path = L"/drive/v3/files?spaces=appDataFolder&pageSize=1000&fields=" +
                        win::Wide(UrlEncode("nextPageToken,files(id,name,description)")) + L"&q=" + win::Wide(q);
    if (!page->empty()) path += L"&pageToken=" + win::Wide(UrlEncode(*page));
    page->clear();
    std::string body;
    int st = Http(L"www.googleapis.com", path, L"GET", "", L"Authorization: Bearer " + win::Wide(access) + L"\r\n", &body);
    if (st != 200) { *err = DriveError(st, body); return false; }
    *page = JsonVal(body, "nextPageToken");
    size_t p = body.find("\"files\"");
    if (p == std::string::npos) return true;  // no files
    p = body.find('[', p);
    if (p == std::string::npos) return true;
    p++;
    for (;;) {
        p = body.find_first_not_of(" \t\r\n,", p);
        if (p == std::string::npos || body[p] != '{') break;
        p++;
        DriveFile f;
        for (;;) {
            p = body.find_first_not_of(" \t\r\n,", p);
            if (p == std::string::npos) return true;
            if (body[p] == '}') { p++; break; }
            std::string key = ReadString(body, p);
            p = body.find(':', p);
            if (p == std::string::npos) return true;
            p = body.find_first_not_of(" \t\r\n", p + 1);
            if (p == std::string::npos) return true;
            std::string val;
            if (body[p] == '"') {
                val = ReadString(body, p);
            } else {
                size_t e = body.find_first_of(",}", p);
                val = body.substr(p, e == std::string::npos ? std::string::npos : e - p);
                p = e == std::string::npos ? body.size() : e;
            }
            if (key == "id") f.id = val;
            else if (key == "name") f.name = val;
            else if (key == "description") f.description = val;
        }
        out->push_back(std::move(f));
    }
    return true;
}

// files.list on the app-data folder, restricted to files whose name contains `prefix` ("dev-" device keys,
// "host-" the account's computers).
bool DriveList(const std::string& access, std::vector<DriveFile>* out, std::wstring* err, const char* prefix = "dev-") {
    std::string page;
    for (int i = 0; i < 20; i++) {
        if (!DrivePage(access, out, err, prefix, &page)) return false;
        if (page.empty()) break;
    }
    return true;
}

bool IsHex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s)
        if (!isxdigit((unsigned char)c)) return false;
    return true;
}

}  // namespace

bool Configured() { return !ClientId().empty() && !ClientSecret().empty(); }

Account SignedIn() {
    std::string blob;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        blob = LoadStore();
    }
    if (blob.empty()) return {};
    return Account{Field(blob, 0), Field(blob, 1)};
}

void SignOut() {
    std::lock_guard<std::mutex> lk(g_mu);
    SaveStore("");
}

Account SignIn(std::wstring* err) {
    if (!Configured()) { *err = L"尚未設定 Google 用戶端"; return {}; }

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(srv, (sockaddr*)&a, sizeof a) != 0 || listen(srv, 1) != 0) {
        *err = L"無法開啟本機回呼連接埠";
        closesocket(srv);
        WSACleanup();
        return {};
    }
    int alen = sizeof a;
    getsockname(srv, (sockaddr*)&a, &alen);
    std::string redirect = "http://127.0.0.1:" + std::to_string(ntohs(a.sin_port));

    uint8_t vraw[32], state[16];
    RandomBytes(vraw, 32);
    RandomBytes(state, 16);
    std::string verifier = B64Url(vraw, 32);
    uint8_t chall[32];
    Sha256((const uint8_t*)verifier.data(), verifier.size(), chall);
    std::string stateStr = B64Url(state, 16);

    std::string url = "https://accounts.google.com/o/oauth2/v2/auth?response_type=code"
                      "&client_id=" + UrlEncode(ClientId()) +
                      "&redirect_uri=" + UrlEncode(redirect) +
                      "&scope=" + UrlEncode("openid email https://www.googleapis.com/auth/drive.appdata") +
                      "&code_challenge=" + B64Url(chall, 32) + "&code_challenge_method=S256"
                      "&access_type=offline&prompt=consent&state=" + stateStr;
    ShellExecuteW(nullptr, L"open", win::Wide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);

    // Wait up to 3 minutes for the browser redirect. Only a request that carries our own `state` counts: anything
    // else on this PC (or a web page) that knocks on the port is ignored and cannot end the sign-in or slip in a code.
    uint64_t deadline = NowMs() + 180000;
    SOCKET cli = INVALID_SOCKET;
    std::string req;
    while (cli == INVALID_SOCKET) {
        uint64_t now = NowMs();
        fd_set rs;
        FD_ZERO(&rs);
        FD_SET(srv, &rs);
        timeval tv{(long)(now < deadline ? (deadline - now) / 1000 : 0), 0};
        if (now >= deadline || select(0, &rs, nullptr, nullptr, &tv) <= 0) {
            *err = L"等待 Google 登入逾時";
            closesocket(srv);
            WSACleanup();
            return {};
        }
        SOCKET s = accept(srv, nullptr, nullptr);
        if (s == INVALID_SOCKET) continue;
        DWORD to = 5000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof to);
        char buf[4096];
        int got = recv(s, buf, sizeof buf - 1, 0);
        req.assign(buf, got > 0 ? got : 0);
        req = req.substr(0, req.find("\r\n"));  // "GET /?code=...&state=... HTTP/1.1"
        size_t sp = req.find("state=");
        std::string gotState = sp == std::string::npos ? "" : req.substr(sp + 6);
        if (gotState.substr(0, gotState.find_first_of("& ")) == stateStr) cli = s;
        else closesocket(s);
    }
    closesocket(srv);
    const char* page =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n"
        "<html><head><meta charset=utf-8></head><body style='font-family:sans-serif;text-align:center;margin-top:60px'>"
        "<h2>RRC 已完成 Google 登入</h2><p>可以關閉這個分頁，回到 RRC。</p></body></html>";
    send(cli, page, (int)strlen(page), 0);
    closesocket(cli);
    WSACleanup();

    size_t cp = req.find("code=");
    if (cp == std::string::npos) {
        *err = L"Google 登入被取消或未授權";
        return {};
    }
    std::string code = req.substr(cp + 5);
    code = code.substr(0, code.find_first_of("& "));

    std::string form = "grant_type=authorization_code&code=" + UrlEncode(code) + "&client_id=" + UrlEncode(ClientId()) +
                       "&client_secret=" + UrlEncode(ClientSecret()) + "&redirect_uri=" + UrlEncode(redirect) +
                       "&code_verifier=" + UrlEncode(verifier);
    std::string idToken, refresh;
    if (!TokenPost(form, &idToken, &refresh, nullptr, nullptr, err)) return {};
    if (refresh.empty()) { *err = L"Google 未回傳更新權杖（請在同意畫面允許離線存取）"; return {}; }

    // sub / email come from the id_token we just received from Google over TLS.
    size_t d1 = idToken.find('.'), d2 = idToken.find('.', d1 + 1);
    std::string payload;
    if (d1 != std::string::npos && d2 != std::string::npos) {
        auto p = B64UrlDecode(idToken.substr(d1 + 1, d2 - d1 - 1));
        payload.assign((char*)p.data(), p.size());
    }
    std::string sub = JsonVal(payload, "sub"), email = JsonVal(payload, "email");
    if (sub.empty()) { *err = L"Google 回應缺少帳號識別"; return {}; }
    {
        std::lock_guard<std::mutex> lk(g_mu);
        SaveStore(sub + "\n" + email + "\n" + refresh);
    }
    FLOG("google: signed in as %s", email.c_str());
    return Account{sub, email};
}

bool ListDevices(std::vector<DeviceEntry>* out, std::wstring* err) {
    std::string access = AccessToken(err);
    if (access.empty()) return false;
    std::vector<DriveFile> files;
    if (!DriveList(access, &files, err)) return false;
    out->clear();
    for (auto& f : files)
        if (f.name.size() == 4 + 64 && f.name.compare(0, 4, "dev-") == 0 && IsHex64(f.name.substr(4)))
            out->push_back({f.name.substr(4), f.description});
    return true;
}

bool RegisterDevice(const std::string& pkHex, const std::string& name, std::wstring* err) {
    if (!IsHex64(pkHex)) { *err = L"裝置金鑰格式錯誤"; return false; }
    std::string access = AccessToken(err);
    if (access.empty()) return false;
    std::vector<DriveFile> files;
    if (!DriveList(access, &files, err)) return false;
    for (auto& f : files)
        if (f.name == "dev-" + pkHex) return true;  // already registered
    std::string body = "{\"name\":\"dev-" + pkHex + "\",\"parents\":[\"appDataFolder\"],\"description\":\"" + JsonEscape(name) + "\"}";
    std::string resp;
    int st = Http(L"www.googleapis.com", L"/drive/v3/files", L"POST", body,
                  L"Authorization: Bearer " + win::Wide(access) + L"\r\nContent-Type: application/json; charset=UTF-8\r\n", &resp);
    if (st != 200) { *err = DriveError(st, resp); return false; }
    FLOG("google: registered this device (%s...) in the account's device list", pkHex.substr(0, 8).c_str());
    return true;
}

// The account's computers, for phones that can't see the LAN: one file "host-<hostId>" per host, its description a small
// JSON object {"n":name,"i":identity hex,"v":version,"t":unix time,"a":["ip:port",...]} that the host rewrites when
// anything changes. A phone signed in to the same account lists them and picks the address it can reach (the Tailscale
// one when away from home).
static std::string HostJson(const HostEntry& h) {
    std::string a;
    for (auto& x : h.addrs) a += (a.empty() ? "\"" : ",\"") + JsonEscape(x) + "\"";
    return "{\"n\":\"" + JsonEscape(h.name) + "\",\"i\":\"" + JsonEscape(h.identityHex) + "\",\"v\":\"" + JsonEscape(h.version) +
           "\",\"t\":" + std::to_string(h.updated) + ",\"a\":[" + a + "]}";
}

bool PublishHost(const HostEntry& h, std::wstring* err) {
    if (h.hostId.empty()) { *err = L"沒有主機 ID"; return false; }
    std::string access = AccessToken(err);
    if (access.empty()) return false;
    std::string name = "host-" + h.hostId;
    std::string q = UrlEncode("name = '" + name + "'");
    std::string body;
    int st = Http(L"www.googleapis.com", L"/drive/v3/files?spaces=appDataFolder&fields=files(id)&q=" + win::Wide(q), L"GET", "",
                  L"Authorization: Bearer " + win::Wide(access) + L"\r\n", &body);
    if (st != 200) { *err = DriveError(st, body); return false; }
    std::string id = JsonVal(body, "id");
    std::string json = "{\"description\":\"" + JsonEscape(HostJson(h)) + "\"";
    std::string resp;
    std::wstring hdr = L"Authorization: Bearer " + win::Wide(access) + L"\r\nContent-Type: application/json; charset=UTF-8\r\n";
    if (!id.empty()) {
        st = Http(L"www.googleapis.com", L"/drive/v3/files/" + win::Wide(UrlEncode(id)), L"PATCH", json + "}", hdr, &resp);
    } else {
        st = Http(L"www.googleapis.com", L"/drive/v3/files", L"POST", json + ",\"name\":\"" + JsonEscape(name) + "\",\"parents\":[\"appDataFolder\"]}",
                  hdr, &resp);
    }
    if (st != 200) { *err = DriveError(st, resp); return false; }
    return true;
}

bool ListHosts(std::vector<HostEntry>* out, std::wstring* err) {
    std::string access = AccessToken(err);
    if (access.empty()) return false;
    std::vector<DriveFile> files;
    if (!DriveList(access, &files, err, "host-")) return false;
    out->clear();
    for (auto& f : files) {
        if (f.name.compare(0, 5, "host-") != 0) continue;
        HostEntry h;
        h.hostId = f.name.substr(5);
        h.name = JsonVal(f.description, "n");
        h.identityHex = JsonVal(f.description, "i");
        h.version = JsonVal(f.description, "v");
        h.updated = strtoull(JsonVal(f.description, "t").c_str(), nullptr, 10);
        size_t p = f.description.find("\"a\"");
        if (p != std::string::npos) p = f.description.find('[', p);
        if (p != std::string::npos) {
            p++;
            for (;;) {
                p = f.description.find_first_not_of(" ,", p);
                if (p == std::string::npos || f.description[p] != '"') break;
                h.addrs.push_back(ReadString(f.description, p));  // leaves p after the closing quote
            }
        }
        out->push_back(std::move(h));
    }
    return true;
}

bool RemoveDevice(const std::string& pkHex, std::wstring* err) {
    std::string access = AccessToken(err);
    if (access.empty()) return false;
    std::vector<DriveFile> files;
    if (!DriveList(access, &files, err)) return false;
    for (auto& f : files) {
        if (f.name != "dev-" + pkHex) continue;
        std::string resp;
        int st = Http(L"www.googleapis.com", L"/drive/v3/files/" + win::Wide(UrlEncode(f.id)), L"DELETE", "",
                      L"Authorization: Bearer " + win::Wide(access) + L"\r\n", &resp);
        if (st != 204 && st != 200) { *err = DriveError(st, resp); return false; }
    }
    return true;
}

bool ListNotes(const std::string& prefix, std::vector<Note>* out, std::wstring* err) {
    std::string access = AccessToken(err);
    if (access.empty()) return false;
    std::vector<DriveFile> files;
    if (!DriveList(access, &files, err, prefix.c_str())) return false;
    out->clear();
    for (auto& f : files)
        if (f.name.compare(0, prefix.size(), prefix) == 0) out->push_back({f.name, f.description});
    return true;
}

bool PutNote(const std::string& name, const std::string& text, std::wstring* err) {
    std::string access = AccessToken(err);
    if (access.empty()) return false;
    std::string q = UrlEncode("name = '" + name + "'");
    std::string body;
    int st = Http(L"www.googleapis.com", L"/drive/v3/files?spaces=appDataFolder&fields=files(id)&q=" + win::Wide(q), L"GET", "",
                  L"Authorization: Bearer " + win::Wide(access) + L"\r\n", &body);
    if (st != 200) { *err = DriveError(st, body); return false; }
    std::string id = JsonVal(body, "id");
    std::string json = "{\"description\":\"" + JsonEscape(text) + "\"";
    std::string resp;
    std::wstring hdr = L"Authorization: Bearer " + win::Wide(access) + L"\r\nContent-Type: application/json; charset=UTF-8\r\n";
    if (!id.empty())
        st = Http(L"www.googleapis.com", L"/drive/v3/files/" + win::Wide(UrlEncode(id)), L"PATCH", json + "}", hdr, &resp);
    else
        st = Http(L"www.googleapis.com", L"/drive/v3/files", L"POST",
                  json + ",\"name\":\"" + JsonEscape(name) + "\",\"parents\":[\"appDataFolder\"]}", hdr, &resp);
    if (st != 200) { *err = DriveError(st, resp); return false; }
    return true;
}

bool DeleteNote(const std::string& name, std::wstring* err) {
    std::string access = AccessToken(err);
    if (access.empty()) return false;
    std::vector<DriveFile> files;
    if (!DriveList(access, &files, err, name.c_str())) return false;
    for (auto& f : files) {
        if (f.name != name) continue;
        std::string resp;
        int st = Http(L"www.googleapis.com", L"/drive/v3/files/" + win::Wide(UrlEncode(f.id)), L"DELETE", "",
                      L"Authorization: Bearer " + win::Wide(access) + L"\r\n", &resp);
        if (st != 204 && st != 200) { *err = DriveError(st, resp); return false; }
    }
    return true;
}

}  // namespace flux::gauth
