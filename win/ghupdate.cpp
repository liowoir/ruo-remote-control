#include "ghupdate.h"
#include "winutil.h"
#include "../core/crypto.h"
#include "../core/platform.h"
#include <bcrypt.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <cstdio>
#include <iterator>
#include <vector>

namespace flux::win::gh {

namespace {

const wchar_t* kHost = L"api.github.com";
const wchar_t* kLatest = L"/repos/liowoir/ruo-remote-control/releases/latest";

std::wstring TokenPath() { return AppDataDir() + L"\\github-token.bin"; }

struct Url {
    bool https = true;
    std::wstring host, path;
    INTERNET_PORT port = 443;
};

bool Crack(const std::wstring& u, Url* out) {
    URL_COMPONENTS c{sizeof c};
    std::vector<wchar_t> host(256), path(8192), extra(8192);
    c.lpszHostName = host.data();
    c.dwHostNameLength = (DWORD)host.size();
    c.lpszUrlPath = path.data();
    c.dwUrlPathLength = (DWORD)path.size();
    c.lpszExtraInfo = extra.data();
    c.dwExtraInfoLength = (DWORD)extra.size();
    if (!WinHttpCrackUrl(u.c_str(), 0, 0, &c)) return false;
    out->https = c.nScheme == INTERNET_SCHEME_HTTPS;
    out->host.assign(host.data(), c.dwHostNameLength);
    out->path.assign(path.data(), c.dwUrlPathLength);
    out->path.append(extra.data(), c.dwExtraInfoLength);
    out->port = c.nPort;
    return true;
}

// One GET. Redirects are not followed automatically: GitHub sends asset downloads to a signed storage URL that must
// be fetched WITHOUT the token. Returns the HTTP status (0 = network error); body / Location go to the outputs.
int Get(const Url& u, const std::wstring& headers, std::string* body, FILE* file, std::wstring* location) {
    int status = 0;
    HINTERNET s = WinHttpOpen(L"RRC-updater", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return 0;
    WinHttpSetTimeouts(s, 10000, 10000, 15000, 60000);
    HINTERNET c = WinHttpConnect(s, u.host.c_str(), u.port, 0);
    HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", u.path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         u.https ? WINHTTP_FLAG_SECURE : 0)
                    : nullptr;
    if (r) {
        DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(r, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof policy);
        if (WinHttpSendRequest(r, headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(), (DWORD)-1, nullptr, 0, 0, 0) &&
            WinHttpReceiveResponse(r, nullptr)) {
            DWORD code = 0, len = sizeof code;
            WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &len,
                                WINHTTP_NO_HEADER_INDEX);
            status = (int)code;
            if (location && code >= 300 && code < 400) {
                std::vector<wchar_t> loc(16384);
                DWORD ll = (DWORD)(loc.size() * sizeof(wchar_t));
                if (WinHttpQueryHeaders(r, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, loc.data(), &ll, WINHTTP_NO_HEADER_INDEX))
                    *location = loc.data();
            }
            std::vector<char> buf(65536);
            for (;;) {
                DWORD got = 0;
                if (!WinHttpReadData(r, buf.data(), (DWORD)buf.size(), &got)) {
                    status = 0;  // cut off half way
                    break;
                }
                if (!got) break;
                if (file) {
                    if (fwrite(buf.data(), 1, got, file) != got) {
                        status = 0;
                        break;
                    }
                } else if (body) {
                    body->append(buf.data(), got);
                    if (body->size() > (8u << 20)) break;
                }
            }
        }
        WinHttpCloseHandle(r);
    }
    if (c) WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    return status;
}

std::wstring ApiHeaders(const std::string& token, const wchar_t* accept) {
    // No token: anonymous (works once the project is public); a token still opens the private one.
    std::wstring h = L"Accept: " + std::wstring(accept) + L"\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
    if (!token.empty()) h += L"Authorization: Bearer " + Wide(token) + L"\r\n";
    return h;
}

// Minimal JSON helper: the string value of the next "key": at or after `from` (position of its opening quote in *at).
std::string JsonStr(const std::string& j, const char* key, size_t from = 0, size_t* at = nullptr) {
    std::string k = std::string("\"") + key + "\"";
    size_t p = j.find(k, from);
    if (p == std::string::npos) return {};
    p = j.find(':', p + k.size());
    if (p == std::string::npos) return {};
    p = j.find_first_not_of(" \t\r\n", p + 1);
    if (p == std::string::npos || j[p] != '"') return {};
    size_t e = j.find('"', p + 1);
    if (e == std::string::npos) return {};
    if (at) *at = p;
    return j.substr(p + 1, e - p - 1);
}

// SHA-256 of a file as lower-case hex ("" on any error).
std::string FileSha256(const std::wstring& path) {
    FILE* f = _wfopen(path.c_str(), L"rb");
    if (!f) return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    uint8_t out[32];
    bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 && BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0;
    std::vector<uint8_t> buf(65536);
    size_t n;
    while (ok && (n = fread(buf.data(), 1, buf.size(), f)) > 0) ok = BCryptHashData(h, buf.data(), (ULONG)n, 0) == 0;
    ok = ok && !ferror(f) && BCryptFinishHash(h, out, 32, 0) == 0;
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    fclose(f);
    return ok ? Hex(out, 32) : std::string();
}

std::wstring HttpError(int status) {
    if (status == 0) return L"連不上 GitHub（網路問題？）";
    if (status == 401) return L"GitHub 權杖無效或已過期";
    if (status == 403) return L"GitHub 拒絕存取（權杖沒有讀取這個專案的權限？）";
    if (status == 404) return L"GitHub 上找不到發布版本（或權杖看不到這個私人專案）";
    return L"GitHub 回應錯誤 " + std::to_wstring(status);
}

}  // namespace

std::string LoadToken() {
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

bool SaveToken(const std::string& token) {
    if (token.empty()) return DeleteFileW(TokenPath().c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND;
    DATA_BLOB in{(DWORD)token.size(), (BYTE*)token.data()}, out{};
    if (!CryptProtectData(&in, L"RRC GitHub token", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
    FILE* f = _wfopen(TokenPath().c_str(), L"wb");
    bool ok = f && fwrite(out.pbData, 1, out.cbData, f) == out.cbData;
    if (f) fclose(f);
    LocalFree(out.pbData);
    return ok;
}

bool Latest(const std::string& token, Release* out, std::wstring* err, const char* asset) {
    Url u{true, kHost, kLatest, 443};
    std::string body;
    int st = Get(u, ApiHeaders(token, L"application/vnd.github+json"), &body, nullptr, nullptr);
    if (st != 200) {
        *err = token.empty() && st == 404 ? L"GitHub 上的 RRC 還是私人專案：要先設定 GitHub 更新權杖"
               : token.empty() && st == 403 ? L"GitHub 暫時限制了查詢次數，請過一陣子再試"
                                            : HttpError(st);
        FWARN("github: latest release -> HTTP %d%s", st, token.empty() ? " (no token)" : "");
        return false;
    }
    std::string tag = JsonStr(body, "tag_name");
    out->version = !tag.empty() && (tag[0] == 'v' || tag[0] == 'V') ? tag.substr(1) : tag;
    // "assets": [{ "url": "https://api.github.com/.../releases/assets/123", ..., "name": "RRC.exe", ... }, ...]
    out->assetUrl.clear();
    size_t p = body.find("\"assets\"");
    while (p != std::string::npos && out->assetUrl.empty()) {
        size_t at = 0;
        std::string url = JsonStr(body, "url", p, &at);
        if (url.empty()) break;
        if (url.find("/releases/assets/") != std::string::npos && JsonStr(body, "name", at) == asset) {
            out->assetUrl = url;
            // "digest": "sha256:<hex>" of this asset (browser_download_url is the last field of each one)
            size_t dp = 0, end = body.find("\"browser_download_url\"", at);
            std::string d = JsonStr(body, "digest", at, &dp);
            if (d.compare(0, 7, "sha256:") == 0 && dp < end) out->sha256 = d.substr(7);
        }
        p = at + 1;
    }
    if (out->version.empty() || out->assetUrl.empty()) {
        *err = L"GitHub 的最新版本裡沒有 " + Wide(asset);
        return false;
    }
    return true;
}

bool Download(const std::string& token, const Release& r, const std::wstring& path, std::wstring* err) {
    Url u;
    if (!Crack(Wide(r.assetUrl), &u) || !u.https || _wcsicmp(u.host.c_str(), kHost)) {  // (the token goes there)
        *err = L"下載網址錯誤";
        return false;
    }
    std::wstring loc;
    std::string body;
    int st = Get(u, ApiHeaders(token, L"application/octet-stream"), &body, nullptr, &loc);
    if (st >= 300 && st < 400 && !loc.empty()) {
        Url signedUrl;
        if (!Crack(loc, &signedUrl) || !signedUrl.https) {
            *err = L"下載網址錯誤";
            return false;
        }
        FILE* f = _wfopen(path.c_str(), L"wb");
        if (!f) {
            *err = L"無法寫入暫存檔";
            return false;
        }
        st = Get(signedUrl, L"", nullptr, f, nullptr);  // signed storage URL: no token
        fclose(f);
    } else if (st == 200) {
        FILE* f = _wfopen(path.c_str(), L"wb");
        bool ok = f && fwrite(body.data(), 1, body.size(), f) == body.size();
        if (f) fclose(f);
        if (!ok) st = 0;
    }
    if (st != 200) {
        DeleteFileW(path.c_str());
        *err = HttpError(st);
        FWARN("github: download -> HTTP %d", st);
        return false;
    }
    if (r.sha256.empty()) FWARN("github: the release lists no checksum");
    else if (FileSha256(path) != r.sha256) {
        DeleteFileW(path.c_str());
        *err = L"下載的檔案不完整或被改過（校驗碼不符），沒有安裝";
        FWARN("github: checksum mismatch, download thrown away");
        return false;
    }
    return true;
}

}  // namespace flux::win::gh
