#pragma once
#include <string>

// Updates from the GitHub repository liowoir/ruo-remote-control: each release carries RRC.exe as an asset.
// A private repository needs a (read-only, fine-grained) GitHub token on every PC; it is stored encrypted for this
// Windows user (DPAPI) in %APPDATA%\RRC\github-token.bin, never in plain text.
namespace flux::win::gh {

std::string LoadToken();
bool SaveToken(const std::string& token);  // empty = remove

struct Release {
    std::string version;   // "0.9.0" (tag "v0.9.0")
    std::string assetUrl;  // API url of the RRC.exe asset
    std::string sha256;    // GitHub's checksum of it (hex; "" if the answer had none)
};

// Newest release. On failure returns false and fills *err (Chinese, for the status line).
bool Latest(const std::string& token, Release* out, std::wstring* err, const char* asset = "RRC.exe");
// Downloads the release's RRC.exe to `path`.
bool Download(const std::string& token, const Release& r, const std::wstring& path, std::wstring* err);

}  // namespace flux::win::gh
