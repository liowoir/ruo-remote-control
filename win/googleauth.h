#pragma once
#include <cstdint>
#include <string>
#include <vector>

// Google sign-in, so that only devices of the SAME Google account can control a host (this replaces LAN trust).
//
//   * Each PC signs in once (OAuth desktop flow + PKCE, loopback redirect). The refresh token is stored encrypted for
//     this Windows user (DPAPI) at %APPDATA%\RRC\google.bin -- never in plain text.
//   * The account's private Google Drive "app data" folder (visible only to this OAuth client) holds the device
//     registry: one file per device, named "dev-<64 hex chars of the device public key>".
//   * A signed-in PC registers its own device key there. A host bound to an account (host.ini owner_sub) treats the
//     device keys in that registry as paired, and nobody else: a stranger cannot write into the account's Drive, so
//     there is nothing to steal or replay on the wire. Removing a file revokes the device.
namespace flux::gauth {

bool Configured();  // a client id/secret is present (compiled in or via env)

struct Account {
    std::string sub;    // stable Google account id (survives email changes)
    std::string email;
    bool ok() const { return !sub.empty(); }
};

// The account signed in on THIS PC (reads the stored refresh token; no network). Empty if not signed in.
Account SignedIn();
// Runs the browser sign-in flow (blocks until the user finishes or a 3-minute timeout). On success stores the
// refresh token and returns the account. err (Chinese) is filled on failure.
Account SignIn(std::wstring* err);
void SignOut();  // forget the stored token

// ---- device registry (Drive app-data folder of the signed-in account) ----
struct DeviceEntry {
    std::string pkHex;  // 64 hex chars
    std::string name;   // device name when it registered
};
bool ListDevices(std::vector<DeviceEntry>* out, std::wstring* err);
bool RegisterDevice(const std::string& pkHex, const std::string& name, std::wstring* err);  // idempotent
bool RemoveDevice(const std::string& pkHex, std::wstring* err);

// ---- the account's computers ("host-<hostId>" files in the same Drive folder) ----
// A host publishes how it can be reached (every address it listens on, LAN and Tailscale), so a phone signed in to
// the account finds it without being on the same network.
struct HostEntry {
    std::string hostId, name, identityHex, version;
    std::vector<std::string> addrs;  // "ip:port"
    uint64_t updated = 0;            // unix seconds of the last publish
};
bool PublishHost(const HostEntry& h, std::wstring* err);  // create or update
bool ListHosts(std::vector<HostEntry>* out, std::wstring* err);

// ---- small notes in the same folder (trust root, certificates, approval requests: see core/trust.h) ----
// Name + description only; the description carries the (signed) payload. Anything here may have been written by any
// device of the account, so callers verify signatures before believing it.
struct Note {
    std::string name, text;
};
bool ListNotes(const std::string& prefix, std::vector<Note>* out, std::wstring* err);
bool PutNote(const std::string& name, const std::string& text, std::wstring* err);  // create or replace
bool DeleteNote(const std::string& name, std::wstring* err);

}  // namespace flux::gauth
