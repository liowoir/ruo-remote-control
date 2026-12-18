// Windows side of core/trust.h: the locally pinned account root, the certificate cache, approval requests, all kept
// in %APPDATA%\RRC (trust.ini + trust-certs.txt) and synced with the account's Drive folder. Shared by the host, the
// launcher and RRC_ows; every function is thread-safe and re-reads the files, so the processes see each other's pins.
#pragma once
#include "../core/crypto.h"
#include "../core/trust.h"
#include <string>
#include <vector>

namespace flux::trustsync {

enum Kind : uint8_t { KIND_FULL = 1, KIND_OWS = 2, KIND_WEB = 3 };

// --- local state (no network) ---
bool Pinned();                                   // this PC has adopted the account root
bool ValidHex(const std::string& pkHex, uint8_t role);
bool Valid(const uint8_t pk[32], uint8_t role);
// The account uses signed control (a root is pinned here). Before that: old "listed in Drive" behaviour.
bool Active();

// Hash("rrc-owner-v1" + Google sub): which account a build's compiled-in root belongs to (win/google_config.h).
std::string OwnerHash(const std::string& sub);

// --- Drive sync ---
// Pins the root compiled into this build (only when signed in to the owner's account; never a root from Drive), then
// pulls certificates / revocations into the cache. Returns false on a network error (the cache still works).
bool Refresh(std::wstring* err);

// Asks the account's controllers to approve this device. Returns the 6-digit code to show ("" if signed control is
// not on here, or on error). The code only proves WHICH device asks. Idempotent: same request -> same note/code.
std::string Request(uint8_t kind, const uint8_t subject[32], const uint8_t host[32], const std::string& name, std::wstring* err);
// The code of this PC's own open request ("" if none / already approved).
std::string PendingCode();

struct Pending {
    std::string note;  // Drive note name
    uint8_t kind = 0;
    uint8_t subject[32]{}, host[32]{};
    std::string name;
    std::string code;  // computed with OUR pinned root
    std::string hostLabel;  // web requests: which computer, from ITS certificate (not from the request's own text)
};
// Open requests of the account (only meaningful on a pinned controller).
bool ListRequests(std::vector<Pending>* out, std::wstring* err);
bool Approve(const Pending& p, const Identity& approver, std::wstring* err);
bool Reject(const Pending& p, std::wstring* err);

// One-time setup of the account root on the owner's main PC (RRC.exe --trust-init): creates R, announces it signed
// with `device`, and certifies every device / computer already in the account (they all predate RRC_ows).
bool InitRoot(const Identity& device, std::string* report);

// What this device hands a computer when connecting (root + own chain + revocations), "" if it is no controller.
std::string MyBundle(const uint8_t devicePk[32]);
// A connecting device's bundle (host side). Unpinned + `pairing` (connection code proven): pins the bundle's root.
// Otherwise only certificates/revocations under OUR root are kept. Returns whether `pk` is now a valid controller.
bool AcceptBundle(const uint8_t pk[32], const std::string& bundle, bool pairing);
// One-way PC, local button only: forget the account (root + certificates) so it can be paired anew.
void ResetPairing();
std::string PairedBy();  // name of the device that paired this one-way PC

// Web gateway: the certificate subject of a browser token, bound to the computer it was approved for. (Each
// computer's page is its own origin, so a browser has a different token per computer anyway; binding the subject to
// the host as well means a token a one-way PC sees when you control IT can never open any other computer.)
void WebSubject(const std::string& token, const uint8_t hostPk[32], uint8_t out[32]);

}  // namespace flux::trustsync
