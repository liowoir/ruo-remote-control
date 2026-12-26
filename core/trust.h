// Who may CONTROL a computer of the account, proven with signatures instead of "it is listed in the account's Drive".
//
// Why: every device of the account -- including a one-way (RRC_ows) computer that may only BE controlled -- holds a
// Google token that can write the account's Drive folder. So a file in Drive proves nothing by itself; only a
// certificate signed by an already trusted controller does. A one-way computer never gets a controller certificate,
// so even a modified copy of the program cannot make the other computers accept it.
//
//   * Trust anchor: the account root key R. Every device pins R LOCALLY (trust.ini) and never re-reads it from Drive:
//     existing devices adopt it once (signed by a device they already trusted before any one-way computer existed),
//     new devices only after the user compared the approval code shown on both screens.
//   * Certificate: (subject key, role, issuer key, time, name), signed by the issuer. Valid when the issuer is R or
//     itself holds a valid CONTROLLER certificate (chain, max depth 6).
//   * Certificates are cached locally and only ever ADDED from Drive; deleting files in Drive revokes nothing (a
//     one-way computer could otherwise lock the owner out). Revocation is a signed record.
#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace flux::trust {

enum Role : uint8_t {
    ROLE_CONTROLLER = 1,  // a device key (client side): may control computers and approve new devices
    ROLE_OWS_HOST = 2,    // a one-way computer's host identity: may only be controlled
    ROLE_WEB = 3,         // a browser of the web page: subject = Hash(browser token)
    ROLE_FULL_HOST = 4,   // a full computer's host identity: a controller may accept files / updates it pushes
};

struct Cert {
    uint8_t subject[32]{};
    uint8_t role = 0;
    uint8_t issuer[32]{};
    uint64_t issued = 0;  // unix seconds
    std::string name;
    uint8_t sig[64]{};

    std::string Encode() const;                    // hex text for a Drive description / cache line
    static bool Decode(const std::string& s, Cert* out);
    std::vector<uint8_t> Signed() const;           // the bytes the issuer signs
    std::string Key() const;                       // "<role>-<subject hex>"
};

// A revocation: subject (+ role) is no longer trusted, signed by R or a controller.
struct Revoke {
    uint8_t subject[32]{};
    uint8_t role = 0;
    uint8_t issuer[32]{};
    uint64_t issued = 0;
    uint8_t sig[64]{};
    std::string Encode() const;
    static bool Decode(const std::string& s, Revoke* out);
    std::vector<uint8_t> Signed() const;
};

// The announcement of the account root: R, signed by the device that created it.
struct RootNote {
    uint8_t root[32]{};
    uint8_t signer[32]{};
    uint8_t sig[64]{};
    std::string Encode() const;
    static bool Decode(const std::string& s, RootNote* out);
    std::vector<uint8_t> Signed() const;
    bool Valid() const;
};

// Code both screens show while a new device waits for approval, "123 456 7K3M QX9D": binds the request (kind, keys) to
// the root key the asking device sees. Equal codes = nobody swapped the request or the root. The six digits alone (all
// that versions before 0.9.56 show) could be matched by trying about a million keys; the eight letters add 40 bits.
std::string ApprovalCode(uint8_t kind, const uint8_t subject[32], const uint8_t host[32], const uint8_t root[32]);

class Store {
public:
    bool HasRoot() const { return hasRoot_; }
    const uint8_t* Root() const { return root_; }
    void SetRoot(const uint8_t r[32]);

    // Adds a certificate (keeps it even if its issuer is not valid yet: chains are checked on lookup).
    // Returns true if it was new.
    bool Add(const Cert& c);
    bool AddRevoke(const Revoke& r);
    // Is `subject` validly certified for `role` (chain up to the pinned root, not revoked)? A revocation counts when
    // its issuer is the root or a controller that is valid without the revoked device: nobody can revoke whoever
    // approved them, and two controllers revoking each other are both out.
    bool Valid(const uint8_t subject[32], uint8_t role) const;
    bool ValidHex(const std::string& subjectHex, uint8_t role) const;
    std::vector<Cert> All() const;
    std::vector<Revoke> Revokes() const;
    // Drops everything no chain from the root leads to: whoever can write the account's folder could otherwise fill
    // the cache with worthless entries. (Without a root nothing is dropped.)
    void Prune();
    // Name of a valid certificate (or "").
    std::string Name(const uint8_t subject[32], uint8_t role) const;

    // The certificates proving `subject` holds `role` (its chain up to the root), empty if not valid.
    std::vector<Cert> Chain(const uint8_t subject[32], uint8_t role) const;
    // Text form (one "c <cert>" / "v <revoke>" per line) for the local cache.
    std::string Save() const;
    void Load(const std::string& text);

private:
    using Path = std::vector<std::string>;  // Key()s being checked right now
    const Cert* ValidCert(const uint8_t subject[32], uint8_t role, Path& path) const;
    bool IssuerCounts(const uint8_t issuer[32]) const;  // the root, or certified by it (revocations aside)
    const std::set<std::string>& Reached() const;
    bool hasRoot_ = false;
    uint8_t root_[32]{};
    std::multimap<std::string, Cert> certs_;      // Key() -> certs (several issuers possible)
    std::multimap<std::string, Revoke> revokes_;  // Key() -> revocations (several issuers possible)
    mutable std::set<std::string> reached_;       // controllers some chain from the root leads to
    mutable bool reachedOk_ = false;
};

// What a controller hands a computer when it connects (inside the encrypted, authenticated session): the account root,
// its own certificate chain and every revocation it knows. Lets a computer that has no Google account (RRC_ows) check
// controllers itself. Text: "r <root hex>" then cache lines.
std::string MakeBundle(const Store& st, const uint8_t subject[32]);
// Parses a bundle into `out` (root set from the bundle; signatures checked by Add / AddRevoke).
bool ReadBundle(const std::string& text, Store* out);

// One-time connection code a computer without a Google account (RRC_ows) shows, e.g. "7K3M-QX9D-2HPA" (Crockford
// base32, 60 bits): 40 bits fingerprint of the computer's identity key + a 20-bit secret. The controller checks the
// fingerprint BEFORE answering, so nobody in between can pose as the computer (and learn anything about the secret);
// the secret itself only has to survive online guessing (the computer allows a few tries, then makes a new code).
std::string MakePairCode(const uint8_t hostPk[32], uint32_t secret);
bool ParsePairCode(const std::string& code, uint8_t fp[5], uint32_t* secret);  // false: not a code
bool PairCodeMatchesHost(const uint8_t fp[5], const uint8_t hostPk[32]);
void PairProof(uint32_t secret, const uint8_t transcript[32], uint8_t out[32]);

}  // namespace flux::trust
