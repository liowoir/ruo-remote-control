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

// Six-digit code both screens show while a new device waits for approval: binds the request (kind, keys) to the
// root key the asking device sees. Equal codes = nobody swapped the request or the root.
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
    // Is `subject` validly certified for `role` (chain up to the pinned root, not revoked)?
    bool Valid(const uint8_t subject[32], uint8_t role) const;
    bool ValidHex(const std::string& subjectHex, uint8_t role) const;
    std::vector<Cert> All() const;
    std::vector<Revoke> Revokes() const;
    // Name of a valid certificate (or "").
    std::string Name(const uint8_t subject[32], uint8_t role) const;

    // Text form (one "c <cert>" / "v <revoke>" per line) for the local cache.
    std::string Save() const;
    void Load(const std::string& text);

private:
    bool ValidDepth(const uint8_t subject[32], uint8_t role, int depth) const;
    bool hasRoot_ = false;
    uint8_t root_[32]{};
    std::multimap<std::string, Cert> certs_;  // Key() -> certs (several issuers possible)
    std::map<std::string, Revoke> revokes_;   // Key() -> revoke
};

}  // namespace flux::trust
