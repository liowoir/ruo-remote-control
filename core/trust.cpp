#include "trust.h"
#include "crypto.h"
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace flux::trust {
namespace {

void PutU64(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 0; i < 8; i++) v.push_back((uint8_t)(x >> (8 * i)));
}
uint64_t GetU64(const uint8_t* p) {
    uint64_t x = 0;
    for (int i = 0; i < 8; i++) x |= (uint64_t)p[i] << (8 * i);
    return x;
}
std::string KeyOf(uint8_t role, const uint8_t subject[32]) { return std::to_string(role) + "-" + Hex(subject, 32); }

bool FromHexVec(const std::string& s, std::vector<uint8_t>* out) {
    if (s.size() % 2) return false;
    out->resize(s.size() / 2);
    return out->empty() || FromHex(s, out->data(), out->size());
}

}  // namespace

// ---------------------------------------------------------------- Cert

std::vector<uint8_t> Cert::Signed() const {
    const char* label = "rrc-cert-v1";
    std::vector<uint8_t> m(label, label + strlen(label));
    m.insert(m.end(), subject, subject + 32);
    m.push_back(role);
    m.insert(m.end(), issuer, issuer + 32);
    PutU64(m, issued);
    m.push_back((uint8_t)std::min<size_t>(name.size(), 255));
    m.insert(m.end(), name.begin(), name.begin() + std::min<size_t>(name.size(), 255));
    return m;
}

std::string Cert::Encode() const {
    std::vector<uint8_t> b(subject, subject + 32);
    b.push_back(role);
    b.insert(b.end(), issuer, issuer + 32);
    PutU64(b, issued);
    size_t n = std::min<size_t>(name.size(), 255);
    b.push_back((uint8_t)n);
    b.insert(b.end(), name.begin(), name.begin() + n);
    b.insert(b.end(), sig, sig + 64);
    return Hex(b.data(), b.size());
}

bool Cert::Decode(const std::string& s, Cert* out) {
    std::vector<uint8_t> b;
    if (!FromHexVec(s, &b) || b.size() < 32 + 1 + 32 + 8 + 1 + 64) return false;
    const uint8_t* p = b.data();
    memcpy(out->subject, p, 32);
    out->role = p[32];
    memcpy(out->issuer, p + 33, 32);
    out->issued = GetU64(p + 65);
    size_t n = p[73];
    if (b.size() != 74 + n + 64) return false;
    out->name.assign((const char*)p + 74, n);
    memcpy(out->sig, p + 74 + n, 64);
    return true;
}

std::string Cert::Key() const { return KeyOf(role, subject); }

// ---------------------------------------------------------------- Revoke

std::vector<uint8_t> Revoke::Signed() const {
    const char* label = "rrc-revoke-v1";
    std::vector<uint8_t> m(label, label + strlen(label));
    m.insert(m.end(), subject, subject + 32);
    m.push_back(role);
    m.insert(m.end(), issuer, issuer + 32);
    PutU64(m, issued);
    return m;
}

std::string Revoke::Encode() const {
    std::vector<uint8_t> b(subject, subject + 32);
    b.push_back(role);
    b.insert(b.end(), issuer, issuer + 32);
    PutU64(b, issued);
    b.insert(b.end(), sig, sig + 64);
    return Hex(b.data(), b.size());
}

bool Revoke::Decode(const std::string& s, Revoke* out) {
    std::vector<uint8_t> b;
    if (!FromHexVec(s, &b) || b.size() != 32 + 1 + 32 + 8 + 64) return false;
    memcpy(out->subject, b.data(), 32);
    out->role = b[32];
    memcpy(out->issuer, b.data() + 33, 32);
    out->issued = GetU64(b.data() + 65);
    memcpy(out->sig, b.data() + 73, 64);
    return true;
}

// ---------------------------------------------------------------- RootNote

std::vector<uint8_t> RootNote::Signed() const {
    const char* label = "rrc-root-v1";
    std::vector<uint8_t> m(label, label + strlen(label));
    m.insert(m.end(), root, root + 32);
    return m;
}

std::string RootNote::Encode() const {
    std::vector<uint8_t> b(root, root + 32);
    b.insert(b.end(), signer, signer + 32);
    b.insert(b.end(), sig, sig + 64);
    return Hex(b.data(), b.size());
}

bool RootNote::Decode(const std::string& s, RootNote* out) {
    std::vector<uint8_t> b;
    if (!FromHexVec(s, &b) || b.size() != 128) return false;
    memcpy(out->root, b.data(), 32);
    memcpy(out->signer, b.data() + 32, 32);
    memcpy(out->sig, b.data() + 64, 64);
    return true;
}

bool RootNote::Valid() const {
    auto m = Signed();
    return VerifySig(signer, sig, m.data(), m.size());
}

// ---------------------------------------------------------------- approval code

std::string ApprovalCode(uint8_t kind, const uint8_t subject[32], const uint8_t host[32], const uint8_t root[32]) {
    const char* label = "rrc-approve-v1";
    std::vector<uint8_t> m(label, label + strlen(label));
    m.push_back(kind);
    m.insert(m.end(), subject, subject + 32);
    m.insert(m.end(), host, host + 32);
    m.insert(m.end(), root, root + 32);
    uint8_t h[8];
    Hash(m.data(), m.size(), h, sizeof h);
    uint64_t x = 0;
    for (int i = 0; i < 8; i++) x = (x << 8) | h[i];
    char buf[8];
    snprintf(buf, sizeof buf, "%06u", (unsigned)(x % 1000000));
    return std::string(buf, 3) + " " + std::string(buf + 3, 3);
}

// ---------------------------------------------------------------- Store

void Store::SetRoot(const uint8_t r[32]) {
    memcpy(root_, r, 32);
    hasRoot_ = true;
}

bool Store::Add(const Cert& c) {
    if (c.role < ROLE_CONTROLLER || c.role > ROLE_FULL_HOST) return false;
    auto m = c.Signed();
    if (!VerifySig(c.issuer, c.sig, m.data(), m.size())) return false;  // garbage never enters the cache
    auto range = certs_.equal_range(c.Key());
    for (auto it = range.first; it != range.second; ++it)
        if (!memcmp(it->second.issuer, c.issuer, 32) && it->second.issued == c.issued) return false;
    certs_.emplace(c.Key(), c);
    return true;
}

bool Store::AddRevoke(const Revoke& r) {
    auto m = r.Signed();
    if (!VerifySig(r.issuer, r.sig, m.data(), m.size())) return false;
    std::string k = KeyOf(r.role, r.subject);
    if (revokes_.count(k)) return false;
    revokes_[k] = r;
    return true;
}

bool Store::ValidDepth(const uint8_t subject[32], uint8_t role, int depth) const {
    if (!hasRoot_ || depth > 6) return false;
    std::string k = KeyOf(role, subject);
    auto rv = revokes_.find(k);
    if (rv != revokes_.end()) {
        // A revocation counts only if its issuer is the root or a valid controller.
        const Revoke& r = rv->second;
        if (!memcmp(r.issuer, root_, 32) || ValidDepth(r.issuer, ROLE_CONTROLLER, depth + 1)) return false;
    }
    auto range = certs_.equal_range(k);
    for (auto it = range.first; it != range.second; ++it) {
        const Cert& c = it->second;
        if (!memcmp(c.issuer, root_, 32)) return true;
        if (memcmp(c.issuer, subject, 32) && ValidDepth(c.issuer, ROLE_CONTROLLER, depth + 1)) return true;
    }
    return false;
}

bool Store::Valid(const uint8_t subject[32], uint8_t role) const { return ValidDepth(subject, role, 0); }

bool Store::ValidHex(const std::string& subjectHex, uint8_t role) const {
    uint8_t pk[32];
    return subjectHex.size() == 64 && FromHex(subjectHex, pk, 32) && Valid(pk, role);
}

std::vector<Cert> Store::All() const {
    std::vector<Cert> v;
    for (auto& [k, c] : certs_) v.push_back(c);
    return v;
}

std::vector<Revoke> Store::Revokes() const {
    std::vector<Revoke> v;
    for (auto& [k, r] : revokes_) v.push_back(r);
    return v;
}

std::string Store::Name(const uint8_t subject[32], uint8_t role) const {
    if (!Valid(subject, role)) return "";
    auto range = certs_.equal_range(KeyOf(role, subject));
    return range.first == range.second ? "" : range.first->second.name;
}

std::string Store::Save() const {
    std::string t;
    for (auto& [k, c] : certs_) t += "c " + c.Encode() + "\n";
    for (auto& [k, r] : revokes_) t += "v " + r.Encode() + "\n";
    return t;
}

void Store::Load(const std::string& text) {
    size_t p = 0;
    while (p < text.size()) {
        size_t e = text.find('\n', p);
        std::string line = text.substr(p, e == std::string::npos ? std::string::npos : e - p);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.size() > 2 && line[0] == 'c') {
            Cert c;
            if (Cert::Decode(line.substr(2), &c)) Add(c);
        } else if (line.size() > 2 && line[0] == 'v') {
            Revoke r;
            if (Revoke::Decode(line.substr(2), &r)) AddRevoke(r);
        }
        if (e == std::string::npos) break;
        p = e + 1;
    }
}

}  // namespace flux::trust
