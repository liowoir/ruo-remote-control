// Handshake transcript + key schedule, shared by host and client so both derive identical values.
#pragma once
#include "crypto.h"
#include <cstring>
#include <vector>

namespace flux {

// T = BLAKE2b-256("flux-hs-v1" | HELLO body | HELLO_ACK body without the signature)
inline void Transcript(const uint8_t* hello, size_t helloLen, const uint8_t* ack, size_t ackLen, uint8_t t[32]) {
    std::vector<uint8_t> m;
    const char* label = "flux-hs-v1";
    m.insert(m.end(), label, label + strlen(label));
    m.insert(m.end(), hello, hello + helloLen);
    m.insert(m.end(), ack, ack + ackLen);
    Hash(m.data(), m.size(), t, 32);
}

inline void SessionKeys(const uint8_t shared[32], const uint8_t t[32], uint8_t c2h[32], uint8_t h2c[32]) {
    uint8_t msg[12 + 32], okm[64];
    memcpy(msg, "flux-keys-v1", 12);
    memcpy(msg + 12, t, 32);
    KeyedHash(shared, 32, msg, sizeof msg, okm, 64);
    memcpy(c2h, okm, 32);
    memcpy(h2c, okm + 32, 32);
    Wipe(okm, sizeof okm);
}

// Message a device key signs / a password key MACs to prove itself for this exact handshake.
inline std::vector<uint8_t> AuthMessage(const char* label, const uint8_t t[32]) {
    std::vector<uint8_t> m(label, label + strlen(label));
    m.insert(m.end(), t, t + 32);
    return m;
}

inline void PasswordProof(const uint8_t pwKey[32], const uint8_t t[32], uint8_t out[32]) {
    auto m = AuthMessage("flux-auth-pw", t);
    KeyedHash(pwKey, 32, m.data(), m.size(), out, 32);
}

}  // namespace flux
