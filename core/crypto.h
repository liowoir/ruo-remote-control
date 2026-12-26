#pragma once
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>

namespace flux {

// Long-term device identity (EdDSA, Monocypher flavour). Persisted as its 32-byte seed.
struct Identity {
    uint8_t seed[32]{};
    uint8_t sk[64]{};
    uint8_t pk[32]{};
    static Identity FromSeed(const uint8_t seed[32]);
    static Identity Generate();
    void Sign(const void* msg, size_t n, uint8_t sig[64]) const;
};
bool VerifySig(const uint8_t pk[32], const uint8_t sig[64], const void* msg, size_t n);

struct EphemeralKey {
    uint8_t sk[32]{}, pk[32]{};
    void Generate();
    void Shared(const uint8_t peerPk[32], uint8_t out[32]) const;
    ~EphemeralKey();
};

void Hash(const void* msg, size_t n, uint8_t* out, size_t outLen);
void KeyedHash(const uint8_t* key, size_t keyLen, const void* msg, size_t n, uint8_t* out, size_t outLen);
bool Equal32(const uint8_t a[32], const uint8_t b[32]);
void Wipe(void* p, size_t n);
// Argon2id(password, salt): slow on purpose (~16 MB, 3 passes).
void PasswordKey(const std::string& password, const uint8_t salt[16], uint8_t out[32]);
std::string Hex(const uint8_t* p, size_t n);
bool FromHex(const std::string& s, uint8_t* out, size_t n);

// Seals/opens PKT_SEALED datagrams: XChaCha20-Poly1305, counter nonce, 128-packet replay window.
class SealBox {
public:
    void Init(const uint8_t sendKey[32], const uint8_t recvKey[32], uint32_t connId, bool isHost);
    // Writes the whole datagram (n + proto::kSealOverhead + 1 bytes) to out; returns its size.
    size_t Seal(uint8_t channel, const void* payload, size_t n, uint8_t* out);
    // Returns the payload length (channel stripped) or -1. *newest: no later packet has been opened before.
    int Open(const uint8_t* pkt, size_t n, uint8_t* channel, uint8_t* payload, bool* newest = nullptr);
    uint32_t ConnId() const { return connId_; }
    ~SealBox();

private:
    uint8_t sendKey_[32]{}, recvKey_[32]{};
    uint8_t sendDir_ = 0, recvDir_ = 0;
    uint32_t connId_ = 0;
    std::mutex sendMu_, recvMu_;
    uint64_t ctr_ = 1;
    uint64_t maxSeen_ = 0;
    uint64_t window_[2] = {0, 0};  // bit i of the 128-bit window = maxSeen_ - i seen
};

}  // namespace flux
