#include "crypto.h"
#include "bytes.h"
#include "platform.h"
#include "protocol.h"
#include <vector>

extern "C" {
#include "../third_party/monocypher/monocypher.h"
}

namespace flux {

Identity Identity::FromSeed(const uint8_t s[32]) {
    Identity id;
    memcpy(id.seed, s, 32);
    uint8_t tmp[32];
    memcpy(tmp, s, 32);  // crypto_eddsa_key_pair wipes its seed argument
    crypto_eddsa_key_pair(id.sk, id.pk, tmp);
    return id;
}

Identity Identity::Generate() {
    uint8_t s[32];
    RandomBytes(s, 32);
    Identity id = FromSeed(s);
    crypto_wipe(s, 32);
    return id;
}

void Identity::Sign(const void* msg, size_t n, uint8_t sig[64]) const {
    crypto_eddsa_sign(sig, sk, (const uint8_t*)msg, n);
}

bool VerifySig(const uint8_t pk[32], const uint8_t sig[64], const void* msg, size_t n) {
    return crypto_eddsa_check(sig, pk, (const uint8_t*)msg, n) == 0;
}

void EphemeralKey::Generate() {
    RandomBytes(sk, 32);
    crypto_x25519_public_key(pk, sk);
}

void EphemeralKey::Shared(const uint8_t peerPk[32], uint8_t out[32]) const { crypto_x25519(out, sk, peerPk); }

EphemeralKey::~EphemeralKey() { crypto_wipe(sk, 32); }

void Hash(const void* msg, size_t n, uint8_t* out, size_t outLen) {
    crypto_blake2b(out, outLen, (const uint8_t*)msg, n);
}

void KeyedHash(const uint8_t* key, size_t keyLen, const void* msg, size_t n, uint8_t* out, size_t outLen) {
    crypto_blake2b_keyed(out, outLen, key, keyLen, (const uint8_t*)msg, n);
}

bool Equal32(const uint8_t a[32], const uint8_t b[32]) { return crypto_verify32(a, b) == 0; }

void Wipe(void* p, size_t n) { crypto_wipe(p, n); }

void PasswordKey(const std::string& password, const uint8_t salt[16], uint8_t out[32]) {
    crypto_argon2_config cfg{CRYPTO_ARGON2_ID, 16384, 3, 1};
    crypto_argon2_inputs in{(const uint8_t*)password.data(), salt, (uint32_t)password.size(), 16};
    std::vector<uint8_t> work((size_t)cfg.nb_blocks * 1024);
    crypto_argon2(out, 32, work.data(), cfg, in, crypto_argon2_no_extras);
    crypto_wipe(work.data(), work.size());
}

std::string Hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) s += d[p[i] >> 4], s += d[p[i] & 15];
    return s;
}

bool FromHex(const std::string& s, uint8_t* out, size_t n) {
    if (s.size() != n * 2) return false;
    auto v = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    for (size_t i = 0; i < n; i++) {
        int hi = v(s[2 * i]), lo = v(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)(hi * 16 + lo);
    }
    return true;
}

void SealBox::Init(const uint8_t sendKey[32], const uint8_t recvKey[32], uint32_t connId, bool isHost) {
    memcpy(sendKey_, sendKey, 32);
    memcpy(recvKey_, recvKey, 32);
    connId_ = connId;
    sendDir_ = isHost ? 2 : 1;
    recvDir_ = isHost ? 1 : 2;
}

SealBox::~SealBox() {
    crypto_wipe(sendKey_, 32);
    crypto_wipe(recvKey_, 32);
}

size_t SealBox::Seal(uint8_t channel, const void* payload, size_t n, uint8_t* out) {
    if (n + 1 + proto::kSealOverhead > proto::kMaxDatagram) return 0;
    uint64_t ctr;
    {
        std::lock_guard<std::mutex> lk(sendMu_);
        ctr = ctr_++;
    }
    out[0] = proto::PKT_SEALED;
    Put32(out + 1, connId_);
    Put64(out + 5, ctr);
    uint8_t* body = out + 13;
    body[0] = channel;
    memcpy(body + 1, payload, n);
    uint8_t nonce[24]{};
    Put64(nonce, ctr);
    nonce[8] = sendDir_;
    crypto_aead_lock(body, body + n + 1, sendKey_, nonce, out, 13, body, n + 1);
    return 13 + n + 1 + 16;
}

int SealBox::Open(const uint8_t* pkt, size_t n, uint8_t* channel, uint8_t* payload, bool* newest) {
    if (n < proto::kSealOverhead + 1 || n > proto::kMaxDatagram || pkt[0] != proto::PKT_SEALED) return -1;
    if (Get32(pkt + 1) != connId_) return -1;
    uint64_t ctr = Get64(pkt + 5);
    size_t ctLen = n - 13 - 16;
    std::lock_guard<std::mutex> lk(recvMu_);
    if (ctr == 0) return -1;
    if (ctr <= maxSeen_) {
        uint64_t back = maxSeen_ - ctr;
        if (back >= 128 || (window_[back / 64] >> (back % 64)) & 1) return -1;
    }
    uint8_t plain[proto::kMaxDatagram];
    uint8_t nonce[24]{};
    Put64(nonce, ctr);
    nonce[8] = recvDir_;
    if (crypto_aead_unlock(plain, pkt + 13 + ctLen, recvKey_, nonce, pkt, 13, pkt + 13, ctLen) != 0) return -1;
    if (newest) *newest = ctr > maxSeen_;
    if (ctr > maxSeen_) {
        uint64_t shift = ctr - maxSeen_;
        if (shift >= 128) {
            window_[0] = window_[1] = 0;
        } else if (shift >= 64) {
            window_[1] = window_[0] << (shift - 64);
            window_[0] = 0;
        } else {
            window_[1] = (window_[1] << shift) | (shift ? window_[0] >> (64 - shift) : 0);
            window_[0] <<= shift;
        }
        window_[0] |= 1;
        maxSeen_ = ctr;
    } else {
        uint64_t back = maxSeen_ - ctr;
        window_[back / 64] |= 1ull << (back % 64);
    }
    *channel = plain[0];
    memcpy(payload, plain + 1, ctLen - 1);
    return (int)(ctLen - 1);
}

}  // namespace flux
