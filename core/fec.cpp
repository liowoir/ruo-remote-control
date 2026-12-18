#include "fec.h"
#include <cstring>

namespace flux {

namespace {

struct Tables {
    uint8_t exp[512];
    uint8_t log[256];
    uint8_t mul[256][256];
    uint8_t inv[256];
    Tables() {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            exp[i] = (uint8_t)x;
            log[x] = (uint8_t)i;
            x <<= 1;
            if (x & 0x100) x ^= 0x11d;  // x^8 + x^4 + x^3 + x^2 + 1
        }
        for (int i = 255; i < 512; i++) exp[i] = exp[i - 255];
        log[0] = 0;
        for (int a = 0; a < 256; a++)
            for (int b = 0; b < 256; b++) mul[a][b] = (a && b) ? exp[log[a] + log[b]] : 0;
        inv[0] = 0;
        for (int a = 1; a < 256; a++) inv[a] = exp[255 - log[a]];
    }
};
const Tables& T() {
    static Tables t;
    return t;
}

// Cauchy element for parity row j, data column i: 1 / (x_j + y_i), x_j = k + j, y_i = i.
inline uint8_t Cauchy(int k, int j, int i) { return T().inv[(uint8_t)((k + j) ^ i)]; }

// dst ^= c * src
void MulAdd(uint8_t* dst, const uint8_t* src, uint8_t c, size_t n) {
    if (c == 0) return;
    if (c == 1) {
        for (size_t i = 0; i < n; i++) dst[i] ^= src[i];
        return;
    }
    const uint8_t* row = T().mul[c];
    for (size_t i = 0; i < n; i++) dst[i] ^= row[src[i]];
}

}  // namespace

void ReedSolomon::Encode(int k, int m, size_t shardSize, const uint8_t* const* data, uint8_t* const* parity) {
    for (int j = 0; j < m; j++) {
        memset(parity[j], 0, shardSize);
        for (int i = 0; i < k; i++) MulAdd(parity[j], data[i], Cauchy(k, j, i), shardSize);
    }
}

bool ReedSolomon::Reconstruct(int k, int m, size_t shardSize, uint8_t* const* shards, const bool* present) {
    std::vector<int> missing;
    for (int i = 0; i < k; i++)
        if (!present[i]) missing.push_back(i);
    if (missing.empty()) return true;
    std::vector<int> rows;  // the k shards we decode from
    for (int i = 0; i < k + m && (int)rows.size() < k; i++)
        if (present[i]) rows.push_back(i);
    if ((int)rows.size() < k) return false;

    // Build the k x k matrix of the chosen rows and invert it (Gauss-Jordan).
    std::vector<uint8_t> a((size_t)k * k), inv((size_t)k * k, 0);
    for (int r = 0; r < k; r++) {
        int s = rows[r];
        for (int c = 0; c < k; c++) a[r * k + c] = s < k ? (s == c) : Cauchy(k, s - k, c);
        inv[r * k + r] = 1;
    }
    const Tables& t = T();
    for (int col = 0; col < k; col++) {
        int piv = col;
        while (piv < k && a[piv * k + col] == 0) piv++;
        if (piv == k) return false;
        if (piv != col)
            for (int c = 0; c < k; c++) {
                std::swap(a[piv * k + c], a[col * k + c]);
                std::swap(inv[piv * k + c], inv[col * k + c]);
            }
        uint8_t f = t.inv[a[col * k + col]];
        for (int c = 0; c < k; c++) {
            a[col * k + c] = t.mul[f][a[col * k + c]];
            inv[col * k + c] = t.mul[f][inv[col * k + c]];
        }
        for (int r = 0; r < k; r++) {
            uint8_t g = a[r * k + col];
            if (r == col || g == 0) continue;
            for (int c = 0; c < k; c++) {
                a[r * k + c] ^= t.mul[g][a[col * k + c]];
                inv[r * k + c] ^= t.mul[g][inv[col * k + c]];
            }
        }
    }
    // data[i] = sum_r inv[i][r] * shard[rows[r]]; only rows for missing data are needed.
    for (int i : missing) {
        memset(shards[i], 0, shardSize);
        for (int r = 0; r < k; r++) MulAdd(shards[i], shards[rows[r]], inv[i * k + r], shardSize);
    }
    return true;
}

}  // namespace flux
