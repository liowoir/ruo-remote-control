// Systematic Reed-Solomon erasure code over GF(2^8) with a Cauchy generator matrix.
// k data shards + m parity shards; any k of the k+m shards reconstruct the data. k + m <= 255.
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace flux {

class ReedSolomon {
public:
    // data: k pointers to shardSize bytes; parity: m pointers to output buffers.
    static void Encode(int k, int m, size_t shardSize, const uint8_t* const* data, uint8_t* const* parity);
    // shards: k+m pointers; present[i] says which are valid. Missing data shards are rebuilt in place
    // (their buffers must exist). Returns false if fewer than k shards are present.
    static bool Reconstruct(int k, int m, size_t shardSize, uint8_t* const* shards, const bool* present);
};

}  // namespace flux
