// Little-endian serialization helpers.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace flux {

inline void Put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void Put32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
inline void Put64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
inline uint16_t Get16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
inline uint32_t Get32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
inline uint64_t Get64(const uint8_t* p) { return Get32(p) | ((uint64_t)Get32(p + 4) << 32); }

class Writer {
public:
    std::vector<uint8_t> buf;
    Writer& U8(uint8_t v) { buf.push_back(v); return *this; }
    Writer& U16(uint16_t v) { size_t n = Grow(2); Put16(&buf[n], v); return *this; }
    Writer& U32(uint32_t v) { size_t n = Grow(4); Put32(&buf[n], v); return *this; }
    Writer& U64(uint64_t v) { size_t n = Grow(8); Put64(&buf[n], v); return *this; }
    Writer& I16(int16_t v) { return U16((uint16_t)v); }
    Writer& Bytes(const void* p, size_t n) { const uint8_t* b = (const uint8_t*)p; buf.insert(buf.end(), b, b + n); return *this; }
    Writer& Str8(const std::string& s) { size_t n = s.size() > 255 ? 255 : s.size(); U8((uint8_t)n); return Bytes(s.data(), n); }
    Writer& Str16(const std::string& s) { size_t n = s.size() > 65535 ? 65535 : s.size(); U16((uint16_t)n); return Bytes(s.data(), n); }
    const uint8_t* data() const { return buf.data(); }
    size_t size() const { return buf.size(); }
private:
    size_t Grow(size_t n) { size_t at = buf.size(); buf.resize(at + n); return at; }
};

// Bounds-checked reader: after any short read ok() turns false and reads return zero.
class Reader {
public:
    Reader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    bool ok() const { return ok_; }
    size_t left() const { return n_ - off_; }
    const uint8_t* cur() const { return p_ + off_; }
    uint8_t U8() { return Need(1) ? p_[off_++] : 0; }
    uint16_t U16() { if (!Need(2)) return 0; uint16_t v = Get16(p_ + off_); off_ += 2; return v; }
    uint32_t U32() { if (!Need(4)) return 0; uint32_t v = Get32(p_ + off_); off_ += 4; return v; }
    uint64_t U64() { if (!Need(8)) return 0; uint64_t v = Get64(p_ + off_); off_ += 8; return v; }
    int16_t I16() { return (int16_t)U16(); }
    bool Bytes(void* out, size_t n) { if (!Need(n)) return false; memcpy(out, p_ + off_, n); off_ += n; return true; }
    const uint8_t* Skip(size_t n) { if (!Need(n)) return nullptr; const uint8_t* r = p_ + off_; off_ += n; return r; }
    std::string Str8() { size_t n = U8(); const uint8_t* b = Skip(n); return b ? std::string((const char*)b, n) : std::string(); }
    std::string Str16() { size_t n = U16(); const uint8_t* b = Skip(n); return b ? std::string((const char*)b, n) : std::string(); }
    std::string Rest() { std::string s((const char*)p_ + off_, n_ - off_); off_ = n_; return s; }
private:
    bool Need(size_t n) { if (!ok_ || n_ - off_ < n) { ok_ = false; return false; } return true; }
    const uint8_t* p_;
    size_t n_, off_ = 0;
    bool ok_ = true;
};

}  // namespace flux
