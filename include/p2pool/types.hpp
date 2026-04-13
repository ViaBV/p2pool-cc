#pragma once

#include <array>
#include <algorithm>
#include <cstdint>
#include <string>

namespace p2pool {

using uint256_t = std::array<uint8_t, 32>;

inline uint256_t uint256_from_hex(const std::string& hex) {
    uint256_t result{};
    size_t len = std::min(hex.size() / 2, size_t(32));
    for (size_t i = 0; i < len; ++i) {
        unsigned int byte;
        size_t pos = hex.size() >= 2 + i*2 ? hex.size() - 2 - i*2 : 0;
        sscanf(hex.c_str() + pos, "%2x", &byte);
        result[31 - i] = static_cast<uint8_t>(byte);
    }
    return result;
}

inline uint256_t uint256_from_hex_le(const std::string& hex) {
    uint256_t result{};
    for (size_t i = 0; i < 32 && (i+1)*2 <= hex.size(); ++i) {
        unsigned int byte;
        sscanf(hex.c_str() + i*2, "%2x", &byte);
        result[i] = static_cast<uint8_t>(byte);
    }
    return result;
}

inline bool operator<(const uint256_t& a, const uint256_t& b) {
    for (int i = 0; i < 32; ++i) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
}

inline std::string uint256_to_hex(const uint256_t& v) {
    const char hex[] = "0123456789abcdef";
    std::string s;
    for (int i = 31; i >= 0; --i) {
        s += hex[(v[i] >> 4) & 0xf];
        s += hex[v[i] & 0xf];
    }
    return s;
}

inline bool uint256_is_zero(const uint256_t& v) {
    for (uint8_t b : v) {
        if (b != 0) return false;
    }
    return true;
}

struct BlockHeader {
    uint32_t version;
    uint256_t prev_block;
    uint256_t merkle_root;
    uint32_t timestamp;
    uint32_t bits;
    uint32_t nonce;
};

} // namespace p2pool
