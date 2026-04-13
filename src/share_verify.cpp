#include "p2pool/share_verify.hpp"
#include "p2pool/crypto.hpp"
#include "x11.h"
#include <cmath>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <openssl/evp.h>

namespace p2pool {

namespace {

constexpr size_t kVerthashHeaderSize = 80;
constexpr size_t kVerthashHashSize = 32;
constexpr size_t kVerthashP0Size = 64;
constexpr size_t kVerthashIter = 8;
constexpr size_t kVerthashSubset = kVerthashP0Size * kVerthashIter;
constexpr size_t kVerthashRot = 32;
constexpr size_t kVerthashIndexes = 4096;
constexpr uint32_t kVerthashByteAlignment = 16;

std::mutex g_verthash_mutex;
bool g_verthash_loaded = false;
std::vector<uint32_t> g_verthash_words;
bool g_verthash_missing_warned = false;

inline uint32_t fnv1a_u32(uint32_t a, uint32_t b) {
    return (a ^ b) * 0x1000193u;
}

bool digest_bytes(const EVP_MD* md, const uint8_t* in, size_t in_len, uint8_t* out, size_t out_len) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    unsigned int produced = 0;
    const bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                    EVP_DigestUpdate(ctx, in, in_len) == 1 &&
                    EVP_DigestFinal_ex(ctx, out, &produced) == 1 &&
                    produced == out_len;
    EVP_MD_CTX_free(ctx);
    return ok;
}

bool load_verthash_dat_locked() {
    if (g_verthash_loaded) return !g_verthash_words.empty();

    std::filesystem::path dat_path;
    if (const char* env = std::getenv("P2POOL_VERTHASH_DAT")) {
        dat_path = env;
    } else if (const char* home = std::getenv("HOME")) {
        dat_path = std::filesystem::path(home) / ".vertcoin" / "verthash.dat";
    } else {
        dat_path = "/root/.vertcoin/verthash.dat";
    }

    std::ifstream f(dat_path, std::ios::binary | std::ios::ate);
    if (!f.good()) {
        if (!g_verthash_missing_warned) {
            std::fprintf(stderr, "VERTHASH: cannot open verthash.dat at %s\n", dat_path.string().c_str());
            g_verthash_missing_warned = true;
        }
        g_verthash_loaded = true;
        return false;
    }
    const std::streamsize size = f.tellg();
    if (size <= 0 || (size % sizeof(uint32_t)) != 0) {
        g_verthash_loaded = true;
        return false;
    }
    f.seekg(0, std::ios::beg);

    g_verthash_words.resize(static_cast<size_t>(size) / sizeof(uint32_t));
    if (!f.read(reinterpret_cast<char*>(g_verthash_words.data()), size)) {
        g_verthash_words.clear();
        g_verthash_loaded = true;
        return false;
    }

    g_verthash_loaded = true;
    return true;
}

} // namespace

uint256_t scrypt_pow_hash(const uint8_t* header_80_bytes) {
    char output[32];
    ::scrypt_1024_1_1_256(reinterpret_cast<const char*>(header_80_bytes), output);
    uint256_t result;
    std::copy(output, output + 32, result.begin());
    return result;
}

uint256_t sha256d_pow_hash(const uint8_t* header_80_bytes) {
    return sha256d(header_80_bytes, 80);
}

uint256_t x11_pow_hash(const uint8_t* header_80_bytes) {
    char output[32];
    x11_hash(reinterpret_cast<const char*>(header_80_bytes), output, 80);
    uint256_t result;
    std::copy(output, output + 32, result.begin());
    return result;
}

uint256_t verthash_pow_hash_stub(const uint8_t* header_80_bytes) {
    // Keep legacy symbol name for ABI compatibility; implementation is real Verthash.
    // Fail-closed only if verthash.dat is unavailable.
    std::lock_guard<std::mutex> lock(g_verthash_mutex);
    if (!load_verthash_dat_locked() || g_verthash_words.empty()) {
        uint256_t fail_closed;
        fail_closed.fill(0xff);
        return fail_closed;
    }

    uint8_t input_header[kVerthashHeaderSize];
    std::memcpy(input_header, header_80_bytes, kVerthashHeaderSize);

    uint8_t p1[kVerthashHashSize];
    if (!digest_bytes(EVP_sha3_256(), input_header, kVerthashHeaderSize, p1, sizeof(p1))) {
        uint256_t fail_closed;
        fail_closed.fill(0xff);
        return fail_closed;
    }

    uint8_t p0[kVerthashSubset];
    for (size_t i = 0; i < kVerthashIter; ++i) {
        input_header[0] = static_cast<uint8_t>(input_header[0] + 1);
        if (!digest_bytes(EVP_sha3_512(), input_header, kVerthashHeaderSize, p0 + i * kVerthashP0Size, kVerthashP0Size)) {
            uint256_t fail_closed;
            fail_closed.fill(0xff);
            return fail_closed;
        }
    }

    uint32_t p0_u32[kVerthashSubset / sizeof(uint32_t)];
    std::memcpy(p0_u32, p0, sizeof(p0_u32));

    uint32_t seek_indexes[kVerthashIndexes];
    for (size_t x = 0; x < kVerthashRot; ++x) {
        std::memcpy(seek_indexes + x * (kVerthashSubset / sizeof(uint32_t)), p0_u32, sizeof(p0_u32));
        for (size_t y = 0; y < (kVerthashSubset / sizeof(uint32_t)); ++y) {
            const uint32_t v = p0_u32[y];
            p0_u32[y] = (v << 1) | ((v >> 31) & 1u);
        }
    }

    uint32_t p1_u32[kVerthashHashSize / sizeof(uint32_t)];
    std::memcpy(p1_u32, p1, sizeof(p1_u32));

    uint32_t value_accumulator = 0x811c9dc5u;
    const uint32_t words = static_cast<uint32_t>(g_verthash_words.size());
    if (words < (kVerthashHashSize / sizeof(uint32_t))) {
        uint256_t fail_closed;
        fail_closed.fill(0xff);
        return fail_closed;
    }
    const uint32_t mdiv = ((words * sizeof(uint32_t) - kVerthashHashSize) / kVerthashByteAlignment) + 1;

    for (size_t i = 0; i < kVerthashIndexes; ++i) {
        const uint32_t offset_words = ((fnv1a_u32(seek_indexes[i], value_accumulator) % mdiv) * (kVerthashByteAlignment / sizeof(uint32_t)));
        for (size_t j = 0; j < (kVerthashHashSize / sizeof(uint32_t)); ++j) {
            const uint32_t value = g_verthash_words[offset_words + static_cast<uint32_t>(j)];
            p1_u32[j] = fnv1a_u32(p1_u32[j], value);
            value_accumulator = fnv1a_u32(value_accumulator, value);
        }
    }

    uint256_t result;
    std::memcpy(result.data(), p1_u32, kVerthashHashSize);
    return result;
}

uint256_t pow_hash(PowAlgo algo, const uint8_t* header_80_bytes) {
    if (algo == PowAlgo::SCRYPT)
        return scrypt_pow_hash(header_80_bytes);
    if (algo == PowAlgo::X11)
        return x11_pow_hash(header_80_bytes);
    if (algo == PowAlgo::VERTHASH)
        return verthash_pow_hash_stub(header_80_bytes);
    return sha256d_pow_hash(header_80_bytes);
}

uint32_t compact_target_from_bits(uint32_t bits) {
    return bits;  // bits is already compact format
}

static uint256_t uint256_div_uint64_msb_first(const uint256_t& a, uint64_t den) {
    uint256_t q{};
    __uint128_t rem = 0;
    for (int i = 0; i < 32; ++i) {
        rem = (rem << 8) | static_cast<uint8_t>(a[i]);
        q[i] = static_cast<uint8_t>(rem / den);
        rem = rem % den;
    }
    return q;
}

static uint256_t uint256_mul_uint64_msb_first(const uint256_t& a, uint64_t m) {
    uint256_t out{};
    __uint128_t carry = 0;
    for (int i = 31; i >= 0; --i) {
        __uint128_t v = static_cast<__uint128_t>(a[static_cast<size_t>(i)]) * m + carry;
        out[static_cast<size_t>(i)] = static_cast<uint8_t>(v & 0xffu);
        carry = v >> 8;
    }
    if (carry != 0) {
        // Overflow => saturate to max target (easiest).
        out.fill(0xff);
    }
    return out;
}

static uint256_t stratum_target_from_difficulty(double pool_difficulty) {
    if (pool_difficulty <= 0.0) {
        uint256_t z{};
        return z;
    }
    uint256_t diff1{};
    diff1[4] = 0xff;
    diff1[5] = 0xff;
    constexpr uint64_t kScale = 1000000ull;
    uint64_t p = static_cast<uint64_t>(std::llround(pool_difficulty * static_cast<double>(kScale)));
    if (p < 1) p = 1;
    uint256_t target = uint256_mul_uint64_msb_first(diff1, kScale);
    target = uint256_div_uint64_msb_first(target, p);
    return target;
}

static bool hash_leq_target_any_endian(const uint256_t& pow_hash, const uint256_t& target) {
    if (!(target < pow_hash)) return true;
    uint256_t revp;
    for (int i = 0; i < 32; ++i) revp[static_cast<size_t>(i)] = pow_hash[static_cast<size_t>(31 - i)];
    return !(target < revp);
}

bool hash_meets_stratum_share_target(const uint256_t& pow_hash, double pool_difficulty) {
    if (pool_difficulty <= 0.0) return false;
    const uint256_t target = stratum_target_from_difficulty(pool_difficulty);
    return hash_leq_target_any_endian(pow_hash, target);
}

std::string stratum_share_target_hex(double pool_difficulty) {
    if (pool_difficulty <= 0.0) return "0";
    const uint256_t target = stratum_target_from_difficulty(pool_difficulty);
    return uint256_to_hex(target);
}

double stratum_share_actual_difficulty(const uint256_t& pow_hash) {
    // Binary search difficulty that this hash just satisfies, using the exact comparator.
    double lo = 0.0;
    double hi = 1.0;
    while (hi < 1e18 && hash_meets_stratum_share_target(pow_hash, hi)) hi *= 2.0;
    for (int i = 0; i < 64; ++i) {
        const double mid = lo + (hi - lo) * 0.5;
        if (hash_meets_stratum_share_target(pow_hash, mid))
            lo = mid;
        else
            hi = mid;
    }
    return lo;
}

bool hash_meets_target(const uint256_t& hash, uint32_t bits) {
    uint64_t exp = (bits >> 24) & 0xff;
    uint32_t mantissa = bits & 0xffffff;
    if (exp <= 3) {
        return (hash[31] | (hash[30] << 8) | (hash[29] << 16)) <= (mantissa >> (8 * (3 - exp)));
    }
    for (int i = 0; i < 32 - (int)exp; ++i) {
        if (hash[i] != 0) return false;
    }
    uint32_t val = hash[32 - exp] | (hash[31 - exp] << 8) | (hash[30 - exp] << 16);
    return val <= mantissa;
}

} // namespace p2pool
