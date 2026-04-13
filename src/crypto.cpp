#include "p2pool/crypto.hpp"
#include "p2pool/types.hpp"
#include "p2pool/network_config.hpp"
#include <openssl/sha.h>
#include <openssl/ripemd.h>
#include <openssl/bn.h>
#include <cstring>
#include <vector>
#include <algorithm>
#include <sstream>
#include <iomanip>

namespace p2pool {

static const char BASE58[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

uint256_t sha256d(const uint8_t* data, size_t len) {
    uint8_t hash1[32];
    SHA256(data, len, hash1);
    uint256_t result;
    SHA256(hash1, 32, result.data());
    return result;
}

uint256_t sha256d(const std::string& data) {
    return sha256d(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

void serialize_block_header_80(const BlockHeader& h, uint8_t buf[80]) {
    auto put32 = [](uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>(v & 0xff);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xff);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xff);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xff);
    };
    put32(buf, h.version);
    std::memcpy(buf + 4, h.prev_block.data(), 32);
    std::memcpy(buf + 36, h.merkle_root.data(), 32);
    put32(buf + 68, h.timestamp);
    put32(buf + 72, h.bits);
    put32(buf + 76, h.nonce);
}

uint256_t block_hash_from_header(const BlockHeader& h) {
    uint8_t buf[80];
    serialize_block_header_80(h, buf);
    return sha256d(buf, 80);
}

void sha256_single(const uint8_t* data, size_t len, uint8_t out[32]) {
    SHA256(data, len, out);
}

static std::optional<std::string> decode_address_base58_hash160(const std::string& address, uint8_t expected_version) {
    std::vector<uint8_t> decoded;
    for (char c : address) {
        const char* p = strchr(BASE58, c);
        if (!p) return std::nullopt;
        int carry = static_cast<int>(p - BASE58);
        for (size_t i = 0; i < decoded.size(); ++i) {
            carry += decoded[i] * 58;
            decoded[i] = carry & 0xff;
            carry >>= 8;
        }
        while (carry) {
            decoded.push_back(carry & 0xff);
            carry >>= 8;
        }
    }
    for (char c : address) {
        if (c != '1') break;
        decoded.push_back(0);  // leading '1' in base58 = leading zero byte (MSB side after reverse)
    }
    std::reverse(decoded.begin(), decoded.end());
    if (decoded.size() < 25) return std::nullopt;
    uint8_t hash1[32], hash2[32];
    SHA256(decoded.data(), decoded.size() - 4, hash1);
    SHA256(hash1, 32, hash2);
    if (memcmp(hash2, decoded.data() + decoded.size() - 4, 4) != 0) return std::nullopt;
    if (decoded[0] != expected_version) return std::nullopt;
    return std::string(reinterpret_cast<char*>(decoded.data() + 1), 20);
}

std::optional<std::string> decode_address_p2pkh(const std::string& address, uint8_t expected_version) {
    return decode_address_base58_hash160(address, expected_version);
}

std::optional<std::string> decode_address_p2sh(const std::string& address, uint8_t expected_version) {
    return decode_address_base58_hash160(address, expected_version);
}

static const int BECH32_GEN[] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
static const char BECH32_CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static const uint64_t CASHADDR_GEN[] = {
    0x98f2bc8e61ULL, 0x79b76d99e2ULL, 0xf33e5fb3c4ULL, 0xae2eabe2a8ULL, 0x1e4f43e470ULL
};

static int bech32_char_value(char c) {
    const char* p = strchr(BECH32_CHARSET, c >= 'A' && c <= 'Z' ? c + 32 : c);
    return p ? static_cast<int>(p - BECH32_CHARSET) : -1;
}

static uint32_t bech32_polymod(const std::vector<uint8_t>& v) {
    uint32_t c = 1;
    for (uint8_t d : v) {
        uint8_t top = c >> 25;
        c = ((c & 0x1ffffff) << 5) ^ d;
        for (int i = 0; i < 5; ++i)
            if ((top >> i) & 1) c ^= BECH32_GEN[i];
    }
    return c;
}

static uint64_t cashaddr_polymod(const std::vector<uint8_t>& v) {
    uint64_t c = 1;
    for (uint8_t d : v) {
        uint8_t top = static_cast<uint8_t>(c >> 35);
        c = ((c & 0x07ffffffffULL) << 5) ^ d;
        for (int i = 0; i < 5; ++i) {
            if ((top >> i) & 1) c ^= CASHADDR_GEN[i];
        }
    }
    return c;
}

static std::optional<std::vector<uint8_t>> convert_bits_5_to_8(const std::vector<uint8_t>& in) {
    std::vector<uint8_t> out;
    int acc = 0;
    int bits = 0;
    for (uint8_t v : in) {
        if (v >> 5) return std::nullopt;
        acc = (acc << 5) | v;
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xff));
        }
    }
    if (bits >= 5 || ((acc << (8 - bits)) & 0xff)) return std::nullopt;
    return out;
}

static std::optional<std::string> decode_address_cashaddr_type(const std::string& address,
                                                                const char* expected_hrp,
                                                                uint8_t expected_type) {
    std::string addr = address;
    for (char& c : addr) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    std::string hrp;
    std::string payload;
    size_t sep = addr.find(':');
    if (sep == std::string::npos) {
        hrp = expected_hrp;
        payload = addr;
    } else {
        hrp = addr.substr(0, sep);
        payload = addr.substr(sep + 1);
    }
    if (hrp != expected_hrp || payload.size() < 8) return std::nullopt;

    std::vector<uint8_t> values;
    values.reserve(payload.size());
    for (char c : payload) {
        int v = bech32_char_value(c);
        if (v < 0) return std::nullopt;
        values.push_back(static_cast<uint8_t>(v));
    }

    std::vector<uint8_t> expanded;
    expanded.reserve(hrp.size() + 1 + values.size());
    for (char c : hrp) expanded.push_back(static_cast<uint8_t>(c & 0x1f));
    expanded.push_back(0);
    expanded.insert(expanded.end(), values.begin(), values.end());
    if (cashaddr_polymod(expanded) != 1) return std::nullopt;

    std::vector<uint8_t> payload_no_checksum(values.begin(), values.end() - 8);
    auto data8 = convert_bits_5_to_8(payload_no_checksum);
    if (!data8 || data8->size() < 2) return std::nullopt;

    uint8_t version = (*data8)[0];
    uint8_t type = static_cast<uint8_t>((version >> 3) & 0x1f);
    uint8_t size_bits = static_cast<uint8_t>(version & 0x07);
    if (type != expected_type || size_bits != 0) return std::nullopt;

    std::string hash160(reinterpret_cast<const char*>(data8->data() + 1), data8->size() - 1);
    if (hash160.size() != 20) return std::nullopt;
    return hash160;
}

std::optional<std::string> decode_address_bech32(const std::string& address, const char* expected_hrp) {
    size_t pos = address.rfind('1');
    if (pos == std::string::npos || pos < 1 || pos + 7 > address.size()) return std::nullopt;
    std::string hrp = address.substr(0, pos);
    for (char& c : hrp) if (c >= 'A' && c <= 'Z') c += 32;
    if (hrp != expected_hrp) return std::nullopt;
    std::vector<uint8_t> data;
    for (size_t i = pos + 1; i < address.size(); ++i) {
        int v = bech32_char_value(address[i]);
        if (v < 0) return std::nullopt;
        data.push_back(static_cast<uint8_t>(v));
    }
    if (data.size() < 6) return std::nullopt;
    std::vector<uint8_t> combined;
    for (char c : hrp) combined.push_back(static_cast<uint8_t>(c >> 5));
    combined.push_back(0);
    for (char c : hrp) combined.push_back(static_cast<uint8_t>(c & 31));
    for (uint8_t d : data) combined.push_back(d);
    if (bech32_polymod(combined) != 1) return std::nullopt;
    uint8_t ver = data[0];
    if (ver > 16) return std::nullopt;
    size_t data_len = (data.size() - 1 - 6) * 5 / 8;
    if (data_len < 2 || data_len > 40) return std::nullopt;
    std::vector<uint8_t> converted;
    int acc = 0, bits = 0;
    for (size_t i = 1; i < data.size() - 6; ++i) {
        acc = (acc << 5) | data[i];
        bits += 5;
        if (bits >= 8) { bits -= 8; converted.push_back((acc >> bits) & 0xff); }
    }
    if (ver != 0 || converted.size() != 20) return std::nullopt;
    return std::string(converted.begin(), converted.end());
}

std::optional<std::string> decode_address_cashaddr_p2pkh(const std::string& address, const char* hrp) {
    return decode_address_cashaddr_type(address, hrp, 0);
}

std::optional<std::string> decode_address_cashaddr_p2sh(const std::string& address, const char* hrp) {
    return decode_address_cashaddr_type(address, hrp, 1);
}

std::optional<std::string> decode_address(const std::string& address, uint8_t p2pkh_version, const char* bech32_hrp) {
    auto p2pkh = decode_address_p2pkh(address, p2pkh_version);
    if (p2pkh) return p2pkh;
    return decode_address_bech32(address, bech32_hrp);
}

static void hash160_pubkey_uncompressed(const uint8_t* pubkey65, size_t len, uint8_t out20[20]) {
    uint8_t sha[32];
    SHA256(pubkey65, len, sha);
    RIPEMD160(sha, 32, out20);
}

/** Uncompressed donation pubkey (65 bytes) — same as jtoomim `p2pool/bitcoin/data.py` DONATION_SCRIPT body. */
static const uint8_t kJtoomimDonationPubkey65[65] = {
    0x04, 0xff, 0xd0, 0x3d, 0xe4, 0x4a, 0x6e, 0x11, 0xb9, 0x91, 0x7f, 0x3a, 0x29, 0xf9, 0x44, 0x32, 0x83, 0xd9, 0x87, 0x1c, 0x9d, 0x74, 0x3e, 0xf3, 0x0d, 0x5e, 0xdc, 0xd3, 0x70, 0x94, 0xb6, 0x4d, 0x1b, 0x3d, 0x80, 0x90, 0x49, 0x6b, 0x53, 0x25, 0x67, 0x86, 0xbf, 0x5c, 0x82, 0x93, 0x2e, 0xc2, 0x3c, 0x3b, 0x74, 0xd9, 0xf0, 0x5a, 0x6f, 0x95, 0xa8, 0xb5, 0x52, 0x93, 0x52, 0x65, 0x66, 0x64, 0x4b};

/** Python `hash160()` hard-coded result for `kJtoomimDonationPubkey65` (openssl workaround in data.py). */
static const uint8_t kJtoomimDonationPubkeyHashHack[20] = {0x03, 0x84, 0xf5, 0x70, 0xcc, 0xc8, 0x8a, 0xc2, 0xe7, 0xe0,
                                                           0x0b, 0x02, 0x6d, 0x16, 0x90, 0xa3, 0xfc, 0xa6, 0x3d, 0xd0};

static std::string base58check_encode(uint8_t version, const uint8_t hash20[20]) {
    uint8_t v[25];
    v[0] = version;
    memcpy(v + 1, hash20, 20);
    uint8_t h1[32], h2[32];
    SHA256(v, 21, h1);
    SHA256(h1, 32, h2);
    memcpy(v + 21, h2, 4);

    int zeros = 0;
    while (zeros < 25 && v[zeros] == 0) ++zeros;

    BN_CTX* ctx = BN_CTX_new();
    if (!ctx) return {};
    BN_CTX_start(ctx);
    BIGNUM* bn = BN_CTX_get(ctx);
    BIGNUM* q = BN_CTX_get(ctx);
    BIGNUM* r = BN_CTX_get(ctx);
    BIGNUM* b58 = BN_CTX_get(ctx);
    const int payload_len = 25 - zeros;
    if (payload_len <= 0) {
        BN_CTX_end(ctx);
        BN_CTX_free(ctx);
        return {};
    }
    BN_bin2bn(v + zeros, payload_len, bn);
    BN_set_word(b58, 58);
    std::string digits_rev;
    while (!BN_is_zero(bn)) {
        BN_div(q, r, bn, b58, ctx);
        const unsigned long rem = BN_get_word(r);
        if (rem >= 58) {
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return {};
        }
        digits_rev.push_back(BASE58[static_cast<size_t>(rem)]);
        BN_copy(bn, q);
    }
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    std::string out;
    out.append(static_cast<size_t>(zeros), '1');
    for (size_t i = digits_rev.size(); i-- > 0;) out.push_back(digits_rev[i]);
    return out;
}

std::string encode_payout_address_from_script(const NetConfig* net, const std::vector<uint8_t>& s) {
    if (!net) return "unknown";
    if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) {
        const uint8_t* h = s.data() + 3;
        return base58check_encode(net->address_version_p2pkh, h);
    }
    /* P2PK uncompressed: OP_PUSH65 0x04 x y OP_CHECKSIG — как DONATION_SCRIPT в jtoomim */
    if (s.size() >= 3 && s[0] == 0x41 && s.back() == 0xac) {
        const size_t pklen = s.size() - 2;
        uint8_t h20[20];
        if (pklen == sizeof(kJtoomimDonationPubkey65) &&
            std::memcmp(s.data() + 1, kJtoomimDonationPubkey65, sizeof(kJtoomimDonationPubkey65)) == 0) {
            std::memcpy(h20, kJtoomimDonationPubkeyHashHack, sizeof(h20));
        } else {
            hash160_pubkey_uncompressed(s.data() + 1, pklen, h20);
        }
        return base58check_encode(net->address_version_p2pkh, h20);
    }
    std::ostringstream o;
    o << "script:";
    o << std::hex << std::setfill('0');
    for (uint8_t b : s) o << std::setw(2) << static_cast<int>(b);
    return o.str();
}

} // namespace p2pool
