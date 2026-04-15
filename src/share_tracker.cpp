#include "p2pool/share_tracker.hpp"
#include "p2pool/p2pool_share.hpp"
#include "p2pool/crypto.hpp"
#include <array>
#include "p2pool/sha256_midstate.hpp"
#include "p2pool/types.hpp"
#include "p2pool/profile.hpp"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <iostream>
#include <set>
#include <sstream>
#include <iomanip>
#include <string>
#include <vector>
#include <cstdlib>

namespace p2pool {

struct ReadCursor {
    const uint8_t* p;
    const uint8_t* end;
    bool ok() const { return p <= end; }
    size_t left() const { return end >= p ? (size_t)(end - p) : 0; }
    bool read(uint8_t* buf, size_t n) {
        if (left() < n) return false;
        memcpy(buf, p, n);
        p += n;
        return true;
    }
};

static bool readVarint(ReadCursor& r, uint64_t& out) {
    if (r.left() < 1) return false;
    uint8_t b = *r.p++;
    if (b < 0xfd) { out = b; return true; }
    if (b == 0xfd) { if (r.left() < 2) return false; uint16_t v; memcpy(&v, r.p, 2); r.p += 2; out = v; return true; }
    if (b == 0xfe) { if (r.left() < 4) return false; uint32_t v; memcpy(&v, r.p, 4); r.p += 4; out = v; return true; }
    if (r.left() < 8) return false;
    memcpy(&out, r.p, 8);
    r.p += 8;
    return true;
}

static bool readVarstr(ReadCursor& r, const uint8_t*& start, size_t& len) {
    uint64_t n;
    if (!readVarint(r, n) || n > r.left()) return false;
    start = r.p;
    len = (size_t)n;
    r.p += len;
    return true;
}

static bool tracker_diag_enabled() {
    const char* e = std::getenv("P2POOL_TRACKER_DIAG");
    if (e && e[0] == '1') return true;
    e = std::getenv("P2POOL_TRACKER_LOG");
    return e && e[0] == '1';
}

static bool parse_meta_minimal_fallback(const uint8_t* wire, size_t wire_len, ShareChainMeta& out) {
    ReadCursor r{wire, wire + wire_len};
    uint64_t type_val = 0;
    if (!readVarint(r, type_val) || type_val > 255) return false;
    const uint8_t* contents = nullptr;
    size_t contents_len = 0;
    if (!readVarstr(r, contents, contents_len)) return false;

    // Minimal legacy-compatible fallback:
    // [version varint][prev_block 32][timestamp 4][bits 4][nonce 4][previous_share_hash 32]...
    ReadCursor cr{contents, contents + contents_len};
    uint64_t version_u64 = 0;
    if (!readVarint(cr, version_u64)) return false;
    if (cr.left() < 32 + 4 + 4 + 4 + 32) return false;
    cr.p += 32 + 4 + 4 + 4;
    memcpy(out.previous_share_hash.data(), cr.p, 32);
    out.has_abswork = false;
    out.stale_info = 0;
    return true;
}

/** jtoomim data.py BaseShare.get_dynamic_types: new_transaction_hashes + transaction_hash_refs only if VERSION < 34;
 *  then far_share_hash (256-bit LE int; all-zero = None) for all versions. */
static bool skip_new_tx_and_refs_if_legacy(ReadCursor& r, uint8_t share_type) {
    uint64_t u;
    if (share_type < 34) {
        if (!readVarint(r, u)) return false;
        if (u > (r.left() / 32)) return false;
        r.p += static_cast<size_t>(u) * 32;
        if (!readVarint(r, u)) return false;
        for (uint64_t i = 0; i < u * 2; ++i) {
            uint64_t v;
            if (!readVarint(r, v)) return false;
        }
    }
    if (r.left() < 32) return false;
    r.p += 32;
    return true;
}

static std::string abswork16_hex_lower(const uint8_t w[16]) {
    std::ostringstream o;
    o << std::hex << std::setfill('0');
    for (int i = 0; i < 16; ++i)
        o << std::setw(2) << static_cast<unsigned>(w[i]);
    return o.str();
}

static uint256_t checkMerkleLink(uint256_t tip, const std::vector<uint256_t>& branch, size_t index) {
    for (size_t i = 0; i < branch.size(); ++i) {
        uint8_t combined[64];
        if ((index >> i) & 1) {
            memcpy(combined, branch[i].data(), 32);
            memcpy(combined + 32, tip.data(), 32);
        } else {
            memcpy(combined, tip.data(), 32);
            memcpy(combined + 32, branch[i].data(), 32);
        }
        tip = sha256d(combined, 64);
    }
    return tip;
}

static std::string bytes_hex_lower(const uint8_t* p, size_t n) {
    static const char* hx = "0123456789abcdef";
    std::string out;
    out.resize(n * 2);
    for (size_t i = 0; i < n; ++i) {
        const uint8_t b = p[i];
        out[2 * i] = hx[(b >> 4) & 0x0f];
        out[2 * i + 1] = hx[b & 0x0f];
    }
    return out;
}

/** VarStr payout address (share type ≥34) → 20-byte hash160 (P2PKH pubkey hash или P2SH script hash). */
static bool decode_payout_varstr_to_pubhash20(const std::string& addr, std::array<uint8_t, 20>& out) {
    auto try_decode_any = [](const std::string& s) -> std::optional<std::string> {
        std::optional<std::string> dec;
        dec = decode_address_p2pkh(s, 0x00);                    // legacy BCH/BTC P2PKH (1...)
        if (!dec) dec = decode_address_p2sh(s, 0x05);           // legacy BCH/BTC P2SH (3...)
        if (!dec) dec = decode_address_cashaddr_p2pkh(s, "bitcoincash");
        if (!dec) dec = decode_address_cashaddr_p2sh(s, "bitcoincash");
        // keep old multi-net fallbacks for mixed deployments
        if (!dec) dec = decode_address(s, 0x00, "bc");
        if (!dec) dec = decode_address(s, 0x30, "ltc");
        if (!dec) dec = decode_address(s, 0x1e, "dgb");
        if (!dec) dec = decode_address_p2pkh(s, 0x47);
        if (!dec) dec = decode_address_p2pkh(s, 0x30);
        if (!dec) dec = decode_address_p2pkh(s, 0x1e);
        if (!dec) dec = decode_address_p2pkh(s, 0x4c);
        return dec;
    };

    std::optional<std::string> dec = try_decode_any(addr);
    if (!dec) {
        // common BCH varstr variants: bare q/p payload or different prefixes.
        std::string lower = addr;
        for (char& c : lower)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        if (lower.rfind("q", 0) == 0 || lower.rfind("p", 0) == 0) dec = try_decode_any("bitcoincash:" + lower);
        if (!dec && lower.rfind("bchtest:", 0) == 0) dec = try_decode_any("bitcoincash:" + lower.substr(8));
        if (!dec && lower.rfind("simpleledger:", 0) == 0) dec = try_decode_any("bitcoincash:" + lower.substr(12));
    }
    if (!dec && addr.size() == 40) {
        // last-resort: raw 20-byte hash as hex
        bool hex_ok = true;
        std::string raw;
        raw.reserve(20);
        for (size_t i = 0; i < 40; i += 2) {
            const auto cv = [](char ch) -> int {
                if (ch >= '0' && ch <= '9') return ch - '0';
                if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
                if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
                return -1;
            };
            int hi = cv(addr[i]);
            int lo = cv(addr[i + 1]);
            if (hi < 0 || lo < 0) {
                hex_ok = false;
                break;
            }
            raw.push_back(static_cast<char>((hi << 4) | lo));
        }
        if (hex_ok) dec = raw;
    }
    if (!dec || dec->size() != 20) return false;
    memcpy(out.data(), dec->data(), 20);
    return true;
}

static bool parseShareContents(ReadCursor& r, uint8_t share_type, uint32_t segwit_activation_version,
                               uint32_t& version, uint256_t& prev_block, uint32_t& timestamp, uint32_t& bits, uint32_t& nonce,
                               const uint8_t*& share_info_start, size_t& share_info_len,
                               std::vector<uint256_t>& ref_merkle_branch, uint64_t& last_txout_nonce,
                               uint8_t* hash_link_state, uint64_t& hash_link_length,
                               std::vector<uint256_t>& merkle_branch, bool& use_segwit_merkle,
                               std::vector<uint256_t>& segwit_merkle_branch, ShareChainMeta* out_meta,
                               uint32_t* out_gen_share_bits_compact = nullptr, uint16_t* out_share_data_donation = nullptr,
                               std::array<uint8_t, 20>* out_share_data_pubkey_hash = nullptr) {
    const bool share_info_segwit =
        segwit_activation_version > 0 && static_cast<uint32_t>(share_type) >= segwit_activation_version;
    uint64_t u;
    if (!readVarint(r, u)) return false;
    version = (uint32_t)u;
    if (r.left() < 32) return false;
    memcpy(prev_block.data(), r.p, 32);
    r.p += 32;
    if (r.left() < 4 + 4 + 4) return false;
    memcpy(&timestamp, r.p, 4);
    memcpy(&bits, r.p + 4, 4);
    memcpy(&nonce, r.p + 8, 4);
    r.p += 12;
    share_info_start = r.p;
    if (r.left() < 32) return false;
    if (out_meta) memcpy(out_meta->previous_share_hash.data(), r.p, 32);
    r.p += 32;
    if (!readVarint(r, u)) return false;
    size_t coinbase_len = (size_t)u;
    if (r.left() < coinbase_len) return false;
    r.p += coinbase_len;
    // Python share_data: nonce = pack.IntType(32) → всегда 4 байта (LE uint32).
    // VERSION < 34: nonce(4) + pubkey_hash(20) + … ; VERSION ≥ 34: nonce(4) + address(varstr) + …
    const size_t share_nonce_bytes = 4;
    if (r.left() < share_nonce_bytes) return false;
    r.p += share_nonce_bytes;
    if (share_type >= 34) {
        const uint8_t* addr_ptr = nullptr;
        size_t addr_len = 0;
        if (!readVarstr(r, addr_ptr, addr_len)) return false;
        const bool extract_log = []() {
            const char* ex = std::getenv("P2POOL_EXTRACT_LOG");
            return ex && ex[0] == '1' && (ex[1] == '\0' || ex[1] == ' ');
        }();
        if (out_share_data_pubkey_hash) {
            if (addr_len == 0) return false;
            const std::string addr(reinterpret_cast<const char*>(addr_ptr), addr_len);
            if (extract_log) {
                std::cerr << "[EXTRACT] type=" << static_cast<int>(share_type) << ", varstr_len=" << addr_len
                          << ", address=\"" << addr << "\"\n";
            }
            if (!decode_payout_varstr_to_pubhash20(addr, *out_share_data_pubkey_hash)) {
                if (extract_log) {
                    std::cerr << "[EXTRACT] Decode FAILED for address: \"" << addr << "\"\n";
                }
                return false;
            }
            if (extract_log) {
                std::cerr << "[EXTRACT] Decoded pubkey_hash: "
                          << bytes_hex_lower(out_share_data_pubkey_hash->data(), out_share_data_pubkey_hash->size()) << '\n';
            }
        }
        if (r.left() < 8 + 2 + 1) return false;
        if (out_share_data_donation) {
            *out_share_data_donation =
                static_cast<uint16_t>(r.p[8]) | (static_cast<uint16_t>(r.p[9]) << 8);
        }
        if (out_meta) out_meta->stale_info = r.p[8 + 2];
        r.p += 8 + 2 + 1; /* subsidy, donation, stale_info */
    } else {
        if (r.left() < 20 + 8 + 2 + 1) return false;
        if (out_share_data_pubkey_hash) memcpy(out_share_data_pubkey_hash->data(), r.p, 20);
        if (out_share_data_donation) {
            *out_share_data_donation =
                static_cast<uint16_t>(r.p[20 + 8]) | (static_cast<uint16_t>(r.p[20 + 8 + 1]) << 8);
        }
        if (out_meta) out_meta->stale_info = r.p[20 + 8 + 2];
        r.p += 20 + 8 + 2 + 1; /* pubkey_hash, subsidy, donation, stale_info */
    }
    if (!readVarint(r, u)) return false; /* desired_version */
    if (share_info_segwit) {
        if (!readVarint(r, u)) return false;
        if (u > (r.left() / 32)) return false;
        for (uint64_t i = 0; i < u; ++i) {
            if (r.left() < 32) return false;
            uint256_t h;
            memcpy(h.data(), r.p, 32);
            segwit_merkle_branch.push_back(h);
            r.p += 32;
        }
        if (r.left() < 32) return false;
        r.p += 32;
        use_segwit_merkle = true;
    } else {
        use_segwit_merkle = false;
    }
    if (!skip_new_tx_and_refs_if_legacy(r, share_type)) return false;
    if (r.left() < 4 + 4 + 4 + 4 + 16) return false;
    if (out_gen_share_bits_compact) memcpy(out_gen_share_bits_compact, r.p + 4, 4);
    if (out_meta) {
        /* Python share_info: max_bits, bits, timestamp, absheight (4 each), abswork IntType(128) */
        memcpy(out_meta->abswork, r.p + 16, 16);
        out_meta->has_abswork = true;
    }
    r.p += 4 + 4 + 4 + 4 + 16;
    share_info_len = (size_t)(r.p - share_info_start);
    if (!readVarint(r, u) || u > 128) return false;
    ref_merkle_branch.clear();
    for (uint64_t i = 0; i < u; ++i) {
        if (r.left() < 32) return false;
        uint256_t h;
        memcpy(h.data(), r.p, 32);
        ref_merkle_branch.push_back(h);
        r.p += 32;
    }
    if (r.left() < 8) return false;
    memcpy(&last_txout_nonce, r.p, 8);
    r.p += 8;
    if (r.left() < 32) return false;
    memcpy(hash_link_state, r.p, 32);
    r.p += 32;
    /* Python hash_link_type: extra_data is FixedStrType(0) — no bytes on wire (not a varstr). */
    if (!readVarint(r, hash_link_length)) return false;
    if (!readVarint(r, u)) return false;
    if (u > (r.left() / 32)) return false;
    merkle_branch.clear();
    for (uint64_t i = 0; i < u; ++i) {
        if (r.left() < 32) return false;
        uint256_t h;
        memcpy(h.data(), r.p, 32);
        merkle_branch.push_back(h);
        r.p += 32;
    }
    return true;
}

std::vector<uint8_t> share_header_hash_from_wire(const uint8_t* data, size_t len, const uint8_t* identifier,
                                                  uint32_t p2pool_segwit_activation_version) {
    ReadCursor r{data, data + len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return {};
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len) || contents_len < 32 + 12 + 8) return {};
    ReadCursor cr{contents, contents + contents_len};
    uint32_t version, timestamp, bits, nonce;
    uint256_t prev_block;
    const uint8_t* share_info_start = nullptr;
    size_t share_info_len = 0;
    std::vector<uint256_t> ref_merkle_branch;
    uint64_t last_txout_nonce = 0;
    uint8_t hash_link_state[32];
    uint64_t hash_link_length = 0;
    std::vector<uint256_t> merkle_branch;
    bool use_segwit_merkle = false;
    std::vector<uint256_t> segwit_merkle_branch;
    if (!parseShareContents(cr, (uint8_t)type_val, p2pool_segwit_activation_version, version, prev_block, timestamp, bits, nonce,
                            share_info_start, share_info_len, ref_merkle_branch, last_txout_nonce,
                            hash_link_state, hash_link_length, merkle_branch, use_segwit_merkle, segwit_merkle_branch,
                            nullptr))
        return {};
    std::vector<uint8_t> ref_input(8 + share_info_len);
    memcpy(ref_input.data(), identifier, 8);
    memcpy(ref_input.data() + 8, share_info_start, share_info_len);
    uint256_t ref_hash = sha256d(ref_input.data(), ref_input.size());
    ref_hash = checkMerkleLink(ref_hash, ref_merkle_branch, 0);
    std::vector<uint8_t> link_data(32 + 8 + 4);
    memcpy(link_data.data(), ref_hash.data(), 32);
    memcpy(link_data.data() + 32, &last_txout_nonce, 8);
    uint32_t zero = 0;
    memcpy(link_data.data() + 40, &zero, 4);
    uint8_t inner_sha[32];
    if (hash_link_length == 0) {
        sha256_single(link_data.data(), link_data.size(), inner_sha);
    } else {
        sha256_continue(hash_link_state, hash_link_length * 8, link_data.data(), link_data.size(), inner_sha);
    }
    uint256_t gentx_hash;
    sha256_single(inner_sha, 32, gentx_hash.data());
    const auto& branch = use_segwit_merkle ? segwit_merkle_branch : merkle_branch;
    uint256_t merkle_root = checkMerkleLink(gentx_hash, branch, 0);
    BlockHeader bh{};
    bh.version = version;
    bh.prev_block = prev_block;
    bh.merkle_root = merkle_root;
    bh.timestamp = timestamp;
    bh.bits = bits;
    bh.nonce = nonce;
    uint8_t header_buf[80];
    serialize_block_header_80(bh, header_buf);
    uint256_t header_hash = sha256d(header_buf, 80);
    std::vector<uint8_t> out(32);
    memcpy(out.data(), header_hash.data(), 32);
    return out;
}

std::optional<std::pair<std::vector<uint8_t>, uint32_t>> share_header_hash_and_bits_from_wire(
    const uint8_t* data, size_t len, const uint8_t* identifier, uint32_t p2pool_segwit_activation_version) {
    auto hash_bytes = share_header_hash_from_wire(data, len, identifier, p2pool_segwit_activation_version);
    if (hash_bytes.size() != 32) return std::nullopt;
    ReadCursor r{data, data + len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return std::nullopt;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len) || contents_len < 32 + 12 + 8) return std::nullopt;
    ReadCursor cr{contents, contents + contents_len};
    uint32_t version, timestamp, bits, nonce;
    uint256_t prev_block;
    const uint8_t* share_info_start = nullptr;
    size_t share_info_len = 0;
    std::vector<uint256_t> ref_merkle_branch;
    uint64_t last_txout_nonce = 0;
    uint8_t hash_link_state[32];
    uint64_t hash_link_length = 0;
    std::vector<uint256_t> merkle_branch;
    bool use_segwit_merkle = false;
    std::vector<uint256_t> segwit_merkle_branch;
    if (!parseShareContents(cr, (uint8_t)type_val, p2pool_segwit_activation_version, version, prev_block, timestamp, bits, nonce,
                            share_info_start, share_info_len, ref_merkle_branch, last_txout_nonce,
                            hash_link_state, hash_link_length, merkle_branch, use_segwit_merkle, segwit_merkle_branch,
                            nullptr))
        return std::nullopt;
    return std::make_pair(std::move(hash_bytes), bits);
}

std::optional<std::pair<std::vector<uint8_t>, uint32_t>> share_header_80_and_bits_from_wire(
    const uint8_t* data, size_t len, const uint8_t* identifier, uint32_t p2pool_segwit_activation_version) {
    ReadCursor r{data, data + len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return std::nullopt;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len) || contents_len < 32 + 12 + 8) return std::nullopt;
    ReadCursor cr{contents, contents + contents_len};
    uint32_t version, timestamp, bits, nonce;
    uint256_t prev_block;
    const uint8_t* share_info_start = nullptr;
    size_t share_info_len = 0;
    std::vector<uint256_t> ref_merkle_branch;
    uint64_t last_txout_nonce = 0;
    uint8_t hash_link_state[32];
    uint64_t hash_link_length = 0;
    std::vector<uint256_t> merkle_branch;
    bool use_segwit_merkle = false;
    std::vector<uint256_t> segwit_merkle_branch;
    if (!parseShareContents(cr, (uint8_t)type_val, p2pool_segwit_activation_version, version, prev_block, timestamp, bits, nonce,
                            share_info_start, share_info_len, ref_merkle_branch, last_txout_nonce,
                            hash_link_state, hash_link_length, merkle_branch, use_segwit_merkle, segwit_merkle_branch,
                            nullptr))
        return std::nullopt;
    std::vector<uint8_t> ref_input(8 + share_info_len);
    memcpy(ref_input.data(), identifier, 8);
    memcpy(ref_input.data() + 8, share_info_start, share_info_len);
    uint256_t ref_hash = sha256d(ref_input.data(), ref_input.size());
    ref_hash = checkMerkleLink(ref_hash, ref_merkle_branch, 0);
    std::vector<uint8_t> link_data(32 + 8 + 4);
    memcpy(link_data.data(), ref_hash.data(), 32);
    memcpy(link_data.data() + 32, &last_txout_nonce, 8);
    uint32_t zero = 0;
    memcpy(link_data.data() + 40, &zero, 4);
    uint8_t inner_sha[32];
    if (hash_link_length == 0) {
        sha256_single(link_data.data(), link_data.size(), inner_sha);
    } else {
        sha256_continue(hash_link_state, hash_link_length * 8, link_data.data(), link_data.size(), inner_sha);
    }
    uint256_t gentx_hash;
    sha256_single(inner_sha, 32, gentx_hash.data());
    const auto& branch = use_segwit_merkle ? segwit_merkle_branch : merkle_branch;
    uint256_t merkle_root = checkMerkleLink(gentx_hash, branch, 0);
    BlockHeader bh{};
    bh.version = version;
    bh.prev_block = prev_block;
    bh.merkle_root = merkle_root;
    bh.timestamp = timestamp;
    bh.bits = bits;
    bh.nonce = nonce;
    uint8_t header_buf[80];
    serialize_block_header_80(bh, header_buf);
    std::vector<uint8_t> header_80(header_buf, header_buf + 80);
    return std::make_pair(std::move(header_80), bits);
}

static double compact_bits_to_bitcoin_difficulty(uint32_t bits) {
    const uint64_t exp = (static_cast<uint64_t>(bits) >> 24) & 0xffu;
    const uint32_t mantissa = bits & 0xffffffu;
    if (mantissa == 0) return 0.0;
    const double target = static_cast<double>(mantissa) * std::ldexp(1.0, static_cast<int>(8 * (exp - 3)));
    if (target <= 0.0) return 0.0;
    const double diff1 = 65535.0 * std::ldexp(1.0, 208);
    return diff1 / target;
}

bool share_wire_fill_explorer_info(const uint8_t* wire, size_t len, const uint8_t* identifier, ShareWireExplorerInfo& out,
                                   uint32_t p2pool_segwit_activation_version) {
    ReadCursor r{wire, wire + len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return false;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len) || contents_len < 32 + 12 + 8) return false;
    ReadCursor cr{contents, contents + contents_len};
    uint32_t version, timestamp, bits, nonce;
    uint256_t prev_block;
    const uint8_t* share_info_start = nullptr;
    size_t share_info_len = 0;
    std::vector<uint256_t> ref_merkle_branch;
    uint64_t last_txout_nonce = 0;
    uint8_t hash_link_state[32];
    uint64_t hash_link_length = 0;
    std::vector<uint256_t> merkle_branch;
    bool use_segwit_merkle = false;
    std::vector<uint256_t> segwit_merkle_branch;
    if (!parseShareContents(cr, (uint8_t)type_val, p2pool_segwit_activation_version, version, prev_block, timestamp, bits, nonce,
                            share_info_start, share_info_len, ref_merkle_branch, last_txout_nonce,
                            hash_link_state, hash_link_length, merkle_branch, use_segwit_merkle, segwit_merkle_branch,
                            nullptr))
        return false;
    std::vector<uint8_t> ref_input(8 + share_info_len);
    memcpy(ref_input.data(), identifier, 8);
    memcpy(ref_input.data() + 8, share_info_start, share_info_len);
    uint256_t ref_hash = sha256d(ref_input.data(), ref_input.size());
    ref_hash = checkMerkleLink(ref_hash, ref_merkle_branch, 0);
    std::vector<uint8_t> link_data(32 + 8 + 4);
    memcpy(link_data.data(), ref_hash.data(), 32);
    memcpy(link_data.data() + 32, &last_txout_nonce, 8);
    uint32_t zero = 0;
    memcpy(link_data.data() + 40, &zero, 4);
    uint8_t inner_sha[32];
    if (hash_link_length == 0) {
        sha256_single(link_data.data(), link_data.size(), inner_sha);
    } else {
        sha256_continue(hash_link_state, hash_link_length * 8, link_data.data(), link_data.size(), inner_sha);
    }
    uint256_t gentx_hash;
    sha256_single(inner_sha, 32, gentx_hash.data());
    const auto& branch = use_segwit_merkle ? segwit_merkle_branch : merkle_branch;
    uint256_t merkle_root = checkMerkleLink(gentx_hash, branch, 0);
    out.version = version;
    out.timestamp = timestamp;
    out.bits_compact = bits;
    out.header_nonce = nonce;
    out.prev_block_hex = uint256_to_hex(prev_block);
    out.merkle_root_hex = uint256_to_hex(merkle_root);
    out.network_difficulty = compact_bits_to_bitcoin_difficulty(bits);
    return true;
}

bool share_wire_extract_min_header_info(const uint8_t* wire, size_t wire_len, ShareWireExplorerInfo& out) {
    ReadCursor r{wire, wire + wire_len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return false;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len)) return false;
    ReadCursor cr{contents, contents + contents_len};

    uint64_t version_u64 = 0;
    if (!readVarint(cr, version_u64)) return false;
    if (cr.left() < 32 + 12) return false;

    uint32_t ts = 0;
    uint32_t bits = 0;
    uint32_t nonce = 0;
    uint256_t prev{};
    memcpy(prev.data(), cr.p, 32);
    memcpy(&ts, cr.p + 32, 4);
    memcpy(&bits, cr.p + 36, 4);
    memcpy(&nonce, cr.p + 40, 4);

    out.version = static_cast<uint32_t>(version_u64);
    out.timestamp = ts;
    out.bits_compact = bits;
    out.header_nonce = nonce;
    out.prev_block_hex = uint256_to_hex(prev);
    out.merkle_root_hex.clear();
    out.network_difficulty = compact_bits_to_bitcoin_difficulty(bits);
    return true;
}

bool share_wire_parse_meta(const uint8_t* wire, size_t wire_len, ShareChainMeta& out,
                             uint32_t segwit_activation_version) {
    ReadCursor r{wire, wire + wire_len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return false;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len) || contents_len < 32 + 12 + 8) return false;
    ReadCursor cr{contents, contents + contents_len};
    uint32_t version, timestamp, bits, nonce;
    uint256_t prev_block;
    const uint8_t* share_info_start = nullptr;
    size_t share_info_len = 0;
    std::vector<uint256_t> ref_merkle_branch;
    uint64_t last_txout_nonce = 0;
    uint8_t hash_link_state[32];
    uint64_t hash_link_length = 0;
    std::vector<uint256_t> merkle_branch;
    bool use_segwit_merkle = false;
    std::vector<uint256_t> segwit_merkle_branch;
    if (parseShareContents(cr, (uint8_t)type_val, segwit_activation_version, version, prev_block, timestamp, bits, nonce,
                           share_info_start, share_info_len, ref_merkle_branch, last_txout_nonce,
                           hash_link_state, hash_link_length, merkle_branch, use_segwit_merkle, segwit_merkle_branch,
                           &out)) {
        return true;
    }

    std::cerr << "[PARSE] Standard parse FAILED, trying legacy fallback... type=" << type_val << '\n';
    const bool ok = parse_meta_minimal_fallback(wire, wire_len, out);
    std::cerr << "[PARSE] Legacy fallback: " << (ok ? "SUCCESS" : "FAILED") << '\n';
    return ok;
}

/** Compare abswork as 128-bit little-endian unsigned. */
static int cmp_abswork16(const uint8_t a[16], const uint8_t b[16]) {
    for (int i = 15; i >= 0; --i) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

ShareTracker::ShareTracker(const uint8_t* identifier, uint32_t segwit_activation_version)
    : identifier_(identifier), segwit_activation_version_(segwit_activation_version) {}

void ShareTracker::setOnBestShareChanged(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(best_changed_cb_mutex_);
    on_best_share_changed_ = std::move(cb);
}

void ShareTracker::setSuppressTipRecompute(bool on) {
    std::optional<uint256_t> old_best;
    std::optional<uint256_t> new_best;
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        suppress_tip_recompute_ = on;
        if (!on) {
            old_best = best_share_hash_;
            changed = recomputeBestShareLocked();
            new_best = best_share_hash_;
            if (changed && new_best.has_value()) {
                const size_t best_depth_now = chain_depth_unlocked_(*new_best);
                const auto now = std::chrono::steady_clock::now();
                best_depth_history_.push_back({now, best_depth_now});
                while (best_depth_history_.size() > 512) best_depth_history_.pop_front();
                while (!best_depth_history_.empty() &&
                       std::chrono::duration_cast<std::chrono::seconds>(now - best_depth_history_.front().first).count() >
                           1800) {
                    best_depth_history_.pop_front();
                }
            }
        }
    }
    if (!on && changed) {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lk(best_changed_cb_mutex_);
            cb = on_best_share_changed_;
        }
        if (cb) cb();
    }
}

bool ShareTracker::recomputeBestShareLocked() {
    const std::optional<uint256_t> before = best_share_hash_;
    if (by_hash_.empty()) {
        best_share_hash_.reset();
        std::memset(best_abswork_, 0, sizeof(best_abswork_));
        return before != best_share_hash_;
    }

    // Hashes that appear as someone else's previous_share (i.e. have a child in the tracker).
    std::set<uint256_t> is_parent_of_some_share;
    for (const auto& kv : parent_share_) {
        if (!uint256_is_zero(kv.second))
            is_parent_of_some_share.insert(kv.second);
    }

    struct TipCand {
        uint256_t tip{};
        size_t depth = 0;
        bool has_aw = false;
        uint8_t aw[16]{};
    };
    std::vector<TipCand> tips;
    tips.reserve(by_hash_.size());
    for (const auto& kv : by_hash_) {
        const uint256_t& h = kv.first;
        if (is_parent_of_some_share.count(h))
            continue;
        TipCand tc;
        tc.tip = h;
        tc.depth = chain_depth_unlocked_(h);
        auto mit = meta_.find(h);
        if (mit != meta_.end() && mit->second.has_abswork) {
            tc.has_aw = true;
            std::memcpy(tc.aw, mit->second.abswork, 16);
        }
        tips.push_back(tc);
    }

    auto pick_by_abswork_fallback = [&]() {
        bool any = false;
        uint256_t best_h{};
        uint8_t best_aw[16]{};
        for (const auto& mkv : meta_) {
            if (!mkv.second.has_abswork) continue;
            if (!any || cmp_abswork16(mkv.second.abswork, best_aw) > 0) {
                any = true;
                best_h = mkv.first;
                std::memcpy(best_aw, mkv.second.abswork, 16);
            }
        }
        if (any) {
            best_share_hash_ = best_h;
            std::memcpy(best_abswork_, best_aw, 16);
        } else {
            best_share_hash_ = by_hash_.begin()->first;
            std::memset(best_abswork_, 0, sizeof(best_abswork_));
            auto mit = meta_.find(*best_share_hash_);
            if (mit != meta_.end() && mit->second.has_abswork)
                std::memcpy(best_abswork_, mit->second.abswork, 16);
        }
    };

    if (tips.empty()) {
        pick_by_abswork_fallback();
        return before != best_share_hash_;
    }

    size_t best_depth = 0;
    for (const auto& t : tips)
        best_depth = std::max(best_depth, t.depth);

    std::vector<TipCand> tier;
    for (const auto& t : tips) {
        if (t.depth == best_depth)
            tier.push_back(t);
    }

    size_t pick = 0;
    for (size_t i = 1; i < tier.size(); ++i) {
        const TipCand& a = tier[pick];
        const TipCand& b = tier[i];
        if (!a.has_aw && b.has_aw) {
            pick = i;
            continue;
        }
        if (a.has_aw && !b.has_aw)
            continue;
        if (!a.has_aw && !b.has_aw) {
            if (b.tip < a.tip)
                pick = i;
            continue;
        }
        const int c = cmp_abswork16(b.aw, a.aw);
        if (c > 0)
            pick = i;
        else if (c == 0 && b.tip < a.tip)
            pick = i;
    }

    best_share_hash_ = tier[pick].tip;
    std::memset(best_abswork_, 0, sizeof(best_abswork_));
    auto mit = meta_.find(*best_share_hash_);
    if (mit != meta_.end() && mit->second.has_abswork)
        std::memcpy(best_abswork_, mit->second.abswork, 16);

    return before != best_share_hash_;
}

bool ShareTracker::add(const uint8_t* wire, size_t wire_len) {
    PROFILE_SCOPE("ShareTracker::add");
    uint64_t wire_share_type = 0;
    {
        ReadCursor wr{wire, wire + wire_len};
        (void)readVarint(wr, wire_share_type);
    }
    ShareChainMeta meta{};
    const bool meta_ok = share_wire_parse_meta(wire, wire_len, meta, segwit_activation_version_);
    auto hash_bytes = share_header_hash_from_wire(wire, wire_len, identifier_, segwit_activation_version_);
    const bool used_wire_hash_fallback = hash_bytes.empty();
    if (used_wire_hash_fallback) {
        // Keep the raw share in storage (keyed by wire hash) so P2P ingestion/history continues.
        uint256_t raw = sha256d(wire, wire_len);
        hash_bytes.assign(raw.data(), raw.data() + 32);
    }
    uint256_t key;
    memcpy(key.data(), hash_bytes.data(), 32);

    std::optional<uint256_t> old_best;
    std::optional<uint256_t> new_best;
    size_t depth_key = 0;
    bool parent_missing = false;
    bool best_changed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        old_best = best_share_hash_;
        by_hash_[key] = StoredShare(wire, wire + wire_len);
        if (meta_ok) {
            meta_[key] = meta;
            parent_share_[key] = meta.previous_share_hash;
            if (!uint256_is_zero(meta.previous_share_hash)) {
                ++parent_ref_total_;
                if (by_hash_.find(meta.previous_share_hash) == by_hash_.end()) ++parent_ref_missing_;
            }
        }
        if (!suppress_tip_recompute_) {
            bool fast_path_advanced_tip = false;
            if (old_best.has_value() && meta_ok && meta.previous_share_hash == *old_best) {
                // Common hot path under normal sync: new share extends current best tip.
                best_share_hash_ = key;
                std::memset(best_abswork_, 0, sizeof(best_abswork_));
                if (meta.has_abswork) std::memcpy(best_abswork_, meta.abswork, sizeof(best_abswork_));
                best_changed = true;
                new_best = best_share_hash_;
                fast_path_advanced_tip = true;
            }
            if (!fast_path_advanced_tip) {
                best_changed = recomputeBestShareLocked();
                new_best = best_share_hash_;
            }
        } else {
            new_best = best_share_hash_;
            best_changed = (old_best != new_best);
        }
        depth_key = chain_depth_unlocked_(key);
        if (!suppress_tip_recompute_ && best_changed && new_best.has_value()) {
            const size_t best_depth_now = chain_depth_unlocked_(*new_best);
            const auto now = std::chrono::steady_clock::now();
            best_depth_history_.push_back({now, best_depth_now});
            while (best_depth_history_.size() > 512) best_depth_history_.pop_front();
            while (!best_depth_history_.empty() &&
                   std::chrono::duration_cast<std::chrono::seconds>(now - best_depth_history_.front().first).count() > 1800) {
                best_depth_history_.pop_front();
            }
        }
        if (meta_ok)
            parent_missing =
                !uint256_is_zero(meta.previous_share_hash) && (by_hash_.find(meta.previous_share_hash) == by_hash_.end());
    }

    if (tracker_diag_enabled()) {
        std::cerr << "[TRACKER] Adding share: hash=" << uint256_to_hex(key) << " prev="
                  << (meta_ok ? uint256_to_hex(meta.previous_share_hash) : std::string("n/a")) << " height=" << depth_key
                  << " wire_share_type=" << wire_share_type << " meta_ok=" << (meta_ok ? 1 : 0)
                  << " has_abswork=" << ((meta_ok && meta.has_abswork) ? 1 : 0)
                  << " wire_hash_fallback=" << (used_wire_hash_fallback ? 1 : 0) << '\n';
        const std::string tw = (meta_ok && meta.has_abswork) ? abswork16_hex_lower(meta.abswork) : std::string("n/a");
        std::cerr << "[TRACKER] Share added to chain: depth=" << depth_key << " total_work=" << tw << '\n';
        if (parent_missing)
            std::cerr << "[TRACKER] Orphan warning: parent " << uint256_to_hex(meta.previous_share_hash) << " not in tracker for share "
                      << uint256_to_hex(key) << '\n';
        if (best_changed)
            std::cerr << "[TRACKER] Best share updated: old=" << (old_best ? uint256_to_hex(*old_best) : std::string("None")) << " new="
                      << (new_best ? uint256_to_hex(*new_best) : std::string("None")) << '\n';
        if (new_best.has_value()) {
            const size_t best_depth = chain_depth(*new_best);
            std::cerr << "[TRACKER] chain depth from best: " << best_depth << '\n';
            std::vector<std::string> chain_hex;
            uint256_t cur = *new_best;
            for (int i = 0; i < 10; ++i) {
                chain_hex.push_back(uint256_to_hex(cur));
                uint256_t parent{};
                if (!get_parent(cur, parent) || uint256_is_zero(parent)) break;
                cur = parent;
            }
            std::ostringstream ch;
            ch << "[TRACKER] Chain from best: count=" << chain_hex.size() << ", hashes=[";
            for (size_t i = 0; i < chain_hex.size(); ++i) {
                if (i) ch << ',';
                ch << chain_hex[i];
            }
            ch << "]\n";
            std::cerr << ch.str();
        }
    }
    if (best_changed && new_best.has_value()) {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lk(best_changed_cb_mutex_);
            cb = on_best_share_changed_;
        }
        if (cb) cb();
    }
    return true;
}

static bool uint256_from_bytes(const uint8_t* p, uint256_t& out) {
    memcpy(out.data(), p, 32);
    return true;
}

static size_t varintSize(const uint8_t* p, const uint8_t* end) {
    if (p >= end) return 0;
    if (*p < 0xfd) return 1;
    if (*p == 0xfd) return 1 + 2;
    if (*p == 0xfe) return 1 + 4;
    return 1 + 8;
}

std::vector<StoredShare> ShareTracker::get_chain(const uint256_t& share_hash, size_t max_count,
                                                 const std::set<uint256_t>& stops) const {
    std::vector<StoredShare> result;
    std::lock_guard<std::mutex> lock(mutex_);
    uint256_t current = share_hash;
    for (size_t i = 0; i < max_count; ++i) {
        auto it = by_hash_.find(current);
        if (it == by_hash_.end()) break;
        result.push_back(it->second);
        if (stops.count(current)) break;
        auto pit = parent_share_.find(current);
        if (pit == parent_share_.end()) break;
        current = pit->second;
        bool is_zero = true;
        for (int j = 0; j < 32; ++j)
            if (current[j] != 0) {
                is_zero = false;
                break;
            }
        if (is_zero) break;
    }
    return result;
}

bool ShareTracker::get(const uint256_t& hash, StoredShare& out) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = by_hash_.find(hash);
    if (it == by_hash_.end()) return false;
    out = it->second;
    return true;
}

std::vector<std::pair<uint256_t, StoredShare>> ShareTracker::snapshot() const {
    std::vector<std::pair<uint256_t, StoredShare>> out;
    std::lock_guard<std::mutex> lock(mutex_);
    out.reserve(by_hash_.size());
    for (const auto& kv : by_hash_) out.push_back(kv);
    return out;
}

size_t ShareTracker::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return by_hash_.size();
}

std::optional<uint256_t> ShareTracker::best_share_hash() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return best_share_hash_;
}

bool ShareTracker::get_parent(const uint256_t& share_hash, uint256_t& out_parent) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = parent_share_.find(share_hash);
    if (it == parent_share_.end()) {
        if (tracker_diag_enabled()) {
            std::cerr << "[TRACKER] get_parent(" << uint256_to_hex(share_hash) << ") -> NOT FOUND\n";
        }
        return false;
    }
    out_parent = it->second;
    if (tracker_diag_enabled()) {
        std::cerr << "[TRACKER] get_parent(" << uint256_to_hex(share_hash) << ") -> found parent="
                  << uint256_to_hex(out_parent) << '\n';
    }
    return true;
}

size_t ShareTracker::chain_depth_unlocked_(const uint256_t& share_hash) const {
    size_t depth = 0;
    uint256_t cur = share_hash;
    constexpr size_t kMaxWalk = 500000;
    for (;;) {
        auto pit = parent_share_.find(cur);
        if (pit == parent_share_.end()) break;
        const uint256_t& parent = pit->second;
        bool all_zero = true;
        for (int j = 0; j < 32; ++j) {
            if (parent[static_cast<size_t>(j)] != 0) {
                all_zero = false;
                break;
            }
        }
        if (all_zero) break;
        cur = parent;
        ++depth;
        if (depth > kMaxWalk) break;
    }
    return depth;
}

size_t ShareTracker::chain_depth(const uint256_t& share_hash) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return chain_depth_unlocked_(share_hash);
}

std::vector<uint256_t> ShareTracker::collect_missing_parents_from_best(size_t max_depth, size_t max_missing) const {
    std::vector<uint256_t> missing;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!best_share_hash_.has_value() || max_depth == 0 || max_missing == 0) return missing;
    uint256_t cur = *best_share_hash_;
    for (size_t depth = 0; depth < max_depth; ++depth) {
        auto it = parent_share_.find(cur);
        if (it == parent_share_.end()) break;
        const uint256_t& parent = it->second;
        if (uint256_is_zero(parent)) break;
        if (by_hash_.find(parent) == by_hash_.end()) {
            missing.push_back(parent);
            if (missing.size() >= max_missing) break;
        }
        cur = parent;
    }
    return missing;
}

bool ShareTracker::is_doa(const uint256_t& share_hash) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = meta_.find(share_hash);
    if (it == meta_.end()) return false;
    return it->second.stale_info == 254;
}

double ShareTracker::getOrphanRatio() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (parent_ref_total_ == 0) return 0.0;
    return static_cast<double>(parent_ref_missing_) / static_cast<double>(parent_ref_total_);
}

size_t ShareTracker::getBestDepth() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!best_share_hash_.has_value()) return 0;
    return chain_depth_unlocked_(*best_share_hash_);
}

double ShareTracker::getDepthGrowthRate() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (best_depth_history_.size() < 2) return 0.0;
    const auto& first = best_depth_history_.front();
    const auto& last = best_depth_history_.back();
    const double dt = std::chrono::duration<double>(last.first - first.first).count();
    if (!(dt > 0.0)) return 0.0;
    const double dd = static_cast<double>(last.second) - static_cast<double>(first.second);
    return dd / dt;
}

bool ShareTracker::get_meta(const uint256_t& share_hash, ShareChainMeta& out) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = meta_.find(share_hash);
    if (it == meta_.end()) return false;
    out = it->second;
    return true;
}

bool share_wire_extract_weights_for_generation(const uint8_t* wire, size_t wire_len,
                                               uint32_t* out_share_bits_compact, uint16_t* out_donation,
                                               std::array<uint8_t, 20>* out_pubkey_hash,
                                               uint32_t p2pool_segwit_activation_version) {
    if (!out_share_bits_compact || !out_donation || !out_pubkey_hash) return false;
    ReadCursor r{wire, wire + wire_len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return false;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len) || contents_len < 32 + 12 + 8) return false;
    ReadCursor cr{contents, contents + contents_len};
    uint32_t version, timestamp, bits, nonce;
    uint256_t prev_block;
    const uint8_t* share_info_start = nullptr;
    size_t share_info_len = 0;
    std::vector<uint256_t> ref_merkle_branch;
    uint64_t last_txout_nonce = 0;
    uint8_t hash_link_state[32]{};
    uint64_t hash_link_length = 0;
    std::vector<uint256_t> merkle_branch;
    bool use_segwit_merkle = false;
    std::vector<uint256_t> segwit_merkle_branch;
    const char* ex = std::getenv("P2POOL_EXTRACT_LOG");
    const bool extract_log = ex && ex[0] == '1' && (ex[1] == '\0' || ex[1] == ' ');
    if (extract_log) {
        std::cerr << "[EXTRACT] share_wire_extract_weights: outer_type=" << static_cast<int>(type_val)
                  << " wire_len=" << wire_len << " contents_len=" << contents_len << '\n';
    }
    if (!parseShareContents(cr, static_cast<uint8_t>(type_val), p2pool_segwit_activation_version, version, prev_block,
                            timestamp, bits, nonce, share_info_start, share_info_len, ref_merkle_branch, last_txout_nonce,
                            hash_link_state, hash_link_length, merkle_branch, use_segwit_merkle, segwit_merkle_branch,
                            nullptr, out_share_bits_compact, out_donation, out_pubkey_hash)) {
        if (extract_log) std::cerr << "[EXTRACT] parseShareContents failed (weights path)\n";
        return false;
    }
    if (extract_log) {
        std::cerr << "[EXTRACT] ok gen_share_bits_compact=0x" << std::hex << *out_share_bits_compact << std::dec
                  << " donation=" << *out_donation << '\n';
    }
    return true;
}

bool share_wire_extract_min_header_timestamp(const uint8_t* wire, size_t wire_len, uint32_t* out_ts) {
    ReadCursor r{wire, wire + wire_len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return false;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len) || contents_len < 32 + 12 + 8) return false;
    ReadCursor cr{contents, contents + contents_len};
    uint64_t u;
    if (!readVarint(cr, u)) return false;
    if (cr.left() < 32 + 4) return false;
    cr.p += 32;
    memcpy(out_ts, cr.p, 4);
    return true;
}

static bool skip_min_header_in_contents(ReadCursor& cr) {
    uint64_t u;
    if (!readVarint(cr, u)) return false;
    if (cr.left() < 32 + 12) return false;
    cr.p += 32 + 12;
    return true;
}

/** After min_header: share_info. Optionally fill new_tx hashes and/or max_bits (floating compact). */
static bool parse_share_info_tx_and_max(ReadCursor& cr, uint8_t share_type, uint32_t segwit_activation_version,
                                        std::vector<uint256_t>* out_new_hashes, uint32_t* out_max_bits) {
    const bool share_info_segwit =
        segwit_activation_version > 0 && static_cast<uint32_t>(share_type) >= segwit_activation_version;
    uint64_t u;
    if (cr.left() < 32) return false;
    cr.p += 32;
    if (!readVarint(cr, u)) return false;
    if (cr.left() < (size_t)u) return false;
    cr.p += (size_t)u;
    const size_t share_nonce_bytes = 4;
    if (cr.left() < share_nonce_bytes) return false;
    cr.p += share_nonce_bytes;
    if (share_type >= 34) {
        const uint8_t* addr_ptr = nullptr;
        size_t addr_len = 0;
        if (!readVarstr(cr, addr_ptr, addr_len)) return false;
        if (cr.left() < 8 + 2 + 1) return false;
        cr.p += 8 + 2 + 1;
    } else {
        if (cr.left() < 20 + 8 + 2 + 1) return false;
        cr.p += 20 + 8 + 2 + 1;
    }
    if (!readVarint(cr, u)) return false;
    if (share_info_segwit) {
        if (!readVarint(cr, u)) return false;
        if (u > ((cr.left() >= 32 ? (cr.left() - 32) : 0) / 32)) return false;
        if (cr.left() < u * 32 + 32) return false;
        cr.p += u * 32 + 32;
    }
    if (share_type < 34) {
        if (!readVarint(cr, u)) return false;
        if (u > (cr.left() / 32)) return false;
        if (out_new_hashes) {
            out_new_hashes->clear();
            out_new_hashes->reserve((size_t)u);
            for (uint64_t i = 0; i < u; ++i) {
                if (cr.left() < 32) return false;
                uint256_t h;
                memcpy(h.data(), cr.p, 32);
                out_new_hashes->push_back(h);
                cr.p += 32;
            }
        } else {
            if (cr.left() < (size_t)u * 32) return false;
            cr.p += (size_t)u * 32;
        }
        if (!readVarint(cr, u)) return false;
        for (uint64_t i = 0; i < u * 2; ++i) {
            uint64_t v;
            if (!readVarint(cr, v)) return false;
        }
    } else if (out_new_hashes) {
        out_new_hashes->clear();
    }
    if (cr.left() < 32) return false;
    cr.p += 32;
    if (cr.left() < 4) return false;
    if (out_max_bits) {
        uint32_t le = 0;
        memcpy(&le, cr.p, 4);
        *out_max_bits = le;
    }
    return true;
}

bool share_wire_extract_new_transaction_hashes(const uint8_t* wire, size_t wire_len, std::vector<uint256_t>& out,
                                               uint32_t p2pool_segwit_activation_version) {
    ReadCursor r{wire, wire + wire_len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return false;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len)) return false;
    ReadCursor cr{contents, contents + contents_len};
    if (!skip_min_header_in_contents(cr)) return false;
    return parse_share_info_tx_and_max(cr, (uint8_t)type_val, p2pool_segwit_activation_version, &out, nullptr);
}

bool share_wire_extract_max_bits_compact(const uint8_t* wire, size_t wire_len, uint32_t* out_max_bits_compact,
                                         uint32_t p2pool_segwit_activation_version) {
    if (!out_max_bits_compact) return false;
    ReadCursor r{wire, wire + wire_len};
    uint64_t type_val;
    if (!readVarint(r, type_val) || type_val > 255) return false;
    const uint8_t* contents;
    size_t contents_len;
    if (!readVarstr(r, contents, contents_len)) return false;
    ReadCursor cr{contents, contents + contents_len};
    if (!skip_min_header_in_contents(cr)) return false;
    return parse_share_info_tx_and_max(cr, (uint8_t)type_val, p2pool_segwit_activation_version, nullptr,
                                       out_max_bits_compact);
}

std::vector<PayoutInfo> ShareTracker::calculatePayouts(const NetConfig* net, uint32_t chain_bits_compact,
                                                      int64_t subsidy_sats, int pplns_window_shares) const {
    const auto m =
        get_current_payouts_coins(*this, best_share_hash(), chain_bits_compact, subsidy_sats, net, pplns_window_shares);
    std::vector<PayoutInfo> out;
    out.reserve(m.size());
    for (const auto& pr : m) out.push_back(PayoutInfo{pr.first, pr.second});
    std::sort(out.begin(), out.end(),
              [](const PayoutInfo& a, const PayoutInfo& b) { return a.amount_coins > b.amount_coins; });
    return out;
}

std::vector<MinerStats> ShareTracker::getGlobalMinerStats(const NetConfig* net) const {
    const auto rows = estimate_sharechain_miner_hashrates(*this, best_share_hash(), net);
    if (const char* ms = std::getenv("P2POOL_MINER_STATS")) {
        if (ms && ms[0] == '1' && (ms[1] == '\0' || ms[1] == ' ')) {
            std::cerr << "[MINER_STATS] getGlobalMinerStats: rows=" << rows.size() << '\n';
            for (const auto& r : rows) {
                std::cerr << "[MINER_STATS]   " << r.address << ": hashrate_24h_hs=" << r.hashrate_24h_hs << '\n';
            }
        }
    }
    std::vector<MinerStats> out;
    out.reserve(rows.size());
    for (const auto& r : rows) {
        MinerStats m;
        m.address = r.address;
        m.hashrate_15m = r.hashrate_15m_hs;
        m.hashrate_1h = r.hashrate_1h_hs;
        m.hashrate_24h = r.hashrate_24h_hs;
        m.shares_count = r.shares_seen_24h;
        out.push_back(std::move(m));
    }
    return out;
}

static std::string json_hex_array_sorted(std::vector<std::string> hexes) {
    std::sort(hexes.begin(), hexes.end());
    std::string out = "[";
    bool first = true;
    for (const auto& h : hexes) {
        if (!first) out += ',';
        first = false;
        out += '\"';
        out += h;
        out += '\"';
    }
    out += ']';
    return out;
}

std::string share_tracker_web_best_share_hash_json(const ShareTracker& tr) {
    const auto b = tr.best_share_hash();
    if (!b) return "null"; /**< JSON null — не настоящий хеш; иначе classic ведёт на share.html из нулей. */
    const std::string hex = uint256_to_hex(*b);
    return std::string("\"") + hex + "\"";
}

std::string share_tracker_web_heads_json(const ShareTracker& tr) {
    const auto snap = tr.snapshot();
    std::set<uint256_t> referred_as_parent;
    for (const auto& pr : snap) {
        uint256_t p{};
        if (tr.get_parent(pr.first, p) && !uint256_is_zero(p)) referred_as_parent.insert(p);
    }
    std::vector<std::string> hexes;
    for (const auto& pr : snap) {
        if (!referred_as_parent.count(pr.first)) hexes.push_back(uint256_to_hex(pr.first));
    }
    return json_hex_array_sorted(std::move(hexes));
}

std::string share_tracker_web_tails_json(const ShareTracker& tr) {
    const auto snap = tr.snapshot();
    std::set<uint256_t> keyset;
    for (const auto& pr : snap) keyset.insert(pr.first);
    std::vector<std::string> hexes;
    for (const auto& pr : snap) {
        uint256_t p{};
        if (!tr.get_parent(pr.first, p)) continue;
        if (uint256_is_zero(p) || !keyset.count(p)) hexes.push_back(uint256_to_hex(pr.first));
    }
    return json_hex_array_sorted(std::move(hexes));
}

std::string share_tracker_web_verified_heads_json(const ShareTracker& tr) {
    return share_tracker_web_heads_json(tr);
}

std::string share_tracker_web_verified_tails_json(const ShareTracker& tr) {
    return share_tracker_web_tails_json(tr);
}

} // namespace p2pool
