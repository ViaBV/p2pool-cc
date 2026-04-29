#include "p2pool/p2pool_share.hpp"
#include "p2pool/share_tracker.hpp"
#include "p2pool/crypto.hpp"
#include "p2pool/sha256_midstate.hpp"
#include "p2pool/share_verify.hpp"
#include "p2pool/work.hpp"
#include "p2pool/network_config.hpp"
#include "p2pool/p2pool_job.hpp"
#include "p2pool/crypto.hpp"
#include "p2pool/profile.hpp"
#include <openssl/bn.h>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include <random>
#include <sstream>
#include <vector>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <array>
#include <ctime>
#include <unordered_map>
#include <unordered_set>

namespace p2pool {

namespace {

static const uint8_t kDonationScript[] = {
    0x41, 0x04, 0xff, 0xd0, 0x3d, 0xe4, 0x4a, 0x6e, 0x11, 0xb9, 0x91, 0x7f, 0x3a, 0x29, 0xf9, 0x44, 0x32, 0x83, 0xd9, 0x87, 0x1c, 0x9d, 0x74, 0x3e, 0xf3, 0x0d, 0x5e, 0xdc, 0xd3, 0x70, 0x94, 0xb6, 0x4d, 0x1b, 0x3d, 0x80, 0x90, 0x49, 0x6b, 0x53, 0x25, 0x67, 0x86, 0xbf, 0x5c, 0x82, 0x93, 0x2e, 0xc2, 0x3c, 0x3b, 0x74, 0xd9, 0xf0, 0x5a, 0x6f, 0x95, 0xa8, 0xb5, 0x52, 0x93, 0x52, 0x65, 0x66, 0x64, 0x4b, 0xac};

static const uint8_t kWitnessCommitHeader[] = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};

static std::string hexDecode(const std::string& hex) {
    std::string r;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        r += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    return r;
}

static std::string hexEncode(const uint8_t* d, size_t n) {
    const char* hx = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        s += hx[(d[i] >> 4) & 0xf];
        s += hx[d[i] & 0xf];
    }
    return s;
}

/** Same payout → hash160 chain as WorkBuilder::buildCoinbase (incl. BCH CashAddr and fallback). */
static bool payout_pubkey_hash160_from_work_config(const NetConfig* net, const WorkConfig& wc,
                                                   std::array<uint8_t, 20>& out) {
    if (wc.payout_pubkey_hash_hex.size() == 40) {
        auto h = hexDecode(wc.payout_pubkey_hash_hex);
        if (h.size() != 20) return false;
        memcpy(out.data(), h.data(), 20);
        return true;
    }
    if (!net) return false;

    std::string default_addr =
        (net->name == "bitcoin")           ? "1MKK8VFFtxiGYqmKyMDpSuTXFmVFtGn6es"
        : (net->name == "bitcoincash")   ? "1MKK8VFFtxiGYqmKyMDpSuTXFmVFtGn6es"
        : (net->name == "digibyte")       ? "D7dBnL2sB5F2LhJvK3mN9pQrS4tU6vW8xY"
        : (net->name == "dash_testnet")  ? ""
        : (net->name == "dash")          ? "XrAGc59RY3eJEZuNzKnTbRiLW9dHNDvpLV"
                                         : "LUzYCDVUyM7HkjF8AHBCZSCuMwSJFvuRwy";
    std::string fallback_addr = wc.fallback_address.empty() ? default_addr : wc.fallback_address;
    std::string primary_addr = wc.payout_address.empty() ? default_addr : wc.payout_address;

    uint8_t addr_ver = net->address_version_p2pkh;
    uint8_t p2sh_ver = net->address_version_p2sh;
    const char* hrp = (net->name == "bitcoin") ? "bc"
                     : (net->name == "bitcoincash") ? "bitcoincash"
                     : (net->name == "digibyte")     ? "dgb"
                     : (net->name == "dash" || net->name == "dash_testnet") ? "dash"
                                                    : "ltc";

    auto try_decode = [&](const std::string& s) -> std::optional<std::string> {
        if (s.empty()) return std::nullopt;
        auto dec = decode_address(s, addr_ver, hrp);
        if (!dec && p2sh_ver != 0x00) dec = decode_address_p2sh(s, p2sh_ver);
        if (!dec && net->name == "bitcoincash") dec = decode_address_cashaddr_p2pkh(s, "bitcoincash");
        if (!dec && net->name == "bitcoincash") dec = decode_address_cashaddr_p2sh(s, "bitcoincash");
        return dec;
    };

    std::optional<std::string> dec = try_decode(primary_addr);
    if (!dec && primary_addr != fallback_addr) dec = try_decode(fallback_addr);
    if (!dec) dec = decode_address_p2pkh(fallback_addr, addr_ver);

    if (!dec || dec->size() != 20) return false;
    memcpy(out.data(), dec->data(), 20);
    return true;
}

static bool stratum_msg_env() {
    const char* e = std::getenv("P2POOL_STRATUM_MSG");
    return e && e[0] == '1' && (e[1] == '\0' || e[1] == ' ');
}

static size_t max_coinbase_outputs_limit() {
    const char* e = std::getenv("P2POOL_MAX_COINBASE_OUTPUTS");
    if (!e || !*e) return 0;
    const long long v = std::atoll(e);
    if (v <= 0) return 0;
    if (v > 10000) return 10000;
    return static_cast<size_t>(v);
}

static void putLE32(std::vector<uint8_t>& o, uint32_t v) {
    o.push_back(v & 0xff);
    o.push_back((v >> 8) & 0xff);
    o.push_back((v >> 16) & 0xff);
    o.push_back((v >> 24) & 0xff);
}

static void putLE64(std::vector<uint8_t>& o, uint64_t v) {
    for (int i = 0; i < 8; ++i) o.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

static void putVarInt(std::vector<uint8_t>& o, uint64_t v) {
    if (v < 0xfd) {
        o.push_back(static_cast<uint8_t>(v));
    } else if (v <= 0xffff) {
        o.push_back(0xfd);
        o.push_back(v & 0xff);
        o.push_back((v >> 8) & 0xff);
    } else if (v <= 0xffffffffu) {
        o.push_back(0xfe);
        putLE32(o, static_cast<uint32_t>(v));
    } else {
        o.push_back(0xff);
        putLE32(o, static_cast<uint32_t>(v & 0xffffffffu));
        putLE32(o, static_cast<uint32_t>(v >> 32));
    }
}

static void putVarStr(std::vector<uint8_t>& o, const uint8_t* p, size_t n) {
    putVarInt(o, n);
    o.insert(o.end(), p, p + n);
}

static void appendUint256LE(std::vector<uint8_t>& o, const uint256_t& h) {
    o.insert(o.end(), h.begin(), h.end());
}

static uint256_t sha256d_pair256(const uint256_t& a, const uint256_t& b) {
    uint8_t buf[64];
    memcpy(buf, a.data(), 32);
    memcpy(buf + 32, b.data(), 32);
    return sha256d(buf, 64);
}

static uint256_t merkle_root_hashes(std::vector<uint256_t> h) {
    if (h.empty()) return {};
    while (h.size() > 1) {
        std::vector<uint256_t> n;
        for (size_t i = 0; i < h.size(); i += 2) {
            const uint256_t& L = h[i];
            const uint256_t& R = (i + 1 < h.size()) ? h[i + 1] : h[i];
            n.push_back(sha256d_pair256(L, R));
        }
        h = std::move(n);
    }
    return h[0];
}

/** Merkle branch for leaf at index 0 (coinbase), same pairing as WorkBuilder::computeMerkleBranch. */
static std::vector<uint256_t> merkle_branch_for_index0(const uint256_t& leaf0,
                                                       const std::vector<uint256_t>& rest_txids) {
    std::vector<std::pair<uint256_t, bool>> hashes;
    hashes.emplace_back(leaf0, true);
    for (const auto& h : rest_txids) hashes.emplace_back(h, false);
    if (hashes.size() == 1) return {};
    std::vector<uint256_t> branch;
    while (hashes.size() > 1) {
        std::vector<std::pair<uint256_t, bool>> next;
        for (size_t i = 0; i < hashes.size(); i += 2) {
            const auto& left = hashes[i];
            const auto& right = (i + 1 < hashes.size()) ? hashes[i + 1] : hashes[i];
            uint8_t combined[64];
            std::copy(left.first.begin(), left.first.end(), combined);
            std::copy(right.first.begin(), right.first.end(), combined + 32);
            uint256_t parent = sha256d(combined, 64);
            bool parent_is_index = left.second || right.second;
            if (left.second)
                branch.push_back(right.first);
            else if (right.second)
                branch.push_back(left.first);
            next.emplace_back(parent, parent_is_index);
        }
        hashes = std::move(next);
    }
    return branch;
}

static uint256_t target_from_compact(uint32_t bits) {
    uint64_t exp = (bits >> 24) & 0xff;
    uint32_t mant = bits & 0xffffff;
    uint256_t t{};
    if (exp <= 3) {
        uint32_t v = mant >> (8 * (3 - exp));
        t[29] = static_cast<uint8_t>(v & 0xff);
        t[30] = static_cast<uint8_t>((v >> 8) & 0xff);
        t[31] = static_cast<uint8_t>((v >> 16) & 0xff);
        return t;
    }
    size_t shift = 32 - exp;
    t[shift] = static_cast<uint8_t>(mant & 0xff);
    t[shift + 1] = static_cast<uint8_t>((mant >> 8) & 0xff);
    t[shift + 2] = static_cast<uint8_t>((mant >> 16) & 0xff);
    return t;
}

static uint256_t max_target_btc() {
    uint256_t t{};
    for (int i = 0; i < 28; ++i) t[i] = 0xff;
    t[28] = 0xff;
    t[29] = 0xff;
    t[30] = 0xff;
    t[31] = 0xff;
    return t;
}

/** Python: MAX_TARGET = 2**256 // 2**div_bits - 1 */
static uint256_t max_target_python(uint8_t div_bits, BN_CTX* ctx) {
    BIGNUM* num = BN_CTX_get(ctx);
    BN_lshift(num, BN_value_one(), 256);
    BIGNUM* div = BN_CTX_get(ctx);
    BN_lshift(div, BN_value_one(), div_bits);
    BIGNUM* q = BN_CTX_get(ctx);
    BN_div(q, nullptr, num, div, ctx);
    BN_sub_word(q, 1);
    uint8_t be[32]{};
    int nb = BN_num_bytes(q);
    if (nb > 32) nb = 32;
    if (nb > 0) BN_bn2bin(q, be + (32 - nb));
    uint256_t o{};
    for (int i = 0; i < 32; ++i) o[i] = be[31 - i];
    return o;
}

static uint256_t bn_to_u256_le(const BIGNUM* bn) {
    uint8_t be[32]{};
    int nb = BN_num_bytes(bn);
    if (nb > 32) nb = 32;
    if (nb > 0) BN_bn2bin(bn, be + (32 - nb));
    uint256_t o{};
    for (int i = 0; i < 32; ++i) o[i] = be[31 - i];
    return o;
}

static void bn_from_u256_le(const uint256_t& x, BIGNUM* o) {
    uint8_t be[32];
    for (int i = 0; i < 32; ++i) be[i] = x[31 - i];
    BN_bin2bn(be, 32, o);
}

static uint32_t floating_bits_from_target_upper_bound(const uint256_t& target, BN_CTX* ctx) {
    BIGNUM* t = BN_CTX_get(ctx);
    bn_from_u256_le(target, t);
    int nbytes = BN_num_bytes(t);
    if (nbytes <= 0) return 0x207fffffu;
    std::vector<unsigned char> raw(nbytes);
    BN_bn2bin(t, raw.data());
    size_t start = 0;
    while (start < raw.size() && raw[start] == 0) ++start;
    std::vector<unsigned char> n(raw.begin() + start, raw.end());
    if (!n.empty() && n[0] >= 128) n.insert(n.begin(), 0);
    size_t nb = n.size();
    unsigned char b2[4];
    b2[0] = static_cast<unsigned char>(nb & 0xff);
    b2[1] = nb > 0 ? n[0] : 0;
    b2[2] = nb > 1 ? n[1] : 0;
    b2[3] = nb > 2 ? n[2] : 0;
    return static_cast<uint32_t>(b2[0]) | (static_cast<uint32_t>(b2[1]) << 8) | (static_cast<uint32_t>(b2[2]) << 16) |
           (static_cast<uint32_t>(b2[3]) << 24);
}

static void target_to_avg_attempts(const uint256_t& target, BIGNUM* out, BN_CTX* ctx) {
    BIGNUM* t = BN_CTX_get(ctx);
    bn_from_u256_le(target, t);
    BIGNUM* one = BN_CTX_get(ctx);
    BN_one(one);
    BIGNUM* denom = BN_CTX_get(ctx);
    BN_add(denom, t, one);
    BIGNUM* num = BN_CTX_get(ctx);
    BN_set_bit(num, 256);
    BN_div(out, nullptr, num, denom, ctx);
}

static void clip_bn_target(BIGNUM* x, const uint256_t& lo, const uint256_t& hi, BN_CTX* ctx) {
    BIGNUM* blo = BN_CTX_get(ctx);
    BIGNUM* bhi = BN_CTX_get(ctx);
    bn_from_u256_le(lo, blo);
    bn_from_u256_le(hi, bhi);
    if (BN_cmp(x, blo) < 0) BN_copy(x, blo);
    if (BN_cmp(x, bhi) > 0) BN_copy(x, bhi);
}

static std::vector<uint8_t> script_p2pkh20(const std::array<uint8_t, 20>& ph) {
    return {0x76, 0xa9, 0x14, ph[0], ph[1], ph[2], ph[3], ph[4], ph[5], ph[6], ph[7], ph[8], ph[9],
            ph[10], ph[11], ph[12], ph[13], ph[14], ph[15], ph[16], ph[17], ph[18], ph[19], 0x88, 0xac};
}

static uint256_t txid_stripped_hex(const std::string& txhex) {
    std::string raw = hexDecode(txhex);
    return sha256d(reinterpret_cast<const uint8_t*>(raw.data()), raw.size());
}

static uint256_t wtxid_full_hex(const std::string& txhex) {
    return txid_stripped_hex(txhex);
}

static uint256_t nth_parent(ShareTracker& tr, uint256_t h, int n) {
    uint256_t cur = h;
    for (int i = 0; i < n; ++i) {
        uint256_t p;
        if (!tr.get_parent(cur, p)) break;
        bool z = true;
        for (uint8_t b : p)
            if (b) z = false;
        if (z) break;
        cur = p;
    }
    return cur;
}

static bool uint256_all_zero(const uint256_t& h) {
    for (uint8_t b : h)
        if (b) return false;
    return true;
}

static uint16_t donation_scaled(double pct) {
    long v = std::lround(65535.0 * pct / 100.0);
    if (v < 0) v = 0;
    if (v > 65535) v = 65535;
    return static_cast<uint16_t>(v);
}

/** Pack tx_id (no witness): segwit tx without witness data. */
static std::vector<uint8_t> pack_tx_id_segwit_stripped(uint32_t version, const std::vector<uint8_t>& coinbase_script,
                                                     const std::vector<std::pair<int64_t, std::vector<uint8_t>>>& outs,
                                                     uint32_t locktime) {
    std::vector<uint8_t> o;
    putLE32(o, version);
    o.push_back(0);
    o.push_back(1);
    putVarInt(o, 1);
    for (int z = 0; z < 32; ++z) o.push_back(0);
    putLE32(o, 0xffffffffu);
    putVarStr(o, coinbase_script.data(), coinbase_script.size());
    putLE32(o, 0xffffffffu);
    putVarInt(o, outs.size());
    for (const auto& vo : outs) {
        putLE64(o, static_cast<uint64_t>(vo.first));
        putVarStr(o, vo.second.data(), vo.second.size());
    }
    putLE32(o, locktime);
    return o;
}

/** Classic v1 tx serialization (no segwit marker); txid preimage for non-segwit p2pool shares (e.g. jtoomim BCH). */
static std::vector<uint8_t> pack_tx_id_v1_legacy(uint32_t version, const std::vector<uint8_t>& coinbase_script,
                                                  const std::vector<std::pair<int64_t, std::vector<uint8_t>>>& outs,
                                                  uint32_t locktime) {
    std::vector<uint8_t> o;
    putLE32(o, version);
    putVarInt(o, 1);
    for (int z = 0; z < 32; ++z) o.push_back(0);
    putLE32(o, 0xffffffffu);
    putVarStr(o, coinbase_script.data(), coinbase_script.size());
    putLE32(o, 0xffffffffu);
    putVarInt(o, outs.size());
    for (const auto& vo : outs) {
        putLE64(o, static_cast<uint64_t>(vo.first));
        putVarStr(o, vo.second.data(), vo.second.size());
    }
    putLE32(o, locktime);
    return o;
}

static std::vector<uint8_t> pack_tx_full_segwit(uint32_t version, const std::vector<uint8_t>& coinbase_script,
                                              const std::vector<std::pair<int64_t, std::vector<uint8_t>>>& outs,
                                              const std::vector<std::vector<uint8_t>>& witness_stack, uint32_t locktime) {
    std::vector<uint8_t> o;
    putLE32(o, version);
    o.push_back(0);
    o.push_back(1);
    putVarInt(o, 1);
    for (int z = 0; z < 32; ++z) o.push_back(0);
    putLE32(o, 0xffffffffu);
    putVarStr(o, coinbase_script.data(), coinbase_script.size());
    putLE32(o, 0xffffffffu);
    putVarInt(o, outs.size());
    for (const auto& vo : outs) {
        putLE64(o, static_cast<uint64_t>(vo.first));
        putVarStr(o, vo.second.data(), vo.second.size());
    }
    putVarInt(o, witness_stack.size());
    for (const auto& w : witness_stack) {
        putVarStr(o, w.data(), w.size());
    }
    putLE32(o, locktime);
    return o;
}

static void prefix_to_hash_link(const std::vector<uint8_t>& tx_id_pack, std::vector<uint8_t>& out_state,
                                uint64_t& out_len_bytes) {
    size_t plen = tx_id_pack.size() >= 44 ? tx_id_pack.size() - 44 : 0;
    std::vector<uint8_t> prefix(tx_id_pack.begin(), tx_id_pack.begin() + static_cast<std::ptrdiff_t>(plen));
    uint8_t state[32]{};
    uint64_t bits = 0;
    uint8_t pend[64]{};
    size_t pl = 0;
    sha256_prefix_absorb(prefix.data(), prefix.size(), state, bits, pend, pl);
    out_state.assign(state, state + 32);
    out_len_bytes = prefix.size();
}

static void append_hash_link(std::vector<uint8_t>& o, const std::vector<uint8_t>& state, uint64_t length_bytes) {
    o.insert(o.end(), state.begin(), state.end());
    putVarStr(o, nullptr, 0);
    putVarInt(o, length_bytes);
}

static void append_merkle_link(std::vector<uint8_t>& o, const std::vector<uint256_t>& br) {
    putVarInt(o, br.size());
    for (const auto& h : br) appendUint256LE(o, h);
}

static uint256_t check_merkle_link(uint256_t tip, const std::vector<uint256_t>& branch, size_t index) {
    for (size_t i = 0; i < branch.size(); ++i) {
        uint8_t c[64];
        if ((index >> i) & 1) {
            memcpy(c, branch[i].data(), 32);
            memcpy(c + 32, tip.data(), 32);
        } else {
            memcpy(c, tip.data(), 32);
            memcpy(c + 32, branch[i].data(), 32);
        }
        tip = sha256d(c, 64);
    }
    return tip;
}

static void append_share_info(std::vector<uint8_t>& o, bool include_segwit_share_info, const uint256_t& prev_share,
                              const std::vector<uint8_t>& coinbase, uint32_t share_nonce, const std::array<uint8_t, 20>& pubkey_h,
                              int64_t subsidy, uint16_t donation, uint8_t stale, uint32_t desired_ver,
                              const std::vector<uint256_t>& segwit_br, const uint256_t& wtxid_root,
                              const std::vector<uint256_t>& new_txh, const std::vector<uint64_t>& tx_refs_pairs,
                              const uint256_t& far_hash, uint32_t max_bits, uint32_t share_bits, uint32_t ts, uint32_t absheight,
                              const uint8_t abswork[16]) {
    appendUint256LE(o, prev_share);
    putVarStr(o, coinbase.data(), coinbase.size());
    putLE32(o, share_nonce);
    o.insert(o.end(), pubkey_h.begin(), pubkey_h.end());
    putLE64(o, static_cast<uint64_t>(subsidy));
    o.push_back(static_cast<uint8_t>(donation & 0xff));
    o.push_back(static_cast<uint8_t>((donation >> 8) & 0xff));
    o.push_back(stale);
    putVarInt(o, desired_ver);
    if (include_segwit_share_info) {
        putVarInt(o, segwit_br.size());
        for (const auto& h : segwit_br) appendUint256LE(o, h);
        appendUint256LE(o, wtxid_root);
    }
    putVarInt(o, new_txh.size());
    for (const auto& h : new_txh) appendUint256LE(o, h);
    putVarInt(o, tx_refs_pairs.size() / 2);
    for (uint64_t v : tx_refs_pairs) putVarInt(o, v);
    appendUint256LE(o, far_hash);
    putLE32(o, max_bits);
    putLE32(o, share_bits);
    putLE32(o, ts);
    putLE32(o, absheight);
    o.insert(o.end(), abswork, abswork + 16);
}

static uint256_t ref_hash_bytes(const uint8_t* ident8, const std::vector<uint8_t>& share_info_packed,
                                const std::vector<uint256_t>& ref_br) {
    std::vector<uint8_t> buf(8 + share_info_packed.size());
    memcpy(buf.data(), ident8, 8);
    memcpy(buf.data() + 8, share_info_packed.data(), share_info_packed.size());
    uint256_t h = sha256d(buf.data(), buf.size());
    return check_merkle_link(h, ref_br, 0);
}

} // namespace

/**
 * Consecutive shares backward from cur that exist in the tracker (same traversal as PPLNS payout loops).
 * Parent pointers can reference missing ancestors; counting only stored shares fixes max_shares vs payout walk.
 */
/** Backward count of consecutive stored shares from cur. If stop_after_depth > 0, stop once d reaches it (true depth >= that value). */
static int sharechain_stored_depth_backward(const ShareTracker& tracker, uint256_t cur, int stop_after_depth = 0) {
    int d = 0;
    for (;;) {
        if (uint256_is_zero(cur)) break;
        StoredShare sw;
        if (!tracker.get(cur, sw)) break;
        ++d;
        if (stop_after_depth > 0 && d >= stop_after_depth) return stop_after_depth;
        uint256_t p{};
        if (!tracker.get_parent(cur, p)) {
            ShareChainMeta m{};
            if (!tracker.get_meta(cur, m)) break;
            p = m.previous_share_hash;
        }
        if (uint256_is_zero(p)) break;
        cur = p;
    }
    return d;
}

static bool payout_diag_log_enabled() {
    const char* e = std::getenv("P2POOL_PAYOUT_LOG");
    return e && e[0] == '1' && (e[1] == '\0' || e[1] == ' ');
}

static bool next_parent_with_fallback(const ShareTracker& tracker, const uint256_t& cur, uint256_t& out_parent) {
    if (tracker.get_parent(cur, out_parent)) return true;
    ShareChainMeta m{};
    if (tracker.get_meta(cur, m)) {
        out_parent = m.previous_share_hash;
        return true;
    }
    return false;
}

static int operator_fee_pct_from_env() {
    const char* e = std::getenv("P2POOL_OPERATOR_FEE_PCT");
    if (!e || !*e) return 0;
    const long v = std::strtol(e, nullptr, 10);
    if (v <= 0) return 0;
    if (v > 50) return 50;
    return static_cast<int>(v);
}

static int developer_fee_pct_from_env() {
    const char* e = std::getenv("P2POOL_DEV_FEE_PCT");
    if (!e || !*e) return 0;
    const long v = std::strtol(e, nullptr, 10);
    if (v <= 0) return 0;
    if (v > 50) return 50;
    return static_cast<int>(v);
}

static std::string operator_fee_address_string(const WorkConfig& wc) {
    if (const char* e = std::getenv("P2POOL_OPERATOR_ADDRESS"))
        if (e[0] != '\0') return std::string(e);
    return wc.payout_address;
}

static std::string developer_fee_address_string(const WorkConfig& wc) {
    if (const char* e = std::getenv("P2POOL_DEV_FEE_ADDRESS"))
        if (e[0] != '\0') return std::string(e);
    if (const char* e = std::getenv("P2POOL_OPERATOR_ADDRESS"))
        if (e[0] != '\0') return std::string(e);
    return wc.payout_address;
}

/** Extra P2PKH output: pct% of current non-donation gentx outputs, taken proportionally (integer floors). */
static void apply_named_fee_to_gentx_amounts(const char* fee_name, int pct, const std::string& fee_addr,
                                             const NetConfig* net, int64_t coinbase_value,
                                             std::map<std::vector<uint8_t>, int64_t>& amounts,
                                             const std::vector<uint8_t>& don_script) {
    if (pct <= 0 || !net) return;

    int64_t gross_non_don = 0;
    for (const auto& pr : amounts) {
        if (pr.first != don_script) gross_non_don += pr.second;
    }
    if (gross_non_don <= 0) return;

    int64_t op_fee = (gross_non_don * static_cast<int64_t>(pct)) / 100;
    if (op_fee <= 0) return;
    if (op_fee >= gross_non_don) {
        if (payout_diag_log_enabled())
            std::cerr << "[PAYOUT] " << fee_name << " skipped: gross_non_don=" << gross_non_don << " fee_sats=" << op_fee
                      << '\n';
        return;
    }

    std::vector<uint8_t> op_script;
    {
        WorkConfig tmp;
        tmp.payout_address = fee_addr;
        tmp.fallback_address.clear();
        tmp.payout_pubkey_hash_hex.clear();
        std::array<uint8_t, 20> h{};
        if (!payout_pubkey_hash160_from_work_config(net, tmp, h)) {
            std::cerr << "[PAYOUT] " << fee_name << " pct=" << pct
                      << "% but fee address is invalid (set env address or --address)\n";
            return;
        }
        op_script = script_p2pkh20(h);
    }
    if (op_script == don_script) {
        std::cerr << "[PAYOUT] " << fee_name << " skipped: fee script equals DONATION_SCRIPT\n";
        return;
    }

    const int64_t aim_non_don = gross_non_don - op_fee;
    for (auto& pr : amounts) {
        if (pr.first == don_script) continue;
        pr.second = (pr.second * static_cast<int64_t>(100 - pct)) / 100;
    }
    int64_t new_sum = 0;
    for (const auto& pr : amounts) {
        if (pr.first != don_script) new_sum += pr.second;
    }
    int64_t dust = aim_non_don - new_sum;
    if (dust != 0) {
        for (auto& pr : amounts) {
            if (pr.first == don_script) continue;
            pr.second += dust;
            break;
        }
    }

    amounts[op_script] += op_fee;

    int64_t ssum_nd = 0;
    for (const auto& pr : amounts) {
        if (pr.first != don_script) ssum_nd += pr.second;
    }
    amounts[don_script] = coinbase_value - ssum_nd;

    if (payout_diag_log_enabled()) {
        std::cerr << "[PAYOUT] " << fee_name << " applied: pct=" << pct << "% fee_sats=" << op_fee
                  << " coinbase_sats=" << coinbase_value << " donation_out_sats=" << amounts[don_script] << '\n';
    }
}

static void apply_operator_fee_to_gentx_amounts(const NetConfig* net, const WorkConfig& wc, int64_t coinbase_value,
                                                std::map<std::vector<uint8_t>, int64_t>& amounts,
                                                const std::vector<uint8_t>& don_script) {
    const int pct = operator_fee_pct_from_env();
    const std::string op_addr = operator_fee_address_string(wc);
    apply_named_fee_to_gentx_amounts("operator fee", pct, op_addr, net, coinbase_value, amounts, don_script);
}

static void apply_developer_fee_to_gentx_amounts(const NetConfig* net, const WorkConfig& wc, int64_t coinbase_value,
                                                 std::map<std::vector<uint8_t>, int64_t>& amounts,
                                                 const std::vector<uint8_t>& don_script) {
    const int pct = developer_fee_pct_from_env();
    const std::string dev_addr = developer_fee_address_string(wc);
    apply_named_fee_to_gentx_amounts("developer fee", pct, dev_addr, net, coinbase_value, amounts, don_script);
}

std::optional<StratumJob> fetch_job_p2pool(RpcClient& rpc, const NetConfig* net, const WorkConfig& wc,
                                           ShareTracker& tracker, double* out_rpc_ms) {
    if (!net) return std::nullopt;
    if (net->name == "dash" || net->name == "dash_testnet") return std::nullopt;

    auto rules = net->getblocktemplate_rules;
    double rpc_ms = -1;
    auto tmpl = rpc.getBlockTemplate(rules, &rpc_ms);
    if (out_rpc_ms) *out_rpc_ms = rpc_ms;
    if (!tmpl) return std::nullopt;

    const bool use_segwit_gentx = net->p2pool_segwit_activation_version > 0;

    std::array<uint8_t, 20> pubkey_hash{};
    if (!payout_pubkey_hash160_from_work_config(net, wc, pubkey_hash)) {
        if (stratum_msg_env())
            std::cerr << "[STRATUM] fetch_job_p2pool: could not decode payout (hex/address/CashAddr/fallback)\n";
        return std::nullopt;
    }

    BN_CTX* ctx = BN_CTX_new();
    if (!ctx) return std::nullopt;
    BN_CTX_start(ctx);
    const P2PoolNetParams& pp = net->p2pool;

    uint256_t block_target = target_from_compact(tmpl->bits);
    BIGNUM* bn_bt = BN_CTX_get(ctx);
    bn_from_u256_le(block_target, bn_bt);
    BIGNUM* bn_att_block = BN_CTX_get(ctx);
    target_to_avg_attempts(block_target, bn_att_block, ctx);
    BIGNUM* bn_desired_w = BN_CTX_get(ctx);
    BN_set_word(bn_desired_w, 65535ull * static_cast<BN_ULONG>(pp.spread));
    BN_mul(bn_desired_w, bn_desired_w, bn_att_block, ctx);

    std::optional<uint256_t> best = tracker.best_share_hash();
    uint256_t prev_share_hash{};
    if (best.has_value()) prev_share_hash = *best;

    int height = best.has_value() ? sharechain_stored_depth_backward(tracker, *best) : 0;

    uint256_t start_w = {};
    if (best.has_value()) {
        uint256_t gp;
        if (tracker.get_parent(*best, gp)) start_w = gp;
    }

    int max_shares = std::max(0, std::min(height, static_cast<int>(pp.real_chain_length)) - 1);

    BIGNUM* total_w = BN_CTX_get(ctx);
    BN_zero(total_w);
    BIGNUM* total_don = BN_CTX_get(ctx);
    BN_zero(total_don);
    std::map<std::vector<uint8_t>, BIGNUM*> weights;
    auto free_weights = [&]() {
        for (auto& pr : weights) BN_free(pr.second);
        weights.clear();
    };

    uint256_t cur = start_w;
    for (int i = 0; i < max_shares; ++i) {
        BN_CTX_start(ctx);
        if (uint256_all_zero(cur)) {
            BN_CTX_end(ctx);
            break;
        }
        StoredShare sw;
        if (!tracker.get(cur, sw)) {
            BN_CTX_end(ctx);
            break;
        }
        uint32_t sbits = 0;
        uint16_t don = 0;
        std::array<uint8_t, 20> pk{};
        if (!share_wire_extract_weights_for_generation(sw.data(), sw.size(), &sbits, &don, &pk,
                                                       net->p2pool_segwit_activation_version)) {
            BN_CTX_end(ctx);
            break;
        }
        uint256_t st = target_from_compact(sbits);
        BIGNUM* att = BN_CTX_get(ctx);
        target_to_avg_attempts(st, att, ctx);
        BIGNUM* tw2 = BN_CTX_get(ctx);
        BN_set_word(tw2, 65535u);
        BN_mul(tw2, tw2, att, ctx);
        BIGNUM* w_scr = BN_CTX_get(ctx);
        BN_set_word(w_scr, 65535u - don);
        BN_mul(w_scr, w_scr, att, ctx);
        BIGNUM* dw2 = BN_CTX_get(ctx);
        BN_set_word(dw2, don);
        BN_mul(dw2, dw2, att, ctx);
        std::vector<uint8_t> scr = script_p2pkh20(pk);

        BIGNUM* sum_if = BN_CTX_get(ctx);
        BN_add(sum_if, total_w, tw2);
        if (BN_cmp(sum_if, bn_desired_w) > 0) {
            BIGNUM* gap = BN_CTX_get(ctx);
            BN_sub(gap, bn_desired_w, total_w);
            BN_ULONG rem = BN_mod_word(gap, 65535u);
            if (rem != 0) BN_sub_word(gap, rem);
            if (BN_is_zero(gap)) {
                uint256_t parent;
                if (!tracker.get_parent(cur, parent)) {
                    BN_CTX_end(ctx);
                    break;
                }
                cur = parent;
                BN_CTX_end(ctx);
                continue;
            }
            BIGNUM* gap_div = BN_CTX_get(ctx);
            BN_copy(gap_div, gap);
            BN_div_word(gap_div, 65535u);
            BIGNUM* att_bn = BN_CTX_get(ctx);
            BN_copy(att_bn, tw2);
            BN_div_word(att_bn, 65535u);
            BIGNUM* numer = BN_CTX_get(ctx);
            BN_mul(numer, gap_div, w_scr, ctx);
            BN_div(numer, nullptr, numer, att_bn, ctx);
            if (!weights.count(scr)) {
                BIGNUM* b = BN_new();
                if (!b) {
                    free_weights();
                    BN_CTX_end(ctx);
                    BN_CTX_free(ctx);
                    return std::nullopt;
                }
                BN_zero(b);
                weights[scr] = b;
            }
            BN_add(weights[scr], weights[scr], numer);
            BN_copy(total_w, bn_desired_w);
            BIGNUM* don_add = BN_CTX_get(ctx);
            BN_mul(don_add, gap_div, dw2, ctx);
            BN_div(don_add, nullptr, don_add, att_bn, ctx);
            BN_add(total_don, total_don, don_add);
            BN_CTX_end(ctx);
            break;
        }
        if (!weights.count(scr)) {
            BIGNUM* b = BN_new();
            if (!b) {
                free_weights();
                BN_CTX_end(ctx);
                BN_CTX_free(ctx);
                return std::nullopt;
            }
            BN_zero(b);
            weights[scr] = b;
        }
        BN_add(weights[scr], weights[scr], w_scr);
        BN_add(total_w, total_w, tw2);
        BN_add(total_don, total_don, dw2);
        uint256_t parent;
        if (!tracker.get_parent(cur, parent)) {
            BN_CTX_end(ctx);
            break;
        }
        cur = parent;
        BN_CTX_end(ctx);
    }

    BIGNUM* bn_subsidy = BN_CTX_get(ctx);
    {
        uint64_t cv = static_cast<uint64_t>(tmpl->coinbase_value);
        uint8_t b[8];
        for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>((cv >> (8 * i)) & 0xff);
        BN_bin2bn(b, 8, bn_subsidy);
    }

    std::map<std::vector<uint8_t>, int64_t> amounts;
    for (const auto& pr : weights) {
        if (BN_is_zero(total_w)) break;
        BN_CTX_start(ctx);
        BIGNUM* part = BN_CTX_get(ctx);
        BN_mul(part, pr.second, bn_subsidy, ctx);
        BN_mul_word(part, 199);
        BN_div(part, nullptr, part, total_w, ctx);
        BN_div_word(part, 200);
        int64_t amt = 0;
        if (!BN_is_zero(part)) amt = static_cast<int64_t>(BN_get_word(part));
        amounts[pr.first] = amt;
        BN_CTX_end(ctx);
    }
    std::vector<uint8_t> finder = script_p2pkh20(pubkey_hash);
    amounts[finder] = amounts[finder] + tmpl->coinbase_value / 200;
    std::vector<uint8_t> don_script(kDonationScript, kDonationScript + sizeof(kDonationScript));
    int64_t ssum = 0;
    for (const auto& pr : amounts) ssum += pr.second;
    amounts[don_script] = amounts[don_script] + (tmpl->coinbase_value - ssum);

    apply_operator_fee_to_gentx_amounts(net, wc, tmpl->coinbase_value, amounts, don_script);
    apply_developer_fee_to_gentx_amounts(net, wc, tmpl->coinbase_value, amounts, don_script);

    std::vector<std::vector<uint8_t>> dests;
    for (const auto& pr : amounts)
        if (pr.second > 0 || pr.first == don_script) dests.push_back(pr.first);
    std::sort(dests.begin(), dests.end(), [&](const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
        bool ad = (a == don_script);
        bool bd = (b == don_script);
        if (ad != bd) return ad < bd;
        if (amounts[a] != amounts[b]) return amounts[a] < amounts[b];
        return a < b;
    });
    if (dests.size() > 4000) dests.erase(dests.begin(), dests.end() - 4000);
    const size_t max_cb_outputs = max_coinbase_outputs_limit();
    if (max_cb_outputs > 0 && dests.size() > max_cb_outputs) {
        const size_t before = dests.size();
        std::sort(dests.begin(), dests.end(), [&](const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
            return amounts[a] > amounts[b];
        });
        int64_t trimmed_sum = 0;
        for (size_t i = max_cb_outputs; i < dests.size(); ++i) trimmed_sum += amounts[dests[i]];
        dests.resize(max_cb_outputs);
        amounts[don_script] += trimmed_sum;
        bool has_donation_out = false;
        for (const auto& d : dests) {
            if (d == don_script) {
                has_donation_out = true;
                break;
            }
        }
        if (!has_donation_out && !dests.empty()) dests.back() = don_script;
        std::cerr << "[WARN] Coinbase outputs truncated from " << before << " to " << max_cb_outputs
                  << " to satisfy ASIC limits.\n";
    }

    std::map<uint256_t, std::pair<uint64_t, uint64_t>> tx_hash_to_this;
    {
        uint256_t walk = prev_share_hash;
        size_t chain_len = std::min<size_t>(100, static_cast<size_t>(std::max(0, height)));
        for (size_t si = 0; si < chain_len && !uint256_all_zero(walk); ++si) {
            StoredShare sw;
            if (!tracker.get(walk, sw)) break;
            std::vector<uint256_t> ntx;
            if (share_wire_extract_new_transaction_hashes(sw.data(), sw.size(), ntx,
                                                          net->p2pool_segwit_activation_version)) {
                for (size_t j = 0; j < ntx.size(); ++j) {
                    if (!tx_hash_to_this.count(ntx[j]))
                        tx_hash_to_this[ntx[j]] = {1 + si, j};
                }
            }
            uint256_t par;
            if (!tracker.get_parent(walk, par)) break;
            walk = par;
        }
    }

    constexpr size_t kMaxNewTxsSize = 100000;
    std::vector<uint256_t> other_txid;
    std::vector<uint256_t> other_wtx;
    std::vector<std::string> other_hex;
    std::vector<uint256_t> new_tx_hashes;
    std::vector<uint64_t> transaction_hash_refs;
    size_t new_tx_size_acc = 0;

    for (size_t i = 1; i < tmpl->tx_hex_list.size(); ++i) {
        uint256_t tid = txid_stripped_hex(tmpl->tx_hex_list[i]);
        auto it = tx_hash_to_this.find(tid);
        if (it != tx_hash_to_this.end()) {
            transaction_hash_refs.push_back(it->second.first);
            transaction_hash_refs.push_back(it->second.second);
        } else {
            size_t tx_sz = tmpl->tx_hex_list[i].size() / 2;
            if (new_tx_size_acc + tx_sz > kMaxNewTxsSize)
                break;
            new_tx_size_acc += tx_sz;
            new_tx_hashes.push_back(tid);
            transaction_hash_refs.push_back(0);
            transaction_hash_refs.push_back(new_tx_hashes.size() - 1);
        }
        other_hex.push_back(tmpl->tx_hex_list[i]);
        other_txid.push_back(tid);
        other_wtx.push_back(wtxid_full_hex(tmpl->tx_hex_list[i]));
    }
    std::vector<uint256_t> wlist(1 + other_wtx.size());
    for (size_t i = 0; i < other_wtx.size(); ++i) wlist[i + 1] = other_wtx[i];
    uint256_t wroot = merkle_root_hashes(wlist);

    std::string wres(32, '\0');
    for (int i = 0; i < 32; ++i) wres[i] = "[P2Pool]"[i % 8];
    uint256_t wres256{};
    memcpy(wres256.data(), wres.data(), 32);
    uint256_t wcommit_hash = sha256d_pair256(wroot, wres256);

    std::vector<uint8_t> cb_script;
    uint32_t hb = static_cast<uint32_t>(tmpl->height);
    if (hb < 0x80) {
        cb_script.push_back(1);
        cb_script.push_back(static_cast<uint8_t>(hb));
    } else {
        std::vector<uint8_t> hle;
        uint32_t x = hb;
        while (x) {
            hle.push_back(x & 0xff);
            x >>= 8;
        }
        cb_script.push_back(static_cast<uint8_t>(hle.size()));
        for (uint8_t b : hle) cb_script.push_back(b);
    }
    std::string flags = hexDecode(tmpl->coinbase_flags);
    cb_script.insert(cb_script.end(), flags.begin(), flags.end());
    if (cb_script.size() > 100) cb_script.resize(100);

    uint256_t max_net_t{};
    {
        BN_CTX_start(ctx);
        max_net_t = max_target_python(pp.max_target_div_bits, ctx);
        BN_CTX_end(ctx);
    }
    uint256_t min_net_t{};
    uint256_t pre3 = max_net_t;
    if (static_cast<uint32_t>(height) >= pp.target_lookbehind && best.has_value()) {
        uint256_t near_h = *best;
        uint256_t far_h = nth_parent(tracker, *best, static_cast<int>(pp.target_lookbehind) - 1);
        uint32_t ts_near = 0, ts_far = 0;
        StoredShare swn, swf;
        if (tracker.get(near_h, swn) && tracker.get(far_h, swf) &&
            share_wire_extract_min_header_timestamp(swn.data(), swn.size(), &ts_near) &&
            share_wire_extract_min_header_timestamp(swf.data(), swf.size(), &ts_far)) {
            BN_CTX_start(ctx);
            int64_t dt = (int64_t)ts_near - (int64_t)ts_far;
            if (dt <= 0) dt = 1;
            BIGNUM* sum_min_work = BN_CTX_get(ctx);
            BN_zero(sum_min_work);
            uint256_t c = near_h;
            for (uint32_t j = 0; j < pp.target_lookbehind; ++j) {
                BN_CTX_start(ctx);
                StoredShare sw;
                if (!tracker.get(c, sw)) {
                    BN_CTX_end(ctx);
                    break;
                }
                uint32_t max_bc = 0;
                if (!share_wire_extract_max_bits_compact(sw.data(), sw.size(), &max_bc,
                                                         net->p2pool_segwit_activation_version)) {
                    BN_CTX_end(ctx);
                    break;
                }
                uint256_t mt = target_from_compact(max_bc);
                BIGNUM* a = BN_CTX_get(ctx);
                target_to_avg_attempts(mt, a, ctx);
                BN_add(sum_min_work, sum_min_work, a);
                uint256_t p;
                if (!tracker.get_parent(c, p)) {
                    BN_CTX_end(ctx);
                    break;
                }
                c = p;
                BN_CTX_end(ctx);
            }
            BIGNUM* dtbn = BN_CTX_get(ctx);
            BN_set_word(dtbn, static_cast<BN_ULONG>(dt));
            BIGNUM* aps = BN_CTX_get(ctx);
            BN_div(aps, nullptr, sum_min_work, dtbn, ctx);
            BIGNUM* den = BN_CTX_get(ctx);
            BN_set_word(den, pp.share_period_sec);
            BN_mul(den, den, aps, ctx);
            BIGNUM* pre_bn = BN_CTX_get(ctx);
            if (BN_is_zero(aps) || BN_is_zero(den)) {
                BIGNUM* mx = BN_CTX_get(ctx);
                BN_lshift(mx, BN_value_one(), 256);
                BN_sub_word(mx, 1);
                pre3 = bn_to_u256_le(mx);
            } else {
                BIGNUM* num256 = BN_CTX_get(ctx);
                BN_lshift(num256, BN_value_one(), 256);
                BN_div(pre_bn, nullptr, num256, den, ctx);
                BN_sub_word(pre_bn, 1);
                pre3 = bn_to_u256_le(pre_bn);
            }
            BIGNUM* pre_clip = BN_CTX_get(ctx);
            bn_from_u256_le(pre3, pre_clip);
            if (best.has_value()) {
                StoredShare swb;
                uint32_t mb = 0;
                if (tracker.get(*best, swb) &&
                    share_wire_extract_max_bits_compact(swb.data(), swb.size(), &mb,
                                                        net->p2pool_segwit_activation_version)) {
                    uint256_t pmt = target_from_compact(mb);
                    BIGNUM* prev_max = BN_CTX_get(ctx);
                    bn_from_u256_le(pmt, prev_max);
                    BIGNUM* lo = BN_CTX_get(ctx);
                    BIGNUM* hi = BN_CTX_get(ctx);
                    BN_copy(lo, prev_max);
                    BN_mul_word(lo, 9u);
                    BN_div_word(lo, 10u);
                    BN_copy(hi, prev_max);
                    BN_mul_word(hi, 11u);
                    BN_div_word(hi, 10u);
                    if (BN_cmp(pre_clip, lo) < 0) BN_copy(pre_clip, lo);
                    if (BN_cmp(pre_clip, hi) > 0) BN_copy(pre_clip, hi);
                }
            }
            clip_bn_target(pre_clip, min_net_t, max_net_t, ctx);
            pre3 = bn_to_u256_le(pre_clip);
            BN_CTX_end(ctx);
        }
    }

    uint32_t max_b = 0;
    uint32_t share_b = 0;
    {
        BN_CTX_start(ctx);
        max_b = floating_bits_from_target_upper_bound(pre3, ctx);
        BIGNUM* pre3_bn = BN_CTX_get(ctx);
        bn_from_u256_le(pre3, pre3_bn);
        BIGNUM* lo_b = BN_CTX_get(ctx);
        BN_copy(lo_b, pre3_bn);
        BN_div_word(lo_b, 30u);
        BIGNUM* dt_bn = BN_CTX_get(ctx);
        bn_from_u256_le(block_target, dt_bn);
        if (BN_cmp(dt_bn, lo_b) < 0) BN_copy(dt_bn, lo_b);
        if (BN_cmp(dt_bn, pre3_bn) > 0) BN_copy(dt_bn, pre3_bn);
        uint256_t clipped_desired = bn_to_u256_le(dt_bn);
        share_b = floating_bits_from_target_upper_bound(clipped_desired, ctx);
        BN_CTX_end(ctx);
    }

    uint32_t now_ts = static_cast<uint32_t>(std::time(nullptr));
    uint32_t prev_ts = now_ts;
    if (best.has_value()) {
        StoredShare sw;
        if (tracker.get(*best, sw)) share_wire_extract_min_header_timestamp(sw.data(), sw.size(), &prev_ts);
    }
    uint32_t ts_clip =
        std::min(std::max(now_ts, prev_ts + 1), prev_ts + 2u * pp.share_period_sec - 1);

    uint32_t absheight = static_cast<uint32_t>(height + 1);
    uint8_t abswork[16]{};
    {
        BN_CTX_start(ctx);
        BIGNUM* aw_prev = BN_CTX_get(ctx);
        BN_zero(aw_prev);
        if (best.has_value()) {
            ShareChainMeta m;
            if (tracker.get_meta(*best, m) && m.has_abswork) {
                uint8_t be16[16];
                for (int i = 0; i < 16; ++i) be16[i] = m.abswork[15 - i];
                BN_bin2bn(be16, 16, aw_prev);
            }
        }
        BIGNUM* aw_add = BN_CTX_get(ctx);
        target_to_avg_attempts(target_from_compact(share_b), aw_add, ctx);
        BN_add(aw_prev, aw_prev, aw_add);
        {
            uint8_t be16[16]{};
            int n = BN_num_bytes(aw_prev);
            if (n > 16) n = 16;
            if (n > 0) BN_bn2bin(aw_prev, be16 + (16 - n));
            for (int i = 0; i < 16; ++i) abswork[i] = be16[15 - i];
        }
        BN_CTX_end(ctx);
    }

    uint256_t far_h{};
    if (height >= 99 && best.has_value()) far_h = nth_parent(tracker, *best, 99);

    uint16_t d_sc = donation_scaled(wc.donation_percentage);
    uint32_t share_nonce = static_cast<uint32_t>(std::random_device{}());

    uint256_t zero_leaf{};
    std::vector<uint256_t> seg_br = merkle_branch_for_index0(zero_leaf, other_txid);
    std::vector<uint8_t> packed_id;
    std::vector<uint8_t> packed_full;
    std::vector<uint8_t> hl_state;
    uint64_t hl_len = 0;
    uint256_t refh{};

    std::vector<uint8_t> final_share_info;
    for (int iter = 0; iter < 8; ++iter) {
        std::vector<uint8_t> share_info;
        append_share_info(share_info, use_segwit_gentx, prev_share_hash, cb_script, share_nonce, pubkey_hash,
                          tmpl->coinbase_value, d_sc, 0, net->p2pool_share_type_version, seg_br, wroot, new_tx_hashes,
                          transaction_hash_refs, far_h, max_b, share_b, ts_clip, absheight, abswork);
        refh = ref_hash_bytes(net->identifier.data(), share_info, {});

        std::vector<std::pair<int64_t, std::vector<uint8_t>>> outs;
        if (use_segwit_gentx) {
            std::vector<uint8_t> wc_out;
            wc_out.insert(wc_out.end(), kWitnessCommitHeader, kWitnessCommitHeader + sizeof(kWitnessCommitHeader));
            wc_out.insert(wc_out.end(), wcommit_hash.begin(), wcommit_hash.end());
            outs.push_back({0, wc_out});
        }
        for (const auto& d : dests) outs.push_back({amounts[d], d});
        std::vector<uint8_t> ref_script;
        ref_script.push_back(0x6a);
        ref_script.push_back(0x28);
        ref_script.insert(ref_script.end(), refh.begin(), refh.end());
        ref_script.resize(ref_script.size() + 8, 0);
        outs.push_back({0, ref_script});

        if (use_segwit_gentx) {
            std::string wit_str(32, '\0');
            for (int i = 0; i < 32; ++i) wit_str[i] = "[P2Pool]"[i % 8];
            std::vector<std::vector<uint8_t>> wit = {{std::vector<uint8_t>(wit_str.begin(), wit_str.end())}};
            packed_id = pack_tx_id_segwit_stripped(2, cb_script, outs, 0);
            packed_full = pack_tx_full_segwit(2, cb_script, outs, wit, 0);
        } else {
            packed_id = pack_tx_id_v1_legacy(1, cb_script, outs, 0);
            packed_full.clear();
        }
        prefix_to_hash_link(packed_id, hl_state, hl_len);

        uint256_t cbh = sha256d(packed_id.data(), packed_id.size());
        std::vector<uint256_t> seg_new = merkle_branch_for_index0(cbh, other_txid);
        bool same = seg_new.size() == seg_br.size();
        if (same) {
            for (size_t i = 0; i < seg_br.size(); ++i) {
                if (seg_br[i] != seg_new[i]) {
                    same = false;
                    break;
                }
            }
        }
        seg_br = std::move(seg_new);
        final_share_info = std::move(share_info);
        if (same) break;
    }

    std::vector<uint256_t> merkle_br = merkle_branch_for_index0(sha256d(packed_id.data(), packed_id.size()), other_txid);

    if (packed_id.size() < 12) {
        free_weights();
        BN_CTX_end(ctx);
        BN_CTX_free(ctx);
        return std::nullopt;
    }
    std::string coinb1 = hexEncode(packed_id.data(), packed_id.size() - 12);
    std::string coinb2 = hexEncode(packed_id.data() + packed_id.size() - 4, 4);

    StratumJob job;
    {
        std::stringstream job_id_ss;
        job_id_ss << std::hex << std::setfill('0') << std::setw(8) << (tmpl->height & 0xffffffff);
        job.job_id = job_id_ss.str();
    }
    job.prev_hash_be = tmpl->previous_block_hex;
    if (job.prev_hash_be.size() == 64) {
        std::string rev;
        for (int i = 31; i >= 0; --i) rev += job.prev_hash_be.substr(i * 2, 2);
        job.prev_hash_be = rev;
    }
    job.coinb1 = coinb1;
    job.coinb2 = coinb2;
    std::vector<std::string> br_hex;
    for (const auto& h : merkle_br) br_hex.push_back(uint256_to_hex(h));
    job.merkle_branch = br_hex;
    job.version = tmpl->version;
    job.nbits = tmpl->bits;
    job.ntime = tmpl->curtime;
    job.tx_hex_list = other_hex;
    job.coinbase_value_sats = tmpl->coinbase_value;

    P2PoolJobContext pj{};
    pj.share_type_version = net->p2pool_share_type_version;
    pj.use_segwit_in_share = use_segwit_gentx;
    pj.previous_share_hash = prev_share_hash;
    pj.pubkey_hash = pubkey_hash;
    pj.packed_gentx_stripped_template = packed_id;
    pj.gentx_full_witness_packed = packed_full;
    pj.other_tx_hashes = other_txid;
    pj.other_tx_hex = other_hex;
    pj.wtxid_merkle_root = wroot;
    pj.txid_merkle_branch = seg_br;
    pj.txid_merkle_index = 0;
    pj.share_data_nonce = share_nonce;
    pj.donation_scaled = d_sc;
    pj.desired_version = net->p2pool_share_type_version;
    pj.share_info_timestamp = ts_clip;
    pj.max_bits_compact = max_b;
    pj.share_bits_compact = share_b;
    pj.absheight = absheight;
    memcpy(pj.abswork, abswork, 16);
    pj.subsidy = tmpl->coinbase_value;
    pj.gbt_height = static_cast<uint32_t>(tmpl->height);
    pj.hash_link_state = hl_state;
    pj.hash_link_length_bytes = hl_len;
    pj.share_info_wire = std::move(final_share_info);
    pj.coinbase_script = cb_script;
    pj.far_share_hash = far_h;
    pj.new_transaction_hashes = new_tx_hashes;
    pj.transaction_hash_refs = transaction_hash_refs;

    job.p2pool = std::move(pj);

    if (stratum_msg_env()) {
        std::cerr << "[STRATUM] Creating job: job_id=" << job.job_id << " p2pool_context={prev_share="
                  << uint256_to_hex(prev_share_hash) << " absheight=" << absheight << " share_bits=0x" << std::hex
                  << share_b << std::dec << " max_bits=0x" << std::hex << max_b << std::dec << "}" << std::endl;
    }

    free_weights();
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return job;
}

static void pack_min_header(std::vector<uint8_t>& o, const BlockHeader& h) {
    putVarInt(o, h.version);
    o.insert(o.end(), h.prev_block.begin(), h.prev_block.end());
    putLE32(o, h.timestamp);
    putLE32(o, h.bits);
    putLE32(o, h.nonce);
}

std::optional<std::vector<uint8_t>> build_p2pool_share_wire(const NetConfig* net, const StratumJob& job,
                                                            const BlockHeader& header, const std::string& extranonce1_bin,
                                                            const std::string& extranonce2_hex) {
    if (!job.p2pool.has_value()) return std::nullopt;
    const P2PoolJobContext& pj = *job.p2pool;
    if (pj.share_type_version < 16) return std::nullopt;
    if (pj.use_segwit_in_share && pj.share_type_version < 17) return std::nullopt;
    if (extranonce1_bin.size() != 4) return std::nullopt;
    std::string en2 = hexDecode(extranonce2_hex);
    if (en2.size() != 4) return std::nullopt;
    if (pj.coinbase_script.empty()) return std::nullopt;

    std::string cb1 = hexDecode(job.coinb1);
    std::string cb2 = hexDecode(job.coinb2);
    std::vector<uint8_t> new_packed;
    new_packed.reserve(cb1.size() + 8 + cb2.size());
    new_packed.insert(new_packed.end(), cb1.begin(), cb1.end());
    new_packed.insert(new_packed.end(), extranonce1_bin.begin(), extranonce1_bin.end());
    new_packed.insert(new_packed.end(), en2.begin(), en2.end());
    new_packed.insert(new_packed.end(), cb2.begin(), cb2.end());

    uint256_t cbh = sha256d(new_packed.data(), new_packed.size());
    std::vector<uint256_t> seg_br = merkle_branch_for_index0(cbh, pj.other_tx_hashes);

    std::vector<uint8_t> share_info;
    append_share_info(share_info, pj.use_segwit_in_share, pj.previous_share_hash, pj.coinbase_script, pj.share_data_nonce,
                      pj.pubkey_hash, pj.subsidy, pj.donation_scaled, 0, static_cast<uint32_t>(pj.desired_version), seg_br,
                      pj.wtxid_merkle_root, pj.new_transaction_hashes, pj.transaction_hash_refs, pj.far_share_hash,
                      pj.max_bits_compact, pj.share_bits_compact, pj.share_info_timestamp, pj.absheight, pj.abswork);

    std::vector<uint8_t> contents;
    pack_min_header(contents, header);
    contents.insert(contents.end(), share_info.begin(), share_info.end());
    putVarInt(contents, 0);

    uint64_t last_txout_nonce = 0;
    std::memcpy(&last_txout_nonce, extranonce1_bin.data(), 4);
    std::memcpy(reinterpret_cast<uint8_t*>(&last_txout_nonce) + 4, en2.data(), 4);
    putLE64(contents, last_txout_nonce);

    std::vector<uint8_t> hl_state;
    uint64_t hl_len = 0;
    prefix_to_hash_link(new_packed, hl_state, hl_len);
    append_hash_link(contents, hl_state, hl_len);
    append_merkle_link(contents, seg_br);

    std::vector<uint8_t> out;
    putVarInt(out, pj.share_type_version);
    putVarStr(out, contents.data(), contents.size());
    if (stratum_msg_env()) {
        std::cerr << "[STRATUM] Share wire built: size=" << out.size() << " bytes";
        if (net) {
            auto hh = share_header_hash_from_wire(out.data(), out.size(), net->identifier.data(),
                                                  net->p2pool_segwit_activation_version);
            if (hh.size() == 32) {
                std::string sh_hex;
                for (int j = 31; j >= 0; --j) {
                    char b[4];
                    std::snprintf(b, sizeof(b), "%02x", hh[static_cast<size_t>(j)]);
                    sh_hex += b;
                }
                std::cerr << " share_hash=" << sh_hex;
            }
        }
        std::cerr << std::endl;
    }
    return out;
}

static double share_compact_to_bitcoin_difficulty(uint32_t bits) {
    const uint64_t exp = (static_cast<uint64_t>(bits) >> 24) & 0xffu;
    const uint32_t mantissa = bits & 0xffffffu;
    if (mantissa == 0) return 0.0;
    const double target = static_cast<double>(mantissa) * std::ldexp(1.0, static_cast<int>(8 * (exp - 3)));
    if (target <= 0.0) return 0.0;
    const double diff1 = 65535.0 * std::ldexp(1.0, 208);
    return diff1 / target;
}

/** Same bytes as kDonationScript in anonymous namespace (Python DONATION_SCRIPT) — для ключа остатка выплат. */
static const uint8_t kDonationScriptGlobal[] = {
    0x41, 0x04, 0xff, 0xd0, 0x3d, 0xe4, 0x4a, 0x6e, 0x11, 0xb9, 0x91, 0x7f, 0x3a, 0x29, 0xf9, 0x44, 0x32, 0x83, 0xd9, 0x87, 0x1c, 0x9d, 0x74, 0x3e, 0xf3, 0x0d, 0x5e, 0xdc, 0xd3, 0x70, 0x94, 0xb6, 0x4d, 0x1b, 0x3d, 0x80, 0x90, 0x49, 0x6b, 0x53, 0x25, 0x67, 0x86, 0xbf, 0x5c, 0x82, 0x93, 0x2e, 0xc2, 0x3c, 0x3b, 0x74, 0xd9, 0xf0, 0x5a, 0x6f, 0x95, 0xa8, 0xb5, 0x52, 0x93, 0x52, 0x65, 0x66, 0x64, 0x4b, 0xac};

/** Упрощённое распределение субсидии по Σ(diff·(65535−don)/65535), если точный BN-путь не дал результата. */
static std::map<std::string, double> get_current_payouts_coins_simple(const ShareTracker& tracker,
                                                                     const std::optional<uint256_t>& best_opt,
                                                                     int64_t subsidy_sats, const NetConfig* net, int max_shares) {
    std::map<std::string, double> out;
    if (!net || !best_opt.has_value() || subsidy_sats <= 0 || max_shares <= 0) return out;
    uint256_t cur = *best_opt;
    std::map<std::string, double> acc;
    double total_w = 0.0;
    int processed = 0;
    for (int i = 0; i < max_shares; ++i) {
        if (uint256_is_zero(cur)) break;
        StoredShare sw;
        if (!tracker.get(cur, sw)) {
            if (payout_diag_log_enabled()) {
                std::cerr << "[PAYOUT] missing share at index=" << i << " hash=" << uint256_to_hex(cur)
                          << ", trying parent fallback\n";
            }
            uint256_t p{};
            if (!next_parent_with_fallback(tracker, cur, p) || uint256_is_zero(p)) break;
            cur = p;
            continue;
        }
        uint32_t sbits = 0;
        uint16_t don = 0;
        std::array<uint8_t, 20> pk{};
        if (!share_wire_extract_weights_for_generation(sw.data(), sw.size(), &sbits, &don, &pk,
                                                       net->p2pool_segwit_activation_version)) {
            uint256_t p{};
            if (!next_parent_with_fallback(tracker, cur, p) || uint256_is_zero(p)) break;
            cur = p;
            continue;
        }
        const double d = share_compact_to_bitcoin_difficulty(sbits);
        const double w = d * static_cast<double>(65535u - don) / 65535.0;
        const std::vector<uint8_t> scr = script_p2pkh20(pk);
        const std::string addr = encode_payout_address_from_script(net, scr);
        if (!addr.empty() && addr != "unknown") {
            acc[addr] += w;
            total_w += w;
            ++processed;
            if (payout_diag_log_enabled()) {
                std::cerr << "[PAYOUT] Processing share #" << processed << ": hash=" << uint256_to_hex(cur)
                          << ", address=" << addr << ", weight=" << w << '\n';
            }
        }
        uint256_t parent{};
        if (!next_parent_with_fallback(tracker, cur, parent) || uint256_is_zero(parent)) break;
        cur = parent;
    }
    if (total_w <= 0.0) return out;
    const double coin = static_cast<double>(subsidy_sats) / 1e8;
    for (const auto& pr : acc) out[pr.first] = (pr.second / total_w) * coin;
    if (payout_diag_log_enabled() && !out.empty()) {
        const int depth = sharechain_stored_depth_backward(tracker, *best_opt);
        std::cerr << "[PAYOUT] Total shares processed: " << processed << ", unique addresses: " << out.size() << '\n';
        std::cerr << "[PAYOUT] PPLNS window: depth=" << depth << ", max_shares=" << max_shares << ", participants=" << out.size()
                  << " (simple)\n";
        for (const auto& pr : out) {
            std::cerr << "[PAYOUT] Final payout: address=" << pr.first << ", amount=" << pr.second << '\n';
        }
    }
    return out;
}

double sharechain_sum_bitcoin_difficulty_last_n(const ShareTracker& tracker, const NetConfig* net,
                                                const std::optional<uint256_t>& best_opt, int max_shares) {
    if (!net || !best_opt.has_value() || max_shares <= 0) return 0.0;
    uint256_t cur = *best_opt;
    double sum = 0.0;
    int processed = 0;
    for (int i = 0; i < max_shares; ++i) {
        if (uint256_is_zero(cur)) break;
        StoredShare sw;
        if (!tracker.get(cur, sw)) {
            if (payout_diag_log_enabled()) {
                std::cerr << "[PAYOUT] missing share at index=" << i << " hash=" << uint256_to_hex(cur)
                          << ", trying parent fallback\n";
            }
            uint256_t p{};
            if (!next_parent_with_fallback(tracker, cur, p) || uint256_is_zero(p)) break;
            cur = p;
            continue;
        }
        uint32_t sbits = 0;
        uint16_t don = 0;
        std::array<uint8_t, 20> pk{};
        if (!share_wire_extract_weights_for_generation(sw.data(), sw.size(), &sbits, &don, &pk,
                                                       net->p2pool_segwit_activation_version)) {
            uint256_t p{};
            if (!next_parent_with_fallback(tracker, cur, p) || uint256_is_zero(p)) break;
            cur = p;
            continue;
        }
        sum += share_compact_to_bitcoin_difficulty(sbits);
        uint256_t parent{};
        if (!tracker.get_parent(cur, parent)) break;
        cur = parent;
    }
    return sum;
}

std::map<std::string, double> get_current_payouts_coins(const ShareTracker& tracker, const std::optional<uint256_t>& best_opt,
                                                       uint32_t chain_bits_compact, int64_t subsidy_sats, const NetConfig* net,
                                                       int max_shares_cap) {
    PROFILE_SCOPE("get_current_payouts_coins");
    std::map<std::string, double> out;
    if (!net || !best_opt.has_value() || subsidy_sats <= 0 || chain_bits_compact == 0) return out;

    const uint256_t best = *best_opt;
    const int rcl = static_cast<int>(net->p2pool.real_chain_length);
    const int depth_stop = (max_shares_cap >= 0) ? (std::min(max_shares_cap, rcl) + 1) : 0;
    const int height = sharechain_stored_depth_backward(tracker, best, depth_stop);
    if (height <= 0) return out;

    const int max_shares = (max_shares_cap >= 0) ? std::min(height, std::min(max_shares_cap, rcl)) : std::min(height, rcl);
    if (max_shares <= 0) return out;

    BN_CTX* ctx = BN_CTX_new();
    if (!ctx) return get_current_payouts_coins_simple(tracker, best_opt, subsidy_sats, net, max_shares);
    BN_CTX_start(ctx);
    const P2PoolNetParams& pp = net->p2pool;
    const uint256_t block_target = target_from_compact(chain_bits_compact);
    BIGNUM* bn_att_block = BN_CTX_get(ctx);
    target_to_avg_attempts(block_target, bn_att_block, ctx);
    BIGNUM* bn_desired_w = BN_CTX_get(ctx);
    BN_set_word(bn_desired_w, 65535ull * static_cast<BN_ULONG>(pp.spread));
    BN_mul(bn_desired_w, bn_desired_w, bn_att_block, ctx);

    BIGNUM* total_w = BN_CTX_get(ctx);
    BN_zero(total_w);
    std::map<std::vector<uint8_t>, BIGNUM*> weights;
    auto free_weights = [&]() {
        for (auto& pr : weights) BN_free(pr.second);
        weights.clear();
    };

    uint256_t cur = best;
    int processed = 0;
    for (int i = 0; i < max_shares; ++i) {
        if (uint256_is_zero(cur)) break;
        StoredShare sw;
        if (!tracker.get(cur, sw)) {
            if (payout_diag_log_enabled()) {
                std::cerr << "[PAYOUT] missing share at index=" << i << " hash=" << uint256_to_hex(cur)
                          << ", trying parent fallback\n";
            }
            uint256_t p{};
            if (!next_parent_with_fallback(tracker, cur, p) || uint256_is_zero(p)) break;
            cur = p;
            continue;
        }
        uint32_t sbits = 0;
        uint16_t don = 0;
        std::array<uint8_t, 20> pk{};
        if (!share_wire_extract_weights_for_generation(sw.data(), sw.size(), &sbits, &don, &pk,
                                                       net->p2pool_segwit_activation_version)) {
            uint256_t p{};
            if (!next_parent_with_fallback(tracker, cur, p) || uint256_is_zero(p)) break;
            cur = p;
            continue;
        }
        uint256_t st = target_from_compact(sbits);
        BIGNUM* att = BN_CTX_get(ctx);
        target_to_avg_attempts(st, att, ctx);
        BIGNUM* tw2 = BN_CTX_get(ctx);
        BN_set_word(tw2, 65535u);
        BN_mul(tw2, tw2, att, ctx);
        BIGNUM* w_scr = BN_CTX_get(ctx);
        BN_set_word(w_scr, 65535u - don);
        BN_mul(w_scr, w_scr, att, ctx);
        std::vector<uint8_t> scr = script_p2pkh20(pk);
        const std::string addr_dbg = encode_payout_address_from_script(net, scr);
        if (payout_diag_log_enabled()) {
            const double w_dbg = share_compact_to_bitcoin_difficulty(sbits) * static_cast<double>(65535u - don) / 65535.0;
            std::cerr << "[PAYOUT] Processing share #" << (processed + 1) << ": hash=" << uint256_to_hex(cur)
                      << ", address=" << addr_dbg << ", weight=" << w_dbg << '\n';
        }
        ++processed;

        BIGNUM* sum_if = BN_CTX_get(ctx);
        BN_add(sum_if, total_w, tw2);
        if (BN_cmp(sum_if, bn_desired_w) > 0) {
            BIGNUM* gap = BN_CTX_get(ctx);
            BN_sub(gap, bn_desired_w, total_w);
            BN_ULONG rem = BN_mod_word(gap, 65535u);
            if (rem != 0) BN_sub_word(gap, rem);
            if (BN_is_zero(gap)) {
                uint256_t parent{};
                if (!next_parent_with_fallback(tracker, cur, parent) || uint256_is_zero(parent)) break;
                cur = parent;
                continue;
            }
            BIGNUM* gap_div = BN_CTX_get(ctx);
            BN_copy(gap_div, gap);
            BN_div_word(gap_div, 65535u);
            BIGNUM* att_bn = BN_CTX_get(ctx);
            BN_copy(att_bn, tw2);
            BN_div_word(att_bn, 65535u);
            BIGNUM* numer = BN_CTX_get(ctx);
            BN_mul(numer, gap_div, w_scr, ctx);
            BN_div(numer, nullptr, numer, att_bn, ctx);
            if (!weights.count(scr)) {
                BIGNUM* b = BN_new();
                if (!b) {
                    free_weights();
                    BN_CTX_end(ctx);
                    BN_CTX_free(ctx);
                    return get_current_payouts_coins_simple(tracker, best_opt, subsidy_sats, net, max_shares);
                }
                BN_zero(b);
                weights[scr] = b;
            }
            BN_add(weights[scr], weights[scr], numer);
            BN_copy(total_w, bn_desired_w);
            break;
        }
        if (!weights.count(scr)) {
            BIGNUM* b = BN_new();
            if (!b) {
                free_weights();
                BN_CTX_end(ctx);
                BN_CTX_free(ctx);
                return get_current_payouts_coins_simple(tracker, best_opt, subsidy_sats, net, max_shares);
            }
            BN_zero(b);
            weights[scr] = b;
        }
        BN_add(weights[scr], weights[scr], w_scr);
        BN_add(total_w, total_w, tw2);
        uint256_t parent{};
        if (!next_parent_with_fallback(tracker, cur, parent) || uint256_is_zero(parent)) break;
        cur = parent;
    }

    if (weights.empty() || BN_is_zero(total_w)) {
        free_weights();
        BN_CTX_end(ctx);
        BN_CTX_free(ctx);
        return get_current_payouts_coins_simple(tracker, best_opt, subsidy_sats, net, max_shares);
    }

    BIGNUM* bn_sub = BN_CTX_get(ctx);
    {
        uint8_t b[8]{};
        uint64_t cv = static_cast<uint64_t>(subsidy_sats);
        for (int j = 0; j < 8; ++j) b[j] = static_cast<uint8_t>((cv >> (8 * j)) & 0xff);
        BN_bin2bn(b, 8, bn_sub);
    }

    std::vector<uint8_t> don_vec(kDonationScriptGlobal, kDonationScriptGlobal + sizeof(kDonationScriptGlobal));
    const std::string don_key = encode_payout_address_from_script(net, don_vec);

    int64_t paid_sum = 0;
    for (const auto& pr : weights) {
        BIGNUM* part = BN_CTX_get(ctx);
        BN_mul(part, pr.second, bn_sub, ctx);
        BN_div(part, nullptr, part, total_w, ctx);
        int64_t sat = 0;
        if (!BN_is_zero(part)) {
            if (BN_num_bits(part) > 62) {
                free_weights();
                BN_CTX_end(ctx);
                BN_CTX_free(ctx);
                return get_current_payouts_coins_simple(tracker, best_opt, subsidy_sats, net, max_shares);
            }
            sat = static_cast<int64_t>(BN_get_word(part));
        }
        if (sat < 0 || sat > subsidy_sats) {
            if (payout_diag_log_enabled()) {
                std::cerr << "[PAYOUT] invalid sat value from BN path: sat=" << sat
                          << ", subsidy_sats=" << subsidy_sats << " -> fallback simple\n";
            }
            free_weights();
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return get_current_payouts_coins_simple(tracker, best_opt, subsidy_sats, net, max_shares);
        }
        if (paid_sum > subsidy_sats - sat) {
            if (payout_diag_log_enabled()) {
                std::cerr << "[PAYOUT] paid_sum overflow/overpay risk: paid_sum=" << paid_sum
                          << ", sat=" << sat << ", subsidy_sats=" << subsidy_sats << " -> fallback simple\n";
            }
            free_weights();
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return get_current_payouts_coins_simple(tracker, best_opt, subsidy_sats, net, max_shares);
        }
        paid_sum += sat;
        std::string addr = encode_payout_address_from_script(net, pr.first);
        out[addr] = static_cast<double>(sat) / 1e8;
    }
    free_weights();

    if (paid_sum < 0 || paid_sum > subsidy_sats) {
        if (payout_diag_log_enabled()) {
            std::cerr << "[PAYOUT] invalid paid_sum=" << paid_sum << ", subsidy_sats=" << subsidy_sats
                      << " -> fallback simple\n";
        }
        BN_CTX_end(ctx);
        BN_CTX_free(ctx);
        return get_current_payouts_coins_simple(tracker, best_opt, subsidy_sats, net, max_shares);
    }
    const int64_t remainder = subsidy_sats - paid_sum;
    if (remainder != 0) out[don_key] = static_cast<double>(remainder) / 1e8;

    if (payout_diag_log_enabled() && !out.empty()) {
        char* tw_dec = BN_bn2dec(total_w);
        char* sub_dec = BN_bn2dec(bn_sub);
        if (tw_dec && sub_dec) {
            std::cerr << "[PAYOUT] total_weight_bn=" << tw_dec << ", subsidy_sats_bn=" << sub_dec
                      << ", paid_sum_sats=" << paid_sum << ", remainder_sats=" << remainder << '\n';
        }
        OPENSSL_free(tw_dec);
        OPENSSL_free(sub_dec);
        std::cerr << "[PAYOUT] Total shares processed: " << processed << ", unique addresses: " << out.size() << '\n';
        std::cerr << "[PAYOUT] PPLNS window: depth=" << height << ", max_shares=" << max_shares << ", participants=" << out.size()
                  << '\n';
        for (const auto& pr : out) {
            std::cerr << "[PAYOUT] Final payout: address=" << pr.first << ", amount=" << pr.second << '\n';
        }
    }

    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return out;
}

SharechainGlobalPoolEstimate estimate_sharechain_global_pool(const ShareTracker& tracker,
                                                             const std::optional<uint256_t>& best_opt,
                                                             const NetConfig* net) {
    PROFILE_SCOPE("estimate_sharechain_global_pool");
    SharechainGlobalPoolEstimate out;
    if (!net || !best_opt.has_value()) return out;

    const uint256_t best = *best_opt;
    const uint32_t sp = net->p2pool.share_period_sec ? net->p2pool.share_period_sec : 30u;
    const int max_lb = static_cast<int>(3600u / sp);
    if (max_lb < 2) return out;
    /* One ShareTracker lock via get_chain — avoids thousands of get/get_parent round-trips that stall HTTP under P2P load. */
    const size_t fetch_n = static_cast<size_t>(std::max(max_lb + 1, 12));
    const std::vector<StoredShare> chain = tracker.get_chain(best, fetch_n, {});
    const int L = static_cast<int>(chain.size());
    if (L < 10) return out;
    const int lookbehind = std::min(L, max_lb);
    if (lookbehind < 2) return out;

    uint32_t ts_newest = 0;
    uint32_t ts_oldest = 0;
    double sum_all_diff = 0.0;
    double sum_doa_diff = 0.0;
    int stale_count = 0;

    for (int idx = 0; idx < lookbehind; ++idx) {
        const StoredShare& sw = chain[static_cast<size_t>(idx)];
        ShareChainMeta meta{};
        (void)share_wire_parse_meta(sw.data(), sw.size(), meta, net->p2pool_segwit_activation_version);
        uint32_t ts = 0;
        (void)share_wire_extract_min_header_timestamp(sw.data(), sw.size(), &ts);

        uint32_t sbits = 0;
        uint16_t don = 0;
        std::array<uint8_t, 20> pk{};
        if (!share_wire_extract_weights_for_generation(sw.data(), sw.size(), &sbits, &don, &pk,
                                                       net->p2pool_segwit_activation_version))
            continue;

        const double ddiff = share_compact_to_bitcoin_difficulty(sbits);
        if (idx == 0) ts_newest = ts;
        if (idx == lookbehind - 1) ts_oldest = ts;
        sum_all_diff += ddiff;
        if (meta.stale_info != 0) ++stale_count;
        if (meta.stale_info == 254) sum_doa_diff += ddiff;
    }

    double dt = static_cast<double>(ts_newest >= ts_oldest ? (ts_newest - ts_oldest) : 0u);
    if (dt < 1.0) dt = 1.0;

    constexpr double k2p32 = 4294967296.0;
    const double line_hs = sum_all_diff * k2p32 / dt;
    const double stale_prop =
        static_cast<double>(stale_count) / (static_cast<double>(lookbehind) + static_cast<double>(stale_count));
    double pool_hs = line_hs;
    if (stale_prop < 1.0 - 1e-12 && stale_prop >= 0.0) pool_hs = line_hs / (1.0 - stale_prop);

    out.pool_hashrate_hs = pool_hs;
    out.doa_hashrate_hs = sum_doa_diff * k2p32 / dt;
    out.doa_frac_of_pool = (pool_hs > 0.0 && std::isfinite(pool_hs)) ? (out.doa_hashrate_hs / pool_hs) : 0.0;
    return out;
}

static std::string addressShort6_6(const std::string& a) {
    if (a.size() <= 12) return a;
    return a.substr(0, 6) + "…" + a.substr(a.size() - 6);
}

static std::vector<uint8_t> p2pkh_script_from_pk20(const std::array<uint8_t, 20>& pk) {
    std::vector<uint8_t> out;
    out.reserve(25);
    out.insert(out.end(), {0x76, 0xa9, 0x14});
    out.insert(out.end(), pk.begin(), pk.end());
    out.insert(out.end(), {0x88, 0xac});
    return out;
}

static double hashrateFromSamples(double sum_diff, int64_t ts_min, int64_t ts_max, uint32_t count, int64_t window_sec) {
    constexpr double k2p32 = 4294967296.0;
    if (count == 0 || sum_diff <= 0.0) return 0.0;
    if (count == 1) return sum_diff * k2p32 / static_cast<double>(std::max<int64_t>(1, window_sec));
    const int64_t span = ts_max - ts_min;
    const double dt = static_cast<double>(std::max<int64_t>(1, span));
    return sum_diff * k2p32 / dt;
}

static int minerHashrateCacheTtlSec() {
    if (const char* e = std::getenv("P2POOL_MINER_HASHRATE_CACHE_TTL_SEC")) {
        const int v = std::atoi(e);
        if (v >= 0 && v <= 300) return v;
    }
    return 10;
}

std::vector<SharechainMinerHashrateRow> estimate_sharechain_miner_hashrates(const ShareTracker& tracker,
                                                                              const std::optional<uint256_t>& best_opt,
                                                                              const NetConfig* net) {
    PROFILE_SCOPE("estimate_sharechain_miner_hashrates");
    std::vector<SharechainMinerHashrateRow> out;
    if (!net || !best_opt.has_value()) return out;

    const uint256_t best = *best_opt;
    if (uint256_is_zero(best)) return out;
    const auto now_tp = std::chrono::steady_clock::now();
    const int cache_ttl = minerHashrateCacheTtlSec();
    static std::mutex cache_mu;
    static bool cache_valid = false;
    static uint256_t cache_best{};
    static std::string cache_net;
    static std::chrono::steady_clock::time_point cache_at{};
    static std::vector<SharechainMinerHashrateRow> cache_rows;
    if (cache_ttl > 0) {
        std::lock_guard<std::mutex> lk(cache_mu);
        if (cache_valid && cache_best == best && cache_net == net->name &&
            std::chrono::duration_cast<std::chrono::seconds>(now_tp - cache_at).count() < cache_ttl) {
            return cache_rows;
        }
    }

    struct Sample {
        int64_t ts;
        std::string addr;
        double ddiff;
    };
    std::vector<Sample> samples;
    samples.reserve(16384);

    const int64_t now = static_cast<int64_t>(::time(nullptr));
    const int64_t cutoff = now - 86400 - 180;
    constexpr size_t kMaxWalkHard = 200000;
    size_t walk_limit = 4096;
    if (const char* e = std::getenv("P2POOL_MINER_HASHRATE_WALK_MAX")) {
        char* end = nullptr;
        const unsigned long v = std::strtoul(e, &end, 10);
        if (end != e && v >= 512ul && v <= kMaxWalkHard) walk_limit = static_cast<size_t>(v);
    }
    /* Single get_chain holds ShareTracker::mutex_ once — per-share get/get_parent caused HTTP timeouts under P2P ingest. */
    const std::vector<StoredShare> chain = tracker.get_chain(best, std::min(walk_limit, kMaxWalkHard), {});
    const size_t walk_iters = chain.size();
    size_t ts_missing_or_zero = 0;
    size_t detail_logs = 0;
    const char* ms_env = std::getenv("P2POOL_MINER_STATS");
    const bool miner_stats_verbose =
        ms_env && ms_env[0] == '1' && (ms_env[1] == '\0' || ms_env[1] == ' ');
    for (size_t iter = 0; iter < chain.size(); ++iter) {
        const StoredShare& sw = chain[iter];
        uint32_t ts32 = 0;
        const bool have_ts = share_wire_extract_min_header_timestamp(sw.data(), sw.size(), &ts32);
        const int64_t ts_raw = static_cast<int64_t>(ts32);
        if (!have_ts || ts_raw <= 0) ++ts_missing_or_zero;
        /** Не обрывать цепочку при ts=0 / ошибке разбора: иначе (0 < cutoff) и samples остаётся пустым. */
        if (have_ts && ts_raw > 0 && ts_raw < cutoff) break;
        const int64_t ts_effective = (have_ts && ts_raw > 0) ? ts_raw : now;

        ShareChainMeta meta{};
        (void)share_wire_parse_meta(sw.data(), sw.size(), meta, net->p2pool_segwit_activation_version);
        const bool is_doa = (meta.stale_info == 254);

        if (!is_doa) {
            uint32_t sbits = 0;
            uint16_t don = 0;
            std::array<uint8_t, 20> pk{};
            if (share_wire_extract_weights_for_generation(sw.data(), sw.size(), &sbits, &don, &pk,
                                                          net->p2pool_segwit_activation_version)) {
                const auto script = p2pkh_script_from_pk20(pk);
                std::string addr = encode_payout_address_from_script(net, script);
                const double ddiff = share_compact_to_bitcoin_difficulty(sbits);
                if (ddiff > 0.0 && !addr.empty() && addr != "unknown") {
                    if (miner_stats_verbose && detail_logs < 25) {
                        std::cerr << "[MINER_STATS] Share iter=" << iter << " ts_raw=" << ts_raw << " have_ts=" << have_ts
                                  << " addr=\"" << addr << "\" diff=" << ddiff << '\n';
                        ++detail_logs;
                    }
                    samples.push_back(Sample{ts_effective, std::move(addr), ddiff});
                }
            }
        }
    }

    if (miner_stats_verbose) {
        std::unordered_set<std::string> uniq;
        for (const auto& s : samples) uniq.insert(s.addr);
        std::cerr << "[MINER_STATS] sharechain_walk_iters=" << walk_iters << " ts_missing_or_zero=" << ts_missing_or_zero
                  << " samples=" << samples.size() << " unique_payout_addr=" << uniq.size() << " (DOA excluded)\n";
    }

    constexpr int64_t W15 = 900;
    constexpr int64_t W1h = 3600;
    constexpr int64_t W24 = 86400;
    struct WinAcc {
        double sum_d = 0.0;
        int64_t tmin = 0;
        int64_t tmax = 0;
        uint32_t n = 0;
    };
    std::unordered_map<std::string, std::array<WinAcc, 3>> acc;

    for (const auto& sm : samples) {
        const int64_t windows[3] = {W15, W1h, W24};
        for (int wi = 0; wi < 3; ++wi) {
            if (sm.ts < now - windows[wi]) continue;
            auto& a = acc[sm.addr][static_cast<size_t>(wi)];
            a.sum_d += sm.ddiff;
            if (a.n == 0) {
                a.tmin = sm.ts;
                a.tmax = sm.ts;
            } else {
                a.tmin = std::min(a.tmin, sm.ts);
                a.tmax = std::max(a.tmax, sm.ts);
            }
            ++a.n;
        }
    }

    out.reserve(acc.size());
    for (const auto& kv : acc) {
        SharechainMinerHashrateRow row;
        row.address = kv.first;
        row.address_short = addressShort6_6(row.address);
        row.shares_seen_24h = kv.second[2].n;
        row.hashrate_15m_hs = hashrateFromSamples(kv.second[0].sum_d, kv.second[0].tmin, kv.second[0].tmax, kv.second[0].n, W15);
        row.hashrate_1h_hs = hashrateFromSamples(kv.second[1].sum_d, kv.second[1].tmin, kv.second[1].tmax, kv.second[1].n, W1h);
        row.hashrate_24h_hs = hashrateFromSamples(kv.second[2].sum_d, kv.second[2].tmin, kv.second[2].tmax, kv.second[2].n, W24);
        out.push_back(std::move(row));
    }
    std::sort(out.begin(), out.end(), [](const SharechainMinerHashrateRow& a, const SharechainMinerHashrateRow& b) {
        return a.hashrate_24h_hs > b.hashrate_24h_hs;
    });
    if (miner_stats_verbose) {
        std::cerr << "[MINER_STATS] miner_rows_out=" << out.size() << '\n';
        for (size_t i = 0; i < out.size() && i < 20; ++i) {
            std::cerr << "[MINER_STATS]   " << out[i].address << ": hashrate_24h_hs=" << out[i].hashrate_24h_hs << '\n';
        }
    }
    if (cache_ttl > 0) {
        std::lock_guard<std::mutex> lk(cache_mu);
        cache_valid = true;
        cache_best = best;
        cache_net = net->name;
        cache_at = std::chrono::steady_clock::now();
        cache_rows = out;
    }
    return out;
}

int operator_fee_percent_for_stats() { return operator_fee_pct_from_env(); }
int developer_fee_percent_for_stats() { return developer_fee_pct_from_env(); }

} // namespace p2pool
