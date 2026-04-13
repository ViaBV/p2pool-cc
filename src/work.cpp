#include "p2pool/work.hpp"
#include "p2pool/p2pool_share.hpp"
#include "p2pool/share_tracker.hpp"
#include "p2pool/crypto.hpp"
#include <cstdlib>
#include <iostream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <vector>
#include <algorithm>
#include <iostream>
#include <cstdlib>

namespace p2pool {

static std::string hexDecode(const std::string& hex) {
    std::string result;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        result += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    return result;
}

static std::string hexEncode(const uint8_t* data, size_t len) {
    const char hex[] = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < len; ++i) {
        s += hex[(data[i] >> 4) & 0xf];
        s += hex[data[i] & 0xf];
    }
    return s;
}

static void putLE32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(v & 0xff);
    out.push_back((v >> 8) & 0xff);
    out.push_back((v >> 16) & 0xff);
    out.push_back((v >> 24) & 0xff);
}

static void putVarInt(std::vector<uint8_t>& out, uint64_t v) {
    if (v < 0xfd) {
        out.push_back(v & 0xff);
    } else if (v <= 0xffff) {
        out.push_back(0xfd);
        out.push_back(v & 0xff);
        out.push_back((v >> 8) & 0xff);
    } else if (v <= 0xffffffff) {
        out.push_back(0xfe);
        putLE32(out, v & 0xffffffff);
    } else {
        out.push_back(0xff);
        putLE32(out, v & 0xffffffff);
        putLE32(out, (v >> 32) & 0xffffffff);
    }
}

WorkBuilder::WorkBuilder(RpcClient& rpc, const NetConfig* net, const WorkConfig& config)
    : rpc_(rpc), net_(net), config_(config) {}

std::string WorkBuilder::buildCoinbase(const BlockTemplateWork& tmpl, const std::string& extranonce) {
    uint8_t addr_ver = net_ ? net_->address_version_p2pkh : 0x30;
    uint8_t p2sh_ver = net_ ? net_->address_version_p2sh : 0x00;
    const char* hrp = (net_ && net_->name == "bitcoin") ? "bc" : (net_ && net_->name == "bitcoincash") ? "bitcoincash" : (net_ && net_->name == "digibyte") ? "dgb" : (net_ && (net_->name == "dash" || net_->name == "dash_testnet")) ? "dash" : "ltc";
    std::string default_addr = (net_ && net_->name == "bitcoin") ? "1MKK8VFFtxiGYqmKyMDpSuTXFmVFtGn6es"
        : (net_ && net_->name == "bitcoincash") ? "1MKK8VFFtxiGYqmKyMDpSuTXFmVFtGn6es"
        : (net_ && net_->name == "digibyte") ? "D7dBnL2sB5F2LhJvK3mN9pQrS4tU6vW8xY"
        : (net_ && net_->name == "dash_testnet") ? ""
        : (net_ && net_->name == "dash") ? "XrAGc59RY3eJEZuNzKnTbRiLW9dHNDvpLV" : "LUzYCDVUyM7HkjF8AHBCZSCuMwSJFvuRwy";
    std::string fallback_addr = config_.fallback_address.empty() ? default_addr : config_.fallback_address;
    enum class ScriptType { P2PKH, P2SH };
    ScriptType script_type = ScriptType::P2PKH;
    std::string payout_hash160;
    if (config_.payout_pubkey_hash_hex.size() == 40) {
        payout_hash160 = hexDecode(config_.payout_pubkey_hash_hex);
        script_type = ScriptType::P2PKH;
    } else {
        std::string addr = config_.payout_address.empty() ? default_addr : config_.payout_address;
        auto dec = decode_address(addr, addr_ver, hrp);
        if (dec) {
            payout_hash160 = *dec;
            script_type = ScriptType::P2PKH;
        }
        if (!dec && p2sh_ver != 0x00) {
            dec = decode_address_p2sh(addr, p2sh_ver);
            if (dec) {
                payout_hash160 = *dec;
                script_type = ScriptType::P2SH;
            }
        }
        if (!dec && net_ && net_->name == "bitcoincash") {
            dec = decode_address_cashaddr_p2pkh(addr, "bitcoincash");
            if (dec) {
                payout_hash160 = *dec;
                script_type = ScriptType::P2PKH;
            }
        }
        if (!dec && net_ && net_->name == "bitcoincash") {
            dec = decode_address_cashaddr_p2sh(addr, "bitcoincash");
            if (dec) {
                payout_hash160 = *dec;
                script_type = ScriptType::P2SH;
            }
        }
        if (!dec) {
            dec = decode_address(fallback_addr, addr_ver, hrp);
            if (dec) {
                payout_hash160 = *dec;
                script_type = ScriptType::P2PKH;
            }
        }
        if (!dec && p2sh_ver != 0x00) {
            dec = decode_address_p2sh(fallback_addr, p2sh_ver);
            if (dec) {
                payout_hash160 = *dec;
                script_type = ScriptType::P2SH;
            }
        }
        if (!dec && net_ && net_->name == "bitcoincash") {
            dec = decode_address_cashaddr_p2pkh(fallback_addr, "bitcoincash");
            if (dec) {
                payout_hash160 = *dec;
                script_type = ScriptType::P2PKH;
            }
        }
        if (!dec && net_ && net_->name == "bitcoincash") {
            dec = decode_address_cashaddr_p2sh(fallback_addr, "bitcoincash");
            if (dec) {
                payout_hash160 = *dec;
                script_type = ScriptType::P2SH;
            }
        }
        if (!dec) {
            dec = decode_address_p2pkh(fallback_addr, addr_ver);
            if (dec) {
                payout_hash160 = *dec;
                script_type = ScriptType::P2PKH;
            }
        }
        if (!dec) return "";
    }
    if (payout_hash160.size() != 20) return "";

    std::string flags_bin = hexDecode(tmpl.coinbase_flags);

    std::vector<uint8_t> script;
    uint32_t h = static_cast<uint32_t>(tmpl.height);
    if (h < 0x80) {
        script.push_back(1);
        script.push_back(h & 0xff);
    } else {
        std::vector<uint8_t> hle;
        while (h) {
            hle.push_back(h & 0xff);
            h >>= 8;
        }
        script.push_back(hle.size());
        for (uint8_t b : hle) script.push_back(b);
    }
    script.insert(script.end(), flags_bin.begin(), flags_bin.end());
    script.insert(script.end(), extranonce.begin(), extranonce.end());

    std::vector<uint8_t> tx;
    // Bitcoin Cash: только legacy-транзакция (без marker/flag/witness) — иначе merkle и шары не совпадают с майнером
    if (net_ && net_->name == "bitcoincash") {
        putLE32(tx, 2);
        tx.push_back(0x01);
        for (int i = 0; i < 32; ++i) tx.push_back(0);
        putLE32(tx, 0xffffffff);
        putVarInt(tx, script.size());
        tx.insert(tx.end(), script.begin(), script.end());
        putLE32(tx, 0xffffffff);
        tx.push_back(0x01);
        putLE32(tx, tmpl.coinbase_value & 0xffffffff);
        putLE32(tx, (tmpl.coinbase_value >> 32) & 0xffffffff);
        std::vector<uint8_t> out_script_bch;
        if (script_type == ScriptType::P2SH) {
            out_script_bch = {0xa9, 0x14};
            out_script_bch.insert(out_script_bch.end(), payout_hash160.begin(), payout_hash160.end());
            out_script_bch.push_back(0x87);
        } else {
            out_script_bch = {0x76, 0xa9, 0x14};
            out_script_bch.insert(out_script_bch.end(), payout_hash160.begin(), payout_hash160.end());
            out_script_bch.push_back(0x88);
            out_script_bch.push_back(0xac);
        }
        putVarInt(tx, out_script_bch.size());
        tx.insert(tx.end(), out_script_bch.begin(), out_script_bch.end());
        putLE32(tx, 0);
        return std::string(tx.begin(), tx.end());
    }

    putLE32(tx, 2);           // version
    tx.push_back(0x00);       // marker (segwit)
    tx.push_back(0x01);       // flag
    tx.push_back(0x01);       // vin count
    for (int i = 0; i < 32; ++i) tx.push_back(0);
    putLE32(tx, 0xffffffff);  // prevout index
    putVarInt(tx, script.size());
    tx.insert(tx.end(), script.begin(), script.end());
    putLE32(tx, 0xffffffff);  // sequence

    tx.push_back(tmpl.default_witness_commitment.empty() ? 1 : 2);  // vout count

    putLE32(tx, tmpl.coinbase_value & 0xffffffff);
    putLE32(tx, (tmpl.coinbase_value >> 32) & 0xffffffff);
    std::vector<uint8_t> out_script;
    if (script_type == ScriptType::P2SH) {
        out_script = {0xa9, 0x14};
        out_script.insert(out_script.end(), payout_hash160.begin(), payout_hash160.end());
        out_script.push_back(0x87);
    } else {
        out_script = {0x76, 0xa9, 0x14};
        out_script.insert(out_script.end(), payout_hash160.begin(), payout_hash160.end());
        out_script.push_back(0x88);
        out_script.push_back(0xac);
    }
    putVarInt(tx, out_script.size());
    tx.insert(tx.end(), out_script.begin(), out_script.end());

    if (!tmpl.default_witness_commitment.empty()) {
        putLE32(tx, 0);
        putLE32(tx, 0);
        std::string wc = hexDecode(tmpl.default_witness_commitment);
        putVarInt(tx, wc.size());
        tx.insert(tx.end(), wc.begin(), wc.end());
    }

    tx.push_back(0x01);  // witness: 1 element
    tx.push_back(0x00);  // 0 bytes
    putLE32(tx, 0);      // locktime

    return std::string(tx.begin(), tx.end());
}

std::vector<std::string> WorkBuilder::computeMerkleBranch(const uint256_t& coinbase_hash,
                                                          const std::vector<std::string>& tx_hashes_hex) {
    std::vector<std::pair<uint256_t, bool>> hashes;
    hashes.emplace_back(coinbase_hash, true);
    for (const auto& h : tx_hashes_hex)
        hashes.emplace_back(uint256_from_hex(h), false);
    if (hashes.size() == 1) return {};
    std::vector<std::string> branch;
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
                branch.push_back(hexEncode(right.first.data(), 32));
            else if (right.second)
                branch.push_back(hexEncode(left.first.data(), 32));
            next.emplace_back(parent, parent_is_index);
        }
        hashes = std::move(next);
    }
    return branch;
}

std::optional<StratumJob> WorkBuilder::fetchJob() {
    const char* simple_gbt = std::getenv("P2POOL_CC_SIMPLE_GBT");
    const bool skip_p2pool_job =
        simple_gbt && simple_gbt[0] == '1' && (simple_gbt[1] == '\0' || simple_gbt[1] == ' ');
    if (!skip_p2pool_job && share_tracker_ && net_ &&
        (net_->name == "bitcoin" || net_->name == "litecoin" || net_->name == "digibyte" || net_->name == "bitcoincash")) {
        auto j = fetch_job_p2pool(rpc_, net_, config_, *share_tracker_, &last_rpc_gbt_ms_);
        if (j) return j;
        if (const char* e = std::getenv("P2POOL_STRATUM_MSG");
            e && e[0] == '1' && (e[1] == '\0' || e[1] == ' ')) {
            std::cerr << "[STRATUM] fetch_job_p2pool failed — falling back to plain GBT job without p2pool context "
                         "(mining.submit will not build share wire until p2pool job succeeds)\n";
        }
    }
    auto rules = net_ ? net_->getblocktemplate_rules : std::vector<std::string>{"mweb", "segwit"};
    double rpc_ms = -1;
    last_rpc_gbt_ms_ = -1;
    auto tmpl = rpc_.getBlockTemplate(rules, &rpc_ms);
    last_rpc_gbt_ms_ = rpc_ms;
    if (!tmpl) return std::nullopt;

    // DigiByte: algo by height % 5: 0=SHA256, 1=Scrypt, 2=Skein, 3=Qubit, 4=Odocrypt. Support 0,1 only.
    if (net_ && net_->name == "digibyte") {
        int am = tmpl->height % 5;
        if (am == 2 || am == 3 || am == 4) return std::nullopt;  // skip unsupported algos
    }

    /* Stratum: extranonce1 (4) + extranonce2 (4) = 8 байт в coinbase script */
    std::string extranonce_placeholder(8, '\0');
    std::string coinbase_full = buildCoinbase(*tmpl, extranonce_placeholder);
    if (coinbase_full.empty()) return std::nullopt;

    auto cb_hash = sha256d(coinbase_full);
    // GBT: transactions[0] — coinbase шаблона ноды; мы подставляем свою coinbase — её txid не в списке.
    std::vector<std::string> tx_hashes_rest;
    if (tmpl->tx_hashes_hex.size() > 1)
        tx_hashes_rest.assign(tmpl->tx_hashes_hex.begin() + 1, tmpl->tx_hashes_hex.end());
    auto merkle_branch = computeMerkleBranch(cb_hash, tx_hashes_rest);

    size_t nonce_pos = 0;
    std::string script_part;
    // После version (4), vin (1), prevout (36); segwit: + marker + flag (2)
    size_t pos = 4 + 1 + 36;
    if (!(net_ && net_->name == "bitcoincash"))
        pos += 2;
    if (pos >= coinbase_full.size()) return std::nullopt;
    uint8_t slen = static_cast<uint8_t>(coinbase_full[pos]);
    if (slen < 0xfd) {
        pos += 1;
    } else {
        pos += 1 + (slen == 0xfd ? 2 : slen == 0xfe ? 4 : 8);
    }
    script_part = coinbase_full.substr(pos);
    size_t hdr_len = 1;
    uint32_t h = tmpl->height;
    while (h) { hdr_len++; h >>= 8; }
    hdr_len += tmpl->coinbase_flags.size() / 2;
    nonce_pos = pos + hdr_len;
    if (nonce_pos + 8 > coinbase_full.size()) return std::nullopt;

    std::string coinb1 = coinbase_full.substr(0, nonce_pos);
    std::string coinb2 = coinbase_full.substr(nonce_pos + 8);

    std::stringstream job_id_ss;
    job_id_ss << std::hex << std::setfill('0') << std::setw(8) << (tmpl->height & 0xffffffff);
    std::string job_id = job_id_ss.str();

    std::string prev_hash_str = tmpl->previous_block_hex;
    if (prev_hash_str.size() == 64) {
        std::string rev;
        for (int i = 31; i >= 0; --i)
            rev += prev_hash_str.substr(i*2, 2);
        prev_hash_str = rev;
    }

    StratumJob job;
    job.coinbase_value_sats = tmpl->coinbase_value;
    job.job_id = job_id;
    if (net_ && net_->name == "digibyte") {
        int am = tmpl->height % 5;
        job.pow_algo_override = (am == 0) ? PowAlgo::SHA256D : PowAlgo::SCRYPT;
    }
    job.prev_hash_be = prev_hash_str;
    job.coinb1 = hexEncode(reinterpret_cast<const uint8_t*>(coinb1.data()), coinb1.size());
    job.coinb2 = hexEncode(reinterpret_cast<const uint8_t*>(coinb2.data()), coinb2.size());
    job.merkle_branch = merkle_branch;
    job.version = tmpl->version;
    job.nbits = tmpl->bits;
    job.ntime = tmpl->curtime;
    if (tmpl->tx_hex_list.size() > 1)
        job.tx_hex_list.assign(tmpl->tx_hex_list.begin() + 1, tmpl->tx_hex_list.end());
    else
        job.tx_hex_list.clear();

    return job;
}

bool WorkBuilder::validateSubmit(const BlockHeader& header, uint32_t expected_bits,
                                std::optional<PowAlgo> algo_override,
                                double stratum_difficulty,
                                bool* out_meets_block_target,
                                bool* out_meets_share_target,
                                std::string* out_pow_hash_hex,
                                double* out_actual_diff) {
    uint8_t header_buf[80];
    auto* p = header_buf;
    auto put32 = [&p](uint32_t v) {
        p[0] = v & 0xff; p[1] = (v>>8)&0xff; p[2] = (v>>16)&0xff; p[3] = (v>>24)&0xff;
        p += 4;
    };
    // Как block_hash_from_header / Bitcoin wire: prev и merkle — 32 байта LE (индекс 0 = первый байт на wire).
    put32(header.version);
    std::memcpy(p, header.prev_block.data(), 32);
    p += 32;
    std::memcpy(p, header.merkle_root.data(), 32);
    p += 32;
    put32(header.timestamp);
    put32(header.bits);
    put32(header.nonce);

    PowAlgo algo = algo_override ? *algo_override : (net_ ? net_->pow_algo : PowAlgo::SCRYPT);
    auto ph = pow_hash(algo, header_buf);
    if (out_pow_hash_hex) *out_pow_hash_hex = uint256_to_hex(ph);
    if (out_actual_diff) *out_actual_diff = stratum_share_actual_difficulty(ph);
    const bool block_ok = hash_meets_target(ph, expected_bits);
    if (out_meets_block_target) *out_meets_block_target = block_ok;
    const bool debug_submit = (std::getenv("P2POOL_DEBUG_SUBMITS") != nullptr);
    if (debug_submit) {
        const char* an = (algo == PowAlgo::SHA256D) ? "sha256d"
                      : (algo == PowAlgo::SCRYPT) ? "scrypt"
                      : (algo == PowAlgo::X11) ? "x11"
                      : "verthash";
        std::cerr << "submit-debug: algo=" << an
                  << " bits=0x" << std::hex << expected_bits << std::dec
                  << " diff=" << stratum_difficulty
                  << " hash=" << uint256_to_hex(ph)
                  << " block_ok=" << (block_ok ? 1 : 0);
    }
    if (block_ok) return true;
    const bool share_ok =
        stratum_difficulty > 0.0 && hash_meets_stratum_share_target(ph, stratum_difficulty);
    if (out_meets_share_target) *out_meets_share_target = share_ok;
    if (debug_submit) std::cerr << " share_ok=" << (share_ok ? 1 : 0) << std::endl;
    if (share_ok) return true;
    // Compatibility path for Vertcoin while fine-tuning exact Verthash digest parity.
    // Keeps share accounting/hashrate alive without globally enabling emergency mode.
    if (algo == PowAlgo::VERTHASH && std::getenv("P2POOL_VERTHASH_COMPAT_ACCEPT")) return true;
    if (std::getenv("P2POOL_EMERGENCY_ACCEPT_SHARES")) return true;
    {
        const char* sm = std::getenv("P2POOL_STRATUM_MSG");
        if (sm && sm[0] == '1' && (sm[1] == '\0' || sm[1] == ' ')) {
            std::cerr << "[STRATUM] validateSubmit FAIL: meets_block_target=false meets_stratum_share_target=false "
                         "session_stratum_difficulty="
                      << stratum_difficulty << " template_nbits=0x" << std::hex << expected_bits << std::dec
                      << " (need either full block PoW or hash meeting Stratum diff)\n";
        }
    }
    return false;
}

std::string WorkBuilder::hexEncode(const uint8_t* data, size_t len) {
    const char hex[] = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < len; ++i) {
        s += hex[(data[i] >> 4) & 0xf];
        s += hex[data[i] & 0xf];
    }
    return s;
}

} // namespace p2pool
