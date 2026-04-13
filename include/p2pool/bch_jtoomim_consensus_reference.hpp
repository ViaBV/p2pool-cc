#pragma once

/**
 * Справочная эмуляция консенсуса p2pool для Bitcoin Cash в духе jtoomim/p2pool (ветка 1mb_segwit).
 *
 * Источники Python (не отдельный репозиторий p2pool-bch):
 *   - p2pool/data.py — BaseShare.generate_transaction (pre_target / max_bits / bits),
 *     share_info_type, get_ref_hash, сборка gentx.
 *   - p2pool/networks/bitcoincash.py — SHARE_PERIOD=60, TARGET_LOOKBEHIND=200, SPREAD=3, …
 *   - p2pool/bitcoin/networks/bitcoincash.py — PARENT: POW hash256, BLOCK_PERIOD, SUBSIDY_FUNC(height), …
 *
 * В продакшене узла используйте уже реализованные функции в share_tracker / share_verify / work.cpp;
 * этот файл — компактное «сведение воедино» для сравнения с Python.
 */

#include "p2pool/crypto.hpp"
#include "p2pool/network_config.hpp"
#include "p2pool/share_tracker.hpp"
#include "p2pool/share_verify.hpp"
#include "p2pool/types.hpp"
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace p2pool {
namespace bch_jtoomim {

/** Как в data.py:is_segwit_activated — для BCH в jtoomim nets SEGWIT_ACTIVATION_VERSION не задан → 0 → без segwit_data. */
inline bool share_info_includes_segwit_data(uint8_t share_type_version, uint32_t net_segwit_activation_version) {
    return net_segwit_activation_version > 0 && static_cast<uint32_t>(share_type_version) >= net_segwit_activation_version;
}

/**
 * Share header hash (идентично цепочке в share_tracker.cpp / share_header_hash_from_wire):
 *   ref_hash = check_merkle_link(sha256d(identifier || share_info), ref_merkle_branch)
 *   gentx_hash = SHA256_midstate(hash_link, ref_hash||nonce||zeropad)
 *   merkle_root = check_merkle_link(gentx_hash, merkle_branch или segwit-ветка)
 *   header_hash = sha256d(serialize80(min_header с merkle_root))
 */
inline std::vector<uint8_t> share_hash_from_wire(const uint8_t* wire, size_t wire_len, const uint8_t identifier[8],
                                                 uint32_t segwit_activation_version = 0) {
    return share_header_hash_from_wire(wire, wire_len, identifier, segwit_activation_version);
}

/** PoW шары: sha256d(80-байтного заголовка); валидность относительно share_info['bits'] (compact). */
inline bool share_meets_own_bits_target(const uint8_t* wire, size_t wire_len, const uint8_t identifier[8],
                                        uint32_t segwit_activation_version = 0) {
    auto hb = share_header_80_and_bits_from_wire(wire, wire_len, identifier, segwit_activation_version);
    if (!hb || hb->first.size() != 80) return false;
    uint256_t ph = pow_hash(PowAlgo::SHA256D, hb->first.data());
    return hash_meets_target(ph, hb->second);
}

/** Решение блока: тот же PoW, но порог — nBits шаблона блока (из bitcoind), не bits шары. */
inline bool share_is_block_solution_for_bits(const uint8_t* wire, size_t wire_len, const uint8_t identifier[8],
                                             uint32_t block_bits_compact, uint32_t segwit_activation_version = 0) {
    auto hb = share_header_80_and_bits_from_wire(wire, wire_len, identifier, segwit_activation_version);
    if (!hb || hb->first.size() != 80) return false;
    uint256_t ph = pow_hash(PowAlgo::SHA256D, hb->first.data());
    return hash_meets_target(ph, block_bits_compact);
}

/**
 * Префикс coinbase script для BCH-p2pool (как в work.cpp / Python gentx tx_in script):
 *   CScriptNum(height) || coinbase_flags || extranonce
 * Полная legacy-транзакция (version=1, без segwit marker) собирается в WorkBuilder::buildCoinbase.
 */
inline std::vector<uint8_t> coinbase_script_prefix_bch(uint32_t height, const std::vector<uint8_t>& coinbase_flags_bin,
                                                       const std::vector<uint8_t>& extranonce) {
    std::vector<uint8_t> script;
    uint32_t h = height;
    if (h < 0x80) {
        script.push_back(1);
        script.push_back(static_cast<uint8_t>(h & 0xff));
    } else {
        std::vector<uint8_t> hle;
        while (h) {
            hle.push_back(static_cast<uint8_t>(h & 0xff));
            h >>= 8;
        }
        script.push_back(static_cast<uint8_t>(hle.size()));
        for (uint8_t b : hle) script.push_back(b);
    }
    script.insert(script.end(), coinbase_flags_bin.begin(), coinbase_flags_bin.end());
    script.insert(script.end(), extranonce.begin(), extranonce.end());
    return script;
}

/** Параметры jtoomim BCH из p2pool/networks/bitcoincash.py + p2pool/bitcoin/networks (через NetConfig). */
inline const NetConfig* net_bitcoincash() { return getNetConfig("bitcoincash"); }

} // namespace bch_jtoomim
} // namespace p2pool
