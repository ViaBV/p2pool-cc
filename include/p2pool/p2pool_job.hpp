#pragma once

#include "types.hpp"
#include <cstdint>
#include <string>
#include <vector>
#include <optional>

namespace p2pool {

/**
 * Cached data from p2pool-style get_work (Python work.py) for Stratum submit → share wire.
 * Filled when WorkBuilder uses generate_transaction path (gentx merkle = mining job).
 */
struct P2PoolJobContext {
    uint8_t share_type_version = 17; /**< NewShare=17, Share=16 (no segwit_data in contents). */
    bool use_segwit_in_share = true;

    uint256_t previous_share_hash{}; /**< 32 zero bytes = no parent. */
    std::array<uint8_t, 20> pubkey_hash{};

    /** Stripped gentx (tx_id pack) with 8-byte miner nonce region (COINBASE_NONCE_LENGTH). */
    std::vector<uint8_t> packed_gentx_stripped_template;
    static constexpr size_t kCoinbaseNonceLen = 8;
    /** Full witness tx (tx_type.pack) for restoring witness after miner changes stripped coinbase. */
    std::vector<uint8_t> gentx_full_witness_packed;

    std::vector<uint256_t> other_tx_hashes;
    std::vector<std::string> other_tx_hex;

    uint256_t wtxid_merkle_root;
    std::vector<uint256_t> txid_merkle_branch;
    uint32_t txid_merkle_index = 0;

    /** Как в Python generate_transaction: new_transaction_hashes + transaction_hash_refs (varint пары). */
    std::vector<uint256_t> new_transaction_hashes;
    std::vector<uint64_t> transaction_hash_refs;

    /** Coinbase script (height + flags) for rebuilding share_info when extranonce changes segwit branch. */
    std::vector<uint8_t> coinbase_script;
    /** far_share_hash in share_info (nth parent of best). */
    uint256_t far_share_hash{};

    /** share_info fields (for rebuilding Share on submit). */
    uint32_t share_data_nonce = 0;
    uint16_t donation_scaled = 0;
    uint16_t desired_version = 17;
    uint32_t share_info_timestamp = 0;
    uint32_t max_bits_compact = 0;
    uint32_t share_bits_compact = 0;
    uint32_t absheight = 0;
    uint8_t abswork[16]{};
    int64_t subsidy = 0;

    uint32_t gbt_height = 0;

    /** Для submit: hash_link из prefix_to_hash_link(packed_gentx stripped). */
    std::vector<uint8_t> hash_link_state{};
    uint64_t hash_link_length_bytes = 0;
    /** Сырой share_info (как в generate_transaction) для сборки share wire. */
    std::vector<uint8_t> share_info_wire{};
};

} // namespace p2pool
