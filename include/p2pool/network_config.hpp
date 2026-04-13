#pragma once

#include "types.hpp"
#include <string>
#include <vector>
#include <array>
#include <cstdint>

namespace p2pool {

enum class PowAlgo { SHA256D, SCRYPT, X11, VERTHASH };

/**
 * Python networks/*.py — generate_transaction / share_info.
 * Заполнено для всех сетей (BTC, LTC, DGB, Dash, BCH, dash_testnet) по соответствующим форкам.
 * BCH: jtoomim NewShare (33) без segwit_data в share_info (segwit_activation=0). Dash: отдельная share-ветка.
 */
struct P2PoolNetParams {
    uint32_t share_period_sec = 30;
    uint32_t target_lookbehind = 200;
    uint32_t spread = 3;
    uint32_t real_chain_length = 8640;
    /** MAX_TARGET = (2^256-1) // 2^max_target_div_bits — в Python: 2**256//2**32-1 (BTC) или //2**20-1 (LTC/DGB). */
    uint8_t max_target_div_bits = 32;
};

struct NetConfig {
    std::string name;           // "bitcoin" | "litecoin"
    uint16_t rpc_port;          // bitcoind/litecoind RPC
    uint16_t p2p_port;          // p2pool P2P
    uint16_t stratum_port;      // stratum for miners
    PowAlgo pow_algo;
    std::vector<std::string> getblocktemplate_rules;
    std::array<uint8_t, 8> p2p_prefix;   // 8 bytes
    std::array<uint8_t, 8> identifier;   // 8 bytes, for share ref_hash
    uint8_t address_version_p2pkh;       // 0x00 BTC, 0x30 LTC
    uint8_t address_version_p2sh;        // 0x05 BTC, 0x32 LTC, etc.
    std::vector<std::pair<std::string, uint16_t>> bootstrap_peers;
    uint32_t protocol_version;
    uint32_t min_protocol_version;
    P2PoolNetParams p2pool;
    /**
     * P2P share wire type (Python NewShare=33, MiddleShare=17, Share=16).
     * Must match the majority share implementation on that network.
     */
    uint32_t p2pool_share_type_version = 33;
    /**
     * Python SEGWIT_ACTIVATION_VERSION on the network module.
     * If >0 and share type >= this value, share_info includes segwit_data (txid branch + wtxid root).
     * jtoomim bitcoincash.py does not set it → 0 → no segwit_data (same as Python is_segwit_activated).
     */
    uint32_t p2pool_segwit_activation_version = 0;
};

/** Get network config by name. Returns nullptr if unknown. */
const NetConfig* getNetConfig(const std::string& net_name);

} // namespace p2pool
