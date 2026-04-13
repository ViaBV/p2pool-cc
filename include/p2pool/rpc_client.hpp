#pragma once

#include "types.hpp"
#include <string>
#include <optional>
#include <unordered_map>
#include <vector>
#include <cstdint>

namespace p2pool {

struct RpcConfig {
    std::string host = "127.0.0.1";
    uint16_t port = 9332;
    std::string user;
    std::string password;
    int timeout_sec = 180;  // bitcoind can be very slow during sync
};

struct BlockTemplateWork {
    uint32_t version;
    std::string previous_block_hex;
    std::vector<std::string> tx_hex_list;
    std::vector<std::string> tx_hashes_hex;  // txid (sha256d of stripped tx) per tx
    int64_t coinbase_value;
    uint32_t curtime;
    uint32_t bits;
    int height;
    std::string coinbase_flags;
    std::string default_witness_commitment;  // hex, empty if not segwit
};

class RpcClient {
public:
    explicit RpcClient(const RpcConfig& config);
    
    std::optional<std::string> call(const std::string& method, const std::string& params);
    
    /** out_rpc_ms: если не nullptr — время только вызова getblocktemplate по HTTP (мс). */
    std::optional<BlockTemplateWork> getBlockTemplate(const std::vector<std::string>& rules, double* out_rpc_ms = nullptr);
    std::optional<int> getBlockCount();
    /** false = нода синхронизирована (можно полноценно майнить); nullopt = RPC ошибка */
    std::optional<bool> getInitialBlockDownload();
    /** Средний hashrate сети блокчейна (H/s), как getnetworkhashps. Не у всех монет есть метод. */
    std::optional<double> getNetworkHashPs(int nblocks = 120);
    bool submitBlock(const std::string& hex_block);

private:
    RpcConfig config_;
    std::string makeUrl() const;
};

} // namespace p2pool
