/**
 * Reads one share wire from stdin (raw bytes: varint type + varstr contents…).
 * Prints tracker share key as 64 hex (same as share_header_hash_from_wire, else sha256d(wire)).
 *
 * Usage: share-wire-key [bitcoincash|bitcoin|litecoin|...] < wire.bin
 * Default network: bitcoincash
 */
#include "p2pool/crypto.hpp"
#include "p2pool/network_config.hpp"
#include "p2pool/p2p_log.hpp"
#include "p2pool/share_tracker.hpp"
#include "p2pool/types.hpp"

#include <cstring>
#include <iostream>
#include <iterator>
#include <vector>

using namespace p2pool;

int main(int argc, char** argv) {
    const char* netname = (argc >= 2 && argv[1][0]) ? argv[1] : "bitcoincash";
    const NetConfig* net = getNetConfig(netname);
    if (!net) {
        std::cerr << "unknown net: " << netname << '\n';
        return 1;
    }
    std::vector<uint8_t> wire((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    if (wire.empty()) {
        std::cerr << "empty stdin\n";
        return 2;
    }
    auto h = share_header_hash_from_wire(wire.data(), wire.size(), net->identifier.data(), net->p2pool_segwit_activation_version);
    uint256_t key{};
    if (h.size() == 32) {
        std::memcpy(key.data(), h.data(), 32);
    } else {
        key = sha256d(wire.data(), wire.size());
    }
    std::cout << uint256_hex_be(key) << '\n';
    return 0;
}
