/**
 * Lists share tracker keys for each wire in a P2SNAP1 snapshot (same format as main.cpp readShareSnapshot).
 * Usage: snapshot_list_keys <snapshot_path> [network_name]
 * Output: one line per share: "<decimal_index>\\t<64_hex_key>\\n"
 */
#include "p2pool/crypto.hpp"
#include "p2pool/network_config.hpp"
#include "p2pool/p2p_log.hpp"
#include "p2pool/share_tracker.hpp"
#include "p2pool/types.hpp"

#include <cstring>
#include <fstream>
#include <iostream>
#include <vector>

using namespace p2pool;

static bool read_exact(std::ifstream& f, void* buf, size_t len) {
    return static_cast<bool>(f.read(static_cast<char*>(buf), static_cast<std::streamsize>(len)));
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: snapshot_list_keys <snapshot_path> [network e.g. bitcoincash]\n";
        return 1;
    }
    const char* netname = (argc >= 3 && argv[2][0]) ? argv[2] : "bitcoincash";
    const NetConfig* net = getNetConfig(netname);
    if (!net) {
        std::cerr << "unknown network: " << netname << '\n';
        return 1;
    }
    std::ifstream f(argv[1], std::ios::binary);
    if (!f) {
        std::cerr << "cannot open: " << argv[1] << '\n';
        return 2;
    }
    char magic[8]{};
    if (!read_exact(f, magic, sizeof(magic)) || std::memcmp(magic, "P2SNAP1\0", 8) != 0) {
        std::cerr << "invalid magic (expected P2SNAP1)\n";
        return 3;
    }
    uint32_t n = 0;
    if (!read_exact(f, &n, sizeof(n))) {
        std::cerr << "cannot read count\n";
        return 4;
    }
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t len = 0;
        if (!read_exact(f, &len, sizeof(len))) {
            std::cerr << "truncated at length prefix i=" << i << '\n';
            return 5;
        }
        if (len == 0 || len > (1u << 20)) {
            std::cerr << "bad wire length " << len << " at i=" << i << '\n';
            return 6;
        }
        std::vector<uint8_t> wire(len);
        if (!read_exact(f, wire.data(), len)) {
            std::cerr << "truncated wire bytes i=" << i << '\n';
            return 7;
        }
        auto h = share_header_hash_from_wire(wire.data(), wire.size(), net->identifier.data(), net->p2pool_segwit_activation_version);
        uint256_t key{};
        if (h.size() == 32) {
            std::memcpy(key.data(), h.data(), 32);
        } else {
            key = sha256d(wire.data(), wire.size());
        }
        std::cout << i << '\t' << uint256_hex_be(key) << '\n';
    }
    return 0;
}
