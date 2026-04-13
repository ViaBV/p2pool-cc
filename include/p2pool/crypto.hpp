#pragma once

#include "types.hpp"
#include <cstddef>
#include <string>
#include <optional>
#include <vector>

namespace p2pool {

struct NetConfig;

uint256_t sha256d(const uint8_t* data, size_t len);
/** Serialize 80-byte Bitcoin-family block header (version/ts/bits/nonce as LE uint32; prev/merkle as stored in BlockHeader). */
void serialize_block_header_80(const BlockHeader& h, uint8_t buf[80]);
/** Block hash from header (sha256d of 80-byte serialized). */
uint256_t block_hash_from_header(const BlockHeader& h);
uint256_t sha256d(const std::string& data);
/** Single SHA256 (one round), output 32 bytes. */
void sha256_single(const uint8_t* data, size_t len, uint8_t out[32]);

/** Decode base58check P2PKH (1... or L...), return 20-byte pubkey hash. expected_version: 0x00 BTC, 0x30 LTC. */
std::optional<std::string> decode_address_p2pkh(const std::string& address, uint8_t expected_version);

/** Decode base58check P2SH (e.g. 3... for BTC), return 20-byte script hash. expected_version: 0x05 for BTC. */
std::optional<std::string> decode_address_p2sh(const std::string& address, uint8_t expected_version);

/** Decode Bech32 P2WPKH (bc1q... or ltc1q...), return 20-byte pubkey hash. hrp: "bc" BTC, "ltc" LTC. */
std::optional<std::string> decode_address_bech32(const std::string& address, const char* hrp);

/** Decode BCH CashAddr P2PKH (bitcoincash:q...), return 20-byte pubkey hash. */
std::optional<std::string> decode_address_cashaddr_p2pkh(const std::string& address, const char* hrp);

/** Decode BCH CashAddr P2SH (bitcoincash:p...), return 20-byte script hash. */
std::optional<std::string> decode_address_cashaddr_p2sh(const std::string& address, const char* hrp);

/** Try P2PKH then Bech32; return 20-byte hash or nullopt. (addr_version for P2PKH, hrp for Bech32) */
std::optional<std::string> decode_address(const std::string& address, uint8_t p2pkh_version, const char* bech32_hrp);

/**
 * Человекочитаемый ключ для current_payouts: legacy Base58 P2PKH как в jtoomim script2_to_address(pubkey_hash),
 * для P2PK (donation) — hash160(pubkey) → Base58; иначе script:<hex>.
 */
std::string encode_payout_address_from_script(const NetConfig* net, const std::vector<uint8_t>& script_pub);

} // namespace p2pool
