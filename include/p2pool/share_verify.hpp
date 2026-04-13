#pragma once

#include "types.hpp"
#include "scrypt.h"
#include "network_config.hpp"
#include <vector>
#include <cstdint>
#include <string>

namespace p2pool {

uint256_t scrypt_pow_hash(const uint8_t* header_80_bytes);
uint256_t sha256d_pow_hash(const uint8_t* header_80_bytes);
uint256_t x11_pow_hash(const uint8_t* header_80_bytes);
/** Real Verthash PoW hash (requires verthash.dat). */
uint256_t verthash_pow_hash_stub(const uint8_t* header_80_bytes);
uint256_t pow_hash(PowAlgo algo, const uint8_t* header_80_bytes);

bool hash_meets_target(const uint256_t& hash, uint32_t bits);
uint32_t compact_target_from_bits(uint32_t bits);

/** Stratum v1 share target для sha256d/scrypt/x11: сравнение того же 32-байтного PoW-hash с diff1/difficulty. */
bool hash_meets_stratum_share_target(const uint256_t& pow_hash, double pool_difficulty);
/** Hex target used by hash_meets_stratum_share_target (MSB-first string). */
std::string stratum_share_target_hex(double pool_difficulty);
/** Difficulty estimate consistent with hash_meets_stratum_share_target comparator. */
double stratum_share_actual_difficulty(const uint256_t& pow_hash);

} // namespace p2pool
