#pragma once

#include <cstdint>
#include <cstddef>

namespace p2pool {

/** Continue SHA256 from a midstate: state is 8 x uint32 big-endian (32 bytes), already hashed total_bits. Then hash data. Single SHA256 (not double). */
void sha256_continue(const uint8_t state_be[32], uint64_t total_bits, const uint8_t* data, size_t data_len, uint8_t out[32]);

/**
 * Absorb prefix bytes into SHA256 without padding (for p2pool hash_link prefix).
 * state_be: 32-byte midstate after full 64-byte blocks; pending: remainder (<64 bytes);
 * total_bits: bit length of all absorbed data (prefix len * 8).
 */
void sha256_prefix_absorb(const uint8_t* prefix, size_t prefix_len, uint8_t state_be[32], uint64_t& total_bits,
                          uint8_t pending[64], size_t& pending_len);

} // namespace p2pool
