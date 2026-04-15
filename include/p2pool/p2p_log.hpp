#pragma once

#include "types.hpp"
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <string>

namespace p2pool {

/**
 * RAII: удерживает глобальный mutex stderr для P2P-диагностики (совместно с p2pool_hex_dump_lines / p2pool_log_p2p_frame).
 */
struct P2pCerrLockGuard {
    P2pCerrLockGuard();
    ~P2pCerrLockGuard();
    P2pCerrLockGuard(const P2pCerrLockGuard&) = delete;
    P2pCerrLockGuard& operator=(const P2pCerrLockGuard&) = delete;
};

/** P2POOL_P2P_LOG=1 или P2POOL_P2P_HEX=1 — структурированные [P2P]/[SHARE] логи и hex version в формате строк. */
bool p2pool_p2p_trace_enabled();

/** Только P2POOL_P2P_HEX=1 — старый подробный P2P_HEX дамп payload всех сообщений. */
bool p2pool_p2p_hex_legacy_enabled();

/** P2POOL_P2P_MSG=1 — полный кадр (28 байт заголовка + payload) для каждого входящего/исходящего сообщения. */
bool p2pool_p2p_msglog_enabled();

/**
 * Детальный разбор packed-share для A/B с Python p2pool-bch:
 * P2POOL_P2P_SHARE_DETAIL=1, либо автоматически при P2POOL_P2P_MSG=1.
 * Логи: [P2P OUT] / [P2P IN] для сообщений shares.
 */
bool p2pool_p2p_share_wire_diag_enabled();

/** P2POOL_P2P_PEER_DIAG=1 — краткие [P2P] строки: connect, handshake, счётчики shares, отправка на пира. */
bool p2pool_p2p_peer_diag_enabled();

/** P2POOL_VALIDATE_PYTHON=1 — развёрнутый [VALIDATE] для пиров с user_agent похожим на Python p2pool. */
bool p2pool_validate_python_share_log_enabled();

/**
 * Лог одного TCP-кадра p2pool: prefix|cmd|len|ck4 + payload (первые max_dump байт в hex+ASCII).
 * direction: "IN" / "OUT"; cmd — имя команды (12 байт ASCII из заголовка).
 */
void p2pool_log_p2p_frame(std::ostream& os, const char* direction, const char* cmd, const uint8_t* frame, size_t frame_len,
                          size_t max_dump = 256);

/**
 * Hex + ASCII, по 16 байт на строку:
 *   0000:  f9 be b4 d9 76 65 72 73  69 6f 6e 00 00 00 00 00   ....version.....
 */
void p2pool_hex_dump_lines(std::ostream& os, const uint8_t* buf, size_t len, size_t max_dump = 2048);

/** 64-символьный hex хеша (байт 31 → 0, как в блок-эксплорерах). */
std::string uint256_hex_be(const uint256_t& h);

} // namespace p2pool
