#include "p2pool/p2p_log.hpp"
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>

namespace p2pool {

namespace {
std::recursive_mutex g_p2p_cerr_mtx;
}

P2pCerrLockGuard::P2pCerrLockGuard() { g_p2p_cerr_mtx.lock(); }
P2pCerrLockGuard::~P2pCerrLockGuard() { g_p2p_cerr_mtx.unlock(); }

/** Без захвата mutex — вызывать только из функций, которые уже держат g_p2p_cerr_mtx или пишут в локальный ostringstream. */
static void hex_dump_lines_to(std::ostream& os, const uint8_t* buf, size_t len, size_t max_dump) {
    if (!buf || len == 0) {
        os << "  (empty)\n";
        return;
    }
    const size_t n = std::min(len, max_dump);
    os << std::hex << std::setfill('0');
    for (size_t off = 0; off < n; off += 16) {
        os << std::setw(4) << off << ":  ";
        const size_t row = std::min(size_t(16), n - off);
        for (size_t i = 0; i < 16; ++i) {
            if (i < row)
                os << std::setw(2) << static_cast<unsigned>(buf[off + i]);
            else
                os << "  ";
            if (i == 7) os << "  ";
            else if (i < 15) os << ' ';
        }
        os << "   ";
        for (size_t i = 0; i < row; ++i) {
            unsigned char c = buf[off + i];
            os << (std::isprint(c) ? static_cast<char>(c) : '.');
        }
        os << '\n';
    }
    os << std::dec;
    if (len > n) os << "  ... (" << (len - n) << " more bytes)\n";
}

static bool env_flag_on(const char* s) {
    if (!s || !s[0] || std::strcmp(s, "0") == 0) return false;
    if (std::strcmp(s, "false") == 0 || std::strcmp(s, "False") == 0 || std::strcmp(s, "FALSE") == 0) return false;
    return true;
}

bool p2pool_p2p_trace_enabled() {
    const char* a = std::getenv("P2POOL_P2P_LOG");
    const char* b = std::getenv("P2POOL_P2P_HEX");
    return env_flag_on(a) || env_flag_on(b);
}

bool p2pool_p2p_hex_legacy_enabled() {
    return env_flag_on(std::getenv("P2POOL_P2P_HEX"));
}

bool p2pool_p2p_msglog_enabled() {
    return env_flag_on(std::getenv("P2POOL_P2P_MSG"));
}

bool p2pool_p2p_share_wire_diag_enabled() {
    if (p2pool_p2p_msglog_enabled()) return true;
    return env_flag_on(std::getenv("P2POOL_P2P_SHARE_DETAIL"));
}

bool p2pool_p2p_peer_diag_enabled() {
    return env_flag_on(std::getenv("P2POOL_P2P_PEER_DIAG"));
}

bool p2pool_validate_python_share_log_enabled() {
    return env_flag_on(std::getenv("P2POOL_VALIDATE_PYTHON"));
}

void p2pool_log_p2p_frame(std::ostream& os, const char* direction, const char* cmd, const uint8_t* frame, size_t frame_len,
                          size_t max_dump) {
    std::lock_guard<std::recursive_mutex> lk(g_p2p_cerr_mtx);
    std::ostringstream acc;
    acc << "[P2P] " << (direction ? direction : "?") << " cmd=" << (cmd && cmd[0] ? cmd : "(none)") << " wire_bytes=" << frame_len
        << '\n';
    hex_dump_lines_to(acc, frame, frame_len, max_dump);
    os << acc.str();
}

void p2pool_hex_dump_lines(std::ostream& os, const uint8_t* buf, size_t len, size_t max_dump) {
    std::lock_guard<std::recursive_mutex> lk(g_p2p_cerr_mtx);
    std::ostringstream acc;
    hex_dump_lines_to(acc, buf, len, max_dump);
    os << acc.str();
}

std::string uint256_hex_be(const uint256_t& h) {
    std::string s;
    s.reserve(64);
    char b[4];
    for (int i = 31; i >= 0; --i) {
        std::snprintf(b, sizeof(b), "%02x", static_cast<unsigned>(h[static_cast<size_t>(i)]));
        s += b;
    }
    return s;
}

} // namespace p2pool
