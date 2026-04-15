#include "p2pool/stratum_user.hpp"
#include <cctype>

namespace p2pool {

static bool looksLikeWorkerSuffix(const std::string& w) {
    if (w.empty() || w.size() > 80) return false;
    for (unsigned char c : w) {
        if (std::isalnum(c) || c == '.' || c == '_' || c == '-') continue;
        return false;
    }
    return true;
}

static bool plausibleAddressPrefix(const std::string& base) {
    if (base.size() < 14) return false;
    if (base.rfind("bitcoincash:", 0) == 0) return true;
    if (base.rfind("bc1", 0) == 0) return true;
    if (base.rfind("ltc1", 0) == 0) return true;
    if (base.rfind("dgb1", 0) == 0) return true;
    if (base.size() >= 1) {
        const char c0 = base[0];
        if (c0 == '1' || c0 == '3' || c0 == 'L' || c0 == 'M' || c0 == 'X' || c0 == 'D') return true;
    }
    return false;
}

StratumUserSplit splitStratumUser(const std::string& user) {
    StratumUserSplit r;
    r.full = user;
    r.address_base = user;
    r.worker_label.clear();
    std::string normalized = user;
    const size_t plus = normalized.rfind('+');
    if (plus != std::string::npos && plus + 1 < normalized.size()) {
        bool numeric = true;
        for (size_t i = plus + 1; i < normalized.size(); ++i) {
            const char c = normalized[i];
            if ((c >= '0' && c <= '9') || c == '.') continue;
            numeric = false;
            break;
        }
        if (numeric) normalized = normalized.substr(0, plus);
    }
    r.address_base = normalized;
    const size_t dot = normalized.find('.');
    if (dot == std::string::npos || dot == 0) return r;
    std::string base = normalized.substr(0, dot);
    std::string w = normalized.substr(dot + 1);
    if (w.empty()) return r;
    if (!looksLikeWorkerSuffix(w)) return r;
    if (!plausibleAddressPrefix(base)) return r;
    r.address_base = std::move(base);
    r.worker_label = std::move(w);
    return r;
}

} // namespace p2pool
