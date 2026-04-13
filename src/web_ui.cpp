#include "p2pool/web_ui.hpp"
#include "p2pool/metrics_history.hpp"
#include "p2pool/stratum_user.hpp"
#include "p2pool/socket_win.h"
#include <cstring>
#include <sstream>
#include <iostream>
#include <fstream>
#include <iterator>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <algorithm>
#include <cmath>
#include <iomanip>
#include <mutex>
#include <unordered_map>
#include <deque>
#include <map>

namespace p2pool {

namespace {

constexpr size_t kMainPageRecentBlocks = 5;
constexpr size_t kMainPageRecentShares = 10;

static std::string httpWebRootPrefix();

static void appendHtmlEscaped(std::ostringstream& o, const std::string& s) {
    for (unsigned char c : s) {
        switch (c) {
        case '&':
            o << "&amp;";
            break;
        case '<':
            o << "&lt;";
            break;
        case '"':
            o << "&quot;";
            break;
        default:
            o << static_cast<char>(c);
        }
    }
}

static const char* kClassicTableCss() {
    return ":root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff}"
           "*{box-sizing:border-box}"
           "body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);padding:1.5rem}"
           "h1{font-size:1.1rem;margin:0 0 1rem}"
           "table{width:100%;max-width:960px;border-collapse:collapse;font-size:0.9rem}"
           "th,td{padding:0.5rem 0.75rem;border-bottom:1px solid var(--border);text-align:left}"
           "th{color:var(--muted);font-weight:600}"
           "td{font-variant-numeric:tabular-nums}"
           ".hash{font-family:monospace;word-break:break-all;font-size:0.82rem}"
           "a{color:var(--accent)}"
           ".muted{color:var(--muted);font-size:0.85rem;margin-bottom:1rem}";
}

static std::string buildClassicPayoutsHtml(const WebUiStats& s) {
    std::ostringstream o;
    o << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      << "<title>Payouts (classic)</title><style>" << kClassicTableCss() << "</style></head><body>"
      << "<h1>Payouts if a block were found NOW</h1>"
      << "<p class=\"muted\">ShareTracker / get_current_payouts_coins, PPLNS window 8640 (see /stats, /debug/payouts).</p>"
      << "<table><thead><tr><th>Address</th><th>Amount (coins)</th></tr></thead><tbody>";
    if (s.current_payouts.empty()) {
        o << "<tr><td colspan=\"2\" class=\"muted\">No payout data (no best share, zero coinbase, or parse window empty).</td></tr>";
    } else {
        std::vector<std::pair<std::string, double>> rows(s.current_payouts.begin(), s.current_payouts.end());
        std::sort(rows.begin(), rows.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });
        o.setf(std::ios::fixed);
        for (const auto& pr : rows) {
            o << "<tr><td class=\"hash\">";
            appendHtmlEscaped(o, pr.first);
            o << "</td><td>" << std::setprecision(8) << pr.second << "</td></tr>";
        }
    }
    o << "</tbody></table><p class=\"muted\"><a href=\"" << httpWebRootPrefix() << "/stats\">/stats</a> · <a href=\""
      << httpWebRootPrefix() << "/debug/payouts\">/debug/payouts</a></p></body></html>";
    return o.str();
}

static std::string formatHsShort(double hs) {
    if (!std::isfinite(hs) || hs <= 0.0) return "—";
    const char* u = "H/s";
    double v = hs;
    if (v >= 1e18) {
        v /= 1e18;
        u = "EH/s";
    } else if (v >= 1e15) {
        v /= 1e15;
        u = "PH/s";
    } else if (v >= 1e12) {
        v /= 1e12;
        u = "TH/s";
    } else if (v >= 1e9) {
        v /= 1e9;
        u = "GH/s";
    } else if (v >= 1e6) {
        v /= 1e6;
        u = "MH/s";
    } else if (v >= 1e3) {
        v /= 1e3;
        u = "kH/s";
    }
    std::ostringstream o;
    o.setf(std::ios::fixed);
    o << std::setprecision(3) << v << ' ' << u;
    return o.str();
}

static std::string buildClassicMinersHtml(const WebUiStats& s) {
    std::ostringstream o;
    o << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      << "<title>Global miners (classic)</title><style>" << kClassicTableCss() << "</style></head><body>"
      << "<h1>Global miners (sharechain)</h1>"
      << "<p class=\"muted\">15m / 1h / 24h from ShareTracker timestamps (same as /stats sharechain_miner_rows).</p>"
      << "<table><thead><tr><th>Address</th><th>15m</th><th>1h</th><th>24h</th><th>Shares 24h</th></tr></thead><tbody>";
    if (s.sharechain_miner_rows.empty()) {
        o << "<tr><td colspan=\"5\" class=\"muted\">No rows (short chain or no samples in 24h).</td></tr>";
    } else {
        for (const auto& r : s.sharechain_miner_rows) {
            o << "<tr><td class=\"hash\">";
            appendHtmlEscaped(o, r.address_short.empty() ? r.address : r.address_short);
            o << "</td><td>" << formatHsShort(r.hashrate_15m_hs) << "</td><td>" << formatHsShort(r.hashrate_1h_hs)
              << "</td><td>" << formatHsShort(r.hashrate_24h_hs) << "</td><td>" << r.shares_seen_24h << "</td></tr>";
        }
    }
    o << "</tbody></table><p class=\"muted\"><a href=\"" << httpWebRootPrefix() << "/stats\">/stats</a> · <a href=\""
      << httpWebRootPrefix() << "/debug/miners\">/debug/miners</a></p></body></html>";
    return o.str();
}

/** Lightweight per-IP limiter for /stats to reduce clicker abuse. */
static std::mutex g_stats_rl_mu;
static std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> g_stats_rl;

/** Публичный префикс веба за nginx (например /bch). Stratum остаётся на stratum_port. */
static std::string httpWebRootPrefix() {
    const char* e = std::getenv("P2POOL_HTTP_ROOT");
    if (!e || !*e) return {};
    std::string p(e);
    while (!p.empty() && (p.back() == '/' || p.back() == ' ' || p.back() == '\t')) p.pop_back();
    if (p.empty()) return {};
    if (p.front() != '/') p.insert(p.begin(), '/');
    return p;
}

/** Абсолютный путь на том же хосте: /bch/stats или /stats. */
static std::string webAbs(const std::string& pathStartingWithSlash) {
    const std::string r = httpWebRootPrefix();
    if (r.empty()) return pathStartingWithSlash;
    return r + pathStartingWithSlash;
}

static std::string remoteIpv4FromFd(int fd) {
    sockaddr_in sa{};
    socklen_t sl = sizeof(sa);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0) return "";
    char ip[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, &sa.sin_addr, ip, sizeof(ip))) return "";
    return ip;
}

static bool allowStatsRequestForIp(const std::string& ip) {
    if (ip.empty()) return true;
    using Clock = std::chrono::steady_clock;
    auto now = Clock::now();
    constexpr auto kWindow = std::chrono::seconds(10);
    constexpr size_t kMaxInWindow = 25; // far above normal UI refresh (<=1 req/20-30s)
    std::lock_guard<std::mutex> lk(g_stats_rl_mu);
    auto& q = g_stats_rl[ip];
    while (!q.empty() && now - q.front() > kWindow) q.pop_front();
    if (q.size() >= kMaxInWindow) return false;
    q.push_back(now);
    return true;
}

/** Префикс URL блока в обозревателе (совпадает с p2pool-ссылками на блоки). */
static std::string explorerBlockPrefix(const std::string& net) {
    if (net == "bitcoin") return "https://mempool.space/block/";
    if (net == "bitcoincash") return "https://blockchair.com/bitcoin-cash/block/";
    if (net == "digibyte") return "https://digiexplorer.info/block/";
    /* Blockchair: официальный explorer.dash.org часто даёт 404 на /address/ без /insight/; единый надёжный шаблон */
    if (net == "dash") return "https://blockchair.com/dash/block/";
    if (net == "dash_testnet") return "https://blockchair.com/dash-testnet/block/";
    return "https://blockchair.com/litecoin/block/";
}

static std::string walletSupportHint(const std::string& net) {
    if (net == "bitcoin") {
        return "Supported payout addresses: P2PKH (1...), P2SH (3...), Bech32 (bc1q...).";
    }
    if (net == "bitcoincash") {
        return "Supported payout addresses: CashAddr P2PKH (bitcoincash:q...), CashAddr P2SH (bitcoincash:p...), legacy P2PKH (1...) and legacy P2SH (3...).";
    }
    if (net == "litecoin") {
        return "Supported payout addresses: P2PKH (L...), P2SH (M...), Bech32 (ltc1q...).";
    }
    if (net == "digibyte") {
        return "Supported payout addresses: legacy P2PKH (D...), legacy P2SH (S...), Bech32 (dgb1q...).";
    }
    if (net == "dash" || net == "dash_testnet") {
        return "Supported payout addresses: legacy P2PKH (X...) and legacy P2SH (7...).";
    }
    return "Supported payout addresses: network defaults (P2PKH/P2SH/Bech32 where available).";
}

/** Минимальное экранирование для JSON-строк (when, hash только hex — безопасно). */
/** Человекочитаемый хешрейт (H/s, kH, MH, GH, TH). */
static const char* coinSymbolForNet(const std::string& net) {
    if (net == "bitcoin") return "BTC";
    if (net == "bitcoincash") return "BCH";
    if (net == "litecoin") return "LTC";
    if (net == "digibyte") return "DGB";
    if (net == "dash" || net == "dash_testnet") return "DASH";
    return "";
}

/** Выплата: основная единица монеты + саты в скобках. */
static std::string formatPayoutFromSats(double sats, const std::string& net) {
    if (sats <= 0.0 || !std::isfinite(sats)) return "—";
    const char* sym = coinSymbolForNet(net);
    const double coins = sats / 1e8;
    char buf[96];
    if (sym && sym[0])
        std::snprintf(buf, sizeof(buf), "%.4f %s", coins, sym);
    else
        std::snprintf(buf, sizeof(buf), "%.4f", coins);
    return buf;
}

static std::string formatHashrateHs(double hs) {
    if (hs <= 0.0 || !std::isfinite(hs)) return "—";
    const char* suf = "";
    double v = hs;
    if (v >= 1e15) {
        v /= 1e15;
        suf = " PH/s";
    } else if (v >= 1e12) {
        v /= 1e12;
        suf = " TH/s";
    } else if (v >= 1e9) {
        v /= 1e9;
        suf = " GH/s";
    } else if (v >= 1e6) {
        v /= 1e6;
        suf = " MH/s";
    } else if (v >= 1e3) {
        v /= 1e3;
        suf = " kH/s";
    } else {
        suf = " H/s";
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.4g%s", v, suf);
    return std::string(buf);
}

void appendJsonString(std::ostringstream& o, const std::string& s) {
    o << '"';
    for (unsigned char c : s) {
        if (c == '"' || c == '\\')
            o << '\\' << static_cast<char>(c);
        else if (c < 0x20)
            o << ' ';
        else
            o << static_cast<char>(c);
    }
    o << '"';
}

static std::string jsonCurrentPayoutsObject(const WebUiStats& s) {
    std::ostringstream o;
    o << '{';
    bool first = true;
    for (const auto& pr : s.current_payouts) {
        if (!first) o << ',';
        first = false;
        appendJsonString(o, pr.first);
        o << ':';
        std::ostringstream vbuf;
        vbuf.setf(std::ios::fixed);
        vbuf << std::setprecision(8) << pr.second;
        o << vbuf.str();
    }
    o << '}';
    return o.str();
}

static std::string jsonPayoutAddrString(const WebUiStats& s) {
    std::ostringstream o;
    appendJsonString(o, s.pool_payout_address);
    return o.str();
}

static std::string jsonPayoutAddrsArray(const WebUiStats& s) {
    std::ostringstream o;
    o << '[';
    if (!s.pool_payout_address.empty()) appendJsonString(o, s.pool_payout_address);
    o << ']';
    return o.str();
}

/** Локальный IPv4 принимающей стороны (если в HTTP нет Host) — чтобы меню вело на :9334/:9327/… этого же сервера. */
std::string localListenerHostOrEmpty(int fd) {
#ifndef _WIN32
    sockaddr_in addr{};
    socklen_t len = sizeof(addr);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0 || addr.sin_family != AF_INET)
        return {};
    char ipbuf[INET_ADDRSTRLEN] = {};
    const char* p = inet_ntop(AF_INET, &addr.sin_addr, ipbuf, sizeof(ipbuf));
    return p ? std::string(p) : std::string{};
#else
    (void)fd;
    return {};
#endif
}

/** За nginx: лимит /stats по реальному клиенту, не по 127.0.0.1. */
static std::string clientIpForRateLimit(const std::string& request, int fd) {
    auto grab = [](const std::string& req, const char* needle) -> std::string {
        size_t p = req.find(needle);
        if (p == std::string::npos) return {};
        p += std::strlen(needle);
        size_t e = req.find("\r\n", p);
        if (e == std::string::npos) e = req.size();
        std::string v = req.substr(p, e - p);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
        const size_t comma = v.find(',');
        if (comma != std::string::npos) v = v.substr(0, comma);
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
        return v;
    };
    std::string xff = grab(request, "\r\nX-Forwarded-For: ");
    if (!xff.empty()) return xff;
    std::string xr = grab(request, "\r\nX-Real-IP: ");
    if (!xr.empty()) return xr;
    return remoteIpv4FromFd(fd);
}

/** Лендинг nginx :80 — с пула по IP или по домену. */
std::string landingPageUrl(const std::string& host) {
    if (host == "p2pool.ru" || host == "www.p2pool.ru")
        return "https://p2pool.ru/";
    if (host == "109.173.40.62")
        return "https://p2pool.ru/";
    if (host == "192.168.99.30")
        return "http://192.168.99.30/";
    if (host.rfind("192.168.", 0) == 0 || host.rfind("10.", 0) == 0)
        return "http://" + host + "/";
    if (host.rfind("172.", 0) == 0) {
        const size_t d = host.find('.', 4);
        if (d != std::string::npos) {
            int second = std::atoi(host.substr(4, d - 4).c_str());
            if (second >= 16 && second <= 31)
                return "http://" + host + "/";
        }
    }
    return "http://" + host + "/";
}

/** Меню пулов: при P2POOL_HTTP_ROOT — абсолютные URL на лендинг nginx (…/btc/), иначе порты; Skein — :5029. */
void appendPoolNavRow(std::ostringstream& o, const std::string& host, const std::string& net,
                      uint16_t pool_stratum_port) {
    const std::string home = landingPageUrl(host);
    const bool pathNav = !httpWebRootPrefix().empty();
    o << "<div class=\"nav-row\">"
      << "<a href=\"" << home << "\" class=\"badge\"><span>◆</span> ViaB · Runs on C++</a>";
    if (pathNav) {
        o << "<a href=\"" << home << "btc/\" class=\"nav-btn" << (net == "bitcoin" ? " active" : "") << "\">BTC</a>"
          << "<a href=\"" << home << "ltc/\" class=\"nav-btn" << (net == "litecoin" ? " active" : "") << "\">LTC</a>"
          << "<a href=\"" << home << "dash/\" class=\"nav-btn" << (net == "dash" ? " active" : "") << "\">DASH</a>"
          << "<a href=\"" << home << "bch/\" class=\"nav-btn" << (net == "bitcoincash" ? " active" : "") << "\">BCH</a>"
          << "<a href=\"" << home << "dgb/\" class=\"nav-btn"
          << (net == "digibyte" && pool_stratum_port == 5027 ? " active" : "") << "\">DGB (sha256)</a>"
          << "<a href=\"" << home << "dgb-scrypt/\" class=\"nav-btn"
          << (net == "digibyte" && pool_stratum_port == 5025 ? " active" : "") << "\">DGB (scrypt)</a>"
          << "<a href=\"http://" << host << ":5029/\" class=\"nav-btn"
          << (net == "digibyte" && pool_stratum_port == 5029 ? " active" : "") << "\">DGB (skein)</a>";
    } else {
        o << "<a href=\"http://" << host << ":9334/\" class=\"nav-btn" << (net == "bitcoin" ? " active" : "") << "\">BTC</a>"
          << "<a href=\"http://" << host << ":9327/\" class=\"nav-btn" << (net == "litecoin" ? " active" : "") << "\">LTC</a>"
          << "<a href=\"http://" << host << ":7903/\" class=\"nav-btn" << (net == "dash" ? " active" : "") << "\">DASH</a>"
          << "<a href=\"http://" << host << ":9338/\" class=\"nav-btn" << (net == "bitcoincash" ? " active" : "") << "\">BCH</a>"
          << "<a href=\"http://" << host << ":5027/\" class=\"nav-btn"
          << (net == "digibyte" && pool_stratum_port == 5027 ? " active" : "") << "\">DGB (sha256)</a>"
          << "<a href=\"http://" << host << ":5025/\" class=\"nav-btn"
          << (net == "digibyte" && pool_stratum_port == 5025 ? " active" : "") << "\">DGB (scrypt)</a>"
          << "<a href=\"http://" << host << ":5029/\" class=\"nav-btn"
          << (net == "digibyte" && pool_stratum_port == 5029 ? " active" : "") << "\">DGB (skein)</a>";
    }
    o << "<a href=\"https://t.me/p2poolru\" target=\"_blank\" rel=\"noopener\" class=\"nav-btn\" title=\"Telegram @p2poolru\">TG</a>"
      << "</div>";
}

} // namespace

WebUi::WebUi(uint16_t port) : port_(port) {}

WebUi::~WebUi() { stop(); }

void WebUi::setStats(std::function<WebUiStats()> getter) {
    get_stats_ = std::move(getter);
}

void WebUi::setMetricsHistory(MetricsHistory* metrics) {
    metrics_history_ = metrics;
}

void WebUi::setShareJson(std::function<std::string(const std::string&)> getter) {
    get_share_json_ = std::move(getter);
}

void WebUi::setWebExplorerJson(std::function<std::string(const std::string&)> getter) {
    get_web_explorer_json_ = std::move(getter);
}

void WebUi::setPeerAddressesJson(std::function<std::string()> getter) {
    get_peer_addresses_ = std::move(getter);
}

void WebUi::setDebugSharechainJson(std::function<std::string()> getter) {
    get_debug_sharechain_ = std::move(getter);
}

void WebUi::setDebugConfigJson(std::function<std::string()> getter) {
    get_debug_config_ = std::move(getter);
}

void WebUi::setDebugPayoutsJson(std::function<std::string(int pplns_window_shares)> getter) {
    get_debug_payouts_ = std::move(getter);
}

int64_t WebUi::parseGraphWindowSec(const std::string& query) {
    const char* wkey = "window=";
    size_t wp = query.find(wkey);
    if (wp != std::string::npos) {
        int64_t v = static_cast<int64_t>(std::atoll(query.c_str() + wp + std::strlen(wkey)));
        if (v > 0) return v;
    }
    if (query.find("Hour") != std::string::npos) return 3600;
    if (query.find("Week") != std::string::npos) return 604800;
    if (query.find("Day") != std::string::npos) return 86400;
    if (query.empty()) return 86400;
    return 86400;
}

void WebUi::stop() {
    running_ = false;
    int fd = listener_fd_.exchange(-1);
    if (fd >= 0) p2pool_close_socket(fd);
}

void WebUi::handleOneConnection(int fd) {
    handleClient(fd);
}

void WebUi::run() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::cerr << "Web UI: socket failed" << std::endl;
        return;
    }
    int opt = 1;
    P2POOL_SETSOCKOPT(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port_);
    if (bind(fd, (sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "Web UI: bind failed on port " << port_ << std::endl;
        p2pool_close_socket(fd);
        return;
    }
    listen(fd, 5);
    listener_fd_ = fd;
    std::cout << "Web UI on http://0.0.0.0:" << port_ << std::endl;

    while (running_) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        timeval tv{1, 0};
        if (select(fd + 1, &rfds, nullptr, nullptr, &tv) > 0 && FD_ISSET(fd, &rfds)) {
            int client = accept(fd, nullptr, nullptr);
            if (client >= 0) {
                handleClient(client);
                p2pool_close_socket(client);
            }
        }
    }
    p2pool_close_socket(fd);
    listener_fd_ = -1;
}

void WebUi::handleClient(int fd) {
    timeval tv{15, 0};
    P2POOL_SETSOCKOPT(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    timeval tvw{15, 0};
    P2POOL_SETSOCKOPT(fd, SOL_SOCKET, SO_SNDTIMEO, &tvw, sizeof(tvw));
    char buf[2048];
    p2pool_ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) return;
    buf[n] = '\0';
    std::string request(buf);
    // For menu links we need full HTTP headers (Host may arrive in next packet).
    // Do short non-blocking-ish reads to avoid long stalls on slow/incomplete clients.
    while (request.find("\r\n\r\n") == std::string::npos && request.size() < 8192) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        timeval tv_more{0, 20000};  // 20ms
        int r = select(fd + 1, &rfds, nullptr, nullptr, &tv_more);
        if (r <= 0 || !FD_ISSET(fd, &rfds)) break;
        p2pool_ssize_t m = recv(fd, buf, sizeof(buf) - 1, 0);
        if (m <= 0) break;
        buf[m] = '\0';
        request.append(buf, static_cast<size_t>(m));
    }
    // Host для ссылок меню: из заголовка Host, иначе локальный IP сокета (LAN без Host → не вести на p2pool.ru)
    std::string host = "p2pool.ru";
    uint16_t host_port = 0;
    bool host_from_header = false;
    size_t host_pos = request.find("\r\nHost: ");
    if (host_pos != std::string::npos) {
        host_pos += 8;  // skip "\r\nHost: "
        size_t line_end = request.find("\r\n", host_pos);
        if (line_end == std::string::npos) line_end = request.find('\n', host_pos);
        if (line_end == std::string::npos) line_end = request.size();
        std::string host_val = request.substr(host_pos, line_end - host_pos);
        size_t colon = host_val.find(':');
        std::string h = (colon != std::string::npos) ? host_val.substr(0, colon) : host_val;
        if (colon != std::string::npos && colon + 1 < host_val.size()) {
            int p = std::atoi(host_val.substr(colon + 1).c_str());
            if (p > 0 && p <= 65535) host_port = static_cast<uint16_t>(p);
        }
        while (!h.empty() && (h.back() == ' ' || h.back() == '\t')) h.pop_back();
        if (!h.empty() && h != "0.0.0.0") {
            host = h;
            host_from_header = true;
        }
    }
    if (!host_from_header) {
        std::string lip = localListenerHostOrEmpty(fd);
        if (!lip.empty()) host = lip;
    }
    // Parse path: /dgb-sha256, /dgb-scrypt for separate DGB stat pages
    size_t first_line_end = request.find('\n');
    std::string request_line = (first_line_end != std::string::npos) ? request.substr(0, first_line_end) : request;
    size_t path_start = request_line.find(' ');
    std::string path_raw = (path_start != std::string::npos && path_start + 1 < request_line.size())
        ? request_line.substr(path_start + 1) : "";
    size_t path_end = path_raw.find(' ');
    if (path_end != std::string::npos) path_raw = path_raw.substr(0, path_end);
    std::string pathname = path_raw;
    std::string query_string;
    size_t q = pathname.find('?');
    if (q != std::string::npos) {
        query_string = pathname.substr(q + 1);
        pathname = pathname.substr(0, q);
    }
    std::string logical_path = pathname;
    {
        const std::string pref = httpWebRootPrefix();
        if (!pref.empty() && logical_path.size() >= pref.size() &&
            logical_path.compare(0, pref.size(), pref) == 0) {
            logical_path = logical_path.substr(pref.size());
            if (logical_path.empty()) logical_path = "/";
        }
    }
    const bool want_web_explorer =
        logical_path == "/web/best_share_hash" || logical_path == "/web/heads" ||
        logical_path == "/web/verified_heads" || logical_path == "/web/tails" ||
        logical_path == "/web/verified_tails" || logical_path == "/web/my_share_hashes50" ||
        logical_path == "/web/my_share_hashes";
    const bool want_stats_json_compat = logical_path == "/current_payouts" || logical_path == "/payout_addr" ||
                                        logical_path == "/payout_addrs";
    const bool want_peer_addresses = (logical_path == "/peer_addresses");
    const bool want_debug_miners = (logical_path == "/debug/miners");
    const bool want_debug_sharechain = (logical_path == "/debug/sharechain");
    const bool want_debug_config = (logical_path == "/debug/config");
    const bool want_debug_payouts = (logical_path == "/debug/payouts");
    const std::string remote_ip = clientIpForRateLimit(request, fd);
    bool want_recent = (pathname.find("/recent") != std::string::npos);
    bool want_json = (pathname.find("/stats") != std::string::npos && pathname.find("/recent") == std::string::npos);
    bool want_share_json = (logical_path == "/share_json");
    bool want_qr = (logical_path == "/telegram-qr.png");
    /* Use logical_path so /bch/static/classic/ works when P2POOL_HTTP_ROOT=/bch (prefix stripped above). */
    const bool want_classic_index =
        logical_path == "/classic" || logical_path == "/classic/" ||
        logical_path == "/classic/index.html" ||
        logical_path == "/static/classic" || logical_path == "/static/classic/" ||
        logical_path == "/static/classic/index.html";
    const bool want_classic_graphs =
        logical_path == "/classic/graphs.html" || logical_path == "/static/classic/graphs.html";
    const bool want_classic_share =
        logical_path == "/classic/share.html" || logical_path == "/static/classic/share.html";
    const bool want_classic_payouts =
        logical_path == "/classic/payouts" || logical_path == "/static/classic/payouts";
    const bool want_classic_miners =
        logical_path == "/classic/miners" || logical_path == "/static/classic/miners";
    const bool want_classic_metrics =
        logical_path == "/classic/metrics.json" || logical_path == "/static/classic/metrics.json";
    std::string body;
    std::string content_type;
    const bool is_ping_probe = (query_string.find("ping=") != std::string::npos);
    if (want_json && is_ping_probe && !allowStatsRequestForIp(remote_ip)) {
        body = "{\"error\":\"rate_limited\",\"hint\":\"too many /stats requests\"}";
        content_type = "application/json";
    } else if (want_debug_miners) {
        WebUiStats s;
        try {
            s = get_stats_ ? get_stats_() : WebUiStats();
        } catch (...) {
            s = WebUiStats();
        }
        std::ostringstream o;
        o << "{\"rows\":[";
        for (size_t i = 0; i < s.sharechain_miner_rows.size(); ++i) {
            if (i) o << ',';
            const auto& r = s.sharechain_miner_rows[i];
            o << "{\"address\":";
            appendJsonString(o, r.address);
            o << ",\"address_short\":";
            appendJsonString(o, r.address_short);
            o << ",\"hashrate_15m_hs\":" << r.hashrate_15m_hs << ",\"hashrate_1h_hs\":" << r.hashrate_1h_hs
              << ",\"hashrate_24h_hs\":" << r.hashrate_24h_hs << ",\"shares_seen_24h\":" << r.shares_seen_24h << '}';
        }
        o << "],\"hint\":\"Set P2POOL_MINER_STATS=1 on pool process for [MINER_STATS] scan log.\"}";
        body = o.str();
        content_type = "application/json";
    } else if (want_debug_sharechain) {
        if (get_debug_sharechain_) {
            try {
                body = get_debug_sharechain_();
            } catch (...) {
                body = "{\"error\":\"exception\"}";
            }
        } else
            body = "{\"error\":\"debug_sharechain_unavailable\"}";
        content_type = "application/json";
    } else if (want_debug_config) {
        if (get_debug_config_) {
            try {
                body = get_debug_config_();
            } catch (...) {
                body = "{\"error\":\"exception\"}";
            }
        } else
            body = "{\"error\":\"debug_config_unavailable\"}";
        content_type = "application/json";
    } else if (want_debug_payouts) {
        int win = 8640;
        const char* key = "pplns_window=";
        size_t p = query_string.find(key);
        if (p != std::string::npos) {
            p += std::strlen(key);
            int v = std::atoi(query_string.c_str() + p);
            if (v > 0 && v < 100000000) win = v;
        }
        if (get_debug_payouts_) {
            try {
                body = get_debug_payouts_(win);
            } catch (...) {
                body = "{\"error\":\"exception\"}";
            }
        } else
            body = "{\"error\":\"debug_payouts_unavailable\"}";
        content_type = "application/json";
    } else if (want_share_json) {
        std::string hash_hex;
        const char* key = "hash=";
        size_t hp = query_string.find(key);
        if (hp != std::string::npos) {
            hp += std::strlen(key);
            size_t he = query_string.find('&', hp);
            if (he == std::string::npos) he = query_string.size();
            hash_hex = query_string.substr(hp, he - hp);
        }
        if (get_share_json_) body = get_share_json_(hash_hex);
        else body = "{\"found\":false,\"error\":\"share_lookup_unavailable\"}";
        content_type = "application/json";
    } else if (want_qr) {
        std::ifstream f("config/telegram-qr.png", std::ios::binary);
        if (f) {
            body.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            content_type = "image/png";
        } else {
            body = "Not Found";
            content_type = "text/plain";
        }
    } else if (want_classic_index) {
        static const char* paths[] = {"web/classic/index.html", "../web/classic/index.html", "classic/index.html"};
        bool ok = false;
        for (const char* p : paths) {
            std::ifstream f(p, std::ios::binary);
            if (f) {
                body.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
                ok = true;
                break;
            }
        }
        if (!ok) {
            body = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Classic</title></head><body>"
                   "<p>classic index missing (web/classic/index.html).</p></body></html>";
        }
        content_type = "text/html; charset=utf-8";
    } else if (want_classic_graphs) {
        static const char* paths[] = {"web/classic/graphs.html", "../web/classic/graphs.html", "classic/graphs.html"};
        bool ok = false;
        for (const char* p : paths) {
            std::ifstream f(p, std::ios::binary);
            if (f) {
                body.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
                ok = true;
                break;
            }
        }
        if (!ok) {
            body = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Graphs</title></head><body>"
                   "<p>classic graphs file missing (web/classic/graphs.html).</p></body></html>";
        }
        content_type = "text/html; charset=utf-8";
    } else if (want_classic_share) {
        static const char* paths[] = {"web/classic/share.html", "../web/classic/share.html", "classic/share.html"};
        bool ok = false;
        for (const char* p : paths) {
            std::ifstream f(p, std::ios::binary);
            if (f) {
                body.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
                ok = true;
                break;
            }
        }
        if (!ok) {
            body = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Share</title></head><body>"
                   "<p>classic share file missing (web/classic/share.html).</p></body></html>";
        }
        content_type = "text/html; charset=utf-8";
    } else if (want_classic_payouts) {
        WebUiStats st;
        try {
            st = get_stats_ ? get_stats_() : WebUiStats();
        } catch (...) {
            st = WebUiStats();
        }
        body = buildClassicPayoutsHtml(st);
        content_type = "text/html; charset=utf-8";
    } else if (want_classic_miners) {
        WebUiStats st;
        try {
            st = get_stats_ ? get_stats_() : WebUiStats();
        } catch (...) {
            st = WebUiStats();
        }
        std::cerr << "[WEB] /classic/miners: sharechain_miner_rows=" << st.sharechain_miner_rows.size() << std::endl;
        body = buildClassicMinersHtml(st);
        content_type = "text/html; charset=utf-8";
    } else if (want_classic_metrics) {
        int64_t win = parseGraphWindowSec(query_string);
        if (metrics_history_) body = metrics_history_->toJson(win);
        else body = "{\"interval_hint_sec\":15,\"window_sec\":86400,\"samples\":[]}";
        content_type = "application/json";
    } else if (want_stats_json_compat) {
        content_type = "application/json";
        if (!allowStatsRequestForIp(remote_ip)) {
            body = "{\"error\":\"rate_limited\",\"hint\":\"too many requests\"}";
        } else {
            WebUiStats s;
            try {
                s = get_stats_ ? get_stats_() : WebUiStats();
            } catch (...) {
                s = WebUiStats();
            }
            if (logical_path == "/current_payouts")
                body = jsonCurrentPayoutsObject(s);
            else if (logical_path == "/payout_addr")
                body = jsonPayoutAddrString(s);
            else
                body = jsonPayoutAddrsArray(s);
        }
    } else if (want_peer_addresses) {
        content_type = "application/json";
        if (!allowStatsRequestForIp(remote_ip)) {
            body = "{\"error\":\"rate_limited\",\"hint\":\"too many requests\"}";
        } else {
            const std::string raw = get_peer_addresses_ ? get_peer_addresses_() : std::string();
            std::ostringstream ob;
            appendJsonString(ob, raw);
            body = ob.str();
        }
    } else if (want_web_explorer) {
        content_type = "application/json";
        if (!get_web_explorer_json_) {
            body = "{\"error\":\"not_found\"}";
        } else if (!allowStatsRequestForIp(remote_ip)) {
            body = "{\"error\":\"rate_limited\",\"hint\":\"too many /web requests\"}";
        } else {
            body = get_web_explorer_json_(logical_path);
            if (body.empty()) body = "{\"error\":\"not_found\"}";
        }
    } else {
        WebUiStats s;
        try {
            s = get_stats_ ? get_stats_() : WebUiStats();
        } catch (...) {
            s = WebUiStats();
        }
        // DGB has two entrypoints (:5027 sha256 and :5025 scrypt via nginx stream).
        // Use requested Host port to render correct active tab and POOL port.
        if (s.network_name == "digibyte" && (host_port == 5025 || host_port == 5027)) {
            s.stratum_port = host_port;
        }
        if (want_recent) {
            body = buildRecentHtml(s, host);
            content_type = "text/html; charset=utf-8";
        } else if (want_json) {
            body = buildJson(s);
            content_type = "application/json";
        } else {
            body = buildHtml(s, host);
            content_type = "text/html; charset=utf-8";
        }
    }
    int status = (want_qr && body == "Not Found") ? 404
        : ((want_json || want_share_json || want_web_explorer || want_stats_json_compat || want_peer_addresses ||
            want_debug_miners || want_debug_payouts) &&
                   body.find("\"rate_limited\"") != std::string::npos
               ? 429
               : (want_web_explorer && body == "{\"error\":\"not_found\"}") ? 404
                                                                            : 200);
    std::ostringstream out;
    out << "HTTP/1.0 " << status << (status == 404 ? " Not Found" : " OK") << "\r\n"
        << "Content-Type: " << content_type << "\r\n";
    if (want_classic_index || want_classic_graphs || want_classic_share || want_classic_payouts || want_classic_miners ||
        want_web_explorer || want_stats_json_compat || want_peer_addresses || want_debug_miners || want_debug_payouts)
        out << "Cache-Control: no-store\r\n";
    out << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    std::string response = out.str();
    send(fd, response.c_str(), response.size(), 0);
}

static std::string formatUptime(double sec) {
    int s = static_cast<int>(sec);
    if (s < 60) return std::to_string(s) + " s";
    int m = s / 60; s %= 60;
    if (m < 60) return std::to_string(m) + "m " + std::to_string(s) + "s";
    int h = m / 60; m %= 60;
    if (h < 24) return std::to_string(h) + "h " + std::to_string(m) + "m " + std::to_string(s) + "s";
    int d = h / 24; h %= 24;
    return std::to_string(d) + "d " + std::to_string(h) + "h " + std::to_string(m) + "m " + std::to_string(s) + "s";
}

std::string WebUi::buildHtml(const WebUiStats& s, const std::string& host) {
    std::string net = s.network_name.empty() ? "p2pool" : s.network_name;
    std::string algo = s.pow_algo.empty() ? "sha256" : s.pow_algo;
    std::string title = "p2pool-cc · " + net;
    // Stratum = порт этого процесса (из stats); fallback по сети
    uint16_t stratum = s.stratum_port > 0 ? s.stratum_port
        : (net == "bitcoin"   ? 9334
           : net == "litecoin"    ? 9327
           : net == "bitcoincash" ? 9338
           : net == "dash"        ? 7903
           : net == "digibyte"    ? 5027
                                  : 9327);
    double sum_workers_hashrate_hs = 0.0;
    for (const auto& row : s.miner_rows) {
        if (row.hashrate_hs > 0.0 && std::isfinite(row.hashrate_hs)) sum_workers_hashrate_hs += row.hashrate_hs;
    }
    std::ostringstream o;
    o << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      << "<title>" << title << "</title>"
      << "<style>"
      << ":root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--green:#3fb950;--yellow:#d29922}"
      << "*{box-sizing:border-box}"
      << "body{margin:0;font-family:'JetBrains Mono','Fira Code',monospace;background:var(--bg);color:var(--text);min-height:100vh;display:flex;flex-direction:column;align-items:center;padding:2rem}"
      << ".container{max-width:880px;width:100%}"
      << ".nav-row{display:flex;align-items:stretch;gap:0.5rem;margin-bottom:1rem;flex-wrap:wrap}"
      << ".badge{display:inline-flex;align-items:center;gap:0.5rem;background:var(--card);border:1px solid var(--border);border-radius:6px;padding:0.4rem 0.75rem;font-size:0.8rem;color:var(--muted)}"
      << ".nav-btn{display:inline-flex;align-items:center;padding:0.4rem 0.75rem;background:var(--card);border:1px solid var(--border);border-radius:6px;font-size:0.8rem;color:var(--muted);text-decoration:none;transition:border-color 0.2s,color 0.2s}"
      << ".nav-btn:hover{border-color:var(--accent);color:var(--accent);text-decoration:none}"
      << ".nav-btn.active{color:var(--green);border-color:var(--green)}"
      << ".badge span{color:var(--green)}"
      << "h1{font-size:1.5rem;font-weight:600;margin:0 0 0.25rem;letter-spacing:-0.02em}"
      << ".sub{color:var(--muted);font-size:0.9rem;margin-bottom:1.5rem}"
      << ".mining-block{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:1rem 1.25rem;margin-bottom:1rem}"
      << ".mining-block h2{font-size:1rem;margin:0 0 0.75rem;color:var(--yellow)}"
      << ".mining-block p{margin:0.5rem 0;font-size:0.85rem;color:var(--muted)}"
      << ".mining-block code{background:var(--bg);padding:0.15rem 0.4rem;border-radius:4px;color:var(--accent);word-break:break-all}"
      << ".status-block{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:1rem 1.25rem;margin-bottom:1rem}"
      << ".status-block h2{font-size:1rem;margin:0 0 0.75rem;color:var(--yellow)}"
      << ".card{background:var(--card);border:1px solid var(--border);border-radius:8px;overflow:hidden;margin-bottom:1rem;width:100%;table-layout:fixed}"
      << ".card td{padding:0.6rem 1rem;border-bottom:1px solid var(--border);font-size:0.9rem}"
      << ".card tr:last-child td{border-bottom:none}"
      << ".card td:first-child{color:var(--muted);width:55%}"
      << ".card td:last-child{font-variant-numeric:tabular-nums}"
      << ".live{display:inline-block;width:6px;height:6px;background:var(--green);border-radius:50%;animation:pulse 2s infinite;margin-right:0.4rem}"
      << "@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.5}}"
      << "a{color:var(--accent);text-decoration:none;font-size:0.85rem}"
      << "a:hover{text-decoration:underline}"
      << ".footer{color:var(--muted);font-size:0.8rem;margin-top:1.5rem}"
      << ".miners-block{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:1rem 1.25rem;margin-bottom:1rem}"
      << ".miners-block h2{font-size:1rem;margin:0 0 0.75rem;color:var(--yellow)}"
      << ".miners-table{width:100%;border-collapse:collapse;font-size:0.85rem}"
      << ".miners-table th,.miners-table td{padding:0.5rem 0.75rem;text-align:left;border-bottom:1px solid var(--border)}"
      << ".miners-table th{color:var(--muted);font-weight:normal}"
      << ".miners-table .addr{font-family:monospace;word-break:break-all}"
      << ".miners-empty{color:var(--muted);font-style:italic;padding:0.75rem 0}"
      << "a.badge{text-decoration:none;color:var(--muted)}"
      << "a.badge:hover{border-color:var(--accent);color:var(--accent)}"
      << ".recent-blocks-block{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:1rem 1.25rem;margin-bottom:1rem}"
      << ".recent-blocks-block h2{font-size:1rem;margin:0 0 0.75rem;color:var(--yellow)}"
      << ".recent-blocks-block table{width:100%;border-collapse:collapse;font-size:0.9rem}"
      << ".recent-blocks-block th,.recent-blocks-block td{padding:0.5rem 1rem;text-align:left;border-bottom:1px solid var(--border)}"
      << ".recent-blocks-block th{color:var(--muted);font-weight:normal}"
      << ".recent-blocks-block .hash{font-family:monospace;word-break:break-all;font-size:0.85rem}"
      << ".recent-blocks-block .empty{color:var(--muted);font-style:italic}"
      << ".sync-ok{padding:0.65rem 1rem;border-radius:8px;margin-bottom:1rem;border:1px solid var(--green);color:var(--green);background:rgba(63,185,80,0.12);font-size:0.9rem}"
      << ".sync-warn{padding:0.65rem 1rem;border-radius:8px;margin-bottom:1rem;border:1px solid var(--yellow);color:var(--yellow);background:rgba(210,153,34,0.12);font-size:0.9rem}"
      << "</style></head><body>"
      << "<div class=\"container\">";
    appendPoolNavRow(o, host, net, s.stratum_port);
    if (s.daemon_synced)
      o << "<div class=\"sync-ok\"><strong>Нода (full node):</strong> синхронизирована — пул активен; P2P к сети p2pool (BCH: объявляем protocol 3502 для совместимости с jtoomim после MINIMUM_PROTOCOL_VERSION 3500; входящие к cc — min 1400; остальные сети — см. /stats).</div>";
    else
      o << "<div class=\"sync-warn\"><strong>Нода:</strong> " << s.daemon_sync_hint << " — пул запущен, майнинг/шаблоны после синхронизации.</div>";
    o << "<h1>p2pool-cc</h1>"
      << "<p class=\"sub\">" << net << " (" << algo << ") · Decentralized mining pool</p>"
      << "<div class=\"mining-block\">"
      << "<h2>ASIC / Miner configuration</h2>"
      << "<p><strong>POOL:</strong> <code>stratum+tcp://" << host << ":" << stratum << "</code></p>"
      << "<p><strong>USER:</strong> <code>Your_" << (net == "bitcoin" ? "BTC" : net == "bitcoincash" ? "BCH" : net == "digibyte" ? "DGB" : net == "dash" ? "DASH" : "LTC") << "_PayoutAddress</code></p>"
      << "<p><strong>PASSWORD:</strong> <code>x</code> or <code>111</code></p>";
    if (!httpWebRootPrefix().empty()) {
        const char* scheme = (host == "p2pool.ru" || host == "www.p2pool.ru") ? "https" : "http";
        o << "<p style=\"font-size:0.8rem;margin-top:0.35rem;color:var(--muted)\"><strong>Веб-интерфейс:</strong> <code>" << scheme << "://" << host << httpWebRootPrefix()
          << "/</code> (Stratum остаётся на порту выше; веб через nginx).</p>";
    }
    o << "<p style=\"font-size:0.8rem;margin-top:0.5rem;color:var(--muted)\">USER: только адрес выплат или <code>Адрес.worker</code> / <code>Адрес.1</code> (имя воркера после первой точки; внутри адреса точек нет). Стартовая сложность: <code>stratum_difficulty</code> в config. "
      << (s.vardiff_enabled
              ? "<strong>Vardiff включён</strong> — <code>mining.set_difficulty</code> подстраивается по интервалу между шарами (цель ~"
                    + std::to_string(static_cast<int>(s.vardiff_target_sec)) + " с). "
              : "<strong>Vardiff выключен</strong> (env <code>P2POOL_VARDIFF=0</code>) — сложность фиксирована. ")
      << "Env: <code>P2POOL_VARDIFF_TARGET</code>, <code>P2POOL_VARDIFF_MIN</code>, <code>P2POOL_VARDIFF_MAX</code>.</p>"
      << "<p style=\"font-size:0.8rem;margin-top:0.35rem;color:var(--muted)\">Stratum extranonce: <strong>extranonce1 (4 байта)</strong> на соединение + <strong>extranonce2 ("
      << static_cast<unsigned>(s.stratum_extranonce2_bytes)
      << " байт)</strong> от майнера = <strong>" << (4u + s.stratum_extranonce2_bytes)
      << " байт</strong> в coinbase. Расширение extranonce2 до 8 байт с текущим p2pool share wire не поддерживается — см. документацию оператора.</p>"
      << "<p style=\"font-size:0.8rem;margin-top:0.75rem\">" << walletSupportHint(net)
      << " Invalid or unsupported address uses p2pool fallback.</p>"
      << "</div>"
      << "<div class=\"status-block\"><h2>Status</h2>"
      << "<table class=\"card\"><tbody>"
      << "<tr><td>Full node sync</td><td>" << (s.daemon_synced ? "<span style=\"color:var(--green)\">OK (IBD завершён)</span>" : "<span style=\"color:var(--yellow)\">Синхронизация…</span>") << "</td></tr>"
      << "<tr><td><span class=\"live\"></span>Block height</td><td>" << s.block_height << "</td></tr>"
      << "<tr><td>Job ID</td><td>" << s.job_id << "</td></tr>"
      << "<tr><td>Node peers</td><td>in " << s.p2p_peers_in << " / out " << s.p2p_peers_out << "</td></tr>"
      << "<tr><td><strong>Node fee / donation</strong></td><td><strong>" << static_cast<int>(s.node_fee_pct) << "% / " << static_cast<int>(s.node_donation_pct) << "%</strong></td></tr>"
      << "<tr><td>Node uptime</td><td>" << formatUptime(s.uptime_sec) << "</td></tr>"
      << "<tr><td>Protocol version</td><td>" << s.protocol_version << "</td></tr>"
      << "<tr><td>Pool hashrate (this node, est.)</td><td>" << formatHashrateHs(s.pool_hashrate_hs_est) << "</td></tr>"
      << "<tr><td>Global pool rate (sharechain)</td><td>";
    if (s.sharechain_global_pool_hashrate_hs >= 0.0 && std::isfinite(s.sharechain_global_pool_hashrate_hs) &&
        s.sharechain_global_pool_hashrate_hs > 0.0) {
        const double doa_pct = (s.sharechain_global_doa_frac >= 0.0 && std::isfinite(s.sharechain_global_doa_frac))
            ? (100.0 * s.sharechain_global_doa_frac)
            : 0.0;
        char pctb[32];
        std::snprintf(pctb, sizeof(pctb), "%.2f", doa_pct);
        o << formatHashrateHs(s.sharechain_global_pool_hashrate_hs) << " <span style=\"color:var(--muted)\">(DOA "
          << formatHashrateHs(s.sharechain_global_doa_hashrate_hs) << " / " << pctb << "%)</span>";
    } else {
        o << "<span style=\"color:var(--muted)\">—</span> <span style=\"color:var(--muted)\">(нужно ≥10 шар в "
             "локальном трекере и P2P sharechain)</span>";
    }
    o << "</td></tr>"
      << "<tr><td>Total pool hashrate (same estimate)</td><td>" << formatHashrateHs(s.pool_hashrate_hs_est) << "</td></tr>"
      << "<tr><td>Workers total hashrate (sum of miners table)</td><td>";
    if (sum_workers_hashrate_hs > 0.0) {
        o << formatHashrateHs(sum_workers_hashrate_hs);
    } else if (s.pool_hashrate_hs_est > 0.0 && std::isfinite(s.pool_hashrate_hs_est)) {
        o << formatHashrateHs(s.pool_hashrate_hs_est)
          << " <span style=\"color:var(--muted)\">(same as pool until per-worker hashrate)</span>";
    } else {
        o << "—";
    }
    o << "</td></tr>"
      << "<tr><td>Blockchain network hashrate (RPC)</td><td>"
      << (s.chain_network_hashrate_hs >= 0.0 && std::isfinite(s.chain_network_hashrate_hs)
              ? formatHashrateHs(s.chain_network_hashrate_hs) + " <span style=\"color:var(--muted)\">(getnetworkhashps)</span>"
              : "<span style=\"color:var(--muted)\">— (RPC method missing or error)</span>")
      << "</td></tr>"
      << "<tr><td>Vardiff</td><td>" << (s.vardiff_enabled ? "on" : "off") << " · target ~" << static_cast<int>(s.vardiff_target_sec) << "s between shares</td></tr>"
      << "<tr><td>Stratum shares (this process)</td><td>accepted " << s.stratum_accepted_shares_total << ", rejected "
      << s.stratum_rejected_shares_total << " <span style=\"color:var(--muted)\">(не равно шарам P2P sharechain ниже)</span></td></tr>"
      << "<tr><td>Client ping</td><td><span id=\"clientPing\">measuring…</span> "
      << "<button id=\"clientPingBtn\" style=\"margin-left:0.5rem;background:var(--card);border:1px solid var(--border);color:var(--text);border-radius:4px;padding:0.15rem 0.45rem;cursor:pointer\">Measure now</button></td></tr>"
      << "<tr><td>Coinbase (template)</td><td>"
      << (s.coinbase_value_sats > 0
              ? formatPayoutFromSats(static_cast<double>(s.coinbase_value_sats), s.network_name) + " total block reward"
              : "—")
      << "</td></tr>"
      << "<tr><td>p2pool-cc</td><td>0.1.0</td></tr>"
      << "</tbody></table>"
      << "<p id=\"clientPingHistory\" style=\"font-size:0.78rem;color:var(--muted);margin:0.4rem 0 0 0\">Ping history: —</p>"
      << "<p style=\"font-size:0.85rem;color:var(--muted);margin-top:0.75rem;margin-bottom:0\">Pool commission " << static_cast<int>(s.node_fee_pct) << "%. Decentralized PPS in sharechain.</p>"
      << "</div>"
      << "<p style=\"font-size:0.85rem;color:var(--muted);margin:0 0 1rem 0\">"
      << "<a href=\"" << webAbs("/static/classic/") << "\" style=\"color:var(--accent)\">Classic UI</a> (как Python p2pool) · "
      << "<a href=\"" << webAbs("/static/classic/graphs.html") << "?Day\" style=\"color:var(--accent)\">Graphs</a> · GBT, memory, pool+chain hashrate</p>"
      << "<div class=\"miners-block\"><h2>Active miners on this node</h2>";
    std::string explorer_base = (s.network_name == "bitcoin")
        ? "https://mempool.space/address/"
        : (s.network_name == "bitcoincash")
        ? "https://blockchair.com/bitcoin-cash/address/"
        : (s.network_name == "digibyte")
        ? "https://digiexplorer.info/address/"
        : (s.network_name == "dash")
        ? "https://blockchair.com/dash/address/"
        : (s.network_name == "dash_testnet")
        ? "https://blockchair.com/dash-testnet/address/"
        : "https://blockchair.com/litecoin/address/";
    if (s.stratum_workers.empty()) {
      o << "<p class=\"miners-empty\">";
      if (s.stratum_pending_sessions > 0) {
          o << "Есть открытая Stratum-сессия, но не выполнен <code>mining.authorize</code> с адресом выплат в USER — в таблицу попадают только авторизованные майнеры. "
             << "Проверьте, что ASIC указал кошелёк в поле worker и порт указывает на stratum (тот же, что в строке POOL выше).";
      } else {
          o << "Майнеров в данный момент нет. Подключите майнер по инструкции выше.";
      }
      o << "</p>";
    } else {
      o << "<p style=\"font-size:0.8rem;color:var(--muted);margin:0 0 0.5rem 0\">Оценка хешрейта: по умолчанию по <strong>принятым</strong> шарам (Stratum diff × 2³² / EMA интервала). Если accepted ещё не было, показывается грубая оценка по интервалу между <code>mining.submit</code> (в т.ч. reject) — для тестов на слабом железе. Выплата — доля среди майнеров <strong>этого узла</strong> до комиссии ноды; не глобальный p2pool sharechain.</p>"
        << "<table class=\"miners-table\"><thead><tr>"
        << "<th>Address</th><th>Hashrate</th><th>Share difficulty</th><th>Time to share</th><th>Predicted payout</th>"
        << "</tr></thead><tbody>";
      const bool use_rows = !s.miner_rows.empty();
      if (use_rows) {
        const double fee_f = static_cast<double>(s.node_fee_pct) / 100.0;
        for (const auto& row : s.miner_rows) {
          char sd_buf[48];
          std::snprintf(sd_buf, sizeof(sd_buf), "%.8g", row.share_difficulty);
          char ett_buf[48];
          if (row.time_to_share_sec > 0.0)
            std::snprintf(ett_buf, sizeof(ett_buf), "%.1f s", row.time_to_share_sec);
          else
            std::snprintf(ett_buf, sizeof(ett_buf), "—");
          double payout_sat = 0.0;
          if (s.coinbase_value_sats > 0 && row.predicted_payout_frac > 0.0)
            payout_sat = static_cast<double>(s.coinbase_value_sats) * row.predicted_payout_frac * (1.0 - fee_f);
          std::string pay_cell = payout_sat > 0.0 ? formatPayoutFromSats(payout_sat, s.network_name) + " / block" : "—";
          o << "<tr><td class=\"addr\">";
          if (row.worker_label.empty()) {
            o << "<a href=\"" << explorer_base << row.address_base << "\" target=\"_blank\" rel=\"noopener\">" << row.full_user << "</a>";
          } else {
            o << "<a href=\"" << explorer_base << row.address_base << "\" target=\"_blank\" rel=\"noopener\">" << row.address_base << "</a>"
              << "<span style=\"color:var(--muted)\">." << row.worker_label << "</span>";
          }
          o << "</td><td>" << formatHashrateHs(row.hashrate_hs);
          if (row.hashrate_is_submit_estimate && row.hashrate_hs > 0.0)
              o << " <span style=\"color:var(--muted)\">(оценка по submit)</span>";
          o << "</td><td>" << sd_buf
            << (s.vardiff_enabled ? " <span style=\"color:var(--muted)\">(vardiff)</span>" : "")
            << "</td><td>" << ett_buf << "</td><td>" << pay_cell << "</td></tr>";
        }
      } else {
        char sd_buf[48];
        std::snprintf(sd_buf, sizeof(sd_buf), "%.8g", s.stratum_share_difficulty);
        for (const auto& addr : s.stratum_workers) {
          const auto su = splitStratumUser(addr);
          o << "<tr>"
            << "<td class=\"addr\">";
          if (su.worker_label.empty()) {
            o << "<a href=\"" << explorer_base << su.address_base << "\" target=\"_blank\" rel=\"noopener\">" << addr << "</a>";
          } else {
            o << "<a href=\"" << explorer_base << su.address_base << "\" target=\"_blank\" rel=\"noopener\">" << su.address_base << "</a>"
              << "<span style=\"color:var(--muted)\">." << su.worker_label << "</span>";
          }
          o << "</td>"
            << "<td colspan=\"4\" style=\"color:var(--muted)\">ожидание первой шары… (diff старт " << sd_buf << ")</td>"
            << "</tr>";
        }
      }
      o << "</tbody></table>";
    }
    o << "</div>";
    o << "<div class=\"miners-block\"><h2>Sharechain miners (P2P, this node)</h2>"
      << "<p style=\"font-size:0.8rem;color:var(--muted);margin:0 0 0.5rem 0\">Окна 15m / 1h / 24h: оценка по шарам в локальном трекере (Σ difficulty×2³² / Δt, difficulty из compact bits шары). "
         "DOA (stale 254) не учитываются. JSON: <a href=\"" << webAbs("/debug/miners") << "\" style=\"color:var(--accent)\">/debug/miners</a></p>";
    if (s.sharechain_miner_rows.empty()) {
        o << "<p class=\"miners-empty\">Нет строк — мало шар за 24h или не удалось извлечь pubkey из share_data.</p>";
    } else {
        o << "<table class=\"miners-table\"><thead><tr><th>Address</th><th>15m</th><th>1h</th><th>24h</th><th>Shares (24h)</th></tr></thead><tbody>";
        for (const auto& row : s.sharechain_miner_rows) {
            o << "<tr><td class=\"addr\">";
            if (row.address.size() >= 7 && row.address.compare(0, 7, "script:") == 0)
                o << "<span class=\"hash\">" << row.address_short << "</span>";
            else
                o << "<a href=\"" << explorer_base << row.address << "\" target=\"_blank\" rel=\"noopener\">" << row.address_short
                  << "</a>";
            o << "</td><td>" << formatHashrateHs(row.hashrate_15m_hs) << "</td><td>" << formatHashrateHs(row.hashrate_1h_hs)
              << "</td><td>" << formatHashrateHs(row.hashrate_24h_hs) << "</td><td>" << row.shares_seen_24h << "</td></tr>";
        }
        o << "</tbody></table>";
    }
    o << "</div>";
    const std::string block_explorer = explorerBlockPrefix(net);
    // Только блоки p2pool (P2P + найденные на этой ноде)
    const size_t nb_show = std::min(s.recent_blocks.size(), kMainPageRecentBlocks);
    const size_t ns_show = std::min(s.recent_shares.size(), kMainPageRecentShares);
    o << "<div class=\"recent-blocks-block\"><h2>Последние блоки в сети p2pool</h2>"
      << "<p style=\"font-size:0.8rem;color:var(--muted);margin:0 0 0.75rem\">До "
      << kMainPageRecentBlocks << " последних: находки по P2P и принятые этим пулом в блокчейн. Всего в журнале за 7 дней: "
      << s.recent_blocks.size() << ". <a href=\"" << webAbs("/recent") << "\">Полный журнал</a></p>"
      << "<table><thead><tr><th>Высота</th><th>Хэш блока</th><th>Когда</th></tr></thead><tbody>";
    if (nb_show == 0) {
      o << "<tr><td>—</td><td class=\"hash\">—</td><td>—</td></tr>";
    } else {
      for (size_t i = 0; i < nb_show; ++i) {
        const auto& b = s.recent_blocks[i];
        o << "<tr><td>" << (b.height > 0 ? std::to_string(b.height) : "—") << "</td><td class=\"hash\"><a href=\""
          << block_explorer << b.hash_hex << "\" target=\"_blank\" rel=\"noopener\">" << b.hash_hex << "</a></td><td>" << b.when << "</td></tr>";
      }
    }
    o << "</tbody></table></div>"
      << "<div class=\"recent-blocks-block\"><h2>Общий sharechain p2pool за последний час (P2P)</h2>"
      << "<p style=\"font-size:0.8rem;color:var(--muted);margin:0 0 0.75rem\">До "
      << kMainPageRecentShares << " последних шар из P2P. Всего за последний час: " << s.recent_shares.size()
      << ". Для Bitcoin Cash / Dash локальные Stratum-решения в эту таблицу не попадают (см. Stratum shares в Status); "
      << "на BTC/LTC — после сборки p2pool-job в цепочку.</p>"
      << "<table><thead><tr><th>Хэш шары</th><th>Когда</th></tr></thead><tbody>";
    if (ns_show == 0) {
      o << "<tr><td class=\"hash\">—</td><td>—</td></tr>";
    } else {
      for (size_t i = 0; i < ns_show; ++i) {
        const auto& sh = s.recent_shares[i];
        o << "<tr><td class=\"hash\"><a href=\"" << webAbs("/static/classic/share.html") << "#" << sh.hash_hex << "\">" << sh.hash_hex << "</a></td><td>" << sh.when << "</td></tr>";
      }
    }
    o << "</tbody></table></div>"
      << "<p><a href=\"" << webAbs("/stats") << "\">JSON stats</a> · <a href=\"" << webAbs("/recent") << "\">Полный журнал блоков и шар</a></p>"
      << "<script>"
      << "(function(){"
      << "const key='p2pool_client_ping_hist_v1';"
      << "const pingEl=document.getElementById('clientPing');"
      << "const histEl=document.getElementById('clientPingHistory');"
      << "const btn=document.getElementById('clientPingBtn');"
      << "function load(){try{return JSON.parse(localStorage.getItem(key)||'[]')}catch(e){return[]}}"
      << "function save(a){try{localStorage.setItem(key,JSON.stringify(a))}catch(e){}}"
      << "function draw(a){histEl.textContent='Ping history: '+(a.length?a.map(v=>v+' ms').join(', '):'—');}"
      << "async function snap(){const t0=performance.now();"
      << "try{await fetch('" << webAbs("/stats") << "?ping='+Date.now(),{cache:'no-store'});const ms=Math.round(performance.now()-t0);"
      << "pingEl.textContent=ms+' ms';let a=load();a.push(ms);if(a.length>10)a=a.slice(a.length-10);save(a);draw(a);}"
      << "catch(e){pingEl.textContent='ошибка';}}"
      << "btn.addEventListener('click',snap);draw(load());snap();setInterval(snap,30000);"
      << "})();"
      << "</script>"
      << "<p class=\"footer\">Native C++ p2pool · No Python runtime · Minimal footprint · <a href=\"https://t.me/p2poolru\" target=\"_blank\" rel=\"noopener\">https://t.me/p2poolru</a></p>"
      << "</div></body></html>";
    return o.str();
}

std::string WebUi::buildRecentHtml(const WebUiStats& s, const std::string& host) {
    std::string net = s.network_name.empty() ? "p2pool" : s.network_name;
    std::string title = "Recent · p2pool-cc · " + net;
    std::ostringstream o;
    o << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      << "<title>" << title << "</title>"
      << "<style>"
      << ":root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--green:#3fb950;--yellow:#d29922}"
      << "*{box-sizing:border-box}"
      << "body{margin:0;font-family:'JetBrains Mono','Fira Code',monospace;background:var(--bg);color:var(--text);min-height:100vh;display:flex;flex-direction:column;align-items:center;padding:2rem}"
      << ".container{max-width:880px;width:100%}"
      << "a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}"
      << "h1{font-size:1.25rem;margin:0 0 1rem}"
      << "h2{font-size:1rem;color:var(--yellow);margin:0 0 0.5rem}"
      << ".block{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:1rem;margin-bottom:1rem}"
      << "table{width:100%;border-collapse:collapse}"
      << "th,td{padding:0.5rem 1rem;text-align:left;border-bottom:1px solid var(--border);font-size:0.9rem}"
      << "th{color:var(--muted);font-weight:normal}"
      << "td{font-variant-numeric:tabular-nums}"
      << ".hash{font-family:monospace;word-break:break-all;font-size:0.85rem}"
      << ".empty{color:var(--muted);font-style:italic}"
      << ".nav-row{display:flex;align-items:stretch;gap:0.5rem;margin-bottom:1rem;flex-wrap:wrap}"
      << ".nav-btn{display:inline-flex;align-items:center;padding:0.4rem 0.75rem;background:var(--card);border:1px solid var(--border);border-radius:6px;font-size:0.8rem;color:var(--muted);text-decoration:none;transition:border-color 0.2s,color 0.2s}"
      << ".nav-btn:hover{border-color:var(--accent);color:var(--accent);text-decoration:none}"
      << ".nav-btn.active{color:var(--green);border-color:var(--green)}"
      << ".footer{color:var(--muted);font-size:0.8rem;margin-top:1rem}"
      << "a.badge{text-decoration:none;color:var(--muted)}"
      << "a.badge:hover{border-color:var(--accent);color:var(--accent)}"
      << "</style></head><body>"
      << "<div class=\"container\">";
    appendPoolNavRow(o, host, net, s.stratum_port);
    o << "<p><a href=\"" << webAbs("/") << "\">← p2pool-cc</a></p>"
      << "<h1>P2P journal: blocks 7d + sharechain 1h</h1>"
      << "<p class=\"footer\" style=\"margin-bottom:1rem\">Blocks in p2pool network: last 7 days. Sharechain: last 1 hour.</p>";
    const std::string block_explorer = explorerBlockPrefix(net);
    o << "<div class=\"block\"><h2>Блоки p2pool (P2P / нода)</h2>"
      << "<table><thead><tr><th>Высота</th><th>Хэш</th><th>Когда</th></tr></thead><tbody>";
    if (s.recent_blocks.empty()) {
        o << "<tr><td>—</td><td class=\"hash\">—</td><td>—</td></tr>";
    } else {
        for (const auto& b : s.recent_blocks) {
            o << "<tr><td>" << (b.height > 0 ? std::to_string(b.height) : "—") << "</td><td class=\"hash\"><a href=\"" << block_explorer << b.hash_hex << "\" target=\"_blank\" rel=\"noopener\">" << b.hash_hex << "</a></td><td>" << b.when << "</td></tr>";
        }
    }
    o << "</tbody></table></div>"
      << "<div class=\"block\"><h2>Sharechain (P2P, last hour)</h2>"
      << "<table><thead><tr><th>Хэш шары</th><th>Когда</th></tr></thead><tbody>";
    if (s.recent_shares.empty()) {
        o << "<tr><td class=\"hash\">—</td><td>—</td></tr>";
    } else {
        for (const auto& sh : s.recent_shares) {
            o << "<tr><td class=\"hash\"><a href=\"" << webAbs("/static/classic/share.html") << "#" << sh.hash_hex << "\">" << sh.hash_hex << "</a></td><td>" << sh.when << "</td></tr>";
        }
    }
    o << "</tbody></table></div>"
      << "<p><a href=\"" << webAbs("/stats") << "\">JSON stats</a></p>"
      << "<p class=\"footer\"><a href=\"https://t.me/p2poolru\" target=\"_blank\" rel=\"noopener\">https://t.me/p2poolru</a></p>"
      << "</div></body></html>";
    return o.str();
}

std::string WebUi::buildJson(const WebUiStats& s) {
    double workers_hr_sum = 0.0;
    for (const auto& row : s.miner_rows) {
        if (row.hashrate_hs > 0.0 && std::isfinite(row.hashrate_hs)) workers_hr_sum += row.hashrate_hs;
    }
    std::ostringstream o;
    o << "{\"network\":\"" << s.network_name << "\""
      << ",\"pow_algo\":\"" << s.pow_algo << "\""
      << ",\"stratum_port\":" << s.stratum_port
      << ",\"block_height\":" << s.block_height
      << ",\"job_id\":\"" << s.job_id << "\""
      << ",\"stratum_connections\":" << s.stratum_connections
      << ",\"stratum_authorized_sessions\":" << s.stratum_authorized_sessions
      << ",\"stratum_pending_sessions\":" << s.stratum_pending_sessions
      << ",\"p2p_peers\":" << s.p2p_peers << ",\"p2p_peers_in\":" << s.p2p_peers_in << ",\"p2p_peers_out\":" << s.p2p_peers_out
      << ",\"uptime_sec\":" << static_cast<int>(s.uptime_sec)
      << ",\"uptime_formatted\":\"" << formatUptime(s.uptime_sec) << "\""
      << ",\"daemon_synced\":" << (s.daemon_synced ? "true" : "false")
      << ",\"node_fee_pct\":" << static_cast<int>(s.node_fee_pct)
      << ",\"node_donation_pct\":" << static_cast<int>(s.node_donation_pct)
      << ",\"protocol_version\":" << s.protocol_version
      << ",\"p2pool_cc_version\":\"0.1.0\""
      << ",\"stratum_share_difficulty\":" << s.stratum_share_difficulty
      << ",\"vardiff_enabled\":" << (s.vardiff_enabled ? "true" : "false")
      << ",\"vardiff_target_sec\":" << s.vardiff_target_sec
      << ",\"pool_hashrate_hs_est\":" << s.pool_hashrate_hs_est
      << ",\"workers_hashrate_hs_sum\":" << workers_hr_sum
      << ",\"chain_network_hashrate_hs\":"
      << (s.chain_network_hashrate_hs >= 0.0 && std::isfinite(s.chain_network_hashrate_hs)
              ? std::to_string(s.chain_network_hashrate_hs)
              : "null")
      << ",\"sharechain_global_pool_hashrate_hs\":"
      << (s.sharechain_global_pool_hashrate_hs >= 0.0 && std::isfinite(s.sharechain_global_pool_hashrate_hs)
              ? std::to_string(s.sharechain_global_pool_hashrate_hs)
              : "null")
      << ",\"sharechain_global_doa_hashrate_hs\":" << s.sharechain_global_doa_hashrate_hs
      << ",\"sharechain_global_doa_frac\":" << s.sharechain_global_doa_frac
      << ",\"coinbase_value_sats\":" << s.coinbase_value_sats
      << ",\"stratum_extranonce2_bytes\":" << static_cast<unsigned>(s.stratum_extranonce2_bytes)
      << ",\"stratum_extranonce_total_bytes\":" << (4u + s.stratum_extranonce2_bytes)
      << ",\"recent_blocks_7d_count\":" << s.recent_blocks.size()
      << ",\"recent_shares_1h_count\":" << s.recent_shares.size()
      << ",\"recent_shares_7d_count\":" << s.recent_shares.size()
      << ",\"recent_shares_window_sec\":3600"
      << ",\"stratum_accepted_shares_total\":" << s.stratum_accepted_shares_total
      << ",\"stratum_rejected_shares_total\":" << s.stratum_rejected_shares_total
      << ",\"recent_blocks\":[";
    {
        const size_t n = std::min(s.recent_blocks.size(), kMainPageRecentBlocks);
        for (size_t i = 0; i < n; ++i) {
            if (i) o << ',';
            const auto& b = s.recent_blocks[i];
            o << "{\"height\":" << b.height << ",\"hash\":\"" << b.hash_hex << "\",\"when\":";
            appendJsonString(o, b.when);
            o << '}';
        }
    }
    o << "],\"recent_shares\":[";
    {
        const size_t n = std::min(s.recent_shares.size(), kMainPageRecentShares);
        for (size_t i = 0; i < n; ++i) {
            if (i) o << ',';
            const auto& sh = s.recent_shares[i];
            o << "{\"hash\":\"" << sh.hash_hex << "\",\"when\":";
            appendJsonString(o, sh.when);
            o << '}';
        }
    }
    o << "],\"recent_blocks_all\":[";
    {
        const size_t cap = std::min(s.recent_blocks.size(), size_t(100));
        for (size_t i = 0; i < cap; ++i) {
            if (i) o << ',';
            const auto& b = s.recent_blocks[i];
            o << "{\"height\":" << b.height << ",\"hash\":\"" << b.hash_hex << "\",\"when\":";
            appendJsonString(o, b.when);
            o << '}';
        }
    }
    o << "],\"stratum_workers\":[";
    for (size_t i = 0; i < s.stratum_workers.size(); ++i) {
        if (i) o << ',';
        appendJsonString(o, s.stratum_workers[i]);
    }
    o << "],\"stratum_workers_detail\":[";
    for (size_t i = 0; i < s.stratum_workers.size(); ++i) {
        if (i) o << ',';
        const auto su = splitStratumUser(s.stratum_workers[i]);
        o << "{\"full\":";
        appendJsonString(o, su.full);
        o << ",\"address\":";
        appendJsonString(o, su.address_base);
        o << ",\"worker\":";
        appendJsonString(o, su.worker_label);
        o << '}';
    }
    o << "],\"current_payouts\":{";
    {
        bool first = true;
        for (const auto& pr : s.current_payouts) {
            if (!first) o << ',';
            first = false;
            appendJsonString(o, pr.first);
            o << ':';
            std::ostringstream vbuf;
            vbuf.setf(std::ios::fixed);
            vbuf << std::setprecision(8) << pr.second;
            o << vbuf.str();
        }
    }
    o << "}";
    o << ",\"miner_rows\":[";
    for (size_t i = 0; i < s.miner_rows.size(); ++i) {
        if (i) o << ',';
        const auto& r = s.miner_rows[i];
        o << "{\"full_user\":";
        appendJsonString(o, r.full_user);
        o << ",\"address\":";
        appendJsonString(o, r.address_base);
        o << ",\"worker\":";
        appendJsonString(o, r.worker_label);
        o << ",\"hashrate_hs\":" << r.hashrate_hs << ",\"hashrate_is_submit_estimate\":"
          << (r.hashrate_is_submit_estimate ? "true" : "false")
          << ",\"share_difficulty\":" << r.share_difficulty
          << ",\"time_to_share_sec\":" << r.time_to_share_sec
          << ",\"predicted_payout_frac\":" << r.predicted_payout_frac << '}';
    }
    o << "]";
    o << ",\"sharechain_miner_rows\":[";
    for (size_t i = 0; i < s.sharechain_miner_rows.size(); ++i) {
        if (i) o << ',';
        const auto& r = s.sharechain_miner_rows[i];
        o << "{\"address\":";
        appendJsonString(o, r.address);
        o << ",\"address_short\":";
        appendJsonString(o, r.address_short);
        o << ",\"hashrate_15m_hs\":" << r.hashrate_15m_hs << ",\"hashrate_1h_hs\":" << r.hashrate_1h_hs
          << ",\"hashrate_24h_hs\":" << r.hashrate_24h_hs << ",\"shares_seen_24h\":" << r.shares_seen_24h << '}';
    }
    o << "]";
    o << ",\"http_web_root\":";
    {
        const std::string wr = httpWebRootPrefix();
        if (wr.empty())
            o << "null";
        else
            appendJsonString(o, wr);
    }
    o << "}";
    return o.str();
}

} // namespace p2pool
