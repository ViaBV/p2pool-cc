#include "p2pool/stratum_server.hpp"
#include "p2pool/share_verify.hpp"
#include "p2pool/crypto.hpp"
#include "p2pool/types.hpp"
#include "p2pool/stratum_user.hpp"
#include "p2pool/socket_win.h"
#include <nlohmann/json.hpp>
#include <sstream>
#include <cstring>
#include <algorithm>
#include <iostream>
#include <iomanip>
#include <cstdio>
#include <cstdlib>
#include <cmath>
#include <random>
#include <unordered_set>
#include <fstream>
#include <ctime>

using json = nlohmann::json;

namespace p2pool {

namespace {

static constexpr double kHashPerShareUnitDefault = 4294967296.0;  // 2^32 (SHA256-style)
static constexpr double kMaxDiffChangeRatio = 2.0;
static constexpr size_t kRecentShareWindow = 5;
static constexpr double kIgnoreIntervalOverSec = 60.0;
static constexpr double kWeakMinerDefaultMaxDiff = 5242.0;

static double hashPerShareUnit() {
    static double v = []() {
        const char* e = std::getenv("P2POOL_HASHES_PER_SHARE_UNIT");
        if (!e || !*e) return kHashPerShareUnitDefault;
        const double x = std::atof(e);
        return (std::isfinite(x) && x > 0.0) ? x : kHashPerShareUnitDefault;
    }();
    return v;
}

static double weakMinerMaxDiffGuard() {
    static double v = []() {
        const char* e = std::getenv("P2POOL_VARDIFF_WEAK_MAX_DIFF");
        if (!e || !*e) return kWeakMinerDefaultMaxDiff;
        const double x = std::atof(e);
        return (std::isfinite(x) && x > 0.0) ? x : kWeakMinerDefaultMaxDiff;
    }();
    return v;
}

static std::string hexDecode(const std::string& hex) {
    std::string result;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        result += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    }
    return result;
}

static std::string hexEncode4(const std::string& bin) {
    static const char* h = "0123456789abcdef";
    std::string out;
    out.reserve(bin.size() * 2);
    for (unsigned char c : bin) {
        out += h[c >> 4];
        out += h[c & 0xf];
    }
    return out;
}

static bool send_all(int fd, const std::string& msg) {
    const char* p = msg.data();
    size_t left = msg.size();
    while (left > 0) {
        p2pool_ssize_t n = send(fd, p, static_cast<int>(left), 0);
        if (n <= 0) return false;
        p += n;
        left -= static_cast<size_t>(n);
    }
    return true;
}

static bool parseHex32BE(const std::string& s, uint32_t& out) {
    if (s.size() < 8) return false;
    try {
        out = static_cast<uint32_t>(std::stoul(s.substr(0, 8), nullptr, 16));
        return true;
    } catch (...) {
        return false;
    }
}

static bool parseHex32LE(const std::string& s, uint32_t& out) {
    if (s.size() < 8) return false;
    auto hexNibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    out = 0;
    for (int i = 0; i < 4; ++i) {
        int hi = hexNibble(s[2 * i]);
        int lo = hexNibble(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        uint8_t b = static_cast<uint8_t>((hi << 4) | lo);
        out |= static_cast<uint32_t>(b) << (8 * i);
    }
    return true;
}

static std::mutex g_mining_log_mu;

static void miningLogLine(const std::string& line) {
    const char* path = std::getenv("P2POOL_MINING_LOG");
    if (!path || !*path) return;
    std::lock_guard<std::mutex> lk(g_mining_log_mu);
    std::ofstream f(path, std::ios::app);
    if (!f) return;
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &tt);
#else
    gmtime_r(&tt, &tm);
#endif
    char tbuf[32];
    std::strftime(tbuf, sizeof(tbuf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    f << tbuf << ' ' << line << '\n';
}

static void miningLogReject(const std::string& worker, const std::string& job_id, const char* reason) {
    const char* path = std::getenv("P2POOL_MINING_LOG");
    if (!path || !*path) return;
    std::ostringstream o;
    o << "reject worker=" << worker << " job=" << job_id << " reason=" << reason;
    miningLogLine(o.str());
}

static bool stratumMsgEnabled() {
    const char* e = std::getenv("P2POOL_STRATUM_MSG");
    return e && e[0] == '1' && (e[1] == '\0' || e[1] == ' ');
}

static bool parseFixedDiffHint(const std::string& text, double& out_diff) {
    // Supported compact hint format: "address+1024" or "...+2048.5"
    const size_t plus = text.rfind('+');
    if (plus == std::string::npos || plus + 1 >= text.size()) return false;
    std::string tail = text.substr(plus + 1);
    for (char c : tail) {
        if ((c >= '0' && c <= '9') || c == '.') continue;
        return false;
    }
    const double d = std::atof(tail.c_str());
    if (!(d > 0.0) || !std::isfinite(d)) return false;
    out_diff = d;
    return true;
}

/** IPv4 peer label for logs (Stratum TCP). */
static std::string stratumPeerLabel(int fd) {
    sockaddr_in sa{};
    socklen_t sl = sizeof(sa);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0)
        return "?";
    const char* ip = inet_ntoa(sa.sin_addr);
    if (!ip) return "?";
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%s:%u", ip, static_cast<unsigned>(ntohs(sa.sin_port)));
    return std::string(buf);
}

} // namespace

StratumServer::StratumServer(uint16_t port, SubmitHandler handler, double share_difficulty)
    : port_(port),
      share_difficulty_(share_difficulty > 0 && share_difficulty <= 1e12 ? share_difficulty : 1.0),
      submit_handler_(std::move(handler)) {
    extranonce2_bytes_ = 4;
    if (const char* e = std::getenv("P2POOL_EXTRANONCE2_BYTES")) {
        if (std::atoi(e) == 8) {
            std::cerr << "p2pool-cc: P2POOL_EXTRANONCE2_BYTES=8 is not supported with the current p2pool "
                         "share encoding (extranonce2 must stay 4). Ignored.\n";
        }
    }
    const char* ve = std::getenv("P2POOL_VARDIFF");
    if (ve && ve[0] == '0' && (ve[1] == '\0' || ve[1] == ' '))
        vardiff_enabled_ = false;
    if (const char* t = std::getenv("P2POOL_VARDIFF_TARGET"))
        vardiff_target_interval_sec_ = std::max(3.0, std::atof(t));
    if (const char* t = std::getenv("P2POOL_VARDIFF_MIN"))
        vardiff_min_diff_ = std::atof(t);
    else
        vardiff_min_diff_ = std::max(share_difficulty_ * 0.01, 1e-6);
    if (const char* t = std::getenv("P2POOL_VARDIFF_MAX"))
        vardiff_max_diff_ = std::max(std::max(share_difficulty_, vardiff_min_diff_), std::atof(t));
    if (const char* t = std::getenv("P2POOL_VARDIFF_MAX_FOR_MRR")) {
        const double v = std::atof(t);
        if (std::isfinite(v) && v > 0.0) vardiff_max_for_mrr_ = v;
    }
    if (const char* t = std::getenv("P2POOL_VARDIFF_FORCE_START_DIFF"))
        vardiff_force_start_diff_ = std::max(0.0, std::atof(t));
    if (vardiff_force_start_diff_ > 0.0 && vardiff_force_start_diff_ > vardiff_max_diff_)
        vardiff_max_diff_ = vardiff_force_start_diff_;
    vardiff_max_diff_ = std::min(vardiff_max_diff_, vardiff_max_for_mrr_);
    share_difficulty_ = clampDifficultyForCompatibility(share_difficulty_);
}

void StratumServer::setJob(const StratumJob& job) {
    {
        std::lock_guard<std::mutex> lock(job_mutex_);
        current_job_ = job;
        job_map_[job.job_id] = job;
    }
    if (stratumMsgEnabled()) {
        std::cerr << "[STRATUM] setJob: job_id=" << job.job_id
                  << " p2pool_context=" << (job.p2pool.has_value() ? "YES" : "NO");
        if (job.p2pool.has_value()) {
            std::cerr << " prev_share=" << uint256_to_hex(job.p2pool->previous_share_hash)
                      << " absheight=" << job.p2pool->absheight << " share_bits=0x" << std::hex
                      << job.p2pool->share_bits_compact << std::dec;
        }
        std::cerr << std::endl;
    }
    broadcastNotifyToSubscribers();
}

void StratumServer::broadcastNotifyToSubscribers() {
    std::vector<std::pair<int, double>> targets;
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        for (int fd : subscribed_fds_) {
            double d = share_difficulty_;
            auto it = fd_difficulty_.find(fd);
            if (it != fd_difficulty_.end()) d = it->second;
            targets.push_back({fd, d});
        }
    }
    for (const auto& p : targets) {
        std::string msg;
        {
            std::lock_guard<std::mutex> lock(job_mutex_);
            msg = buildMiningNotifyForDifficulty(p.second);
        }
        if (!msg.empty()) {
            msg += "\n";
            const bool ok = send_all(p.first, msg);
            if (stratumMsgEnabled()) {
                std::cerr << "[STRATUM] broadcast notify fd=" << p.first << " diff=" << p.second
                          << " bytes=" << msg.size() << " ok=" << (ok ? 1 : 0) << std::endl;
            }
        }
    }
}

void StratumServer::run() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::cerr << "socket failed" << std::endl;
        return;
    }
    int opt = 1;
    P2POOL_SETSOCKOPT(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port_);
    if (bind(fd, (sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "bind failed - port " << port_ << " may be in use" << std::endl;
        p2pool_close_socket(fd);
        return;
    }
    listen(fd, 5);
    listener_fd_ = fd;
    std::cout << "Stratum listening on port " << port_ << std::endl;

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

void StratumServer::stop() { running_ = false; }

void StratumServer::handleOneConnection(int client_fd) {
    handleClient(client_fd);
}

void StratumServer::cleanupSession(int client_fd) {
    std::lock_guard<std::mutex> lock(session_mutex_);
    fd_to_worker_.erase(client_fd);
    subscribed_fds_.erase(client_fd);
    fd_extranonce1_.erase(client_fd);
    fd_difficulty_.erase(client_fd);
    fd_fixed_diff_.erase(client_fd);
    fd_stat_.erase(client_fd);
}

void StratumServer::handleClient(int client_fd) {
    connection_count_++;
    const std::string peer = stratumPeerLabel(client_fd);
    if (stratumMsgEnabled())
        std::cerr << "[STRATUM] Miner connected from " << peer << " fd=" << client_fd << std::endl;
    char buf[4096];
    std::string buffer;
    while (running_) {
        p2pool_ssize_t n = recv(client_fd, buf, sizeof(buf) - 1, 0);
        if (n <= 0) break;
        buf[n] = 0;
        buffer += buf;
        size_t pos;
        while ((pos = buffer.find('\n')) != std::string::npos) {
            std::string line = buffer.substr(0, pos);
            buffer = buffer.substr(pos + 1);
            std::string response = processRequest(client_fd, line);
            if (!response.empty()) {
                response += "\n";
                send_all(client_fd, response);
            }
        }
    }
    cleanupSession(client_fd);
    connection_count_--;
    if (stratumMsgEnabled())
        std::cerr << "[STRATUM] Miner disconnected fd=" << client_fd << " peer=" << peer << std::endl;
}

uint32_t StratumServer::authorizedSessionCount() const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    uint32_t n = 0;
    for (const auto& p : fd_to_worker_) {
        if (!p.second.empty()) ++n;
    }
    return n;
}

std::vector<std::string> StratumServer::getWorkers() const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    std::unordered_set<std::string> seen;
    std::vector<std::string> out;
    for (const auto& p : fd_to_worker_) {
        if (!p.second.empty() && seen.insert(p.second).second)
            out.push_back(p.second);
    }
    return out;
}

std::string StratumServer::processRequest(int client_fd, const std::string& line) {
    try {
        auto j = json::parse(line);
        std::string method = j.value("method", "");
        int id = j.value("id", 0);
        auto& params = j["params"];
        if (stratumMsgEnabled()) {
            std::cerr << "[STRATUM] Received: method=" << method << " params=" << params.dump() << std::endl;
        }

        json response;
        response["id"] = id;
        response["jsonrpc"] = "2.0";

        if (method == "mining.subscribe") {
            std::string result = handleSubscribe(client_fd);
            response["result"] = json::parse(result);
            double diff = share_difficulty_;
            {
                std::lock_guard<std::mutex> lock(session_mutex_);
                auto it = fd_difficulty_.find(client_fd);
                if (it != fd_difficulty_.end()) diff = it->second;
            }
            std::string extra;
            {
                std::lock_guard<std::mutex> lock(job_mutex_);
                extra = buildMiningNotifyForDifficulty(diff);
            }
            if (!extra.empty()) {
                const std::string out = response.dump() + "\n" + extra;
                if (stratumMsgEnabled())
                    std::cerr << "[STRATUM] Sending: " << out << std::endl;
                return out;
            }
        } else if (method == "mining.authorize") {
            std::string user = params[0].get<std::string>();
            std::string pass = params.size() > 1 ? params[1].get<std::string>() : "";
            double diff = share_difficulty_;
            {
                std::lock_guard<std::mutex> lock(session_mutex_);
                fd_to_worker_[client_fd] = user;
                if (fd_difficulty_.find(client_fd) == fd_difficulty_.end())
                    fd_difficulty_[client_fd] = share_difficulty_;
                bool fixed_diff_session = false;
                double fixed_hint = 0.0;
                if (parseFixedDiffHint(user, fixed_hint) || parseFixedDiffHint(pass, fixed_hint)) {
                    fd_difficulty_[client_fd] = clampDifficultyForCompatibility(fixed_hint);
                    fixed_diff_session = true;
                }
                if (vardiff_force_start_diff_ > 0.0 && fd_difficulty_[client_fd] < vardiff_force_start_diff_) {
                    fd_difficulty_[client_fd] = vardiff_force_start_diff_;
                    std::cout << "[VARDIAG] Recalculating difficulty: old=" << share_difficulty_
                              << ", new=" << fd_difficulty_[client_fd]
                              << ", reason=force_start_diff_on_authorize" << std::endl;
                }
                fd_difficulty_[client_fd] = clampDifficultyForCompatibility(fd_difficulty_[client_fd]);
                fd_fixed_diff_[client_fd] = fixed_diff_session;
                auto it = fd_difficulty_.find(client_fd);
                if (it != fd_difficulty_.end()) diff = it->second;
            }
            if (stratumMsgEnabled()) {
                const auto su = splitStratumUser(user);
                std::cerr << "[STRATUM] Miner authorized: USER=\"" << user << "\" (len=" << user.size()
                          << ") address_base_len=" << su.address_base.size() << " worker_label=\"" << su.worker_label
                          << "\" pass_len=" << pass.size() << " session_difficulty=" << diff;
                {
                    std::lock_guard<std::mutex> lock(session_mutex_);
                    auto fi = fd_fixed_diff_.find(client_fd);
                    if (fi != fd_fixed_diff_.end() && fi->second) std::cerr << " fixed_diff=1";
                }
                std::cerr << std::endl;
            }
            response["result"] = true;
            std::string extra;
            {
                std::lock_guard<std::mutex> lock(job_mutex_);
                extra = buildMiningNotifyForDifficulty(diff);
            }
            if (!extra.empty()) {
                const std::string out = response.dump() + "\n" + extra;
                if (stratumMsgEnabled())
                    std::cerr << "[STRATUM] Sending: " << out << std::endl;
                return out;
            }
        } else if (method == "mining.submit") {
            std::string worker = params[0].get<std::string>();
            std::string job_id = params[1].get<std::string>();
            std::string extranonce2 = params[2].get<std::string>();
            std::string ntime = params[3].get<std::string>();
            std::string nonce = params[4].get<std::string>();
            if (stratumMsgEnabled()) {
                bool p2pool_ctx = false;
                {
                    std::lock_guard<std::mutex> lock(job_mutex_);
                    auto ji = job_map_.find(job_id);
                    p2pool_ctx = (ji != job_map_.end() && ji->second.p2pool.has_value());
                }
                std::cerr << "[STRATUM] Submit received: fd=" << client_fd << " user=\"" << worker << "\" job_id=" << job_id
                          << " p2pool_context_found=" << (p2pool_ctx ? "YES" : "NO")
                          << " extranonce2_hex_len=" << extranonce2.size() << " ntime=" << ntime << " nonce=" << nonce
                          << std::endl;
            }
            bool ok = handleSubmit(client_fd, worker, job_id, extranonce2, ntime, nonce);
            response["result"] = ok;
            if (!ok) response["error"] = {{"message", "Invalid share"}};
        } else {
            response["error"] = {{"code", -32601}, {"message", "Method not found"}};
        }
        const std::string out = response.dump();
        if (stratumMsgEnabled())
            std::cerr << "[STRATUM] Sending: " << out << std::endl;
        return out;
    } catch (const std::exception& e) {
        std::cerr << "Stratum parse error: " << e.what() << std::endl;
        return "{\"id\":null,\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}\n";
    }
}

std::string StratumServer::handleSubscribe(int client_fd) {
    std::string en1(4, '\0');
    {
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<unsigned> dist(0, 255);
        for (int i = 0; i < 4; ++i) en1[i] = static_cast<char>(dist(gen));
    }
    std::string en1_hex = hexEncode4(en1);
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        fd_extranonce1_[client_fd] = en1;
        fd_difficulty_[client_fd] = clampDifficultyForCompatibility(share_difficulty_);
        fd_fixed_diff_[client_fd] = false;
        if (vardiff_force_start_diff_ > 0.0 && fd_difficulty_[client_fd] < vardiff_force_start_diff_) {
            std::cout << "[VARDIAG] Recalculating difficulty: old=" << fd_difficulty_[client_fd]
                      << ", new=" << vardiff_force_start_diff_
                      << ", reason=force_start_diff_on_subscribe" << std::endl;
            fd_difficulty_[client_fd] = vardiff_force_start_diff_;
        }
        fd_stat_[client_fd] = FdStat{};
        subscribed_fds_.insert(client_fd);
    }
    std::ostringstream oss;
    oss << "[[[\"mining.set_difficulty\",\"p2pool_sd\"],[\"mining.notify\",\"p2pool_nt\"]],\"" << en1_hex << "\","
        << extranonce2_bytes_ << "]";
    if (stratumMsgEnabled()) {
        double d0 = share_difficulty_;
        {
            std::lock_guard<std::mutex> lk(session_mutex_);
            auto it = fd_difficulty_.find(client_fd);
            if (it != fd_difficulty_.end()) d0 = it->second;
        }
        std::cerr << "[STRATUM] Subscribed: fd=" << client_fd << " extranonce1(session_id)=" << en1_hex
                  << " extranonce2_bytes=" << extranonce2_bytes_ << " initial_difficulty=" << d0 << std::endl;
    }
    return oss.str();
}

std::string StratumServer::buildMiningNotifyForDifficulty(double difficulty) {
    if (current_job_.job_id.empty()) return "";
    /* Stratum: часть майнеров (в т.ч. старый ccminer) интерпретируют hex version/nbits/ntime как одно
     * 32-bit число в big-endian порядке в строке; другие — как LE байты подряд. Неверный порядок даёт
     * «stratum time … seconds in the future» на огромных числах и отсутствие submit. */
    const char* be_env = std::getenv("P2POOL_STRATUM_NOTIFY_HEX_BE");
    const bool hex_be = be_env && be_env[0] == '1' && (be_env[1] == '\0' || be_env[1] == ' ');
    auto put32hex = [hex_be](uint32_t v) {
        char buf[16];
        if (hex_be) {
            snprintf(buf, sizeof(buf), "%02x%02x%02x%02x", (v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff,
                     v & 0xff);
        } else {
            snprintf(buf, sizeof(buf), "%02x%02x%02x%02x", v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff,
                     (v >> 24) & 0xff);
        }
        return std::string(buf);
    };
    json params = json::array({
        current_job_.job_id,
        current_job_.prev_hash_be,
        current_job_.coinb1,
        current_job_.coinb2,
        current_job_.merkle_branch,
        put32hex(current_job_.version),
        put32hex(current_job_.nbits),
        put32hex(current_job_.ntime),
        true  // clean_jobs
    });
    json notify;
    notify["id"] = nullptr;
    notify["jsonrpc"] = "2.0";
    notify["method"] = "mining.notify";
    notify["params"] = params;
    char set_diff_buf[224];
    std::snprintf(set_diff_buf, sizeof(set_diff_buf),
                  "{\"id\":null,\"jsonrpc\":\"2.0\",\"method\":\"mining.set_difficulty\",\"params\":[%.15g]}",
                  difficulty);
    return std::string(set_diff_buf) + "\n" + notify.dump();
}

void StratumServer::sendDifficultyToFd(int client_fd, double difficulty) {
    if (stratumMsgEnabled())
        std::cerr << "[STRATUM] Setting difficulty for miner fd=" << client_fd << " to: " << difficulty << std::endl;
    char set_diff_buf[224];
    std::snprintf(set_diff_buf, sizeof(set_diff_buf),
                  "{\"id\":null,\"jsonrpc\":\"2.0\",\"method\":\"mining.set_difficulty\",\"params\":[%.15g]}\n",
                  difficulty);
    const bool ok = send_all(client_fd, std::string(set_diff_buf));
    std::cout << "[VARDIAG] Sending mining.set_difficulty: diff=" << difficulty
              << ", fd=" << client_fd << ", ok=" << (ok ? 1 : 0) << std::endl;
    if (stratumMsgEnabled())
        std::cerr << "[STRATUM] set_difficulty sent fd=" << client_fd << " ok=" << (ok ? 1 : 0) << std::endl;
}

void StratumServer::recordSubmitAttemptForUi(int client_fd) {
    std::lock_guard<std::mutex> lock(session_mutex_);
    auto& st = fd_stat_[client_fd];
    const auto now = std::chrono::steady_clock::now();
    if (st.has_last_submit_any) {
        double dt = std::chrono::duration<double>(now - st.last_submit_any_time).count();
        const double floor_sec = emaIntervalFloorSec();
        if (dt < floor_sec) dt = floor_sec;
        if (dt > 0.0 && dt < 7200.0) {
            if (st.submit_any_ema_interval_sec <= 0.0)
                st.submit_any_ema_interval_sec = dt;
            else
                st.submit_any_ema_interval_sec = 0.35 * dt + 0.65 * st.submit_any_ema_interval_sec;
        }
    } else {
        st.has_last_submit_any = true;
    }
    st.last_submit_any_time = now;
}

void StratumServer::recordAcceptedShare(int client_fd, const std::string& worker, double diff_used) {
    stratum_accepted_shares_total_.fetch_add(1, std::memory_order_relaxed);
    double new_d = -1.0;
    static const double min_dt_sec = []() {
        const char* e = std::getenv("P2POOL_MIN_ACCEPTED_SHARE_INTERVAL_MS");
        if (!e || !*e) return 0.0;
        double ms = std::atof(e);
        if (!(ms > 0.0)) return 0.0;
        return ms / 1000.0;
    }();
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        auto now = std::chrono::steady_clock::now();
        auto& st = fd_stat_[client_fd];
        st.accepted_submit_count += 1;
        st.last_difficulty = diff_used;
        double dt = -1.0;
        bool ignored_long_interval = false;
        if (st.has_last_share) {
            dt = std::chrono::duration<double>(now - st.last_share_time).count();
            if (min_dt_sec > 0.0 && dt < min_dt_sec) dt = min_dt_sec;
            const double floor_sec = emaIntervalFloorSec();
            if (dt < floor_sec) dt = floor_sec;
            if (dt > 0.0 && dt <= kIgnoreIntervalOverSec) {
                st.recent_share_times_sec.push_back(dt);
                while (st.recent_share_times_sec.size() > kRecentShareWindow)
                    st.recent_share_times_sec.pop_front();
                double sum = 0.0;
                for (double v : st.recent_share_times_sec) sum += v;
                st.ema_interval_sec = sum / static_cast<double>(st.recent_share_times_sec.size());
            } else if (dt > kIgnoreIntervalOverSec) {
                ignored_long_interval = true;
            }
        } else {
            st.has_last_share = true;
        }
        st.last_share_time = now;
        const double current_diff = fd_difficulty_[client_fd];

        {
            std::ostringstream o;
            o << "accept worker=" << worker << " diff=" << diff_used << " fd=" << client_fd;
            miningLogLine(o.str());
        }

        if (vardiff_enabled_) {
            double& d = fd_difficulty_[client_fd];
            const bool fixed_session = fd_fixed_diff_[client_fd];
            if (fixed_session) return;
            double ema = st.ema_interval_sec;
            double target = vardiff_target_interval_sec_;
            if (ema > 0.0) {
                double old_d = d;
                const double ratio = (target > 0.0) ? (ema / target) : 1.0;
                const uint64_t a = st.accepted_submit_count;
                const uint64_t r = st.rejected_submit_count;
                const double rej_frac = (a + r > 0) ? (static_cast<double>(r) / static_cast<double>(a + r)) : 0.0;
                const double up_threshold = 0.65 - std::min(0.20, rej_frac * 0.30);
                const double down_threshold = 1.70 + std::min(0.80, rej_frac * 1.10);
                const double max_step = (rej_frac > 0.25) ? 0.12 : 0.18;
                const double adaptive_max_diff = std::min(vardiff_max_diff_, weakMinerMaxDiffGuard());
                const double min_allowed = std::max(vardiff_min_diff_ > 0.0 ? vardiff_min_diff_ : 1.0, 1.0);
                std::string reason = "stable";
                if (ratio < up_threshold) {
                    const double sev = std::min(1.0, (up_threshold - ratio) / std::max(0.05, up_threshold));
                    const double step = std::min(max_step, 0.06 + sev * 0.20);
                    d = std::min(d * (1.0 + step), adaptive_max_diff);
                    reason = "shares_too_fast";
                } else if (ratio > down_threshold) {
                    const double sev = std::min(1.0, (ratio - down_threshold) / std::max(0.10, down_threshold));
                    const double step = std::min(max_step, 0.06 + sev * 0.20);
                    d = std::max(d * (1.0 - step), min_allowed);
                    reason = "shares_too_slow";
                } else if (ignored_long_interval) {
                    reason = "interval_gt_60s_ignored";
                }

                // Hard cap step-by-step oscillation: no more than 2x up/down per recalculation.
                const double max_up = old_d * kMaxDiffChangeRatio;
                const double max_down = old_d / kMaxDiffChangeRatio;
                if (d > max_up) {
                    d = max_up;
                    reason += "|step_capped_up";
                }
                if (d < max_down) {
                    d = max_down;
                    reason += "|step_capped_down";
                }
                if (d > adaptive_max_diff) {
                    d = adaptive_max_diff;
                    reason += "|weak_max_guard";
                }
                if (d < min_allowed) {
                    d = min_allowed;
                    reason += "|min_guard";
                }

                if (std::abs(old_d - d) > 1e-9 * std::max(1.0, old_d)) {
                    d = clampDifficultyForCompatibility(d);
                    std::cout << "[VARDIAG] Recalculating difficulty: old=" << old_d
                              << ", new=" << d << ", reason=" << reason
                              << ", ema_interval=" << ema << "s, target_interval=" << target
                              << "s, ratio=" << ratio << ", rej_frac=" << rej_frac << std::endl;
                    new_d = d;
                } else {
                    std::cout << "[VARDIAG] Share accepted: time_since_last=" << dt
                              << "s, current_diff=" << current_diff
                              << ", new_diff=" << d
                              << ", reason=no_change"
                              << ", avg_time=" << ema
                              << ", samples=" << st.recent_share_times_sec.size()
                              << std::endl;
                }
            }
        }
        if (new_d > 0.0) {
            std::cout << "[VARDIAG] Share accepted: time_since_last=" << dt
                      << "s, current_diff=" << current_diff
                      << ", new_diff=" << new_d
                      << ", reason=diff_updated"
                      << ", avg_time=" << st.ema_interval_sec
                      << ", samples=" << st.recent_share_times_sec.size()
                      << std::endl;
        } else if (ignored_long_interval) {
            std::cout << "[VARDIAG] Share accepted: time_since_last=" << dt
                      << "s, current_diff=" << current_diff
                      << ", new_diff=" << current_diff
                      << ", reason=interval_gt_60s_ignored"
                      << ", avg_time=" << st.ema_interval_sec
                      << ", samples=" << st.recent_share_times_sec.size()
                      << std::endl;
        }
    }
    if (new_d > 0.0)
        sendDifficultyToFd(client_fd, new_d);
}

double StratumServer::clampDifficultyForCompatibility(double difficulty) const {
    if (!std::isfinite(difficulty) || difficulty <= 0.0) return 1.0;
    double d = difficulty;
    if (d > vardiff_max_for_mrr_) d = vardiff_max_for_mrr_;
    if (d > vardiff_max_diff_) d = vardiff_max_diff_;
    if (d < vardiff_min_diff_ && vardiff_min_diff_ > 0.0) d = vardiff_min_diff_;
    return d;
}

bool StratumServer::handleSubmit(int client_fd, const std::string& worker, const std::string& job_id,
                                 const std::string& extranonce2, const std::string& ntime,
                                 const std::string& nonce) {
    std::cout << "[DIAG] Stratum submit received: user=" << worker << ", job_id=" << job_id << std::endl;
    auto rej = [&](const char* reason, const std::string& detail = std::string()) {
        stratum_rejected_shares_total_.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lock(session_mutex_);
            auto it = fd_stat_.find(client_fd);
            if (it != fd_stat_.end()) it->second.rejected_submit_count += 1;
        }
        miningLogReject(worker, job_id, reason);
        std::cout << "[DIAG] Share rejected: user=" << worker << ", reason=\"" << reason << "\"";
        if (!detail.empty()) std::cout << " (" << detail << ")";
        std::cout << std::endl;
        if (stratumMsgEnabled())
            std::cerr << "[STRATUM] Share REJECTED: user=\"" << worker << "\" job_id=" << job_id << " reason=" << reason
                      << std::endl;
        return false;
    };

    std::string extranonce1_bin;
    double session_diff = share_difficulty_;
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        auto e1 = fd_extranonce1_.find(client_fd);
        if (e1 == fd_extranonce1_.end()) return rej("no_extranonce1");
        extranonce1_bin = e1->second;
        auto di = fd_difficulty_.find(client_fd);
        if (di != fd_difficulty_.end()) session_diff = di->second;
    }

    StratumJob job;
    {
        std::lock_guard<std::mutex> lock(job_mutex_);
        auto it = job_map_.find(job_id);
        if (it == job_map_.end()) {
            std::string expected = current_job_.job_id.empty() ? "none" : current_job_.job_id;
            return rej("job_id mismatch", "expected=" + expected + ", got=" + job_id);
        }
        job = it->second;
    }

    for (char c : extranonce2) {
        if (!std::isxdigit(static_cast<unsigned char>(c)))
            return rej("extranonce2 invalid", "non-hex character present");
    }
    if ((extranonce2.size() & 1u) != 0u)
        return rej("extranonce2 invalid", "odd hex length=" + std::to_string(extranonce2.size()));
    std::string coinb_nonce = hexDecode(extranonce2);
    if (coinb_nonce.size() != extranonce2_bytes_) {
        return rej("extranonce2 invalid",
                   "expected_bytes=" + std::to_string(extranonce2_bytes_) + ", got_bytes=" + std::to_string(coinb_nonce.size()));
    }
    {
        const std::string submit_key = worker + "|" + job_id + "|" + extranonce2 + "|" + ntime + "|" + nonce;
        std::lock_guard<std::mutex> lock(session_mutex_);
        if (!recent_submit_keys_.insert(submit_key).second)
            return rej("duplicate share", "same job_id/extranonce2/ntime/nonce already seen");
        if (recent_submit_keys_.size() > 200000) recent_submit_keys_.clear();
    }
    recordSubmitAttemptForUi(client_fd);

    std::string coinbase = hexDecode(job.coinb1) + extranonce1_bin + coinb_nonce + hexDecode(job.coinb2);
    auto cb_hash = sha256d(coinbase);

    auto calc_merkle = [&](bool raw_branch_bytes, uint256_t& out_root) -> bool {
        uint256_t merkle_root = cb_hash;
        size_t index = 0;
        for (size_t i = 0; i < job.merkle_branch.size(); ++i) {
            uint256_t branch_hash{};
            if (raw_branch_bytes) {
                std::string branch_bin = hexDecode(job.merkle_branch[i]);
                if (branch_bin.size() != 32) return false;
                std::copy(branch_bin.begin(), branch_bin.end(), branch_hash.begin());
            } else {
                branch_hash = uint256_from_hex(job.merkle_branch[i]);
            }
            uint8_t combined[64];
            if ((index >> i) & 1) {
                std::copy(branch_hash.begin(), branch_hash.end(), combined);
                std::copy(merkle_root.begin(), merkle_root.end(), combined + 32);
            } else {
                std::copy(merkle_root.begin(), merkle_root.end(), combined);
                std::copy(branch_hash.begin(), branch_hash.end(), combined + 32);
            }
            merkle_root = sha256d(combined, 64);
        }
        out_root = merkle_root;
        return true;
    };

    uint32_t nonce_be = 0, ntime_be = 0, nonce_le = 0, ntime_le = 0;
    const bool ok_be = parseHex32BE(nonce, nonce_be) && parseHex32BE(ntime, ntime_be);
    const bool ok_le = parseHex32LE(nonce, nonce_le) && parseHex32LE(ntime, ntime_le);
    if (!ok_be && !ok_le)
        return rej("nonce out of range",
                   "failed to parse nonce/ntime as 32-bit hex; nonce=" + nonce + ", ntime=" + ntime);

    auto make_header = [&](const uint256_t& merkle_root_v, uint32_t ntime_v, uint32_t nonce_v) {
        BlockHeader h{};
        h.version = job.version;
        h.nonce = nonce_v;
        h.timestamp = ntime_v;
        h.bits = job.nbits;
        h.prev_block = uint256_from_hex_le(job.prev_hash_be);
        h.merkle_root = merkle_root_v;
        return h;
    };

    bool meets_target = false;
    bool any_share_target = false;
    bool captured_diag = false;
    std::string diag_hash_be;
    std::string diag_hash_le;
    std::string diag_target_hex;
    bool diag_compare_ok = false;
    for (int branch_mode = 0; branch_mode < 2; ++branch_mode) {
        uint256_t mr{};
        if (!calc_merkle(branch_mode == 0, mr)) continue;
        if (ok_be) {
            BlockHeader h = make_header(mr, ntime_be, nonce_be);
            uint8_t hb[80];
            serialize_block_header_80(h, hb);
            auto ph = pow_hash(job.pow_algo_override ? *job.pow_algo_override : PowAlgo::SHA256D, hb);
            if (session_diff > 0.0) {
                const bool share_ok_local = hash_meets_stratum_share_target(ph, session_diff);
                if (share_ok_local) any_share_target = true;
                if (!captured_diag) {
                    captured_diag = true;
                    diag_hash_be = uint256_to_hex(ph);
                    uint256_t rev{};
                    for (int i = 0; i < 32; ++i) rev[static_cast<size_t>(i)] = ph[static_cast<size_t>(31 - i)];
                    diag_hash_le = uint256_to_hex(rev);
                    diag_target_hex = stratum_share_target_hex(session_diff);
                    diag_compare_ok = share_ok_local;
                }
            }
            std::string block_hex = buildBlockHex(job, extranonce1_bin, extranonce2, h);
            if (submit_handler_(h, worker, job, extranonce1_bin, extranonce2, block_hex, session_diff)) {
                meets_target = true;
                std::cout << "[DIAG] Share validation: meets_target=" << (meets_target ? 1 : 0)
                          << ", diff=" << session_diff << std::endl;
                if (stratumMsgEnabled())
                    std::cerr << "[STRATUM] Share ACCEPTED (handler returned true): user=\"" << worker << "\" job_id="
                              << job_id << " session_difficulty=" << session_diff << std::endl;
                recordAcceptedShare(client_fd, worker, session_diff);
                return true;
            }
        }
        if (ok_le) {
            BlockHeader h = make_header(mr, ntime_le, nonce_le);
            uint8_t hb[80];
            serialize_block_header_80(h, hb);
            auto ph = pow_hash(job.pow_algo_override ? *job.pow_algo_override : PowAlgo::SHA256D, hb);
            if (session_diff > 0.0) {
                const bool share_ok_local = hash_meets_stratum_share_target(ph, session_diff);
                if (share_ok_local) any_share_target = true;
                if (!captured_diag) {
                    captured_diag = true;
                    diag_hash_be = uint256_to_hex(ph);
                    uint256_t rev{};
                    for (int i = 0; i < 32; ++i) rev[static_cast<size_t>(i)] = ph[static_cast<size_t>(31 - i)];
                    diag_hash_le = uint256_to_hex(rev);
                    diag_target_hex = stratum_share_target_hex(session_diff);
                    diag_compare_ok = share_ok_local;
                }
            }
            std::string block_hex = buildBlockHex(job, extranonce1_bin, extranonce2, h);
            if (submit_handler_(h, worker, job, extranonce1_bin, extranonce2, block_hex, session_diff)) {
                meets_target = true;
                std::cout << "[DIAG] Share validation: meets_target=" << (meets_target ? 1 : 0)
                          << ", diff=" << session_diff << std::endl;
                if (stratumMsgEnabled())
                    std::cerr << "[STRATUM] Share ACCEPTED (handler returned true): user=\"" << worker << "\" job_id="
                              << job_id << " session_difficulty=" << session_diff << std::endl;
                recordAcceptedShare(client_fd, worker, session_diff);
                return true;
            }
        }
    }
    std::cout << "[DIAG] Share validation: meets_target=" << (meets_target ? 1 : 0) << ", diff=" << session_diff << std::endl;
    if (captured_diag && session_diff > 0.0) {
        std::cout << "[DIAG] Target calculation: required_diff=" << session_diff << ", target_hex=" << diag_target_hex
                  << std::endl;
        std::cout << "[DIAG] Share hash (BE): " << diag_hash_be << ", hash (LE): " << diag_hash_le << std::endl;
        std::cout << "[DIAG] Comparison: share_hash <= target = " << (diag_compare_ok ? "true" : "false") << std::endl;
    }
    if (!any_share_target)
        return rej("target not met", "share_diff=<computed_hash did not reach session target>, required_diff=" + std::to_string(session_diff));
    return rej("pow_or_validate_failed");
}

std::string StratumServer::buildBlockHex(const StratumJob& job, const std::string& extranonce1_bin,
                                         const std::string& extranonce2, const BlockHeader& header) {
    std::string coinbase = hexDecode(job.coinb1) + extranonce1_bin + hexDecode(extranonce2) + hexDecode(job.coinb2);
    std::vector<std::string> txs;
    txs.push_back(coinbase);
    for (size_t i = 0; i < job.tx_hex_list.size(); ++i) {
        const std::string& tx_hex = job.tx_hex_list[i];
        std::string tx_bin;
        for (size_t k = 0; k + 1 < tx_hex.size(); k += 2)
            tx_bin += static_cast<char>(std::stoi(tx_hex.substr(k, 2), nullptr, 16));
        txs.push_back(tx_bin);
    }
    auto toHex = [](const std::string& s) {
        const char hex[] = "0123456789abcdef";
        std::string out;
        for (unsigned char c : s) {
            out += hex[(c >> 4) & 0xf];
            out += hex[c & 0xf];
        }
        return out;
    };
    std::string block_hex;
    {
        uint8_t hdr[80];
        serialize_block_header_80(header, hdr);
        for (int i = 0; i < 80; ++i) {
            char b[4];
            snprintf(b, sizeof(b), "%02x", hdr[i]);
            block_hex += b;
        }
    }
    if (txs.size() < 0xfd) {
        char b[4];
        snprintf(b, sizeof(b), "%02x", (int)txs.size());
        block_hex += b;
    } else if (txs.size() <= 0xffff) {
        block_hex += "fd";
        uint32_t n = (uint32_t)txs.size();
        char b[6];
        snprintf(b, sizeof(b), "%02x%02x", n & 0xff, (n >> 8) & 0xff);
        block_hex += b;
    } else {
        block_hex += "fe";
        uint32_t n = (uint32_t)txs.size();
        char febuf[16];
        snprintf(febuf, sizeof(febuf), "%02x%02x%02x%02x", n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >> 24) & 0xff);
        block_hex += febuf;
    }
    for (const auto& tx : txs)
        block_hex += toHex(tx);
    return block_hex;
}

int64_t StratumServer::getLastCoinbaseValueSats() const {
    std::lock_guard<std::mutex> lock(job_mutex_);
    return current_job_.coinbase_value_sats;
}

uint32_t StratumServer::getLastTemplateBitsCompact() const {
    std::lock_guard<std::mutex> lock(job_mutex_);
    return current_job_.job_id.empty() ? 0u : current_job_.nbits;
}

double StratumServer::getPoolHashrateEstimateHs() const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    const double ema_floor = emaIntervalFloorSec();
    double sum = 0.0;
    for (const auto& p : fd_to_worker_) {
        if (p.second.empty()) continue;
        FdStat fs{};
        auto st = fd_stat_.find(p.first);
        if (st != fd_stat_.end()) fs = st->second;
        double d = share_difficulty_;
        auto di = fd_difficulty_.find(p.first);
        if (di != fd_difficulty_.end()) d = di->second;
        if (fs.ema_interval_sec > 0.0) {
            const double ema = std::max(fs.ema_interval_sec, ema_floor);
            sum += d * hashPerShareUnit() / ema;
        } else if (fs.submit_any_ema_interval_sec > 0.0) {
            const double ema = std::max(fs.submit_any_ema_interval_sec, ema_floor);
            sum += d * hashPerShareUnit() / ema;
        }
    }
    return sum;
}

std::vector<StratumWorkerUiRow> StratumServer::getWorkerUiRows() const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    const double ema_floor = emaIntervalFloorSec();
    std::unordered_map<std::string, StratumWorkerUiRow> agg;
    std::unordered_map<std::string, int> merge_count;
    std::unordered_map<std::string, bool> worker_has_accepted_hr;
    std::unordered_map<std::string, uint64_t> worker_accept_cnt;
    std::unordered_map<std::string, uint64_t> worker_reject_cnt;
    double pool_hr = 0.0;
    for (const auto& p : fd_to_worker_) {
        if (p.second.empty()) continue;
        int cfd = p.first;
        FdStat fs{};
        auto st = fd_stat_.find(cfd);
        if (st != fd_stat_.end()) fs = st->second;
        double d = share_difficulty_;
        auto di = fd_difficulty_.find(cfd);
        if (di != fd_difficulty_.end()) d = di->second;
        double hr = 0.0;
        double ema_vis = 0.0;
        if (fs.ema_interval_sec > 0.0) {
            const double ema = std::max(fs.ema_interval_sec, ema_floor);
            ema_vis = ema;
            hr = d * hashPerShareUnit() / ema;
            if (hr > 0.0) worker_has_accepted_hr[p.second] = true;
        } else if (fs.submit_any_ema_interval_sec > 0.0) {
            const double ema = std::max(fs.submit_any_ema_interval_sec, ema_floor);
            ema_vis = ema;
            hr = d * hashPerShareUnit() / ema;
        }
        pool_hr += hr;
        auto su = splitStratumUser(p.second);
        auto& row = agg[p.second];
        if (row.full_user.empty()) {
            row.full_user = p.second;
            row.address_base = su.address_base;
            row.worker_label = su.worker_label;
        }
        int& mc = merge_count[p.second];
        mc += 1;
        row.hashrate_hs += hr;
        worker_accept_cnt[p.second] += fs.accepted_submit_count;
        worker_reject_cnt[p.second] += fs.rejected_submit_count;
        row.share_difficulty = (row.share_difficulty * (mc - 1) + d) / static_cast<double>(mc);
        row.time_to_share_sec =
            (row.time_to_share_sec * static_cast<double>(mc - 1) + ema_vis) / static_cast<double>(mc);
    }
    std::vector<StratumWorkerUiRow> out;
    out.reserve(agg.size());
    for (auto& kv : agg) {
        if (worker_has_accepted_hr[kv.first]) kv.second.hashrate_is_submit_estimate = false;
        else if (kv.second.hashrate_hs > 0.0) kv.second.hashrate_is_submit_estimate = true;
        if (pool_hr > 0.0)
            kv.second.predicted_payout_frac = kv.second.hashrate_hs / pool_hr;
        else
            kv.second.predicted_payout_frac = 0.0;
        const uint64_t a = worker_accept_cnt[kv.first];
        const uint64_t r = worker_reject_cnt[kv.first];
        const uint64_t t = a + r;
        if (t > 0) {
            kv.second.doa_frac = static_cast<double>(r) / static_cast<double>(t);
            kv.second.doa_hashrate_hs = kv.second.hashrate_hs * kv.second.doa_frac;
        }
        out.push_back(std::move(kv.second));
    }
    return out;
}

double StratumServer::emaIntervalFloorSec() const {
    double env = 0.0;
    if (const char* e = std::getenv("P2POOL_EMA_MIN_INTERVAL_SEC")) env = std::atof(e);
    const double from_vardiff = std::max(0.08 * vardiff_target_interval_sec_, 0.25);
    return std::max(from_vardiff, env);
}

} // namespace p2pool
