#include "p2pool/rpc_client.hpp"
#include "p2pool/stratum_server.hpp"
#include "p2pool/share_verify.hpp"
#include "p2pool/work.hpp"
#include "p2pool/web_ui.hpp"
#include "p2pool/p2p_server.hpp"
#include "p2pool/share_tracker.hpp"
#include "p2pool/network_config.hpp"
#include "p2pool/compat_diag.hpp"
#include "p2pool/recent_data.hpp"
#include "p2pool/metrics_history.hpp"
#include "p2pool/share_stratum.hpp"
#include "p2pool/p2pool_share.hpp"
#include "p2pool/crypto.hpp"
#include "p2pool/types.hpp"
#include "p2pool/socket_win.h"
#include "p2pool/thread_pool.hpp"
#if defined(P2POOL_HAVE_STANDALONE_ASIO) && !defined(_WIN32)
#  include "p2pool/stratum_asio.hpp"
#  define P2POOL_MAIN_HAS_ASIO 1
#else
#  define P2POOL_MAIN_HAS_ASIO 0
#endif
#ifndef _WIN32
#  include <netinet/tcp.h>
#  include <sys/select.h>
#endif
#include <iostream>
#include <optional>
#include <exception>
#include <thread>
#include <chrono>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <sstream>
#include <iomanip>
#include <cctype>
#include <unordered_map>
#include <fstream>
#include <cmath>
#include <memory>
#include <utility>
#include <vector>

using namespace p2pool;

static void printUsage(const char* prog) {
    std::cerr << "Usage: " << prog << " --net <bitcoin|litecoin|bitcoincash|digibyte|dash|vertcoin|dash_testnet> [options]\n";
    std::cerr << "  --net bitcoin|litecoin|bitcoincash|digibyte|dash|vertcoin|dash_testnet  Select network (required)\n";
    std::cerr << "  --address ADDR          Payout address (network formats: BTC 1/3/bc1q, BCH cashaddr, LTC L/M/ltc1q, etc.)\n";
    std::cerr << "  --fallback-address ADDR When address invalid, use this (e.g. p2pool.ru)\n";
    std::cerr << "  --rpc-host HOST         RPC host (default: 127.0.0.1)\n";
    std::cerr << "  --rpc-user USER         RPC user (from bitcoind/litecoind)\n";
    std::cerr << "  --rpc-password PASS     RPC password\n";
    std::cerr << "  --stratum-asio-test     Linux+Asio: minimal StratumAsioServer (no pool RPC; load/smoke tests)\n";
    std::cerr << "  --stratum-asio-test-port PORT  With --stratum-asio-test: TCP port (default 19399)\n";
    std::cerr << "  --stratum-port PORT     Stratum TCP port (mining.*)\n";
    std::cerr << "  --web-port PORT         Web UI HTTP port; if different from --stratum-port, Stratum and HTTP use separate listeners\n";
    std::cerr << "  --p2p-port PORT         P2P port\n";
    std::cerr << "  --add-peer HOST:PORT    Extra P2P bootstrap peer (repeatable; tried before built-in seeds)\n";
    std::cerr << "  --stratum-difficulty N  Stratum share difficulty (mining.set_difficulty), default 1\n";
    std::cerr << "  --stratum-min-diff N    Minimum vardiff for a session (overrides P2POOL_VARDIFF_MIN)\n";
    std::cerr << "  --vardiff-min N         Alias of --stratum-min-diff\n";
    std::cerr << "  --vardiff-max N         Maximum vardiff for a session (overrides P2POOL_VARDIFF_MAX)\n";
    std::cerr << "  --vardiff-force-start-diff N  Force minimum session start difficulty (overrides P2POOL_VARDIFF_FORCE_START_DIFF)\n";
    std::cerr << "  Env: P2POOL_STRATUM_MSG=1  Verbose Stratum (connect, authorize, submit, difficulty, P2Pool wire)\n";
    std::cerr << "  Env: P2POOL_STRATUM_ASIO=1  Linux+Asio build: async Stratum (requires --web-port != --stratum-port)\n";
    std::cerr << "  Env: P2POOL_BLOCK_LOG=1  Log [BLOCK] Block found in P2P share! / Stratum (hash, height, block_target)\n";
    std::cerr << "  Env: P2POOL_PAYOUT_LOG=1  Log [PAYOUT] PPLNS window: depth=…, max_shares=…, participants=…\n";
    std::cerr << "  Env: P2POOL_UI_PAYOUT_MAX_SHARES=N  Main web /stats payout preview walks at most N shares (64–8640, default 384; avoids UI stalls under P2P)\n";
    std::cerr << "  Env: P2POOL_P2P_MSG=1 | P2POOL_P2P_SHARE_DETAIL=1  P2P frame hex / [P2P IN|OUT] shares wire diagnostics\n";
    std::cerr << "  Env: P2POOL_P2P_PEER_DIAG=1  Per-peer [P2P] connect / handshake / share send lines\n";
    std::cerr << "  Env: P2POOL_P2P_HANDSHAKE_HEX=1  Hex dump on bad PREFIX / partial recv / checksum mismatch (first frames)\n";
    std::cerr << "  Env: P2POOL_P2P_VERSION_NO_BEST=1  Omit best_share_hash in outbound version (compat with picky peers)\n";
    std::cerr << "  Env: P2POOL_VALIDATE_PYTHON=1  [VALIDATE] blocks for peers detected as Python p2pool\n";
    std::cerr << "  Env: P2POOL_WIRE_COMPARE=1  Compare last local broadcast share vs inbound Python wire (hex diff)\n";
    std::cerr << "  Env: P2POOL_OPERATOR_FEE_PCT=N  On-chain operator fee (1..50, default off). Same N on ALL nodes of one sharenet.\n";
    std::cerr << "  Env: P2POOL_OPERATOR_ADDRESS=…  Fee recipient (optional; else --address). P2PKH / CashAddr as for --address.\n";
}

static std::string shareSnapshotPath() {
    const char* e = std::getenv("P2POOL_SHARE_SNAPSHOT_FILE");
    if (!e || !*e) return {};
    return std::string(e);
}

static int shareSnapshotIntervalSec() {
    const char* e = std::getenv("P2POOL_SHARE_SNAPSHOT_INTERVAL_SEC");
    if (!e || !*e) return 300;
    const int v = std::atoi(e);
    return (v < 30) ? 30 : v;
}

static double maxRssMbLimit() {
    const char* e = std::getenv("P2POOL_MAX_RSS_MB");
    if (!e || !*e) return 0.0;
    const double v = std::atof(e);
    return (std::isfinite(v) && v > 64.0) ? v : 0.0;
}

/** Max shares to walk for main-page payout preview in setStats (full PPLNS for real blocks stays in ShareTracker). */
static int uiStatsPayoutMaxSharesWalk() {
    if (const char* e = std::getenv("P2POOL_UI_PAYOUT_MAX_SHARES")) {
        const int v = std::atoi(e);
        if (v >= 64 && v <= 8640) return v;
    }
    return 384;
}

static bool uiStatsPayoutPreviewEnabled() {
    const char* e = std::getenv("P2POOL_UI_PAYOUT_PREVIEW");
    return e && e[0] == '1';
}

static bool writeShareSnapshot(const std::string& path, const ShareTracker& tracker) {
    if (path.empty()) return false;
    const auto snap = tracker.snapshot();
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    const char magic[8] = {'P', '2', 'S', 'N', 'A', 'P', '1', '\0'};
    f.write(magic, sizeof(magic));
    const uint32_t n = static_cast<uint32_t>(std::min<size_t>(snap.size(), 2000000));
    f.write(reinterpret_cast<const char*>(&n), sizeof(n));
    for (uint32_t i = 0; i < n; ++i) {
        const auto& wire = snap[i].second;
        const uint32_t len = static_cast<uint32_t>(wire.size());
        f.write(reinterpret_cast<const char*>(&len), sizeof(len));
        if (len) f.write(reinterpret_cast<const char*>(wire.data()), len);
    }
    return static_cast<bool>(f);
}

static size_t readShareSnapshot(const std::string& path, ShareTracker& tracker) {
    if (path.empty()) return 0;
    std::ifstream f(path, std::ios::binary);
    if (!f) return 0;
    char magic[8]{};
    f.read(magic, sizeof(magic));
    if (!f || std::memcmp(magic, "P2SNAP1\0", sizeof(magic)) != 0) return 0;
    uint32_t n = 0;
    f.read(reinterpret_cast<char*>(&n), sizeof(n));
    if (!f) return 0;
    size_t loaded = 0;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t len = 0;
        f.read(reinterpret_cast<char*>(&len), sizeof(len));
        if (!f || len == 0 || len > (1u << 20)) break;
        std::vector<uint8_t> wire(len);
        f.read(reinterpret_cast<char*>(wire.data()), len);
        if (!f) break;
        if (tracker.add(wire)) ++loaded;
    }
    return loaded;
}

#if P2POOL_MAIN_HAS_ASIO
static bool stratum_asio_env_enabled()
{
	const char* e = std::getenv("P2POOL_STRATUM_ASIO");
	return e && e[0] == '1' && (e[1] == '\0' || e[1] == ' ');
}
#endif

/** Bridges legacy StratumServer and StratumAsioServer for Web UI and job updates. */
struct StratumEndpoint {
	StratumServer* legacy = nullptr;
#if P2POOL_MAIN_HAS_ASIO
	StratumAsioServer* asio = nullptr;
#endif
	void setJob(const StratumJob& job)
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio) {
			asio->setJob(job);
			return;
		}
#endif
		legacy->setJob(job);
	}
	uint32_t connectionCount() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->connectionCount();
#endif
		return legacy->connectionCount();
	}
	uint32_t authorizedSessionCount() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->authorizedSessionCount();
#endif
		return legacy->authorizedSessionCount();
	}
	std::vector<std::string> getWorkers() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->getWorkers();
#endif
		return legacy->getWorkers();
	}
	bool vardiffEnabled() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->vardiffEnabled();
#endif
		return legacy->vardiffEnabled();
	}
	double vardiffTargetIntervalSec() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->vardiffTargetIntervalSec();
#endif
		return legacy->vardiffTargetIntervalSec();
	}
	unsigned extranonce2SubscribeBytes() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->extranonce2SubscribeBytes();
#endif
		return legacy->extranonce2SubscribeBytes();
	}
	double getPoolHashrateEstimateHs() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->getPoolHashrateEstimateHs();
#endif
		return legacy->getPoolHashrateEstimateHs();
	}
	int64_t getLastCoinbaseValueSats() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->getLastCoinbaseValueSats();
#endif
		return legacy->getLastCoinbaseValueSats();
	}
	uint32_t getLastTemplateBitsCompact() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->getLastTemplateBitsCompact();
#endif
		return legacy->getLastTemplateBitsCompact();
	}
	std::vector<StratumWorkerUiRow> getWorkerUiRows() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->getWorkerUiRows();
#endif
		return legacy->getWorkerUiRows();
	}
	uint64_t getStratumAcceptedSharesTotal() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->getStratumAcceptedSharesTotal();
#endif
		return legacy->getStratumAcceptedSharesTotal();
	}
	uint64_t getStratumRejectedSharesTotal() const
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio)
			return asio->getStratumRejectedSharesTotal();
#endif
		return legacy->getStratumRejectedSharesTotal();
	}
	void handleStratumTcpClient(int client_fd)
	{
#if P2POOL_MAIN_HAS_ASIO
		if (asio) {
			(void)asio;
			p2pool_close_socket(client_fd);
			return;
		}
#endif
		legacy->handleOneConnection(client_fd);
	}
};

int main(int argc, char* argv[]) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed" << std::endl;
        return 1;
    }
    atexit([]() { WSACleanup(); });
#endif
    bool stratum_asio_test = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--stratum-asio-test") == 0) {
            stratum_asio_test = true;
            break;
        }
    }
    if (stratum_asio_test) {
#if defined(P2POOL_HAVE_STANDALONE_ASIO) && !defined(_WIN32)
        uint16_t asio_test_port = 19399;
        for (int i = 1; i + 1 < argc; ++i) {
            if (std::strcmp(argv[i], "--stratum-asio-test-port") == 0)
                asio_test_port = static_cast<uint16_t>(std::atoi(argv[++i]));
        }
        SubmitHandler noop = [](const BlockHeader&, const std::string&, const StratumJob&,
                                 const std::string&, const std::string&, const std::string&, double) {
            return false;
        };
        StratumAsioServer srv(asio_test_port, noop);
        srv.start();
        std::cerr << "Stratum Asio test: listening on TCP " << asio_test_port << " (Ctrl+C to exit). Try: nc 127.0.0.1 "
                  << asio_test_port << '\n';
        for (;;)
            std::this_thread::sleep_for(std::chrono::hours(1));
#else
        std::cerr << "p2pool-cc was built without standalone Asio (Linux + P2POOL_USE_STANDALONE_ASIO=ON required).\n";
        return 1;
#endif
    }

    const NetConfig* net = nullptr;
    std::string payout_address;
    std::string fallback_address;
    std::string rpc_host;
    std::string rpc_user;
    std::string rpc_password;
    uint16_t stratum_port = 0;
    uint16_t web_port = 0;
    uint16_t p2p_port = 0;
    double stratum_share_difficulty = 1.0;
    double stratum_min_diff = -1.0;
    double vardiff_max_diff = -1.0;
    double vardiff_force_start_diff = -1.0;
    std::vector<std::pair<std::string, uint16_t>> add_peers_cli;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--net") == 0 && i + 1 < argc) {
            net = getNetConfig(argv[++i]);
            if (!net) {
                std::cerr << "Unknown network. Use bitcoin, litecoin, bitcoincash (bch), digibyte (dgb), dash, vertcoin (vtc), dash_testnet.\n";
                return 1;
            }
        } else if (strcmp(argv[i], "--address") == 0 && i + 1 < argc) {
            payout_address = argv[++i];
        } else if (strcmp(argv[i], "--fallback-address") == 0 && i + 1 < argc) {
            fallback_address = argv[++i];
        } else if (strcmp(argv[i], "--rpc-host") == 0 && i + 1 < argc) {
            rpc_host = argv[++i];
        } else if (strcmp(argv[i], "--rpc-user") == 0 && i + 1 < argc) {
            rpc_user = argv[++i];
        } else if (strcmp(argv[i], "--rpc-password") == 0 && i + 1 < argc) {
            rpc_password = argv[++i];
        } else if (strcmp(argv[i], "--stratum-port") == 0 && i + 1 < argc) {
            stratum_port = static_cast<uint16_t>(atoi(argv[++i]));
        } else if (strcmp(argv[i], "--web-port") == 0 && i + 1 < argc) {
            web_port = static_cast<uint16_t>(atoi(argv[++i]));
        } else if (strcmp(argv[i], "--p2p-port") == 0 && i + 1 < argc) {
            p2p_port = static_cast<uint16_t>(atoi(argv[++i]));
        } else if (strcmp(argv[i], "--stratum-difficulty") == 0 && i + 1 < argc) {
            stratum_share_difficulty = std::atof(argv[++i]);
            if (stratum_share_difficulty <= 0) stratum_share_difficulty = 1.0;
        } else if (strcmp(argv[i], "--stratum-min-diff") == 0 && i + 1 < argc) {
            stratum_min_diff = std::atof(argv[++i]);
        } else if (strcmp(argv[i], "--vardiff-min") == 0 && i + 1 < argc) {
            stratum_min_diff = std::atof(argv[++i]);
        } else if (strcmp(argv[i], "--vardiff-max") == 0 && i + 1 < argc) {
            vardiff_max_diff = std::atof(argv[++i]);
        } else if (strcmp(argv[i], "--vardiff-force-start-diff") == 0 && i + 1 < argc) {
            vardiff_force_start_diff = std::atof(argv[++i]);
        } else if (strcmp(argv[i], "--add-peer") == 0 && i + 1 < argc) {
            const std::string spec(argv[++i]);
            const auto colon = spec.rfind(':');
            if (colon != std::string::npos && colon + 1 < spec.size()) {
                const std::string host = spec.substr(0, colon);
                const int p = std::atoi(spec.c_str() + colon + 1);
                if (!host.empty() && p > 0 && p <= 65535)
                    add_peers_cli.emplace_back(host, static_cast<uint16_t>(p));
                else
                    std::cerr << "[BOOTSTRAP] Ignoring invalid --add-peer: " << spec << '\n';
            } else {
                std::cerr << "[BOOTSTRAP] Ignoring invalid --add-peer (expected HOST:PORT): " << spec << '\n';
            }
        }
    }

    if (!net) {
        printUsage(argv[0]);
        return 1;
    }

    if (stratum_port == 0) stratum_port = net->stratum_port;
    // По умолчанию один порт для stratum и web (как Python p2pool). Если --web-port ≠ --stratum-port — раздельные слушатели.
    if (web_port == 0) web_port = stratum_port;
    const bool split_http_stratum = (web_port != stratum_port);
    if (p2p_port == 0) p2p_port = net->p2p_port;
    if (stratum_min_diff > 0.0) {
        const std::string v = std::to_string(stratum_min_diff);
#ifdef _WIN32
        _putenv_s("P2POOL_VARDIFF_MIN", v.c_str());
#else
        setenv("P2POOL_VARDIFF_MIN", v.c_str(), 1);
#endif
    }
    if (vardiff_max_diff > 0.0) {
        const std::string v = std::to_string(vardiff_max_diff);
#ifdef _WIN32
        _putenv_s("P2POOL_VARDIFF_MAX", v.c_str());
#else
        setenv("P2POOL_VARDIFF_MAX", v.c_str(), 1);
#endif
    }
    if (vardiff_force_start_diff > 0.0) {
        const std::string v = std::to_string(vardiff_force_start_diff);
#ifdef _WIN32
        _putenv_s("P2POOL_VARDIFF_FORCE_START_DIFF", v.c_str());
#else
        setenv("P2POOL_VARDIFF_FORCE_START_DIFF", v.c_str(), 1);
#endif
    }
    if (net->name == "bitcoincash" || net->name == "bch") {
        if (p2p_port == stratum_port) {
            std::cerr << "[BOOTSTRAP] WARNING: P2P listen port " << p2p_port
                      << " equals Stratum port (" << stratum_port << ") — это неверно для BCH. "
                         "P2pool P2P sharenet слушает :9349. Запустите без --p2p-port или с --p2p-port "
                      << net->p2p_port << '\n';
        }
    }

    print_network_startup_banner(*net, p2p_port, stratum_port, web_port);

    RpcConfig rpc_config;
    rpc_config.host = rpc_host.empty() ? "127.0.0.1" : rpc_host;
    rpc_config.port = net->rpc_port;
    rpc_config.user = rpc_user.empty() ? ((net->name == "bitcoin" || net->name == "bitcoincash") ? "bitcoinrpc" : (net->name == "digibyte") ? "GvyJTGFVCFFFFT7YGDdsadwaf" : "dsa11231da") : rpc_user;
    rpc_config.password = rpc_password.empty() ? ((net->name == "bitcoin" || net->name == "bitcoincash") ? "CHANGEME" : (net->name == "digibyte") ? "GTIYuoUYGHOGH087324ASSfdssd" : "12331ew12da") : rpc_password;

    WorkConfig work_config;
    work_config.payout_address = payout_address;
    work_config.fallback_address = fallback_address;
    work_config.payout_pubkey_hash_hex = "";

    RpcClient rpc(rpc_config);
    WorkBuilder work_builder(rpc, net, work_config);

    RecentData recent_data;
    MetricsHistory metrics_history;

    ShareTracker share_tracker(net->identifier.data(), net->p2pool_segwit_activation_version);
    const std::string share_snapshot_file = shareSnapshotPath();
    if (!share_snapshot_file.empty()) {
        share_tracker.setSuppressTipRecompute(true);
        const size_t loaded = readShareSnapshot(share_snapshot_file, share_tracker);
        share_tracker.setSuppressTipRecompute(false);
        std::cerr << "[SNAPSHOT] loaded shares=" << loaded << " from " << share_snapshot_file << '\n';
    }
    work_builder.setShareTracker(&share_tracker);
    P2pServer p2p(net, &share_tracker, p2p_port);
    std::mutex share_wire_cache_mutex;
    std::unordered_map<std::string, std::vector<uint8_t>> share_wire_cache;
    p2p.setOnShareAdded([&recent_data](const std::string& hash) { recent_data.addShare(hash); });
    p2p.setOnShareObserved([&](const std::string& hash, const std::vector<uint8_t>& wire) {
        std::lock_guard<std::mutex> lock(share_wire_cache_mutex);
        share_wire_cache[hash] = wire;
        if (share_wire_cache.size() > 6000) {
            // Lightweight cap: erase arbitrary oldest bucket entry when map grows too much.
            share_wire_cache.erase(share_wire_cache.begin());
        }
    });
    p2p.setOnBlockFound([&recent_data](const std::string& hash_hex) { recent_data.addBlock(0, hash_hex); });
    std::vector<std::pair<std::string, uint16_t>> outbound_peers;
    outbound_peers.reserve(add_peers_cli.size() + net->bootstrap_peers.size());
    outbound_peers.insert(outbound_peers.end(), add_peers_cli.begin(), add_peers_cli.end());
    outbound_peers.insert(outbound_peers.end(), net->bootstrap_peers.begin(), net->bootstrap_peers.end());
    p2p.startOutbound(outbound_peers);
    share_tracker.setOnBestShareChanged([&p2p]() { p2p.requestBackfillFromBest(); });

    if (operator_fee_percent_for_stats() > 0) {
        std::cerr << "[BOOTSTRAP] P2POOL_OPERATOR_FEE_PCT=" << operator_fee_percent_for_stats()
                  << "% is active: gentx coinbase differs from stock p2pool. Every node on this sharechain must use the "
                     "same P2POOL_OPERATOR_FEE_PCT and operator address (P2POOL_OPERATOR_ADDRESS or --address).\n";
    }

    unsigned share_post_threads = 8u;
    if (const char* se = std::getenv("P2POOL_STRATUM_SHARE_POST_THREADS")) {
        const int v = std::atoi(se);
        if (v > 0) share_post_threads = static_cast<unsigned>(v);
    }
    size_t share_post_queue = 0;
    if (const char* sq = std::getenv("P2POOL_STRATUM_SHARE_POST_QUEUE")) {
        const int v = std::atoi(sq);
        if (v > 0) share_post_queue = static_cast<size_t>(v);
    }
    ThreadPool stratum_share_post_pool(share_post_threads, share_post_queue);
    std::cerr << "Stratum share post pool: threads=" << share_post_threads
              << " max_queued=" << (share_post_queue ? std::to_string(share_post_queue) : std::string("unlimited"))
              << " (tracker->add + P2P broadcast off hot submit path)\n";

    SubmitHandler submit_handler = [&rpc, &work_builder, &recent_data, net, &share_tracker, &p2p,
                                    &stratum_share_post_pool](const BlockHeader& header,
                                                                                                       const std::string& worker,
                                                                                                       const StratumJob& job,
                                                                                                       const std::string& extranonce1_bin,
                                                                                                       const std::string& extranonce2,
                                                                                                       const std::string& block_hex,
                                                                                                       double session_share_difficulty) {
        const char* stratum_msg_env = std::getenv("P2POOL_STRATUM_MSG");
        const bool stratum_msg =
            stratum_msg_env && stratum_msg_env[0] == '1' && (stratum_msg_env[1] == '\0' || stratum_msg_env[1] == ' ');
        bool meets_block = false;
        double actual_diff = 0.0;
        std::string pow_hash_hex;
        if (!work_builder.validateSubmit(header, job.nbits, job.pow_algo_override, session_share_difficulty, &meets_block, nullptr,
                                         &pow_hash_hex, &actual_diff)) {
            std::cout << "[DIAG] Share rejected: user=" << worker << ", reason=\"target not met\" (share_diff=<hash "
                      << pow_hash_hex << ">, required_diff=" << session_share_difficulty << ")" << std::endl;
            std::cout << "[DIAG] Share rejected: actual_diff=" << actual_diff
                      << ", required_diff=" << session_share_difficulty << std::endl;
            if (stratum_msg)
                std::cerr << "[STRATUM] Submit handler: validateSubmit=false worker=\"" << worker << "\" job_id=" << job.job_id
                          << std::endl;
            return false;
        }
        std::cout << "[DIAG] Share ACCEPTED: actual_diff=" << actual_diff
                  << " >= required_diff=" << session_share_difficulty << std::endl;
        if (block_hex.empty()) {
            if (stratum_msg)
                std::cerr << "[STRATUM] Submit handler: empty block_hex worker=\"" << worker << "\"" << std::endl;
            return false;
        }
        if (stratum_msg) {
            if (meets_block)
                std::cerr << "[STRATUM] Share meets **block** network target (possible block find) worker=\"" << worker
                          << "\"" << std::endl;
            else
                std::cerr << "[STRATUM] Share meets Stratum session difficulty only (not a full block); "
                             "building P2Pool share wire if job has p2pool context… worker=\""
                          << worker << "\" job_has_p2pool_context=" << (job.p2pool.has_value() ? "yes" : "no") << std::endl;
        }
        if (meets_block) {
            bool ok = rpc.submitBlock(block_hex);
            if (const char* bl = std::getenv("P2POOL_BLOCK_LOG");
                bl && bl[0] == '1' && (bl[1] == '\0' || bl[1] == ' ')) {
                std::cerr << "[BLOCK] Block found via Stratum! submitBlock=" << (ok ? "accepted" : "rejected")
                          << " worker=\"" << worker << "\" job_id=" << job.job_id << " template_nbits=0x" << std::hex
                          << job.nbits << std::dec << '\n';
            }
            if (ok) {
                std::cout << "Block submitted! worker=" << worker << std::endl;
                int height = static_cast<int>(strtol(job.job_id.c_str(), nullptr, 16));
                PowAlgo disp = job.pow_algo_override ? *job.pow_algo_override : net->pow_algo;
                std::string hash_hex;
                if (disp == PowAlgo::SCRYPT || disp == PowAlgo::X11) {
                    uint8_t buf[80];
                    serialize_block_header_80(header, buf);
                    hash_hex = uint256_to_hex(pow_hash(disp, buf));
                } else {
                    hash_hex = uint256_to_hex(block_hash_from_header(header));
                }
                recent_data.addBlock(height, hash_hex);
            }
        }
        if (auto wire = build_share_wire_from_stratum_submit(net, share_tracker, work_builder, header, job, worker, extranonce1_bin,
                                                             extranonce2, meets_block)) {
            std::cout << "[DIAG] STRATUM path: built share wire, size=" << wire->size() << " bytes" << std::endl;
            const std::vector<uint8_t> wire_copy = *wire;
            const auto run_share_post = [&share_tracker, &recent_data, &p2p, net, stratum_msg](const std::vector<uint8_t>& wv) {
                const bool added = share_tracker.add(wv);
                std::cout << "[DIAG] STRATUM path: tracker->add returned " << (added ? "true" : "false") << std::endl;
                auto hh = share_header_hash_from_wire(wv.data(), wv.size(), net->identifier.data(),
                                                        net->p2pool_segwit_activation_version);
                uint256_t share_key{};
                if (hh.size() == 32) {
                    memcpy(share_key.data(), hh.data(), 32);
                } else {
                    share_key = sha256d(wv.data(), wv.size());
                }
                const std::string sh_hex = uint256_to_hex(share_key);
                recent_data.addShare(sh_hex);
                recent_data.addMySubmittedShare(sh_hex);
                if (stratum_msg) {
                    if (hh.size() == 32)
                        std::cerr << "[STRATUM] P2Pool share wire built; tracker_->add + broadcast. share_hash=" << sh_hex
                                  << std::endl;
                    else
                        std::cerr << "[STRATUM] P2Pool share wire built; canonical header hash unavailable — using wire "
                                     "digest for UI/My shares; share_hash="
                                  << sh_hex << " tracker_add=" << (added ? "true" : "false") << '\n';
                }
                const uint32_t peers_total = p2p.peerCount();
                const uint32_t peers_in = p2p.peerCountIn();
                const uint32_t peers_out = p2p.peerCountOut();
                std::cout << "[DIAG] About to broadcast share, peers_count=" << peers_total
                          << " (in=" << peers_in << ", out=" << peers_out << ")" << std::endl;
                if (peers_total == 0) {
                    std::cout << "[DIAG] No peers to broadcast to!" << std::endl;
                }
                p2p.broadcastShares({wv});
            };
            if (!stratum_share_post_pool.tryPost([run_share_post, wire_copy]() { run_share_post(wire_copy); })) {
                std::cerr << "[STRATUM] share post queue full — running tracker->add + broadcast synchronously\n";
                run_share_post(wire_copy);
            }
        } else if (stratum_msg) {
            std::cerr << "[STRATUM] No P2Pool share wire built (job.p2pool unset or build failed) — Stratum still accepts "
                         "share for hashrate; no tracker_->add / P2P broadcast for this path. worker=\""
                      << worker << "\"" << std::endl;
            std::cout << "[DIAG] STRATUM path: share wire build failed; broadcast skipped" << std::endl;
        }
        return true;  // шара принята; submitBlock только для полного блока
    };

#if P2POOL_MAIN_HAS_ASIO
    const bool stratum_use_asio = stratum_asio_env_enabled();
#else
    const bool stratum_use_asio = false;
#endif

    std::optional<StratumServer> stratum_server_storage;
#if P2POOL_MAIN_HAS_ASIO
    std::unique_ptr<StratumAsioServer> stratum_asio_storage;
#endif
    StratumEndpoint stratum;

    if (stratum_use_asio) {
#if P2POOL_MAIN_HAS_ASIO
        if (!split_http_stratum) {
            std::cerr << "[STRATUM] P2POOL_STRATUM_ASIO=1 requires a different web port: use --web-port <port> where <port> != "
                         "--stratum-port ("
                      << stratum_port << "). The async Stratum listener binds the mining TCP port exclusively.\n";
            return 1;
        }
        std::cerr << "[STRATUM] Using StratumAsioServer (async I/O)\n";
        stratum_asio_storage =
            std::make_unique<StratumAsioServer>(stratum_port, submit_handler, stratum_share_difficulty);
        stratum_asio_storage->start();
        stratum.asio = stratum_asio_storage.get();
#else
        std::cerr << "[STRATUM] P2POOL_STRATUM_ASIO=1 was set but this build has no standalone Asio; using legacy StratumServer.\n";
        stratum_server_storage.emplace(stratum_port, submit_handler, stratum_share_difficulty);
        stratum.legacy = &*stratum_server_storage;
#endif
    } else {
        std::cerr << "[STRATUM] Using legacy StratumServer\n";
        stratum_server_storage.emplace(stratum_port, submit_handler, stratum_share_difficulty);
        stratum.legacy = &*stratum_server_storage;
    }

    std::cout << "Stratum starting difficulty: " << stratum_share_difficulty
              << " (vardiff on; mining.set_difficulty per session)\n";

    std::atomic<int> block_height{0};
    std::string job_id_cached = "connecting";
    std::mutex job_mutex;

    const auto start_time = std::chrono::steady_clock::now();
    WebUi web(web_port);
    // Статус IBD не дергаем из HTTP-потока (RPC до 180s) — иначе браузер «висит» на :7903 и т.п.
    std::atomic<bool> daemon_synced_cache{false};
    std::atomic<double> chain_network_hashrate_hs_cache{-1.0};
    std::mutex daemon_hint_mutex;
    std::string daemon_hint_cache = "Нода: опрос синхронизации…";
    auto refresh_daemon_ui = [&]() {
        if (auto ibd = rpc.getInitialBlockDownload()) {
            bool synced = !*ibd;
            daemon_synced_cache.store(synced);
            std::lock_guard<std::mutex> lock(daemon_hint_mutex);
            daemon_hint_cache = synced ? "Нода синхронизирована"
                                       : "Нода качает блокчейн (IBD) — шаблон блока может задерживаться";
        } else {
            daemon_synced_cache.store(false);
            std::lock_guard<std::mutex> lock(daemon_hint_mutex);
            daemon_hint_cache = "RPC недоступен или ошибка getblockchaininfo";
        }
        if (auto nhp = rpc.getNetworkHashPs(120))
            chain_network_hashrate_hs_cache.store(*nhp);
    };
    std::thread daemon_refresh_thread([&]() {
        while (true) {
            refresh_daemon_ui();
            std::this_thread::sleep_for(std::chrono::seconds(15));
        }
    });
    daemon_refresh_thread.detach();

    web.setMetricsHistory(&metrics_history);
    web.setStats([&]() {
        WebUiStats s;
        recent_data.get(s);
        s.node_fee_pct = static_cast<uint8_t>(std::min(50, operator_fee_percent_for_stats()));
        s.node_dev_fee_pct = static_cast<uint8_t>(std::min(50, developer_fee_percent_for_stats()));
        s.network_name = net->name;
        s.pow_algo = (net->name == "digibyte") ? "sha256+scrypt"
                  : (net->pow_algo == PowAlgo::SHA256D) ? "sha256"
                  : (net->pow_algo == PowAlgo::X11) ? "x11"
                  : (net->pow_algo == PowAlgo::VERTHASH) ? "verthash"
                  : "scrypt";
        s.stratum_port = stratum_port;
        s.protocol_version = net->protocol_version;
        s.block_height = block_height.load();
        { std::lock_guard<std::mutex> lock(job_mutex); s.job_id = job_id_cached; }
        s.stratum_connections = stratum.connectionCount();
        s.stratum_authorized_sessions = stratum.authorizedSessionCount();
        uint32_t auth = s.stratum_authorized_sessions;
        uint32_t tot = s.stratum_connections;
        s.stratum_pending_sessions = (tot > auth) ? (tot - auth) : 0;
        s.stratum_workers = stratum.getWorkers();
        s.stratum_share_difficulty = stratum_share_difficulty;
        s.vardiff_enabled = stratum.vardiffEnabled();
        s.vardiff_target_sec = stratum.vardiffTargetIntervalSec();
        s.stratum_extranonce2_bytes = stratum.extranonce2SubscribeBytes();
        s.pool_hashrate_hs_est = stratum.getPoolHashrateEstimateHs();
        s.chain_network_hashrate_hs = chain_network_hashrate_hs_cache.load();
        s.coinbase_value_sats = stratum.getLastCoinbaseValueSats();
        s.pool_payout_address = work_config.payout_address;
        if (s.pool_payout_address.empty()) s.pool_payout_address = work_config.fallback_address;
        if (uiStatsPayoutPreviewEnabled()) {
            s.current_payouts = get_current_payouts_coins(share_tracker, share_tracker.best_share_hash(),
                                                         stratum.getLastTemplateBitsCompact(), s.coinbase_value_sats, net,
                                                         uiStatsPayoutMaxSharesWalk());
        } else {
            s.current_payouts.clear();
        }
        {
            const auto gpool = estimate_sharechain_global_pool(share_tracker, share_tracker.best_share_hash(), net);
            s.sharechain_global_pool_hashrate_hs = gpool.pool_hashrate_hs;
            s.sharechain_global_doa_hashrate_hs = gpool.doa_hashrate_hs;
            s.sharechain_global_doa_frac = gpool.doa_frac_of_pool;
        }
        s.miner_rows = stratum.getWorkerUiRows();
        // Те же данные, что и ShareTracker::getGlobalMinerStats (внутри — estimate_sharechain_miner_hashrates).
        s.sharechain_miner_rows = estimate_sharechain_miner_hashrates(share_tracker, share_tracker.best_share_hash(), net);
        // Python-compatible fallback: if global sharechain rate is unavailable, derive it from 1h miner rows.
        // This keeps /stats and UI populated when share windows are valid but the direct estimator returns empty.
        if (!(s.sharechain_global_pool_hashrate_hs > 0.0) || !std::isfinite(s.sharechain_global_pool_hashrate_hs)) {
            double sum_1h = 0.0;
            for (const auto& r : s.sharechain_miner_rows) {
                if (std::isfinite(r.hashrate_1h_hs) && r.hashrate_1h_hs > 0.0)
                    sum_1h += r.hashrate_1h_hs;
            }
            if (sum_1h > 0.0) {
                s.sharechain_global_pool_hashrate_hs = sum_1h;
                if (!(s.sharechain_global_doa_hashrate_hs >= 0.0) || !std::isfinite(s.sharechain_global_doa_hashrate_hs))
                    s.sharechain_global_doa_hashrate_hs = 0.0;
                if (!(s.sharechain_global_doa_frac >= 0.0) || !std::isfinite(s.sharechain_global_doa_frac))
                    s.sharechain_global_doa_frac = 0.0;
            }
        }
        s.stratum_accepted_shares_total = stratum.getStratumAcceptedSharesTotal();
        s.stratum_rejected_shares_total = stratum.getStratumRejectedSharesTotal();
        s.p2p_peers = p2p.peerCount();
        s.p2p_peers_in = p2p.peerCountIn();
        s.p2p_peers_out = p2p.peerCountOut();
        s.p2p_peer_sockets_in = p2p.peerSocketCountIn();
        s.p2p_peer_sockets_out = p2p.peerSocketCountOut();
        {
            const auto sch = p2p.getSchedulerStats();
            s.scheduler_queue_depth = sch.queue_depth;
            s.scheduler_pending_requests = sch.pending_requests;
            s.scheduler_backfill_sent = sch.backfill_sent;
            s.scheduler_backfill_success = sch.backfill_success;
            s.scheduler_ingest_queue_depth = static_cast<uint64_t>(p2p.getIngestQueueSize());
            const auto ph = p2p.getPeerScoreHistogram();
            s.peers_active = ph.active;
            s.peer_score_0_25 = ph.buckets[0];
            s.peer_score_25_50 = ph.buckets[1];
            s.peer_score_50_75 = ph.buckets[2];
            s.peer_score_75_100 = ph.buckets[3];
        }
        s.sharechain_orphan_ratio = share_tracker.getOrphanRatio();
        s.sharechain_best_depth = static_cast<uint64_t>(share_tracker.getBestDepth());
        s.sharechain_depth_growth_rate = share_tracker.getDepthGrowthRate();
        /* Do not log on every HTTP /stats build — floods journal and slows responses when P2POOL_OBSERVABILITY=1. */
        static std::chrono::steady_clock::time_point last_observe_log{};
        const auto now_ob = std::chrono::steady_clock::now();
        if (std::chrono::duration_cast<std::chrono::seconds>(now_ob - last_observe_log).count() >= 15) {
            last_observe_log = now_ob;
            std::cerr << "[OBSERVE] queue_depth=" << s.scheduler_queue_depth
                      << " pending=" << s.scheduler_pending_requests
                      << " backfill_sent=" << s.scheduler_backfill_sent
                      << " success=" << s.scheduler_backfill_success << '\n';
            std::cerr << "[OBSERVE] orphan_ratio=" << s.sharechain_orphan_ratio
                      << " best_depth=" << s.sharechain_best_depth
                      << " growth=" << s.sharechain_depth_growth_rate << "/s\n";
        }
        s.uptime_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - start_time).count();
        s.daemon_synced = daemon_synced_cache.load();
        {
            std::lock_guard<std::mutex> lock(daemon_hint_mutex);
            s.daemon_sync_hint = daemon_hint_cache;
        }
        return s;
    });
    web.setShareJson([&share_tracker, &recent_data, &share_wire_cache_mutex, &share_wire_cache, net](const std::string& hash_hex) -> std::string {
        auto append_explorer_json = [&](std::ostringstream& os, const std::vector<uint8_t>& wire) {
            ShareWireExplorerInfo ex;
            bool full = share_wire_fill_explorer_info(wire.data(), wire.size(), net->identifier.data(), ex,
                                                      net->p2pool_segwit_activation_version);
            bool partial = false;
            if (!full) {
                partial = share_wire_extract_min_header_info(wire.data(), wire.size(), ex);
                if (!partial) return;
            }
            std::ostringstream dbuf;
            dbuf << std::setprecision(16) << ex.network_difficulty;
            os << ",\"header_version\":" << ex.version
               << ",\"header_prev_block_hex\":\"" << ex.prev_block_hex << "\""
               << ",\"merkle_root_hex\":\"" << ex.merkle_root_hex << "\""
               << ",\"header_bits_compact\":" << ex.bits_compact
               << ",\"header_nonce\":" << ex.header_nonce
               << ",\"network_difficulty\":" << dbuf.str()
               << ",\"explorer_parse_mode\":\"" << (full ? "full" : "min_header_fallback") << "\"";
        };
        auto is_hex64 = [](const std::string& s) {
            if (s.size() != 64) return false;
            for (char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
            return true;
        };
        if (!is_hex64(hash_hex)) return "{\"found\":false,\"error\":\"invalid_hash\"}";
        uint256_t h = uint256_from_hex(hash_hex);
        StoredShare sh;
        std::string resolved_by = "share_hash";
        if (!share_tracker.get(h, sh)) {
            // Fallback: URL may contain block hash (as in classic Python share page links).
            for (const auto& kv : share_tracker.snapshot()) {
                const auto& wire = kv.second;
                auto hb = share_header_80_and_bits_from_wire(wire.data(), wire.size(), net->identifier.data(),
                                                             net->p2pool_segwit_activation_version);
                if (!hb || hb->first.size() != 80) continue;
                uint256_t bh = pow_hash(net->pow_algo, hb->first.data());
                if (bh == h) {
                    sh = wire;
                    resolved_by = "block_hash";
                    break;
                }
            }
            if (sh.empty()) {
                std::vector<uint8_t> raw_wire;
                {
                    std::lock_guard<std::mutex> lock(share_wire_cache_mutex);
                    auto it = share_wire_cache.find(hash_hex);
                    if (it != share_wire_cache.end()) raw_wire = it->second;
                }
                if (!raw_wire.empty()) {
                    uint32_t ts2 = 0;
                    (void)share_wire_extract_min_header_timestamp(raw_wire.data(), raw_wire.size(), &ts2);
                    uint32_t max_bits2 = 0;
                    bool have_max_bits2 = share_wire_extract_max_bits_compact(
                        raw_wire.data(), raw_wire.size(), &max_bits2, net->p2pool_segwit_activation_version);
                    std::ostringstream o2;
                    o2 << "{\"found\":true,\"hash\":\"" << hash_hex
                       << "\",\"resolved_by\":\"observed_wire\""
                       << ",\"wire_size\":" << raw_wire.size()
                       << ",\"timestamp\":" << ts2
                       << ",\"max_bits_compact\":" << (have_max_bits2 ? std::to_string(max_bits2) : "null");
                    append_explorer_json(o2, raw_wire);
                    o2 << "}";
                    return o2.str();
                }
                if (recent_data.hasShare(hash_hex)) {
                    return "{\"found\":true,\"hash\":\"" + hash_hex +
                           "\",\"resolved_by\":\"recent_share_index\",\"wire_size\":null,\"timestamp\":0,\"max_bits_compact\":null}";
                }
                return "{\"found\":false,\"hash\":\"" + hash_hex + "\"}";
            }
        }

        ShareChainMeta meta{};
        bool have_meta = share_tracker.get_meta(h, meta);
        uint32_t ts = 0;
        (void)share_wire_extract_min_header_timestamp(sh.data(), sh.size(), &ts);
        uint32_t max_bits = 0;
        bool have_max_bits =
            share_wire_extract_max_bits_compact(sh.data(), sh.size(), &max_bits, net->p2pool_segwit_activation_version);

        std::ostringstream o;
        o << "{\"found\":true"
          << ",\"hash\":\"" << hash_hex << "\""
          << ",\"wire_size\":" << sh.size()
          << ",\"resolved_by\":\"" << resolved_by << "\""
          << ",\"timestamp\":" << ts
          << ",\"max_bits_compact\":" << (have_max_bits ? std::to_string(max_bits) : "null");
        if (have_meta) {
            std::ostringstream abs_hex;
            abs_hex << std::hex;
            for (int i = 15; i >= 0; --i) {
                abs_hex.width(2);
                abs_hex.fill('0');
                abs_hex << static_cast<int>(meta.abswork[i]);
            }
            o << ",\"previous_share_hash\":\"" << uint256_to_hex(meta.previous_share_hash) << "\""
              << ",\"stale_info\":" << static_cast<int>(meta.stale_info)
              << ",\"abswork_hex\":\"" << abs_hex.str() << "\"";
        }
        append_explorer_json(o, sh);
        o << "}";
        return o.str();
    });
    web.setWebExplorerJson([&share_tracker, &recent_data](const std::string& logical_path) -> std::string {
        if (logical_path == "/web/best_share_hash") return share_tracker_web_best_share_hash_json(share_tracker);
        if (logical_path == "/web/heads") return share_tracker_web_heads_json(share_tracker);
        if (logical_path == "/web/verified_heads") return share_tracker_web_verified_heads_json(share_tracker);
        if (logical_path == "/web/tails") return share_tracker_web_tails_json(share_tracker);
        if (logical_path == "/web/verified_tails") return share_tracker_web_verified_tails_json(share_tracker);
        if (logical_path == "/web/my_share_hashes50") return recent_data.mySubmittedSharesJson(50);
        if (logical_path == "/web/my_share_hashes") return recent_data.mySubmittedSharesJson(500);
        return {};
    });
    web.setPeerAddressesJson([&p2p]() { return p2p.peerAddressesSpaceSeparated(); });
    web.setDebugSharechainJson([&share_tracker, net]() { return build_debug_sharechain_json(share_tracker, *net); });
    web.setDebugPayoutsJson([&share_tracker, net, &stratum](int pplns_window) {
        return build_debug_payouts_json(share_tracker, *net, stratum.getLastTemplateBitsCompact(),
                                        stratum.getLastCoinbaseValueSats(), 1, pplns_window);
    });
    web.setDebugConfigJson([net, p2p_port, stratum_port, web_port]() {
        return build_debug_config_json(*net, p2p_port, stratum_port, web_port);
    });
    web.warmupStatsCache();

    unsigned stratum_io_threads = std::thread::hardware_concurrency();
    if (stratum_io_threads < 4u) stratum_io_threads = 4u;
    if (const char* te = std::getenv("P2POOL_STRATUM_IO_THREADS")) {
        const int v = std::atoi(te);
        if (v > 0) stratum_io_threads = static_cast<unsigned>(v);
    }
    size_t stratum_accept_queue = 0;
    if (const char* qe = std::getenv("P2POOL_STRATUM_ACCEPT_QUEUE")) {
        const int v = std::atoi(qe);
        if (v > 0) stratum_accept_queue = static_cast<size_t>(v);
    }
    ThreadPool stratum_handler_pool(stratum_io_threads, stratum_accept_queue);
    std::cerr << "Stratum I/O pool: threads=" << stratum_io_threads
              << " max_queued=" << (stratum_accept_queue ? std::to_string(stratum_accept_queue) : std::string("unlimited"))
              << std::endl;

    unsigned web_io_threads = std::thread::hardware_concurrency();
    if (web_io_threads < 4u) web_io_threads = 4u;
    if (const char* we = std::getenv("P2POOL_WEB_IO_THREADS")) {
        const int v = std::atoi(we);
        if (v > 0) web_io_threads = static_cast<unsigned>(v);
    }
    size_t web_accept_queue = 0;
    if (const char* wq = std::getenv("P2POOL_WEB_ACCEPT_QUEUE")) {
        const int v = std::atoi(wq);
        if (v > 0) web_accept_queue = static_cast<size_t>(v);
    }
    std::unique_ptr<ThreadPool> web_handler_pool;
    if (split_http_stratum) {
        web_handler_pool = std::make_unique<ThreadPool>(web_io_threads, web_accept_queue);
        std::cerr << "Web I/O pool: threads=" << web_io_threads
                  << " max_queued=" << (web_accept_queue ? std::to_string(web_accept_queue) : std::string("unlimited"))
                  << std::endl;
    }

    std::atomic<bool> stop_combined{false};
    auto combined_listener = [&]() {
        int combined_fd = -1;
#ifdef _WIN32
        combined_fd = socket(AF_INET, SOCK_STREAM, 0);
#else
        combined_fd = socket(AF_INET, SOCK_STREAM, 0);
#endif
        if (combined_fd < 0) { std::cerr << "Combined listener: socket failed" << std::endl; return; }
        int opt = 1;
        P2POOL_SETSOCKOPT(combined_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(stratum_port);
        if (bind(combined_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            std::cerr << "Combined listener: bind failed on port " << stratum_port << std::endl;
            p2pool_close_socket(combined_fd);
            return;
        }
        listen(combined_fd, 128);
        std::cout << "Stratum+Web on http://0.0.0.0:" << stratum_port << " (one port, like Python p2pool)" << std::endl;
        while (!stop_combined.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(combined_fd, &rfds);
            struct timeval tv {1, 0};
            if (select(combined_fd + 1, &rfds, nullptr, nullptr, &tv) <= 0 || !FD_ISSET(combined_fd, &rfds))
                continue;
            int client = accept(combined_fd, nullptr, nullptr);
            if (client < 0) continue;
            char peek[8];
            int n = recv(client, peek, sizeof(peek), MSG_PEEK);
            if (n <= 0) {
                p2pool_close_socket(client);
                continue;
            }
            bool is_http = (n >= 4 && peek[0] == 'G' && peek[1] == 'E' && peek[2] == 'T' && peek[3] == ' ')
                || (n >= 5 && peek[0] == 'P' && peek[1] == 'O' && peek[2] == 'S' && peek[3] == 'T' && peek[4] == ' ')
                || (n >= 5 && peek[0] == 'H' && peek[1] == 'E' && peek[2] == 'A' && peek[3] == 'D' && peek[4] == ' ')
                || (n >= 8 && peek[0] == 'O' && peek[1] == 'P' && peek[2] == 'T' && peek[3] == 'I' && peek[4] == 'O' && peek[5] == 'N' && peek[6] == 'S' && peek[7] == ' ');
            int fd = client;
            if (is_http)
                std::thread([&web, fd]() {
                    try {
                        web.handleOneConnection(fd);
                    } catch (const std::exception& e) {
                        std::cerr << "Web handler error: " << e.what() << std::endl;
                    } catch (...) {
                        std::cerr << "Web handler: unknown exception" << std::endl;
                    }
                    p2pool_close_socket(fd);
                }).detach();
            else {
                int one = 1;
                (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
                if (!stratum_handler_pool.tryPost([&stratum, fd]() {
                        try {
                            stratum.handleStratumTcpClient(fd);
                        } catch (const std::exception& e) {
                            std::cerr << "Stratum handler error: " << e.what() << std::endl;
                        } catch (...) {
                            std::cerr << "Stratum handler: unknown exception" << std::endl;
                        }
                        p2pool_close_socket(fd);
                    })) {
                    std::cerr << "Stratum: handler queue full (raise P2POOL_STRATUM_ACCEPT_QUEUE or "
                                 "P2POOL_STRATUM_IO_THREADS); closing peer\n";
                    p2pool_close_socket(fd);
                }
            }
        }
        if (combined_fd >= 0) p2pool_close_socket(combined_fd);
    };

    auto stratum_only_listener = [&]() {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            std::cerr << "Stratum listener: socket failed" << std::endl;
            return;
        }
        int opt = 1;
        P2POOL_SETSOCKOPT(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(stratum_port);
        if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            std::cerr << "Stratum listener: bind failed on port " << stratum_port << std::endl;
            p2pool_close_socket(fd);
            return;
        }
        listen(fd, 1024);
        std::cout << "Stratum (mining) on tcp://0.0.0.0:" << stratum_port << " (split from Web UI)" << std::endl;
        while (!stop_combined.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(fd, &rfds);
            struct timeval tv {1, 0};
            if (select(fd + 1, &rfds, nullptr, nullptr, &tv) <= 0 || !FD_ISSET(fd, &rfds))
                continue;
            int client = accept(fd, nullptr, nullptr);
            if (client < 0) continue;
            int one = 1;
            (void)setsockopt(client, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
            if (!stratum_handler_pool.tryPost([&stratum, client]() {
                    try {
                        stratum.handleStratumTcpClient(client);
                    } catch (const std::exception& e) {
                        std::cerr << "Stratum handler error: " << e.what() << std::endl;
                    } catch (...) {
                        std::cerr << "Stratum handler: unknown exception" << std::endl;
                    }
                    p2pool_close_socket(client);
                })) {
                std::cerr << "Stratum: handler queue full; closing peer\n";
                p2pool_close_socket(client);
            }
        }
        p2pool_close_socket(fd);
    };

    auto web_only_listener = [&]() {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            std::cerr << "Web listener: socket failed" << std::endl;
            return;
        }
        int opt = 1;
        P2POOL_SETSOCKOPT(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(web_port);
        if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            std::cerr << "Web listener: bind failed on port " << web_port << std::endl;
            p2pool_close_socket(fd);
            return;
        }
        listen(fd, 512);
        std::cout << "Web UI on http://0.0.0.0:" << web_port << " (split from Stratum)" << std::endl;
        ThreadPool* pool = web_handler_pool.get();
        while (!stop_combined.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(fd, &rfds);
            struct timeval tv {1, 0};
            if (select(fd + 1, &rfds, nullptr, nullptr, &tv) <= 0 || !FD_ISSET(fd, &rfds))
                continue;
            int client = accept(fd, nullptr, nullptr);
            if (client < 0) continue;
            if (!pool->tryPost([&web, client]() {
                    try {
                        web.handleOneConnection(client);
                    } catch (const std::exception& e) {
                        std::cerr << "Web handler error: " << e.what() << std::endl;
                    } catch (...) {
                        std::cerr << "Web handler: unknown exception" << std::endl;
                    }
                    p2pool_close_socket(client);
                })) {
                std::cerr << "Web: handler queue full (raise P2POOL_WEB_ACCEPT_QUEUE or P2POOL_WEB_IO_THREADS); closing client\n";
                p2pool_close_socket(client);
            }
        }
        p2pool_close_socket(fd);
    };

    std::optional<std::thread> stratum_net_thread;
    std::thread web_net_thread;
    if (split_http_stratum) {
#if P2POOL_MAIN_HAS_ASIO
        if (!stratum_use_asio)
#endif
        {
            stratum_net_thread.emplace(stratum_only_listener);
        }
        web_net_thread = std::thread(web_only_listener);
    } else {
        stratum_net_thread.emplace(combined_listener);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    std::cout << "Network: " << net->name << " | Testing RPC connection..." << std::endl;
    std::optional<int> block_count;
    while (true) {
        block_count = rpc.getBlockCount();
        if (block_count) break;
        std::cerr << "RPC not ready (" << net->name << "d loading/syncing?), retrying in 10s..." << std::endl;
        std::this_thread::sleep_for(std::chrono::seconds(10));
    }
    std::cout << "Connected! Block count: " << *block_count << std::endl;
    { std::lock_guard<std::mutex> lock(job_mutex); job_id_cached = "waiting"; }

    // Start P2P listener early so we accept inbound and can exchange with bootstrap peers while waiting for job
    std::thread p2p_thread([&p2p]() { p2p.run(); });
    std::this_thread::sleep_for(std::chrono::seconds(1));

    std::optional<StratumJob> job_opt;
    double last_job_fetch_ms = -1.0;
    {
        const auto t_job0 = std::chrono::steady_clock::now();
        job_opt = work_builder.fetchJob();
        const auto t_job1 = std::chrono::steady_clock::now();
        if (job_opt)
            last_job_fetch_ms = std::chrono::duration<double, std::milli>(t_job1 - t_job0).count();
        if (!job_opt) {
            std::cerr << "No block template yet (wait for " << net->name << "d to finish syncing). Web UI is up, retrying every 10s..." << std::endl;
            while (!job_opt) {
                std::this_thread::sleep_for(std::chrono::seconds(10));
                const auto t0w = std::chrono::steady_clock::now();
                job_opt = work_builder.fetchJob();
                const auto t1w = std::chrono::steady_clock::now();
                if (job_opt)
                    last_job_fetch_ms = std::chrono::duration<double, std::milli>(t1w - t0w).count();
                if (!job_opt) std::cerr << "Still waiting for block template..." << std::endl;
            }
        }
    }
    std::cout << "Got job: height=" << job_opt->job_id << " coinb1=" << job_opt->coinb1.substr(0, 16) << "..." << std::endl;

    stratum.setJob(*job_opt);
    block_height = static_cast<int>(strtol(job_opt->job_id.c_str(), nullptr, 16));
    { std::lock_guard<std::mutex> lock(job_mutex); job_id_cached = job_opt->job_id; }

    {
        MetricsHistory::Sample s0;
        s0.unix_time = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        s0.gbt_ms = last_job_fetch_ms;
        s0.rpc_gbt_ms = work_builder.lastRpcGetBlockTemplateMs();
        s0.rss_mb = currentRssMb();
        s0.p2p_total = p2p.peerCount();
        s0.stratum_authorized = stratum.authorizedSessionCount();
        metrics_history.record(s0);
    }

    if (split_http_stratum)
        std::cout << "p2pool [" << net->name << "] running. Stratum " << stratum_port << " Web " << web_port << " P2P "
                  << p2p_port << std::endl;
    else
        std::cout << "p2pool [" << net->name << "] running. Stratum+Web " << stratum_port << " P2P " << p2p_port << std::endl;

    std::atomic<bool> stop{false};
    std::thread poll_thread([&]() {
        auto last_snapshot_write = std::chrono::steady_clock::now();
        const int snap_every_sec = shareSnapshotIntervalSec();
        const double rss_limit_mb = maxRssMbLimit();
        while (!stop) {
            std::this_thread::sleep_for(std::chrono::seconds(15));
            const uint32_t live_sessions = stratum.authorizedSessionCount();
            const uint32_t live_connections = stratum.connectionCount();
            std::optional<StratumJob> j;
            double gbt_ms = -1.0;
            // Avoid heavy job rebuild work while pool is idle (no miners connected).
            if (live_sessions > 0 || live_connections > 0) {
                const auto t0 = std::chrono::steady_clock::now();
                j = work_builder.fetchJob();
                const auto t1 = std::chrono::steady_clock::now();
                gbt_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
            }
            MetricsHistory::Sample sample;
            sample.unix_time = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            sample.gbt_ms = j ? gbt_ms : -1.0;
            sample.rpc_gbt_ms = work_builder.lastRpcGetBlockTemplateMs();
            sample.rss_mb = currentRssMb();
            sample.p2p_total = p2p.peerCount();
            sample.stratum_authorized = live_sessions;
            metrics_history.record(sample);
            if (rss_limit_mb > 0.0 && sample.rss_mb > rss_limit_mb) {
                std::cerr << "[GUARD] RSS limit exceeded: rss_mb=" << sample.rss_mb
                          << " limit_mb=" << rss_limit_mb << ". Exiting for clean restart.\n";
                std::quick_exit(2);
            }
            if (j) {
                stratum.setJob(*j);
                { std::lock_guard<std::mutex> lock(job_mutex); job_id_cached = j->job_id; }
                block_height = static_cast<int>(strtol(j->job_id.c_str(), nullptr, 16));
            }
            if (!share_snapshot_file.empty()) {
                const auto now = std::chrono::steady_clock::now();
                if (std::chrono::duration_cast<std::chrono::seconds>(now - last_snapshot_write).count() >= snap_every_sec) {
                    if (writeShareSnapshot(share_snapshot_file, share_tracker)) {
                        std::cerr << "[SNAPSHOT] saved shares=" << share_tracker.size()
                                  << " to " << share_snapshot_file << '\n';
                    }
                    last_snapshot_write = now;
                }
            }
        }
    });
    poll_thread.detach();

    // Держим процесс живым: ждём поток(и) приёма соединений
    if (split_http_stratum && web_net_thread.joinable())
        web_net_thread.join();
    if (stratum_net_thread && stratum_net_thread->joinable())
        stratum_net_thread->join();
    return 0;
}
