#pragma once

#include "p2pool/stratum_server.hpp"

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/thread_pool.hpp>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace p2pool {

/** Snapshot for Web UI / diagnostics (sessions in mining.submit-ready state). */
struct StratumAsioStats {
	uint32_t active_sessions = 0;
	uint64_t accepted_shares_total = 0;
	uint64_t rejected_shares_total = 0;
};

/** Stratum listener on standalone Asio (Linux). Legacy thread-per-connection server stays separate. */
class StratumAsioServer {
	class Session;
	friend class Session;

public:
	/** @param share_difficulty initial mining.set_difficulty after authorize (same role as StratumServer). */
	StratumAsioServer(uint16_t port, SubmitHandler submit_handler, double share_difficulty = 1.0);
	~StratumAsioServer();

	StratumAsioServer(const StratumAsioServer&) = delete;
	StratumAsioServer& operator=(const StratumAsioServer&) = delete;

	void start();
	void stop();
	/** Updates template job + job id, syncs job to all sessions, builds mining.notify once and broadcasts. */
	void setJob(const StratumJob& job);
	/** Queue a full wire payload (e.g. mining.notify line). Thread-safe; handler runs on the I/O thread. */
	void broadcast_job(const std::string& job_json);

	/** After an accepted share: EMA / vardiff on the session; may send mining.set_difficulty. I/O thread only. */
	void on_share_accepted(Session& session);

	/** Sends mining.set_difficulty to this session (JSON-RPC notification). I/O thread only. */
	void set_difficulty(Session& session, double difficulty);

	uint64_t stratum_accepted_shares_total() const
	{
		return stratum_accepted_shares_total_.load(std::memory_order_relaxed);
	}
	uint64_t stratum_rejected_shares_total() const
	{
		return stratum_rejected_shares_total_.load(std::memory_order_relaxed);
	}
	uint64_t getStratumAcceptedSharesTotal() const { return stratum_accepted_shares_total(); }
	uint64_t getStratumRejectedSharesTotal() const { return stratum_rejected_shares_total(); }

	StratumAsioStats getStats() const;

	uint32_t connectionCount() const;
	/** Sessions after mining.authorize (includes not-yet-notified AUTHORIZED). */
	uint32_t authorizedSessionCount() const;
	std::vector<std::string> getWorkers() const;
	double getPoolHashrateEstimateHs() const;
	std::vector<StratumWorkerUiRow> getWorkerUiRows() const;
	bool vardiffEnabled() const { return vardiff_enabled_; }
	double vardiffTargetIntervalSec() const { return vardiff_target_interval_sec_; }
	unsigned extranonce2SubscribeBytes() const { return 4; }
	int64_t getLastCoinbaseValueSats() const;
	uint32_t getLastTemplateBitsCompact() const;

private:
	void do_accept();
	void detach_session_on_ioc(Session* raw);
	void request_detach(Session* raw);
	double clamp_share_difficulty(double difficulty) const;
	double clamp_difficulty_compat(double difficulty) const;
	double ema_interval_floor_sec() const;
	/** Must run on io_context_ thread (no nested post). */
	void broadcast_job_on_io(std::string line);

	asio::io_context io_context_;
	asio::thread_pool worker_pool_;
	asio::ip::tcp::acceptor acceptor_;
	mutable std::mutex sessions_mutex_;
	std::vector<std::shared_ptr<Session>> sessions_;
	SubmitHandler submit_handler_;
	const uint16_t port_{0};
	double share_difficulty_{1.0};

	mutable std::mutex job_mutex_;
	StratumJob current_job_;
	std::string current_job_id_;

	std::mutex submit_dedup_mutex_;
	std::unordered_set<std::string> recent_submit_keys_;

	std::atomic<uint64_t> stratum_accepted_shares_total_{0};
	std::atomic<uint64_t> stratum_rejected_shares_total_{0};

	bool vardiff_enabled_ = true;
	double vardiff_target_interval_sec_ = 15.0;
	double vardiff_min_diff_ = 0.0;
	double vardiff_max_diff_ = 500000.0;
	double vardiff_max_for_mrr_ = 4000000.0;
	double vardiff_force_start_diff_ = 0.0;

	std::atomic<bool> running_{false};
	std::thread io_thread_;
	std::once_flag worker_join_once_;
};

} // namespace p2pool
