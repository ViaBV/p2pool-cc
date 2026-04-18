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
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace p2pool {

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
	/** Same contract as StratumServer::setJob (mining.notify broadcast uses broadcast_job separately). */
	void setJob(const StratumJob& job);
	/** JSON-RPC line(s) for mining.notify; broadcast to subscribed sessions (not INIT). Thread-safe. */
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

private:
	void do_accept();
	void detach_session_on_ioc(Session* raw);
	void request_detach(Session* raw);
	double clamp_share_difficulty(double difficulty) const;
	double clamp_difficulty_compat(double difficulty) const;
	double ema_interval_floor_sec() const;

	asio::io_context io_context_;
	asio::thread_pool worker_pool_;
	asio::ip::tcp::acceptor acceptor_;
	std::mutex sessions_mutex_;
	std::vector<std::shared_ptr<Session>> sessions_;
	SubmitHandler submit_handler_;
	const uint16_t port_{0};
	double share_difficulty_{1.0};

	std::mutex job_mutex_;
	StratumJob current_job_;
	std::unordered_map<std::string, StratumJob> job_map_;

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
