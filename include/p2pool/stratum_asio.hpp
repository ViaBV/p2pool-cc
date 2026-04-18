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
	/** JSON-RPC line(s) for mining.notify; broadcast to subscribed sessions (not INIT). Thread-safe. */
	void broadcast_job(const std::string& job_json);

	/** Sends mining.set_difficulty to this session (JSON-RPC notification). I/O thread only. */
	void set_difficulty(Session& session, double difficulty);

private:
	void do_accept();
	/** Must run on io_context_ thread. Erases and destroys the session. */
	void detach_session_on_ioc(Session* raw);
	void request_detach(Session* raw);
	double clamp_share_difficulty(double difficulty) const;

	asio::io_context io_context_;
	asio::thread_pool worker_pool_;
	asio::ip::tcp::acceptor acceptor_;
	std::mutex sessions_mutex_;
	std::vector<std::unique_ptr<Session>> sessions_;
	[[maybe_unused]] SubmitHandler submit_handler_;
	const uint16_t port_{0};
	double share_difficulty_{1.0};

	std::atomic<bool> running_{false};
	std::thread io_thread_;
	std::once_flag worker_join_once_;
};

} // namespace p2pool
