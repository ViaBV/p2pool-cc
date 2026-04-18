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
public:
	StratumAsioServer(uint16_t port, SubmitHandler submit_handler);
	~StratumAsioServer();

	StratumAsioServer(const StratumAsioServer&) = delete;
	StratumAsioServer& operator=(const StratumAsioServer&) = delete;

	void start();
	void stop();
	/** JSON-RPC line(s) for mining.notify; broadcast to sessions in ACTIVE state. Thread-safe. */
	void broadcast_job(const std::string& job_json);

private:
	class Session;
	friend class Session;

	void do_accept();
	/** Must run on io_context_ thread. Erases and destroys the session. */
	void detach_session_on_ioc(Session* raw);
	void request_detach(Session* raw);

	asio::io_context io_context_;
	asio::thread_pool worker_pool_;
	asio::ip::tcp::acceptor acceptor_;
	std::mutex sessions_mutex_;
	std::vector<std::unique_ptr<Session>> sessions_;
	[[maybe_unused]] SubmitHandler submit_handler_;
	[[maybe_unused]] const uint16_t port_{0};

	std::atomic<bool> running_{false};
	std::thread io_thread_;
	std::once_flag worker_join_once_;
};

} // namespace p2pool
