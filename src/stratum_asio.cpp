#include "p2pool/stratum_asio.hpp"

#include <asio/post.hpp>
#include <asio/read_until.hpp>
#include <asio/write.hpp>

#include <algorithm>
#include <deque>
#include <iostream>
#include <utility>

namespace p2pool {

namespace {

unsigned default_worker_threads()
{
	const unsigned hc = std::thread::hardware_concurrency();
	return (hc == 0) ? 4u : std::max(2u, hc);
}

std::string ensure_line(std::string line)
{
	if (line.empty() || line.back() != '\n')
		line.push_back('\n');
	return line;
}

} // namespace

class StratumAsioServer::Session {
public:
	enum class State { SUBSCRIBE, AUTHORIZED, ACTIVE };

	Session(StratumAsioServer* server, asio::ip::tcp::socket socket)
		: server_(server)
		, socket_(std::move(socket))
	{
	}

	void start()
	{
		// Skeleton: treat connection as ACTIVE so broadcast_job reaches raw TCP testers (e.g. nc).
		state_ = State::ACTIVE;
		do_read();
	}

	State state() const { return state_; }

	void close_socket()
	{
		asio::error_code ec;
		socket_.shutdown(asio::ip::tcp::socket::shutdown_both, ec);
		socket_.close(ec);
	}

	/** Call only from io_context_ thread. */
	void enqueue_write(std::string line)
	{
		const bool idle = !write_in_progress_;
		write_queue_.push_back(std::move(line));
		if (idle)
			do_write();
	}

private:
	void do_read()
	{
		asio::async_read_until(socket_, asio::dynamic_buffer(read_buf_), '\n',
			[this](const asio::error_code& ec, std::size_t) { handle_read(ec); });
	}

	void handle_read(const asio::error_code& ec)
	{
		if (ec) {
			server_->request_detach(this);
			return;
		}
		read_buf_.clear();
		// Later: parse Stratum, drive SUBSCRIBE → AUTHORIZED → ACTIVE, post mining.submit to worker_pool_.
		do_read();
	}

	void do_write()
	{
		if (write_queue_.empty()) {
			write_in_progress_ = false;
			return;
		}
		write_in_progress_ = true;
		auto chunk = std::make_shared<std::string>(std::move(write_queue_.front()));
		write_queue_.pop_front();
		asio::async_write(socket_, asio::buffer(*chunk),
			[this, chunk](const asio::error_code& ec, std::size_t) {
				handle_write(ec);
			});
	}

	void handle_write(const asio::error_code& ec)
	{
		if (ec) {
			server_->request_detach(this);
			return;
		}
		do_write();
	}

	StratumAsioServer* server_{nullptr};
	asio::ip::tcp::socket socket_;
	State state_{State::SUBSCRIBE};
	std::string worker_name_;
	double difficulty_{1.0};
	std::string session_id_;
	std::string read_buf_;
	std::deque<std::string> write_queue_;
	bool write_in_progress_{false};
};

StratumAsioServer::StratumAsioServer(uint16_t port, SubmitHandler submit_handler)
	: io_context_()
	, worker_pool_(default_worker_threads())
	, acceptor_(io_context_, asio::ip::tcp::endpoint(asio::ip::tcp::v4(), port))
	, submit_handler_(std::move(submit_handler))
	, port_(port)
{
}

StratumAsioServer::~StratumAsioServer()
{
	stop();
}

void StratumAsioServer::start()
{
	if (running_.exchange(true))
		return;
	do_accept();
	io_thread_ = std::thread([this] {
		io_context_.run();
	});
}

void StratumAsioServer::do_accept()
{
	auto incoming = std::make_shared<asio::ip::tcp::socket>(io_context_);
	acceptor_.async_accept(*incoming, [this, incoming](const asio::error_code& ec) {
		if (!running_.load())
			return;
		if (ec) {
			if (ec != asio::error::operation_aborted)
				std::cerr << "[stratum-asio] accept: " << ec.message() << '\n';
			return;
		}
		std::unique_ptr<Session> session =
			std::make_unique<Session>(this, std::move(*incoming));
		Session* raw = session.get();
		{
			std::lock_guard<std::mutex> lock(sessions_mutex_);
			sessions_.push_back(std::move(session));
		}
		raw->start();
		do_accept();
	});
}

void StratumAsioServer::request_detach(Session* raw)
{
	asio::post(io_context_, [this, raw]() {
		detach_session_on_ioc(raw);
	});
}

void StratumAsioServer::detach_session_on_ioc(Session* raw)
{
	std::lock_guard<std::mutex> lock(sessions_mutex_);
	const auto it = std::find_if(sessions_.begin(), sessions_.end(),
		[raw](const std::unique_ptr<Session>& p) { return p.get() == raw; });
	if (it == sessions_.end())
		return;
	std::unique_ptr<Session> hold = std::move(*it);
	sessions_.erase(it);
	(void)hold;
}

void StratumAsioServer::stop()
{
	const bool was_running = running_.exchange(false);
	if (was_running) {
		asio::post(io_context_, [this]() {
			asio::error_code ec;
			acceptor_.cancel(ec);
			acceptor_.close(ec);
			std::lock_guard<std::mutex> lock(sessions_mutex_);
			for (auto& s : sessions_)
				s->close_socket();
			sessions_.clear();
		});
		io_context_.stop();
		if (io_thread_.joinable())
			io_thread_.join();
	} else {
		asio::error_code ec;
		acceptor_.close(ec);
		std::lock_guard<std::mutex> lock(sessions_mutex_);
		sessions_.clear();
	}

	std::call_once(worker_join_once_, [this]() {
		worker_pool_.join();
	});
}

void StratumAsioServer::broadcast_job(const std::string& job_json)
{
	std::string line = ensure_line(job_json);
	asio::post(io_context_, [this, line = std::move(line)]() mutable {
		std::lock_guard<std::mutex> lock(sessions_mutex_);
		for (auto& s : sessions_) {
			if (s->state() != Session::State::ACTIVE)
				continue;
			s->enqueue_write(std::string(line));
		}
	});
}

} // namespace p2pool
