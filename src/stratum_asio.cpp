#include "p2pool/stratum_asio.hpp"

#include <asio/post.hpp>
#include <asio/read_until.hpp>
#include <asio/write.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <random>
#include <utility>

using json = nlohmann::json;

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

std::string hex_encode4(const std::string& bin)
{
	static const char* h = "0123456789abcdef";
	std::string out;
	out.reserve(bin.size() * 2);
	for (unsigned char c : bin) {
		out += h[c >> 4];
		out += h[c & 0xf];
	}
	return out;
}

std::string random_extranonce1_bin()
{
	std::string en1(4, '\0');
	std::random_device rd;
	std::mt19937 gen(rd());
	std::uniform_int_distribution<unsigned> dist(0, 255);
	for (int i = 0; i < 4; ++i)
		en1[i] = static_cast<char>(dist(gen));
	return en1;
}

bool parse_fixed_diff_hint(const std::string& text, double& out_diff)
{
	const size_t plus = text.rfind('+');
	if (plus == std::string::npos || plus + 1 >= text.size())
		return false;
	const std::string tail = text.substr(plus + 1);
	for (char c : tail) {
		if ((c >= '0' && c <= '9') || c == '.')
			continue;
		return false;
	}
	const double d = std::atof(tail.c_str());
	if (!(d > 0.0) || !std::isfinite(d))
		return false;
	out_diff = d;
	return true;
}

bool is_hex_string(const std::string& s)
{
	if (s.empty() || (s.size() & 1u))
		return false;
	for (unsigned char c : s) {
		if (std::isxdigit(static_cast<int>(c)) == 0)
			return false;
	}
	return true;
}

} // namespace

class StratumAsioServer::Session {
public:
	enum class State { INIT, SUBSCRIBE, AUTHORIZED, ACTIVE };

	Session(StratumAsioServer* server, asio::ip::tcp::socket socket)
		: server_(server)
		, socket_(std::move(socket))
	{
	}

	void start()
	{
		state_ = State::INIT;
		do_read();
	}

	State state() const { return state_; }

	void send_json(const json& j)
	{
		enqueue_write(j.dump() + "\n");
	}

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
	void send_line_sync(const std::string& line)
	{
		asio::error_code ec;
		asio::write(socket_, asio::buffer(line), ec);
		(void)ec;
	}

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

		std::string line = read_buf_;
		read_buf_.clear();
		while (!line.empty() && (line.back() == '\n' || line.back() == '\r'))
			line.pop_back();

		json j;
		try {
			j = json::parse(line);
		} catch (const json::exception&) {
			json err;
			err["id"] = nullptr;
			err["error"] = "parse error";
			send_line_sync(err.dump() + "\n");
			server_->request_detach(this);
			return;
		}

		process_message(std::move(j));
		do_read();
	}

	void process_message(json j)
	{
		const std::string method = j.value("method", "");
		json response;
		response["jsonrpc"] = "2.0";
		if (j.contains("id"))
			response["id"] = j["id"];
		else
			response["id"] = nullptr;

		if (method.empty()) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}

		if (method != "mining.subscribe" && method != "mining.authorize" && method != "mining.submit") {
			response["error"] = "method not found";
			send_json(response);
			return;
		}

		if (!j.contains("params") || !j["params"].is_array()) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}
		const json& params = j["params"];

		if (method == "mining.subscribe")
			handle_subscribe(std::move(response), params);
		else if (method == "mining.authorize")
			handle_authorize(std::move(response), params);
		else
			handle_submit(std::move(response), params);
	}

	void handle_subscribe(json response, const json& params)
	{
		if (state_ != State::INIT) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}
		if (params.empty() || !params[0].is_string()) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}

		extranonce1_bin_ = random_extranonce1_bin();
		session_id_ = hex_encode4(extranonce1_bin_);
		difficulty_ = server_->clamp_share_difficulty(server_->share_difficulty_);

		json pair_sd = json::array({"mining.set_difficulty", "p2pool_sd"});
		json pair_nt = json::array({"mining.notify", "p2pool_nt"});
		json pairs_row = json::array({pair_sd, pair_nt});
		json result = json::array({pairs_row, session_id_, extranonce2_bytes_});
		response["result"] = result;
		state_ = State::SUBSCRIBE;
		send_json(response);
	}

	void handle_authorize(json response, const json& params)
	{
		if (state_ != State::SUBSCRIBE) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}
		if (params.size() < 2 || !params[0].is_string() || !params[1].is_string()) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}

		worker_name_ = params[0].get<std::string>();
		const std::string& pass = params[1].get<std::string>();
		difficulty_ = server_->clamp_share_difficulty(server_->share_difficulty_);
		double fixed_hint = 0.0;
		if (parse_fixed_diff_hint(worker_name_, fixed_hint) || parse_fixed_diff_hint(pass, fixed_hint))
			difficulty_ = server_->clamp_share_difficulty(fixed_hint);

		state_ = State::AUTHORIZED;
		response["result"] = true;
		send_json(response);
		server_->set_difficulty(*this, difficulty_);
	}

	void handle_submit(json response, const json& params)
	{
		if (state_ != State::AUTHORIZED) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}
		if (params.size() < 5 || !params[0].is_string() || !params[1].is_string() || !params[2].is_string()
			|| !params[3].is_string() || !params[4].is_string()) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}

		last_submit_worker_ = params[0].get<std::string>();
		last_submit_job_id_ = params[1].get<std::string>();
		last_submit_extranonce2_ = params[2].get<std::string>();
		last_submit_ntime_ = params[3].get<std::string>();
		last_submit_nonce_ = params[4].get<std::string>();
		if (params.size() >= 6 && params[5].is_string())
			last_submit_version_ = params[5].get<std::string>();
		else
			last_submit_version_.clear();

		if (!is_hex_string(last_submit_extranonce2_) || !is_hex_string(last_submit_ntime_)
			|| !is_hex_string(last_submit_nonce_)) {
			response["error"] = "invalid params";
			send_json(response);
			return;
		}

		// Stage 4: validate via SubmitHandler on worker_pool_; response must follow real result.
		Session* self = this;
		asio::post(server_->worker_pool_, [self]() {
			(void)self;
			// placeholder — heavy work will run here
		});

		response["result"] = true;
		send_json(response);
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
	State state_{State::INIT};
	std::string worker_name_;
	double difficulty_{1.0};
	std::string session_id_;
	std::string extranonce1_bin_;
	static constexpr int extranonce2_bytes_ = 4;
	std::string read_buf_;
	std::deque<std::string> write_queue_;
	bool write_in_progress_{false};

	friend class StratumAsioServer;

	std::string last_submit_worker_;
	std::string last_submit_job_id_;
	std::string last_submit_extranonce2_;
	std::string last_submit_ntime_;
	std::string last_submit_nonce_;
	std::string last_submit_version_;
};

StratumAsioServer::StratumAsioServer(uint16_t port, SubmitHandler submit_handler, double share_difficulty)
	: io_context_()
	, worker_pool_(default_worker_threads())
	, acceptor_(io_context_, asio::ip::tcp::endpoint(asio::ip::tcp::v4(), port))
	, submit_handler_(std::move(submit_handler))
	, port_(port)
	, share_difficulty_((share_difficulty > 0.0 && share_difficulty <= 1e12) ? share_difficulty : 1.0)
{
}

StratumAsioServer::~StratumAsioServer()
{
	stop();
}

double StratumAsioServer::clamp_share_difficulty(double difficulty) const
{
	if (!std::isfinite(difficulty) || difficulty <= 0.0)
		return 1.0;
	double d = difficulty;
	double vmin = 1e-6;
	double vmax = 1e12;
	if (const char* e = std::getenv("P2POOL_VARDIFF_MIN")) {
		const double v = std::atof(e);
		if (std::isfinite(v) && v > 0.0)
			vmin = v;
	}
	if (const char* e = std::getenv("P2POOL_VARDIFF_MAX")) {
		const double v = std::atof(e);
		if (std::isfinite(v) && v > 0.0)
			vmax = v;
	}
	if (d < vmin)
		d = vmin;
	if (d > vmax)
		d = vmax;
	return d;
}

void StratumAsioServer::set_difficulty(StratumAsioServer::Session& session, double difficulty)
{
	session.difficulty_ = difficulty;
	json msg;
	msg["id"] = nullptr;
	msg["jsonrpc"] = "2.0";
	msg["method"] = "mining.set_difficulty";
	msg["params"] = json::array({difficulty});
	session.send_json(msg);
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
			if (s->state() == Session::State::INIT)
				continue;
			s->enqueue_write(std::string(line));
		}
	});
}

} // namespace p2pool
