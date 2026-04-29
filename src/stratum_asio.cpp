#include "p2pool/stratum_asio.hpp"

#include "p2pool/stratum_submit_shared.hpp"
#include "p2pool/stratum_user.hpp"

#include <asio/post.hpp>
#include <asio/read_until.hpp>
#include <asio/write.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <mutex>
#include <random>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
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

static constexpr double kMaxDiffChangeRatio = 2.0;
static constexpr size_t kRecentShareWindow = 5;
static constexpr double kIgnoreIntervalOverSec = 60.0;
static constexpr double kWeakMinerDefaultMaxDiff = 5242.0;
static constexpr double kHashPerShareUnitDefault = 4294967296.0;

static double hash_per_share_unit()
{
	static double v = []() {
		const char* e = std::getenv("P2POOL_HASHES_PER_SHARE_UNIT");
		if (!e || !*e)
			return kHashPerShareUnitDefault;
		const double x = std::atof(e);
		return (std::isfinite(x) && x > 0.0) ? x : kHashPerShareUnitDefault;
	}();
	return v;
}

double weak_miner_max_diff_guard()
{
	static double v = []() {
		const char* e = std::getenv("P2POOL_VARDIFF_WEAK_MAX_DIFF");
		if (!e || !*e)
			return kWeakMinerDefaultMaxDiff;
		const double x = std::atof(e);
		return (std::isfinite(x) && x > 0.0) ? x : kWeakMinerDefaultMaxDiff;
	}();
	return v;
}

/** Single mining.notify JSON-RPC line (no mining.set_difficulty prefix); matches StratumServer notify payload. */
std::string mining_notify_wire_line(const StratumJob& job)
{
	if (job.job_id.empty())
		return "";
	const char* be_env = std::getenv("P2POOL_STRATUM_NOTIFY_HEX_BE");
	const bool hex_be = be_env && be_env[0] == '1' && (be_env[1] == '\0' || be_env[1] == ' ');
	auto put32hex = [hex_be](uint32_t v) {
		char buf[16];
		if (hex_be) {
			std::snprintf(buf, sizeof(buf), "%02x%02x%02x%02x", (v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff,
				v & 0xff);
		} else {
			std::snprintf(buf, sizeof(buf), "%02x%02x%02x%02x", v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff,
				(v >> 24) & 0xff);
		}
		return std::string(buf);
	};
	json params = json::array({
		job.job_id,
		job.prev_hash_be,
		job.coinb1,
		job.coinb2,
		job.merkle_branch,
		put32hex(job.version),
		put32hex(job.nbits),
		put32hex(job.ntime),
		true,
	});
	json notify;
	notify["id"] = nullptr;
	notify["jsonrpc"] = "2.0";
	notify["method"] = "mining.notify";
	notify["params"] = params;
	return notify.dump() + "\n";
}

static std::mutex g_mining_log_mu;

void mining_log_line(const std::string& line)
{
	const char* path = std::getenv("P2POOL_MINING_LOG");
	if (!path || !*path)
		return;
	std::lock_guard<std::mutex> lk(g_mining_log_mu);
	std::ofstream f(path, std::ios::app);
	if (!f)
		return;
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

} // namespace

class StratumAsioServer::Session : public std::enable_shared_from_this<StratumAsioServer::Session> {
public:
	enum class State { INIT, SUBSCRIBE, AUTHORIZED, ACTIVE };

	struct FdStat {
		double ema_interval_sec = 0;
		std::deque<double> recent_share_times_sec;
		std::chrono::steady_clock::time_point last_share_time{};
		bool has_last_share = false;
		double last_difficulty = 1.0;
		double submit_any_ema_interval_sec = 0;
		std::chrono::steady_clock::time_point last_submit_any_time{};
		bool has_last_submit_any = false;
		uint64_t accepted_submit_count = 0;
		uint64_t rejected_submit_count = 0;
	};

	Session(StratumAsioServer* server, asio::ip::tcp::socket socket)
		: server_(server)
		, socket_(std::move(socket))
	{
	}

	StratumAsioServer& server() { return *server_; }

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

	/** Queue a pre-serialized Stratum line (must end with \\n). */
	void send_raw(const std::string& raw) { enqueue_write(raw); }

	void close_socket()
	{
		asio::error_code ec;
		socket_.shutdown(asio::ip::tcp::socket::shutdown_both, ec);
		socket_.close(ec);
	}

	void enqueue_write(std::string line)
	{
		const bool idle = !write_in_progress_;
		write_queue_.push_back(std::move(line));
		if (idle)
			do_write();
	}

	void record_submit_attempt_ui()
	{
		auto& st = stat_;
		const auto now = std::chrono::steady_clock::now();
		if (st.has_last_submit_any) {
			double dt = std::chrono::duration<double>(now - st.last_submit_any_time).count();
			const double floor_sec = server_->ema_interval_floor_sec();
			if (dt < floor_sec)
				dt = floor_sec;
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
		const json params = j["params"];

		if (method == "mining.subscribe")
			handle_subscribe(std::move(response), params);
		else if (method == "mining.authorize")
			handle_authorize(std::move(response), params);
		else {
			json req = std::move(j);
			handle_submit(std::move(req), params);
		}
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
		fixed_diff_session_ = false;
		if (parse_fixed_diff_hint(worker_name_, fixed_hint) || parse_fixed_diff_hint(pass, fixed_hint)) {
			difficulty_ = server_->clamp_share_difficulty(fixed_hint);
			fixed_diff_session_ = true;
		}

		state_ = State::AUTHORIZED;
		response["result"] = true;
		send_json(response);
		server_->set_difficulty(*this, difficulty_);
		{
			std::lock_guard<std::mutex> lk(server_->job_mutex_);
			current_job_ = server_->current_job_;
		}
	}

	void handle_submit(json request, const json& params)
	{
		const json rpc_id = request.contains("id") ? request["id"] : json(nullptr);

		if (state_ != State::ACTIVE) {
			json r;
			r["jsonrpc"] = "2.0";
			r["id"] = rpc_id;
			r["error"] = "invalid params";
			send_json(r);
			return;
		}
		if (params.size() < 5 || !params[0].is_string() || !params[1].is_string() || !params[2].is_string()
			|| !params[3].is_string() || !params[4].is_string()) {
			json r;
			r["jsonrpc"] = "2.0";
			r["id"] = rpc_id;
			r["error"] = "invalid params";
			send_json(r);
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
			json r;
			r["jsonrpc"] = "2.0";
			r["id"] = rpc_id;
			r["error"] = "invalid params";
			send_json(r);
			return;
		}

		if (last_submit_job_id_ != current_job_.job_id || current_job_.job_id.empty()) {
			json r;
			r["jsonrpc"] = "2.0";
			r["id"] = rpc_id;
			r["result"] = false;
			r["error"] = json::object({{"message", "Invalid share"}});
			send_json(r);
			server_->stratum_rejected_shares_total_.fetch_add(1, std::memory_order_relaxed);
			++stat_.rejected_submit_count;
			return;
		}
		StratumJob job_copy = current_job_;

		const std::string dedup_key = last_submit_worker_ + "|" + last_submit_job_id_ + "|" + last_submit_extranonce2_
			+ "|" + last_submit_ntime_ + "|" + last_submit_nonce_;
		{
			std::lock_guard<std::mutex> lk(server_->submit_dedup_mutex_);
			if (!server_->recent_submit_keys_.insert(dedup_key).second) {
				json r;
				r["jsonrpc"] = "2.0";
				r["id"] = rpc_id;
				r["result"] = false;
				r["error"] = json::object({{"message", "Invalid share"}});
				send_json(r);
				server_->stratum_rejected_shares_total_.fetch_add(1, std::memory_order_relaxed);
				++stat_.rejected_submit_count;
				return;
			}
			if (server_->recent_submit_keys_.size() > 200000)
				server_->recent_submit_keys_.clear();
		}

		record_submit_attempt_ui();

		const std::string extranonce1_bin = extranonce1_bin_;
		const double session_diff = difficulty_;
		const std::string worker = last_submit_worker_;
		const std::string job_id = last_submit_job_id_;
		const std::string en2 = last_submit_extranonce2_;
		const std::string ntime = last_submit_ntime_;
		const std::string nonce = last_submit_nonce_;
		auto weak_self = weak_from_this();
		SubmitHandler sh = server_->submit_handler_;
		StratumAsioServer* srv = server_;

		asio::post(srv->worker_pool_, [=]() mutable {
			StratumSubmitWorkerContext ctx;
			ctx.job = std::move(job_copy);
			ctx.worker = worker;
			ctx.job_id = job_id;
			ctx.extranonce1_bin = extranonce1_bin;
			ctx.extranonce2_hex = en2;
			ctx.ntime_hex = ntime;
			ctx.nonce_hex = nonce;
			ctx.session_share_difficulty = session_diff;
			ctx.extranonce2_bytes = 4;
			ctx.recent_submit_keys = nullptr;
			ctx.recent_submit_keys_mutex = nullptr;
			ctx.stratum_rejected_total = &srv->stratum_rejected_shares_total_;
			ctx.after_dedup_hook = nullptr;
			ctx.on_reject_hook = nullptr;
			const bool ok = stratum_submit_worker_run(sh, std::move(ctx));
			asio::post(srv->io_context_, [=]() {
				if (auto self = weak_self.lock()) {
					json r;
					r["jsonrpc"] = "2.0";
					r["id"] = rpc_id;
					r["result"] = ok;
					if (!ok)
						r["error"] = json::object({{"message", "Invalid share"}});
					self->send_json(r);
					if (!ok)
						++self->stat_.rejected_submit_count;
					if (ok)
						srv->on_share_accepted(*self);
				}
			});
		});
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
	bool fixed_diff_session_{false};
	std::string session_id_;
	std::string extranonce1_bin_;
	static constexpr int extranonce2_bytes_ = 4;
	std::string read_buf_;
	std::deque<std::string> write_queue_;
	bool write_in_progress_{false};

	FdStat stat_;

	friend class StratumAsioServer;

	void sync_current_job(const StratumJob& j) { current_job_ = j; }

	void promote_authorized_to_active()
	{
		if (state_ == State::AUTHORIZED)
			state_ = State::ACTIVE;
	}

	StratumJob current_job_;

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
	if (const char* ve = std::getenv("P2POOL_VARDIFF")) {
		if (ve && ve[0] == '0' && (ve[1] == '\0' || ve[1] == ' '))
			vardiff_enabled_ = false;
	}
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
		if (std::isfinite(v) && v > 0.0)
			vardiff_max_for_mrr_ = v;
	}
	if (const char* t = std::getenv("P2POOL_VARDIFF_FORCE_START_DIFF"))
		vardiff_force_start_diff_ = std::max(0.0, std::atof(t));
	if (vardiff_force_start_diff_ > 0.0 && vardiff_force_start_diff_ > vardiff_max_diff_)
		vardiff_max_diff_ = vardiff_force_start_diff_;
	vardiff_max_diff_ = std::min(vardiff_max_diff_, vardiff_max_for_mrr_);
	share_difficulty_ = clamp_difficulty_compat(share_difficulty_);
}

StratumAsioServer::~StratumAsioServer()
{
	stop();
}

void StratumAsioServer::setJob(const StratumJob& job)
{
	asio::post(io_context_, [this, job]() {
		{
			std::lock_guard<std::mutex> jk(job_mutex_);
			current_job_ = job;
			current_job_id_ = job.job_id;
		}
		{
			std::lock_guard<std::mutex> sk(sessions_mutex_);
			for (const auto& s : sessions_)
				s->sync_current_job(job);
		}
		if (job.job_id.empty())
			return;
		const std::string line = mining_notify_wire_line(job);
		broadcast_job_on_io(line);
	});
}

void StratumAsioServer::broadcast_job_on_io(std::string line)
{
	if (line.empty())
		return;
	if (line.back() != '\n')
		line.push_back('\n');
	std::vector<std::shared_ptr<Session>> snap;
	{
		std::lock_guard<std::mutex> lk(sessions_mutex_);
		snap = sessions_;
	}
	for (const auto& s : snap) {
		if (!s)
			continue;
		const Session::State st = s->state();
		if (st == Session::State::INIT || st == Session::State::SUBSCRIBE)
			continue;
		if (st == Session::State::AUTHORIZED)
			s->promote_authorized_to_active();
		if (s->state() != Session::State::ACTIVE)
			continue;
		s->send_raw(line);
	}
}

double StratumAsioServer::ema_interval_floor_sec() const
{
	double env = 0.0;
	if (const char* e = std::getenv("P2POOL_EMA_MIN_INTERVAL_SEC"))
		env = std::atof(e);
	const double from_vardiff = std::max(0.08 * vardiff_target_interval_sec_, 0.25);
	return std::max(from_vardiff, env);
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

double StratumAsioServer::clamp_difficulty_compat(double difficulty) const
{
	if (!std::isfinite(difficulty) || difficulty <= 0.0)
		return 1.0;
	double d = difficulty;
	if (d > vardiff_max_for_mrr_)
		d = vardiff_max_for_mrr_;
	if (d > vardiff_max_diff_)
		d = vardiff_max_diff_;
	if (d < vardiff_min_diff_ && vardiff_min_diff_ > 0.0)
		d = vardiff_min_diff_;
	return d;
}

void StratumAsioServer::on_share_accepted(Session& session)
{
	stratum_accepted_shares_total_.fetch_add(1, std::memory_order_relaxed);
	double new_d = -1.0;
	static const double min_dt_sec = []() {
		const char* e = std::getenv("P2POOL_MIN_ACCEPTED_SHARE_INTERVAL_MS");
		if (!e || !*e)
			return 0.0;
		const double ms = std::atof(e);
		if (!(ms > 0.0))
			return 0.0;
		return ms / 1000.0;
	}();

	auto& st = session.stat_;
	const auto now = std::chrono::steady_clock::now();
	st.accepted_submit_count += 1;
	st.last_difficulty = session.difficulty_;
	double dt = -1.0;
	bool ignored_long_interval = false;
	if (st.has_last_share) {
		dt = std::chrono::duration<double>(now - st.last_share_time).count();
		if (min_dt_sec > 0.0 && dt < min_dt_sec)
			dt = min_dt_sec;
		const double floor_sec = ema_interval_floor_sec();
		if (dt < floor_sec)
			dt = floor_sec;
		if (dt > 0.0 && dt <= kIgnoreIntervalOverSec) {
			st.recent_share_times_sec.push_back(dt);
			while (st.recent_share_times_sec.size() > kRecentShareWindow)
				st.recent_share_times_sec.pop_front();
			double sum = 0.0;
			for (double v : st.recent_share_times_sec)
				sum += v;
			st.ema_interval_sec = sum / static_cast<double>(st.recent_share_times_sec.size());
		} else if (dt > kIgnoreIntervalOverSec) {
			ignored_long_interval = true;
		}
	} else {
		st.has_last_share = true;
	}
	st.last_share_time = now;
	const double current_diff = session.difficulty_;

	{
		std::ostringstream o;
		o << "accept worker=" << session.worker_name_ << " diff=" << session.difficulty_ << " stratum-asio";
		mining_log_line(o.str());
	}

	if (session.fixed_diff_session_)
		return;

	if (vardiff_enabled_) {
		double& d = session.difficulty_;
		double ema = st.ema_interval_sec;
		const double target = vardiff_target_interval_sec_;
		if (ema > 0.0) {
			const double old_d = d;
			const double ratio = (target > 0.0) ? (ema / target) : 1.0;
			const uint64_t a = st.accepted_submit_count;
			const uint64_t r = st.rejected_submit_count;
			const double rej_frac = (a + r > 0) ? (static_cast<double>(r) / static_cast<double>(a + r)) : 0.0;
			const double up_threshold = 0.65 - std::min(0.20, rej_frac * 0.30);
			const double down_threshold = 1.70 + std::min(0.80, rej_frac * 1.10);
			const double max_step = (rej_frac > 0.25) ? 0.12 : 0.18;
			const double adaptive_max_diff = std::min(vardiff_max_diff_, weak_miner_max_diff_guard());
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
				d = clamp_difficulty_compat(d);
				std::cout << "[VARDIAG] [asio] Recalculating difficulty: old=" << old_d << ", new=" << d << ", reason=" << reason
				          << ", ema_interval=" << ema << "s, target_interval=" << target << "s, ratio=" << ratio
				          << ", rej_frac=" << rej_frac << std::endl;
				new_d = d;
			} else {
				std::cout << "[VARDIAG] [asio] Share accepted: time_since_last=" << dt << "s, current_diff=" << current_diff
				          << ", new_diff=" << d << ", reason=no_change"
				          << ", avg_time=" << ema << ", samples=" << st.recent_share_times_sec.size() << std::endl;
			}
		}
	}
	if (new_d > 0.0) {
		std::cout << "[VARDIAG] [asio] Share accepted: time_since_last=" << dt << "s, current_diff=" << current_diff
		          << ", new_diff=" << new_d << ", reason=diff_updated"
		          << ", avg_time=" << st.ema_interval_sec << ", samples=" << st.recent_share_times_sec.size() << std::endl;
		set_difficulty(session, new_d);
	} else if (ignored_long_interval) {
		std::cout << "[VARDIAG] [asio] Share accepted: time_since_last=" << dt << "s, current_diff=" << current_diff
		          << ", new_diff=" << current_diff << ", reason=interval_gt_60s_ignored"
		          << ", avg_time=" << st.ema_interval_sec << ", samples=" << st.recent_share_times_sec.size() << std::endl;
	}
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
		auto session = std::make_shared<Session>(this, std::move(*incoming));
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
	sessions_.erase(std::remove_if(sessions_.begin(), sessions_.end(),
				  [raw](const std::shared_ptr<Session>& p) { return p.get() == raw; }),
		sessions_.end());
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
		broadcast_job_on_io(std::move(line));
	});
}

StratumAsioStats StratumAsioServer::getStats() const
{
	StratumAsioStats o;
	o.accepted_shares_total = getStratumAcceptedSharesTotal();
	o.rejected_shares_total = getStratumRejectedSharesTotal();
	std::lock_guard<std::mutex> lk(sessions_mutex_);
	for (const auto& p : sessions_) {
		if (p && p->state() == Session::State::ACTIVE)
			++o.active_sessions;
	}
	return o;
}

uint32_t StratumAsioServer::connectionCount() const
{
	std::lock_guard<std::mutex> lk(sessions_mutex_);
	return static_cast<uint32_t>(sessions_.size());
}

uint32_t StratumAsioServer::authorizedSessionCount() const
{
	std::lock_guard<std::mutex> lk(sessions_mutex_);
	uint32_t n = 0;
	for (const auto& p : sessions_) {
		if (!p)
			continue;
		const Session::State st = p->state();
		if (st == Session::State::AUTHORIZED || st == Session::State::ACTIVE) {
			if (!p->worker_name_.empty())
				++n;
		}
	}
	return n;
}

std::vector<std::string> StratumAsioServer::getWorkers() const
{
	std::lock_guard<std::mutex> lk(sessions_mutex_);
	std::unordered_set<std::string> seen;
	std::vector<std::string> out;
	for (const auto& p : sessions_) {
		if (!p)
			continue;
		const Session::State st = p->state();
		if (st != Session::State::AUTHORIZED && st != Session::State::ACTIVE)
			continue;
		if (p->worker_name_.empty())
			continue;
		if (seen.insert(p->worker_name_).second)
			out.push_back(p->worker_name_);
	}
	return out;
}

int64_t StratumAsioServer::getLastCoinbaseValueSats() const
{
	std::lock_guard<std::mutex> lk(job_mutex_);
	return current_job_.coinbase_value_sats;
}

uint32_t StratumAsioServer::getLastTemplateBitsCompact() const
{
	std::lock_guard<std::mutex> lk(job_mutex_);
	return current_job_.job_id.empty() ? 0u : current_job_.nbits;
}

double StratumAsioServer::getPoolHashrateEstimateHs() const
{
	std::lock_guard<std::mutex> lk(sessions_mutex_);
	const double ema_floor = ema_interval_floor_sec();
	double sum = 0.0;
	for (const auto& p : sessions_) {
		if (!p)
			continue;
		if (p->worker_name_.empty())
			continue;
		const Session::FdStat& fs = p->stat_;
		const double d = p->difficulty_;
		if (fs.ema_interval_sec > 0.0) {
			const double ema = std::max(fs.ema_interval_sec, ema_floor);
			sum += d * hash_per_share_unit() / ema;
		} else if (fs.submit_any_ema_interval_sec > 0.0) {
			const double ema = std::max(fs.submit_any_ema_interval_sec, ema_floor);
			sum += d * hash_per_share_unit() / ema;
		}
	}
	return sum;
}

std::vector<StratumWorkerUiRow> StratumAsioServer::getWorkerUiRows() const
{
	std::lock_guard<std::mutex> lk(sessions_mutex_);
	const double ema_floor = ema_interval_floor_sec();
	std::unordered_map<std::string, StratumWorkerUiRow> agg;
	std::unordered_map<std::string, int> merge_count;
	std::unordered_map<std::string, bool> worker_has_accepted_hr;
	std::unordered_map<std::string, uint64_t> worker_accept_cnt;
	std::unordered_map<std::string, uint64_t> worker_reject_cnt;
	double pool_hr = 0.0;
	for (const auto& p : sessions_) {
		if (!p)
			continue;
		if (p->worker_name_.empty())
			continue;
		const Session::FdStat& fs = p->stat_;
		const double d = p->difficulty_;
		double hr = 0.0;
		double ema_vis = 0.0;
		if (fs.ema_interval_sec > 0.0) {
			const double ema = std::max(fs.ema_interval_sec, ema_floor);
			ema_vis = ema;
			hr = d * hash_per_share_unit() / ema;
			if (hr > 0.0)
				worker_has_accepted_hr[p->worker_name_] = true;
		} else if (fs.submit_any_ema_interval_sec > 0.0) {
			const double ema = std::max(fs.submit_any_ema_interval_sec, ema_floor);
			ema_vis = ema;
			hr = d * hash_per_share_unit() / ema;
		}
		pool_hr += hr;
		const auto su = splitStratumUser(p->worker_name_);
		auto& row = agg[p->worker_name_];
		if (row.full_user.empty()) {
			row.full_user = p->worker_name_;
			row.address_base = su.address_base;
			row.worker_label = su.worker_label;
		}
		int& mc = merge_count[p->worker_name_];
		mc += 1;
		row.hashrate_hs += hr;
		worker_accept_cnt[p->worker_name_] += fs.accepted_submit_count;
		worker_reject_cnt[p->worker_name_] += fs.rejected_submit_count;
		row.share_difficulty = (row.share_difficulty * static_cast<double>(mc - 1) + d) / static_cast<double>(mc);
		row.time_to_share_sec =
			(row.time_to_share_sec * static_cast<double>(mc - 1) + ema_vis) / static_cast<double>(mc);
	}
	std::vector<StratumWorkerUiRow> out;
	out.reserve(agg.size());
	for (auto& kv : agg) {
		if (worker_has_accepted_hr[kv.first])
			kv.second.hashrate_is_submit_estimate = false;
		else if (kv.second.hashrate_hs > 0.0)
			kv.second.hashrate_is_submit_estimate = true;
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

} // namespace p2pool
