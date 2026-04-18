#include "p2pool/stratum_submit_shared.hpp"

#include "p2pool/crypto.hpp"
#include "p2pool/share_verify.hpp"
#include "p2pool/types.hpp"

#include <cctype>
#include <algorithm>
#include <chrono>
#include <ctime>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <vector>

namespace p2pool {

namespace {

std::mutex g_mining_log_mu;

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

void mining_log_reject(const std::string& worker, const std::string& job_id, const char* reason)
{
	const char* path = std::getenv("P2POOL_MINING_LOG");
	if (!path || !*path)
		return;
	std::ostringstream o;
	o << "reject worker=" << worker << " job=" << job_id << " reason=" << reason;
	mining_log_line(o.str());
}

static bool stratum_msg_enabled()
{
	const char* e = std::getenv("P2POOL_STRATUM_MSG");
	return e && e[0] == '1' && (e[1] == '\0' || e[1] == ' ');
}

static std::string hex_decode(const std::string& hex)
{
	std::string result;
	for (size_t i = 0; i + 1 < hex.size(); i += 2) {
		result += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
	}
	return result;
}

static bool parse_hex32_be(const std::string& s, uint32_t& out)
{
	if (s.size() < 8)
		return false;
	try {
		out = static_cast<uint32_t>(std::stoul(s.substr(0, 8), nullptr, 16));
		return true;
	} catch (...) {
		return false;
	}
}

static bool parse_hex32_le(const std::string& s, uint32_t& out)
{
	if (s.size() < 8)
		return false;
	auto hex_nibble = [](char c) -> int {
		if (c >= '0' && c <= '9')
			return c - '0';
		if (c >= 'a' && c <= 'f')
			return 10 + (c - 'a');
		if (c >= 'A' && c <= 'F')
			return 10 + (c - 'A');
		return -1;
	};
	out = 0;
	for (int i = 0; i < 4; ++i) {
		const int hi = hex_nibble(s[static_cast<size_t>(2 * i)]);
		const int lo = hex_nibble(s[static_cast<size_t>(2 * i + 1)]);
		if (hi < 0 || lo < 0)
			return false;
		const auto b = static_cast<uint8_t>((hi << 4) | lo);
		out |= static_cast<uint32_t>(b) << (8 * i);
	}
	return true;
}

static std::string build_block_hex(const StratumJob& job, const std::string& extranonce1_bin,
	const std::string& extranonce2, const BlockHeader& header)
{
	std::string coinbase = hex_decode(job.coinb1) + extranonce1_bin + hex_decode(extranonce2) + hex_decode(job.coinb2);
	std::vector<std::string> txs;
	txs.push_back(coinbase);
	for (size_t i = 0; i < job.tx_hex_list.size(); ++i) {
		const std::string& tx_hex = job.tx_hex_list[i];
		std::string tx_bin;
		for (size_t k = 0; k + 1 < tx_hex.size(); k += 2)
			tx_bin += static_cast<char>(std::stoi(tx_hex.substr(k, 2), nullptr, 16));
		txs.push_back(tx_bin);
	}
	auto to_hex = [](const std::string& s) {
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
		const uint32_t n = (uint32_t)txs.size();
		char b[6];
		snprintf(b, sizeof(b), "%02x%02x", n & 0xff, (n >> 8) & 0xff);
		block_hex += b;
	} else {
		block_hex += "fe";
		const uint32_t n = (uint32_t)txs.size();
		char febuf[16];
		snprintf(febuf, sizeof(febuf), "%02x%02x%02x%02x", n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >> 24) & 0xff);
		block_hex += febuf;
	}
	for (const auto& tx : txs)
		block_hex += to_hex(tx);
	return block_hex;
}

} // namespace

bool stratum_submit_worker_run(const SubmitHandler& handler, StratumSubmitWorkerContext ctx)
{
	const std::string& worker = ctx.worker;
	const std::string& job_id = ctx.job_id;
	const std::string& extranonce2 = ctx.extranonce2_hex;
	const std::string& ntime = ctx.ntime_hex;
	const std::string& nonce = ctx.nonce_hex;
	const std::string& extranonce1_bin = ctx.extranonce1_bin;
	const StratumJob& job = ctx.job;
	const double session_diff = ctx.session_share_difficulty;
	const unsigned extranonce2_bytes = ctx.extranonce2_bytes;

	auto rej = [&](const char* reason, const std::string& detail = std::string()) {
		if (ctx.stratum_rejected_total)
			ctx.stratum_rejected_total->fetch_add(1, std::memory_order_relaxed);
		if (ctx.on_reject_hook)
			ctx.on_reject_hook();
		mining_log_reject(worker, job_id, reason);
		if (stratum_msg_enabled())
			std::cerr << "[STRATUM] Share REJECTED: user=\"" << worker << "\" job_id=" << job_id << " reason=" << reason
			          << (detail.empty() ? "" : (" (" + detail + ")")) << std::endl;
		return false;
	};

	for (char c : extranonce2) {
		if (!std::isxdigit(static_cast<unsigned char>(c)))
			return rej("extranonce2 invalid", "non-hex character present");
	}
	if ((extranonce2.size() & 1u) != 0u)
		return rej("extranonce2 invalid", "odd hex length=" + std::to_string(extranonce2.size()));
	const std::string coinb_nonce = hex_decode(extranonce2);
	if (coinb_nonce.size() != extranonce2_bytes) {
		return rej("extranonce2 invalid",
			"expected_bytes=" + std::to_string(extranonce2_bytes) + ", got_bytes=" + std::to_string(coinb_nonce.size()));
	}

	if (ctx.recent_submit_keys && ctx.recent_submit_keys_mutex) {
		const std::string submit_key = worker + "|" + job_id + "|" + extranonce2 + "|" + ntime + "|" + nonce;
		std::lock_guard<std::mutex> lock(*ctx.recent_submit_keys_mutex);
		if (!ctx.recent_submit_keys->insert(submit_key).second)
			return rej("duplicate share", "same job_id/extranonce2/ntime/nonce already seen");
		if (ctx.recent_submit_keys->size() > 200000)
			ctx.recent_submit_keys->clear();
	}

	if (ctx.after_dedup_hook)
		ctx.after_dedup_hook();

	const std::string coinbase = hex_decode(job.coinb1) + extranonce1_bin + coinb_nonce + hex_decode(job.coinb2);
	const auto cb_hash = sha256d(coinbase);

	auto calc_merkle = [&](bool raw_branch_bytes, uint256_t& out_root) -> bool {
		uint256_t merkle_root = cb_hash;
		size_t index = 0;
		for (size_t i = 0; i < job.merkle_branch.size(); ++i) {
			uint256_t branch_hash{};
			if (raw_branch_bytes) {
				std::string branch_bin = hex_decode(job.merkle_branch[i]);
				if (branch_bin.size() != 32)
					return false;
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
	const bool ok_be = parse_hex32_be(nonce, nonce_be) && parse_hex32_be(ntime, ntime_be);
	const bool ok_le = parse_hex32_le(nonce, nonce_le) && parse_hex32_le(ntime, ntime_le);
	if (!ok_be && !ok_le)
		return rej("nonce out of range", "failed to parse nonce/ntime as 32-bit hex; nonce=" + nonce + ", ntime=" + ntime);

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
	std::string diag_target_hex;
	bool diag_compare_ok = false;

	for (int branch_mode = 0; branch_mode < 2; ++branch_mode) {
		uint256_t mr{};
		if (!calc_merkle(branch_mode == 0, mr))
			continue;
		if (ok_be) {
			const BlockHeader h = make_header(mr, ntime_be, nonce_be);
			uint8_t hb[80];
			serialize_block_header_80(h, hb);
			const auto ph = pow_hash(job.pow_algo_override ? *job.pow_algo_override : PowAlgo::SHA256D, hb);
			if (session_diff > 0.0) {
				const bool share_ok_local = hash_meets_stratum_share_target(ph, session_diff);
				if (share_ok_local)
					any_share_target = true;
				if (!captured_diag) {
					captured_diag = true;
					diag_target_hex = stratum_share_target_hex(session_diff);
					diag_compare_ok = share_ok_local;
				}
			}
			const std::string block_hex = build_block_hex(job, extranonce1_bin, extranonce2, h);
			if (handler(h, worker, job, extranonce1_bin, extranonce2, block_hex, session_diff)) {
				meets_target = true;
				if (stratum_msg_enabled())
					std::cerr << "[STRATUM] Share ACCEPTED (handler returned true): user=\"" << worker << "\" job_id="
					          << job_id << " session_difficulty=" << session_diff << std::endl;
				return true;
			}
		}
		if (ok_le) {
			const BlockHeader h = make_header(mr, ntime_le, nonce_le);
			uint8_t hb[80];
			serialize_block_header_80(h, hb);
			const auto ph = pow_hash(job.pow_algo_override ? *job.pow_algo_override : PowAlgo::SHA256D, hb);
			if (session_diff > 0.0) {
				const bool share_ok_local = hash_meets_stratum_share_target(ph, session_diff);
				if (share_ok_local)
					any_share_target = true;
				if (!captured_diag) {
					captured_diag = true;
					diag_target_hex = stratum_share_target_hex(session_diff);
					diag_compare_ok = share_ok_local;
				}
			}
			const std::string block_hex = build_block_hex(job, extranonce1_bin, extranonce2, h);
			if (handler(h, worker, job, extranonce1_bin, extranonce2, block_hex, session_diff)) {
				meets_target = true;
				if (stratum_msg_enabled())
					std::cerr << "[STRATUM] Share ACCEPTED (handler returned true): user=\"" << worker << "\" job_id="
					          << job_id << " session_difficulty=" << session_diff << std::endl;
				return true;
			}
		}
	}
	(void)meets_target;
	if (captured_diag && session_diff > 0.0) {
		std::cout << "[DIAG] Target calculation: required_diff=" << session_diff << ", target_hex=" << diag_target_hex
		          << std::endl;
		std::cout << "[DIAG] Comparison: share_hash <= target = " << (diag_compare_ok ? "true" : "false") << std::endl;
	}
	if (!any_share_target)
		return rej("target not met", "share_diff=<computed_hash did not reach session target>, required_diff=" + std::to_string(session_diff));
	return rej("pow_or_validate_failed");
}

} // namespace p2pool
