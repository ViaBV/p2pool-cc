#pragma once

#include "p2pool/stratum_server.hpp"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_set>

namespace p2pool {

/** Input for heavy Stratum mining.submit validation (runs off I/O thread). */
struct StratumSubmitWorkerContext {
	StratumJob job;
	std::string worker;
	std::string job_id;
	std::string extranonce1_bin;
	std::string extranonce2_hex;
	std::string ntime_hex;
	std::string nonce_hex;
	double session_share_difficulty = 1.0;
	unsigned extranonce2_bytes = 4;
	std::unordered_set<std::string>* recent_submit_keys = nullptr;
	std::mutex* recent_submit_keys_mutex = nullptr;
	std::atomic<uint64_t>* stratum_rejected_total = nullptr;
	/** Invoked after duplicate check passes, before PoW / SubmitHandler (optional). */
	std::function<void()> after_dedup_hook;
	/** Invoked for each reject path (e.g. per-session reject counters). Optional. */
	std::function<void()> on_reject_hook;
};

/**
 * Heavy part of mining.submit: merkle roots, share target, SubmitHandler.
 * Duplicate-share insert uses recent_submit_keys_mutex.
 * @return true only if submit_handler accepted the share.
 */
bool stratum_submit_worker_run(const SubmitHandler& handler, StratumSubmitWorkerContext ctx);

} // namespace p2pool
