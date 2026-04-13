#include "p2pool/rpc_client.hpp"
#include "p2pool/crypto.hpp"
#include <nlohmann/json.hpp>
#include <curl/curl.h>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <cstdint>
#include <cstring>
#include <chrono>

using json = nlohmann::json;

namespace p2pool {

static size_t WriteCallback(void* contents, size_t size, size_t nmemb, std::string* out) {
    size_t total = size * nmemb;
    out->append(static_cast<char*>(contents), total);
    return total;
}

RpcClient::RpcClient(const RpcConfig& config) : config_(config) {}

std::string RpcClient::makeUrl() const {
    return "http://" + config_.host + ":" + std::to_string(config_.port) + "/";
}

std::optional<std::string> RpcClient::call(const std::string& method, const std::string& params) {
    CURL* curl = curl_easy_init();
    if (!curl) return std::nullopt;

    std::string request = R"({"jsonrpc":"1.0","id":"p2pool","method":")" + method + R"(","params":)";
    request += params.empty() ? "[]" : params;
    request += "}";

    std::string response;
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");

    std::string auth = config_.user + ":" + config_.password;
    curl_easy_setopt(curl, CURLOPT_URL, makeUrl().c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_USERPWD, auth.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, config_.timeout_sec);

    CURLcode res = curl_easy_perform(curl);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        std::cerr << "RPC error: " << curl_easy_strerror(res) << std::endl;
        return std::nullopt;
    }
    return response;
}

std::optional<BlockTemplateWork> RpcClient::getBlockTemplate(const std::vector<std::string>& rules, double* out_rpc_ms) {
    std::string rules_json;
    for (size_t i = 0; i < rules.size(); ++i) {
        if (i) rules_json += ",";
        rules_json += "\"" + rules[i] + "\"";
    }
    std::string params = R"([{"mode":"template","rules":[)" + rules_json + R"(]}])";
    const auto t_rpc0 = std::chrono::steady_clock::now();
    auto response = call("getblocktemplate", params);
    const auto t_rpc1 = std::chrono::steady_clock::now();
    if (out_rpc_ms)
        *out_rpc_ms = std::chrono::duration<double, std::milli>(t_rpc1 - t_rpc0).count();
    if (!response || response->empty()) return std::nullopt;

    try {
        auto j = json::parse(*response);
        if (j.is_array()) j = j[0];
        if (j.contains("error") && !j["error"].is_null()) {
            std::cerr << "getblocktemplate error: " << j["error"] << std::endl;
            return std::nullopt;
        }
        auto& result = j["result"];
        if (!result.is_object()) {
            std::cerr << "getblocktemplate: result type=" << result.type_name() << std::endl;
            return std::nullopt;
        }

        BlockTemplateWork work;
        work.version = result["version"].get<uint32_t>();
        work.previous_block_hex = result["previousblockhash"].get<std::string>();
        work.coinbase_value = result["coinbasevalue"].get<int64_t>();
        work.curtime = result["curtime"].get<uint32_t>();
        work.height = result["height"].get<int>();
        std::string bits_str = result["bits"].get<std::string>();
        work.bits = static_cast<uint32_t>(std::stoul(bits_str, nullptr, 16));

        if (result.contains("coinbaseflags")) {
            work.coinbase_flags = result["coinbaseflags"].get<std::string>();
        } else if (result.contains("coinbaseaux") && result["coinbaseaux"].is_object()) {
            for (const auto& [k, v] : result["coinbaseaux"].items())
                if (v.is_string()) work.coinbase_flags += v.get<std::string>();
        }
        if (result.contains("default_witness_commitment") && result["default_witness_commitment"].is_object()
            && result["default_witness_commitment"].contains("hex")) {
            work.default_witness_commitment = result["default_witness_commitment"]["hex"].get<std::string>();
        }

        for (const auto& tx : result["transactions"]) {
            std::string tx_hex = tx["data"].get<std::string>();
            work.tx_hex_list.push_back(tx_hex);
            std::string txid_hex;
            if (tx.contains("txid")) {
                txid_hex = tx["txid"].get<std::string>();
            } else {
                std::string tx_bin;
                for (size_t i = 0; i + 1 < tx_hex.size(); i += 2)
                    tx_bin += static_cast<char>(std::stoi(tx_hex.substr(i, 2), nullptr, 16));
                auto txid = sha256d(tx_bin);
                for (int i = 31; i >= 0; --i) {
                    char buf[4];
                    snprintf(buf, sizeof(buf), "%02x", txid[i]);
                    txid_hex += buf;
                }
            }
            work.tx_hashes_hex.push_back(txid_hex);
        }

        return work;
    } catch (const std::exception& e) {
        std::cerr << "Parse error: " << e.what() << std::endl;
        return std::nullopt;
    }
}

std::optional<bool> RpcClient::getInitialBlockDownload() {
    auto response = call("getblockchaininfo", "");
    if (!response) return std::nullopt;
    try {
        auto j = json::parse(*response);
        if (j.contains("error") && !j["error"].is_null()) return std::nullopt;
        auto& r = j["result"];
        if (r.contains("initialblockdownload") && r["initialblockdownload"].is_boolean())
            return r["initialblockdownload"].get<bool>();
        return false;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<double> RpcClient::getNetworkHashPs(int nblocks) {
    if (nblocks < 1) nblocks = 120;
    auto response = call("getnetworkhashps", "[" + std::to_string(nblocks) + "]");
    if (!response) return std::nullopt;
    try {
        auto j = json::parse(*response);
        if (j.contains("error") && !j["error"].is_null()) return std::nullopt;
        auto& res = j["result"];
        if (res.is_number_float()) return res.get<double>();
        if (res.is_number_integer()) return static_cast<double>(res.get<int64_t>());
        return std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<int> RpcClient::getBlockCount() {
    auto response = call("getblockcount", "");
    if (!response) return std::nullopt;
    try {
        auto j = json::parse(*response);
        if (j.contains("error") && !j["error"].is_null()) {
            int code = j["error"].contains("code") ? j["error"]["code"].get<int>() : 0;
            if (code == -28) {
                std::cerr << "Node loading/syncing (wait for block index): " << j["error"].value("message", "") << std::endl;
            } else {
                std::cerr << "RPC error (check rpcuser/rpcpassword): " << j["error"].dump() << std::endl;
            }
            return std::nullopt;
        }
        return j["result"].get<int>();
    } catch (...) {
        return std::nullopt;
    }
}

bool RpcClient::submitBlock(const std::string& hex_block) {
    std::string params = "\"" + hex_block + "\"";
    auto response = call("submitblock", params);
    if (!response) return false;
    try {
        auto j = json::parse(*response);
        return j["result"].is_null();
    } catch (...) {
        return false;
    }
}

} // namespace p2pool
