#include "p2pool/network_config.hpp"
#include <stdexcept>
#include <map>

namespace p2pool {

// BTC: stratum+web 9334, P2P 9333 (bootstrap from p2pool/p2pool, jtoomim/p2pool, bitcointalk)
static NetConfig s_bitcoin{
    "bitcoin",
    8332,   // rpc_port
    9333,   // p2p_port
    9334,   // stratum_port / web
    PowAlgo::SHA256D,
    {"segwit"},
    {0x24, 0x72, 0xef, 0x18, 0x1e, 0xfc, 0xd3, 0x7b},  // PREFIX (Python)
    {0xfc, 0x70, 0x03, 0x5c, 0x7a, 0x81, 0xbc, 0x6f},  // IDENTIFIER (Python)
    0x00,   // address_version_p2pkh (Bitcoin mainnet)
    0x05,   // address_version_p2sh  (Bitcoin mainnet, 3...)
    {{"<SERVER_PUBLIC_IP_B>", 9333}, {"<SERVER_PUBLIC_IP_C>", 9333}, {"ml.toom.im", 9333}, {"ml.toom.im", 9336}, {"crypto.office-on-the.net", 9333}, {"btc-fork.coinpool.pw", 9335},
     {"93.77.99.166", 9333}, {"whortonda.noip.me", 9333}, {"seeds.p2pool.io", 9333}},
    3301, 3300,   // Python/jtoomim p2pool network
    {30, 200, 3, 8640, 32},  // p2pool networks/bitcoin.py
    33, 33   // NewShare + SEGWIT_ACTIVATION_VERSION (networks/bitcoin.py)
};

// LTC: одна сеть с Python p2pool (p2pool/p2pool). P2P 9338, stratum 9327.
static NetConfig s_litecoin{
    "litecoin",
    9332,   // rpc_port
    9338,   // p2p_port (Python P2P_PORT = 9338)
    9327,   // stratum_port (Python WORKER_PORT = 9327)
    PowAlgo::SCRYPT,
    {"mweb", "segwit"},
    {0x72, 0x08, 0xc1, 0xa5, 0x3e, 0xf6, 0x29, 0xb0},  // PREFIX (Python)
    {0xe0, 0x37, 0xd5, 0xb8, 0xc6, 0x92, 0x34, 0x10},  // IDENTIFIER (Python)
    0x30,   // address_version_p2pkh (Litecoin mainnet)
    0x32,   // address_version_p2sh  (Litecoin mainnet, M...)
    // 9339: тот же хост, если 9338 занят (напр. BCH stratum) — см. config/litecoin.conf
    {{"31.25.241.224", 9338}, {"5.188.104.245", 9338}, {"66.151.242.154", 9338}, {"83.221.211.116", 9338}, {"5.79.172.43", 9338},
     {"<SERVER_PUBLIC_IP_B>", 9338}, {"<SERVER_PUBLIC_IP_B>", 9339}, {"<SERVER_PUBLIC_IP_C>", 9338}, {"crypto.office-on-the.net", 9338}, {"ltc.p2pool.leblancnet.us", 9338}, {"litecoin-p2pool.com", 9338}, {"forre.st", 9338},
     {"p2pool.space", 9338}},
    3301, 3300,
    {15, 200, 3, 8640, 20},  // p2pool networks/litecoin.py
    33, 17
};

// DGB: одна сеть с Python p2pool-dgb (mcpool/p2pool-dgb). Stratum 5027, P2P 8022.
static NetConfig s_digibyte{
    "digibyte",
    14023,  // rpc_port (digibyted default)
    8022,   // p2p_port (Python P2P_PORT = 8022)
    5027,   // stratum_port / web (Python WORKER_PORT 9022; мы 5027 для совместимости)
    PowAlgo::SHA256D,
    {"segwit"},
    {0x56, 0x85, 0xa2, 0x76, 0xc2, 0xdd, 0x81, 0xdb},  // PREFIX (mcpool p2pool-dgb)
    {0x48, 0xa4, 0xeb, 0xc3, 0x1b, 0x79, 0x81, 0x15},  // IDENTIFIER (mcpool p2pool-dgb)
    0x1e,   // address_version_p2pkh (DGB legacy D...)
    0x3f,   // address_version_p2sh  (DGB legacy S...)
    {{"<SERVER_PUBLIC_IP_B>", 8022}, {"<SERVER_PUBLIC_IP_C>", 8022}, {"dgb.mastercryptopool.net", 8022}, {"dgb2.mastercryptopool.net", 8022}, {"dgb3.mastercryptopool.net", 8022}, {"p2pool.e-pool.net", 29922}},
    3301, 3300,
    {10, 20, 50, 4320, 20},  // mcpool p2pool-dgb networks/digibyte.py
    33, 17
};

// DASH (X11): одна сеть с Python p2pool-dash (dashpay/p2pool-dash). Stratum 7903, P2P 8999.
static NetConfig s_dash{
    "dash",
    9998,   // rpc_port (dashd default)
    8999,   // p2p_port (Python P2P_PORT = 8999)
    7903,   // stratum_port / web (Python WORKER_PORT = 7903)
    PowAlgo::X11,
    {},
    {0x3b, 0x3e, 0x12, 0x86, 0xf4, 0x46, 0xb8, 0x91},  // PREFIX (Python p2pool-dash)
    {0x72, 0x42, 0xef, 0x34, 0x5e, 0x1b, 0xed, 0x6b},  // IDENTIFIER (Python p2pool-dash)
    0x4c,   // address_version_p2pkh (DASH X...)
    0x10,   // address_version_p2sh  (DASH legacy 7...)
    {{"31.25.241.224", 8999}, {"5.188.104.245", 8999}, {"66.151.242.154", 8999}, {"83.221.211.116", 8999},
     {"<SERVER_PUBLIC_IP_B>", 8999}, {"<SERVER_PUBLIC_IP_C>", 8999}, {"crypto.office-on-the.net", 8999}, {"p2pool.2sar.ru", 8999}, {"dash01.p2poolmining.us", 8999}, {"dash02.p2poolmining.us", 8999}},
    3301, 3300,
    {20, 100, 10, 4320, 20},  // dashpay/p2pool-dash networks/dash.py (Share 16 / X11)
    16, 0
};

// Dash testnet — p2pool-dash networks/dash_testnet.py (отдельная sharechain от mainnet)
static NetConfig s_dash_testnet{
    "dash_testnet",
    19998,  // dashd -testnet rpc
    18999,  // P2P_PORT
    17903,  // WORKER_PORT stratum+web
    PowAlgo::X11,
    {},
    {0x19, 0x8b, 0x64, 0x4f, 0x68, 0x21, 0xe3, 0xb3},
    {0xb6, 0xde, 0xb1, 0xe5, 0x43, 0xfe, 0x24, 0x27},
    0x8c,   // P2PKH testnet (y...)
    0x13,   // P2SH testnet (8/9...)
    {},     // пустой bootstrap — локальные минитесты
    3301, 3300,
    {20, 100, 10, 4320, 20},  // p2pool-dash networks/dash_testnet.py
    16, 0
};

// BCH: jtoomim p2pool P2P 9349. Stratum/web 9338 (в т.ч. http://p2pool.ru:9338/) — override в bitcoincash.conf при необходимости (классический jtoomim часто 9348).
static NetConfig s_bitcoincash{
    "bitcoincash",
    8432,   // rpc_port
    9349,   // p2p_port (Python P2P_PORT = 9349)
    9338,   // stratum_port / web (сеть; классический jtoomim — 9348)
    PowAlgo::SHA256D,
    {},  // BCH без segwit; правило "segwit" ломает совпадение coinbase/merkle с майнерами
    /* p2pool wire PREFIX/IDENTIFIER — из jtoomim p2pool/p2pool/networks/bitcoincash.py (НЕ bitcoind magic e3e1f3e8). */
    {0xac, 0x9a, 0x8f, 0xda, 0x9a, 0x91, 0x1b, 0xce},  // PREFIX
    {0xb8, 0x26, 0xc0, 0xa5, 0x1d, 0xdc, 0x2d, 0x2b},  // IDENTIFIER (константа в Python, не sha256(PREFIX))
    0x00,   // address_version_p2pkh (BCH legacy 1...)
    0x05,   // address_version_p2sh  (BCH legacy 3...)
    // jtoomim/p2pool networks/bitcoincash.py BOOTSTRAP_ADDRS + проверенные хосты; IP — запас если DNS недоступен.
    // UI http://<SERVER_PUBLIC_IP_B>:9338/static/ — тот же узел; P2P только :9349 (см. outbound приоритет в p2p_server.cpp).
    {{"p2p-spb.xyz", 9349}, {"p2pool-bch.altcoin.site", 9349}, {"<SERVER_PUBLIC_IP_B>", 9349}, {"woff.toom.im", 9349},
     {"crypto.office-on-the.net", 9349}, {"31.25.241.224", 9349}, {"5.188.104.245", 9349}, {"66.151.242.154", 9349},
     {"83.221.211.116", 9349}, {"<SERVER_PUBLIC_IP_C>", 9349}, {"ml.toom.im", 9349}, {"bch.p2pool.leblancnet.us", 9349},
     {"siberia.mine.nu", 9349}},
    /* 3502: сетевой стандарт для BCH jtoomim sharechain; min 1400 сохраняем для входящей совместимости.
     * В mixed-сетях сниженный version и/или нестандартный gentx (operator fee) могут увести в отдельный сегмент. */
    3502, 1400,
    {60, 200, 3, 4320, 32},  // jtoomim/p2pool networks/bitcoincash.py
    33, 0   // NewShare без segwit_data (в bitcoincash.py нет SEGWIT_ACTIVATION_VERSION)
};

// Vertcoin: node RPC + stratum wiring.
// NOTE: p2pool sharechain PREFIX/IDENTIFIER are configured for this deployment.
static NetConfig s_vertcoin{
    "vertcoin",
    5888,   // rpc_port (vertcoind mainnet default)
    9346,   // p2pool p2p_port
    9171,   // stratum_port / web
    PowAlgo::VERTHASH,
    {"segwit"},
    {0x1c, 0x0c, 0x1c, 0x71, 0xcc, 0x19, 0x7b, 0xc1},  // PREFIX from live VTC peers (p2p-spb cluster)
    {0xa0, 0x6a, 0x81, 0xc8, 0x27, 0xca, 0xb9, 0x83},  // IDENTIFIER from p2pool-vtc
    0x47,   // address_version_p2pkh (V...)
    0x05,   // address_version_p2sh (3...)
    {{"fr1.vtconline.org", 9346},
     {"p2proxy.vertcoin.org", 9346},
     {"vtc.consumableresources.com", 9346},
     {"p2p-spb.xyz", 9346},
     {"ekb.p2p-spb.xyz", 9346},
     {"rov.p2p-spb.xyz", 9346},
     {"usa.p2p-spb.xyz", 9346}},
    3501, 3500,
    {15, 200, 12, 8640, 20},
    33, 17
};

const NetConfig* getNetConfig(const std::string& net_name) {
    if (net_name == "bitcoin") return &s_bitcoin;
    if (net_name == "litecoin") return &s_litecoin;
    if (net_name == "dash") return &s_dash;
    if (net_name == "dash_testnet") return &s_dash_testnet;
    if (net_name == "bitcoincash" || net_name == "bch") return &s_bitcoincash;
    if (net_name == "digibyte" || net_name == "dgb") return &s_digibyte;
    if (net_name == "vertcoin" || net_name == "vtc") return &s_vertcoin;
    return nullptr;
}

} // namespace p2pool
