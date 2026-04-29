# Installing p2pool-cc on Linux

Step-by-step installation guide for `p2pool-cc` (C++ decentralized mining pool node) on common Linux distributions.

## Requirements

- Build: C++17 compiler, CMake >= 3.14, OpenSSL, libcurl
- Runtime: a synced full node with RPC enabled (`bitcoind`, `litecoind`, or BCH node)

## 1) Install build dependencies

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install -y build-essential cmake libssl-dev libcurl4-openssl-dev
```

### Fedora / RHEL / Rocky / AlmaLinux

```bash
sudo dnf install -y gcc-c++ cmake openssl-devel libcurl-devel
```

### openSUSE / SUSE

```bash
sudo zypper install -y gcc-c++ cmake libopenssl-devel libcurl-devel
```

### Arch Linux

```bash
sudo pacman -S --needed base-devel cmake openssl curl
```

### Alpine Linux

```bash
sudo apk add build-base cmake openssl-dev curl-dev
```

## 2) Get source code

```bash
git clone <REPOSITORY_URL> p2pool-cc
cd p2pool-cc
```

## 3) Build

```bash
mkdir -p build
cd build
cmake ..
cmake --build . -j"$(nproc)"
ctest --output-on-failure
```

Binary path: `build/p2pool-cc`.

## 4) Configure pool network

Copy and edit config template(s):

```bash
cp config/bitcoin.conf.example config/bitcoin.conf
cp config/litecoin.conf.example config/litecoin.conf
cp config/bitcoincash.conf.example config/bitcoincash.conf
```

Set at least:

```ini
rpc_user=YOUR_RPC_USER
rpc_password=YOUR_RPC_PASSWORD
address=YOUR_PAYOUT_ADDRESS
```

Optional keys: `rpc_host`, `stratum_port`, `web_port`, `p2p_port`.

## 5) Start pool

Recommended wrapper:

```bash
chmod +x p2pool-cc
./p2pool-cc start btc
./p2pool-cc start ltc
./p2pool-cc start bch
```

Manage process:

```bash
./p2pool-cc show btc
./p2pool-cc restart btc
./p2pool-cc stop btc
```

## 6) Verify

- Logs: `run/p2pool-*.log`
- Web UI: `http://<SERVER_IP>:<web_port>`
- Stratum endpoint: `stratum+tcp://<SERVER_IP>:<stratum_port>`
- API stats: `http://<SERVER_IP>:<web_port>/stats`

## 7) Optional fees

- `P2POOL_OPERATOR_FEE_PCT` and `P2POOL_OPERATOR_ADDRESS`
- `P2POOL_DEV_FEE_PCT` and `P2POOL_DEV_FEE_ADDRESS`

Important: all nodes that must stay on the same sharechain should use identical fee settings.
