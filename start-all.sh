#!/bin/bash
# Start all p2pool-cc pools (for systemd / after reboot)
cd "$(dirname "$0")"
./p2pool-cc start btc
./p2pool-cc start ltc
./p2pool-cc start bch
./p2pool-cc start dash
./p2pool-cc start dgb
