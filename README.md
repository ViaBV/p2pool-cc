# p2pool-cc

C++ implementation of a [p2pool](https://github.com/p2pool/p2pool)-style node: Stratum mining, P2P sharechain, web UI, multi-network configs under `config/`.

## Build

```bash
mkdir -p build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . -j"$(nproc)"
ctest --output-on-failure
```

## Documentation

| Document | Topics |
|----------|--------|
| **[docs/STRATUM_ASIO.md](docs/STRATUM_ASIO.md)** | Async Stratum (`P2POOL_STRATUM_ASIO=1`), split ports, tuning, migration plan, benchmarks |
| [docs/OPERATIONAL.md](docs/OPERATIONAL.md) | Ports, thread pools, healthchecks, day-to-day operation |
| [install/README.md](install/README.md) | Release tarball layout |

For **high miner counts** (many concurrent Stratum sessions, lower per-connection overhead), use **StratumAsioServer** as described in **`docs/STRATUM_ASIO.md`** (`P2POOL_STRATUM_ASIO=1` with **separate** Stratum and web ports). Legacy `StratumServer` remains the default when the variable is unset.

## Quick run

See `run-pool.sh` and `docs/OPERATIONAL.md`. Migration helper: `scripts/migrate_to_asio.sh`, load test: `scripts/benchmark_stratum.sh`.
