# Рабочий режим p2pool-cc (mainnet)

## Режим по умолчанию: один порт Stratum + веб (как Python p2pool)

Как в классическом **Python p2pool**, процесс слушает **один TCP-порт**: на нём и **Stratum** (`mining.*`), и **HTTP** (`/`, `/stats`, …). **Отдельный nginx не нужен** — браузер и майнер ходят напрямую на `http://HOST:PORT/` и `stratum+tcp://HOST:PORT`.

По сравнению с типичным Python-стеком (Twisted + один поток / ограниченный async), в **p2pool-cc** уже есть, например:

- **Ограниченный пул потоков** на приём Stratum-сессий (`P2POOL_STRATUM_IO_THREADS`, `P2POOL_STRATUM_ACCEPT_QUEUE` в `main.cpp`) вместо неограниченного `std::thread(...).detach()` на каждый connect.
- **P2P ingest pool** (`P2pServer`) для тяжёлой обработки шар с сети.
- **Юнит-тесты** инфраструктуры: `ctest -R thread_pool` (сборка с `P2POOL_BUILD_TESTS=ON`, по умолчанию включено).

Дальнейшее усиление под экстремальный PH/s — **async Stratum (Asio)** при **`P2POOL_STRATUM_ASIO=1`** (см. **`docs/STRATUM_ASIO.md`**); тяжёлая часть после приёма шары (`share_tracker.add` + P2P broadcast) уже выносится в фоновый пул: **`P2POOL_STRATUM_SHARE_POST_THREADS`**, **`P2POOL_STRATUM_SHARE_POST_QUEUE`**.

### Раздельные порты Stratum и Web (снижает «захлёбывание» `/stats`)

Если в `config/*.conf` задать **`web_port`** отличным от **`stratum_port`** (или передать `--web-port` и `--stratum-port` вручную), процесс поднимает **два listen-сокета**: майнинг только на Stratum-порту, HTTP (`/stats`, UI) — на web-порту. Майнерам указывайте `stratum+tcp://HOST:STRATUM_PORT`; мониторинг и браузер — `http://HOST:WEB_PORT/stats`.

Пулы потоков: **`P2POOL_WEB_IO_THREADS`**, **`P2POOL_WEB_ACCEPT_QUEUE`** (HTTP), плюс уже существующие **`P2POOL_STRATUM_IO_THREADS`**, **`P2POOL_STRATUM_ACCEPT_QUEUE`**.

Скрипт **`scripts/p2pool-healthcheck-all.sh`** при раздельных портах должен дергать URL **`http://127.0.0.1:<web_port>/stats`**, а не Stratum-порт. Для BTC по умолчанию остаётся `:9334` (совмещённый режим).

## Опционально: префикс URL за reverse proxy (`P2POOL_HTTP_ROOT`)

Если перед пулом стоит **любой** reverse proxy (nginx, Caddy, Traefik и т.д.) и внешний путь вида `/bch/`, задайте в окружении **`P2POOL_HTTP_ROOT=/bch`**. Тогда HTML/JSON со ссылками используют этот префикс на том же хосте, а **Stratum по-прежнему** на прямом порту узла, например `stratum+tcp://<хост>:9338`. Настройка маршрутизации на стороне прокси — на усмотрение оператора (отдельный `stream` для Stratum, path-based routing для HTTP и т.д.).

**DigiByte Skein** (порт :5029 в таблице ниже) часто поднимают отдельным процессом — префикс к нему может не применяться.

## Сети и порты (Stratum + веб на одном порту)

| Сеть         | Stratum/Web | P2P   | PoW     | Конфиг              |
|-------------|-------------|-------|---------|---------------------|
| Bitcoin     | 9334        | 9333  | sha256d | `config/bitcoin.conf` |
| Litecoin    | 9327        | 9339  | scrypt | `config/litecoin.conf` |
| Bitcoin Cash| 9338        | 9349  | sha256d | `config/bitcoincash.conf` |
| Dash        | 7903        | 8999  | x11     | `config/dash.conf` |
| DigiByte    | 5027        | 8022  | sha256d | `config/digibyte.conf` |

**Vertcoin (VTC)** в этом дереве не запускается через `p2pool-cc` / `run-pool.sh` (юнит и конфиги VTC удалены). Классический Python-пул: `/root/old/p2pool` и Docker-образ `p2pool-old-lyra2:py2` (см. `DOCKER.md` там).

Запуск одной сети: `./run-pool.sh <net>` из корня `p2pool-cc`. Сеть **dash_testnet** в `run-pool.sh` отключена (только mainnet в проде).

После обновления кода: пересборка + рестарт всех пулов одной командой:

```bash
./scripts/rebuild_and_restart_all_pools.sh
```

Вручную (эквивалент):

```bash
cd build && cmake .. -DCMAKE_BUILD_TYPE=Release && make -j"$(nproc)" && ctest --output-on-failure
sudo systemctl restart p2pool-cc-btc.service p2pool-cc-ltc.service p2pool-cc-dgb.service p2pool-cc-dash.service p2pool-cc-bch.service
```

(полные ноды `p2pool-*d` перезапускать не обязательно при изменении только `p2pool-cc`.)

**`public_ip`** в каждом `config/*.conf` — публичный IP **этого** сервера (см. комментарии в `bitcoin.conf`).

## Проверка всех пулов

### 1) Stratum (subscribe + authorize, без майнинга)

```bash
cd /root/p2pool/p2pool-cc
python3 -u scripts/stratum_smoke_test.py
```

Переменная `SMOKE_STRATUM_HOST=IP` — если проверяете удалённо.

### 2) Юнит-тесты (CMake / ctest)

```bash
cd build && ctest -R thread_pool --output-on-failure
```

### 2a) Healthcheck (`p2pool-healthcheck-all.sh`)

- Таймаут `curl` к `/stats`: по умолчанию **`P2POOL_HEALTH_MAX_TIME=10`** (сек).
- Перед рестартом **BTC** скрипт проверяет RPC ноды: **`P2POOL_HEALTH_RPC_CMD_BTC`** (по умолчанию `timeout 8 bitcoin-cli getblockchaininfo`). Если команда **не** выполняется, в лог пишется `daemon_rpc_down skip_pool_restart` и **юнит пула не перезапускается** (проблема на стороне bitcoind).
- Для **BCH** задайте **`P2POOL_HEALTH_RPC_CMD_BCH`** (например путь к `bitcoin-cli` с `-datadir=…`), иначе логика «не рестартовать при падении ноды» для BCH не включена.

### 3) Короткий майнинг по очереди (одна NVIDIA)

Требуется `/root/miners/wildrig-multi` и OpenCL (`ocl-icd-libopencl1`, `libnvidia-compute-*`).

```bash
SMOKE_MINING_SECS=15 /root/p2pool/p2pool-cc/scripts/mining_smoke_all.sh
```

- **BTC / BCH / DGB**: `-a sha256d`
- **Dash**: `-a x11`
- **Litecoin**: WildRig **не** содержит scrypt; скрипт выводит `http://HOST:9327/stats`. Для реального майнинга LTC нужен майнер со Stratum и **scrypt** (отдельно).

## Майнеры (памятка)

| Монета | Алгоритм | Пример майнера на Linux |
|--------|----------|-------------------------|
| BTC/BCH/DGB | sha256d | WildRig, др. |
| Dash | x11 | WildRig (TRM без x11 в вашей сборке) |
| LTC | scrypt | ASIC / майнер со Stratum v1, **не** старый pooler `minerd` к p2pool |

## Логи и веб

- Совмещённый режим: `http://<хост>:<stratum_port>/stats` и тот же порт для Stratum.
- Раздельные порты: `/stats` и UI на **`web_port`**, Stratum на **`stratum_port`**.

### Сложность Stratum и UI (частые вопросы)

- **Стартовая сложность** — из **`stratum_difficulty`** в `config/*.conf` (или `--stratum-difficulty`).
- **Vardiff:** по умолчанию **включён** — после принятых шар `mining.set_difficulty` подстраивается по EMA интервала между шарами (цель ~15 с). Отключить: `Environment=P2POOL_VARDIFF=0` в unit. Параметры: `P2POOL_VARDIFF_TARGET`, `P2POOL_VARDIFF_MIN`, `P2POOL_VARDIFF_MAX`.
- Те же параметры можно задавать прямо в `config/*.conf`: `vardiff_target`, `vardiff_min`, `vardiff_max` (их применяет `run-pool.sh` через env).
- **`/stats`:** `stratum_share_difficulty` (старт из конфига), `vardiff_enabled`, `vardiff_target_sec`, `pool_hashrate_hs_est`, `coinbase_value_sats`, массив **`miner_rows`** (хешрейт, diff, ETT, доля выплаты по узлу), `stratum_extranonce2_bytes`=4, `stratum_extranonce_total_bytes`=8.
- **Опциональная dev-комиссия:** `P2POOL_DEV_FEE_PCT` (по умолчанию 0) и `P2POOL_DEV_FEE_ADDRESS` (если не задан — fallback на `P2POOL_OPERATOR_ADDRESS`, затем `address` из config).
- **Extranonce (ASIC):** в ответе `mining.subscribe` — **`extranonce1`** (4 байта, hex) + **`extranonce2_size`=4**; в coinbase **8 байт** (4+4).
- **ASIC/Bitmain coinbase safety:** `P2POOL_MAX_COINBASE_OUTPUTS=N` ограничивает число выходов coinbase. Если выплат больше `N`, пул оставляет только топ `N` по сумме, а остаток добавляет в donation output. В логе: `[WARN] Coinbase outputs truncated ...`.
- **MRR/NiceHash compatibility caps:** `P2POOL_VARDIFF_MAX_FOR_MRR=4000000` (по умолчанию 4,000,000) принудительно ограничивает session difficulty, чтобы не уйти в несовместимые форматы сложности.
- **Fixed difficulty per session:** можно задать в `USER` или `PASS` как `address+1024` (или `address.worker+2048`). Для такой сессии vardiff отключается.
- **ccminer / «stratum time … in the future» на гигантских числах, без зелёных accepted:** часть майнеров ждёт в `mining.notify` поля `version` / `nbits` / `ntime` в **другом порядке байт в hex-строке**. Для совместимости: `Environment=P2POOL_STRATUM_NOTIFY_HEX_BE=1` (в unit-файле). По умолчанию — поведение как раньше (LE в hex).
- Таблица майнеров: оценка **хешрейта** и **прогноза выплаты** по **этому узлу** (не глобальный p2pool sharechain).

Проверка `extranonce2_size` через `nc`:

```bash
printf '{"id":1,"method":"mining.subscribe","params":[]}\n' | nc 127.0.0.1 9338
```

В ответе `result` третий элемент должен быть `4` (размер `extranonce2` в байтах).

## Отладка отклонённых шар (Stratum)

Если майнер получает `mining.submit` → `false` без причины:

```bash
# в unit-файле или перед запуском:
Environment=P2POOL_DEBUG_SHARES=1
```

В stderr пула появится строка `share rejected` с `algo`, `nbits`, `stratum_diff` (без nonce).  
Для **Litecoin (scrypt)** при отклонении всех шар сверьте с нодой coinbase/merkle (segwit/MWEB); классификация — отдельная проверка.

## Журнал systemd

```bash
journalctl -u p2pool-cc-btc.service -n 100 --no-pager
# ... аналогично p2pool-cc-bch, p2pool-cc-ltc, p2pool-cc-dgb, p2pool-cc-dash
```

Сообщения `P2P: read failed` — нормальное закрытие соединений с другими пирами, не ошибка пула.

## P2P Bitcoin Cash (порт 9349, не Stratum 9338)

- **Bootstrap** в коде — только **`host:9349`**. Подключаться к пирам на **9338** бессмысленно (там Stratum/HTTP).
- **`addr_from` в `version`:** объявляется **ваш P2P listen-порт** (`--p2p-port` или по умолчанию `9349` для BCH). Задайте **`P2POOL_PUBLIC_IP=<WAN IPv4>`**, иначе многие пиры рвут TCP после `version`.
- **Фаервол (Ubuntu):**
  - `sudo ufw allow 9349/tcp comment 'p2pool P2P BCH'`
  - `sudo ufw status` или `sudo iptables -L -n | grep 9349`
- **Проверка снаружи:** с другой машины `nc -vz <ваш_публичный_IP> 9349` (или `telnet`).
- **Отладка кадров:** `P2POOL_P2P_MSG=1` — hex всех сообщений + краткие строки `[P2P] OUT version:…` / `[P2P] IN sharereq:…`. Утилита: `build/p2pool-p2p-probe p2p-spb.xyz 9349 3502` (см. `tools/p2pool_p2p_probe.cpp`).

## Vertcoin (отдельно от p2pool-cc)

Пул VTC на этом сервере: **legacy Python P2Pool** в `/root/old/p2pool` (Lyra2RE2, см. `DOCKER.md`). Сервис **`p2pool-cc-vtc`** и примеры конфигов VTC для `p2pool-cc` удалены.
