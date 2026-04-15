# p2pool-cc — запуск LTC и BTC

См. также **[docs/OPERATIONAL.md](docs/OPERATIONAL.md)** — все сети, порты, рабочий режим, скрипты проверки пулов (`scripts/stratum_smoke_test.py`, `scripts/mining_smoke_all.sh`, `scripts/smoke_all.sh`).

## Расположение проекта

Проект: `/root/p2pool/p2pool-cc` — канонический корень, без изменений при добавлении других сетей.

---

## Конфиги (RPC, кошелёк, порты)

### Файлы конфигурации

- **Bitcoin**: `config/bitcoin.conf`
- **Litecoin**: `config/litecoin.conf`

Скопируйте примеры и отредактируйте:

```bash
cp config/bitcoin.conf.example config/bitcoin.conf
cp config/litecoin.conf.example config/litecoin.conf
nano config/bitcoin.conf   # или vim, etc.
```

### Формат (key=value)

```
rpc_user=bitcoinrpc
rpc_password=ваш_пароль_из_bitcoin.conf
address=1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

# опционально:
rpc_host=127.0.0.1
stratum_port=9334
web_port=9434
p2p_port=9335
```

| Параметр | Описание | По умолчанию |
|----------|----------|--------------|
| `rpc_user` | Логин RPC (из bitcoind/litecoind) | bitcoinrpc / dsa11231da |
| `rpc_password` | Пароль RPC | CHANGEME / 12331ew12da |
| `address` | Кошелёк для выплат (P2PKH) | сеть-specific |
| `rpc_host` | Хост RPC | 127.0.0.1 |
| `stratum_port` | Порт Stratum | 9334 (BTC) / 9327 (LTC) |
| `web_port` | Порт Web UI | stratum+100 |
| `p2p_port` | Порт P2P | 9335 (BTC) / 9326 (LTC) |

Wrapper при `start` читает `config/bitcoin.conf` или `config/litecoin.conf` и передаёт параметры в бинарник.

### Аргументы командной строки (без конфига)

Можно передавать всё напрямую:

```bash
./build/p2pool-cc --net bitcoin \
  --rpc-user myuser --rpc-password mypass \
  --address 1MKK8VFFtxiGYqmKyMDpSuTXFmVFtGn6es
```

Полный список: `--net`, `--address`, `--rpc-host`, `--rpc-user`, `--rpc-password`, `--stratum-port`, `--web-port`, `--p2p-port`.

## Сборка

```bash
cd /root/p2pool/p2pool-cc/build
cmake ..
make
```

Исполняемый файл: `build/p2pool-cc`

---

## Управление через wrapper (рекомендуется)

Wrapper `p2pool-cc` управляет процессом: запуск в фоне, выживание при закрытии SSH, управление по сети.

### Команды (англ.)

```bash
cd /root/p2pool/p2pool-cc

./p2pool-cc start btc       # start Bitcoin pool (background)
./p2pool-cc start ltc       # start Litecoin pool (background)

./p2pool-cc show btc        # show status and stats for Bitcoin
./p2pool-cc show ltc        # show status for Litecoin

./p2pool-cc restart btc     # restart Bitcoin pool
./p2pool-cc restart ltc     # restart Litecoin pool

./p2pool-cc stop btc        # stop Bitcoin pool
./p2pool-cc stop ltc        # stop Litecoin pool
```

Можно писать `bitcoin`/`litecoin` вместо `btc`/`ltc`.

### Идентификация процесса после закрытия SSH

Процесс запускается через `nohup` и продолжает работать после закрытия SSH. Для проверки:

- `./p2pool-cc show btc` или `./p2pool-cc show ltc` — статус, PID и stats (если curl доступен)
- Логи: `tail -f /root/p2pool/p2pool-cc/run/p2pool-bitcoin.log` или `p2pool-litecoin.log`
- PID-файлы: `run/p2pool-bitcoin.pid`, `run/p2pool-litecoin.pid`

Идентификация процесса в системе:
```bash
ps aux | grep p2pool-cc
pgrep -a p2pool-cc
```

---

## Прямой запуск (без wrapper)

```bash
cd /root/p2pool/p2pool-cc/build

# Litecoin
./p2pool-cc --net litecoin
# или с адресом и портами:
./p2pool-cc --net litecoin --address LUzYCDVUyM7HkjF8AHBCZSCuMwSJFvuRwy

# Bitcoin
./p2pool-cc --net bitcoin
./p2pool-cc --net bitcoin --address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
```

Прямой запуск завершится при закрытии SSH. Для фоновой работы используйте wrapper или `nohup`.

---

## Порты по умолчанию

| Сеть    | Stratum | Web UI | P2P   | RPC (node) |
|---------|---------|--------|-------|------------|
| Bitcoin | 9334    | 9434   | 9335  | 8332       |
| Litecoin| 9327    | 9427   | 9326  | 9332       |

---

## Требования

1. **Litecoin**: `litecoind` с RPC на 9332, rpcuser/rpcpassword в `litecoin.conf`
2. **Bitcoin**: `bitcoind` с RPC на 8332, rpcuser/rpcpassword в `bitcoin.conf`

Подключение: `127.0.0.1` (user/password задаются в main.cpp или позже через конфиг).

---

## Web UI

После запуска Web UI доступен, например:

- Litecoin: `http://<IP>:9427`
- Bitcoin:  `http://<IP>:9434`

Интерфейс: тёмная тема, бейдж **C++ · Fault-tolerant · Low memory** — отличает p2pool-cc от Python-версии.
