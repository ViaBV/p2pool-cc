# Monero (XMR) в p2pool-cc

Monero использует **отдельный** p2pool ([SChernykh/p2pool](https://github.com/SChernykh/p2pool)) — архитектура отличается от Bitcoin-семейства (RandomX вместо SHA256/Scrypt, Cryptonote). p2pool-cc интегрирует XMR как **сопутствующий сервис**.

## Быстрый старт

### 1. Установка monerod

```bash
# Скачать Monero: https://www.getmonero.org/downloads/
# Запустить с ZMQ (обязательно для p2pool):
./monerod --zmq-pub tcp://127.0.0.1:18083
```

Дождаться полной синхронизации.

### 2. Сборка p2pool для Monero

```bash
sudo apt install git build-essential cmake libuv1-dev libzmq3-dev libsodium-dev libpgm-dev
git clone --recursive https://github.com/SChernykh/p2pool
cd p2pool && mkdir build && cd build
cmake .. && make -j$(nproc)
```

Опционально: положить бинарник в `p2pool-cc/monero-p2pool/build/p2pool`.

### 3. Конфигурация

```bash
cp config/monero.conf.example config/monero.conf
# Отредактировать: указать wallet=ВАШ_XMR_АДРЕС (начинается с 4)
```

### 4. Запуск

```bash
./p2pool-cc start xmr
```

### 5. Майнинг (XMRig)

```bash
./xmrig -o 127.0.0.1:3333
```

## Порты

| Сервис      | Порт   |
|-------------|--------|
| Stratum     | 3333   |
| Web (инфо)  | 9363   |
| P2P p2pool  | 37889  |
| monerod RPC | 18081  |
| monerod ZMQ | 18083  |

## Кнопка XMR в навигации

При запуске любого пула (btc, ltc и т.д.) автоматически поднимается веб-страница `http://HOST:9363/` с инструкциями по Monero. Кнопка XMR в навигации ведёт туда.
