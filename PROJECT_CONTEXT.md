# p2pool-cc — Контекст проекта

> Документ для продолжения работы. Обновлён: 2025-02-16

## Обзор

**p2pool-cc** — децентрализованный майнинг-пул на C++ для BTC, LTC, DASH, BCH, DGB (SHA256/Scrypt/X11). Без Python, минимальный footprint.

## Поддерживаемые сети

| Сеть    | Алгоритм      | RPC порт | Stratum | Web UI | P2P   | Статус        |
|---------|---------------|----------|---------|--------|-------|---------------|
| Bitcoin | SHA256D       | 8332     | 9334    | 9434   | 9335  | ✅ работает   |
| Litecoin| Scrypt        | 9332     | 9327    | 9427   | 9326  | ✅ работает   |
| Dash    | X11           | 9998     | 9358    | 9464   | 9359  | ✅ работает   |
| BCH     | SHA256D       | 8432     | 9344    | 9444   | 9345  | ✅ работает   |
| DGB     | SHA256+Scrypt | 14023    | 9354    | 9454   | 9356  | ✅ работает   |
| Monero  | RandomX       | —        | 3333    | 9363   | 37889 | ⏸️ не настроен|

## Текущие адреса выплат

```
BCH:  1Gr7jVMnyz1tLyYUPxK9KedevhkFVgACYy
DGB:  DBTEXm1b3Ji85joV7buHKavQZAYjwhZTF1
DASH: Xe2u4du97HdRvg45pcVFZkiM7xEujpHoUV
```

BTC и LTC — адреса из соответствующих конфигов (bitcoin.conf, litecoin.conf).

## Структура проекта

```
p2pool-cc/
├── build/              # cmake build
├── config/             # конфиги по сетям
│   ├── bitcoin.conf
│   ├── litecoin.conf
│   ├── bitcoincash.conf
│   ├── digibyte.conf
│   ├── dash.conf
│   ├── monero.conf.example
│   └── telegram-qr.png # QR для Telegram (опционально)
├── run/                # PID-файлы, логи
├── p2pool-cc           # wrapper-скрипт
├── src/
│   ├── main.cpp
│   ├── network_config.cpp
│   ├── work.cpp
│   ├── share_verify.cpp  # X11 в x11_pow_hash()
│   ├── web_ui.cpp        # UI, QR Telegram, footer
│   └── ...
├── include/p2pool/
├── external/x11hash/   # X11 для DASH
└── litecoin_scrypt/    # Scrypt для LTC/DGB
```

## Сборка и запуск

```bash
cd /root/p2pool/p2pool-cc/build
cmake .. && make

# Управление пулами
./p2pool-cc start btc    # bitcoin
./p2pool-cc start ltc    # litecoin
./p2pool-cc start dash   # dash
./p2pool-cc start bch    # bitcoin cash
./p2pool-cc start dgb    # digibyte
./p2pool-cc start xmr    # monero (нужен wallet в config)

./p2pool-cc restart <net>
./p2pool-cc stop <net>
./p2pool-cc show <net>
```

## Web UI и Telegram

- **QR-код Telegram** — справа от XMR в навигации, ссылка на https://t.me/p2poolru  
  Генерируется через api.qrserver.com (без локального файла).

- **Футер** — ссылка https://t.me/p2poolru на всех страницах.

- **Порты Web UI**: BTC 9434, LTC 9427, DASH 9464, BCH 9444, DGB 9454.

## DASH (X11)

- `external/x11hash/` — реализация X11.
- `share_verify.cpp` — `x11_pow_hash()`, `pow_hash()` для PowAlgo::X11.
- `network_config.cpp` — s_dash (RPC 9998, stratum 9358, web 9464, magic 0xBF0C6BBD).
- При `start dash` placeholder на 9464 не запускается (пул сам слушает 9464).

## Monero — TODO

- Требуется `wallet=YOUR_XMR_ADDRESS` в `config/monero.conf`.
- Запуск: `./p2pool-cc start xmr` (использует `scripts/start-monero.sh`).
- После настройки кошелька — перезапустить XMR.

## Делать дальше

1. Настроить Monero (адрес кошелька, monerod) и запустить XMR.
2. При необходимости — обновить адреса BTC/LTC в конфигах.
3. Проверить синхронизацию dashd (DASH показывает "waiting" до полного sync).
