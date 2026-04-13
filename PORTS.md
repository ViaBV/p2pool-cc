# Порты p2pool-cc и совместимость с Python p2pool

Порты приведены к значениям из официального Python p2pool ([p2pool/p2pool](https://github.com/p2pool/p2pool)). **Один порт на монету** — stratum (майнеры) и веб-интерфейс на одном порту (общепринятая схема в сети p2pool).

| Сеть      | Stratum + Web (один порт) | P2P (узлы) |
|-----------|---------------------------|------------|
| Bitcoin   | 9334                      | 9333       |
| Litecoin  | 9327                      | 9338 (или 9339, если BCH занял 9338 на том же хосте) |
| Bitcoin Cash | 9338                      | 9349       |
| Dash      | 7903                      | 8999       |
| DigiByte (sha256) | 5027               | 8022       |
| DigiByte (scrypt) | 5025               | —          |

Майнер: `stratum+tcp://хост:ПОРТ`, браузер: `http://хост:ПОРТ` (или `https://` при прокси) — один и тот же порт.

**Протокол:** Для Bitcoin и Litecoin в коде совпадают PREFIX и IDENTIFIER с Python p2pool — одна sharechain. DASH выровнен с dashpay/p2pool-dash (P2P 8999, PREFIX/IDENTIFIER из networks/dash.py). BCH выровнен с Python p2pool BCH (PREFIX/IDENTIFIER в network_config.cpp).

**Один хост: Bitcoin p2pool и Litecoin Core** — у Litecoin Core по умолчанию `port=9333` (P2P), тот же порт нужен **p2pool-cc Bitcoin** для входящих пиров sharechain. На совмещённом сервере задайте в `litecoin.conf` другой входящий порт, например `port=9335` (исходящие соединения к пирам по-прежнему идут на их `:9333`).
