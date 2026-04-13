# Отчёт: совместимость p2pool-cc с Python p2pool (одна сеть)

**Дата:** 2026-02-27

## Цель
Привести все пулы p2pool-cc на сервере к одной сети с соответствующими Python p2pool (PREFIX, IDENTIFIER, P2P порты), чтобы C++ и Python ноды обменивались shares и отображали блоки сети.

---

## Внесённые изменения

### Bitcoin (BTC)
- **Источник:** p2pool/p2pool `networks/bitcoin.py`
- **PREFIX / IDENTIFIER:** уже совпадали с Python (2472ef181efcd37b / fc70035c7a81bc6f)
- **P2P порт:** 9333
- **Stratum/Web:** 9334
- **Итог:** без изменений, совместимость сохранена

### Litecoin (LTC)
- **Источник:** p2pool/p2pool `networks/litecoin.py`
- **PREFIX / IDENTIFIER:** уже совпадали (7208c1a53ef629b0 / e037d5b8c6923410)
- **P2P порт:** был 9326 → **9338** (как в Python)
- **Stratum/Web:** 9327
- **Bootstrap:** crypto.office-on-the.net, ltc.p2pool.leblancnet.us, litecoin-p2pool.com, forre.st, p2pool.space (порт 9338)

### Bitcoin Cash (BCH)
- **Источник:** jtoomim/p2pool `networks/bitcoincash.py`
- **PREFIX:** был e3e1f3e8... → **ac9a8fda9a911bce**
- **IDENTIFIER:** был b826c0a5... → **b826c0a51ddc2d2b**
- **P2P порт:** 9349
- **Stratum/Web:** был 9338 → **9348** (как WORKER_PORT в jtoomim; освобождает 9338 для LTC P2P)
- **Bootstrap:** ml.toom.im, bch.p2pool.leblancnet.us, siberia.mine.nu (порт 9349)

### Dash (DASH)
- **Источник:** dashpay/p2pool-dash `networks/dash.py`
- **PREFIX:** был (net magic) → **3b3e1286f446b891**
- **IDENTIFIER:** был свой → **7242ef345e1bed6b**
- **P2P порт:** был 7904 → **8999**
- **Stratum/Web:** 7903
- **Bootstrap:** crypto.office-on-the.net, p2pool.2sar.ru, dash01/02.p2poolmining.us (порт 8999)

### DigiByte (DGB)
- **Источник:** mcpool/p2pool-dgb `networks/digibyte.py`
- **PREFIX:** был (net magic) → **5685a276c2dd81db**
- **IDENTIFIER:** был свой → **48a4ebc31b798115**
- **P2P порт:** был 5026 → **8022**
- **Stratum/Web:** 5027 (в Python WORKER_PORT 9022; оставлен 5027 для совместимости с принятыми портами)
- **Bootstrap:** dgb.mastercryptopool.net, dgb2/3.mastercryptopool.net, p2pool.e-pool.net:29922

---

## Порты после выравнивания

| Сеть    | Stratum + Web | P2P   |
|---------|----------------|-------|
| Bitcoin | 9334          | 9333  |
| Litecoin| 9327          | 9338  |
| BCH     | **9348**      | 9349  |
| DASH    | 7903          | **8999** |
| DGB     | 5027          | **8022** |

---

## Результаты теста (после рестарта)

- **LTC (9327):** block_height есть, job_id есть, Node peers in 0 / out 0
- **BCH (9348):** block_height есть, job_id есть, Node peers in 0 / out 0
- **DASH (7903):** block_height есть, job_id есть, Node peers in 0 / out 0
- **DGB (5027):** block_height 0, job_id connecting (нода digibyted в синхронизации)

Все пулы слушают нужные порты (9327, 9338, 9348, 9349, 7903, 8999, 5027, 8022).

**Node peers 0/0:** протокол и параметры выровнены с Python; для появления пиров нужно открыть P2P порты (9333, 9338, 9349, 8999, 8022) и дать время на установление исходящих/входящих соединений. Возможны отличия в версии/подверсии протокола (version message), что может требовать дополнительной отладки.

---

## Обновлённые файлы

- `src/network_config.cpp` — PREFIX, IDENTIFIER, p2p_port, bootstrap для всех сетей
- `src/web_ui.cpp` — порт BCH 9348 в навигации и stratum
- `PORTS.md` — актуальные порты
- `/root/www-p2pool/`, `/var/www/p2pool/` — BCH порт 9348 в списке пулов и скрипте обновления
- `after-reboot-status.sh` — проверка порта 9348 для BCH
