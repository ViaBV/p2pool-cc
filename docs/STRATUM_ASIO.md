# StratumAsioServer (async Stratum)

Режим **асинхронного Stratum** на **standalone Asio** (один `io_context`, accept + сессии на I/O-потоке, тяжёлый `mining.submit` — в `thread_pool`, ответ — обратно на I/O). Включение: **`P2POOL_STRATUM_ASIO=1`** (Linux, сборка с `P2POOL_USE_STANDALONE_ASIO=ON`).

Подробности реализации: `include/p2pool/stratum_asio.hpp`, `src/stratum_asio.cpp`. Нагрузочный тест: `tests/stratum_load_test.py`, `scripts/benchmark_stratum.sh`.

---

## Архитектура (кратко)

| Компонент | Роль |
|-----------|------|
| **`asio::io_context`** | Принятие TCP, чтение строк JSON-RPC, очереди записи, `post` для безопасного доступа к сессиям. |
| **`StratumAsioServer::Session`** | Состояние сессии (`subscribe` → `authorize` → `ACTIVE` после первого `mining.notify`), `worker_name_`, `difficulty_`, копия текущего `StratumJob`, vardiff-статистика. |
| **`asio::thread_pool`** | Валидация `mining.submit` (общий код с legacy: `stratum_submit_worker_run`). |
| **`broadcast_job` / `setJob`** | Одна сериализация `mining.notify` на обновление шаблона; рассылка готовой строки в **ACTIVE**-сессии (`send_raw`). |
| **Legacy `StratumServer`** | Поток на соединение + блокирующий I/O; карты `fd → …` внутри сервера. |

---

## Преимущества перед legacy

1. **Масштабируемость:** один (или несколько) поток(ов) I/O обслуживает тысячи idle/long-lived соединений без `pthread` на каждый клиент; типичный паттерн для высокой конкуррентности Stratum.
2. **Память:** нет линейного роста стека потоков с числом майнеров; сессии — объекты в куче + очереди записи.
3. **CPU на шаблоне блока:** одна JSON-строка `mining.notify` на всех (legacy при рассылке с префиксом `set_difficulty` на fd собирает сообщение чаще).
4. **Предсказуемость:** очереди Asio + явный `post` на I/O-поток снижают гонки при `setJob` и отключении сессий.

Ограничения и честность: **«5000+ ASIC на одном инстансе»** зависят от CPU, сети, латентности RPC/GJT и от того, что тяжёлая часть submit уже вынесена в пул (`stratum_submit_worker_run`). Рекомендуется **нагрузочный прогон** (`scripts/benchmark_stratum.sh`) и **поэтапный rollout** (ниже).

---

## Как включить

```bash
export P2POOL_STRATUM_ASIO=1
# обязательно разные порты Stratum и Web (см. ниже)
./p2pool-cc --net dash --stratum-port 7903 --web-port 7904 ...
```

В **systemd** — в `Environment=` юнита. Без переменной используется **legacy** `StratumServer` (поток на соединение через пул приёма в `main.cpp`).

---

## Требования к портам

При **`P2POOL_STRATUM_ASIO=1`** процесс **обязан** слушать **Stratum** и **HTTP** на **разных** портах (`--stratum-port` ≠ `--web-port`). Иначе `p2pool-cc` завершится с ошибкой: combined-listener и отдельный accept Asio **не могут** делить один TCP-порт без доработки.

- Майнеры: `stratum+tcp://HOST:STRATUM_PORT`
- Браузер / мониторинг: `http://HOST:WEB_PORT/stats`

---

## Рекомендации по настройке

| Переменная | Назначение |
|------------|------------|
| **`P2POOL_STRATUM_IO_THREADS`** | Потоки пула приёма **legacy**-Stratum (если ASIO выключен). При ASIO=1 accept идёт внутри Asio — этот пул не используется для Stratum; оставьте для HTTP при split. |
| **`P2POOL_STRATUM_ACCEPT_QUEUE`** | Очередь accept legacy; при чистом Asio-Stratum на отдельном порте релевантность ниже. |
| **`P2POOL_STRATUM_SHARE_POST_THREADS`** / **`P2POOL_STRATUM_SHARE_POST_QUEUE`** | Фоновая отправка шар в sharechain + P2P (общий путь legacy/Asio). |
| **`P2POOL_STRATUM_MAX_CLIENTS`** | Лимит сессий в **legacy** `StratumServer`. В **StratumAsioServer** на момент документа отдельного env-лимита нет — используйте `ulimit -n`, firewall и план миграции по нагрузке. |
| **`P2POOL_INGEST_WORKERS`** | Пул обработки входящих P2P-шар (`P2pServer`, до 256 воркеров). При большом числе майнеров и активном P2P имеет смысл выставить явно. |
| **`P2POOL_STRATUM_MSG=1`** | Диагностика Stratum в stderr. |

Дополнительно см. **`docs/OPERATIONAL.md`**.

---

## Нагрузочная проверка

```bash
# minimal StratumAsioServer (noop submit), см. scripts/benchmark_stratum.sh
BENCHMARK_CLIENTS=1000 BENCHMARK_DURATION=10 STRATUM_BENCH_PORT=19338 \
  ./scripts/benchmark_stratum.sh
# порог p95 (мс) — вручную к вызову python:
python3 tests/stratum_load_test.py --host 127.0.0.1 --port 19338 --clients 1000 --duration 10 \
  --fail-if-p95-ms 100 --max-socket-errors 0
```

**Стабильность «несколько часов»** на проде: проверяется оператором (CPU, RSS, `/stats`, логи, доля reject). Автоматизируйте `curl` на web-порт и алерты по процессу.

### Пример прогона (minimal `StratumAsioServer`, CI-подобная машина)

Команда: `stratum_load_test.py --clients 1000 --duration 8 --fail-if-p95-ms 100` против `p2pool-cc --stratum-asio-test` на одном хосте.

Ориентир результата: **p95 latency submit-RPC ≈ 30 ms**, **0 socket_errors**, throughput ответов **~30k/s** (зависит от CPU; при `--fail-if-p95-ms 100` тест проходит). Для gate в `benchmark_stratum.sh`:

```bash
BENCHMARK_CLIENTS=1000 BENCHMARK_DURATION=10 STRATUM_BENCH_PORT=19338 \
  BENCHMARK_PY_EXTRA='--fail-if-p95-ms 100 --max-socket-errors 50' \
  ./scripts/benchmark_stratum.sh
```

---

## План миграции (поэтапно)

### Шаг 0 — подготовка

- Сборка с Asio: `P2POOL_USE_STANDALONE_ASIO=ON` (по умолчанию в CMake).
- Прогон `ctest` и `scripts/benchmark_stratum.sh` на стенде.
- Зафиксировать текущие **stratum_port**, **web_port**, RPC.

### Шаг 1 — второй инстанс (blue/green)

Поднять **второй** `p2pool-cc` с тем же RPC/конфигом сети, но **другими** портами (и **другим** `p2p_port`, если оба на одной машине):

- `P2POOL_STRATUM_ASIO=1`
- `--stratum-port <NEW_STRATUM>` (например `19338`)
- `--web-port <NEW_WEB>` (например `19339`)
- `--p2p-port` отличный от основного инстанса

Убедиться, что `/stats` на новом web-порту открывается и шаблон блока обновляется.

### Шаг 2 — nginx stream (опционально)

Если нужен **один внешний Stratum-порт** для майнеров, пока часть ходит на legacy, часть на Asio:

- **`stream`** upstream с двумя `server` (legacy-порт и new-порт), балансировка `least_conn` или веса.
- Отдельный `server` для TLS/прокси при необходимости.

Пример блока (подставьте IP/порты) — см. вывод **`scripts/migrate_to_asio.sh`**.

### Шаг 3 — перевод майнеров

- Постепенно переключать воркеров на **новый** URL (`stratum+tcp://host:NEW`) или через DNS (A/AAAA на тот же хост, смена SRV/имени пула).
- Наблюдать accepted/reject и задержки.

### Шаг 4 — мониторинг

- Latency submit: см. `tests/stratum_load_test.py` на стенде; в проде — метрики с майнеров / логи.
- **CPU / RSS** процесса, **`/stats`**, доля **rejected** Stratum.
- P2P: не забыть про второй инстанс и дублирование исходящих соединений — обычно **миграция** заканчивается **одним** основным инстансом.

### Шаг 5 — стабилизация и отключение legacy

- Когда трафик и метрики стабильны, отключить legacy-порт / убрать upstream, оставить один инстанс с `P2POOL_STRATUM_ASIO=1`.
- Обновить документацию для пользователей пула (новый порт, если менялся).

---

## Вспомогательный скрипт

**`scripts/migrate_to_asio.sh`** — проверки, пример второго инстанса, фрагмент **nginx stream**, команды мониторинга. По умолчанию **не** запускает длительные процессы без явных флагов (см. `--help` в скрипте).

---

## См. также

- `docs/OPERATIONAL.md` — порты, пулы потоков, healthcheck.
- `scripts/benchmark_stratum.sh` — автоматизированный мини-бенчмарк.
- `main.cpp` — `P2POOL_STRATUM_ASIO`, раздельные порты.
