# Полный бэкап p2pool-cc — что внутри и как запустить

## Состав архива `p2pool-cc-FULL-BACKUP-*.tar.gz`

| Путь в архиве | Назначение |
|---------------|------------|
| `build/p2pool-cc` | Собранный бинарник (если был собран до упаковки) |
| `src/`, `include/`, `CMakeLists.txt`, `litecoin_scrypt/` | Исходники для пересборки |
| `config/*.conf` | Конфиги пулов (RPC, адреса, vardiff, `public_ip`, порты) |
| `web/classic/` | Classic UI (`index.html`, `share.html`) |
| `run-pool.sh`, `start-all.sh`, `p2pool-cc` | Скрипты запуска |
| `scripts/`, `docs/` | Вспомогательные скрипты и документация |
| `systemd/` | Примеры unit-файлов для `systemd` |
| `BACKUP_README.txt` | Краткая памятка из корня архива |

**Не включено (экономия места):** `build/_deps` (зависимости CMake скачиваются при сборке), кэш CMake. При необходимости полная пересборка: см. ниже.

---

## Требования к серверу

- Linux x86_64, `g++`, `cmake`, `make`, `openssl` dev, `pthread`.
- Для работы пулов — запущенные full node’ы с RPC (Bitcoin, Litecoin, …) с параметрами как в `config/*.conf`.
- **Prune:** если в `getblockchaininfo` у ноды `pruned=true`, держите достаточный `prune=` (см. `docs/AI_DEPLOY_<SERVER_PUBLIC_IP_B>.md`). Слишком маленький prune ломает стабильность.

---

## Быстрый старт (бинарник уже в архиве)

```bash
sudo mkdir -p /opt/p2pool-cc
sudo tar -C /opt -xzf p2pool-cc-FULL-BACKUP-*.tar.gz
# имя каталога внутри архива может быть p2pool-cc или с датой — переименуйте в p2pool-cc при необходимости
sudo mv /opt/p2pool-cc-* /opt/p2pool-cc 2>/dev/null || true

chmod +x /opt/p2pool-cc/run-pool.sh /opt/p2pool-cc/build/p2pool-cc

# Правка путей в config/*.conf под ваш сервер:
# - public_ip=<публичный IP этой машины>
# - rpc_user / rpc_password под ваши ноды
# - address / fallback по желанию

# Один пул вручную:
cd /opt/p2pool-cc && ./run-pool.sh bitcoin

# Или через systemd (примеры unit-файлов в архиве):
sudo cp /opt/p2pool-cc/systemd/p2pool-cc-btc.service.example /etc/systemd/system/p2pool-cc-btc.service
# При необходимости скопируйте ltc/bch/dash/dgb аналогично; поправьте WorkingDirectory/ExecStart
sudo systemctl daemon-reload
sudo systemctl enable --now p2pool-cc-btc.service
```

Проверка:

```bash
curl -s http://127.0.0.1:9334/stats | head -c 200
```

Порты по умолчанию см. `PORTS.md` / `config/*.conf`.

---

## Пересборка с нуля (если бинарник не подходит под ОС)

```bash
cd /opt/p2pool-cc
mkdir -p build && cd build
cmake ..
make -j$(nproc)
```

Затем в `run-pool.sh` путь к бинарнику уже `build/p2pool-cc`.

---

## Systemd: зависимости от нод

В примерах unit’ов можно указать:

```ini
After=network-online.target bitcoind.service
```

Подставьте реальные имена сервисов ваших нод (`litecoind`, `dashd`, …).

---

## Безопасность

- Не публикуйте архив с реальными `rpc_password` в открытый доступ.
- Для продакшена ограничьте RPC ноды `127.0.0.1` и firewall на stratum/p2p порты.

---

## Восстановление на другом IP

1. Распаковать архив.
2. Во всех `config/*.conf` выставить `public_ip=<новый публичный IP>`.
3. Обновить RPC-пароли/пользователей под новые ноды.
4. Пересобрать при смене libc/архитектуры.
5. Перезапустить systemd или `run-pool.sh`.

---

## Контрольный список после деплоя

```bash
for p in 9334 9327 5027 7903 9338; do
  echo "=== $p ==="
  curl -s --max-time 2 http://127.0.0.1:$p/stats | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('network'), 'peers', d.get('p2p_peers_in'), d.get('p2p_peers_out'))" 2>/dev/null || echo FAIL
done
```

Ожидается валидный JSON и осмысленные `network` / peers (после синхронизации сети p2pool).
