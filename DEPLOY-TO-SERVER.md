# Деплой нового p2pool-cc на сервер (79.120.66.81)

На сервере сейчас запущен **старый** бинарник: в логах видны
- `P2P: version too old 1700 < 3301` (нужно min 1400)
- `P2P: version parse failed (payload len=116)` (старый парсер требует best_share_hash)

Новый код это исправляет. Нужно скопировать свежий бинарник на сервер и перезапустить пулы.

## Вариант 1: копирование только бинарника (с машины, где собирали)

На машине, где делали `make` (например, ваш ПК или dev-сервер):

```bash
# Подставить свой логин и хост сервера
scp /root/p2pool/p2pool-cc/build/p2pool-cc root@79.120.66.81:/root/p2pool/p2pool-cc/build/p2pool-cc
```

На сервере 79.120.66.81:

```bash
cd /root/p2pool/p2pool-cc
./p2pool-cc stop ltc; ./p2pool-cc stop bch; ./p2pool-cc stop dash; ./p2pool-cc stop dgb
sleep 2
./start-all.sh
```

## Вариант 2: если код и сборка на том же сервере (79.120.66.81)

Если p2pool-cc уже лежит на 79.120.66.81 и вы там же собираете:

```bash
cd /root/p2pool/p2pool-cc/build && make -j4
cd /root/p2pool/p2pool-cc
./p2pool-cc stop ltc; ./p2pool-cc stop bch; ./p2pool-cc stop dash; ./p2pool-cc stop dgb
sleep 2
./start-all.sh
```

После перезапуска подождите 1–2 минуты и проверьте Node peers на http://79.120.66.81:7903/ и других портах.
