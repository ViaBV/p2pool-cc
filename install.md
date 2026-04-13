# Установка p2pool-cc в Linux

Пошаговая установка p2pool-cc (C++ decentralized mining pool для Bitcoin и Litecoin) на типичных дистрибутивах Linux.

---

## Требования

- **Сборка:** компилятор C++ (поддержка C++17), CMake ≥ 3.14, OpenSSL, libcurl
- **Запуск:** запущенный **bitcoind** (BTC), **litecoind** (LTC) или BCH-нода (bchd/Bitcoin ABC) с включённым RPC

Порты по умолчанию:

| Сеть         | Stratum | Web UI | P2P  | RPC (нода) |
|--------------|---------|--------|------|------------|
| Bitcoin      | 9334    | 9434   | 9335 | 8332       |
| Litecoin     | 9327    | 9427   | 9326 | 9332       |
| Bitcoin Cash | 9344    | 9444   | 9345 | 8332       |

---

## 1. Зависимости для сборки

Установите пакеты для вашего дистрибутива.

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install -y build-essential cmake libssl-dev libcurl4-openssl-dev
```

- `build-essential` — gcc/g++, make  
- `cmake` — сборка  
- `libssl-dev` — OpenSSL  
- `libcurl4-openssl-dev` — libcurl  

### Fedora / RHEL / CentOS / Rocky / AlmaLinux

```bash
sudo dnf install -y gcc-c++ cmake openssl-devel libcurl-devel
```

На старых CentOS/RHEL может быть `yum` вместо `dnf`.

### openSUSE / SUSE

```bash
sudo zypper install -y gcc-c++ cmake libopenssl-devel libcurl-devel
```

### Arch Linux

```bash
sudo pacman -S --needed base-devel cmake openssl curl
```

### Alpine Linux

```bash
sudo apk add build-base cmake openssl-dev curl-dev
```

---

## 2. Получение исходников

Склонируйте репозиторий или скопируйте папку проекта на сервер:

```bash
git clone <URL_репозитория> p2pool-cc
cd p2pool-cc
```

Либо распакуйте архив в каталог `p2pool-cc` и перейдите в него.

---

## 3. Сборка

Из корня проекта:

```bash
mkdir -p build
cd build
cmake ..
make -j$(nproc)
```

Исполняемый файл: `build/p2pool-cc`.

При первой конфигурации CMake скачает заголовки **nlohmann/json** (FetchContent), нужен доступ в интернет.

---

## 4. Конфигурация (перед первым запуском)

### Конфиг для Litecoin

```bash
cp config/litecoin.conf.example config/litecoin.conf
nano config/litecoin.conf
```

Заполните (значения из `litecoin.conf` вашей ноды):

```
rpc_user=ваш_rpcuser_из_litecoin.conf
rpc_password=ваш_rpcpassword
address=LВаш_LTC_адрес_для_выплат
```

При необходимости укажите `rpc_host`, `stratum_port`, `web_port`, `p2p_port`.

### Конфиг для Bitcoin

```bash
cp config/bitcoin.conf.example config/bitcoin.conf
nano config/bitcoin.conf
```

Аналогично задайте `rpc_user`, `rpc_password`, `address` (BTC-адрес) из `bitcoin.conf` ноды.

### Конфиг для Bitcoin Cash

```bash
cp config/bitcoincash.conf.example config/bitcoincash.conf
nano config/bitcoincash.conf
```

Требуется BCH-нода (bchd, Bitcoin ABC, BCHN) с RPC на порту 8332. Аналогично укажите `rpc_user`, `rpc_password`, `address` (BCH-адрес).

---

## 5. Запуск

### Через wrapper (рекомендуется)

В корне проекта лежит скрипт `p2pool-cc`. Сделайте его исполняемым и запускайте пул:

```bash
chmod +x p2pool-cc
./p2pool-cc start ltc    # Litecoin в фоне
./p2pool-cc start btc    # Bitcoin в фоне
./p2pool-cc start bch    # Bitcoin Cash в фоне
```

Остановка / перезапуск / статус:

```bash
./p2pool-cc stop ltc
./p2pool-cc restart ltc
./p2pool-cc show ltc
```

Процесс запускается через `nohup` и не завершится при закрытии SSH.

### Прямой запуск бинарника

Без конфига (значения по умолчанию и из кода):

```bash
./build/p2pool-cc --net litecoin --rpc-user USER --rpc-password PASS --address LВашАдрес
```

С конфигом параметры задаются в `config/litecoin.conf` или `config/bitcoin.conf`, wrapper подставляет их сам.

---

## 6. Нода (bitcoind / litecoind)

p2pool-cc подключается к полной ноде по RPC. Нода должна быть установлена и запущена отдельно.

- **Litecoin:** установите Litecoin Core, в `litecoin.conf` задайте `rpcuser`, `rpcpassword`, `server=1`, при необходимости `rpcbind`/`rpcallowip`. Порт RPC по умолчанию: **9332**.
- **Bitcoin:** то же для Bitcoin Core: `bitcoin.conf`, `rpcuser`, `rpcpassword`, `server=1`. Порт RPC: **8332**.

Проверка RPC (LTC):

```bash
curl -u USER:PASS http://127.0.0.1:9332 -d '{"jsonrpc":"1.0","method":"getblockcount","params":[]}'
```

После синхронизации ноды можно запускать p2pool-cc.

---

## 7. Файрвол и порты

Если пул доступен с других машин, откройте порты:

- **Litecoin:** Stratum **9327**, Web **9427**, P2P **9326**
- **Bitcoin:** Stratum **9334**, Web **9434**, P2P **9335**

Пример (ufw, LTC):

```bash
sudo ufw allow 9327/tcp
sudo ufw allow 9427/tcp
sudo ufw allow 9326/tcp
sudo ufw reload
```

---

## 8. Проверка после установки

1. Запуск пула: `./p2pool-cc start ltc` (или `btc`).
2. Логи: `tail -f run/p2pool-litecoin.log` (или `p2pool-bitcoin.log`).
3. Web UI: в браузере открыть `http://<IP_сервера>:9427` (LTC) или `:9434` (BTC).
4. Майнеры подключаются к Stratum: `stratum+tcp://<IP>:9327` (LTC) или `:9334` (BTC).

---

## Сборка на Windows (MSYS2)

Чтобы получить **p2pool-cc.exe** и запускать пул на Windows:

1. **Установите [MSYS2](https://www.msys2.org/)** и откройте терминал **MSYS2 MinGW 64-bit** (не MSYS2 MSYS и не UCRT).

2. **Установите зависимости:**
   ```bash
   pacman -Syu
   pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-cmake mingw-w64-x86_64-make mingw-w64-x86_64-openssl mingw-w64-x86_64-curl
   ```

3. **Соберите проект** (путь к папке с исходниками — ваш, например `C:/p2pool-cc`):
   - Если папку **копировали с Linux** или в `build/` уже есть кэш от другой машины — удалите `build` целиком или хотя бы `build/CMakeCache.txt`, иначе CMake выдаст ошибку про несовпадение путей.
   ```bash
   cd /c/p2pool-cc
   rm -rf build
   mkdir build
   cd build
   cmake .. -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
   cmake --build . -j4
   ```
   (Вместо `make -j4` можно использовать `cmake --build . -j4`, если `make` не в PATH.)  
   Исполняемый файл: `build/p2pool-cc.exe`.

4. **Запуск:** в командной строке Windows или в MinGW shell:
   ```bash
   ./build/p2pool-cc.exe --net litecoin --rpc-user USER --rpc-password PASS --address LВашАдрес
   ```
   Конфиг `config/litecoin.conf` / `config/bitcoin.conf` на Windows не подхватывается скриптом `p2pool-cc` (bash), поэтому параметры задают вручную или пишут .bat, который вызывает exe с нужными флагами.

5. **Зависимости для exe:** OpenSSL и libcurl подтягиваются при сборке. При переносе `p2pool-cc.exe` на другой ПК могут понадобиться DLL из MSYS2 (например `libssl-3-x64.dll`, `libcrypto-3-x64.dll`, `libcurl-4.dll` и их зависимости) — скопируйте их из `mingw64/bin/` рядом с exe или добавьте эту папку в PATH.

---

## Перенос на другой сервер

- **Только бинарник:** скопируйте папку с собранным `build/p2pool-cc` и скриптом `p2pool-cc`. На новом сервере должны быть те же или более новые версии glibc/libstdc++ (тот же или новее дистрибутив). Скопируйте при необходимости каталоги `config/` и `run/`.
- **Надёжный вариант:** перенесите исходники, установите зависимости по шагу 1 и заново выполните шаги 3–5 на целевом сервере.

Дополнительно: [RUN.md](RUN.md) — управление, конфиги, порты.
