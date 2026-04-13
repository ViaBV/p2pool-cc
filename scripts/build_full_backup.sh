#!/usr/bin/env bash
# Полный бэкап дерева p2pool-cc: исходники, конфиги, web, бинарник, systemd-примеры.
# Запуск: из корня репозитория: ./scripts/build_full_backup.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="${ROOT}/dist"
ARCHIVE_NAME="p2pool-cc-FULL-BACKUP-${STAMP}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

mkdir -p "${OUT}"

echo "[*] Копируем дерево в ${TMP}/${ARCHIVE_NAME} (без тяжёлых артефактов сборки)..."

mkdir -p "${TMP}/${ARCHIVE_NAME}"

rsync -a \
  --exclude='.git/' \
  --exclude='build/_deps/' \
  --exclude='build/CMakeFiles/' \
  --exclude='build/cmake_install.cmake' \
  --exclude='build/CMakeCache.txt' \
  --exclude='build/Makefile' \
  --exclude='build/*.o' \
  --exclude='build/*.a' \
  --exclude='dist/' \
  --exclude='*.tar.gz' \
  "${ROOT}/" "${TMP}/${ARCHIVE_NAME}/"

# Гарантируем наличие бинарника, если он собран
if [[ -f "${ROOT}/build/p2pool-cc" ]]; then
  mkdir -p "${TMP}/${ARCHIVE_NAME}/build"
  cp -a "${ROOT}/build/p2pool-cc" "${TMP}/${ARCHIVE_NAME}/build/"
  echo "[+] Включён build/p2pool-cc"
else
  echo "[!] build/p2pool-cc не найден — в архиве только исходники; пересоберите: mkdir build && cd build && cmake .. && make"
fi

GIT_REV=""
if command -v git >/dev/null 2>&1 && [[ -d "${ROOT}/.git" ]]; then
  GIT_REV="$(cd "${ROOT}" && git rev-parse --short HEAD 2>/dev/null || true)"
fi

cat > "${TMP}/${ARCHIVE_NAME}/BACKUP_README.txt" << EOF
p2pool-cc — полный бэкап
========================
Дата упаковки: ${STAMP}
Каталог исходников: $(basename "${ROOT}")
Git: ${GIT_REV:-N/A}

Что делать дальше
-----------------
1. Распаковать:  tar -xzf ${ARCHIVE_NAME}.tar.gz
2. Читать:       docs/BACKUP_RESTORE.md (подробно: запуск, cmake, systemd, порты)
3. Быстрая проверка бинарника:  chmod +x build/p2pool-cc run-pool.sh && ./run-pool.sh bitcoin

Примеры systemd: systemd/*.service.example (скопировать в /etc/systemd/system/, поправить пути)
EOF

TAR_PATH="${OUT}/${ARCHIVE_NAME}.tar.gz"
echo "[*] Создаём ${TAR_PATH} ..."
tar -C "${TMP}" -czf "${TAR_PATH}" "${ARCHIVE_NAME}"

BYTES="$(stat -c%s "${TAR_PATH}" 2>/dev/null || stat -f%z "${TAR_PATH}" 2>/dev/null || echo 0)"
echo "[+] Готово: ${TAR_PATH} ($(numfmt --to=iec-i --suffix=B "${BYTES}" 2>/dev/null || echo "${BYTES} bytes"))"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT}" && sha256sum "${ARCHIVE_NAME}.tar.gz" > "${ARCHIVE_NAME}.tar.gz.sha256")
  echo "[+] Контрольная сумма: ${OUT}/${ARCHIVE_NAME}.tar.gz.sha256"
fi
