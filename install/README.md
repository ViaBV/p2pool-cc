# Установочный каталог (install)

Внутри лежит **готовый к переносу архив** с бинарником `p2pool-cc` и README для запуска на другой машине.

## Файл

- **`p2pool-cc-linux-amd64.tar.gz`** — распакуйте на целевом Linux x86-64, дальше см. **`p2pool-cc-linux-amd64/README.md`** внутри архива.

## Быстро

```bash
tar xzf p2pool-cc-linux-amd64.tar.gz
cd p2pool-cc-linux-amd64
cat README.md
chmod +x p2pool-cc
```

Архив пересобирается из текущего `build/p2pool-cc` в репозитории (скрипт не обязателен — достаточно повторить шаги из `CMake` + упаковку, либо попросить агента пересоздать каталог).
