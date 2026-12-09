# Установка «матрёшки»

Пошаговая установка роутерного стека sing-box (раздельный тоннель) на Jeton AX3000 Core
или совместимый роутер OpenWrt 22.03. Все команды — из корня репозитория.
## 1. Требования

| | |
|---|---|
| Роутер | Jeton AX3000 Core (или OpenWrt 22.03 с busybox, armv5/soft-float, ~240 МБ RAM, без USB) |
| ПК | Python 3.11+ и `pip install paramiko` |
| Ядро sing-box | 1.14.4 для linux/armv5: официальный бинарь или slim-сборка (шаг 6) |
| Доступ | SSH к роутеру из локальной сети |

Проверка: `python --version` (нужен 3.11+) и
`python -c "import paramiko; print(paramiko.__version__)"`.

> У CPU роутера нет FFP/VFP, поэтому нужно soft-float (GOARM=5): ядро под hard-float
> падает с SIGILL. Все сборки здесь используют GOARM=5.

## 2. Подготовка: доступ к роутеру

| Переменная | Назначение | По умолчанию |
|---|---|---|
| `ROUTER_HOST` | IP-адрес роутера | `192.168.1.1` |
| `ROUTER_PASS` | пароль пользователя `root` | **обязательно задаётся вами** |

```bash
export ROUTER_HOST=192.168.1.1
export ROUTER_PASS='<пароль root>'
```

PowerShell: `$env:ROUTER_HOST = "192.168.1.1"`, `$env:ROUTER_PASS = "<пароль root>"`.
Проверка: `python diag-ax3000.py status` — сводка состояния роутера, код возврата `0`. При
ошибке аутентификации проверьте `ROUTER_PASS` и сеть: скрипты авторизуются по паролю
через paramiko.

## 3. Шаг 1. Сборка правил

Скачивает публичные списки блокировок и собирает файлы правил sing-box в
`out/FINAL/rulesets/` (JSON-исходники и бинарные `.srs`).

```bash
python build-rulesets.py
```

Ожидается: сводка по каждому списку и строка `Все шаги ОК. Каталог: out/FINAL/rulesets`,
код возврата `0`. Нужен интернет. Флаги: `--only geosite|subnets|hostings|inside|ads|geoip|upstream`,
`--with-hostings`. Недоступный список даёт `[WARN]` и заглушку — установка продолжается.

## 4. Шаг 2. Добавление подписки

```bash
python add-subscription.py
```

Интерактивный выбор источника (URL подписки / отчёт Happ / v2RayTun). Результат —
`out/<имя>-<дата>/` с файлами `ax3000-config.json`, `xkeen-04_outbounds.json`,
`vless-links.txt`, `tun-routes.sh`. Подробно — [SUBSCRIPTIONS.md](SUBSCRIPTIONS.md).

## 5. Шаг 3. Проверки перед деплоем

```bash
python dry-run-pc.py                  # пробный запуск конфига на ПК
python dry-run-config.py              # проверка на роутере, ядро 1.14.4
python dry-run-config.py --legacy     # проверка на роутере, ядро 1.12
```

Ожидается: строка с кандидатом, размером, режимом split и `MemAvailable`, затем
`check: rc=0`. Коды возврата: `0` — ок, `2` — на роутере меньше 55 МБ свободно, `3` —
`sing-box check` не прошёл (живой конфиг не тронут). `dry-run-pc.py` требует локальный бинарь
sing-box 1.14.4 для Windows в `out/sing-box-1.14.4-windows/sing-box.exe`.

## 6. Шаг 4. Деплой конфига

```bash
python deploy-ax3000.py out/FINAL/ax3000-config.json
```

Скопируйте сгенерированный конфиг в `out/FINAL/ax3000-config.json` — это каноническое
место, которое правит `split-mode.py` и из которого читают `prune-nodes.py`. Можно
деплоить и файл из каталога подписки напрямую.

Деплой идёт по принципу check-first: сверка живого конфига → загрузка rule-set'ов →
`sing-box check` → перезапуск → проверка слушателей `7878/5335/9090/9091` → автооткат при
регрессии. Флаги: `--reset-pool` (залить состав пула из файла), `--governor`, `--force`,
`--host <ip>`, `--no-auto-pull`. Ошибка `Нет локальных rule-set'ов` = пропущенный шаг 3.

## 7. Шаг 5. Скрипты роутера

```bash
python push-router-scripts.py
python push-router-scripts.py rc.local crontab
```

Первая команда заливает демоны и утилиты из `jeton/` в `/opt/etc/`: governor, watchdog,
DNS-ротацию, рефлекс «на лету», самообучение, синхронизацию подписок, обход DPI. Вторая —
файлы автозапуска; без них не заработают governor и восстановление ядра после перезагрузки.
Скрипты ничего не перезапускают. Ожидается: по строке на файл — путь на роутере и размер,
код возврата `0`.

## 8. Шаг 6. Ядро sing-box 1.14.4

Штатное ядро 1.12.17 из прошивки не умеет всё, что нужно split-режиму. Официальный бинарь
занимает 73,8 МБ и живёт в `/tmp` (tmpfs = RAM): на 240 МБ это вытесняет клиентов, и
Wi-Fi у них рвётся. Slim-сборка — 37,9 МБ, разница +36 МБ RAM. Собирается одним скриптом
(Go скачивается сам):

```bash
powershell -ExecutionPolicy Bypass -File tools/build-slim-core.ps1
```

Ожидается: размер, md5 и sha256 бинаря, сверка sha256 с эталоном; код возврата `0` только
при совпадении. Результат: `out/sing-box-1.14.4-slim-armv5/sing-box`. Только проверка без
сборки: `-SkipBuild`.

Установка на роутер:

```bash
python restore114-upload.py --variant slim        # рекомендуется
python restore114-upload.py --variant official    # бинарь заранее в out/sing-box-1.14.4-armv5/
python restore114-upload.py --rollback            # откат к официальному ядру
```

Ожидается: загрузка чанками по SSH, проверка md5 на роутере, перезапуск sing-box и
сообщение о готовности; код возврата `0`.

После перезагрузки slim-ядро пропадает (tmpfs), но `restore114.sh` ставит его сам: из
`rc.local` (~90 с после старта) и по cron. Если не восстановилось:

```bash
python diag-ax3000.py raw 'sh /etc/sing-box/restore114.sh'
```

> Не считайте хеши больших файлов на роутере: чтение 74 МБ из zram идёт минутами и
> обрывает Wi-Fi у беспроводных клиентов. Проверяйте размер через `ls -l`.

## 9. Шаг 7. Обход DPI (движок полосы)

Движок `tpws` работает локальным SOCKS-прокси и подключается к sing-box отдельным
outbound'ом.

```bash
python upload-tpws.py
python diag-ax3000.py raw 'sh /opt/etc/zapret.sh start'
python diag-ax3000.py raw 'sh /opt/etc/zapret.sh status'
```

`upload-tpws.py` сверяет sha256 локального бинаря (`out/zapret-tpws-armv5/tpws`, либо
свой путь через `--bin <путь>`), заливает его в `/opt/etc/tpws` и проверяет хеш на
роутере; код возврата `0` при совпадении. В `status` должно быть видно таблицу
`inet zapret` и процесс `tpws`. Остановка: `sh /opt/etc/zapret.sh stop`.

## 10. Проверка после установки

```bash
python diag-ax3000.py health   # rc=0, если всё живо
python diag-ax3000.py status   # состояние sing-box
python diag-ax3000.py dns      # цепочка DNS
python diag-ax3000.py mem      # память
```

`health` проверяет, что sing-box запущен и защищён от OOM, нет осиротевших тестовых
процессов, слушатели `7878/5335/9090/9091` на месте, тоннель пропускает трафик и обход DPI
отвечает. Режим `all` = status + dns.

Раздельный тоннель:

```bash
python split-mode.py on
python deploy-ax3000.py out/FINAL/ax3000-config.json
python verify-split.py          # rc=0, если все пути ок
python split-mode.py off
python deploy-ax3000.py out/FINAL/ax3000-config.json
```

Без аргумента `python split-mode.py` печатает текущее состояние режима.

Дежурный мониторинг (раз в 5 минут проверяет канал, обход DPI и память):
`python monitor/watch-rungate.py --interval 300`. Журнал — `out/monitor/night-watch.log`,
один цикл — `--once`. Чтобы мониторинг пережил закрытие терминала, запускайте его
отвязанно.

Веб-панель (только чтение состояния роутера, LAN-only): `python web-board.py`, порт `8123`.

Тесты: `bash tests/test-restore114.sh` и `python -m pytest tests -q`. Ожидается: `ok=N fail=0`
и `passed`, код возврата `0`.

## 11. Что делать при ошибке

| Симптом | Что делать |
|---|---|
| `check не прошёл` в dry-run | прочитать сообщение `sing-box check`; при `deprecated` в DNS-правилах убрать `ip_cidr` из DNS-rule-set'ов — подсети живут только в route-only правилах |
| `Мало памяти` (rc=2) | перейти на slim-ядро (шаг 8) и повторить |
| `Нет локальных rule-set'ов` | `python build-rulesets.py` |
| `Мало флеша` при деплое | удалить старые `/etc/sing-box/config.json.bak-*` и повторить |
| `Нет бинаря sing-box` | собрать slim или положить официальный бинарь в `out/` |
| Нет сети | `python diag-ax3000.py health`, затем `status` и `dns` |
| У клиентов рвётся Wi-Fi | перейти на slim-ядро, `python diag-ax3000.py mem` |
| `RTC отключено` в Discord | `python diag-ax3000.py discord`; при необходимости расширить `discord-udp.sh` и список подсетей |

Пошаговая диагностика: `python diag-ax3000.py raw 'netstat -tln'`, `raw 'free -m'`,
`raw 'logread | tail -30'`.

## 12. Откат

| Что | Как |
|---|---|
| Ядро | `python restore114-upload.py --rollback` |
| Конфиг | деплой откатывается сам; вручную — `ls -t /etc/sing-box/config.json.bak-*`, копия обратно, рестарт `/etc/init.d/sing-box` |
| Раздельный тоннель | `python split-mode.py off` + деплой |
| Правила | `python push-ruleset.py <тег>` перезаливает конкретный rule-set |
| Обход DPI | `python diag-ax3000.py raw 'sh /opt/etc/zapret.sh stop'` |

Ядро и формат конфига должны совпадать по версии (1.14 ↔ 1.12).

## 13. Что дальше

[SUBSCRIPTIONS.md](SUBSCRIPTIONS.md) — подписки и ноды. [FREE-NODES.md](FREE-NODES.md) —
резерв бесплатных нод. [ARCHITECTURE.md](ARCHITECTURE.md) — схема трафика.
[TROUBLESHOOTING.md](TROUBLESHOOTING.md) — типовые сбои.