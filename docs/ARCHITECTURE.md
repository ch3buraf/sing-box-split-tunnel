# Архитектура «матрёшки»

Роутерный стек: sing-box в раздельном (split) режиме на Jeton AX3000 Core / OpenWrt.
Роутер — шлюз домашней LAN-сети: часть трафика идёт напрямую, часть через
VPN-ноду, часть через обход DPI (полоса zapret).

Примеры адресов — документарные (RFC 5737: 192.0.2.0/24, example.com).

---

## 1. Схема пути трафика

```
        ┌──────────────┐
        │  LAN-клиент  │  TCP, iifname br-lan
        └──────┬───────┘
               ▼
        ┌───────────────────────────────────────────┐
        │ nft: table ip vpnredir, chain pre        │
        │ • return для 10/8, 172.16/12, 192.168/16│
        │ • tcp → redirect to :7878                 │
        └──────┬────────────────────────────────────┘
               ▼
        ┌───────────────────────────────────────────┐
        │ sing-box 1.14.4                           │
        │ inbound redir-in :7878   dns-in :5335     │
        │ inbound mx-in :9091 (mixed)               │
        │ inbound clash_api :9090   route tun10     │
        └──────┬────────────────────────────────────┘
               │ route-правила (по порядку)
     ┌─────────┼───────────────┬──────────────────┐
     ▼         ▼               ▼                  ▼
  direct    proxy          forced-in          zapret-socks
  (напр.)   (селектор)      :7879              :10900
     │         │               │                  │
     │         └─► auto (urltest)                └─► tpws (обход DPI)
     │             └─► ручные ноды / free-auto (резерв)
     ▼
  ┌───────────────────────────────────────────┐
  │ DNS: dnsmasq → sing-box dns-in :5335     │
  │ • заблокированное → DoH через тоннель    │
  │ • прочее зарубежное → DoH напрямую        │
  │ • .ru, адреса нод → local-direct          │
  └───────────────────────────────────────────┘
  UDP не проксируется, кроме голоса Discord (nft udpmark → tun10); QUIC отбрасывается.
```

| Ветка | Что попадает | Куда идёт |
|---|---|---|
| direct | всё, что не подпадает под списки тоннеля | напрямую в интернет |
| proxy | заблокированные домены, широкий tunnel-default | селектор proxy → auto (urltest) |
| forced-in :7879 | адреса из nft-множества tunnel_ips | принудительно в тоннель |
| zapret-socks | хосты полосы (rule-set zapret-direct) | локальный socks → tpws |

Трафик самого роутера в sing-box **не попадает**: nft-редирект ловит только
iifname br-lan. Записи outbound/direct в журнале sing-box — это трафик
LAN-клиентов, а не самого роутера.

---

## 2. Почему sing-box 1.14.4

Прошивка содержит sing-box **1.12.17** без experimental. Ядро 1.14.4 нужно,
потому что:

* часть актуальных REALITY-нод использует возможности, которых нет в 1.12;
* нужен clash_api (:9090) — governor выбирает ноду через него, без рестарта
  sing-box (рестарт рвёт сессии и голос Discord);
* поддержка актуального формата rule-set'ов и DNS-транспортов.

Ядро лежит в **/tmp/sing-box** — это tmpfs, то есть RAM:

| Вариант | Размер | Когда |
|---|---|---|
| официальное | 73,8 МБ | есть свободная память |
| slim | 37,9 МБ | мало RAM: экономит ~36 МБ |

Slim собирается воспроизводимо: tools/build-slim-core.ps1 (Go + исходники
sing-box v1.14.4, GOARM=5 — у CPU роутера нет VFP). Заливка с ПК:
python restore114-upload.py --variant slim.

**Грабля:** официальное ядро (73,8 МБ) в tmpfs при нехватке памяти уходит в
zram — чтение идёт минутами и рвёт Wi-Fi у клиентов. Проверяйте размер, а не
хеш: python diag-ax3000.py raw 'ls -l /tmp/sing-box'.

Восстановление после ребута: rc.local (+90 с) → sh /etc/sing-box/restore114.sh,
повтор — крон 4:23. Ручная страховка с ПК: restore114.bat или
python restore114-upload.py --variant slim. Скрипт сначала пробует slim, при
неудаче — официальное ядро; всё идёт через тоннель (:9091) со сверкой sha256.

---

## 3. Почему раздельный (split) режим

В «полном» режиме весь зарубежный трафик идёт через ноду: AX3000 с 1 ГБ RAM
становится бутылочным горлышком, скорость падает, латентность российских
сервисов растёт.

Раздельный режим (python split-mode.py on):

* в тоннель уходит только **заблокированное** (около 20 локальных rule-set'ов);
* остальное — напрямую (route.final = direct);
* российские IP (geoip-direct) — напрямую, даже если домен попал под широкий
  tunnel-default;
* DNS разделён: заблокированное — DoH через тоннель, прочее зарубежное —
  DoH напрямую, .ru и адреса нод — локальный plain-IP.

Правила собираются из внешних баз: python build-rulesets.py → out/FINAL/rulesets/*.json
(.srs компилируются на роутере). Проверка глазами клиента: python verify-split.py
(rc=0 — всё сошлось).

---

## 4. Что даёт полоса (обход DPI)

Часть сервисов режется DPI на TLS. Полоса — движок **tpws** в режиме **socks**,
поднятый на роутере:

```
клиент → sing-box → zapret-socks (127.0.0.1:10900) → tpws → сеть
```

* маршрут задаёт правило sing-box, список хостов — rule-set zapret-direct.json;
* движок заливается: python upload-tpws.py;
* управление: sh /opt/etc/zapret.sh start | stop | status;
* **рубльник**: при нехватке памяти или смерти tpws полоса гасится сама;
* таблица inet zapret (наследный blanket-перехват tcp/443) в socks-режиме
  **должна отсутствовать** — она ломает прямой leg sing-box.

---

## 5. Модель процессов и cron

Всё живёт на роутере; с ПК — только управление и диагностика.

| Когда | Что | Роль |
|---|---|---|
| каждую минуту | /opt/etc/subhub-pool | governor: выбор ноды через clash_api, реальные пробы трафика, аварийный переход на резерв. Без рестартов sing-box |
| */5 | /opt/etc/subhub | ватчдог: слушатели 7878/5335/9090/9091, tun10, OOM-защита, keepalive моста, рестарт демонов с молчащим циклом |
| */5 | /opt/etc/dns-pool.sh | ротация резолверов local-direct, откат при регрессии |
| */5 | /opt/etc/sb-fallback daemon | рефлекс «на лету»: ошибка прямого набора → подтверждение → адрес уходит в тоннель через nft-множество tunnel_ips |
| */10 + каждую минуту | /opt/etc/sb-learn | самообучение: зависшие домены → A/B → learned-tunnel; мёртвые прямые UDP-потоки → learned-tunnel-ip |
| */5 | sh /etc/sing-box/discord-udp.sh | маркировка UDP голоса Discord (udpmark, mark 0x2a → tun10) |
| */6 (мин 17) | /opt/etc/sub-sync.sh apply | провайдер сменил ключ/адрес → роутер сам правит конфиг и мост, с проверкой трафика и откатом при регрессии |
| 0 * * * * | /opt/etc/sb-seed | посев sb-learn из внешних баз доменов |
| 30 6 * * * | /opt/etc/ru-blocked-refresh | проверка свежести списка ru-blocked |
| 4 23 * * * | sh /etc/sing-box/restore114.sh | повторное восстановление ядра 1.14.4 |

**Живость демона = свежесть его цикла.** «Процесс есть» — не доказательство
жизни: sb-fallback — /tmp/sb-fallback/poll.ts, sb-learn — /tmp/sb-learn/last-tick,
governor — /tmp/api-tick + строки [POOL], ватчдог — строки [RESTART]/[START]/[OOM],
sing-box — pid + слушатели 7878/5335/9090/9091. Журнал всего:
/opt/var/log/subhub/subhub.log (метки [POOL], [FALLBACK], [LEARN], [ROTATE],
[SUBSYNC], [XRAY], [RESTART]).

---

## 6. Что где живёт

**На роутере:** /tmp/sing-box (ядро, tmpfs = RAM), /etc/sing-box/config.json
(живой конфиг), /etc/sing-box/rulesets/ (.srs — скомпилированные, .json —
source), /etc/sing-box/subs.list и hwid (подписка и идентификатор устройства,
права 600), /opt/etc/* (скрипты демонов), /etc/crontabs/root и /etc/rc.local
(расписание и инициализация), /opt/var/log/subhub/subhub.log (журнал).

**В репозитории (ПК):** out/FINAL/ax3000-config.json — канон конфига,
out/FINAL/rulesets/*.json — исходники rule-set'ов, jeton/ — локальные копии
файлов роутера (единственный дом), deploy-ax3000.py — заливка конфига
(check-first, авто-откат по слушателям), push-router-scripts.py и
push-ruleset.py — заливка скриптов и rule-set'ов, diag-ax3000.py —
диагностика по SSH (только чтение), monitor/watch-rungate.py — дежурный,
reserve/ — резерв бесплатных нод, tests/ — офлайн-тесты.

Правда о состоянии — на роутере (SSH): локальные копии пулов и локов протухают.

---

## 7. Таблица «задача → команда»

| Задача | Команда |
|---|---|
| Один экран «что живо» | python diag-ax3000.py health |
| Осмотр, DNS, матрица резолверов | python diag-ax3000.py status / dns / dnsmatrix |
| Замер нод, реестр живости | python diag-ax3000.py nodes / registry |
| Discord, UDP, просадки, память | python diag-ax3000.py discord / udp / outages / mem |
| Произвольная команда на роутере | python diag-ax3000.py raw 'netstat -tln' |
| Залить конфиг (с сохранением живого пула) | python deploy-ax3000.py out/FINAL/ax3000-config.json --governor |
| Проверка конфига на ПК / на роутере | python dry-run-pc.py / python dry-run-config.py [--legacy] |
| Залить скрипты / один rule-set | python push-router-scripts.py / python push-ruleset.py user-tunnel |
| Собрать rule-set'ы | python build-rulesets.py |
| Включить/выключить split, проверить его | python split-mode.py on / off, python verify-split.py |
| Подтянуть ротации ключей | python pull-rotated.py |
| Добавить подписку | python add-subscription.py |
| Удалить ноду / прямая копия мостовой | python prune-nodes.py --dry-run <тег> / python add-native-copies.py --dry-run <тег> |
| Xray-мост | python build-xray-bridge.py deploy |
| Залить движок полосы | python upload-tpws.py |
| Восстановить ядро 1.14.4 | python restore114-upload.py --variant slim |
| Ночной дежурный | python monitor/watch-rungate.py --interval 300 |
| Веб-панель (только чтение) | python web-board.py → http://<IP-ноута>:8123 |
| Полный фикс одной кнопкой | fix-all.bat |
| Тесты | bash tests/test-restore114.sh, python -m pytest tests -q |

Доступ: export ROUTER_HOST=192.168.1.1 — адрес роутера (по умолчанию
192.168.1.1); export ROUTER_PASS='<пароль root>' — задаёт пользователь. SSH
локальный: роутер виден из домашней сети, интернет для этого не нужен. Команды
длиннее ~20 КБ рвут SSH-сессию — заливайте чанками.

---

## 8. Правила, которые бережут сеть

1. Не деплойте конфиг без inbound redir-in :7878 — без слушателя сеть мертва.
2. Живость ноды меряйте реальным трафиком, а не nc/curl с ПК.
3. Не долбите ноды: массовые пробы с роутера включают rate-limit на WAN.
4. Перезапуск sing-box рвёт голос Discord и сессии.
5. Порты Xray-моста заданы явно в build-xray-bridge.py — не сдвигать.
6. Свободная RAM ниже ~55 МБ — не запускайте пробный инстанс и xray -test.
7. ip_cidr в rule-set, который читают DNS-правила, ядро 1.14 отвергает.

Подробные сценарии отказов — в TROUBLESHOOTING.md.
