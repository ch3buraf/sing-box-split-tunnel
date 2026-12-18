# Источники публичных списков

`build-rulesets.py` собирает rule-set'ы из открытых публичных источников —
без аккаунтов, ключей и API-токенов. Недоступный источник даёт `[WARN]` и
заглушку, установка продолжается.

| Источник | Что даёт | Куда идёт |
|---|---|---|
| `runetfreedom/russia-blocked-geosite` (GitHub Releases, `ru-blocked.txt`) | домены, заблокированные в РФ | `blocked.json` |
| `runetfreedom/russia-v2ray-rules-dat` (ветка `release`, `sing-box/rule-set-geosite/`) | готовые бинарные `.srs` по категориям | `up-*.srs` |
| `itdoginfo/allow-domains` (`Russia/inside-raw.lst`, `Subnets/IPv4/*.lst`) | курируемые списки «доступно из РФ напрямую» и сервисные подсети | `itdog-inside.json`, `itdog-subnets` |
| `v2fly/domain-list-community` | категории доменов (справочник) | берутся готовые сборки строкой выше |
| `ipdeny.com` (`ru/by/kz-aggregated.zone`) | GeoIP-диапазоны для прямого выхода | `geoip-direct.json` |
| `pgl.yoyo.org/adservers` + `AdAway default hosts` | рекламные домены | `ads.json` (ручные исключения — `ads-allow.json`) |
| Discord Voice (справочник подсетей) | UDP-подсети голоса Discord | `discord-voice-subnets.json` |

Списки владельца (`user-tunnel.json`, `user-direct.json`) и выученные на
роутере (`learned-*`) — локальные; их можно менять кнопками веб-панели или
файлами в `out/FINAL/rulesets/`.

Подробные заметки по каждому внешнему источнику и отклонённым вариантам —
внутренний файл проекта `SOURCES.md` (в публичный экспорт не входит).
