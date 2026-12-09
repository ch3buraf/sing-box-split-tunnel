#!/usr/bin/env python3
"""router_files.py — ЕДИНАЯ таблица файлов роутера Jeton (правило 2: одна правда живёт в одном месте).

Кто читает:
  push-router-scripts.py — заливка файлов на роутер (таблица PAIRS);
  setup-core.py          — сборка нового Core из репозитория и сверка «живое vs репозиторий»;
  deploy-ax3000.py       — пути rule-set'ов (RULESETS_LOCAL/REMOTE);
  build-rulesets.py      — те же пути.

Все файлы роутера лежат локально в jeton/ (единственный дом скриптов роутера).
Конфиг и rule-set'ы — в out/FINAL/. Копий скриптов в out/CORE-SNAPSHOT/ больше нет:
каталог удалён 03.12, снимок тащил за собой устаревший crontab и дубль subhub-pool.
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
JETON = os.path.join(HERE, "jeton")            # единственный дом файлов роутера
FINAL = os.path.join(HERE, "out", "FINAL")     # канон конфига и rule-set'ов
FINAL_CFG = os.path.join(FINAL, "ax3000-config.json")
FINAL_CFG_REL = "out/FINAL/ax3000-config.json"         # относительный путь: deploy-ax3000.py
                                                           # узнаёт по нему «канон» (is_final)
RULESETS_LOCAL = os.path.join(FINAL, "rulesets")
RULESETS_REMOTE = "/etc/sing-box/rulesets/"

# локально (в jeton/) → (путь на роутере, режим)
PAIRS = {
    "sing-box.init": ("/etc/init.d/sing-box", "755"),
    "subhub": ("/opt/etc/subhub", "755"),
    "subhub-pool": ("/opt/etc/subhub-pool", "755"),
    "dns-pool.sh": ("/opt/etc/dns-pool.sh", "755"),
    "nodecheck.sh": ("/etc/sing-box/nodecheck.sh", "755"),
    "discord-udp.sh": ("/etc/sing-box/discord-udp.sh", "755"),
    "restore114.sh": ("/etc/sing-box/restore114.sh", "755"),
    "unpin-check.sh": ("/opt/etc/unpin-check.sh", "755"),
    "sb-fallback": ("/opt/etc/sb-fallback", "755"),
    "sub-sync.sh": ("/opt/etc/sub-sync.sh", "755"),
    "sub-rotate.sh": ("/opt/etc/sub-rotate.sh", "755"),
    "jsonflat.awk": ("/opt/etc/jsonflat.awk", "755"),
    "sb-learn": ("/opt/etc/sb-learn", "755"),
    "sb-seed": ("/opt/etc/sb-seed", "755"),
    "ru-blocked-refresh": ("/opt/etc/ru-blocked-refresh", "755"),
    "ratdet": ("/opt/etc/ratdet", "755"),
    "ratdet.awk": ("/opt/etc/ratdet.awk", "755"),
    "ratdet.nft": ("/opt/etc/ratdet.nft", "755"),
    "zapret.sh": ("/opt/etc/zapret.sh", "755"),
    "zapret.nft": ("/opt/etc/zapret.nft", "755"),
    "zapret.hostlist": ("/opt/etc/zapret.hostlist", "755"),
    "rc.local": ("/etc/rc.local", "755"),
    "crontab": ("/etc/crontabs/root", "600"),
}


def local_path(name):
    """Путь локальной копии файла роутера (в jeton/)."""
    return os.path.join(JETON, name)
