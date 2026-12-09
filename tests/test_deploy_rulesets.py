#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_deploy_rulesets.py — деплой не гасит полосу zapret.

Смысл: часть rule-set'ов на роутере ведут НЕ деплой, а скрипты роутера:
  * learned-*    — sb-learn (учит и забывает сам);
  * zapret-direct — /opt/etc/zapret.sh (переписывает файл при старте/остановке
    полосы). Деплой затирал живой файл локальной заглушкой (= «полоса
    выключена»), после чего 10 доменов полосы (YouTube) уходили в тоннель.

Тест падает, если:
  * тег zapret-direct не попадает в список «ведёт роутер — не трогаю»;
  * обычные теги (geoip-direct, ads, ...) попадают в этот список;
  * learned-* перестали вестись роутером (регресс правила 27.11);
  * в deploy-ax3000.py нет строки лога «ведёт роутер (zapret.sh) — не трогаю».

Полностью офлайн: ни SSH, ни сети.
"""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_deploy():
    """Загрузить deploy-ax3000.py по пути (main() под if __name__ — не выполняется)."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("deploy_ax3000_guard",
                                                  ROOT / "deploy-ax3000.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ────────────────────────────────────────────── 1. zapret-direct ведёт роутер

def test_zapret_direct_is_router_owned():
    """zapret-direct в списке «ведёт роутер» — деплой его не затирает."""
    mod = load_deploy()
    assert mod.router_owned_owner("zapret-direct") == "zapret.sh", (
        "zapret-direct должен вестись роутером (/opt/etc/zapret.sh) — деплой не затирает"
    )


# ────────────────────────────────────────────── 2. обычные теги — не ведутся роутером

def test_regular_tags_are_not_router_owned():
    """Обычные теги деплой заливает как есть."""
    mod = load_deploy()
    for tag in ("geoip-direct", "ads", "ads-allow", "blocked-subnets",
                "tunnel-default", "user-tunnel", "user-direct", "up-youtube"):
        assert mod.router_owned_owner(tag) is None, (
            f"тег {tag} не ведётся роутером — деплой должен его заливать"
        )


# ────────────────────────────────────────────── 3. learned-* не сломаны (регресс 27.11)

def test_learned_tags_still_router_owned():
    """learned-* по-прежнему ведёт sb-learn (правило 27.11 не сломано)."""
    mod = load_deploy()
    for tag in ("learned-tunnel", "learned-tunnel-ip", "learned-direct"):
        assert mod.router_owned_owner(tag) == "sb-learn", (
            f"{tag} должен вестись sb-learn — деплой его не затирает"
        )


# ────────────────────────────────────────────── 4. строка лога

def test_deploy_logs_router_owned_message():
    """В deploy-ax3000.py есть строка лога про «ведёт роутер (zapret.sh) — не трогаю»."""
    src = (ROOT / "deploy-ax3000.py").read_text(encoding="utf-8", errors="replace")
    assert "ведёт роутер ({owner}) — не трогаю" in src, (
        "В deploy-ax3000.py нет строки лога «ведёт роутер ({owner}) — не трогаю»"
    )
    assert "zapret.sh" in src, (
        "В deploy-ax3000.py нет упоминания zapret.sh — основание (владелец файла) не зафиксировано"
    )


# ────────────────────────────────────────────── 5. остальные шаги деплоя не сломаны

def test_deploy_keeps_safety_steps():
    """Правка не выкинула шаги деплоя: ротации, бэкап, sing-box check, авто-откат."""
    src = (ROOT / "deploy-ax3000.py").read_text(encoding="utf-8", errors="replace")
    required = [
        "pull-rotated.py",                 # правило 32: авто-pull ротаций
        "config.json.bak-",                # бэкап живого конфига
        "sing-box check",                  # правило 27: гейт конфига
        "АВТООТКАТ",                       # check-first с авто-откатом по слушателям
        "preserve_live_reserve",           # правило 34: сохранение живого пула
        "sing-box stop",                   # рестарт ядра
    ]
    missing = [needle for needle in required if needle not in src]
    assert not missing, (
        "deploy-ax3000.py потерял шаги: " + "; ".join(missing)
    )
