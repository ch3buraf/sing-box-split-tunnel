#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pc_candidate.py — общие ЧИСТЫЕ функции подготовки конфига-кандидата для запуска на ПК.

Вынесено 12.12 из двух гейтов (`dry-run-config.py` PC-ветка и `dry-run-pc.py`): правила
«что убрать, куда сдвинуть порт, как превратить urltest в selector» были продублированы
и разъехались — в одном гейте `direct`-вход (DNS) выбрасывался, в другом ему сдвигали
порт и по нему потом резолвили ya.ru. Дрейф правил в гейте перед деплоем опасен:
ложный «ОК» = мёртвый интернет у всех (инцидент 26.11, правило 27).

Сами ГЕЙТЫ остаются разными (это осознанно, не дубль):
  * `dry-run-config.py` — гейт перед деплоем: зеркало rule-set'ов, `check`, запуск,
    НЕГАТИВНЫЙ КОНТРОЛЬ (список реально читается — `check` их не читает), `--legacy`.
  * `dry-run-pc.py` — проверка живой ФУНКЦИОНАЛЬНОСТИ: clash API отвечает, DNS-вход
    резолвит ya.ru. Этого нет в первом гейте.

Модуль без SSH, без печати секретов и без побочных эффектов — только чистые функции.
"""
import json
import os
import socket

# Входы, которых на Windows нет: tun (нет TUN-интерфейса), redirect/tproxy (нет nft redirect).
LINUX_ONLY = ("tun", "redirect", "tproxy")
# Поля urltest, которые не нужны, когда group превращается в selector.
URTEST_DROP = ("url", "interval", "tolerance", "idle_timeout", "interrupt_exist_connections")


def free_port(preferred, taken=None):
    """Свободный локальный порт: сначала желаемый, потом соседние (шаг +1, до 20)."""
    taken = taken or set()
    for p in range(preferred, preferred + 20):
        if p in taken:
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError(f"нет свободного порта рядом с {preferred}")


def drop_linux_inbounds(cfg, types=LINUX_ONLY):
    """Убрать входы, которых нет на Windows, И правила/днс-правила, что на них ссылались.

    `types` — какие типы входов считать «нет на Windows». Разные гейты убирают разное:
    гейт `dry-run-config.py` убирает ещё и `direct` (DNS-вход — там резолв не проверяется),
    гейт `dry-run-pc.py` его ОСТАВЛЯЕТ (вход нужен для живой проверки резолва ya.ru).

    Возвращает (cfg, notes). cfg — глубокая копия (исходник не мутируется).
    """
    c = json.loads(json.dumps(cfg))
    notes = []
    dropped = set()
    inbounds = []
    for i in c.get("inbounds", []):
        if i.get("type") in types:
            dropped.add(i.get("tag"))
            notes.append(f"вход {i.get('tag')} ({i.get('type')}) убран — на ПК такого нет")
            continue
        inbounds.append(i)
    c["inbounds"] = inbounds
    if dropped:
        c["route"]["rules"] = [r for r in c.get("route", {}).get("rules", [])
                               if not (set(r.get("inbound") or []) & dropped)]
        c.setdefault("dns", {})["rules"] = [r for r in c.get("dns", {}).get("rules", [])
                                           if not (set(r.get("inbound") or []) & dropped)]
        notes.append(f"правила со ссылкой на снятые входы {sorted(dropped)} — тоже сняты")
    return c, notes


def shift_ports(cfg, ports):
    """Сдвинуть порты входов и clash_api на заданные (с проверкой на занятость).

    `ports`: {"mixed": <порт>, "dns": <порт>, "api": <порт>}. Порт входа типа
    "direct" (DNS-вход) и "mixed" сдвигаются; "direct"-ВЫХОД (outbound) не трогаем.
    """
    c = json.loads(json.dumps(cfg))
    notes = []
    taken = set()
    for i in c.get("inbounds", []):
        t = i.get("type")
        if t == "mixed":
            p = free_port(ports["mixed"], taken)
            i["listen"], i["listen_port"] = "127.0.0.1", p
            taken.add(p)
            notes.append(f"mixed-вход {i.get('tag')}: порт -> {p}")
        elif t == "direct":
            p = free_port(ports["dns"], taken)
            i["listen"], i["listen_port"] = "127.0.0.1", p
            taken.add(p)
            notes.append(f"dns-вход {i.get('tag')}: порт -> {p}")
    exp = c.get("experimental") or {}
    exp.setdefault("clash_api", {})["external_controller"] = f"127.0.0.1:{free_port(ports['api'], taken)}"
    c["experimental"] = exp
    return c, notes


def urltest_to_selector(cfg):
    """urltest на старте опрашивает ВСЕ ноды — на пробе это лишний шум и нагрузка.

    Превращаем в selector с первым outbound'ом по умолчанию. Selector'ы боевых
    outbound'ов НЕ трогаем — они остаются как есть (в `dry-run-config.py` selector
    глушится в "direct", см. PC-ветку ниже).
    """
    c = json.loads(json.dumps(cfg))
    notes = []
    for o in c.get("outbounds", []):
        if o.get("type") == "urltest":
            o["type"] = "selector"
            o["default"] = (o.get("outbounds") or [None])[0]
            for k in URTEST_DROP:
                o.pop(k, None)
            notes.append(f"urltest {o['tag']} -> selector (без опроса нод)")
    return c, notes


def point_rulesets_to(cfg, rulesets_dir):
    """Переписать пути локальных rule-set'ов на каталог с файлами (правило: сначала .srs, иначе .json).

    Возвращает (cfg, notes, missing_tags). missing — теги, для которых нет ни .srs, ни .json.
    """
    c = json.loads(json.dumps(cfg))
    notes, missing = [], []
    for rs in c.get("route", {}).get("rule_set", []):
        if rs.get("type") != "local":
            continue
        tag = rs["tag"]
        srs = os.path.join(rulesets_dir, tag + ".srs")
        js = os.path.join(rulesets_dir, tag + ".json")
        if rs.get("format") == "binary" and os.path.exists(srs):
            rs["path"] = srs
        elif os.path.exists(js):
            rs["path"], rs["format"] = js, "source"
        else:
            missing.append(tag)
            notes.append(f"rule-set {tag}: нет ни {os.path.basename(srs)}, ни {os.path.basename(js)}")
    return c, notes, missing


def set_log(cfg, workdir):
    """Журнал кандидата — в рабочий каталог (не в боевой /tmp на роутере)."""
    c = json.loads(json.dumps(cfg))
    c["log"] = {"level": "info", "timestamp": True, "output": os.path.join(workdir, "sb.log")}
    return c
