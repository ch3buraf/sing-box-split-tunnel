#!/usr/bin/env python3
"""split-mode.py — раздельный туннель («в тоннель только заблокированное, остальное напрямую»).

Модель podkop (itdoginfo/podkop) на нашем sing-box, без установки podkop (ему нужен OpenWrt 24.10+
и 15–25 МБ флеша). Замер 26.11 показал, зачем: когда тоннель мёртв, напрямую с WAN открываются
GitHub, Steam, Wikipedia, Docker, PyPI — а схема «всё в тоннель» убивает их вместе с тоннелем.

  python split-mode.py on      перевести out/FINAL/ax3000-config.json в раздельный режим
  python split-mode.py off     вернуть «всё в тоннель» (кроме прежних исключений)
  python split-mode.py         показать текущее состояние

Обе команды идемпотентны и меняют ТОЛЬКО out/FINAL (SSOT). На роутер — deploy-ax3000.py
(он же заливает/компилирует rule-set'ы и проверяет конфиг). Списки собирает build-rulesets.py.

ЧТО МЕНЯЕТ on:
  В ТОННЕЛЬ (по спискам, все — ЛОКАЛЬНЫЕ файлы на флеше: у sing-box 1.12/1.14 нет кэша
  remote rule-set'ов на флеше, а после ребута нельзя зависеть от GitHub при старте):
    ru-blocked      домены, заблокированные в РФ (РКН + комьюнити + re:filter), 73 тыс.
    itdog-inside    курируемый список itdog (включая сервисы с геоблоком по РФ)
    up-*            готовые категории v2Fly: ИИ-сервисы (OpenAI/Anthropic/Gemini/Perplexity…),
                    Telegram, Discord, Meta, X, YouTube, Netflix/Disney/Hulu/HBO
    blocked-subnets IP-подсети сервисов без DNS (Telegram, Discord, Meta, X)
    user-tunnel     ручной список: пробы здоровья, echo-IP, ИИ с геоблоком
  НАПРЯМУЮ: всё остальное (было: через тоннель) + user-direct (ручной, старше списков).
  DNS: заблокированные домены -> DoH ЧЕРЕЗ тоннель; прочее зарубежное -> doh-direct (DoH
       1.1.1.1 напрямую, тоннель не нужен); .ru/ноды/игры -> local-direct (как раньше).
  РЕФЛЕКС «на лету» (скрипт sb-fallback): адрес, который напрямую не отвечает, nftables
  перенаправляет на вход forced-in (:7879) — он всегда идёт в тоннель, без рестарта sing-box.
  Пробы тоннеля (governor/ватчдог/монитор) ходят по www.youtube.com — он в списках всегда.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FINAL = os.path.join(HERE, "out", "FINAL", "ax3000-config.json")
RS_DIR = os.path.join(HERE, "out", "FINAL", "rulesets")
REMOTE_DIR = "/etc/sing-box/rulesets"

COMPILED = ["ru-blocked", "itdog-inside", "blocked-subnets"]          # .json -> .srs на роутере
UPSTREAM = ["up-ai", "up-ai-chat", "up-openai", "up-anthropic", "up-gemini", "up-perplexity",
            "up-telegram", "up-discord", "up-meta", "up-twitter", "up-x", "up-youtube",
            "up-netflix", "up-disney", "up-hulu", "up-hbo"]            # готовые .srs (v2Fly)
USER_SRC = ["user-tunnel", "user-direct"]                              # source JSON, ручные

DOMAIN_SETS = [t for t in COMPILED if t != "blocked-subnets"] + UPSTREAM + ["user-tunnel"]
SUBNET_SETS = ["blocked-subnets"]        # ip_cidr proxy-сервисов, route-only (правило 38)
GEOIP_DIRECT_SETS = ["geoip-direct"]    # ip_cidr RU/BY/KZ → direct, route-only, обход tunnel-default
DIRECT_SETS = ["user-direct"]

# БЕЗ detour: у sing-box 1.12+ FATAL «detour to an empty direct outbound makes no sense», если у
# DNS-сервера стоит detour на «пустой» direct (та же грабля, что 18.11; check её не ловит — только run).
# Без detour DNS-сервер и так диалит напрямую через WAN; правило тоннеля локальный трафик не перехватывает.
DOH_DIRECT = {"type": "https", "tag": "doh-direct", "server": "1.1.1.1", "path": "/dns-query"}
FORCED_IN = {"type": "redirect", "tag": "forced-in", "listen": "0.0.0.0", "listen_port": 7879}


def sets_in_cfg(cfg):
    return sorted(s.get("tag") for s in (cfg.get("route") or {}).get("rule_set", []) or [])


def state(cfg):
    return "on" if "ru-blocked" in sets_in_cfg(cfg) else "off"


def rs_entry(tag):
    """binary (.srs) для всего собранного, source (.json) — только для ручных списков"""
    if tag in USER_SRC:
        return {"type": "local", "tag": tag, "format": "source", "path": f"{REMOTE_DIR}/{tag}.json"}
    return {"type": "local", "tag": tag, "format": "binary", "path": f"{REMOTE_DIR}/{tag}.srs"}


def strip_ours(cfg):
    """убрать наши dns-правило, rule-set'ы, route-правила и вход forced-in (идемпотентность)"""
    dns = cfg.setdefault("dns", {})
    dns["servers"] = [s for s in dns.get("servers", []) if s.get("tag") != "doh-direct"]
    dns["rules"] = [r for r in dns.get("rules", []) if "rule_set" not in r]
    route = cfg.setdefault("route", {})
    route.pop("rule_set", None)
    route["rules"] = [r for r in route.get("rules", []) if "rule_set" not in r
                      and r.get("inbound") != ["forced-in"]]
    cfg["inbounds"] = [i for i in cfg.get("inbounds", []) if i.get("tag") != "forced-in"]


def turn_on(cfg):
    missing = [t for t in COMPILED + UPSTREAM + USER_SRC + GEOIP_DIRECT_SETS
               if not (os.path.isfile(os.path.join(RS_DIR, t + ".srs"))
                       or os.path.isfile(os.path.join(RS_DIR, t + ".json")))]
    if missing:
        sys.exit("Нет rule-set'ов: %s\n→ python build-rulesets.py (и проверь out/FINAL/rulesets/)" % ", ".join(missing))
    strip_ours(cfg)
    dns = cfg["dns"]
    if not any(s.get("tag") == "doh-direct" for s in dns["servers"]):
        dns["servers"].append(dict(DOH_DIRECT))
    # наше DNS-правило — первым: заблокированный домен не должен уйти на local-direct по .ru
    dns["rules"].insert(0, {"rule_set": list(DOMAIN_SETS), "server": "remote-doh"})
    dns["final"] = "doh-direct"
    cfg["inbounds"].append(dict(FORCED_IN))
    route = cfg["route"]
    route["rule_set"] = [rs_entry(t) for t in DIRECT_SETS + SUBNET_SETS + GEOIP_DIRECT_SETS + DOMAIN_SETS]
    # forced-in -> всегда тоннель: сразу после перехвата DNS/sniff и «приватные -> direct»
    pos = 0
    for i, r in enumerate(route["rules"]):
        if "ip_is_private" in r:
            pos = i + 1
            break
    else:
        pos = len(route["rules"])
    route["rules"].insert(pos, {"inbound": ["forced-in"], "outbound": "proxy"})
    # в конец (после прежних исключений «напрямую», до final): user-direct старше списков
    route["rules"].append({"rule_set": list(DIRECT_SETS), "outbound": "direct"})
    route["rules"].append({"rule_set": list(SUBNET_SETS), "outbound": "proxy"})
    # geoip-direct: IP из RU/BY/KZ идут напрямую, даже если домен попадает под tunnel-default
    route["rules"].append({"rule_set": list(GEOIP_DIRECT_SETS), "outbound": "direct"})
    route["rules"].append({"rule_set": list(DOMAIN_SETS), "outbound": "proxy"})
    route["final"] = "direct"


def turn_off(cfg):
    strip_ours(cfg)
    cfg["dns"]["final"] = "remote-doh"
    cfg["route"]["final"] = "proxy"


def main():
    mode = (sys.argv[1] if len(sys.argv) > 1 else "").lower()
    if mode not in ("on", "off", ""):
        print(__doc__)
        sys.exit(1)
    cfg = json.load(open(FINAL, encoding="utf-8"))
    before = state(cfg)
    if mode == "":
        print(f"split-режим: {before}")
        print(f"rule-set'ы: {len(sets_in_cfg(cfg))}   route.final: {cfg['route'].get('final')}   dns.final: {cfg['dns'].get('final')}")
        return
    (turn_on if mode == "on" else turn_off)(cfg)
    with open(FINAL, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"split-режим: {before} -> {state(cfg)}   rule-set'ы: {len(sets_in_cfg(cfg))}   ({FINAL})")
    print("дальше: python deploy-ax3000.py out/FINAL/ax3000-config.json   (зальёт rule-set'ы, check-first)")


if __name__ == "__main__":
    main()
