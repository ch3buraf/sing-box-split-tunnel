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

COMPILED = ["ru-blocked", "itdog-inside", "blocked-subnets",
            "discord-voice-subnets"]                                    # .json -> .srs на роутере
UPSTREAM = ["up-ai", "up-ai-chat", "up-openai", "up-anthropic", "up-gemini", "up-perplexity",
            "up-telegram", "up-discord", "up-meta", "up-twitter", "up-x", "up-youtube",
            "up-netflix", "up-disney", "up-hulu", "up-hbo"]            # готовые .srs (v2Fly)
USER_SRC = ["user-tunnel", "user-direct"]                              # source JSON, ручные

# 10.12.2026: блоки ads/ads-allow/learned-*/tunnel-default жили в SSOT с 27.11 и 07.12,
# но были добавлены в JSON руками, мимо этого генератора, и прогон split-mode.py 10.12 (фича Discord
# voice) их вычистил: strip_ours() убирает ВСЕ правила с rule_set, а turn_on() собирает их заново
# только из констант ниже. Правило 1: правила живут здесь, в генераторе, а не руками в готовом JSON.
# Значения и порядок — как в боевом конфиге роутера (md5 02d100306e9cff2f7811efc284edd598, 10.12).
LEARNED_TUNNEL = ["learned-tunnel"]        # домены «нужен тоннель» — ведёт sb-learn (source, домены)
LEARNED_TUNNEL_IP = ["learned-tunnel-ip"]  # ip_cidr sb-learn — ТОЛЬКО route (правило 38)
LEARNED_DIRECT = ["learned-direct"]        # домены «идём напрямую» — ведёт sb-learn (source, домены)
TUNNEL_DEFAULT = ["tunnel-default"]        # зоны .com/.io/... -> в тоннель по умолчанию (route-only)
ADS_ALLOW = ["ads-allow"]                  # исключения из DNS-adblock (source, ручной список)
ADS = ["ads"]                              # DNS-adblock -> reject (binary: .srs компилится на роутере)

DOMAIN_BASE = [t for t in COMPILED if t not in ("blocked-subnets", "discord-voice-subnets")] + UPSTREAM + ["user-tunnel"]
DOMAIN_SETS = DOMAIN_BASE + LEARNED_TUNNEL   # домены, которые резолвим и гоним через тоннель
SUBNET_SETS = ["blocked-subnets"] + LEARNED_TUNNEL_IP   # ip_cidr, route-only (правило 38)
# 10.12: CF anycast-срезы голоса Discord вынесены сюда — матчатся только с network=udp
DISCORD_VOICE_SETS = ["discord-voice-subnets"]
# 13.12: порты назначения голоса/стрима Discord (стабильны, в отличие от IP-адресов):
# 3478 (STUN), 193xx (новый диапазон Discord), 50000-65535 (RTP-медиа).
DISCORD_VOICE_PORTS = ["3478:3478", "19300:19499", "50000:65535"]
GEOIP_DIRECT_SETS = ["geoip-direct"]    # ip_cidr RU/BY/KZ → direct, route-only, обход tunnel-default
DIRECT_SETS = ["user-direct"] + LEARNED_DIRECT
DNS_DIRECT_SETS = LEARNED_DIRECT             # эти домены резолвим напрямую (doh-direct), не через тоннель

# Файлы, которые на роутере ведут САМИ: learned-* — sb-learn.
# Деплой их не затирает (deploy-ax3000.py); в репо лежат заглушки.
ROUTER_OWNED_SETS = LEARNED_TUNNEL + LEARNED_TUNNEL_IP + LEARNED_DIRECT
SOURCE_SETS = USER_SRC + ROUTER_OWNED_SETS + TUNNEL_DEFAULT + ADS_ALLOW   # на роутере как .json (source)

# Порядок определений route.rule_set — как в боевом конфиге (27.11/07.12).
RULE_SET_ORDER = (["user-direct"] + DISCORD_VOICE_SETS + ["blocked-subnets"] + DOMAIN_BASE
                  + LEARNED_TUNNEL + LEARNED_TUNNEL_IP + LEARNED_DIRECT
                  + TUNNEL_DEFAULT + GEOIP_DIRECT_SETS + ADS_ALLOW + ADS)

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
    """binary (.srs) для всего собранного, source (.json) — для списков, которые роутер/владелец ведёт сам"""
    if tag in SOURCE_SETS:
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
                      and r.get("inbound") != ["forced-in"]
                      # 13.12: наши правила по содержимому/порту — снимаем, чтобы turn_on был идемпотентен
                      and r.get("protocol") != "discord"
                      and r.get("protocol") != ["rtp", "stun"]
                      and r.get("port_range") != DISCORD_VOICE_PORTS]
    cfg["inbounds"] = [i for i in cfg.get("inbounds", []) if i.get("tag") != "forced-in"]


def turn_on(cfg):
    missing = [t for t in COMPILED + UPSTREAM + SOURCE_SETS + GEOIP_DIRECT_SETS + ADS
               if not (os.path.isfile(os.path.join(RS_DIR, t + ".srs"))
                       or os.path.isfile(os.path.join(RS_DIR, t + ".json")))]
    if missing:
        sys.exit("Нет rule-set'ов: %s\n→ python build-rulesets.py (и проверь out/FINAL/rulesets/)" % ", ".join(missing))
    strip_ours(cfg)
    dns = cfg["dns"]
    if not any(s.get("tag") == "doh-direct" for s in dns["servers"]):
        dns["servers"].append(dict(DOH_DIRECT))
    # наши DNS-правила — первыми: заблокированный домен не должен уйти на local-direct по .ru.
    # Порядок как в бою (27.11/07.12): learned-direct -> doh-direct (резолв напрямую),
    # ads-allow -> remote-doh (исключения из adblock), ads -> reject, затем общий доменный список.
    dns["rules"].insert(0, {"rule_set": list(DOMAIN_SETS), "server": "remote-doh"})
    dns["rules"].insert(0, {"rule_set": list(ADS), "action": "reject"})
    dns["rules"].insert(0, {"rule_set": list(ADS_ALLOW), "server": "remote-doh"})
    dns["rules"].insert(0, {"rule_set": list(DNS_DIRECT_SETS), "server": "doh-direct"})
    dns["final"] = "doh-direct"
    cfg["inbounds"].append(dict(FORCED_IN))
    route = cfg["route"]
    route["rule_set"] = [rs_entry(t) for t in RULE_SET_ORDER]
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
    # 10.12: голос Discord (UDP) в тоннель; TCP на тех же CF-срезах идёт direct (geoip/tunnel-default решают)
    # 13.12: голос/стрим Discord по содержимому пакета — надёжнее IP-списков: Discord тасует
    # арендованные серверы (наблюдали 34.0.245.218 -> 35.214.216.46 за час), IP-список устаревает.
    # Протокола "discord" в ядре НЕТ (в бинаре: bittorrent, dtls, quic, rtp, stun, tls) — голос и
    # стрим экрана (Go Live) идут RTP/STUN, их и ловим. Правило ПОСЛЕ ip-правил: ip-важнее.
    route["rules"].append({"protocol": ["rtp", "stun"], "network": "udp", "outbound": "proxy"})
    # портовый fallback: если sniff не классифицировал пакет (RTP идёт в DTLS-обёртке и т.п.),
    # ловим по порту назначения — он у голоса/стрима Discord стабилен: 3478 (STUN), 193xx,
    # 50000-65535. Наблюдено на живом роутере: 50001, 50017, 19329.
    route["rules"].append({"network": "udp", "port_range": list(DISCORD_VOICE_PORTS), "outbound": "proxy"})
    route["rules"].append({"rule_set": list(DISCORD_VOICE_SETS), "network": "udp", "outbound": "proxy"})
    route["rules"].append({"rule_set": list(SUBNET_SETS), "outbound": "proxy"})
    # geoip-direct: IP из RU/BY/KZ идут напрямую, даже если домен попадает под tunnel-default
    route["rules"].append({"rule_set": list(GEOIP_DIRECT_SETS), "outbound": "direct"})
    route["rules"].append({"rule_set": list(DOMAIN_SETS), "outbound": "proxy"})
    # 27.11: tunnel-default (зоны .com/.io/... по умолчанию в тоннель) — последним правилом,
    # после geoip-direct: RU/BY/KZ и явные исключения уходят напрямую.
    route["rules"].append({"rule_set": list(TUNNEL_DEFAULT), "outbound": "proxy"})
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
