#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build-rulesets.py — сборка rule-set'ов sing-box из публичных списков блокировок в РФ.

Генерирует (в out/FINAL/rulesets/, формат source JSON, version 3):
  ru-blocked.json      — домены из runetfreedom/russia-blocked-geosite (последний релиз, ассет ru-blocked.txt)
  blocked-subnets.json    — сервисные IPv4-подсети itdog (telegram, discord, meta, twitter) + GitHub-подсети (решение владельца)
  discord-voice-subnets.json — CF anycast-срезы голоса Discord (UDP only); вынесены из blocked-subnets 10.12 (fix: 2ip.io → direct)
  itdog-inside.json    — домены из itdog Russia/inside-raw.lst
Опционально (--with-hostings):
  hosting-subnets.json — подсети хостингов hetzner/digitalocean/ovh (по умолчанию ВЫКЛЮЧЕНО:
                         через тоннель нельзя лить весь хостинг/CloudFront — тоннель нестабильный,
                         и обычные сайты на них перестанут открываться)
Плюс скачивает ГОТОВЫЕ binary rule-set'ы (.srs) из runetfreedom/russia-v2ray-rules-dat
(ветка release, каталог sing-box/rule-set-geosite/) под короткими именами up-*.srs.
Рядом с каждым файлом пишет <имя>.meta.json (источник, тег/дата, размер/записи).

Собирает также DNS-adblock (реклама/трекеры для всей LAN):
  ads.json          — объединение кураторских списков рекламы (yoyo + AdAway),
                      ТОЛЬКО домены (domain/domain_suffix, без ip_cidr — правило 38),
                      с фильтрами: защищённые домены, ручные списки владельца,
                      широкие инфраструктурные зоны, мусор;
  ads.meta.json     — источники, дата, число доменов, размер, что и почему отброшено.
Список исключений ads-allow.json — РУЧНОЙ (как user-direct.json), этот скрипт его не трогает.
Только стандартная библиотека. Идемпотентный: повторный запуск перезаписывает то же самое.
Код возврата: 0 — всё ок, 1 — был хотя бы один провал.
"""
import argparse
import ipaddress
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

import router_files

OUT = Path(router_files.RULESETS_LOCAL)     # путь — в router_files (правило 2)

UA = {"User-Agent": "build-rulesets/1.1 (sing-box ruleset builder)"}
TIMEOUT = 60
RETRIES = 3

GEO_RELEASE_API = "https://api.github.com/repos/runetfreedom/russia-blocked-geosite/releases/latest"
ITDOG_DIR_API = "https://api.github.com/repos/itdoginfo/allow-domains/contents/Subnets/IPv4"
ITDOG_RAW = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Subnets/IPv4/{name}.lst"
ITDOG_INSIDE = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst"
SERVICE_SUBNETS = ["telegram", "discord", "meta", "twitter"]          # в blocked-subnets.json
HOSTING_SUBNETS = ["hetzner", "digitalocean", "ovh"]                  # только с --with-hostings
MIN_PREFIX = 16   # сети шире /16 — универсальные облака/CDN (Cloudflare, Google Cloud), не сервис
ALLOW_BROAD = [   # исключения: широкие, но принадлежат самому заблокированному сервису (его AS)
    "57.144.0.0/14",   # Meta (Facebook/Instagram)
]
EXTRA_SUBNETS = [  # superseded 10.12: CF-срезы -> DISCORD_VOICE, GitHub -> GITHUB_TUNNEL (см. ниже)
]
# Голос Discord (UDP): узкие срезы Cloudflare, совпадают с nft-множеством udpmark (discord-udp.sh).
# 10.12 вынесены из blocked-subnets в ОТДЕЛЬНЫЙ ruleset discord-voice-subnets: anycast-блоки CF
# держат тысячи чужих сайтов (2ip.io = 188.114.97.1), по IP-правилу для всего трафика они уезжали
# в тоннель. Теперь матчатся только с network=udp (голос — UDP), TCP на них идёт direct.
DISCORD_VOICE = [
    "162.159.128.0/20",
    "188.114.96.0/20",
    "104.29.128.0/19",  # 27.11 вечер: стримы Discord (ошибка 2007) шли на .136.189 / .142.124 — вне /20, напрямую 111/5 пакетов -> /19 (.128-.159);
                        # 26.11: голос Discord переехал (порты 193xx): было /21 (.152-.159, conntrack 153.204, 158.100);
                        # 27.11: «RTC отключено» в части каналов — 104.29.145.250, 148.78, 148.114 шли напрямую
                        # (114 пакетов туда / 5 обратно), 159.115 через тоннель жил (535/398) -> /20 (.144-.159)
    # 13.12: голос Discord живёт не только на Cloudflare — часть голосовых серверов арендуется
    # в Google Cloud. Наблюдено на живом роутере (conntrack): 34.0.243.106:50004, 34.0.245.218:50013,
    # 34.0.253.169:50013 — 120–121 пакетов отправлено, 0 байт ответа, mark=0, rule=final
    # (то есть уходили в final:direct и резались). PTR -> *.bc.googleusercontent.com.
    # /16 шире MIN_PREFIX — но это правило матчится ТОЛЬКО с network=udp (голос), в отличие от
    # blocked-subnets, поэтому чужие UDP-сервисы Google не задеваются (TCP туда идёт direct).
    "34.0.0.0/16",      # 13.12: Google Cloud — голос Discord (PTR bc.googleusercontent.com)
]
# 27.11 GitHub (решение владельца «гит через тоннель, его блочат»): напрямую TLS виснет 5–20 с волнами.
# Домены — в user-tunnel.json; подсети здесь, т.к. ip_cidr в rule-set, который читают DNS-правила,
# ядро 1.14 отвергает («Legacy Address Filter Fields»). Нужны для git по SSH (нет имени хоста).
GITHUB_TUNNEL = [
    "140.82.112.0/20", "143.55.64.0/20", "185.199.108.0/22", "192.30.252.0/22",
]
GEOIP_DIRECT_SOURCES = [
    ("RU", "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"),
    ("BY", "https://www.ipdeny.com/ipblocks/data/aggregated/by-aggregated.zone"),
    ("KZ", "https://www.ipdeny.com/ipblocks/data/aggregated/kz-aggregated.zone"),
]
# Заглушка: 10 хорошо известных RU-диапазонов на случай если ipdeny.com недоступен
GEOIP_DIRECT_FALLBACK = [
    "5.8.8.0/21", "5.16.0.0/13", "5.45.192.0/18", "5.100.0.0/15",
    "31.173.0.0/16", "37.9.64.0/18", "77.37.128.0/17", "78.37.0.0/16",
    "213.3.0.0/18", "217.69.128.0/18",
]

UP_BASE = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/"
UP_SRS = {  # короткое имя -> имя файла в репо
    "up-ai": "geosite-category-ai-!cn.srs",
    "up-ai-chat": "geosite-category-ai-chat-!cn.srs",
    "up-openai": "geosite-openai.srs",
    "up-anthropic": "geosite-anthropic.srs",
    "up-gemini": "geosite-google-gemini.srs",
    "up-perplexity": "geosite-perplexity.srs",
    "up-telegram": "geosite-telegram.srs",
    "up-discord": "geosite-discord.srs",
    "up-meta": "geosite-meta.srs",
    "up-twitter": "geosite-twitter.srs",
    "up-x": "geosite-x.srs",
    "up-youtube": "geosite-youtube.srs",
    "up-netflix": "geosite-netflix.srs",
    "up-disney": "geosite-disney.srs",
    "up-hulu": "geosite-hulu.srs",
    "up-hbo": "geosite-hbo.srs",
}
SRS_MAGIC = b"SRS"

# ── DNS-adblock: кураторские списки рекламы/трекеров ────────────────────────────
ADS_SOURCES = [
    ("pgl.yoyo.org adservers (domains)",
     "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=domains&showintro=0&mimetype=plaintext"),
    ("AdAway default hosts",
     "https://adaway.org/hosts.txt"),
]
ADS_MAX_DOMAINS = 20000          # лимит задания (п.1)
# Домены, которые нельзя блокировать (задание п.5). Подзоны тоже не блокируем,
# кроме Яндекс-рекламы ниже — иначе «блокировка рекламы» рушит сам сервис.
ADS_PROTECTED = [
    "yandex.ru", "yandex.net", "yastatic.net", "mail.ru", "vk.com", "gosuslugi.ru",
    "steamcommunity.com", "steampowered.com", "discord.com", "youtube.com",
    "googlevideo.com", "github.com", "openai.com", "anthropic.com",
]
# Разрешено блокировать (задание п.5): рекламные поддомены Яндекса.
ADS_ALLOWED_UNDER_PROTECTED = ["an.yandex.ru", "mc.yandex.ru"]
# Широкие инфраструктурные зоны (CDN/облака/соцсети): их подзоны не блокируем —
# иначе отваливаются чужие сайты. НЕ реклама по смыслу.
ADS_INFRA_ZONES = [
    "amazonaws.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "googlevideo.com", "ytimg.ggpht.com", "gvt1.com", "gvt2.com",
    "akamaized.net", "akamaihd.net", "akamai.com", "akamaitechnologies.com", "edgekey.net",
    "cloudfront.net", "azureedge.net", "azurefd.net", "windows.net",
    "microsoft.com", "office.com", "office.net", "live.com", "msn.com", "bing.com",
    "apple.com", "icloud.com", "fastly.net", "appspot.com", "blogspot.com",
    "herokuapp.com", "netlify.app", "vercel.app", "cdn77.org",
    "cdninstagram.com", "fbcdn.net", "twitter.com", "twimg.com", "tiktokcdn.com",
    "snapchat.com", "linkedin.com", "cdn.discordapp.com", "mozilla.org",
    "static.yandex.net",
]
# Рекламные хосты Яндекса: в списках-источниках их нет (проверено 07.12), но блокировать их
# владелец разрешил (задание п.5) — добавляем вручную, с честной пометкой в meta.
ADS_EXTRA_DOMAINS = ["an.yandex.ru", "mc.yandex.ru"]
# Мусор и сокращатели, попавшие в списки (t.co — не реклама, а сокращатель ссылок).
ADS_JUNK = [
    "t.co", "bit.ly", "goo.gl", "youtu.be", "vk.cc", "is.gd", "ow.ly", "tinyurl.com",
]

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class Failures:
    """Счётчик провалов: любой провал -> ненулевой код возврата."""
    def __init__(self):
        self.count = 0

    def step(self, label, fn):
        try:
            fn()
            return True
        except Exception as e:  # noqa: BLE001
            self.count += 1
            print(f"[FAIL] {label}: {e}")
            return False


def fetch_bytes(url):
    last = None
    for attempt in range(1, RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            last = e
            if attempt < RETRIES:
                time.sleep(2 * attempt)
    raise RuntimeError(f"fetch failed after {RETRIES}: {url}: {last}")


def fetch_text(url):
    return fetch_bytes(url).decode("utf-8", "replace")


def clean_domains(lines):
    out = set()
    for ln in lines:
        d = ln.strip().lower()
        if not d or d.startswith("#") or d.startswith("!"):
            continue
        if d.startswith("domain:"):
            d = d[7:]  # формат runetfreedom-ассетов domain:example.com
        d = d.lstrip("+.").lstrip(".")  # geosite-стиль +.example.com
        if d.startswith("full:"):
            d = d[5:]
        if DOMAIN_RE.match(d):
            out.add(d)
    return sorted(out)


def clean_cidrs(lines):
    out = set()
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        s = s.split("#")[0].strip()
        try:
            net = ipaddress.ip_network(s, strict=False)
            if net.version == 4:
                out.add(str(net))
        except ValueError:
            continue
    return sorted(out, key=lambda c: (ipaddress.ip_network(c).network_address, ipaddress.ip_network(c).prefixlen))


def write_ruleset(name, rule_key, values, meta):
    OUT.mkdir(parents=True, exist_ok=True)
    data = {"version": 3, "rules": [{rule_key: values}]}
    jp = OUT / f"{name}.json"
    jp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    meta.update({"entries": len(values), "rule_key": rule_key})
    (OUT / f"{name}.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    print(f"[OK] {name}: {len(values)} записей, {jp.stat().st_size / 1024:.1f} КБ, {rule_key}")


def build_geosite():
    rel = json.loads(fetch_text(GEO_RELEASE_API))
    tag, date = rel.get("tag_name", "?"), rel.get("published_at", "?")
    asset = next((a for a in rel.get("assets", []) if a.get("name") == "ru-blocked.txt"), None)
    if asset is None:
        raise RuntimeError("ассет ru-blocked.txt не найден в последнем релизе")
    vals = clean_domains(fetch_text(asset["browser_download_url"]).splitlines())
    write_ruleset("ru-blocked", "domain_suffix", vals,
                  {"source": GEO_RELEASE_API, "asset": asset["browser_download_url"],
                   "tag": tag, "date": date})


def itdog_fetch(name):
    url = ITDOG_RAW.format(name=name)
    vals = clean_cidrs(fetch_text(url).splitlines())
    print(f"      {name}.lst: {len(vals)} подсетей")
    return {"name": name, "url": url, "entries": len(vals)}, vals


def build_subnets():
    names = SERVICE_SUBNETS[:]
    try:
        listing = json.loads(fetch_text(ITDOG_DIR_API))
        actual = {it["name"].rsplit(".", 1)[0].lower() for it in listing if it["type"] == "file"}
        names = [n for n in names if n in actual]
    except Exception as e:  # noqa: BLE001
        print(f"[WARN] листинг каталога не получен ({e}), идём по фиксированному списку")
    all_vals, srcs = set(), []
    for n in names:
        info, vals = itdog_fetch(n)
        all_vals.update(vals)
        srcs.append(info)
    # 26.11: сети шире /16 — это универсальные облака/CDN, а не сервис. В itdog discord.lst лежат
    # 104.16.0.0/12, 172.64.0.0/13, 162.158.0.0/15 (ВЕСЬ Cloudflare) и /12-/15 Google Cloud:
    # в живой проверке www.cloudflare.com уехал в тоннель по этому правилу. Через наш нестабильный
    # тоннель нельзя лить миллионы обычных сайтов — отбрасываем и добавляем узкие диапазоны
    # голоса Discord (те же, что в nft-множестве udpmark на роутере).
    dropped = sorted(c for c in all_vals
                     if ipaddress.ip_network(c).prefixlen < MIN_PREFIX and c not in ALLOW_BROAD)
    all_vals.difference_update(dropped)
    # 10.12: CF-срезы голоса Discord вынесены в ОТДЕЛЬНЫЙ ruleset discord-voice-subnets
    # (матчится только с network=udp — TCP на anycast CF идёт direct, устраняя ложные срабатывания).
    # В blocked-subnets остаются только GitHub-подсети (решение владельца) + itdog-сервисные.
    all_vals.update(GITHUB_TUNNEL)
    if dropped:
        print("      отброшены (шире /%d — облако/CDN: %s" % (MIN_PREFIX, ", ".join(dropped)))
    vals = sorted(all_vals, key=lambda c: (ipaddress.ip_network(c).network_address, ipaddress.ip_network(c).prefixlen))
    write_ruleset("blocked-subnets", "ip_cidr", vals, {"source": srcs, "dropped_broad": dropped,
                                                       "added": GITHUB_TUNNEL, "min_prefix": MIN_PREFIX})
    # Новый ruleset: голос Discord — только UDP, отдельный файл (10.12)
    dv_vals = sorted(DISCORD_VOICE, key=lambda c: (ipaddress.ip_network(c).network_address, ipaddress.ip_network(c).prefixlen))
    write_ruleset("discord-voice-subnets", "ip_cidr", dv_vals,
                  {"source": "DISCORD_VOICE (build-rulesets.py)",
                   "note": "Только UDP (network=udp в route.rules). Срезы голоса Discord: Cloudflare anycast + "
                           "Google Cloud (13.12 — голос арендуется и в GCP, PTR *.bc.googleusercontent.com; "
                           "вне CF уходил в final:direct и резался). "
                           "10.12: вынесены из blocked-subnets чтобы TCP на CF шёл direct (2ip.io и т.п.).",
                   "added": DISCORD_VOICE})


def build_hostings():
    all_vals, srcs = set(), []
    for n in HOSTING_SUBNETS:
        info, vals = itdog_fetch(n)
        all_vals.update(vals)
        srcs.append(info)
    vals = sorted(all_vals, key=lambda c: (ipaddress.ip_network(c).network_address, ipaddress.ip_network(c).prefixlen))
    write_ruleset("hosting-subnets", "ip_cidr", vals, {"source": srcs})


def build_inside():
    vals = clean_domains(fetch_text(ITDOG_INSIDE).splitlines())
    write_ruleset("itdog-inside", "domain_suffix", vals, {"source": ITDOG_INSIDE})


def parse_hosts_domains(text):
    """Домены из hosts-формата (0.0.0.0 host) и из списков в формате доменов."""
    out = set()
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or ln.startswith("!"):
            continue
        if ln.startswith("address:"):
            ln = ln.split("/", 1)[-1].strip()
        else:
            ln = ln.split("#", 1)[0].strip()
        if ln.startswith(("0.0.0.0", "127.0.0.1", "::1", "::")):
            parts = ln.split()
            ln = parts[1] if len(parts) > 1 else ""
        ln = ln.strip().strip(".").lower()
        if ln and DOMAIN_RE.match(ln):
            out.add(ln)
    return out


def load_manual_domains(names):
    """Домены из ручных списков владельца (user-direct.json / user-tunnel.json)."""
    doms = set()
    for name in names:
        p = OUT / name
        if not p.exists():
            raise RuntimeError(f"нет ручного списка {name} (ожидается в {OUT})")
        data = json.loads(p.read_text(encoding="utf-8"))
        for r in data.get("rules", []):
            for k in ("domain", "domain_suffix"):
                doms.update(x.lower().lstrip(".") for x in r.get(k, []))
    return doms


def under(host, zones):
    """host в зоне zones (сам домен или его поддомен)."""
    return any(host == z or host.endswith("." + z) for z in zones)


def covers(entry, domain):
    """entry — предок domain: такая запись в списке накрыла бы защищённый домен."""
    return entry == domain or domain.endswith("." + entry)


def filter_ads_domains(candidates, protected, infra, junk, allowed_under=()):
    """Фильтры списка рекламы. Возвращает (kept, dropped), dropped — по причинам.

    protected — зоны, которые нельзя блокировать (задание п.5 + ручные списки владельца);
    infra     — широкие CDN/облака/соцсети (блокировка их подзон ломает чужие сайты);
    junk      — мусор и сокращатели; allowed_under — разрешённые исключения из protected.
    """
    protected = set(protected)
    allowed = set(allowed_under)
    kept, dropped = set(), {"junk": [], "protected": [], "infra": [], "ancestor": []}
    for h in sorted(candidates):
        if h in junk:
            dropped["junk"].append(h)
        elif h in allowed:
            kept.add(h)
        elif under(h, protected):
            dropped["protected"].append(h)
        elif under(h, infra):
            dropped["infra"].append(h)
        elif any(covers(h, p) for p in protected):
            dropped["ancestor"].append(h)
        else:
            kept.add(h)
    return kept, dropped


def build_ads():
    """DNS-adblock: объединение кураторских списков рекламы -> ads.json (только домены)."""
    owner = load_manual_domains(["user-direct.json", "user-tunnel.json"])
    protected = set(ADS_PROTECTED) | owner
    raw, srcs = set(), []
    for name, url in ADS_SOURCES:
        doms = parse_hosts_domains(fetch_text(url))
        raw |= doms
        srcs.append({"name": name, "url": url, "entries": len(doms),
                     "date": time.strftime("%Y-%m-%d")})
        print(f"      {name}: {len(doms)} доменов")
    raw |= set(ADS_EXTRA_DOMAINS)
    kept, dropped = filter_ads_domains(raw, protected, ADS_INFRA_ZONES, ADS_JUNK,
                                        ADS_ALLOWED_UNDER_PROTECTED)
    vals = sorted(kept)
    if len(vals) > ADS_MAX_DOMAINS:
        raise RuntimeError(f"доменов {len(vals)} больше лимита {ADS_MAX_DOMAINS}")
    for v in vals:                       # самопроверка: ни одна запись не накрывает защищённый домен
        for p in protected:
            if covers(v, p):
                raise RuntimeError(f"ложное срабатывание: {v} накрывает {p}")
    meta = {
        "sources": srcs,
        "date": time.strftime("%Y-%m-%d"),
        "domains": len(vals),
        "protected": sorted(protected),
        "allowed_under_protected": ADS_ALLOWED_UNDER_PROTECTED,
        "infra_zones": ADS_INFRA_ZONES,
        "junk": ADS_JUNK,
        "curated_extra": ADS_EXTRA_DOMAINS,
        "dropped": {k: len(v) for k, v in dropped.items()},
        "dropped_sample": {k: v[:20] for k, v in dropped.items()},
        "max_domains": ADS_MAX_DOMAINS,
    }
    write_ruleset("ads", "domain_suffix", vals, meta)
    mp = OUT / "ads.meta.json"
    m = json.loads(mp.read_text(encoding="utf-8"))
    m["bytes"] = (OUT / "ads.json").stat().st_size
    mp.write_text(json.dumps(m, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    print("      отброшено: " + ", ".join(f"{k}={len(v)}" for k, v in dropped.items()))


def build_geoip_direct():
    """GeoIP direct: IP-диапазоны RU/BY/KZ → geoip-direct.json + .srs.

    IP из этих стран должны идти напрямую, даже если домен попадает под tunnel-default.
    Источник: ipdeny.com (aggregated, без регистрации).
    При недоступности сервиса используется заглушка GEOIP_DIRECT_FALLBACK.
    """
    all_vals, srcs = set(), []
    fallback_used = False
    for cc, url in GEOIP_DIRECT_SOURCES:
        try:
            vals = clean_cidrs(fetch_text(url).splitlines())
            all_vals.update(vals)
            srcs.append({"country": cc, "url": url, "entries": len(vals),
                         "date": time.strftime("%Y-%m-%d")})
            print(f"      {cc}: {len(vals)} подсетей")
        except Exception as e:  # noqa: BLE001
            print(f"[WARN] {cc} ipdeny.com недоступен ({e}), используем заглушку")
            fallback_used = True
    if fallback_used and not all_vals:
        # Если все три источника упали — подставляем заглушку чтобы не ломать pipeline
        all_vals.update(GEOIP_DIRECT_FALLBACK)
        srcs.append({"country": "RU/BY/KZ", "url": "fallback",
                     "entries": len(GEOIP_DIRECT_FALLBACK), "date": time.strftime("%Y-%m-%d")})
        print(f"      заглушка: {len(GEOIP_DIRECT_FALLBACK)} подсетей")
    vals = sorted(all_vals, key=lambda c: (ipaddress.ip_network(c).network_address,
                                            ipaddress.ip_network(c).prefixlen))
    write_ruleset("geoip-direct", "ip_cidr", vals,
                  {"source": srcs, "countries": ["RU", "BY", "KZ"],
                   "note": "IP из этих стран → direct (обход tunnel-default)",
                   "fallback_used": fallback_used})


def build_upstream_srs():
    ok = 0
    for short, fname in UP_SRS.items():
        url = UP_BASE + fname
        try:
            data = fetch_bytes(url)
            if not data.startswith(SRS_MAGIC):
                raise RuntimeError(f"не сигнатура SRS (начинается с {data[:4]!r})")
            p = OUT / f"{short}.srs"
            p.write_bytes(data)
            meta = {"source": url, "bytes": len(data), "fetched": time.strftime("%Y-%m-%d")}
            (OUT / f"{short}.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
            print(f"[OK] {short}.srs: {len(data)} байт ({len(data)/1024:.1f} КБ)")
            ok += 1
        except Exception as e:  # noqa: BLE001
            raise  # наверх — провал любого upstream считается провалом шага
    return ok


def main():
    ap = argparse.ArgumentParser(description="Сборка rule-set'ов sing-box")
    ap.add_argument("--with-hostings", action="store_true",
                    help="дополнительно собрать hosting-subnets.json (hetzner/digitalocean/ovh); по умолчанию ВЫКЛ")
    ap.add_argument("--only", action="append", choices=["geosite", "subnets", "hostings", "inside", "ads", "geoip", "upstream"],
                    help="собирать ТОЛЬКО указанные шаги (можно указать несколько раз); по умолчанию — все")
    args = ap.parse_args()

    f = Failures()
    only = set(args.only or [])
    steps = [
        ("geosite (ru-blocked)", build_geosite, "geosite"),
        ("subnets (blocked-subnets)", build_subnets, "subnets"),
        ("hostings (hosting-subnets)", build_hostings, "hostings"),
        ("inside (itdog-inside)", build_inside, "inside"),
        ("ads (DNS-adblock)", build_ads, "ads"),
        ("geoip-direct (RU/BY/KZ → direct)", build_geoip_direct, "geoip"),
        ("upstream .srs (runetfreedom release)", build_upstream_srs, "upstream"),
    ]
    for label, fn, key in steps:
        if only and key not in only:
            continue
        if key == "hostings" and not args.with_hostings and "hostings" not in only:
            continue
        f.step(label, fn)

    if f.count:
        print(f"\nПровалов: {f.count}. Каталог: {OUT}")
        return 1
    print(f"\nВсе шаги ОК. Каталог: {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
