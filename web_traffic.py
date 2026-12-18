#!/usr/bin/env python3
"""web_traffic — книга трафика по LAN-клиентам для панели web-board.py (16.12.2026).

Функции без SSH и без сети: web-board каждые ~5 с передаёт сюда снимок clash
/connections, здесь копится окно наблюдений в памяти процесса панели и собирается
ответ для вкладки «Трафик»: кто из клиентов куда ходит, тоннель/напрямую, по какому
правилу, скорость сейчас, новые соединения и байты за окно, «пустые» соединения,
кандидаты на смену маршрута. Роутер об этом модуле ничего не знает.

Ограничения (осознанные, видны в интерфейсе):
  * соединение, открывшееся и закрывшееся между снимками, невидимо;
  * байты считаются приростом между снимками — стартовые байты нового соединения
    не входят, объём за окно это нижняя оценка;
  * строка rule clash бывает «слитой»: блок-листы, список владельца и выученное
    идут одной строкой — какой именно список сработал, показывает RuleSets
    (офлайн-проверка живых файлов списков локальным sing-box rule-set match).
"""
import base64
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

WINDOW_S = 600.0        # окно наблюдений в памяти панели, с
HANG_UPDATES = 6        # столько снимков подряд без единого байта = «висит» (≈30 с)
ZERO_MIN_HINT = 2       # «пустых» соединений на хост за окно — кандидат «в тоннель»
CLIENT_ZERO_MIN = 10    # «пустых» соединений клиента за окно — метка «много пустых»
TOP_FLOWS = 500         # сколько строк «клиент → хост» отдаём в JSON
RECENT_S = 60.0         # «за последную минуту»: объём потока за столько секунд, с
COARSE_S = 60.0         # минутная сводка для длинных диапазонов (час/6 часов/сутки)
COARSE_KEEP_S = 26 * 3600.0
RANGES = (("h1", 3600.0, "за час"), ("h6", 21600.0, "за 6 часов"), ("d1", 86400.0, "за сутки"))
TUNNEL, DIRECT = "tunnel", "direct"

RE_SET = re.compile(r"rule_set=(\[[^\]]*\]|\S+)")
RE_FILE = re.compile(r"^[\w.-]+\.(srs|json)$")
RE_QUERY = re.compile(r"^[\w.:-]{1,253}$")
RE_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
RE_MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")   # MAC аренды dnsmasq


def parse_connections(raw):
    """Ответ /connections (одна сжатая строка) -> список соединений или None (нет валидного снимка)."""
    if not raw:
        return None
    start = raw.find('{"connections"')
    if start < 0:
        return None
    try:
        data = json.loads(raw[start:raw.rindex("}") + 1])
    except ValueError:
        return None
    conns = data.get("connections") if isinstance(data, dict) else None
    return conns if isinstance(conns, list) else None


def route_of(conn):
    """(route, egress): egress — тег ноды выхода или 'direct'."""
    chains = conn.get("chains") or []
    if chains and chains[0] == "direct":
        return DIRECT, "direct"
    return TUNNEL, (chains[0] if chains else "?")


def reason_of(rule):
    """Строка rule из clash -> (kind, why, movable).

    kind — категория для интерфейса; why — объяснение словами; movable — 'to-direct',
    если соединение в тоннеле только потому, что правило по умолчанию (кандидат
    вывести напрямую), иначе None. Списки блокировок и явный выбор владельца
    автоматикой не предлагаются к смене."""
    r = (rule or "").strip()
    if not r or r == "final":
        return "final", "вне списков → напрямую (final)", None
    m = RE_SET.search(r)
    names = m.group(1).strip("[]").split() if m else []
    if not names:
        if ".ru" in r:
            return "ru-direct", "национальные домены (.ru, .su) — напрямую", None
        return "other", r[:80], None
    if all(n in ("blocked-subnets", "learned-tunnel-ip") for n in names):
        return "ip-list", "IP-подсеть: " + ", ".join(names), None
    if len(names) > 1:
        if all(n in ("user-direct", "learned-direct") for n in names):
            return "user-direct", "список владельца или выучено — напрямую", None
        more = "…" if len(names) > 4 else ""
        return "lists", "несколько списков (%s%s) — какой сработал, уточнит проверка" % (
            ", ".join(names[:4]), more), None
    n = names[0]
    if n == "tunnel-default":
        return "tunnel-default", "тоннель по умолчанию: домен вне списков", "to-direct"
    if n == "learned-tunnel":
        return "learned", "выучено автоматически: в тоннель (напрямую зависало)", None
    if n == "learned-direct":
        return "learned", "выучено автоматически: напрямую", None
    if n == "user-direct":
        return "user-direct", "список владельца — всегда напрямую", None
    if n == "user-tunnel":
        return "user-tunnel", "список владельца — всегда в тоннель", None
    if n == "geoip-direct":
        return "geoip", "GeoIP: адрес в своей зоне", None
    if n in ("blocked-subnets", "learned-tunnel-ip"):
        return "ip-list", "IP-подсеть: " + n, None
    return "block-list", "список " + n, None


# ── простой язык: почему маршрут такой (16.12, просьба владельца) ──
# Техническая строка правила уходит в скобки как справка, главным становится фраза людьми.

# имя списка роутера -> (как назвать словами, класс причины)
LISTS = {
    "ru-blocked": ("заблокированные в России сайты", "blocked"),
    "blocked-subnets": ("подсети заблокированных сервисов", "blocked"),
    "itdog-inside": ("подборка itdog", "list"),
    "user-tunnel": ("ваш список «всегда через тоннель»", "owner"),
    "user-direct": ("ваш список «всегда напрямую»", "owner"),
    "learned-tunnel": ("памятка роутера: напрямую виснет", "learned"),
    "learned-direct": ("памятка роутера: напрямую работает", "learned"),
    "learned-tunnel-ip": ("памятка роутера: напрямую не отвечает", "learned"),
    "tunnel-default": ("зарубежные зоны по умолчанию", "default"),
    "geoip-direct": ("адреса России и соседних стран", "geoip"),
    "discord-voice-subnets": ("голос Discord", "voice"),
}
SERVICES = {
    "up-ai": "ИИ-сервисы", "up-ai-chat": "ИИ-чаты", "up-anthropic": "Anthropic и Claude",
    "up-disney": "Disney+", "up-discord": "Discord", "up-gemini": "Gemini", "up-hbo": "HBO Max",
    "up-hulu": "Hulu", "up-meta": "Facebook и Instagram", "up-netflix": "Netflix",
    "up-openai": "ChatGPT и OpenAI", "up-perplexity": "Perplexity", "up-telegram": "Telegram",
    "up-twitter": "Twitter", "up-x": "X (Twitter)", "up-youtube": "YouTube",
}
CLASS_ORDER = ("blocked", "service", "voice", "list", "owner", "learned", "default", "geoip")
TUNNEL_DEFAULT_TEXT = ("В тоннеле просто по умолчанию: у домена зарубежная зона (.com, .net и подобные). "
                       "В списках блокировок его нет — напрямую, скорее всего, работает")


def list_info(name):
    """(название словами, класс причины) по имени списка роутера."""
    if name in LISTS:
        return LISTS[name]
    if name.startswith("up-"):
        return SERVICES.get(name, "сервис " + name[3:]), "service"
    return "список " + name, "list"


def _e(short, text, tech, exact=True):
    return {"short": short, "text": text, "tech": tech, "exact": exact}


def explain_sets(tunnel, names, tech=""):
    """Фраза по спискам, в которых домен реально найден (RuleSets).
    tunnel — соединение идёт в тоннель. Несколько списков: главным становится внешний
    повод (блокировка, сервис), остальное остаётся справкой."""
    if not names:
        if tunnel:
            return _e("по списку блокировки",
                      "В тоннеле по одному из списков блокировки; какого именно — уточнить не удалось", tech, False)
        return _e("нет в списках", "Напрямую: домена нет ни в одном списке роутера", tech)
    lead, cls = min((list_info(n) for n in names), key=lambda i: CLASS_ORDER.index(i[1]))
    if tunnel:
        if cls == "blocked":
            return _e("заблокирован", "В тоннеле, потому что напрямую заблокирован: он есть в списке «%s»" % lead, tech)
        if cls == "service":
            return _e("в России не работает",
                      "В тоннеле, потому что напрямую из России этот сервис не работает (%s)" % lead, tech)
        if cls == "voice":
            return _e("голос Discord", "В тоннеле: голосовой трафик Discord всегда идёт через тоннель", tech)
        if cls == "list":
            return _e("из списка «%s»" % lead, "В тоннеле, потому что домен есть в списке «%s»" % lead, tech)
        if cls == "owner":
            return _e("из вашего списка", "В тоннеле, потому что вы сами внесли этот домен в список «всегда через тоннель»", tech)
        if cls == "learned":
            return _e("роутер научился", "В тоннеле, потому что роутер сам заметил: напрямую соединение виснет — и запомнил", tech)
        if cls == "default":
            return _e("по умолчанию: зарубежный", TUNNEL_DEFAULT_TEXT, tech)
        return _e("по спискам роутера", "В тоннеле по спискам роутера", tech)
    if cls == "geoip":
        return _e("сервер в России", "Напрямую, потому что сервер находится в России, Беларуси или Казахстане", tech)
    if cls == "owner":
        return _e("из вашего списка", "Напрямую, потому что вы сами внесли этот домен в список «всегда напрямую»", tech)
    if cls == "learned":
        return _e("роутер проверил", "Напрямую: роутер сам проверил, что напрямую работает, и запомнил", tech)
    return _e("по спискам роутера", "Напрямую по спискам роутера", tech)


def explain(kind, route, why):
    """Причина маршрута простыми словами по строке rule — без проверки списков.
    short — подпись в два-три слова (на карте под доменом), text — фраза, tech — справка
    для отладки. exact=False: строка rule слитая, какой список сработал, уточнит explain_sets()."""
    tun = route != DIRECT
    if kind == "final":
        return _e("по умолчанию", "Напрямую по умолчанию: домен не попал ни в один список", why) if not tun else \
            _e("по остаточному правилу", "В тоннеле по остаточному правилу конфига", why)
    if kind == "tunnel-default":
        return _e("по умолчанию: зарубежный", TUNNEL_DEFAULT_TEXT, why)
    if kind == "ru-direct":
        return _e("российский домен", "Напрямую, потому что это российский домен (.ru, .su и подобные)", why)
    if kind == "geoip":
        return _e("сервер в России", "Напрямую, потому что сервер находится в России, Беларуси или Казахстане", why)
    if kind == "user-tunnel":
        return _e("из вашего списка", "В тоннеле, потому что вы сами внесли этот домен в список «всегда через тоннель»", why)
    if kind == "user-direct":
        if "или" in why:
            return _e("ваш список или роутер",
                      "Напрямую по вашему списку или потому что роутер уже проверил: напрямую работает — уточняю", why, False)
        return _e("из вашего списка", "Напрямую, потому что вы сами внесли этот домен в список «всегда напрямую»", why)
    if kind == "learned":
        return _e("роутер научился", "В тоннеле, потому что роутер сам заметил: напрямую соединение виснет — и запомнил", why) if tun else \
            _e("роутер проверил", "Напрямую: роутер сам проверил, что напрямую работает, и запомнил", why)
    if kind == "ip-list":
        name = why.split(":")[-1].strip()
        if "," in name:
            return _e("по адресу сервера",
                      "В тоннеле: адрес сервера из списка заблокированных или проблемных подсетей — уточняю", why, False)
        return explain_sets(True, [name], why)
    if kind == "block-list":
        return explain_sets(tun, [why.split()[-1]], why)
    if kind == "lists":
        return _e("по списку блокировки", "В тоннеле по одному из списков блокировки — уточняю, по какому", why, False)
    return _e("по отдельному правилу", ("В тоннеле" if tun else "Напрямую") + " по отдельному правилу в конфиге роутера" +
              ("" if tun else " (например, игра или сервис, внесённые в исключения)"), why)

# ── слой правил для карты: каким правилом поток отправлен ──
# ключ -> (заголовок на карте, кто ведёт: owner — правит владелец, router — ведёт роутер,
# external — внешний источник, config — правило в config.json)
RULES = {
    "ru-blocked": ("Заблокирован в России", "external"),
    "up": ("Заблокированные сервисы", "external"),
    "itdog-inside": ("Подборка itdog", "external"),
    "user-tunnel": ("Ваш список: в тоннель", "owner"),
    "learned-tunnel": ("Роутер научился", "router"),
    "tunnel-default": ("По умолчанию: зарубежный", "owner"),
    "blocked-subnets": ("Адреса заблокированных", "external"),
    "learned-tunnel-ip": ("Научился по адресу", "router"),
    "discord-voice-subnets": ("Голос Discord", "owner"),
    "ru-direct": ("Российский домен", "config"),
    "user-direct": ("Ваш список: напрямую", "owner"),
    "learned-direct": ("Роутер проверил", "router"),
    "geoip-direct": ("Сервер в России", "external"),
    "final": ("По умолчанию: напрямую", "config"),
    "config": ("Правило из конфига", "config"),
    "k:lists": ("Списки блокировки", None),
    "k:ip": ("По адресу сервера", None),
    "k:ud": ("Ваш список или роутер", None),
    "k:tunnel-final": ("Остаточное правило", "config"),
}
LISTS_EDITABLE = ("user-tunnel", "user-direct")   # списки, которые панель правит и заливает горячо


def status_of(nbytes, live, zero, hang):
    """Успешен ли поток: ok — данные идут или шли за период; bad — закрылся без ответа или
    завис; mixed — и то и другое; new — данных ещё не было (только открылось)."""
    good, poor = bool(nbytes or live), bool(zero or hang)
    return "mixed" if good and poor else "ok" if good else "bad" if poor else "new"


def rule_of(kind, route, why, lead=None):
    """Какому правилу поток обязан маршрутом: {key, title, sub, tag, owner}.
    lead — список, в котором домен реально найден (RuleSets): тогда правило названо точно.
    tag — тег rule-set (карточка, редактор), owner — кто ведёт список."""
    tun = route != DIRECT
    if lead:
        key = "up" if lead.startswith("up-") else lead
        title, owner = RULES.get(key, ("Список " + lead, "external"))
        return {"key": key, "title": title, "sub": lead, "tag": lead, "owner": owner}
    if kind in ("tunnel-default", "user-tunnel"):
        key = kind
    elif kind == "geoip":
        key = "geoip-direct"
    elif kind == "learned":
        key = "learned-tunnel" if tun else "learned-direct"
    elif kind == "user-direct":
        key = "user-direct" if "или" not in why else "k:ud"
    elif kind == "ip-list":
        key = why.split(":")[-1].strip() if "," not in why else "k:ip"
    elif kind == "block-list":
        key = why.split()[-1]
    elif kind == "ru-direct":
        key = "ru-direct"
    elif kind == "final":
        key = "k:tunnel-final" if tun else "final"
    elif kind == "lists":
        key = "k:lists"
    else:
        key = "config"
    title, owner = RULES.get(key, ("Список " + key, "external"))
    tag = key if owner in ("owner", "router", "external") else None
    sub = {"ru-direct": ".ru, .su, vk.com и другие", "final": "нет ни в одном списке", "config": "правило в конфиге",
           "k:ud": "ваш список или роутер", "k:ip": "уточняю по адресу", "k:tunnel-final": "final"}.get(key) or (why or "")[:60]
    return {"key": key, "title": title, "sub": tag or sub, "tag": tag, "owner": owner}


def flow_key(conn):
    """(ключ потока, id): ключ — «клиент → хост → маршрут → причина»."""
    meta = conn.get("metadata") or {}
    client = meta.get("sourceIP") or "?"
    host = meta.get("host") or meta.get("destinationIP") or "?"
    route, egress = route_of(conn)
    kind, why, _ = reason_of(conn.get("rule", ""))
    cid = conn.get("id") or json.dumps(
        [client, host, route, meta.get("sourcePort"), conn.get("start")], sort_keys=True)
    return (client, host, route, egress, kind, why), cid


class TrafficBook:
    """Окно наблюдений по снимкам /connections (один снимок за раз, потокобезопасно).

    update() вызывает только сборщик панели. Корзины по одному снимку; корзины старше
    WINDOW_S выбрасываются. После пропуска снимка вызывается gap(): следующий снимок
    не даёт ни дельт, ни «новых» для уже виденных соединений."""

    def __init__(self, window_s=WINDOW_S):
        self.window_s = float(window_s)
        self._lock = threading.Lock()
        self._prev = {}          # id -> (ключ, download, upload, число снимков)
        self._prev_ts = None
        self._broken = False
        self._buckets = deque()  # (ts, {ключ: [новые, байты, пустые]})
        self._coarse = deque()   # (минута, {ключ: [новые, байты, пустые]}) — для час/6ч/сутки
        self._now = {}           # ключ -> [соединений, байт/с, висит]
        self._now_ts = None

    def gap(self):
        with self._lock:
            self._broken = True

    def reset(self):
        with self._lock:
            self._prev, self._prev_ts, self._broken = {}, None, False
            self._buckets.clear()
            self._coarse.clear()
            self._now, self._now_ts = {}, None

    def update(self, conns, now=None):
        now = time.time() if now is None else float(now)
        with self._lock:
            dt = (now - self._prev_ts) if (self._prev_ts and not self._broken) else 0.0
            cur, bucket, nowagg = {}, {}, {}
            for c in conns:
                key, cid = flow_key(c)
                down, up = int(c.get("download") or 0), int(c.get("upload") or 0)
                prev = self._prev.get(cid)
                seen = 1 if prev is None else prev[3] + 1
                cur[cid] = (key, down, up, seen)
                b = bucket.setdefault(key, [0, 0, 0])
                d = (max(0, down - prev[1]) + max(0, up - prev[2])) if prev else 0
                if prev is None:
                    b[0] += 1
                elif dt > 0:
                    b[1] += d
                n = nowagg.setdefault(key, [0, 0.0, 0, 0])
                n[0] += 1
                n[1] += d / dt if (prev and dt > 0) else 0.0
                if down == 0 and up == 0 and seen >= HANG_UPDATES:
                    n[2] += 1
                elif down or up:
                    n[3] += 1        # живое соединение, которое уже приносит данные
            for cid, (key, down, up, _) in self._prev.items():   # ушли, не передав ни байта
                if cid not in cur and down == 0 and up == 0:
                    bucket.setdefault(key, [0, 0, 0])[2] += 1
            self._prev, self._prev_ts, self._broken = cur, now, False
            self._now, self._now_ts = nowagg, now
            self._buckets.append((now, bucket))
            cutoff = now - self.window_s
            while self._buckets and self._buckets[0][0] < cutoff:
                self._buckets.popleft()
            mkey = int(now // COARSE_S)                     # минутная сводка длинных диапазонов
            if not self._coarse or self._coarse[-1][0] != mkey:
                self._coarse.append((mkey, {}))
                while self._coarse and self._coarse[0][0] * COARSE_S < now - COARSE_KEEP_S:
                    self._coarse.popleft()
            cmb = self._coarse[-1][1]
            for k, v in bucket.items():
                a = cmb.setdefault(k, [0, 0, 0])
                a[0] += v[0]
                a[1] += v[1]
                a[2] += v[2]

    def snapshot(self, names=None):
        """Словарь для /traffic.json: totals, clients, flows, cand. names — {ip: имя} из DHCP."""
        names = names or {}
        with self._lock:
            ts, buckets = self._now_ts, len(self._buckets)
            win, recent = {}, {}
            for bts, bucket in self._buckets:
                fresh = ts is not None and bts >= ts - RECENT_S
                for k, v in bucket.items():
                    a = win.setdefault(k, [0, 0, 0])
                    a[0] += v[0]
                    a[1] += v[1]
                    a[2] += v[2]
                    if fresh:
                        recent[k] = recent.get(k, 0) + v[1]
            nowagg = {k: list(v) for k, v in self._now.items()}
            last_seen = {}                                    # ключ -> когда видели в последний раз
            for bts, bucket in self._buckets:
                for k in bucket:
                    last_seen[k] = bts
            for mts, mb in self._coarse:                       # для длинных диапазонов — с точностью до минуты
                for k in mb:
                    last_seen[k] = max(last_seen.get(k, 0), mts * COARSE_S)
            span = (ts - self._coarse[0][0] * COARSE_S) if (ts is not None and self._coarse) else 0.0
            coarse = {name: {} for name, _, _ in RANGES}
            if ts is not None:
                cuts = {name: ts - secs for name, secs, _ in RANGES}
                for mts, mb in self._coarse:
                    for name, _, _ in RANGES:
                        if mts * COARSE_S >= cuts[name]:
                            tgt = coarse[name]
                            for k, v in mb.items():
                                a = tgt.setdefault(k, [0, 0, 0])
                                a[0] += v[0]
                                a[1] += v[1]
                                a[2] += v[2]
        flows, clients = [], {}
        totals = {"now": 0, "tunnel": 0, "direct": 0, "bps_tunnel": 0.0, "bps_direct": 0.0,
                  "new": 0, "bytes": 0, "zero": 0, "bytes_tunnel": 0, "bytes_direct": 0,
                  "recent": 0, "recent_tunnel": 0, "recent_direct": 0,
                  "h1": 0, "h6": 0, "d1": 0, "h1_tunnel": 0, "h6_tunnel": 0, "d1_tunnel": 0}

        def add_client(ip, route, n, bps, new, nbytes, zero, hang, nrecent, rng):
            c = clients.setdefault(ip, {"ip": ip, "now": 0, "tunnel": 0, "direct": 0, "bps": 0.0,
                                        "new": 0, "bytes": 0, "zero": 0, "hang": 0, "recent": 0,
                                        "h1": 0, "h6": 0, "d1": 0})
            c["now"] += n
            c[route] += n
            c["bps"] += bps
            c["new"] += new
            c["bytes"] += nbytes
            c["zero"] += zero
            c["hang"] += hang
            c["recent"] += nrecent
            for name, _, _ in RANGES:
                c[name] += rng.get(name, 0)

        keys = set(win) | set(nowagg)
        for k in keys:
            client, host, route, egress, kind, why = k
            new, nbytes, zero = win.get(k, [0, 0, 0])
            nrecent = recent.get(k, 0)
            n, bps, hang, live = nowagg.get(k, [0, 0.0, 0, 0])
            if not (n or new or nbytes or zero):
                continue
            plain = explain(kind, route, why)
            rng = {name: coarse[name].get(k, [0, 0, 0])[1] for name, _, _ in RANGES}
            age = int(ts - last_seen[k]) if (ts is not None and k in last_seen) else None
            flows.append(dict({"c": client, "h": host, "r": route, "e": egress, "k": kind, "why": why,
                               "n": n, "bps": bps, "new": new, "bytes": nbytes, "recent": nrecent,
                               "zero": zero, "hang": hang, "live": live,
                               "st": status_of(nbytes or nrecent, live, zero, hang),
                               "age": age, "rule": rule_of(kind, route, why)}, **plain, **rng))
            add_client(client, route, n, bps, new, nbytes, zero, hang, nrecent, rng)
            totals["now"] += n
            totals[route] += n
            totals["bps_" + route] += bps
            totals["new"] += new
            totals["bytes"] += nbytes
            totals["bytes_" + route] += nbytes
            totals["recent"] += nrecent
            totals["recent_" + route] += nrecent
            totals["zero"] += zero
            for name, _, _ in RANGES:
                totals[name] += rng[name]
                if route == TUNNEL:
                    totals[name + "_tunnel"] += rng[name]
        flows.sort(key=lambda f: (-(f["bytes"] + f["bps"] * 10), -(f["new"] + f["zero"] * 20)))
        kept = [f for f in flows if f["zero"] or f["hang"]]
        kept_ids = {id(f) for f in kept}
        kept += [f for f in flows if id(f) not in kept_ids][:max(0, TOP_FLOWS - len(kept))]
        cl = list(clients.values())
        for c in cl:
            c["name"] = names.get(c["ip"], "")
            if not c["name"] and c["ip"].startswith("172.18."):
                c["name"] = "Голос UDP (тоннель)"      # tun-интерфейс роутера: голос Discord, не устройство
            c["flag"] = (c["zero"] >= CLIENT_ZERO_MIN and c["zero"] >= c["new"] / 2.0
                         and not c["ip"].startswith("172.18."))
        cl.sort(key=lambda c: (-(c["bytes"] + c["bps"] * 10), -c["now"]))
        cand = {"to_direct": _cand_to_direct(flows), "to_tunnel": _cand_to_tunnel(flows)}
        return {
            "ts": ts, "window_s": int(self.window_s), "buckets": buckets, "span_s": round(span),
            "totals": {k: (round(v) if isinstance(v, float) else v) for k, v in totals.items()},
            "clients": cl, "flows": kept, "cand": cand,
        }


def _cand_to_direct(flows):
    agg = {}
    for f in flows:
        if f["r"] == TUNNEL and f["k"] == "tunnel-default":
            a = agg.setdefault(f["h"], {"h": f["h"], "bytes": 0, "new": 0, "bps": 0.0, "clients": set()})
            a["bytes"] += f["bytes"]
            a["new"] += f["new"]
            a["bps"] += f["bps"]
            a["clients"].add(f["c"])
    out = [dict(a, bps=round(a["bps"]), clients=sorted(a["clients"])) for a in agg.values()]
    out.sort(key=lambda a: (-(a["bytes"] + a["bps"] * 10), -a["new"]))
    return out[:30]


def _cand_to_tunnel(flows):
    agg = {}
    for f in flows:
        if f["r"] == DIRECT and (f["zero"] >= ZERO_MIN_HINT or f["hang"]):
            a = agg.setdefault(f["h"], {"h": f["h"], "zero": 0, "hang": 0, "new": 0, "clients": set()})
            a["zero"] += f["zero"]
            a["hang"] += f["hang"]
            a["new"] += f["new"]
            a["clients"].add(f["c"])
    out = [dict(a, clients=sorted(a["clients"])) for a in agg.values()]
    out.sort(key=lambda a: (-(a["zero"] + a["hang"]), a["h"]))
    return out[:30]


def parse_leases_raw(text):
    """/tmp/dhcp.leases dnsmasq (expiry mac ip name clientid) -> [(mac, ip, имя)]; '*' — без имени."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and RE_MAC.match(parts[1] or "") and RE_IP.match(parts[2]):
            out.append((parts[1].lower(), parts[2], "" if parts[3] == "*" else parts[3]))
    return out


def parse_leases(text):
    """/tmp/dhcp.leases dnsmasq -> {ip: имя}; '*' и пусто — не имя."""
    return {ip: name for _, ip, name in parse_leases_raw(text) if name}


LIST_SH = r'''cd /etc/sing-box/rulesets 2>/dev/null || exit 0
for f in *.srs *.json; do
	case "$f" in *.meta.json|*.tmp.srs) continue ;; esac
	[ -f "$f" ] || continue
	echo "@@@$f"; base64 "$f"
done
'''


def parse_rule_files(raw):
    """Вывод LIST_SH -> {имя файла: байты}; битые и чужие имена пропускаются."""
    files, name, chunks = {}, None, []
    for line in (raw or "").splitlines():
        if line.startswith("@@@"):
            if name and chunks:
                files[name] = _join_b64(chunks)
            name, chunks = line[3:].strip(), []
        elif name:
            chunks.append(line.strip())
    if name and chunks:
        files[name] = _join_b64(chunks)
    return {k: v for k, v in files.items() if v}


def _join_b64(chunks):
    try:
        return base64.b64decode("".join(chunks), validate=False)
    except (ValueError, TypeError):
        return b""


def _sb_match(sb_exe, path, query):
    """Один запуск sing-box rule-set match; совпадение — непустой ответ.
    В 1.14.4 match читает ТОЛЬКО json (бинарный .srs не понимает даже свой) и пишет
    результат в stderr — проверено 16.12."""
    try:
        r = subprocess.run([sb_exe, "rule-set", "match", path, query], capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    text = r.stdout.strip() or r.stderr.strip()
    return text if (r.returncode == 0 and text.lower().startswith("match")) else None


def _sb_decompile(sb_exe, src):
    """.srs → .json локальным sing-box (rule-set decompile); путь к json или None."""
    dst = src[:-4] + ".json"
    try:
        r = subprocess.run([sb_exe, "rule-set", "decompile", "--output", dst, src], capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return dst if (r.returncode == 0 and os.path.isfile(dst) and os.path.getsize(dst) > 0) else None


class RuleSets:
    """«Почему домен в тоннеле/напрямую»: в каких живых списках роутера он есть.

    Файлы списков один раз в ttl секунд снимаются с роутера (через run) во временную
    папку ПК; .srs локально декомпилируются в .json тем же sing-box; проверка —
    локальным `sing-box rule-set match`, параллельно. Это готовый офлайн-примитив,
    а не своя эмуляция маршрутизации. run — SSH-функция панели; matcher и decompiler
    заменяются в тестах."""

    def __init__(self, run, repo_dir, ttl=600.0, matcher=None, decompiler=None):
        self._run, self._ttl = run, float(ttl)
        self._sb = os.path.join(repo_dir, "out", "sing-box-1.14.4-windows", "sing-box.exe")
        self._matcher = matcher or _sb_match
        self._decompiler = decompiler or _sb_decompile
        self._dir, self._files, self._ts, self._err = None, [], 0.0, ""
        self._cache = {}
        self._lock = threading.Lock()

    def _ensure(self):
        if self._files and time.time() - self._ts < self._ttl:
            return True
        try:
            files = parse_rule_files(self._run(LIST_SH, timeout=45))
        except Exception as e:   # SSH умер — говорим об этом, не падаем
            files, self._err = {}, str(e)[:120]
        if not files:
            return False
        if self._dir is None:
            self._dir = tempfile.mkdtemp(prefix="web-board-rs-")
        paths = []
        for name, blob in sorted(files.items()):
            if not RE_FILE.match(name) or name.endswith(".meta.json"):
                continue
            path = os.path.join(self._dir, name)
            with open(path, "wb") as f:
                f.write(blob)
            if name.endswith(".srs"):
                path = self._decompiler(self._sb, path)
                if not path:
                    continue
            paths.append((name.rsplit(".", 1)[0], path))
        self._files, self._ts, self._err = paths, time.time(), ""
        self._cache.clear()            # списки обновились — прежние ответы могли устареть
        return True

    def match(self, query):
        """{q, sets:[{name, rule}], age_s, error} по домену/IP/CIDR-адресу."""
        query = (query or "").strip().lower()
        if not RE_QUERY.match(query):
            return {"q": query[:80], "sets": [], "error": "введите домен или IP"}
        if not os.path.isfile(self._sb):
            return {"q": query, "sets": [], "error": "нет локального sing-box (out/sing-box-1.14.4-windows)"}
        return self.match_many([query])[query]

    def match_many(self, queries, workers=6):
        """Пакетная проверка: {запрос: результат}. Списки читаются с роутера один раз, запуски
        sing-box идут общим пулом — «почему» для десятка доменов стоит один запрос.
        workers ограничен: каждый запуск читает большие списки в память."""
        qs = list(dict.fromkeys((q or "").strip().lower() for q in queries))
        res = {q: {"q": q[:80], "sets": [], "error": "введите домен или IP"}
               for q in qs if not RE_QUERY.match(q)}
        todo = [q for q in qs if q not in res]
        if not todo:
            return res
        if not os.path.isfile(self._sb):
            for q in todo:
                res[q] = {"q": q, "sets": [], "error": "нет локального sing-box (out/sing-box-1.14.4-windows)"}
            return res
        with self._lock:
            now = time.time()
            hit = [q for q in todo if q in self._cache and now - self._cache[q][0] < self._ttl]
            for q in hit:
                res[q] = self._cache[q][1]
            todo = [q for q in todo if q not in res]
            if not todo or not self._ensure():
                for q in todo:
                    res[q] = {"q": q, "sets": [], "error": self._err or "списки с роутера не получены"}
                return res
            found = {q: [] for q in todo}
            tasks = [(q, name, path) for q in todo for name, path in self._files]

            def check(t):
                out = self._matcher(self._sb, t[2], t[0])
                if out:
                    found[t[0]].append((t[1], out))

            with ThreadPoolExecutor(workers) as pool:
                list(pool.map(check, tasks))
            age = int(time.time() - self._ts)
            for q in todo:
                r = {"q": q, "sets": [{"name": n, "rule": x.splitlines()[0][:160]} for n, x in sorted(found[q])],
                     "age_s": age, "error": ""}
                self._cache[q] = (now, r)
                res[q] = r
            return res
