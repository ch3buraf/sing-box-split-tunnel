#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
add-subscription.py — добавить VPN-подписку на роутеры (Keenetic/XKeen + Jeton Tech AX3000/sing-box).

Использование (просто запусти — всё спросит интерактивно):
    python add-subscription.py

Источник нод (выбор в диалоге):
    1) URL подписки            — если провайдер не привязывает подписку к устройству
    2) Отчёт Happ (report.zip) — если curl даёт заглушки (device-bound подписки, пример: Prov VPN)
    3) v2RayTun                — вытащит ноды всех/выбранной подписки из локального клиента

Выход в ./out/<имя>-<дата>/:
    xkeen-04_outbounds.json — файл для Keenetic/XKeen (/opt/etc/xray/configs/04_outbounds.json)
    ax3000-config.json      — полный конфиг sing-box для Jeton Tech AX3000 (на базе твоего шаблона user-ax3000.json)
    vless-links.txt         — ссылки vless:// для любого клиента
"""
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_ROOT = os.path.join(HERE, "out")
AX_TEMPLATE = os.path.join(HERE, "user-ax3000.json")
V2RAYTUN_PREFS = os.path.expandvars(r"%APPDATA%\v2RayTun.net\v2RayTun\shared_preferences.json")
HAPP_REPORT_HINT = r"C:\Users\<USER>\Desktop\report.zip"


# ---------------------------------------------------------------- источники

def _curl(url, extra=None):
    cmd = ["curl", "-sL", "-m", "30"] + (extra or []) + [url]
    r = subprocess.run(cmd, capture_output=True, timeout=40)
    return r.stdout.decode("utf-8", "replace")


DEVICE_FILE = os.path.join(OUT_ROOT, "device-hwid.json")


def _get_device(fresh=False):
    """Перманентное 'устройство' (HWID+модель) — чтобы не плодить фантомы в панели провайдера.
    fresh=True — одноразовый случайный (когда нужно новое устройство)."""
    import secrets, time
    if not fresh:
        try:
            return json.load(open(DEVICE_FILE, encoding="utf-8"))
        except Exception:
            pass
    dev = {
        "hwid": secrets.token_hex(16),
        "model": "SM-S928B",
        "os": "android", "os_ver": "15",
        "created": time.strftime("%Y-%m-%d %H:%M"),
    }
    if not fresh:
        os.makedirs(OUT_ROOT, exist_ok=True)
        json.dump(dev, open(DEVICE_FILE, "w", encoding="utf-8"), indent=1)
        print(f"Создано перманентное устройство: hwid={dev['hwid'][:12]}... (out/device-hwid.json)")
    return dev


def _happ_headers(fresh_hwid=False):
    """Заголовки мобильного Happ (Remnawave-панели отдают полный конфиг по X-Hwid).
    По умолчанию — ПЕРМАНЕНТНОЕ устройство (не плодим фантомы). fresh_hwid — новое случайное."""
    dev = _get_device(fresh=fresh_hwid)
    return ["-H", "User-Agent: Happ/3.13.0", "-H", f"X-Hwid: {dev['hwid']}",
            "-H", f"X-Device-Os: {dev['os']}", "-H", f"X-Device-Model: {dev['model']}",
            "-H", f"X-Ver-Os: {dev['os_ver']}"]


def _nodes_from_full_config(raw):
    """Ответ подписки = JSON (полный xray-конфиг или список конфигов) -> уникальные ноды."""
    try:
        data = json.loads(raw)
    except Exception:
        return None
    cfgs = data if isinstance(data, list) else [data]
    nodes, seen = [], set()
    for cfg in cfgs:
        if not isinstance(cfg, dict):
            continue
        for o in cfg.get("outbounds", []):
            if o.get("protocol") != "vless":
                continue
            try:
                vn = o["settings"]["vnext"][0]
                u = vn["users"][0]
                ss = o.get("streamSettings", {})
                rs = ss.get("realitySettings", {}) or {}
                key = (vn["address"], rs.get("publicKey"), rs.get("shortId"))
                if key in seen:
                    continue
                seen.add(key)
                nodes.append({
                    "remarks": o.get("tag", "node"),
                    "address": vn["address"], "port": vn.get("port", 443),
                    "uuid": u.get("id", ""), "flow": u.get("flow", ""),
                    "network": ss.get("network", "tcp"),
                    "security": ss.get("security", "reality") or "reality",
                    "sni": rs.get("serverName", ""), "fp": rs.get("fingerprint", "qq"),
                    "pbk": rs.get("publicKey", ""), "sid": rs.get("shortId", ""),
                })
            except (KeyError, IndexError):
                continue
    return nodes or None


def fetch_url_nodes(url):
    """Скачать подписку: обычный curl; при заглушках — повтор с заголовками Happ."""
    import base64

    def _links(r):
        ls = re.findall(r"vless://[^\s\"']+", r)
        if not ls:
            try:
                ls = re.findall(r"vless://[^\s\"']+", base64.b64decode(r + "===").decode("utf-8", "ignore"))
            except Exception:
                pass
        return ls

    print(f"Качаю подписку: {url}")
    raw = _curl(url)
    links = _links(raw)
    if links and not any("@0.0.0.0:1" in l for l in links):
        return [parse_vless(l) for l in links]  # обычная подписка без привязки

    print("Заглушки/пусто — повторяю с заголовками Happ (перманентное устройство)...")
    raw = _curl(url, _happ_headers())
    nodes = _nodes_from_full_config(raw)
    if nodes:
        print(f"OK: полный конфиг получен, уникальных нод: {len(nodes)}")
        # кэшируем успех — повторные запуски не жгут слоты устройств
        os.makedirs(OUT_ROOT, exist_ok=True)
        json.dump(nodes, open(os.path.join(OUT_ROOT, "last-good-sub.json"), "w", encoding="utf-8"),
                  ensure_ascii=False)
        return nodes
    links = _links(raw)
    if links and not any("@0.0.0.0:1" in l for l in links):
        return [parse_vless(l) for l in links]
    # перманентное устройство не пустили — пробуем свежий HWID (может, оно в бане)
    print("Перманентное устройство не пустило — пробую со свежим HWID (одна попытка)...")
    raw = _curl(url, _happ_headers(fresh_hwid=True))
    nodes = _nodes_from_full_config(raw)
    if nodes:
        print(f"OK со свежим HWID: {len(nodes)} нод (перма-устройство, видимо, в бане — почисти панель)")
        json.dump(nodes, open(os.path.join(OUT_ROOT, "last-good-sub.json"), "w", encoding="utf-8"),
                  ensure_ascii=False)
        return nodes
    # заглушки даже с headers -> пробуем последний успешный кэш
    cache = os.path.join(OUT_ROOT, "last-good-sub.json")
    if os.path.isfile(cache):
        print("Слоты устройств исчерпаны? Беру последний успешный список из кэша out/last-good-sub.json")
        return json.load(open(cache, encoding="utf-8"))
    sys.exit("Даже с заголовками Happ подписка не отдала ноды (возможно, лимит устройств\n"
             "исчерпан — почисти лишние в панели провайдера). Остаются источники:\n"
             "Happ report.zip (вариант 2) или v2RayTun (вариант 3).")


def parse_vless(link):
    """vless://uuid@host:port?params#tag -> dict ноды."""
    u = urllib.parse.urlsplit(link)
    q = urllib.parse.parse_qs(u.query)
    g = lambda k, d="": q.get(k, [d])[0]
    return {
        "remarks": urllib.parse.unquote(u.fragment) or "node",
        "address": u.hostname,
        "port": u.port or 443,
        "uuid": u.username or "",
        "flow": g("flow"),
        "network": g("type", "tcp"),
        "security": g("security"),
        "sni": g("sni"),
        "fp": g("fp", "firefox"),
        "pbk": g("pbk"),
        "sid": g("sid"),
    }


def norm_path(p):
    """/c/... (Git Bash) -> C:\\... (Windows) для путей, вводимых руками."""
    m = re.match(r"^/([a-zA-Z])/(.*)$", p)
    if m:
        return f"{m.group(1).upper()}:\\" + m.group(2).replace("/", "\\")
    return p


def from_happ_report(path):
    """selected_server.json из отчёта Happ (report.zip или папка report)."""
    path = norm_path(path)
    src = path
    if os.path.isfile(path) and path.endswith(".zip"):
        import zipfile, tempfile
        tmp = tempfile.mkdtemp()
        with zipfile.ZipFile(path) as z:
            z.extract("report/selected_server.json", tmp)
        src = os.path.join(tmp, "report", "selected_server.json")
    elif os.path.isdir(path):
        src = os.path.join(path, "selected_server.json") \
            if os.path.isfile(os.path.join(path, "selected_server.json")) \
            else os.path.join(path, "report", "selected_server.json")
    if not os.path.isfile(src):
        sys.exit(f"В {path} нет report/selected_server.json — не тот архив?")
    d = json.load(open(src, encoding="utf-8"))
    nodes = []
    for o in d["selected"]["config"].get("outbounds", []):
        if o.get("protocol") != "vless":
            continue
        vn = o["settings"]["vnext"][0]
        user = vn["users"][0]
        rs = o.get("streamSettings", {}).get("realitySettings", {})
        ss = o.get("streamSettings", {})
        nodes.append({
            "remarks": o.get("tag", "node"),
            "address": vn["address"], "port": vn.get("port", 443),
            "uuid": user.get("id", ""), "flow": user.get("flow", ""),
            "network": ss.get("network", "tcp"), "security": ss.get("security", ""),
            "sni": rs.get("serverName", ""), "fp": rs.get("fingerprint", "firefox"),
            "pbk": rs.get("publicKey", ""), "sid": rs.get("shortId", ""),
        })
    return nodes


def from_v2raytun(selector):
    raw = json.load(open(V2RAYTUN_PREFS, encoding="utf-8"))
    subs, nodes = {}, []
    for k, v in raw.items():
        if not isinstance(v, str):
            continue
        try:
            obj = json.loads(v)
        except Exception:
            continue
        if k.startswith("flutter.sub_"):
            subs[k.replace("flutter.sub_", "")] = obj
        elif k.startswith("flutter.config_"):
            xo = obj.get("xrayOutbound") or {}
            if xo.get("protocol") != "vless":
                continue
            vn = (xo.get("settings", {}).get("vnext") or [{}])[0]
            user = ((vn.get("users")) or [{}])[0]
            ss = xo.get("streamSettings", {}) or {}
            rs = ss.get("realitySettings", {}) or {}
            nodes.append({
                "_sub": obj.get("subscriptionId"), "remarks": obj.get("remarks", "node"),
                "address": vn.get("address", ""), "port": vn.get("port", 443),
                "uuid": user.get("id", ""), "flow": user.get("flow", ""),
                "network": ss.get("network", "tcp"), "security": ss.get("security", ""),
                "sni": rs.get("serverName", ""), "fp": rs.get("fingerprint", "firefox"),
                "pbk": rs.get("publicKey", ""), "sid": rs.get("shortId", ""),
            })
    print("Подписки в v2RayTun:")
    for sid, s in subs.items():
        cnt = sum(1 for n in nodes if n["_sub"] == sid)
        print(f"  - {s.get('remarks')} ({cnt} нод)")
    sel = input("Какую взять? (подстрока имени; пусто = все) ").strip()
    if sel:
        s = sel.lower()
        match_ids = [sid for sid, sub in subs.items()
                     if s in (sub.get("remarks") or "").lower() or s in (sub.get("url") or "").lower()]
        if not match_ids:
            sys.exit("Не найдено по подстроке.")
        nodes = [n for n in nodes if n["_sub"] in match_ids]
    return nodes


# ---------------------------------------------------------------- дедуп/теги

def dedup(nodes):
    uniq, seen = [], set()
    for n in nodes:
        key = (n["address"], n["port"], n["uuid"], n["sni"], n["pbk"], n["sid"])
        if key not in seen:
            seen.add(key)
            uniq.append(n)
    return uniq


def flag_to_cc(text):
    m = [c for c in text if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    if len(m) >= 2:
        return chr(ord(m[0]) - 0x1F1E6 + 65) + chr(ord(m[1]) - 0x1F1E6 + 65)
    return None


def make_tags(nodes):
    used = set()
    for n in nodes:
        base = flag_to_cc(n["remarks"])
        if not base:
            m = re.search(r"\b([A-Za-z]{2,3})\b", n["remarks"] or "")
            base = m.group(1).upper() if m else None
        if not base:
            base = re.sub(r"[^\w-]+", "-", re.sub(r"[^\w\s-]", "", n["remarks"])).strip("-") or "node"
        tag, i = f"vless-{base}", 2
        while tag in used:
            tag, i = f"vless-{base}-{i}", i + 1
        used.add(tag)
        n["tag"] = tag


# ---------------------------------------------------------------- генераторы

def xray_outbound(n):
    user = {"id": n["uuid"], "encryption": "none"}
    if n["flow"]:
        user["flow"] = n["flow"]
    stream = {"network": "tcp" if n["network"] in ("tcp", "raw") else n["network"]}
    if n["security"] == "reality":
        stream.update(security="reality", realitySettings={
            "serverName": n["sni"], "publicKey": n["pbk"],
            "shortId": n["sid"], "fingerprint": n["fp"]})
    return {"tag": n["tag"], "protocol": "vless",
            "settings": {"vnext": [{"address": n["address"], "port": n["port"], "users": [user]}]},
            "streamSettings": stream}


def build_xkeen(nodes):
    obs = [xray_outbound(n) for n in nodes]
    obs += [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]
    return {"outbounds": obs}


def singbox_outbound(n):
    o = {"type": "vless", "tag": n["tag"], "server": n["address"], "server_port": n["port"],
         "uuid": n["uuid"]}
    if n["flow"]:
        o["flow"] = n["flow"]
    if n["security"] == "reality":
        o["tls"] = {"enabled": True, "server_name": n["sni"],
                    "utls": {"enabled": True, "fingerprint": n["fp"]},
                    "reality": {"enabled": True, "public_key": n["pbk"], "short_id": n["sid"]}}
    elif n["security"] == "tls":
        o["tls"] = {"enabled": True, "server_name": n["sni"]}
    return o


def build_ax3000(nodes, merge_with_existing=True):
    """Полный конфиг AX3000: шаблон user-ax3000.json с заменой/добавлением нод."""
    tpl = json.load(open(AX_TEMPLATE, encoding="utf-8"))
    new_obs = [singbox_outbound(n) for n in nodes]
    new_tags = [n["tag"] for n in nodes]

    old_vless = [o for o in tpl["outbounds"] if o.get("type") == "vless"]
    if merge_with_existing and old_vless:
        # существующие ноды остаются, новые добавляются (дедуп по server+uuid)
        seen = {(o["server"], o.get("uuid")) for o in old_vless}
        add = [o for o, n in zip(new_obs, nodes) if (n["address"], n["uuid"]) not in seen]
        all_nodes = old_vless + add
        all_tags = [o["tag"] for o in all_nodes]
    else:
        all_nodes, all_tags = new_obs, new_tags

    out = []
    for o in tpl["outbounds"]:
        if o.get("type") == "selector":
            o = dict(o); o["outbounds"] = ["auto"] + all_tags; o["default"] = "auto"
        elif o.get("type") == "urltest":
            o = dict(o); o["outbounds"] = all_tags
        elif o.get("type") == "vless":
            continue  # вставим пачкой ниже
        out.append(o)
    idx = next(i for i, o in enumerate(out) if o.get("type") in ("selector", "urltest", "direct"))
    out[idx:idx] = all_nodes
    tpl["outbounds"] = out

    # защита от петли: домены и IP нод -> direct (dns + route)
    domains, ips = set(), []
    for n in nodes:
        if not re.fullmatch(r"[\d.]+", n["address"]):
            domains.add(n["address"])
            base = ".".join(n["address"].split(".")[-2:])
            domains.add(base)
        else:
            ips.append(f"{n['address']}/32")
    rules = tpl["route"]["rules"]
    for r in rules:
        if "domain_suffix" in r and r.get("outbound") == "direct" and "nodes.invalid" in r["domain_suffix"]:
            r["domain_suffix"] = sorted(set(r["domain_suffix"]) | domains)
    if ips and not any(r.get("ip_cidr") == ips for r in rules):
        pos = next(i for i, r in enumerate(rules) if r.get("ip_is_private"))
        rules.insert(pos + 1, {"ip_cidr": ips, "outbound": "direct"})
    for s in tpl["dns"]["servers"]:
        pass
    for r in tpl["dns"]["rules"]:
        if "domain_suffix" in r and r.get("server") == "local-direct" and "nodes.invalid" in r.get("domain_suffix", []):
            r["domain_suffix"] = sorted(set(r["domain_suffix"]) | domains)
    return tpl


def build_links(nodes):
    lines = []
    for n in nodes:
        q = {"encryption": "none", "type": "tcp" if n["network"] in ("tcp", "raw") else n["network"]}
        if n["security"]:
            q["security"] = n["security"]
        if n["security"] == "reality":
            q.update(sni=n["sni"], fp=n["fp"], pbk=n["pbk"], sid=n["sid"])
        if n["flow"]:
            q["flow"] = n["flow"]
        lines.append(f"vless://{n['uuid']}@{n['address']}:{n['port']}?"
                     + urllib.parse.urlencode(q) + "#" + urllib.parse.quote(n["tag"]))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- живость

def check_alive(nodes, timeout=4):
    """TCP-проверка нод с ЭТОГО компа. ВАЖНО: запускать из сети целевого роутера
    (канал может блокировать VPN-подсети по IP — урок Jeton/MTS 25.09.2026)."""
    import threading
    result = {}

    def test(n):
        try:
            r = subprocess.run(
                ["curl", "-sk", "-m", str(timeout), "-o", "NUL", "-w", "%{http_code}_%{time_total}",
                 f"https://{n['address']}/"],
                capture_output=True, text=True, timeout=timeout + 2)
            code, _, t = r.stdout.partition("_")
            result[n['address']] = (code != "000", f"{code}/{t[:5]}s")
        except Exception:
            result[n['address']] = (False, "err")

    threads = [threading.Thread(target=test, args=(n,)) for n in nodes]
    for t in threads: t.start()
    for t in threads: t.join(timeout + 3)
    alive = [n for n in nodes if result.get(n['address'], (False,))[0]]
    dead = [n for n in nodes if not result.get(n['address'], (True,))[0]]
    for n in nodes:
        ok, info = result.get(n['address'], (False, "?"))
        print(f"  {'✓' if ok else '✗'} {n['address']:22s} {info}")
    return alive, dead


def build_tun_routes(nodes, lan_cidr="192.168.1.0/24"):
    """tun-routes.sh для Jeton: страховка маршрутов auto_route + исключения IP нод из туннеля."""
    ips = [n['address'] for n in nodes if re.fullmatch(r"[\d.]+", str(n['address']))]
    rules = "\n".join(f"ip rule add to {ip}/32 lookup main pref 100 2>/dev/null" for ip in ips)
    return f"""#!/bin/sh
# Сгенерировано add-subscription.py — страховка маршрутов для tun10 (Jeton Tech AX3000).
# auto_redirect в конфиге ОТКЛЮЧЕН (ломает auto_route на этой прошивке) — эти правила обязательны.
sleep 3
{rules}
ip route replace default dev tun10 table 100 2>/dev/null
ip rule add from {lan_cidr} lookup 100 pref 200 2>/dev/null
"""


ALIVE_HISTORY = os.path.join(OUT_ROOT, "alive-history.json")
BLACKLIST_MIN_CHECKS = 5   # после стольких проверок нода может попасть в чёрный список
BLACKLIST_RATIO = 0.2      # доступность ниже 20% -> отсекать


def _load_history():
    try:
        return json.load(open(ALIVE_HISTORY, encoding="utf-8"))
    except Exception:
        return {}


def _save_history(h):
    os.makedirs(OUT_ROOT, exist_ok=True)
    json.dump(h, open(ALIVE_HISTORY, "w", encoding="utf-8"), ensure_ascii=False, indent=1)


def update_history(nodes, alive_addrs):
    """Записать результат текущей проверки в журнал доступности."""
    import time
    h = _load_history()
    now = time.strftime("%Y-%m-%d %H:%M")
    for n in nodes:
        a = n["address"]
        rec = h.get(a, {"ok": 0, "total": 0, "last": ""})
        rec["total"] += 1
        if n["address"] in alive_addrs:
            rec["ok"] += 1
        rec["last"] = ("OK " if n["address"] in alive_addrs else "DEAD ") + now
        h[a] = rec
    _save_history(h)
    return h


def filter_by_history(nodes):
    """Отсечь хронически недоступные (например, подсети, заблокированные каналом).
    Нода исключается, если: проверок >= 5 И успехов < 20%. Живая сейчас — всегда проходит."""
    h = _load_history()
    kept, dropped = [], []
    for n in nodes:
        rec = h.get(n["address"], {})
        total, ok = rec.get("total", 0), rec.get("ok", 0)
        if total >= BLACKLIST_MIN_CHECKS and ok / total < BLACKLIST_RATIO:
            dropped.append((n["address"], f"{ok}/{total}"))
        else:
            kept.append(n)
    return kept, dropped


# ---------------------------------------------------------------- main

def ask(prompt, default=""):
    sfx = f" [{default}]" if default else ""
    val = input(f"{prompt}{sfx}: ").strip()
    return val or default


def main():
    print(__doc__)
    src = ask("Источник: 1) URL подписки  2) Happ report.zip  3) v2RayTun  [1/2/3]", "1")
    nodes = []
    if src == "1":
        nodes = fetch_url_nodes(ask("https-ссылка подписки"))
        name = "sub"
    elif src == "2":
        path = ask("Путь к report.zip (или папке отчёта Happ)", HAPP_REPORT_HINT)
        nodes = from_happ_report(path)
        name = "happ"
    else:
        nodes = from_v2raytun(None)
        name = "v2raytun"

    nodes = dedup(nodes)
    if not nodes:
        sys.exit("Нод не найдено.")

    # Живость: запускать из сети ЦЕЛЕВОГО роутера (канал может блокировать подсети — урок MTS)
    if len(nodes) > 1 and ask("Проверить живость нод с этого ПК (нужно быть в сети целевого роутера!)? [y/n]", "y") == "y":
        print("\nTCP-проверка нод:")
        alive, dead = check_alive(nodes)
        update_history(nodes, {n['address'] for n in alive})
        if alive:
            print(f"Живых: {len(alive)}, мёртвых: {len(dead)} (мёртвые исключаются из конфига)")
            nodes = alive
        else:
            print("ВСЕ ноды недоступны с этого канала! Конфиг будет с полным списком (балансировщик сам разберётся),")
            print("но если это Jeton — проверь, что ты в его сети, и что канал не блокирует подсети (см. README).")

    # Хронические мертвецы (журнал out/alive-history.json: <20% успеха за 5+ проверок)
    kept, dropped = filter_by_history(nodes)
    if dropped:
        print(f"\nОтсечены по журналу доступности (хронически недоступны):")
        for addr, ratio in dropped:
            print(f"  ✗ {addr}  ({ratio} проверок ок)")
        nodes = kept

    make_tags(nodes)

    plain = [n for n in nodes if n["security"] != "reality"]
    print(f"\nУникальных нод: {len(nodes)}")
    for n in nodes:
        print(f"  {n['tag']:16s} {n['address']}:{n['port']}  {n['security'] or 'PLAIN!'}")
    if plain:
        print("\n⚠️  Найдены ноды БЕЗ REALITY (plain vless): Xray >= 26.9 их ЗАПРЕЩАЕТ, а device-bound\n"
              "   провайдеры (как Prov) их в чистом виде могут не пускать. Для XKeen держи ядро 26.6.27\n"
              "   и добавляй только ноды с security=reality.")

    stamp = datetime.date.today().strftime("%Y%m%d")
    out_dir = os.path.join(OUT_ROOT, f"{name}-{stamp}")
    os.makedirs(out_dir, exist_ok=True)

    json.dump(build_xkeen(nodes), open(os.path.join(out_dir, "xkeen-04_outbounds.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    if os.path.isfile(AX_TEMPLATE):
        json.dump(build_ax3000(nodes), open(os.path.join(out_dir, "ax3000-config.json"), "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
    else:
        print("(шаблон user-ax3000.json не найден — конфиг AX3000 пропущен)")
    open(os.path.join(out_dir, "vless-links.txt"), "w", encoding="utf-8").write(build_links(nodes))

    # Jeton Tech AX3000: страховка маршрутов + исключения IP нод из туннеля
    open(os.path.join(out_dir, "tun-routes.sh"), "w", encoding="utf-8").write(build_tun_routes(nodes))

    print(f"""
Готово → {out_dir}
  xkeen-04_outbounds.json — Keenetic/XKeen
  ax3000-config.json      — Jeton Tech AX3000 (sing-box), полный (твои правила сохранены)
  vless-links.txt         — для любого клиента

Заливка:
  Keenetic: scp -O "{out_dir}\\xkeen-04_outbounds.json" root@192.168.1.1:/opt/etc/xray/configs/04_outbounds.json
            затем: xkeen -xtest && xkeen -restart && xkeen -status
  AX3000:   scp -O "{out_dir}\\ax3000-config.json" root@192.168.1.1:/etc/sing-box/config.json
            scp -O "{out_dir}\\tun-routes.sh" root@192.168.1.1:/etc/sing-box/tun-routes.sh
            на Jeton: chmod +x /etc/sing-box/tun-routes.sh && /etc/init.d/sing-box restart &&
            /etc/sing-box/tun-routes.sh && grep -q tun-routes /etc/rc.local ||
            sed -i 's|^exit 0$|/etc/sing-box/tun-routes.sh\\nexit 0|' /etc/rc.local
Памятка: 2ip.ru теперь показывает РУ-IP (правило .ru→direct) — это норма.
""")


if __name__ == "__main__":
    main()
