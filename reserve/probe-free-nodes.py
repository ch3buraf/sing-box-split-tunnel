#!/usr/bin/env python3
"""probe-free-nodes.py — проверка бесплатных нод: отсев + честная проверка с роутера.

Воронка в два шага (см. nodecheck.sh: "curl с ПК — тоже врёт, ПК сам за туннелем";
правило №10: массовые пробы с роутера включают rate-limit WAN):

  Шаг 1 (--screen, с ПК, параллельно): TCP-connect до server:port.
  Шаг 2 (с роутера, батчами): реальный клиент sing-box с bind на WAN-IP;
         проверка openai/chatgpt/youtube/discord/telegram + страна выхода.
         Внутри батча все curl'ы идут ПАРАЛЛЕЛЬНО одним SSH-вызовом.

Типы кандидатов: socks5, vless (reality/tls), trojan.

Запуск:
  python probe-free-nodes.py cand.jsonl --screen --out shortlist.jsonl
  python probe-free-nodes.py shortlist.jsonl --total 400 --max 40
                             [--journal out/free-node-probe.jsonl]
                             [--winners out/free-node-winners.jsonl]
"""
import argparse
import base64
import concurrent.futures as cf
import importlib.util
import json
import os
import re
import socket
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # корень репо (файл в подпапке)
DIAG = os.path.join(HERE, "diag-ax3000.py")

SERVICES = [
    ("openai", "https://api.openai.com/v1/models"),
    ("chatgpt", "https://chatgpt.com/"),
    ("youtube", "https://www.youtube.com/"),
    ("discord", "https://discord.com/api/v9/gateway"),
    ("telegram", "https://web.telegram.org/"),
]
OK_CODES = ("200", "204", "301", "302", "401")
COUNTRY_URL = "https://ipapi.co/country/"
OPENAI_URL = SERVICES[0][1]      # liveness-зонд = OpenAI: совпадает с критерием приёмки
# url -> имя сервиса: при параллельных curl'ах строки приходят в случайном порядке,
# поэтому сервис определяется по URL, а не по позиции в строке.
URL2SVC = dict((url, name) for name, url in SERVICES)

# ─────────────────────────── разбор ссылок ───────────────────────────
# Источник истины по формату ссылок. Раньше разбор жил во временном
# .work/harvest-B.py и путал userinfo trojan-нод с uuid (пароль терялся),
# ломал query на "&amp;" из HTML-выгрузок и терял grpc serviceName.
# Теперь разбор — здесь, и кандидат всегда пересобирается из исходной ссылки.

FP_OK = ("chrome", "firefox", "safari", "edge", "360", "qq", "ios", "android", "random")
ALPN_OK = ("h2", "http/1.1", "h3")
NET_OK = ("tcp", "ws", "grpc", "httpupgrade", "http")


def _q(query):
    q = (query or "").replace("&amp;", "&")
    return {k.lower(): v for k, v in urllib.parse.parse_qsl(q, keep_blank_values=True)}


def _hexid(v, maxlen=16):
    v = (v or "").strip()
    if len(v) % 2:
        v = v[:-1]
    if not v or not re.fullmatch(r"[0-9a-fA-F]+", v) or len(v) > maxlen:
        return ""
    return v.lower()


def _fp(v):
    v = (v or "").strip().lower()
    return v if v in FP_OK else "chrome"


def _host_hdr(v):
    v = (v or "").strip()
    if not v or len(v) > 120 or " " in v or "@" in v:
        return ""
    return v


def _is_domain(s):
    return bool(s) and not re.fullmatch(r"[0-9.]+", s or "")


def _alpn(v):
    out = []
    for a in (v or "").split(","):
        a = a.strip().lower()
        if a in ALPN_OK and a not in out:
            out.append(a)
    return out


def _split_hostport(url):
    """(host, port) из URL. Возвращает (None, None) при кривом порту:
    в wild-выгрузках встречаются IPv6-литералы и мусорные хосты — их надо
    отбрасывать, а не ронять весь прогон."""
    try:
        u = urllib.parse.urlsplit(url)
        host = u.hostname or ""
        port = u.port
    except ValueError:
        return None, None
    if not host:
        return None, None
    return host, (port or 443)


def parse_link(link, source=""):
    """Сырая ссылка -> кандидат. Единая точка правды по формату."""
    link = (link or "").strip()
    if not link:
        return None
    low = link.lower()
    try:
        if low.startswith("vmess://"):
            return _parse_vmess(link, source)
        if low.startswith("trojan://"):
            return _parse_trojan(link, source)
        if low.startswith("vless://"):
            return _parse_vless(link, source)
        if low.startswith("ss://"):
            return _parse_ss(link, source)
        if low.startswith("socks5://") or low.startswith("socks://"):
            return _parse_socks5(link, source)
    except (ValueError, TypeError, KeyError, IndexError):
        return None
    return None


def _parse_vless(link, source):
    u = urllib.parse.urlsplit(link)
    q = _q(u.query)
    server, port = _split_hostport(link)
    uuid = urllib.parse.unquote(u.username or "")
    if not (server and uuid):
        return None
    enc = (q.get("encryption") or "none").lower()
    if enc not in ("none", ""):
        return None                      # vless-encryption sing-box не умеет
    sec = (q.get("security") or "none").lower()
    net = (q.get("type") or "tcp").lower()
    if net not in NET_OK:
        return None
    c = {"source": source, "type": "vless", "server": server, "port": port,
         "uuid": uuid, "security": sec, "net": net,
         "sni": (q.get("sni") or "").strip(), "fp": _fp(q.get("fp")),
         "pbk": (q.get("pbk") or "").strip(), "sid": _hexid(q.get("sid")),
         "flow": q.get("flow") if q.get("flow") in ("xtls-rprx-vision",) else "",
         "insecure": (q.get("insecure") or q.get("allowinsecure") or "").lower() in ("1", "true"),
         "path": (q.get("path") or "").strip(), "host": _host_hdr(q.get("host")),
         "service_name": (q.get("servicename") or "").strip(),
         "tag": urllib.parse.unquote(u.fragment or ""), "link": link}
    if sec == "reality":
        if not c["pbk"]:
            return None
        if not c["sni"]:
            c["sni"] = c["host"] or (_is_domain(server) and server or "")
        if not c["sni"]:
            return None
    if net == "grpc":
        if not c["service_name"]:
            c["service_name"] = c["path"]
        if not c["service_name"]:
            # ПРОВЕРЕНО 20.11: igareck шлёт serviceName= пустым. Xray в этом
            # случае берёт service name из SNI/host — повторяем это.
            c["service_name"] = c["sni"] or c["host"] or (_is_domain(server) and server or "")
        if not c["service_name"]:
            return None
    if net in ("ws", "httpupgrade") and not c["path"]:
        c["path"] = "/"
    if c["alpn"] if False else False:
        pass
    al = _alpn(q.get("alpn"))
    if al:
        c["alpn"] = al
    return c


def _parse_trojan(link, source):
    u = urllib.parse.urlsplit(link)
    q = _q(u.query)
    server, port = _split_hostport(link)
    password = urllib.parse.unquote(u.username or "")   # у trojan userinfo = ПАРОЛЬ
    if not (server and password):
        return None
    net = (q.get("type") or "tcp").lower()
    if net not in NET_OK:
        return None
    c = {"source": source, "type": "trojan", "server": server, "port": port,
         "password": password, "net": net, "sni": (q.get("sni") or "").strip(),
         "insecure": (q.get("insecure") or q.get("allowinsecure") or "").lower() in ("1", "true"),
         "path": (q.get("path") or "").strip(), "host": _host_hdr(q.get("host")),
         "service_name": (q.get("servicename") or "").strip(),
         "tag": urllib.parse.unquote(u.fragment or ""), "link": link}
    if not c["sni"]:
        c["sni"] = c["host"] or (_is_domain(server) and server or "")
    if net == "grpc":
        if not c["service_name"]:
            c["service_name"] = c["path"]
        if not c["service_name"]:
            # ПРОВЕРЕНО 20.11: igareck шлёт serviceName= пустым. Xray в этом
            # случае берёт service name из SNI/host — повторяем это.
            c["service_name"] = c["sni"] or c["host"] or (_is_domain(server) and server or "")
        if not c["service_name"]:
            return None
    if net in ("ws", "httpupgrade") and not c["path"]:
        c["path"] = "/"
    return c


def _parse_vmess(link, source):
    # ПРОВЕРЕНО 20.11 на igareck: часть ссылок приходит как vmess://<base64>?fp=edge.
    # Query-хвост обязателен к отрезанию ДО декодирования: b64decode молча
    # выбрасывает не-алфавитные символы, и JSON после этого не парсится.
    payload = link.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
    try:
        raw = _b64(payload).decode("utf-8", "replace")
    except Exception:
        return None
    try:
        d = json.loads(raw)
    except Exception:
        try:                              # бывает "extra data" — берём первый объект
            d, _ = json.JSONDecoder().raw_decode(raw.lstrip())
        except Exception:
            return None
    server = str(d.get("add") or "")
    try:
        port = int(d.get("port") or 0) or 443
    except (TypeError, ValueError):
        port = 443
    uuid = str(d.get("id") or "")
    if not (server and uuid):
        return None
    if ":" in server and not server.startswith("["):
        return None                      # IPv6 без скобок — sing-box не примет
    net = str(d.get("net") or "tcp").lower()
    if net == "raw":
        net = "tcp"                      # vmess "raw" в Xray == tcp
    elif net in ("h2", "h2c"):
        net = "http"                     # sing-box называет h2/http одним транспортом
    if net not in NET_OK:
        return None
    tls_on = str(d.get("tls") or "").lower() in ("tls", "true", "1")
    c = {"source": source, "type": "vmess", "server": server, "port": port,
         "uuid": uuid, "alter_id": int(d.get("aid") or 0), "security": str(d.get("scy") or "auto"),
         "net": net, "sni": str(d.get("sni") or "").strip(),
         "tls_on": tls_on, "path": str(d.get("path") or "").strip(),
         "host": _host_hdr(str(d.get("host") or "")),
         "service_name": str(d.get("path") or "").strip(),
         "tag": str(d.get("ps") or ""), "link": link}
    if not c["sni"]:
        c["sni"] = c["host"] or (_is_domain(server) and server or "")
    if net == "grpc" and not c["service_name"]:
        return None
    if net in ("ws", "httpupgrade") and not c["path"]:
        c["path"] = "/"
    return c


def _b64(s):
    """base64/urlsafe-base64 с починкой padding. Часть выгрузок пишет
    без '=' и с '-'/'_' — стандартный b64decode на них падает."""
    s = (s or "").strip().replace("-", "+").replace("_", "/")
    s = s.rstrip("=")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _parse_ss(link, source):
    """ss:// по SIP002 (userinfo=base64(method:pass)@host:port) и по legacy
    (весь остаток — base64(method:pass@host:port))."""
    body = link.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
    try:
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            try:
                method_pw = _b64(userinfo).decode("utf-8", "replace")
            except Exception:
                method_pw = urllib.parse.unquote(userinfo)
            if ":" not in method_pw:
                return None
        else:
            whole = _b64(body).decode("utf-8", "replace")
            if "@" not in whole:
                return None
            method_pw, hostport = whole.rsplit("@", 1)
        method, password = method_pw.split(":", 1)
        if ":" not in hostport:
            return None
        server, port_s = hostport.rsplit(":", 1)
        port = int(port_s)
    except Exception:
        return None
    if not (server and method and password):
        return None
    if method not in ("aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305",
                      "aes-256-cfb", "aes-128-cfb", "chacha20-ietf",
                      "rc4-md5", "xchacha20-ietf-poly1305"):
        return None
    return {"source": source, "type": "ss", "server": server, "port": port,
            "method": method, "password": password, "net": "tcp",
            "tag": urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else "",
            "link": link}


def _parse_socks5(link, source):
    """socks5://user:pass@host:port — для перепроверки socks-ядра резерва."""
    u = urllib.parse.urlsplit(link)
    server, port = _split_hostport(link)
    if not server:
        return None
    return {"source": source, "type": "socks5", "server": server, "port": port,
            "username": urllib.parse.unquote(u.username or ""),
            "password": urllib.parse.unquote(u.password or ""),
            "net": "tcp", "tag": urllib.parse.unquote(u.fragment or ""), "link": link}


def load_link_file(path):
    """Файл ссылок (txt) или jsonl {source, link} -> кандидаты."""
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            src = ""
            link = line
            if line.startswith("{"):
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                link = o.get("link") or ""
                src = o.get("source") or ""
            if not link:
                continue
            p = parse_link(link, src)
            if p:
                out.append(p)
    return out


spec = importlib.util.spec_from_file_location("diagax", DIAG)
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)


def load_candidates(path):
    """Кандидаты из JSONL.

    Если в записи есть исходная ссылка (link) — пересобираем поля из неё
    каноническим парсером: старые выгрузки содержат trojan-ноды без пароля
    и vless с потерянным query, из-за чего всё уходило в 000.
    """
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                c = json.loads(line)
            except ValueError:
                continue
            if c.get("link"):
                p = parse_link(c["link"], c.get("source") or "")
                if not p:
                    continue
                c = p
            if c.get("type") in ("socks5", "socks", "vless", "trojan", "vmess", "ss") and c.get("server") and c.get("port"):
                out.append(c)
    return out


def dedup(cands):
    seen, out = set(), []
    for c in cands:
        key = (c.get("type"), c.get("server"), int(c.get("port", 0)),
               c.get("uuid") or c.get("password") or c.get("username") or "")
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


def prioritize(cands):
    """REALITY вперёд, а внутри — источники ЧЕРЕДУЮТСЯ (round-robin).

    Раньше сортировка по источнику склеивала батч из одного репозитория —
    одна плохая выгрузка съедала весь батч. Теперь каждый батч — смесь.
    """
    # порядок источников: igareck и свежие «для РФ» кураторские репозитории
    # (выход 23% у igareck, 0% у сырых дампов) — первыми.
    SRC_PRIORITY = ("igareck", "kort0881", "ivanprochorov2022-debug", "Maskkost93",
                    "Dublon666", "Andrejewild", "F0rc3Run", "Parsabrg", "barry-far")
    def src_rank(c):
        s = (c.get("source") or "")
        for i, p in enumerate(SRC_PRIORITY):
            if s.startswith(p):
                return i
        return len(SRC_PRIORITY)

    real = [c for c in cands if c.get("type") == "vless" and c.get("security") == "reality"]
    rest = [c for c in cands if c not in real]
    real.sort(key=lambda c: (src_rank(c), str(c.get("server")), int(c.get("port", 0))))
    by_src = {}
    for c in rest:
        by_src.setdefault(c.get("source", ""), []).append(c)
    for v in by_src.values():
        v.sort(key=lambda c: (str(c.get("server")), int(c.get("port", 0))))
    mixed = []
    srcs = sorted(by_src.keys())
    i = 0
    while any(by_src.values()):
        s = srcs[i % len(srcs)]
        if by_src.get(s):
            mixed.append(by_src[s].pop(0))
        i += 1
    return real + mixed


def resolve_host(name, timeout=10):
    """Домен -> IP.

    Резолвим с ПК (его трафик идёт через рабочий туннель → DNS чистый),
    а в probe-конфиг кладём IP. SNI/host при этом остаются от домена,
    поэтому TLS-ноды продолжают работать. Резолв с роутера не годится:
    локальный DNS роутера отдаёт мусор для зарубежных доменов.
    """
    try:
        import ssl
        import urllib.request
        ctx = ssl.create_default_context()
        url = "https://1.1.1.1/dns-query?name=%s&type=A" % urllib.parse.quote(name)
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        for a in d.get("Answer", []) or []:
            if a.get("type") == 1 and a.get("data"):
                return str(a["data"])
    except Exception:
        pass
    try:
        return socket.gethostbyname(name)
    except Exception:
        return None


def resolve_candidates(cands):
    """Проставить server_ip для кандидатов с доменным сервером."""
    names = sorted({c["server"] for c in cands
                    if c.get("server") and not re.fullmatch(r"[0-9.]+", c["server"])})
    if not names:
        return cands
    ipmap = {}
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(resolve_host, n): n for n in names}
        for f in cf.as_completed(futs):
            ip = f.result()
            if ip:
                ipmap[futs[f]] = ip
    for c in cands:
        c["server_ip"] = ipmap.get(c.get("server"))
    return cands


def tcp_alive(c, timeout):
    try:
        s = socket.create_connection((c["server"], int(c["port"])), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def screen(cands, out_path, concurrency, timeout, batch=400, pause=5):
    """TCP-отсев с ПК.

    ВНИМАНИЕ: с ПК трафик идёт через туннель роутера (nft redirect всего
    LAN-TCP на :7878), поэтому сотни одновременных соединений нагружают
    sing-box роутера. 20.11 это стоило двух OOM-kill'ов основного sing-box.
    Поэтому: мало потоков + паузы между пачками.
    """
    alive = []
    done = 0
    with cf.ThreadPoolExecutor(max_workers=concurrency) as ex:
        for start in range(0, len(cands), batch):
            chunk = cands[start:start + batch]
            futs = {ex.submit(tcp_alive, c, timeout): c for c in chunk}
            for f in cf.as_completed(futs):
                done += 1
                if f.result():
                    alive.append(futs[f])
                if done % 500 == 0:
                    print("  отсмотрено %d/%d, живых %d" % (done, len(cands), len(alive)), flush=True)
            if pause:
                print("  пауза %dс после %d (сеть роутера не должна задыхаться)" % (pause, done), flush=True)
                time.sleep(pause)
    alive = resolve_candidates(alive)
    alive = prioritize(alive)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        for c in alive:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    print("TCP-живых: %d из %d -> %s" % (len(alive), len(cands), out_path))
    return alive


def transport_for(c):
    """Транспорт sing-box по типу ноды (ws/grpc/httpupgrade)."""
    net = (c.get("net") or "tcp").lower()
    if net == "ws":
        tr = {"type": "ws"}
        if c.get("path"):
            tr["path"] = c["path"]
        if c.get("host"):
            tr["headers"] = {"Host": c["host"]}
        return tr
    if net == "grpc":
        # sing-box ждёт именно service_name, не path
        sn = c.get("service_name") or c.get("path") or ""
        if not sn:
            return None
        return {"type": "grpc", "service_name": sn}
    if net == "http":
        tr = {"type": "http"}
        if c.get("host"):
            tr["host"] = [c["host"]]
        if c.get("path"):
            tr["path"] = c["path"]
        return tr
    if net == "httpupgrade":
        tr = {"type": "httpupgrade"}
        if c.get("host"):
            tr["host"] = c["host"]
        if c.get("path"):
            tr["path"] = c["path"]
        return tr
    return None


def outbound_for(c, wan):
    t = c.get("type")
    host = c.get("server_ip") or c["server"]
    if t in ("socks5", "socks"):
        ob = {"type": "socks", "server": host, "server_port": int(c["port"]),
              "version": "5", "inet4_bind_address": wan}
        if c.get("username"):
            ob["username"] = c["username"]
            ob["password"] = c.get("password") or ""
        return ob
    if t == "ss":
        return {"type": "shadowsocks", "server": host, "server_port": int(c["port"]),
                "method": c.get("method") or "aes-256-gcm", "password": c.get("password") or "",
                "inet4_bind_address": wan}
    if t == "vmess":
        ob = {"type": "vmess", "server": host, "server_port": int(c["port"]),
              "uuid": c.get("uuid") or "", "alter_id": int(c.get("alter_id") or 0),
              "security": c.get("security") or "auto", "inet4_bind_address": wan}
        if c.get("tls_on"):
            tls = {"enabled": True}
            if c.get("sni"):
                tls["server_name"] = c["sni"]
            ob["tls"] = tls
        tr = transport_for(c)
        if tr:
            ob["transport"] = tr
        return ob
    if t == "vless":
        tls = {"enabled": True}
        if c.get("sni"):
            tls["server_name"] = c["sni"]
        if c.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": c["fp"]}
        if c.get("insecure"):
            tls["insecure"] = True
        if c.get("security") == "reality":
            if not c.get("pbk"):
                return None
            tls["reality"] = {"enabled": True, "public_key": c["pbk"], "short_id": c.get("sid") or ""}
        ob = {"type": "vless", "server": host, "server_port": int(c["port"]),
              "uuid": c.get("uuid") or "", "inet4_bind_address": wan}
        if c.get("flow"):
            ob["flow"] = c["flow"]
        tr = transport_for(c)
        if tr:
            ob["transport"] = tr
        ob["tls"] = tls
        return ob
    if t == "trojan":
        if not c.get("password"):
            return None
        tls = {"enabled": True}
        if c.get("sni"):
            tls["server_name"] = c["sni"]
        if c.get("insecure"):
            tls["insecure"] = True
        ob = {"type": "trojan", "server": host, "server_port": int(c["port"]),
              "password": c.get("password") or "", "inet4_bind_address": wan, "tls": tls}
        tr = transport_for(c)
        if tr:
            ob["transport"] = tr
        return ob
    return None


def build_config(cands, wan, base_port):
    inbounds, outbounds, rules = [], [], []
    for i, c in enumerate(cands):
        ob = outbound_for(c, wan)
        if ob is None:
            continue
        ob["tag"] = "cand-%d" % i
        outbounds.append(ob)
        inbounds.append({"type": "mixed", "tag": "in-%d" % i,
                         "listen": "127.0.0.1", "listen_port": base_port + i})
        rules.append({"inbound": ["in-%d" % i], "outbound": "cand-%d" % i})
    if not outbounds:
        return None
    return {"log": {"level": "error", "timestamp": True},
            "inbounds": inbounds, "outbounds": outbounds,
            "route": {"rules": rules, "final": "cand-0"}}


def upload(run, text, path, chunk=5400):
    b64 = base64.b64encode(text.encode("utf-8")).decode()
    run("rm -f %s.b64" % path)
    for i in range(0, len(b64), chunk):
        run("printf '%%s' '%s' >> %s.b64" % (b64[i:i + chunk], path))
    rc, out, err = run_rc(run, "base64 -d %s.b64 > %s && rm -f %s.b64" % (path, path, path))
    return rc == 0


def run_rc(run, cmd, timeout=60):
    o, e = run(cmd + '; echo "RC=$?"', timeout=timeout)
    rc = 0
    lines = o.splitlines()
    for line in reversed(lines):
        if line.startswith("RC="):
            rc = int(line[3:])
            o = "\n".join(l for l in lines if not l.startswith("RC=")).strip()
            break
    return rc, o, e


def probe_script(ports):
    """shell-скрипт для роутера.

    ДВА ПРОХОДА, а не один жирный:
      1) дешёвый отсев: ОДИН curl на OpenAI — отсекает мёртвые;
      2) детальная проверка (остальные 4 сервиса + страна) — ТОЛЬКО для выживших.

    Зачем: каждый curl — отдельный процесс, а на роутере всего 241 МБ RAM
    и zram-swap почти полон. Старый вариант (6 curl'ов на кандидата ×
    20 кандидатов параллельно = 120 процессов) раздувал память и вызывал
    OOM-kill основного sing-box.

    Liveness-зонд — САМ OpenAI (ПРОВЕРЕНО 20.11): раньше первым шёл запрос к
    api.ipify.org, и нода, у которой ipify недоступен (или не успел за 8 с),
    отбрасывалась как мёртвая — ложное отрицание. По критерию приёмки OpenAI
    всё равно обязателен, поэтому зонд совпал с критерием.

    Проход 2 — ОДИН curl --parallel на кандидата (4 сервиса + страна одновременно
    в одном процессе). ЗАМЕРЕНО НА ЖЕЛЕЗЕ 20.11: curl --parallel с 6 переносами
    занимает ~5.3 МБ RSS — столько же, сколько один обычный curl, — но проверки
    идут ОДНОВРЕМЕННО. Раньше было 6 ПОСЛЕДОВАТЕЛЬНЫХ curl'ов: батч вставал
    на ~90 с вместо ~45 с.
    """
    lines = [
        "#!/bin/sh",
        "ALIVE=/tmp/fpnodes/alive.txt",
        ": > $ALIVE",
        "# проход 1: живой/мёртвый — ОДИН curl на кандидата (зонд = OpenAI)",
        "alive_check() {",
        "  p=$1",
        "  c=$(curl -s -o /dev/null -m 8 -w '%{http_code}' -x http://127.0.0.1:$p " + OPENAI_URL + " 2>/dev/null)",
        '  if [ "$c" = "000" ] || [ -z "$c" ]; then echo "$p|DEAD|dead"; else echo "$p|$c" >> $ALIVE; fi',
        "}",
    ]
    for p in ports:
        lines.append("alive_check %d &" % p)
    urls = [u for _n, u in SERVICES[1:]] + [COUNTRY_URL]
    lines += [
        "wait",
        "# проход 2: детально — только для живых. ОДИН curl --parallel на кандидата:",
        "# остальные 4 сервиса + страна одновременно в одном процессе.",
        "# ЗАМЕРЕНО НА ЖЕЛЕЗЕ 20.11: curl --parallel с 6 переносами занимает ~5.3 МБ RSS —",
        "# столько же, сколько один обычный curl, — но проверки идут ОДНОВРЕМЕННО.",
        "# Раньше было 6 ПОСЛЕДОВАТЕЛЬНЫХ curl'ов: батч вставал на ~90 с вместо ~45 с.",
        "probe() {",
        "  p=$1",
        "  oc=$2",
        '  echo "$p|OPENAI|$oc"',
        "  f=/tmp/fpnodes/country_$p",
        "  rm -f $f",
        "  curl --parallel --parallel-immediate -s -m 12 -x http://127.0.0.1:$p \\",
        '    -w "$p|%{url_effective}|%{http_code}\\n" \\',
        "    -o /dev/null -o /dev/null -o /dev/null -o /dev/null -o $f \\",
        "    " + " ".join(urls) + " 2>/dev/null",
        "  cc=$(tr -d ' \r\n' < $f 2>/dev/null | head -c 2)",
        '  echo "$p|CC|$cc"',
        "}",
        "i=0",
        "while IFS='|' read p oc; do",
        "  [ -z \"$p\" ] && continue",
        "  probe $p $oc &",
        "  i=$((i+1))",
        "  if [ $((i % 3)) -eq 0 ]; then wait; fi",
        "done < $ALIVE",
        "wait",
        "exit 0",
    ]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("candidates")
    ap.add_argument("--screen", action="store_true", help="режим 1: TCP-отсев с ПК")
    ap.add_argument("--out", default=os.path.join(HERE, ".work", "shortlist.jsonl"))
    ap.add_argument("--concurrency", type=int, default=24,
                    help="потоков TCP-провы. ВАЖНО: с ПК трафик идёт через туннель "
                         "роутера (nft redirect), и 100+ одновременных соединений "
                         "выжигают память sing-box (241 МБ RAM) → OOM-kill. "
                         "Держать не больше 24-30.")
    ap.add_argument("--screen-batch", type=int, default=400,
                    help="сколько кандидатов проверить между паузами")
    ap.add_argument("--screen-pause", type=int, default=5,
                    help="пауза между пачками TCP-провы, сек")
    ap.add_argument("--tcp-timeout", type=int, default=3)
    ap.add_argument("--total", type=int, default=400, help="сколько кандидатов проверить за прогон")
    ap.add_argument("--max", type=int, default=6,
                    help="размер батча (столько inbounds в одном инстансе). "
                         "Больше 12 опасно: временный sing-box жрёт ~25-35 МБ и может "
                         "вызвать OOM-kill основного sing-box на роутере (241 МБ RAM)")
    ap.add_argument("--base-port", type=int, default=10822)
    ap.add_argument("--source", help="только кандидаты, чей source содержит эту подстроку")
    ap.add_argument("--pause", type=int, default=10,
                    help="пауза между батчами, сек (даём роутеру отдохнуть и отпустить память)")
    ap.add_argument("--journal", default=os.path.join(HERE, "out", "free-node-probe.jsonl"))
    ap.add_argument("--winners", default=os.path.join(HERE, "out", "free-node-winners.jsonl"))
    args = ap.parse_args()

    cands = dedup(load_candidates(args.candidates))
    if args.source:
        cands = [c for c in cands if args.source in (c.get("source") or "")]
    print("кандидатов после дедупа: %d" % len(cands), flush=True)
    if not cands:
        sys.exit(1)

    if args.screen:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        screen(cands, args.out, args.concurrency, args.tcp_timeout,
               args.screen_batch, args.screen_pause)
        return

    # доменные серверы: резолвим с ПК (чистый DNS через туннель) и подставляем IP —
    # sing-box на роутере не имеет чем резолвить, а локальный DNS роутера мусорит.
    if any(not re.fullmatch(r"[0-9.]+", c.get("server") or "") for c in cands):
        cands = resolve_candidates(cands)
        print("домены разрешены: %d" % sum(1 for c in cands if c.get("server_ip")), flush=True)

    todo = prioritize(cands)[:args.total]
    print("в работу берём: %d (из %d), батч по %d" % (len(todo), len(cands), args.max), flush=True)

    ssh = diag.connect(diag.HOST_DEFAULT, os.environ.get("ROUTER_PASS", diag.PASS_DEFAULT))
    _run = diag.make_run(ssh)

    def run(cmd, timeout=30):
        o, _e = _run(cmd, timeout=timeout)
        return (o or "").strip()

    def main_sb_pid():
        """PID основного sing-box (боевого). Он не должен умереть от наших проб."""
        o = run("ps | grep 'sing-box run -c /etc/sing-box' | grep -v grep | awk '{print $1}' | head -1",
                timeout=20)
        return (o or "").strip()

    MAIN_PID = main_sb_pid()
    print("основной sing-box PID=%s — слежу за его живостью" % (MAIN_PID or "?"), flush=True)

    wan = run("ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -1", timeout=20)
    if not wan:
        sys.exit("WAN IP не найден")
    print("WAN=%s" % wan, flush=True)

    sb = "/tmp/sing-box" if run("test -x /tmp/sing-box && echo yes", timeout=10) == "yes" else "sing-box"
    pdir = "/tmp/fpnodes"

    jf = open(args.journal, "a", encoding="utf-8")
    wf = open(args.winners, "a", encoding="utf-8")
    wins = 0

    def mem_guard():
        """Свободная память роутера. Если её мало — батч пропускаем.

        ПРОВЕРЕНО НА ЖЕЛЕЗЕ (20.11): каждый временный sing-box занимает
        ~60-70 МБ RSS, а на роутере всего 241 МБ RAM и 119 МБ swap.
        Прогон 20 нод в батче поднимал RSS до предела и Linux OOM-killer
        УБИВАЛ основной sing-box (интернет у пользователя пропадал).
        Поэтому: перед батчем смотрим MemAvailable+SwapFree, при нехватке
        ждём и повторяем, а при упорной нехватке — останавливаем прогон.
        """
        o = run("grep -E 'MemAvailable|SwapFree' /proc/meminfo", timeout=20)
        vals = {}
        for line in (o or "").splitlines():
            p = line.split()
            if len(p) >= 2:
                vals[p[0].rstrip(":")] = int(p[1])
        avail = vals.get("MemAvailable", 0)
        swapfree = vals.get("SwapFree", 0)
        return avail, swapfree

    # Пороги по РЕАЛЬНЫМ цифрам железа (проверено 20.11):
    #   MemTotal=241 МБ, из них /tmp (tmpfs=RAM!) держит sing-box 73.8 МБ + xray 34.6 МБ,
    #   swap = zram 119 МБ. В момент OOM было Normal free=6.3 МБ и Free swap=0.
    #   Норма сейчас: avail ~62 МБ, swapfree ~12 МБ.
    # Базовый фон роутера БЕЗ проб: avail ~45-62 МБ, swapfree ~12-29 МБ.
    # Временный sing-box занимает ~25-35 МБ, поэтому 35 МБ свободных — минимум.
    # Если avail+swapfree падает ниже 55 МБ — суммарно памяти уже впритык.
    MIN_AVAIL_KB = 35000      # ниже — временный sing-box не поднять без риска
    MIN_TOTAL_KB = 55000      # avail+swapfree: при OOM было ~6 МБ суммарно
    try:
        for b0 in range(0, len(todo), args.max):
            avail, swapfree = mem_guard()
            if avail < MIN_AVAIL_KB or (avail + swapfree) < MIN_TOTAL_KB:
                print("ПАУЗА: мало памяти на роутере (avail=%dкБ swapfree=%dкБ) — жду 120с"
                      % (avail, swapfree), flush=True)
                time.sleep(120)
                avail, swapfree = mem_guard()
                if avail < MIN_AVAIL_KB or (avail + swapfree) < MIN_TOTAL_KB:
                    print("СТОП: память не восстановилась (avail=%dкБ swapfree=%dкБ) — "
                          "прогон прерван, чтобы не убить основной sing-box"
                          % (avail, swapfree), flush=True)
                    break
            batch = todo[b0:b0 + args.max]
            if MAIN_PID and main_sb_pid() != MAIN_PID:
                print("СТОП: основной sing-box (PID %s) перезапущен/убит — "
                      "прекращаю пробы, чтобы не мешать боевому режиму" % MAIN_PID, flush=True)
                break
            ports = [args.base_port + i for i in range(len(batch))]
            run("rm -rf %s; mkdir -p %s" % (pdir, pdir), timeout=20)
            cfg_path = "%s/probe.json" % pdir
            cfg = build_config(batch, wan, args.base_port)
            if not cfg:
                break
            if not upload(_run, json.dumps(cfg), cfg_path):
                print("не удалось залить конфиг батча", flush=True)
                continue
            rc, out, err = run_rc(_run, "%s check -c %s" % (sb, cfg_path), timeout=90)
            if rc != 0:
                # один битый транспорт убивает весь батч -> проверяем кандидатов по одному
                print("sing-box check ПРОВАЛЕН на батче, ищу виновника: %s" % (out or err)[:200], flush=True)
                valid = []
                for one in batch:
                    c1 = build_config([one], wan, args.base_port)
                    if not c1:
                        continue
                    p1 = "%s/one.json" % pdir
                    if not upload(_run, json.dumps(c1), p1):
                        continue
                    rc1, _o1, _e1 = run_rc(_run, "%s check -c %s" % (sb, p1), timeout=60)
                    if rc1 == 0:
                        valid.append(one)
                if not valid:
                    print("в батче нет валидных кандидатов", flush=True)
                    continue
                batch = valid
                ports = [args.base_port + i for i in range(len(batch))]
                cfg = build_config(batch, wan, args.base_port)
                if not upload(_run, json.dumps(cfg), cfg_path):
                    print("не удалось пересобрать конфиг батча", flush=True)
                    continue
                rc, out, err = run_rc(_run, "%s check -c %s" % (sb, cfg_path), timeout=90)
                if rc != 0:
                    print("и после отбрасывания битых — check ПРОВАЛЕН: %s" % (out or err)[:200], flush=True)
                    continue
            run("%s run -c %s > %s/log 2>&1 &" % (sb, cfg_path, pdir), timeout=15)
            time.sleep(3)
            pid = run("ps | grep 'run -c %s' | grep -v grep | awk '{print $1}' | head -1" % cfg_path, timeout=15)
            if not pid:
                print("инстанс не поднялся: %s" % run("tail -3 %s/log" % pdir, timeout=15)[:300], flush=True)
                continue
            # ВАЖНО: временный инстанс помечаем как ПЕРВЫЙ кандидат на убийство.
            # Проверено на железе 20.11: при нехватке памяти OOM-killer выбирал
            # ОСНОВНОЙ sing-box (он крупнее по RSS) — у пользователя пропадал
            # интернет. oom_score_adj=1000 делает временный процесс жертвой
            # первым, основной sing-box остаётся жив.
            run("echo 1000 > /proc/%s/oom_score_adj 2>/dev/null" % pid, timeout=10)
            run("echo 1000 > /proc/%s/oom_score 2>/dev/null" % pid, timeout=10)
            sh_path = "%s/probe.sh" % pdir
            upload(_run, probe_script(ports), sh_path)
            run("chmod +x %s" % sh_path, timeout=10)
            raw = run("sh %s" % sh_path, timeout=600)
            alive = run("test -d /proc/%s && echo yes || echo no" % pid, timeout=15)
            run("kill %s 2>/dev/null" % pid, timeout=10)
            if "yes" not in (alive or ""):
                print("батч %d-%d: временный sing-box УБИТ (OOM) — пропускаю батч, "
                      "основной не тронут" % (b0, b0 + len(batch)), flush=True)
                time.sleep(args.pause * 2)
                continue
            got = {}
            for line in raw.splitlines():
                parts = line.strip().split("|")
                if len(parts) != 3 or not parts[0].isdigit():
                    continue
                slot = got.setdefault(int(parts[0]), {})
                what, val = parts[1], parts[2]
                if what == "CC":
                    slot["country"] = val
                elif what == "DEAD":
                    slot["country"] = "dead"
                elif what == "OPENAI":
                    slot["openai"] = val
                else:
                    name = URL2SVC.get(what)
                    if name:
                        slot[name] = val
            for i, c in enumerate(batch):
                p = args.base_port + i
                slot = got.get(p, {})
                res = dict((n, slot.get(n, "000")) for n, _u in SERVICES)
                res["country"] = slot.get("country", "dead")
                ok = all(res.get(n) in OK_CODES for n, _u in SERVICES)
                rec = dict(c)
                rec.update(res)
                rec["ok"] = ok
                jf.write(json.dumps(rec, ensure_ascii=False) + "\n")
                jf.flush()
                if ok:
                    wf.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    wf.flush()
                    wins += 1
                    print("OK   %-30s %s %s %s %s %s %s" % (
                        str(c.get("server"))[:24] + ":" + str(c.get("port")),
                        res.get("openai"), res.get("chatgpt"), res.get("youtube"),
                        res.get("discord"), res.get("telegram"), res.get("country")), flush=True)
            run("rm -rf %s" % pdir, timeout=20)
            print("батч %d-%d обработан, победителей суммарно %d" % (b0, b0 + len(batch), wins), flush=True)
            time.sleep(args.pause)
    finally:
        jf.close()
        wf.close()
        try:
            run("kill -9 $(ps | grep 'run -c %s' | grep -v grep | awk '{print $1}') 2>/dev/null" % pdir, timeout=20)
            run("rm -rf %s" % pdir, timeout=20)
        except Exception:
            pass  # SSH мог отвалиться — чистку делаем следующим прогоном
    print("ИТОГ победителей: %d" % wins, flush=True)
    ssh.close()


if __name__ == "__main__":
    main()
