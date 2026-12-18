#!/usr/bin/env python3
"""web-board — веб-панель диагностики «матрёшки» (Jeton AX3000) на ноутбуке.

Локальный HTTP-сервер (stdlib, без зависимостей) на 0.0.0.0:8123; данные собирает
по SSH (paramiko) ОДНИМ сборным sh-скриптом (паттерн HEALTH_SH из diag-ax3000.py),
кэш 15 с. Роутер не изменяется — только чтение, кроме кнопок:
  pin/unpin ноды (/tmp/api-pin.man — штатный ручной пин governor'а),
  обновить MATRIX (снятие throttle-флага /tmp/subhub.lastmatrix).
Каждое действие пишется в subhub.log тегом [WEB] (аудит). Рестартов нет.

Вкладка «Трафик» (16.12): фоновый сборщик каждые 5 с берёт один снимок clash /connections
и копит окно наблюдений в памяти панели (модуль web_traffic.py): по каждому LAN-клиенту —
куда ходит, тоннель/напрямую, по какому правилу, скорость, «пустые» соединения; кандидаты
на смену маршрута; «почему?» сверяет домен с живыми списками роутера локальным
sing-box rule-set match. Тоже только чтение.

Запуск: web-board.bat (или python web-board.py [--port 8123 --host 192.168.1.1]).
Пароль: env ROUTER_PASS (дефолт совпадает с diag-ax3000.py). Доступ LAN-only, без auth.
"""
import argparse
import hmac
import html
import json
import os
import re
import ipaddress
import secrets
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import web_traffic as wt  # noqa: E402  (книга трафика по клиентам: окно наблюдений, причины, кандидаты)

if sys.stdout is not None:
    sys.stdout.reconfigure(encoding="utf-8")

HOST_DEFAULT = "192.168.1.1"
USER = "root"
PASS_DEFAULT = os.environ.get("ROUTER_PASS", "")
PORT_DEFAULT = 8123
CACHE_TTL = 15.0
LOG = "/opt/var/log/subhub/subhub.log"
REFRESH_S = 30
ACTION_TOKEN = secrets.token_urlsafe(32)
SECONDARY_PAGE_STYLE = (
    "<style>:root{color-scheme:dark}body{max-width:1700px;margin:0 auto;padding:18px clamp(14px,2.5vw,34px) 32px;background:#0d131a;color:#e5ebf1;"
    "font:14px/1.5 system-ui,'Segoe UI',sans-serif}h1,h2{color:#e5ebf1!important}h1{font-size:21px;letter-spacing:-.025em}"
    "h2{font-size:15.5px;border-bottom:1px solid #2a3742;padding-bottom:6px;margin-top:16px}"
    "a{color:#8ac8ba}a:hover{color:#b4e6d9}table{border-collapse:collapse;max-width:100%;color:#dce4eb;font-size:13px}"
    "td,th{border-color:#2b3843;padding:5px 7px}th{color:#b7c8d3;font-weight:600}.dim{color:#9baab7}"
    ".card{background:#141c25;border:1px solid #283541;border-radius:14px;padding:12px 14px;margin:9px 0;box-shadow:0 6px 22px #00000024}"
    ".card>h2:first-child,.card>h2[style*=\"margin-top:0\"]{margin-top:0}"
    ".chip{display:inline-block;background:#202b35;border:1px solid #374653;border-radius:999px;padding:3px 8px;color:#c5d0d9;font-size:11.5px}"
    ".feed{background:#101821;border:1px solid #283541;border-radius:10px;padding:9px;max-height:320px;overflow:auto;color:#dce4eb;font-size:12px}"
    "input,button,select{background:#17212b;color:#e4ebf1;border:1px solid #3a4a58;border-radius:8px;padding:7px 10px;font:inherit;font-size:13px}"
    "input::placeholder{color:#7f8f9c}button{cursor:pointer;min-height:36px}button:hover{background:#23313d;border-color:#5b7182}"
    "button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid #5aa9e6;outline-offset:2px}"
    "button.mini,.mini{min-height:26px;padding:3px 8px;font-size:11.5px}.scroll{overflow-x:auto;max-width:100%}"
    ".pg-nav{display:flex;flex-wrap:wrap;gap:4px;margin:0 0 12px}.pg-nav a{padding:5px 10px;border:1px solid transparent;border-radius:8px;"
    "color:#c0ccd6;text-decoration:none;font-size:12.5px}.pg-nav a:hover{background:#1b2731;border-color:#344351;text-decoration:none}"
    ".pg-nav a.on{background:#276b56;color:#fff;border-color:#347e67}"
    ".pg-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:2px 0 3px}.pg-head h1{font-size:21px;margin:0;letter-spacing:-.025em}"
    ".pg-sub{color:#9baab7;margin:2px 0 10px;font-size:13px}"
    ".tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:7px;margin:8px 0 11px}"
    ".tile{background:#141c25;border:1px solid #283541;border-radius:11px;padding:8px 10px;box-shadow:0 4px 16px #00000022}"
    ".tile .k{display:block;font-size:10.5px;color:#9baab7;line-height:1.25}.tile .v{display:block;font-size:18px;font-weight:700;letter-spacing:-.025em;line-height:1.2;margin-top:1px;color:#e5ebf1;overflow-wrap:anywhere}"
    ".tile .s{display:block;font-size:10.5px;color:#9baab7;margin-top:1px;line-height:1.25}"
    ".pill{display:inline-flex;align-items:center;gap:3px;border-radius:999px;padding:1px 7px;font-size:11px;font-weight:600;"
    "background:#202b35;border:1px solid #374653;color:#c5d0d9;white-space:nowrap}"
    ".pill.ok{background:#193329;border-color:#2d5a43;color:#9be0b6}.pill.warn{background:#362c19;border-color:#635128;color:#f2d080}"
    ".pill.bad{background:#3b2426;border-color:#6a383b;color:#ffaaa5}.pill.info{background:#202d45;border-color:#3a4f75;color:#9ec5f5}"
    ".meter{display:flex;height:10px;border-radius:5px;overflow:hidden;background:#22303c}.meter.lg{height:14px;border-radius:7px}"
    ".meter>i{display:block;height:100%;min-width:2px}.meter-line{height:7px;border-radius:4px;background:#22303c;overflow:hidden;min-width:60px}"
    ".meter-line>i{display:block;height:100%;border-radius:4px}.lat-bar{height:5px;border-radius:3px;background:#22303c;overflow:hidden;margin-top:6px}"
    ".lat-bar>i{display:block;height:100%;border-radius:3px}"
    ".legend{display:flex;flex-wrap:wrap;gap:4px 12px;font-size:11.5px;color:#b7c8d3;margin:5px 0 0}.legend span{display:inline-flex;align-items:center;gap:5px}"
    ".dot{display:inline-block;width:8px;height:8px;border-radius:2px;flex:none}"
    ".grid-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:7px;margin:7px 0}"
    ".node-card{background:#19232d;border:1px solid #2c3945;border-radius:10px;padding:9px 10px;box-shadow:0 4px 16px #00000022;min-width:0}"
    ".node-card.cur{border-color:#48a877;box-shadow:0 0 0 2px #48a87733,0 4px 16px #00000022}"
    ".node-card .top{display:flex;align-items:center;justify-content:space-between;gap:6px}.node-name{font-weight:650;overflow-wrap:anywhere;font-size:13px}"
    ".node-meta{display:flex;flex-wrap:wrap;gap:4px 8px;align-items:center;margin-top:6px;font-size:11.5px;color:#b7c8d3}"
    ".node-sub{font-size:11px;color:#9baab7;margin-top:4px;overflow-wrap:anywhere}.bar-row{display:grid;grid-template-columns:minmax(100px,190px) minmax(60px,1fr) auto;"
    "gap:8px;align-items:center;margin:4px 0;font-size:12.5px}.bar-row .bn{overflow-wrap:anywhere}.bar-row .bv{font-variant-numeric:tabular-nums;color:#b7c8d3;white-space:nowrap;font-size:11.5px}"
    ".funnel{display:grid;grid-template-columns:1fr 14px 1fr 14px 1fr;gap:5px;align-items:stretch;margin:8px 0 3px}"
    ".fstep{border:1px solid #2c3945;background:#19232d;border-radius:9px;padding:7px 9px;min-width:0}.fstep b{display:block;font-size:17px;line-height:1.15}"
    ".fstep span{display:block;font-size:11px;color:#9baab7}.farrow{display:grid;place-items:center;color:#91a5b1;font-size:15px}"
    ".providers-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(430px,1fr));gap:9px;align-items:start;margin:9px 0}.providers-grid .card{margin:0}"
    ".providers-grid .card>h2:first-of-type{margin-top:0;border-bottom:0;padding-bottom:0;font-size:15px}"
    ".bars-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:0 22px}"
    ".stack{display:grid;gap:6px}.list-card{border:1px solid #2c3945;border-radius:10px;background:#19232d;padding:9px 10px}"
    ".list-card h3{font-size:12.5px;margin:0 0 1px}.list-card .hint{font-size:11px;color:#9baab7;margin:0 0 5px}"
    ".chips{display:flex;flex-wrap:wrap;gap:4px}.chip.ok{background:#193329;border-color:#2d5a43;color:#9be0b6}"
    ".chip.warn{background:#362c19;border-color:#635128;color:#f2d080}"
    "details.card>summary{cursor:pointer;font-weight:650;color:#e5ebf1;list-style:none;font-size:13px}"
    "details.card>summary::-webkit-details-marker{display:none}"
    "details.card>summary:before{content:'+';display:inline-grid;place-items:center;width:18px;height:18px;margin-right:7px;border:1px solid #3a4a57;border-radius:5px;color:#a8c9bd;font-size:11px}"
    "details.card[open]>summary:before{content:'−'}"
    ".ledger-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(275px,1fr));gap:4px 9px;margin-top:9px}"
    ".ledger-row{display:flex;align-items:center;gap:6px;padding:4px 7px;border:1px solid #26333e;border-radius:8px;background:#111922;font-size:11.5px;min-width:0}"
    ".ledger-tag{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1}.ledger-date{color:#9baab7;font-variant-numeric:tabular-nums;white-space:nowrap;font-size:11px}"
    ".ledger-note{color:#9baab7;font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:120px}"
    "@media(max-width:760px){body{padding:12px}table{display:block;overflow-x:auto;white-space:nowrap}h1{font-size:20px}.funnel{grid-template-columns:1fr}.farrow{display:none}.providers-grid{grid-template-columns:1fr}}"
    "@media(max-width:520px){.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.bar-row{grid-template-columns:minmax(80px,1fr) 1.2fr auto}.ledger-grid{grid-template-columns:1fr}}"
    "</style>"
)


def style_secondary_page(body):
    """Apply the shared responsive layout to the detail pages."""
    body.insert(1, '<meta name=viewport content="width=device-width,initial-scale=1">')
    body.insert(3, SECONDARY_PAGE_STYLE)
    return body


NAV_TABS = (("/", "Обзор"), ("/pool", "Ноды"), ("/lists", "Правила"), ("/rotations", "Подписки"),
            ("/traffic", "Трафик"), ("/devices", "Устройства"), ("/log?n=200", "Журнал"))


def pg_nav(active):
    """Единое верхнее меню вкладок для всех страниц панели."""
    out = ['<nav class=pg-nav aria-label="Разделы панели">']
    for href, title in NAV_TABS:
        if href == "/" and active != "/":
            title = "← панель"
        cls = ' class=on aria-current=page' if href == active else ''
        out.append(f'<a href="{href}"{cls}>{html.escape(title)}</a>')
    out.append("</nav>")
    return "".join(out)


# ── живой пинг подписочных серверов (TCP-отклик с роутера, bind на WAN) ──
# Матрица subhub проверяет только прямые outbound'ы раз в час и не меряет время.
# Панель дозированно (по одному запросу, с паузой, кэш 15 мин) меряет TCP-отклик
# через curl --interface WAN; provb проверяется по реальному IP с --resolve SNI.
LATENCY_TTL = 900.0
_PING_RE = re.compile(r"c=(\d+)\s+tc=([0-9.]+)\s+tt=([0-9.]+)\s+rc=(-?\d+)")
_RE_PROBE_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_RE_PROBE_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
LATENCY = {"ts": 0.0, "map": {}, "busy": False}
LATENCY_LOCK = threading.Lock()


def latency_key(addr, port="443", sni=""):
    return f"{addr}|{port or 443}|{sni or ''}"


def latency_target_for(item):
    """Запись инвентаря -> (key, {addr, port, sni}) или (None, None) для заглушки."""
    addr = (item.get("addr") or "").strip()
    port = str(item.get("port") or "443").strip()
    sni = (item.get("sni") or "").strip()
    if not addr or addr in ("google.com", "0.0.0.0"):
        return None, None
    if not (_RE_PROBE_IP.match(addr) or _RE_PROBE_HOST.match(addr)):
        return None, None
    if not port.isdigit() or not (1 <= int(port) <= 65535):
        port = "443"
    if sni and not _RE_PROBE_HOST.match(sni):
        sni = ""
    via = "proxy" if (item.get("prov") or "").lower() == "provb" else "direct"
    return latency_key(addr, port, sni), {"addr": addr, "port": port, "sni": sni, "via": via}


def parse_probe_output(text, prefer_total=False):
    """Вывод curl-пробы -> {ok, ms, rc, ts}. prefer_total — для замера через локальный прокси
    (time_connect там до localhost, реальный путь виден в time_total)."""
    m = _PING_RE.search(text or "")
    if not m:
        return {"ok": False, "ms": 0, "rc": -1, "ts": int(time.time())}
    code = int(m.group(1))
    tc = float(m.group(2))
    tt = float(m.group(3))
    rc = int(m.group(4))
    ok = rc in (0, 35, 52, 56, 60)          # TCP-сессия установилась (TLS может ругаться)
    base = tt if prefer_total else (tc if tc > 0 else tt)
    ms = int(round(base * 1000))
    return {"ok": ok, "ms": max(0, ms), "code": code, "rc": rc, "ts": int(time.time())}


def _probe_cmd(target, wan):
    addr, port, sni = target["addr"], target["port"], target.get("sni") or ""
    if _RE_PROBE_IP.match(addr) and sni:
        host = sni
        resolve = f'--resolve "{sni}:{port}:{addr}" '
    else:
        host = addr
        resolve = ""
    timeout = 5 if target.get("via") == "proxy" else 3
    if target.get("via") == "proxy":
        conn = "-x http://127.0.0.1:9091"
    else:
        conn = f'--interface "{wan}"'
    return (f'curl -s {conn} -m {timeout} -o /dev/null {resolve}'
            f'-w "c=%{{http_code}} tc=%{{time_connect}} tt=%{{time_total}}" '
            f'"https://{host}:{port}/" 2>/dev/null; echo " rc=$?"')


def latency_pill(entry):
    """(class, text, width%, color) для пула/пилюли задержки."""
    if entry is None:
        return "info", "измеряю…", 0, "#6aa7e8"
    if not entry.get("ok"):
        return "bad", "не отвечает", 100, "#e06666"
    ms = max(0, int(entry.get("ms", 0)))
    cls = "ok" if ms < 250 else ("warn" if ms < 600 else "bad")
    color = "#48a877" if ms < 250 else ("#d69a3a" if ms < 600 else "#e06666")
    text = f"~{ms} мс" if ms < 1000 else f"~{ms / 1000:.1f} с"
    return cls, text, min(100.0, ms * 100.0 / 1000.0), color


def latency_counts(items, lat):
    cnt = {"ok": 0, "dead": 0, "pending": 0, "stub": 0, "ms_sum": 0}
    for it in items:
        key, _ = latency_target_for(it)
        if not key:
            cnt["stub"] += 1
            continue
        entry = (lat or {}).get(key)
        if entry is None:
            cnt["pending"] += 1
        elif entry.get("ok"):
            cnt["ok"] += 1
            cnt["ms_sum"] += int(entry.get("ms") or 0)
        else:
            cnt["dead"] += 1
    cnt["avg"] = int(round(cnt["ms_sum"] / cnt["ok"])) if cnt["ok"] else 0
    return cnt


def latency_snapshot():
    with LATENCY_LOCK:
        return {"ts": LATENCY["ts"], "busy": LATENCY["busy"], "map": dict(LATENCY["map"])}


def latency_json():
    snap = latency_snapshot()
    snap["now"] = int(time.time())
    return json.dumps(snap, ensure_ascii=False)


def maybe_refresh_latency(run, items):
    """Запустить фоновый замер отклика (не чаще кэша; по одному curl с паузой)."""
    targets = {}
    for it in items:
        key, tgt = latency_target_for(it)
        if key and tgt:
            targets[key] = tgt
    if not targets:
        return
    with LATENCY_LOCK:
        now = time.time()
        missing = any(k not in LATENCY["map"] for k in targets)
        stale = now - LATENCY["ts"] > LATENCY_TTL
        if LATENCY["busy"] or (not missing and not stale):
            return
        LATENCY["busy"] = True

    owner = getattr(run, "__self__", None)
    bg = Router(owner.host, owner.pw) if isinstance(owner, Router) else None

    def call(cmd, timeout=8):
        # фоновый замер идёт отдельным SSH-соединением: иначе он держит lock
        # основного Router и кнопка «Попробовать напрямую» ждёт за ним очередь
        if bg is not None:
            return bg.run_uncached(cmd, timeout=timeout)
        return run(cmd, ttl=0.0, timeout=timeout)

    def worker():
        try:
            try:
                raw = call("ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -n 1",
                           timeout=6)
                wan = _run_text(raw).strip().splitlines()[-1].strip() if _run_text(raw).strip() else ""
            except Exception:
                wan = ""
            if _RE_PROBE_IP.match(wan):
                for idx, (key, tgt) in enumerate(targets.items()):
                    try:
                        out = _run_text(call(_probe_cmd(tgt, wan), timeout=8))
                    except Exception:
                        out = ""
                    res = parse_probe_output(out, prefer_total=(tgt.get("via") == "proxy"))
                    res["via"] = tgt.get("via", "direct")
                    with LATENCY_LOCK:
                        LATENCY["map"][key] = res
                    time.sleep(1.0 if (idx + 1) % 6 == 0 else 0.25)
            with LATENCY_LOCK:
                LATENCY["ts"] = time.time()
        finally:
            if bg is not None and bg._ssh is not None:
                try:
                    bg._ssh.close()
                except Exception:
                    pass
            with LATENCY_LOCK:
                LATENCY["busy"] = False

    threading.Thread(target=worker, daemon=True, name="latency-probe").start()


def fmt_age_sec(sec):
    sec = max(0, int(sec))
    if sec < 60:
        return "только что"
    if sec < 3600:
        return f"{sec // 60} мин назад"
    h, m = sec // 3600, (sec % 3600) // 60
    return f"{h} ч {m} мин назад" if m else f"{h} ч назад"


def fmt_ts_unix(ts):
    try:
        return datetime.fromtimestamp(int(ts), TZ_MSK).strftime("%d.%m %H:%M")
    except (ValueError, TypeError, OSError):
        return ""


def parse_matrix_line(line):
    """Строка `[MATRIX] TCP-OK из N: host1 host2 ...` -> {ts, total, alive, skipped}."""
    s = (line or "").strip()
    m = re.search(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+\[MATRIX\]\s+TCP-OK из\s+(\d+):\s*(.*)$", s)
    if not m:
        return {}
    rest = m.group(3)
    skipped = 0
    sm = re.search(r"\(.*?:\s*(\d+)\)\s*$", rest)
    if sm:
        skipped = int(sm.group(1))
        rest = rest[:sm.start()]
    return {"ts": m.group(1), "total": int(m.group(2)),
            "alive": [x for x in rest.split() if x], "skipped": skipped}

# ───────────────────────── сборный sh-скрипт (один SSH-вызов) ─────────────────────────

# Секция памяти для главной страницы и /live.json: meminfo + zram + все процессы
# (RSS и разбивка RssAnon/RssShmem). Без внешних утилит в цикле — только shell read.
MEM_SH = r'''
awk -F: '/^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree|Shmem|Slab|SReclaimable|SUnreclaim):/{gsub(/[ \t]/,"",$2); print $1"="$2}' /proc/meminfo
awk '{print "zram_orig="$1; print "zram_compr="$2; print "zram_ram="$3}' /sys/block/zram0/mm_stat 2>/dev/null
echo "tmpfs_used_kb=$(df -k /tmp 2>/dev/null | awk 'NR==2{print $3+0}')"
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  read _ rpages _ 2>/dev/null < "$d/statm" || continue
  [ -n "$rpages" ] || continue
  read c 2>/dev/null < "$d/comm" || continue
  [ -n "$c" ] || continue
  anon=0; shmem=0
  while read k v rest; do
    case "$k" in
      RssAnon:) anon=$v;;
      RssShmem:) shmem=$v;;
    esac
  done 2>/dev/null < "$d/status"
  echo "proc $p $((rpages * 4)) ${anon:-0} ${shmem:-0} $c"
done
'''

COLLECT_SH = r'''
echo "###SYS###"
date +%s
awk '/MemAvailable/{print "avail_kb="$2}' /proc/meminfo
awk '/^SwapFree/{print "swapfree_kb="$2}' /proc/meminfo
df -k /tmp | awk 'NR==2{p=$5; gsub(/%/,"",p); print "tmp_pct="p}'
df -k /etc | awk 'NR==2{print "flash_kb="$4}'
awk '{print "load1="$1; print "load5="$2}' /proc/loadavg
awk '{print "uptime_s="int($1)}' /proc/uptime
echo "###SB###"
BPID=$(ps w | grep '[s]ing-box run' | grep '/etc/sing-box/config' | awk '{print $1}' | head -n 1)
echo "sbpid=$BPID"
echo -n "oom="; cat "/proc/$BPID/oom_score_adj" 2>/dev/null; echo
echo -n "listeners="; netstat -tln 2>/dev/null | grep -cE ':(7878|5335|9090|9091) '
echo -n "xray_n="; pidof xray 2>/dev/null | wc -w
echo -n "orphans="; ps w | grep '[s]ing-box run' | grep -vc '/etc/sing-box/config'
# Проба тоннеля идёт по Discord: он напрямую заблокирован (direct=000, через :9091 = 200),
# тогда как YouTube можно резать DPI на SNI — по нему проба меряла не тоннель, и панель
# краснела ложно.
echo -n "tunnel="; curl -s -m 5 -x http://127.0.0.1:9091 -o /dev/null -w '%{http_code}' https://discord.com/api/v9/gateway 2>/dev/null; echo
echo -n "direct_ya="; WANIP=$(ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -n 1); curl -s -m 5 --interface "$WANIP" -o /dev/null -w '%{http_code}' http://ya.ru/ 2>/dev/null; echo
echo -n "nft_tables="; nft list tables 2>/dev/null | grep -cE 'vpnredir|udpmark'
echo -n "dns_ru="; nslookup ya.ru 127.0.0.1 2>/dev/null | grep -c 'Address: '
echo -n "dns_foreign="; nslookup wikipedia.org 127.0.0.1 2>/dev/null | grep -c 'Address: '
echo -n "sbver="; curl -s -m 3 http://127.0.0.1:9090/version 2>/dev/null | grep -o '"version":"[^"]*"' | cut -d'"' -f4; echo
echo -n "sel="; curl -s -m 3 http://127.0.0.1:9090/proxies/proxy 2>/dev/null | grep -o '"now": *"[^"]*"' | head -n 1 | cut -d'"' -f4; echo
echo -n "auto_now="; curl -s -m 3 http://127.0.0.1:9090/proxies/auto 2>/dev/null | grep -o '"now": *"[^"]*"' | head -n 1 | cut -d'"' -f4; echo
echo -n "free_now="; curl -s -m 3 http://127.0.0.1:9090/proxies/free-auto 2>/dev/null | grep -o '"now": *"[^"]*"' | head -n 1 | cut -d'"' -f4; echo
echo "###POOL###"
awk '/^  "outbounds": \[/{ino=1;next} /^  \],/{ino=0}
ino && /"type": "urltest"/{u=1;next}
ino && u && /"tag":/{t=$0; sub(/.*"tag": "/,"",t); sub(/".*/,"",t); g=t; next}
ino && u && /"outbounds": \[/{m=1; next}
ino && u && m && /\]/{m=0; u=0; next}
ino && u && m {x=$0; gsub(/[",]/," ",x); gsub(/^[ \t]+/,""); split(x,a," "); print "umember " a[1] " " g}' /etc/sing-box/config.json | head -n 40
for f in /tmp/api-score/*; do [ -f "$f" ] && echo "score $(basename "$f") $(cat "$f")"; done 2>/dev/null
ls /tmp/subhub-cooldown 2>/dev/null | sed 's/^/cooldown /'
[ -f /tmp/api-pin ] && echo "autopin $(cat /tmp/api-pin)"
[ -f /tmp/api-pin.man ] && echo "manpin $(cat /tmp/api-pin.man)"
cat /etc/sing-box/sb-learn.mode 2>/dev/null | sed 's/^/learn_mode=/'
echo "###TAGIP###"
awk '/^  "outbounds": \[/{ino=1;next} /^  \],/{ino=0}
ino && /"tag":/{t=$0; sub(/.*"tag": "/,"",t); sub(/".*/,"",t); tag=t}
ino && /"server":/{s=$0; sub(/.*"server": "/,"",s); sub(/".*/,"",s); srv=s}
/^    \},?/ {if (tag!="" && srv!="" && srv !~ /^127\./) print tag "|" srv; tag=srv=""}' /etc/sing-box/config.json | while IFS='|' read -r tg srv; do
    ip=$(nslookup "$srv" 127.0.0.1 2>/dev/null | awk '/^Address: /{print $2}' | grep -v ':' | head -n 1)
    [ -n "$ip" ] && echo "tagip $tg $ip"
done
echo "###TIMERS###"
NOW=$(date +%s)
poll=$(cat /tmp/sb-fallback/poll.ts 2>/dev/null || echo 0); echo "fb_age=$((NOW - poll))"
lt=$(cat /tmp/sb-learn/last-tick 2>/dev/null || echo 0); echo "learn_age=$((NOW - lt))"
grep '\[POOL\] ИТОГ' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 1 | cut -c1-19 | sed 's/^/last_pool_ts=/'
grep '\[ROTATE\]' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 1 | cut -c1-19 | sed 's/^/last_rotate_ts=/'
grep '\[MATRIX\]' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 1 | cut -c1-60 | sed 's/^/matrix_last=/'
grep -c '\[WEB\]' /opt/var/log/subhub/subhub.log 2>/dev/null | sed 's/^/web_actions=/'
echo "###DIAL###"
logread 2>/dev/null | grep -E "\[$BPID\]" | grep 'i/o timeout' | grep -o 'dial tcp [0-9.]*' | sort | uniq -c | sort -rn | head -n 15
echo "###VOICE###"
conntrack -L -p udp 2>/dev/null | grep -E 'dport=193[0-9][0-9]|dport=5[0-9]{4}' | grep -v 'dport=53' | head -n 12
echo "###FEED###"
grep -E 'ИТОГ\(API\)|API-DEGRADED|API-SWITCH|API-HOLD|API-SPEED|API-RECOVER|API-RELEASE|ШТОРМ|-> тоннель|пропуск: канал|ROTATE|SUBSYNC|LEARN|MATRIX|STUCK|RESTART|OOM|XRAY|EMERG|CRIT|WEB' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 45
echo "###CNT24###"
S=$(date -d "@$(( $(date +%s) - 86400 ))" '+%Y-%m-%d %H:%M' 2>/dev/null || date '+%Y-%m-%d %H:%M')
awk -v s="$S" 'substr($0,1,16) >= s {
  if ($0 ~ /API-SWITCH/) sw++
  else if ($0 ~ /API-DEGRADED/) deg++
  else if ($0 ~ /API-HOLD/) hold++
  else if ($0 ~ /API-SPEED/) sp++
  else if ($0 ~ /ШТОРМ/) storm++
  else if ($0 ~ /RESTART/) rst++
  else if ($0 ~ /OOM/) oom++
  else if ($0 ~ /LEARN.*выучено|LEARN.*learned/) learn++
  else if ($0 ~ /\[ROTATE\]/) rot++
  else if ($0 ~ /EMERG/) em++
} END {
  print "switch=" sw+0; print "degraded=" deg+0; print "hold=" hold+0; print "speed=" sp+0
  print "storm=" storm+0; print "restart=" rst+0; print "oom=" oom+0
  print "learn=" learn+0; print "rotate=" rot+0; print "emerg=" em+0
}' /opt/var/log/subhub/subhub.log 2>/dev/null
echo "###END###"
''' + '\necho "###MEM###"\n' + MEM_SH

ACTIONS = {
    "pin":      'echo "{tag}" > /tmp/api-pin.man && echo "$(date \'+%b %e %H:%M:%S\') [WEB] pin -> {tag}" >> ' + LOG,
    "unpin":    'rm -f /tmp/api-pin.man && echo "$(date \'+%b %e %H:%M:%S\') [WEB] unpin" >> ' + LOG,
    "unauto":   'rm -f /tmp/api-pin && echo "$(date \'+%b %e %H:%M:%S\') [WEB] auto-pin cleared" >> ' + LOG,
    "matrix":   'rm -f /tmp/subhub.lastmatrix && echo "$(date \'+%b %e %H:%M:%S\') [WEB] MATRIX refresh requested" >> ' + LOG,
}

# Лёгкий живой сбор для /live.json (опрашивается JS раз в 5 с, когда вкладка открыта)
LIVE_SH = r'''
echo -n "egress="; curl -s -m 3 http://127.0.0.1:9090/proxies/proxy 2>/dev/null | grep -o '"now": *"[^"]*"' | head -n 1 | cut -d'"' -f4; echo
echo -n "ts="; date +%s
curl -s -m 5 http://127.0.0.1:9090/connections
echo
echo "###V###"
conntrack -L -p udp 2>/dev/null | grep -E 'dport=193[0-9][0-9]|dport=5[0-9]{4}' | grep -v 'dport=53 ' | head -n 8
echo "###E10###"
grep -E 'ИТОГ\(API\)|API-DEGRADED|API-SWITCH|API-HOLD|API-SPEED|ШТОРМ|ROTATE|SUBSYNC|LEARN.*выучено|LEARN.*испытание|RESTART|OOM|STUCK|CRIT' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 10
echo "###DIALW###"
BPID=$(ps w | grep '[s]ing-box run' | grep '/etc/sing-box/config' | awk '{print $1}' | head -n 1)
logread 2>/dev/null | grep -E "\[$BPID\]" | grep 'i/o timeout' | grep -o 'dial tcp [0-9.]*' | sort | uniq -c | sort -rn | head -n 8
echo "###DNST###"
tail -n 40 /opt/var/log/subhub/subhub.log 2>/dev/null | grep 'DNSPOOL' | tail -n 1
''' + '\necho "###MEM###"\n' + MEM_SH


def classify_rule(rule, mtype):
    """(строка rule из clash, metadata.type) -> (ветка конвейера, категория правила).
    type бывает 'redirect/redir-in' и 'redirect/forced-in' — сравнение подстрокой."""
    if "forced-in" in mtype:
        branch = "forced-in"
    elif "redir-in" in mtype:
        branch = "tcp-redir"
    elif "tun" in mtype or "udp" in mtype:
        branch = "tun-udp"
    else:
        branch = "other-in"
    if "blocked-subnets" in rule or "learned-tunnel-ip" in rule:
        return branch, "ip-lists"
    if "learned-direct" in rule:
        return branch, "learned-direct"
    if "user-direct" in rule:
        return branch, "user-direct"
    if ".ru .su" in rule:
        return branch, "ru-direct"
    if "tunnel-default" in rule:
        return branch, "tunnel-default"
    if "rule_set=[" in rule:
        return branch, "block-lists"
    if rule.strip() == "final":
        return branch, "final"
    return branch, "other"


class LiveDelta:
    """Дельты скорости между снапами /connections по id соединений (один снап за раз).

    update() вызывает только сборщик панели (collector_loop, раз в TRAFFIC_PERIOD);
    /live.json читает готовый результат через last() и снапы сам не считает."""

    def __init__(self):
        self._lock = threading.Lock()
        self._prev = {}      # id -> (down, up)
        self._ts = None
        self._totals = {"proxy": 0.0, "direct": 0.0}   # байт/с по веткам
        self._last = None    # последний результат update

    def reset(self):
        with self._lock:
            self._prev = {}
            self._ts = None
            self._totals = {"proxy": 0.0, "direct": 0.0}
            self._last = None

    def last(self):
        """Последний результат update; если снимков не было — заглушка с нулями."""
        with self._lock:
            if self._last:
                return self._last
        return {"per_rule": {}, "inbound": {"tcp-redir": 0, "forced-in": 0, "tun-udp": 0, "unknown": 0},
                "bps": {"proxy": 0, "direct": 0}, "rate_ready": False}

    def update(self, conns):
        with self._lock:
            now = time.time()
            dt = now - self._ts if self._ts else 0
            cur, proxy_bps, direct_bps = {}, 0.0, 0.0
            per_rule = {}
            forced = redir = tun = unknown = 0
            for c in conns:
                m = c.get("metadata", {})
                cid = c.get("id")
                down, up = int(c.get("download", 0)), int(c.get("upload", 0))
                cur[cid] = (down, up)
                branch, cat = classify_rule(c.get("rule", ""), m.get("type", ""))
                if branch == "forced-in":
                    forced += 1
                elif branch == "tcp-redir":
                    redir += 1
                elif branch == "tun-udp":
                    tun += 1
                else:
                    unknown += 1
                if dt > 0 and cid in self._prev:
                    bps = ((down - self._prev[cid][0]) + (up - self._prev[cid][1])) / dt
                    if bps > 1:
                        key = (branch, cat)
                        a = per_rule.setdefault(key, [0, 0.0])
                        a[0] += 1
                        a[1] += bps
                        egress = (c.get("chains") or ["direct"])[0]
                        if egress in ("direct",):
                            direct_bps += bps
                        else:
                            proxy_bps += bps
            self._prev, self._ts = cur, now
            self._totals = {"proxy": round(proxy_bps), "direct": round(direct_bps)}
            self._last = {
                "per_rule": {f"{b}|{c}": {"n": v[0], "bps": int(v[1])} for (b, c), v in per_rule.items()},
                "inbound": {"tcp-redir": redir, "forced-in": forced, "tun-udp": tun, "unknown": unknown},
                "bps": self._totals,
                "rate_ready": dt > 0,
            }
            return self._last


LIVE = LiveDelta()

# ── вкладка «Трафик» (16.12): сборщик каждые TRAFFIC_PERIOD с берёт один снимок /connections
# и кормит им LIVE (скорости для эфира) и BOOK (окно наблюдений по клиентам) — единый producer.
TRAFFIC_PERIOD = 5.0
TRAFFIC_SH = "curl -s -m 5 http://127.0.0.1:9090/connections"
LEASES_SH = "cat /tmp/dhcp.leases 2>/dev/null"   # имена клиентов: expiry mac ip name clientid
BOOK = wt.TrafficBook()
RULESETS = None   # wt.RuleSets, создаётся в main() (нужны SSH и путь к репозиторию)
COLLECTOR_ERRORS = [0, ""]   # счётчик и последняя ошибка сборщика — для строки состояния


class Router:
    """SSH-подключение с авто-реконнектом; run_uncached — сырой вызов, run — кэш 15 с."""

    def __init__(self, host, pw):
        self.host, self.pw = host, pw
        self._ssh = None
        self._lock = threading.Lock()
        self._cache = {}   # cmd -> (ts, out)
        self._cache_lock = threading.Lock()

    def _connect(self):
        import paramiko
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(self.host, username=USER, password=self.pw, timeout=12,
                    banner_timeout=30, auth_timeout=30)
        return ssh

    def run_uncached(self, cmd, timeout=25):
        with self._lock:
            for attempt in (1, 2):
                try:
                    if self._ssh is None:
                        self._ssh = self._connect()
                    _, out, err = self._ssh.exec_command(cmd, timeout=timeout)
                    return out.read().decode("utf-8", "replace").strip(), \
                        err.read().decode("utf-8", "replace").strip()
                except Exception:
                    try:
                        self._ssh.close()
                    except Exception:
                        pass
                    self._ssh = None
                    if attempt == 2:
                        raise
            return "", "unreachable"

    def run(self, cmd, ttl=CACHE_TTL, timeout=25):
        with self._cache_lock:
            hit = self._cache.get(cmd)
            if hit and time.time() - hit[0] < ttl:
                return hit[1]
        out, _ = self.run_uncached(cmd, timeout=timeout)
        with self._cache_lock:
            self._cache[cmd] = (time.time(), out)
        return out

    def invalidate(self):
        with self._cache_lock:
            self._cache.clear()


# ───────────────────────── сбор данных и разбор ─────────────────────────

def parse_sections(text):
    """Вывод сборного скрипта -> dict имя_секции -> список строк."""
    sections, cur = {}, None
    for line in text.splitlines():
        if line.startswith("###") and line.endswith("###"):
            cur = line[3:-3]
            sections[cur] = []
        elif cur is not None:
            sections[cur].append(line)
    return sections


def kv(lines):
    d = {}
    for ln in lines:
        if "=" in ln:
            k, v = ln.split("=", 1)
            d[k.strip()] = v.strip()
    return d


MEM_COLORS = {"anon": "#4d8fd6", "shmem": "#d69a3a", "kernel": "#8f6bd6",
              "other": "#7b8a96", "avail": "#48a877"}
# Категории процессов для наглядности: что наше (матрёшка), что системно критично для её работы.
MEM_CAT_META = {
    "matryoshka": ("Наша матрёшка", "#4d8fd6"),
    "critical": ("Системно критично", "#8f6bd6"),
    "other": ("Остальное", "#7b8a96"),
}
MEM_CRITICAL = {
    "dnsmasq", "netifd", "ubusd", "procd", "hostapd", "wpa_supplicant", "dropbear",
    "uhttpd", "rpcd", "odhcpd", "crond", "logd", "ntpd", "askfirst", "udhcpc", "firewall",
}


def _mem_cat(name):
    low = (name or "").lower()
    if low in ("sing-box", "xray", "sb-learn", "sb-fallback") or low.startswith("subhub") or low.startswith("sb-"):
        return "matryoshka"
    if low in MEM_CRITICAL:
        return "critical"
    return "other"


def tiles_html(items):
    """Ряд KPI-плиток: [(подпись, значение, пояснение)]."""
    h = html.escape
    out = ['<div class=tiles>']
    for label, value, sub in items:
        out.append(f'<div class=tile><span class=k>{h(str(label))}</span><span class=v>{h(str(value))}</span>'
                   + (f'<span class=s>{h(str(sub))}</span>' if sub else "") + '</div>')
    out.append("</div>")
    return "".join(out)


def fmt_bytes(n):
    n = float(n or 0)
    if n >= 1024 * 1024:
        return f"{n / 1048576:.1f} МБ"
    if n >= 1024:
        return f"{n / 1024:.1f} КБ"
    return f"{int(n)} Б"


def fmt_mb(kb):
    mb = max(0.0, float(kb or 0) / 1024.0)
    if mb >= 1024:
        return f"{mb / 1024:.1f} ГБ"
    if mb >= 100:
        return f"{mb:.0f} МБ"
    return f"{mb:.1f} МБ"


def mem_view(lines):
    """Секция MEM (meminfo + zram + /proc/*/statm) -> данные для визуализации памяти."""
    info, procs = {}, []
    for ln in lines or []:
        ln = ln.strip()
        if not ln:
            continue
        if ln.startswith("proc "):
            p = ln.split(None, 5)
            if len(p) < 6:
                continue
            try:
                rss, anon, shmem = int(p[2]), int(p[3]), int(p[4])
            except ValueError:
                continue
            name = p[5].strip()[:40]
            if name:
                procs.append((rss, anon, shmem, name))
        elif "=" in ln:
            k, v = ln.split("=", 1)
            m = re.match(r"^\s*(-?\d+)", v)
            if m:
                info[k.strip()] = int(m.group(1))
    total = info.get("MemTotal", 0)
    if total <= 0:
        return {}
    avail = max(0, min(info.get("MemAvailable", info.get("MemFree", 0)), total))
    used = max(0, total - avail)
    anon = sum(p[1] for p in procs)
    shmem = max(0, info.get("Shmem", 0))
    kernel = max(0, info.get("SUnreclaim", 0))
    other = max(0, used - anon - shmem - kernel)
    parts = [
        {"key": "anon", "label": "Процессы · собственная память", "kb": anon},
        {"key": "shmem", "label": "tmpfs и общая память", "kb": shmem},
        {"key": "kernel", "label": "Ядро · неосвобождаемый Slab", "kb": kernel},
        {"key": "other", "label": "Прочее занятое", "kb": other},
        {"key": "avail", "label": "Доступно", "kb": avail},
    ]
    scale = max(total, sum(x["kb"] for x in parts))
    swap_total = max(0, info.get("SwapTotal", 0))
    swap_free = max(0, min(info.get("SwapFree", swap_total), swap_total))
    zram = {}
    if info.get("zram_ram"):
        zram = {"orig_kb": info.get("zram_orig", 0) // 1024,
                "compr_kb": info.get("zram_compr", 0) // 1024,
                "ram_kb": info.get("zram_ram", 0) // 1024}
    groups = {}
    for rss, anon_p, shmem_p, name in procs:
        g = groups.setdefault(name, {"name": name, "n": 0, "rss_kb": 0, "anon_kb": 0, "shmem_kb": 0})
        g["n"] += 1
        g["rss_kb"] += rss
        g["anon_kb"] += anon_p
        g["shmem_kb"] += shmem_p
    ranked = sorted((g for g in groups.values() if g["rss_kb"] > 0), key=lambda g: (-g["rss_kb"], g["name"]))
    for g in ranked:
        g["cat"] = _mem_cat(g["name"])
    cats = {k: {"key": k, "label": MEM_CAT_META[k][0], "color": MEM_CAT_META[k][1],
                "rss_kb": 0, "count": 0, "names": []}
            for k in ("matryoshka", "critical", "other")}
    for g in ranked:
        c = cats[g["cat"]]
        c["rss_kb"] += g["rss_kb"]
        c["count"] += g["n"]
        c["names"].append(g["name"])
    top, rest = ranked[:12], ranked[12:]
    return {
        "total_kb": total, "avail_kb": avail, "used_kb": used,
        "used_pct": round(used * 100.0 / total, 1), "scale_kb": scale,
        "avail_pct": round(avail * 100.0 / total, 1),
        "swap_total_kb": swap_total, "swap_used_kb": max(0, swap_total - swap_free),
        "zram": zram, "tmpfs_used_kb": info.get("tmpfs_used_kb", 0),
        "parts": parts, "procs": top, "all_procs": ranked, "proc_count": len(procs),
        "cats": [cats[k] for k in ("matryoshka", "critical", "other")],
        "proc_rss_kb": sum(g["rss_kb"] for g in ranked),
        "more_n": sum(g["n"] for g in rest), "more_kb": sum(g["rss_kb"] for g in rest),
    }


def mem_body_html(m):
    """HTML тела блока «Память роутера»: сколько осталось + все процессы по категориям."""
    if not m or not m.get("total_kb"):
        return '<p class=muted>Данные о памяти пока недоступны.</p>'
    h = html.escape
    scale = max(1, m.get("scale_kb") or m.get("total_kb") or 1)
    proc_scale = max(1, m.get("proc_rss_kb") or 1)

    def pct(kb):
        return max(0.0, min(100.0, float(kb or 0) * 100.0 / scale))

    def proc_pct(kb):
        return max(0.0, min(100.0, float(kb or 0) * 100.0 / proc_scale))

    avail = m.get("avail_kb", 0)
    stats = [("Всего ОЗУ", fmt_mb(m["total_kb"]), "физическая память роутера"),
             ("Занято", f'{fmt_mb(m["used_kb"])} · {m.get("used_pct", 0):.0f}%', f'процессы + tmpfs + ядро'),
             ("Осталось доступно", fmt_mb(avail), f'{m.get("avail_pct", 0):.1f}% ОЗУ · запас {fmt_mb(max(0, avail - 25 * 1024))} до порога 25 МБ')]
    if m.get("swap_total_kb"):
        zr = m.get("zram") or {}
        label = "Подкачка zram" + (f' · сжато {fmt_mb(zr.get("compr_kb", 0))}, в RAM {fmt_mb(zr.get("ram_kb", 0))}' if zr else "")
        stats.append((label, fmt_mb(m.get("swap_used_kb", 0)), "своп в сжатой RAM"))
    else:
        stats.append(("Подкачка", "нет", "zram не используется"))
    out = ['<div class=mem-grid>']
    for label, val, sub in stats:
        cls = "mem-stat free" if label.startswith("Осталось") and avail >= 35000 else (
            "mem-stat low" if label.startswith("Осталось") else "mem-stat")
        out.append(f'<div class="{cls}"><span>{h(label)}</span><b>{h(val)}</b>'
                   f'<i>{h(sub)}</i></div>')
    out.append('</div><div class=mem-bar role=img aria-label="Как распределена память роутера">')
    for p in m.get("parts", []):
        if p["kb"] <= 0:
            continue
        color = MEM_COLORS.get(p["key"], "#7b8a96")
        out.append(f'<i style="width:{pct(p["kb"]):.2f}%;background:{color}" '
                   f'title="{h(p["label"])}: {fmt_mb(p["kb"])}"></i>')
    out.append('</div><div class=mem-legend>')
    for p in m.get("parts", []):
        color = MEM_COLORS.get(p["key"], "#7b8a96")
        out.append(f'<span><i class=mem-dot style="background:{color}"></i>{h(p["label"])} · '
                   f'{fmt_mb(p["kb"])} · {pct(p["kb"]):.0f}%</span>')
    out.append('</div>')

    cats = m.get("cats") or []
    out.append('<h3 class=mem-h3>Группы процессов</h3><div class=mem-cats>')
    for c in cats:
        label = c.get("label", c.get("key"))
        color = c.get("color", "#7b8a96")
        rss = c.get("rss_kb", 0)
        names = ", ".join(c.get("names", [])[:5])
        if len(c.get("names", [])) > 5:
            names += f' +{len(c["names"]) - 5}'
        out.append(
            f'<div class=mem-cat style="border-top-color:{color}">'
            f'<div class=mem-cat-head><b>{h(label)}</b><span>{fmt_mb(rss)} · {c.get("count", 0)} проц.</span></div>'
            f'<div class=mem-pbar><span class=mem-pfill style="width:{proc_pct(rss):.1f}%">'
            f'<i style="width:100%;background:{color}"></i></span></div>'
            f'<div class=mem-cat-sub>{h(names) or "—"}</div></div>')
    out.append('</div>')

    out.append('<h3 class=mem-h3>Все процессы <span class=mem-h3-sub>сгруппированы по имени, сортировка по памяти</span></h3>')
    out.append('<div class=mem-scroll>')
    all_procs = m.get("all_procs") or m.get("procs") or []
    for cat_key in ("matryoshka", "critical", "other"):
        label, color = MEM_CAT_META[cat_key]
        gp = [g for g in all_procs if g.get("cat", "other") == cat_key]
        if not gp:
            continue
        c = next((x for x in cats if x.get("key") == cat_key), {})
        out.append(f'<div class=mem-grp-title style="color:{color}">{h(label)} · {fmt_mb(c.get("rss_kb", 0))} · '
                   f'{c.get("count", 0)} проц.</div>')
        for g in gp:
            rss = g.get("rss_kb", 0)
            if rss <= 0:
                continue
            anon = max(0, min(g.get("anon_kb", 0), rss))
            shmem = max(0, min(g.get("shmem_kb", 0), rss - anon))
            file_kb = max(0, rss - anon - shmem)
            name = g["name"] + (f' ×{g["n"]}' if g.get("n", 1) > 1 else "")
            out.append(
                f'<div class=mem-proc><span class=mem-pname title="{h(name)}">'
                f'<i class=mem-cat-dot style="background:{color}"></i>{h(name)}</span>'
                f'<div class=mem-pbar><span class=mem-pfill style="width:{proc_pct(rss):.2f}%">'
                f'<i style="width:{anon * 100.0 / rss:.1f}%;background:#4d8fd6"></i>'
                f'<i style="width:{shmem * 100.0 / rss:.1f}%;background:#d69a3a"></i>'
                f'<i style="width:{file_kb * 100.0 / rss:.1f}%;background:#7b8a96"></i>'
                f'</span></div><span class=mem-pval>{fmt_mb(rss)} · {proc_pct(rss):.0f}%</span></div>')
    out.append('</div>')
    note = ("Группы: синяя — наша матрёшка (sing-box, xray, subhub*, sb-*), фиолетовая — системно критичное "
            "(dnsmasq, netifd, Wi-Fi, SSH/веб, cron), серая — остальное. Длина полосы процесса — RSS: общие страницы "
            "учитываются у каждого процесса, поэтому сумма может быть больше занятой памяти. Внутри полосы: синий — "
            "собственная память (RssAnon), оранжевый — разделяемая/tmpfs (RssShmem), серый — остальное.")
    if m.get("tmpfs_used_kb"):
        note += f' tmpfs /tmp занято {fmt_mb(m["tmpfs_used_kb"])}.'
    out.append(f'<p class=mem-note>{h(note)}</p>')
    return "".join(out)


TZ_MSK = timezone(timedelta(hours=3))   # роутер пишет время в МСК


def ts_age(iso_ts):
    """'2026-12-01 20:57:24' (МСК) -> секунд назад. Таймзону пришиваем явно:
    наивный парс на ПК (UTC+4) наврал бы возраст на час."""
    if not iso_ts:
        return None
    try:
        dt = datetime.strptime(iso_ts.strip()[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ_MSK)
        return max(0, int(time.time() - dt.timestamp()))
    except ValueError:
        return None


def collect(run):
    """Выполнить сборный скрипт и разобрать в словарь данных для рендера."""
    raw = run(COLLECT_SH, timeout=40)
    sec = parse_sections(raw)
    d = {"sections": sec, "error": None}
    d["sys"] = kv(sec.get("SYS", []))
    d["sb"] = kv(sec.get("SB", []))
    d["timers"] = kv(sec.get("TIMERS", []))
    d["cnt24"] = kv(sec.get("CNT24", []))

    pool, fpool, scores, cooldowns, pins, tag_ip = [], [], {}, [], {}, {}
    for ln in sec.get("POOL", []):
        p = ln.split()
        if len(p) == 3 and p[0] == "umember":
            (fpool if p[2] == "free-auto" else pool).append(p[1])
        elif ln.startswith("score "):
            parts = ln.split(None, 2)
            scores[parts[1]] = parts[2] if len(parts) > 2 else ""
        elif ln.startswith("cooldown "):
            cooldowns.append(ln.split(None, 1)[1])
        elif ln.startswith("autopin ") or ln.startswith("manpin "):
            k, v = ln.split(" ", 1)
            pins[k] = v
    for ln in sec.get("TAGIP", []):
        parts = ln.split()
        if len(parts) == 3 and parts[0] == "tagip":
            tag_ip[parts[1]] = parts[2]
    d["pool"], d["scores"], d["cooldowns"], d["pins"], d["tag_ip"] = pool, scores, cooldowns, pins, tag_ip
    d["learn_mode"] = d["timers"].get("learn_mode", "")
    for k in ("learn_mode", "fb_age", "learn_age", "last_pool_ts", "last_rotate_ts", "matrix_last", "web_actions"):
        d.setdefault(k, d["timers"].get(k, ""))

    dial = {}
    for ln in sec.get("DIAL", []):
        m = re.match(r"^\s*(\d+)\s+dial\s+tcp\s+(\S+)$", ln)
        if m:
            dial[m.group(2)] = int(m.group(1))
    d["dial"] = dial

    voice_rows = []
    rx = re.compile(r"src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+).*?packets=(\d+)\s+bytes=(\d+)")
    for ln in sec.get("VOICE", []):
        m = rx.search(ln)
        if m:
            voice_rows.append(dict(zip(("src", "dst", "sport", "dport", "packets", "bytes"), m.groups())))
    d["voice_rows"] = voice_rows

    d["feed"] = list(reversed(sec.get("FEED", [])))   # свежее сверху (tac в busybox нет)
    return d


def health_checks(d):
    """Вердикт-блок: (текст, ok:True/False/None-справочно). Пороги — как diag health."""
    sb, sysd, t = d["sb"], d["sys"], d["timers"]
    out = []

    def add(text, ok):
        out.append((text, ok))

    if sb.get("sbpid"):
        oom = sb.get("oom", "?")
        add(f"sing-box запущен (pid {sb['sbpid']}), oom_score_adj={oom}", oom == "-1000")
        orph = sb.get("orphans", "?")
        add(f"осиротевших тестовых sing-box: {orph}", orph == "0")
    else:
        add("sing-box НЕ НАЙДЕН", False)
    add(f"слушатели 7878/5335/9090/9091: {sb.get('listeners','?')}/4", sb.get("listeners") == "4")
    xray = sb.get("xray_n", "?")
    add(f"Xray-мост: {xray} процесс(ов)", xray == "1")
    tun = sb.get("tunnel", "?")
    add(f"тоннель пропускает трафик (Discord): {tun}", tun in ("200", "204"))
    dya = sb.get("direct_ya", "?")
    add(f"канал напрямую (ya.ru): {dya}", dya in ("200", "301", "302"))
    dns = int(sb.get("dns_ru", "0") or 0)
    dnsf = int(sb.get("dns_foreign", "0") or 0)
    add(f"DNS .ru: {dns} ответов; зарубежный: {dnsf}", dns >= 2 and dnsf >= 1)
    nft = sb.get("nft_tables", "?")
    add(f"nft vpnredir + udpmark: {nft} таблиц(ы)", nft == "2")
    avail = int(sysd.get("avail_kb", "0") or 0)
    add(f"RAM доступно: {avail} КБ", None if avail == 0 else avail >= 35000)
    tmpp = sysd.get("tmp_pct", "?")
    add(f"tmpfs: {tmpp}%", None if tmpp == "?" else int(tmpp) < 95)
    fl = int(sysd.get("flash_kb", "0") or 0)
    add(f"флеш свободно: {fl} КБ", None if fl == 0 else fl > 500)
    gov = ts_age(d.get("last_pool_ts"))
    add(f"governor: последняя запись {d.get('last_pool_ts','?')}",
        None if gov is None else gov <= 600)
    fb = t.get("fb_age", "?")
    add(f"рефлекс sb-fallback: опрос {fb} с назад", None if fb == "?" else int(fb) <= 60)
    rot = ts_age(d.get("last_rotate_ts"))
    add(f"ротатор: последняя запись {d.get('last_rotate_ts','?')}",
        None if rot is None else rot <= 23400)
    learn = t.get("learn_age", "?")
    add(f"sb-learn тик: {learn} с назад", None if learn == "?" else int(learn) <= 180)
    return out


def render_page(d, conns_html=""):
    h = html.escape
    sysd, sb = d["sys"], d["sb"]
    checks = health_checks(d)
    failed = [text for text, ok in checks if ok is False]
    simple_failures = []
    for text in failed:
        if "sing-box НЕ НАЙДЕН" in text:
            simple_failures.append("VPN-служба не запущена")
        elif text.startswith("слушатели"):
            simple_failures.append("Один из сетевых портов не отвечает")
        elif text.startswith("тоннель пропускает"):
            simple_failures.append("VPN-подключение не отвечает")
        elif text.startswith("канал напрямую"):
            simple_failures.append("Прямое подключение к интернету не отвечает")
        elif text.startswith("DNS"):
            simple_failures.append("Не отвечает DNS для части сайтов")
        elif text.startswith(("RAM доступно", "tmpfs:", "флеш свободно")):
            simple_failures.append("Мало свободной памяти на роутере")
        else:
            simple_failures.append("Нужно проверить одну из служб роутера")
    unknown = sum(ok is None for _, ok in checks)
    checked_ok = sum(ok is True for _, ok in checks)
    if failed:
        status_class, status_title = "status-bad", "Найдена проблема"
        status_copy = "Что проверить: " + "; ".join(dict.fromkeys(simple_failures[:2]))
    elif unknown:
        status_class, status_title = "status-warn", "Часть проверок недоступна"
        status_copy = f"Успешно: {checked_ok} из {len(checks)}. Не все сигналы удалось прочитать."
    else:
        status_class, status_title = "status-ok", "Интернет работает"
        status_copy = "Защищённое соединение, обычный интернет и поиск адресов сайтов работают."

    sel = sb.get("sel", "?") or "не выбрана"
    auto = sb.get("auto_now", "?") or "не выбрана"
    pin = d.get("pins", {}).get("manpin", "")
    auto_pin = d.get("pins", {}).get("autopin", "")
    node_mode = "Выбрана вручную" if pin else ("Временно удерживается" if auto_pin else "Автовыбор")
    node_mode_class = "warn" if pin or auto_pin else "ok"
    auto_copy = f'<span class=auto-candidate>Автовыбор сейчас выбрал: <b>{h(auto)}</b></span>' \
        if auto not in ("?", "не выбрана", sel) else ""
    stamp = datetime.now().strftime("%H:%M:%S")
    token = h(ACTION_TOKEN)

    parts = [
        "<!doctype html><html lang=ru><head><meta charset=utf-8>",
        '<meta name=viewport content="width=device-width,initial-scale=1">',
        '<meta name=color-scheme content="dark">',
        "<title>Jeton — состояние сети</title><style>",
        "*{box-sizing:border-box}body{margin:0;background:#f2f5f2;color:#1c2924;font:15px/1.55 system-ui,'Segoe UI',sans-serif}",
        "a{color:#17665a;text-decoration:none}a:hover{text-decoration:underline;color:#104b43}a:focus-visible,button:focus-visible,summary:focus-visible{outline:3px solid #376be8;outline-offset:3px}",
        ".wrap{max-width:1700px;margin:auto;padding:18px clamp(14px,2.5vw,34px) 40px}.top{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-bottom:14px}"
        ".main-grid{display:grid;grid-template-columns:minmax(0,.95fr) minmax(0,1.05fr);gap:11px;align-items:start}.main-col{min-width:0;display:grid;gap:11px;align-content:start}.main-grid .panel{margin:0}",
        ".brand{display:flex;align-items:center;gap:12px}.brand-mark{width:40px;height:40px;border-radius:13px;background:#203d35;display:grid;place-items:center;color:#fff;font-weight:800;font-size:18px}",
        ".brand h1{font-size:20px;line-height:1.15;margin:0;letter-spacing:-.02em}.subtitle,.muted{color:#687771}.subtitle{font-size:13px;margin-top:4px}",
        ".nav{display:flex;gap:3px;flex-wrap:wrap}.nav a{padding:8px 10px;border:1px solid transparent;border-radius:9px;color:#47574f;font-size:13px}.nav a:hover{background:#e5ebe6;border-color:#d6dfd8;text-decoration:none}",
        ".panel{background:#fff;border:1px solid #dfe6e0;border-radius:15px;padding:15px 17px;margin:10px 0;box-shadow:0 3px 12px #20352a08}",
        ".hero{display:flex;align-items:center;gap:12px;padding:14px 17px;border:0;background:#203d35;color:#fff;box-shadow:0 8px 24px #20352a18}.status-dot{width:10px;height:10px;border-radius:50%;margin-top:1px;flex:none;background:#59d39a;box-shadow:0 0 0 5px #59d39a22}.status-bad{background:#572d2c}.status-bad .status-dot{background:#ff7770;box-shadow:0 0 0 5px #ff777022}.status-warn{background:#544426}.status-warn .status-dot{background:#ffd36c;box-shadow:0 0 0 5px #ffd36c22}",
        ".hero h2{font-size:20px;line-height:1.2;margin:0 0 2px;letter-spacing:-.03em}.hero p{margin:0;color:#d4e4dc;font-size:12.5px}.hero-meta{margin-left:auto;text-align:right;font-size:11.5px;color:#c1d2c9}.hero .ok{color:#aaf0ca}.hero .warn{color:#ffe09a}.hero .bad{color:#ffaaa5}",
        ".section-title{display:flex;align-items:baseline;justify-content:space-between;gap:10px;margin:0 0 11px}.section-title h2{font-size:17px;margin:0;letter-spacing:-.025em}.section-title small{color:#687771;font-size:12px}",
        ".route-grid{display:grid;grid-template-columns:132px 22px minmax(0,1fr);align-items:stretch;gap:9px}.route-box{background:#f7f9f7;border:1px solid #e0e7e1;border-radius:12px;padding:11px;min-width:0}.route-box strong{display:block;font-size:14px}.route-box p{font-size:12px;color:#58675f;margin:4px 0 0}.route-box.source{display:flex;flex-direction:column;justify-content:center}.route-arrow{display:grid;place-items:center;color:#789087;font-size:20px}.route-arrow:after{content:'→'}",
        ".route-branches{display:grid;grid-template-columns:1fr 1fr;gap:8px}.branch{border-radius:11px;padding:10px;background:#edf1ff;border:1px solid #d8defa;color:#293d91;min-width:0}.branch.direct{background:#eff5df;border-color:#dce7bd;color:#405719}.branch .tag{font-size:9.5px;text-transform:uppercase;letter-spacing:.09em;color:inherit;opacity:.76}.branch strong{margin:3px 0 5px}.branch .metric{font-size:11.5px;color:inherit;opacity:.88}.branch p{font-size:11.5px;color:inherit;opacity:.82;margin:5px 0 0;overflow-wrap:anywhere}",
        ".side-routes{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin-top:8px}.side-route{border:1px solid #e2e8e3;border-radius:10px;padding:8px 9px;background:#f8faf8}.side-route h3{font-size:12px;margin:0 0 2px}.side-route p{font-size:11.5px;color:#58675f;margin:0}",
        ".node-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.node-main{flex:1;min-width:180px}.node-main strong{display:block;font-size:18px;word-break:break-word;letter-spacing:-.02em}.node-main span{font-size:11.5px;color:#687771}.auto-candidate{display:block;margin-top:4px;color:#58675f;font-size:11.5px}.node-controls{margin-top:10px;padding:10px;background:#f7f9f7;border:1px solid #e2e8e3;border-radius:11px}.node-choice-form{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:end;gap:8px}.node-aux-actions{display:flex;align-items:center;gap:7px;flex-wrap:wrap;margin-top:9px;padding-top:9px;border-top:1px solid #e2e8e3}.node-aux-actions form{margin:0}.node-aux-actions .node-check-form{margin-left:auto}.node-aux-actions button,.node-choice-form button{white-space:nowrap}.actions{display:flex;align-items:end;gap:7px;flex-wrap:wrap;margin-top:9px}button,select{border:1px solid #cbd6ce;background:#fff;color:#203029;border-radius:8px;padding:7px 11px;font:inherit;font-size:12.5px;min-height:36px}button{cursor:pointer}button:hover{background:#f1f5f2;border-color:#90a398}.primary{background:#245d4e;border-color:#245d4e;color:white;font-weight:650}.primary:hover{background:#194b3d;color:#fff}.secondary{background:#f6f8f6}.field{display:grid;gap:4px;color:#4f6057;font-size:11.5px}.field select{min-width:250px;width:100%}",
        ".pill{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:3px 8px;font-size:11px;background:#edf1ee;color:#4b5c53;border:1px solid #dce4dd}.pill.ok{background:#e8f4ec;border-color:#cce5d2;color:#216b42}.pill.warn{background:#fbf2df;border-color:#eedbab;color:#80570d}.pill.bad{background:#fbeaea;border-color:#f0caca;color:#a62e2e}",
        ".rule-list{display:flex;gap:6px;flex-wrap:wrap}.live-note{font-size:12px;color:#687771;margin:9px 0 0}.table-wrap{overflow-x:auto}.feed{font:12px/1.55 ui-monospace,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto}.feed div{padding:3px 0;border-bottom:1px solid #e7ece8}.bad{color:#a62e2e}.ok{color:#216b42}.warn{color:#80570d}",
        ".details{margin-top:10px}.details summary,.control-details summary,.route-more summary{cursor:pointer;color:#43554b;font-weight:600;font-size:13px;list-style:none}.details summary::-webkit-details-marker,.control-details summary::-webkit-details-marker,.route-more summary::-webkit-details-marker{display:none}.details summary:before,.control-details summary:before,.route-more summary:before{content:'+';display:inline-grid;place-items:center;width:19px;height:19px;margin-right:8px;border:1px solid #d8e0d9;border-radius:6px;color:#426054}.details[open] summary:before,.control-details[open] summary:before,.route-more[open] summary:before{content:'−'}.details-body{padding-top:12px}.details-section{padding:10px 0;border-top:1px solid #e8ede8}.details-section:first-child{border-top:0}.details-section>summary{font-size:14px}",
        "table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e5eae5;vertical-align:top}th{color:#53645a;font-weight:600}.current-row{background:#edf5ee}.foot{color:#79877f;font-size:11px;margin-top:14px}.control-details,.route-more{border-top:1px solid #e8ede8;margin-top:10px;padding-top:9px}.activity-details{margin-top:10px}.activity-details p{margin:0 0 6px}.action-note{font-size:11.5px;color:#687771;margin:6px 0 0}",
        "@media(max-width:1100px){.main-grid{grid-template-columns:1fr}}",
        "@media(max-width:900px){.top{align-items:flex-start;flex-direction:column;gap:10px}.pg-nav{width:100%;justify-content:space-between}}",
        "@media(max-width:760px){.wrap{padding:18px 16px 36px}.top{align-items:flex-start;flex-direction:column;gap:10px}.nav{width:100%;overflow:visible;flex-wrap:nowrap;justify-content:space-between;gap:0}.nav a{white-space:nowrap;padding:7px 8px;font-size:12px}.hero{align-items:flex-start;flex-wrap:wrap}.hero-meta{margin-left:25px;text-align:left;width:100%}.route-grid{grid-template-columns:1fr;gap:7px}.route-arrow{transform:none;height:20px;line-height:20px;font-size:0}.route-arrow:after{content:'↓';font-size:20px}.route-branches{grid-template-columns:1fr 1fr}.side-routes{grid-template-columns:1fr}.node-choice-form{grid-template-columns:1fr;align-items:stretch}.node-choice-form button{width:100%}.node-aux-actions{justify-content:space-between}.node-aux-actions form{flex:1 1 130px;min-width:0}.node-aux-actions .node-check-form{margin-left:0}.node-aux-actions button{width:100%}.panel{padding:17px}.hero h2{font-size:20px}.section-title{align-items:flex-start;flex-direction:column;gap:3px}.section-title small{max-width:none;text-align:left}}",
        "@media(max-width:420px){.wrap{padding:14px 12px 30px}.nav a{font-size:11px;padding:7px 5px}.route-branches{grid-template-columns:1fr}.metric-row{gap:6px}.metric-card{padding:8px}.hero-meta{margin-left:23px}}",
        ":root{color-scheme:dark}body{background:#0d131a;color:#e5ebf1}a{color:#8ac8ba}a:hover{color:#b4e6d9}"
        ".brand-mark{background:#245d4e}.subtitle,.muted,.section-title small{color:#9baab7}.nav a{color:#c0ccd6}.nav a:hover{background:#1b2731;border-color:#344351}"
        ".panel{background:#141c25;border-color:#283541;box-shadow:0 6px 22px #00000024}.hero{background:#17372f;color:#f1faf6}.hero p{color:#d0e4dc}.hero-meta{color:#c5d9d0}.status-bad{background:#3a2428}.status-warn{background:#3a311f}"
        ".route-box,.side-route{background:#19232d;border-color:#2c3945}.route-box p,.side-route p{color:#b3c0ca}.route-arrow{color:#91a5b1}"
        ".branch{background:#202d50;border-color:#354774;color:#dce5ff}.branch.direct{background:#26321f;border-color:#415331;color:#d9e8bc}.branch p{color:inherit}"
        ".node-controls{background:#19232d;border-color:#2c3945}.node-main span,.auto-candidate{color:#aab8c4}.node-aux-actions{border-color:#2c3945}"
        "button,select{background:#17212b;border-color:#3a4a58;color:#e4ebf1}button:hover{background:#23313d;border-color:#5b7182}.primary{background:#276b56;border-color:#347e67;color:#fff}.primary:hover{background:#31836a}.secondary{background:#202c37}select option{background:#17212b;color:#e4ebf1}.field{color:#c2ced8}"
        ".pill{background:#202b35;border-color:#374653;color:#c5d0d9}.pill.ok{background:#193329;border-color:#2d5a43;color:#9be0b6}.pill.warn{background:#362c19;border-color:#635128;color:#f2d080}.pill.bad{background:#3b2426;border-color:#6a383b;color:#ffaaa5}"
        ".live-note,.action-note{color:#a5b3be}.feed div{border-color:#26333e}.bad{color:#ffaaa5}.ok{color:#9be0b6}.warn{color:#f2d080}"
        ".details summary,.route-more summary{color:#d0dbe3}.details summary:before,.route-more summary:before{border-color:#3a4a57;color:#a8c9bd}.details-section{border-color:#2a3742}"
        "table{color:#dce4eb}th{color:#b7c8d3}td,th{border-color:#2b3843}.current-row{background:#1b302b}.foot{color:#8393a0}",
        ".nbar{height:7px;border-radius:4px;background:#22303c;overflow:hidden;min-width:80px;max-width:220px;margin:5px 0 3px}.nbar i{display:block;height:100%;border-radius:4px}"
        ".nbar i.ok{background:#48a877}.nbar i.warn{background:#d69a3a}.nbar i.bad{background:#e06666}.pill.info{background:#202b35;border-color:#374653;color:#9ec5f5}",
        ".pg-nav{display:flex;gap:4px;flex-wrap:wrap;align-items:center}.pg-nav a{padding:7px 11px;border:1px solid transparent;border-radius:9px;color:#c0ccd6;font-size:13px;text-decoration:none}"
        ".pg-nav a:hover{background:#1b2731;border-color:#344351;text-decoration:none}.pg-nav a.on{background:#276b56;color:#fff;border-color:#347e67}"
        ".field-label{display:block;font-size:12px;color:#c2ced8;margin-bottom:5px}"
        ".picker{position:relative;width:100%;min-width:250px}.picker>summary{list-style:none;cursor:pointer;display:flex;align-items:center;justify-content:space-between;gap:12px;"
        "padding:7px 11px;border:1px solid #3a4a58;border-radius:9px;background:#17212b;color:#e4ebf1;font-size:12.5px;min-height:36px}"
        ".picker>summary::-webkit-details-marker{display:none}.picker>summary:hover{border-color:#5b7182;background:#23313d}"
        ".picker-picked{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.picker-arrow{color:#9baab7;font-size:12px}"
        ".picker-menu{position:absolute;z-index:30;top:calc(100% + 6px);left:0;right:0;max-height:330px;overflow:auto;"
        "background:#17212b;border:1px solid #3a4a58;border-radius:12px;padding:6px;box-shadow:0 14px 34px #00000066}"
        ".picker-opt{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 10px;border:1px solid transparent;"
        "border-radius:9px;cursor:pointer;font-size:13px;color:#dce4eb}.picker-opt:hover{background:#1f2b36;border-color:#344351}"
        ".picker-opt input{accent-color:#48a877;margin:0 8px 0 0}.picker-opt:has(input:checked){background:#1b302b;border-color:#2d5a43;color:#f1faf6}"
        ".picker-opt .po-meta{font-size:11.5px;color:#9baab7;white-space:nowrap}.node-choice-form .field{min-width:0}",
        "@media(max-width:760px){.top .pg-nav{width:100%;justify-content:space-between;gap:0;flex-wrap:nowrap}.top .pg-nav a{padding:7px 7px;font-size:12px}}"
        "@media(max-width:420px){.top .pg-nav a{padding:7px 4px;font-size:11px}}",
        ".mem-panel{margin-top:0}.mem-sub{font-size:12px;color:#687771;margin:2px 0 9px}"
        ".mem-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(105px,1fr));gap:7px;margin:4px 0 10px}"
        ".mem-stat{border:1px solid #e2e8e3;border-radius:10px;padding:8px 10px;background:#f8faf8}"
        ".mem-stat span{display:block;font-size:10.5px;color:#687771;line-height:1.25}.mem-stat b{display:block;font-size:16px;margin-top:2px;letter-spacing:-.02em}"
        ".mem-bar{display:flex;height:20px;border-radius:7px;overflow:hidden;background:#e6ece7;border:1px solid #d8e0d9}"
        ".mem-bar i{display:block;height:100%;min-width:2px}.mem-legend{display:flex;flex-wrap:wrap;gap:4px 11px;margin:7px 0 3px;font-size:11.5px}"
        ".mem-legend span{display:inline-flex;align-items:center;gap:5px;color:#4d5f56}.mem-dot{width:8px;height:8px;border-radius:2px;display:inline-block;flex:none}"
        ".mem-procs{display:grid;gap:5px;margin-top:5px}.mem-proc{display:grid;grid-template-columns:minmax(80px,130px) minmax(0,1fr) auto;gap:7px;align-items:center;font-size:11.5px}"
        ".mem-pname{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.mem-pbar{height:11px;border-radius:4px;background:#e8eeea;overflow:hidden}"
        ".mem-pfill{display:flex;height:100%}.mem-pfill i{display:block;height:100%}.mem-pval{font-variant-numeric:tabular-nums;color:#4d5f56;white-space:nowrap}"
        ".mem-note{font-size:11.5px;color:#687771;margin:7px 0 0}"
        ".mem-panel .mem-sub,.mem-panel .mem-note,.mem-panel .mem-pname,.mem-panel .mem-stat span{color:#9baab7}"
        ".mem-panel .mem-bar{background:#22303c;border-color:#33424f}.mem-panel .mem-legend span,.mem-panel .mem-pval{color:#c0ccd6}"
        ".mem-panel .mem-stat{background:#19232d;border-color:#2c3945}.mem-panel .mem-pbar{background:#22303c}"
        ".mem-stat i{display:block;font-style:normal;font-size:10.5px;color:#9baab7;margin-top:2px;line-height:1.3}"
        ".mem-stat.free{border-color:#2d5a43;background:#193329}.mem-stat.low{border-color:#6a383b;background:#3b2426}"
        ".mem-h3{font-size:12.5px;margin:12px 0 6px;color:#d0dbe3;font-weight:600}"
        ".mem-h3-sub{font-weight:400;font-size:11.5px;color:#9baab7;margin-left:6px}"
        ".mem-cats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:7px}"
        ".mem-cat{border:1px solid #2c3945;border-top:3px solid #7b8a96;border-radius:9px;padding:7px 9px;background:#19232d;min-width:0}"
        ".mem-cat-head{display:flex;justify-content:space-between;gap:8px;align-items:baseline;font-size:11.5px}"
        ".mem-cat-head span{color:#9baab7;white-space:nowrap;font-variant-numeric:tabular-nums}"
        ".mem-cat-sub{font-size:11px;color:#9baab7;margin-top:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}"
        ".mem-scroll{max-height:260px;overflow:auto;margin-top:4px;padding-right:3px}"
        ".mem-grp-title{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.03em;margin:8px 0 3px}"
        ".mem-cat-dot{display:inline-block;width:7px;height:7px;border-radius:2px;margin-right:5px;flex:none}"
        ".mem-proc{align-items:center}.mem-pname{display:inline-flex;align-items:center;min-width:0}"
        "@media(max-width:520px){.mem-proc{grid-template-columns:minmax(80px,1fr) minmax(0,1.4fr) auto;gap:5px;font-size:11.5px}}",
        "</style></head><body><main class=wrap>",
        '<header class=top><div class=brand><div class=brand-mark aria-hidden=true>J</div>'
        '<div><h1>Jeton · домашняя сеть</h1><div class=subtitle>Понятный обзор маршрутов и состояния роутера</div></div></div>'
        + pg_nav("/") + '</header>',
        f'<section class="panel hero {status_class}" aria-live=polite><div class=status-dot aria-hidden=true></div>'
        f'<div><h2 id=health-title>{h(status_title)}</h2><p id=health-copy>{h(status_copy)}</p></div>'
        f'<div class=hero-meta><span id=live-status>Подключаем данные о трафике…</span><br>'
        f'<span id=live-age>Открыто в {stamp}; данные обновляются примерно каждые {int(CACHE_TTL)} с</span></div></section>',
        '<div class=main-grid><div class=main-col>',
        '<section class="panel mem-panel"><div class=section-title><h2>Память роутера</h2>'
        f'<small>что занимает ОЗУ прямо сейчас</small></div>'
        f'<div id=mem-body>{mem_body_html(mem_view(d["sections"].get("MEM", [])))}</div></section>',
        '</div><div class=main-col>',
        '<section class=panel><div class=section-title><h2>Куда идут сайты</h2>'
        '<small>Jeton смотрит адрес и выбирает маршрут автоматически</small></div>',
        '<div class=route-grid><div class="route-box source"><strong>Телефон, ПК, ТВ</strong>'
        '<p>Подключены к домашней сети</p><span class="pill" id=lv-tcp>Ждём данные</span></div>'
        '<div class=route-arrow aria-hidden=true></div><div class=route-box><div class=route-branches>'
        '<div class="branch"><span class=tag>Защищённый маршрут</span><strong>Через VPN</strong>'
        '<div class=metric><span id=lv-proxy>Ждём данные</span></div><p>Для сайтов из списка VPN-маршрута.</p></div>'
        '<div class="branch direct"><span class=tag>Обычный маршрут</span><strong>Напрямую</strong>'
        '<div class=metric><span id=lv-direct>Ждём данные</span></div><p>Остальные сайты идут в интернет без VPN.</p></div></div></div></div>',
        '<details class=route-more><summary>Запасной путь, Discord и поиск адресов</summary><div class=side-routes>'
        '<div class=side-route><h3>Временный обход</h3>'
        '<p>Если сайт не отвечает напрямую, Jeton временно пробует открыть его через VPN. '
        '<span class=pill id=lv-forced>проверяем</span></p></div>'
        '<div class=side-route><h3>Голос в Discord</h3><p>Голос идёт через VPN. Остальной UDP роутер не проксирует; QUIC (UDP 443) блокируется. '
        '<span class=pill id=lv-tun>проверяем</span> <span id=lv-in-unknown class=muted></span> '
        '<span id=lv-voice class=muted>проверяем голосовые потоки</span></p></div>'
        '<div class=side-route><h3>Поиск адреса сайта</h3><p>Перед подключением Jeton находит IP сайта. Для заблокированных сайтов запрос идёт через защищённый DNS. '
        '<span id=lv-dns class=muted>ждём статус</span></p></div>'
        '</div><p class=live-note id=lv-dial>Dial-ошибки: загружаем данные…</p></details>'
        '<details class=route-more activity-details><summary>Скорость и правила маршрута</summary>'
        '<p>Через VPN: <b id=lv-bps-proxy>собираем данные</b> · напрямую: <b id=lv-bps-direct>собираем данные</b></p>'
        '<p class=live-note id=lv-rules>Пока нет снимка.</p><p class=action-note>Это общий путь по правилам; конкретный путь сайта смотрите в разделе «Соединения».</p></details></section>',
        '<section class=panel><div class=section-title><h2>VPN-сервер</h2>'
        '<small>Удалённая точка, через которую идут сайты с защищённого маршрута</small></div>',
        f'<div class=node-row><div class=node-main><span>Сейчас VPN идёт через</span><strong id=lv-node-egress>{h(sel)}</strong>'
        f'<span id=node-mode-copy>{"Вы выбрали сервер вручную" if pin else ("Сервер временно закреплён" if auto_pin else "Jeton сам выбирает самый подходящий сервер")}</span>'
        f'{auto_copy}</div>'
        f'<span class="pill {node_mode_class}" id=node-mode>{node_mode}</span></div>',
        '<div class=node-controls><div class=node-choice-group>',
    ]
    if d.get("pool"):
        picked = sel if sel in d["pool"] else d["pool"][0]
        parts.append(f'<form class=node-choice-form method=post action=/action onsubmit="return confirm(\'Выбрать этот сервер вручную? Jeton перестанет менять его автоматически.\')">'
                     f'<input type=hidden name=csrf value="{token}">'
                     '<div class=field><span class=field-label>Выбрать сервер для VPN</span>'
                     f'<details class=picker id=pin-picker><summary><span class=picker-picked id=pin-picked>{h(picked)}</span>'
                     '<span class=picker-arrow aria-hidden=true>▾</span></summary>'
                     '<div class=picker-menu role=listbox aria-label="Серверы пула">')
        for tag in d["pool"]:
            checked = " checked" if tag == picked else ""
            score_raw = d["scores"].get(tag, "")
            sp = score_raw.split()
            if len(sp) >= 2:
                meta = f"{sp[0]}/4 · {sp[1]} мс" if sp[1] != "0" else f"{sp[0]}/4 · нет замера"
            else:
                meta = "нет оценки"
            if tag in d.get("cooldowns", []):
                meta += " · кулдаун"
            if tag == sel:
                meta += " · сейчас"
            parts.append(f'<label class=picker-opt><span><input type=radio name=tag value="{h(tag, quote=True)}"{checked}>{h(tag)}</span>'
                         f'<span class=po-meta>{h(meta)}</span></label>')
        parts.append('</div></details></div><button class=primary name=do value=pin>Выбрать сервер вручную</button></form>')
    parts.append('</div><div class=node-aux-actions>')
    if pin:
        parts.append(f'<form method=post action=/action onsubmit="return confirm(\'Снова включить автовыбор? Jeton будет сам менять VPN-сервер.\')">'
                     f'<input type=hidden name=csrf value="{token}"><button name=do value=unpin>Вернуть автовыбор</button></form>')
    elif auto_pin:
        parts.append(f'<form method=post action=/action onsubmit="return confirm(\'Вернуть автовыбор VPN-сервера?\')">'
                     f'<input type=hidden name=csrf value="{token}"><button name=do value=unauto>Вернуть автовыбор</button></form>')
    parts.append(f'<form class="node-check-form" method=post action=/action onsubmit="return confirm(\'Проверить связь с VPN-серверами сейчас?\')">'
                 f'<input type=hidden name=csrf value="{token}"><button class=secondary name=do value=matrix aria-label="Обновить MATRIX — проверить VPN-серверы">Проверить серверы</button></form>')
    parts.append('</div></div></section>')
    parts.append('</div></div>')

    parts.append('<details class="panel details"><summary>Диагностика, ноды и история</summary><div class=details-body>')
    parts.append('<details class=details-section><summary>Подробные проверки здоровья · Вердикт (' +
                 f'{checked_ok} успешно, {len(failed)} проблем, {unknown} нет данных)</summary><div class=details-body><table>')
    for text, ok in checks:
        cls = "ok" if ok is True else ("bad" if ok is False else "muted")
        mark = "OK" if ok is True else ("ПРОБЛЕМА" if ok is False else "НЕТ ДАННЫХ")
        parts.append(f'<tr><td class={cls}><b>{mark}</b></td><td>{h(text)}</td></tr>')
    parts.append('</table></div></details>')

    parts.append('<details class=details-section><summary>Ноды пула</summary><div class=details-body>'
                 '<p class=muted>svc — сколько сервисов ответили из четырёх; задержка указана в миллисекундах. '
                 'Нулевой замер может быть старым, это не означает, что нода мертва.</p>'
                 '<div class=table-wrap><table><thead><tr><th>Нода</th><th>Проверка сервисов / задержка</th>'
                 '<th>Ошибки подключения</th><th>Состояние</th></tr></thead><tbody>')
    dial = d.get("dial", {})
    for tag in d["pool"]:
        score_raw = d["scores"].get(tag, "")
        score_parts = score_raw.split()
        bar_html = ""
        if len(score_parts) >= 2:
            svc, delay = score_parts[0], score_parts[1]
            try:
                delay_n = int(delay)
            except ValueError:
                delay_n = 0
            score = (f"{svc}/4 сервисов · {delay} мс" if delay != "0"
                     else (f"{svc}/4 сервисов · сервисы не ответили" if svc == "0"
                           else f"{svc}/4 сервисов · нет замера задержки"))
            pct = max(0.0, min(100.0, delay_n * 100.0 / 1500.0)) if delay_n else 0.0
            bcls = "ok" if delay_n and delay_n < 500 else ("warn" if delay_n < 900 else ("bad" if delay_n else ""))
            try:
                svc_n = int(svc)
            except ValueError:
                svc_n = 0
            dots = "".join(f'<span style="display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:2px;'
                           f'background:{"#48a877" if i < svc_n else "#33424f"}"></span>' for i in range(4))
            bar_html = (f'<div class=nbar><i class="{bcls}" style="width:{pct:.0f}%"></i></div>'
                        f'<span class=muted>{dots} задержка {h(delay)} мс</span>')
        else:
            score = "нет оценки"
        own_ip = d.get("tag_ip", {}).get(tag)
        dt = dial.get(own_ip, 0) if own_ip else 0
        dt_class = "bad" if dt >= 5 else ("warn" if dt > 0 else "ok")
        mark = ' <span class="pill ok">сейчас выбрана</span>' if tag == sel else ""
        state = "кулдаун" if tag in d["cooldowns"] else ("ручной выбор" if tag == pin else "доступна для автовыбора")
        state_cls = "warn" if state in ("кулдаун", "ручной выбор") else "ok"
        row_cls = "current-row" if tag == sel else ""
        dial_text = str(dt) if own_ip else "мост / IP не сопоставлен"
        parts.append(f'<tr class="{row_cls}"><td><b>{h(tag)}</b>{mark}</td><td>{h(score)}{bar_html}</td>'
                     f'<td class={dt_class}>{h(dial_text)}</td><td><span class="pill {state_cls}">{h(state)}</span></td></tr>')
    parts.append('</tbody></table></div>')
    if dial:
        rows = " ".join(f'<span class="pill {"bad" if n >= 5 else "warn"}">{h(ip)} × {n}</span>'
                        for ip, n in sorted(dial.items(), key=lambda x: -x[1]))
        parts.append(f'<p class=live-note>Ошибки dial в буфере syslog, не за последние 360 секунд: {rows}</p>')
    parts.append('</div></details>')

    cnt = d.get("cnt24", {})
    parts.append('<details class=details-section><summary>Счётчики за 24 ч · события и журнал</summary><div class=details-body>')
    parts.append('<div class=metric-row>')
    for key, label in (("switch", "Переключения"), ("degraded", "Нода деградировала"),
                       ("hold", "Паузы"), ("speed", "Замеры скорости"), ("storm", "Шторм fallback"),
                       ("restart", "Перезапуски"), ("oom", "Ошибки памяти"), ("learn", "Обучение"),
                       ("rotate", "Ротации"), ("emerg", "Аварийный резерв")):
        value = str(cnt.get(key, "?"))
        cls = "bad" if key in ("restart", "oom", "emerg") and value not in ("0", "?") else ""
        parts.append(f'<div class=metric-card><span>{label}</span><b class="{cls}">{h(value)}</b></div>')
    parts.append('</div><h3>Лента событий</h3><div id=lv-events class=feed>Ждём новые события…</div>')
    parts.append('<details class=details><summary>События при сборе страницы</summary><div class=feed>')
    for ln in d.get("feed", []):
        cls = "bad" if any(x in ln for x in ("DEGRADED", "SWITCH", "ШТОРМ", "STUCK", "RESTART", "OOM", "CRIT", "EMERG")) \
              else ("ok" if any(x in ln for x in ("RECOVER", "RELEASE")) else "")
        parts.append(f'<div class="{cls}">{h(ln)}</div>')
    parts.append('</div></details><p><a href="/log?n=200">Открыть полный журнал</a></p></div></details>')

    voice = d.get("voice_rows", [])
    parts.append('<details class=details-section><summary>Голос Discord · снимок conntrack</summary><div class=details-body>')
    if voice:
        parts.append('<p class=warn>Поток виден в conntrack. Один снимок не подтверждает, что пакеты продолжают идти.</p>'
                     '<div class=table-wrap><table><thead><tr><th>Устройство</th><th>Сервер</th><th>Порт</th>'
                     '<th>Пакеты в снимке</th><th>Байты в снимке</th></tr></thead><tbody>')
        for item in voice:
            parts.append(f'<tr><td>{h(item["src"])}</td><td>{h(item["dst"])}</td>'
                         f'<td>{h(item["dport"])}</td><td>{h(item["packets"])}</td><td>{h(item["bytes"])}</td></tr>')
        parts.append('</tbody></table></div>')
    else:
        parts.append('<p class=muted>В этом снимке голосовых потоков не видно. Это может означать, что звонок не активен.</p>')
    parts.append('</div></details>')

    parts.append('</div></details>')

    parts.append('<footer class=foot>Роутер: ' + h(d.get("host", "?")) +
                 f' · сбор по SSH · срок кэша до {int(CACHE_TTL)} с</footer>')
    parts.append('''<script>
const previousVoice=new Map();let lastLiveAt=null;let liveHasRate=false,liveError=false;
const healthPanel=document.querySelector('.hero');
const healthClass=healthPanel.classList.contains('status-bad')?'status-bad':(healthPanel.classList.contains('status-warn')?'status-warn':'status-ok');
const healthTitle=document.getElementById('health-title'),healthCopy=document.getElementById('health-copy');
const initialHealthTitle=healthTitle.textContent,initialHealthCopy=healthCopy.textContent;
function setLiveFresh(fresh){healthPanel.classList.remove('status-ok','status-warn');healthPanel.classList.add(fresh?healthClass:(healthClass==='status-bad'?'status-bad':'status-warn'));if(healthClass==='status-ok'){healthTitle.textContent=fresh?initialHealthTitle:'Проверки прошли; данные трафика устарели';healthCopy.textContent=fresh?initialHealthCopy:'Состояние роутера проверено отдельно. Свежих данных о трафике пока нет.'}}
function fb(n){n=+n;for(const u of['B','KB','MB','GB']){if(n<1024)return(u==='B'?n.toFixed(0):n.toFixed(1))+' '+u;n/=1024}return n.toFixed(1)+' GB'}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function setText(id,t){const e=document.getElementById(id);if(e)e.textContent=String(t)}
function setHtml(id,t){const e=document.getElementById(id);if(e)e.innerHTML=t}
function ageText(){if(lastLiveAt===null)return;const age=Math.max(0,Math.floor((Date.now()-lastLiveAt)/1000));const stale=liveError||age>35;const e=document.getElementById('live-age');if(e)e.textContent=stale?(liveError?'Последние данные о трафике '+age+' с назад':'Данные о трафике устарели: '+age+' с назад'):'Трафик обновлён '+age+' с назад';if(stale){const s=document.getElementById('live-status');if(s){s.textContent=liveError?'Не удалось обновить данные о трафике':'Данные устарели';s.className=liveError?'bad':'warn'}setLiveFresh(false)}else setLiveFresh(true)}
async function poll(){if(document.hidden)return;try{
 const response=await fetch('/live.json',{cache:'no-store'});if(!response.ok)throw new Error('HTTP '+response.status);
  const j=await response.json();if(!j.snapshot_valid)throw new Error('connections snapshot unavailable');liveError=false;lastLiveAt=Date.now();liveHasRate=!!j.rate_ready;setLiveFresh(true);
  if(j.mem_html){const m=document.getElementById('mem-body');const ms=m&&m.querySelector('.mem-scroll');const mt=ms?ms.scrollTop:0;setHtml('mem-body',j.mem_html);const ns=document.querySelector('#mem-body .mem-scroll');if(ns)ns.scrollTop=mt;}
  if(j.token)document.querySelectorAll('input[name=csrf]').forEach(e=>{e.value=j.token});
  setText('live-status','Данные обновляются');document.getElementById('live-status').className='ok';ageText();
  const inbound=j.inbound||{};setText('lv-tcp','Сейчас соединений: '+(inbound['tcp-redir']||0));
  setText('lv-forced','Временный маршрут через VPN: '+(inbound['forced-in']||0));
   setText('lv-tun','Голосовых потоков через VPN: '+(inbound['tun-udp']||0));
   setText('lv-in-unknown',(inbound.unknown||0)?'Соединений с неизвестным типом: '+inbound.unknown:'');
 setText('lv-bps-proxy',liveHasRate?fb((j.bps||{}).proxy||0)+'/с':'собираем второй снимок');
 setText('lv-bps-direct',liveHasRate?fb((j.bps||{}).direct||0)+'/с':'собираем второй снимок');
  const groups={'user-direct':'Правило владельца → напрямую','learned-direct':'Автообучение → напрямую','ru-direct':'.ru / .su / VK → напрямую','final':'Остальное → напрямую','ip-lists':'IP-списки → VPN','block-lists':'Списки блокировок → VPN','tunnel-default':'Остальные зарубежные сайты → VPN','other':'Другое'};
 const rules=Object.entries(j.per_rule||{}).sort((a,b)=>b[1].bps-a[1].bps);let directN=0,tunnelN=0;
  for(const [key,value] of rules){const cat=key.split('|')[1];if(['user-direct','learned-direct','ru-direct','final'].includes(cat))directN+=value.n;else if(['ip-lists','block-lists','tunnel-default'].includes(cat))tunnelN+=value.n;}
  setText('lv-direct',liveHasRate?'Передают данные: '+directN+' · '+fb((j.bps||{}).direct||0)+'/с':'Ждём второй замер скорости');
  setText('lv-proxy',liveHasRate?'Передают данные: '+tunnelN+' · '+fb((j.bps||{}).proxy||0)+'/с':'Ждём второй замер скорости');
 let ruleHtml='';for(const [key,value] of rules){const cat=key.split('|')[1];ruleHtml+='<span class="pill">'+esc(groups[cat]||cat)+': '+value.n+' · '+fb(value.bps)+'/с</span> ';}
 setHtml('lv-rules',ruleHtml||'<span class="muted">Сейчас нет передач данных</span>');
 const voices=j.voice||[];let voiceHtml='';for(const item of voices){const key=[item.src,item.dst,item.dport].join('|');const old=previousVoice.get(key);const active=old!==undefined&&Number(item.pk)>old;previousVoice.set(key,Number(item.pk)||0);voiceHtml+='<span class="pill '+(active?'ok':'warn')+'">'+esc(item.src)+' → '+esc(item.dst)+':'+esc(item.dport)+' · '+(active?'пакеты росли между снимками':'поток найден, ждём изменения пакетов')+'</span> ';}
 setHtml('lv-voice',voiceHtml||'В текущем снимке голосового потока нет');
 let dialHtml='';for(const [ip,count] of Object.entries(j.dial||{})){dialHtml+='<span class="pill '+(count>=5?'bad':'warn')+'">'+esc(ip)+' × '+count+'</span> ';}
 setHtml('lv-dial',dialHtml?'Dial-ошибки в буфере syslog (не за последние 360 с): '+dialHtml:'В буфере syslog dial-ошибок нет');
  const egress=j.egress||'неизвестен';setText('lv-node-egress',egress);
 setText('lv-dns',j.dns_last||'статус DNS-пула пока не записан');
 let eventHtml='';for(const event of(j.events||[])){const cls=/DEGRADED|SWITCH|ШТОРМ|STUCK|RESTART|OOM|CRIT|EMERG/.test(event)?'bad':(/RECOVER|RELEASE/.test(event)?'ok':'');eventHtml+='<div class="'+cls+'">'+esc(event)+'</div>';}
 setHtml('lv-events',eventHtml||'Новых важных событий пока нет.');
  }catch(error){liveError=true;setLiveFresh(false);const status=document.getElementById('live-status');if(status){status.textContent='Не удалось обновить данные о трафике';status.className='bad'}const age=document.getElementById('live-age');if(age)age.textContent=lastLiveAt===null?'Нет свежих данных о трафике': 'Последний снимок остался на экране';setText('lv-rules','Сбор данных недоступен. Проверьте соединение с роутером и обновите страницу.');}}
setInterval(ageText,1000);setInterval(poll,15000);poll();
document.addEventListener('change',e=>{if(e.target.matches&&e.target.matches('#pin-picker input[name=tag]')){const p=document.getElementById('pin-picked');if(p)p.textContent=e.target.value;const picker=document.getElementById('pin-picker');if(picker)picker.open=false;}});
document.addEventListener('click',e=>{const picker=document.getElementById('pin-picker');if(picker&&picker.open&&!picker.contains(e.target))picker.open=false;});
</script></main></body></html>''')
    return "\n".join(parts)


def conns_page(run, flt=""):
    """Страница /conns: один снап clash /connections, агрегат host+egress по трафику."""
    raw = _run_text(run("curl -s -m 5 http://127.0.0.1:9090/connections", timeout=15))
    start = raw.find('{"connections"')
    rows, total, total_down, total_up = [], 0, 0, 0
    if start >= 0:
        try:
            data = json.loads(raw[start:raw.rindex("}") + 1])
            conns = data.get("connections") or []
            total = len(conns)
            agg = {}
            for c in conns:
                m = c.get("metadata", {})
                host = m.get("host") or m.get("destinationIP", "?")
                chains = "/".join(c.get("chains") or []) or "?"
                down, up = int(c.get("download", 0)), int(c.get("upload", 0))
                total_down += down
                total_up += up
                a = agg.setdefault((host, chains), [0, 0, 0])
                a[0] += 1
                a[1] += down
                a[2] += up
            rows = sorted(agg.items(), key=lambda kv: (-kv[1][1], -kv[1][0]))
        except (ValueError, IndexError):
            rows = []
    all_rows = len(rows)
    if flt:
        rows = [r for r in rows if flt.lower() in r[0][0].lower()]

    h = html.escape

    def fb(n):
        n = float(n)
        for u in ("B", "KB", "MB", "GB"):
            if n < 1024 or u == "GB":
                return f"{n:.0f}{u}" if u == "B" else f"{n:.1f}{u}"
            n /= 1024
        return f"{n:.1f}GB"

    body = ["<!doctype html><meta charset=utf-8><title>Соединения</title>", "<style></style>"]
    body = style_secondary_page(body)
    body.extend([
        pg_nav("/conns"),
        '<div class=pg-head><h1>Соединения</h1><a href="/traffic">← карта трафика</a></div>',
        '<p class=pg-sub>Один снимок clash /connections (правило 40). Объём — накопленные байты за жизнь соединений, не скорость.</p>',
        '<form method=get class=card style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">'
        f'<input name=f value="{h(flt)}" placeholder="фильтр по сайту" style="min-width:220px">'
        '<button type=submit>Фильтр</button> <a href="/conns">без фильтра</a></form>',
        tiles_html([
            ("Соединений в снимке", total, "всего в /connections"),
            ("Уникальных сайтов", all_rows, "host + путь"),
            ("Получено всего", fb(total_down), "сумма по снимку"),
            ("Отправлено всего", fb(total_up), "сумма по снимку"),
        ]),
        f'<p class=dim>соединений в снимке: {total}, показано: {len(rows)} (один снимок, правило 40).</p>',
        '<section class=card><div class=scroll><table><thead><tr><th>соединений</th><th>сайт</th>'
        '<th>путь по clash</th><th>получено всего</th><th>отправлено всего</th></tr></thead><tbody>',
    ])
    max_down = max((v[1] for _, v in rows[:60]), default=1) or 1
    for (host, chain), (n, down, up) in rows[:60]:
        pct = max(1.0, down * 100.0 / max_down)
        body.append(
            f'<tr><td><span class="pill info">{n}</span></td><td>{h(host)}</td><td>{h(chain)}</td>'
            f'<td><div style="display:flex;align-items:center;gap:7px"><span class=meter-line style="width:90px">'
            f'<i style="width:{pct:.1f}%;background:#48a877"></i></span>{fb(down)}</div></td>'
            f'<td>{fb(up)}</td></tr>')
    if not rows[:60]:
        body.append('<tr><td colspan=5 class=dim>Соединений под текущий фильтр нет.</td></tr>')
    body.append("</tbody></table></div></section></main>")
    return "\n".join(body)


def log_page(run, n=120):
    out = _run_text(run(f"tail -n {int(n)} {LOG}", timeout=15))
    body = ["<!doctype html><meta charset=utf-8><title>Журнал</title>", "<style></style>"]
    body = style_secondary_page(body)
    body.extend([
        pg_nav("/log?n=200"),
        f'<div class=pg-head><h1>Журнал роутера</h1><span class="pill info">хвост {int(n)} строк</span></div>',
        '<p class=pg-sub>Метки [POOL], [FALLBACK], [LEARN], [ROTATE], [SUBSYNC], [WEB] — весь конвейер в одном потоке.</p>',
        '<section class=card><pre style="margin:0;white-space:pre-wrap;word-break:break-word;'
        'font:12px/1.55 ui-monospace,Consolas,monospace;max-height:75vh;overflow:auto">'
        + html.escape(out) + "</pre></section></main>",
    ])
    return "\n".join(body)


def live_json(run):
    """Лёгкий JSON для JS-эфира: снап соединений -> дельты скорости + ветки конвейера."""
    raw = run(LIVE_SH, timeout=25)
    sec = parse_sections(raw)
    conns, snapshot_valid = [], False
    first = raw[:raw.find("###V###")] if "###V###" in raw else raw
    start = first.find('{"connections"')
    if start >= 0:
        try:
            data = json.loads(first[start:first.rindex("}") + 1])
            if isinstance(data, dict) and isinstance(data.get("connections"), list):
                conns = data["connections"]
                snapshot_valid = True
        except (ValueError, IndexError):
            conns = []
    # дельты считает только сборщик (collector_loop) — здесь читаем готовое (правило «один снап за раз»)
    live = LIVE.last()
    dns_last = (sec.get("DNST") or [""])[-1]
    egress = "?"
    m = re.search(r"^egress=(.+)$", raw, re.M)
    if m:
        egress = m.group(1).strip()
    voice = []
    for ln in sec.get("V", []):
        m = re.search(r"src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+).*?packets=(\d+)", ln)
        if m and not m.group(1).startswith("172.18."):   # reply-сторона conntrack не нужна
            voice.append({"src": m.group(1), "dst": m.group(2), "dport": m.group(4), "pk": m.group(5)})
    dial = {}
    for ln in sec.get("DIALW", []):
        m = re.match(r"^\s*(\d+)\s+dial\s+tcp\s+(\S+)$", ln)
        if m:
            dial[m.group(2)] = int(m.group(1))
    mem = mem_view(sec.get("MEM", []))
    return json.dumps({
        "ts": time.time(),
        "token": ACTION_TOKEN,
        "mem": mem,
        "mem_html": mem_body_html(mem),
        "snapshot_valid": snapshot_valid,
        "egress": egress,
        "inbound": live["inbound"],
        "per_rule": live["per_rule"],
        "bps": live["bps"],
        "rate_ready": live["rate_ready"],
        "voice": voice,
        "dial": dial,
        "events": list(reversed(sec.get("E10", []))),
        "dns_last": dns_last,
    }, ensure_ascii=False)


def collector_loop(stop, run=None, period=TRAFFIC_PERIOD):
    """Фоновый сборщик вкладки «Трафик»: снимок /connections каждые period секунд.
    Ошибка снимка не роняет панель: LIVE обнуляется, BOOK получает gap() (без дельт через разрыв)."""
    run = run or (lambda cmd, timeout=12: ROUTER.run(cmd, ttl=0.0, timeout=timeout))   # без кэша
    while not stop.wait(period):
        try:
            out = run(TRAFFIC_SH, timeout=12)
            conns = wt.parse_connections(out[0] if isinstance(out, tuple) else out)
            err = ""
        except Exception as e:
            conns, err = None, str(e)[:120]
        if conns is None:
            COLLECTOR_ERRORS[0] += 1
            COLLECTOR_ERRORS[1] = err or "пустой или битый снимок /connections"
            LIVE.reset()
            BOOK.gap()
            continue
        COLLECTOR_ERRORS[1] = ""
        LIVE.update(conns)
        BOOK.update(conns)


def traffic_data(run):
    """Ответ для /traffic.json: окно BOOK + имена клиентов из DHCP (кэш 60 с)."""
    try:
        names = wt.parse_leases(run(LEASES_SH, ttl=60.0, timeout=10))
    except Exception:
        names = {}
    data = BOOK.snapshot(names=names)
    data["age_s"] = round(time.time() - data["ts"], 1) if data.get("ts") else None
    data["ok"] = data["age_s"] is not None and data["age_s"] < TRAFFIC_PERIOD * 4
    data["collector_errors"] = COLLECTOR_ERRORS[0]
    data["collector_error"] = COLLECTOR_ERRORS[1]
    return data


def traffic_json(run):
    data = traffic_data(run)
    data["token"] = ACTION_TOKEN          # свежий CSRF для уже открытой вкладки после перезапуска панели
    return json.dumps(data, ensure_ascii=False)


def _rulesets(router):
    global RULESETS
    if RULESETS is None:
        # Router.run без кэша (ttl=0): списки с роутера читаются раз в ttl секунд самим RuleSets
        RULESETS = wt.RuleSets(lambda cmd, timeout=45: router.run(cmd, ttl=0.0, timeout=timeout),
                               os.path.dirname(os.path.abspath(__file__)))
    return RULESETS


def _with_plain(res, route):
    """К ответу RuleSets — фраза простым языком и точное правило (какой список сработал).
    Для маршрута важны только свои списки: домен может лежать и в блок-листе, и в списке
    владельца — решает тот, что стоит раньше в конфиге для этого маршрута."""
    tun = route != wt.DIRECT
    own = ("user-direct", "learned-direct", "geoip-direct")   # чем решается «напрямую»
    names = [s["name"] for s in res["sets"] if (s["name"] in own) == (not tun)]
    res["plain"] = wt.explain_sets(tun, names, "списки: " + ", ".join(names) if names else "ни в одном списке")
    lead = min(names, key=lambda n: wt.CLASS_ORDER.index(wt.list_info(n)[1])) if names else ""
    res["rule"] = wt.rule_of("", route, "", lead) if lead else None
    return res


def why_json(router, q, route=None):
    """/why?q=домен&r=маршрут — в каких живых списках роутера он есть (офлайн, локальным sing-box)."""
    return json.dumps(_with_plain(_rulesets(router).match(q), route or wt.TUNNEL), ensure_ascii=False)


def why_batch_json(router, items):
    """/why?items=маршрут:домен,… — пакетом; {host: ответ} одним запросом."""
    items = [(r, h) for r, h in items if h][:40]
    res = _rulesets(router).match_many(list(dict.fromkeys(h for _, h in items)))
    out = {}
    for route, host in items:
        if host in res and host not in out:
            out[host] = _with_plain(dict(res[host]), route)
    return json.dumps({"items": out}, ensure_ascii=False)


# ── списки владельца: карточка, правка, горячая заливка и проба напрямую (16.12) ──
# Кнопки вкладки «Трафик» меняют только два ручных списка (user-tunnel, user-direct) и только
# через штатный push-ruleset.py — без рестарта sing-box. Остальные списки панель лишь показывает.
REPO = os.path.dirname(os.path.abspath(__file__))
RULE_DIR = os.path.join(REPO, "out", "FINAL", "rulesets")
# домен для списка: последняя метка не числовая (чистый IP-адрес в domain_suffix не кладём)
RE_DOMAIN = re.compile(r"^(?![\d.]+$)(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
LIST_LOCK = threading.Lock()
LIST_TITLES = {"user-tunnel": "Ваш список «всегда через тоннель»",
               "user-direct": "Ваш список «всегда напрямую»"}
MAX_ENTRIES = 5000
AUDIT = 'echo "$(date \'+%b %e %H:%M:%S\') [WEB] {note}" >> ' + LOG
# Проба «напрямую» с самого роутера в обход тоннеля: curl с bind на WAN (правило 5 — иначе пакет уйдёт в tun).
PROBE_SH = r'''W=$(ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -n 1)
[ -n "$W" ] || { echo "err=no-wan"; exit 0; }
curl -s -m 5 --interface "$W" -o /dev/null -w 'code=%{http_code} t=%{time_total} ip=%{remote_ip}\n' 'https://HOST/' 2>/dev/null
echo "rc=$?"
'''


def _read_list(tag):
    """(объект JSON, текст как на диске, домена по группам). Файл с другими полями правил не правим."""
    if tag not in wt.LISTS_EDITABLE:
        raise ValueError("этот список панель не правит")
    text = open(_list_path(tag), encoding="utf-8").read()
    obj = json.loads(text)
    rules = obj.get("rules") or []
    if not rules or any(set(r) - {"domain_suffix"} for r in rules):
        raise ValueError("неожиданный формат файла списка — правка только руками")
    return obj, text, [list(r.get("domain_suffix") or []) for r in rules]


def _list_path(tag):
    return os.path.join(RULE_DIR, tag + ".json")


def _clean_domains(lines):
    out = []
    for d in lines:
        d = str(d or "").strip().lower().strip(".")
        if not d:
            continue
        if not RE_DOMAIN.match(d):
            raise ValueError("не похоже на домен: %s" % d[:60])
        if d not in out:
            out.append(d)
    return out


def _push(tag, note):
    """Горячая заливка штатным push-ruleset.py (без рестарта sing-box) + строка аудита [WEB]."""
    env = dict(os.environ, ROUTER_PASS=ROUTER.pw, PYTHONIOENCODING="utf-8")
    try:
        r = subprocess.run([sys.executable, "push-ruleset.py", tag], cwd=REPO, capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=150, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        return False, "не удалось запустить push-ruleset.py: %s" % e
    out = (r.stdout + r.stderr).strip()
    try:
        ROUTER.run_uncached(AUDIT.format(note=note.replace('"', "'")), timeout=10)
    except Exception:
        pass                    # строка аудита не должна ломать результат заливки
    ok = r.returncode == 0 and "СТОП" not in out
    if ok and RULESETS is not None:
        RULESETS._cache.clear()
        RULESETS._ts = 0.0          # списки на роутере сменились: прежние ответы «почему» устарели
    return ok, out[-1500:]


def _apply(tag, obj, text, groups, note):
    """Домены по группам -> файл -> роутер. Если заливка не удалась, файл возвращён как был."""
    groups = list(groups)
    if len(groups) != len(obj["rules"]):
        raise ValueError("в файле %d групп, прислали %d" % (len(obj["rules"]), len(groups)))
    clean = [_clean_domains(g) for g in groups]
    if sum(map(len, clean)) > MAX_ENTRIES:
        raise ValueError("слишком много доменов (больше %d)" % MAX_ENTRIES)
    crlf = "\r\n" in text
    for rule, doms in zip(obj["rules"], clean):
        rule["domain_suffix"] = doms
    _write_list(tag, obj, crlf)
    ok, out = _push(tag, note)
    if not ok:
        with open(_list_path(tag), "w", encoding="utf-8", newline="" if crlf else "\n") as f:
            f.write(text)
    return {"ok": ok, "out": out, "changed": True,
            "msg": "Готово: список применён на роутере без перезапуска" if ok else
                   "Не получилось применить: роутер не изменён, файл возвращён"}


def _write_list(tag, obj, crlf):
    text = json.dumps(obj, ensure_ascii=False, indent=1) + "\n"
    tmp = _list_path(tag) + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\r\n" if crlf else "\n") as f:
        f.write(text)
    os.replace(tmp, _list_path(tag))


def list_data(tag):
    """Карточка списка владельца (/rules.json): домена по группам, источник, файл."""
    obj, text, groups = _read_list(tag)
    try:
        meta = json.load(open(_list_path(tag)[:-5] + ".meta.json", encoding="utf-8"))
    except (OSError, ValueError):
        meta = {}
    return {"tag": tag, "title": LIST_TITLES[tag], "editable": True, "owner": "owner",
            "source": meta.get("source", "") if isinstance(meta, dict) else "",
            "groups": groups, "count": sum(map(len, groups)),
            "file": os.path.relpath(_list_path(tag), REPO).replace("\\", "/")}


def list_info(router, tag):
    """Карточка любого списка/правила слоя правил: что это, кто ведёт, что внутри (если читается)."""
    if tag in wt.LISTS_EDITABLE:
        return list_data(tag)
    title = wt.RULES.get(tag, ("", None))[0] or wt.list_info(tag)[0]
    info = {"tag": tag, "title": title[:1].upper() + title[1:], "editable": False,
            "owner": wt.RULES.get(tag, ("", "external"))[1],
            "source": "", "groups": [], "count": None, "file": ""}
    try:
        meta = json.load(open(os.path.join(RULE_DIR, tag + ".meta.json"), encoding="utf-8"))
    except (OSError, ValueError):
        meta = {}
    meta = meta if isinstance(meta, dict) else {}
    src = meta.get("source") or meta.get("sources") or ""
    if isinstance(src, list):
        src = "; ".join("%s%s" % (s.get("name") or s.get("country") or "источник",
                                  " — " + s["url"] if s.get("url") else "") for s in src if isinstance(s, dict))
    info["source"] = src if isinstance(src, str) else str(src)
    if tag.startswith("learned-"):      # ведёт роутер: показываем живой файл, не репозиторную заглушку
        try:
            live = router.run("cat /etc/sing-box/rulesets/%s.json 2>/dev/null" % tag, ttl=5.0, timeout=10)
            groups = [list(r.get("domain_suffix") or []) for r in json.loads(live).get("rules") or []]
        except Exception:
            groups = []
        info.update(groups=groups, count=sum(map(len, groups)))
    return info


def probe_direct(host):
    """Проба «напрямую» с роутера в обход тоннеля. Любой ответ сервера (даже 403) значит,
    что напрямую соединение работает; 000 — таймаут или сбой."""
    if not RE_DOMAIN.match(host or ""):
        return {"ok": False, "error": "это не домен — проба напрямую доступна только для сайтов по имени"}
    raw = ROUTER.run_uncached(PROBE_SH.replace("HOST", host), timeout=12)
    out = str((raw[0] if isinstance(raw, tuple) else raw) or "")
    m = re.search(r"code=(\d+) t=([\d.]+) ip=([\d.a-f:]+)", out)
    code = int(m.group(1)) if m else 0
    res = {"ok": code >= 200, "code": code, "t": float(m.group(2)) if m else None,
           "ip": m.group(3) if m else "", "nowan": "err=no-wan" in out, "raw": out.strip()[-200:]}
    if res["ok"]:
        res["msg"] = "С роутера напрямую сайт отвечает: код %d за %s с (адрес %s)" % (
            code, ("%.1f" % res["t"]) if res["t"] is not None else "?", res["ip"] or "?")
    elif res["nowan"]:
        res["msg"] = "У роутера сейчас нет прямого канала — проба напрямую невозможна"
    else:
        res["msg"] = "Напрямую с роутера сайт не отвечает (таймаут или сбой соединения%s)" % (
            ", код %d" % code if code else "")
    return res


# ── «Кто это» для адресов без имени сайта: whois Team Cymru (17.12) ──
# Запрос идёт с ноутбука (не с роутера) на whois.cymru.com:43, пачкой адресов, без ключей:
# AS, имя сети, префикс BGP, страна, регистратура, дата выделения блока.
CYMRU = ("whois.cymru.com", 43)
IPINFO_TTL = 3600.0
IPINFO_LOCK = threading.Lock()
IPINFO_CACHE = {}
IPINFO_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ipinfo")
KNOWN_NETS = None                                   # [(сеть, подпись)] — подсети, опознаваемые без whois


def _known_nets():
    """Известные подсети из списков самого роутера: сейчас голос Discord (его список — отдельный)."""
    global KNOWN_NETS
    if KNOWN_NETS is None:
        nets = []
        try:
            j = json.load(open(os.path.join(RULE_DIR, "discord-voice-subnets.json"), encoding="utf-8"))
            for rule in j.get("rules") or []:
                for cidr in rule.get("ip_cidr") or []:
                    try:
                        nets.append((ipaddress.ip_network(cidr), "голос Discord"))
                    except ValueError:
                        pass
        except (OSError, ValueError):
            pass
        KNOWN_NETS = nets
    return KNOWN_NETS


def _ip_extras(ip):
    """(подпись известной подсети, обратное DNS-имя). PTR с таймаутом, чтобы не вешать запрос."""
    known = ""
    try:
        addr = ipaddress.ip_address(ip)
        for net, label in _known_nets():
            if addr in net:
                known = label
                break
    except ValueError:
        pass
    ptr = ""
    try:
        ptr = IPINFO_POOL.submit(socket.gethostbyaddr, ip).result(timeout=3)[0]
    except Exception:
        pass
    return known, ptr


def cymru_lookup(ips, connect=None):
    """Пачка IPv4 -> {ip: справка}; connect((хост, порт)) заменяется сокетом в тестах."""
    conn = (connect or socket.create_connection)(CYMRU, timeout=8)
    try:
        conn.settimeout(8)
        conn.sendall(("begin\nverbose\n" + "\n".join(ips) + "\nend\n").encode())
        buf = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
    finally:
        try:
            conn.close()
        except OSError:
            pass
    out = {}
    for line in buf.decode("utf-8", "replace").splitlines():
        p = [x.strip() for x in line.split("|")]
        if len(p) >= 7 and p[0].isdigit() and wt.RE_IP.match(p[1]):
            out[p[1]] = {"asn": p[0], "prefix": p[2], "cc": p[3], "registry": p[4],
                         "allocated": p[5], "as_name": p[-1], "raw": line[:160], "error": ""}
    return out


def ipinfo_json(ips):
    """/ipinfo?ips=a,b — «кто это» по адресам (whois Team Cymru), кэш на час."""
    want = [ip for ip in dict.fromkeys(ips) if wt.RE_IP.match(ip or "")][:24]
    with IPINFO_LOCK:
        missing = [ip for ip in want if time.time() - IPINFO_CACHE.get(ip, (0,))[0] > IPINFO_TTL]
        if missing:
            try:
                found = cymru_lookup(missing)
            except OSError as e:
                found = {}
            for ip in missing:
                base = found.get(ip) or {"error": "whois не знает этот адрес"}
                if not base.get("error"):
                    base["known"], base["ptr"] = _ip_extras(ip)      # подсеть и обратное имя — без whois
                IPINFO_CACHE[ip] = (time.time(), base)
        res = {ip: IPINFO_CACHE[ip][1] for ip in want}
    return json.dumps({"items": res}, ensure_ascii=False)


def list_action(form):
    """Кнопки вкладки «Трафик»: probe (проба напрямую), add/remove (домен в список), save (редактор)."""
    do = (form.get("do") or [""])[0]
    host = (form.get("host") or [""])[0].strip().lower()
    tag = (form.get("tag") or [""])[0]
    if do == "probe":
        return probe_direct(host)
    with LIST_LOCK:
        obj, text, groups = _read_list(tag)
        if do == "add":
            other = [d for t2 in wt.LISTS_EDITABLE if t2 != tag for g in _read_list(t2)[2] for d in g]
            if not RE_DOMAIN.match(host or ""):
                raise ValueError("это не домен")
            if host in other:
                raise ValueError("домен уже есть в другом вашем списке — сначала уберите его оттуда")
            if any(host in g for g in groups):
                return {"ok": True, "changed": False, "msg": "Домен уже был в этом списке"}
            groups[0] = sorted(groups[0] + [host]) if groups[0] == sorted(groups[0]) else groups[0] + [host]
        elif do == "remove":
            groups = [[d for d in g if d != host] for g in groups]
        elif do == "save":
            groups = json.loads((form.get("groups") or ["[]"])[0])
            if not isinstance(groups, list):
                raise ValueError("ожидается список групп")
        elif do in ("move", "undo"):
            # move: перенести из другого списка владельца (правило «напрямую» стоит в конфиге раньше —
            # пока домен там, в тоннель он не уйдёт); undo: убрать из tag и, если помним откуда (back), вернуть
            if do == "move":
                if not RE_DOMAIN.match(host or ""):
                    raise ValueError("это не домен")
                src = [t for t in wt.LISTS_EDITABLE if t != tag][0]
            else:
                src = (form.get("back") or [""])[0]
            if src in wt.LISTS_EDITABLE and src != tag:
                so, st, sg = _read_list(src)
                has = any(host in g for g in sg)
                if do == "move" and has:
                    res = _apply(src, so, st, [[d for d in g if d != host] for g in sg],
                                 "remove %s %s" % (src, host))
                    if not res["ok"]:
                        return res
                elif do == "undo" and not has and RE_DOMAIN.match(host or ""):
                    sg[0] = sorted(sg[0] + [host]) if sg[0] == sorted(sg[0]) else sg[0] + [host]
                    res = _apply(src, so, st, sg, "restore %s %s" % (src, host))
                    if not res["ok"]:
                        return res
            if do == "undo":
                groups = [[d for d in g if d != host] for g in groups]
            else:
                if any(host in g for g in groups):
                    return {"ok": True, "changed": False, "msg": "Домен уже был в этом списке"}
                groups[0] = sorted(groups[0] + [host]) if groups[0] == sorted(groups[0]) else groups[0] + [host]
        else:
            raise ValueError("неизвестное действие")
        return _apply(tag, obj, text, groups, "%s %s %s" % (do, tag, host or ""))


TRAFFIC_JS = r'''const S={flt:'all',metric:'win',q:'',sel:null,all:false,why:{},ip:{},ipq:{},open:{},sort:'-t',note:{},busy:{}};
const $=id=>document.getElementById(id);
const NS='http://www.w3.org/2000/svg';
const C={tun:'#48a877',dir:'#d69a3a',ok:'#9be0b6',bad:'#ffaaa5',neu:'#4a5b6a'};
const RM=matchMedia('(prefers-reduced-motion: reduce)').matches;
const PEND={};
const PER={min:{label:'за последнюю минуту',v:f=>f.recent||0},win:{label:'за 10 минут',v:f=>f.bytes||0},h1:{label:'за час',v:f=>f.h1||0},h6:{label:'за 6 часов',v:f=>f.h6||0},d1:{label:'за сутки',v:f=>f.d1||0}};
let cur=null,M=null,E=new Map(),ODD=[],OLD=[],seq=0,ordC={},ordH={},ordR={},raf=0,HOV=null;
function V(f){return PER[S.metric].v(f)}
function fb(n){n=Number(n)||0;const u=['Б','КБ','МБ','ГБ'];let i=0;while(n>=1024&&i<3){n/=1024;i++}return (i?n.toFixed(n<10?1:0):Math.round(n))+' '+u[i]}
function fr(b){return fb(b)+'/с'}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function plural(n,one,few,many){const m=n%100,d=n%10;return (m>=11&&m<=14)||d===0||d>=5?many:d===1?one:few}
function nd(n,one,few,many){return n+' '+plural(n,one,few,many)}
function cut(s,n){s=String(s||'');return s.length>n?s.slice(0,n-1)+'…':s}
function hostLabel(h,n){h=String(h||'');return h.length>n?h.slice(0,5)+'…'+h.slice(-(n-6)):h}
function shortHost(h){return hostLabel(h,28)}
function cname(c,d){const x=d.clients.find(k=>k.ip===c);return x&&x.name?x.name:c}
function isDomain(h){return /^(?![\d.]+$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(h||'')}
const ST={ok:['работает','ok'],bad:['без ответа','bad'],mixed:['часть без ответа','mixed'],new:['нет данных','new']};
function stOf(a){const g=a.b||a.m||a.live,p=a.zero||a.hang;return g&&p?'mixed':g?'ok':p?'bad':'new'}
function ico(kind){const c=C[kind]||C.bad;
  return '<svg class=ico width=12 height=12 viewBox="0 0 12 12" aria-hidden=true>'+
  (kind==='ok'?'<path d="M2 6.4l2.8 2.8L10 3.4" fill=none stroke="'+c+'" stroke-width=1.8 stroke-linecap=round stroke-linejoin=round/>':
  kind==='new'?'<circle cx=6 cy=6 r=4.6 fill=none stroke="'+c+'" stroke-width=1.4/><path d="M3.9 6h4.2" stroke="'+c+'" stroke-width=1.4 stroke-linecap=round/>':
  '<path d="M6 1.6 11.3 10.6H.7Z" fill="'+c+'"/><path d="M6 4.7v2.5M6 8.9v.2" stroke=#fff stroke-width=1.3 stroke-linecap=round/>')+'</svg>'}
function ruleOf(f){const w=S.why[f.h];return w&&w.rule?w.rule:f.rule}
function whyHtml(f){const w=S.why[f.h];return esc(w&&w.plain&&!f.exact&&!w.error?w.plain.text:f.text)}
function shortWhy(f){const w=S.why[f.h];return w&&w.plain&&!f.exact&&!w.error?w.plain.short:f.short}
const RDESC={
 'ru-blocked':'Реестр доменов, заблокированных в России. Напрямую они не открываются, поэтому идут через тоннель.',
 'up':'Сервисы, которые напрямую из России не работают: домены собраны в готовые подборки по каждому сервису.',
 'itdog-inside':'Домены из открытой подборки itdog (allow-domains).',
 'user-tunnel':'Ваши домены, которые всегда должны идти через тоннель. Можно править прямо здесь.',
 'learned-tunnel':'Роутер сам заметил, что напрямую эти домены виснут, и запомнил: пускать их через тоннель. Список ведёт он сам.',
 'tunnel-default':'Явного правила для домена нет, но у него зарубежная зона (.com, .net, .org и подобные): такие по умолчанию идут через тоннель.',
 'blocked-subnets':'Адреса сервисов, которые напрямую заблокированы (Telegram, Discord и другие). Решение принимает по адресу сервера, а не по имени.',
 'learned-tunnel-ip':'Роутер сам заметил, что напрямую эти адреса не отвечают, и запомнил: пускать их через тоннель.',
 'discord-voice-subnets':'Голосовой трафик Discord всегда идёт через тоннель.',
 'ru-direct':'Российские домены (.ru, .su, vk.com и другие) идут напрямую по правилу в конфиге роутера. Это правило стоит раньше ваших списков, поэтому таким доменом списком не управишь.',
 'user-direct':'Ваши домены, которые всегда должны идти напрямую. Можно править прямо здесь. Правило стоит раньше списков блокировки: домен из него идёт напрямую, даже если он заблокирован.',
 'learned-direct':'Роутер сам проверил, что напрямую эти домены работают, и запомнил это.',
 'geoip-direct':'Сервер находится в России, Беларуси или Казахстане, поэтому напрямую. Правило стоит раньше ваших списков.',
 'final':'Домена нет ни в одном списке: всё такое по умолчанию идёт напрямую.',
 'config':'Домен внесён в исключения прямо в конфиге роутера.',
 'k:lists':'Уточняю, какой из списков блокировки сработал…',
 'k:ud':'Уточняю: ваш список или памятка роутера…',
 'k:ip':'Уточняю, по какому адресу-списку…',
 'k:tunnel-final':'Остаточное правило конфига.'};

// ── модель: потоки снимка -> узлы четырёх слоёв и ленты между ними ──
function fresh(type,k){return {type,k,v:0,b:0,m:0,n:0,bps:0,zero:0,hang:0,live:0,fs:[]}}
function model(d,W){
  const gates=W>=1000,q=S.q.toLowerCase(),names={};d.clients.forEach(c=>names[c.ip]=c);
  const fl=d.flows.filter(f=>(S.flt==='all'||f.r===S.flt)&&(!q||(f.h+' '+f.c+' '+(names[f.c]?names[f.c].name:'')).toLowerCase().includes(q)));
  const H=new Map(),R=new Map(),G=new Map(),Cm=new Map();
  const add=(o,f)=>{o.v+=V(f);o.b+=f.bytes;o.m+=f.recent;o.n+=f.n;o.bps+=f.bps;o.zero+=f.zero;o.hang+=f.hang;o.live+=f.live;o.fs.push(f)};
  for(const f of fl){
    const r=ruleOf(f);let rn=R.get(r.key);
    if(!rn){rn=fresh('r',r.key);rn.title=r.title;rn.tag=r.tag;rn.owner=r.owner;rn.route=f.r;rn.subs=new Set();R.set(r.key,rn)}
    if(r.key==='up'){if(r.sub)rn.subs.add(r.sub);const u=[...rn.subs];rn.sub=u.slice(0,2).join(', ')+(u.length>2?' +'+(u.length-2):'')}
    else rn.sub=r.key.slice(0,2)==='k:'?'уточняю, какой сработал…':r.sub;
    const gk=f.r+':'+f.e;let gn=G.get(gk);
    if(!gn){gn=fresh('g',gk);gn.route=f.r;gn.title=f.r==='tunnel'?'Тоннель':'Напрямую';gn.sub=f.r==='tunnel'?f.e:'через провайдера';G.set(gk,gn)}
    f._r=rn;f._g=gn;
    if(V(f)>0||f.zero||f.hang){
      add(rn,f);add(gn,f);
      let hn=H.get(f.h);if(!hn){hn=fresh('h',f.h);H.set(f.h,hn)}add(hn,f);
      let cn=Cm.get(f.c);if(!cn){cn=fresh('c',f.c);cn.name=names[f.c]?names[f.c].name:'';Cm.set(f.c,cn)}add(cn,f)}}
  const rank=n=>n.v>0?n.v:((n.zero||n.hang)?0.5:0);
  const hs=[...H.values()].sort((a,b)=>rank(b)-rank(a));
  const NH=S.all?200:(gates?12:(W>=720?9:7)),rest=hs.splice(NH);let other=null;   // «Все сайты»: без свёртки
  hs.forEach(n=>{if(!(n.k in ordH))ordH[n.k]=++seq});
  hs.sort((a,b)=>(b.fs[0].r==='tunnel')-(a.fs[0].r==='tunnel')||ordH[a.k]-ordH[b.k]);
  if(rest.length){other=fresh('h','*');other.other=rest.length;other.title='Ещё '+nd(rest.length,'домен','домена','доменов');rest.forEach(n=>n.fs.forEach(f=>add(other,f)));hs.push(other)}
  let cl=[...Cm.values()].sort((a,b)=>b.v-a.v||b.n-a.n);const NC=gates?11:(W>=720?8:6);
  if(cl.length>NC){const rc=cl.slice(NC-1);cl=cl.slice(0,NC-1);const o=fresh('c','*');o.other=rc.length;o.name='Остальные';rc.forEach(n=>n.fs.forEach(f=>add(o,f)));cl.push(o)}
  cl.forEach(n=>{if(!(n.k in ordC))ordC[n.k]=++seq;n.tall=(n.zero||n.hang)>0});
  cl.sort((a,b)=>(b.fs[0].r==='tunnel')-(a.fs[0].r==='tunnel')||ordC[a.k]-ordC[b.k]);
  cl.forEach(n=>n.fs.forEach(f=>{f._c=n}));
  hs.forEach(n=>n.fs.forEach(f=>{f._h=n}));
  rest.forEach(n=>n.fs.forEach(f=>{f._h=other}));
  const rs=[...R.values()];rs.forEach(n=>{if(!(n.k in ordR))ordR[n.k]=++seq});
  rs.sort((a,b)=>(b.route==='tunnel')-(a.route==='tunnel')||ordR[a.k]-ordR[b.k]);
  const gs=[...G.values()].sort((a,b)=>(b.route==='tunnel')-(a.route==='tunnel')||a.k.localeCompare(b.k));
  const L=new Map();
  const link=(key,a,b,side,f)=>{let l=L.get(key);if(!l){l={k:key,a,b,side,v:0,bps:0,n:0,route:f.r};L.set(key,l)}l.v+=V(f);l.bps+=f.bps;l.n+=f.n};
  for(const f of fl){if(V(f)<=0)continue;
    link(f._c.k+'>'+f._r.k,f._c,f._r,1,f);
    if(gates){link(f._r.k+'>'+f._g.k,f._r,f._g,2,f);link(f._g.k+'>'+f._h.k,f._g,f._h,3,f)}
    else link(f._r.k+'>'+f._h.k,f._r,f._h,2,f)}
  return {d,fl,cl,rs,gs,hs,L:[...L.values()],gates,C:Cm,R,G,H}
}

// ── раскладка: координаты узлов и лент (зависит от ширины контейнера) ──
function layout(m,W){
  const g=m.gates,narrow=W<720,bar=narrow?10:12;
  const xC=g?172:(narrow?86:150),xR=g?334:(narrow?150:Math.round(W*0.5)),xG=g?496:0,xD=W-(narrow?150:(g?254:246));
  const y0=36,minC=30,minR=22,minH=32,minG=36,padC=narrow?8:12,padH=narrow?8:12,padR=narrow?36:30,padG=70,labR=g?30:(narrow?60:52);
  const tot=Math.max(m.cl.reduce((s,n)=>s+n.v,0),m.rs.reduce((s,n)=>s+n.v,0),m.gs.reduce((s,n)=>s+n.v,0),m.hs.reduce((s,n)=>s+n.v,0),1);
  const scale=Math.min(0.05,(g?440:(narrow?320:400))/tot),th=v=>v>0?Math.max(1.2,v*scale):0;
  m.L.forEach(l=>{l.w=th(l.v)});
  const idx={};[...m.cl,...m.rs,...m.gs,...m.hs].forEach(n=>{idx[n.type+':'+n.k]=Object.keys(idx).length});
  const by=other=>(p,q)=>idx[other(p)+':'+other(p).k]-idx[other(q)+':'+other(q).k];
  const sides=(n,ins,outs)=>{let a=0,b=0;
    for(const l of m.L.filter(l=>l.b===n&&l.w).sort(by(l=>l.a))){l.ob=a;a+=l.w}
    for(const l of m.L.filter(l=>l.a===n&&l.w).sort(by(l=>l.b))){l.oa=b;b+=l.w}
    return Math.max(a,b)};
  let y=y0;
  for(const n of m.cl){const s=sides(n);n.y=y;n.h=Math.max(minC+(n.tall?18:0),s);y+=n.h+padC}
  const hC=y-padC-y0;
  y=y0+labR;let prev=null;
  for(const n of m.rs){const s=sides(n);
    n.head=!g&&(!prev||prev.route!==n.route);if(n.head&&prev)y+=28;
    n.y=y;n.h=Math.max(minR,s);y+=n.h+padR;prev=n}
  const hR=y-padR-y0,colH=Math.max(hC,hR);
  if(g){let hs=0;m.gs.forEach(n=>{n.h=Math.max(minG,sides(n));hs+=n.h});
    y=y0+labR+Math.max(0,(colH-labR-hs-padG*(m.gs.length-1))/2);
    m.gs.forEach(n=>{n.y=y;y+=n.h+padG})}
  y=y0;
  for(const n of m.hs){let o=0;for(const l of m.L.filter(l=>l.b===n&&l.w).sort(by(l=>l.a))){l.ob=o;o+=l.w}n.y=y;n.h=Math.max(minH,o);y+=n.h+padH}
  const hD=y-padH-y0;
  return {W,g,xC,xR,xG,xD,bar,y0,H:Math.max(g?500:(narrow?400:440),y0+Math.max(hC,hR,hD)+14)}
}

// ── рисование: узлы и ленты живут в Map по ключу, обновления плавные ──
function mk(tag,at,parent){const e=document.createElementNS(NS,tag);for(const k in at||{})e.setAttribute(k,at[k]);if(parent)parent.appendChild(e);return e}
function set(e,at){for(const k in at){const v=at[k];e.setAttribute(k,typeof v==='number'?Math.round(v*10)/10:v)}}
function freshEl(key,make,list){let e=E.get(key);if(!e){e=make();e.key=key;e.c={};E.set(key,e);void e.g.getBoundingClientRect()}list.push(e);return e}
function target(e,t){if(!e.t){e.t=t;Object.assign(e.c,t)}else e.t=t}
function kill(){for(const [k,e] of E)if(!e.keep&&!e.dead){e.dead=true;e.g.style.opacity=0;
  setTimeout(()=>{if(e.dead){e.g.remove();E.delete(k)}},450)}}
function connected(sel){if(!sel)return null;const out=new Set([sel]),p=sel.indexOf(':'),ty=sel.slice(0,p),id=sel.slice(p+1),g=M.gates;
  for(const f of M.fl){if(V(f)<=0)continue;const c='c:'+f._c.k,r='r:'+f._r.k,gt='g:'+f._g.k,h='h:'+f._h.k;
    const hit=ty==='c'?f._c.k===id:ty==='r'?f._r.k===id:ty==='g'?f._g.k===id:f._h.k===id;
    if(!hit)continue;
    out.add(c);out.add(r);out.add('l:'+c.slice(2)+'>'+f._r.k);out.add(h);
    if(g){out.add(gt);out.add('l:'+f._r.k+'>'+f._g.k);out.add('l:'+f._g.k+'>'+f._h.k)}else out.add('l:'+f._r.k+'>'+f._h.k)}
  return out}
function hl(){let f=null;const k=HOV||S.sel;
  if(k){const e=E.get(k);f=e&&e.a&&e.b?new Set([k,e.a.key,e.b.key]):connected(k)}
  for(const e of E.values())if(!e.dead)e.g.style.opacity=f&&!f.has(e.key)?0.09:1}
function tick(){cancelAnimationFrame(raf);const k=RM?1:0.2,step=()=>{let live=false;
  for(const e of [...ODD,...OLD]){if(e.dead)continue;let mv=false;
    for(const p in e.t){const c=e.c[p],t=e.t[p];if(Math.abs(t-c)>0.2){e.c[p]=c+(t-c)*k;mv=true}else e.c[p]=t}
    if(mv)live=true;if(e.draw)e.draw()}
  if(live)raf=requestAnimationFrame(step)};raf=requestAnimationFrame(step)}
function draw(d){
  const box=$('mapbox'),W=Math.max(300,Math.floor(box.clientWidth)),m=model(d,W),Ly=layout(m,W);M=m;
  ODD=[];OLD=[];for(const e of E.values())e.keep=false;
  const svg=$('map');svg.setAttribute('viewBox','0 0 '+W+' '+Ly.H);svg.setAttribute('height',Ly.H);
  const heads=[];
  if(W>=720){heads.push(['Устройства',Ly.xC-10,'end'],['Какое правило сработало',Ly.xR+6,'middle']);
    if(Ly.g)heads.push(['Канал',Ly.xG+8,'middle']);
    heads.push(['Куда',Ly.xD+22,'start'])}          // на узком экране шапки колонок только мешают подписям
  $('heads').innerHTML=heads.map(h=>'<text class=colh x='+h[1]+' y=18 text-anchor='+h[2]+'>'+h[0]+'</text>').join('')+
    m.rs.filter(n=>n.head).map(n=>{const gt=m.gs.find(x=>x.route===n.route);return '<text class=gh x='+(Ly.xR+6)+' y='+(n.y-40)+' text-anchor=middle>'+
      (n.route==='tunnel'?'ЧЕРЕЗ ТОННЕЛЬ'+(gt&&gt.sub!=='через провайдера'&&W>=720?' · '+esc(gt.sub):''):'НАПРЯМУЮ')+'</text>'}).join('');
  GL=$('gl');GN=$('gn');
  const sel=S.sel,wide=W>=720,small=W<720;
  const reg=(e,n,tip)=>{e.keep=true;e.Ly=Ly;e.n=n;e.g.dataset.k=n.type+':'+n.k;e.g.setAttribute('data-tip',tip);e.g.setAttribute('aria-pressed',sel===n.type+':'+n.k?'true':'false')};
  for(const n of m.cl){const e=freshEl('c:'+n.k,makeClient,ODD);reg(e,n,tipClient(n));
    e.t1.textContent=n.other?n.name+(small?'':' ('+n.other+')'):cut(n.name||n.k,small?13:24);
    e.t2.textContent=small?(n.v?fb(n.v):'0 Б'):(n.name&&!n.other?n.k+' · ':'')+(n.v?fb(n.v):'0 Б')+(n.bps>200?' · '+fr(n.bps):'');
    e.t3.textContent=n.tall?(n.zero+n.hang)+' без ответа':'';
    e.g.setAttribute('aria-label','Устройство '+(n.name||n.k)+', '+(n.v?fb(n.v):'без объёма')+' '+PER[S.metric].label+(n.tall?', есть соединения без ответа':'')+'. Нажмите, чтобы увидеть его сайты');
    target(e,{y:n.y,h:n.h})}
  for(const n of m.rs){const e=freshEl('r:'+n.k,makeRule,ODD);reg(e,n,tipRule(n));
    e.g.setAttribute('class','node ru '+(n.route==='tunnel'?'tun':'dir'));
    e.t1.textContent=cut(n.title,wide?24:(small?17:19));e.t2.textContent=cut(n.sub||'',wide?26:(small?17:20));
    e.g.setAttribute('aria-label','Правило «'+n.title+'», '+(n.v?fb(n.v):'без объёма')+'. Нажмите, чтобы открыть');
    target(e,{y:n.y,h:n.h})}
  if(Ly.g)for(const n of m.gs){const e=freshEl('g:'+n.k,makeGate,ODD);reg(e,n,tipGate(n));
    e.g.setAttribute('class','node gate '+(n.route==='tunnel'?'tun':'dir'));
    e.t1.textContent=n.title;e.t2.textContent=cut(n.sub,26);e.t3.textContent=n.v?fb(n.v):'';
    e.g.setAttribute('aria-label',n.title+' '+(n.route==='tunnel'?'через '+n.sub:'')+', '+(n.v?fb(n.v):'без объёма')+'. Нажмите, чтобы увидеть, что через него идёт');
    target(e,{y:n.y,h:n.h})}
  for(const n of m.hs){const e=freshEl('h:'+n.k,makeHost,ODD);reg(e,n,tipHost(n));
    const f=n.fs.slice().sort((a,b)=>V(b)-V(a))[0]||{},st=n.other?'new':stOf(n);
    e.t1.textContent=n.other?(small?cut(n.title,22):n.title):hostLabel(n.k,small?22:28);
    const tag=(!n.other&&!isDomain(n.k))?' · '+ipTag(S.ip[n.k]||{}):'';
    e.t2.textContent=small?(n.other?'':cut(shortWhy(f)+tag,30)):(n.other?'':shortWhy(f)+tag+' · ')+(n.v?fb(n.v):'без данных');
    e.ic.innerHTML=ico(st);e.share=n.v?n.fs.reduce((s,x)=>s+(x.r==='tunnel'?V(x):0),0)/n.v:0;
    e.g.setAttribute('aria-label','Сайт '+n.k+', '+(n.v?fb(n.v):'без данных')+(st!=='ok'&&st!=='new'?', '+ST[st][0]:'')+'. Нажмите, чтобы узнать подробности');
    target(e,{y:n.y,h:n.h})}
  const xr={1:[Ly.xC+Ly.bar,Ly.xR],2:[Ly.xR+Ly.bar,Ly.g?Ly.xG:Ly.xD],3:[Ly.xG+16,Ly.xD]};
  for(const l of m.L){const e=freshEl('l:'+l.k,makeLink,OLD);e.keep=true;e.Ly=Ly;e.x=xr[l.side];e.g.dataset.k=e.key;
    e.a=E.get(l.a.type+':'+l.a.k);e.b=E.get(l.b.type+':'+l.b.k);
    e.g.setAttribute('class','lk '+(l.route==='tunnel'?'tun':'dir'));
    e.flow.setAttribute('class','flow '+(l.bps<=0?'':l.bps<20000?'fl1':l.bps<150000?'fl2':'fl3'));
    const vol=fb(l.v)+' '+PER[S.metric].label+(l.bps>200?' · '+fr(l.bps):'');
    e.g.setAttribute('data-tip',
      l.side===1?'<b>'+esc(l.a.other?l.a.name+' ('+l.a.other+')':cname(l.a.k,d))+'</b> → '+esc(l.b.title)+'<br>'+vol:
      l.side===2?'<b>'+esc(l.a.title)+'</b> → '+(Ly.g?esc(l.b.title):'сайты')+'<br>'+vol:
      '<b>'+esc(l.a.title)+'</b> → <b>'+esc(l.b.other?l.b.title:l.b.k)+'</b><br>'+vol+'<br><span class=dim>'+esc(shortWhy(l.b.fs[0]||{}))+'</span>');
    target(e,{oa:l.oa||0,ob:l.ob||0,w:l.w})}
  kill();hl();
  for(const e of E.values())if(e.keep){e.dead=false;e.draw()}
  tick();
}
function makeClient(){const g=mk('g',{class:'node cl','tabindex':0,role:'button'},GN);
  const hit=mk('rect',{class:'hit'},g),bar=mk('rect',{class:'bar',rx:4},g);
  const t1=mk('text',{class:'l1','text-anchor':'end'},g),t2=mk('text',{class:'l2','text-anchor':'end'},g),t3=mk('text',{class:'l3','text-anchor':'end'},g);
  return {g,bar,hit,t1,t2,t3,draw(){const Ly=this.Ly,{y,h}=this.c,cy=y+h/2,X=Ly.xC-10;
    set(this.bar,{x:Ly.xC,y:y,width:Ly.bar,height:h});set(this.hit,{x:0,y:y-3,width:Ly.xC+Ly.bar,height:h+6});
    set(this.t1,{x:X,y:cy-3});set(this.t2,{x:X,y:cy+12});set(this.t3,{x:X,y:cy+27})}}}
function makeRule(){const g=mk('g',{class:'node ru','tabindex':0,role:'button'},GN);
  const hit=mk('rect',{class:'hit'},g),bar=mk('rect',{class:'bar',rx:3},g);
  const t1=mk('text',{class:'t1','text-anchor':'middle'},g),t2=mk('text',{class:'t2','text-anchor':'middle'},g);
  return {g,bar,hit,t1,t2,draw(){const Ly=this.Ly,{y,h}=this.c,X=Ly.xR+6;
    set(this.bar,{x:Ly.xR,y:y,width:Ly.bar,height:Math.max(h,3)});set(this.hit,{x:X-80,y:y-36,width:160,height:h+42});
    set(this.t1,{x:X,y:y-17});set(this.t2,{x:X,y:y-5})}}}
function makeGate(){const g=mk('g',{class:'node gate','tabindex':0,role:'button'},GN);
  const hit=mk('rect',{class:'hit'},g),bar=mk('rect',{class:'bar',rx:5},g);
  const t1=mk('text',{class:'gt1','text-anchor':'middle'},g),t2=mk('text',{class:'t2','text-anchor':'middle'},g),t3=mk('text',{class:'gt3','text-anchor':'middle'},g);
  return {g,bar,hit,t1,t2,t3,draw(){const Ly=this.Ly,{y,h}=this.c,X=Ly.xG+8;
    set(this.bar,{x:Ly.xG,y:y,width:16,height:h});set(this.hit,{x:X-70,y:y-28,width:140,height:h+46});
    set(this.t1,{x:X,y:y-20});set(this.t2,{x:X,y:y-7});set(this.t3,{x:X,y:y+h+15})}}}
function makeHost(){const g=mk('g',{class:'node hs','tabindex':0,role:'button'},GN);const cid='h'+(++seq);
  const hit=mk('rect',{class:'hit'},g),cp=mk('clipPath',{id:cid},g),cr=mk('rect',{rx:3},cp);
  const bt=mk('rect',{'clip-path':'url(#'+cid+')'},g),bd=mk('rect',{'clip-path':'url(#'+cid+')'},g);
  const ic=mk('g',{class:'ic'},g),t1=mk('text',{class:'l1'},g),t2=mk('text',{class:'l2'},g);
  return {g,hit,bt,bd,cr,ic,t1,t2,draw(){const Ly=this.Ly,{y,h}=this.c,cy=y+h/2,X=Ly.xD+22;
    set(this.hit,{x:Ly.xD-4,y:y-3,width:Ly.W-Ly.xD+4,height:h+6});
    const th=Math.max(0,Math.min(h,Math.round(h*(this.share||0))));    // доля тоннеля сверху, напрямую снизу
    if(this.n&&this.n.other){set(this.bt,{x:Ly.xD,y:y,width:Ly.bar,height:h,fill:C.neu});set(this.bd,{height:0})}
    else{set(this.cr,{x:Ly.xD,y:y,width:Ly.bar,height:h});
      set(this.bt,{x:Ly.xD,y:y,width:Ly.bar,height:th,fill:C.tun});set(this.bd,{x:Ly.xD,y:y+th,width:Ly.bar,height:h-th,fill:C.dir})}
    this.ic.setAttribute('transform','translate('+X+' '+(cy-14)+')');
    set(this.t1,{x:X+18,y:cy-2});set(this.t2,{x:X+18,y:cy+12})}}}
function makeLink(){const g=mk('g',{class:'lk'},GL);const link=mk('path',{class:'link'},g),flow=mk('path',{class:'flow'},g);
  return {g,link,flow,draw(){const Ly=this.Ly,a=this.a.c,b=this.b.c,{oa,ob,w}=this.c,r=v=>Math.round(v*10)/10;
    const y0=a.y+oa+w/2,y1=b.y+ob+w/2,x0=this.x[0],x1=this.x[1],xm=r((x0+x1)/2),hh=w/2;
    this.link.setAttribute('d','M'+x0+','+r(y0-hh)+'C'+xm+','+r(y0-hh)+' '+xm+','+r(y1-hh)+' '+x1+','+r(y1-hh)+'L'+x1+','+r(y1+hh)+'C'+xm+','+r(y1+hh)+' '+xm+','+r(y0+hh)+' '+x0+','+r(y0+hh)+'Z');
    this.flow.setAttribute('d','M'+x0+','+r(y0)+'C'+xm+','+r(y0)+' '+xm+','+r(y1)+' '+x1+','+r(y1))}}}
function tipClient(n){const tun=String(n.k).startsWith('172.18.');
  return '<b>'+esc(n.other?n.name+' ('+n.other+')':n.name||n.k)+'</b>'+(n.name&&!n.other&&!tun?'<br><span class=dim>'+esc(n.k)+'</span>':'')+
  (tun?'<br><span class=dim>голос UDP (Discord) через служебный интерфейс роутера — нажмите для деталей</span>':'')+
  '<br>'+nd(n.n,'соединение','соединения','соединений')+' сейчас · '+(n.v?fb(n.v):'без объёма')+' '+PER[S.metric].label+(n.bps>200?' · '+fr(n.bps):'')+(n.tall?'<br><span class=warn>'+(n.zero+n.hang)+' без ответа</span>':'')}
function ipWho(x){if(!x||x.error)return '';const a=x.asn&&x.asn!=='NA'?'AS'+x.asn+' · ':'';return a+(x.as_name||'')+(x.cc?' ('+x.cc+')':'')}
function ipTag(x){if(!x||x.error)return '';if(x.known)return x.known;
  if(x.ptr)return cut(x.ptr.replace(/^[^.]+\./,''),24);            // хост без первой метки: «discord.media»
  if(x.as_name)return cut(x.as_name.split(' - ').pop().split(',')[0],24);   // «CLOUDFLARENET - Cloudflare, Inc.» → Cloudflare
  return ''}
function ipLine(ip){const x=S.ip[ip];if(!x)return '';if(x.error)return '<br><span class=dim>whois: '+esc(x.error)+'</span>';const w=ipWho(x);return w?'<br><span class=dim>'+esc(w)+(x.prefix?' · '+esc(x.prefix):'')+'</span>':''}
function tipHost(n){const f=n.fs.slice().sort((a,b)=>V(b)-V(a))[0]||{},st=n.other?'new':stOf(n);
  return '<b>'+esc(n.other?n.title:n.k)+'</b>'+(!n.other&&!isDomain(n.k)?ipLine(n.k):'')+'<br>'+nd(n.n,'соединение','соединения','соединений')+' сейчас · '+(n.v?fb(n.v):'без данных')+' '+PER[S.metric].label+(n.bps>200?' · '+fr(n.bps):'')+
  '<br><span class=dim>'+esc(f.text||'')+'</span>'+(st!=='ok'&&st!=='new'?'<br><span class=warn>'+esc(ST[st][0])+'</span>':'')}
function tipRule(n){return '<b>'+esc(n.title)+'</b>'+(n.sub?'<br><span class=dim>'+esc(n.sub)+'</span>':'')+
  '<br>'+fb(n.v)+' '+PER[S.metric].label+' · '+nd(new Set(n.fs.map(f=>f.c)).size,'устройство','устройства','устройств')+' · '+nd(new Set(n.fs.map(f=>f.h)).size,'домен','домена','доменов')+
  '<br><span class=dim>нажмите, чтобы открыть список</span>'}
function tipGate(n){return '<b>'+esc(n.title)+'</b>'+(n.route==='tunnel'?' через '+esc(n.sub):'')+
  '<br>'+nd(n.n,'соединение','соединения','соединений')+' сейчас · '+(n.v?fb(n.v):'без объёма')+' '+PER[S.metric].label+(n.bps>200?' · '+fr(n.bps):'')+
  '<br><span class=dim>нажмите, чтобы увидеть, что через него идёт</span>'}

// ── шапка: состояние, деление тоннель/напрямую ──
function renderHead(d){
  const t=d.totals,m=S.metric;
  const tv={min:t.recent,win:t.bytes,h1:t.h1,h6:t.h6,d1:t.d1}[m]||0;
  const tr={min:t.recent_tunnel,win:t.bytes_tunnel,h1:t.h1_tunnel,h6:t.h6_tunnel,d1:t.d1_tunnel}[m]||0;
  if(!d.ok){$('st').innerHTML='<span class=warn>нет свежих данных</span> (последние были '+(d.age_s==null?'—':d.age_s+' с назад')+')'+(d.collector_errors?' · ошибок сбора: '+d.collector_errors:'');$('split').innerHTML='';return}
  const hist=d.span_s>90?' · история с запуска панели: '+(d.span_s>=5400?Math.round(d.span_s/3600)+' ч':Math.round(d.span_s/60)+' мин'):'';
  $('st').textContent='Данные '+d.age_s+' с назад · '+nd(t.now,'соединение','соединения','соединений')+' · сейчас через тоннель '+fr(t.bps_tunnel)+', напрямую '+fr(t.bps_direct)+hist;
  const p=tv?Math.round(tr/tv*100):0,pr=100-p;
  $('split').innerHTML='<div class=splitbar aria-hidden=true><span class="stun" style="width:'+p+'%"></span><span class="sdir" style="width:'+pr+'%"></span></div>'+
    '<div class=sleg><span><i class="sw tun"></i>Через тоннель: '+p+' % · '+fb(tr)+'</span><span><i class="sw dir"></i>Напрямую: '+pr+' % · '+fb(tv-tr)+'</span><span class=dim>'+PER[S.metric].label+'</span></div>';
}
function render(d){cur=d;renderHead(d);draw(d);renderDetail(d);renderCand(d);paint()}

// ── панель подробностей под картой ──
function lead(fl){let v=0,n=0,tu=0,di=0,bad=0;
  for(const f of fl){v+=V(f);n+=f.n;if(f.r==='tunnel')tu++;else di++;bad+=f.zero+f.hang}
  return '<p class=lead>'+nd(n,'соединение','соединения','соединений')+' сейчас · '+(v?fb(v):'0 Б')+' '+PER[S.metric].label+' · в тоннеле '+tu+', напрямую '+di+(bad?' · <span class=warn>'+bad+' без ответа</span>':'')+'</p>'}
function renderDetail(d){
  const el=$('detail'),sel=S.sel,p=sel?sel.indexOf(':'):-1,ty=p<0?'':sel.slice(0,p),id=p<0?'':sel.slice(p+1);
  const back='<button class="mini" data-sel="">показать всех</button>';
  let h='';
  if(!sel)h='<h2 style="margin-top:0">Куда идёт трафик <span class=dim>— все устройства</span></h2>'+lead(M.fl)+rowsHtml(hostRows(M.fl),d,true,12);
  else if(ty==='c'){const n=M.C.get(id);if(!n){S.sel=null;return renderDetail(d)}
    const tunNote=id.startsWith('172.18.')?'<p class=whyline><b>Это не отдельное устройство.</b> Так выглядит голосовой UDP-трафик (Discord): роутер заворачивает его в тоннель через свой служебный интерфейс, и отправителем числится он сам. Кто именно говорит из вашей сети — видно на <a href=/>главной панели</a>, блок «Голос Discord» (там соединения по настоящим адресам устройств).</p>':'';
    h='<h2 style="margin-top:0">Устройство <b>'+esc(n.name||n.k)+'</b>'+(n.name&&n.k!=='*'?' <span class=dim>'+esc(n.k)+'</span>':'')+' '+back+'</h2>'+tunNote+lead(n.fs)+rowsHtml(hostRows(n.fs),d,false,14)}
  else if(ty==='h'){const n=M.H.get(id);if(!n){S.sel=null;return renderDetail(d)}
    if(n.other){h='<h2 style="margin-top:0">'+esc(n.title)+' '+back+'</h2>'+lead(n.fs)+
      '<p class=dim>Это не один сайт, а все остальные, не поместившиеся на карту. Клик по самому узлу (или кнопка <b>«Все сайты»</b> сверху) разворачивает карту целиком; повторное нажатие кнопки возвращает свёртку.</p>'+
      '<h3>Что внутри</h3>'+rowsHtml(hostRows(n.fs),d,true,30)}
    else{const f=n.fs.slice().sort((a,b)=>V(b)-V(a))[0]||{};
      const who=!isDomain(n.k)?ipBlock(n.k):'';
      h='<h2 style="margin-top:0">'+esc(n.k)+' '+back+'</h2>'+lead(n.fs)+who+
      '<p class=whyline><b>Почему так:</b> '+whyHtml(f)+' <span class=dim>по правилу</span> <button class=rl data-sel="r:'+esc(ruleOf(f).key)+'">'+esc(ruleOf(f).title)+'</button></p><p class=aline>'+hostActions(n)+noteHtml(n.k)+'</p><h3>Откуда</h3>'+clientRows(n.fs,d)}}
  else if(ty==='r'){let n=M.R.get(id);
    if(!n){const t={'user-tunnel':'Ваш список: в тоннель','user-direct':'Ваш список: напрямую'}[id];
      if(!t){S.sel=null;return renderDetail(d)}          // неизвестный ключ — честно сбрасываем
      n={k:id,title:t,sub:id,tag:id,fs:[]}}              // список есть, но сейчас через него никто не ходит
    h='<h2 style="margin-top:0">Правило «'+esc(n.title)+'» <span class=dim>'+esc(n.sub||'')+'</span> '+back+'</h2>'+lead(n.fs)+
      '<div id=rbody><span class=dim>загружаю…</span></div><h3>Что идёт по этому правилу</h3>'+rowsHtml(hostRows(n.fs),d,true,12)}
  else if(ty==='g'){const n=M.G.get(id);if(!n){S.sel=null;return renderDetail(d)}
    const T=new Map();
    for(const f of n.fs){const k=ruleOf(f).key,a=T.get(k)||{r:ruleOf(f),v:0,n:0,hs:new Set()};a.v+=V(f);a.n+=f.n;a.hs.add(f.h);T.set(k,a)}
    h='<h2 style="margin-top:0">'+esc(n.title)+(n.route==='tunnel'?' <span class=dim>через '+esc(n.sub)+'</span>':'')+' '+back+'</h2>'+lead(n.fs)+
      '<h3>Какие правила сюда ведут</h3><div class=scroll><table class=det><thead><tr><th scope=col>Правило</th><th scope=col class=num>Объём</th></tr></thead><tbody>'+
      [...T.values()].sort((a,b)=>b.v-a.v).map(a=>'<tr><td><button class=rl data-sel="r:'+esc(a.r.key)+'">'+esc(a.r.title)+'</button><div class=dim>'+nd(a.hs.size,'домен','домена','доменов')+'</div></td><td class=num>'+fb(a.v)+'</td></tr>').join('')+
      '</tbody></table></div><h3>Что идёт через этот канал</h3>'+rowsHtml(hostRows(n.fs),d,true,12)}
  const keep=ty==='r'?$('rbody'):null;      // карточка правила переживает опрос: редактор не теряет набранное
  el.innerHTML=h;
  if(ty==='r'){if(keep&&keep.dataset.key===id)$('rbody').replaceWith(keep);else loadRule(id)}
}
function ipBlock(ip){const x=S.ip[ip];
  if(!x)return '<p class=whyline><b>Кто это:</b> <span class=dim>узнаю через whois…</span></p>';
  if(x.error)return '<p class=whyline><b>Кто это:</b> <span class=warn>'+esc(x.error)+'</span></p>';
  const bits=[];
  if(x.asn&&x.asn!=='NA')bits.push('AS'+esc(x.asn));
  if(x.as_name)bits.push(esc(x.as_name));
  if(x.cc)bits.push('страна '+esc(x.cc));
  if(x.prefix)bits.push('префикс '+esc(x.prefix));
  if(x.registry)bits.push('реестр '+esc(x.registry));
  if(x.allocated&&x.allocated!=='NA')bits.push('блок выделен '+esc(x.allocated));
  return '<p class=whyline><b>Кто это:</b> '+(x.known?'<b>'+esc(x.known)+'</b> · ':'')+bits.join(' · ')+
    (x.ptr?' · обратное имя <code>'+esc(x.ptr)+'</code>':'')+' <span class=dim>(whois Team Cymru; спросили с ноутбука)</span></p>'}
function hostActions(n){const h=n.k;if(n.other)return '';
  if(!isDomain(h))return '<span class=dim>Это адрес без имени сайта: в список его не добавить.</span>';
  const busy=!!S.busy[h];let b='';
  if(n.fs.some(f=>f.r==='tunnel'))b+='<button class="mini act" data-act=probe data-h="'+esc(h)+'"'+(busy?' disabled':'')+'>'+ (busy?'проверяю с роутера…':'Попробовать напрямую') +'</button> ';
  if(n.fs.some(f=>f.r==='direct'&&['final','user-direct'].includes(ruleOf(f).key)))b+='<button class="mini act" data-act=tunnel data-h="'+esc(h)+'"'+(busy?' disabled':'')+'>Всегда через тоннель</button>';
  return b+'<span class=dim>Проверка напрямую ничего не меняет; пустить напрямую — только после подтверждения. Действует на новые соединения.</span>'}
function hostRows(fl){const T=new Map();
  for(const f of fl){const v=V(f);if(!v&&!(f.zero||f.hang))continue;
    const r=ruleOf(f),k=f.h+'|'+f.r+'|'+r.key;      // в таблице всегда реальные сайты, без узла «Ещё N» с карты
    let a=T.get(k);if(!a){a={host:{k:f.h},route:f.r,v:0,b:0,m:0,n:0,bps:0,zero:0,hang:0,live:0,cs:new Map(),f};T.set(k,a)}
    a.v+=v;a.b+=f.bytes;a.m+=f.recent;a.n+=f.n;a.bps+=f.bps;a.zero+=f.zero;a.hang+=f.hang;a.live+=f.live;a.cs.set(f.c,(a.cs.get(f.c)||0)+v);
    if(a.age==null||f.age<a.age)a.age=f.age;
    if(v>V(a.f))a.f=f}
  const desc=S.sort[0]==='-',key=S.sort.slice(1);
  return [...T.values()].sort((x,y)=>{
    if(key==='h')return (desc?1:-1)*x.host.k.localeCompare(y.host.k);
    if(key==='t')return (desc?1:-1)*((x.age==null?1e12:x.age)-(y.age==null?1e12:y.age));   // «-t»: свежие сверху
    return (desc?1:-1)*(y.v-x.v)})}
function nm(c,d){const x=d.clients.find(k=>k.ip===c);return x&&x.name?esc(x.name)+' <span class=dim>'+esc(c)+'</span>':esc(c)}
function stHtml(st){return '<span class="stt '+st+'">'+ico(st)+esc(ST[st][0])+'</span>'}
function clientRows(fl,d){const T=new Map();
  for(const f of fl){const a=T.get(f.c)||{c:f.c,v:0,b:0,m:0,n:0,bps:0,zero:0,hang:0,live:0};
    a.v+=V(f);a.b+=f.bytes;a.m+=f.recent;a.n+=f.n;a.bps+=f.bps;a.zero+=f.zero;a.hang+=f.hang;a.live+=f.live;T.set(f.c,a)}
  const list=[...T.values()].sort((a,b)=>b.v-a.v);
  if(!list.length)return '<p class=dim>активных соединений нет</p>';
  const max=Math.max(1,...list.map(a=>a.v));
  return '<div class=scroll><table class=det><thead><tr><th scope=col>Устройство</th><th scope=col>Состояние</th><th scope=col class=num>Объём</th></tr></thead><tbody>'+
    list.map(a=>'<tr class="row cl" data-c="'+esc(a.c)+'"><td>'+nm(a.c,d)+'</td><td>'+stHtml(stOf(a))+'</td><td class=num><span class=bar-v style="width:'+Math.max(2,Math.round(a.v/max*110))+'px"></span>'+fb(a.v)+(a.bps>200?' <span class=dim>'+fr(a.bps)+' сейчас</span>':'')+'</td></tr>').join('')+
    '</tbody></table></div>'}
function rowsHtml(list,d,who,limit){
  if(!list.length)return '<p class=dim>под текущий фильтр ничего не подходит</p>';
  const max=Math.max(1,...list.map(a=>a.v)),as=k=>S.sort===k?'ascending':S.sort==='-'+k?'descending':'none';
  let h='<div class=scroll><table class=det><thead><tr><th scope=col aria-sort="'+as('h')+'"><button class=sort data-sort=h>Куда</button></th>'+
    '<th scope=col>Как</th><th scope=col>Почему так</th><th scope=col aria-sort="'+as('t')+'"><button class=sort data-sort=t>Было</button></th>'+
    '<th scope=col class=num aria-sort="'+as('v')+'"><button class=sort data-sort=v>Объём</button> <span class=dim>'+PER[S.metric].label+'</span></th></tr></thead><tbody>';
  for(const a of list.slice(0,limit)){const f=a.f,st=stOf(a),rd=ruleOf(f),hk=a.host.k;
    h+='<tr class="row'+(S.sel==='h:'+hk?' on':'')+'" data-h="'+esc(hk)+'" data-age="'+(a.age==null?'':a.age)+'"><td class=h>'+ico(st)+'<b>'+esc(a.host.title||shortHost(hk))+'</b>'+
      (!isDomain(hk)&&hk!=='*'?'<div class=dim>'+esc(ipTag(S.ip[hk]||{})||'опознаю…')+'</div>':'')+
      (who&&a.cs.size?'<div class=dim>'+esc([...a.cs.keys()].map(c=>cname(c,d)).slice(0,3).join(', '))+(a.cs.size>3?' +'+(a.cs.size-3):'')+'</div>':'')+'</td>'+
      '<td class=how><span class="tag '+(a.route==='tunnel'?'t':'d')+'">'+(a.route==='tunnel'?'тоннель':'напрямую')+'</span><div><button class=rl data-sel="r:'+esc(rd.key)+'">'+esc(rd.title)+'</button></div></td>'+
      '<td class=why>'+whyHtml(f)+'<div class=ops>'+detBtn(hk,a.route)+actions(a)+'</div></td>'+
      '<td class=age>'+fmtAge(a.age)+'</td>'+
      '<td class=num><span class=bar-v style="width:'+Math.max(2,Math.round(a.v/max*110))+'px;background:'+(a.route==='tunnel'?C.tun:C.dir)+'"></span>'+fb(a.v)+
      (a.bps>200?'<div class=dim>'+fr(a.bps)+' сейчас</div>':'')+(st!=='ok'?'<div class="stt '+st+'">'+esc(ST[st][0])+'</div>':'')+'</td></tr>';
    if(S.open[hk])h+=detRow(f,a)}
  return h+'</tbody></table></div>'+(list.length>limit?'<p class=dim>и ещё '+(list.length-limit)+' — сузьте поиском или выберите устройство на карте</p>':'');
}
function noteHtml(h){const n=S.note[h];if(!n)return '';
  return '<div class="note'+(n.bad?' bad':'')+'">'+esc(n.msg)+
    (n.probeOk?' <button class="mini primary act" data-act=confirm data-h="'+esc(h)+'">Подтвердить: всегда напрямую</button>'+
      ' <button class="mini act" data-act=cancelprobe data-h="'+esc(h)+'">Оставить через тоннель</button>':'')+
    (n.out?' <details><summary>для отладки</summary><pre>'+esc(n.out)+'</pre></details>':'')+
    (n.tag&&!n.bad?' <button class="mini act" data-act=openlist data-tag="'+esc(n.tag)+'">Открыть список и поправить</button>'+
      ' <button class="mini" data-act=undo data-h="'+esc(h)+'">Отменить</button>':'')+'</div>'}
function actions(a){const h=a.host.k,k=ruleOf(a.f).key;let b='';
  if(h!=='*'&&isDomain(h)){
    const busy=!!S.busy[h];
    if(a.route==='tunnel')b='<button class="mini act" data-act=probe data-h="'+esc(h)+'"'+(busy?' disabled':'')+'>'+(busy?'проверяю…':'Попробовать напрямую')+'</button>';
    if(a.route==='direct'&&(k==='final'||k==='user-direct'))b='<button class="mini act" data-act=tunnel data-h="'+esc(h)+'"'+(k==='user-direct'?' data-move=1':'')+(busy?' disabled':'')+'>Всегда через тоннель</button>'}
  return b+noteHtml(h)}
function fmtAge(age){if(age==null)return '<span class=dim>—</span>';
  if(age<70)return '<span class="stt ok">сейчас</span>';
  if(age<3600)return Math.round(age/60)+' мин назад';
  if(age<86400)return Math.round(age/3600)+' ч назад';
  return Math.round(age/86400)+' д назад'}
function detBtn(h,r){return ' <button class="mini det" data-act=det data-h="'+esc(h)+'" data-r="'+esc(r||'')+'">подробности</button>'}
function detRow(f,a){const w=S.why[f.h];let lists;
  if(w===undefined)lists='<span class=dim>проверяю по спискам роутера…</span>';
  else if(w.error)lists='<span class=warn>проверить не удалось: '+esc(w.error)+'</span>';
  else lists=w.sets.length?'домен есть в списках роутера: '+w.sets.map(s=>'<b>'+esc(s.name)+'</b> <span class=dim>'+esc(s.rule)+'</span>').join('; ')+' <span class=dim>(списки '+w.age_s+' с назад)</span>':'<span class=dim>ни в одном списке роутера домена нет</span>';
  return '<tr class=sub><td colspan=4><div class=whybox><b>Для отладки.</b> Строка правила: <code>'+esc(f.why||'—')+'</code><br>'+lists+
    '<br><span class=dim>соединений сейчас '+f.n+', без ответа за период '+f.zero+', зависших '+f.hang+'; выход: '+esc(f.e)+'</span></div></td></tr>'}
function renderCand(d){
  const c1=d.cand.to_direct,c2=d.cand.to_tunnel;
  $('c1').innerHTML='<h3 style="margin-top:0">Через тоннель, хотя напрямую может работать</h3>'+
    '<p>Сайты идут через тоннель только из-за зарубежной зоны домена: явных правил для них нет, в списках блокировок они не числятся. Скорее всего, напрямую они открываются, и вывод напрямую разгружает тоннель.</p>'+
    '<p>Нажмите сайт: откроется его карточка с кнопкой «Попробовать напрямую». Панель проверит его с роутера в обход тоннеля и покажет результат; сам маршрут не изменится — пустить напрямую можно только после кнопки «Подтвердить».</p>'+
    '<p class=dim>Осторожно с сервисами, где все домены должны идти с одного внешнего адреса (вход через Google и подобные): выводите напрямую сервис целиком.</p>'+
    (c1.length?'<ul>'+c1.slice(0,8).map(a=>'<li><button class=rl data-sel="h:'+esc(a.h)+'">'+esc(shortHost(a.h))+'</button> <span class=dim>'+nd(a.clients.length,'устройство','устройства','устройств')+'</span> '+detBtn(a.h,'tunnel')+'</li>').join('')+'</ul>':'<p class=dim>за последние 10 минут таких не было</p>');
  $('c2').innerHTML='<h3 style="margin-top:0">Напрямую, но без ответа</h3>'+
    '<p>Соединения открываются напрямую и закрываются, не получив ни байта, либо висят по полминуты. Так обычно выглядит блокировка. Такие сайты стоит пустить через тоннель: кнопка «Всегда через тоннель» — в карточке сайта.</p>'+
    (c2.length?'<ul>'+c2.slice(0,8).map(a=>'<li><button class=rl data-sel="h:'+esc(a.h)+'">'+esc(shortHost(a.h))+'</button> <span class=warn>'+a.zero+' без ответа'+(a.hang?', '+a.hang+' зависли':'')+'</span> '+detBtn(a.h,'direct')+'</li>').join('')+'</ul>':'<p class=dim>за последние 10 минут таких не было</p>');
}
async function loadRule(key){let n=M.R.get(key);const box=$('rbody');if(!box)return;
  if(!n)n={k:key,tag:key,fs:[],title:{'user-tunnel':'Ваш список: в тоннель','user-direct':'Ваш список: напрямую'}[key]||key};
  const desc=RDESC[key]||'';
  if(!n.tag){box.dataset.key=key;box.innerHTML='<p>'+esc(desc||'')+'</p>';return}
  try{const r=await fetch('/rules.json?tag='+encodeURIComponent(n.tag),{cache:'no-store'});const j=await r.json();
    if(S.sel!=='r:'+key||!$('rbody'))return;
    box.dataset.key=key;
    let h='<p>'+esc(desc)+'</p>';
    if(j.editable){h+='<p class=dim>'+j.count+' '+plural(j.count,'домен','домена','доменов')+' в списке.</p><div id=ed>'+
      j.groups.map((g,i)=>'<label class=grp>Группа '+(i+1)+' <span class=dim>'+g.length+' '+plural(g.length,'домен','домена','доменов')+'</span>'+
      '<textarea class=ta spellcheck=false rows='+Math.min(14,Math.max(3,g.length))+'>'+esc(g.join('\n'))+'</textarea></label>').join('')+
      '<p><button class="mini act" data-act=save data-tag="'+esc(j.tag)+'">Сохранить и применить</button> <span class=dim>по домену в строке; пустые строки и повторы убираются</span> <span id=eres></span></p>'+
      '<p class=dim>Файл <code>'+esc(j.file)+'</code>; на роутер уходит инструментом <code>push-ruleset.py '+esc(j.tag)+'</code> без перезапуска VPN.</p></div>'}
    else{h+='<p class=dim>'+(j.count!=null?j.count+' '+plural(j.count,'домен','домена','доменов'):'')+(j.source?' · источник: '+esc(String(j.source)):'')+'</p>';
      if(j.owner==='router')h+='<p class=dim>Этим списком ведает сам роутер: добавляет и убирает домены по результатам своих проверок. Править руками не нужно.</p>';
      else if(j.owner==='external')h+='<p class=dim>Внешний список: обновляется пересборкой (build-rulesets.py), вручную не правится.</p>';
      if(j.groups.length)h+='<details><summary>что внутри</summary><pre class=pop>'+esc(j.groups.map(g=>g.join('\n')).join('\n'))+'</pre></details>'}
    box.innerHTML=h;
  }catch(e){box.innerHTML='<p class=warn>не удалось прочитать список: '+esc(e.message)+'</p>'}}
async function askWhy(items){const need=items.filter(i=>isDomain(i.h)&&S.why[i.h]===undefined&&!PEND[i.h]);if(!need.length)return;
  need.forEach(i=>{PEND[i.h]=1});
  try{const r=await fetch('/why?items='+encodeURIComponent(need.map(i=>i.r+':'+i.h).join(',')),{cache:'no-store'});const j=await r.json();
    for(const i of need){S.why[i.h]=j.items&&j.items[i.h]||{error:'нет ответа',sets:[]};delete PEND[i.h]}}
  catch(e){need.forEach(i=>{delete PEND[i.h]})}
  if(cur)render(cur)}
function queueWhy(){if(!cur)return;const need=new Map();
  for(const f of cur.flows){
    if(!isDomain(f.h)){if(!f.exact&&S.why[f.h]===undefined)S.why[f.h]={error:'адрес без имени сайта',sets:[]};continue}
    if(f.exact||S.why[f.h]!==undefined||PEND[f.h])continue;
    if(!need.has(f.h))need.set(f.h,{h:f.h,r:f.r});
    if(need.size>=24)break}
  askWhy([...need.values()])}
async function post(o, timeoutMs){
  const ctrl=timeoutMs?new AbortController():null;
  const timer=ctrl?setTimeout(()=>ctrl.abort(), timeoutMs):0;
  try{
    const r=await fetch('/rules-edit',{method:'POST',body:new URLSearchParams(Object.assign({csrf:CSRF},o)),signal:ctrl?ctrl.signal:undefined});
    const txt=await r.text();
    try{return JSON.parse(txt)}catch(e){return {ok:false,msg:r.status===403?'Страница устарела — обновите её (F5).':'Панель ответила неожиданно: '+txt.slice(0,160)}}
  }catch(e){
    if(e&&e.name==='AbortError')return {ok:false,msg:'Роутер не ответил за '+Math.round(timeoutMs/1000)+' с — проверка прервана, маршрут не менялся'};
    throw e;
  }finally{if(timer)clearTimeout(timer)}
}
async function act(b){const what=b.dataset.act,h=b.dataset.h;
  if(what==='det'){S.open[h]=!S.open[h];if(S.open[h])askWhy([{h,r:b.dataset.r}]);if(cur)renderDetail(cur);return}
  if(what==='save'){const areas=[...document.querySelectorAll('#ed textarea')];b.disabled=true;b.textContent='применяю…';let r;
    try{r=await post({do:'save',tag:b.dataset.tag,groups:JSON.stringify(areas.map(t=>t.value.split('\n')))})}
    catch(e){r={ok:false,msg:'Панель не смогла сохранить: '+e.message}}
    const er=$('eres');if(er)er.innerHTML='<span class="'+(r.ok?'okmsg':'warn')+'">'+esc(r.msg||r.error||'')+'</span>'+(r.out?' <details><summary>для отладки</summary><pre>'+esc(r.out)+'</pre></details>':'');
    b.disabled=false;b.textContent='Сохранить и применить';S.why={};if(cur)queueWhy();return}
  if(S.busy[h])return;
  if(what==='cancelprobe'){delete S.note[h];if(cur)render(cur);return}
  S.busy[h]=1;b.disabled=true;b.textContent=what==='probe'?'проверяю с роутера…':'применяю…';
  try{
    if(what==='undo'){const n=S.note[h];await post({do:'undo',tag:n.tag,back:n.back||'',host:h});delete S.note[h]}
    else if(what==='tunnel'){const r=await post({do:b.dataset.move?'move':'add',tag:'user-tunnel',host:h});
      S.note[h]=r.ok?{tag:'user-tunnel',back:b.dataset.move?'user-direct':'',msg:'Готово и уже применено на роутере: домен в вашем списке «всегда через тоннель». Новые соединения пойдут через тоннель'+(r.changed===false?' (домен уже был в списке)':'')+'. Проверить и поправить — кнопка «Открыть список»',out:r.out}
        :{bad:1,msg:'Не получилось: '+(r.error||r.msg),out:r.out}}
    else if(what==='probe'){
      S.note[h]={msg:'Проверяю напрямую с роутера (до ~5 с)…'};
      if(cur)render(cur);
      const p=await post({do:'probe',host:h},12000);
      if(!p.ok)S.note[h]={bad:1,msg:(p.msg||p.error||'Не удалось проверить напрямую')+' — оставляю через тоннель',out:p.out};
      else{
        let k='';try{const f=cur&&cur.flows&&cur.flows.find(x=>x.h===h);if(f)k=ruleOf(f).key}catch(e){}
        S.note[h]={probeOk:1,move:k==='user-tunnel',msg:p.msg+'. Маршрут пока не изменён: чтобы пустить домен всегда напрямую, подтвердите действие',out:p.out};
      }}
    else if(what==='confirm'){
      const n=S.note[h]||{};
      const r=await post(n.move?{do:'move',tag:'user-direct',host:h}:{do:'add',tag:'user-direct',host:h}, 60000);
      S.note[h]=r.ok?{tag:'user-direct',back:n.move?'user-tunnel':'',msg:'Готово и уже применено на роутере: домен в вашем списке «всегда напрямую». Новые соединения пойдут напрямую'+(r.changed===false?' (домен уже был в списке)':'')+'. Проверить и поправить — кнопка «Открыть список»',out:r.out}
        :{bad:1,msg:'Не получилось: '+(r.error||r.msg),out:r.out};
    }
    else if(what==='openlist'){select('r:'+b.dataset.tag);setTimeout(()=>{const el=$('rbody')||$('detail');if(el)el.scrollIntoView({behavior:'smooth',block:'start'})},450);return}
  }catch(e){S.note[h]={bad:1,msg:'Панель не смогла выполнить действие: '+e.message}}
  S.busy[h]=0;S.why={};if(cur){render(cur);queueWhy();queueIp()}}
function select(k){S.sel=k||null;if(cur)render(cur)}
function showTip(html,x,y){const t=$('tt');t.innerHTML=html;t.hidden=false;const r=t.getBoundingClientRect();
  t.style.left=Math.max(8,Math.min(x+16,innerWidth-r.width-8))+'px';t.style.top=(y+18+r.height>innerHeight-8?y-r.height-14:y+18)+'px'}
function hideTip(){$('tt').hidden=true}
function paint(){document.querySelectorAll('[data-f]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.f===S.flt)));
  document.querySelectorAll('[data-m]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.m===S.metric)));
  const ab=document.querySelector('[data-a=all]');if(ab)ab.setAttribute('aria-pressed',String(S.all));
  $('reset').hidden=!(S.sel||S.q||S.flt!=='all')}
document.addEventListener('click',async e=>{
  const b=e.target.closest('button');
  if(b&&b.dataset.act){await act(b);return}
  if(b&&b.dataset.f){S.flt=b.dataset.f;S.sel=null;if(cur)render(cur);return}
  if(b&&b.dataset.a==='all'){S.all=!S.all;if(cur)render(cur);return}
  if(b&&b.dataset.m){S.metric=b.dataset.m;if(cur)render(cur);return}
  if(b&&b.dataset.sort){S.sort=S.sort==='-'+b.dataset.sort?b.dataset.sort:'-'+b.dataset.sort;if(cur)renderDetail(cur);return}
  if(b&&b.id==='reset'){S.sel=null;S.q='';S.flt='all';$('q').value='';if(cur)render(cur);return}
  if(b&&b.dataset.sel!==undefined){select(b.dataset.sel);return}
  const nd=e.target.closest('.node');
  if(nd&&nd.dataset.k==='h:*'){S.all=true;if(cur)render(cur);return}   // клик по «Ещё N доменов» разворачивает карту
  if(nd&&nd.dataset.k){select(nd.dataset.k);return}
  const tr=e.target.closest('tr[data-c]');if(tr)select('c:'+tr.dataset.c)});
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'){HOV=null;hideTip();hl();if(S.sel)select(null);return}
  if((e.key==='Enter'||e.key===' ')&&e.target.classList&&e.target.classList.contains('node')){e.preventDefault();
    if(e.target.dataset.k==='h:*'){S.all=true;if(cur)render(cur)}else select(e.target.dataset.k)}});
$('map').addEventListener('pointermove',e=>{const g=e.target.closest('[data-tip]');
  if(!g){if(HOV){HOV=null;hideTip();hl()}return}
  showTip(g.getAttribute('data-tip'),e.clientX,e.clientY);const k=g.dataset.k||null;if(k!==HOV){HOV=k;hl()}});
$('map').addEventListener('pointerleave',()=>{HOV=null;hideTip();hl()});
$('map').addEventListener('focusin',e=>{const g=e.target.closest('.node');if(!g)return;HOV=g.dataset.k;hl();const r=g.getBoundingClientRect();showTip(g.getAttribute('data-tip'),r.left,r.bottom-24)});
$('map').addEventListener('focusout',()=>{HOV=null;hideTip();hl()});
let qt=0,rt=0;
$('q').addEventListener('input',()=>{clearTimeout(qt);qt=setTimeout(()=>{S.q=$('q').value.trim();if(cur)render(cur)},160)});
addEventListener('resize',()=>{clearTimeout(rt);rt=setTimeout(()=>{if(cur)render(cur)},150)});
async function askIp(items){const need=items.filter(ip=>!S.ip[ip]&&!S.ipq[ip]);if(!need.length)return;
  need.forEach(ip=>{S.ipq[ip]=1});
  try{const r=await fetch('/ipinfo?ips='+encodeURIComponent(need.join(',')),{cache:'no-store'});const j=await r.json();
    for(const ip of need)S.ip[ip]=(j.items&&j.items[ip])||{error:'нет ответа'}}
  catch(e){need.forEach(ip=>{S.ip[ip]={error:'панель не ответила'}})}
  need.forEach(ip=>{delete S.ipq[ip]});
  if(cur)render(cur)}
function queueIp(){if(!cur)return;const need=[],RE=/^\d+(\.\d+){3}$/;
  for(const f of cur.flows){if(RE.test(f.h)&&!S.ip[f.h]&&!S.ipq[f.h]&&!need.includes(f.h))need.push(f.h);
    if(need.length>=16)break}
  askIp(need)}
async function poll(){try{const r=await fetch('/traffic.json',{cache:'no-store'});if(!r.ok)throw new Error('HTTP '+r.status);
    const d=await r.json();if(d.token)CSRF=d.token;render(d);queueWhy();queueIp()}
  catch(e){$('st').innerHTML='<span class=warn>панель не отвечает</span> '+esc(e.message)}}
paint();poll();setInterval(poll,5000);
'''


TRAFFIC_CSS = (
    ".toolbar{display:flex;flex-wrap:wrap;gap:10px 14px;align-items:center;margin:8px 0 14px}"
    ".seg{display:inline-flex;gap:2px;padding:3px;border:1px solid #3a4a58;border-radius:999px;background:#17212b}"
    ".seg button{min-height:0;padding:6px 13px;border:0;border-radius:999px;background:transparent;color:#c2ced8;font-size:14px}"
    ".seg button:hover{background:#23313d}.seg button[aria-pressed=true]{background:#276b56;color:#fff}"
    ".seg button:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid #5aa9e6;outline-offset:2px}"
    "input[type=search]{padding:7px 12px;min-width:230px;max-width:100%}#reset[hidden]{display:none}"
    ".segbtn{border:1px solid #3a4a58;border-radius:999px;background:#17212b;color:#c2ced8;min-height:34px;padding:6px 14px}"
    ".segbtn:hover{background:#23313d}.segbtn[aria-pressed=true]{background:#276b56;color:#fff;border-color:#347e67}"
    ".mapc{padding:14px 16px 10px}"
    ".splitbar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:#22303c;margin:2px 0 6px}"
    ".splitbar .stun{background:#2f9e77}.splitbar .sdir{background:#d69a3a}"
    ".sleg{display:flex;flex-wrap:wrap;gap:4px 18px;font-size:13.5px;margin-bottom:4px}"
    ".sw{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px;vertical-align:-1px}"
    ".sw.tun{background:#2f9e77}.sw.dir{background:#d69a3a}"
    "#map{display:block}#map text{font-family:inherit;font-size:13px;fill:#dce4eb}"
    "#map .l1{font-weight:600}#map .l2,#map .t2,#map .gt3{font-size:12px;fill:#9baab7}"
    "#map .l3{font-size:12px;fill:#f2d080;font-weight:600}#map .gt1{font-size:15px;font-weight:700}"
    "#map .colh{font-size:12px;fill:#9baab7}#map .gh{font-size:11.5px;fill:#7fe0c0;font-weight:700}"
    "#map .t1,#map .t2,#map .gt1,#map .gt2,#map .gt3,#map .gh{paint-order:stroke;stroke:#141c25;stroke-width:3.5px;"
    "stroke-linejoin:round}"
    "#map .node{cursor:pointer;outline:none}#map .node .hit{fill:transparent}"
    "#map .node.cl .bar{fill:#5c7080}#map .node.ru .bar,#map .node.gate .bar{fill:#d69a3a}"
    "#map .node.ru.tun .bar,#map .node.gate.tun .bar{fill:#2f9e77}"
    "#map .node:focus-visible .bar,#map .node[aria-pressed=true] .bar{stroke:#e5ebf1;stroke-width:1.5}"
    "#map .lk{transition:opacity .25s}#map .lk .link{stroke:none}"
    "main .dim{color:#9baab7}"
    "#map .lk.tun .link{fill:#2f9e77;fill-opacity:.30}#map .lk.dir .link{fill:#d69a3a;fill-opacity:.44}"
    "#map .flow{fill:none;stroke-width:2.2;stroke-linecap:round;stroke-dasharray:.5 13}"
    "#map .tun .flow{stroke:#b4f0dc}#map .dir .flow{stroke:#f2c27a}"
    "#map .fl1{animation:tflow 2.6s linear infinite}#map .fl2{animation:tflow 1.3s linear infinite}"
    "#map .fl3{animation:tflow .55s linear infinite}@keyframes tflow{to{stroke-dashoffset:-13.5}}"
    "@media(prefers-reduced-motion:reduce){#map .flow{display:none}#map .lk{transition:none}}"
    "#tt{position:fixed;z-index:9;max-width:340px;background:#1c2a36;color:#e5ebf1;padding:9px 12px;border-radius:10px;"
    "border:1px solid #3a4a58;font-size:13px;line-height:1.45;pointer-events:none;box-shadow:0 10px 28px #00000066}"
    "#tt .dim{color:#9baab7}#tt .warn{color:#ffd36c}"
    "#detail h3{font-size:15px;margin:18px 0 6px}.lead{margin:4px 0 10px}.whyline,.aline{margin:6px 0}"
    "table.det{width:100%;font-size:14px}table.det td,table.det th{vertical-align:top}"
    "table.det td.h{white-space:normal;min-width:170px;max-width:300px;word-break:break-all}"
    "table.det td.how{white-space:nowrap}table.det td.why{white-space:normal;min-width:220px}table.det td.num{white-space:nowrap}"
    "tr.row.on{background:#1b302b}"
    "th button.sort{background:none;border:0;padding:0;min-height:0;font:inherit;font-weight:600;color:#b7c8d3;"
    "text-decoration:underline dotted}"
    ".ops{margin-top:5px;display:flex;flex-wrap:wrap;gap:6px;align-items:center}"
    "button.mini{min-height:0;font-size:12.5px;padding:4px 10px}button.mini[disabled]{opacity:.55;cursor:wait}.primary{background:#276b56;border-color:#347e67;color:#fff}.primary:hover{background:#31836a}"
    "button.rl{background:none;border:0;padding:0;min-height:0;font:inherit;font-size:inherit;color:#8ac8ba;"
    "text-decoration:underline;text-underline-offset:2px}button.rl:hover{color:#b4e6d9}"
    ".stt{white-space:nowrap;font-size:13px}.stt.ok{color:#9be0b6}.stt.bad,.stt.mixed{color:#f2d080;font-weight:600}"
    ".stt.new{color:#9baab7}"
    ".bar-v{display:inline-block;height:8px;border-radius:4px;background:#4a5b6a;vertical-align:1px;margin-right:8px}"
    ".note{font-size:13.5px;color:#9be0b6}.note.bad{color:#ffaaa5}.okmsg{color:#9be0b6;font-weight:600}"
    ".whybox{font-size:13px;color:#c2ced8;background:#19232d;border:1px solid #2c3945;border-radius:9px;padding:8px 10px;margin:6px 0}"
    ".grp{display:block;margin:8px 0}.ta{display:block;width:100%;box-sizing:border-box;margin-top:4px;"
    "font:13px/1.45 ui-monospace,Consolas,monospace}"
    ".cgrid{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:12px}"
    ".cgrid ul{padding-left:20px;margin:6px 0}.cgrid li{margin:5px 0}"
    "pre.pop{white-space:pre-wrap;word-break:break-all;font-size:12px;max-height:260px;overflow:auto;"
    "background:#111922;color:#dce4eb;padding:8px;border:1px solid #2c3945;border-radius:8px}"
    "@media(max-width:860px){.cgrid{grid-template-columns:1fr}input[type=search]{min-width:0;width:100%}}"
)


def traffic_page():
    """Страница /traffic: живая карта «устройство → правило → канал → сайт» (16.12).
    Слева устройства, затем какое правило отправило трафик, канал (тоннель или напрямую), сайты.
    Данные — /traffic.json раз в 5 с; объяснения простым языком, техника — в «подробностях»."""
    body = [
        "<!doctype html><meta charset=utf-8><title>Карта трафика</title>",
        "<style>" + TRAFFIC_CSS + "</style>",
        "<main>", pg_nav("/traffic"),
        "<div class=pg-head><h1>Карта трафика</h1><a href=/conns>все соединения списком →</a></div>",
        "<div class=pg-sub style=\"margin-bottom:0\">Устройства → правило → канал → сайты</div>",
        "<p class=dim style=\"margin-top:0\">Кто из устройств куда отправляет данные, по какому правилу "
        "и почему через тоннель или напрямую</p>",
        "<div class=st id=st aria-live=polite>загружаю…</div>",
        "<div class=toolbar>",
        "<div class=seg role=group aria-label=\"Показывать маршрут\">",
        "<button type=button data-f=all aria-pressed=true>Все</button>",
        "<button type=button data-f=tunnel aria-pressed=false>Тоннель</button>",
        "<button type=button data-f=direct aria-pressed=false>Напрямую</button></div>",
        "<div class=seg role=group aria-label=\"За какой период считать объём\">",
        "<button type=button data-m=min aria-pressed=false>Минута</button>",
        "<button type=button data-m=win aria-pressed=true>10 минут</button>",
        "<button type=button data-m=h1 aria-pressed=false>Час</button>",
        "<button type=button data-m=h6 aria-pressed=false>6 часов</button>",
        "<button type=button data-m=d1 aria-pressed=false>Сутки</button></div>",
        "<button type=button class=\"mini segbtn\" data-a=all aria-pressed=false title=\"Показать на карте все сайты, без свёртки в «Ещё N доменов»\">Все сайты</button>",
        "<input id=q type=search placeholder=\"Найти устройство или сайт\" autocomplete=off "
        "aria-label=\"Поиск по устройствам и сайтам\">",
        "<button type=button class=\"mini\" id=reset hidden>Сбросить</button></div>",
        "<div class=\"card mapc\"><div id=split class=split></div><div id=mapbox>",
        "<svg id=map width=100% role=img aria-labelledby=mt md><title id=mt>Карта трафика</title>",
        "<desc id=md></desc><g id=heads></g><g id=gl></g><g id=gn></g></svg></div></div>",
        "<section class=card id=detail></section>",
        "<h2>Что стоит проверить</h2>",
        "<div class=cgrid><section class=card id=c1></section><section class=card id=c2></section></div>",
        "<p class=dim>Как читать карту. Слева — устройства вашей сети, затем — какое правило отправило "
        "трафик этим путём, потом канал (тоннель или напрямую), справа — сайты. Толщина ленты показывает, "
        "сколько данных прошло за выбранный период; бегущие точки — трафик, который идёт прямо сейчас. "
        "Галочка у сайта — данные идут, предупреждение — соединения закрываются без ответа. Наведите на "
        "ленту или узел, чтобы увидеть подробности; нажмите, чтобы подсветить только связанные пути. "
        "Цифры — нижняя оценка: соединения, закрывшиеся между замерами (раз в 5 секунд), не учитываются. "
        "Все диапазоны, включая час и сутки, живут в памяти панели: после её перезапуска отсчёт начинается заново "
        "(сколько накоплено — написано справа в строке состояния).</p></main>",
        "<div id=tt role=tooltip hidden></div>",
        "<script>let CSRF=", json.dumps(ACTION_TOKEN), ";\n", TRAFFIC_JS, "</script></html>",
    ]
    return "\n".join(style_secondary_page(body))

def _parse_domain_sections(lines):
    target, res = None, {}
    for ln in lines:
        if ln.startswith("-- "):
            target = ln[3:].strip()
            res.setdefault(target, [])
        elif ln and target:
            res[target].append(ln)
    return res


def lists_page(run):
    """Страница /lists: живое состояние списков, «масок» обхода и размеров правил."""
    sh = r'''
echo "###TUNIPS###"
nft list set ip vpnredir tunnel_ips 2>/dev/null | tr ',' '\n' | sed -n 's/^[[:space:]]*\([0-9.]*\) timeout \([0-9]*\)s expires \([0-9]*\)s.*/\1|\3|\2/p' | head -n 40
echo "###LEARNED###"
for f in /etc/sing-box/rulesets/learned-tunnel.json /etc/sing-box/rulesets/learned-direct.json; do
  echo "-- $(basename "$f")"; grep -o '"[a-z0-9.-]*\.[a-z]*"' "$f" 2>/dev/null | tr -d '"' | sort -u | head -n 25
done
echo "###USER###"
for f in /etc/sing-box/rulesets/user-tunnel.json /etc/sing-box/rulesets/user-direct.json; do
  echo "-- $(basename "$f")"; grep -o '"[a-z0-9.-]*\.[a-z]*"' "$f" 2>/dev/null | tr -d '"' | sort -u | head -n 40
done
echo "###DNSPOOL###"
cat /opt/etc/dns-pool-state 2>/dev/null | awk '{print "pool_cur=" $1}'
cat /opt/etc/dns-pool-doh-state 2>/dev/null | awk '{print "doh_cur=" $1}'
echo "###RSIZE###"
for f in /etc/sing-box/rulesets/*.srs /etc/sing-box/rulesets/*.json; do
  [ -f "$f" ] && echo "size $(basename "$f") $(wc -c < "$f")"
done
echo "###END###"
'''
    out = _run_text(run(sh, timeout=25))
    sec = parse_sections(out)
    h = html.escape

    tunips = []
    for ln in sec.get("TUNIPS", []):
        p = ln.split("|")
        if len(p) == 3:
            rem_m = re.search(r"(\d+)", p[1])
            try:
                total = int(p[2])
            except ValueError:
                total = 0
            tunips.append({"ip": p[0], "rem": int(rem_m.group(1)) if rem_m else 0, "total": total})
    learned = _parse_domain_sections(sec.get("LEARNED", []))
    user = _parse_domain_sections(sec.get("USER", []))
    dnspool = kv(sec.get("DNSPOOL", []))
    rsizes = []
    for ln in sec.get("RSIZE", []):
        p = ln.split()
        if len(p) == 3 and p[0] == "size":
            try:
                rsizes.append((p[1], int(p[2])))
            except ValueError:
                pass
    rsizes.sort(key=lambda x: -x[1])

    learned_tun = learned.get("learned-tunnel.json", [])
    learned_dir = learned.get("learned-direct.json", [])
    user_tun = user.get("user-tunnel.json", [])
    user_dir = user.get("user-direct.json", [])
    body = ["<!doctype html><meta charset=utf-8><title>Правила и списки</title>", "<style></style>"]
    body = style_secondary_page(body)
    body.extend([
        pg_nav("/lists"),
        '<div class=pg-head><h1>Правила и «маски» обхода</h1></div>',
        '<p class=pg-sub>Живое состояние: что сейчас реально действует на роутере и сколько занимают правила.</p>',
        tiles_html([
            ("IP в обходе", len(tunips), "утащены в тоннель рефлексом"),
            ("Выучено → тоннель", len(learned_tun), "learned-tunnel.json"),
            ("Выучено → напрямую", len(learned_dir), "learned-direct.json"),
            ("Владелец → тоннель", len(user_tun), "user-tunnel.json"),
            ("Владелец → напрямую", len(user_dir), "user-direct.json"),
        ]),
        '<section class=card><h2 style="margin-top:0">Рефлекс sb-fallback: адреса, временно уведённые в тоннель</h2>',
    ])
    if tunips:
        body.append('<div class=legend><span><i class=dot style="background:#48a877"></i>запас времени большой</span>'
                    '<span><i class=dot style="background:#d69a3a"></i>меньше половины</span>'
                    '<span><i class=dot style="background:#e06666"></i>скоро истечёт</span></div>')
        for item in tunips:
            rem, total = item["rem"], item["total"]
            pct = max(0.0, min(100.0, rem * 100.0 / total)) if total > 0 else 0.0
            cls = "bad" if pct < 20 else ("warn" if pct < 50 else "ok")
            color = {"ok": "#48a877", "warn": "#d69a3a", "bad": "#e06666"}[cls]
            body.append(f'<div class=bar-row><span class=bn><b>{h(item["ip"])}</b></span>'
                        f'<div class=meter-line><i style="width:{pct:.1f}%;background:{color}"></i></div>'
                        f'<span class=bv><span class="pill {cls}">{rem} с</span> из {total} с</span></div>')
    else:
        body.append('<p class=dim>Множество пусто — прямой путь здоров.</p>')
    body.append('</section>')

    sections = [
        ("sb-learn: выучено «в тоннель»", "learned-tunnel.json", learned_tun, "ok",
         "Эти домены автоматически признаны заблокированными и идут через VPN."),
        ("sb-learn: выучено «напрямую»", "learned-direct.json", learned_dir, "",
         "Эти домены автоматически вернулись на прямой маршрут."),
        ("Ваш список: всегда через тоннель", "user-tunnel.json", user_tun, "ok",
         "Ручной выбор владельца — приоритет выше автообучения."),
        ("Ваш список: всегда напрямую", "user-direct.json", user_dir, "",
         "Ручной выбор владельца — всегда мимо VPN."),
    ]
    for title, filename, items, cls, hint in sections:
        chips = "".join(f'<span class="chip {cls}">{h(x)}</span>' for x in items) if items else '<span class=dim>пусто</span>'
        opened = " open" if len(items) <= 12 else ""
        body.append(
            f'<details class="card list-details"{opened}><summary>{h(title)} '
            f'<span class="pill {"ok" if cls == "ok" else "info"}">{len(items)}</span> '
            f'<span class=dim style="font-weight:400;font-size:11.5px">{h(filename)} · {h(hint)}</span></summary>'
            f'<div class="chips" style="margin-top:9px">{chips}</div></details>')

    body.append('<div class=grid-cards><section class=node-card><div class=top><span class=node-name>DNS-пул</span>'
                f'<span class="pill info">{h(dnspool.get("pool_cur", "?"))}</span></div>'
                '<div class=node-sub>Текущий локальный plain-DNS для .ru, нод и игр. Ротирует dns-pool.sh.</div></section>'
                '<section class=node-card><div class=top><span class=node-name>doh-direct</span>'
                f'<span class="pill info">{h(dnspool.get("doh_cur", "?"))}</span></div>'
                '<div class=node-sub>Резервный зарубежный DoH для сайтов, которые не должны идти через туннель.</div></section></div>')
    body.append('<p class=dim>remote-doh — заблокированные сайты через туннель; .ru — локальный пул.</p>')

    body.append('<section class=card><h2 style="margin-top:0">Размеры rule-set\'ов</h2>')
    if rsizes:
        mx = max(v for _, v in rsizes) or 1
        body.append('<div class=legend><span>Длина полосы — размер файла относительно самого большого</span></div><div class=bars-grid>')
        for name, size in rsizes:
            pct = max(1.0, size * 100.0 / mx)
            color = "#48a877" if name.endswith(".srs") else "#6aa7e8"
            body.append(f'<div class=bar-row><span class=bn>{h(name)}</span>'
                        f'<div class=meter-line><i style="width:{pct:.1f}%;background:{color}"></i></div>'
                        f'<span class=bv>{fmt_bytes(size)}</span></div>')
        body.append('</div><p class=dim style="margin-bottom:0">Зелёные — скомпилированные .srs для ядра, синие — исходные .json.</p>')
    else:
        body.append('<p class=dim>Размеры rule-set\'ов не получены.</p>')
    body.append('</section></main>')
    return "\n".join(body)


def rotations_page(run, probe=False, latency=None):
    """Страница /rotations: ротации ключей/адресов, пинг и доступность серверов подписок."""
    sh = r'''
echo "###LEDGER###"
awk -F'|' '$1=="T"{print "T|" $2 "|" $3 "|" $4 "|" $5 "|" $6} $1=="G"{print "G|" $2 "|" $3}' /etc/sing-box/sub-rotate.state 2>/dev/null
echo "###INV###"
awk -F'|' '{print $1 "|" $2 "|" $3 "|" $4 "|" $5 "|" $6}' /etc/sing-box/sub-sync.state 2>/dev/null
echo "###FEED###"
grep -E '\[ROTATE\]|\[SUBSYNC\]' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 25
echo "###END###"
'''
    out = _run_text(run(sh, timeout=20))
    sec = parse_sections(out)
    h = html.escape
    ledger, gen, inv = [], None, {}
    for ln in sec.get("LEDGER", []):
        p = ln.split("|")
        if p and p[0] == "G" and len(p) >= 3:
            gen = {"n": p[1], "ts": fmt_ts_unix(p[2])}
        elif p and p[0] == "T" and len(p) >= 4:
            ledger.append({"tag": p[1], "status": p[2], "ts": p[3],
                           "cooldown": p[4] if len(p) > 4 else "0",
                           "note": p[5] if len(p) > 5 else ""})
    for ln in sec.get("INV", []):
        p = (ln.split("|") + ["", "", "", "", "", ""])[:6]
        prov, name, proto, addr, port, sni = p
        inv.setdefault(prov, []).append({"prov": prov, "name": unquote(name), "proto": proto, "addr": addr,
                                         "port": port or "443", "sni": sni})
    all_items = [it for items in inv.values() for it in items]
    if probe:
        maybe_refresh_latency(run, all_items)
    lat = latency if latency is not None else latency_snapshot()["map"]
    status_cls = {"ok": "ok", "stale": "warn", "unverified": "warn", "failed": "bad"}
    ok_n = sum(1 for r in ledger if r["status"] == "ok")
    bad_n = sum(1 for r in ledger if r["status"] not in ("ok", "stale", "unverified"))
    inv_total = sum(len(v) for v in inv.values())
    cnt_all = latency_counts(all_items, lat)
    ping_tile_val = (f'{cnt_all["ok"]} / {cnt_all["ok"] + cnt_all["dead"]}'
                     if cnt_all["ok"] + cnt_all["dead"] else "измеряю…")
    ping_tile_sub = (f'средний отклик {cnt_all["avg"]} мс' if cnt_all["ok"]
                     else ("нет отклика" if cnt_all["dead"] else "замеряю TCP-отклик"))

    body = ["<!doctype html><meta charset=utf-8><title>Подписки и ротации</title>", "<style></style>"]
    body = style_secondary_page(body)
    body.extend([
        pg_nav("/rotations"),
        '<div class=pg-head><h1>Подписки и ротации</h1></div>',
        '<p class=pg-sub>Что происходит с ключами и адресами подписок; у серверов — примерный TCP-отклик (пинг) с роутера.</p>',
        tiles_html([
            ("Поколение", f'№{gen["n"]}' if gen else "—", gen["ts"] if gen else "нет записи"),
            ("Записей ротатора", len(ledger), f'ok: {ok_n} · проблемных: {bad_n}'),
            ("Серверов в подписках", inv_total, "тот же список, что отдаёт Happ"),
            ("Отвечают по пингу", ping_tile_val, ping_tile_sub),
        ]),
    ])
    if ledger:
        order = {"ok": 2, "stale": 1, "unverified": 1}
        stale_n = sum(1 for r in ledger if r["status"] in ("stale", "unverified"))
        body.append(
            f'<details class="card ledger-card"><summary>Ledger ротатора '
            f'<span class="pill info">{len(ledger)} записей</span> '
            f'<span class="pill ok">{ok_n} ok</span>'
            + (f' <span class="pill warn">{stale_n} требуют внимания</span>' if stale_n else "")
            + (f' <span class="pill bad">{bad_n} ошибок</span>' if bad_n else "")
            + ' <span class=dim style="font-weight:400;font-size:12.5px">sub-rotate.state</span></summary>'
            '<div class=ledger-grid>')
        for r in sorted(ledger, key=lambda x: (order.get(x["status"], 0), x["tag"])):
            cls = status_cls.get(r["status"], "warn")
            label = {"ok": "ok", "stale": "устарело", "failed": "ошибка", "unverified": "не проверено"}.get(r["status"], r["status"])
            cd = str(r.get("cooldown", "0") or "0")
            title = r["tag"] + (" · " + r.get("note", "") if r.get("note") else "")
            extra = ""
            if cd.isdigit() and int(cd) > 0:
                extra = f' <span class="pill warn">до {h(fmt_ts_unix(cd))}</span>'
            body.append(
                f'<div class=ledger-row title="{h(title)}"><span class=ledger-tag>{h(r["tag"])}</span>'
                f'<span class="pill {cls}">{h(label)}</span>{extra}'
                f'<span class=ledger-date>{h(fmt_ts_unix(r.get("ts", "")))}</span></div>')
        body.append('</div></details>')
    else:
        body.append('<p class=dim>Записей ротатора нет.</p>')

    used = {"provb": "в конфиге есть мостовые маршруты и нода в пуле",
            "provc": "часть вариантов используется в пуле auto",
            "prova": "есть прямые маршруты -sb и мостовые @xr"}
    body.append('<h2>Инвентарь подписок: пинг и доступность серверов</h2>')
    body.append('<p class=dim>Пинг — примерный TCP-отклик с роутера (один лёгкий запрос на сервер, кэш 15 мин): '
                'prova/provc напрямую через WAN, provb — по реальному IP+SNI через локальный прокси, потому что прямой путь '
                'к её IP с WAN-провайдера не отвечает, а через наш тоннель provb доступна. '
                'В пул auto включаются только проверенные governor\'ом ноды.</p>')
    for prov in ("prova", "provc", "provb"):
        items = inv.get(prov, [])
        if not items:
            continue
        cnt = latency_counts(items, lat)
        total = len(items) or 1
        if cnt["pending"] and not cnt["ok"]:
            scls, stext = "info", "измеряю…"
        elif cnt["ok"]:
            scls = "ok" if not cnt["dead"] and not cnt["pending"] else "warn"
            stext = f'{cnt["ok"]} отвечают · ср. {cnt["avg"]} мс'
        elif cnt["dead"]:
            scls, stext = "bad", "не отвечают"
        else:
            scls, stext = "info", "нет данных"
        segs = [("ok", cnt["ok"], "#48a877"), ("dead", cnt["dead"], "#e06666"),
                ("pending", cnt["pending"], "#6aa7e8"), ("stub", cnt["stub"], "#33424f")]
        meter = "".join(f'<i data-seg="{key}" style="width:{n * 100.0 / total:.2f}%;background:{color}"></i>'
                        for key, n, color in segs)
        legend = "".join(f'<span><i class=dot style="background:{color}"></i>'
                         f'<span data-cnt="{key}" data-label="{label}">{label} {cnt[key]}</span></span>'
                         for key, _, color, label in (
                             ("ok", 0, "#48a877", "отвечают"), ("dead", 0, "#e06666", "не отвечают"),
                             ("pending", 0, "#6aa7e8", "измеряю…"), ("stub", 0, "#33424f", "заглушки")))
        cards = []
        for it in items:
            key, _ = latency_target_for(it)
            if key:
                cls, text, width, color = latency_pill(lat.get(key))
                pill = f'<span class="pill {cls} lat-pill" data-lat="{h(key)}">{h(text)}</span>'
                bar = (f'<div class=lat-bar><i data-lat-bar="{h(key)}" '
                       f'style="width:{width:.0f}%;background:{color}"></i></div>')
                card_attrs = f'data-lat-card="{h(key)}" data-stub="0"'
                sub = f'{h(it["proto"])} · <code>{h(it["addr"])}:{h(str(it.get("port") or "443"))}</code>'
            else:
                pill = '<span class="pill dim">заглушка</span>'
                bar, card_attrs = "", 'data-lat-card="" data-stub="1"'
                sub = f'{h(it["proto"])} · <code>{h(it["addr"])}</code>'
            cards.append(
                f'<div class=node-card {card_attrs} style="padding:9px 10px"><div class=top>'
                f'<span class=node-name>{h(it["name"])}</span>{pill}</div>'
                f'<div class=node-sub>{sub}</div>{bar}</div>')
        body.append(
            f'<section class=card data-prov="{h(prov)}"><div class=top style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">'
            f'<h2 style="margin:0;border:0;padding:0">{h(prov)}</h2>'
            f'<span class="pill info">{len(items)} в подписке</span>'
            f'<span class="pill {scls} lat-summary" data-prov-sum="{h(prov)}">{h(stext)}</span>'
            f'<span class=dim style="font-size:13px">{h(used.get(prov, ""))}</span></div>'
            f'<div class="meter lg" style="margin-top:10px">{meter}</div><div class=legend>{legend}</div>'
            f'<div class=grid-cards>{"".join(cards)}</div></section>')

    body.append('<section class=card><h2 style="margin-top:0">Лента [ROTATE] / [SUBSYNC]</h2><div class=feed style="font:12px/1.5 ui-monospace,Consolas,monospace">')
    for line in reversed(sec.get("FEED", [])):
        low = line.lower()
        color = "#ffaaa5" if any(x in low for x in ("failed", "стоп", "ошиб", "error")) else (
            "#9be0b6" if (" ok" in low or "успеш" in low) else "#c2ced8")
        body.append(f'<div style="padding:4px 0;border-bottom:1px solid #26333e;overflow-wrap:anywhere;color:{color}">{h(line)}</div>')
    if not sec.get("FEED"):
        body.append('<p class=dim>Событий пока нет.</p>')
    body.append('</div></section></main>')
    body.append(r'''<script>
function paintLatCards(map){
  for(const el of document.querySelectorAll('[data-lat]')){
    const r=map[el.dataset.lat];
    if(!r){el.className='pill info lat-pill';el.textContent='измеряю…';continue}
    if(!r.ok){el.className='pill bad lat-pill';el.textContent='не отвечает';}
    else{const ms=+r.ms||0;const cls=ms<250?'ok':ms<600?'warn':'bad';
      el.className='pill '+cls+' lat-pill';el.textContent=ms>=1000?'~'+(ms/1000).toFixed(1)+' с':'~'+ms+' мс';}
  }
  for(const bar of document.querySelectorAll('[data-lat-bar]')){
    const r=map[bar.dataset.latBar];
    if(!r){bar.style.width='0%';continue}
    if(!r.ok){bar.style.width='100%';bar.style.background='#e06666';continue}
    const ms=+r.ms||0;bar.style.width=Math.min(100,ms/10)+'%';
    bar.style.background=ms<250?'#48a877':ms<600?'#d69a3a':'#e06666';
  }
}
function paintLatProviders(map){
  for(const sec of document.querySelectorAll('[data-prov]')){
    const cards=[...sec.querySelectorAll('[data-lat-card]')];
    let ok=0,dead=0,pending=0,stub=0,sum=0;
    for(const c of cards){
      if(c.dataset.stub==='1'){stub++;continue}
      const r=map[c.dataset.latCard];
      if(!r)pending++;else if(r.ok){ok++;sum+=(+r.ms||0)}else dead++;
    }
    const total=Math.max(1,cards.length),n={ok,dead,pending,stub};
    for(const k of ['ok','dead','pending','stub']){
      const seg=sec.querySelector('[data-seg="'+k+'"]');if(seg)seg.style.width=(n[k]*100/total).toFixed(2)+'%';
      const el=sec.querySelector('[data-cnt="'+k+'"]');if(el)el.textContent=el.dataset.label+' '+n[k];
    }
    const s=sec.querySelector('[data-prov-sum]');
    if(s){
      if(pending&&!ok){s.className='pill info lat-summary';s.textContent='измеряю…'}
      else if(ok){s.className='pill '+((dead||pending)?'warn':'ok')+' lat-summary';
        s.textContent=ok+' отвечают · ср. '+Math.round(sum/ok)+' мс'}
      else if(dead){s.className='pill bad lat-summary';s.textContent='не отвечают'}
      else{s.className='pill info lat-summary';s.textContent='нет данных'}
    }
  }
}
async function pollLat(){
  try{
    const r=await fetch('/latency.json',{cache:'no-store'});const j=await r.json();const map=j.map||{};
    paintLatCards(map);paintLatProviders(map);
    if(j.busy||document.querySelector('.lat-pill.info'))setTimeout(pollLat,3000);
  }catch(e){setTimeout(pollLat,6000)}
}
if(document.querySelector('.lat-pill.info')||document.querySelector('[data-prov-sum].info'))pollLat();
</script>''')
    return "\n".join(body)


# ── вкладка «Устройства» (17.12): статические аренды (uci dhcp) + экраны по ADB ──
# Закрепление IP и переименование идут через статические аренды роутера: имя аренды
# dnsmasq раздаёт сам, поэтому оно сразу появляется и в «Трафике». Экраны снимаются
# adb screencap с ноутбука (platform-tools вне репозитория). Роутер меняется только
# конфигурацией DHCP (перезапускается один dnsmasq, sing-box не трогается).
ADB_CANDIDATES = (os.path.join(os.path.expanduser("~"), "android-platform-tools", "platform-tools", "adb.exe"),)
DEV_FILE = os.path.join(REPO, "out", "panel-devices.json")
RE_MAC = re.compile(r"^[0-9a-f:]{17}$")
RE_DEVNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,23}$")     # имя аренды: ASCII, без пробелов
RE_ADBHOST = re.compile(r"^[\w.-]+:\d{4,5}$")
DEV_LOCK = threading.Lock()
ADB_MDNS_TTL = 15.0
ADB_MDNS = {"ts": 0.0, "map": {}}
ADB_MDNS_LOCK = threading.Lock()


def adb_exe():
    """Путь к adb: PATH, затем типовые установки вне репозитория."""
    import shutil
    return shutil.which("adb") or next((p2 for p2 in ADB_CANDIDATES if os.path.isfile(p2)), "")


def dev_store():
    """/out/panel-devices.json: {mac: {"adb": "ip:5555"}} — ADB-адреса устройств."""
    try:
        return json.load(open(DEV_FILE, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def dev_save(store):
    tmp = DEV_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(store, f, ensure_ascii=False, indent=1)
    os.replace(tmp, DEV_FILE)


def _run_text(res):
    """Ответ SSH-обёртки: run() отдаёт строку, run_uncached() — (stdout, stderr)."""
    if isinstance(res, (tuple, list)):
        res = res[0] if res else ""
    return res or ""


def parse_uci_hosts(text):
    """`uci show dhcp` -> [{sid, name, ip, mac}] (только секции host)."""
    idx, hosts = {}, []
    for line in (text or "").splitlines():
        m = re.match(r"dhcp\.@host\[(\d+)\]\.(name|ip|mac)=['\"]([^'\"]*)['\"]", line.strip())
        if not m:
            continue
        sid, key, val = "dhcp.@host[%s]" % m.group(1), m.group(2), m.group(3)
        h = idx.setdefault(sid, {"sid": sid, "name": "", "ip": "", "mac": ""})
        h[key] = val.lower() if key == "mac" else val
    return [h for h in idx.values() if h["mac"] or h["ip"]]


def parse_adb_mdns(text):
    """`adb mdns services` -> {ip: "ip:port"}; TLS connect важнее старого _adb._tcp."""
    found = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        svc, addr = parts[1], parts[2]
        if svc not in ("_adb-tls-connect._tcp", "_adb._tcp") or ":" not in addr:
            continue
        ip, port = addr.rsplit(":", 1)
        if not wt.RE_IP.match(ip) or not port.isdigit():
            continue
        if svc == "_adb-tls-connect._tcp" or ip not in found:
            found[ip] = "%s:%s" % (ip, port)
    return found


def adb_discover_map(force=False):
    """Текущие ADB-адреса из mDNS (у беспроводной отладки Android 11+ порт динамический)."""
    with ADB_MDNS_LOCK:
        if not force and time.time() - ADB_MDNS["ts"] < ADB_MDNS_TTL:
            return dict(ADB_MDNS["map"])
    found = {}
    try:
        r, _ = adb_run(["mdns", "services"], timeout=5)
        if r is not None and r.returncode == 0:
            found = parse_adb_mdns((r.stdout or b"").decode("utf-8", "replace"))
    except Exception:
        found = {}
    with ADB_MDNS_LOCK:
        ADB_MDNS["ts"] = time.time()
        ADB_MDNS["map"] = found
    return dict(found)


def _adb_prefix(name):
    return (name or "").lower().startswith("adb_")


def devices_data(run, discover=None):
    """Снимок устройств: динамические аренды + статические + ADB-адреса.
    Имя с префиксом adb_ — метка «пробовать экран»: адрес берётся из mDNS (динамический
    порт), иначе из сохранённого, иначе IP:5555; явный адрес в panel-devices.json главнее."""
    with DEV_LOCK:
        adb = {m.lower(): v.get("adb", "") for m, v in dev_store().items()}
    leases = wt.parse_leases_raw(_run_text(run("cat /tmp/dhcp.leases 2>/dev/null", ttl=10.0, timeout=10)))
    uci_out = _run_text(run("uci show dhcp 2>/dev/null | grep @host", ttl=10.0, timeout=10))
    hosts = parse_uci_hosts(uci_out)
    by_mac = {h["mac"]: h for h in hosts if h.get("mac")}
    out = []
    for mac, ip, name in leases:
        st = by_mac.pop(mac, None)
        out.append({"mac": mac, "ip": (st or {}).get("ip") or ip, "name": (st or {}).get("name") or name,
                    "src": "static" if st else "dynamic", "sid": (st or {}).get("sid", ""),
                    "adb": adb.get(mac, "")})
    for h in by_mac.values():                     # статические, которых нет в живых арендах
        out.append({"mac": h["mac"], "ip": h["ip"], "name": h["name"], "src": "static",
                    "sid": h["sid"], "adb": adb.get(h["mac"], "")})
    out.sort(key=lambda d: (d["src"] != "static", d["ip"]))
    found = {}
    if any(_adb_prefix(d["name"]) for d in out):
        try:
            found = (discover or adb_discover_map)()
        except Exception:
            found = {}
    for d in out:
        if not _adb_prefix(d["name"]):
            continue
        live_host = found.get(d.get("ip", ""))
        if live_host:                              # mDNS знает актуальный динамический порт
            d["adb"] = live_host
        elif not d.get("adb") and wt.RE_IP.match(d.get("ip") or "") and d["ip"].startswith("192.168.1."):
            d["adb"] = d["ip"] + ":5555"
    return {"devices": out, "adb_ok": bool(adb_exe())}


def _uci_apply(run, cmds, note):
    """Пакет uci-команд + commit + перезапуск dnsmasq; ответ роутера возвращаем как есть."""
    script = "uci batch <<'EOF'\n" + "\n".join(cmds) + "\ncommit dhcp\nEOF\n/etc/init.d/dnsmasq restart"
    raw = run(script, timeout=25)
    if isinstance(raw, (tuple, list)):
        out = "\n".join(str(x) for x in raw[:2] if x)      # stdout + stderr: ошибки uci идут в stderr
    else:
        out = raw or ""
    try:
        run(AUDIT.format(note=note.replace("'", "")), timeout=10)
    except Exception:
        pass
    return {"ok": "Invalid" not in out and "Error" not in out, "out": out[-400:]}


def devices_action(form, run):
    """Кнопки вкладки: fix (закрепить IP), rename, remove (открепить), adb (адрес экрана)."""
    do = (form.get("do") or [""])[0]
    mac = (form.get("mac") or [""])[0].strip().lower()
    name = (form.get("name") or [""])[0].strip()
    ip = (form.get("ip") or [""])[0].strip()
    adb = (form.get("adb") or [""])[0].strip()
    if do == "adb":
        if adb and not RE_ADBHOST.match(adb):
            raise ValueError("ADB-адрес выглядит как «IP:порт», например 192.168.1.140:5555")
        if adb and not RE_MAC.match(mac):
            raise ValueError("неизвестный MAC устройства")
        with DEV_LOCK:
            store = dev_store()
            if adb:
                store[mac] = {"adb": adb}
            else:
                store.pop(mac, None)
            dev_save(store)
        return {"ok": True, "msg": "ADB-адрес устройства сохранён" if adb else "ADB-адрес снят"}
    if not RE_MAC.match(mac):
        raise ValueError("неизвестный MAC устройства")
    uci_out = _run_text(run("uci show dhcp 2>/dev/null | grep @host", timeout=10))
    hosts = parse_uci_hosts(uci_out)
    mine = next((h for h in hosts if h["mac"] == mac), None)
    if do == "fix":
        if name and not RE_DEVNAME.match(name):
            raise ValueError("имя: латиница/цифры/дефис, до 24 символов, без пробелов")
        if not wt.RE_IP.match(ip or "") or not ip.startswith("192.168.1."):
            raise ValueError("IP должен быть из сети 192.168.1.x")
        if any(h["ip"] == ip and h["mac"] != mac for h in hosts):
            raise ValueError("этот IP уже закреплён за другим устройством")
        cmds = ["add dhcp host", "set dhcp.@host[-1].mac='%s'" % mac]
        if name:
            cmds.append("set dhcp.@host[-1].name='%s'" % name)
        cmds.append("set dhcp.@host[-1].ip='%s'" % ip)
        res = _uci_apply(run, cmds, "devices fix %s %s" % (mac, ip))
        res["msg"] = "Закреплено: IP и имя теперь постоянные (перезапущен только dnsmasq, VPN не тронут)" if res["ok"] else "Не получилось применить"
        return res
    if do == "rename":
        if not RE_DEVNAME.match(name or ""):
            raise ValueError("имя: латиница/цифры/дефис, до 24 символов, без пробелов")
        if mine:
            # статическая аренда: переименование не зависит от того, включено ли устройство
            cmds = ["set %s.name='%s'" % (mine["sid"], name)]
        else:
            leases = wt.parse_leases_raw(_run_text(run("cat /tmp/dhcp.leases 2>/dev/null", timeout=10)))
            dev = next((d for d in leases if d[0] == mac), None)
            use_ip = dev[1] if dev else ip
            if not dev and not use_ip:
                raise ValueError("устройство выключено и не в арендах — неизвестен его IP; "
                                 "включите устройство или сначала «Закрепить IP»")
            if not wt.RE_IP.match(use_ip or "") or not use_ip.startswith("192.168.1."):
                raise ValueError("IP должен быть из сети 192.168.1.x")
            if any(h["ip"] == use_ip and h["mac"] != mac for h in hosts):
                raise ValueError("этот IP уже закреплён за другим устройством")
            # динамическая аренда (в том числе уже выключенная, с IP из строки): закрепляем с новым именем
            cmds = ["add dhcp host", "set dhcp.@host[-1].mac='%s'" % mac,
                    "set dhcp.@host[-1].ip='%s'" % use_ip, "set dhcp.@host[-1].name='%s'" % name]
        res = _uci_apply(run, cmds, "devices rename %s %s" % (mac, name))
        res["msg"] = ("Переименовано" if mine else "Переименовано и заодно закреплён текущий IP") + " — имя появится и в «Трафике»" if res["ok"] else "Не получилось применить"
        return res
    if do == "remove":
        if not mine:
            raise ValueError("у устройства и так нет закреплённого IP")
        res = _uci_apply(run, ["delete %s" % mine["sid"]], "devices remove %s" % mac)
        res["msg"] = "Откреплено: IP снова выдаётся динамически" if res["ok"] else "Не получилось применить"
        return res
    raise ValueError("неизвестное действие")


def adb_run(args, timeout=15):
    exe = adb_exe()
    if not exe:
        return None, "на ноутбуке нет adb (platform-tools)"
    try:
        r = subprocess.run([exe] + args, capture_output=True, timeout=timeout)
    except subprocess.SubprocessError as e:
        return None, "adb не ответил: %s" % str(e)[:80]
    return r, ""


def device_shot(host):
    """Снимок экрана ADB-устройства: PNG-байты. connect идемпотентен и безопасен."""
    if not RE_ADBHOST.match(host or ""):
        return None, "ADB-адрес выглядит как «IP:порт»"
    adb_run(["connect", host], timeout=8)
    r, err = adb_run(["-s", host, "exec-out", "screencap", "-p"], timeout=20)
    if r is None:
        return None, err
    raw = r.stdout or b""
    # Прошивка ТВ печатает в exec-out баннер «Init wrapper sys mutex successful...» перед PNG:
    # ищем сигнатуру PNG, а не проверяем начало потока; хвост после IEND отрезаем.
    start = raw.find(b"\x89PNG\r\n\x1a\n")
    if r.returncode != 0 or start < 0:
        why = (r.stderr or b"").decode("utf-8", "replace").strip()[:120]
        if not why and raw:
            why = raw[:120].decode("utf-8", "replace").strip()
        return None, "экран недоступен: устройство выключено или отладка по сети выключена" + (" (%s)" % why if why else "")
    png = raw[start:]
    end = png.rfind(b"IEND")
    if end != -1:
        png = png[:end + 8]
    return png, ""


def device_props(host):
    adb_run(["connect", host], timeout=8)
    r2, _ = adb_run(["-s", host, "shell", "getprop", "ro.product.model"], timeout=10)
    r3, _ = adb_run(["-s", host, "shell", "getprop", "ro.build.version.release"], timeout=10)
    model = (r2.stdout or b"").decode("utf-8", "replace").strip() if r2 and r2.returncode == 0 else ""
    ver = (r3.stdout or b"").decode("utf-8", "replace").strip() if r3 and r3.returncode == 0 else ""
    return {"model": model, "android": ver, "ok": bool(model)}


DEVICES_JS = r"""'use strict';
const $=id=>document.getElementById(id);
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
let D={devices:[],adb_ok:false},BUSY=false,LASTDEV='',LASTSCR='',SHOTBUSY=false,FSHOST='';
async function load(){try{const r=await fetch('/devices.json',{cache:'no-store'});const j=await r.json();
    if(j.token)CSRF=j.token;D=j;render()}
  catch(e){$('st').textContent='панель не отвечает: '+esc(e.message)}}
async function postDev(o){
  const r=await fetch('/devices-edit',{method:'POST',body:new URLSearchParams(Object.assign({csrf:CSRF},o))});
  const txt=await r.text();try{return JSON.parse(txt)}
  catch(e){return {ok:false,error:r.status===403?'Страница устарела после перезапуска панели — обновите её (F5).':'панель ответила неожиданно: '+txt.slice(0,200)}}}
async function act(o){if(BUSY)return;BUSY=true;$('st').textContent='применяю…';let ok=false;
  try{const j=await postDev(o);ok=!!j.ok;
    $('st').innerHTML=j.ok?'<span class=okmsg>'+esc(j.msg||'готово')+'</span>':'<span class=warn>'+esc(j.error||j.msg||'не получилось')+'</span>'+(j.out?' <details><summary>для отладки</summary><pre>'+esc(j.out)+'</pre></details>':'')}
  catch(e){$('st').innerHTML='<span class=warn>панель не смогла: '+esc(e.message)+'</span>'}
  BUSY=false;if(ok)LASTDEV='';await load()}
function tileJS(k,v,s){return '<div class=tile><span class=k>'+esc(k)+'</span><span class=v>'+esc(v)+'</span>'+(s?'<span class=s>'+esc(s)+'</span>':'')+'</div>'}
function render(){
  $('adbmiss').hidden=D.adb_ok;
  const stN=D.devices.filter(d=>d.src==='static').length,dynN=D.devices.length-stN,scrN=D.devices.filter(d=>d.adb).length;
  $('devsum').innerHTML='<div class=tiles>'
    +tileJS('Устройств',D.devices.length,'в списке DHCP')
    +tileJS('Закреплено IP',stN,'статическая аренда')
    +tileJS('Динамических',dynN,'временная аренда')
    +tileJS('Экранов по ADB',scrN,D.adb_ok?'adb найден':'adb не найден')
    +'</div>';
  const dsig=JSON.stringify(D.devices.map(d=>[d.mac,d.ip,d.name,d.src,d.adb]));
  if(dsig!==LASTDEV){
    LASTDEV=dsig;
    let h='<div class=scroll><table><thead><tr><th>Имя</th><th>IP</th><th>MAC</th><th>Источник</th><th>Экран по ADB</th><th></th></tr></thead><tbody>';
    for(const d of D.devices){
      h+='<tr><td><input class=nm value="'+esc(d.name||'')+'" placeholder="без имени" data-mac="'+esc(d.mac)+'" maxlength=24></td>'+
        '<td>'+(d.src==='static'?'<b>'+esc(d.ip)+'</b>':esc(d.ip))+'</td><td class=dim>'+esc(d.mac)+'</td>'+
        '<td>'+(d.src==='static'?'<span class="pill ok">закреплён</span>':'<span class="pill info">динамический</span>')+'</td>'+
        '<td><input class=ad value="'+esc(d.adb||'')+'" placeholder="192.168.1.140:5555" data-mac="'+esc(d.mac)+'" size=18> '+
        '<button class=mini data-a=adbsave data-mac="'+esc(d.mac)+'">сохранить</button></td>'+
        '<td><button class="mini act" data-a=rename data-mac="'+esc(d.mac)+'">Переименовать</button> '+
        (d.src==='static'?'<button class=mini data-a=remove data-mac="'+esc(d.mac)+'">Открепить IP</button>'
          :'<button class=mini data-a=fix data-mac="'+esc(d.mac)+'">Закрепить IP</button>')+'</td></tr>'}
    h+='</tbody></table></div>';
    h+='<p class=dim>«Закрепить IP» создаёт статическую аренду DHCP на роутере (перезапускается только dnsmasq, на секунду; VPN не трогается). '+
       'Имя аренды сразу подхватывается вкладкой «Трафик». Переименование динамического устройства заодно закрепляет его текущий IP.</p>';
    $('tbl').innerHTML=h;
  }
  const scr=D.devices.filter(d=>d.adb);
  const ssig=scr.map(d=>[d.mac,d.adb,d.name||''].join('|')).join('||');
  if(ssig!==LASTSCR){
    LASTSCR=ssig;
    $('scr').innerHTML='<h2 style="margin-top:24px">Экраны устройств <span class=dim>(обновление каждые 10 с)</span></h2>'+
      (scr.length?'<div class=scrg>'+scr.map(d=>'<figure class=scr data-h="'+esc(d.adb)+'"><figcaption><span class=fsname>'+esc(d.name||d.mac)+'</span> · <span class=dim>'+esc(d.adb)+'</span> <span class=mdl></span> <button class=mini data-fs="'+esc(d.adb)+'">На весь экран</button></figcaption>'+
        '<img alt="экран '+esc(d.name||d.adb)+'" title="Нажмите, чтобы открыть на весь экран"><div class=err hidden></div></figure>').join('')+'</div>'
      :'<p class=dim>Ни у одного устройства не задан ADB-адрес. Впишите в столбце «Экран по ADB» адрес вида <code>IP:5555</code> (на устройстве должна быть включена отладка по сети) и нажмите «сохранить».</p>');
  }
  refreshShots();
}
async function refreshShots(){
  if(SHOTBUSY)return;SHOTBUSY=true;
  try{
    await Promise.all([...document.querySelectorAll('figure.scr')].map(async f=>{
      const host=f.dataset.h,img=f.querySelector('img'),err=f.querySelector('.err'),mdl=f.querySelector('.mdl');
      if(mdl&&!mdl.textContent){try{const r=await fetch('/device-props?h='+encodeURIComponent(host));const j=await r.json();
        if(j.model)mdl.textContent='· '+j.model+(j.android?' (Android '+j.android+')':'')}catch(e){}}
      try{
        const r=await fetch('/device-shot?h='+encodeURIComponent(host)+'&t='+Date.now(),{cache:'no-store'});
        if(!r.ok){let m='';try{m=(await r.text()).replace(/<[^>]+>/g,'').trim()}catch(e){}throw new Error(m||('HTTP '+r.status))}
        const blob=await r.blob(),url=URL.createObjectURL(blob),old=img.dataset.url;
        img.onload=()=>{if(old)URL.revokeObjectURL(old);img.onload=null};
        img.src=url;img.dataset.url=url;img.hidden=false;err.hidden=true;err.textContent='';
        if(FSHOST===host){const fi=$('fsimg');if(fi){fi.src=url;fi.hidden=false}}
      }catch(e){
        if(!img.dataset.url){img.hidden=true;err.hidden=false;err.textContent='экран недоступен: устройство выключено или отладка по сети выключена'}
        else{err.hidden=false;err.textContent='последний снимок; свежий не получен: '+e.message}
      }
    }));
  }finally{SHOTBUSY=false}
}
function openFS(host){
  const f=[...document.querySelectorAll('figure.scr')].find(x=>x.dataset.h===host);if(!f)return;
  FSHOST=host;const fi=$('fsimg'),src=f.querySelector('img').dataset.url;
  $('fsname').textContent=(f.querySelector('.fsname')||{}).textContent||host;
  $('fshost').textContent=host;$('fshint').textContent='';
  if(src){fi.src=src;fi.hidden=false}else{fi.hidden=true}
  $('fs').hidden=false;document.body.style.overflow='hidden';
  if($('fs').requestFullscreen){$('fs').requestFullscreen().catch(()=>{})}
}
function closeFS(){
  FSHOST='';$('fs').hidden=true;const fi=$('fsimg');fi.hidden=true;fi.removeAttribute('src');
  document.body.style.overflow='';
  if(document.fullscreenElement&&document.exitFullscreen){try{document.exitFullscreen().catch(()=>{})}catch(e){}}
}
$('fsclose').addEventListener('click',closeFS);
$('fsnative').addEventListener('click',async()=>{
  try{if(document.fullscreenElement){await document.exitFullscreen()}else if($('fs').requestFullscreen){await $('fs').requestFullscreen()}}
  catch(e){$('fshint').textContent='Браузер не дал включить полноэкранный режим — окно и так на весь экран'}});
document.addEventListener('fullscreenchange',()=>{$('fsnative').textContent=document.fullscreenElement?'Выйти из полноэкранного':'Во весь экран'});
$('fs').addEventListener('click',e=>{if(e.target===$('fs'))closeFS()});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&FSHOST)closeFS()});
document.addEventListener('click',e=>{
  const b=e.target.closest('button');
  if(b&&b.dataset.fs){openFS(b.dataset.fs);return}
  if(b&&b.dataset.a){const mac=b.dataset.mac,row=b.closest('tr'),nm=row&&row.querySelector('.nm'),ad=row&&row.querySelector('.ad');
    if(b.dataset.a==='rename')act({do:'rename',mac,name:nm?nm.value:'',ip:row?row.querySelectorAll('td')[1].textContent.trim():''});
    else if(b.dataset.a==='fix')act({do:'fix',mac,ip:row.querySelectorAll('td')[1].textContent.trim(),name:nm?nm.value:''});
    else if(b.dataset.a==='remove'){if(confirm('Открепить IP? Адрес снова будет выдаваться динамически.'))act({do:'remove',mac})}
    else if(b.dataset.a==='adbsave')act({do:'adb',mac,adb:ad?ad.value:''});return}
  const im=e.target.closest&&e.target.closest('figure.scr img');
  if(im)openFS(im.closest('figure.scr').dataset.h);
});
load();setInterval(load,10000);
"""


def devices_page():
    """Страница /devices: устройства сети — имена, закрепление IP, экраны по ADB."""
    body = [
        "<!doctype html><meta charset=utf-8><title>Устройства сети</title>",
        "<style>.scrg{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:10px}"
        "figure.scr{margin:0;background:#19232d;border:1px solid #2c3945;border-radius:14px;padding:12px;box-shadow:0 6px 22px #00000024}"
        "figure.scr img{width:100%;display:block;border:1px solid #2c3945;border-radius:10px;background:#0b1016;cursor:zoom-in}"
        "figure.scr figcaption{font-size:13.5px;margin-bottom:8px;display:flex;align-items:center;gap:5px;flex-wrap:wrap;color:#dce4eb}"
        "figure.scr figcaption button{min-height:28px;padding:2px 8px;font-size:12px;margin-left:auto}figure.scr .err{color:#f2d080;font-size:13.5px}"
        "input.nm{min-width:170px}input.ad{font:13px/1.4 ui-monospace,Consolas,monospace}"
        "p#adbmiss{color:#f2d080}table{border-collapse:collapse;width:100%}"
        "td,th{border-bottom:1px solid #2b3843;padding:7px 9px;text-align:left}th{color:#b7c8d3}"
        ".okmsg{color:#9be0b6;font-weight:600}.warn{color:#f2d080;font-weight:600}"
        "#fs{position:fixed;inset:0;z-index:1000;background:#070b0f;color:#e5ebf1;display:flex;flex-direction:column;padding:12px;gap:8px}"
        "#fs[hidden]{display:none}.fs-top{display:flex;align-items:center;gap:10px;flex-wrap:wrap;font-size:14px}.fsname{font-weight:600}"
        ".fs-actions{margin-left:auto;display:flex;gap:8px}#fs button{background:#17212b;color:#e4ebf1;border:1px solid #3a4a58;border-radius:9px;padding:7px 12px;font:inherit;cursor:pointer;min-height:38px}"
        "#fs button:hover{background:#23313d}.fs-wrap{flex:1;min-height:0;display:flex;align-items:center;justify-content:center}"
        "#fsimg{max-width:100%;max-height:100%;width:auto;height:auto;object-fit:contain;border-radius:8px;background:#000}.fshint{font-size:12px;color:#9baab7;margin:0;min-height:15px}</style>",
        "<main>", pg_nav("/devices"),
        "<div class=pg-head><h1>Устройства сети</h1></div>",
        "<p class=st id=st aria-live=polite>загружаю…</p>",
        "<p id=adbmiss hidden>На ноутбуке не найден adb: экраны будут недоступны, остальное работает.</p>",
        "<div id=devsum></div><div class=card id=tbl></div><div id=scr></div></main>",
        "<div id=fs hidden role=dialog aria-modal=true aria-label=\"Экран устройства\"><div class=fs-top>"
        "<span id=fsname class=fsname></span> <span id=fshost class=dim></span>"
        "<span class=fs-actions><button id=fsnative type=button>Во весь экран</button>"
        "<button id=fsclose type=button>Закрыть ✕</button></span></div>"
        "<div class=fs-wrap><img id=fsimg alt=\"экран устройства\" hidden></div>"
        "<p id=fshint class=fshint></p></div>",
        "<script>let CSRF=", json.dumps(ACTION_TOKEN), ";\n", DEVICES_JS, "</script></html>",
    ]
    return "\n".join(style_secondary_page(body))


def _heat_color(pct, low=20, high=50):
    return "#e06666" if pct < low else ("#d69a3a" if pct < high else "#48a877")


def pool_page(run, probe=False, latency=None):
    """Страница /pool: наглядные воронки подписок, матрица TCP и карточки нод пула."""
    sh = r'''
echo "###POOLT###"
awk '/^  "outbounds": \[/{ino=1;next} /^  \],/{ino=0}
ino && /"type": "urltest"/{u=1;next}
ino && u && /"tag":/{t=$0; sub(/.*"tag": "/,"",t); sub(/".*/,"",t); g=t; next}
ino && u && /"outbounds": \[/{m=1; next}
ino && u && m && /\]/{m=0; u=0; next}
ino && u && m {x=$0; gsub(/[",]/," ",x); gsub(/^[ \t]+/,""); split(x,a," "); print "umember " a[1] " " g}' /etc/sing-box/config.json | head -n 45
echo "###OB###"
awk '/^  "outbounds": \[/{ino=1;next} /^  \],/{ino=0}
ino && /"tag":/{t=$0; sub(/.*"tag": "/,"",t); sub(/".*/,"",t); tag=t}
ino && /"type":/{y=$0; sub(/.*"type": "/,"",y); sub(/".*/,"",y); typ=y}
/^    \},?/ {if (tag!="" && typ!="") print tag "|" typ; tag=typ=""}' /etc/sing-box/config.json
echo "###INV###"
awk -F'|' '{print $1"|"$2"|"$3"|"$4"|"$5"|"$6}' /etc/sing-box/sub-sync.state 2>/dev/null
echo "###MATRIX###"
grep '\[MATRIX\]' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 1
echo "###COOLDOWN###"
ls /tmp/subhub-cooldown 2>/dev/null
echo "###SCORE###"
for f in /tmp/api-score/*; do [ -f "$f" ] && echo "score $(basename "$f") $(cat "$f")"; done 2>/dev/null
echo "###SPEED###"
for f in /tmp/api-speed/*; do [ -f "$f" ] && echo "speed $(basename "$f") $(cat "$f")"; done 2>/dev/null
echo "###SEL###"
echo -n "sel="; curl -s -m 3 http://127.0.0.1:9090/proxies/proxy 2>/dev/null | grep -o '"now": *"[^"]*"' | head -n 1 | cut -d'"' -f4; echo
echo -n "free_now="; curl -s -m 3 http://127.0.0.1:9090/proxies/free-auto 2>/dev/null | grep -o '"now": *"[^"]*"' | head -n 1 | cut -d'"' -f4; echo
echo "###END###"
'''
    out = _run_text(run(sh, timeout=30))
    sec = parse_sections(out)
    h = html.escape

    pool, fpool, ob, scores, cooldowns = [], [], {}, {}, set()
    for ln in sec.get("POOLT", []):
        p = ln.split()
        if len(p) == 3 and p[0] == "umember":
            (fpool if p[2] == "free-auto" else pool).append(p[1])
    for ln in sec.get("OB", []):
        p = (ln.split("|") + ["", ""])[:2]
        if p[0]:
            ob[p[0]] = p[1]
    inv_rows = {}
    for ln in sec.get("INV", []):
        p = (ln.split("|") + ["", "", "", "", "", ""])[:6]
        if p[0]:
            inv_rows.setdefault(p[0], []).append({"prov": p[0], "name": unquote(p[1]), "proto": p[2], "addr": p[3],
                                                   "port": p[4] or "443", "sni": p[5]})
    inv_counts = {k: len(v) for k, v in inv_rows.items()}
    all_inv = [it for items in inv_rows.values() for it in items]
    if probe:
        maybe_refresh_latency(run, all_inv)
    lat = latency if latency is not None else latency_snapshot()["map"]
    for ln in sec.get("COOLDOWN", []):
        if ln.strip():
            cooldowns.add(ln.strip())
    for ln in sec.get("SCORE", []):
        parts = ln.split(None, 2)
        if len(parts) < 2:
            continue
        tag = parts[1]
        vals = (parts[2] if len(parts) > 2 else "").split()
        svc = int(vals[0]) if len(vals) > 0 and vals[0].isdigit() else 0
        delay = int(vals[1]) if len(vals) > 1 and vals[1].isdigit() else 0
        ts = int(vals[2]) if len(vals) > 2 and vals[2].isdigit() else 0
        scores[tag] = {"svc": svc, "delay": delay, "ts": ts}
    speeds = {}
    for ln in sec.get("SPEED", []):
        p = ln.split()
        if len(p) >= 3 and p[0] == "speed":
            try:
                speeds[p[1]] = {"mbps": p[2]}
            except ValueError:
                pass
    sel = kv(sec.get("SEL", [])).get("sel", "?")
    free_now = kv(sec.get("SEL", [])).get("free_now", "?")
    matrix = parse_matrix_line((sec.get("MATRIX") or [""])[-1])
    alive_hosts = set(matrix.get("alive", []))

    mass_n = 0
    try:
        mass_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "out", "freenodes", "massive-pool.json")
        mass = json.load(open(mass_path, encoding="utf-8"))
        mass_n = len(mass.get("nodes", [])) if isinstance(mass, dict) else len(mass)
    except Exception:
        pass

    def config_counts(prefix):
        tags = [tag for tag in ob if tag.startswith(prefix)]
        uniq = {re.sub(r"-sb$", "", tag) for tag in tags}
        return len(uniq), len(tags)

    body = ["<!doctype html><meta charset=utf-8><title>Ноды и подписки</title>", "<style></style>"]
    body = style_secondary_page(body)
    matrix_tile = (f'{len(alive_hosts)} / {matrix["total"]}' if matrix else "—")
    body.extend([
        pg_nav("/pool"),
        '<div class=pg-head><h1>Как собран пул нод</h1></div>',
        '<p class=pg-sub>Подписка → outbound\'ы в конфиге → живые ноды пула и текущие оценки governor\'а.</p>',
        tiles_html([
            ("В пуле auto", len(pool), "платные ноды"),
            ("В free-auto", len(fpool), "бесплатный резерв"),
            ("Сейчас egress", sel, "селектор proxy"),
            ("Отвечают в матрице", matrix_tile, matrix.get("ts", "нет свежей матрицы") if matrix else "нет данных"),
        ]),
    ])
    if matrix:
        total = max(1, matrix["total"])
        ok_pct = len(alive_hosts) * 100.0 / total
        body.append(
            '<section class=card><h2 style="margin-top:0">Последняя матрица доступности серверов</h2>'
            f'<div class=meter lg><i style="width:{ok_pct:.1f}%;background:#48a877"></i>'
            f'<i style="width:{max(0, 100 - ok_pct):.1f}%;background:#33424f"></i></div>'
            f'<div class=legend><span><i class=dot style="background:#48a877"></i>ответили: {len(alive_hosts)}</span>'
            f'<span><i class=dot style="background:#33424f"></i>не ответили / не прошли: {max(0, total - len(alive_hosts))}</span>'
            f'<span class=dim>{h(matrix.get("ts", ""))} · проверено {matrix["total"]}'
            + (f' · пропущено socks/vmess/мостовых: {matrix.get("skipped", 0)}' if matrix.get("skipped") else "")
            + '</span></div>'
            '<div class=chips style="margin-top:8px">'
            + "".join(f'<span class="chip ok">{h(x)}</span>' for x in matrix.get("alive", []))
            + '</div></section>')

    def availability_html(prov):
        items = inv_rows.get(prov, [])
        if not items:
            return ""
        cnt = latency_counts(items, lat)
        total = len(items) or 1
        if cnt["pending"] and not cnt["ok"]:
            cls, text = "info", "измеряю…"
        elif cnt["ok"]:
            cls = "ok" if not cnt["dead"] and not cnt["pending"] else "warn"
            text = f'{cnt["ok"]} отвечают · ср. {cnt["avg"]} мс'
        elif cnt["dead"]:
            cls, text = "bad", "не отвечают"
        else:
            cls, text = "info", "нет данных"
        segs = [("ok", cnt["ok"], "#48a877"), ("dead", cnt["dead"], "#e06666"),
                ("pending", cnt["pending"], "#6aa7e8"), ("stub", cnt["stub"], "#33424f")]
        meter = "".join(f'<i style="width:{n * 100.0 / total:.2f}%;background:{c}"></i>' for _, n, c in segs if n)
        legend = (
            f'<span class="pill {cls}">{h(text)}</span>'
            f'<span><i class=dot style="background:#48a877"></i>отвечают {cnt["ok"]}</span>'
            f'<span><i class=dot style="background:#e06666"></i>не отвечают {cnt["dead"]}</span>'
            f'<span><i class=dot style="background:#6aa7e8"></i>измеряю… {cnt["pending"]}</span>'
            + (f'<span><i class=dot style="background:#33424f"></i>заглушки {cnt["stub"]}</span>' if cnt["stub"] else ""))
        return (f'<div class="meter" style="margin-top:8px">{meter}</div>'
                f'<div class=legend>{legend}</div>')

    def funnel(sub_n, cfg_n, pool_n, sub_label, cfg_label, pool_label):
        base = max(1, sub_n)

        def step(val, label, cls=""):
            pct = max(2.0 if val else 0.0, min(100.0, val * 100.0 / base))
            return (f'<div class=fstep><b>{val}</b><span>{h(label)}</span>'
                    f'<div class=meter-line style="margin-top:7px"><i style="width:{pct:.1f}%;background:#48a877"></i></div></div>')
        return ('<div class=funnel>'
                + step(sub_n, sub_label) + '<div class=farrow>→</div>'
                + step(cfg_n, cfg_label) + '<div class=farrow>→</div>'
                + step(pool_n, pool_label) + '</div>')

    providers = [
        ("provc", "pay-provc — подписка (Reality)",
         "По одному UUID на страну; доменные provc живы по матрице TCP, «мёртвые» раньше были артефактом пробы голого IP."),
        ("prova", "pay-prova — подписка (Reality, ротация UUID)",
         "Прямые варианты -sb и мостовые @xr дают два пути к серверам; ротатор обновляет UUID и адреса автоматически."),
        ("provb", "pay-provb — подписка (страна = свой ключ)",
         "Адреса provb могут меняться ежедневно — ротатор обновляет их сам. В конфиге provb идёт через socks на Xray-мост; "
         "вкладка «Подписки» меряет отклик реальных серверов provb по IP+SNI через локальный прокси :9091."),
    ]
    body.append('<div class=providers-grid>')
    for prov, title, note in providers:
        prefix = "pay-provc" if prov == "provc" else "pay-%s" % prov
        cfg_n, cfg_paths = config_counts(prefix)
        cfg_label = "серверов в конфиге" + (f" · {cfg_paths} путей" if cfg_paths != cfg_n else "")
        pool_tags = [t for t in pool if t.startswith(prefix)]
        pool_n = len(pool_tags)
        if prov == "provb":
            note = (f"В пуле auto: {', '.join(pool_tags) or '—'}. "
                    "pay-provb-2 есть в конфиге/мосте, но в auto не включён; "
                    "остальные серверы подписки — только кандидаты и в пуле не участвуют. " + note)
        body.append(f'<section class=card><h2 style="margin-top:0">{h(title)}</h2>'
                    + funnel(inv_counts.get(prov, 0), cfg_n, pool_n,
                             "в подписке", cfg_label, "в пуле auto")
                    + availability_html(prov)
                    + f'<p class=dim style="margin-bottom:0">{h(note)}</p></section>')
    body.append('</div>')

    free_note = "файл massive-pool.json найден" if mass_n else "файл massive-pool.json не найден"
    body.append(
        '<section class=card><h2 style="margin-top:0">free — резерв free-auto</h2>'
        + tiles_html([("Кандидатов на ПК", mass_n or "—", free_note),
                      ("На роутере free-auto", len(fpool), "готовы к переключению"),
                      ("Выбрана сейчас", free_now, "когда платные недоступны")])
        + '<p class=dim style="margin-bottom:0">Резерв используется, когда платные ноды недоступны; '
          'governor замеряет скорость и возвращается на платные ноды.</p></section>')

    body.append('<h2>Серверы пула auto — живые оценки governor\'а</h2>'
                '<p class=dim>Сервисы: 4/4 — отвечают YouTube, Telegram, Discord и GPT; '
                'задержка — путь через локальный порт как у клиента.</p><div class=grid-cards>')
    for tag in pool:
        sc = scores.get(tag)
        cur = tag == sel
        cool = tag in cooldowns
        age = max(0, int(time.time() - sc["ts"])) if sc and sc.get("ts") else None
        stale = age is not None and age > 7200
        if not sc:
            cls, label = "dim", "нет оценки"
        elif sc["svc"] >= 3 and sc["delay"] > 0:
            cls, label = "ok", f'{sc["svc"]}/4 сервисов'
        elif sc["svc"] > 0:
            cls, label = "warn", f'{sc["svc"]}/4 сервисов'
        else:
            cls, label = "bad", "0/4 сервисов"
        delay = sc["delay"] if sc else 0
        dpct = min(100.0, delay * 100.0 / 1500.0) if delay > 0 else 0.0
        dcolor = "#48a877" if delay < 500 else ("#d69a3a" if delay < 900 else "#e06666")
        age_txt = f"замер {fmt_age_sec(age)}" if age is not None else ""
        badges = f'<span class="pill {cls}">{h(label)}</span>'
        if cur:
            badges = '<span class="pill ok">сейчас выбран</span> ' + badges
        if stale:
            badges += ' <span class="pill warn">замер устарел</span>'
        if cool:
            badges += ' <span class="pill warn">кулдаун</span>'
        sp = speeds.get(tag)
        speed_html = f'<span class="pill info">{h(sp["mbps"])} Мбит/с</span>' if sp else ""
        dots = "".join(f'<i class=dot style="background:{"#48a877" if i < (sc["svc"] if sc else 0) else "#33424f"};border-radius:50%"></i>'
                       for i in range(4)) if sc else ""
        body.append(
            f'<div class="node-card{" cur" if cur else ""}"><div class=top><span class=node-name>{h(tag)}</span></div>'
            f'<div class=node-meta>{badges}</div>'
            f'<div class=node-meta><span style="display:inline-flex;gap:3px">{dots}</span>'
            f'<span>{h(age_txt)}</span>{speed_html}</div>'
            f'<div class=bar-row style="grid-template-columns:1fr auto;margin:8px 0 0">'
            f'<div class=meter-line><i style="width:{dpct:.1f}%;background:{dcolor}"></i></div>'
            f'<span class=bv>{f"{delay} мс" if delay else "—"}</span></div></div>')
    body.append('</div></main>')
    return "\n".join(body)

ROUTER = None   # глобальный Router, создаётся в main()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):   # не спамить консоль
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/conns":
                flt = (q.get("f") or [""])[0]
                self._send(200, conns_page(ROUTER.run, flt))
            elif u.path == "/traffic":
                self._send(200, traffic_page())
            elif u.path == "/traffic.json":
                self._send(200, traffic_json(ROUTER.run), "application/json; charset=utf-8")
            elif u.path == "/why":
                if q.get("items"):
                    items = [p.split(":", 1) for p in q["items"][0].split(",") if ":" in p]
                    body = why_batch_json(ROUTER, [(a, b.strip()) for a, b in items])
                else:
                    body = why_json(ROUTER, (q.get("q") or [""])[0], (q.get("r") or [""])[0])
                self._send(200, body, "application/json; charset=utf-8")
            elif u.path == "/rules.json":
                self._send(200, json.dumps(list_info(ROUTER, (q.get("tag") or [""])[0]), ensure_ascii=False),
                           "application/json; charset=utf-8")
            elif u.path == "/ipinfo":
                self._send(200, ipinfo_json((q.get("ips") or [""])[0].split(",")),
                           "application/json; charset=utf-8")
            elif u.path == "/devices":
                self._send(200, devices_page())
            elif u.path == "/devices.json":
                dev = devices_data(ROUTER.run)
                dev["token"] = ACTION_TOKEN
                self._send(200, json.dumps(dev, ensure_ascii=False),
                           "application/json; charset=utf-8")
            elif u.path == "/device-props":
                self._send(200, json.dumps(device_props((q.get("h") or [""])[0]), ensure_ascii=False),
                           "application/json; charset=utf-8")
            elif u.path == "/device-shot":
                png, err = device_shot((q.get("h") or [""])[0])
                if png:
                    self._send(200, png, "image/png")
                else:
                    self._send(503, "<!doctype html><meta charset=utf-8><p>" + html.escape(err or "нет снимка") + "</p>")
            elif u.path == "/lists":
                self._send(200, lists_page(ROUTER.run))
            elif u.path == "/pool":
                self._send(200, pool_page(ROUTER.run, probe=True))
            elif u.path == "/rotations":
                self._send(200, rotations_page(ROUTER.run, probe=True))
            elif u.path == "/latency.json":
                self._send(200, latency_json(), "application/json; charset=utf-8")
            elif u.path == "/live.json":
                self._send(200, live_json(ROUTER.run), "application/json; charset=utf-8")
            elif u.path == "/log":
                n = min(int((q.get("n") or ["120"])[0]), 1000)
                self._send(200, log_page(ROUTER.run, n))
            elif u.path == "/healthz":
                self._send(200, "ok")
            else:
                d = collect(ROUTER.run)
                d["host"] = ROUTER.host
                self._send(200, render_page(d))
        except Exception as e:   # SSH умер и не поднялся и т.п.
            self._send(503, f"<!doctype html><meta charset=utf-8><p class=x>роутер недоступен: "
                            f"{html.escape(str(e))}</p><p><a href=/>повторить</a></p>")

    def do_POST(self):
        u = urlparse(self.path)
        if u.path not in ("/action", "/rules-edit", "/devices-edit"):
            self._send(404, "not found")
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(min(length, 400000)).decode("utf-8"))
        submitted_token = (form.get("csrf") or [""])[0]
        if not hmac.compare_digest(submitted_token.encode("utf-8"), ACTION_TOKEN.encode("utf-8")):
            if u.path in ("/devices-edit", "/rules-edit"):
                self._send(403, json.dumps({"ok": False, "error": "Страница устарела после перезапуска панели — обновите её (F5)."},
                                           ensure_ascii=False), "application/json; charset=utf-8")
            else:
                self._send(403, "invalid request token")
            return
        if u.path == "/devices-edit":
            # кнопки вкладки «Устройства»: статические аренды DHCP (uci) и ADB-адреса
            try:
                res = devices_action(form, ROUTER.run_uncached)
                ROUTER.invalidate()      # иначе /devices.json и «Трафик» до 15/60 с показывают старые имена
                body, code = json.dumps(res, ensure_ascii=False), 200
            except ValueError as e:
                body, code = json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False), 400
            except Exception as e:
                body, code = json.dumps({"ok": False, "error": "ошибка панели: %s" % e}, ensure_ascii=False), 503
            self._send(code, body, "application/json; charset=utf-8")
            return
        if u.path == "/rules-edit":
            # кнопки вкладки «Трафик»: проба напрямую и правка двух списков владельца (горячая заливка)
            try:
                body, code = json.dumps(list_action(form), ensure_ascii=False), 200
            except ValueError as e:
                body, code = json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False), 400
            except Exception as e:
                body, code = json.dumps({"ok": False, "error": "ошибка панели: %s" % e}, ensure_ascii=False), 503
            self._send(code, body, "application/json; charset=utf-8")
            return
        action = (form.get("do") or [""])[0]
        tag = (form.get("tag") or [""])[0].strip()
        if action not in ACTIONS or ("{tag}" in ACTIONS[action] and
                                     not re_fullmatch_tag(tag)):
            self._send(400, "bad action")
            return
        try:
            ROUTER.run_uncached(ACTIONS[action].format(tag=tag), timeout=10)
            ROUTER.invalidate()
        except Exception as e:
            self._send(503, f"action failed: {html.escape(str(e))}")
            return
        self.send_response(302)
        self.send_header("Location", "/")
        self.end_headers()


def re_fullmatch_tag(tag):
    """Тег ноды: буквы/цифры/дефис/подчёрк, 2..48 симв. — не даём писать мусор в пин."""
    return bool(re.fullmatch(r"[\w.-]{2,48}", tag))


def main():
    global ROUTER
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=HOST_DEFAULT)
    ap.add_argument("--port", type=int, default=PORT_DEFAULT)
    args = ap.parse_args()
    pw = os.environ.get("ROUTER_PASS", PASS_DEFAULT)
    ROUTER = Router(args.host, pw)
    ROUTER.host = args.host
    stop = threading.Event()
    threading.Thread(target=collector_loop, args=(stop,), daemon=True,
                     name="traffic-collector").start()
    srv = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"web-board: http://0.0.0.0:{args.port}/ (роутер {args.host}); "
          f"вкладка «Трафик»: /traffic; Ctrl+C — выход")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        stop.set()
        pass


if __name__ == "__main__":
    main()
