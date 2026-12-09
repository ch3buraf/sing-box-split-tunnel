#!/usr/bin/env python3
"""web-board — веб-панель диагностики «матрёшки» (Jeton AX3000) на ноутбуке.

Локальный HTTP-сервер (stdlib, без зависимостей) на 0.0.0.0:8123; данные собирает
по SSH (paramiko) ОДНИМ сборным sh-скриптом (паттерн HEALTH_SH из diag-ax3000.py),
кэш 15 с. Роутер не изменяется — только чтение, кроме кнопок:
  pin/unpin ноды (/tmp/api-pin.man — штатный ручной пин governor'а),
  обновить MATRIX (снятие throttle-флага /tmp/subhub.lastmatrix).
Каждое действие пишется в subhub.log тегом [WEB] (аудит). Рестартов нет.

Запуск: web-board.bat (или python web-board.py [--port 8123 --host 192.168.1.1]).
Пароль: env ROUTER_PASS (дефолт совпадает с diag-ax3000.py). Доступ LAN-only, без auth.
"""
import argparse
import hmac
import html
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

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
    "<style>body{max-width:1200px;margin:0 auto;padding:24px;background:#f2f5f2;color:#1c2924;"
    "font:15px/1.55 system-ui,'Segoe UI',sans-serif}h1,h2{color:#1c2924!important}h1{font-size:24px}"
    "h2{font-size:17px;border-bottom:1px solid #dfe6e0;padding-bottom:8px;margin-top:24px}"
    "a{color:#17665a}a:hover{color:#104b43}table{border-collapse:collapse;max-width:100%}"
    "td,th{border-color:#dfe6e0;padding:8px 10px}th{color:#53645a}.dim{color:#687771}"
    ".card{background:#fff;border:1px solid #dfe6e0;border-radius:13px;padding:15px;margin:11px 0;box-shadow:0 4px 16px #20352a08}"
    ".chip{background:#edf1ee;border-color:#dce4dd;border-radius:999px;padding:5px 10px;color:#405248}"
    ".feed{background:#f8faf8;border:1px solid #dfe6e0;border-radius:11px;padding:12px;max-height:420px;overflow:auto}"
    "input,button,select{background:#fff;color:#203029;border:1px solid #cbd6ce;border-radius:9px;padding:9px 12px;font:inherit}"
    "button{cursor:pointer;min-height:44px}button:hover{background:#f1f5f2}"
    "@media(max-width:700px){body{padding:14px}table{display:block;overflow-x:auto;white-space:nowrap}h1{font-size:21px}}"
    "</style>"
)


def style_secondary_page(body):
    """Apply the shared responsive layout to the detail pages."""
    body.insert(1, '<meta name=viewport content="width=device-width,initial-scale=1">')
    body.insert(3, SECONDARY_PAGE_STYLE)
    return body

# ───────────────────────── сборный sh-скрипт (один SSH-вызов) ─────────────────────────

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
# 09.12.2026: проба тоннеля переведена с YouTube на Discord. YouTube уходит в ПОЛОСУ
# (rule-set zapret-direct -> outbound zapret-socks), поэтому проба по YouTube мерила полосу,
# а не тоннель, и панель краснела ложно. Discord в полосу не входит и напрямую заблокирован.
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
'''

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
'''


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
    """Дельты скорости между снапами /connections по id соединений (один снап за раз)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._prev = {}      # id -> (down, up)
        self._ts = None
        self._totals = {"proxy": 0.0, "direct": 0.0}   # байт/с по веткам

    def reset(self):
        with self._lock:
            self._prev = {}
            self._ts = None
            self._totals = {"proxy": 0.0, "direct": 0.0}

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
            return {
                "per_rule": {f"{b}|{c}": {"n": v[0], "bps": int(v[1])} for (b, c), v in per_rule.items()},
                "inbound": {"tcp-redir": redir, "forced-in": forced, "tun-udp": tun, "unknown": unknown},
                "bps": self._totals,
                "rate_ready": dt > 0,
            }


LIVE = LiveDelta()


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
        ".wrap{max-width:1080px;margin:auto;padding:26px 28px 56px}.top{display:flex;align-items:center;justify-content:space-between;gap:22px;margin-bottom:20px}",
        ".brand{display:flex;align-items:center;gap:12px}.brand-mark{width:40px;height:40px;border-radius:13px;background:#203d35;display:grid;place-items:center;color:#fff;font-weight:800;font-size:18px}",
        ".brand h1{font-size:20px;line-height:1.15;margin:0;letter-spacing:-.02em}.subtitle,.muted{color:#687771}.subtitle{font-size:13px;margin-top:4px}",
        ".nav{display:flex;gap:3px;flex-wrap:wrap}.nav a{padding:8px 10px;border:1px solid transparent;border-radius:9px;color:#47574f;font-size:13px}.nav a:hover{background:#e5ebe6;border-color:#d6dfd8;text-decoration:none}",
        ".panel{background:#fff;border:1px solid #dfe6e0;border-radius:18px;padding:22px;margin:13px 0;box-shadow:0 3px 12px #20352a08}",
        ".hero{display:flex;align-items:center;gap:14px;padding:19px 22px;border:0;background:#203d35;color:#fff;box-shadow:0 8px 24px #20352a18}.status-dot{width:11px;height:11px;border-radius:50%;margin-top:1px;flex:none;background:#59d39a;box-shadow:0 0 0 5px #59d39a22}.status-bad{background:#572d2c}.status-bad .status-dot{background:#ff7770;box-shadow:0 0 0 5px #ff777022}.status-warn{background:#544426}.status-warn .status-dot{background:#ffd36c;box-shadow:0 0 0 5px #ffd36c22}",
        ".hero h2{font-size:23px;line-height:1.25;margin:0 0 3px;letter-spacing:-.03em}.hero p{margin:0;color:#d4e4dc;font-size:13px}.hero-meta{margin-left:auto;text-align:right;font-size:12px;color:#c1d2c9}.hero .ok{color:#aaf0ca}.hero .warn{color:#ffe09a}.hero .bad{color:#ffaaa5}",
        ".section-title{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin:0 0 17px}.section-title h2{font-size:20px;margin:0;letter-spacing:-.025em}.section-title small{color:#687771}",
        ".route-grid{display:grid;grid-template-columns:150px 28px minmax(0,1fr);align-items:stretch;gap:12px}.route-box{background:#f7f9f7;border:1px solid #e0e7e1;border-radius:15px;padding:17px;min-width:0}.route-box strong{display:block;font-size:15px}.route-box p{font-size:13px;color:#58675f;margin:5px 0 0}.route-box.source{display:flex;flex-direction:column;justify-content:center}.route-arrow{display:grid;place-items:center;color:#789087;font-size:22px}.route-arrow:after{content:'→'}",
        ".route-branches{display:grid;grid-template-columns:1fr 1fr;gap:10px}.branch{border-radius:12px;padding:14px;background:#edf1ff;border:1px solid #d8defa;color:#293d91;min-width:0}.branch.direct{background:#eff5df;border-color:#dce7bd;color:#405719}.branch .tag{font-size:10px;text-transform:uppercase;letter-spacing:.09em;color:inherit;opacity:.76}.branch strong{margin:4px 0 7px}.branch .metric{font-size:12px;color:inherit;opacity:.88}.branch p{font-size:12px;color:inherit;opacity:.82;margin:6px 0 0;overflow-wrap:anywhere}",
        ".side-routes{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:9px;margin-top:10px}.side-route{border:1px solid #e2e8e3;border-radius:11px;padding:11px 13px;background:#f8faf8}.side-route h3{font-size:13px;margin:0 0 3px}.side-route p{font-size:12px;color:#58675f;margin:0}",
        ".node-row{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.node-main{flex:1;min-width:220px}.node-main strong{display:block;font-size:21px;word-break:break-word;letter-spacing:-.02em}.node-main span{font-size:12px;color:#687771}.auto-candidate{display:block;margin-top:5px;color:#58675f;font-size:12px}.node-controls{margin-top:15px;padding:14px;background:#f7f9f7;border:1px solid #e2e8e3;border-radius:14px}.node-choice-form{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:end;gap:10px}.node-aux-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:11px;padding-top:11px;border-top:1px solid #e2e8e3}.node-aux-actions form{margin:0}.node-aux-actions .node-check-form{margin-left:auto}.node-aux-actions button,.node-choice-form button{white-space:nowrap}.actions{display:flex;align-items:end;gap:8px;flex-wrap:wrap;margin-top:12px}button,select{border:1px solid #cbd6ce;background:#fff;color:#203029;border-radius:10px;padding:8px 13px;font:inherit;font-size:13px;min-height:44px}button{cursor:pointer}button:hover{background:#f1f5f2;border-color:#90a398}.primary{background:#245d4e;border-color:#245d4e;color:white;font-weight:650}.primary:hover{background:#194b3d;color:#fff}.secondary{background:#f6f8f6}.field{display:grid;gap:4px;color:#4f6057;font-size:12px}.field select{min-width:250px;width:100%}",
        ".pill{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:3px 8px;font-size:11px;background:#edf1ee;color:#4b5c53;border:1px solid #dce4dd}.pill.ok{background:#e8f4ec;border-color:#cce5d2;color:#216b42}.pill.warn{background:#fbf2df;border-color:#eedbab;color:#80570d}.pill.bad{background:#fbeaea;border-color:#f0caca;color:#a62e2e}",
        ".rule-list{display:flex;gap:6px;flex-wrap:wrap}.live-note{font-size:12px;color:#687771;margin:9px 0 0}.table-wrap{overflow-x:auto}.feed{font:12px/1.55 ui-monospace,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto}.feed div{padding:3px 0;border-bottom:1px solid #e7ece8}.bad{color:#a62e2e}.ok{color:#216b42}.warn{color:#80570d}",
        ".details{margin-top:10px}.details summary,.control-details summary,.route-more summary{cursor:pointer;color:#43554b;font-weight:600;font-size:13px;list-style:none}.details summary::-webkit-details-marker,.control-details summary::-webkit-details-marker,.route-more summary::-webkit-details-marker{display:none}.details summary:before,.control-details summary:before,.route-more summary:before{content:'+';display:inline-grid;place-items:center;width:19px;height:19px;margin-right:8px;border:1px solid #d8e0d9;border-radius:6px;color:#426054}.details[open] summary:before,.control-details[open] summary:before,.route-more[open] summary:before{content:'−'}.details-body{padding-top:12px}.details-section{padding:10px 0;border-top:1px solid #e8ede8}.details-section:first-child{border-top:0}.details-section>summary{font-size:14px}",
        "table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e5eae5;vertical-align:top}th{color:#53645a;font-weight:600}.current-row{background:#edf5ee}.foot{color:#79877f;font-size:11px;margin-top:18px}.control-details,.route-more{border-top:1px solid #e8ede8;margin-top:14px;padding-top:11px}.activity-details{margin-top:12px}.activity-details p{margin:0 0 8px}.action-note{font-size:12px;color:#687771;margin:8px 0 0}",
        "@media(max-width:900px){.top{align-items:flex-start;flex-direction:column;gap:10px}.nav{width:100%;justify-content:space-between}}",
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
        "</style></head><body><main class=wrap>",
        '<header class=top><div class=brand><div class=brand-mark aria-hidden=true>J</div>'
        '<div><h1>Jeton · домашняя сеть</h1><div class=subtitle>Понятный обзор маршрутов и состояния роутера</div></div></div>'
        '<nav class=nav aria-label="Разделы панели"><a href="/pool">Ноды</a><a href="/lists">Правила</a>'
        '<a href="/rotations">Подписки</a><a href="/conns">Трафик</a><a href="/log?n=200">Журнал</a></nav></header>',
        f'<section class="panel hero {status_class}" aria-live=polite><div class=status-dot aria-hidden=true></div>'
        f'<div><h2 id=health-title>{h(status_title)}</h2><p id=health-copy>{h(status_copy)}</p></div>'
        f'<div class=hero-meta><span id=live-status>Подключаем данные о трафике…</span><br>'
        f'<span id=live-age>Открыто в {stamp}; данные обновляются примерно каждые {int(CACHE_TTL)} с</span></div></section>',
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
        parts.append(f'<form class=node-choice-form method=post action=/action onsubmit="return confirm(\'Выбрать этот сервер вручную? Jeton перестанет менять его автоматически.\')">'
                     f'<input type=hidden name=csrf value="{token}"><label class=field for=pin-target>Выбрать сервер для VPN'
                     '<select id=pin-target name=tag>')
        for tag in d["pool"]:
            selected = " selected" if tag == sel else ""
            parts.append(f'<option value="{h(tag, quote=True)}"{selected}>{h(tag)}</option>')
        parts.append('</select></label><button class=primary name=do value=pin>Выбрать сервер вручную</button></form>')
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
        if len(score_parts) >= 2:
            svc = score_parts[0]
            delay = score_parts[1]
            score = f"{svc}/4 сервисов · {delay} мс" if delay != "0" else f"{svc}/4 сервисов · нет свежего замера"
        else:
            score = "нет оценки"
        own_ip = d.get("tag_ip", {}).get(tag)
        dt = dial.get(own_ip, 0) if own_ip else 0
        dt_class = "bad" if dt >= 5 else ("warn" if dt > 0 else "ok")
        mark = " · сейчас выбрана" if tag == sel else ""
        state = "кулдаун" if tag in d["cooldowns"] else ("ручной выбор" if tag == pin else "доступна для автовыбора")
        row_cls = "current-row" if tag == sel else ""
        dial_text = str(dt) if own_ip else "мост / IP не сопоставлен"
        parts.append(f'<tr class="{row_cls}"><td><b>{h(tag)}</b>{h(mark)}</td><td>{h(score)}</td>'
                     f'<td class={dt_class}>{h(dial_text)}</td><td>{h(state)}</td></tr>')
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
</script></main></body></html>''')
    return "\n".join(parts)


def conns_page(run, flt=""):
    """Страница /conns: один снап clash /connections, агрегат host+egress по трафику."""
    raw = run("curl -s -m 5 http://127.0.0.1:9090/connections", timeout=15)
    start = raw.find('{"connections"')
    rows = []
    total = 0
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
                a = agg.setdefault((host, chains), [0, 0, 0])
                a[0] += 1
                a[1] += int(c.get("download", 0))
                a[2] += int(c.get("upload", 0))
            rows = sorted(agg.items(), key=lambda kv: (-kv[1][1], -kv[1][0]))
        except (ValueError, IndexError):
            rows = []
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

    body = [f"<!doctype html><meta charset=utf-8><title>Соединения</title>",
            "<style>body{background:#10151c;color:#d8dee6;font:13px/1.4 system-ui;margin:10px}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #2a3644;padding:2px 6px}"
            "th{color:#7ab7ff;text-align:left}input,button{background:#1b2530;color:#d8dee6;border:1px solid #2a3644}"
            ".dim{color:#8b98a5}</style><h2 style=color:#7ab7ff>Соединения</h2>",
            '<form method=get><input name=f value="' + h(flt) + '" placeholder=фильтр>'
            '<button>фильтр</button> <a href=/conns>без фильтра</a> <a href=/>←панель</a></form>',
            f"<p class=dim>соединений в снимке: {total}, показано: {len(rows)} (один снимок, правило 40). Объём — накопленные байты за жизнь соединений, не скорость.</p>",
            "<table><tr><th>соединений</th><th>сайт</th><th>путь по clash</th><th>получено всего</th><th>отправлено всего</th></tr>"]
    body = style_secondary_page(body)
    for (host, chain), (n, down, up) in rows[:60]:
        body.append(f"<tr><td>{n}</td><td>{h(host)}</td><td>{h(chain)}</td>"
                    f"<td>{fb(down)}</td><td>{fb(up)}</td></tr>")
    body.append("</table></html>")
    return "\n".join(body)


def log_page(run, n=120):
    out = run(f"tail -n {int(n)} {LOG}", timeout=15)
    body = ["<!doctype html><meta charset=utf-8><title>Журнал</title>",
            "<style>body{background:#10151c;color:#d8dee6;font:12px/1.45 Consolas,monospace;margin:10px}"
            "a{color:#7ab7ff}</style>",
            f'<a href=/>←панель</a> <h2 style=color:#7ab7ff>Журнал, хвост {int(n)}</h2>',
            f"<pre>{html.escape(out)}</pre></html>"]
    body = style_secondary_page(body)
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
    if snapshot_valid:
        live = LIVE.update(conns)
    else:
        LIVE.reset()
        live = {
            "inbound": {"tcp-redir": 0, "forced-in": 0, "tun-udp": 0, "unknown": 0},
            "per_rule": {}, "bps": {"proxy": 0, "direct": 0}, "rate_ready": False,
        }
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
    return json.dumps({
        "ts": time.time(),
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


def lists_page(run):
    """Страница /lists: живое состояние списков и «масок» обхода."""
    sh = r'''
echo "###TUNIPS###"
nft list set ip vpnredir tunnel_ips 2>/dev/null | tr ',' '\n' | sed -n 's/^[[:space:]]*\([0-9.]*\) timeout \([0-9]*\)s expires \([0-9]*\)s.*/\1|осталось \3с|\2/p' | head -n 40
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
    out = run(sh, timeout=25)
    sec = parse_sections(out)
    h = html.escape

    tunips = []
    for ln in sec.get("TUNIPS", []):
        p = ln.split("|")
        if len(p) == 3:
            tunips.append(p)
    learned = {}
    user = {}
    target = None
    for ln in sec.get("LEARNED", []) + ["--x"]:
        if ln.startswith("-- "):
            if target is not None:
                pass
            target = ln[3:]
            learned.setdefault(target, [])
            continue
        if ln and target:
            learned[target].append(ln)
    for ln in sec.get("USER", []):
        if ln.startswith("-- "):
            target = ln[3:]
            user.setdefault(target, [])
            continue
        if ln and target:
            user[target].append(ln)
    dnspool = kv(sec.get("DNSPOOL", []))

    def ulist(title, items, cls=""):
        body = [f"<h2>{title}</h2>"]
        if items:
            body.append('<div class=chips>' + " ".join(f'<span class="chip {cls}">{h(i)}</span>' for i in items) + "</div>")
        else:
            body.append('<p class=dim>пусто</p>')
        return "\n".join(body)

    body = ["<!doctype html><meta charset=utf-8><title>Списки и маски</title>",
            "<style>body{background:#10151c;color:#d8dee6;font:14px/1.45 system-ui;margin:12px;max-width:1100px}"
            "h1,h2{color:#7ab7ff}h2{font-size:15px;border-bottom:1px solid #2a3644;padding-bottom:3px}"
            ".chip{display:inline-block;background:#1b2530;border:1px solid #2a3644;border-radius:6px;padding:2px 8px;margin:2px;font-size:12px}"
            ".chip.exp{border-color:#b58900;color:#ffd75e}.dim{color:#8b98a5}a{color:#7ab7ff}"
            "table{border-collapse:collapse}td,th{border:1px solid #2a3644;padding:2px 7px;font-size:13px}</style>",
            '<h1 style=font-size:18px>Списки и «маски» обхода <a style=float:right;font-size:13px href=/>←панель</a></h1>',
            "<p class=dim>живое состояние: что сейчас реально крутится на роутере</p>",

            "<h2>Рефлекс sb-fallback: nft tunnel_ips (IP, утащенные в тоннель)</h2>",
            ('<table><tr><th>IP</th><th>осталось</th><th>лестница</th></tr>' +
             "".join(f'<tr><td>{h(p[0])}</td><td class=warn>{h(p[1])}</td><td class=dim>{h(p[2])}</td></tr>'
                     for p in tunips) + "</table>") if tunips else '<p class=dim>множество пусто — прямой путь здоров</p>',

            ulist("sb-learn: выучено «в тоннель» (learned-tunnel.json)",
                  learned.get("learned-tunnel.json", []), "ok"),
            ulist("sb-learn: выучено «напрямую» (learned-direct.json)",
                  learned.get("learned-direct.json", [])),

            ulist("user-tunnel.json (владелец: всегда в тоннель)",
                  user.get("user-tunnel.json", []), "ok"),
            ulist("user-direct.json (владелец: всегда напрямую)",
                  user.get("user-direct.json", [])),

            "<h2>DNS-пул</h2>" +
            f'<span class="chip">основной пул: <b>{h(dnspool.get("pool_cur", "?"))}</b></span>' +
            f'<span class="chip">doh-direct: <b>{h(dnspool.get("doh_cur", "?"))}</b></span>' +
            '<span class="dim"> (remote-doh — заблокированные через тоннель; .ru — локальный пул)</span>',

            "<h2>Размеры rule-set'ов</h2><table><tr><th>файл</th><th>байт</th></tr>" +
            "".join(f'<tr><td>{h(p[1])}</td><td class=dim>{h(p[2])}</td></tr>'
                    for p in (ln.split() for ln in sec.get("RSIZE", [])) if len(p) == 3) +
            "</table></html>"]
    body = style_secondary_page(body)
    return "\n".join(body)


def rotations_page(run):
    """Страница /rotations: ротации ключей/адресов и авторазбор подписок."""
    sh = r'''
echo "###LEDGER###"
awk -F'|' '$1=="T"{printf "%-20s %-11s %s %s\n", $2, $3, $6, ($5>0?"cooldown-until=" $5:"")} $1=="G"{print "GEN " $2 " " $3}' /etc/sing-box/sub-rotate.state 2>/dev/null
echo "###INV###"
awk -F'|' '{print $1 "|" $2 "|" $3 "|" $4}' /etc/sing-box/sub-sync.state 2>/dev/null
echo "###FEED###"
grep -E '\[ROTATE\]|\[SUBSYNC\]' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 25
echo "###END###"
'''
    out = run(sh, timeout=20)
    sec = parse_sections(out)
    h = html.escape
    rows, gen, inv = [], [], {}
    for ln in sec.get("LEDGER", []):
        if ln.startswith("GEN "):
            gen.append(ln)
        else:
            rows.append(ln)
    for ln in sec.get("INV", []):
        p = (ln.split("|") + ["", "", "", ""])[:4]
        prov, name, proto, addr = p
        inv.setdefault(prov, []).append((name, proto, addr))
    body = ["<!doctype html><meta charset=utf-8><title>Ротации</title>",
            "<style>body{background:#10151c;color:#d8dee6;font:14px/1.45 system-ui;margin:12px;max-width:1100px}"
            "h1,h2{color:#7ab7ff}h2{font-size:15px}.dim{color:#8b98a5}a{color:#7ab7ff}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #2a3644;padding:2px 7px;font-size:13px;text-align:left}"
            ".feed{font:12px/1.5 Consolas,monospace;white-space:pre-wrap;word-break:break-all}"
            ".chip{display:inline-block;background:#1b2530;border:1px solid #2a3644;border-radius:6px;padding:2px 8px;margin:2px;font-size:12px}</style>",
            '<h1 style=font-size:18px>Ротации и подписки <a style=float:right;font-size:13px href=/>←панель</a></h1>',
            "<h2>Ledger ротатора (sub-rotate.state)</h2>",
            '<table><tr><th>тег</th><th>статус</th><th>заметка</th><th>кулдаун</th></tr>']
    body = style_secondary_page(body)
    for ln in rows:
        p = ln.split(None, 3)
        body.append("<tr>" + "".join(f"<td>{h(x)}</td>" for x in (p + ["", "", "", ""])[:4]) + "</tr>")
    body.append("</table>")

    # инвентарь подписок: то же, что видит Happ; помечаем, где нода используется
    used = {"provb": "в конфиге есть мостовые маршруты и нода в пуле",
            "provc": "часть вариантов используется в пуле auto",
            "prova": "есть прямые маршруты -sb и мостовые @xr"}
    body.append("<h2>Инвентарь подписок (sub-sync.state) — тот же список, что отдаёт Happ</h2>")
    for prov in ("provb", "provc", "prova"):
        items = inv.get(prov, [])
        body.append(f"<p><b>{h(prov)}</b>: {len(items)} нод — <span class=dim>{h(used.get(prov, ''))}</span></p>")
        body.append('<table><tr><th>имя</th><th>протокол</th><th>адрес</th></tr>')
        for name, proto, addr in items:
            fake = "заглушка" if addr in ("google.com", "0.0.0.0") else ""
            cls = ' class=dim' if fake else ""
            body.append(f'<tr{cls}><td>{h(name)}</td><td>{h(proto)}</td>'
                        f'<td>{h(addr)}{" <span class=warn>[" + fake + "]</span>" if fake else ""}</td></tr>')
        body.append("</table>")
    body.append('<p class=dim>в пул auto включены только проверенные ноды; добавление из резерва — по слову владельца</p>')
    body.append(f'<p class=dim>{"; ".join(h(g) for g in gen) or "поколение: нет записи"}</p>')
    body.append("<h2>Лента [ROTATE]/[SUBSYNC]</h2><div class=feed>" +
                "\n".join(h(x) for x in reversed(sec.get("FEED", []))) + "</div></html>")
    return "\n".join(body)


def pool_page(run):
    """Страница /pool: наглядная воронка «подписка → проверки → пул» по каждому источнику."""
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
awk -F'|' '{print $1}' /etc/sing-box/sub-sync.state 2>/dev/null | sort | uniq -c
echo "###MATRIX###"
grep '\[MATRIX\]' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -n 1
echo "###SCORE###"
for f in /tmp/api-score/*; do [ -f "$f" ] && echo "score $(basename "$f") $(cat "$f")"; done 2>/dev/null
echo "###SEL###"
echo -n "sel="; curl -s -m 3 http://127.0.0.1:9090/proxies/proxy 2>/dev/null | grep -o '"now": *"[^"]*"' | head -n 1 | cut -d'"' -f4; echo
echo -n "free_now="; curl -s -m 3 http://127.0.0.1:9090/proxies/free-auto 2>/dev/null | grep -o '"now": *"[^"]*"' | head -n 1 | cut -d'"' -f4; echo
echo "###END###"
'''
    out = run(sh, timeout=30)
    sec = parse_sections(out)
    h = html.escape

    pool, fpool, ob, inv_counts, scores = [], [], {}, {}, {}
    for ln in sec.get("POOLT", []):
        p = ln.split()
        if len(p) == 3 and p[0] == "umember":
            (fpool if p[2] == "free-auto" else pool).append(p[1])
    for ln in sec.get("OB", []):
        p = (ln.split("|") + ["", ""])[:2]
        if p[0]:
            ob[p[0]] = p[1]
    for ln in sec.get("INV", []):
        p = ln.split()
        if len(p) == 2:
            inv_counts[p[1]] = int(p[0])
    for ln in sec.get("SCORE", []):
        parts = ln.split(None, 2)
        if len(parts) >= 2:
            scores[parts[1]] = parts[2] if len(parts) > 2 else ""
    sel = kv(sec.get("SEL", [])).get("sel", "?")
    free_now = kv(sec.get("SEL", [])).get("free_now", "?")
    matrix = (sec.get("MATRIX") or [""])[-1]

    # бесплатный масс-пул из локального SSOT (файл харвестера на ПК)
    mass_n = 0
    try:
        mass_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "out", "freenodes", "massive-pool.json")
        mass = json.load(open(mass_path, encoding="utf-8"))
        mass_n = len(mass.get("nodes", [])) if isinstance(mass, dict) else len(mass)
    except Exception:
        pass

    def config_count(prefix):
        return sum(tag.startswith(prefix) for tag in ob)

    def funnel(sub_n, sub_note, checked_n, checked_note, in_pool, pool_note, cls="ok"):
        t = ('<table style=width:auto><tr>'
             f'<td class=dim>источник</td><td><b>{sub_n}</b> {h(sub_note)}</td><td>→</td>'
             f'<td class=dim>в конфиге</td><td><b>{checked_n}</b> {h(checked_note)}</td><td>→</td>'
             f'<td class=dim>в пуле</td><td class={cls}><b>{in_pool}</b> {h(pool_note)}</td></tr></table>')
        return t

    body = ["<!doctype html><meta charset=utf-8><title>Как собран пул</title>",
            "<style>body{background:#10151c;color:#d8dee6;font:14px/1.45 system-ui;margin:12px;max-width:1100px}"
            "h1,h2{color:#7ab7ff}h2{font-size:15px;border-bottom:1px solid #2a3644;padding-bottom:3px}"
            ".dim{color:#8b98a5}a{color:#7ab7ff}"
            "table{border-collapse:collapse}td,th{border:1px solid #2a3644;padding:3px 8px;font-size:13px;text-align:left}"
            ".chip{display:inline-block;background:#1b2530;border:1px solid #2a3644;border-radius:6px;padding:2px 8px;margin:2px;font-size:12px}"
            ".card{background:#161e27;border:1px solid #2a3644;border-radius:8px;padding:10px 14px;margin:10px 0}"
            ".warn{color:#ffd75e}.bad{color:#ff7b72}.ok{color:#7ec97e}</style>",
            '<h1 style=font-size:18px>Как собран пул нод <a style=float:right;font-size:13px href=/>←панель</a></h1>',
            f'<p>Сейчас в <b>auto</b> {len(pool)} платных нод, в <b>free-auto</b> {len(fpool)} бесплатных; '
            f'egress: <b>{h(sel)}</b>; халява сейчас: <b>{h(free_now)}</b>. '
            f'Последняя матрица доступности: <span class=dim>{h(matrix[:80])}…</span></p>']
    body = style_secondary_page(body)

    body.append('<div class=card><h2>1. pay-provc — подписка (Reality)</h2>' +
                funnel(inv_counts.get("provc", 0), "в подписке (заглушки отфильтрованы)",
                       config_count("pay-provc-"), "outbound'ов pay-provc-*",
                       len([t for t in pool if t.startswith("pay-provc")]), "членов пула auto") +
                '<p class=dim>По одному UUID на страну; в матрице все доменные provc живы (артефакт «мёртвых»'
                ' был из-за пробы голого IP без SNI — починен 01.12)</p></div>')

    body.append('<div class=card><h2>2. pay-prova — подписка (Reality, ротация UUID 27.11)</h2>' +
                funnel(inv_counts.get("prova", 0), "в подписке",
                       config_count("pay-prova-"), "outbound'ов pay-prova-*",
                       len([t for t in pool if t.startswith("pay-prova")]), "членов пула auto") +
                '<p class=dim>Прямые варианты (-sb, sing-box) и мостовые (@xr, через Xray) дают два пути к серверам; '
                'ротатор обновляет UUID и адреса автоматически</p></div>')

    body.append('<div class=card><h2>3. pay-provb — подписка (страна = свой ключ)</h2>' +
                funnel(inv_counts.get("provb", 0), "в подписке (заглушки не используются)",
                       config_count("pay-provb-"), "outbound'ов pay-provb-*",
                       len([t for t in pool if "provb" in t]), "член пула auto (provb-3)") +
                '<p class=dim>Адреса provb могут меняться ежедневно — ротатор обновляет их сам. '
                'Неиспользуемые варианты остаются резервом и добавляются в пул по слову владельца.</p></div>')

    free_note = "файл massive-pool.json найден" if mass_n else "файл massive-pool.json не найден"
    body.append('<div class=card><h2>4. free — резерв free-auto</h2>' +
                f'<p>Источник на ПК: <b>{mass_n or "—"}</b> кандидатов ({h(free_note)}). '
                f'На роутере в free-auto: <b>{len(fpool)}</b>; выбрана сейчас: <b>{h(free_now)}</b>.</p>' +
                '<p class=dim>Кандидаты из источника не означают, что все они проверены или находятся на роутере. '
                'Резерв используется, когда платные ноды недоступны; '
                'в историческом замере за 121 ч бесплатный резерв использовался около 142 мин; '
                'governor замеряет скорость и возвращается на платные ноды.</p></div>')

    body.append("<h2>Члены auto с живыми оценками governor'а (svc/задержка)</h2><p>")
    for tag in pool:
        s = h(scores.get(tag, "—"))
        mark = ' ←текущая' if tag == sel else ''
        body.append(f'<span class="chip">{h(tag)}: {s}{mark}</span> ')
    body.append("</p>")
    body.append('<p class=dim>svc_ok 4/4 = все 4 сервиса (yt/tg/dc/gpt) отвечают через ноду; '
                '0 — оценка от прошлой проверки, обновится при следующем переключении</p></html>')
    return "\n".join(body)

ROUTER = None   # глобальный Router, создаётся в main()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):   # не спамить консоль
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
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
            elif u.path == "/lists":
                self._send(200, lists_page(ROUTER.run))
            elif u.path == "/pool":
                self._send(200, pool_page(ROUTER.run))
            elif u.path == "/rotations":
                self._send(200, rotations_page(ROUTER.run))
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
        if u.path != "/action":
            self._send(404, "not found")
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        submitted_token = (form.get("csrf") or [""])[0]
        if not hmac.compare_digest(submitted_token, ACTION_TOKEN):
            self._send(403, "invalid request token")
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
    srv = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"web-board: http://0.0.0.0:{args.port}/ (роутер {args.host}); Ctrl+C — выход")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
