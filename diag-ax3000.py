#!/usr/bin/env python3
"""diag-ax3000.py — универсальная диагностика домашнего Jeton AX3000 Core по SSH.

Только чтение (read-only), ничего на роутере не меняет, кроме /tmp-файлов проб.
Замена зоопарка inspect-ax3000 / diag-status-udp / diag-discord / tmp-dns-probe6
/ discordprobe / udpprobe (влиты целиком, пробы вшиты строками).

Подкоманды:
  status    общий осмотр: sing-box/tun10/слушатели, конфиг, nft, кронтаб,
            ватчдог subhub/[POOL], ошибки, dnsmasq, память          (~30 сек)
  dns       DNS-цепочка DoH: сокет :5335 → end-to-end nslookup 127.0.0.1
            (dnsmasq → sing-box → local-direct | DoH-через-тоннель) +
            свежие DNS-ошибки                                           (~30 сек)
  dnsmatrix матрица plain-резолверов drill'ом с роутера (UDP 53, +TCP-обход):
            кто жив на замену local-direct; ya.ru + wikipedia.org с
            разбором A/AAAA в Python                                    (~2 мин)
  nodes     замер ВСЕХ vless-нод конфига: латентность ×3 (generate_204)
            + 8 МБ скорость, проба с роутера с bind на WAN             (2-10 мин)
            → обновляет реестр живости out/nodes-registry.json
  registry  реестр нод: живые/мёртвые с историей (когда жива, сколько
            замеров подряд мертва). Мёртвые из конфига НЕ удаляются —
            матрица каждый раз перепроверяет всех «вдруг ожили»
  outages   разбор просадок: журнал governor'а/ватчдога копируется в локальный архив
            (out/monitor/subhub-archive.log) и считается «до/после» активации v4.6:
            прыжки селектора, эпизоды деградации, время на халяве, рестарты/OOM,
            клиентские сбои по журналу монитора; вердикт «в разы лучше»         (~10 сек)
            --save-baseline фиксирует линию «до» в out/monitor/baseline-v45.json
            --hours N — сводка «последние N часов» по архиву журнала (показатели окна,
            покрытие по часам, разбивка по дням) вместо сравнения с линией v4.6
  run       залить локальный .sh на роутер и выполнить: run <файл.sh> [аргументы…] —
            аргументы уходят скрипту позиционными ($1, $2…)                 (--timeout N)
  health    один экран: что живо (процесс, слушатели, тоннель, DNS, nft, крон, память)
  mem       инвентаризация памяти/флеша и что ещё можно освободить
  udp       работает ли UDP (XUDP) через ноды (route-action resolve)   (~2 мин)
  discord   Discord-специфика: DNS доменов, conntrack 50000+, nft udpmark
  all       status + dns

Запуск (из сети Jeton, SSH локальный и работает без интернета):
  python diag-ax3000.py                # = status
  python diag-ax3000.py dns
  python diag-ax3000.py nodes

Флаги:  --host <ip> (умолч. 192.168.1.1)   --pass <пароль> (умолч. домашний)
        --save-config  (только status: слить живой конфиг в out/DIAG-live-*.json)
Пароль также можно задать переменной ROUTER_PASS.
"""
import base64
import datetime
import json
import os
import re
import shlex
import sys
import time

import paramiko

# консоль Windows по умолчанию cp1251 — рамки/кириллица роняют print()
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001  (python без reconfigure — оставляем как есть)
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rotation_sync  # noqa: E402  (маркер подтянутых ротаций для health)

HOST_DEFAULT = "192.168.1.1"
USER = "root"
PASS_DEFAULT = os.environ.get("ROUTER_PASS", "")
HERE = os.path.dirname(os.path.abspath(__file__))

# ─────────────────────────── наборы команд ───────────────────────────

STATUS_CMDS = [
    ("время / sing-box uptime", "date; ps | grep 'sing-box run' | grep -v grep | head -1"),
    ("слушатели :7878 / :5335 / tun10", "netstat -tln 2>/dev/null | grep 7878; netstat -an 2>/dev/null | grep 5335 | head -3; ip link show tun10 2>/dev/null | head -1"),
    ("selector default + urltest-пул", "grep -o '\"default\": \"[^\"]*\"' /etc/sing-box/config.json; grep -A8 '\"type\": \"urltest\"' /etc/sing-box/config.json | head -12"),
    ("clash_api: селектор / urltest-пик / api-pin", "curl -s -m 3 http://127.0.0.1:9090/proxies/proxy 2>/dev/null | grep -o '\"now\": *\"[^\"]*\"'; curl -s -m 3 http://127.0.0.1:9090/proxies/auto 2>/dev/null | grep -o '\"now\": *\"[^\"]*\"' | sed 's/\"now\"/\"urltest\"/'; cat /tmp/api-pin 2>/dev/null || echo '(пина нет — auto)'"),
    ("текущая нода (ESTAB :443)", "netstat -tn 2>/dev/null | grep ESTAB | grep ':443' | awk '{print $5}' | sort | uniq -c | sort -rn | head -6"),
    ("ватчдог subhub: RESTART/ERROR/[POOL]/[DNSPOOL]", "grep -E 'RESTART|START|ERROR|\\[POOL\\]|\\[DNSPOOL\\]' /opt/var/log/subhub/subhub.log 2>/dev/null | tail -15"),
    ("ватчдог subhub: хвост", "tail -8 /opt/var/log/subhub/subhub.log 2>/dev/null"),
    ("dns-pool governor: state + хвост [DNSPOOL]", "cat /opt/etc/dns-pool-state 2>/dev/null; echo ---; grep DNSPOOL /opt/var/log/subhub/subhub.log 2>/dev/null | tail -6"),
    ("ошибки sing-box: счётчик i/o timeout + хвост", "logread 2>/dev/null | grep sing-box | grep -c 'i/o timeout'; logread 2>/dev/null | grep sing-box | grep 'i/o timeout' | tail -5"),
    ("конфиг: DNS-часть", "sed -n '/\"dns\"/,/\"inbounds\"/p' /etc/sing-box/config.json | head -22"),
    ("конфиг: теги outbounds", "grep -o '\"tag\": \"[^\"]*\"' /etc/sing-box/config.json | head -30"),
    ("конфиг: auto_redirect / urltest interval", "grep auto_redirect /etc/sing-box/config.json; grep -E 'interval|tolerance' /etc/sing-box/config.json | head -4"),
    ("бэкапы конфигов в /etc/sing-box", "ls -la /etc/sing-box/ 2>/dev/null | head -14"),
    ("nft: vpnredir + udpmark", "nft list table ip vpnredir 2>/dev/null | head -12; nft list table ip udpmark 2>/dev/null | head -12"),
    ("ip rule + table 2022", "ip rule show; ip route show table 2022 2>/dev/null | head -4"),
    ("rc.local (восстановление nft при буте)", "cat /etc/rc.local 2>/dev/null"),
    ("кронтаб", "crontab -l 2>/dev/null | head -8"),
    ("dnsmasq: сервера (DoH-схема: 127.0.0.1#5335)", "uci show dhcp.@dnsmasq[0] 2>/dev/null | grep -E 'server|noresolv' | head -6"),
    ("init/uci sing-box", "ls /etc/init.d/ | grep -i sing; uci get sing-box.main.enabled 2>/dev/null || echo 'uci-секции нет'"),
    ("память/overlay", "df -h /etc /opt /tmp 2>/dev/null | tail -4; free 2>/dev/null | head -2"),
    ("лог sing-box: хвост", "logread | grep -i sing | tail -5"),
]

DISCORD_CMDS = [
    ("DNS discord: локальный (127.0.0.1)", "nslookup gateway.discord.gg 127.0.0.1 2>&1 | tail -4; nslookup discord.media 127.0.0.1 2>&1 | tail -4"),
    ("DNS discord: прямой (94.140.14.14)", "nslookup gateway.discord.gg 94.140.14.14 2>&1 | tail -4"),
    ("conntrack UDP dport 50000+ (voice)", "grep 'udp' /proc/net/nf_conntrack 2>/dev/null | grep -E 'dport=[5-9][0-9]{4}' | head -10; echo '--- всего udp-записей:'; grep -c 'udp' /proc/net/nf_conntrack 2>/dev/null"),
    ("nft udpmark + discord-udp.sh", "nft list table ip udpmark 2>/dev/null; ps | grep discord-udp | grep -v grep"),
    ("кто держит ESTAB :443", "netstat -tn 2>/dev/null | grep 'ESTAB' | grep ':443' | awk '{print $5}' | sort | uniq -c | sort -rn | head -8"),
    ("ватчдог subhub: хвост", "tail -20 /opt/var/log/subhub/subhub.log 2>/dev/null"),
    ("sing-box лог: хвост", "logread 2>/dev/null | grep sing-box | tail -15"),
]

# ─────────────────────────── вшитые пробы (шли отдельными .sh) ────────
# Обе гонятся НА роутере: тестовый sing-box на 127.0.0.1 с inet4_bind_address=WAN
# (иначе пакет уйдёт в tun10 → ложный DEAD — железное правило №5).

NODES_PROBE_SH = r"""#!/bin/sh
# латентность x3 (generate_204) + 8МБ скорость всех vless-нод из живого конфига
CONFIG="/etc/sing-box/config.json"
PDIR="/tmp/dp"
PORT=10841

mkdir -p "$PDIR"
WAN=$(ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -1)
[ -z "$WAN" ] && { echo "WAN IP не найден"; exit 1; }
echo "WAN=$WAN  ($(date))"

cleanup() { kill -9 $(ps | grep 'run -c /tmp/dp' | grep -v grep | awk '{print $1}') 2>/dev/null; }
trap cleanup EXIT INT TERM HUP
cleanup; sleep 1

servers=$(awk '/"type": "vless"/{w=1;next} w && /"server":/{gsub(/[ \",]/,""); sub(/^server:/,""); print; w=0}' "$CONFIG" | sort -u)
for s in $servers; do
    awk -v srv="\"$s\"" '
        substr($0,1,5)=="    {" { incap=1; buf="" }
        incap { buf=buf $0 "\n" }
        incap && index($0, "\"server\": " srv)>0 { want=1 }
        incap && substr($0,1,5)=="    }" {
            if (want && buf ~ /"type": "vless"/) { printf "%s", buf; exit }
            incap=0; want=0
        }
    ' "$CONFIG" > "$PDIR/node.json"
    [ -s "$PDIR/node.json" ] || { echo "$s: не смог вырезать блок"; continue; }
    tag=$(grep -oE '"tag": "[^"]+"' "$PDIR/node.json" | head -1 | sed 's/.*: "//; s/"//')

    cat > "$PDIR/probe.json" <<EOF
{
  "log": {"level": "error", "timestamp": false},
  "dns": {"servers": [{"tag": "local", "address": "94.140.14.14", "detour": "direct"}]},
  "inbounds": [{"type": "mixed", "tag": "px-in", "listen": "127.0.0.1", "listen_port": $PORT}],
  "outbounds": [$(cat "$PDIR/node.json" | tr -d '\n' | sed -e "s/\"tag\": \"$tag\"/\"tag\": \"test\", \"inet4_bind_address\": \"$WAN\"/" -e "s/[,[:space:]]*\$//"), {"type": "direct", "tag": "direct"}],
  "route": {"final": "test", "auto_detect_interface": true, "default_domain_resolver": {"server": "local"}}
}
EOF
    sing-box run -c "$PDIR/probe.json" >/dev/null 2>&1 &
    pid=$!
    sleep 2

    l1=$(curl -s -o /dev/null -w '%{time_total}' -x http://127.0.0.1:$PORT -m 7 https://www.gstatic.com/generate_204 2>/dev/null)
    l2=$(curl -s -o /dev/null -w '%{time_total}' -x http://127.0.0.1:$PORT -m 7 https://www.gstatic.com/generate_204 2>/dev/null)
    l3=$(curl -s -o /dev/null -w '%{time_total}' -x http://127.0.0.1:$PORT -m 7 https://www.gstatic.com/generate_204 2>/dev/null)
    ok=$(echo "$l1 $l2 $l3" | grep -c '[0-9]')
    if [ "$ok" -eq 0 ]; then
        echo "$tag ($s): МЕРТВА (204 ни разу)"
        kill -9 $pid 2>/dev/null; sleep 1
        continue
    fi
    spd=$(curl -s -o /dev/null -w '%{speed_download}' -x http://127.0.0.1:$PORT -m 20 'https://speed.cloudflare.com/__down?bytes=8000000' 2>/dev/null)
    mbps=$(echo "$spd" | awk '{printf "%.1f", $1*8/1000000}')
    lat=$(echo "$l1 $l2 $l3" | awk '{n=0;s=0; mx=0; mn=9; for(i=1;i<=NF;i++){ if($i>0){n++;s+=$i; if($i>mx)mx=$i; if($i<mn||mn==9)mn=$i}} if(n>0) printf "%.0f/%.0f/%.0fms(ok %d/3)", mn*1000, (s/n)*1000, mx*1000, n}')
    echo "$tag ($s): $lat  ${mbps} Мбит/с"
    kill -9 $pid 2>/dev/null; sleep 1
done
rm -rf "$PDIR"
echo "=== конец ($(date)) ==="
"""

UDP_PROBE_SH = r"""#!/bin/sh
# работает ли UDP (XUDP) через vless-ноды: default_domain_resolver=LOCAL,
# UDP форсируем route-action resolve с server=dnsnode (8.8.8.8 detour=нода).
# 204 = UDP-пакеты туда-обратно через ноду живут. Контроль канала: curl по IP.
CONFIG="/etc/sing-box/config.json"
PDIR="/tmp/up"
PORT=10854

mkdir -p "$PDIR"
WAN=$(ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -1)
[ -z "$WAN" ] && { echo "WAN IP не найден"; exit 1; }
echo "WAN=$WAN  ($(date))"
echo "sing-box version: $(sing-box version 2>/dev/null | head -1)"

cleanup() { kill -9 $(ps | grep 'run -c /tmp/up' | grep -v grep | awk '{print $1}') 2>/dev/null; }
trap cleanup EXIT INT TERM HUP
cleanup; sleep 1

servers=$(awk '/"type": "vless"/{w=1;next} w && /"server":/{gsub(/[ \",]/,""); sub(/^server:/,""); print; w=0}' "$CONFIG" | sort -u)
for s in $servers; do
    awk -v srv="\"$s\"" '
        substr($0,1,5)=="    {" { incap=1; buf="" }
        incap { buf=buf $0 "\n" }
        incap && index($0, "\"server\": " srv)>0 { want=1 }
        incap && substr($0,1,5)=="    }" {
            if (want && buf ~ /"type": "vless"/) { printf "%s", buf; exit }
            incap=0; want=0
        }
    ' "$CONFIG" > "$PDIR/node.json"
    [ -s "$PDIR/node.json" ] || { echo "$s: нет в конфиге"; continue; }
    tag=$(grep -oE '"tag": "[^"]+"' "$PDIR/node.json" | head -1 | sed 's/.*: "//; s/"//')

    cat > "$PDIR/probe.json" <<EOF
{
  "log": {"level": "error", "timestamp": false},
  "dns": {"servers": [
    {"tag": "local", "address": "94.140.14.14", "detour": "direct"},
    {"tag": "dnsnode", "address": "8.8.8.8", "detour": "test"}
  ]},
  "inbounds": [{"type": "mixed", "tag": "px-in", "listen": "127.0.0.1", "listen_port": $PORT}],
  "outbounds": [$(cat "$PDIR/node.json" | tr -d '\n' | sed -e "s/\"tag\": \"$tag\"/\"tag\": \"test\", \"inet4_bind_address\": \"$WAN\"/" -e "s/[,[:space:]]*\$//"), {"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [
      {"action": "resolve", "server": "dnsnode"}
    ],
    "final": "test", "auto_detect_interface": true,
    "default_domain_resolver": {"server": "local"}
  }
}
EOF
    sing-box check -c "$PDIR/probe.json" >/dev/null 2>&1 || { echo "$tag ($s): конфиг пробы невалиден (action resolve не поддержан?)"; continue; }
    sing-box run -c "$PDIR/probe.json" >/dev/null 2>&1 &
    pid=$!
    sleep 2

    rc_ip=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:$PORT -m 10 https://1.1.1.1/ 2>/dev/null)
    rc_dns=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:$PORT -m 10 https://www.gstatic.com/generate_204 2>/dev/null)
    rc_dns2=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:$PORT -m 10 -L https://ipinfo.io/json 2>/dev/null)
    echo "$tag ($s): канал(IP)=$rc_ip  UDP-резолв gstatic=$rc_dns  UDP-резолв ipinfo=$rc_dns2"
    kill -9 $pid 2>/dev/null; sleep 1
done
rm -rf "$PDIR"
echo "=== конец ($(date)) ==="
"""

# ─────────────────────────── SSH-обвязка ──────────────────────────────

def connect(host, pw):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(host, username=USER, password=pw, timeout=15,
                    banner_timeout=30, auth_timeout=30)
    except Exception as e:
        print(f"!! Не подключился к {host}: {e}")
        print("   Ты точно в сети Jeton (Wi-Fi/LAN 192.168.1.x)? SSH работает и без интернета.")
        sys.exit(2)
    return ssh


def make_run(ssh):
    def run(cmd, timeout=30):
        _, out, err = ssh.exec_command(cmd, timeout=timeout)
        return (out.read().decode("utf-8", "replace").strip(),
                err.read().decode("utf-8", "replace").strip())
    return run


def show_sections(run, cmds, timeout=25):
    for title, cmd in cmds:
        o, e = run(cmd, timeout=timeout)
        print(f"━━━ {title} ━━━")
        print(o or e or "(пусто)")
        print()


def upload_text(run, remote, text):
    """Залить текст на роутер чанками по 5460 b64-символов (SSH Jeton хрупкий, >20КБ рвёт сессию)."""
    data = text.replace("\r\n", "\n").encode()
    b64 = base64.b64encode(data).decode()
    run("rm -f /tmp/diagax.b64")
    for i in range(0, len(b64), 5460):
        run(f"printf '%s' '{b64[i:i+5460]}' >> /tmp/diagax.b64")
    o, e = run(f"base64 -d /tmp/diagax.b64 > {remote} && rm -f /tmp/diagax.b64; chmod +x {remote}; wc -c {remote}")
    return o or e


# ─────────────────────────── режимы ───────────────────────────────────

def mode_status(run, save_config=False):
    show_sections(run, STATUS_CMDS)
    if save_config:
        o, _ = run("cat /etc/sing-box/config.json")
        stamp = time.strftime("%Y%m%d-%H%M")
        path = os.path.join(HERE, "out", f"DIAG-live-config-{stamp}.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(o)
        print(f"━━━ живой конфиг сохранён ━━━\n{path} ({len(o)} B)\n")


def mode_dns(run):
    print("━━━ dnsmasq: сервера (ждём 127.0.0.1#5335) ━━━")
    o, _ = run("uci show dhcp.@dnsmasq[0] 2>/dev/null | grep -E 'server|noresolv'")
    print(o or "(пусто)")
    print()

    print("━━━ конфиг: правило hijack-dns + dns-in ━━━")
    o, _ = run("grep -c 'hijack-dns' /etc/sing-box/config.json; grep -o '\"tag\": \"dns-in\"[^}]*' /etc/sing-box/config.json | head -2")
    print(o or "(пусто — правила/инбаунда нет!)")
    print()

    print("━━━ сокеты :5335 (все) ━━━")
    o, _ = run("netstat -an 2>/dev/null | grep 5335")
    print(o or "ПУСТО — sing-box не слушает dns-in!")
    print()

    # end-to-end: loopback не попадает в tun (ip rule local), путь честный.
    # НЕ nc|od: у этого busybox nc урезанный (нет -u/-w), а od отсутствует →
    # старые пробы молча выдавали ПУСТО (артефакт 15.11).
    print("━━━ end-to-end ya.ru → 127.0.0.1 (dnsmasq → sing-box → local-direct) ━━━")
    o, _ = run("timeout 9 nslookup ya.ru 127.0.0.1 2>&1 | tail -8")
    print(o or "ПУСТО/таймаут")

    print("\n━━━ end-to-end wikipedia.org → 127.0.0.1 (DoH через тоннель) ━━━")
    o, _ = run("timeout 12 nslookup wikipedia.org 127.0.0.1 2>&1 | tail -8")
    print(o or "ПУСТО/таймаут")

    print("\n━━━ свежие ошибки sing-box (dns/error) ━━━")
    o, _ = run("logread | grep sing-box | grep -iE 'error' | tail -6")
    print(o or "(нет)")

    print("""
──────── как читать ────────
ПУСТО/таймаут в строке = звено сломано.
  сокеты :5335 пусто               → sing-box упал/не стартовал (см. status)
  ya.ru таймаут + wikipedia таймаут → dnsmasq/sing-box лежат или аплинк режет весь plain-53
  ya.ru ок, wikipedia таймаут      → DoH через тоннель мёртв: дохлые ноды/пул
                                      (дальше: python diag-ax3000.py nodes)
  оба ок, а браузер DNS_PROBE      → проблема на клиенте (кэш/DoH браузера)
  local-direct умер (dial udp :53 в логе) → python diag-ax3000.py dnsmatrix
""")


# ─────────────────────────── матрица резолверов (dnsmatrix) ───────────
# Кандидаты на роль local-direct (plain UDP 53, который не травит аплинк).
# Прецеденты: SkyDNS 193.58.251.251 заблокирован 06.11, 212.109.221.20 умер 15.11 —
# поэтому список широкий и проверяется в момент рецидива, не заранее.

RESOLVERS = [
    ("212.109.221.20", "прошлый local-direct"),
    ("193.58.251.251", "SkyDNS (заблок. 06.11)"),
    ("77.88.8.8",      "Yandex (dnsmasq-фолбэк)"),
    ("77.88.8.1",      "Yandex alt"),
    ("94.140.14.14",   "AdGuard (dnsmasq-фолбэк)"),
    ("94.140.15.15",   "AdGuard unfiltered"),
    ("8.8.8.8",        "Google"),
    ("8.8.4.4",        "Google alt"),
    ("1.1.1.1",        "Cloudflare"),
    ("1.0.0.1",        "Cloudflare alt"),
    ("9.9.9.9",        "Quad9"),
    ("149.112.112.112", "Quad9 alt"),
    ("208.67.222.222", "OpenDNS"),
    ("208.67.220.220", "OpenDNS alt"),
    ("193.110.81.0",   "dns0.eu"),
    ("185.253.5.0",    "dns0.eu alt"),
    ("83.220.169.155", "Comss.one"),
    ("84.200.69.80",   "DNS.WATCH"),
    ("209.244.0.3",    "Level3"),
    ("64.6.64.6",      "Verisign/UltraDNS"),
    ("185.222.222.222", "dns.sb"),
    ("76.76.2.0",      "ControlD p0"),
]


def parse_drill(out: str):
    """A-IP / флаги из вывода drill: (rcode, [A-IP], есть_AAAA, ошибка_связи)."""
    a_ips = sorted(set(re.findall(r"IN\s+A\s+(\d+\.\d+\.\d+\.\d+)", out)))
    aaaa = bool(re.search(r"IN\s+AAAA", out))
    m = re.search(r"rcode:\s*(\w+)", out)
    rcode = m.group(1) if m else ("timeout" if not out.strip() else "?")
    err = ("communications error" in out) or ("no servers could be reached" in out)
    return rcode, a_ips, aaaa, err


def mode_dnsmatrix(run):
    """Матрица plain-DNS резолверов с роутера: кто живой на замену local-direct.
    Проба = drill @сервер (UDP 53; для UDP-мёртвых — TCP-тест drill -t/-T).
    НЕ nc: у этого busybox nc урезанный (нет -u/-w) — молча ломается (грабли 15.11)."""
    o, _ = run("grep -A2 '\"tag\": \"local-direct\"' /etc/sing-box/config.json "
               "| grep -oE '\"(address|server)\": \"[^\"]*\"' | head -1 | sed 's/.*: \"//; s/\"//'")
    cur_local = o.strip()
    print("━━━ матрица резолверов с роутера (drill: UDP 53 → TCP для UDP-мёртвых) ━━━")
    print(f"текущий local-direct в живом конфиге: {cur_local or '(не найден)'}\n")

    # какой флаг TCP у этого drill (-t или -T); нет — TCP-тест пропускаем
    tcp_flag = None
    for f in ("-t", "-T"):
        o, _ = run(f"timeout 6 drill {f} ya.ru @77.88.8.8 2>&1", timeout=15)
        if parse_drill(o)[1]:
            tcp_flag = f
            break

    alive_udp, alive_tcp = [], []
    who_map = {}  # ip → egress того, кто реально ответил (whoami.akamai.net)
    for ip, note in RESOLVERS:
        mark = "  ← текущий local-direct" if ip == cur_local else ""
        o, _ = run(f"timeout 6 drill ya.ru @{ip} 2>&1", timeout=15)
        rcode, a_ips, aaaa, err = parse_drill(o)
        if a_ips:
            o, _ = run(f"timeout 6 drill wikipedia.org @{ip} 2>&1", timeout=15)
            fr, fw_a, fw_aaaa, fw_err = parse_drill(o)
            o, _ = run(f"timeout 6 drill whoami.akamai.net @{ip} 2>&1", timeout=15)
            _, who_a, _, _ = parse_drill(o)
            who_map[ip] = who_a[0] if who_a else None
            if fw_a:
                print(f"  ✓ {ip:<17} {note:<24} ЖИВОЙ UDP: A ✓ (ya {a_ips[0]}, wiki {fw_a[0]}){mark}")
                alive_udp.append(f"{ip} ({note})")
            elif fw_aaaa:
                print(f"  ~ {ip:<17} {note:<24} .ru A ✓, foreign AAAA-only (аплинк травит){mark}")
            elif fw_err or fr == "timeout":
                print(f"  ~ {ip:<17} {note:<24} .ru A ✓ ({a_ips[0]}), foreign нет связи{mark}")
            else:
                print(f"  ~ {ip:<17} {note:<24} .ru A ✓ ({a_ips[0]}), foreign rcode {fr}{mark}")
        else:
            why = f"rcode {rcode}" if rcode not in ("timeout",) else "таймаут/нет ответа"
            if err:
                why = "нет связи"
            o, _ = run(f"timeout 6 drill {tcp_flag} ya.ru @{ip} 2>&1", timeout=15) if tcp_flag else ("", "")
            _, t_ips, _, _ = parse_drill(o) if tcp_flag else (None, [], False, False)
            if t_ips:
                print(f"  T {ip:<17} {note:<24} UDP {why}, TCP-53 ЖИВОЙ (A {t_ips[0]}) → address 'tcp://{ip}'")
                alive_tcp.append(f"{ip} ({note}, TCP)")
            else:
                print(f"  ✗ {ip:<17} {note:<24} МЁРТВ (UDP {why}{', TCP тоже' if tcp_flag else ''})")

    print("\n━━━ детектор перехвата (whoami.akamai.net → кто реально отвечает) ━━━")
    mitm_detected = False
    if who_map:
        eg = [v for v in who_map.values() if v]
        distinct = sorted(set(eg))
        for ip, w in who_map.items():
            print(f"  {ip:<17} → {w or 'нет whoami-ответа'}")
        if len(distinct) == 1 and len(eg) >= 3:
            mitm_detected = True
            print(f"\n  !! ПЕРЕХВАТ: весь plain-53 (UDP) отвечает ОДИН egress {distinct[0]} — аплинк-MITM.")
            print("  !! Живость резолверов выше — мнимая (мимикрия), смена local-direct бесполезна.")
            print("  !! Реальный DNS сейчас только: DoH через тоннель (нужны живые ноды) и")
            print("  !! DoH-direct по 443 к 1.1.1.1/8.8.8.8 (сертификаты валидны для IP).")
        elif len(distinct) > 1:
            print(f"\n  ✓ резолверы отвечают сами ({len(distinct)} разных egress) — перехвата сейчас нет.")
        else:
            print("\n  ? whoami не ответил ни у кого — детект не удался.")

    print("\n━━━ итог ━━━")
    if alive_udp:
        print("Живые по UDP (НО живость мнимая — их отвечает MITM):"
              if mitm_detected else
              "Живые по UDP (кандидаты local-direct / dnsmasq-фолбэк):")
        for s in alive_udp:
            print(f"  ✓ {s}")
    if alive_tcp:
        print("Живые только по TCP-53 (sing-box: \"address\": \"tcp://IP\", detour direct):")
        for s in alive_tcp:
            print(f"  T {s}")
    if not alive_udp and not alive_tcp:
        print("НИ ОДИН не отвечает — аплинк режет весь plain 53 (флап канала?)")
        print("→ повторить позже; DoH тем временем мёртв (bootstrap через local-direct)")
    print("\nсмена local-direct: правка out/FINAL/ax3000-config.json → "
          "python deploy-ax3000.py out/FINAL/ax3000-config.json")


REGISTRY_PATH = os.path.join(HERE, "out", "nodes-registry.json")


def tag_by_addr():
    """адрес → тег из локального канона FINAL (для TCP-мёртвых без REALITY-строки)."""
    m = {}
    p = os.path.join(HERE, "out", "FINAL", "ax3000-config.json")
    if os.path.isfile(p):
        try:
            cfg = json.load(open(p, encoding="utf-8"))
            m = {o["server"]: o["tag"] for o in cfg["outbounds"] if o.get("type") == "vless"}
        except Exception:
            pass
    return m


def registry_update(output_text):
    """Обновить out/nodes-registry.json по выводу пробы nodes.
    Реестр = «список мёртвых на перепроверку»: ни одна нода из конфига не удаляется,
    матрица гоняет всех при каждом запуске — мёртвая оживает, как только отвечает."""
    today = datetime.date.today().isoformat()
    try:
        reg = json.load(open(REGISTRY_PATH, encoding="utf-8"))
    except Exception:
        reg = {}
    tmap = tag_by_addr()
    for line in output_text.splitlines():
        m = re.match(r"(\S+) \((.+)\): МЕРТВА", line)
        if m:
            tag, addr = m.group(1), m.group(2)
            e = reg.setdefault(addr, {"tag": tag})
            e.update(tag=tag, status="dead", last_dead=today, last_checked=today)
            e["dead_streak"] = e.get("dead_streak", 0) + 1
            continue
        m = re.match(r"(\S+) \((.+)\): .*?(\d+(?:\.\d+)?) Мбит/с", line)
        if m:
            tag, addr, mbps = m.group(1), m.group(2), float(m.group(3))
            e = reg.setdefault(addr, {"tag": tag})
            e.update(tag=tag, last_checked=today)
            if mbps > 0:
                e.update(status="alive", mbps=mbps, last_alive=today, dead_streak=0)
            else:
                e.update(status="dead-zero-speed", last_dead=today)
                e["dead_streak"] = e.get("dead_streak", 0) + 1
            continue
        m = re.match(r"(\S+) \((\S+)\) TCP-DEAD", line)   # TCP-фаза: только адреса
        if m:
            addr = m.group(1)
            if addr in reg:
                reg[addr]["last_checked"] = today
                continue
            e = reg.setdefault(addr, {"tag": tmap.get(addr, "?")})
            e.update(status="dead-tcp", last_dead=today, last_checked=today)
            e["dead_streak"] = e.get("dead_streak", 0) + 1
            continue
        m = re.match(r"(\S+) \((\S+)\) TCP-OK", line)
        if m:
            addr = m.group(1)
            if addr not in reg:   # живость подтвердит REALITY-строка ниже; ставим черновик
                e = reg.setdefault(addr, {"tag": tmap.get(addr, "?")})
                e.update(status="tcp-ok", last_checked=today)
    os.makedirs(os.path.dirname(REGISTRY_PATH), exist_ok=True)
    json.dump(reg, open(REGISTRY_PATH, "w", encoding="utf-8"),
              ensure_ascii=False, indent=1, sort_keys=True)
    return reg


def mode_raw(run, cmd, timeout=60):
    """raw '<команда>' — выполнить на роутере произвольную команду (stdout+stderr, rc в конце).
    Задача — Adler-32 от команды: по ней диагностика помнит, что запускала (журнал raw-команд
    в out/monitor/raw.log), чтобы «случайную» write-команду можно было найти и откатить."""
    o, e = run(cmd + '; printf "\\n__RC=%s\\n" "$?"', timeout=timeout)
    text = (o or e)
    body, rc = text, "?"
    for line in text.splitlines()[::-1]:
        if line.startswith("__RC="):
            rc = line[5:]
            body = text[:text.rfind(line)].rstrip()
            break
    print(body)
    print(f"[rc={rc}]")
    try:
        os.makedirs(os.path.join(HERE, "out", "monitor"), exist_ok=True)
        with open(os.path.join(HERE, "out", "monitor", "raw.log"), "a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} rc={rc} :: {cmd}{chr(10)}")
    except OSError:
        pass
    return int(rc) if rc.isdigit() else 1


def mode_run(run, path, timeout=120, script_args=()):
    """run <локальный.sh> [аргументы…] — залить скрипт чанками на роутер и выполнить (sh), затем удалить.
    Для проверок/разовых процедур, которые неудобно писать однострочником.
    Аргументы после пути уходят скрипту позиционными ($1, $2…). 16.12: до этого окно
    diag-log-24h.sh было вшито (24 ч), и сводка за другой период делалась копией скрипта."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    remote = "/tmp/diagax-run.sh"
    print(upload_text(run, remote, text))
    args_line = "".join(" " + shlex.quote(a) for a in script_args)
    o, e = run(f"sh {remote}{args_line} 2>&1; printf '\\n__RC=%s\\n' \"$?\"", timeout=timeout)
    run(f"rm -f {remote}")
    print(o or e)
    return 0


# ─────────────────────────── разбор просадок (outages) ───────────────────────────
# 26.11: журнал роутера живёт на флеше и ротируется — копируем его в локальный архив и считаем
# показатели «до/после» от метки активации governor'а v4.6. История больше не теряется.

MON_DIR = os.path.join(HERE, "out", "monitor")
ARCHIVE = os.path.join(MON_DIR, "subhub-archive.log")
BASELINE = os.path.join(MON_DIR, "baseline-v45.json")
MON_JOURNAL = os.path.join(MON_DIR, "journal.log")
MARKER = "governor v4.6 активирован"
TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) ")
FREE = "free-auto"
# порог вердикта «в разы лучше»: во сколько раз должны упасть частоты + потолок одного сбоя (мин)
RATIO = 3.0
MAX_OUTAGE_MIN = 3.0


def merge_archive(text):
    """слить журнал роутера в локальный архив: только строки со штампом, уникальные, по времени"""
    os.makedirs(MON_DIR, exist_ok=True)
    have = set()
    if os.path.isfile(ARCHIVE):
        with open(ARCHIVE, encoding="utf-8") as f:
            have = {ln.rstrip("\n") for ln in f if TS_RE.match(ln)}
    n0 = len(have)
    for ln in text.splitlines():
        if TS_RE.match(ln):
            have.add(ln.rstrip())
    lines = sorted(have)
    with open(ARCHIVE, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return lines, len(have) - n0


def _ts_sec(ts_text):
    return int(time.mktime(time.strptime(ts_text, "%Y-%m-%d %H:%M:%S")))


def log_metrics(lines):
    """показатели по строкам журнала governor'а/ватчдога: прыжки селектора, эпизоды деградации,
    время на халяве, рестарты/OOM."""
    m = dict(first=None, last=None, hours=0.0, hops=0, switch=0, reswitch=0, sticky=0, release=0,
             recover=0, hold=0, episodes=0, free_entries=0, free_min=0.0, stuck=0, restart=0, oom=0,
             init=0, epi_min=0.0)
    cur, last_ts, epi_start, epi_last = None, None, None, None
    for ln in lines:
        mt = TS_RE.match(ln)
        if not mt:
            continue
        ts = _ts_sec(mt.group(0).strip())
        if m["first"] is None:
            m["first"] = mt.group(0).strip()
        if last_ts is not None and cur == FREE and ts - last_ts <= 900:
            m["free_min"] += (ts - last_ts) / 60.0
        if "[POOL]" not in ln:
            # ватчдог
            for tag, key in (("[STUCK]", "stuck"), ("[RESTART]", "restart"), ("[OOM]", "oom"), ("[INIT]", "init")):
                if tag in ln:
                    m[key] += 1
            last_ts = ts
            continue
        if "[POOL][DRY]" in ln:
            # сухой режим (GOVDRY) — не событие, в статистику не входит
            last_ts = ts
            continue
        degraded = "деградирова" in ln
        target = None
        mm = re.search(r"-> селектор=(\S+?)[,)]", ln) or re.search(r"-> селектор=([^ ].*?) \(ушли", ln)
        if "API-SWITCH:" in ln:
            m["switch"] += 1; target = mm.group(1) if mm else None
        elif "API-RESWITCH" in ln:
            m["reswitch"] += 1; target = mm.group(1) if mm else None
        elif "API-STICKY" in ln:
            m["sticky"] += 1
            ms = re.search(r"-> (\S+) ", ln)
            target = ms.group(1) if ms else None
        elif "API-RECOVER" in ln:
            m["recover"] += 1
            target = mm.group(1) if mm else None
        elif "API-HOLD" in ln:
            m["hold"] += 1
        elif "API-RELEASE" in ln:
            m["release"] += 1; target = "auto"
        else:
            # v4.7: новые события (API-DEGRADED, API-VERIFY-FAIL, API-SPEED) и строки сухого режима
            # «[POOL][DRY] …» — тело сообщения достаём безопасно, без IndexError (26.11: outages падал)
            body = ln.split("[POOL]", 1)[1].strip() if "[POOL]" in ln else ""
            body = body.replace("[DRY]", "", 1).strip()
            if body.startswith("ИТОГ(API)"):
                mi = re.search(r"sel=(\S+)", ln)
                if mi and target is None:
                    target = mi.group(1).rstrip(",")
            elif body.startswith("API-DEGRADED"):
                m.setdefault("degraded_events", 0)
                m["degraded_events"] += 1
            elif body.startswith("API-VERIFY-FAIL"):
                m.setdefault("verify_fail", 0)
                m["verify_fail"] += 1
            elif body.startswith("API-SPEED"):
                m.setdefault("scout", 0)
                m["scout"] += 1
        if target is not None and target != cur:
            m["hops"] += 1
            if target == FREE:
                m["free_entries"] += 1
            cur = target
        if degraded:
            if epi_last is None or ts - epi_last > 900:
                m["episodes"] += 1
                if epi_start is not None:
                    m["epi_min"] += (epi_last - epi_start) / 60.0
                epi_start = ts
            epi_last = ts
        last_ts = ts
    if epi_start is not None and epi_last is not None:
        m["epi_min"] += (epi_last - epi_start) / 60.0
    if m["first"] and last_ts is not None:
        m["last"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_ts))
        m["hours"] = max((last_ts - _ts_sec(m["first"])) / 3600.0, 1e-6)
    return m


def journal_stats(since_ts, up_to_ts=None, shift=0):
    """клиентские эпизоды по журналу монитора: строки 'PC DEGRADED' подряд = один сбой.
    shift — перевести время журнала (местное время ПК) во время роутера (роутер в МСК)."""
    if not os.path.isfile(MON_JOURNAL):
        return None
    s = dict(samples=0, bad=0, episodes=0, total_min=0.0, max_min=0.0)
    open_ts, last_bad = None, None
    with open(MON_JOURNAL, encoding="utf-8") as f:
        for ln in f:
            mt = TS_RE.match(ln)
            if not mt or " PC " not in ln:
                continue
            ts = _ts_sec(mt.group(0).strip()) + shift
            if ts < since_ts or (up_to_ts is not None and ts > up_to_ts):
                continue
            s["samples"] += 1
            bad = " DEGRADED " in ln
            if bad:
                s["bad"] += 1
                if open_ts is None:
                    open_ts = ts; s["episodes"] += 1
                elif ts - last_bad > 240:      # разрыв > 4 мин — новый эпизод
                    s["total_min"] += (last_bad - open_ts) / 60.0
                    s["episodes"] += 1; open_ts = ts
                last_bad = ts
            elif open_ts is not None and ts - last_bad <= 240:
                s["total_min"] += (ts - open_ts) / 60.0
                s["max_min"] = max(s["max_min"], (ts - open_ts) / 60.0)
                open_ts = None
    if open_ts is not None:
        dur = (last_bad - open_ts) / 60.0
        s["total_min"] += dur; s["max_min"] = max(s["max_min"], dur)
    s["max_min"] = max(s["max_min"], 0.0)
    return s


def print_metrics(title, m, mon=None):
    print(f"--- {title} ---")
    if not m or not m["first"]:
        print("  (данных нет)")
        return
    print(f"  период: {m['first']} → {m['last']}  ({m['hours']:.1f} ч)")
    h = m["hours"]
    print(f"  прыжков селектора: {m['hops']}  ({m['hops'] / h:.2f}/ч)   "
          f"switch={m['switch']} reswitch={m['reswitch']} sticky={m['sticky']} release={m['release']} recover={m['recover']}")
    print(f"  эпизодов деградации: {m['episodes']}  ({m['episodes'] / h:.2f}/ч), внутри них {m['epi_min']:.0f} мин; HOLD: {m['hold']}")
    print(f"  на халяве (free-auto): входов {m['free_entries']}, {m['free_min']:.0f} мин")
    print(f"  STUCK={m['stuck']} RESTART={m['restart']} OOM={m['oom']} INIT(старт sing-box)={m['init']}")
    if mon and mon["samples"]:
        print(f"  клиентские пробы (ПК): {mon['samples']} шт, деградированных {mon['bad']}; "
              f"сбоев {mon['episodes']}, всего {mon['total_min']:.1f} мин, самый длинный {mon['max_min']:.1f} мин")


def parse_hours(value):
    """--hours N: окно в часах, целое ≥ 1. Мусор — ошибка, а не «по умолчанию 24»: молчаливая
    подмена окна дала бы сводку не за тот период (правило 51 — неизвестный флаг не должен
    трактоваться как обычный запуск)."""
    try:
        h = int(str(value).strip())
    except (TypeError, ValueError):
        h = 0
    if h < 1:
        raise ValueError(f"--hours: нужно целое число часов >= 1, получено «{value}»")
    return h


def router_now(run):
    """(epoch роутера, тот же момент в «наивном» домене журнала).
    Штампы архива _ts_sec читает как местное время ПК — окно обязано считаться в том же домене,
    иначе его край уезжает на разницу поясов ПК и роутера (у них час): последние час записей
    выпадали бы из окна. epoch нужен только для журнала монитора (он в времени ПК)."""
    try:
        a, d, t = run("date +%s; date '+%Y-%m-%d %H:%M:%S'", timeout=15)[0].split()
        return int(a), _ts_sec(d + " " + t)
    except (ValueError, IndexError):
        now = int(time.time())
        return now, int(time.mktime(time.localtime(now)))


def window_slice(lines, since, upto):
    """строки архива со штампом в [since, upto] (наивный домен журнала, сек)."""
    out = []
    for ln in lines:
        mt = TS_RE.match(ln)
        if mt and since <= _ts_sec(mt.group(0).strip()) <= upto:
            out.append(ln)
    return out


def hour_gaps(win, since, upto):
    """(сколько часов касается окно, в скольких есть записи, пустые диапазоны (начало, конец)).
    Журнал на роутере ротируется, архив — объединение слитых кусков: «0 переключений» говорит
    о тишине только там, где записи за час есть."""
    have = {ln[:13] for ln in win}                       # 'ГГГГ-ММ-ДД ЧЧ'
    missing, start, prev = [], None, None
    total, t = 0, since - since % 3600
    while t <= upto:
        total += 1
        if time.strftime("%Y-%m-%d %H", time.localtime(t)) not in have:
            if start is not None and t - prev > 3600:
                missing.append((start, prev))
                start = None
            if start is None:
                start = t
            prev = t
        t += 3600
    if start is not None:
        missing.append((start, prev))
    return total, len(have), missing


def print_window(run, lines, hours):
    """сводка «последние N часов» по архиву журнала: показатели окна, покрытие, разбивка по дням.
    Без сравнения с линией v4.5/v4.6 — то был разовый приём governor v4.6 (26.11)."""
    def fmt(t, pattern="%Y-%m-%d %H:%M"):
        return time.strftime(pattern, time.localtime(t))

    now_epoch, now_naive = router_now(run)
    since = now_naive - hours * 3600
    win = window_slice(lines, since, now_naive)
    print(f"\n━━━ окно {hours} ч: {fmt(since)} → {fmt(now_naive)} (время роутера) ━━━")
    if not win:
        print("  (в архиве нет записей за окно — журнал на роутере уже ротировался)")
        return 1
    mon = journal_stats(since + now_epoch - now_naive, now_epoch, shift=now_epoch - int(time.time()))
    print_metrics(f"ОКНО {hours} ч", log_metrics(win), mon)
    if not mon or not mon["samples"]:
        print("  клиентских проб за окно нет: монитор RouterMonitor не пишет out/monitor/journal.log")
    total, have, gaps = hour_gaps(win, since, now_naive)
    gap_text = ", ".join(f"{fmt(a, '%d.%m %H')}–{fmt(b, '%d.%m %H')}" for a, b in gaps[:8])
    print(f"  покрытие: записи в {have} из {total} часов"
          + (f"; без записей: {gap_text}{'…' if len(gaps) > 8 else ''}" if gaps else ""))
    print("--- по дням (время роутера) ---")
    days = {}
    for ln in win:
        days.setdefault(ln[:10], []).append(ln)
    for d in sorted(days):
        md = log_metrics(days[d])
        print(f"  {d}: строк {len(days[d])}, switch {md['switch']}, HOLD {md['hold']}, "
              f"деградаций {md['episodes']} ({md['epi_min']:.0f} мин), RESTART {md['restart']}, "
              f"OOM {md['oom']}, стартов sing-box {md['init']}")
    print(f"\nсобытия окна построчно: python diag-ax3000.py run diag-log-24h.sh --timeout 120 {hours}")
    return 0


def mode_outages(run, save_baseline=False, hours=None):
    o, e = run("cat /opt/var/log/subhub/subhub.log 2>/dev/null", timeout=60)
    raw = o if o.strip() else e
    if not raw.strip():
        print("журнал на роутере пуст/недоступен")
        return
    lines, added = merge_archive(raw)
    marker_ts = next((TS_RE.match(ln).group(0).strip() for ln in lines if MARKER in ln), None)
    before = [ln for ln in lines if marker_ts is None or ln[:19] < marker_ts]
    after = [] if marker_ts is None else [ln for ln in lines if ln[:19] >= marker_ts]
    print(f"━━━ архив журнала ━━━\n{ARCHIVE}\nстрок: {len(lines)} (новых за этот раз: {added}); "
          f"период: {lines[0][:19] if lines else '-'} → {lines[-1][:19] if lines else '-'}")
    print(f"метка активации v4.6: {marker_ts or 'НЕ НАЙДЕНА (новый governor ещё не активирован)'}")
    if hours:
        return print_window(run, lines, hours)
    mb = log_metrics(before)
    ma = log_metrics(after) if after else None
    base = None
    if os.path.isfile(BASELINE):
        try:
            base = json.load(open(BASELINE, encoding="utf-8"))
        except ValueError:
            base = None
    if save_baseline and before:
        with open(BASELINE, "w", encoding="utf-8") as f:
            json.dump(mb, f, ensure_ascii=False, indent=1)
        base = mb
        print(f"\nбазовая линия сохранена: {BASELINE}")
    if base:
        print_metrics("БАЗА (сохранённая линия)", base)
    else:
        print_metrics("ДО активации v4.6", mb)
    if ma:
        try:  # часы роутера (МСК) и ПК могут различаться: приводим журнал монитора ко времени роутера
            r = run("date +%s", timeout=15)[0].strip()
            shift = int(r) - int(time.time())
        except ValueError:
            shift = 0
        mon = journal_stats(_ts_sec(marker_ts), shift=shift) if marker_ts else None
        print_metrics("ПОСЛЕ активации v4.6", ma, mon)
        if base or before:
            b = base or mb
            print("\n━━━ сравнение (частоты в час) ━━━")
            rows = [("прыжки селектора", b["hops"] / b["hours"], ma["hops"] / ma["hours"]),
                    ("эпизоды деградации", b["episodes"] / b["hours"], ma["episodes"] / ma["hours"]),
                    ("входы на халяву", b["free_entries"] / b["hours"], ma["free_entries"] / ma["hours"])]
            ok = True
            for name, bv, av in rows:
                ratio = (bv / av) if av > 0 else float("inf")
                good = av == 0 or ratio >= RATIO
                ok = ok and good
                print(f"  {name:<22} было {bv:6.2f}/ч → стало {av:6.2f}/ч  (×{ratio:.1f})  {'лучше' if good else 'НЕ лучше'}")
            extra_ok = ma["restart"] == 0 and ma["oom"] == 0
            print(f"  рестарты/OOM после: {ma['restart']}/{ma['oom']}  {'ок' if extra_ok else 'ПЛОХО'}")
            if mon and mon["samples"] >= 60:
                mo = mon["max_min"] <= MAX_OUTAGE_MIN
                print(f"  самый длинный клиентский сбой: {mon['max_min']:.1f} мин (порог {MAX_OUTAGE_MIN:.0f})  "
                      f"{'ок' if mo else 'ПЛОХО'}")
                ok = ok and mo
            elif mon is not None:
                print(f"  клиентских проб пока мало ({mon['samples']}) — нужен минимум час наблюдения")
                ok = False
            else:
                print("  клиентских проб нет: монитор не запущен (задача RouterMonitor)")
                ok = False
            if ma["hours"] < 6:
                print(f"  наблюдение всего {ma['hours']:.1f} ч — для вывода нужно ≥ 6 ч (лучше сутки, с вечерним пиком)")
                ok = False
            print(f"\nВЕРДИКТ: {'В РАЗЫ ЛУЧШЕ — подтверждено' if ok else 'пока НЕ подтверждено'}")
    else:
        print("\n(после активации v4.6 прогони ещё раз: появятся колонки «ПОСЛЕ» и сравнение)")
    print(f"""
──────── как читать ────────
прыжки селектора  — каждая смена ноды выхода = новый egress-IP (SABR-подписи YouTube, антифрод сервисов)
эпизоды деградации — governor увидел, что нода не тянет трафик (SWITCH/RESWITCH/HOLD), серия в 15 мин = один
на халяве          — время на случайных публичных SOCKS (грязные IP: риск банов)
клиентские пробы  — монитор RouterMonitor с ПК (монитор-факт «как видит пользователь»)
базовая линия      — {BASELINE} (--save-baseline фиксирует «до»)
""")


HEALTH_SH = r"""
# основной sing-box = процесс с БОЕВЫМ конфигом (27.11: `pidof | awk '{print $1}'` хватал
# осиротевший ТЕСТОВЫЙ инстанс (run -c c.json, oom_score_adj=1000) и health показывал
# «основной не защищён от OOM» — ложная тревога, а реальный сирота ел 37 МБ оставался незамеченным)
MAIN_SB=$(ps w | grep '[s]ing-box run' | grep '/etc/sing-box/config.json' | awk '{print $1}' | head -n1)
ORPHAN_SB=$(ps w | grep '[s]ing-box run' | grep -v '/etc/sing-box/config.json' | awk '{print $1}' | tr '\n' ' ')
echo "sb_pid=$MAIN_SB"
echo "sb_adj=$(cat /proc/$MAIN_SB/oom_score_adj 2>/dev/null)"
echo "sb_orphan=$(echo $ORPHAN_SB | wc -w)"
echo "listen=$(netstat -tln 2>/dev/null | grep -cE ':(7878|5335|9090|9091) ')"
echo "xray=$(pidof xray | wc -w)"
# Проба тоннеля: Discord (напрямую заблокирован, direct=000, через :9091 = 200) —
# код 200 говорит именно о тоннеле. YouTube для этой пробы не годится: RST от DPI
# давал 000 примерно в 3 пробах из 8 (замер 09.12: YT 5/8, Discord 8/8).
echo "tun=$(curl -s -o /dev/null -m 8 -w '%{http_code}' -x http://127.0.0.1:9091 https://discord.com/api/v9/gateway)"
WAN=$(ip -4 route show default | grep -o 'src [0-9.]*' | awk '{print $2}' | head -1)
echo "direct=$(curl -s -o /dev/null -m 6 --interface $WAN -w '%{http_code}' http://ya.ru/)"
echo "dns_ru=$(timeout 6 nslookup ya.ru 127.0.0.1 2>/dev/null | grep -c 'Address: [0-9]')"
echo "dns_fw=$(timeout 8 nslookup wikipedia.org 127.0.0.1 2>/dev/null | grep -c 'Address: [0-9]')"
echo "sel=$(curl -s -m 3 http://127.0.0.1:9090/proxies/proxy | grep -o '"now": *"[^"]*"' | cut -d'"' -f4)"
echo "urltest=$(curl -s -m 3 http://127.0.0.1:9090/proxies/auto | grep -o '"now": *"[^"]*"' | cut -d'"' -f4)"
echo "egress=$(curl -s -m 8 -x http://127.0.0.1:9091 https://ipinfo.io/country 2>/dev/null | tr -d '\n' | grep -E '^[A-Z]{2}$' || true)"
echo "pin=$(cat /tmp/api-pin 2>/dev/null | cut -d' ' -f1,2 | tr '\n' '-')"
echo "nft=$(nft list tables 2>/dev/null | grep -cE 'vpnredir|udpmark')"
echo "cron_gov=$(crontab -l 2>/dev/null | grep -c '^\* \* \* \* \* /opt/etc/subhub-pool')"
echo "avail=$(awk '/MemAvailable/{print $2}' /proc/meminfo) swapfree=$(awk '/SwapFree/{print $2}' /proc/meminfo)"
echo "tmp_pct=$(df -k /tmp | awk 'NR==2{print int($3*100/$2)}') flash_free=$(df -k /etc | awk 'NR==2{print $4}')"
echo "gov_age_s=$(( $(date +%s) - $(date -d "$(grep '\[POOL\]' /opt/var/log/subhub/subhub.log | tail -1 | cut -c1-19)" +%s 2>/dev/null || date +%s) ))"
# 27.11: ротация ключей (sub-sync -> sub-rotate, крон 6 ч)
echo "cron_sync=$(crontab -l 2>/dev/null | grep -c '/opt/etc/sub-sync.sh apply')"
RS=/etc/sing-box/sub-rotate.state
echo "rot_gen=$(awk -F'|' '$1=="G"{print $2; exit}' $RS 2>/dev/null)"
echo "rot_bad=$(awk -F'|' '$1=="T" && ($3=="failed" || $3=="unverified"){n++} END{print n+0}' $RS 2>/dev/null)"
echo "rot_stale=$(awk -F'|' '$1=="T" && $3=="stale"{n++} END{print n+0}' $RS 2>/dev/null)"
# 27.11: только строки самого ротатора (с меткой времени). Раньше ловилась и строка sub-sync
# «(см. [ROTATE] в журнале)» без даты -> date падал в 0 -> возраст 56 лет вместо реального
RL=$(grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} \[ROTATE\]' /opt/var/log/subhub/subhub.log | tail -1 | cut -c1-19)
RT=$([ -n "$RL" ] && date -d "$RL" +%s 2>/dev/null)
echo "rot_age_s=$([ -n "$RT" ] && echo $(( $(date +%s) - RT )) || echo none)"
# 09.12: метка последней ротации — из ЖИВОГО состояния ротации, а не только из журнала:
# журнал на роутере подрезается (лог живёт несколько часов), меток [ROTATE] в нём может не быть.
# /etc/sing-box/sub-rotate.state: строка G|<поколение>|<unix-ts> — время последнего завершённого
# прохода ротатора (запись леджера). 09.12: здесь стояло $1==\"G\" — awk на busybox давал
# синтаксическую ошибку, метка была пустой, и проверка падала в «нет данных».
# Возраст считаем на часах РОУТЕРА: часы ПК и роутера расходятся (Армения/МСК).
ROT_TS=$(awk -F'|' '$1=="G"{print $3; exit}' $RS 2>/dev/null)
echo "rot_ts=$ROT_TS"
case "$ROT_TS" in
	''|*[!0-9]*) echo "rot_age_state=none" ;;
	*) echo "rot_age_state=$(( $(date +%s) - ROT_TS ))" ;;
esac
# запасной признак того же файла — время его изменения (busybox: date -r <file> +%s)
ROT_MT=$(date -r $RS +%s 2>/dev/null)
case "$ROT_MT" in
	''|*[!0-9]*) echo "rot_age_mtime=none" ;;
	*) echo "rot_age_mtime=$(( $(date +%s) - ROT_MT ))" ;;
esac
# 27.11: самообучение (sb-learn) и рефлекс «на лету» (sb-fallback) — живы ли (не только «процесс есть»:
# sb-fallback оглох 27.11 с живым локом — теперь смотрим свежесть самого опроса)
echo "cron_learn=$(crontab -l 2>/dev/null | grep -c '/opt/etc/sb-learn tick')"
echo "learn_age=$(( $(date +%s) - $(cat /tmp/sb-learn/last-tick 2>/dev/null || echo 0) ))"
echo "learn_mode=$(cat /etc/sing-box/sb-learn.mode 2>/dev/null || echo plan)"
echo "learn_tcp=$(cat /etc/sing-box/learned.state 2>/dev/null | awk 'NF{n++} END{print n+0}')"
echo "learn_udp=$(cat /etc/sing-box/learned-udp.state 2>/dev/null | awk 'NF{n++} END{print n+0}')"
echo "fb_age=$(( $(date +%s) - $(cat /tmp/sb-fallback/poll.ts 2>/dev/null || echo 0) ))"
# 09.12: сломанный direct-leg sing-box — dial-таймауты за 10 мин.
# logread пишет локальное роутерное время (UTC+3) в первых полях строки 'Wed Dec 9 02:39:07 2026',
# внутри есть ANSI-коды — чистим. Время сравниваем через mktime по полям даты.
DIAL10=$(logread 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '
  /outbound\/direct\[direct\]: dial tcp.*i\/o timeout/ {
    # $1=Wed $2=Dec $3=9 $4=02:39:07 $5=2026 (после split по пробелам с -100 с)
    split($4, t, ":")
    mon = index("JanFebMarAprMayJunJulAugSepOctNovDec", $2)/3 + 1
    ts = mktime($5 " " sprintf("%02d", mon) " " $3 " " t[1] " " t[2] " " t[3])
    if (ts >= systime() - 600) c++
  }
  END { print c+0 }')
echo "direct_dial10=$DIAL10"
# 28.11: решения самообучения за 24 ч — шум (вчера 33 испытания «напрямую», одно увело telegram.org) виден сразу
S24=$(date -d @$(( $(date +%s) - 86400 )) '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
awk -v S="$S24" '/\[LEARN\]/ && ($1 " " $2) >= S { if (/на испытание/) { if (/«напрямую» на испытание/) d++; else t++ } else if (/ выучен/) l++; else if (/обратно|снова напрямую/) r++ }
  END { printf "learn24_t=%d learn24_d=%d learn24_l=%d learn24_r=%d\n", t, d, l, r }' /opt/var/log/subhub/subhub.log 2>/dev/null
"""

MEM_SH = r"""
echo "== память"
grep -E 'MemTotal|MemAvailable|MemFree|SwapTotal|SwapFree|Shmem:|Slab|SUnreclaim' /proc/meminfo | tr -s ' ' | tr '\n' ';'; echo
echo "zram: $(cat /sys/block/zram0/mm_stat 2>/dev/null | awk '{printf "исходно %.0fМБ, сжато %.0fМБ, занимает %.0fМБ", $1/1048576, $2/1048576, $3/1048576}')"
echo "== tmpfs (/tmp = RAM)"
df -k /tmp | tail -1 | tr -s ' '
du -sk /tmp/* 2>/dev/null | sort -n -r | head -8
echo "== флеш (overlay)"
df -k /etc | tail -1 | tr -s ' '
du -sk /etc/sing-box /etc/config /opt/etc 2>/dev/null
echo "бэкапов конфига: $(ls /etc/sing-box/ | grep -c bak)"
echo "== топ-12 процессов по RSS (КБ)"
for d in /proc/[0-9]*; do
  p=${d#/proc/}; [ -r "$d/statm" ] || continue
  r=$(awk '{print $2}' "$d/statm" 2>/dev/null); c=$(cat "$d/comm" 2>/dev/null)
  [ -n "$r" ] && [ -n "$c" ] && echo "$((r * 4)) $c"
done | sort -n -r | head -12
echo "== conntrack: $(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null) / $(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null)"
echo "== OOM-убийства с загрузки (dmesg)"
dmesg 2>/dev/null | grep -c 'Out of memory: Killed'
dmesg 2>/dev/null | grep 'Out of memory: Killed' | tail -3 | cut -c1-150
echo "== службы-кандидаты (ещё работают?)"
for n in mqtt_vccm miniupnpd umdns ince_upgrade smart_qos atd tmgr; do printf '%-14s %s\n' "$n" "$(pidof $n 2>/dev/null | wc -w)"; done
echo "== Rss по процессам (КБ): anon=куча Go, shmem=страницы бинаря в tmpfs"
for n in sing-box xray; do
  for p in $(pidof $n 2>/dev/null); do
    printf '%-9s pid=%-6s %s\n' "$n" "$p" "$(grep -E 'RssAnon|RssShmem|VmRSS' /proc/$p/status 2>/dev/null | tr -s ' ' | tr '\n' ' ')"
  done
done
echo "== лимиты Go в живом процессе (должны быть НЕПУСТЫМИ: GOMEMLIMIT=48MiB GOGC=50)"
for n in sing-box xray; do
  for p in $(pidof $n 2>/dev/null); do
    printf '%-9s pid=%-6s %s\n' "$n" "$p" "$(tr '\000' '\n' < /proc/$p/environ 2>/dev/null | grep -E '^(GOMEMLIMIT|GOGC)=' | tr '\n' ' ')"
  done
done
echo "== пустое значение лимита = они не доехали до процесса (прошлый баг procd_set_param env)"
"""


ROT_MAX_AGE_S = 23400  # 6.5 ч — крон ротации 17 */6, запас 0.5 ч на запуск


def rotator_freshness(m):
    """Свежесть ротатора по ЖИВОМУ состоянию на роутере.

    Источники (в порядке доверия):
      rot_age_s    — возраст по метке [ROTATE] в журнале (маркер может усечься, журнал подрезается);
      rot_age_state— возраст по метке времени в /etc/sing-box/sub-rotate.state
                     (строка G|<поколение>|<unix-ts> — время последнего завершённого прохода ротатора);
      rot_age_mtime— возраст по времени изменения того же файла (запасной признак).

    Возвращает (age_s, источник, ok). Если признака нет — age="none", ok=False: строка остаётся
    красной. Никакого «0» и никакой константы: зелёной строка становится только при реальном
    признаке, который не старше ROT_MAX_AGE_S.
    """
    cands = []
    for key, label in (("rot_age_s", "[ROTATE] в журнале"),
                       ("rot_age_state", "метка в sub-rotate.state (G-поколение)"),
                       ("rot_age_mtime", "время изменения sub-rotate.state")):
        v = m.get(key, "")
        if v.isdigit():
            cands.append((int(v), label))
    if not cands:
        return "none", "нет данных", False
    age, label = min(cands, key=lambda c: c[0])   # самый свежий из найденных признаков
    return str(age), label, age <= ROT_MAX_AGE_S


def mode_health(run):
    """health — один экран: что живо, что нет. rc=0 если всё ОК."""
    o, _ = run(HEALTH_SH, timeout=120)
    m = {}
    for tok in o.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            m[k] = v
    rot_gen = int(m["rot_gen"]) if m.get("rot_gen", "").isdigit() else 0
    pulled_gen = rotation_sync.read_marker(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                        "out", "rotate-pulled.json"))
    rot_age_s, rot_src, rot_age_ok = rotator_freshness(m)
    checks = [
        ("sing-box запущен и защищён от OOM", m.get("sb_pid", "") not in ("",) and m.get("sb_adj") == "-1000",
         f"pid={m.get('sb_pid')} oom_score_adj={m.get('sb_adj')}"),
        ("осиротевших тестовых sing-box нет", m.get("sb_orphan") == "0",
         f"сирот: {m.get('sb_orphan')} (каждый ест ~35 МБ RAM; гасить: kill по PID `ps | grep 'run -c /tmp'`)"),
        ("слушатели 7878/5335/9090/9091", m.get("listen") == "4", f"{m.get('listen')}/4"),
        ("Xray-мост", m.get("xray") == "1", f"процессов: {m.get('xray')}"),
        ("тоннель пропускает трафик (Discord через :9091)", m.get("tun") == "200", f"код {m.get('tun')}"),
        ("канал напрямую (ya.ru)", m.get("direct") in ("200", "301", "302"), f"код {m.get('direct')}"),
        ("DNS .ru", int(m.get("dns_ru", "0")) >= 2, f"ответов {m.get('dns_ru')}"),
        ("DNS зарубежный", int(m.get("dns_fw", "0")) >= 1, f"ответов {m.get('dns_fw')}"),
        ("nft vpnredir + udpmark", m.get("nft") == "2", f"таблиц {m.get('nft')}/2"),
        ("governor в кроне каждую минуту", m.get("cron_gov") == "1", f"строк {m.get('cron_gov')}"),
        ("governor жив (последняя запись ≤ 10 мин)", m.get("gov_age_s", "99999").isdigit() and int(m.get("gov_age_s", "99999")) <= 600,
         f"{m.get('gov_age_s')} с"),
        ("tmpfs не переполнен", m.get("tmp_pct", "100").isdigit() and int(m.get("tmp_pct", "100")) < 95, f"{m.get('tmp_pct')}%"),
        ("флеш: свободно > 500 КБ", m.get("flash_free", "0").isdigit() and int(m.get("flash_free", "0")) > 500, f"{m.get('flash_free')} КБ"),
        ("sub-sync (ротация ключей) в кроне", m.get("cron_sync") == "1", f"строк {m.get('cron_sync')}"),
        ("ротатор запускался ≤ 6.5 ч назад", rot_age_ok,
         f"{rot_age_s} с (крон 17 */6; источник: {rot_src})"),
        ("ротация: нет failed / unverified", m.get("rot_bad") == "0",
         f"{m.get('rot_bad')} (sh /opt/etc/sub-rotate.sh status)"),
        ("ноутбук подтянул ротации (pull-rotated.py)", rot_gen <= pulled_gen,
         f"роутер {rot_gen}, ноутбук {pulled_gen}"),
        ("самообучение sb-learn в кроне", m.get("cron_learn") == "1", f"строк {m.get('cron_learn')}"),
        # 09.12.2026: тик теперь раз в 10 мин (ba8c48c) и стартует с ожиданием лока до 240 с
        # (jeton/sb-learn), а маркер last-tick пишется в КОНЦЕ прогона — возраст доходит до ~645 с.
        # Порог = 2 интервала (20 мин): пропущенный тик виден за 20 мин, ложных красных нет.
        ("самообучение sb-learn: тик ≤ 20 мин", m.get("learn_age", "").isdigit() and int(m.get("learn_age")) <= 1200,
         f"{m.get('learn_age')} с; режим {m.get('learn_mode')}; выучено: доменов {m.get('learn_tcp')}, UDP-сетей {m.get('learn_udp')}"),
        ("самообучение без шума: «напрямую» ≤ 10 испытаний за сутки",
         m.get("learn24_d", "").isdigit() and int(m.get("learn24_d")) <= 10,
         f"за 24 ч: испытаний «в тоннель» {m.get('learn24_t')}, «напрямую» {m.get('learn24_d')}; выучено {m.get('learn24_l')}, откатов {m.get('learn24_r')} "
         "(много «напрямую»/откатов — ложные срабатывания: grep LEARN /opt/var/log/subhub/subhub.log)"),
        ("рефлекс sb-fallback: опрос лога ≤ 1 мин", m.get("fb_age", "").isdigit() and int(m.get("fb_age")) <= 60,
         f"{m.get('fb_age')} с (sh /opt/etc/sb-fallback list)"),
        # 09.12: прямой leg sing-box — dial-таймауты в syslog за последние 10 мин
        # (инцидент 02:32-02:39: 189 таймаутов при зелёном health; порог 5 — одиночные не тревожат)
        ("прямой leg sing-box: dial-таймаутов нет",
         m.get("direct_dial10", "0").isdigit() and int(m.get("direct_dial10", "0")) < 5,
         f"outbound/direct i/o timeout за 10 мин: {m.get('direct_dial10', '0')}"),
    ]
    bad = 0
    for name, ok, detail in checks:
        bad += 0 if ok else 1
        print(f"  {'ОК  ' if ok else 'ПЛОХ'} {name:<44} {detail}")
    print(f"\nселектор: {m.get('sel')}   выбор urltest: {m.get('urltest')}   страна выхода: {m.get('egress') or '?'}   пин: {m.get('pin', '-')}")
    print(f"память: доступно {m.get('avail')} КБ, своп свободен {m.get('swapfree')} КБ; tmpfs {m.get('tmp_pct')}%; флеш свободна {m.get('flash_free')} КБ")
    print(f"ротация: поколение {rot_gen}, устаревших нод (нет в подписках) {m.get('rot_stale', '?')} — справочно, решение о чистке за владельцем")
    print("\nИТОГ: " + ("ВСЁ ЗДОРОВО" if bad == 0 else f"ПЛОХИХ ПРОВЕРОК: {bad}"))
    return 0 if bad == 0 else 1


def mode_mem(run):
    """mem — инвентаризация памяти/флеша: что занимает, что ещё можно отключить."""
    print(MEM_SH and run(MEM_SH, timeout=120))
    print("""
──────── что ещё можно освободить (26.11) ────────
службы-функции (~3 МБ вместе; отключать только если не пользуетесь):
  mqtt_vccm     облачный канал производителя (приложение/удалённое управление)
  miniupnpd     UPnP: игры/торренты сами открывают порты (за double-NAT почти бесполезен)
  umdns         обнаружение устройств (Chromecast/принтер) между сетями
  ince_upgrade  автообновление прошивки
самый большой резерв — сборка sing-box только с нужными модулями (72 МБ → ~30 МБ в RAM);
второй по величине — Xray-мост (34 МБ в RAM + 6 МБ RSS), но без него пропадают ноды, подключённые через мост.
отключение: /etc/init.d/<имя> stop; /etc/init.d/<имя> disable   (вернуть: enable; start)
""")


def mode_registry(run):
    if not os.path.isfile(REGISTRY_PATH):
        print("Реестра ещё нет — сначала прогони: python diag-ax3000.py nodes")
        return
    reg = json.load(open(REGISTRY_PATH, encoding="utf-8"))
    order = {"alive": 0, "tcp-ok": 1, "dead-zero-speed": 2, "dead-reality": 2, "dead-tcp": 3, "dead": 3}
    rows = sorted(reg.items(), key=lambda kv: (order.get(kv[1].get("status"), 4),
                                               -(kv[1].get("mbps") or 0),
                                               -(kv[1].get("dead_streak") or 0)))
    n_alive = sum(1 for _, e in rows if e.get("status") == "alive")
    print(f"━━━ реестр нод ({len(reg)} всего, живых {n_alive}) ━━━")
    mark = {"alive": "✓", "tcp-ok": "+", "dead-zero-speed": "~", "dead-reality": "~",
            "dead-tcp": "✗", "dead": "✗"}
    for addr, e in rows:
        st = e.get("status", "?")
        if st == "alive":
            extra = f"{e.get('mbps')} Мбит/с"
        else:
            extra = f"мёртв подряд: {e.get('dead_streak', '?')}"
        print(f"  {mark.get(st, '?')} {e.get('tag', '?'):16s} {addr:46s} {extra:22s}"
              f" жив: {e.get('last_alive', '-'):<10} проверена: {e.get('last_checked', '-')}")
    print("""
Мёртвые — это «список на перепроверку»: из конфига не удаляются,
каждый `python diag-ax3000.py nodes` меряет всех заново (вдруг ожили).
Живая снова → статус ✓ обновится сам; в urltest-пул её вернёт governor
(кулдаун 6ч×2^strikes) или руками по матрице.""")


def mode_probe(run, script_text, remote, timeout, title, registry=False):
    print("━━━ заливка пробы на роутер ━━━")
    print(upload_text(run, remote, script_text), "\n")
    print(f"━━━ {title} ━━━")
    o, e = run(f"sh {remote} 2>&1", timeout=timeout)
    print(o or e)
    run(f"rm -f {remote}")
    if registry and o:
        reg = registry_update(o)
        n_alive = sum(1 for x in reg.values() if x.get("status") == "alive")
        print(f"\n━━━ реестр обновлён: out/nodes-registry.json ({len(reg)} нод, живых {n_alive}) ━━━")


# ─────────────────────────── main ─────────────────────────────────────

def main():
    args = sys.argv[1:]
    mode = "status"
    if args and not args[0].startswith("--"):
        mode = args.pop(0)
    args_raw_timeout = [60]

    host, pw, save_config = HOST_DEFAULT, os.environ.get("ROUTER_PASS", PASS_DEFAULT), False
    save_baseline = "--save-baseline" in args
    hours = None
    raw_cmd = None
    script = None
    script_args = []
    it = iter(args)
    for a in it:
        if a == "--host":
            host = next(it, HOST_DEFAULT)
        elif a == "--pass":
            pw = next(it, PASS_DEFAULT)
        elif a == "--save-config":
            save_config = True
        elif a == "--save-baseline":
            save_baseline = True
        elif a == "--timeout":
            raw_timeout = int(next(it, "60"))
            args_raw_timeout[0] = raw_timeout
        elif mode == "raw" and raw_cmd is None:
            raw_cmd = a
        elif a == "--hours":
            try:
                hours = parse_hours(next(it, None))
            except ValueError as ex:
                print(ex)
                sys.exit(1)
        elif mode == "run" and script is None:
            script = a
        elif mode == "run":
            script_args.append(a)          # всё после пути скрипта — ему позиционными
        else:
            print(f"неизвестный аргумент: {a}")
            sys.exit(1)
    if hours is not None and mode != "outages":
        print("--hours — только для outages: python diag-ax3000.py outages --hours 48")
        sys.exit(1)
    if mode == "raw" and raw_cmd is None:
        print("raw: нужна команда: python diag-ax3000.py raw '<команда>'")
        sys.exit(1)
    if mode == "run" and script is None:
        print("run: нужен путь к локальному .sh: python diag-ax3000.py run <файл>")
        sys.exit(1)

    modes = {
        "status": lambda run: mode_status(run, save_config),
        "dns": mode_dns,
        "dnsmatrix": mode_dnsmatrix,
        "nodes": lambda run: mode_probe(run, NODES_PROBE_SH, "/tmp/nodes-probe.sh", 1200,
                                        "ЗАМЕР НОД: латентность ×3 + 8МБ (2-10 минут)",
                                        registry=True),
        "registry": mode_registry,
        "raw": lambda run: mode_raw(run, raw_cmd, args_raw_timeout[0]),
        "outages": lambda run: mode_outages(run, save_baseline, hours),
        "health": lambda run: mode_health(run) or 0,
        "mem": mode_mem,
        "run": lambda run: mode_run(run, script, max(120, args_raw_timeout[0]), script_args),  # --timeout N для долгих скриптов
        "udp": lambda run: mode_probe(run, UDP_PROBE_SH, "/tmp/udp-probe.sh", 300,
                                      "UDP (XUDP) ЧЕРЕЗ НОДЫ"),
        "discord": lambda run: show_sections(run, DISCORD_CMDS),
    }
    if mode == "all":
        plan = [("status", modes["status"]), ("dns", modes["dns"])]
    elif mode in modes:
        plan = [(mode, modes[mode])]
    else:
        print(__doc__)
        sys.exit(1)

    print(f"═══ diag-ax3000 [{mode}] → {host} · {time.strftime('%Y-%m-%d %H:%M')} ═══\n")
    ssh = connect(host, pw)
    run = make_run(ssh)
    try:
        for name, fn in plan:
            print(f"\n┏━━━ режим: {name} ━━━┓\n")
            fn(run)
    finally:
        ssh.close()


if __name__ == "__main__":
    main()
