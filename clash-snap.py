#!/usr/bin/env python3
"""clash-snap — снимок активных соединений clash API (:9090) с Jeton, читаемый с ПК.

Зачем: /connections — единственный честный источник «куда реально идёт трафик»
(железные правила №3/№12: пробы с ПК и голые curl к нодам нечестны; путь = chains,
возраст = поле start, ключи отсортированы Go-мапой — не склеивать снапы, правило №40).

Показы:
  python clash-snap.py                        # все соединения, компактно
  python clash-snap.py --host "vk|telegram"   # regex по host
  python clash-snap.py --proxy                # только в тоннель
  python clash-snap.py --direct               # только напрямую
  python clash-snap.py --src 192.168.1.227  # по устройству LAN
  python clash-snap.py --sum                  # агрегат host+chain: count и трафик
  python clash-snap.py --file snap.json       # разбор сохранённого снапа (без SSH)

Пароль — env ROUTER_PASS (или вшитый дефолт, как в diag-ax3000.py). Только чтение.
"""
import argparse
import json
import os
import re
import sys
import time
from datetime import datetime

sys.stdout.reconfigure(encoding="utf-8")

HOST_DEFAULT = "192.168.1.1"
USER = "root"
PASS_DEFAULT = os.environ.get("ROUTER_PASS", "")
def fetch_via_ssh(host, pw, timeout=15):
    import paramiko  # локальный импорт: разбор снапа из файла работает и без paramiko
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(host, username=USER, password=pw, timeout=15,
                banner_timeout=30, auth_timeout=30)
    _, out, _ = ssh.exec_command(
        "curl -s -m 5 http://127.0.0.1:9090/connections", timeout=timeout)
    raw = out.read().decode("utf-8", "replace")
    ssh.close()
    return raw


def parse_conns(raw):
    """JSON снапа -> список строк-соединений. Ошибку JSON не глотаем — снап мог оборваться."""
    start = raw.find('{"connections"')
    if start < 0:
        raise ValueError("нет connections в ответе (sing-box жив? clash API на :9090?)")
    data = json.loads(raw[start:raw.rindex("}") + 1])
    return data.get("connections") or []


def as_row(c):
    """Соединение -> плоская строка для фильтров/вывода. Возраст — из start (правило №40).
    start sing-box = '...±03:00' с наносекундами: отрезаем лишние разряды, таймзону сохраняем
    (роутер МСК, ПК UTC+4 — naive-парс наврал бы возраст на час)."""
    m = c.get("metadata", {})
    started = c.get("start", "")
    age_s = ""
    if started:
        mm = re.match(r"(.+\.\d{6})\d*([+-]\d{2}:\d{2}|Z)?$", started)
        try:
            iso = (mm.group(1) + (mm.group(2) or "")) if mm else started
            dt = datetime.fromisoformat(iso)
            now = datetime.now(dt.tzinfo) if dt.tzinfo else datetime.now()
            age_s = max(0, int(now.timestamp() - dt.timestamp()))
        except ValueError:
            pass
    chains = c.get("chains") or []
    return {
        "host": m.get("host") or m.get("destinationIP", "?"),
        "chain": "/".join(chains) or "?",
        "egress": chains[0] if chains else "?",
        "rule": c.get("rule", "") + (" " + c.get("rulePayload", "") if c.get("rulePayload") else ""),
        "net": m.get("network", "?"),
        "src": m.get("sourceIP", "?"),
        "dport": m.get("destinationPort", "?"),
        "down": int(c.get("download", 0)),
        "up": int(c.get("upload", 0)),
        "age": age_s,
    }


def fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}GB"


def fmt_age(s):
    if s == "":
        return "-"
    if s < 60:
        return f"{s}с"
    if s < 3600:
        return f"{s // 60}м{s % 60:02d}с"
    return f"{s // 3600}ч{(s % 3600) // 60:02d}м"


def aggregate(rows):
    """host+chain -> count, сумма down/up (один снап — склейка корректна, правило №40)."""
    acc = {}
    for r in rows:
        k = (r["host"], r["chain"])
        a = acc.setdefault(k, [0, 0, 0])
        a[0] += 1
        a[1] += r["down"]
        a[2] += r["up"]
    return sorted(acc.items(), key=lambda kv: (-kv[1][0], -kv[1][1]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", help="regex по host (или destinationIP)")
    ap.add_argument("--src", help="IP устройства LAN")
    ap.add_argument("--proxy", action="store_true", help="только в тоннель")
    ap.add_argument("--direct", action="store_true", help="только напрямую")
    ap.add_argument("--sum", action="store_true", help="агрегат host+chain")
    ap.add_argument("--file", help="разбор локального файла снапа вместо SSH")
    ap.add_argument("--hostaddr", default=HOST_DEFAULT, help="роутер (default 192.168.1.1)")
    args = ap.parse_args()

    pw = os.environ.get("ROUTER_PASS", PASS_DEFAULT)
    raw = open(args.file, encoding="utf-8", errors="replace").read() if args.file \
        else fetch_via_ssh(args.hostaddr, pw)
    conns = parse_conns(raw)
    rows = [as_row(c) for c in conns]

    if args.host:
        rx = re.compile(args.host, re.I)
        rows = [r for r in rows if rx.search(r["host"])]
    if args.src:
        rows = [r for r in rows if r["src"] == args.src]
    if args.proxy:
        rows = [r for r in rows if r["egress"] != "direct"]
    if args.direct:
        rows = [r for r in rows if r["egress"] == "direct"]

    print(f"соединений в снапе: {len(conns)}, после фильтров: {len(rows)}")
    if args.sum:
        print(f"{'host':38s} {'egress':22s} {'n':>4s} {'down':>9s} {'up':>9s}")
        for (h, ch), (n, d, u) in aggregate(rows):
            print(f"{h[:38]:38s} {ch[:22]:22s} {n:>4d} {fmt_bytes(d):>9s} {fmt_bytes(u):>9s}")
    else:
        print(f"{'host':38s} {'egress':22s} {'rule':24s} {'age':>8s} {'down/up':>15s}")
        for r in sorted(rows, key=lambda r: -(r["age"] or 0)):
            rule = (r["rule"] or "?")[:24]
            du = f"{fmt_bytes(r['down'])}/{fmt_bytes(r['up'])}"
            print(f"{r['host'][:38]:38s} {r['chain'][:22]:22s} {rule:24s} {fmt_age(r['age']):>8s} {du:>15s}")


if __name__ == "__main__":
    main()
