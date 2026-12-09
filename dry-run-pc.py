#!/usr/bin/env python3
"""dry-run-pc.py — пробный ЗАПУСК конфига-кандидата на ПК тем же ядром sing-box 1.14.4 (Windows), роутер не нужен.

  python dry-run-pc.py [путь-конфига]        # по умолчанию out/FINAL/ax3000-config.json; rc=0 — кандидат стартует

Зачем (28.11): `dry-run-config.py` поднимает пробный инстанс на роутере и при MemAvailable < 55 МБ отказывается
(правило 11) — два деплоя подряд ушли без пробного запуска. А `sing-box check` не запускает конфиг (правило 27:
rule-set'ы и DNS-транспорты стартуют только на run, «detour to an empty direct outbound» 26.11 видно только так).
Здесь кандидат стартует на ПК: tun и redirect убраны (на Windows их нет), порты сдвинуты, rule-set'ы — локальные
файлы из out/FINAL/rulesets/ (binary без .srs — JSON-исходник как source: роутер компилирует его у себя).

Проверяется (обязательно): процесс жив через 8 с; в журнале нет FATAL/ERROR на старте; clash API отвечает;
DNS-вход резолвит ya.ru. Справочно (не влияет на rc): запросы через mixed-вход кандидата — с ПК трафик идёт
поверх тоннеля роутера (правило 12: проба с ПК нечестна), решения о нодах отсюда не делать.
Не проверяется: legacy-ядро 1.12 (его `check` делает deploy-ax3000.py на роутере), tun/redirect/nft.
"""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SB = os.path.join(HERE, "out", "sing-box-1.14.4-windows", "sing-box.exe")
RSDIR = os.path.join(HERE, "out", "FINAL", "rulesets")
PORTS = {"mixed": 29091, "dns": 25335, "api": 29090}
DROP_INBOUNDS = ("tun", "redirect", "tproxy")


def pc_candidate(cfg, rsdir, ports, workdir):
    """Боевой конфиг -> конфиг для запуска на ПК. Чистая функция (тест: tests/test_dry_run_pc.py)."""
    c = json.loads(json.dumps(cfg))
    notes = []
    kept = []
    for i in c.get("inbounds", []):
        if i.get("type") in DROP_INBOUNDS:
            notes.append(f"вход {i.get('tag')} ({i.get('type')}) убран — на ПК его нет")
            continue
        i["listen"] = "127.0.0.1"
        if i.get("type") == "mixed":
            i["listen_port"] = ports["mixed"]
        elif i.get("type") == "direct":
            i["listen_port"] = ports["dns"]
        kept.append(i)
    c["inbounds"] = kept
    for rs in c.get("route", {}).get("rule_set", []):
        if rs.get("type") != "local":
            continue
        tag = rs["tag"]
        srs, js = os.path.join(rsdir, tag + ".srs"), os.path.join(rsdir, tag + ".json")
        if rs.get("format") == "binary" and os.path.exists(srs):
            rs["path"] = srs
        elif os.path.exists(js):
            rs["path"], rs["format"] = js, "source"
        else:
            raise FileNotFoundError(f"rule-set {tag}: нет ни {srs}, ни {js} — сначала python build-rulesets.py")
    for o in c.get("outbounds", []):   # urltest стартово опрашивает ВСЕ ноды — на пробе это лишний шум/нагрузка
        if o.get("type") == "urltest":
            o.update({"type": "selector", "default": (o.get("outbounds") or [None])[0]})
            for k in ("url", "interval", "tolerance", "idle_timeout", "interrupt_exist_connections"):
                o.pop(k, None)
            notes.append(f"urltest {o['tag']} -> selector (без стартового опроса нод)")
    exp = c.setdefault("experimental", {})
    if "clash_api" in exp:
        exp["clash_api"]["external_controller"] = f"127.0.0.1:{ports['api']}"
    else:
        exp["clash_api"] = {"external_controller": f"127.0.0.1:{ports['api']}"}
    if "cache_file" in exp:
        exp["cache_file"]["path"] = os.path.join(workdir, "cache.db")
    c["log"] = {"level": "info", "timestamp": True, "output": os.path.join(workdir, "sb.log")}
    return c, notes


def dns_query(port, name, timeout=6):
    """Простейший A-запрос на 127.0.0.1:port -> число A-ответов (rcode NOERROR) или -1."""
    q = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, ("127.0.0.1", port))
        r, _ = s.recvfrom(4096)
    flags, an = struct.unpack(">H", r[2:4])[0], struct.unpack(">H", r[6:8])[0]
    return an if flags & 0x000F == 0 else -1


def main():
    src = next((a for a in sys.argv[1:] if not a.startswith("--")), os.path.join(HERE, "out", "FINAL", "ax3000-config.json"))
    if not os.path.exists(SB):
        sys.exit(f"нет {SB} — скачать официальный sing-box-1.14.4-windows-amd64.zip (см. catalog.md)")
    cfg = json.load(open(src, encoding="utf-8"))
    work = tempfile.mkdtemp(prefix="sbdry-")
    cand, notes = pc_candidate(cfg, RSDIR, PORTS, work)
    cpath = os.path.join(work, "config.json")
    json.dump(cand, open(cpath, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"кандидат: {src}; рабочий каталог {work}")
    for n in notes:
        print("  ·", n)
    rc = subprocess.run([SB, "check", "-c", cpath], capture_output=True, text=True, encoding="utf-8", errors="replace")
    print(f"check: rc={rc.returncode} {(rc.stdout + rc.stderr).strip()[:300]}")
    bad = 0 if rc.returncode == 0 else 1
    out_f = open(os.path.join(work, "stdout.log"), "w", encoding="utf-8")
    p = subprocess.Popen([SB, "run", "-c", cpath, "-D", work], stdout=out_f, stderr=subprocess.STDOUT)
    try:
        time.sleep(8)
        alive = p.poll() is None
        log = ""
        for lf in ("sb.log", "stdout.log"):   # FATAL при падении печатается в stdout, а не в журнал
            if os.path.exists(os.path.join(work, lf)):
                log += open(os.path.join(work, lf), encoding="utf-8", errors="replace").read()
        fatal = [l for l in log.splitlines() if "FATAL" in l or ("ERROR" in l and "start" in l.lower())]
        api = "нет"
        try:
            api = urllib.request.urlopen(f"http://127.0.0.1:{PORTS['api']}/version", timeout=4).read().decode()[:60]
        except Exception as e:  # noqa: BLE001
            api = f"нет ({type(e).__name__})"
        try:
            dns = dns_query(PORTS["dns"], "ya.ru")
        except Exception as e:  # noqa: BLE001
            dns = f"нет ({type(e).__name__})"
        checks = [("процесс жив через 8 с", alive, "да" if alive else f"упал, rc={p.returncode}"),
                  ("на старте нет FATAL/ERROR", not fatal, fatal[0][:160] if fatal else "чисто"),
                  ("clash API отвечает", api.startswith("{"), api),
                  ("DNS-вход резолвит ya.ru", isinstance(dns, int) and dns > 0, f"A-ответов {dns}")]
        for name, ok, det in checks:
            bad += 0 if ok else 1
            print(f"  {'ОК  ' if ok else 'ПЛОХ'} {name:<30} {det}")
        print("справочно (ПК сидит за тоннелем роутера — правило 12):")
        for url in ("https://www.gstatic.com/generate_204", "https://ya.ru/"):
            r = subprocess.run(["curl", "-s", "-o", os.devnull, "-m", "10", "-w", "%{http_code}", "-x",
                                f"socks5h://127.0.0.1:{PORTS['mixed']}", url], capture_output=True, text=True)
            print(f"  {url} -> {r.stdout or 'нет ответа'}")
    finally:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
        out_f.close()
    if bad == 0:
        shutil.rmtree(work, ignore_errors=True)      # при успехе мусор во временном каталоге не нужен
        print("ИТОГ dry-run-pc: ОК — кандидат стартует")
    else:
        print(f"ИТОГ dry-run-pc: ПРОВАЛ ({bad}) — кандидата НЕ деплоить; журналы: {work}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
