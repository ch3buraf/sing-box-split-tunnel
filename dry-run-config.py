#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dry-run-config.py — пробный запуск конфига-кандидата временным инстансом РЯДОМ с боевым.

Зачем (инцидент 26.11 18:50 МСК, правило 27): `sing-box check` прошёл, а на `run` ядро упало —
check не читает rule-set'ы и не стартует DNS-серверы и входы, это делает только run. nft продолжал
отправлять LAN на мёртвый порт, интернет пропал у всех. Здесь кандидат поднимается на СДВИНУТЫХ
портах, без tun, с другим кэшем и журналом: боевой sing-box не трогается.

Память (правило 11): пробному инстансу ставится oom_score_adj=1000, старт только при
MemAvailable >= 55 МБ, живёт не дольше ~40 с, снимается в finally.

  python dry-run-config.py [путь-конфига]   # по умолчанию out/FINAL/ax3000-config.json — ровно то, что пойдёт в деплой
  python dry-run-config.py --legacy         # прошивочное /usr/bin/sing-box (1.12.17, вариант «после ребута»)

Код возврата: 0 — кандидат живёт и слушает; 1 — упал или нет слушателей; 2 — мало памяти; 3 — check не прошёл.
Перед деплоем нового формата должны быть зелёными ОБА вызова (обычный и --legacy).
"""
import base64
import json
import os
import sys
import time

import paramiko

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
FINAL = os.path.join(HERE, "out", "FINAL", "ax3000-config.json")
HOST = os.environ.get("ROUTER_HOST", "192.168.1.1")
USER = "root"
PASS = os.environ.get("ROUTER_PASS", "")
R = "/tmp/sbtest"
MIN_MEM_KB = 55000
SHIFT = {"redir-in": 17878, "dns-in": 15335, "mx-in": 19091, "forced-in": 17879}
API_PORT, PROBE = "127.0.0.1:19090", "http://127.0.0.1:19091"


def build_candidate(text, legacy):
    """Кандидат = конфиг как есть, только порты/кэш сдвинуты и убран tun (чтобы не трогать маршруты)."""
    cfg = json.loads(text)
    cfg["inbounds"] = [i for i in cfg.get("inbounds", []) if i.get("type") != "tun"]
    for i in cfg["inbounds"]:
        if i.get("tag") in SHIFT:
            i["listen_port"] = SHIFT[i["tag"]]
    exp = cfg.get("experimental") or {}
    if legacy:
        cfg.pop("experimental", None)          # init.d делает то же после ребута: в 1.12 нет clash_api
    else:
        exp.setdefault("clash_api", {})["external_controller"] = API_PORT
        if exp.get("cache_file"):
            exp["cache_file"]["path"] = R + "/cache.db"
        cfg["experimental"] = exp
    cfg["log"] = {"level": "info", "timestamp": True}
    split_on = "ru-blocked" in {s.get("tag") for s in (cfg.get("route") or {}).get("rule_set", []) or []}
    return cfg, split_on


def main():
    args = [a for a in sys.argv[1:]]
    legacy = "--legacy" in args
    paths = [a for a in args if not a.startswith("--")]
    path = paths[0] if paths else FINAL
    text = open(path, "rb").read().replace(b"\r\n", b"\n").decode("utf-8")
    try:
        cfg, split_on = build_candidate(text, legacy)
    except ValueError as e:
        sys.exit(f"кандидат не разбирается как JSON: {e}")
    cand = json.dumps(cfg, ensure_ascii=False, indent=2)

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(HOST, username=USER, password=PW, timeout=15, banner_timeout=30, auth_timeout=30)

    def run(cmd, t=40):
        _, o, e = ssh.exec_command(cmd, timeout=t)
        return (o.read() + e.read()).decode("utf-8", "replace").strip()

    rc = 1
    try:
        mem = run("awk '/MemAvailable/{print $2}' /proc/meminfo")
        print(f"кандидат: {os.path.relpath(path, HERE)} ({len(cand)} B), split={'on' if split_on else 'off'}, "
              f"ядро={'1.12 (legacy)' if legacy else '1.14.4'}; MemAvailable={mem} кБ")
        if int(mem or 0) < MIN_MEM_KB:
            print(f"СТОП: мало памяти для пробного инстанса (нужно >= {MIN_MEM_KB // 1000} МБ)")
            return 2
        run(f"rm -rf {R}; mkdir -p {R}")
        b64 = base64.b64encode(cand.encode()).decode()
        for i in range(0, len(b64), 5460):                 # SSH Jeton хрупкий: чанками ~5,4 КБ
            run(f"printf '%s' '{b64[i:i + 5460]}' >> {R}/cfg.b64", t=15)
        print(run(f"base64 -d {R}/cfg.b64 > {R}/config.json && rm -f {R}/cfg.b64; wc -c {R}/config.json"))
        binpath = "/usr/bin/sing-box" if legacy else "/tmp/sing-box"
        out = run(f"{binpath} check -c {R}/config.json 2>&1; echo rc=$?")
        print("check:", out.replace("\n", " | ")[:400])
        if not out.rstrip().endswith("rc=0"):
            print("СТОП: check не прошёл (живой конфиг не тронут — его здесь и нет)")
            return 3

        print(f"run ({binpath}) …")
        run(f"cd {R} && ({binpath} run -c {R}/config.json > {R}/out.log 2>&1 & echo $! > {R}/pid); "
            f"sleep 1; echo 1000 > /proc/$(cat {R}/pid)/oom_score_adj 2>/dev/null; true")
        ports = "|".join(str(p) for p in SHIFT.values()) + "|" + API_PORT.split(":")[1]
        listen = ""
        for _ in range(15):                                # ждём слушателей до 15 с
            time.sleep(1)
            listen = run(f"netstat -tln 2>/dev/null | grep -E ':({ports}) ' | awk '{{print $4}}' | sort -u | tr '\\n' ' '")
            alive = run(f'P=$(cat {R}/pid); kill -0 "$P" 2>/dev/null && echo ДА || echo НЕТ')
            if alive == "ДА" and "17878" in listen and "15335" in listen:
                break
        alive = run(f'P=$(cat {R}/pid); kill -0 "$P" 2>/dev/null && echo ДА || echo НЕТ')
        print(f"жив через {_ + 1} с: {alive}; слушатели: {listen or '(нет)'}")

        def code(url):
            return run(f"curl -s -o /dev/null -m 12 -w '%{{http_code}}' -x {PROBE} '{url}'", t=20)
        def trace(url):
            return (run(f"curl -s -m 12 -x {PROBE} '{url}' | grep -E '^(loc|ip)=' | tr '\\n' ' '", t=20)
                    .strip() or "(нет ответа)")
        def resolve(name):   # успех = rcode NOERROR и хотя бы одна A-запись (их бывает 1–8: github 1, ya.ru 3, youtube 8)
            o = run(f"drill @127.0.0.1 -p {SHIFT['dns-in']} {name} A 2>&1 | grep -cE 'rcode: NOERROR|IN\tA\t'", t=20)
            return "есть" if o.strip().isdigit() and int(o) >= 2 else "НЕТ"
        ok = alive == "ДА" and "17878" in listen and "15335" in listen
        if ok and not legacy:
            def expect_loc(s, ru):
                return ("loc=RU" in s) if ru else ("loc=" in s and "loc=RU" not in s)
            checks = [
                ("тоннель", "youtube 204", code("https://www.youtube.com/generate_204"), "204", lambda v: v == "204"),
                ("тоннель", "chatgpt.com", code("https://chatgpt.com/"), "200", lambda v: v == "200"),
                ("тоннель", "web.telegram.org", code("https://web.telegram.org/"), "200/30x", lambda v: v[:2] in ("20", "30")),
                ("тоннель", "discord gateway", code("https://discord.com/api/v9/gateway"), "200", lambda v: v == "200"),
                ("прямо", "ya.ru", code("https://ya.ru/"), "200/30x", lambda v: v[:2] in ("20", "30")),
                ("тоннель", "github.com", code("https://github.com/"), "200", lambda v: v == "200"),  # 27.11: GitHub в user-tunnel
            ]
            if split_on:
                checks += [
                    ("тоннель", "speed.cloudflare trace", trace("https://speed.cloudflare.com/cdn-cgi/trace"), "loc != RU",
                     lambda v: expect_loc(v, ru=False)),
                    # 28.11: зоны .com/.io/... по умолчанию в тоннеле (решение владельца) — «прямо» проверяем
                    # адресом БЕЗ домена (IP-литерал идёт по final = direct), а не www.cloudflare.com
                    ("прямо", "1.1.1.1 trace (без домена)", trace("https://1.1.1.1/cdn-cgi/trace"), "loc = RU",
                     lambda v: expect_loc(v, ru=True)),
                ]
            else:
                checks += [("тоннель", "www.cloudflare.com trace", trace("https://www.cloudflare.com/cdn-cgi/trace"),
                            "loc != RU", lambda v: expect_loc(v, ru=False))]
            bad = 0
            print("---- решения кандидата (через пробный mixed :19091) ----")
            for side, label, got, expect, test in checks:
                good = False
                try:
                    good = test(got)
                except Exception:  # noqa: BLE001
                    good = False
                bad += 0 if good else 1
                print(f"  {side:<7} {label:<26} -> {got!r:<40} ожидалось: {expect}  {'ок' if good else 'РАСХОЖДЕНИЕ'}")
            print("---- DNS кандидата (пробный dns-in :15335) ----")
            for name in ("www.youtube.com", "github.com", "ya.ru"):
                r = resolve(name)
                bad += 0 if r == "есть" else 1
                print(f"  {name:<18} -> {r}")
            ok = ok and bad == 0
            print(f"---- функциональные проверки: расхождений {bad}")
        log = run(f"grep -iE 'FATAL|panic|ERROR' {R}/out.log | head -8 | cut -c1-300")
        if log:
            print("---- ошибки в журнале пробного ----\n" + log)
        if run(f"grep -ciE 'FATAL|panic' {R}/out.log").strip() not in ("", "0"):
            ok = False
        if legacy:
            print("---- журнал пробного (первые строки) ----")
            print(run(f"head -c 1500 {R}/out.log"))
        print("ИТОГ dry-run:", "ОК — кандидат живёт и слушает" + ("" if legacy else ", решения сходятся") if ok
              else "ПРОВАЛ — кандидата НЕ деплоить")
        rc = 0 if ok else 1
    finally:
        try:
            run(f"kill $(cat {R}/pid) 2>/dev/null; sleep 1; kill -9 $(cat {R}/pid) 2>/dev/null; rm -rf {R}")
            print("пробный снят:", run(f"ls -d {R} 2>&1 | head -1"),
                  "| процессов sing-box живо:", run("pidof sing-box | wc -l"), "(должен остаться 1 — боевой)")
        finally:
            ssh.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
