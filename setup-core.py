#!/usr/bin/env python3
"""setup-core.py — НОВЫЙ Jeton AX3000 Core из коробки (офис).

Новый роутер собирается ТОЛЬКО из репозитория — «снимков» больше нет (03.12, правило 2):
  конфиг   — out/FINAL/ax3000-config.json + rule-set'ы out/FINAL/rulesets/
  скрипты  — jeton/* (ватчдог, governor, dns-pool, sb-fallback, sb-learn, sub-sync,
             sub-rotate, jsonflat, nodecheck, discord-udp, restore114, init.d/sing-box)
  загрузка — jeton/rc.local (nft-редирект + страховка крона) и jeton/crontab (боевой кронтаб)

Команды:
  python setup-core.py plan                        что и откуда возьмётся (без сети)
  python setup-core.py check [host] [pass]         только чтение: дрейф живого и репозитория
  python setup-core.py sync <host> [pass] [--apply] забрать живые rc.local/кронтаб в jeton/
  python setup-core.py deploy <webpass> <rootpass> [host]
  python setup-core.py subs <rootpass> [host]      подписки + hwid (как clone-core.py subs)

deploy:
  A) веб-логин admin/<webpass> -> ubus -> root/<rootpass> -> dropbear on
     (тот же обход, что на Air: вендорский UI SSH-тоггл ломаный);
  B) SSH: крон на паузе + служба sing-box под uci -> стек из репо -> ядро 1.14.4 ->
     конфиг FINAL с check-first -> мост -> nft vpnredir + udpmark -> dnsmasq ->
     боевой крон -> проверки.

Порядок важен:
  * ядро 1.14.4 ставится ДО конфига — прошивочный 1.12 не понимает блок experimental в FINAL;
  * боевой крон включается ПОСЛЕ конфига — иначе governor начнёт тикать на прошивочном конфиге
    и перезапустит sing-box посреди сборки;
  * uci sing-box.main (enabled/conffile) готовится ДО старта службы, иначе init.d/sing-box
    не стартует (start_service выходит по enabled=0), а прошивочная служба singbox даёт
    второй инстанс sing-box.

Свой код здесь — только оркестровка: каждый шаг делает штатный инструмент проекта
(push-router-scripts.py, restore114-upload.py, deploy-ax3000.py, build-xray-bridge.py).
"""
import hashlib
import http.cookiejar
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

import paramiko

import router_files

HOME = {"host": "192.168.1.1", "user": "root", "pass": ""}
HERE = os.path.dirname(os.path.abspath(__file__))
KERNEL_BIN = os.path.join(HERE, "out", "sing-box-1.14.4-armv5", "sing-box")
KERNEL_MD5 = "a3cdfb7cda75e60098795603464826ba"
# Движок полосы (бинарь tpws) - нужен шагу «полоса»: заливает upload-tpws.py.
# Хеш - тот же, что ждёт zapret.sh (TPWS_SHA256).
ENGINE_BIN = os.path.join(HERE, "out", "zapret-tpws-armv5", "tpws")
ENGINE_SHA256 = "19528d29ee87ab91492c3a2db50991e77df36c7340cf0bcc32126e0d4b03345f"
# файлы, которых нет больше нигде: только они приезжают из живой системы в репозиторий
SYNCABLE = {"rc.local": "/etc/rc.local", "crontab": "/etc/crontabs/root"}
# секреты: нужны локально, но в git их нет (rule 15) — на плановую сборку не влияют
SECRETS = ("out/subs.list", "out/device-hwid.json")


def md5_file(path):
    """md5 БЕЗ нормализации переводов строк: иначе бинарь ядра считается неверным."""
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


def tool(argv, pw, ok=(0,), note=""):
    """Шаг через штатный инструмент проекта (общий код, не своя копия)."""
    env = dict(os.environ, ROUTER_PASS=pw, PYTHONIOENCODING="utf-8")
    shown = " ".join(a if a != pw else "***" for a in argv)
    print(f"\n>>> {shown}{'   ' + note if note else ''}")
    rc = subprocess.call([sys.executable, *argv], cwd=HERE, env=env)
    if rc not in ok:
        raise SystemExit(f"STOP: шаг {argv[0]} rc={rc} — стек нового Core не собран")
    return rc


def ssh_connect(host, pwd, tries=5):
    last = None
    for i in range(tries):
        try:
            s = paramiko.SSHClient()
            s.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            s.connect(host, username="root", password=pwd, timeout=15,
                      banner_timeout=30, auth_timeout=30,
                      allow_agent=False, look_for_keys=False)
            return s
        except paramiko.AuthenticationException:
            raise SystemExit("AUTH FAILED — пароль root не подошёл")
        except Exception as e:
            last = e
            print(f"  ssh try{i + 1}: {type(e).__name__}")
            time.sleep(5)
    raise SystemExit(f"SSH недоступен: {last}")


def run_on(ssh, cmd, t=60):
    _, o, e = ssh.exec_command(cmd, timeout=t)
    return o.read().decode(errors="replace").strip(), e.read().decode(errors="replace").strip()


# ─────────────────────────────────────────────────────────── plan (без сети)

def cmd_plan():
    """Проверка, что всё для сборки нового Core лежит в репозитории (сеть не трогаем)."""
    print("=== plan: источники нового Core ===")
    missing = []
    print("\nфайлы роутера (jeton/ → роутер):")
    for name, (remote, mode) in router_files.PAIRS.items():
        local = router_files.local_path(name)
        if os.path.isfile(local):
            print(f"  ОК   {name:16s} -> {remote:28s} {os.path.getsize(local):>7d} B  mode {mode}")
        else:
            print(f"  НЕТ  {name:16s} -> {remote:28s} (нет {local})")
            missing.append(local)
    print("\nконфиг и данные:")
    for path in (router_files.FINAL_CFG,
                 os.path.join(HERE, "out", "bridge-creds.json"),
                 KERNEL_BIN,
                 ENGINE_BIN):
        if os.path.isfile(path):
            print(f"  ОК   {path[len(HERE) + 1:]:40s} {os.path.getsize(path):>9d} B")
        else:
            print(f"  НЕТ  {path[len(HERE) + 1:]}")
            missing.append(path)
    rs_dir = router_files.RULESETS_LOCAL
    rs = [f for f in os.listdir(rs_dir) if f.endswith((".json", ".srs"))] if os.path.isdir(rs_dir) else []
    print(f"  {'ОК  ' if rs else 'НЕТ '} rule-set'ы out/FINAL/rulesets/: {len(rs)} файлов")
    if not rs:
        missing.append(rs_dir)
    if os.path.isfile(KERNEL_BIN):
        m = md5_file(KERNEL_BIN)
        print(f"  {'ОК  ' if m == KERNEL_MD5 else 'НЕТ '} ядро 1.14.4 md5 {m}"
              f"{'' if m == KERNEL_MD5 else ' (ожидался ' + KERNEL_MD5 + ')'}")
        if m != KERNEL_MD5:
            missing.append(KERNEL_BIN + " (не 1.14.4-armv5)")
    if os.path.isfile(ENGINE_BIN):
        with open(ENGINE_BIN, "rb") as f:
            esha = hashlib.sha256(f.read()).hexdigest()
        print(f"  {'ОК  ' if esha == ENGINE_SHA256 else 'НЕТ '} движок полосы sha256 {esha}"
              f"{'' if esha == ENGINE_SHA256 else ' (ожидался ' + ENGINE_SHA256 + ')'}")
        if esha != ENGINE_SHA256:
            missing.append(ENGINE_BIN + " (не тот движок tpws)")
    print("\nсекреты (нужны только для шага subs; в git их нет):")
    for rel in SECRETS:
        path = os.path.join(HERE, rel)
        state = "ОК  " if os.path.isfile(path) else "НЕТ "
        print(f"  {state} {rel}" + ("" if os.path.isfile(path) else "  (подписки/hwid не заведены локально)"))
    if missing:
        print("\n!! не хватает источников:")
        for m in missing:
            print("   -", m)
        return 1
    print("\nВсе источники на месте. Дальше: python setup-core.py deploy <webpass> <rootpass> [host]")
    return 0


# ───────────────────────────────────────────────────── check / sync (живое vs репо)

def cmd_check(host="192.168.1.1", pw=None):
    """Только чтение: сверка md5 живого стека с репозиторием."""
    pw = pw or HOME["pass"]
    ssh = ssh_connect(host, pw)
    ho, _ = run_on(ssh, "uci -q get system.@system[0].hostname 2>/dev/null")
    print(f"=== сверка живого {host} (hostname: {ho or '?'}) с репозиторием (md5) ===")
    bad = 0
    for name, (remote, _mode) in router_files.PAIRS.items():
        local = router_files.local_path(name)
        if not os.path.isfile(local):
            print(f"  НЕТ В РЕПО  {name:16s} -> {remote}")
            bad += 1
            continue
        o, _ = run_on(ssh, f"md5sum {remote} 2>/dev/null")
        rmd5 = o.split()[0] if o else ""
        lmd5 = md5_file(local)
        if rmd5 == lmd5:
            print(f"  ОК          {name:16s} -> {remote}")
        else:
            print(f"  РАСХОЖДЕНИЕ {name:16s} -> {remote}  роутер={rmd5 or 'нет файла'} репо={lmd5}")
            bad += 1
    o, _ = run_on(ssh, "md5sum /etc/sing-box/config.json 2>/dev/null")
    print(f"\n  живой конфиг: {o.split()[0] if o else 'нет'}  "
          f"(репо {router_files.FINAL_CFG_REL}: {md5_file(router_files.FINAL_CFG)}) — "
          f"разница нормальна: ротация ключей и состав пула")
    ssh.close()
    print(f"\nитог: {'всё совпадает' if bad == 0 else str(bad) + ' расхождений'}")
    return 0 if bad == 0 else 1


def cmd_sync(host=None, pw=None, apply=False):
    """Забрать живые rc.local и кронтаб в репозиторий (у них нет другого дома).

    Хост обязателен: у домашнего и родительского Core один IP, молча переписать канон
    файлом чужого устройства нельзя. Без --apply — только отчёт (dry-run).
    """
    if not host:
        raise SystemExit("sync требует явный хост: python setup-core.py sync <host> [pass] [--apply]\n"
                         "  (у домашнего и родительского Core один и тот же IP)")
    pw = pw or HOME["pass"]
    ssh = ssh_connect(host, pw)
    ho, _ = run_on(ssh, "uci -q get system.@system[0].hostname 2>/dev/null")
    print(f"=== {host} (hostname: {ho or '?'}) → репозиторий ===")
    changed = 0
    for name, remote in SYNCABLE.items():
        local = router_files.local_path(name)
        _, out, _ = run_on(ssh, f"cat {remote} 2>/dev/null")
        if not out.strip():
            print(f"  !! {remote} пуст/нет — пропуск")
            continue
        data = out.replace("\r\n", "\n")
        if not data.endswith("\n"):
            data += "\n"
        cur = open(local, "rb").read() if os.path.isfile(local) else b""
        if cur == data.encode():
            print(f"  ОК          {name:12s} совпадает с живым ({remote})")
            continue
        print(f"  РАСХОЖДЕНИЕ {name:12s} {remote}: репо {md5_file(local) if cur else 'нет'} "
              f"-> живой {hashlib.md5(data.encode()).hexdigest()}")
        changed += 1
        if apply:
            with open(local, "w", encoding="utf-8", newline="\n") as f:
                f.write(data)
            print(f"              записано в {local}")
    ssh.close()
    if changed and not apply:
        print("\n(dry-run: ничего не записано; для записи добавь --apply)")
    print(f"итог: {'расхождений ' + str(changed) if changed else 'расхождений нет'}")
    return 0


# ─────────────────────────────────────────────────────────────────── deploy

def cmd_deploy(webpass, rootpass, host="192.168.1.1"):
    # ---------- ФАЗА A: ubus ----------
    print("=== ФАЗА A: веб-сессия + root-пароль + dropbear ===")
    H = {"User-Agent": "Mozilla/5.0 Chrome/128", "Referer": f"http://{host}/",
         "Origin": f"http://{host}"}
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    body = urllib.parse.urlencode({"luci_username": "admin",
                                   "luci_password": webpass}).encode()
    try:
        op.open(urllib.request.Request(
            f"http://{host}/cgi-bin/luci/", data=body,
            headers={**H, "Content-Type": "application/x-www-form-urlencoded"}),
            timeout=10)
    except Exception as e:
        raise SystemExit(f"веб-логин не удался: {e}")
    page = op.open(f"http://{host}/cgi-bin/luci/", timeout=10).read(400000).decode(errors="replace")
    import re
    m = re.search(r'"sessionid":"([^"]+)"', page)
    if not m:
        raise SystemExit("sessionid не найден — неверный веб-пароль?")
    sid = m.group(1)
    print("sessionid OK")

    def ubus(obj, method, data):
        payload = {"jsonrpc": "2.0", "id": 1, "method": "call",
                   "params": [sid, obj, method, data]}
        req = urllib.request.Request(f"http://{host}/ubus",
                                     data=json.dumps(payload).encode(),
                                     headers={**H, "Content-Type": "application/json"})
        return json.loads(op.open(req, timeout=15).read().decode())

    r = ubus("luci", "setPassword", {"username": "root", "password": rootpass})
    print("setPassword:", json.dumps(r.get("result", r))[:60])
    ubus("uci", "set", {"config": "dropbear", "section": "@dropbear[0]",
                        "values": {"PasswordAuth": "on", "RootPasswordLogin": "on",
                                   "Port": "22", "enable": "1"}})
    ubus("uci", "commit", {"config": "dropbear"})
    r = ubus("luci", "setInitAction", {"name": "dropbear", "action": "restart"})
    print("dropbear restart:", json.dumps(r.get("result", r))[:60])
    time.sleep(3)

    # ---------- ФАЗА B: SSH ----------
    print("\n=== ФАЗА B: сборка нового Core из репозитория ===")
    if cmd_plan():
        raise SystemExit("STOP: в репозитории не хватает источников — сеть не трогаем")

    ssh = ssh_connect(host, rootpass)

    def run(cmd, t=60):
        return run_on(ssh, cmd, t)

    def run_rc(cmd, t=60):
        o, e = run(cmd + '; printf "\nRC=%s\n" "$?"', t)
        rc = 0
        for line in o.splitlines()[::-1]:
            if line.startswith("RC="):
                rc = int(line[3:])
                o = "\n".join(l for l in o.splitlines() if not l.startswith("RC=")).strip()
                break
        return rc, o, e

    def must(cmd, note, t=60):
        rc, o, e = run_rc(cmd, t)
        if rc != 0:
            raise SystemExit(f"STOP: {note} (rc={rc})\n{o or e}")
        return o

    print("\n0/7 подготовка: крон на паузе, служба sing-box под uci, прошивочный singbox гасим")
    run("/etc/init.d/cron stop")      # governor не должен тикать на прошивочном конфиге
    must("mkdir -p /opt/var/log/subhub /usr/share/sing-box", "каталоги журналов и workdir")
    must("uci -q get sing-box.main >/dev/null || uci set sing-box.main=sing-box; "
         "uci set sing-box.main.enabled=1; uci set sing-box.main.conffile=/etc/sing-box/config.json; "
         "uci set sing-box.main.workdir=/usr/share/sing-box; uci set sing-box.main.user=root; "
         "uci commit sing-box", "служба sing-box в uci (иначе init.d/sing-box не стартует)")
    run("[ -x /etc/init.d/singbox ] && { /etc/init.d/singbox stop; /etc/init.d/singbox disable; }; true")

    print("\n1/7 стек из репо: скрипты + init")
    tool(["push-router-scripts.py", "--host", host, "--pass", rootpass], rootpass)
    print("    загрузочные файлы (rc.local, кронтаб) — явным списком")
    tool(["push-router-scripts.py", "rc.local", "crontab", "--host", host, "--pass", rootpass], rootpass)

    print("\n2/7 ядро sing-box 1.14.4 (ДО конфига: прошивочный 1.12 не ест experimental)")
    # rc=1 здесь допустим: restore114-upload.py проверяет clash_api :9090, а на новом роутере
    # её ещё нет (конфиг с clash_api приедет шагом 3). Поэтому проверяем ядро сами.
    tool(["restore114-upload.py", "--host", host, "--pass", rootpass], rootpass, ok=(0, 1))
    ver, _ = run("/tmp/sing-box version 2>/dev/null | head -1")
    if "1.14.4" not in ver:
        raise SystemExit(f"STOP: ядро 1.14.4 не встало ({ver or 'нет /tmp/sing-box'}) — "
                         f"конфиг FINAL не применять (его не примет прошивочный 1.12)")
    print(f"  ядро на месте: {ver}")

    print("\n3/7 конфиг FINAL + rule-set'ы (check-first, автооткат по слушателям)")
    args = ["deploy-ax3000.py", router_files.FINAL_CFG_REL, rootpass, "--host", host]
    o, _ = run("[ -s /etc/sing-box/config.json ] && echo yes || echo no")
    if "yes" not in o:
        args.append("--reset-pool")
        print("    живого config.json нет → --reset-pool (пул сохранять нечего)")
    tool(args, rootpass)

    print("\n4/7 Xray-мост (резервный путь для prova/provb)")
    tool(["build-xray-bridge.py", "deploy", "--host", host], rootpass, ok=(0, 1))

    print("\n5/7 nft vpnredir + udpmark, dnsmasq, боевой крон")
    must("sed -n '1,/discord-udp.sh$/p' /etc/rc.local > /tmp/nft.sh && sh /tmp/nft.sh; rm -f /tmp/nft.sh",
         "nft-таблицы vpnredir/udpmark из rc.local")
    must("chmod 755 /etc/rc.local; chmod 600 /etc/crontabs/root", "режимы rc.local и кронтаба")
    must("/etc/init.d/sing-box enable 2>/dev/null; true", "служба sing-box в автозагрузку")
    must("sh /etc/sing-box/discord-udp.sh", "маркировка UDP Discord")
    must("uci -q delete dhcp.@dnsmasq[0].server; "
         "uci add_list dhcp.@dnsmasq[0].server='94.140.14.14'; "
         "uci set dhcp.@dnsmasq[0].noresolv='1'; uci commit dhcp; "
         "/etc/init.d/dnsmasq restart", "dnsmasq -> 94.140.14.14")
    must("/etc/init.d/cron start", "боевой крон (только после конфига)")

    print("\n6/7 полоса zapret: движок, снятие наследной blanket-таблицы, старт в socks-режиме")
    # Движок tpws - бинарь, а не скрипт (push-router-scripts его не несёт): заливаем отдельно,
    # идемпотентно по sha256. Затем stop (снимает наследную таблицу inet zapret и гасит
    # прозрачный tpws) и start (socks-движок + хосты полосы в zapret-socks).
    tool(["upload-tpws.py", "--host", host, "--pass", rootpass], rootpass, ok=(0, 1))
    o, _ = run("sh /opt/etc/zapret.sh stop 2>&1 | tail -6")
    print(o)
    o, _ = run("sh /opt/etc/zapret.sh start 2>&1 | tail -8")
    print(o)
    o, _ = run("sh /opt/etc/zapret.sh status 2>&1 | head -16")
    print(o)
    if "tpws жив" not in o:
        print("!! ВНИМАНИЕ: полоса не поднялась (см. вывод выше) - обычно нет движка "
              "out/zapret-tpws-armv5/tpws на этом ноутбуке")

    print("\n7/7 проверки")
    for c in ["pidof sing-box >/dev/null && echo PROC-OK || echo PROC-FAIL",
              "/tmp/sing-box version 2>/dev/null | head -1",
              "netstat -tln | grep -E ':7878|:5335|:9090|:9091' | wc -l",
              "nft list tables | grep -E 'vpnredir|udpmark'",
              "ip link show tun10 2>/dev/null | head -1 | cut -c1-50",
              "grep MemAvailable /proc/meminfo",
              "cat /etc/crontabs/root"]:
        o, _ = run(c)
        print(f"$ {c}\n  {o}")
    ssh.close()
    print("\nГотово. Дальше:")
    print("  - подписки и hwid: python setup-core.py subs <rootpass> " + host)
    print("  - WiFi (SSID/пароль) и проверка с клиента: ip.sb (нода), ya.ru (российский IP)")
    print("  - сверка с репозиторием: python setup-core.py check " + host)


def cmd_subs(rootpass, host="192.168.1.1"):
    """Подписки + hwid как дома (тот же Happ-девайс — слот устройства не тратится)."""
    lst = open(os.path.join(HERE, "out", "subs.list"), "rb").read().replace(b"\r\n", b"\n")
    hwid = json.load(open(os.path.join(HERE, "out", "device-hwid.json"), encoding="utf-8"))["hwid"]
    ssh = ssh_connect(host, rootpass)

    def put(data, remote):
        """Атомарно: пишем во временный файл и переименовываем (как clone-core.py)."""
        chan = ssh.get_transport().open_session()
        chan.exec_command(f"cat > {remote}.new && mv {remote}.new {remote}")
        chan.sendall(data)
        chan.shutdown_write()
        rc = chan.recv_exit_status()
        if rc:
            raise SystemExit(f"STOP: {remote} не записался (rc={rc})")

    put(lst, "/etc/sing-box/subs.list")
    put((hwid + "\n").encode(), "/etc/sing-box/hwid")
    run_on(ssh, "chmod 600 /etc/sing-box/subs.list /etc/sing-box/hwid")
    print("подписки и hwid залиты; первый прогон sub-sync:")
    print(run_on(ssh, "/opt/etc/sub-sync.sh apply 2>&1 | tail -20", 300)[0])
    ssh.close()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(1)
    cmd = sys.argv[1]
    rest = sys.argv[2:]
    if cmd == "plan":
        raise SystemExit(cmd_plan())
    if cmd == "check":
        raise SystemExit(cmd_check(*rest[:2]))
    if cmd == "sync":
        apply = "--apply" in rest
        rest = [a for a in rest if a != "--apply"]
        if not rest:
            raise SystemExit("sync требует явный хост: python setup-core.py sync <host> [pass] [--apply]")
        raise SystemExit(cmd_sync(rest[0], rest[1] if len(rest) > 1 else None, apply))
    if cmd == "deploy":
        if len(rest) < 2:
            raise SystemExit("deploy <webpass> <rootpass> [host]")
        host = rest[2] if len(rest) > 2 else "192.168.1.1"
        cmd_deploy(rest[0], rest[1], host)
        return
    if cmd == "subs":
        if not rest:
            raise SystemExit("subs <rootpass> [host]")
        host = rest[1] if len(rest) > 1 else "192.168.1.1"
        cmd_subs(rest[0], host)
        return
    if cmd == "snapshot":
        print("Команда snapshot больше не нужна: «снимок стека» заменён сборкой из репозитория.")
        print("  plan  — что и откуда возьмётся;")
        print("  check — сверка живого с репозиторием (только чтение);")
        print("  sync  — забрать живые rc.local/кронтаб в jeton/;")
        print("  deploy — собрать новый Core из репозитория.")
        return
    print(__doc__)
    raise SystemExit(1)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
