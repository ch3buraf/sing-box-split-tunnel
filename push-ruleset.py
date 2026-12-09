#!/usr/bin/env python3
"""push-ruleset.py — горячая заливка ОДНОГО локального rule-set на Jeton без рестарта sing-box.

  python push-ruleset.py <тег> [--dry-run]          например: python push-ruleset.py user-tunnel

Зачем (27.11, GitHub в тоннель): deploy-ax3000.py при изменённом rule-set перезапускает sing-box —
это рвёт все сессии и голос Discord. sing-box >= 1.10 сам перечитывает локальный rule-set по
fsnotify (проверено 26.11 на blocked-subnets), поэтому достаточно атомарно заменить файл.
Формат берётся из боевого FINAL: `source` — JSON кладётся как есть, `binary` — компиляция на роутере
в .srs; маркер md5 тот же, что пишет deploy-ax3000.py (следующий деплой не сочтёт файл изменённым).
Конфиг (config.json) не трогается: новый тег rule-set или новое правило — только через деплой.
Пароль: env ROUTER_PASS (по умолчанию домашний).
"""
import base64
import hashlib
import json
import os
import sys
import time

FINAL = "out/FINAL/ax3000-config.json"
LOCAL = "out/FINAL/rulesets"


def plan(cfg, tag, data):
    """Что и куда заливать: (fmt, remote, marker, md5). ValueError — тег не локальный rule-set конфига."""
    rs = next((r for r in cfg.get("route", {}).get("rule_set", []) if r.get("tag") == tag), None)
    if not rs or rs.get("type") != "local":
        raise ValueError(f"{tag}: нет такого локального rule-set в {FINAL}")
    json.loads(data)                                   # битый JSON не уходит на роутер
    fmt, remote = rs.get("format", "source"), rs["path"]
    return fmt, remote, remote.rsplit(".", 1)[0] + ".src.md5", hashlib.md5(data).hexdigest()


def main():
    args = sys.argv[1:]
    dry = "--dry-run" in args
    tags = [a for a in args if not a.startswith("--")]
    if len(tags) != 1:
        sys.exit(__doc__)
    tag = tags[0]
    cfg = json.load(open(FINAL, encoding="utf-8"))
    data = open(os.path.join(LOCAL, tag + ".json"), "rb").read().replace(b"\r\n", b"\n")
    try:
        fmt, remote, marker, md5 = plan(cfg, tag, data)
    except ValueError as e:
        sys.exit(f"СТОП: {e}")
    print(f"{tag}: format={fmt} -> {remote} (md5 {md5[:8]}…)")
    if dry:
        print("--dry-run: ничего не залито")
        return 0

    import paramiko
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect("192.168.1.1", username="root", password=os.environ.get("ROUTER_PASS", ""),
                timeout=15, banner_timeout=30, auth_timeout=30, look_for_keys=False, allow_agent=False)

    def run(cmd, t=60):
        _, o, e = ssh.exec_command(cmd, timeout=t)
        out = (o.read() + e.read()).decode("utf-8", "replace").strip()
        return o.channel.recv_exit_status(), out

    tmp = f"/tmp/push-rs-{tag}.json"
    try:
        pid_before = run("pidof sing-box")[1]
        b64 = base64.b64encode(data).decode()
        run("rm -f /tmp/push-rs.b64")
        for i in range(0, len(b64), 5460):              # чанки: длинная команда рвёт SSH (правило 2)
            run("printf '%s' '" + b64[i:i + 5460] + "' >> /tmp/push-rs.b64", 15)
        rc, out = run(f"base64 -d /tmp/push-rs.b64 > {tmp} && rm -f /tmp/push-rs.b64 && md5sum {tmp}")
        if rc != 0 or md5 not in out:
            sys.exit(f"СТОП: заливка не сошлась по md5 ({out}); боевой файл не тронут")
        if fmt == "binary":
            rc, out = run(f"SB=/tmp/sing-box; [ -x $SB ] || SB=sing-box; "
                          f"$SB rule-set compile --output {remote}.new {tmp} 2>&1")
        else:   # source: компиляция во временный файл = проверка схемы тем же ядром, что работает
            rc, out = run(f"SB=/tmp/sing-box; [ -x $SB ] || SB=sing-box; "
                          f"$SB rule-set compile --output /tmp/push-rs-check.srs {tmp} 2>&1; r=$?; "
                          f"rm -f /tmp/push-rs-check.srs; [ $r -eq 0 ] && cp {tmp} {remote}.new")
        if rc != 0:
            sys.exit(f"СТОП: подготовка {remote}.new провалилась:\n{out}\nбоевой файл не тронут")
        rc, out = run(f"mv {remote}.new {remote} && echo {md5} > {marker} && wc -c {remote}")
        print("замена:", out)
        time.sleep(3)
        pid_after = run("pidof sing-box")[1]
        _, errs = run("logread | grep sing-box | tail -20 | grep -iE 'rule-set|error|fatal' | tail -4 | cut -c1-180")
        print(f"sing-box pid: {pid_before} -> {pid_after} ({'без рестарта' if pid_before == pid_after else 'ПЕРЕЗАПУЩЕН'})")
        print("лог sing-box:", errs or "(ошибок и строк о rule-set нет)")
        return 0 if rc == 0 else 1
    finally:
        run(f"rm -f {tmp} /tmp/push-rs.b64")
        ssh.close()


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
