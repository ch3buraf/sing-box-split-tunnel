#!/usr/bin/env python3
"""Подтянуть ключи, ротированные на роутере (sub-rotate.sh), в ноутбучные SSOT.

Читает с роутера /etc/sing-box/config.json, /etc/sing-box/xray-bridge.json и журнал
/etc/sing-box/sub-rotate.state (отсутствует -> поколение 0). Ротированные поля
(uuid/password, server, reality public_key/short_id) копируются в:
  - out/FINAL/ax3000-config.json  (нативные pay-* vless/trojan)
  - out/bridge-creds.json          (креды моста pay-*)
Если креды моста изменились, пересобирается out/xray-bridge.json (без заливки на роутер).
Маркер out/rotate-pulled.json получает поколение роутера: deploy-ax3000.py по нему
решает, можно ли деплоить без отката ключей.

Запуск:  python pull-rotated.py [--dry-run]
  --dry-run  только сводка (теги и имена полей, без значений), ничего не пишется.
Пароль: переменная окружения ROUTER_PASS, иначе PASS_DEFAULT (как в deploy-ax3000.py).
Перед перезаписью каждый файл копируется в <файл>.bak-pull-<YYYYmmdd-HHMM>.
"""
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime

import paramiko

import rotation_sync

HOST, USER = "192.168.1.1", "root"
PASS_DEFAULT = os.environ.get("ROUTER_PASS", "")
ROOT = os.path.dirname(os.path.abspath(__file__))
FINAL = os.path.join(ROOT, "out", "FINAL", "ax3000-config.json")
CREDS = os.path.join(ROOT, "out", "bridge-creds.json")
MARKER = os.path.join(ROOT, "out", "rotate-pulled.json")
LIVE_NATIVE = "/etc/sing-box/config.json"
LIVE_BRIDGE = "/etc/sing-box/xray-bridge.json"
LEDGER = "/etc/sing-box/sub-rotate.state"


def remote_cat(ssh, path, required=True):
    """cat файла на роутере. Для необязательного файла при ошибке -> пустая строка."""
    _, out, _ = ssh.exec_command(f"cat {path}", timeout=30)
    data = out.read()
    rc = out.channel.recv_exit_status()
    if rc != 0:
        if required:
            sys.exit(f"не прочитать {path} на роутере (rc={rc}), состояние не трогаю")
        return ""
    return data.decode("utf-8", "replace")


def detect_style(raw):
    """Стиль существующего JSON: (отступ, CRLF?, есть ли завершающий перевод строки)."""
    crlf = b"\r\n" in raw
    lines = raw.decode("utf-8", "replace").splitlines()
    indent = 2
    for line in lines[1:]:
        stripped = line.lstrip(" ")
        if stripped and len(line) != len(stripped):
            indent = len(line) - len(stripped)
            break
    trailing = raw.endswith(b"\n")
    return indent, crlf, trailing


def dump_json(obj, indent, crlf, trailing):
    text = json.dumps(obj, ensure_ascii=False, indent=indent)
    eol = "\r\n" if crlf else "\n"
    text = text.replace("\n", eol)
    if trailing:
        text += eol
    return text.encode("utf-8")


def backup(path, stamp):
    dst = f"{path}.bak-pull-{stamp}"
    shutil.copy2(path, dst)
    print(f"  бэкап: {os.path.relpath(dst, ROOT)}")


def print_summary(native_changes, bridge_changes, router_gen, ledger_present):
    print(f"поколение роутера: {router_gen}" + ("" if ledger_present else " (журнала нет)"))
    if not native_changes and not bridge_changes:
        print("расхождений нет: ноутбучные SSOT уже совпадают с роутером")
        return
    grouped = {}
    for label, changes in (("FINAL", native_changes), ("bridge-creds", bridge_changes)):
        for tag, field in changes:
            grouped.setdefault((label, tag), []).append(field)
    for (label, tag), fields in grouped.items():
        print(f"  {label}: {tag}: {', '.join(fields)}")


def main():
    args = sys.argv[1:]
    unknown = [a for a in args if a != "--dry-run"]
    if unknown:
        sys.exit("использование: python pull-rotated.py [--dry-run]")
    dry_run = "--dry-run" in args
    pw = os.environ.get("ROUTER_PASS") or PASS_DEFAULT

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(HOST, username=USER, password=pw, timeout=15,
                banner_timeout=30, auth_timeout=30)
    try:
        live_cfg = json.loads(remote_cat(ssh, LIVE_NATIVE))
        live_xb = json.loads(remote_cat(ssh, LIVE_BRIDGE))
        ledger_text = remote_cat(ssh, LEDGER, required=False)
    finally:
        ssh.close()

    ledger = rotation_sync.parse_ledger(ledger_text)
    router_gen = ledger["generation"]

    with open(FINAL, "rb") as f:
        final_raw = f.read()
    with open(CREDS, "rb") as f:
        creds_raw = f.read()
    final = json.loads(final_raw.decode("utf-8"))
    creds = json.loads(creds_raw.decode("utf-8"))

    native_changes = rotation_sync.merge_native(final, live_cfg)
    bridge_changes = rotation_sync.merge_bridge(creds, live_xb)
    print_summary(native_changes, bridge_changes, router_gen, bool(ledger_text.strip()))

    if dry_run:
        print("--dry-run: ничего не записано")
        return

    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    if native_changes:
        backup(FINAL, stamp)
        with open(FINAL, "wb") as f:
            f.write(dump_json(final, indent=2, crlf=False, trailing=True))
        print(f"записан {os.path.relpath(FINAL, ROOT)}")
    if bridge_changes:
        indent, crlf, trailing = detect_style(creds_raw)
        backup(CREDS, stamp)
        with open(CREDS, "wb") as f:
            f.write(dump_json(creds, indent=indent, crlf=crlf, trailing=trailing))
        print(f"записан {os.path.relpath(CREDS, ROOT)}")
        rc = subprocess.run([sys.executable, "build-xray-bridge.py"], cwd=ROOT).returncode
        if rc != 0:
            sys.exit(f"build-xray-bridge.py завершился с кодом {rc}; маркер не записан")

    rotation_sync.write_marker(MARKER, router_gen)
    print(f"маркер записан: {os.path.relpath(MARKER, ROOT)} (поколение {router_gen})")


if __name__ == "__main__":
    main()
