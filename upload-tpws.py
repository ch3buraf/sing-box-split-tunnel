#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""upload-tpws.py - заливка движка полосы (tpws) на Jeton AX3000.

Движок лежит в проекте: out/zapret-tpws-armv5/tpws (тот же принцип, что у ядра
sing-box в out/sing-box-1.14.4-armv5/). Ожидаемый sha256 зафиксирован тут и в
jeton/zapret.sh (TPWS_SHA256) - тест следит, чтобы значения не разошлись.

Идемпотентно: если на роутере уже тот же sha256 - НИЧЕГО не делаем (файл не трогаем,
движок не перезапускаем). Иначе заливаем base64-чанками по 5460 символов
(SSH Jeton хрупкий: однострочная команда >20 КБ рвёт сессию - правило 2),
атомарный mv, сверка sha256.

Движок НЕ перезапускает: полосу поднимает zapret.sh start (он же проверяет хеш).

Запуск: python upload-tpws.py [--host IP] [--pass ПАРОЛЬ] [--force]
"""
import argparse
import base64
import hashlib
import importlib.util
import os
import sys

import paramiko

HERE = os.path.dirname(os.path.abspath(__file__))
# push-router-scripts.py - имя с дефисами, обычным import не берётся (как в upload-bin.py)
_spec = importlib.util.spec_from_file_location(
    "push_router_scripts", os.path.join(HERE, "push-router-scripts.py"))
prs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prs)
BIN = os.path.join(HERE, "out", "zapret-tpws-armv5", "tpws")
REMOTE = "/opt/etc/tpws"
# Тот же движок, что на бою: сборка с BACKLOG 256 (sha256 из jeton/zapret.sh).
EXPECT_SHA256 = "19528D29EE87AB91492C3A2DB50991E77DF36C7340CF0BCC32126E0D4B03345F"
CHUNK = 5460          # SSH Jeton рвёт сессию на командах >20 КБ (правило 2)
B64_TMP = "/tmp/tpws-upload.b64"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def upload_engine(run, data: bytes, remote: str = REMOTE) -> tuple[bool, str]:
    """Залить бинарь на роутер через run(cmd) -> (rc, out). Возвращает (ok, отчёт)."""
    sha = sha256_bytes(data)
    b64 = base64.b64encode(data).decode()
    run(f"rm -f {B64_TMP}")
    for i in range(0, len(b64), CHUNK):
        run(f"printf '%s' '{b64[i:i + CHUNK]}' >> {B64_TMP}")
    _, out = run(f"base64 -d {B64_TMP} > {remote}.new && chmod 755 {remote}.new && "
                 f"mv {remote}.new {remote}; rm -f {B64_TMP} {remote}.new; sha256sum {remote}")
    got = out.split()[0] if out.split() else ""
    ok = got.lower() == sha.lower()
    return ok, f"sha256 {sha} → {'совпал' if ok else 'НЕ СОВПАЛ: ' + (got or 'нет ответа')}"


def plan_upload(have_sha: str, local_sha: str, force: bool = False) -> bool:
    """Нужно ли заливать: тот же хеш на роутере и не force -> не трогаем файл."""
    return bool(force) or have_sha.lower() != local_sha.lower()


def remote_sha256(run, remote: str = REMOTE) -> str:
    _, out = run(f"sha256sum {remote} 2>/dev/null")
    parts = out.split()
    return parts[0].lower() if parts else ""


def main() -> int:
    ap = argparse.ArgumentParser(description="Залить движок полосы (tpws) на роутер")
    ap.add_argument("--host", default=prs.HOST)
    ap.add_argument("--pass", dest="password", default=os.environ.get("ROUTER_PASS", prs.PASS_DEFAULT))
    ap.add_argument("--bin", default=BIN, help="локальный бинарь движка")
    ap.add_argument("--force", action="store_true", help="залить даже если хеш совпал")
    args = ap.parse_args()

    if not os.path.isfile(args.bin):
        sys.exit(f"!! нет бинаря: {args.bin}\n   (положи tpws armv5 туда; sha256 {EXPECT_SHA256})")
    data = open(args.bin, "rb").read()
    sha = sha256_bytes(data)
    if sha != EXPECT_SHA256.lower():
        sys.exit(f"!! локальный бинарь не тот (sha256 {sha}) — не заливаю\n   ожидался {EXPECT_SHA256}")

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(args.host, username=prs.USER, password=args.password, timeout=15,
                    banner_timeout=30, auth_timeout=30)
    except Exception as e:
        sys.exit(f"!! не подключился к {args.host}: {e}\n   (ты в сети этого Jeton?)")

    def run(cmd, timeout=60):
        # (0, вывод): код возврата не разбираем - успех заливки проверяется sha256,
        # а неудача чанка видна как несовпадение хеша.
        _, o, e = ssh.exec_command(cmd, timeout=timeout)
        return 0, (o.read() + e.read()).decode("utf-8", "replace").strip()

    try:
        have = remote_sha256(run)
        if not plan_upload(have, sha, args.force):
            print(f"OK: {REMOTE} уже на месте, sha256 совпал — ничего не делаю")
            return 0
        print(f"заливаю {len(data)} B (sha256 {sha[:12]}…) по LAN, чанками по {CHUNK}…")
        ok, report = upload_engine(run, data)
        print(f"{'OK ' if ok else '!! '}{args.bin} → {REMOTE}: {report}")
        if not ok:
            return 1
        print("движок на месте. Полосу поднимает: sh /opt/etc/zapret.sh start")
        return 0
    finally:
        ssh.close()


if __name__ == "__main__":
    sys.exit(main())
