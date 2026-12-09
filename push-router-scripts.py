#!/usr/bin/env python3
"""push-router-scripts.py — залить локальные копии скриптов на Jeton (SSH).

Пары локальный → роутер: полный список в PAIRS (jeton/ — единственный дом скриптов роутера).

Заливка base64-чанками (~5,4К — SSH Jeton хрупкий), chmod, md5-сверка.
Если на роутере md5 уже совпадает — ЗАПИСИ НЕТ: файл не трогаем, только отчёт (03.12).
Запуск: python push-router-scripts.py [файлы через пробел] [--pass X] [--host IP]
По умолчанию — все файлы PAIRS, КРОМЕ загрузочных `rc.local` и `crontab`: их заливают
только по явному имени (clone-core.py, setup-core.py) — кнопка fix-all не должна молча переписать
их при дрейфе живого файла. Ничего не рестартует (крон подхватит сам).
"""
import base64
import os
import hashlib
import sys

import paramiko

import router_files

JETON_DIR = router_files.JETON   # локальные копии (единственный дом файлов роутера)

HOST, USER = "192.168.1.1", "root"
PASS_DEFAULT = os.environ.get("ROUTER_PASS", "")
# таблица файлов роутера — одна на всех инструментов (router_files.py)
PAIRS = {name: remote for name, (remote, _mode) in router_files.PAIRS.items()}
MODES = {name: mode for name, (_remote, mode) in router_files.PAIRS.items()}
# rc.local и crontab — загрузочные: по умолчанию НЕ заливаем (кнопка fix-all не должна молча
# переписать их при дрейфе живого файла) — только по явному имени.
BOOT_FILES = ("rc.local", "crontab")
DEFAULT = [n for n in PAIRS if n not in BOOT_FILES]


def main():
    args = [a for a in sys.argv[1:]]
    pw = PASS_DEFAULT
    if "--pass" in args:
        i = args.index("--pass")
        pw = args[i + 1] if i + 1 < len(args) else PASS_DEFAULT
        args = args[:i] + args[i + 2:]
    host = HOST
    if "--host" in args:
        i = args.index("--host")
        host = args[i + 1] if i + 1 < len(args) else HOST
        args = args[:i] + args[i + 2:]
    want = args if args else DEFAULT
    for w in want:
        if w not in PAIRS:
            print(f"не знаю такой файл: {w} (доступно: {' '.join(PAIRS)})")
            sys.exit(1)

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(host, username=USER, password=pw, timeout=15,
                banner_timeout=30, auth_timeout=30)

    def run(cmd, timeout=30):
        _, out, err = ssh.exec_command(cmd, timeout=timeout)
        return (out.read().decode("utf-8", "replace").strip(),
                err.read().decode("utf-8", "replace").strip())

    ok_all = True
    written = skipped = 0
    for local, remote in PAIRS.items():
        if local not in want:
            continue
        try:
            data = open(os.path.join(JETON_DIR, local), "rb").read().replace(b"\r\n", b"\n")
        except FileNotFoundError:
            print(f"!! {local}: нет локального файла — пропускаю")
            ok_all = False
            continue
        md5 = hashlib.md5(data).hexdigest()
        mode = MODES.get(local, "755")
        # 03.12: на роутере уже тот же файл — НЕ трогаем (запись без нужды рвёт mtime,
        # а для rc.local это файл загрузки). Только отчёт.
        have, _ = run(f"md5sum {remote} 2>/dev/null")
        if md5 in have:
            run(f"chmod {mode} {remote}")   # содержимое то же, но режим мог разъехаться (crontab 600)
            print(f"SKIP {local} -> {remote} (уже совпадает, записи не было; режим {mode} подтверждён)")
            skipped += 1
            continue
        b64 = base64.b64encode(data).decode()
        run("rm -f /tmp/push.b64")
        for i in range(0, len(b64), 5460):
            run(f"printf '%s' '{b64[i:i+5460]}' >> /tmp/push.b64", timeout=15)
        # атомарно: крон не должен запустить наполовину записанный скрипт
        o, e = run(f"base64 -d /tmp/push.b64 > {remote}.push-new && chmod {mode} {remote}.push-new"
                   f" && mv {remote}.push-new {remote}; rm -f /tmp/push.b64 {remote}.push-new; md5sum {remote}")
        ok = md5 in o
        print(f"{'OK ' if ok else '!! '} {local} -> {remote} ({len(data)} B, mode {mode}, "
              f"md5 {'совпал' if ok else 'НЕ СОВПАЛ: ' + o})")
        ok_all = ok_all and ok
        written += 1

    ssh.close()
    if ok_all:
        print(f"═══ {'ЗАЛИТО ' + str(written) + ' файл(ов), совпало и пропущено ' + str(skipped)}"
              f"{' (живое не тронуто)' if written == 0 else ' (крон подхватит сам)'} ═══")
    else:
        print("═══ !! БЫЛИ ОШИБКИ ═══")
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
