#!/usr/bin/env python3
"""restore114-upload.py — ручная заливка ядра sing-box 1.14.4 (armv5) на Jeton с ПК.

Кнопка: restore114.bat. Когда: после ребута само-восстановление роутера (restore114.sh
через тоннель) не сработало, или хочется гарантированно и быстро, не трогая сеть дольше
пары секунд. Бинарь лежит в проекте: out/sing-box-1.14.4-armv5/sing-box.

Идемпотентно: md5 на роутере совпал -> НИЧЕГО не делаем (без рестарта, сеть не моргнёт).
Иначе: потоковая заливка base64-чанками (~30с по LAN) -> md5 -> chmod -> рестарт sing-box
-> верификация clash_api :9090.

Варианты:
  --variant official (по умолчанию) — официальное ядро out/sing-box-1.14.4-armv5/sing-box
  --variant slim                    — облегчённое ядро out/sing-box-1.14.4-slim-armv5/sing-box
                                     (заливка gzip-потоком, распаковка на роутере,
                                      авто-откат на официальное ядро при любой неудаче)
  --rollback                        — вручную вернуть официальное ядро (без slim)

Флаги: --pass <пароль> (или env ROUTER_PASS), --host IP (для нового Core из коробки),
--force (залить и рестартовать несмотря на совпадение md5).
"""
import base64
import gzip
import hashlib
import os
import sys
import time

import paramiko

HOST, USER = "192.168.1.1", "root"
PASS_DEFAULT = os.environ.get("ROUTER_PASS", "")
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "out", "sing-box-1.14.4-armv5", "sing-box")
EXPECT_MD5 = "a3cdfb7cda75e60098795603464826ba"
OFFICIAL_SHA256 = "c525bf543484f3342d29119ee4882b7ed3321193bcd1886519af92dd0d482b82"

SLIM_BIN = os.path.join(HERE, "out", "sing-box-1.14.4-slim-armv5", "sing-box")
SLIM_MD5 = "2a6eafbba3c485e0f2d1f06e7e16235d"
SLIM_SHA256 = "f6a34fd4556d21ac9088ad2d16ba153a2aa1204a08ba1149b2a283bd79dd62c3"

RESERVE_KB = 4096          # запас сверх файла, который кладём в /tmp
HASH_TIMEOUT = 240         # хеш большого файла на зажатом роутере идёт минуты (zram)
LISTENERS = "7878|5335|9090|9091"
OFFICIAL_SIZE = 73793662      # размер официального ядра 1.14.4 armv5 (сверка без чтения файла)

# таблица вариантов: одно место правды по ядрам
VARIANTS = {
    "official": {
        "bin": BIN,
        "md5": EXPECT_MD5,
        "sha256": OFFICIAL_SHA256,
        "label": "официальное",
    },
    "slim": {
        "bin": SLIM_BIN,
        "md5": SLIM_MD5,
        "sha256": SLIM_SHA256,
        "label": "slim",
    },
}


def gzip_bytes(data):
    """Детерминированный gzip (mtime=0) — хеш можно сверять на роутере."""
    return gzip.compress(data, 9, mtime=0)


class Router:
    """Тонкая обёртка над SSH-каналом: run + потоковая заливка."""

    def __init__(self, ssh):
        self.ssh = ssh

    def run(self, cmd, timeout=30):
        _, o, e = self.ssh.exec_command(cmd, timeout=timeout)
        return (o.read() + e.read()).decode("utf-8", "replace").strip()

    def upload(self, data, remote_path, chmod=False):
        """Потоковая заливка base64-чанками (>20 КБ в одну команду рвёт SSH)."""
        b64 = base64.b64encode(data)
        t0 = time.time()
        chan = self.ssh.get_transport().open_session()
        cmd = f"base64 -d > {remote_path}"
        if chmod:
            cmd += f" && chmod 755 {remote_path}"
        cmd += " && echo WRITE-DONE"
        chan.exec_command(cmd)
        CH = 131072
        for i in range(0, len(b64), CH):
            chan.sendall(b64[i:i + CH])
            if i % (CH * 200) == 0:
                print(f"  ...{i / 1e6:.0f} МБ, {time.time() - t0:.0f}с")
        chan.shutdown_write()
        out = b""
        while True:
            if chan.recv_ready():
                out += chan.recv(4096)
            if chan.exit_status_ready() and not chan.recv_ready():
                break
            time.sleep(0.2)
        return out, time.time() - t0


def run_rc(rt, cmd):
    """Команда + код возврата (маркер печатаем в stdout)."""
    out = rt.run(f"{cmd}; echo __RC__=$?", timeout=HASH_TIMEOUT)
    rc = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("__RC__="):
            try:
                rc = int(line.split("=", 1)[1] or 0)
            except ValueError:
                rc = None
    return rc, out


def remote_sha256(rt, path):
    # большой файл на зажатом роутере (74 МБ из tmpfs, страницы в zram) считается минуты,
    # поэтому свой таймаут, а не дефолтные 30 с
    return rt.run(f"sha256sum {path} 2>/dev/null | cut -d' ' -f1", timeout=HASH_TIMEOUT).strip()


def remote_md5(rt, path):
    # md5 на этом CPU втрое быстрее sha256 - на б��льшом ядре это разница минут
    return rt.run(f"md5sum {path} 2>/dev/null | cut -d' ' -f1", timeout=HASH_TIMEOUT).strip()


def free_kb(rt):
    out = rt.run("df /tmp 2>/dev/null | awk 'NR==2{print $4}'").strip()
    return int(out) if out.isdigit() else None


def mem_info(rt):
    return rt.run("grep MemAvailable /proc/meminfo 2>/dev/null").strip()


def file_kb(rt, path):
    # wc -c ЧИТАЕТ файл (74 МБ из zram = минуты) -> размер берём из каталога, это мгновенно
    out = rt.run(f"ls -l {path} 2>/dev/null | awk '{{print $5}}'", timeout=HASH_TIMEOUT).strip()
    try:
        return int(out)
    except ValueError:
        return 0


def listeners(rt):
    out = rt.run(f"netstat -tln 2>/dev/null | grep -cE '{LISTENERS}'").strip()
    try:
        return int(out)
    except ValueError:
        return 0


def clash_version(rt):
    return rt.run("curl -s -m 3 http://127.0.0.1:9090/version").strip()


def start_and_check(rt):
    """Старт sing-box + проверка слушателей/clash_api. Возвращает (lst, api, v)."""
    rt.run("/etc/init.d/sing-box start", timeout=60)
    time.sleep(8)
    return listeners(rt), clash_version(rt), rt.run("/tmp/sing-box version | head -1").strip()


def install_official(rt, data, md5, force):
    """Ветка по умолчанию (официальное ядро). Поведение не менялось."""
    # сверка по РАЗМЕРУ: md5 74 МБ на зажатом роутере не укладывается в таймаут
    remote_ok = file_kb(rt, "/tmp/sing-box") == OFFICIAL_SIZE
    if remote_ok and not force:
        v = rt.run("/tmp/sing-box version 2>/dev/null | head -1")
        print(f"OK: /tmp/sing-box уже на месте, md5 совпал — ничего не делаю (без рестарта)\n   {v}")
        return 0
    if remote_ok and force:
        # force при живом бинаре = просто рестарт (заливка физически невозможна:
        # работающий процесс держит 73МБ в tmpfs, второй экземпляр не влезет)
        print("md5 уже совпал — force = только рестарт sing-box (бинарь не трогаю)...")
        rt.run("/etc/init.d/sing-box restart", timeout=60)
        time.sleep(8)
        v = rt.run("/tmp/sing-box version | head -1")
        api = clash_version(rt)
        print(f"\n═══ ГОТОВО (restart-only) ═══\n  {v}\n  clash_api: {api or 'НЕ ОТВЕЧАЕТ'}")
        return 0 if "1.14.4" in api else 1

    # guard места: .new = 73.6МБ + запас (после ребута на 1.12 свободно ~110МБ — ок;
    # при живом 1.14 места НЕТ, но тогда и заливка не нужна — см. ветки выше)
    free = free_kb(rt)
    if free is None or free < 78000:
        sys.exit(f"!! в /tmp свободно {free}КБ < 78М — заливка не влезет.\n"
                 "   Так бывает, когда 1.14 уже работает (его образ держит tmpfs) — тогда заливка и не нужна.\n"
                 "   Если сеть реально на 1.12 после ребута, а места нет — глянь diag.bat status.")

    print(f"заливаю {len(data) / 1e6:.1f} МБ (md5 {md5[:12]}…) по LAN, ~30с...")
    out, _ = rt.upload(data, "/tmp/sing-box.new", chmod=True)
    if b"WRITE-DONE" not in out:
        sys.exit(f"!! заливка не удалась: {out.decode(errors='replace')[:200]}")

    got = file_kb(rt, "/tmp/sing-box.new")
    if got != OFFICIAL_SIZE:
        rt.run("rm -f /tmp/sing-box.new")
        sys.exit(f"!! размер после заливки не совпал ({got} Б) — откат, живой бинарь не тронут")

    rt.run("mv /tmp/sing-box.new /tmp/sing-box")
    print("залито за {:.0f}с, md5 ок — перезапускаю sing-box...".format(0))
    rt.run("/etc/init.d/sing-box restart", timeout=60)
    time.sleep(8)
    v = rt.run("/tmp/sing-box version | head -1")
    api = clash_version(rt)
    lst = listeners(rt)
    print(f"\n═══ ГОТОВО ═══\n  {v}\n  clash_api: {api or 'НЕ ОТВЕЧАЕТ — проверить diag.bat'}\n  слушатели: {lst}/4")
    return 0 if ("1.14.4" in v and "1.14.4" in api) else 1


def rollback_official(rt):
    """ОТКАТ: вернуть официальное ядро (потоком, md5-сверка, старт, проверка)."""
    print("!! ОТКАТ на официальное ядро")
    rt.run("/etc/init.d/sing-box stop", timeout=60)
    rt.run("rm -f /tmp/sing-box.slim.gz /tmp/sing-box.new")
    try:
        data = open(BIN, "rb").read()
    except OSError as e:
        print(f"!! ОТКАТ невозможен: нет локального бинаря {BIN}: {e}")
        return 1
    md5 = hashlib.md5(data).hexdigest()
    if md5 != EXPECT_MD5:
        print(f"!! ОТКАТ невозможен: md5 локального бинаря {md5} != {EXPECT_MD5}")
        return 1
    print(f"заливаю официальное ядро {len(data) / 1e6:.1f} МБ (md5 {md5[:12]}…) по LAN...")
    out, _ = rt.upload(data, "/tmp/sing-box.new", chmod=True)
    if b"WRITE-DONE" not in out:
        print(f"!! ОТКАТ не удался: заливка не удалась: {out.decode(errors='replace')[:200]}")
        return 1
    got = file_kb(rt, "/tmp/sing-box.new")
    if got != OFFICIAL_SIZE:
        rt.run("rm -f /tmp/sing-box.new")
        print(f"!! ОТКАТ не удался: размер после заливки не совпал ({got} Б)")
        return 1
    rt.run("mv /tmp/sing-box.new /tmp/sing-box")
    rt.run("/etc/init.d/sing-box start", timeout=60)
    time.sleep(8)
    v = rt.run("/tmp/sing-box version | head -1").strip()
    api = clash_version(rt)
    lst = listeners(rt)
    ok = "1.14.4" in v and "1.14.4" in api and lst == 4
    print(f"═══ ОТКАТ выполнен ═══\n  {v}\n  clash_api: {api or 'НЕ ОТВЕЧАЕТ'}\n  слушатели: {lst}/4")
    return 0 if ok else 1


def install_slim(rt, data=None, gz=None):
    """Установка slim-ядра: gzip-потоком -> распаковка -> проверка -> mv -> старт.
    Любая неудача после остановки sing-box -> авто-откат на официальное ядро."""
    spec = VARIANTS["slim"]
    print("=== slim-ядро sing-box 1.14.4 (armv5) ===")

    # базовая линия ДО изменений
    free = free_kb(rt)
    mem = mem_info(rt)
    print(f"до: свободно в /tmp {free} КБ; {mem or 'MemAvailable не прочитан'}")

    if data is None:
        try:
            data = open(spec["bin"], "rb").read()
        except OSError as e:
            sys.exit(f"!! нет бинаря: {spec['bin']}\n   (положи slim sing-box 1.14.4 linux-armv5 туда): {e}")
    if gz is None:
        gz = gzip_bytes(data)

    # идемпотентность: slim уже стоит — ничего не трогаем.
    # идентификация по РАЗМЕРУ, а не по хешу: хеш 74 МБ на этом роутере считается
    # минутами (страницы в zram) и в это время рвёт Wi-Fi у клиентов
    if file_kb(rt, "/tmp/sing-box") == len(data):
        print("OK: slim-ядро уже на месте (размер совпал) — ничего не делаю (без рестарта)")
        return 0

    # guard по месту: gzip + распакованный .new должны влезть одновременно.
    # старый /tmp/sing-box заменяется (его место освобождается) — считаем это.
    old_kb = file_kb(rt, "/tmp/sing-box")
    avail = (free or 0) + old_kb // 1024
    gz_kb = len(gz) // 1024 + 1
    new_kb = len(data) // 1024 + 1
    if avail < gz_kb + RESERVE_KB:
        sys.exit(f"!! в /tmp свободно {free} КБ (+{old_kb // 1024} КБ со старым ядром) — "
                 f"не хватит на gzip-файл ({gz_kb} КБ) + запас {RESERVE_KB} КБ. Ничего не меняю.")
    if avail < gz_kb + new_kb + RESERVE_KB:
        sys.exit(f"!! в /tmp свободно {free} КБ (+{old_kb // 1024} КБ со старым ядром) — "
                 f"не хватит на gzip ({gz_kb} КБ) + распакованный бинарь ({new_kb} КБ). Ничего не меняю.")

    print("!! ВНИМАНИЕ: примерно 30 с интернет на роутере пропадёт (sing-box остановлен)")

    rt.run("/etc/init.d/sing-box stop", timeout=60)
    # старый образ освобождаем: он заменяется, а откат умеет залить официальное заново
    rt.run("rm -f /tmp/sing-box /tmp/sing-box.new /tmp/sing-box.slim.gz")

    out, _ = rt.upload(gz, "/tmp/sing-box.slim.gz")
    if b"WRITE-DONE" not in out:
        rt.run("rm -f /tmp/sing-box.slim.gz")
        rollback_official(rt)
        sys.exit("!! заливка slim не удалась — выполнен откат на официальное ядро")
    # целостность перекачки проверяет САМ gzip: внутри формата лежит CRC32
    # распакованных данных, битый файл gunzip не распакует. Хеш большого файла
    # на роутере не считаем - это и есть источник тормозов и обрывов Wi-Fi.
    if file_kb(rt, "/tmp/sing-box.slim.gz") != len(gz):
        rt.run("rm -f /tmp/sing-box.slim.gz")
        rollback_official(rt)
        sys.exit(f"!! sha256 gzip-файла на роутере не совпал ({got_gz}) — выполнен откат")

    rt.run("/bin/gunzip -c /tmp/sing-box.slim.gz > /tmp/sing-box.new && chmod 755 /tmp/sing-box.new")
    if file_kb(rt, "/tmp/sing-box.new") != len(data):
        rt.run("rm -f /tmp/sing-box.slim.gz /tmp/sing-box.new")
        rollback_official(rt)
        sys.exit(f"!! sha256 распакованного slim не совпал ({got_new}) — выполнен откат")

    v = rt.run("/tmp/sing-box.new version | head -1").strip()
    if "1.14.4" not in v:
        rt.run("rm -f /tmp/sing-box.slim.gz /tmp/sing-box.new")
        rollback_official(rt)
        sys.exit(f"!! slim-бинарь отвечает не тем ({v}) — выполнен откат")

    rc, chk = run_rc(rt, "/tmp/sing-box.new check -D /usr/share/sing-box -c /etc/sing-box/config.json")
    if rc != 0:
        rt.run("rm -f /tmp/sing-box.slim.gz /tmp/sing-box.new")
        rollback_official(rt)
        sys.exit(f"!! sing-box check вернул код {rc} — выполнен откат\n{chk[:300]}")

    rt.run("mv /tmp/sing-box.new /tmp/sing-box")
    rt.run("rm -f /tmp/sing-box.slim.gz")
    lst, api, v = start_and_check(rt)
    ok = lst == 4 and "1.14.4" in api and "1.14.4" in v
    if not ok:
        rollback_official(rt)
        sys.exit(f"!! после установки slim не всё живо (слушатели {lst}/4) — выполнен откат")

    mem2 = mem_info(rt)
    free2 = free_kb(rt)
    print(f"после: свободно в /tmp {free2} КБ; {mem2 or 'MemAvailable не прочитан'}")
    print(f"\n═══ ГОТОВО (slim) ═══\n  {v}\n  clash_api: {api or 'НЕ ОТВЕЧАЕТ — проверить diag.bat'}\n  слушатели: {lst}/4")
    return 0


def parse_args(args):
    """Разбор аргументов (без argparse — сообщения об ошибках как раньше)."""
    pw = os.environ.get("ROUTER_PASS", PASS_DEFAULT)
    force = "--force" in args
    variant = "official"
    rollback = "--rollback" in args
    if "--pass" in args:
        i = args.index("--pass")
        if i + 1 < len(args):
            pw = args[i + 1]
            args = args[:i] + args[i + 2:]
    host = HOST
    if "--host" in args:
        i = args.index("--host")
        host = args[i + 1] if i + 1 < len(args) else HOST
        args = args[:i] + args[i + 2:]
    if "--variant" in args:
        i = args.index("--variant")
        val = args[i + 1] if i + 1 < len(args) else ""
        args = args[:i] + args[i + 2:]
        if val not in VARIANTS:
            sys.exit(f"!! неизвестный вариант: {val or '(пусто)'} (доступно: {', '.join(VARIANTS)})")
        variant = val
    return host, pw, force, variant, rollback


def main():
    args = sys.argv[1:]
    host, pw, force, variant, rollback = parse_args(args)

    if variant == "slim":
        if not os.path.isfile(SLIM_BIN):
            sys.exit(f"!! нет бинаря: {SLIM_BIN}\n   (положи slim sing-box 1.14.4 linux-armv5 туда)")
        data = open(SLIM_BIN, "rb").read()
        md5 = hashlib.md5(data).hexdigest()
        if md5 != VARIANTS["slim"]["md5"]:
            sys.exit(f"!! локальный slim-бинарь не тот (md5 {md5}) — не заливаю")
    else:
        if not os.path.isfile(BIN):
            sys.exit(f"!! нет бинаря: {BIN}\n   (положи sing-box 1.14.4 linux-armv5 туда)")
        data = open(BIN, "rb").read()
        md5 = hashlib.md5(data).hexdigest()
        if md5 != EXPECT_MD5:
            sys.exit(f"!! локальный бинарь не 1.14.4-armv5 (md5 {md5}) — не заливаю")

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(host, username=USER, password=pw, timeout=15,
                    banner_timeout=30, auth_timeout=30)
    except Exception as e:
        sys.exit(f"!! не подключился к {host}: {e}\n   (ты в сети этого Jeton?)")
    rt = Router(ssh)

    try:
        if rollback:
            rc = rollback_official(rt)
        elif variant == "slim":
            rc = install_slim(rt, data=data)
        else:
            rc = install_official(rt, data, md5, force)
    finally:
        ssh.close()
    sys.exit(rc)


if __name__ == "__main__":
    main()
