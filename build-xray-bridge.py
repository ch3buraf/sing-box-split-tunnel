#!/usr/bin/env python3
"""build-xray-bridge.py — собрать конфиг Xray-моста для Xray-only нод (SSOT = FINAL).

Фон (19.11): prova-кластер (7 нод) и provprova JERA-1/2/3 принимают только Xray-клиентов
(sing-box 1.14.4 с теми же кредами — REALITY-хендшейк не проходит; Happ/Xray — проходит).
Мост: один процесс Xray, на каждый тег — socks-вход 127.0.0.1:1088X + роутинг по inboundTag.
В FINAL соответствующие outbound'ы заменяются на {"type":"socks"} к этим портам (теги не
меняются — селектор/дока/реестр живут как раньше). Мостовые ноды — ТОЛЬКО в selector
(НЕ в urltest-пул: губернатор считает таймауты по IP нод, через мост он их не видит).

Выхлоп: out/xray-bridge.json (+ заливка на роутер и (пере)запуск моста).
Запуск: python build-xray-bridge.py [deploy]
"""
import base64
import json
import os
import sys

import paramiko

import rotation_sync

FINAL = "out/FINAL/ax3000-config.json"
OUT = "out/xray-bridge.json"
HOST, USER = "192.168.1.1", "root"
if "--host" in sys.argv:                 # новый Core из коробки (setup-core.py deploy)
    _hi = sys.argv.index("--host")
    HOST = sys.argv[_hi + 1] if _hi + 1 < len(sys.argv) else HOST
PASS = os.environ.get("ROUTER_PASS", "")   # 27.11: второй Core (второй роутер) — через ROUTER_PASS
# тег → порт моста (ЯВНО: socks-outbound'ы FINAL ссылаются на эти порты, удаление ноды не должно
# сдвигать соседей). 27.11: pay-prova-FI (10888) и pay-provb-1 (10889) удалены — мертвы, нет в подписках.
BRIDGE_NODES = {
    "pay-prova-NL": 10881, "pay-prova-SE": 10882, "pay-prova-LT": 10883, "pay-prova-US": 10884,
    "pay-prova-UK": 10885, "pay-prova-FR": 10886, "pay-prova-JP": 10887,
    "pay-provb-2": 10890, "pay-provb-3": 10891,
}
BASE_PORT = min(BRIDGE_NODES.values())
IFACE_CMD = "$(ip -4 route show default | awk '{print $5; exit}')"  # wan-интерфейс на момент старта


CREDS = "out/bridge-creds.json"

def build():
    creds = json.load(open(CREDS, encoding="utf-8"))
    inbounds, outbounds, rules = [], [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole"},
    ], []
    ports = {}
    for tag, port in BRIDGE_NODES.items():
        c = creds.get(tag)
        if not c:
            print(f"  пропуск {tag}: нет в {CREDS}")
            continue
        ports[tag] = port
        in_tag = f"in-{tag}"
        inbounds.append({"tag": in_tag, "listen": "127.0.0.1", "port": port,
                         "protocol": "socks", "settings": {"auth": "noauth", "udp": False}})
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": tag})
        outbounds.append({
            "tag": tag, "protocol": "vless",
            "settings": {"vnext": [{"address": c["server"], "port": c["port"],
                                    "users": [{"id": c["uuid"], "encryption": "none",
                                               "flow": c.get("flow", "")}]}]},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "sockopt": {"interface": "{{IFACE}}"},
                "realitySettings": {
                    "serverName": c["sni"],
                    "publicKey": c["pbk"],
                    "shortId": c["sid"],
                    "fingerprint": c.get("fp", "firefox"),
                }},
        })
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": inbounds,
           "outbounds": outbounds,
           "routing": {"domainStrategy": "AsIs", "rules": rules}}
    json.dump(cfg, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    json.dump(ports, open("out/xray-bridge-ports.json", "w", encoding="utf-8"), indent=1)
    print(f"мост: {len(inbounds)} нод, порты {sorted(ports.values())} -> {OUT}")
    return ports


def deploy():
    cfg = open(OUT, encoding="utf-8").read()
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(HOST, username=USER, password=PASS, timeout=15, banner_timeout=30, auth_timeout=30)

    # guard: ключи, ротированные на роутере (sub-rotate.sh), мост не откатывает
    if "--ignore-rotations" not in sys.argv:
        _, o, _ = ssh.exec_command("cat /etc/sing-box/sub-rotate.state 2>/dev/null", timeout=60)
        ok, router_gen, pulled_gen = rotation_sync.check_fresh(
            o.read().decode("utf-8", "replace"), "out/rotate-pulled.json")
        if not ok:
            ssh.close()
            sys.exit(f"На роутере ротированы ключи (поколение {router_gen}, у ноутбука {pulled_gen}). "
                     "Сначала: python pull-rotated.py — иначе деплой откатит новые ключи. "
                     "Обход: --ignore-rotations")

    def run(cmd, t=60):
        _, o, e = ssh.exec_command(cmd, timeout=t)
        return (o.read() + e.read()).decode("utf-8", "replace").strip()

    # интерфейс WAN узнаём на роутере и подставляем в Python (без sed-экранирования)
    iface = run("ip -4 route show default | awk '{print $5; exit}'").strip()
    assert iface, "WAN-интерфейс не найден"
    cfg = cfg.replace("{{IFACE}}", iface)
    b64 = base64.b64encode(cfg.encode()).decode()
    run("rm -f /tmp/xb.b64")
    for i in range(0, len(b64), 5460):
        run("printf '%s' '" + b64[i:i + 5460] + "' >> /tmp/xb.b64")
    run("base64 -d /tmp/xb.b64 > /etc/sing-box/xray-bridge.json && rm /tmp/xb.b64; wc -c /etc/sing-box/xray-bridge.json")
    # бинарь: если нет в /tmp — залить из проекта
    if run("[ -x /tmp/xray ] && echo yes") != "yes":
        print("заливаю /tmp/xray (34.6МБ)...")
        import time
        data = open("out/xray-armv5/xray", "rb").read()
        b = base64.b64encode(data)
        t0 = time.time()
        chan = ssh.get_transport().open_session()
        chan.exec_command("base64 -d > /tmp/xray && chmod 755 /tmp/xray && echo DONE")
        CH = 131072
        for i in range(0, len(b), CH):
            chan.sendall(b[i:i + CH])
        chan.shutdown_write()
        out = b""
        while True:
            if chan.recv_ready():
                out += chan.recv(4096)
            if chan.exit_status_ready() and not chan.recv_ready():
                break
            time.sleep(0.2)
        print("  залит за", round(time.time() - t0), "с:", out.decode().strip())
    # (пере)запуск моста. ГРАБЛЯ 27.11: запуск Xray из SSH-сессии paramiko (любой вариант —
    # `sh -c '(... &)'`, `setsid sh -c`, `setsid cmd &`) УМИРАЕТ при закрытии канала: процесс
    # живёт 3 с (портов не успевает открыть), проверка через вторую сессию — 0 процессов.
    # Мост стартует ТОЛЬКО из-под крона (ватчдог поднимает его сам, проверено с 19.11).
    # Поэтому: заливаем конфиг -> убиваем старый мост -> запускаем ВАТЧДОГ, он поднимает новый
    # (его секция 5.5) -> проверяем из новой сессии.
    run("rm -f /tmp/xray-bridge.log")
    print(run(
        "kill -9 $(ps | grep '[x]ray run' | awk '{print $1}') 2>/dev/null; "
        "/opt/etc/subhub >/dev/null 2>&1; sleep 3; "
        "echo PROCESS: $(ps | grep -c '[x]ray run'); "
        "echo PORTS: $(netstat -tln 2>/dev/null | grep -c '127.0.0.1:108')"))
    # проверка ЧЕРЕЗ НОВУЮ сессию: мост должен жить и после закрытия первой
    ssh.close()
    ssh2 = paramiko.SSHClient()
    ssh2.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh2.connect(HOST, username=USER, password=PASS, timeout=15, banner_timeout=30, auth_timeout=30)
    _, o, _ = ssh2.exec_command("pidof xray >/dev/null 2>&1 && echo ALIVE || echo DEAD; netstat -tln 2>/dev/null | grep -c '127.0.0.1:108'", timeout=20)
    state = (o.read() + b"").decode().split()
    ssh2.close()
    if not state or state[0] != "ALIVE":
        print("!! мост НЕ поднялся — проверь /tmp/xray-bridge.log и журнал ватчдога ([XRAY]/[ERROR])")
    else:
        print(f"[verify] мост жив после закрытия сессии, портов: {state[1] if len(state) > 1 else '?'}")


if __name__ == "__main__":
    build()
    if len(sys.argv) > 1 and sys.argv[1] == "deploy":
        deploy()
