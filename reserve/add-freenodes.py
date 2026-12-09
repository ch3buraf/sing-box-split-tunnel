#!/usr/bin/env python3
"""add-freenodes.py — халявные VLESS-REALITY ноды как АВАРИЙНЫЙ резерв роутера.

Философия (юзер, 19.11): платные — основная ротация; халявные — «если все наши мертвы».
Доверия меньше, но HTTPS-трафик они перехватить не могут — приемлемо.

Источники (обновляемые списки vless://):
  igareck/vpn-configs-for-russia  BLACK_VLESS_RUS.txt   — RU-проверенные, свежие
  barry-far/v2ray-config          vless.txt             — гигантский, обновляется часто

Конвейер (всё с роутера, bind на WAN — идиома nodecheck):
  1) парсинг + фильтр security=reality + дедуп (между собой и против FINAL)
  2) TCP-фильтр (быстрая проба)
  3) REALITY-проба: временный sing-box 1.14 → 204
  4) скорость 2МБ у выживших → топ-N
Итог: FINAL += ноды vless-F-<CC><n> + urltest-группа `free-auto` (автовыбор лучших халявных)
+ селектор `proxy` получает `free-auto` ПОСЛЕДНИМ членом (ручной выбор/аварийный путь).
Губернатор (v4.5+) при мёртвом пуле уходит на free-auto (EMERGENCY-FREE). Пул urltest
(платные) халявой НЕ разбавляется.

Запуск: python add-freenodes.py [--top 8] [--barry-limit 80]
Повторный запуск: заменяет прежний батч vless-F-* (старые выкидываются).
"""
import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import time

import paramiko
HOST = os.environ.get("ROUTER_HOST", "192.168.1.1")
USER = "root"
PASS = os.environ.get("ROUTER_PASS", "")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # корень репо (файл в подпапке)
FINAL = os.path.join(HERE, "out", "FINAL", "ax3000-config.json")
REG = os.path.join(HERE, "out", "nodes-registry.json")
SOURCES = [
    ("igarck", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt"),
    ("barryfar", "https://raw.githubusercontent.com/barry-far/v2ray-config/main/Splitted-By-Protocol/vless.txt"),
]
TAG_PREFIX = "free-"
# сколько подряд идущих неудачных замеров нужно, чтобы выкинуть ноду из резерва
DEAD_STREAK_LIMIT = 2

# функции парсинга из add-subscription.py (SSOT парсера)
spec = importlib.util.spec_from_file_location("asub", os.path.join(HERE, "add-subscription.py"))
asub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(asub)
# транспорт/сборка outbound-ов — одна правда: probe-free-nodes.py
_spec = importlib.util.spec_from_file_location("pfn", os.path.join(HERE, "reserve", "probe-free-nodes.py"))
pfn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pfn)


def router():
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(HOST, username=USER, password=PASS, timeout=15, banner_timeout=30, auth_timeout=30)
    def run(cmd, t=60):
        _, o, e = ssh.exec_command(cmd, timeout=t)
        return (o.read() + e.read()).decode("utf-8", "replace").strip()
    return ssh, run


def fetch_sources(barry_limit):
    nodes = []
    import subprocess
    for name, url in SOURCES:
        try:
            r = subprocess.run(["curl", "-sL", "-m", "120", url], capture_output=True, text=True, timeout=150)
            links = re.findall(r"vless://[^\s\"']+", r.stdout)
            real = [l for l in links if "security=reality" in l]
            if name == "barryfar" and len(real) > barry_limit:
                step = max(1, len(real) // barry_limit)
                real = real[::step][:barry_limit]
            parsed = []
            for l in real:
                n = asub.parse_vless(l)
                if n["pbk"] and n["uuid"] and n["address"]:
                    n["src"] = name
                    parsed.append(n)
            print(f"{name}: {len(links)} vless, {len(real)} reality, распарсено {len(parsed)}")
            nodes += parsed
        except Exception as ex:
            print(f"{name}: FAIL {ex}")
    return nodes


def reserve_link_pool():
    """Пул ссылок участников резерва (наполняется циклом пересбора)."""
    lp = os.path.join(HERE, "out", "refresh", "reserve-links.jsonl")
    out = []
    if not os.path.exists(lp):
        return out
    for l in io.open(lp, encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if r.get("link"):
            out.append(r["link"])
    return out


def ingest_winners(path, journal=None):
    """Влить ПРОВЕРЕННЫЕ ноды (probe-free-nodes.py --winners) в SSOT.

    Победители уже проверены с роутера (bind WAN) по сервисам
    openai/chatgpt/youtube/discord/telegram — см. probe-free-nodes.py.
    Здесь только запись: outbound'ы + группа free-auto + реестр.
    """
    final = json.load(io.open(FINAL, encoding="utf-8"))
    winners = []
    for line in io.open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        try:
            w = json.loads(line)
        except ValueError:
            continue
        if w.get("ok") is False:
            continue
        winners.append(w)
    if not winners:
        sys.exit("победителей нет")

    by_sp = {}
    for ob in final["outbounds"]:
        if ob.get("server") and ob.get("server_port"):
            by_sp[(ob["server"], int(ob["server_port"]))] = ob
    used = {ob.get("tag") for ob in final["outbounds"]}

    added = []
    tag_of = {}
    for w in winners:
        sp = (w["server"], int(w["port"]))
        # outbound в бою лежит по IP (см. ниже) — ищем и по домену, и по IP
        ob = by_sp.get(sp) or by_sp.get((w.get("server_ip") or "", int(w["port"])))
        if ob is None:
            cc = (w.get("country") or "XX").upper()
            pref = "free-verified-" + ("socks" if w.get("type") in ("socks5", "socks") else w.get("type", "node"))
            tag = "%s-%s" % (pref, cc)
            i = 1
            while tag in used:
                i += 1
                tag = "%s-%d-%s" % (pref, i, cc)
            ob = {"type": "socks" if w.get("type") in ("socks5", "socks") else w.get("type"), "tag": tag}
            final["outbounds"].append(ob)
            used.add(tag)
            by_sp[sp] = ob
            added.append(tag)
        # ПРОВЕРЕНО 20.11: в бой кладём IP, а не домен. Локальный DNS роутера для
        # зарубежных доменов отдаёт пустоту или только IPv6 (на 0592efg.us8.h1clayd.click
        # ответа нет вовсе), а пробник резолвит через DoH с ПК и кладёт IP. Без этого
        # доменная нода в бою мёртва, хотя в пробнике жива.
        ob["server"] = w.get("server_ip") or w["server"]
        ob["server_port"] = int(w["port"])
        tag_of[sp] = ob.get("tag")
        by_sp[(ob["server"], int(w["port"]))] = ob
        if w.get("type") in ("socks5", "socks"):
            ob["type"] = "socks"
            ob["version"] = "5"
            if w.get("username"):
                ob["username"] = w["username"]
                ob["password"] = w.get("password") or ""
            else:
                ob.pop("username", None)
                ob.pop("password", None)
        elif w.get("type") == "vless":
            ob["uuid"] = w.get("uuid") or ""
            tls = {"enabled": True}
            if w.get("sni"):
                tls["server_name"] = w["sni"]
            if w.get("fp"):
                tls["utls"] = {"enabled": True, "fingerprint": w["fp"]}
            if w.get("security") == "reality" and w.get("pbk"):
                tls["reality"] = {"enabled": True, "public_key": w["pbk"], "short_id": w.get("sid") or ""}
            ob["tls"] = tls
            if w.get("flow"):
                ob["flow"] = w["flow"]
        elif w.get("type") == "trojan":
            ob["password"] = w.get("password") or ""
            ob["tls"] = {"enabled": True}
            if w.get("sni"):
                ob["tls"]["server_name"] = w["sni"]
            if w.get("insecure"):
                ob["tls"]["insecure"] = True
        elif w.get("type") == "vmess":
            ob["uuid"] = w.get("uuid") or ""
            ob["alter_id"] = int(w.get("alter_id") or 0)
            ob["security"] = w.get("security") or "auto"
            if w.get("tls_on"):
                ob["tls"] = {"enabled": True}
                if w.get("sni"):
                    ob["tls"]["server_name"] = w["sni"]
        elif w.get("type") == "ss":
            ob["method"] = w.get("method") or "aes-256-gcm"
            ob["password"] = w.get("password") or ""

        # транспорт (ws / grpc / httpupgrade) — единая правда с probe-инструментом
        tr = pfn.transport_for(w)
        if tr:
            ob["transport"] = tr

    # группа free-auto: прежние участники (если ещё есть) + новые
    fa = next((o for o in final["outbounds"]
               if o.get("tag") == "free-auto" and o.get("type") == "urltest"), None)
    if fa is None:
        fa = {"type": "urltest", "tag": "free-auto", "outbounds": [],
              "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 300}
        final["outbounds"].append(fa)
    members = [t for t in fa.get("outbounds", []) if t in used]
    for w in winners:
        tag = tag_of.get((w["server"], int(w["port"])))
        if tag and tag not in members:
            members.append(tag)
    fa["outbounds"] = members

    sel = next(o for o in final["outbounds"] if o.get("type") == "selector")
    sel["outbounds"] = [t for t in sel["outbounds"] if t != "free-auto"]
    sel["outbounds"].append("free-auto")

    allt = {o["tag"] for o in final["outbounds"]}
    assert set(sel["outbounds"]) <= allt and set(fa["outbounds"]) <= allt
    # SSOT пишется В КОНЦЕ (после чистки резерва). Раньше файл писался ДО чистки,
    # и вычищенные ноды оставались в out/FINAL: чистка была пустым действием,
    # хотя печатала "вычищено из резерва".

    reg = json.load(io.open(REG, encoding="utf-8")) if os.path.exists(REG) else {}
    today = time.strftime("%Y-%m-%d")
    # МИГРАЦИЯ: старые записи ключовались по домену, и две ноды одного домена
    # на разных портах (free.fugui.lol:19482 и :62015) затирали друг друга.
    # Ключ реестра = тег outbound'а, он уникален.
    reg2 = {}
    for k, r in reg.items():
        t = r.get("tag")
        if t:
            if not r.get("server"):
                r["server"] = k
            reg2[t] = r
        else:
            reg2[k] = r
    reg = reg2
    for w in winners:
        tag = tag_of.get((w["server"], int(w["port"])))
        if not tag:
            continue
        reg[tag] = {"tag": tag,
                    "server": w["server"],
                    "port": int(w["port"]),
                    "ip": w.get("server_ip"),
                    "link": w.get("link"),
                    "status": "free-reserve",
                    "note": "халявный резерв (free-auto), %s, проверено %s: openai=%s chatgpt=%s youtube=%s discord=%s telegram=%s"
                            % (w.get("source", ""), today, w.get("openai"), w.get("chatgpt"),
                               w.get("youtube"), w.get("discord"), w.get("telegram")),
                    "last_alive": today, "last_checked": today, "dead_streak": 0}
    obs = {o.get("tag"): o for o in final["outbounds"]}

    # Проставить ссылки тем участникам резерва, у которых их нет в реестре:
    # без ссылки цикл их не перепроверяет, и они живут в бою вечно.
    pool = reserve_link_pool()
    if pool:
        for t in fa["outbounds"]:
            ob = obs.get(t)
            r = reg.get(t)
            if not ob or r is None or r.get("link"):
                continue
            port = int(ob.get("server_port") or 0)
            hosts = set(x for x in (r.get("server"), ob.get("server")) if x)
            for lk in pool:
                p = pfn.parse_link(lk)
                if not p or int(p.get("port") or 0) != port:
                    continue
                if p.get("server") in hosts:
                    r["link"] = lk
                    r.setdefault("server", p.get("server"))
                    r.setdefault("port", port)
                    print("ссылка восстановлена для %s (%s)" % (t, p.get("server")))
                    break

    # чистка резерва: ноду выкидываем только после СЕРИИ неудачных замеров.
    # Один провал - не приговор (свободные ноды мигают: dead.fugui.lol умирал
    # в 07:45 и жил в 07:55). dead_streak в реестре - счётчик подряд идущих
    # провалов; нода без замера в этом журнале остаётся нетронутой.
    dropped = []
    if journal and os.path.exists(journal):
        # идентификатор замера: один и тот же журнал, применённый дважды,
        # не должен накручивать серию провалов дважды
        try:
            mid = hashlib.sha1(io.open(journal, "rb").read()).hexdigest()[:12]
        except OSError:
            mid = ""
        verdict = {}
        fresh_ip = {}
        for line in io.open(journal, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if "ok" not in rec:
                continue
            port = int(rec.get("port", 0))
            alive = bool(rec.get("ok"))
            for host in (rec.get("server"), rec.get("server_ip")):
                if host:
                    # живой замер важнее мёртвого: нода могла ответить в одном из них
                    verdict[(host, port)] = alive or verdict.get((host, port), False)
                    if rec.get("server_ip"):
                        fresh_ip[(host, port)] = rec["server_ip"]
        for t in list(fa["outbounds"]):
            ob = next((o for o in final["outbounds"] if o.get("tag") == t), None)
            if not ob:
                continue
            r = reg.get(t)
            if r is None:
                continue
            port = int(ob.get("server_port", 0))
            # сверяем и по домену из реестра, и по IP в бою: домен резолвится
            # в разные IP в разные моменты, и сверка только по IP промахивалась
            ok = None
            for key in ((r.get("server"), port), (ob.get("server"), port)):
                if key and key in verdict:
                    ok = verdict[key] if ok is None else (ok or verdict[key])
            if ok is None:
                continue                      # замера не было - вердикта нет
            if r.get("last_measure") == mid:
                continue                      # этот замер уже учтён
            r["last_measure"] = mid
            r["last_checked"] = today
            if ok:
                r["dead_streak"] = 0
                r["last_alive"] = today
                r["status"] = "free-reserve"
                # нода жива, но IP в бою мог устареть (домен резолвится иначе) ->
                # обновляем IP на свежий из журнала пробы
                fresh = fresh_ip.get((r.get("server"), port))
                if fresh and fresh != ob.get("server"):
                    print("IP обновлён для %s: %s -> %s" % (t, ob.get("server"), fresh))
                    ob["server"] = fresh
                continue
            r["dead_streak"] = int(r.get("dead_streak") or 0) + 1
            if r["dead_streak"] >= DEAD_STREAK_LIMIT:
                r["status"] = "dead"
                dropped.append(t)
            else:
                print("оставляем %s: неудачный замер %d/%d (серия не прервана)"
                      % (t, r["dead_streak"], DEAD_STREAK_LIMIT))
        if dropped:
            fa["outbounds"] = [t for t in fa["outbounds"] if t not in dropped]
            final["outbounds"] = [o for o in final["outbounds"] if o.get("tag") not in dropped]
            used.difference_update(dropped)
        print("вычищено из резерва (серия провалов >=%d): %s"
              % (DEAD_STREAK_LIMIT, ", ".join(dropped) or "нет"))

    json.dump(reg, io.open(REG, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)
    io.open(FINAL, "w", encoding="utf-8", newline="\n").write(
        json.dumps(final, ensure_ascii=False, indent=2) + "\n")

    print("влито нод: %d (новых тегов: %s)" % (len(winners), ", ".join(added) or "нет"))
    print("free-auto: %d участников" % len(fa["outbounds"]))
    print("деплой: python deploy-ax3000.py out/FINAL/ax3000-config.json")
    return winners


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=8)
    ap.add_argument("--barry-limit", type=int, default=80)
    ap.add_argument("--from-winners", help="JSONL с проверенными нодами (probe-free-nodes.py --winners)")
    ap.add_argument("--journal", help="JSONL журнала проверки — из резерва вычищаются НЕ прошедшие")
    args = ap.parse_args()
    if args.from_winners:
        return ingest_winners(args.from_winners, args.journal)

    final = json.load(io.open(FINAL, encoding="utf-8"))
    existing = {(o.get("server"), o.get("uuid")) for o in final["outbounds"] if o.get("type") == "vless"}
    # прошлый батч халявы удалим перед вставкой нового
    final["outbounds"] = [o for o in final["outbounds"] if not o.get("tag", "").startswith(TAG_PREFIX)]

    nodes = fetch_sources(args.barry_limit)
    seen, uniq = set(), []
    for n in nodes:
        key = (n["address"], n["pbk"])
        if key in seen or (n["address"], n["uuid"]) in existing:
            continue
        seen.add(key)
        uniq.append(n)
    print(f"уникальных кандидатов (reality, без дублей): {len(uniq)}")
    if not uniq:
        sys.exit("кандидатов нет")

    ssh, run = router()
    try:
        iface = run("ip -4 route show default | awk '{print $5; exit}'").strip()
        wan = run("ip -4 route show default | grep -o 'src [0-9.]*' | awk '{print $2}' | head -1").strip()
        # стадия 1: TCP (быстрая, роутер, пачками)
        hosts = " ".join(n["address"] for n in uniq)
        out = run(f"for h in {hosts}; do rc=0; curl -s --interface {wan} --connect-timeout 2 -m 3 -o /dev/null https://$h/ 2>/dev/null || rc=$?; echo \"$h $rc\"; done", t=600)
        tcp_ok = {l.split()[0] for l in out.splitlines() if len(l.split()) == 2 and l.split()[1] in ("0", "35", "60")}
        cand = [n for n in uniq if n["address"] in tcp_ok]
        print(f"стадия TCP: живы {len(cand)}/{len(uniq)}")
        if not cand:
            sys.exit("все TCP-мертвы")

        # стадия 2+3: REALITY 204 и скорость 2МБ (временный sing-box, порт 10901+)
        port = 10901
        scored = []
        for n in cand[:40]:
            probe = {"log": {"level": "error"},
                     "dns": {"servers": [{"type": "udp", "tag": "l", "server": "94.140.14.14", "detour": "d"}]},
                     "inbounds": [{"type": "mixed", "tag": "p", "listen": "127.0.0.1", "listen_port": port}],
                     "outbounds": [{"type": "vless", "tag": "t", "server": n["address"], "server_port": n["port"],
                                     "uuid": n["uuid"], "flow": n["flow"],
                                     "tls": {"enabled": True, "server_name": n["sni"],
                                             "utls": {"enabled": True, "fingerprint": n["fp"] or "firefox"},
                                             "reality": {"enabled": True, "public_key": n["pbk"], "short_id": n["sid"]}}},
                                    {"type": "direct", "tag": "d"}],
                     "route": {"final": "t", "auto_detect_interface": True, "default_interface": iface,
                               "default_domain_resolver": {"server": "l"}}}
            b64 = base64.b64encode(json.dumps(probe).encode()).decode()
            run("rm -f /tmp/fn.b64 /tmp/fn.json")
            run(f"echo '{b64}' | base64 -d > /tmp/fn.json")
            out = run(f"/tmp/sing-box run -c /tmp/fn.json >/dev/null 2>&1 & sleep 2; "
                      f"rc=$(curl -s -o /dev/null -m 7 -w '%{{http_code}}' -x http://127.0.0.1:{port} https://www.gstatic.com/generate_204); "
                      f"sp=$(curl -s -o /dev/null -m 12 -w '%{{speed_download}}' -x http://127.0.0.1:{port} 'https://speed.cloudflare.com/__down?bytes=2000000'); "
                      f"echo \"$rc $sp\"; kill -9 $(ps | grep 'fn.json' | grep -v grep | awk '{{print $1}}') 2>/dev/null", t=60)
            run("rm -f /tmp/fn.json")
            parts = out.split()
            if parts and parts[0] == "204" and len(parts) > 1:
                try:
                    mbps = float(parts[1]) * 8 / 1e6
                except ValueError:
                    continue
                scored.append((mbps, n))
                print(f"  ✓ {n['address']} ({n['remarks'][:24]}): {mbps:.1f} Мбит/с [{n['src']}]")
            port += 1
        run("rm -f /tmp/fn.b64 /tmp/fn.json")

        scored.sort(reverse=True, key=lambda x: x[0])
        top = scored[:args.top]
        if not top:
            sys.exit("ни одна нода не прошла REALITY+скорость")

        # теги: vless-F-<CC><n>
        used = set()
        outbounds, tags = [], []
        for mbps, n in top:
            cc = (asub.flag_to_cc(n["remarks"]) or "XX").upper()
            i = 1
            while f"{TAG_PREFIX}{cc}{i}" in used:
                i += 1
            tag = f"{TAG_PREFIX}{cc}{i}"
            used.add(tag)
            n["tag"] = tag
            n["mbps"] = round(mbps, 1)
            tags.append(tag)
            outbounds.append({"type": "vless", "tag": tag, "server": n["address"], "server_port": n["port"],
                              "uuid": n["uuid"], "flow": n["flow"],
                              "tls": {"enabled": True, "server_name": n["sni"],
                                      "utls": {"enabled": True, "fingerprint": n["fp"] or "firefox"},
                                      "reality": {"enabled": True, "public_key": n["pbk"], "short_id": n["sid"]}}})

        # FINAL: ноды + urltest free-auto + селектор += free-auto (последним)
        sel = next(o for o in final["outbounds"] if o.get("type") == "selector")
        sel["outbounds"] = [t for t in sel["outbounds"] if t != "free-auto"]
        sel["outbounds"].append("free-auto")
        final["outbounds"] = [o for o in final["outbounds"] if not (o.get("type") == "urltest" and o.get("tag") == "free-auto")]
        final["outbounds"] += outbounds
        final["outbounds"].append({"type": "urltest", "tag": "free-auto", "outbounds": tags,
                                    "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 300})

        itags = {i["tag"] for i in final["inbounds"]}
        assert {"redir-in", "dns-in", "tun-in", "mx-in"} <= itags
        allt = {o["tag"] for o in final["outbounds"]}
        assert set(sel["outbounds"]) <= allt and set(tags) <= allt
        cfg = json.dumps(final, ensure_ascii=False, indent=2) + "\n"
        io.open(FINAL, "w", encoding="utf-8", newline="\n").write(cfg)

        # реестр
        reg = json.load(io.open(REG, encoding="utf-8")) if os.path.exists(REG) else {}
        for a, e in list(reg.items()):
            if e.get("tag", "").startswith(TAG_PREFIX):
                del reg[a]
        today = time.strftime("%Y-%m-%d")
        for mbps, n in top:
            reg[n["address"]] = {"tag": n["tag"], "status": "free-reserve",
                                 "note": f"халявный резерв (free-auto), {n['src']}, {n['mbps']} Мбит/с",
                                 "last_alive": today, "last_checked": today, "dead_streak": 0}
        json.dump(reg, io.open(REG, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)

        print(f"\nИТОГ: {len(top)} халявных нод в FINAL (free-auto): {tags}")
        print("деплой: python deploy-ax3000.py out/FINAL/ax3000-config.json")
        return top
    finally:
        ssh.close()


if __name__ == "__main__":
    main()
