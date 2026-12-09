#!/usr/bin/env python3
"""add-native-copies.py — прямые sing-box копии мостовых нод (тег <тег>-sb) в SSOT.

  python add-native-copies.py [--dry-run] <мостовой-тег> [...]

Зачем (27.11, владелец: «prova на sing-box»; ночной опыт 27.11 — sing-box 1.14.4 ходит на prova напрямую,
11/11 совпало с мостом): губернатор видит таймауты только у нод с настоящим адресом, мостовые для него
слепы (socks на 127.0.0.1). Мост остаётся резервом: мостовая нода остаётся в селекторе, а в пуле auto
её место занимает прямая копия. Ротатор обновляет обе (сценарий 24 test-sub-rotate.sh).
Креды — из out/bridge-creds.json (тот же источник, что у моста). Идемпотентно.
"""
import json
import sys

FINAL = "out/FINAL/ax3000-config.json"
CREDS = "out/bridge-creds.json"


def native(tag, c):
    o = {"type": "vless", "tag": f"{tag}-sb", "server": c["server"], "server_port": c["port"], "uuid": c["uuid"],
         "tls": {"enabled": True, "server_name": c["sni"],
                 "utls": {"enabled": True, "fingerprint": c.get("fp", "firefox")},
                 "reality": {"enabled": True, "public_key": c["pbk"], "short_id": c["sid"]}}}
    if c.get("flow"):
        o["flow"] = c["flow"]
    return o


def add(cfg, creds, tags):
    by = {o["tag"]: o for o in cfg["outbounds"]}
    sel = next(o for o in cfg["outbounds"] if o.get("type") == "selector")
    pool = by["auto"]
    rep = []
    for t in tags:
        src = by.get(t)
        if not src or src.get("type") != "socks" or src.get("server") != "127.0.0.1":
            raise ValueError(f"{t}: не мостовая нода (ожидался socks на 127.0.0.1)")
        if t not in creds:
            raise ValueError(f"{t}: нет кредов в {CREDS}")
        n = native(t, creds[t])
        if n["tag"] in by:
            by[n["tag"]].clear()
            by[n["tag"]].update(n)          # идемпотентно: обновить креды копии
            rep.append(f"{n['tag']}: обновлена")
        else:
            idx = cfg["outbounds"].index(src) + 1
            cfg["outbounds"].insert(idx, n)
            by[n["tag"]] = n
            rep.append(f"{n['tag']}: добавлена")
        if n["tag"] not in sel["outbounds"]:
            sel["outbounds"].insert(sel["outbounds"].index(t) + 1, n["tag"])
        if t in pool["outbounds"]:
            pool["outbounds"][pool["outbounds"].index(t)] = n["tag"]
            rep.append(f"  пул auto: {t} -> {n['tag']}")
    return cfg, rep


def main():
    args = sys.argv[1:]
    dry = "--dry-run" in args
    tags = [a for a in args if not a.startswith("--")]
    if not tags:
        sys.exit(__doc__)
    cfg = json.load(open(FINAL, encoding="utf-8"))
    creds = json.load(open(CREDS, encoding="utf-8"))
    try:
        cfg, rep = add(cfg, creds, tags)
    except ValueError as e:
        sys.exit(f"СТОП: {e}")
    print("\n".join(rep))
    if dry:
        print("--dry-run: ничего не записано")
        return
    with open(FINAL, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"записано: {FINAL}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
