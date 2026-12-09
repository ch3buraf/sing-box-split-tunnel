#!/usr/bin/env python3
"""prune-nodes.py — удалить ноды из SSOT (out/FINAL/ax3000-config.json + out/bridge-creds.json).

  python prune-nodes.py [--dry-run] <тег> [<тег> ...]

Удаляет outbound и все ссылки на него из selector/urltest; запись моста из bridge-creds.json.
Гарды: тег не должен быть EMERG_NODE губернатора (subhub-pool); группа не должна опустеть;
ссылки на удаляемый тег в route/dns (кроме групп) — стоп (их надо разбирать руками).
На роутер — штатно: deploy-ax3000.py (+ build-xray-bridge.py deploy, если удалены мостовые).
"""
import json
import re
import sys

FINAL = "out/FINAL/ax3000-config.json"
CREDS = "out/bridge-creds.json"
POOL_SCRIPT = "jeton/subhub-pool"


def emerg_node(text):
    m = re.search(r"^EMERG_NODE=(\S+)", text, re.M)
    return m.group(1) if m else None


def prune(cfg, creds, tags, emerg):
    """вернуть (cfg, creds, отчёт); исключение ValueError — гард сработал"""
    tags = set(tags)
    if emerg in tags:
        raise ValueError(f"{emerg} — аварийная нода губернатора (EMERG_NODE): сначала смени её")
    have = {o.get("tag") for o in cfg["outbounds"]}
    missing = sorted(tags - have)
    if missing:
        raise ValueError(f"нет в конфиге: {missing}")
    rest = {k: v for k, v in cfg.items() if k != "outbounds"}
    blob = json.dumps(rest, ensure_ascii=False)
    for t in tags:
        if f'"{t}"' in blob:
            raise ValueError(f"{t} упомянут вне групп (route/dns) — разбирать руками")
    report = []
    out = []
    for o in cfg["outbounds"]:
        if o.get("tag") in tags:
            continue
        if o.get("type") in ("selector", "urltest"):
            before = o["outbounds"]
            o["outbounds"] = [t for t in before if t not in tags]
            gone = [t for t in before if t in tags]
            if gone:
                report.append(f"{o['tag']}: -{len(gone)} ({', '.join(gone)})")
            if not o["outbounds"]:
                raise ValueError(f"группа {o['tag']} опустеет")
            if o.get("default") in tags:
                o.pop("default")
        out.append(o)
    cfg["outbounds"] = out
    dropped_creds = sorted(t for t in tags if t in creds)
    for t in dropped_creds:
        creds.pop(t)
    report.append(f"outbound удалено: {len(tags)}; из bridge-creds: {dropped_creds or 'нет'}")
    return cfg, creds, report


def main():
    args = sys.argv[1:]
    dry = "--dry-run" in args
    tags = [a for a in args if not a.startswith("--")]
    if not tags:
        sys.exit(__doc__)
    cfg = json.load(open(FINAL, encoding="utf-8"))
    creds = json.load(open(CREDS, encoding="utf-8"))
    try:
        cfg, creds, report = prune(cfg, creds, tags, emerg_node(open(POOL_SCRIPT, encoding="utf-8").read()))
    except ValueError as e:
        sys.exit(f"СТОП: {e}")
    print("\n".join(report))
    if dry:
        print("--dry-run: ничего не записано")
        return
    with open(FINAL, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    with open(CREDS, "w", encoding="utf-8", newline="\n") as f:
        json.dump(creds, f, ensure_ascii=False, indent=1)
    print(f"записано: {FINAL}, {CREDS}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
