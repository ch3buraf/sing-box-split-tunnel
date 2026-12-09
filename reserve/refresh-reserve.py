#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Периодический пересбор резерва свободных нод.

ЦИКЛ: пересбор источников -> новая проба -> ОТЧЁТ (в бой НЕ деплоим).

Зачем это нужно (проверено 20.11 на Jeton AX3000): свободные ноды живут
1-2 часа, igareck ротирует конфиг — нода, работавшая в 05:00, к 07:45 отдаёт
000. Разовый сбор без пересбора резерв деградирует за часы без заметной ошибки.

Ключевые решения:
  * "уже проверено" живёт в out/refresh/seen-links.txt -> каждый цикл проверяет
    только НОВЫЕ ссылки (у igareck это сменившиеся UUID/ключи), а не всё подряд;
  * резерв перепроверяется каждым циклом (5 сервисов, как в пробнике) — видно,
    какие ноды сдохли; socks-ядро тоже, для него добавлен разбор socks5://;
  * ДЕПЛОЯ НЕТ: на выходе отчёт и файл победителей. В бой — вручную, командами,
    которые печатаются в отчёте;
  * блокировка от параллельного запуска (out/refresh/cycle.lock).

Запуск:  python refresh-reserve.py [--probe-limit N] [--skip-probe] [--dry-run]
"""

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # корень репо (файл в подпапке)
OUT = os.path.join(HERE, "out", "refresh")
SOURCES_FILE = os.path.join(HERE, "reserve", "refresh-sources.json")
SEEN_FILE = os.path.join(OUT, "seen-links.txt")
RESERVE_FILE = os.path.join(OUT, "reserve-links.jsonl")
LOCK_FILE = os.path.join(OUT, "cycle.lock")
JOURNAL = os.path.join(OUT, "probe.jsonl")
WINNERS = os.path.join(OUT, "winners.jsonl")
REPORT = os.path.join(OUT, "report.md")
FENCE = "```"

spec = importlib.util.spec_from_file_location("pfn", os.path.join(HERE, "reserve", "probe-free-nodes.py"))
pfn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pfn)

spec2 = importlib.util.spec_from_file_location("diagax", os.path.join(HERE, "diag-ax3000.py"))
diag = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(diag)

LOG_LINES = []


def log(msg):
    line = "%s  %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    LOG_LINES.append(line)


def fetch(url, timeout=45):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "replace")


def harvest():
    """Скачать все источники и вытащить ссылки (каноническим парсером)."""
    cfg = json.load(open(SOURCES_FILE, encoding="utf-8"))
    links = []
    stats = []
    for src in cfg["sources"]:
        repo, path = src["repo"], src["path"]
        got = False
        for branch in cfg.get("branches", ["main", "master"]):
            url = cfg.get("raw_base", "https://raw.githubusercontent.com/{repo}/{branch}/{path}")
            url = url.format(repo=repo, branch=branch, path=urllib.parse.quote(path))
            try:
                txt = fetch(url)
            except Exception:
                continue
            got = True
            n_file = 0
            for raw in txt.split():
                raw = raw.strip()
                if not raw.startswith(("vless://", "vmess://", "trojan://", "ss://", "socks5://")):
                    continue
                try:
                    c = pfn.parse_link(raw, source=repo + "/" + path)
                except Exception:
                    c = None
                if c:
                    links.append({"source": repo + "/" + path, "link": raw})
                    n_file += 1
            stats.append({"repo": repo, "path": path, "branch": branch, "links": n_file})
            break
        if not got:
            stats.append({"repo": repo, "path": path, "branch": "-", "links": 0, "error": "нет"})
    seen = set()
    uniq = []
    for r in links:
        if r["link"] in seen:
            continue
        seen.add(r["link"])
        uniq.append(r)
    return uniq, stats


def load_seen():
    if not os.path.exists(SEEN_FILE):
        return set()
    out = set()
    for l in open(SEEN_FILE, encoding="utf-8"):
        l = l.strip()
        if l:
            out.add(l)
    return out


def save_seen(seen):
    tmp = SEEN_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        for l in sorted(seen):
            f.write(l + "\n")
    os.replace(tmp, SEEN_FILE)


def load_reserve_links():
    out = []
    if not os.path.exists(RESERVE_FILE):
        return out
    for l in open(RESERVE_FILE, encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


def _append_reserve(entry):
    out = load_reserve_links()
    out.append(entry)
    with open(RESERVE_FILE, "w", encoding="utf-8", newline="\n") as f:
        for x in out:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")


def seed_reserve_from_registry():
    """Посев из реестра: у каждой записи резерва (free-*) есть исходная ссылка.

    Реестр out/nodes-registry.json - единственное место правды о составе
    резерва. Без ссылки в нём цикл не перепроверяет ноду, и она живёт вечно.
    """
    regp = os.path.join(HERE, "out", "nodes-registry.json")
    if not os.path.exists(regp):
        return 0
    try:
        reg = json.load(open(regp, encoding="utf-8"))
    except ValueError:
        return 0
    have = {r["link"] for r in load_reserve_links()}
    added = 0
    for addr, r in reg.items():
        if not str(r.get("status", "")).startswith("free"):
            continue
        link = r.get("link")
        if not link or link in have:
            continue
        have.add(link)
        added += 1
        _append_reserve({"source": "reserve-registry", "link": link})
    return added


def seed_reserve_links():
    """Посев резерва: реестр (правда) + исторические файлы + socks-ядро."""
    added = seed_reserve_from_registry()
    have = {r["link"] for r in load_reserve_links()}
    # исторические файлы - только для нод, которых ещё нет в реестре
    for name in ["winners-all.jsonl", "winners-GH.jsonl", "winners-H.jsonl",
                 "winners-D1.jsonl", "winners-fresh.jsonl"]:
        p = os.path.join(HERE, ".work", name)
        if not os.path.exists(p):
            continue
        for l in open(p, encoding="utf-8"):
            l = l.strip()
            if not l:
                continue
            try:
                r = json.loads(l)
            except ValueError:
                continue
            if r.get("ok") and r.get("link") and r["link"] not in have:
                have.add(r["link"])
                added += 1
                _append_reserve({"source": r.get("source", ""), "link": r["link"]})
    p = os.path.join(HERE, ".work", "reserve9.jsonl")
    if os.path.exists(p):
        for l in open(p, encoding="utf-8"):
            l = l.strip()
            if not l:
                continue
            try:
                r = json.loads(l)
            except ValueError:
                continue
            if not r.get("server"):
                continue
            auth = ""
            if r.get("username"):
                auth = (urllib.parse.quote(r["username"], safe="") + ":"
                        + urllib.parse.quote(r.get("password") or "", safe="") + "@")
            link = "socks5://%s%s:%s" % (auth, r["server"], r.get("port"))
            if link not in have:
                have.add(link)
                added += 1
                _append_reserve({"source": "live-reserve", "link": link})
    return added


def probe(batch_path, limit):
    # probe-free-nodes.py открывает журналы в режиме "a" (добавление) -
    # без обрезки они копятся цикл за циклом, и счётчики в отчёте врут.
    for f in (JOURNAL, WINNERS):
        try:
            open(f, "w", encoding="utf-8").close()
        except OSError:
            pass
    cmd = [sys.executable, os.path.join(HERE, "reserve", "probe-free-nodes.py"), batch_path,
           "--total", str(limit), "--max", "6", "--pause", "10",
           "--journal", JOURNAL, "--winners", WINNERS]
    log("проба: %s" % " ".join(cmd[1:]))
    p = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    out = (p.stdout or "") + (p.stderr or "")
    for line in out.splitlines()[-12:]:
        log("  " + line)
    return p.returncode


def build_batch(new, reserve, limit):
    """Собрать партию под бюджет: резерв + igareck (лидер по выходу) + прочие.

    Бюджет на цикл ограничен темпом пробы (~14 кандидатов/мин), поэтому
    репозитории делят его по весам, а не идут в порядке файлов: иначе 200k
    ссылок nikita29a съедят весь цикл (выход у них ~0).
    """
    by_repo = {}
    for r in new:
        by_repo.setdefault(r["source"].split("/")[0], []).append(r)
    order = sorted(by_repo.keys(), key=lambda k: (0 if k.startswith("igareck") else 1, k))
    picked = []
    # 1) резерв — всегда (28-40 нод), он и есть цель цикла
    for r in reserve:
        if len(picked) >= limit:
            break
        picked.append(r)
    # 2) igareck — до половины бюджета
    ig_cap = max(200, limit // 2)
    for k in order:
        if not k.startswith("igareck"):
            continue
        for r in by_repo[k][:ig_cap]:
            if len(picked) >= limit:
                break
            picked.append(r)
    # 3) остальные репозитории — поровну, до остатка бюджета
    i = 0
    rest = [k for k in order if not k.startswith("igareck")]
    while rest and len(picked) < limit:
        k = rest[i % len(rest)]
        i += 1
        bucket = by_repo[k]
        if bucket:
            picked.append(bucket.pop(0))
        elif not any(by_repo[x] for x in rest):
            break
    return picked


def load_jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
    for l in open(path, encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


def write_report(stats, new_links, probe_rows, winners, reserve_bad, dur,
                probe_ran=True):
    alive = [w for w in winners if w.get("ok")]
    lines = []
    a = lines.append
    a("# Пересбор резерва свободных нод — %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
    a("")
    a("Цикл занял %d мин. Деплой в бой НЕ выполнялся (решение владельца: цикл даёт отчёт)." % (dur // 60))
    a("")
    a("## Источники")
    a("")
    a("| репозиторий | файлов | ссылок |")
    a("|---|---|---|")
    per_repo = {}
    for s in stats:
        per_repo.setdefault(s["repo"], [0, 0])
        per_repo[s["repo"]][0] += 1
        per_repo[s["repo"]][1] += s["links"]
    for repo, pair in sorted(per_repo.items(), key=lambda kv: -kv[1][1]):
        a("| %s | %d | %d |" % (repo, pair[0], pair[1]))
    a("")
    a("Всего ссылок собрано: **%d**, новых (не проверенных ранее): **%d**"
      % (sum(s["links"] for s in stats), new_links))
    a("")
    a("## Проба")
    a("")
    if not probe_ran:
        a("> **ПРОБА НЕ ПРОШЛА** (обрыв/пропуск). Счётчики ниже - из последнего")
        a("> успешного прогона журнала, применять их без перепроверки нельзя.")
        a("")
    a("Проверено кандидатов: **%d**, рабочих: **%d**" % (len(probe_rows), len(alive)))
    a("")
    if alive:
        a("| узел | тип | страна | openai/chatgpt/yt/dc/tg | источник |")
        a("|---|---|---|---|---|")
        for w in alive:
            a("| %s:%s | %s | %s | %s/%s/%s/%s/%s | %s |" % (
                w.get("server"), w.get("port"), w.get("type"), w.get("country"),
                w.get("openai"), w.get("chatgpt"), w.get("youtube"), w.get("discord"),
                w.get("telegram"), w.get("source", "")))
    else:
        a("Рабочих нод не найдено.")
    a("")
    a("## Здоровье текущего резерва")
    a("")
    if reserve_bad:
        a("Не отвечают (кандидаты на вычистку — проверять серией замеров!):")
        a("")
        for s in reserve_bad:
            a("- %s" % s)
    else:
        a("Все участники резерва отвечают.")
    a("")
    a("## Как применить вручную (в бой)")
    a("")
    a(FENCE)
    a("cd \"%s\"" % HERE)
    a("python reserve/add-freenodes.py --from-winners out/refresh/winners.jsonl \\")
    a("    --journal out/refresh/probe.jsonl")
    a("python deploy-ax3000.py out/FINAL/ax3000-config.json --governor")
    a(FENCE)
    a("")
    a("Журнал пробы: out/refresh/probe.jsonl")
    a("")
    a("---")
    a("")
    a("## Лог цикла")
    a("")
    for l in LOG_LINES:
        a("    " + l)
    text = "\n".join(lines) + "\n"
    with open(REPORT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    with open(os.path.join(OUT, "report-%s.md" % time.strftime("%Y%m%d-%H%M")), "w",
              encoding="utf-8", newline="\n") as f:
        f.write(text)


def reserve_health():
    """Живые участники группы free-auto по clash API роутера."""
    ssh = diag.connect(diag.HOST_DEFAULT, os.environ.get("ROUTER_PASS", diag.PASS_DEFAULT))
    run = diag.make_run(ssh)
    out, _err = run("wget -qO- http://127.0.0.1:9090/proxies/free-auto 2>/dev/null", timeout=40)
    try:
        members = json.loads(out).get("all", [])
    except Exception:
        ssh.close()
        return [], ["не удалось прочитать free-auto"]
    ok, bad = [], []
    for t in members:
        url = ("http://127.0.0.1:9090/proxies/" + urllib.parse.quote(t, safe="")
               + "/delay?timeout=10000&url=https%3A%2F%2Fapi.openai.com%2Fv1%2Fmodels")
        o, _e = run("wget -qO- '%s' 2>/dev/null" % url, timeout=25)
        try:
            delay = json.loads(o).get("delay")
        except Exception:
            delay = None
        if delay:
            ok.append((t, delay))
        else:
            bad.append(t)
    ssh.close()
    return ok, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe-limit", type=int, default=3000,
                    help="максимум кандидатов за цикл (темп ~14 кандидатов/мин)")
    ap.add_argument("--skip-probe", action="store_true", help="только сбор + отчёт")
    ap.add_argument("--dry-run", action="store_true", help="ничего не писать, кроме лога")
    ap.add_argument("--force", action="store_true",
                    help="перехватить свежий lock (предыдущий цикл убит извне)")
    args = ap.parse_args()

    os.makedirs(OUT, exist_ok=True)
    if os.path.exists(LOCK_FILE) and not args.force:
        try:
            age = time.time() - os.path.getmtime(LOCK_FILE)
            if age < 4 * 3600:
                log("предыдущий цикл ещё идёт (lock %d мин) — выход" % (age // 60))
                return 0
        except OSError:
            pass
    if os.path.exists(LOCK_FILE):
        try:
            age = (time.time() - os.path.getmtime(LOCK_FILE)) // 60
            log("lock перехвачен (ему %d мин)" % age)
        except OSError:
            pass
    open(LOCK_FILE, "w").close()
    t0 = time.time()
    try:
        log("=== цикл пересбора резерва ===")
        seeded = seed_reserve_links()
        log("посев ссылок резерва: +%d" % seeded)

        links, stats = harvest()
        log("собрано ссылок: %d из %d файлов" % (len(links), len(stats)))

        seen = load_seen()
        new = [r for r in links if r["link"] not in seen]
        log("новых (не проверенных ранее): %d" % len(new))

        reserve = load_reserve_links()
        newlinks = {x["link"] for x in new}
        batch = build_batch(new, [r for r in reserve if r["link"] not in newlinks], args.probe_limit)
        batch_path = os.path.join(OUT, "batch.jsonl")
        with open(batch_path, "w", encoding="utf-8", newline="\n") as f:
            for r in batch:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        log("в пробу ушло: %d (новых %d + резерва %d)"
            % (len(batch), len(new), len(batch) - len(new)))

        probe_ran = False
        if not args.skip_probe and batch:
            probe_ran = (probe(batch_path, args.probe_limit) == 0)
        else:
            log("проба пропущена")

        probe_rows = load_jsonl(JOURNAL)
        winners = load_jsonl(WINNERS)

        # В seen помечаем ТОЛЬКО реально проверенные ссылки (по журналу пробы).
        # Весь батч помечать нельзя: проба могла не дойти до конца (лимит
        # harness/обрыв), и тогда непроверенные ссылки считались бы
        # 'уже проверенными' и никогда бы не дошли до пробы.
        probed = {row.get("link") for row in probe_rows if row.get("link")}
        seen |= probed
        if not args.dry_run:
            save_seen(seen)
            log("состояние 'уже проверено': %d ссылок (+%d помечено по журналу)"
                % (len(seen), len(probed)))
        log("в журнале пробы: %d записей, победителей: %d"
            % (len(probe_rows), len([w for w in winners if w.get("ok")])))

        ok, bad = reserve_health()
        log("резерв: живы %d, не отвечают %d" % (len(ok), len(bad)))

        write_report(stats, len(new), probe_rows, [w for w in winners if w.get("ok")],
                     bad, time.time() - t0, probe_ran=probe_ran)
        log("отчёт: %s" % REPORT)
    finally:
        try:
            os.remove(LOCK_FILE)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
