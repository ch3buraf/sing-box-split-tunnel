#!/usr/bin/env python3
"""Deploy AX3000 config to Jeton via SSH — check-first, чанками, с верификацией.

Пайплайн (урок 06.11: ручная правка на роутере уронила sing-box в crash-loop):
  1) бэкап живого конфига (с таймстампом, lineage .bak не затираем)
  2) СОХРАНЕНИЕ состава urltest-пула из живого конфига. Состав пула — runtime-состояние,
     которым владеет governor subhub-pool; SSOT хранит каталог нод. Раньше деплой
     затирал пул на список из out/FINAL, т.е. возвращал в пул ноды, отброшенные
     governor'ом (инцидент 16.11: fix-all.bat -> churn -> рестарты sing-box ->
     рвутся подписи YouTube SABR -> «часть видео не грузится»). Ключ --reset-pool
     возвращает старое поведение (пул = как в файле).
  3) заливка нового в config.json.dec чанками ~5,4К b64 (SSH Jeton хрупкий)
  4) sing-box check на .dec — ГЕЙТ: ошибка = АБОРТ, config.json не трогаем
  5) применение (mv) + рестарт; если конфиг идентичен живому — рестарта НЕТ
     (рестарт рвёт открытые сессии, см. инцидент 16.11)
  6) верификация: слушатели :7878/:5335, процесс, хвост лога
  7) опционально --governor: привести пул в порядок сразу (sh /opt/etc/subhub-pool)

Запуск:  python deploy-ax3000.py [путь-конфига] [пароль] [--host IP] [--reset-pool] [--governor] [--force] [--ignore-rotations] [--no-auto-pull]
         (поколение ротаций на роутере новее — для out/FINAL сам зовёт pull-rotated.py; --no-auto-pull — прежний отказ)
  --ignore-rotations  деплой даже если на роутере есть ротация, которой нет в ноутбуке
                      (по умолчанию деплой отказывается и ждёт python pull-rotated.py)
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import time

import paramiko

import rotation_sync
import router_files

HOST, USER = "192.168.1.1", "root"
PASS_DEFAULT = os.environ.get("ROUTER_PASS", "")
HERE = os.path.dirname(os.path.abspath(__file__))
RULESET_LOCAL = router_files.RULESETS_LOCAL      # пути — в router_files (правило 2)
RULESET_REMOTE = router_files.RULESETS_REMOTE


# Файлы rule-set, которыми владеет роутер: деплой их НЕ затирает (правило 2 —
# одна правда живёт в одном месте; здесь «место» — роутер).
#   learned-*  — ведёт sb-learn (учит и забывает сам, 27.11).
# Трафик-профиль (10.12.2026): profile.db живёт в /opt/etc/sing-box-traffic/
#   (не в /etc/sing-box/ — чтобы деплой не затирал накопленный профиль).
#   mkdir -p /opt/etc/sing-box-traffic создаётся автоматически в tp_hourly()
#   при первой выгрузке; ручное создание на роутере не нужно.


def router_owned_owner(tag):
    """Кто ведёт живой файл rule-set'а на роутере (None — файл ведём мы, деплой заливает)."""
    if tag.startswith("learned-"):
        return "sb-learn"
    return None


def find_urltest(obj, tag="auto"):
    for ob in obj.get("outbounds", []):
        if ob.get("type") == "urltest" and ob.get("tag") == tag:
            return ob
    return None


# 27.11: preserve_live_provb (возврат Happ-профиля pay-provb-happ-NL из живого конфига) удалён —
# нода мертва, из подписки пропала, владелец велел удалить мёртвые ноды.


def preserve_live_reserve(candidate, live):
    """Preserve the active emergency group and its profiles on a normal deploy."""
    live_by_tag = {o.get("tag"): o for o in live.get("outbounds", [])}
    live_selector = live_by_tag.get("proxy", {})
    if "free-auto" not in live_by_tag:
        return False

    reserve = live_by_tag["free-auto"]
    members = reserve["outbounds"]
    candidate_outbounds = candidate["outbounds"]
    candidate_by_tag = {o.get("tag"): o for o in candidate_outbounds}
    selector = candidate_by_tag["proxy"]
    if reserve.get("type") != "urltest" or not members or selector.get("type") != "selector":
        raise ValueError("invalid live reserve or candidate selector")

    # ИСТОЧНИК ПРАВДЫ — SSOT: если в кандидате уже есть free-auto с составом
    # (это делает add-freenodes.py --from-winners), живой состав НЕ затирает его.
    # Иначе новые проверенные ноды молча терялись бы при каждом деплое
    # (инцидент 20.11: влили 5 нод в SSOT, на роутере остались старые 9).
    cand_reserve = candidate_by_tag.get("free-auto")
    ssot_members = list(cand_reserve.get("outbounds", [])) if cand_reserve else []
    if ssot_members:
        members = ssot_members
        # живую ГРУППУ не переносим — иначе она затрёт SSOT-состав (инцидент 20.11).
        # из живых берём только outbound-ы, которых нет в SSOT.
        retained = {tag: live_by_tag[tag] for tag in members
                    if tag in live_by_tag and tag not in candidate_by_tag}
    else:
        retained = {tag: live_by_tag[tag] for tag in [*members, "free-auto"]}
    for tag, outbound in retained.items():
        if tag in candidate_by_tag:
            candidate_outbounds[candidate_outbounds.index(candidate_by_tag[tag])] = outbound
        else:
            candidate_outbounds.append(outbound)
    blocked = any(tag.startswith("free-parsabrg-") or tag.endswith("-RU") for tag in members)
    enabled = "free-auto" in live_selector.get("outbounds", []) and not blocked
    if enabled and "free-auto" not in selector["outbounds"]:
        selector["outbounds"].append("free-auto")
    if not enabled and "free-auto" in selector["outbounds"]:
        selector["outbounds"].remove("free-auto")
    return True


def patch_pool(text, tags, tag="auto"):
    config = json.loads(text)
    group = find_urltest(config, tag)
    if group is None:
        return None
    group["outbounds"] = tags
    return json.dumps(config, ensure_ascii=False, indent=2)


def main():
    argv = sys.argv[1:]
    host = HOST
    if "--host" in argv:                      # новый Core из коробки (setup-core.py)
        i = argv.index("--host")
        host = argv[i + 1] if i + 1 < len(argv) else HOST
        argv = argv[:i] + argv[i + 2:]
    plain = [a for a in argv if not a.startswith("--")]
    flags = {a for a in argv if a.startswith("--")}
    cfg = plain[0] if plain else "out/FINAL/ax3000-config.json"
    pw = plain[1] if len(plain) > 1 else PASS_DEFAULT
    keep_pool = "--reset-pool" not in flags
    with_governor = "--governor" in flags
    force = "--force" in flags

    raw = open(cfg, "rb").read().replace(b"\r\n", b"\n")

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(host, username=USER, password=pw, timeout=15,
                banner_timeout=30, auth_timeout=30)

    def run(cmd, timeout=30):
        _, out, err = ssh.exec_command(cmd, timeout=timeout)
        return (out.read().decode("utf-8", "replace").strip(),
                err.read().decode("utf-8", "replace").strip())

    def run_rc(cmd, timeout=30):
        """команда + код возврата (маркер RC в конце вывода)."""
        o, e = run(cmd + '; printf "\\nRC=%s\\n" "$?"', timeout=timeout)
        rc = 1
        for line in o.splitlines()[::-1]:
            if line.startswith("RC="):
                rc = int(line[3:])
                o = "\n".join(l for l in o.splitlines() if not l.startswith("RC=")).strip()
                break
        return rc, o, e

    # guard: ключи, ротированные на роутере (sub-rotate.sh), деплой не откатывает
    if "--ignore-rotations" not in flags:
        rot_text, _ = run("cat /etc/sing-box/sub-rotate.state 2>/dev/null")
        ok, router_gen, pulled_gen = rotation_sync.check_fresh(rot_text, "out/rotate-pulled.json")
        is_final = os.path.normcase(os.path.abspath(cfg)) == os.path.normcase(os.path.abspath("out/FINAL/ax3000-config.json"))
        if not ok and is_final and "--no-auto-pull" not in flags and host == HOST:
            # 28.11: каждый деплой упирался в этот guard (поколения 3 и 4) — подтягиваем сами тем же паролем
            # (для второго Core clone-core передаёт его пароль), перечитываем FINAL и проверяем ещё раз
            print(f"[ротация] на роутере поколение {router_gen}, у ноутбука {pulled_gen} — подтягиваю ключи (pull-rotated.py)")
            prc = subprocess.run([sys.executable, os.path.join(HERE, "pull-rotated.py")], cwd=HERE,
                                 env={**os.environ, "ROUTER_PASS": pw})
            if prc.returncode != 0:
                ssh.close()
                sys.exit(f"pull-rotated.py rc={prc.returncode} — деплой остановлен, живой конфиг не тронут")
            raw = open(cfg, "rb").read().replace(b"\r\n", b"\n")
            ok, router_gen, pulled_gen = rotation_sync.check_fresh(rot_text, "out/rotate-pulled.json")
        if not ok:
            ssh.close()
            sys.exit(f"На роутере ротированы ключи (поколение {router_gen}, у ноутбука {pulled_gen}). "
                     "Сначала: python pull-rotated.py — иначе деплой откатит новые ключи. "
                     "Обход: --ignore-rotations")

    # ── живой конфиг: состав пула + детект «ничего не изменилось»
    live_rc, live_raw, _ = run_rc("cat /etc/sing-box/config.json")
    live_pool = []
    live_obj = {}
    try:
        live_obj = json.loads(live_raw)
        ob = find_urltest(live_obj)
        if ob:
            live_pool = [t for t in (ob.get("outbounds") or []) if t]
    except (ValueError, TypeError, AttributeError):
        live_obj = {}
    if keep_pool and (live_rc != 0 or not isinstance(live_obj, dict)
                      or not isinstance(live_obj.get("outbounds"), list)):
        ssh.close()
        sys.exit("Не удалось прочитать живой конфиг. Выкладка остановлена до записи.")

    content = raw
    pool_note = "пул = как в файле (SSOT)"
    if keep_pool and live_pool:
        try:
            new_obj = json.loads(raw.decode("utf-8"))
            tags = set((find_urltest(new_obj) or {}).get("outbounds", []))
            wanted = [t for t in live_pool if t in tags]
            if wanted:
                patched = patch_pool(content.decode("utf-8"), wanted)
                if patched:
                    json.loads(patched)           # гейт: валидный JSON после правки
                    content = patched.encode("utf-8")
                    pool_note = "сохранён живой пул: " + ", ".join(wanted)
        except Exception as e:
            pool_note = "пул не тронут (%s)" % e
    if keep_pool and live_obj:
        candidate = json.loads(content)
        if preserve_live_reserve(candidate, live_obj):
            content = json.dumps(candidate, ensure_ascii=False, indent=2).encode("utf-8")
            pool_note += "; сохранён живой free-auto"
    print("[pool] " + pool_note)

    # Compare settings so formatting changes do not trigger a restart.
    try:
        same = live_rc == 0 and json.loads(content) == live_obj
    except (ValueError, TypeError):
        same = False
    # «всё то же самое» решается ПОСЛЕ синхронизации rule-set'ов (26.11): конфиг может не меняться,
    # а содержимое списков — да (так не перезалился исправленный blocked-subnets)
    rs_changed = [False]

    # ── rule-set'ы split-режима (26.11): локальные файлы → /etc/sing-box/rulesets/ на флеше
    # (flash-оверлей 2,8 МБ!). Три источника, всё идемпотентно (флеш не изнашивается повторами):
    #   format=source        out/FINAL/rulesets/<тег>.json заливается как есть;
    #   format=binary, есть <тег>.srs (готовый upstream) — заливается как есть;
    #   format=binary, есть только <тег>.json — компилируется НА РОУТЕРЕ (там бинарник sing-box);
    #   повторная компиляция только если md5 исходника изменился (метка <тег>.src.md5).
    try:
        cand = json.loads(content.decode("utf-8"))
    except ValueError:
        cand = {}
    rulesets = []
    for rs in (cand.get("route") or {}).get("rule_set", []) or []:
        p = str(rs.get("path", ""))
        if rs.get("type") == "local" and p.startswith(RULESET_REMOTE):
            rulesets.append((str(rs.get("tag")), p, str(rs.get("format", "source"))))
    missing = sorted({t for t, p, f in rulesets
                      if not (os.path.isfile(os.path.join(RULESET_LOCAL, t + ".srs"))
                              or os.path.isfile(os.path.join(RULESET_LOCAL, t + ".json")))})
    if missing:
        ssh.close()
        sys.exit("Нет локальных rule-set'ов: %s\n→ python build-rulesets.py" % ", ".join(missing))

    def push(data, remote, label):  # base64-чанками + md5; ничего не пишет, если файл уже тот же
        md5 = hashlib.md5(data).hexdigest()
        have, _ = run(f"md5sum {remote} 2>/dev/null")
        if md5 in have:
            print(f"[rule-set] {label} уже на месте ({len(data)} B)")
            return
        b64 = base64.b64encode(data).decode()
        run("rm -f /tmp/rs.b64")
        for i in range(0, len(b64), 5460):
            run(f"printf '%s' '{b64[i:i + 5460]}' >> /tmp/rs.b64", timeout=15)
        out, _ = run(f"base64 -d /tmp/rs.b64 > {remote}.new && rm -f /tmp/rs.b64; md5sum {remote}.new")
        if md5 not in out:
            ssh.close()
            sys.exit(f"!! rule-set {label} залился с другой md5 — СТОП, живой конфиг не тронут")
        run(f"mv {remote}.new {remote}")
        print(f"[rule-set] {label} -> {remote} ({len(data)} B)")
        rs_changed[0] = True

    if rulesets:
        run("mkdir -p /etc/sing-box/rulesets")

        def est_kb(tag, fmt):  # сколько займёт на флеше: .srs как есть; компилируемый ~28% от json
            srs = os.path.join(RULESET_LOCAL, tag + ".srs")
            js = os.path.join(RULESET_LOCAL, tag + ".json")
            if fmt == "binary":
                return (os.path.getsize(srs) if os.path.isfile(srs) else os.path.getsize(js) * 28 // 100 + 1024) // 1024
            return os.path.getsize(js) // 1024

        pending = []
        for tag, remote, fmt in rulesets:
            srs = os.path.join(RULESET_LOCAL, tag + ".srs")
            if fmt == "binary" and not os.path.isfile(srs):
                with open(os.path.join(RULESET_LOCAL, tag + ".json"), "rb") as source:
                    digest = hashlib.md5(source.read()).hexdigest()
                marker = remote.rsplit(".", 1)[0] + ".src.md5"
                have, _ = run(f"[ -s {remote} ] && cat {marker} 2>/dev/null")
                if have.strip() == digest:
                    print(f"[rule-set] {tag} уже скомпилирован из этого исходника")
                    continue
            pending.append((tag, remote, fmt))

        _, free_raw, _ = run_rc("df -k /etc | awk 'NR==2{print $4}'")
        free_kb = int(free_raw.strip() or 0)
        need_kb = sum(est_kb(t, f) for t, p, f in pending)
        print(f"[rule-set] файлов {len(rulesets)}, нужно ~{need_kb} КБ, свободно на флеше {free_kb} КБ")
        if free_kb < need_kb + 150:
            ssh.close()
            sys.exit("Мало флеша: почисти старые бэкапы в /etc/sing-box (config.json.bak-*) и повтори.")
        for tag, remote, fmt in pending:
            # Файлы, которые ведёт роутер, деплой не затирает: learned-* — sb-learn (учит и
            # забывает сам, 27.11). Заливаем только заглушку, если файла ещё нет.
            owner = router_owned_owner(tag)
            if owner:
                have, _ = run(f"[ -s {remote} ] && echo present")
                if "present" in have:
                    print(f"[rule-set] {tag} ведёт роутер ({owner}) — не трогаю")
                    continue
            srs = os.path.join(RULESET_LOCAL, tag + ".srs")
            js = os.path.join(RULESET_LOCAL, tag + ".json")
            if fmt == "source" or os.path.isfile(srs):
                push(open(srs if fmt == "binary" else js, "rb").read(), remote, tag)
                continue
            data = open(js, "rb").read()
            md5 = hashlib.md5(data).hexdigest()
            marker = remote.rsplit(".", 1)[0] + ".src.md5"
            push(data, f"/tmp/{tag}.json", tag + " (исходник)")
            # ядро = то, которым реально работает (1.14 из /tmp), иначе прошивочный; вывод — вместе с stderr
            rc, out, _e = run_rc(f"SB=/tmp/sing-box; [ -x $SB ] || SB=sing-box; "
                                 f"$SB rule-set compile --output {remote}.new /tmp/{tag}.json 2>&1 "
                                 f"&& [ -s {remote}.new ] && echo COMPILED")
            run(f"rm -f /tmp/{tag}.json")
            if rc != 0 or "COMPILED" not in out:
                ssh.close()
                sys.exit(f"!! компиляция rule-set {tag} на роутере провалилась:\n{out}\n живой конфиг не тронут")
            run(f"mv {remote}.new {remote}; echo {md5} > {marker}")
            o, _ = run(f"wc -c {remote}")
            print(f"[rule-set] {tag} скомпилирован -> {remote} ({o.split()[0]} B)")
            rs_changed[0] = True

    if same and not force and not rs_changed[0]:
        print("\nКонфиг и rule-set'ы идентичны живым, перезапуск не нужен.")
        ssh.close()
        return 0

    # 1. бэкап живого
    stamp = time.strftime("%Y%m%d-%H%M")
    o, _ = run(f"cp /etc/sing-box/config.json /etc/sing-box/config.json.bak-{stamp} && wc -c /etc/sing-box/config.json.bak-{stamp}")
    print(f"[1/6] бэкап: config.json.bak-{stamp}\n{o}\n")

    # 2. заливка чанками в .dec
    b64 = base64.b64encode(content).decode()
    run("rm -f /tmp/dep.b64")
    for i in range(0, len(b64), 5460):
        run(f"printf '%s' '{b64[i:i+5460]}' >> /tmp/dep.b64", timeout=15)
    rc, o, e = run_rc("base64 -d /tmp/dep.b64 > /etc/sing-box/config.json.dec && rm -f /tmp/dep.b64")
    if rc != 0:
        print("!! заливка не удалась:", o or e)
        ssh.close(); sys.exit(1)
    o, _ = run("wc -c /etc/sing-box/config.json.dec")
    print(f"[2/6] залит .dec: {o} (локально {len(content)} B)\n")

    # 3. sing-box check — ГЕЙТ (ядро = то, которым реально работает: /tmp/sing-box 1.14 если залит)
    rc, o, e = run_rc("[ -x /tmp/sing-box ] && /tmp/sing-box check -c /etc/sing-box/config.json.dec"
                      " || sing-box check -c /etc/sing-box/config.json.dec", timeout=60)
    if rc != 0:
        print("!! sing-box check ПРОВАЛЕН — конфиг НЕ применён (живой config.json не тронут):")
        print(o or e)
        ssh.close(); sys.exit(1)
    print("[3/6] sing-box check: OK\n")

    # 3b. Страховка «после ребута»: пока /tmp/sing-box (1.14) не восстановлен, init.d стартует
    #     прошивочный 1.12 с конфигом без блока experimental (/tmp/config-legacy.json). Проверяем
    #     конфиг, вырезанный тем же awk, — прошивочным бинарником: после ребута сеть должна подняться.
    legacy_cmd = (
        r'''awk '/^  "experimental": \{$/ { skip=1 } skip && /^  \},?$/ { skip=0; next } skip { next } { print }' '''
        "/etc/sing-box/config.json.dec > /tmp/dep-legacy.json"
        " && /usr/bin/sing-box check -c /tmp/dep-legacy.json; r=$?; rm -f /tmp/dep-legacy.json; (exit $r)")
    rc_l, o_l, _e = run_rc(legacy_cmd, timeout=60)
    if rc_l != 0:
        print("!! sing-box check ПРОШИВОЧНЫМ 1.12 ПРОВАЛЕН — после ребута сеть не поднялась бы.")
        print("   конфиг НЕ применён (живой config.json не тронут):")
        print(o_l[:1500])
        ssh.close()
        sys.exit(1)
    print("      и прошивочным 1.12 (вариант после ребута): OK\n")

    # 4. применение + рестарт
    run("mv /etc/sing-box/config.json.dec /etc/sing-box/config.json")
    run("/etc/init.d/sing-box stop; sleep 2; /etc/init.d/sing-box start", timeout=40)
    print("[4/6] применён, sing-box перезапущен\n")

    def listeners():
        o, _ = run("netstat -tln 2>/dev/null | grep -E ':7878|:5335'")
        return (o or ""), (":7878" in o and "5335" in o)

    # OOM-защита основного sing-box (инцидент 20.11): без неё Linux OOM-killer
    # выбирает самый крупный процесс — боевой sing-box (41 МБ RSS) — и у
    # пользователя пропадает интернет. Ставим -1000 сразу после рестарта.
    try:
        run("for p in $(pidof sing-box 2>/dev/null); do echo -1000 > /proc/$p/oom_score_adj 2>/dev/null; done", timeout=15)
        print("[oom] основной sing-box защищён от OOM-killer (oom_score_adj=-1000)")
    except Exception:
        pass

    # 5. верификация с АВТООТКАТОМ (инцидент 26.11 19:50: `check` прошёл, а на `run` ядро упало —
    #     check не читает rule-set'ы и не стартует DNS-транспорты; nft редиректил весь LAN в пустой
    #     порт, сеть лежала, пока владелец не откатил руками). Теперь: слушателей нет 30 с → сами
    #     возвращаем бэкап и поднимаем; стране не нужно ждать человека.
    o, ok = listeners()
    for _ in range(6):
        if ok:
            break
        time.sleep(5)
        o, ok = listeners()
    if not ok:
        err, _ = run("logread | grep -i sing-box | grep -iE 'FATAL|panic|ERROR' | tail -6 | cut -c1-300")
        print("!! СЛУШАТЕЛЕЙ НЕТ после рестарта — АВТООТКАТ на config.json.bak-" + stamp)
        print("   ошибка нового конфига (из лога):\n" + (err or "   (в логе пусто)"))
        run(f"cp /etc/sing-box/config.json.bak-{stamp} /etc/sing-box/config.json")
        run("/etc/init.d/sing-box stop; sleep 2; /etc/init.d/sing-box start", timeout=40)
        try:
            run("for p in $(pidof sing-box 2>/dev/null); do echo -1000 > /proc/$p/oom_score_adj 2>/dev/null; done", timeout=15)
        except Exception:
            pass
        o, ok = listeners()
        for _ in range(6):
            if ok:
                break
            time.sleep(5)
            o, ok = listeners()
        print("[5/6] верификация ПОСЛЕ отката:\n" + (o or "(пусто!)"))
        print("ОТКАТ ВЫПОЛНЕН: " + ("рабочий конфиг восстановлен, сеть на месте" if ok
                                   else "!! И ПОСЛЕ ОТКАТА СЛУШАТЕЛЕЙ НЕТ — смотри logread | grep sing-box"))
        ssh.close()
        sys.exit(1)
    print("[5/6] верификация:\n" + (o or "(пусто!)"))
    log, _ = run("logread | grep sing-box | tail -3")
    print("\nлог-хвост:\n" + log)
    print("\nДЕПЛОЙ ОК: слушатели на месте")

    # 6. governor по запросу — привести пул в порядок сразу, не дожидаясь крона
    if with_governor:
        run("sh /opt/etc/subhub-pool", timeout=180)
        g, _ = run("tail -4 /opt/var/log/subhub/subhub.log")
        print("\n[6/6] governor после деплоя:\n" + (g or "(лог пуст)"))

    ssh.close()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
