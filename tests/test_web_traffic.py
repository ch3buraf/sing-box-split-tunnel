"""Тесты web_traffic.py — без сети и без роутера: фикстурные снимки /connections."""
import base64
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "web_traffic", Path(__file__).resolve().parent.parent / "web_traffic.py")
wt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wt)

RULE_TDEF = "rule_set=tunnel-default => route(proxy)"
RULE_MERGED = "rule_set=[ru-blocked up-ai up-telegram user-tunnel learned-tunnel] => route(proxy)"
RULE_RU = "domain_suffix=[.ru .su vk.com...] => route(direct)"
RULE_LISTS_DIRECT = "rule_set=[user-direct learned-direct] => route(direct)"
C1, C2 = "192.168.1.10", "192.168.1.20"


def conn(cid, client, host, chains, rule, down=0, up=0):
    return {"id": cid, "metadata": {"sourceIP": client, "host": host, "destinationIP": "203.0.113.5",
                                    "sourcePort": "40000", "network": "tcp", "type": "redirect/redir-in"},
            "chains": chains, "rule": rule, "start": "2026-12-16T20:00:00+03:00",
            "upload": up, "download": down}


def raw(*conns):
    import json
    return 'x-prefix\n{"connections":' + json.dumps(list(conns)) + ',"downloadTotal":5,"memory":1,"uploadTotal":2}'


def flow(snapshot, host):
    return next(f for f in snapshot["flows"] if f["h"] == host)


def client(snapshot, ip):
    return next(c for c in snapshot["clients"] if c["ip"] == ip)


# ── разбор снимка ──

def test_parse_connections_single_line_and_garbage():
    assert len(wt.parse_connections(raw(conn("a", C1, "ya.ru", ["direct"], RULE_RU)))) == 1
    assert wt.parse_connections("") is None
    assert wt.parse_connections("garbage without json") is None
    assert wt.parse_connections('{"downloadTotal":1}') is None            # нет connections
    assert wt.parse_connections('{"connections":') is None                # битый JSON
    assert wt.parse_connections('{"connections": null}') is None          # не список


def test_parse_connections_empty_list_is_valid_snapshot():
    assert wt.parse_connections('{"connections":[],"downloadTotal":0}') == []


# ── маршрут и причина ──

def test_route_of():
    assert wt.route_of(conn("a", C1, "x", ["direct"], "final")) == ("direct", "direct")
    assert wt.route_of(conn("a", C1, "x", ["pay-prova-FR-sb", "proxy"], RULE_TDEF)) == ("tunnel", "pay-prova-FR-sb")
    assert wt.route_of(conn("a", C1, "x", [], "final")) == ("tunnel", "?")


def test_reason_of_matrix():
    assert wt.reason_of("final")[0] == "final"
    assert wt.reason_of("")[0] == "final"
    k, why, mv = wt.reason_of(RULE_TDEF)
    assert (k, mv) == ("tunnel-default", "to-direct")
    assert "вне списков" in why
    k, _, mv = wt.reason_of(RULE_MERGED)
    assert (k, mv) == ("lists", None) and "ru-blocked" in wt.reason_of(RULE_MERGED)[1]
    assert wt.reason_of(RULE_RU)[:2] == ("ru-direct", wt.reason_of(RULE_RU)[1])
    assert wt.reason_of(RULE_LISTS_DIRECT)[0] == "user-direct"
    assert wt.reason_of("rule_set=user-tunnel => route(proxy)")[2] is None
    assert wt.reason_of("rule_set=learned-tunnel => route(proxy)")[0] == "learned"
    assert wt.reason_of("rule_set=geoip-direct => route(direct)")[0] == "geoip"
    assert wt.reason_of("rule_set=[blocked-subnets learned-tunnel-ip] => route(proxy)")[0] == "ip-list"
    assert wt.reason_of("rule_set=ru-blocked => route(proxy)")[:2] == ("block-list", "список ru-blocked")
    assert wt.reason_of("something odd")[:2] == ("other", "something odd")


def test_reason_of_never_offers_lists_or_owner_choice():
    for rule in (RULE_MERGED, RULE_RU, RULE_LISTS_DIRECT, "rule_set=user-tunnel => route(proxy)",
                 "rule_set=learned-tunnel => route(proxy)", "rule_set=ru-blocked => route(proxy)"):
        assert wt.reason_of(rule)[2] is None, rule


# ── книга: новые, байты, скорость ──

def test_book_new_bytes_and_speed():
    book = wt.TrafficBook()
    t0 = 1_000_000.0
    book.update([conn("a", C1, "example.com", ["direct"], RULE_RU)], now=t0)
    s = book.snapshot()
    assert flow(s, "example.com")["new"] == 1 and flow(s, "example.com")["bytes"] == 0
    assert flow(s, "example.com")["bps"] == 0.0            # первый снимок скорости не даёт
    book.update([conn("a", C1, "example.com", ["direct"], RULE_RU, down=1000, up=240)], now=t0 + 5)
    s = book.snapshot()
    f = flow(s, "example.com")
    assert f["new"] == 1 and f["bytes"] == 1240
    assert abs(f["bps"] - 248.0) < 1e-6
    c = client(s, C1)
    assert (c["now"], c["direct"], c["bytes"]) == (1, 1, 1240)
    assert s["totals"]["bytes"] == 1240 and s["buckets"] == 2


def test_book_same_host_two_clients_two_routes():
    book = wt.TrafficBook()
    t0 = 2_000_000.0
    a = conn("a", C1, "youtube.com", ["pay-prova-FR-sb", "proxy"], RULE_TDEF)
    b = conn("b", C2, "youtube.com", ["direct"], "final")
    book.update([a, b], now=t0)
    book.update([a, b], now=t0 + 5)
    s = book.snapshot()
    rows = {(f["c"], f["r"]): f for f in s["flows"] if f["h"] == "youtube.com"}
    assert set(rows) == {(C1, "tunnel"), (C2, "direct")}
    assert rows[(C1, "tunnel")]["e"] == "pay-prova-FR-sb" and rows[(C1, "tunnel")]["why"]
    assert s["totals"]["tunnel"] == 1 and s["totals"]["direct"] == 1
    assert {c["ip"] for c in s["clients"]} == {C1, C2}


def test_book_zero_on_close_and_hang():
    book = wt.TrafficBook()
    t0 = 3_000_000.0
    z = conn("z", C1, "dead.example", ["direct"], "final")
    h = conn("h", C1, "slow.example", ["direct"], "final")
    book.update([z, h], now=t0)
    for i in range(1, wt.HANG_UPDATES):
        book.update([h], now=t0 + 5 * i)                  # z исчезло с нулём байт
    s = book.snapshot()
    assert flow(s, "dead.example")["zero"] == 1 and flow(s, "dead.example")["n"] == 0
    assert flow(s, "slow.example")["hang"] == 1
    assert client(s, C1)["zero"] == 1 and client(s, C1)["hang"] == 1
    book.update([conn("z2", C1, "dead.example", ["direct"], "final", down=10)], now=t0 + 100)
    book.update([], now=t0 + 105)                          # было 10 байт — не «пустое»
    assert flow(book.snapshot(), "dead.example")["zero"] == 1


def test_book_window_expiry():
    book = wt.TrafficBook(window_s=10)
    t0 = 4_000_000.0
    book.update([conn("a", C1, "example.com", ["direct"], "final")], now=t0)
    book.update([conn("b", C1, "example.com", ["direct"], "final")], now=t0 + 20)
    s = book.snapshot()
    assert s["buckets"] == 1 and s["window_s"] == 10
    assert s["totals"]["new"] == 1                          # только вторая корзина в окне


def test_book_gap_no_delta_and_no_false_new():
    book = wt.TrafficBook()
    t0 = 5_000_000.0
    a = conn("a", C1, "example.com", ["direct"], "final")
    book.update([a], now=t0)
    book.gap()                                              # снимок потерян
    book.update([conn("a", C1, "example.com", ["direct"], "final", down=5000),
                 conn("n", C1, "new.example", ["direct"], "final")], now=t0 + 60)
    s = book.snapshot()
    assert flow(s, "example.com")["new"] == 1 and flow(s, "example.com")["bytes"] == 0
    assert flow(s, "example.com")["bps"] == 0.0
    assert flow(s, "new.example")["new"] == 1
    book.reset()
    assert book.snapshot()["flows"] == []


def test_book_counter_reset_is_not_negative_bytes():
    book = wt.TrafficBook()
    t0 = 6_000_000.0
    book.update([conn("a", C1, "example.com", ["direct"], "final", down=900)], now=t0)
    book.update([conn("a", C1, "example.com", ["direct"], "final", down=10)], now=t0 + 5)
    assert flow(book.snapshot(), "example.com")["bytes"] == 0


# ── кандидаты и метки ──

def test_candidates_to_direct_and_to_tunnel():
    book = wt.TrafficBook()
    t0 = 7_000_000.0
    tdef = conn("a", C1, "wiki.example", ["pay-prova-FR-sb", "proxy"], RULE_TDEF)
    merged = conn("b", C1, "blocked.example", ["pay-prova-FR-sb", "proxy"], RULE_MERGED)
    direct = conn("c", C2, "silent.example", ["direct"], "final")
    direct2 = conn("c2", C2, "silent.example", ["direct"], "final")
    book.update([tdef, merged, direct, direct2], now=t0)
    book.update([conn("a", C1, "wiki.example", ["pay-prova-FR-sb", "proxy"], RULE_TDEF, down=300),
                 merged], now=t0 + 5)                      # оба direct ушли с нулём
    book.update([], now=t0 + 10)
    s = book.snapshot()
    assert [a["h"] for a in s["cand"]["to_direct"]] == ["wiki.example"]
    assert s["cand"]["to_direct"][0]["bytes"] == 300
    assert [a["h"] for a in s["cand"]["to_tunnel"]] == ["silent.example"]
    assert s["cand"]["to_tunnel"][0]["zero"] == 2 and s["cand"]["to_tunnel"][0]["clients"] == [C2]


def test_client_flag_many_empty_only_with_share():
    book = wt.TrafficBook()
    t0 = 8_000_000.0
    for i in range(wt.CLIENT_ZERO_MIN):
        book.update([conn("z%d" % i, C1, "h%d.example" % i, ["direct"], "final")], now=t0 + 4 * i)
        book.update([], now=t0 + 4 * i + 2)
    s = book.snapshot()
    assert client(s, C1)["flag"] and client(s, C1)["zero"] == wt.CLIENT_ZERO_MIN
    book.update([conn("ok%d" % i, C1, "ok%d.example" % i, ["direct"], "final", down=100)
                 for i in range(wt.CLIENT_ZERO_MIN * 3)], now=t0 + 1000)
    assert not client(book.snapshot(), C1)["flag"]          # пустых стало меньше половины новых


def test_snapshot_names_from_dhcp():
    book = wt.TrafficBook()
    book.update([conn("a", C1, "example.com", ["direct"], RULE_RU)])
    s = book.snapshot(names={C1: "tv"})
    assert client(s, C1)["name"] == "tv"
    assert s["totals"]["now"] == 1


def test_tun_client_is_named_not_flagged():
    """172.18.x — это tun-интерфейс роутера (голос Discord), а не устройство: получает имя и не мечтается."""
    book = wt.TrafficBook()
    t0 = 11_000_000.0
    for i in range(wt.CLIENT_ZERO_MIN):
        book.update([conn("z%d" % i, "172.18.0.1", "h%d.example" % i, ["direct"], "final")], now=t0 + 4 * i)
        book.update([], now=t0 + 4 * i + 2)
    c = client(book.snapshot(), "172.18.0.1")
    assert c["name"] == "Голос UDP (тоннель)" and c["flag"] is False


# ── DHCP и офлайн-проверка списков ──

def test_parse_leases():
    text = ("0 aa:bb:cc:dd:ee:ff 192.168.1.140 tv-live *\n"
            "1700000000 aa:cc:00:11:22:33 192.168.1.141 *\nbad line\n")
    assert wt.parse_leases(text) == {"192.168.1.140": "tv-live"}
    assert wt.parse_leases(None) == {}


def test_parse_rule_files():
    good = base64.b64encode(b"rule-set-bytes").decode()
    out = "@@@up-telegram.srs\n" + good[:20] + "\n" + good[20:] + "\n@@@bad.srs\n%%%notbase64%%%\n"
    files = wt.parse_rule_files(out)
    assert files == {"up-telegram.srs": b"rule-set-bytes"}


def test_sb_match_reads_stderr_and_requires_match(monkeypatch):
    """1.14.4: match читает только json и пишет результат в stderr; пусто = нет совпадения."""
    class R:
        def __init__(self, rc, out, err):
            self.returncode, self.stdout, self.stderr = rc, out, err
    monkeypatch.setattr(wt.subprocess, "run", lambda cmd, **kw: R(0, "", "match rules.[0]: domain_suffix=[x.com]"))
    assert wt._sb_match("sb", "p.json", "x.com") == "match rules.[0]: domain_suffix=[x.com]"
    monkeypatch.setattr(wt.subprocess, "run", lambda cmd, **kw: R(0, "", ""))
    assert wt._sb_match("sb", "p.json", "ya.ru") is None
    monkeypatch.setattr(wt.subprocess, "run", lambda cmd, **kw: R(1, "", "FATAL read rule-set"))
    assert wt._sb_match("sb", "p.json", "q") is None
    monkeypatch.setattr(wt.subprocess, "run", lambda cmd, **kw: (_ for _ in ()).throw(OSError("no exe")))
    assert wt._sb_match("sb", "p.json", "q") is None


def test_rulesets_match_with_mocks(tmp_path):
    (tmp_path / "out" / "sing-box-1.14.4-windows").mkdir(parents=True)
    (tmp_path / "out" / "sing-box-1.14.4-windows" / "sing-box.exe").write_bytes(b"stub")
    blob = base64.b64encode(b"x").decode()
    calls = {"run": 0}

    def run(cmd, timeout=25):
        calls["run"] += 1
        return ("@@@up-x.srs\n" + blob + "\n@@@tunnel-default.json\n" + blob +
                "\n@@@x.meta.json\n" + blob + "\n@@@broken.srs\n" + blob + "\n")

    seen, decompiled = [], []

    def decompiler(sb, src):
        decompiled.append(Path(src).name)
        if "broken" in src:
            return None                      # не декомпилировался — такого списка нет
        dst = src[:-4] + ".json"
        Path(dst).write_text("{}", encoding="utf-8")
        return dst

    def matcher(sb, path, query):
        seen.append(Path(path).name)
        return None if "tunnel" in path else "match rules.[0]: domain_suffix=[x.com]"

    rs = wt.RuleSets(run, str(tmp_path), matcher=matcher, decompiler=decompiler)
    res = rs.match("x.com")
    assert calls["run"] == 1
    assert res["sets"] == [{"name": "up-x", "rule": "match rules.[0]: domain_suffix=[x.com]"}]
    assert res["error"] == "" and res["age_s"] >= 0
    assert sorted(decompiled) == ["broken.srs", "up-x.srs"]        # srs → json, json не трогаем
    assert sorted(seen) == ["tunnel-default.json", "up-x.json"]    # .meta.json не список, битый srs отброшен
    assert rs.match("X.COM")["sets"] and calls["run"] == 1          # кэш по запросу, файлы не перечитаны
    assert rs.match("bad query; drop")["error"]
    assert "нет локального" in wt.RuleSets(run, str(tmp_path / "nope"), matcher=matcher).match("x.com")["error"]


def test_rulesets_reports_ssh_failure():
    def run(cmd, timeout=25):
        raise OSError("ssh is down")
    rs = wt.RuleSets(run, str(Path(__file__).resolve().parent.parent))
    if not Path(rs._sb).is_file():
        return                                                    # бинарря нет — путь «нет sing-box» уже проверен
    res = rs.match("x.com")
    assert res["sets"] == [] and "ssh is down" in res["error"]


# ── простой язык, статус потока и слой правил (16.12) ──

def test_explain_is_plain_and_marks_unresolved():
    cases = {  # (kind, route, why) -> (подпись, окончательная ли фраза)
        ("final", "direct", "вне списков → напрямую (final)"): ("по умолчанию", True),
        ("tunnel-default", "tunnel", "тоннель по умолчанию: домен вне списков"): ("по умолчанию: зарубежный", True),
        ("ru-direct", "direct", "национальные домены (.ru, .su) — напрямую"): ("российский домен", True),
        ("geoip", "direct", "GeoIP: адрес в своей зоне"): ("сервер в России", True),
        ("user-tunnel", "tunnel", "список владельца — всегда в тоннель"): ("из вашего списка", True),
        ("user-direct", "direct", "список владельца — всегда напрямую"): ("из вашего списка", True),
        ("learned", "tunnel", "выучено автоматически: в тоннель (напрямую зависало)"): ("роутер научился", True),
        ("learned", "direct", "выучено автоматически: напрямую"): ("роутер проверил", True),
        ("ip-list", "tunnel", "IP-подсеть: blocked-subnets"): ("заблокирован", True),
        ("block-list", "tunnel", "список discord-voice-subnets"): ("голос Discord", True),
        ("lists", "tunnel", "несколько списков (ru-blocked…)"): ("по списку блокировки", False),
        ("user-direct", "direct", "список владельца или выучено — напрямую"): ("ваш список или роутер", False),
        ("ip-list", "tunnel", "IP-подсеть: blocked-subnets, learned-tunnel-ip"): ("по адресу сервера", False),
        ("other", "direct", "domain_suffix=[steampowered.com …] => route(direct)"): ("по отдельному правилу", True),
    }
    for (kind, route, why), (short, exact) in cases.items():
        e = wt.explain(kind, route, why)
        assert e["short"] == short and e["exact"] is exact, (kind, e)
        assert e["text"].startswith("В тоннеле" if route == "tunnel" else "Напрямую"), e
        assert "rule_set" not in e["text"] and "=>" not in e["text"] and len(e["short"]) <= 27, e   # техника — только в tech
        assert e["tech"] == why


def test_explain_sets_picks_the_external_reason_first():
    e = wt.explain_sets(True, ["user-tunnel", "up-youtube"])
    assert e["short"] == "в России не работает" and "YouTube" in e["text"]
    e = wt.explain_sets(True, ["up-openai", "ru-blocked"])
    assert e["short"] == "заблокирован" and "заблокированные в России сайты" in e["text"]
    assert wt.explain_sets(True, ["user-tunnel"])["short"] == "из вашего списка"
    assert wt.explain_sets(True, ["learned-tunnel"])["short"] == "роутер научился"
    assert wt.explain_sets(True, ["tunnel-default"])["short"] == "по умолчанию: зарубежный"
    assert wt.explain_sets(False, ["geoip-direct"])["short"] == "сервер в России"
    assert wt.explain_sets(False, ["learned-direct"])["short"] == "роутер проверил"
    assert wt.explain_sets(False, [])["short"] == "нет в списках"
    lost = wt.explain_sets(True, [])
    assert lost["exact"] is False and "не удалось" in lost["text"]
    unknown = wt.explain_sets(True, ["some-new-list"])
    assert unknown["exact"] and "some-new-list" in unknown["text"]          # незнакомый список не роняет объяснение
    assert wt.list_info("up-openai") == ("ChatGPT и OpenAI", "service") and wt.list_info("ru-blocked")[1] == "blocked"


def test_status_of():
    assert wt.status_of(100, 0, 0, 0) == "ok"            # были байты за период
    assert wt.status_of(0, 1, 0, 0) == "ok"              # живое соединение, которое приносит данные
    assert wt.status_of(0, 0, 2, 0) == "bad"             # закрылись, не передав ни байта
    assert wt.status_of(0, 0, 0, 1) == "bad"             # зависло
    assert wt.status_of(100, 0, 1, 0) == "mixed"
    assert wt.status_of(0, 0, 0, 0) == "new"             # только открылось, данных ещё не было


def test_rule_of_names_the_deciding_rule():
    r = wt.rule_of("tunnel-default", "tunnel", "x")
    assert (r["key"], r["title"], r["tag"], r["owner"]) == ("tunnel-default", "По умолчанию: зарубежный", "tunnel-default", "owner")
    assert wt.rule_of("ru-direct", "direct", "x")["tag"] is None                 # правило конфига, а не список
    assert wt.rule_of("ru-direct", "direct", "x")["sub"] == ".ru, .su, vk.com и другие"
    assert wt.rule_of("lists", "tunnel", "x")["key"] == "k:lists"                # слитая строка rule: уточняется
    lead = wt.rule_of("lists", "tunnel", "x", "up-youtube")
    assert (lead["key"], lead["title"], lead["sub"], lead["tag"]) == ("up", "Заблокированные сервисы", "up-youtube", "up-youtube")
    assert wt.rule_of("learned", "direct", "выучено автоматически: напрямую")["key"] == "learned-direct"
    assert wt.rule_of("user-direct", "direct", "список владельца или выучено — напрямую")["key"] == "k:ud"
    assert wt.rule_of("other", "direct", "domain_suffix=[x]")["owner"] == "config"
    assert wt.rule_of("final", "tunnel", "final")["key"] == "k:tunnel-final"
    assert wt.LISTS_EDITABLE == ("user-tunnel", "user-direct")


def test_snapshot_has_status_recent_and_plain():
    book = wt.TrafficBook()
    t0 = 9_000_000.0
    good = conn("g", C1, "ok.example", ["direct"], "final")
    dead = conn("d", C1, "dead.example", ["direct"], "final")
    book.update([good, dead], now=t0)
    book.update([dict(good, download=5000), conn("h", C1, "slow.example", ["direct"], "final")], now=t0 + 5)
    f = {x["h"]: x for x in book.snapshot()["flows"]}
    assert f["ok.example"]["st"] == "ok" and f["ok.example"]["live"] == 1 and f["ok.example"]["bytes"] == 5000
    assert f["dead.example"]["st"] == "bad" and f["dead.example"]["zero"] == 1 and f["dead.example"]["live"] == 0
    assert f["slow.example"]["st"] == "new"
    assert f["ok.example"]["age"] is not None and f["ok.example"]["age"] <= 10    # видели только что
    assert f["ok.example"]["short"] == "по умолчанию" and f["ok.example"]["text"].startswith("Напрямую по умолчанию")
    assert f["ok.example"]["rule"]["key"] == "final" and f["ok.example"]["exact"] is True
    s = book.snapshot()
    assert (s["totals"]["recent"], s["totals"]["bytes"], s["totals"]["recent_direct"]) == (5000, 5000, 5000)
    assert s["clients"][0]["recent"] == 5000
    book.update([dict(good, download=5000)], now=t0 + 125)            # за минуту уже ничего, за окно — осталось
    s = book.snapshot()
    assert (s["totals"]["bytes"], s["totals"]["recent"]) == (5000, 0)


def test_book_long_ranges_accumulate_and_expire():
    """Минутная сводка: час/6ч/сутки считаются по ней; старше суток — выпадает из «за сутки»."""
    book = wt.TrafficBook()
    t0 = 12_000_000.0
    for i in range(13):                     # 13 снимков по 5 с: минута сменится, окно 10 мин копится
        book.update([conn("a", C1, "example.com", ["direct"], "final", down=100 * i)], now=t0 + 5 * i)
    s = book.snapshot()
    f = flow(s, "example.com")
    assert f["h1"] == f["h6"] == f["d1"] == f["bytes"]           # всё накопленное моложе часа
    assert s["totals"]["d1"] == f["bytes"] and s["span_s"] >= 55
    book.update([conn("b", C1, "old.example", ["direct"], "final")], now=t0 + 30 * 3600)
    book.update([conn("b", C1, "old.example", ["direct"], "final", down=10)], now=t0 + 30 * 3600 + 5)
    s2 = book.snapshot()
    assert flow(s2, "old.example")["d1"] == 10                   # свежий поток виден во всех диапазонах
    assert flow(s2, "old.example")["h1"] == 10
    gone = [x for x in s2["flows"] if x["h"] == "example.com"]   # старше часа и старше суток — пусто
    assert not gone or all(x["h1"] == 0 and x["d1"] == 0 for x in gone)
    assert s2["totals"]["d1"] == 10


def test_match_many_reads_lists_once_and_shares_cache(tmp_path):
    (tmp_path / "out" / "sing-box-1.14.4-windows").mkdir(parents=True)
    (tmp_path / "out" / "sing-box-1.14.4-windows" / "sing-box.exe").write_bytes(b"stub")
    blob, calls, seen = base64.b64encode(b"x").decode(), {"run": 0}, []

    def run(cmd, timeout=25):
        calls["run"] += 1
        return "@@@up-x.srs\n" + blob + "\n@@@tunnel-default.json\n" + blob + "\n"

    def decompiler(sb, src):
        dst = src[:-4] + ".json"
        Path(dst).write_text("{}", encoding="utf-8")
        return dst

    def matcher(sb, path, query):
        seen.append(Path(path).name)
        return None if ("tunnel" in path or query != "x.com") else "match rules.[0]: domain_suffix=[x.com]"

    rs = wt.RuleSets(run, str(tmp_path), matcher=matcher, decompiler=decompiler)
    res = rs.match_many(["x.com", "ya.ru", "X.COM"])
    assert calls["run"] == 1 and sorted(res) == ["x.com", "ya.ru"]       # нормализует и убирает повторы
    assert res["x.com"]["sets"] and res["ya.ru"]["sets"] == [] and res["x.com"]["age_s"] >= 0
    assert len(seen) == 4 and calls["run"] == 1                          # два запроса × два списка, списки читаны один раз
    assert rs.match("x.com") == res["x.com"] and calls["run"] == 1       # одиночный запрос пользуется тем же кэшем
    bad = rs.match_many(["bad query; drop"])
    assert list(bad) == ["bad query; drop"] and bad["bad query; drop"]["error"] == "введите домен или IP"
    assert rs.match_many([]) == {}


def test_match_many_reports_ssh_failure():
    def run(cmd, timeout=25):
        raise OSError("ssh is down")
    rs = wt.RuleSets(run, str(Path(__file__).resolve().parent.parent))
    if not Path(rs._sb).is_file():
        return
    res = rs.match_many(["a.com", "b.com"])
    assert all(v["sets"] == [] and "ssh is down" in v["error"] for v in res.values())
