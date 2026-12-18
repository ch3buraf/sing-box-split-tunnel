"""Тесты web-board.py — без сети: фикстурный вывод сборного sh-скрипта."""
import importlib.util
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from itertools import chain, repeat
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "web_board", Path(__file__).resolve().parent.parent / "web-board.py")
wb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wb)


def msk_in(seconds):
    dt = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    return dt.astimezone(wb.TZ_MSK).strftime("%Y-%m-%d %H:%M:%S")


FIXTURE = f'''###SYS###
{int(time.time())}
avail_kb=45092
swapfree_kb=16016
tmp_pct=89
flash_kb=948
load1=1.10
load5=0.90
uptime_s=390123
###SB###
sbpid=10459
oom=-1000
listeners=4
xray_n=1
orphans=0
tunnel=200
direct_ya=302
nft_tables=2
dns_ru=3
dns_foreign=2
sbver=sing-box 1.14.4
sel=pay-prova-LT-sb
auto_now=pay-prova-LT-sb
free_now=free-verified-socks-US
###POOL###
umember pay-provc-DE auto
umember pay-prova-LT-sb auto
umember pay-prova-SE-sb auto
umember free-verified-socks-US free-auto
score pay-provc-DE 4 220
score pay-prova-LT-sb 4 412
cooldown pay-provc-DE
manpin pay-prova-LT-sb
learn_mode=apply
###TAGIP###
tagip pay-provc-DE 84.17.52.3
tagip pay-prova-SE-sb 84.32.154.88
###TIMERS###
fb_age=12
learn_age=64
last_pool_ts={msk_in(-120)}
last_rotate_ts={msk_in(-7000)}
matrix_last=2026-12-01 20:55 TCP-OK из 27:
web_actions=3
###DIAL###
   7 dial tcp 84.32.154.88
   2 dial tcp 84.17.52.3
###VOICE###
udp      17 299 src=192.168.1.164 dst=104.29.136.213 sport=50420 dport=19330 packets=30703 bytes=2961480 [ASSURED] mark=0 use=1
udp      17 299 src=192.168.1.164 dst=104.29.142.113 sport=52171 dport=19333 packets=18808 bytes=5158673 [ASSURED] mark=0 use=1
###FEED###
2026-12-01 20:57:03 [POOL] API-DEGRADED: pay-prova-SE-sb (таймауты 6 за 360с)
2026-12-01 21:00:21 [POOL] API-SWITCH: pay-prova-FR-sb -> LT
###CNT24###
switch=9
degraded=9
hold=1
speed=2
storm=3
restart=0
oom=0
learn=4
rotate=2
emerg=0
###END###
###MEM###
MemTotal=241388kB
MemFree=28264kB
MemAvailable=37280kB
SwapTotal=119804kB
SwapFree=106236kB
Shmem=62832kB
SUnreclaim=43456kB
zram_orig=13611008
zram_compr=7797983
zram_ram=8650752
tmpfs_used_kb=72176
proc 27784 68632 34872 33756 sing-box
proc 6687 27156 3692 23460 xray
proc 100 1232 140 0 subhub-pool
proc 101 1296 140 0 subhub-pool
proc 102 752 72 0 logread
'''


def test_collect_sections():
    d = wb.collect(lambda cmd, **kw: FIXTURE)
    assert d["pool"] == ["pay-provc-DE", "pay-prova-LT-sb", "pay-prova-SE-sb"]
    assert d["scores"]["pay-provc-DE"] == "4 220"
    assert d["pins"]["manpin"] == "pay-prova-LT-sb"
    assert d["cooldowns"] == ["pay-provc-DE"]
    assert d["tag_ip"]["pay-prova-SE-sb"] == "84.32.154.88"
    # dial: по IP ноды, свежесть реверсом (свежее сверху)
    assert d["dial"]["84.32.154.88"] == 7
    assert d["feed"][0].startswith("2026-12-01 21:00:21")
    assert len(d["voice_rows"]) == 2
    assert d["voice_rows"][0]["dport"] == "19330"
    assert d["cnt24"]["switch"] == "9"


def test_ts_age_msk_not_off_by_hour():
    """Возраст строки роутера (МСК) на ПК (UTC+4) не врёт на час."""
    # метку времени обновляем на момент прогона: фикстура собиралась при импорте,
    # и в полном наборе между сбором и прогоном проходит > 5 с -> возраст уезжал за 125
    old_ts = FIXTURE.split("last_pool_ts=")[1].split("\n")[0]
    fresh = FIXTURE.replace("last_pool_ts=" + old_ts, "last_pool_ts=" + msk_in(-120))
    d = wb.collect(lambda cmd, **kw: fresh)
    age = wb.ts_age(d["last_pool_ts"])
    assert 115 <= age <= 125, age          # ~120 с, а не 3720 (час наврёт бы)
    assert wb.ts_age("") is None


def test_health_ok_and_bad():
    d = wb.collect(lambda cmd, **kw: FIXTURE)
    checks = wb.health_checks(d)
    bad = [t for t, ok in checks if ok is False]
    assert bad == [], bad
    assert any("ВЕРДИКТ" not in t and "OOM" not in t for t, _ in checks)
    # сломанный роутер
    broken = FIXTURE.replace("listeners=4", "listeners=3").replace("oom=-1000", "oom=0") \
                    .replace("tunnel=200", "tunnel=000").replace("fb_age=12", "fb_age=600")
    d2 = wb.collect(lambda cmd, **kw: broken)
    bad2 = [t for t, ok in wb.health_checks(d2) if ok is False]
    assert len(bad2) >= 4, bad2


def test_mem_view_breakdown_and_groups():
    sec = wb.parse_sections(FIXTURE)["MEM"]
    m = wb.mem_view(sec)
    assert m["total_kb"] == 241388 and m["avail_kb"] == 37280
    assert m["used_kb"] == 204108 and m["used_pct"] == 84.6
    assert m["zram"] == {"orig_kb": 13292, "compr_kb": 7615, "ram_kb": 8448}
    parts = {p["key"]: p["kb"] for p in m["parts"]}
    assert parts["anon"] == 34872 + 3692 + 140 + 140 + 72
    assert parts["shmem"] == 62832 and parts["kernel"] == 43456 and parts["avail"] == 37280
    assert parts["other"] == max(0, m["used_kb"] - parts["anon"] - parts["shmem"] - parts["kernel"])
    assert sum(p["kb"] for p in m["parts"]) == m["scale_kb"]
    top = {g["name"]: g for g in m["procs"]}
    assert top["sing-box"]["rss_kb"] == 68632
    assert top["subhub-pool"]["n"] == 2 and top["subhub-pool"]["rss_kb"] == 2528
    assert wb.mem_view([]) == {}
    html = wb.mem_body_html(m)
    assert "<div class=mem-grid>" in html and "sing-box" in html and "67.0 МБ" in html and "subhub-pool ×2" in html


def test_render_page_markers():
    d = wb.collect(lambda cmd, **kw: FIXTURE)
    d["host"] = "192.168.1.1"
    page = wb.render_page(d)
    for marker in ("Вердикт", "Ноды пула", "Голос Discord", "Счётчики за 24 ч",
                   "Лента событий", "Обновить MATRIX", "pay-prova-LT-sb", "19330",
                   "Память роутера", "что занимает ОЗУ прямо сейчас", "id=mem-body",
                   "mem-scroll", "Группы процессов"):
        assert marker in page, marker
    assert "104.29.136.213" in page
    assert "см ввг" not in page  # экранирование не сломало разметку


def test_render_escapes_hostile_feed():
    d = wb.collect(lambda cmd, **kw: FIXTURE)
    d["feed"] = ['<script>alert("x")</script>']
    page = wb.render_page(d)
    assert "<script>alert" not in page
    assert "&lt;script&gt;" in page


def test_conns_page_aggregate():
    snap = ('{"connections":['
            '{"chains":["pay-prova-LT-sb","proxy"],"download":5000,"upload":100,'
            ' "metadata":{"host":"web.telegram.org","destinationIP":"1.2.3.4"}},'
            '{"chains":["direct"],"download":900,"upload":10,'
            ' "metadata":{"host":"ya.ru","destinationIP":"5.6.7.8"}},'
            '{"chains":["direct"],"download":100,"upload":1,'
            ' "metadata":{"host":"ya.ru","destinationIP":"5.6.7.8"}}]}')
    page = wb.conns_page(lambda cmd, **kw: snap)
    assert "web.telegram.org" in page and "ya.ru" in page
    assert "4.9KB" in page            # агрегат 5000 B (5000/1024=4.9) по большему потоку
    assert "2" in page                # count=2 для ya.ru
    assert "показано: 2" in page


def test_conns_page_filter_and_garbage():
    snap = ('{"connections":[{"chains":["direct"],"download":1,"upload":0,'
            '"metadata":{"host":"abc.example","destinationIP":"1.1.1.1"}}]}')
    assert "abc.example" in wb.conns_page(lambda cmd, **kw: snap, flt="abc")
    assert "abc.example" not in wb.conns_page(lambda cmd, **kw: snap, flt="zzz")
    page = wb.conns_page(lambda cmd, **kw: "<html>мусор шлюза</html>")
    assert "соединений в снимке: 0" in page   # ValueError не роняет страницу


def test_actions_whitelist():
    assert "pin" in wb.ACTIONS and "unpin" in wb.ACTIONS and "matrix" in wb.ACTIONS
    assert wb.re_fullmatch_tag("pay-prova-SE-sb")
    assert not wb.re_fullmatch_tag("x; rm -rf /")
    assert not wb.re_fullmatch_tag("a")
    # в шаблонах нет внешних команд, кроме заявленных файлов-флагов
    for body in wb.ACTIONS.values():
        assert "/tmp/api-pin.man" in body or "/tmp/api-pin" in body or "lastmatrix" in body


# ── вкладка «Трафик» (16.12): сборщик → LIVE + BOOK → /traffic.json, «почему?» ──

TRAFFIC_SNAP = ('{"connections":['
                '{"id":"c1","chains":["pay-prova-LT-sb","proxy"],"download":5000,"upload":100,'
                ' "metadata":{"sourceIP":"192.168.1.140","host":"www.wikipedia.org","destinationIP":"1.2.3.4",'
                ' "type":"redirect/redir-in"},'
                ' "rule":"rule_set=tunnel-default => route(proxy)","start":"2026-12-16T20:00:00+03:00"},'
                '{"id":"c2","chains":["direct"],"download":0,"upload":0,'
                ' "metadata":{"sourceIP":"192.168.1.140","host":"dead.example","destinationIP":"5.6.7.8",'
                ' "type":"redirect/redir-in"},'
                ' "rule":"final","start":"2026-12-16T20:00:01+03:00"}]}')
LEASES = "0 aa:bb:cc:dd:ee:01 192.168.1.140 tv *\n"


def test_traffic_json_book_and_names():
    wb.BOOK.reset()
    wb.BOOK.update(wb.wt.parse_connections(TRAFFIC_SNAP))
    out = json.loads(wb.traffic_json(lambda cmd, **kw: LEASES))
    assert out["ok"] and out["totals"]["now"] == 2 and out["totals"]["tunnel"] == 1
    c = out["clients"][0]
    assert c["ip"] == "192.168.1.140" and c["name"] == "tv"
    assert [a["h"] for a in out["cand"]["to_direct"]] == ["www.wikipedia.org"]
    assert out["window_s"] == 600 and out["age_s"] < 5
    wb.BOOK.reset()


def test_traffic_json_survives_router_down_and_empty_book():
    wb.BOOK.reset()

    def down(cmd, **kw):
        raise OSError("router is down")
    out = json.loads(wb.traffic_json(down))
    assert out["clients"] == [] and out["ok"] is False and out["age_s"] is None


def test_collector_feeds_live_and_book_and_survives_garbage():
    wb.BOOK.reset()
    wb.LIVE.reset()
    wb.COLLECTOR_ERRORS[0] = 0
    stop = threading.Event()
    seen = []
    seq = chain([TRAFFIC_SNAP, "garbage", TRAFFIC_SNAP], repeat(TRAFFIC_SNAP))

    def run(cmd, timeout=25):
        seen.append(cmd)
        return next(seq)
    th = threading.Thread(target=wb.collector_loop, args=(stop, run, 0.02), daemon=True)
    th.start()
    deadline = time.time() + 5
    while time.time() < deadline and wb.COLLECTOR_ERRORS[0] == 0:
        time.sleep(0.02)
    time.sleep(0.3)                      # дать пройти ещё одному валидному снимку
    stop.set()
    th.join(2)
    assert not th.is_alive()
    assert set(seen) == {wb.TRAFFIC_SH}
    assert wb.COLLECTOR_ERRORS[0] == 1    # ровно один битый снимок
    s = wb.BOOK.snapshot()
    assert s["totals"]["now"] == 2        # оба соединения в последнем снимке
    assert s["totals"]["new"] == 2        # после gap() уже виденные не стали «новыми»
    assert wb.LIVE.last()["rate_ready"] and wb.LIVE.last()["inbound"]["tcp-redir"] == 2
    wb.BOOK.reset()
    wb.LIVE.reset()


def test_live_last_does_not_update():
    wb.LIVE.reset()
    assert wb.LIVE.last()["rate_ready"] is False
    r = wb.LIVE.update(wb.wt.parse_connections(TRAFFIC_SNAP))
    assert wb.LIVE.last() is r and r["inbound"]["tcp-redir"] == 2
    wb.LIVE.reset()
    assert wb.LIVE.last()["rate_ready"] is False


def test_collector_accepts_tuple_output_of_ssh_layer():
    """Низовый SSH-вызов панели возвращает (вывод, ошибки) — сборщик не должен падать на кортеже
    (16.12: вживую падало с 'tuple' object has no attribute 'find', моки это пропустили)."""
    wb.BOOK.reset()
    wb.LIVE.reset()
    wb.COLLECTOR_ERRORS[0] = 0
    stop = threading.Event()
    th = threading.Thread(target=wb.collector_loop, args=(stop, lambda cmd, timeout=25: (TRAFFIC_SNAP, ""), 0.02),
                          daemon=True)
    th.start()
    deadline = time.time() + 5
    while time.time() < deadline and wb.BOOK.snapshot()["totals"]["now"] < 2:
        time.sleep(0.02)
    stop.set()
    th.join(2)
    assert wb.BOOK.snapshot()["totals"]["now"] == 2 and wb.COLLECTOR_ERRORS[0] == 0
    wb.BOOK.reset()
    wb.LIVE.reset()


def test_live_json_reads_collector_result():
    wb.LIVE.reset()
    out = json.loads(wb.live_json(lambda cmd, **kw: ""))
    assert out["snapshot_valid"] is False and out["bps"] == {"proxy": 0, "direct": 0}
    wb.LIVE.update(wb.wt.parse_connections(TRAFFIC_SNAP))
    wb.LIVE.update(wb.wt.parse_connections(TRAFFIC_SNAP))
    assert json.loads(wb.live_json(lambda cmd, **kw: ""))["rate_ready"] is True
    wb.LIVE.reset()


def test_traffic_page_and_nav_link():
    page = wb.traffic_page()
    for marker in ("/traffic.json", "/why?items=", "/rules-edit", "/rules.json", "id=mapbox", "id=detail",
                   "Карта трафика", "Что стоит проверить", "← панель", "Попробовать напрямую", "Всегда через тоннель",
                   "Все сайты"):
        assert marker in page, marker
    d = wb.collect(lambda cmd, **kw: FIXTURE)
    d["host"] = "192.168.1.1"
    assert '<a href="/traffic">Трафик</a>' in wb.render_page(d)


def test_traffic_controls_are_real_buttons_wired_to_handler():
    """Регресс 16.12: переключатели «тоннель/напрямую» были span без атрибута, а обработчик слушал
    button с атрибутом — владельцу уехала вкладка с нерабочими фильтрами."""
    page, js = wb.traffic_page(), wb.TRAFFIC_JS
    assert sorted(re.findall(r"<button type=button data-f=(\w+)", page)) == ["all", "direct", "tunnel"]
    assert sorted(re.findall(r"<button type=button data-m=(\w+)", page)) == ["d1", "h1", "h6", "min", "win"]
    assert "<span class=chip" not in page and "class=chip" not in page
    for wired in ("S.flt=b.dataset.f", "S.metric=b.dataset.m", "S.all=!S.all", "b.dataset.act", "b.dataset.sort", "b.dataset.sel"):
        assert wired in js, wired
    for kind in ("probe", "tunnel", "undo", "det", "save"):
        assert "what==='%s'" % kind in js, kind
    assert "aria-pressed" in js and "aria-sort" in js            # переключатели объявляют состояние


def test_traffic_copy_is_plain_language():
    """Видимый текст страницы — без сырых технических строк; они только в «подробностях»."""
    page = wb.traffic_page()
    head = page.split("<script>")[0]
    assert "rule_set=" not in head and "rule_set=" not in wb.TRAFFIC_JS.split("function detRow")[0]
    assert "В тоннеле, потому что напрямую заблокирован" in wb.wt.explain_sets(True, ["ru-blocked"])["text"]


def test_with_plain_phrases_by_route():
    res = {"q": "x.com", "sets": [{"name": "ru-blocked", "rule": "m"}, {"name": "user-tunnel", "rule": "m"}], "error": ""}
    tun = wb._with_plain(dict(res), "tunnel")
    assert tun["plain"]["text"].startswith("В тоннеле, потому что напрямую заблокирован")
    assert tun["rule"]["key"] == "ru-blocked" and tun["rule"]["tag"] == "ru-blocked"
    direct = wb._with_plain(dict(res), "direct")                 # блок-лист решает только для тоннеля
    assert direct["rule"] is None and "нет ни в одном списке" in direct["plain"]["text"]
    assert wb._with_plain({"q": "a", "sets": [], "error": ""}, "tunnel")["plain"]["exact"] is False


UCI = ("dhcp.@host[0]=host\n"
       "dhcp.@host[0].name='tv-vityaz'\n"
       "dhcp.@host[0].ip='192.168.1.140'\n"
       "dhcp.@host[0].mac='5C:8A:AE:7E:F3:27'\n")
DEV_LEASES = ("0 5c:8a:ae:7e:f3:27 192.168.1.140 tv-vityaz 01:x\n"
              "1797483666 00:08:22:44:1e:73 192.168.1.135 * 01:y\n")


def test_parse_uci_hosts_and_devices_data(tmp_path, monkeypatch):
    hosts = wb.parse_uci_hosts(UCI)
    assert hosts == [{"sid": "dhcp.@host[0]", "name": "tv-vityaz", "ip": "192.168.1.140",
                      "mac": "5c:8a:ae:7e:f3:27"}]
    assert wb.parse_uci_hosts("") == []

    def run(cmd, ttl=0, timeout=10):
        return UCI if "uci show" in cmd else DEV_LEASES
    monkeypatch.setattr(wb, "DEV_FILE", str(tmp_path / "panel-devices.json"))
    wb.dev_save({"00:08:22:44:1e:73": {"adb": "192.168.1.135:5555"}})
    d = wb.devices_data(run)
    tv = next(x for x in d["devices"] if x["ip"] == "192.168.1.140")
    ph = next(x for x in d["devices"] if x["ip"] == "192.168.1.135")
    assert tv["src"] == "static" and tv["name"] == "tv-vityaz" and tv["sid"] == "dhcp.@host[0]"
    assert ph["src"] == "dynamic" and ph["name"] == "" and ph["adb"] == "192.168.1.135:5555"
    assert d["adb_ok"] in (True, False)


def test_devices_action_builds_uci_and_guards(tmp_path, monkeypatch):
    calls = []

    def run(cmd, timeout=10):
        calls.append(cmd)
        return UCI if "uci show" in cmd else DEV_LEASES
    monkeypatch.setattr(wb, "DEV_FILE", str(tmp_path / "panel-devices.json"))
    r = wb.devices_action({"do": ["rename"], "mac": ["00:08:22:44:1e:73"], "name": ["my-phone"]}, run)
    assert r["ok"] and "Переименовано и заодно закреплён" in r["msg"]
    batch = next(c for c in calls if c.startswith("uci batch"))
    assert "add dhcp host" in batch and "set dhcp.@host[-1].mac='00:08:22:44:1e:73'" in batch
    assert "set dhcp.@host[-1].ip='192.168.1.135'" in batch
    assert "set dhcp.@host[-1].name='my-phone'" in batch and "commit dhcp" in batch
    assert "/etc/init.d/dnsmasq restart" in batch and "sing-box" not in batch    # VPN не трогаем
    calls.clear()
    r = wb.devices_action({"do": ["rename"], "mac": ["5c:8a:ae:7e:f3:27"], "name": ["tv"]}, run)
    assert r["ok"] and "set dhcp.@host[0].name='tv'" in next(c for c in calls if c.startswith("uci batch"))
    calls.clear()
    r = wb.devices_action({"do": ["remove"], "mac": ["5c:8a:ae:7e:f3:27"]}, run)
    assert r["ok"] and "delete dhcp.@host[0]" in next(c for c in calls if c.startswith("uci batch"))
    r = wb.devices_action({"do": ["adb"], "mac": ["00:08:22:44:1e:73"], "adb": ["192.168.1.135:5555"]}, run)
    assert r["ok"] and wb.dev_store()["00:08:22:44:1e:73"]["adb"] == "192.168.1.135:5555"
    r = wb.devices_action({"do": ["adb"], "mac": ["00:08:22:44:1e:73"], "adb": [""]}, run)
    assert r["ok"] and "00:08:22:44:1e:73" not in wb.dev_store()
    for bad in ({"do": ["rename"], "mac": ["00:08:22:44:1e:73"], "name": ["моё имя"]},
                {"do": ["rename"], "mac": ["00:08:22:44:1e:73"], "name": [""]},
                {"do": ["fix"], "mac": ["00:08:22:44:1e:73"], "ip": ["10.0.0.5"], "name": ["x"]},
                {"do": ["fix"], "mac": ["zz"], "ip": ["192.168.1.5"], "name": ["x"]},
                {"do": ["adb"], "mac": ["00:08:22:44:1e:73"], "adb": ["192.168.1.135"]},
                {"do": ["nuke"], "mac": ["00:08:22:44:1e:73"]}):
        with pytest.raises(ValueError):
            wb.devices_action(dict(bad), run)


def test_devices_action_accepts_uncached_tuple(tmp_path, monkeypatch):
    """Боевой run_uncached отдаёт (stdout, stderr): rename не должен падать на tuple.splitlines."""
    def run(cmd, timeout=10):
        if cmd.startswith("uci batch"):
            return ("", "")
        return (UCI if "uci show" in cmd else DEV_LEASES, "")
    monkeypatch.setattr(wb, "DEV_FILE", str(tmp_path / "panel-devices.json"))
    r = wb.devices_action({"do": ["rename"], "mac": ["00:08:22:44:1e:73"], "name": ["phone"]}, run)
    assert r["ok"] and "Переименовано" in r["msg"]

    def bad(cmd, timeout=10):
        if cmd.startswith("uci batch"):
            return ("", "uci: Invalid argument")
        return (UCI if "uci show" in cmd else DEV_LEASES, "")
    r = wb.devices_action({"do": ["rename"], "mac": ["00:08:22:44:1e:73"], "name": ["phone"]}, bad)
    assert not r["ok"] and "Invalid" in r["out"]


def test_device_shot_skips_tv_banner_and_trims(monkeypatch):
    png = b"\x89PNG\r\n\x1a\n" + b"DATA" + b"\x00\x00\x00\x00IEND\xaeB`\x82"

    class R:
        returncode = 0
        stdout = b"Init wrapper sys mutex successful. Pid:19804\n" + png + b"trailing\n"
        stderr = b""

    monkeypatch.setattr(wb, "adb_run", lambda args, timeout=15: (R(), ""))
    data, err = wb.device_shot("192.168.1.140:5555")
    assert err == "" and data == png


def test_parse_adb_mdns_and_prefix_auto(tmp_path, monkeypatch):
    text = ("adb-A\t_adb-tls-pairing._tcp\t192.168.1.163:40000\n"
            "adb-A\t_adb-tls-connect._tcp\t192.168.1.163:34903\n"
            "adb-tv\t_adb._tcp\t192.168.1.140:5555\n")
    assert wb.parse_adb_mdns(text) == {"192.168.1.163": "192.168.1.163:34903",
                                        "192.168.1.140": "192.168.1.140:5555"}
    uci = ("dhcp.@host[0]=host\ndhcp.@host[0].name='adb_mob3'\n"
           "dhcp.@host[0].ip='192.168.1.163'\ndhcp.@host[0].mac='00:08:22:c8:c6:fb'\n")
    monkeypatch.setattr(wb, "DEV_FILE", str(tmp_path / "panel-devices.json"))

    def run(cmd, ttl=0, timeout=10):
        return uci if "uci show" in cmd else ""
    wb.dev_save({})
    d = wb.devices_data(run, discover=lambda: {"192.168.1.163": "192.168.1.163:34903"})
    assert d["devices"][0]["adb"] == "192.168.1.163:34903"
    d = wb.devices_data(run, discover=lambda: {})
    assert d["devices"][0]["adb"] == "192.168.1.163:5555"     # запасной стандартный порт
    wb.dev_save({"00:08:22:c8:c6:fb": {"adb": "192.168.1.163:12345"}})
    assert wb.devices_data(run, discover=lambda: {})["devices"][0]["adb"] == "192.168.1.163:12345"
    # mDNS свежее сохранённого динамического порта
    assert wb.devices_data(run, discover=lambda: {"192.168.1.163": "192.168.1.163:34903"})["devices"][0]["adb"] == "192.168.1.163:34903"


def test_devices_rename_offline_static_and_dynamic(tmp_path, monkeypatch):
    """Выключенное устройство можно переименовать: статическая аренда — без живого lease,
    выключенная динамическая — с IP из строки таблицы."""
    calls = []

    def run(cmd, timeout=10):
        calls.append(cmd)
        if "uci show" in cmd:
            return (UCI, "")
        if "dhcp.leases" in cmd or cmd.startswith("uci batch"):
            return ("", "")
        return ("", "")
    monkeypatch.setattr(wb, "DEV_FILE", str(tmp_path / "panel-devices.json"))
    r = wb.devices_action({"do": ["rename"], "mac": ["5c:8a:ae:7e:f3:27"], "name": ["newtv"]}, run)
    assert r["ok"] and "Переименовано" in r["msg"]
    assert "set dhcp.@host[0].name='newtv'" in next(c for c in calls if c.startswith("uci batch"))
    calls.clear()
    r = wb.devices_action({"do": ["rename"], "mac": ["00:08:22:44:1e:73"], "name": ["phone"],
                           "ip": ["192.168.1.135"]}, run)
    batch = next(c for c in calls if c.startswith("uci batch"))
    assert r["ok"] and "set dhcp.@host[-1].ip='192.168.1.135'" in batch
    assert "set dhcp.@host[-1].name='phone'" in batch
    calls.clear()
    with pytest.raises(ValueError, match="неизвестен его IP"):
        wb.devices_action({"do": ["rename"], "mac": ["00:08:22:44:1e:73"], "name": ["phone"]}, run)


def test_parse_matrix_line_and_pool_page_visuals():
    line = "2026-12-17 13:51:11 [MATRIX] TCP-OK из 27: nl.provider.invalid fr.provider.invalid (пропущено socks/vmess/мостовых: 19)"
    m = wb.parse_matrix_line(line)
    assert m == {"ts": "2026-12-17 13:51:11", "total": 27,
                 "alive": ["nl.provider.invalid", "fr.provider.invalid"], "skipped": 19}
    assert wb.parse_matrix_line("") == {}
    out = """###POOLT###
umember pay-prova-FR-sb auto
umember pay-provc-DE auto
umember pay-provc2-FI auto
umember free-x free-auto
###OB###
pay-prova-FR-sb|vless
pay-provc-DE|vless
pay-provc2-FI|vless
pay-provb-3|vless
###INV###
prova|%F0%9F%87%AB%F0%9F%87%B7 France|vless-reality|fr.provider.invalid
prova|%F0%9F%87%AC%F0%9F%87%A7 UK|vless-reality|uk.provider.invalid
provc|Авто|vless-reality|nl.provider.invalid
###MATRIX###
2026-12-17 13:51:11 [MATRIX] TCP-OK из 4: fr.provider.invalid nl.provider.invalid (пропущено socks/vmess/мостовых: 2)
###COOLDOWN###
pay-prova-FR-sb
###SCORE###
score pay-prova-FR-sb 4 602 1700000000
score pay-provc-DE 0 0 1700000000
###SEL###
sel=pay-prova-FR-sb
free_now=free-x
###END###
"""
    lat = {"fr.provider.invalid|443|": {"ok": True, "ms": 180},
           "uk.provider.invalid|443|": {"ok": False, "ms": 0},
           "nl.provider.invalid|443|": {"ok": True, "ms": 320}}
    # pool fixture INV без port/sni -> ключи с пустыми полями
    page = wb.pool_page(lambda cmd, **kw: out, latency=lat)
    for marker in ("Как собран пул", "fr.provider.invalid", "ср. 180 мс", "не отвечают",
                   "pay-prova-FR-sb", "кулдаун", "602 мс", "class=funnel", 'class="node-card',
                   "0/4 сервисов", "замер устарел", "pg-nav"):
        assert marker in page, marker
    # воронка provc считает и pay-provc2-* (без разрыва с пулом)
    assert "2</b><span>серверов в конфиге" in page


def test_rotations_page_inventory_statuses():
    out = """###LEDGER###
G|26|1797499080
T|pay-prova-FR-sb@sb|ok|1795792687|0|
T|pay-provb-3@xr|stale|1796786281|1797500000|note
###INV###
prova|%F0%9F%87%AB%F0%9F%87%B7 France|vless-reality|fr.provider.invalid|443|fr.provider.invalid
prova|UK|vless-reality|uk.provider.invalid|443|uk.provider.invalid
provb|Армения|vless-reality|188.208.125.143|443|nl14.static-s3.org
provb|заглушка|vless-reality|google.com|443|provider.invalid
###FEED###
2026-12-17 12:00:00 [ROTATE] ok
###END###
"""
    lat = {"fr.provider.invalid|443|fr.provider.invalid": {"ok": True, "ms": 120},
           "uk.provider.invalid|443|uk.provider.invalid": {"ok": False, "ms": 0},
           "188.208.125.143|443|nl14.static-s3.org": {"ok": True, "ms": 260}}
    page = wb.rotations_page(lambda cmd, **kw: out, latency=lat)
    for marker in ("Подписки и ротации", "France", "~120 мс", "не отвечает", "заглушка",
                   "устарело", "2 / 3", "1 отвечают", "data-prov-sum", 'class="meter lg"', "pg-nav",
                   "/latency.json"):
        assert marker in page, marker


def test_latency_parse_and_pill():
    out = wb.parse_probe_output("c=000 tc=0.123456 tt=0.123900 rc=35\n")
    assert out["ok"] is True and out["ms"] == 123 and out["rc"] == 35
    assert wb.parse_probe_output("c=000 tc=0.000000 tt=0.000000 rc=28\n")["ok"] is False
    assert wb.parse_probe_output("garbage")["ok"] is False
    key, tgt = wb.latency_target_for({"addr": "188.208.125.143", "port": "443",
                                      "sni": "nl14.static-s3.org"})
    assert key == "188.208.125.143|443|nl14.static-s3.org" and tgt["addr"].startswith("188.")
    assert wb.latency_target_for({"addr": "google.com", "port": "443", "sni": ""}) == (None, None)
    cls, text, width, _color = wb.latency_pill({"ok": True, "ms": 260})
    assert cls == "warn" and text == "~260 мс" and 20 <= width <= 30
    assert wb.latency_pill(None)[1] == "измеряю…"
    assert wb.latency_pill({"ok": False})[:2] == ("bad", "не отвечает")


def test_lists_page_visuals():
    out = """###TUNIPS###
1.2.3.4|30|300
###LEARNED###
-- learned-tunnel.json
a.com
-- learned-direct.json
b.com
###USER###
-- user-tunnel.json
c.com
-- user-direct.json
###DNSPOOL###
pool_cur=1.1.1.1
doh_cur=9.9.9.9
###RSIZE###
size ads.srs 66079
size user-tunnel.json 1200
###END###
"""
    page = wb.lists_page(lambda cmd, **kw: out)
    for marker in ("Правила и «маски» обхода", "30 с", "300 с", "a.com", "b.com", "c.com",
                   "1.1.1.1", "9.9.9.9", "ads.srs", "64.5 КБ", "meter-line", "pg-nav"):
        assert marker in page, marker


def test_devices_page_and_nav():
    page = wb.devices_page()
    for marker in ("/devices.json", "/devices-edit", "/device-shot", "Экран по ADB", "Закрепить IP",
                   "Переименовать", "Устройства сети", "← панель",
                   "На весь экран", "id=fs", "id=fsimg", "requestFullscreen"):
        assert marker in page, marker


def test_why_batch_json_groups_by_host():
    class Stub:
        def __init__(self):
            self.asked = []

        def match_many(self, qs):
            self.asked.append(list(qs))
            return {q: {"q": q, "sets": [{"name": "user-tunnel", "rule": "m"}], "age_s": 3, "error": ""} for q in qs}

    stub, old = Stub(), wb.RULESETS
    wb.RULESETS = stub
    try:
        out = json.loads(wb.why_batch_json(None, [("tunnel", "a.com"), ("tunnel", "b.com"), ("direct", "a.com")]))
        assert stub.asked == [["a.com", "b.com"]]
        assert out["items"]["a.com"]["rule"]["key"] == "user-tunnel" and out["items"]["b.com"]["age_s"] == 3
    finally:
        wb.RULESETS = old


def _list_test_repo(tmp_path, monkeypatch):
    d = tmp_path / "rulesets"
    d.mkdir()
    (d / "user-tunnel.json").write_text(json.dumps({"version": 3, "rules": [{"domain_suffix": ["a.com", "b.com"]}]}),
                                        encoding="utf-8")
    (d / "user-direct.json").write_text(json.dumps({"version": 3, "note": "keep me",
                                                    "rules": [{"domain_suffix": ["x.com"]}, {"domain_suffix": ["y.com"]}]}),
                                        encoding="utf-8")
    monkeypatch.setattr(wb, "RULE_DIR", str(d))
    calls = []
    monkeypatch.setattr(wb, "_push", lambda tag, note: (calls.append(tag) or (True, "замена: ок")))
    read = lambda tag: json.loads((d / (tag + ".json")).read_text(encoding="utf-8"))  # noqa: E731
    return d, read, calls


def test_list_actions_add_move_undo_save(tmp_path, monkeypatch):
    d, read, calls = _list_test_repo(tmp_path, monkeypatch)
    r = wb.list_action({"do": ["add"], "tag": ["user-tunnel"], "host": ["New.Example.org"]})
    assert r["ok"] and "без перезапуска" in r["msg"] and calls == ["user-tunnel"]
    assert read("user-tunnel")["rules"][0]["domain_suffix"] == ["a.com", "b.com", "new.example.org"]   # сортированный остался сортированным
    assert wb.list_action({"do": ["add"], "tag": ["user-tunnel"], "host": ["new.example.org"]})["changed"] is False
    with pytest.raises(ValueError):                                   # домен уже в другом списке владельца
        wb.list_action({"do": ["add"], "tag": ["user-direct"], "host": ["new.example.org"]})
    wb.list_action({"do": ["move"], "tag": ["user-tunnel"], "host": ["x.com"]})       # перенести: там убрать, здесь добавить
    assert [x["domain_suffix"] for x in read("user-direct")["rules"]] == [[], ["y.com"]]
    assert "x.com" in read("user-tunnel")["rules"][0]["domain_suffix"]
    wb.list_action({"do": ["undo"], "tag": ["user-tunnel"], "back": ["user-direct"], "host": ["x.com"]})
    assert [x["domain_suffix"] for x in read("user-direct")["rules"]] == [["x.com"], ["y.com"]]
    assert "x.com" not in read("user-tunnel")["rules"][0]["domain_suffix"]
    wb.list_action({"do": ["save"], "tag": ["user-direct"],
                    "groups": [json.dumps([[" X.com ", "", "x.com", "z.com"], ["y.com"]])]})
    assert [x["domain_suffix"] for x in read("user-direct")["rules"]] == [["x.com", "z.com"], ["y.com"]]
    assert read("user-direct")["note"] == "keep me"                   # чужие поля файла не трогаем
    assert wb.list_data("user-tunnel")["count"] == 3


def test_list_action_rejects_garbage_and_rolls_back_on_failed_push(tmp_path, monkeypatch):
    d, read, calls = _list_test_repo(tmp_path, monkeypatch)
    for bad in ({"do": ["add"], "tag": ["ru-blocked"], "host": ["q.com"]},       # не список владельца
                {"do": ["add"], "tag": ["user-tunnel"], "host": ["bad host; rm -rf /"]},
                {"do": ["add"], "tag": ["user-tunnel"], "host": ["192.168.1.1"]},
                {"do": ["save"], "tag": ["user-tunnel"], "groups": [json.dumps([["a.com"], []])]},  # групп больше, чем в файле
                {"do": ["nuke"], "tag": ["user-tunnel"], "host": ["q.com"]}):
        with pytest.raises(ValueError):
            wb.list_action(dict(bad))
    before = (d / "user-tunnel.json").read_text(encoding="utf-8")
    monkeypatch.setattr(wb, "_push", lambda tag, note: (False, "СТОП: заливка не сошлась по md5"))
    r = wb.list_action({"do": ["add"], "tag": ["user-tunnel"], "host": ["q.com"]})
    assert r["ok"] is False and "файл возвращён" in r["msg"] and "СТОП" in r["out"]
    assert (d / "user-tunnel.json").read_text(encoding="utf-8") == before      # роутер не изменён — файл как был


class _FakeConn:
    def __init__(self, payload):
        self.payload, self.sent = payload, b""

    def settimeout(self, t):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        out, self.payload = self.payload[:n], self.payload[n:]
        return out

    def close(self):
        pass


def test_cymru_lookup_parses_verbose(monkeypatch):
    raw = (b"Bulk mode; whois -h whois.cymru.com -v 8.8.8.8, 1.1.1.1\n"
           b"AS      | IP               | BGP Prefix          | CC | Registry | Allocated              | AS Name\n"
           b"15169   | 8.8.8.8          | 8.8.8.0/24          | US | ARIN     | 1992-12-01            | GOOGLE, US\n"
           b"13335   | 1.1.1.1          | 1.1.1.0/24          | AU | APNIC    | 2014-03-28            | CLOUDFLARENET, US\n")
    conn = _FakeConn(raw)
    out = wb.cymru_lookup(["8.8.8.8", "1.1.1.1"], connect=lambda addr, timeout=8: conn)
    assert b"verbose" in conn.sent and b"8.8.8.8" in conn.sent          # bulk-протокол Team Cymru
    assert out["8.8.8.8"]["asn"] == "15169" and out["8.8.8.8"]["as_name"] == "GOOGLE, US"
    assert out["1.1.1.1"]["prefix"] == "1.1.1.0/24" and out["1.1.1.1"]["cc"] == "AU"
    conn2 = _FakeConn(b"")                                            # пустой ответ — не падаем
    assert wb.cymru_lookup(["9.9.9.9"], connect=lambda a, timeout=8: conn2) == {}


def test_ipinfo_json_validates_and_caches(monkeypatch):
    wb.IPINFO_CACHE.clear()
    calls = []

    def fake(ips):
        calls.append(list(ips))
        return {ips[0]: {"asn": "3", "prefix": "", "cc": "QQ", "registry": "", "allocated": "", "as_name": "TEST", "raw": "", "error": ""}}
    monkeypatch.setattr(wb, "cymru_lookup", fake)
    j1 = json.loads(wb.ipinfo_json(["8.8.8.8", "мусор", "8.8.8.8"]))
    assert j1["items"]["8.8.8.8"]["as_name"] == "TEST" and "мусор" not in j1["items"]
    j2 = json.loads(wb.ipinfo_json(["8.8.8.8"]))
    assert calls == [["8.8.8.8"]] and j2 == j1                         # второй раз — из кэша, без whois


def test_probe_direct_reads_router_answer(monkeypatch):
    class Router:
        def __init__(self, out):
            self.out, self.cmds = out, []

        def run_uncached(self, cmd, timeout=25):
            self.cmds.append(cmd)
            return self.out, ""

    ok = Router("code=204 t=0.412 ip=93.184.216.34\nrc=0\n")
    monkeypatch.setattr(wb, "ROUTER", ok)
    r = wb.probe_direct("example.com")
    assert r["ok"] and r["code"] == 204 and "код 204" in r["msg"] and "0.4 с" in r["msg"]
    assert "--interface" in ok.cmds[0] and "example.com" in ok.cmds[0]          # с bind на WAN (правило 5)
    for out, nowan in (("code=000 t=8.000 ip=0.0.0.0\nrc=28\n", False), ("err=no-wan\n", True)):
        monkeypatch.setattr(wb, "ROUTER", Router(out))
        r = wb.probe_direct("example.com")
        assert not r["ok"] and r["nowan"] is nowan
    assert wb.probe_direct("bad host; rm")["error"] and wb.probe_direct("192.168.1.1")["error"]


def test_traffic_js_parses(tmp_path):
    """Скрипт страницы — через парсер: синтаксическая ошибка в JS роняет вкладку молча
    (16.12: «missing ) after argument list» видно было только в консоли браузера)."""
    import subprocess
    js = tmp_path / "traffic.js"
    js.write_text(wb.TRAFFIC_JS, encoding="utf-8")
    try:
        r = subprocess.run(["node", "--check", str(js)], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        import pytest
        pytest.skip("node недоступен: %s" % e)
    assert r.returncode == 0, r.stderr[-400:]


def test_why_json_uses_rulesets():
    class Stub:
        def __init__(self):
            self.asked = []

        def match(self, q):
            self.asked.append(q)
            return {"q": q, "sets": [{"name": "up-telegram", "rule": "m"}], "age_s": 1, "error": ""}
    stub, old = Stub(), wb.RULESETS
    wb.RULESETS = stub
    try:
        out = json.loads(wb.why_json(None, "x.com"))
        assert out["sets"][0]["name"] == "up-telegram" and stub.asked == ["x.com"]
    finally:
        wb.RULESETS = old
