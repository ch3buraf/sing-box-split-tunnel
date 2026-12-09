"""Тесты web-board.py — без сети: фикстурный вывод сборного sh-скрипта."""
import importlib.util
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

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


def test_render_page_markers():
    d = wb.collect(lambda cmd, **kw: FIXTURE)
    d["host"] = "192.168.1.1"
    page = wb.render_page(d)
    for marker in ("Вердикт", "Ноды пула", "Голос Discord", "Счётчики за 24 ч",
                   "Лента событий", "Обновить MATRIX", "pay-prova-LT-sb", "19330"):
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
