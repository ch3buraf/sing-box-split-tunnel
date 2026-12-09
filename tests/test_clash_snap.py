"""Тесты clash-snap.py — только парсинг/агрегация/возраст, без SSH."""
import importlib.util
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "clash_snap", Path(__file__).resolve().parent.parent / "clash-snap.py")
clash_snap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clash_snap)


SNAP = (
    '{"connections": ['
    '{"chains":["pay-prova-FR-sb","proxy"],"download":7409,"upload":1361,'
    ' "metadata":{"destinationIP":"173.194.221.94","destinationPort":"443","host":"maps.gstatic.com",'
    '  "network":"tcp","sourceIP":"192.168.1.164","sourcePort":"64041"},'
    ' "rule":"rule_set","rulePayload":"tunnel-default","start":"__START__"},'
    '{"chains":["direct"],"download":0,"upload":244,'
    ' "metadata":{"destinationIP":"104.21.84.223","destinationPort":"443","host":"sorokodin.co.uk",'
    '  "network":"tcp","sourceIP":"192.168.1.227","sourcePort":"37208"},'
    ' "rule":"final","rulePayload":"","start":"__START2__"}'
    '], "downloadTotal": 7409}'
)


def stamp(dt):
    # формат sing-box: микросекунды + наносекундный хвост + таймзона
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "000+03:00"


def now_msk():
    # ВАЖНО: NOW считается в момент вызова, а не на импорте модуля.
    # as_row() считает возраст от datetime.now() в момент разбора, поэтому
    # метка времени на импорте уезжает на всё время прогона набора
    # (в полном прогоне это десятки секунд) и тест падает без причины.
    return datetime.now(timezone(timedelta(hours=3)))


class TestClashSnap(unittest.TestCase):
    def test_parse_and_rows(self):
        now = now_msk()
        raw = SNAP.replace("__START__", stamp(now - timedelta(seconds=90))) \
                  .replace("__START2__", stamp(now - timedelta(minutes=7)))
        conns = clash_snap.parse_conns(raw)
        self.assertEqual(len(conns), 2)
        rows = [clash_snap.as_row(c) for c in conns]
        by_host = {r["host"]: r for r in rows}
        # возраст с таймзоной: ~90с ± 3с допуска (не «час наврёт»)
        self.assertAlmostEqual(by_host["maps.gstatic.com"]["age"], 90, delta=3)
        self.assertAlmostEqual(by_host["sorokodin.co.uk"]["age"], 420, delta=3)
        self.assertEqual(by_host["maps.gstatic.com"]["egress"], "pay-prova-FR-sb")
        self.assertEqual(by_host["sorokodin.co.uk"]["egress"], "direct")
        self.assertEqual(by_host["maps.gstatic.com"]["down"], 7409)

    def test_filters_and_aggregate(self):
        now = now_msk()
        raw = SNAP.replace("__START__", stamp(now - timedelta(seconds=5))) \
                  .replace("__START2__", stamp(now - timedelta(seconds=5)))
        rows = [clash_snap.as_row(c) for c in clash_snap.parse_conns(raw)]
        proxy = [r for r in rows if r["egress"] != "direct"]
        direct = [r for r in rows if r["egress"] == "direct"]
        self.assertEqual(len(proxy), 1)
        self.assertEqual(len(direct), 1)
        rx = clash_snap.re.compile("vk|telegram", clash_snap.re.I)
        self.assertEqual([r for r in rows if rx.search(r["host"])], [])
        agg = clash_snap.aggregate(rows)
        top = dict(agg)
        self.assertEqual(top[("maps.gstatic.com", "pay-prova-FR-sb/proxy")][0], 1)

    def test_garbage_raises(self):
        with self.assertRaises(ValueError):
            clash_snap.parse_conns("<html>gateway</html>")

    def test_fmt_bytes(self):
        self.assertEqual(clash_snap.fmt_bytes(244), "244B")
        self.assertEqual(clash_snap.fmt_bytes(7409), "7.2KB")
        self.assertEqual(clash_snap.fmt_bytes(0), "0B")


if __name__ == "__main__":
    unittest.main()
