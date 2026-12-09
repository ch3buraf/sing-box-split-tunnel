"""Тесты rotation_sync: разбор журнала, слияние ротированных полей, маркер поколения.

Только синтетические данные (фейковые хосты x.example, фейковые UUID). Без сети и SSH.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import rotation_sync as rs  # noqa: E402

UUID_OLD = "00000000-0000-4000-8000-000000000001"
UUID_NEW = "00000000-0000-4000-8000-000000000002"
PBK_OLD = "fakepbk-old"
PBK_NEW = "fakepbk-new"


def _final_cfg():
    return {
        "log": {"level": "warn"},
        "outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": ["pay-a"]},
            {
                "type": "vless", "tag": "pay-a", "server": "old.x.example", "server_port": 443,
                "uuid": UUID_OLD, "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": "sni-old.x.example",
                        "reality": {"enabled": True, "public_key": PBK_OLD, "short_id": "aa11"}},
            },
            {
                "type": "trojan", "tag": "pay-t", "server": "old.t.example", "server_port": 8443,
                "password": "pw-old",
                "tls": {"enabled": True, "server_name": "sni-t.x.example",
                        "reality": {"enabled": True, "public_key": PBK_OLD, "short_id": "bb22"}},
            },
            {"type": "direct", "tag": "direct"},
        ],
    }


def _live_cfg():
    return {
        "outbounds": [
            {"type": "direct", "tag": "direct", "routing_mark": 255},
            {
                "type": "vless", "tag": "pay-a", "server": "new.x.example", "server_port": 2053,
                "uuid": UUID_NEW, "flow": "xtls-rprx-vision-new",
                "tls": {"enabled": True, "server_name": "sni-new.x.example",
                        "reality": {"enabled": True, "public_key": PBK_NEW, "short_id": "cc33"}},
            },
            {
                "type": "trojan", "tag": "pay-t", "server": "new.t.example", "server_port": 9443,
                "password": "pw-new", "uuid": "should-not-leak",
                "tls": {"enabled": True, "server_name": "sni-t-new.x.example",
                        "reality": {"enabled": True, "public_key": PBK_NEW, "short_id": "dd44"}},
            },
        ],
    }


# ---------- parse_ledger

def test_parse_ledger_normal():
    text = (
        "G|3|1700000000\n"
        "T|pay-a@sb|ok|1700000001|0|rotated|abcd1234\n"
        "T|pay-b@xr|failed|1700000002|1700003600|timeout|deadbeef\n"
        "T|pay-a@sb|cooldown|1700000005|1700003600|x|abcd1234\n"
    )
    res = rs.parse_ledger(text)
    assert res["generation"] == 3
    assert res["tags"] == {"pay-a@sb": "cooldown", "pay-b@xr": "failed"}


def test_parse_ledger_empty():
    assert rs.parse_ledger("") == {"generation": 0, "tags": {}}
    assert rs.parse_ledger(None) == {"generation": 0, "tags": {}}


def test_parse_ledger_garbage_lines_skipped():
    text = (
        "garbage line\n"
        "\n"
        "G|notanint|123\n"
        "G|7\n"
        "T|only-tag\n"
        "T||ok|1|2|3|4\n"
        "X|1|2|3\n"
        "G|5|1700000000\n"
    )
    res = rs.parse_ledger(text)
    assert res["generation"] == 5
    assert res["tags"] == {}


# ---------- merge_native

def test_merge_native_copies_only_rotatable_fields():
    final = _final_cfg()
    live = _live_cfg()
    final_before = copy.deepcopy(final)
    changes = rs.merge_native(final, live)

    assert set(changes) == {
        ("pay-a", "uuid"),
        ("pay-a", "server"),
        ("pay-a", "tls.reality.public_key"),
        ("pay-a", "tls.reality.short_id"),
        ("pay-t", "password"),
        ("pay-t", "server"),
        ("pay-t", "tls.reality.public_key"),
        ("pay-t", "tls.reality.short_id"),
    }
    a = final["outbounds"][1]
    assert a["uuid"] == UUID_NEW
    assert a["server"] == "new.x.example"
    assert a["tls"]["reality"]["public_key"] == PBK_NEW
    assert a["tls"]["reality"]["short_id"] == "cc33"
    # неротируемое не тронуто
    assert a["flow"] == "xtls-rprx-vision"
    assert a["server_port"] == 443
    assert a["tls"]["server_name"] == "sni-old.x.example"
    assert a["tls"]["reality"]["enabled"] is True
    # порядок тегов не менялся
    assert [o.get("tag") for o in final["outbounds"]] == ["proxy", "pay-a", "pay-t", "direct"]
    assert [o.get("tag") for o in final["outbounds"]] == [o.get("tag") for o in final_before["outbounds"]]
    # не-pay тег не тронут, даже если в живом конфиге отличается
    assert final["outbounds"][3] == final_before["outbounds"][3]
    assert final["log"] == final_before["log"]
    # selector не тронут
    assert final["outbounds"][0] == final_before["outbounds"][0]


def test_merge_native_trojan_uses_password_not_uuid():
    final = _final_cfg()
    rs.merge_native(final, _live_cfg())
    t = final["outbounds"][2]
    assert t["password"] == "pw-new"
    assert "uuid" not in t  # uuid из живого trojan не переносится
    assert t["server_port"] == 8443
    assert t["tls"]["server_name"] == "sni-t.x.example"


def test_merge_native_vless_does_not_take_password():
    final = _final_cfg()
    live = _live_cfg()
    live["outbounds"][1]["password"] = "should-not-leak"
    rs.merge_native(final, live)
    assert "password" not in final["outbounds"][1]


def test_merge_native_missing_tag_is_skipped():
    final = _final_cfg()
    final["outbounds"].append({"type": "vless", "tag": "pay-missing", "uuid": UUID_OLD, "server": "m.x.example"})
    before = copy.deepcopy(final)
    changes = rs.merge_native(final, _live_cfg())
    assert all(tag != "pay-missing" for tag, _ in changes)
    assert final["outbounds"][-1] == before["outbounds"][-1]


def test_merge_native_type_mismatch_is_skipped():
    final = _final_cfg()
    live = _live_cfg()
    # в живом конфиге pay-t стал vless: тип не совпадает -> не трогаем
    live["outbounds"][2]["type"] = "vless"
    before = copy.deepcopy(final["outbounds"][2])
    changes = rs.merge_native(final, live)
    assert all(tag != "pay-t" for tag, _ in changes)
    assert final["outbounds"][2] == before


# ---------- merge_bridge

def _creds():
    return {
        "pay-x": {"server": "old.x.example", "port": 443, "uuid": UUID_OLD, "flow": "xtls-rprx-vision",
                  "sni": "sni.x.example", "pbk": PBK_OLD, "sid": "aa11", "fp": "firefox"},
        "other": {"server": "o.example", "port": 1, "uuid": UUID_OLD, "pbk": PBK_OLD, "sid": "ee55"},
        "pay-z": {"server": "z.example", "port": 2, "uuid": UUID_OLD, "pbk": PBK_OLD, "sid": "ff66"},
    }


def _live_xb():
    return {
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {
                "tag": "pay-x", "protocol": "vless",
                "settings": {"vnext": [{"address": "new.x.example", "port": 2053,
                                        "users": [{"id": UUID_NEW, "encryption": "none", "flow": ""}]}]},
                "streamSettings": {"network": "tcp", "security": "reality",
                                   "realitySettings": {"serverName": "sni-new.x.example",
                                                       "publicKey": PBK_NEW, "shortId": "cc33"}},
            },
            {
                "tag": "other", "protocol": "vless",
                "settings": {"vnext": [{"address": "changed.example",
                                        "users": [{"id": UUID_NEW}]}]},
                "streamSettings": {"realitySettings": {"publicKey": "pk-other", "shortId": "xx"}},
            },
            {
                "tag": "pay-z", "protocol": "freedom",
                "settings": {"vnext": [{"address": "changed.example", "users": [{"id": UUID_NEW}]}]},
            },
        ],
    }


def test_merge_bridge_maps_four_fields():
    creds = _creds()
    changes = rs.merge_bridge(creds, _live_xb())
    assert set(changes) == {("pay-x", "uuid"), ("pay-x", "server"), ("pay-x", "pbk"), ("pay-x", "sid")}
    x = creds["pay-x"]
    assert x["uuid"] == UUID_NEW
    assert x["server"] == "new.x.example"
    assert x["pbk"] == PBK_NEW
    assert x["sid"] == "cc33"
    # port, flow, sni, fp не из маппинга — не тронуты
    assert x["port"] == 443
    assert x["flow"] == "xtls-rprx-vision"
    assert x["sni"] == "sni.x.example"
    assert x["fp"] == "firefox"


def test_merge_bridge_ignores_non_pay_and_non_vless():
    creds = _creds()
    before = copy.deepcopy(creds)
    rs.merge_bridge(creds, _live_xb())
    assert creds["other"] == before["other"]  # не pay-, хотя vless
    assert creds["pay-z"] == before["pay-z"]  # pay-, но protocol не vless
    # тег, которого нет в creds, не появляется
    assert "pay-x" in creds and len(creds) == 3


def test_merge_bridge_no_change_when_equal():
    creds = _creds()
    live = _live_xb()
    rs.merge_bridge(creds, live)
    assert rs.merge_bridge(creds, live) == []


# ---------- marker

def test_marker_roundtrip(tmp_path):
    path = str(tmp_path / "sub" / "rotate-pulled.json")
    rs.write_marker(path, 9)
    assert rs.read_marker(path) == 9


def test_marker_missing_is_zero(tmp_path):
    assert rs.read_marker(str(tmp_path / "nope.json")) == 0


def test_marker_broken_json_is_zero(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    assert rs.read_marker(str(path)) == 0


# ---------- check_fresh

def test_check_fresh_router_ahead_is_false(tmp_path):
    marker = str(tmp_path / "m.json")
    rs.write_marker(marker, 4)
    ok, router_gen, pulled_gen = rs.check_fresh("G|5|1700000000\n", marker)
    assert (ok, router_gen, pulled_gen) == (False, 5, 4)


def test_check_fresh_equal_is_true(tmp_path):
    marker = str(tmp_path / "m.json")
    rs.write_marker(marker, 5)
    assert rs.check_fresh("G|5|1700000000\n", marker)[0] is True


def test_check_fresh_marker_ahead_is_true(tmp_path):
    marker = str(tmp_path / "m.json")
    rs.write_marker(marker, 7)
    assert rs.check_fresh("G|5|1700000000\n", marker) == (True, 5, 7)


def test_check_fresh_no_ledger_no_marker_is_true(tmp_path):
    assert rs.check_fresh("", str(tmp_path / "none.json")) == (True, 0, 0)
