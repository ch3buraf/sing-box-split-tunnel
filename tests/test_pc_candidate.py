#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты общего модуля подготовки кандидата `pc_candidate.py` (12.12).

Модуль вынесен из двух гейтов (`dry-run-config.py`, `dry-run-pc.py`), потому что
правила «что убрать / куда сдвинуть порт / urltest -> selector» были продублированы
и разъехались. Эти тесты фиксируют общее поведение; различие гейтов (у одного
DNS-вход убирается, у другого остаётся) проверяется в их собственных тестах.
"""
import copy
import importlib.util
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("pcc", ROOT / "pc_candidate.py")
pcc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pcc)

CFG = {
    "log": {"level": "warn"},
    "inbounds": [
        {"type": "tun", "tag": "tun-in"},
        {"type": "redirect", "tag": "redir-in", "listen": "0.0.0.0", "listen_port": 7878},
        {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 5335},
        {"type": "mixed", "tag": "mx-in", "listen": "127.0.0.1", "listen_port": 9091},
    ],
    "outbounds": [{"type": "urltest", "tag": "auto", "outbounds": ["a", "b"], "url": "x", "interval": "5m"}],
    "route": {"rules": [{"inbound": ["dns-in"], "action": "hijack-dns"}]},
    "dns": {"rules": [{"inbound": ["tun-in"], "server": "local-direct"}]},
    "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}},
}

PORTS = {"mixed": 29091, "dns": 25335, "api": 29090}


def test_source_config_not_mutated():
    src = copy.deepcopy(CFG)
    pcc.drop_linux_inbounds(src)
    pcc.shift_ports(src, PORTS)
    pcc.urltest_to_selector(src)
    assert src == CFG, "исходный конфиг не должен мутироваться"


def test_drop_linux_inbounds_removes_and_reports():
    c, notes = pcc.drop_linux_inbounds(copy.deepcopy(CFG))
    tags = [i["tag"] for i in c["inbounds"]]
    assert "tun-in" not in tags and "redir-in" not in tags
    assert sum("убран" in n for n in notes) == 2
    # правила, ссылающиеся на снятые входы, тоже сняты; dns-in уцелел — его правило остаётся
    assert all("tun-in" not in (r.get("inbound") or []) for r in c["route"]["rules"])
    assert all("tun-in" not in (r.get("inbound") or []) for r in c["dns"]["rules"])
    assert any(r.get("inbound") == ["dns-in"] for r in c["route"]["rules"])


def test_drop_linux_inbounds_can_keep_direct():
    """`direct`-вход (DNS) гейт dry-run-pc.py оставляет — по нему живой резолв."""
    c, notes = pcc.drop_linux_inbounds(copy.deepcopy(CFG), ("tun", "redirect", "tproxy"))
    tags = [i["tag"] for i in c["inbounds"]]
    assert "dns-in" in tags, "DNS-вход должен остаться"
    assert "tun-in" not in tags


def test_drop_linux_inbounds_without_dns_block():
    """Конфиг без блока dns не должен ронять функцию."""
    cfg = copy.deepcopy(CFG)
    del cfg["dns"]
    c, _ = pcc.drop_linux_inbounds(cfg)
    assert c["dns"]["rules"] == []


def test_shift_ports_moves_mixed_and_dns():
    c, notes = pcc.shift_ports(copy.deepcopy(CFG), PORTS)
    by_tag = {i["tag"]: i for i in c["inbounds"]}
    assert by_tag["mx-in"]["listen_port"] == PORTS["mixed"]
    assert by_tag["dns-in"]["listen_port"] == PORTS["dns"]
    assert by_tag["mx-in"]["listen"] == "127.0.0.1"
    assert c["experimental"]["clash_api"]["external_controller"] == f"127.0.0.1:{PORTS['api']}"


def test_shift_ports_avoids_taken():
    """Занятый порт обходится — предпочтительный не выдаётся дважды."""
    c, _ = pcc.shift_ports(copy.deepcopy(CFG), PORTS)
    by_tag = {i["tag"]: i.get("listen_port") for i in c["inbounds"]}
    assert by_tag["mx-in"] == PORTS["mixed"]
    assert by_tag["dns-in"] == PORTS["dns"]
    # если предпочтительный порт занят — берём соседний
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", PORTS["mixed"]))
        try:
            c2, _ = pcc.shift_ports(copy.deepcopy(CFG), PORTS)
            by_tag2 = {i["tag"]: i.get("listen_port") for i in c2["inbounds"]}
            assert by_tag2["mx-in"] != PORTS["mixed"], "занятый порт нельзя выдавать"
        finally:
            s.close()


def test_urltest_to_selector():
    c, notes = pcc.urltest_to_selector(copy.deepcopy(CFG))
    o = c["outbounds"][0]
    assert o["type"] == "selector" and o["default"] == "a"
    assert "url" not in o and "interval" not in o
    assert notes


def test_point_rulesets_to_prefers_srs(tmp_path):
    (tmp_path / "up-x.srs").write_bytes(b"\x00")
    (tmp_path / "ru-blocked.json").write_text("{}", encoding="utf-8")
    cfg = copy.deepcopy(CFG)
    cfg["route"]["rule_set"] = [
        {"type": "local", "tag": "up-x", "format": "binary", "path": "/etc/up-x.srs"},
        {"type": "local", "tag": "ru-blocked", "format": "source", "path": "/etc/ru-blocked.json"},
    ]
    c, notes, missing = pcc.point_rulesets_to(cfg, str(tmp_path))
    rs = {r["tag"]: r for r in c["route"]["rule_set"]}
    assert rs["up-x"]["path"].endswith("up-x.srs")
    assert rs["ru-blocked"]["format"] == "source"
    assert missing == []


def test_point_rulesets_to_reports_missing(tmp_path):
    cfg = copy.deepcopy(CFG)
    cfg["route"]["rule_set"] = [{"type": "local", "tag": "nope", "format": "binary", "path": "/x.srs"}]
    c, notes, missing = pcc.point_rulesets_to(cfg, str(tmp_path))
    assert missing == ["nope"]
    assert any("nope" in n for n in notes)


def test_set_log_points_to_workdir(tmp_path):
    c = pcc.set_log(copy.deepcopy(CFG), str(tmp_path))
    assert c["log"]["output"].startswith(str(tmp_path))
    assert c["log"]["level"] == "info"


def test_free_port_returns_preferred_when_free():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # порт занят нами — ищем свободный рядом
    p = pcc.free_port(port, {port})
    assert p != port
