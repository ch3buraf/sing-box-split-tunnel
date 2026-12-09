import copy
import importlib.util
import pathlib

import pytest

spec = importlib.util.spec_from_file_location(
    "drpc", pathlib.Path(__file__).resolve().parent.parent / "dry-run-pc.py")
drpc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drpc)

PORTS = {"mixed": 29091, "dns": 25335, "api": 29090}
CFG = {
    "log": {"level": "warn"},
    "inbounds": [
        {"type": "tun", "tag": "tun-in"},
        {"type": "redirect", "tag": "redir-in", "listen": "0.0.0.0", "listen_port": 7878},
        {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 5335},
        {"type": "mixed", "tag": "mx-in", "listen": "127.0.0.1", "listen_port": 9091},
    ],
    "outbounds": [{"type": "urltest", "tag": "auto", "outbounds": ["a", "b"], "url": "x", "interval": "5m"},
                  {"type": "selector", "tag": "proxy", "outbounds": ["auto"]}],
    "route": {"rule_set": [
        {"type": "local", "tag": "up-x", "format": "binary", "path": "/etc/sing-box/rulesets/up-x.srs"},
        {"type": "local", "tag": "ru-blocked", "format": "binary", "path": "/etc/sing-box/rulesets/ru-blocked.srs"},
        {"type": "local", "tag": "user-tunnel", "format": "source", "path": "/etc/sing-box/rulesets/user-tunnel.json"},
    ]},
    "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}, "cache_file": {"enabled": True, "path": "/tmp/c.db"}},
}


@pytest.fixture
def rsdir(tmp_path):
    (tmp_path / "up-x.srs").write_bytes(b"x")
    (tmp_path / "ru-blocked.json").write_text("{}")      # только исходник — роутер компилирует его у себя
    (tmp_path / "user-tunnel.json").write_text("{}")
    return tmp_path


def test_inbounds_ports_rulesets_api(rsdir, tmp_path):
    src = copy.deepcopy(CFG)
    c, notes = drpc.pc_candidate(src, str(rsdir), PORTS, str(tmp_path))
    assert [i["tag"] for i in c["inbounds"]] == ["dns-in", "mx-in"]
    assert {i["tag"]: i["listen_port"] for i in c["inbounds"]} == {"dns-in": 25335, "mx-in": 29091}
    rs = {r["tag"]: r for r in c["route"]["rule_set"]}
    assert rs["up-x"]["format"] == "binary" and rs["up-x"]["path"].endswith("up-x.srs")
    assert rs["ru-blocked"]["format"] == "source" and rs["ru-blocked"]["path"].endswith("ru-blocked.json")
    assert c["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:29090"
    assert c["experimental"]["cache_file"]["path"].startswith(str(tmp_path))
    assert c["log"]["level"] == "info"
    assert src == CFG                                     # исходный конфиг не тронут
    assert sum("убран" in n for n in notes) == 2


def test_urltest_becomes_selector_without_probe(rsdir, tmp_path):
    c, _ = drpc.pc_candidate(copy.deepcopy(CFG), str(rsdir), PORTS, str(tmp_path))
    auto = next(o for o in c["outbounds"] if o["tag"] == "auto")
    assert auto["type"] == "selector" and auto["default"] == "a"
    assert "url" not in auto and "interval" not in auto


def test_missing_ruleset_is_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="build-rulesets"):
        drpc.pc_candidate(copy.deepcopy(CFG), str(tmp_path), PORTS, str(tmp_path))
