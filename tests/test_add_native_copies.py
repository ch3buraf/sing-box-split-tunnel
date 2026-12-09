import copy
import importlib.util
import pathlib

import pytest

spec = importlib.util.spec_from_file_location(
    "anc", pathlib.Path(__file__).resolve().parent.parent / "add-native-copies.py")
anc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(anc)

CFG = {"outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["auto", "b-NL", "b-UK", "x"]},
    {"type": "urltest", "tag": "auto", "outbounds": ["x", "b-NL"]},
    {"type": "vless", "tag": "x", "server": "x.example"},
    {"type": "socks", "tag": "b-NL", "server": "127.0.0.1", "server_port": 10881},
    {"type": "socks", "tag": "b-UK", "server": "127.0.0.1", "server_port": 10885},
]}
CREDS = {t: {"server": f"{t}.example", "port": 443, "uuid": "u-" + t, "sni": f"{t}.example", "pbk": "K" * 43,
             "sid": "ab", "fp": "firefox", "flow": "xtls-rprx-vision"} for t in ("b-NL", "b-UK")}


def test_adds_copy_selector_and_swaps_pool():
    cfg, _ = anc.add(copy.deepcopy(CFG), CREDS, ["b-NL", "b-UK"])
    by = {o["tag"]: o for o in cfg["outbounds"]}
    n = by["b-NL-sb"]
    assert n["type"] == "vless" and n["server"] == "b-NL.example" and n["uuid"] == "u-b-NL"
    assert n["tls"]["reality"]["public_key"] == "K" * 43 and n["flow"] == "xtls-rprx-vision"
    assert by["proxy"]["outbounds"] == ["auto", "b-NL", "b-NL-sb", "b-UK", "b-UK-sb", "x"]
    assert by["auto"]["outbounds"] == ["x", "b-NL-sb"]           # мостовая ушла из пула, прямая вместо неё
    assert by["b-NL"]["type"] == "socks"                         # мост остаётся резервом


def test_idempotent_and_updates_creds():
    cfg, _ = anc.add(copy.deepcopy(CFG), CREDS, ["b-NL"])
    creds2 = copy.deepcopy(CREDS)
    creds2["b-NL"]["server"] = "new.example"
    cfg, _ = anc.add(cfg, creds2, ["b-NL"])
    tags = [o["tag"] for o in cfg["outbounds"]]
    assert tags.count("b-NL-sb") == 1
    assert next(o for o in cfg["outbounds"] if o["tag"] == "b-NL-sb")["server"] == "new.example"
    sel = next(o for o in cfg["outbounds"] if o["tag"] == "proxy")
    assert sel["outbounds"].count("b-NL-sb") == 1


def test_refuses_non_bridge_and_missing_creds():
    with pytest.raises(ValueError, match="не мостовая"):
        anc.add(copy.deepcopy(CFG), CREDS, ["x"])
    with pytest.raises(ValueError, match="нет кредов"):
        anc.add(copy.deepcopy(CFG), {}, ["b-NL"])
