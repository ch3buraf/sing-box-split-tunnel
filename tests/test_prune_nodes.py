import copy
import importlib.util
import pathlib

import pytest

spec = importlib.util.spec_from_file_location(
    "prune_nodes", pathlib.Path(__file__).resolve().parent.parent / "prune-nodes.py")
pn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pn)

CFG = {
    "outbounds": [
        {"type": "selector", "tag": "proxy", "outbounds": ["auto", "a", "b", "dead", "emerg"], "default": "dead"},
        {"type": "urltest", "tag": "auto", "outbounds": ["a", "dead"]},
        {"type": "vless", "tag": "a"}, {"type": "vless", "tag": "b"},
        {"type": "vless", "tag": "dead"}, {"type": "vless", "tag": "emerg"},
        {"type": "direct", "tag": "direct"},
    ],
    "route": {"final": "proxy", "rules": [{"ip_cidr": ["1.2.3.4/32"], "outbound": "direct"}]},
}


def test_removes_outbound_refs_default_and_creds():
    cfg, creds, rep = pn.prune(copy.deepcopy(CFG), {"dead": {"x": 1}, "a": {}}, ["dead"], "emerg")
    tags = [o["tag"] for o in cfg["outbounds"]]
    assert "dead" not in tags
    sel = cfg["outbounds"][0]
    assert sel["outbounds"] == ["auto", "a", "b", "emerg"] and "default" not in sel
    assert cfg["outbounds"][1]["outbounds"] == ["a"]
    assert creds == {"a": {}}


def test_refuses_emerg_node():
    with pytest.raises(ValueError, match="EMERG"):
        pn.prune(copy.deepcopy(CFG), {}, ["emerg"], "emerg")


def test_refuses_empty_group():
    with pytest.raises(ValueError, match="опустеет"):
        pn.prune(copy.deepcopy(CFG), {}, ["a", "dead"], "emerg")


def test_refuses_reference_outside_groups():
    cfg = copy.deepcopy(CFG)
    cfg["route"]["rules"].append({"domain": ["x"], "outbound": "b"})
    with pytest.raises(ValueError, match="вне групп"):
        pn.prune(cfg, {}, ["b"], "emerg")


def test_refuses_unknown_tag():
    with pytest.raises(ValueError, match="нет в конфиге"):
        pn.prune(copy.deepcopy(CFG), {}, ["nope"], "emerg")


def test_emerg_parse():
    assert pn.emerg_node("X=1\nEMERG_NODE=pay-provc2-RU  # c\n") == "pay-provc2-RU"
