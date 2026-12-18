import copy
import importlib.util
import json
import pathlib
import shutil

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "drc", ROOT / "dry-run-config.py")
drc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drc)

CORE = ROOT / "out" / "sing-box-1.14.4-windows" / "sing-box.exe"

CFG = {
    "log": {"level": "warn"},
    "inbounds": [
        {"type": "tun", "tag": "tun-in"},
        {"type": "redirect", "tag": "redir-in", "listen": "0.0.0.0", "listen_port": 7878},
        {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 5335},
        {"type": "mixed", "tag": "mx-in", "listen": "127.0.0.1", "listen_port": 9091},
        {"type": "redirect", "tag": "forced-in", "listen": "0.0.0.0", "listen_port": 7879},
    ],
    "outbounds": [
        {"type": "urltest", "tag": "auto", "outbounds": ["a", "b"], "url": "x", "interval": "5m"},
        {"type": "selector", "tag": "proxy", "outbounds": ["auto"]},
        {"type": "direct", "tag": "direct"},
    ],
    "route": {
        "rules": [
            {"inbound": ["dns-in"], "action": "hijack-dns"},
            {"inbound": ["forced-in"], "outbound": "proxy"},
            {"rule_set": ["tunnel-default"], "outbound": "proxy"},
        ],
        "rule_set": [
            {"type": "local", "tag": "up-x", "format": "binary", "path": "/etc/sing-box/rulesets/up-x.srs"},
            {"type": "local", "tag": "ru-blocked", "format": "binary", "path": "/etc/sing-box/rulesets/ru-blocked.srs"},
            {"type": "local", "tag": "user-tunnel", "format": "source", "path": "/etc/sing-box/rulesets/user-tunnel.json"},
        ],
    },
    "dns": {
        "servers": [{"type": "udp", "tag": "local-direct", "server": "1.1.1.1"}],
        "rules": [{"inbound": ["dns-in"], "server": "local-direct"}],
        "final": "doh-direct",
    },
    "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"},
                    "cache_file": {"enabled": True, "path": "/tmp/c.db"}},
}


@pytest.fixture
def rsdir(tmp_path):
    (tmp_path / "up-x.srs").write_bytes(b"x")
    (tmp_path / "ru-blocked.json").write_text(json.dumps(
        {"version": 3, "rules": [{"domain_suffix": ["a.ru"]}]}))
    (tmp_path / "user-tunnel.json").write_text(json.dumps(
        {"version": 3, "rules": [{"domain_suffix": ["b.com"]}]}))
    return tmp_path


def test_pc_candidate_drops_linux_only_and_shifts_ports(rsdir, tmp_path):
    cfg = copy.deepcopy(CFG)
    c, notes = drc.pc_candidate(cfg, legacy=False, workdir=str(tmp_path))
    assert [i["tag"] for i in c["inbounds"]] == ["mx-in"]
    assert c["inbounds"][0]["listen"] == "127.0.0.1"
    assert c["inbounds"][0]["listen_port"] != 9091
    # правила, ссылавшиеся на убранные входы, сняты (и в route, и в dns)
    assert all("inbound" not in r for r in c["route"]["rules"])
    assert all("inbound" not in r for r in c["dns"]["rules"])
    # селекторы не опрашивают ноды
    proxy = next(o for o in c["outbounds"] if o["tag"] == "proxy")
    assert proxy["outbounds"] == ["direct"] and proxy["default"] == "direct"
    auto = next(o for o in c["outbounds"] if o["tag"] == "auto")
    assert auto["type"] == "selector" and "url" not in auto
    assert c["experimental"]["clash_api"]["external_controller"] != "127.0.0.1:9090"
    assert c["experimental"]["cache_file"]["path"].replace("\\", "/").startswith(
        str(tmp_path).replace("\\", "/"))
    assert cfg == CFG                                   # исходный конфиг не тронут
    assert sum("убран — на ПК" in n for n in notes) == 4


def test_pc_candidate_legacy_drops_experimental(rsdir, tmp_path):
    c, notes = drc.pc_candidate(copy.deepcopy(CFG), legacy=True, workdir=str(tmp_path))
    assert "experimental" not in c
    assert any("experimental убран" in n for n in notes)


def test_pc_mirror_copies_source_compiles_missing_binary(rsdir, tmp_path):
    if not CORE.exists():
        pytest.skip("нет локального ядра sing-box 1.14.4 для Windows (out/sing-box-1.14.4-windows)")
    cfg = copy.deepcopy(CFG)
    mirror = tmp_path / "mirror"
    notes, problems = drc.pc_mirror(cfg, src_dir=str(rsdir), mirror=str(mirror),
                                    core=str(CORE))
    assert problems == []
    assert (mirror / "up-x.srs").read_bytes() == b"x"
    assert (mirror / "user-tunnel.json").exists()
    # ru-blocked: .srs нет -> скомпилирован из .json тем же ядром
    assert (mirror / "ru-blocked.srs").exists()
    assert any("ru-blocked" in n for n in notes)
    # пути в конфиге переписаны на файлы зеркала
    paths = {s["tag"]: s["path"] for s in cfg["route"]["rule_set"]}
    assert paths["ru-blocked"].replace("\\", "/").endswith("mirror/ru-blocked.srs")
    assert paths["user-tunnel"].replace("\\", "/").endswith("mirror/user-tunnel.json")


def test_pc_mirror_reports_missing_ruleset(tmp_path):
    cfg = copy.deepcopy(CFG)
    notes, problems = drc.pc_mirror(cfg, src_dir=str(tmp_path / "empty"),
                                    mirror=str(tmp_path / "m2"), core=str(CORE))
    assert problems and "build-rulesets" in problems[0]
