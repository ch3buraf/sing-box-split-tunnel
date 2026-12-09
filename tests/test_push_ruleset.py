import importlib.util
import pathlib

import pytest

spec = importlib.util.spec_from_file_location(
    "prs", pathlib.Path(__file__).resolve().parent.parent / "push-ruleset.py")
prs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prs)

CFG = {"route": {"rule_set": [
    {"type": "local", "tag": "user-tunnel", "format": "source", "path": "/etc/sing-box/rulesets/user-tunnel.json"},
    {"type": "local", "tag": "blocked", "format": "binary", "path": "/etc/sing-box/rulesets/blocked.srs"},
    {"type": "remote", "tag": "far", "url": "https://example.invalid/x.srs"},
]}}
DATA = b'{"version": 3, "rules": []}'


def test_source_and_binary_targets_and_marker():
    fmt, remote, marker, md5 = prs.plan(CFG, "user-tunnel", DATA)
    assert (fmt, remote, marker) == ("source", "/etc/sing-box/rulesets/user-tunnel.json",
                                     "/etc/sing-box/rulesets/user-tunnel.src.md5")
    assert len(md5) == 32
    fmt, remote, marker, _ = prs.plan(CFG, "blocked", DATA)
    assert (fmt, marker) == ("binary", "/etc/sing-box/rulesets/blocked.src.md5")


def test_refuses_unknown_remote_and_broken_json():
    with pytest.raises(ValueError):
        prs.plan(CFG, "nope", DATA)
    with pytest.raises(ValueError):
        prs.plan(CFG, "far", DATA)
    with pytest.raises(ValueError):
        prs.plan(CFG, "user-tunnel", b'{"version": 3,')
