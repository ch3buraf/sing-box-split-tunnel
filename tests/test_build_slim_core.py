"""Offline tests for tools/build-slim-core.ps1 (slim sing-box 1.14.4 core, armv5).

No network, no build: the script is checked as a source artifact.
"""
import hashlib
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "tools" / "build-slim-core.ps1"
GITIGNORE = REPO / ".gitignore"
OUT_BIN = REPO / "out" / "sing-box-1.14.4-slim-armv5" / "sing-box"

EXPECTED_SHA256 = "F6A34FD4556D21AC9088AD2D16BA153A2AA1204A08BA1149B2A283BD79DD62C3"
REQUIRED_TAGS = ("with_gvisor", "with_utls", "with_clash_api")


@pytest.fixture(scope="module")
def script_text() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def test_script_exists():
    assert SCRIPT.is_file(), "tools/build-slim-core.ps1 missing"


def test_script_is_ascii_only(script_text):
    raw = SCRIPT.read_bytes()
    bad = [b for b in raw if b > 127]
    assert not bad, "script must be ASCII only (Windows PowerShell 5.1)"


def test_cross_compile_env(script_text):
    assert "GOOS" in script_text and "GOOS = 'linux'" in script_text
    assert "GOARCH" in script_text and "GOARCH = 'arm'" in script_text
    assert "GOARM" in script_text and "GOARM = '5'" in script_text
    assert "CGO_ENABLED" in script_text and "CGO_ENABLED = '0'" in script_text
    assert "GOTOOLCHAIN = 'local'" in script_text


def test_required_build_tags(script_text):
    tags_line = re.search(r"\$BuildTags\s*=\s*'([^']+)'", script_text)
    assert tags_line, "build tags constant not found"
    tags = [t.strip() for t in tags_line.group(1).split(",")]
    for required in REQUIRED_TAGS:
        assert required in tags, "missing required build tag: %s" % required
    assert len(REQUIRED_TAGS) == 3


def test_expected_sha256_constant_present(script_text):
    assert EXPECTED_SHA256 in script_text


def test_gitignore_ignores_slim_binary_dir():
    assert GITIGNORE.is_file(), ".gitignore missing"
    rel = "out/sing-box-1.14.4-slim-armv5/sing-box"
    proc = subprocess.run(
        ["git", "check-ignore", "-q", rel],
        cwd=str(REPO),
        capture_output=True,
    )
    assert proc.returncode == 0, "slim binary dir is not ignored by git"


def test_built_binary_matches_expected_sha256():
    if not OUT_BIN.is_file():
        pytest.skip("slim binary not built yet: %s" % OUT_BIN)
    digest = hashlib.sha256(OUT_BIN.read_bytes()).hexdigest().upper()
    assert digest == EXPECTED_SHA256, "sha256 mismatch for %s" % OUT_BIN
