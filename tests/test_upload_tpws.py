#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_upload_tpws.py - инструмент заливки движка полосы (офлайн, без SSH).

Проверяется:
  * ожидаемый sha256 движка совпадает с TPWS_SHA256 в jeton/zapret.sh (одна правда);
  * чанки base64 не превышают 5460 символов (SSH Jeton рвёт сессию >20 КБ, правило 2);
  * заливка идёт атомарно (через .new + mv) и файл на выходе побайтово равен исходному;
  * при совпавшем хеше на роутере инструмент ничего не пишет (идемпотентность).

Полностью офлайн: SSH замокан фейковой busybox-оболочкой.
"""
import base64
import hashlib
import importlib.util
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("upload_tpws", ROOT / "upload-tpws.py")
up = importlib.util.module_from_spec(spec)
sys.path.insert(0, str(ROOT))
spec.loader.exec_module(up)


class FakeShell:
    """Фейковая busybox-оболочка: помнит файлы и выполняет нужные команды."""

    def __init__(self, files=None):
        self.files = dict(files or {})
        self.cmds = []

    def run(self, cmd, timeout=60):
        self.cmds.append(cmd)
        m = re.match(r"rm -f (.+)$", cmd)
        if m:
            for p in m.group(1).split():
                self.files.pop(p, None)
            return 0, ""
        m = re.match(r"printf '%s' '([^']*)' >> (\S+)$", cmd)
        if m:
            path = m.group(2)
            self.files[path] = self.files.get(path, b"") + m.group(1).encode()
            return 0, ""
        m = re.match(r"sha256sum (\S+)", cmd)
        if m:
            data = self.files.get(m.group(1))
            if data is None:
                return 0, ""
            return 0, f"{hashlib.sha256(data).hexdigest()}  {m.group(1)}\n"
        m = re.match(r"base64 -d (\S+) > (\S+) && chmod 755 (\S+) && mv (\S+) (\S+); "
                     r"rm -f (.+); sha256sum (\S+)$", cmd)
        if m:
            data = base64.b64decode(self.files.get(m.group(1), b""))
            self.files[m.group(5)] = data
            for p in m.group(6).split():
                self.files.pop(p, None)
            return 0, f"{hashlib.sha256(data).hexdigest()}  {m.group(7)}\n"
        return 0, ""


def test_expected_hash_matches_zapret_script():
    """sha256 движка в инструменте и в jeton/zapret.sh - одна правда."""
    src = (ROOT / "jeton" / "zapret.sh").read_text(encoding="utf-8")
    m = re.search(r'TPWS_SHA256="\$\{ZAPRET_TPWS_SHA256:-([0-9A-Fa-f]{64})\}"', src)
    assert m, "в jeton/zapret.sh не найден TPWS_SHA256 по умолчанию"
    assert m.group(1).lower() == up.EXPECT_SHA256.lower(), (
        f"sha256 разошёлся: инструмент {up.EXPECT_SHA256}, скрипт {m.group(1)}"
    )


def test_chunk_size_respects_ssh_limit():
    """Каждый чанк ≤ 5460 символов, команда целиком < 20 КБ."""
    data = bytes(range(256)) * 200          # ~51 КБ
    shell = FakeShell()
    ok, _ = up.upload_engine(shell.run, data)
    assert ok
    chunks = [c for c in shell.cmds if c.startswith("printf ")]
    assert chunks, "чанки не записались"
    for c in chunks:
        payload = re.search(r"'([^']*)'", c).group(1)
        assert len(payload) <= up.CHUNK, f"чанк {len(payload)} > {up.CHUNK}"
        assert len(c) < 20000, f"команда {len(c)} байт - рвёт SSH-сессию"


def test_upload_is_atomic_and_byte_exact():
    """На роутере файл побайтово равен исходному, запись - через .new + mv."""
    data = b"\x00\x01binary-ish\xff" * 500
    shell = FakeShell()
    ok, report = up.upload_engine(shell.run, data)
    assert ok, report
    assert shell.files[up.REMOTE] == data, "файл на роутере отличается от исходного"
    assert not any(p.endswith(".new") for p in shell.files), "временный файл не убран"
    assert any("mv " in c for c in shell.cmds), "нет атомарного mv"
    assert hashlib.sha256(shell.files[up.REMOTE]).hexdigest() == hashlib.sha256(data).hexdigest()


def test_remote_sha256_is_read_from_router():
    """Хеш на роутере читается и разбирается."""
    data = b"tpws"
    shell = FakeShell({up.REMOTE: data})
    got = up.remote_sha256(shell.run)
    assert got == hashlib.sha256(data).hexdigest()


def test_same_hash_means_no_upload():
    """Тот же хеш на роутере - заливка не нужна (идемпотентность)."""
    sha = "a" * 64
    assert up.plan_upload(sha, sha) is False
    assert up.plan_upload(sha, sha, force=True) is True
    assert up.plan_upload("b" * 64, sha) is True


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
