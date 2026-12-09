#!/usr/bin/env python3
"""Тесты проверки свежести ротатора в diag-ax3000.py (health) — без сети и без роутера.

Проверяется чистая функция rotator_freshness(): выбор источника метки и честность вердикта.
"""
import importlib.util
import os
import re
import sys
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("diag_ax3000", os.path.join(ROOT, "diag-ax3000.py"))
diag = importlib.util.module_from_spec(spec)
sys.path.insert(0, ROOT)
spec.loader.exec_module(diag)

MAX = diag.ROT_MAX_AGE_S


def test_no_source_is_honest_red():
    """Нет ни одного признака — строка красная, а не «зелёная с нулём»."""
    age, src, ok = diag.rotator_freshness({})
    assert age == "none", age
    assert src == "нет данных", src
    assert ok is False


def test_state_marker_fresh_is_green():
    """Метка в sub-rotate.state (живой источник) — источник и возраст как в отчёте."""
    age, src, ok = diag.rotator_freshness({"rot_age_state": "1200"})
    assert age == "1200"
    assert "sub-rotate.state" in src, src
    assert ok is True


def test_state_marker_stale_is_red():
    """Признак старше 6.5 ч — честно красная (крон мог не отработать)."""
    age, src, ok = diag.rotator_freshness({"rot_age_state": str(MAX + 1)})
    assert age == str(MAX + 1)
    assert ok is False


def test_boundary_is_inclusive():
    """Ровно 6.5 ч — ещё зелёная, секунда сверх — красная."""
    assert diag.rotator_freshness({"rot_age_state": str(MAX)})[2] is True
    assert diag.rotator_freshness({"rot_age_state": str(MAX + 1)})[2] is False


def test_mtime_fallback_used_when_no_other_source():
    """Время изменения файла — запасной признак, если метки времени нет."""
    age, src, ok = diag.rotator_freshness({"rot_age_mtime": "300"})
    assert age == "300"
    assert "sub-rotate.state" in src, src
    assert ok is True


def test_freshest_source_wins():
    """Из нескольких признаков берётся самый свежий, источник называется верно."""
    age, src, ok = diag.rotator_freshness({
        "rot_age_s": "5000",
        "rot_age_state": "700",
        "rot_age_mtime": "9000",
    })
    assert age == "700", age
    assert "sub-rotate.state" in src, src
    assert ok is True


def test_journal_marker_used_when_freshest():
    """Метка [ROTATE] в журнале — источник номер один, если она свежее остальных."""
    age, src, ok = diag.rotator_freshness({"rot_age_s": "60", "rot_age_state": "9000"})
    assert age == "60"
    assert "журнал" in src, src
    assert ok is True


def test_non_numeric_ignored():
    """Нечисловой источник (none/пусто/мусор) не считается признаком."""
    age, src, ok = diag.rotator_freshness({
        "rot_age_s": "none",
        "rot_age_state": "",
        "rot_age_mtime": "none",
    })
    assert age == "none"
    assert ok is False


def test_never_green_without_marker():
    """Строка не может стать зелёной без реального признака (никакой константы)."""
    for metrics in ({}, {"rot_age_s": "none"}, {"rot_age_state": ""},
                    {"rot_age_mtime": "none"}, {"rot_age_s": "-5"}):
        age, src, ok = diag.rotator_freshness(metrics)
        assert ok is False, metrics
        assert age in ("none", "-5"), (age, metrics)


def _health_probe_url(key: str):
    """Адрес, который health мерит по метрике key (None, если метрики нет)."""
    for line in diag.HEALTH_SH.splitlines():
        if f'echo "{key}=' in line:
            # в строке несколько адресов (например -x http://127.0.0.1:9091 и цель) -
            # цель это ПОСЛЕДНИЙ http(s)-адрес
            found = re.findall(r"https?://([^/\"\s]+)", line)
            if found:
                return found[-1]
    return None


def _band_domains():
    """Домены полосы (jeton/zapret.hostlist) - те, что уходят в zapret-socks."""
    path = Path(ROOT) / "jeton" / "zapret.hostlist"
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line.lower())
    return out


def test_tunnel_probe_is_not_a_band_domain():
    """Проба тоннеля не должна идти через домен полосы.

    09.12.2026: health мерил тоннель через www.youtube.com, но YouTube уходит в полосу
    (zapret-direct -> zapret-socks). RST от DPI давал 000 примерно в 3 пробах из 8, и
    строка «тоннель пропускает трафик» краснела, хотя тоннель был жив (Discord 8/8).
    """
    url = _health_probe_url("tun")
    assert url, "в HEALTH_SH нет пробы tun="
    host = url.split(":")[0].lower()
    for dom in _band_domains():
        assert not (host == dom or host.endswith("." + dom)), (
            f"проба тоннеля идёт через домен полосы: {host} (полоса: {dom})"
        )


def test_band_probe_is_a_band_domain():
    """Строка полосы, наоборот, должна мерить домен полосы."""
    url = _health_probe_url("band")
    assert url, "в HEALTH_SH нет пробы band="
    host = url.split(":")[0].lower()
    assert any(host == d or host.endswith("." + d) for d in _band_domains()), (
        f"проба полосы идёт не через домен полосы: {host}"
    )


def test_band_ok_tolerates_flapping():
    """Полоса флапает сама: зелёная при >=1 успешной пробе из трёх, красная при нуле."""
    assert diag.band_ok("1/3") is True
    assert diag.band_ok("3/3") is True
    assert diag.band_ok("0/3") is False
    assert diag.band_ok("нет") is False
    assert diag.band_ok("") is False


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
