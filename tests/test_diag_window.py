#!/usr/bin/env python3
"""Тесты окна «последние N часов» в diag-ax3000.py и diag-log-24h.sh (16.12) — без сети и без роутера.

Основание: окно сводок было вшито — diag-log-24h.sh считал ровно 24 ч, `run` не передавал скрипту
аргументы (сводка за другой период = копия скрипта в .work/), а outages считал показатели только
«до/после активации governor v4.6» — разовый приём 26.11. Теперь: `run <файл.sh> [аргументы…]`,
`outages --hours N`; окно считается в домене времени журнала, а не в «истинном» epoch
(пояса ПК и роутера различаются на час — край окна уезжал бы).
"""
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("diag_ax3000", os.path.join(ROOT, "diag-ax3000.py"))
diag = importlib.util.module_from_spec(spec)
sys.path.insert(0, ROOT)
spec.loader.exec_module(diag)

NOW_STR = "2026-12-17 03:14:00"


def _epoch(text):
    """штамп журнала → секунды тем же способом, что и diag (_ts_sec: местное время ПК)."""
    return diag._ts_sec(text)


def _router_run(now_str=NOW_STR, epoch_shift=0, log_text=""):
    """фейк SSH: на вопрос времени роутера отвечает now_str (epoch со сдвигом epoch_shift + строка),
    на cat журнала — log_text, остальное игнорирует."""
    def run(cmd, timeout=30):
        if cmd.startswith("date +%s;"):
            return f"{int(_epoch(now_str)) + epoch_shift}\n{now_str}", ""
        if cmd.startswith("cat /opt/var/log/subhub/subhub.log"):
            return log_text, ""
        return "", ""
    return run


def _line(day, hhmmss="12:00:00", body="[POOL] ИТОГ(API) sel=a"):
    return f"2026-12-{day:02d} {hhmmss} {body}"


# ── run <файл.sh> [аргументы…] ──────────────────────────────────────────────────

def _run_commands(tmp_path, script_args):
    script = tmp_path / "s.sh"
    script.write_text("echo hours=$1\n", encoding="utf-8")
    cmds = []

    def run(cmd, timeout=30):
        cmds.append(cmd)
        return "", ""
    diag.mode_run(run, str(script), 30, script_args)
    sh = [c for c in cmds if c.startswith("sh /tmp/diagax-run.sh")]
    assert len(sh) == 1, cmds
    return sh[0]


def test_run_passes_args_as_positionals(tmp_path):
    """аргументы после пути уходят скрипту как $1 $2; с пробелами — в кавыках."""
    cmd = _run_commands(tmp_path, ("48", "a b"))
    assert cmd.startswith("sh /tmp/diagax-run.sh 48 'a b' 2>&1; printf"), cmd


def test_run_without_args_command_unchanged(tmp_path):
    """без аргументов командная строка та же, что до 16.12 (лишнего пробела нет)."""
    cmd = _run_commands(tmp_path, ())
    assert cmd.startswith("sh /tmp/diagax-run.sh 2>&1; printf"), cmd


def test_run_arg_with_shell_metachars_is_quoted(tmp_path):
    """аргумент не может дописать команду в строку sh (инъекция через аргумент)."""
    cmd = _run_commands(tmp_path, ("48; rm -rf /tmp/x",))
    assert cmd.startswith("sh /tmp/diagax-run.sh '48; rm -rf /tmp/x' 2>&1; printf"), cmd


# ── --hours N ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value", ["48", " 12 ", 1])
def test_parse_hours_accepts_positive_int(value):
    assert diag.parse_hours(value) == int(str(value).strip())


@pytest.mark.parametrize("value", ["0", "-1", "abc", "", "4.5", None])
def test_parse_hours_rejects_garbage(value):
    """мусор — ошибка, а не «по умолчанию 24»: окно нельзя подменить молча."""
    with pytest.raises(ValueError):
        diag.parse_hours(value)


def test_router_now_falls_back_to_pc_clock():
    """роутер не ответил на date — окно считается по часам ПК, а не падает."""
    now_epoch, now_naive = diag.router_now(lambda cmd, timeout=30: ("", ""))
    assert now_epoch == now_naive
    assert abs(now_epoch - time.time()) < 5


def test_window_slice_inclusive_bounds():
    lines = [_line(17, "03:00:00"), _line(17, "12:00:00"), "без штампа",
             _line(19, "03:14:00"), _line(17, "03:14:00")]
    out = diag.window_slice(lines, _epoch("2026-12-17 03:14:00"), _epoch("2026-12-18 03:14:00"))
    assert out == [_line(17, "12:00:00"), _line(17, "03:14:00")]


def test_window_edge_not_shifted_by_timezone(capsys):
    """16.12: штампы читаются как местное время ПК; край окна в «истинном» epoch ронял бы
    последний час записей. Роутер на час впереди — запись на правом краю остаётся в окне."""
    rc = diag.print_window(_router_run(epoch_shift=3600), [_line(17, "03:14:00")], 48)
    out = capsys.readouterr().out
    assert rc == 0
    assert "окно 48 ч: 2026-12-15 03:14 → 2026-12-17 03:14" in out, out
    assert "2026-12-17: строк 1" in out, out


def test_hour_gaps_merges_missing_hours():
    since, upto = _epoch("2026-12-17 00:10:00"), _epoch("2026-12-17 05:59:00")
    win = [_line(17, "00:30:00"), _line(17, "03:00:00"), _line(17, "05:59:00")]
    total, have, gaps = diag.hour_gaps(win, since, upto)
    assert (total, have) == (6, 3)
    hours = [(time.strftime("%H", time.localtime(a)), time.strftime("%H", time.localtime(b)))
             for a, b in gaps]
    assert hours == [("01", "02"), ("04", "04")], hours       # соседние пустые часы слиты


def test_hour_gaps_full_coverage_has_no_gaps():
    since, upto = _epoch("2026-12-17 00:00:00"), _epoch("2026-12-17 02:59:00")
    win = [_line(17, f"{h:02d}:00:00") for h in range(3)]
    assert diag.hour_gaps(win, since, upto) == (3, 3, [])


def test_print_window_reports_days_and_missing_pc_probes(tmp_path, capsys, monkeypatch):
    """окно: заголовок, показатели, разбивка по дням; журнал монитора пуст — об этом сказано."""
    monkeypatch.setattr(diag, "MON_JOURNAL", str(tmp_path / "none.log"))
    lines = [_line(15, "03:13:00"),                                  # до окна
             _line(15, "03:14:00"), _line(15, "20:00:00"),
             _line(16, "12:00:00", "[POOL] API-SWITCH: нода деградировала -> селектор=b (ушли с a)"),
             _line(16, "12:30:00", "[RESTART] sing-box"),
             _line(17, "03:00:00")]
    rc = diag.print_window(_router_run(), lines, 48)
    out = capsys.readouterr().out
    assert rc == 0
    assert "--- ОКНО 48 ч ---" in out
    assert "switch=1" in out and "RESTART=1" in out, out
    assert "2026-12-15: строк 2, switch 0" in out, out
    assert "2026-12-16: строк 2, switch 1" in out and "RESTART 1" in out, out
    assert "2026-12-17: строк 1" in out, out
    assert "клиентских проб за окно нет" in out, out
    assert "без записей: " in out, out                  # архив с дырами — дыры названы


def test_print_window_empty_is_explicit(capsys, monkeypatch, tmp_path):
    """записей за окно нет — сказано прямо, а не «0 переключений»."""
    monkeypatch.setattr(diag, "MON_JOURNAL", str(tmp_path / "none.log"))
    rc = diag.print_window(_router_run(), [_line(1)], 48)
    assert rc == 1
    assert "нет записей за окно" in capsys.readouterr().out


def test_outages_hours_mode_skips_v46_verdict(tmp_path, capsys, monkeypatch):
    """outages --hours N сливает журнал в архив и печатает окно, без сравнения с линией v4.6.
    Архив подменён — тест не трогает боевой out/monitor/subhub-archive.log."""
    monkeypatch.setattr(diag, "ARCHIVE", str(tmp_path / "archive.log"))
    monkeypatch.setattr(diag, "MON_JOURNAL", str(tmp_path / "none.log"))
    run = _router_run(log_text="\n".join([_line(16), _line(17, "03:00:00")]) + "\n")
    rc = diag.mode_outages(run, save_baseline=False, hours=48)
    out = capsys.readouterr().out
    assert rc == 0
    assert "окно 48 ч" in out and "2026-12-16: строк 1" in out, out
    assert "ВЕРДИКТ" not in out and "БАЗА" not in out, out


# ── diag-log-24h.sh: окно — параметр ────────────────────────────────────────────

def test_summary_script_window_is_a_parameter():
    src = (pathlib.Path(ROOT) / "diag-log-24h.sh").read_text(encoding="utf-8")
    assert "HOURS=${1:-24}" in src, "окно скрипта больше не берётся из $1"
    assert "HOURS * 3600" in src
    assert "86400" not in src, "окно снова вшито (24 ч)"


@pytest.mark.skipif(shutil.which("sh") is None, reason="нет POSIX sh (dash) для проверки скрипта")
def test_summary_script_is_posix_and_rejects_bad_window():
    """sh -n под dash (правило 48) + мусорное окно отвергается до чтения журнала."""
    script = pathlib.Path(ROOT) / "diag-log-24h.sh"
    assert subprocess.run(["sh", "-n", script.as_posix()]).returncode == 0
    r = subprocess.run(["sh", script.as_posix(), "abc"], capture_output=True)
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    assert "часов >= 1" in r.stdout.decode("utf-8", "replace"), r.stdout


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
