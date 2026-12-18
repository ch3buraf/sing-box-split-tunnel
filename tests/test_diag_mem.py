"""Офлайн-проверка раздела памяти в `diag-ax3000.py` (11.12).

Основание: разбор RAM показал, что лимиты Go-рантайма, объявленные в init-скрипте,
не доходят до процесса (в этой прошивке `procd_set_param env VAR VALUE` двумя
аргументами даёт пустое значение). Чтобы это было видно штатной командой, а не
разовым скриптом, блок MEM_SH в `diag-ax3000.py mem` должен печатать:
  * разбивку Rss по процессам (RssAnon = куча, RssShmem = бинарь в tmpfs),
  * фактические значения GOMEMLIMIT/GOGC в /proc/<pid>/environ.

Тест офлайн: читает исходник, ничего на роутере не выполняет.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "diag-ax3000.py"


def _mem_block():
    text = SRC.read_text(encoding="utf-8")
    m = re.search(r'MEM_SH\s*=\s*r"""(.*?)"""', text, re.S)
    assert m, "MEM_SH не найден в diag-ax3000.py"
    return m.group(1)


def test_mem_block_has_rss_split():
    block = _mem_block()
    assert "RssAnon" in block and "RssShmem" in block, "нет разбивки Rss (anon/shmem)"
    assert "VmRSS" in block, "нет VmRSS в блоке памяти"


def test_mem_block_shows_go_limits():
    block = _mem_block()
    assert "GOMEMLIMIT" in block and "GOGC" in block, "нет проверки лимитов Go"
    assert "/proc/$p/environ" in block, "лимиты Go читаются не из environ процесса"


def test_mem_block_covers_main_processes():
    block = _mem_block()
    for name in ("sing-box", "xray"):
        assert name in block, f"процесс {name} не попал в разбор памяти"


def test_mem_block_still_reports_tmpfs_and_slab():
    block = _mem_block()
    assert "df -k /tmp" in block, "нет оценки tmpfs (/tmp = RAM)"
    assert "MemAvailable" in block, "нет MemAvailable в блоке памяти"
