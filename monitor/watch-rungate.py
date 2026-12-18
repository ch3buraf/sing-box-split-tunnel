# -*- coding: utf-8 -*-
"""watch-rungate.py - ночной дежурный Jeton: доступ к rungate.ru/app.rungate.ru.

Что проверяет (цикл раз в 300 с):
  1. Доступ с ПК (критичные): https://rungate.ru/ , https://app.rungate.ru/ ,
     https://ya.ru/ , https://2ip.ru/
  2. Контроль (только запись): https://www.gstatic.com/generate_204 - путь через тоннель.
  3. Ресурсы роутера: pid sing-box + MemAvailable - признак нехватки RAM и запаса RAM.

Границы: не трогаем sing-box, не коммитим, не пушим, не меняем конфиг.

Запуск: python monitor/watch-rungate.py [--interval 300] [--once] [--log <файл>] [--threshold N]
Остановка: kill <pid из out/monitor/night-watch.pid>
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DIAG = REPO_ROOT / "diag-ax3000.py"
DEFAULT_LOG = REPO_ROOT / "out" / "monitor" / "night-watch.log"
PID_FILE = REPO_ROOT / "out" / "monitor" / "night-watch.pid"
URLS = [
    "https://rungate.ru/",
    "https://app.rungate.ru/",
    "https://ya.ru/",
    "https://2ip.ru/",
]
CONTROL_URLS = [
    "https://www.gstatic.com/generate_204",
]
CURL = "curl.exe"
# Вывод diag-ax3000.py - в UTF-8. Без явной кодировки Windows декодирует его как
# cp1251, русские маркеры статуса превращаются в мусор (замечено 09.12.2026).
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class Watch:
    def __init__(self, log_path: Path, interval: int, threshold: int = 1) -> None:
        self.log_path = log_path
        self.interval = interval
        self.threshold = threshold
        self.bad_rounds = 0
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, text: str) -> None:
        line = f"[{now()}] {text}"
        print(line, flush=True)
        try:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as exc:
            print(f"не записал в лог: {exc}", flush=True)

    def probe(self, urls, label: str) -> list[tuple[str, str, float]]:
        results = []
        for url in urls:
            cmd = [CURL, "-s", "-o", "NUL", "--max-time", "8",
                   "-w", "%{http_code}|%{time_total}|%{errormsg}", url]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20,
                                     encoding="utf-8", errors="replace", env=ENV)
                raw = (proc.stdout or "").strip()
            except subprocess.TimeoutExpired:
                raw = "000|20.0|timeout"
            except OSError as exc:
                raw = f"000|0.0|{exc}"
            parts = raw.split("|")
            code = parts[0] if parts else "000"
            try:
                secs = float(parts[1]) if len(parts) > 1 else 0.0
            except ValueError:
                secs = 0.0
            err = parts[2] if len(parts) > 2 else ""
            results.append((url, code, secs))
            self.log(f"{label} {url} -> {code} {secs:.2f}s {err}".strip())
        return results

    def raw(self, command: str, timeout: int = 60) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                [sys.executable, str(DIAG), "raw", command],
                capture_output=True, text=True, timeout=timeout, cwd=str(REPO_ROOT),
                encoding="utf-8", errors="replace", env=ENV,
            )
        except subprocess.TimeoutExpired:
            return 1, "timeout"
        except OSError as exc:
            return 1, str(exc)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")

    def router_state(self) -> str:
        # head -1 не годится: первым grep-ом идёт xray (в его пути есть /etc/sing-box),
        # настоящий sing-box ниже по списку. Ищем сам бинарь и MemAvailable.
        rc, out = self.raw("ps w | grep -a sing-box; echo ---; grep -a MemAvailable /proc/meminfo")
        lines = [l.strip() for l in out.splitlines()]
        sb = [l for l in lines
              if "/tmp/sing-box" in l and "grep" not in l and "ash -c" not in l]
        keep = sb[:1] + [l for l in lines if "MemAvailable" in l]
        if not sb:
            keep.insert(0, "sing-box: процесса нет")
        return (" | ".join(keep) or f"rc={rc}")[:300]

    # ── диагностика ──────────────────────────────────────────────────────
    def diagnose(self) -> None:
        for cmd in ("ps w | grep -a sing-box",
                    "logread | grep -a outbound/direct | tail -5",
                    "netstat -tln 2>/dev/null | grep -E ':7878|:5335|:9090|:9091'"):
            rc3, out3 = self.raw(cmd)
            self.log(f"diag [{cmd}] rc={rc3}: {out3.strip()[-600:]}")

    def cycle(self) -> bool:
        """Один цикл. True - доступ есть."""
        results = self.probe(URLS, "probe")
        control = self.probe(CONTROL_URLS, "control")
        self.log(f"роутер: {self.router_state()}")
        ok = all(code not in ("000", "") for _, code, _ in results)
        self.log(
            "ИТОГ: доступ=%s контроль=%s"
            % (
                "ok" if ok else "плохо",
                "ok" if any(code not in ("000", "") for _, code, _ in control) else "плохо",
            )
        )
        if ok:
            if self.bad_rounds:
                self.log(f"доступ восстановлен (было плохо {self.bad_rounds} циклов подряд)")
            self.bad_rounds = 0
        else:
            self.bad_rounds += 1
            self.log(f"плохо {self.bad_rounds} раз подряд")
            if self.bad_rounds >= self.threshold:
                self.diagnose()
                self.bad_rounds = 0
        return ok


def claim_pid() -> bool:
    try:
        if PID_FILE.exists():
            old = int(PID_FILE.read_text(encoding="utf-8").strip() or "0")
            if old > 0:
                os.kill(old, 0)
                print(f"уже запущен (pid {old})", flush=True)
                return False
    except (OSError, ValueError):
        pass
    PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description="Ночной дежурный: доступ к rungate.ru")
    ap.add_argument("--interval", type=int, default=300, help="пауза между циклами, с (по умолчанию 300)")
    ap.add_argument("--once", action="store_true", help="один цикл и выход")
    ap.add_argument("--log", default=str(DEFAULT_LOG), help="файл журнала")
    ap.add_argument("--threshold", type=int, default=1, help="сколько плохих циклов подряд до вмешательства")
    args = ap.parse_args()

    watch = Watch(Path(args.log), args.interval, args.threshold)
    if args.once:
        watch.log("старт (одиночный цикл)")
        watch.cycle()
        return 0
    if not claim_pid():
        return 1
    watch.log(f"старт дежурного: интервал {args.interval}s, порог {args.threshold} плохих циклов")
    try:
        while True:
            watch.cycle()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        watch.log("остановлен по Ctrl+C")
    finally:
        try:
            PID_FILE.unlink()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
