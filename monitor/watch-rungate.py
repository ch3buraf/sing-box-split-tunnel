# -*- coding: utf-8 -*-
"""watch-rungate.py - ночной дежурный Jeton: доступ к rungate.ru/app.rungate.ru
и контроль полосы zapret (09.12.2026, socks-режим).

Что проверяет (цикл раз в 300 с):
  1. Доступ с ПК (критичные): https://rungate.ru/ , https://app.rungate.ru/ ,
     https://ya.ru/ , https://2ip.ru/
  2. Контроль (только запись): https://www.gstatic.com/generate_204 - путь через тоннель.
  3. Полоса (09.12): серия запросов к https://www.youtube.com/ с ПК - это клиентский
     путь LAN -> sing-box -> zapret-socks -> tpws. Считаем долю успешных.
  4. Состояние полосы на роутере: 'sh /opt/etc/zapret.sh status' (движок, порт,
     наличие наследной таблицы inet zapret, состояние rule-set, счётчик неудач
     арбитра, число гашений).
  5. Ресурсы: pid sing-box + MemAvailable - признак нехватки RAM и запаса RAM.

Логика вмешательства (09.12, после перевода полосы в socks-режим):
  * таблица inet zapret ЕСТЬ -> снять её (известный корень поломки direct-leg:
    blanket-перехват tcp/443 роутера ломал dial'ы sing-box). Это безопасно:
    в socks-режиме таблица не должна существовать.
  * tpws мёртв, порт не слушается, маршрут полосы включён, а контрольный
    запрос проходит -> поднять полосу: 'sh /opt/etc/zapret.sh start'.
    Рестарт sing-box НЕ делается (правило 36: рвёт голос Discord).
  * полоса выключена самим арбитром (состояние route-set = выключено) ->
    НЕ поднимаем: это решение арбитра (3 неудачные пробы), владелец решит.
  * YouTube не идёт, а tpws жив и арбитр сам считает неудачи -> НЕ вмешиваемся:
    арбитр догасит полосу сам, лишний рестарт только мешает.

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
# Полоса: клиентский путь LAN -> sing-box -> zapret-socks -> tpws.
BAND_URL = "https://www.youtube.com/"
BAND_ATTEMPTS = 5
# Наследная таблица blanket-перехвата (её быть не должно).
NFT_TABLE = "inet zapret"
CURL = "curl.exe"
# Вывод diag-ax3000.py - в UTF-8. Без явной кодировки Windows декодирует его как
# cp1251, русские маркеры статуса превращаются в мусор, и парсер объявляет живую
# полосу мёртвой (замечено 09.12.2026 на одном цикле ночного дежурного).
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _first_int(text: str) -> int:
    for token in text.replace(":", " ").split():
        if token.isdigit():
            return int(token)
    return 0


class Watch:
    def __init__(self, log_path: Path, interval: int, threshold: int = 1,
                 band_attempts: int = BAND_ATTEMPTS) -> None:
        self.log_path = log_path
        self.interval = interval
        self.threshold = threshold
        self.band_attempts = band_attempts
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

    # ── полоса ────────────────────────────────────────────────────────────
    def probe_band(self) -> tuple[int, int]:
        """Серия запросов к YouTube с ПК. Возвращает (успешно, всего)."""
        ok = 0
        for i in range(1, self.band_attempts + 1):
            cmd = [CURL, "-s", "-o", "NUL", "--max-time", "12",
                   "-w", "%{http_code}|%{time_total}|%{errormsg}", BAND_URL]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25,
                                     encoding="utf-8", errors="replace", env=ENV)
                raw = (proc.stdout or "").strip()
            except subprocess.TimeoutExpired:
                raw = "000|25.0|timeout"
            except OSError as exc:
                raw = f"000|0.0|{exc}"
            parts = raw.split("|")
            code = parts[0] if parts else "000"
            try:
                secs = float(parts[1]) if len(parts) > 1 else 0.0
            except ValueError:
                secs = 0.0
            err = parts[2] if len(parts) > 2 else ""
            good = code not in ("000", "")
            ok += 1 if good else 0
            self.log(f"band {i}/{self.band_attempts} {BAND_URL} -> {code} {secs:.2f}s {err}".strip())
        return ok, self.band_attempts

    def band_state(self) -> dict:
        """Разбор вывода 'sh /opt/etc/zapret.sh status' на роутере."""
        rc, out = self.raw("sh /opt/etc/zapret.sh status", timeout=90)
        st = {
            "rc": rc,
            "parsed": False,
            "tpws_alive": False,
            "port_ok": False,
            "blanket": False,
            "route_on": False,
            "route_known": False,
            "fails": 0,
            "kills": 0,
            "raw": "",
        }
        for line in out.splitlines():
            s = line.strip()
            if not s or s.startswith("=="):
                continue
            if s.startswith("tpws "):
                st["parsed"] = True
                st["tpws_alive"] = "жив" in s and "мёртв" not in s
            if s.startswith("порт "):
                st["port_ok"] = "слушается" in s and "не слушается" not in s
            if s.startswith("таблиц"):
                st["blanket"] = "ЕСТЬ" in s
            if s.startswith("состояние:"):
                st["route_known"] = True
                st["route_on"] = "включено" in s
            if s.startswith("неудач подряд:"):
                st["fails"] = _first_int(s)
            if s.startswith("полосу погасил арбитр:"):
                st["kills"] = _first_int(s)
        st["raw"] = out.strip()[-1200:]
        return st

    # ── вмешательство ─────────────────────────────────────────────────────
    def intervene(self, band_ok: int, band_total: int, st: dict, internet_ok: bool) -> None:
        """Только безопасные действия: снять наследную таблицу и поднять полосу."""
        if not st.get("parsed"):
            self.log("полоса: статус не разобран - вмешательство не делаю (нужен разбор, а не догадка)")
            self.log(f"статус полосы (хвост): {str(st.get('raw', ''))[-300:]}")
            return

        if st.get("blanket"):
            self.log("ВМЕШАТЕЛЬСТВО: найдена таблица inet zapret (известный корень) - снимаю")
            rc2, out2 = self.raw("nft delete table inet zapret")
            self.log(f"nft delete table inet zapret -> rc={rc2} {out2.strip()[-300:]}")
            time.sleep(3)
            self.probe(URLS, "probe")
            return

        if not internet_ok:
            self.log("полоса: контрольный запрос не прошёл - вмешательство в полосу не делаю")
            return

        if band_ok >= band_total:
            self.log("полоса: YouTube идёт - вмешательство не требуется")
            return

        if st.get("route_known") and not st.get("route_on"):
            self.log("полоса: хосты в тоннеле (полосу погасил арбитр) - сам не поднимаю, решение за владельцем")
            return

        if not st.get("tpws_alive") or not st.get("port_ok"):
            self.log("ВМЕШАТЕЛЬСТВО: tpws мёртв/порт не слушается, маршрут полосы включён - поднимаю полосу")
            rc3, out3 = self.raw("sh /opt/etc/zapret.sh start", timeout=120)
            self.log(f"zapret.sh start -> rc={rc3} {out3.strip()[-500:]}")
            time.sleep(3)
            self.probe_band()
            return

        self.log(f"полоса: tpws жив, счётчик неудач арбитра {st.get('fails', '?')} - не вмешиваюсь (разберётся арбитр)")

    def diagnose(self) -> None:
        for cmd in ("ps | grep -a tpws",
                    "logread | grep -a outbound/direct | tail -5",
                    "grep -a ZAPRET /opt/var/log/zapret/zapret.log | tail -8"):
            rc3, out3 = self.raw(cmd)
            self.log(f"diag [{cmd}] rc={rc3}: {out3.strip()[-600:]}")

    def cycle(self) -> bool:
        """Один цикл. True - доступ есть."""
        results = self.probe(URLS, "probe")
        control = self.probe(CONTROL_URLS, "control")
        band_ok, band_total = self.probe_band()
        st = self.band_state()
        self.log(f"роутер: {self.router_state()}")
        self.log(
            "ИТОГ: доступ=%s полоса=%d/%d tpws=%s порт=%s blanket=%s route=%s неудач=%s гашений=%s статус=%s"
            % (
                "ok" if all(c not in ("000", "") for _, c, _ in results) else "плохо",
                band_ok, band_total,
                "жив" if st["tpws_alive"] else "мёртв",
                "слушается" if st["port_ok"] else "нет",
                "ЕСТЬ" if st["blanket"] else "нет",
                ("включён" if st["route_on"] else "выключен") if st["route_known"] else "?",
                st["fails"], st["kills"],
                "разобран" if st.get("parsed") else "НЕ РАЗОБРАН",
            )
        )
        ok = all(code not in ("000", "") for _, code, _ in results)
        internet_ok = any(code not in ("000", "") for _, code, _ in control)
        # Полоса мертва - однозначный сигнал (движок или порт мёртв, а маршрут ещё на полосе).
        # Ждать "N плохих циклов доступа" тут нельзя: доступ может быть в порядке, а YouTube
        # из-за мёртвой полосы уже не идёт (проверено 09.12: дежурный увидел tpws мёртвым,
        # но не вмешался - триггером был только провал доступа).
        band_dead = bool(st.get("parsed") and st.get("route_known") and st.get("route_on")
                         and (not st.get("tpws_alive") or not st.get("port_ok")))
        if ok:
            if self.bad_rounds:
                self.log(f"доступ восстановлен (было плохо {self.bad_rounds} циклов подряд)")
            self.bad_rounds = 0
        else:
            self.bad_rounds += 1
            self.log(f"плохо {self.bad_rounds} раз подряд")
        if band_dead:
            self.log("полоса мертва (движок/порт) при включённом маршруте - вмешиваюсь сразу")
            self.intervene(band_ok, band_total, st, internet_ok)
            self.diagnose()
        elif self.bad_rounds >= self.threshold:
            self.intervene(band_ok, band_total, st, internet_ok)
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
    ap = argparse.ArgumentParser(description="Ночной дежурный: доступ к rungate.ru + контроль полосы")
    ap.add_argument("--interval", type=int, default=300, help="пауза между циклами, с (по умолчанию 300)")
    ap.add_argument("--once", action="store_true", help="один цикл и выход")
    ap.add_argument("--log", default=str(DEFAULT_LOG), help="файл журнала")
    ap.add_argument("--threshold", type=int, default=1, help="сколько плохих циклов подряд до вмешательства")
    ap.add_argument("--band-attempts", type=int, default=BAND_ATTEMPTS,
                    help="сколько запросов к YouTube за цикл (по умолчанию 5)")
    args = ap.parse_args()

    watch = Watch(Path(args.log), args.interval, args.threshold, args.band_attempts)
    if args.once:
        watch.log("старт (одиночный цикл)")
        watch.cycle()
        return 0
    if not claim_pid():
        return 1
    watch.log(f"старт дежурного: интервал {args.interval}s, порог {args.threshold} плохих циклов, "
              f"проб полосы {args.band_attempts}")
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
