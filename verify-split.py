#!/usr/bin/env python3
"""verify_split.py — проверка раздельного туннеля ГЛАЗАМИ КЛИЕНТА (с ПК, через роутер, 26.11).

Для каждого адреса: HTTP-код и — для cdn-cgi/trace — страна, с которой нас видит сервис.
Ожидания: заблокированное и гео-блокированное выходит из-за границы, обычное — с российского IP.

  python verify_split.py            # таблица + итог, rc=0 если всё сошлось
"""
import concurrent.futures
import sys
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # без системного прокси
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}

# (метка, URL, ожидание)
CASES = [
    ("тоннель", "https://www.youtube.com/generate_204", lambda c, b: c == 204),
    ("тоннель", "https://speed.cloudflare.com/cdn-cgi/trace", lambda c, b: c == 200 and "loc=RU" not in b),
    ("тоннель", "https://chatgpt.com/", lambda c, b: c == 200),
    ("тоннель", "https://web.telegram.org/", lambda c, b: c in (200, 301, 302, 303, 307, 308)),
    ("тоннель", "https://discord.com/api/v9/gateway", lambda c, b: c == 200),
    ("тоннель", "https://www.cloudflare.com/cdn-cgi/trace", lambda c, b: c == 200 and "loc=" in b and "loc=RU" not in b),
    ("напрямую", "https://1.1.1.1/cdn-cgi/trace", lambda c, b: c == 200 and "loc=RU" in b),
    ("напрямую", "https://github.com/", lambda c, b: c == 200),
    ("напрямую", "https://store.steampowered.com/", lambda c, b: c == 200),
    ("напрямую", "https://www.gosuslugi.ru/", lambda c, b: c == 200),
    ("напрямую", "https://ya.ru/", lambda c, b: c in (200, 302)),
]


def fetch(url):
    t = time.time()
    code, body = "000", ""
    try:
        with _opener.open(urllib.request.Request(url, headers=UA), timeout=15) as r:
            body = r.read(4000).decode("utf-8", "replace")
            code = r.status
    except urllib.error.HTTPError as ex:
        code = ex.code
        try:
            body = ex.read(2000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
    except Exception as ex:  # noqa: BLE001
        code = "ERR:" + type(ex).__name__
    return code, body, time.time() - t


def main():
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        res = list(ex.map(lambda c: fetch(c[1]), CASES))
    bad = 0
    print(f"{'путь':<10} {'адрес':<46} {'код':<14} {'деталь':<34} с")
    for (kind, url, ok), (code, body, dt) in zip(CASES, res):
        detail = ""
        if "trace" in url:
            detail = " ".join(x for x in body.split() if x.startswith(("ip=", "loc=")))
        if "chatgpt" in url and code != 200:
            detail = "unsupported_country" if "unsupported" in body.lower() else body[:40].replace("\n", " ")
        good = False
        try:
            good = ok(code, body)
        except Exception:  # noqa: BLE001
            good = False
        bad += 0 if good else 1
        print(f"{kind:<10} {url.replace('https://', ''):<46} {str(code):<14} {detail:<34} {dt:.1f}  {'ок' if good else 'РАСХОЖДЕНИЕ'}")
    print(f"\nИТОГ: проверок {len(CASES)}, расхождений {bad}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
