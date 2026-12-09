"""Синхронизация ключей, ротированных на роутере (sub-rotate.sh), с ноутбучными SSOT.

Роутер меняет uuid/password/server/reality-ключи прямо в живых конфигах
(/etc/sing-box/config.json, /etc/sing-box/xray-bridge.json). Ноутбучные
out/FINAL/ax3000-config.json и out/bridge-creds.json при деплое откатили бы их
на устаревшие значения. Модуль — только чистые функции, без SSH и без печати секретов:
разбор журнала ротаций, слияние ротированных полей, маркер поколения.

Журнал роутера /etc/sing-box/sub-rotate.state:
  G|<поколение>|<unix ts>
  T|<tag>@<sb|xr>|<статус>|<ts>|<cooldown_until>|<заметка>|<sha256[:8]>
"""
import json
import os
from datetime import datetime

# Ротируемые поля нативных outbound'ов sing-box (секрет зависит от типа).
NATIVE_SECRET_BY_TYPE = {"vless": "uuid", "trojan": "password"}
NATIVE_COMMON_FIELDS = ("server", "tls.reality.public_key", "tls.reality.short_id")

# Ротируемые поля моста: имя поля в out/bridge-creds.json -> путь в outbound Xray.
BRIDGE_FIELD_PATHS = (
    ("uuid", ("settings", "vnext", 0, "users", 0, "id")),
    ("server", ("settings", "vnext", 0, "address")),
    ("pbk", ("streamSettings", "realitySettings", "publicKey")),
    ("sid", ("streamSettings", "realitySettings", "shortId")),
)


def parse_ledger(text):
    """Разобрать журнал sub-rotate.state.

    Возвращает {"generation": int, "tags": {"tag@kind": status}}.
    Поколение — максимум из строк G (при коммите оно только растёт), 0 если строк нет.
    Битые строки пропускаются молча. Для одного тега побеждает последняя строка T.
    """
    generation = 0
    tags = {}
    for raw in (text or "").splitlines():
        parts = raw.strip().split("|")
        if parts[0] == "G" and len(parts) >= 3:
            try:
                generation = max(generation, int(parts[1]))
            except ValueError:
                continue
        elif parts[0] == "T" and len(parts) >= 3:
            tag, status = parts[1].strip(), parts[2].strip()
            if tag and status:
                tags[tag] = status
    return {"generation": generation, "tags": tags}


def _lookup(obj, path):
    """Прочитать значение по пути из ключей (str) и индексов (int). -> (найдено, значение)."""
    cur = obj
    for key in path:
        if isinstance(key, int):
            if not isinstance(cur, list) or key >= len(cur):
                return False, None
        else:
            if not isinstance(cur, dict) or key not in cur:
                return False, None
        cur = cur[key]
    return True, cur


def _lookup_dotted(obj, dotted):
    return _lookup(obj, dotted.split("."))


def _set_dotted(obj, dotted, value):
    """Записать значение по точечному пути, создавая недостающие словари."""
    keys = dotted.split(".")
    cur = obj
    for key in keys[:-1]:
        nxt = cur.get(key)
        if not isinstance(nxt, dict):
            nxt = cur[key] = {}
        cur = nxt
    cur[keys[-1]] = value


def merge_native(final_cfg, live_cfg):
    """Скопировать ротированные поля из живого sing-box в конфиг ноутбука (на месте).

    Трогаются только outbound'ы с тегом pay-* типа vless/trojan, которые есть в живом
    конфиге с тем же типом. Копируются: uuid (vless) / password (trojan), server,
    tls.reality.public_key, tls.reality.short_id. Всё остальное не трогается.
    Возвращает список (tag, field) реально изменённых полей.
    """
    live_by_tag = {}
    for ob in live_cfg.get("outbounds", []) or []:
        if isinstance(ob, dict) and isinstance(ob.get("tag"), str):
            live_by_tag.setdefault(ob["tag"], ob)

    changes = []
    for ob in final_cfg.get("outbounds", []) or []:
        if not isinstance(ob, dict):
            continue
        tag = ob.get("tag")
        if not isinstance(tag, str) or not tag.startswith("pay-"):
            continue
        typ = ob.get("type")
        if typ not in NATIVE_SECRET_BY_TYPE:
            continue
        live = live_by_tag.get(tag)
        if live is None or live.get("type") != typ:
            continue
        fields = (NATIVE_SECRET_BY_TYPE[typ],) + NATIVE_COMMON_FIELDS
        for field in fields:
            found, live_val = _lookup_dotted(live, field)
            if not found:
                continue
            cur_found, cur_val = _lookup_dotted(ob, field)
            if cur_found and cur_val == live_val:
                continue
            _set_dotted(ob, field, live_val)
            changes.append((tag, field))
    return changes


def merge_bridge(creds, live_xb):
    """Скопировать ротированные поля моста из живого xray-bridge.json в bridge-creds (на месте).

    Обрабатываются только outbound'ы protocol=vless с тегом pay-*, которые есть в creds.
    Маппинг: uuid <- users[0].id, server <- vnext[0].address,
    pbk <- realitySettings.publicKey, sid <- realitySettings.shortId.
    Возвращает список (tag, creds_field) реально изменённых полей.
    """
    changes = []
    for ob in live_xb.get("outbounds", []) or []:
        if not isinstance(ob, dict):
            continue
        tag = ob.get("tag")
        if not isinstance(tag, str) or not tag.startswith("pay-"):
            continue
        if ob.get("protocol") != "vless":
            continue
        entry = creds.get(tag)
        if not isinstance(entry, dict):
            continue
        for field, path in BRIDGE_FIELD_PATHS:
            found, live_val = _lookup(ob, path)
            if not found or live_val is None:
                continue
            if entry.get(field) == live_val:
                continue
            entry[field] = live_val
            changes.append((tag, field))
    return changes


def read_marker(path):
    """Поколение, до которого ноутбук подтянул ключи. Нет файла или битый JSON -> 0."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, ValueError):
        return 0
    gen = data.get("generation") if isinstance(data, dict) else None
    if isinstance(gen, bool) or not isinstance(gen, int):
        return 0
    return gen


def write_marker(path, generation):
    """Записать маркер {"generation": N, "ts": "<iso>"} в out/rotate-pulled.json."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    payload = {
        "generation": int(generation),
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write("\n")


def check_fresh(ledger_text, marker_path):
    """Проверка свежести: (ok, router_gen, pulled_gen), ok = router_gen <= pulled_gen."""
    router_gen = parse_ledger(ledger_text)["generation"]
    pulled_gen = read_marker(marker_path)
    return router_gen <= pulled_gen, router_gen, pulled_gen
