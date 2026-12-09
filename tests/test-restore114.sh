#!/usr/bin/env bash
# Тест jeton/restore114.sh - offline, без сети и без роутера.
# Проверяем ветку восстановления slim-ядра: константы, порядок "сначала slim, потом
# официальное ядро", проверка sha256 и версии, откат при неудаче.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SH="$HERE/jeton/restore114.sh"
BIN="$HERE/out/sing-box-1.14.4-slim-armv5/sing-box"
ok=0
fail=0

chk() { # chk <описание> <команда>
  if eval "$2" >/dev/null 2>&1; then
    ok=$((ok + 1))
  else
    fail=$((fail + 1))
    echo "FAIL: $1"
  fi
}

chk "restore114.sh на месте" "[ -f '$SH' ]"
chk "синтаксис (bash -n)" "bash -n '$SH'"

# 1) sha256 slim-бинаря в скрипте = sha256 бинаря в репо (одна правда)
if [ -f "$BIN" ]; then
  want=$(sha256sum "$BIN" | cut -d' ' -f1)
  have=$(grep -o 'SB_SLIM_SHA256="[0-9a-f]*"' "$SH" | head -1 | cut -d'"' -f2)
  chk "SB_SLIM_SHA256 совпадает с бинарём в out/" "[ '$want' = '$have' ]"
fi

# 2) официальный sha256 не сломан (restore114.bat / restore114-upload.py)
chk "официальный SB_SHA256 на месте" \
  "grep -q 'SB_SHA256=\"c525bf543484f3342d29119ee4882b7ed3321193bcd1886519af92dd0d482b82\"' '$SH'"

# 3) URL slim: пусто (выключено) или https
url=$(grep -o 'SB_SLIM_URL="[^"]*"' "$SH" | head -1 | cut -d'"' -f2)
chk "SB_SLIM_URL пустая или https" "[ -z '$url' ] || case '$url' in https://*) true ;; *) false ;; esac"

# 4) функция fetch_slim есть и вызывается ДО загрузки официального ядра
ln_fn=$(grep -n '^fetch_slim()' "$SH" | head -1 | cut -d: -f1)
ln_use=$(grep -n 'fetch_slim "' "$SH" | head -1 | cut -d: -f1)
ln_off=$(grep -n 'tar -xzO -f - sing-box-1.14.4-linux-armv5/sing-box > "\$sb_lock/sing-box"' "$SH" | head -1 | cut -d: -f1)
chk "fetch_slim определена" "[ -n '$ln_fn' ]"
chk "fetch_slim вызывается" "[ -n '$ln_use' ]"
chk "slim-ветка раньше официальной загрузки" "[ -n '$ln_use' ] && [ -n '$ln_off' ] && [ '$ln_use' -lt '$ln_off' ]"

# 5) slim-ветка: сверка sha256 и версии, gunzip, откат к официальному
chk "сверка sha256 slim" "grep -q 'SB_SLIM_SHA256\"' '$SH'"
chk "проверка версии 1.14.4 в slim-ветке" \
  "grep -q 'echo \"\$v\" | grep -q \"1.14.4\"' '$SH'"
chk "распаковка gunzip" "grep -q 'gunzip -c' '$SH'"
chk "откат к официальному ядру при неудаче slim" \
  "grep -q 'slim-ядро не получился' '$SH'"
chk "отдельный запас места для slim" "grep -q 'need_kb=40000' '$SH'"

# 6) при пустом URL slim-ветка не активируется
chk "пустой URL = slim выключен" "grep -q '\\[ -n \"\$SB_SLIM_URL\" \\] || return 1' '$SH'"

echo "ИТОГ: ok=$ok fail=$fail"
[ "$fail" -eq 0 ]
