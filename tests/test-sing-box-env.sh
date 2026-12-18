#!/usr/bin/env bash
# Тест jeton/sing-box.init - offline, без роутера и без сети.
# Проверяем, что лимиты Go-рантайма (GOMEMLIMIT/GOGC) ДОСТАВЛЯЮТСЯ в процесс.
# Основание (11.12): в этой прошивке `procd_set_param env VAR VALUE` (два аргумента) значения
# не доставляет - /lib/functions/procd.sh::_procd_add_table_data берёт val="${1#*=}", а без '='
# это сам аргумент -> пусто. Факт на живом роутере: в /proc/<pid>/environ было только "GOGC="
# (пусто), GOMEMLIMIT отсутствовал -> куча Go без потолка. Рабочая форма: export внутри
# exec-обёртки (проверено на роутере). Тест - регресс-гард на возврат к битой форме.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
INIT="$HERE/jeton/sing-box.init"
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

# строки кода (без комментариев) - чтобы grep не цеплял упоминание битой формы в комментарии
CODE="$(grep -vE '^[[:space:]]*#' "$INIT")"

chk "jeton/sing-box.init на месте" "[ -f '$INIT' ]"
chk "синтаксис (sh -n)" "sh -n '$INIT'"

# 1) битая форма procd_set_param env в коде больше не используется (её значения пустые)
chk "нет procd_set_param env в коде" "! printf '%s' \"\$CODE\" | grep -q 'procd_set_param env'"

# 2) лимиты объявлены export'ом внутри exec-обёртки
chk "export GOMEMLIMIT=48MiB GOGC=50 в коде" "printf '%s' \"\$CODE\" | grep -q 'export GOMEMLIMIT=48MiB GOGC=50'"
chk "export и exec в одной обёртке" "printf '%s' \"\$CODE\" | grep -q 'export GOMEMLIMIT=.*exec'"

# 3) значения лимитов - канон 26.11 (48MiB / 50)
chk "GOMEMLIMIT=48MiB" "printf '%s' \"\$CODE\" | grep -q 'GOMEMLIMIT=48MiB'"
chk "GOGC=50" "printf '%s' \"\$CODE\" | grep -q 'GOGC=50'"

# 4) OOM-защита 26.11 не потеряна: oom_score_adj=-1000 ставится ДО exec, значение наследуется
chk "oom_score_adj в обёртке" "printf '%s' \"\$CODE\" | grep -q 'oom_score_adj'"
chk "oom_score_adj до exec" "printf '%s' \"\$CODE\" | grep -q 'oom_score_adj.*exec'"

# 5) vlog не врёт: сообщает те же значения лимитов
chk "vlog упоминает GOMEMLIMIT=48MiB GOGC=50" "grep -q 'GOMEMLIMIT=48MiB GOGC=50' '$INIT'"

echo "ИТОГ: ok=$ok fail=$fail"
[ "$fail" -eq 0 ]
