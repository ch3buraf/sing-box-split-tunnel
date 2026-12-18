#!/bin/sh
# tests/test-traffic-profile.sh — тесты детектора трафик-профиля (10.12.2026)
# Запуск: bash tests/test-traffic-profile.sh  (Git Bash на Windows, rc=0 = все зелёные)
#
# Сценарии: TP01..TP08 — аномалия, молодой домен, .ru, здоровый,
#   plan-mode, gov-пауза, слишком ранний час, напрямую жив.
# Инфраструктура: LEARN_TEST=1, PROBE_STUB=1, LEARN_NOW_FILE, стандартный мок из learn-mock/bin.

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SB="$ROOT/jeton/sb-learn"
MOCK="$ROOT/tests/learn-mock/bin"
T=/tmp/sblearn-tp-test
ok=0; fail=0

# Метка «сейчас» — та же точка отсчёта, что в test-sb-learn.sh
START=1795799123; NOW0=$(( START + 60 ))

t() {
    if [ "$2" = "$3" ]; then ok=$(( ok + 1 )); echo "ok   $1"
    else fail=$(( fail + 1 )); echo "FAIL $1: ждали [$2], получили [$3]"; fi
}

# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------
today_date()  { date -d "@$NOW0" '+%Y%m%d' 2>/dev/null || date '+%Y%m%d'; }
days_ago()    { date -d "@$(( NOW0 - $1 * 86400 ))" '+%Y%m%d' 2>/dev/null \
                    || date -v "-${1}d" '+%Y%m%d'; }

reset() {
    rm -rf "$T"; mkdir -p "$T/run"
    echo "$NOW0" > "$T/now"
    echo '{"outbounds":[{"type":"vless","tag":"n1","server":"node.example.net"}]}' > "$T/config.json"
    echo '{"version":3,"rules":[{"domain_suffix":["direct-only.com"]}]}' > "$T/user-direct.json"
    echo '{"version":3,"rules":[{"domain_suffix":[]}]}' > "$T/user-tunnel.json"
    echo "${1:-apply}" > "$T/sb-learn.mode"
    touch "$T/learned.state" "$T/learned-direct.state"
    # день-маркер = сегодня (нет ребута, tp-today не пуст)
    echo "$(today_date)" > "$T/run/tp-day"
}

# Добавить строки в profile.db (домен|дата|байты)
addprofile() { echo "$1|$2|$3" >> "$T/traffic-profile.db"; }

# tp-today (домен|байты_сегодня)
addtoday()   { echo "$1|$2" >> "$T/run/tp-today"; }

# tp-host (домен|хост)
addhost()    { echo "$1|$2" >> "$T/run/tp-host"; }

# helpers
lg()    { if [ -f "$T/subhub.log" ]; then grep -c "$1" "$T/subhub.log"; else echo 0; fi; }
cnt()   { if [ -f "$1" ]; then grep -c . "$1" 2>/dev/null || echo 0; else echo 0; fi; }
st_of() { awk -F'|' -v d="$1" '$1==d { print $3 }' "$T/learned.state" 2>/dev/null; }
has_rs(){ grep -c "\"$1\"" "$T/learned-tunnel.json" 2>/dev/null || echo 0; }

run() {
    # TRAF_MIN_HOUR=0 — не зависит от часового пояса тестовой машины
    # PROBE_STUB=1 — прямая/тоннель мокируется через TP_STUB_DIRECT/TUNNEL (default bad/good)
    env LEARN_TEST=1 LEARN_BASE="$T" LEARN_NOW_FILE="$T/now" MOCK_T="$T" PATH="$MOCK:$PATH" \
        TRAF_ENABLE=1 TRAF_MIN_HOUR=0 PROBE_STUB=1 LOCK_WAIT=0 \
        POLLS=1 POLL_STEP=0 LAN_PREFIX=192.168.1. sh "$SB" "$@"
}

# Тот же run с кастомными переменными пробы
run_probe() { # TP_STUB_DIRECT TP_STUB_TUNNEL <subcommand>
    env LEARN_TEST=1 LEARN_BASE="$T" LEARN_NOW_FILE="$T/now" MOCK_T="$T" PATH="$MOCK:$PATH" \
        TRAF_ENABLE=1 TRAF_MIN_HOUR=0 PROBE_STUB=1 LOCK_WAIT=0 \
        TP_STUB_DIRECT="$1" TP_STUB_TUNNEL="$2" \
        POLLS=1 POLL_STEP=0 LAN_PREFIX=192.168.1. sh "$SB" "$3"
}

# mkprofile: заполнить profile.db для домена — $1=домен $2=дней $3=байт/сут $4=хост
mkprofile() {
    local d=$1 days=$2 bpd=$3 host=${4:-$1}
    local i=1
    while [ "$i" -le "$days" ]; do
        addprofile "$d" "$(days_ago "$i")" "$bpd"
        i=$(( i + 1 ))
    done
    addhost "$d" "$host"
}

# ---------------------------------------------------------------------------
t "синтаксис sh -n" 0 "$(sh -n "$SB"; echo $?)"

# ---------------------------------------------------------------------------
# TP01: аномалия срабатывает для eligible домена
# blocked.example.com: 5 стабильных суток по 2 МБ, сегодня 50 КБ (< 10% ставки за 12 ч)
# ---------------------------------------------------------------------------
reset
mkprofile "blocked.example.com" 5 2000000 "blocked.example.com"
addtoday  "blocked.example.com" 50000
run tp-detect
t "TP01 probation в STATE"     "probation" "$(st_of blocked.example.com)"
t "TP01 домен в rule-set"      1           "$(has_rs blocked.example.com)"
t "TP01 журнал аномалии"       1           "$(lg 'blocked.example.com -> тоннель на испытание: трафик-аномалия')"

# ---------------------------------------------------------------------------
# TP02: слишком молодой домен (2 дня < TRAF_STABLE_DAYS=3)
# ---------------------------------------------------------------------------
reset
mkprofile "tooyoung.example.com" 2 2000000 "tooyoung.example.com"
addtoday  "tooyoung.example.com" 1000
run tp-detect
t "TP02 молодой домен — не тронут" "" "$(st_of tooyoung.example.com)"

# ---------------------------------------------------------------------------
# TP03: домен .ru исключается
# ---------------------------------------------------------------------------
reset
mkprofile "example.ru" 5 2000000 "example.ru"
addtoday  "example.ru" 500
run tp-detect
t "TP03 .ru исключается — не тронут" "" "$(st_of example.ru)"

# ---------------------------------------------------------------------------
# TP04: нормальный трафик сегодня — не срабатывает
# healthy.example.com: медиана 2 МБ, сегодня 1.8 МБ к часу 12 (90% ставки)
# ---------------------------------------------------------------------------
reset
mkprofile "healthy.example.com" 4 2000000 "healthy.example.com"
addtoday  "healthy.example.com" 1800000
run tp-detect
t "TP04 нормальный трафик — не тронут" "" "$(st_of healthy.example.com)"
t "TP04 нет записей в журнале аномалий" 0 "$(lg 'healthy.example.com.*тоннель')"

# ---------------------------------------------------------------------------
# TP05: plan mode — лог «PLAN», STATE не тронут
# ---------------------------------------------------------------------------
reset plan
mkprofile "blocked.example.com" 5 2000000 "blocked.example.com"
addtoday  "blocked.example.com" 50000
run tp-detect
t "TP05 plan: STATE пустой"       "" "$(st_of blocked.example.com)"
t "TP05 plan: журнал PLAN-фраза"   1  "$(lg 'PLAN трафик-аномалия')"

# ---------------------------------------------------------------------------
# TP06: governor пауза — пропуск детектора
# API-SWITCH в журнале 5 мин назад (< GOV_PAUSE=1200 с)
# ---------------------------------------------------------------------------
reset
mkprofile "blocked.example.com" 5 2000000 "blocked.example.com"
addtoday  "blocked.example.com" 50000
gov_ts=$(date -d "@$(( NOW0 - 300 ))" '+%Y-%m-%d %H:%M:%S' 2>/dev/null \
         || date '+%Y-%m-%d %H:%M:%S')
echo "$gov_ts [LEARN] API-SWITCH governor перешёл на новую ноду" > "$T/subhub.log"
run tp-detect
t "TP06 gov-пауза: не тронут"      "" "$(st_of blocked.example.com)"
t "TP06 gov-пауза: лог gov-фразы"   1  "$(lg 'governor недавно переключал')"

# ---------------------------------------------------------------------------
# TP07: час суток меньше TRAF_MIN_HOUR — не срабатывает
# ---------------------------------------------------------------------------
reset
mkprofile "blocked.example.com" 5 2000000 "blocked.example.com"
addtoday  "blocked.example.com" 50000
env LEARN_TEST=1 LEARN_BASE="$T" LEARN_NOW_FILE="$T/now" MOCK_T="$T" PATH="$MOCK:$PATH" \
    TRAF_ENABLE=1 TRAF_MIN_HOUR=25 PROBE_STUB=1 LOCK_WAIT=0 \
    POLLS=1 POLL_STEP=0 LAN_PREFIX=192.168.1. sh "$SB" tp-detect
t "TP07 слишком рано — не тронут" "" "$(st_of blocked.example.com)"

# ---------------------------------------------------------------------------
# TP08: напрямую жив → кулдаун 3×, нет probation
# ---------------------------------------------------------------------------
reset
mkprofile "blocked.example.com" 5 2000000 "blocked.example.com"
addtoday  "blocked.example.com" 50000
run_probe good good tp-detect
t "TP08 напрямую жив — не в probation" "" "$(st_of blocked.example.com)"
t "TP08 напрямую жив — лог «просто тихий»" 1 "$(lg 'просто тихий')"
# кулдаун должен быть 3 × TRAF_COOLDOWN (записан в tp-fired)
fired_until=$(awk -F'|' '$1=="blocked.example.com" { print $2 }' "$T/run/tp-fired" 2>/dev/null)
t "TP08 кулдаун 3× (>= now + 2*86400)" "1" "$([ -n "$fired_until" ] && [ "$fired_until" -ge $(( NOW0 + 2 * 86400 )) ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# TP09: несколько доменов, только eligible попадает (TP01 + TP02 вместе)
# ---------------------------------------------------------------------------
reset
mkprofile "blocked.example.com" 5 2000000 "blocked.example.com"
addtoday  "blocked.example.com" 50000
mkprofile "tooyoung.example.com" 2 2000000 "tooyoung.example.com"
addtoday  "tooyoung.example.com" 1000
mkprofile "example.ru" 5 2000000 "example.ru"
addtoday  "example.ru" 500
mkprofile "healthy.example.com" 4 2000000 "healthy.example.com"
addtoday  "healthy.example.com" 1800000
run tp-detect
t "TP09 только blocked попал в probation" "probation" "$(st_of blocked.example.com)"
t "TP09 tooyoung не тронут"               ""          "$(st_of tooyoung.example.com)"
t "TP09 .ru не тронут"                    ""          "$(st_of example.ru)"
t "TP09 healthy не тронут"                ""          "$(st_of healthy.example.com)"

# ---------------------------------------------------------------------------
# TP10: уже в STATE — повторно не уводим
# ---------------------------------------------------------------------------
reset
mkprofile "blocked.example.com" 5 2000000 "blocked.example.com"
addtoday  "blocked.example.com" 50000
echo "blocked.example.com|$NOW0|learned|$(( NOW0 + 86400 ))|1|blocked.example.com|exact||" >> "$T/learned.state"
run tp-detect
t "TP10 уже learned — не тронут STATE" "learned" "$(st_of blocked.example.com)"
t "TP10 нет лишнего журнала"           0          "$(lg 'blocked.example.com -> тоннель на испытание: трафик-аномалия')"

# ---------------------------------------------------------------------------
# TP11: TRAF_ENABLE=0 — детектор выключен
# ---------------------------------------------------------------------------
reset
mkprofile "blocked.example.com" 5 2000000 "blocked.example.com"
addtoday  "blocked.example.com" 50000
env LEARN_TEST=1 LEARN_BASE="$T" LEARN_NOW_FILE="$T/now" MOCK_T="$T" PATH="$MOCK:$PATH" \
    TRAF_ENABLE=0 TRAF_MIN_HOUR=0 PROBE_STUB=1 LOCK_WAIT=0 \
    POLLS=1 POLL_STEP=0 LAN_PREFIX=192.168.1. sh "$SB" tp-detect
t "TP11 TRAF_ENABLE=0 — не тронут" "" "$(st_of blocked.example.com)"

# ---------------------------------------------------------------------------
# Итог
# ---------------------------------------------------------------------------
echo ""
echo "==> трафик-профиль: ok=$ok fail=$fail"
[ "$fail" = "0" ] && exit 0 || exit 1
