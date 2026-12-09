#!/usr/bin/env bash
# test-subhub-pool.sh — тесты governor'а (subhub-pool, v4.6) и ватчдога (subhub) на моках, на ПК.
# Роутер и сеть не трогаются: clash API, logread, ping, pidof, init-скрипт подменены (tests/gov-mock/bin).
#
#   sh test-subhub-pool.sh            все сценарии
#   sh test-subhub-pool.sh S4 W1      только эти
#
# Сценарий = один или несколько тиков; «шторм» = строки таймаутов в syslog с нужным возрастом.
# Каждый сценарий описывает инцидент из журнала 26.11 или гарантию, которую нельзя потерять.
HERE=$(cd "$(dirname "$0")/.." && pwd)   # корень репо
MOCKBIN="$HERE/tests/gov-mock/bin"
ORIG_PATH="$PATH"
T=$(mktemp -d)
trap 'rm -rf "$T" /tmp/subhub-cooldown /tmp/subhub-pool.lock /tmp/api-pin /tmp/api-pin.man /tmp/api-last-pick /tmp/api-tick /tmp/api-probe-fail /tmp/api-yt-fail /tmp/api-overload-ticks /tmp/pooltest-state /tmp/pooltest.json.poolbak /tmp/pooltest.json.new /tmp/api-score /tmp/api-speed /tmp/api-slow-cnt /tmp/api-scout-last; rm -f /tmp/api-svc-fail.* /tmp/score.*.* /tmp/svc.* /tmp/vs.*' EXIT
tr -d '\r' < "$HERE/jeton/subhub-pool" > "$T/subhub-pool"
tr -d '\r' < "$HERE/jeton/subhub" > "$T/subhub"
printf '%s\n' '#!/usr/bin/env bash' 'echo "$1" >> "$WD_INIT_CALLS"' > "$T/init-mock.sh"
chmod +x "$T/init-mock.sh"
export WD_INIT_CALLS="$T/init.calls"

PASS=0; FAIL=0; OUT=""
ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; [ -n "$2" ] && printf '%s\n' "$2" | sed 's/^/       | /' | head -"${TRACE_LINES:-14}"; }  # TRACE_LINES=400 при TRACE=1
assert_eq()  { if [ "$2" = "$3" ]; then ok "$1 = $2"; else bad "$1: ожидалось '$2', факт '$3'" "$OUT"; fi; }
assert_has() { local p="${2:-$1}"; if grep -q -- "$p" <<<"$OUT"; then ok "${2:+$1: }есть '$p'"; else bad "${2:+$1: }нет '$p'" "$OUT"; fi; }
assert_not() { local p="${2:-$1}"; if grep -q -- "$p" <<<"$OUT"; then bad "${2:+$1: }есть '$p'" "$OUT"; else ok "${2:+$1: }нет '$p'"; fi; }
assert_lhas() { if grep -qF -- "$2" <<<"$OUT"; then ok "$1"; else bad "$1 (нет '$2')" "$OUT"; fi; }   # литеральный шаблон (со скобками)
assert_lnot() { if grep -qF -- "$2" <<<"$OUT"; then bad "$1 (есть '$2')" "$OUT"; else ok "$1"; fi; }
count_of()   { grep -c -- "$1" <<<"$OUT"; }
begin() { echo; echo "== $1"; }

pool_tags() {  # состав urltest-группы в тестовом конфиге (тот же awk, что pool_now в governor'е)
  awk '/"type": "urltest"/{f=1} f && /"outbounds": \[/{p=1;next}
       p{if ($0 ~ /\]/) exit; gsub(/[ ",]/,""); if ($0 != "") print}' /tmp/pooltest.json | tr '\n' ' ' | sed 's/ $//'
}
write_fixture() {  # $@ = теги пула urltest (default: боевой состав 26.11)
  # Раскладка КАК В БОЕВОМ конфиге (json.dumps indent=2: один ключ на строку) — парсеры governor'а
  # (server_of / pool_now / write_pool) на это рассчитаны; «компактный» JSON ломал тесты, а не их.
  local tags="${*:-pay-provc-DE pay-provc2-US pay-provc2-JP pay-provb-3}"
  node() { printf '    {\n      "type": "vless",\n      "tag": "%s",\n      "server": "%s",\n      "server_port": 443\n    },\n' "$1" "$2"; }
  arr() {  # элементы массива с 8 пробелами, по одному на строку
    local first=1 x
    for x in "$@"; do
      if [ "$first" = 1 ]; then printf '        "%s"' "$x"; first=0; else printf ',\n        "%s"' "$x"; fi
    done
    printf '\n'
  }
  {
    echo '{'; echo '  "outbounds": ['
    node pay-provc-DE 198.51.100.32; node pay-provc2-US 198.51.100.31; node pay-provc2-JP 198.51.100.33
    node pay-provb-3 198.51.100.34; node pay-provc2-RU 198.51.100.35
    printf '    {\n      "type": "urltest",\n      "tag": "auto",\n      "outbounds": [\n'; arr $tags
    printf '      ],\n      "interval": "30s",\n      "tolerance": 300\n    },\n'
    printf '    {\n      "type": "urltest",\n      "tag": "free-auto",\n      "outbounds": [\n'; arr free-verified-socks-US free-verified-vless-DE
    printf '      ],\n      "interval": "30s",\n      "tolerance": 300\n    },\n'
    printf '    {\n      "type": "selector",\n      "tag": "proxy",\n      "outbounds": [\n'; arr auto pay-provc-DE pay-provc2-US pay-provc2-JP pay-provb-3 free-auto
    printf '      ],\n      "default": "auto"\n    },\n'
    printf '    {\n      "type": "direct",\n      "tag": "direct"\n    }\n  ]\n}\n'
  } > /tmp/pooltest.json
}
reset() {
  rm -rf "$T/state" /tmp/subhub-cooldown /tmp/subhub-pool.lock /tmp/api-score /tmp/api-speed "$T/wd"
  mkdir -p "$T/state" "$T/wd"
  rm -f /tmp/api-pin /tmp/api-pin.man /tmp/api-pin.cnt /tmp/api-pin.stale /tmp/api-last-pick /tmp/api-tick /tmp/api-probe-fail /tmp/api-yt-fail /tmp/api-overload-ticks /tmp/pooltest-state
  rm -f /tmp/api-svc-fail.* /tmp/api-slow-cnt /tmp/api-scout-last /tmp/score.*.* /tmp/svc.* /tmp/vs.*
  rm -f "$T/state/p204.seq"
  echo auto > "$T/state/selector_now"
  echo pay-provc-DE > "$T/state/urltest_pick"
  : > "$T/syslog"; : > "$T/init.calls"
  write_fixture
  unset ${!MOCK_@} 2>/dev/null
  OUT=""
}
mockexport() { local v; for v in ${!MOCK_@}; do export "$v"; done; }
gov() { mockexport; PATH="$MOCKBIN:$ORIG_PATH" GOV_STATE_DIR="$T/state" GOV_LOG_FILE="$T/syslog" APITEST=1 sh ${TRACE:+-x} "$T/subhub-pool" 2>&1; }  # TRACE=1 -> sh -x
# probe204() в изоляции: функция вырезается awk'ом из тестового governor'а, curl подменён моком.
# Вывод probe_run: строка RC=<код возврата>; журнал запросов $T/probe-<метка>.req, песочница $T/probe-<метка>
cat > "$T/run-probe.sh" <<'EOF'
ST="$PROBE_ST"; PROBE_TIMEOUT=2
eval "$(awk '/^probe204\(\)/{f=1} f{print} f && /^\}$/{exit}' "$PROBE_POOL")"
probe204; echo "RC=$?"
EOF
probe_run() {  # $1 = метка песочницы; MOCK_* как у gov(); stdout = RC
  local st="$T/probe-$1" out
  rm -rf "$st" "$T/probe-$1.req" "$T/probe-$1.out"; mkdir -p "$st"
  rm -f "$T/state/p204.seq"
  mockexport
  PATH="$MOCKBIN:$ORIG_PATH" GOV_STATE_DIR="$T/state" GOV_REQ_LOG="$T/probe-$1.req" \
    PROBE_ST="$st" PROBE_POOL="$T/subhub-pool" bash "$T/run-probe.sh" > "$T/probe-$1.out" 2>&1
  sed -n 's/^RC=/RC=/p' "$T/probe-$1.out" | tail -1
}
probe_leftovers() { ls "$T/probe-$1" 2>/dev/null | grep -c '^probe\.'; }
probe_reqs() { grep -c 'generate_204' "$T/probe-$1.req" 2>/dev/null; }
wd()  { mockexport; PATH="$MOCKBIN:$ORIG_PATH" GOV_STATE_DIR="$T/state" GOV_LOG_FILE="$T/syslog" WDTEST=1 WDTEST_TMP="$T/wd" WDTEST_INIT="$T/init-mock.sh" sh "$T/subhub" 2>&1; cat "$T/wd/log/subhub.log" 2>/dev/null; }
sel() { cat "$T/state/selector_now"; }
syslog_line() {  # $1=возраст(с) $2=pid $3=IP ноды $4=тег
  local ts; ts=$(date -d "-$1 seconds" '+%a %b %e %H:%M:%S %Y')
  printf '%s daemon.err sing-box[%s]: +0300 2026-11-26 12:53:13 ERROR [1234567890 6.2s] connection: open connection to 149.154.167.51:443 using outbound/vless[%s]: dial tcp %s:443: i/o timeout\n' "$ts" "$2" "$4" "$3"
}
storm() {  # $1=строк $2=возраст первой(с) $3=pid $4=IP $5=тег  — по строке в секунду
  local i; for ((i = 0; i < $1; i++)); do syslog_line $(($2 + i)) "$3" "$4" "$5"; done >> "$T/syslog"
}
want() { for s in "$@"; do case " $ONLY " in *" $s "*) return 0 ;; esac; done; [ -z "$ONLY" ]; }
ONLY="$*"

# ───────────────────────── governor: сигналы ─────────────────────────
if want S1; then begin "S1 старые таймауты не считаются (пинг-понг DE<->US весь день 26.11)"
  reset; echo pay-provc2-US > "$T/state/urltest_pick"
  storm 40 7200 4242 198.51.100.31 pay-provc2-US      # «таймауты 13» двухчасовой давности
  OUT=$(gov)
  assert_eq "селектор остался" "auto" "$(sel)"; assert_not "API-SWITCH"
fi
if want S2; then begin "S2 шторм на выбранной ноде -> переключение за ОДИН тик"
  reset; echo pay-provc2-US > "$T/state/urltest_pick"
  storm 15 20 4242 198.51.100.31 pay-provc2-US
  OUT=$(gov)
  assert_eq "селектор" "pay-provc-DE" "$(sel)"; assert_has "API-SWITCH: pay-provc2-US деградировала"
  assert_eq "пин" "pay-provc-DE pay-provc2-US" "$(cut -d' ' -f1,2 /tmp/api-pin)"
  assert_eq "кулдаун US" "1" "$([ -f /tmp/subhub-cooldown/pay-provc2-US ] && echo 1 || echo 0)"
fi
if want S2b; then begin "S2b procd-формат syslog «sh[PID]» ловится (01.12: фильтр sing-box[PID] был глух к бою)"
  reset; echo pay-provc2-US > "$T/state/urltest_pick"
  for ((i = 0; i < 15; i++)); do
    ts=$(date -d "-$((20 + i)) seconds" '+%a %b %e %H:%M:%S %Y')
    printf '%s daemon.err sh[4242]: +0300 2026-11-26 12:53:13 ERROR [1234567890 6.2s] connection: open connection to 149.154.167.51:443 using outbound/vless[pay-provc2-US]: dial tcp 198.51.100.31:443: i/o timeout\n' "$ts"
  done >> "$T/syslog"
  OUT=$(gov)
  assert_eq "селектор" "pay-provc-DE" "$(sel)"; assert_has "API-SWITCH: pay-provc2-US деградировала"
fi
if want S3; then begin "S3 липкость: закреплённая здоровая нода держится, авто-RELEASE нет"
  reset; echo pay-provc2-JP > "$T/state/selector_now"; echo "pay-provc2-JP pay-provc-DE 1" > /tmp/api-pin
  OUT=""; for i in 1 2 3 4 5 6 7 8 9 10; do OUT="$OUT"$'\n'"$(gov)"; done
  assert_eq "селектор после 10 тиков" "pay-provc2-JP" "$(sel)"; assert_not "API-RELEASE"
  assert_eq "ИТОГ в журнал (каждый 5-й тик)" "2" "$(count_of 'ИТОГ(API) sel=')"
fi
if want S4; then begin "S4 закреплённая нода мертва для трафика, выбор urltest в кулдауне -> уходим на ВТОРОМ тике (05.12: антифлап 204)"
  reset; echo pay-provc2-JP > "$T/state/selector_now"; echo "pay-provc2-JP pay-provc-DE 1" > /tmp/api-pin
  mkdir -p /tmp/subhub-cooldown; date +%s > /tmp/subhub-cooldown/pay-provc-DE
  MOCK_PROBE_FAIL="pay-provc2-JP"
  OUT=$(gov)
  assert_eq "тик 1: ноду держим" "pay-provc2-JP" "$(sel)"; assert_has "API-YT-WAIT"; assert_not "нет API-SWITCH" "API-SWITCH:"
  OUT="$OUT"$'\n'"$(gov)"
  assert_eq "тик 2: ушли" "pay-provc2-US" "$(sel)"; assert_has "API-SWITCH: pay-provc2-JP деградировала (трафик не проходит"
fi
if want S4b; then begin "S4b успешный тик сбрасывает счётчик 204 — провалы через тик не копятся (05.12)"
  reset; echo pay-provc2-JP > "$T/state/selector_now"; echo "pay-provc2-JP pay-provc-DE 1" > /tmp/api-pin
  MOCK_PROBE_FAIL="pay-provc2-JP"; OUT=$(gov)
  assert_eq "тик 1 (провал): держим" "pay-provc2-JP" "$(sel)"
  unset MOCK_PROBE_FAIL; OUT="$OUT"$'\n'"$(gov)"
  assert_eq "тик 2 (успех): счётчик сброшен" "0" "$(cat /tmp/api-yt-fail)"
  MOCK_PROBE_FAIL="pay-provc2-JP"; OUT="$OUT"$'\n'"$(gov)"
  assert_eq "тик 3 (провал): снова первый, держим" "pay-provc2-JP" "$(sel)"; assert_not "нет API-SWITCH" "API-SWITCH:"
fi
if want S5; then begin "S5 urltest сам ушёл с ноды -> новый выбор закрепляется (нет прыжка назад)"
  reset; echo pay-provc2-US > "$T/state/urltest_pick"; OUT=$(gov)
  assert_eq "тик 1: только запомнили выбор" "auto" "$(sel)"
  echo pay-provc2-JP > "$T/state/urltest_pick"; OUT=$(gov)
  assert_eq "тик 2: закреплён" "pay-provc2-JP" "$(sel)"; assert_has "API-STICKY: urltest ушёл pay-provc2-US -> pay-provc2-JP"
  assert_eq "прежняя в кулдауне" "1" "$([ -f /tmp/subhub-cooldown/pay-provc2-US ] && echo 1 || echo 0)"
fi
if want S6; then begin "S6 все платные мертвы -> free-auto; халява тоже мертва -> HOLD"
  reset; echo pay-provc2-US > "$T/state/urltest_pick"; storm 15 20 4242 198.51.100.31 pay-provc2-US
  MOCK_PROBE_FAIL="pay-provc2-US pay-provc-DE pay-provc2-JP pay-provb-3"
  OUT=$(gov)
  assert_eq "a) ушли на халяву" "free-auto" "$(sel)"; assert_eq "три отката после проверки трафиком" "3" "$(count_of 'API-VERIFY-FAIL')"
  reset; echo pay-provc2-US > "$T/state/urltest_pick"; storm 15 20 4242 198.51.100.31 pay-provc2-US
  MOCK_PROBE_FAIL="pay-provc2-US pay-provc-DE pay-provc2-JP pay-provb-3 free-verified-socks-US"
  OUT=$(gov)
  assert_eq "b) держим прежний выбор" "auto" "$(sel)"; assert_has "API-HOLD"
fi
if want S7; then begin "S7 платный пул ожил -> уходим с халявы (не чаще тяжёлого тика)"
  reset; echo free-auto > "$T/state/selector_now"; echo "free-auto pay-provc2-US 1" > /tmp/api-pin
  OUT=""; for i in 1 2 3 4; do OUT="$OUT"$'\n'"$(gov)"; done
  assert_eq "тики 1-4: без попыток" "free-auto" "$(sel)"; assert_not "API-RECOVER"
  OUT=$(gov)
  assert_eq "тик 5: на платной" "pay-provc2-US" "$(sel)"; assert_has "API-RECOVER"
fi
if want S8; then begin "S8 ручной пин автоматика не трогает"
  reset; echo pay-provc2-JP > /tmp/api-pin.man; MOCK_PROBE_FAIL="pay-provc2-JP"
  OUT=$(gov)
  assert_eq "селектор" "pay-provc2-JP" "$(sel)"; assert_has "ручной пин"; assert_not "нет авто-переключения" "API-SWITCH:"
fi
if want S9; then begin "S9 лёгкие пробы проходят, длинные соединения рвутся (инцидент 19.11 19:45)"
  reset; MOCK_HEAVY_FAIL="pay-provc-DE"; OUT=""
  for i in 1 2 3 4; do OUT="$OUT"$'\n'"$(gov)"; done
  assert_eq "тики 1-4: без переключения" "auto" "$(sel)"
  OUT=$(gov)
  assert_eq "тик 5 (тяжёлый): ушли" "pay-provc2-US" "$(sel)"; assert_has "длинные соединения рвутся"
fi
if want S10; then begin "S10 выход забанен для ИИ (403) -> уходим на тяжёлом тике"
  reset; MOCK_OPENAI="pay-provc-DE=403"; OUT=""
  for i in 1 2 3 4; do OUT="$OUT"$'\n'"$(gov)"; done; assert_eq "тики 1-4" "auto" "$(sel)"
  OUT=$(gov)
  assert_eq "тик 5" "pay-provc2-US" "$(sel)"; assert_has "забанен для ИИ"
fi
if want S11; then begin "S11 параллельные тики не мешают друг другу (lock)"
  reset; mkdir -p /tmp/subhub-pool.lock; date +%s > /tmp/subhub-pool.lock/ts; storm 15 20 4242 198.51.100.32 pay-provc-DE
  OUT=$(gov)
  assert_eq "свежий lock: тишина" "" "$OUT"; assert_eq "селектор не тронут" "auto" "$(sel)"
  echo $(( $(date +%s) - 400 )) > /tmp/subhub-pool.lock/ts
  OUT=$(gov)
  assert_eq "протухший lock: тик отработал" "pay-provc2-US" "$(sel)"; assert_eq "lock снят" "0" "$([ -d /tmp/subhub-pool.lock ] && echo 1 || echo 0)"
fi
if want S13; then begin "S13 таймауты чужого PID (старый инстанс) не считаются"
  reset; echo pay-provc2-US > "$T/state/urltest_pick"; storm 15 20 999 198.51.100.31 pay-provc2-US
  OUT=$(gov)
  assert_eq "селектор" "auto" "$(sel)"; assert_not "API-SWITCH"
fi

if want S14; then begin "S14 перегруженный роутер: пробы врут -> ноду НЕ трогаем (02.12)"
  # 02.12 21:56-22:01: три ноды подряд «деградировали» на загруженном роутере, governor
  # метался между egress'ами и рвал закачку. Под нагрузкой пробам не верим.
  reset; echo pay-provc2-US > "$T/state/urltest_pick"; storm 15 20 4242 198.51.100.31 pay-provc2-US
  MOCK_LOAD1=999 MOCK_MEM_AVAIL=46000   # load намеренно огромный: порог = 2x ядер, а ядер на ПК много
  OUT=$(gov)
  assert_eq "селектор не тронут" "auto" "$(sel)"; assert_has "API-OVERLOAD"; assert_not "API-SWITCH"
  # перегрузка держится 5 тиков подряд -> переключаем всё же (молчание хуже ошибки)
  OUT=""; for i in 1 2 3 4 5; do OUT="$OUT"$'\n'"$(gov)"; done
  assert_has "переключаю ноду всё же"
fi

if want S15; then begin "S15 ватчдог: рефлекс с мёртвым циклом -> демон перезапущен (02.12)"
  # 02.12 21:33: демон жил, лок свежий, а poll.ts стоял 100+ мин -> рефлекс слепой;
  # крон не перезапускал (лок живой). Ватчдог смотрит метку ЦИКЛА.
  reset
  cat > "$T/fb-daemon.sh" <<'FBEOF'
#!/usr/bin/env bash
echo $$ > "$FB_PID_FILE"
while :; do sleep 1; done
FBEOF
  chmod +x "$T/fb-daemon.sh"
  export FB_PID_FILE="$T/fb.pid"
  export WDTEST_FB_BIN="$T/fb-daemon.sh"
  export WDTEST_FB_POLL="$T/fb-poll.ts"
  export WDTEST_FB_LOCK="$T/fb.lock"
  export WDTEST_FB_STALE=180
  "$T/fb-daemon.sh" daemon >/dev/null 2>&1 & OLD=$!
  sleep 1
  echo $(( $(date +%s) - 600 )) > "$T/fb-poll.ts"     # метка цикла протухла
  OUT=$(wd)
  sleep 1
  NEW=$(cat "$T/fb.pid" 2>/dev/null || echo 0)
  assert_has "рефлекс sb-fallback: цикл молчит"
  assert_eq "старый демон убит" "0" "$(kill -0 "$OLD" 2>/dev/null && echo 1 || echo 0)"
  assert_eq "новый демон запущен" "1" "$([ -n "$NEW" ] && [ "$NEW" != "$OLD" ] && echo 1 || echo 0)"
  kill "$NEW" 2>/dev/null
  unset FB_PID_FILE WDTEST_FB_BIN WDTEST_FB_POLL WDTEST_FB_LOCK WDTEST_FB_STALE
fi

# ───────────────────────── governor: legacy-путь ─────────────────────────
if want S12; then begin "S12 legacy (нет clash_api): демоты, GUARD last-alive, channel-guard"
  reset; MOCK_API_DOWN=1; echo pay-provc2-US > "$T/state/urltest_pick"; storm 40 30 4242 198.51.100.31 pay-provc2-US
  OUT=$(gov)
  assert_has "POOL->"; assert_lhas "демот US записан" "removed:[ pay-provc2-US ]"
  assert_eq "пул в конфиге" "pay-provc-DE pay-provc2-JP pay-provb-3" "$(pool_tags)"
  reset; MOCK_API_DOWN=1; write_fixture pay-provc2-US; storm 40 30 4242 198.51.100.31 pay-provc2-US
  OUT=$(gov)
  assert_has "GUARD last-alive: демот"; assert_lnot "демот отменён: US осталась в пуле" "removed:[ pay-provc2-US ]"; assert_has "EMERGENCY"  # пул из одной -> добавляется аварийная RU (штатно)
  reset; MOCK_API_DOWN=1 MOCK_CHANNEL_BAD=1; echo pay-provc2-US > "$T/state/urltest_pick"; storm 40 30 4242 198.51.100.31 pay-provc2-US
  OUT=$(gov)
  assert_has "CHANNEL degraded"; assert_not "POOL->"
  reset; MOCK_API_DOWN=1; storm 40 30 4242 198.51.100.31 pay-provc2-US; storm 40 30 4242 198.51.100.33 pay-provc2-JP
  storm 40 30 4242 198.51.100.34 pay-provb-3
  OUT=$(gov)
  assert_has "EMERGENCY"; assert_has "pay-provc2-RU"
fi
if want R1; then begin "R1 legacy уступает sub-rotate: свежий лок ротатора = тик пропущен (27.11)"
  # во время рестарта sing-box ротатором clash_api кратко недоступен -> legacy-путь не должен
  # параллельно переписывать конфиг; лок ротатора помечен owner=sub-rotate
  reset; MOCK_API_DOWN=1; echo pay-provc2-US > "$T/state/urltest_pick"; storm 40 30 4242 198.51.100.31 pay-provc2-US
  mkdir -p /tmp/subhub-pool.lock; date +%s > /tmp/subhub-pool.lock/ts; echo sub-rotate > /tmp/subhub-pool.lock/owner
  before=$(md5sum < /tmp/pooltest.json)
  OUT=$(gov)
  assert_not "POOL->"
  assert_eq "конфиг не тронут при свежем локе ротатора" "$before" "$(md5sum < /tmp/pooltest.json)"
  assert_eq "лок ротатора оставлен владельцу" "sub-rotate" "$(cat /tmp/subhub-pool.lock/owner 2>/dev/null)"
  # устаревший лок ротатора (> 180 с) — обычная работа
  echo $(( $(date +%s) - 600 )) > /tmp/subhub-pool.lock/ts
  OUT=$(gov)
  assert_lhas "устаревший лок: демот US записан" "removed:[ pay-provc2-US ]"
  # свой лок без owner (API-ветка) legacy-путь не останавливает
  reset; MOCK_API_DOWN=1; echo pay-provc2-US > "$T/state/urltest_pick"; storm 40 30 4242 198.51.100.31 pay-provc2-US
  mkdir -p /tmp/subhub-pool.lock; date +%s > /tmp/subhub-pool.lock/ts
  OUT=$(gov)
  assert_lhas "лок без owner не мешает legacy" "removed:[ pay-provc2-US ]"
fi

# ───────────────────────── ватчдог: STUCK/RESTART ─────────────────────────
if want W1; then begin "W1 нода выхода: шторм + трафик мёртв -> STUCK, затем RESTART"
  reset; echo pay-provc2-US > "$T/state/selector_now"; storm 40 10 4242 198.51.100.31 pay-provc2-US
  MOCK_PROBE_FAIL="pay-provc2-US"
  OUT=$(wd); OUT="${OUT}"$'\n'"$(wd)"
  assert_has "\[STUCK\] pay-provc2-US"; assert_has "\[RESTART\] pay-provc2-US"
  assert_eq "init: stop и start" "stop start" "$(tr '\n' ' ' < "$T/init.calls" | sed 's/ $//')"
fi
if want W2; then begin "W2 таймауты есть, но трафик идёт -> рестарта нет (лишний рестарт 26.11 15:00)"
  reset; echo pay-provc2-JP > "$T/state/selector_now"; storm 60 10 4242 198.51.100.33 pay-provc2-JP
  OUT=$(wd); OUT="${OUT}"$'\n'"$(wd)"
  assert_has "STUCK-NOISE"; assert_not "нет рестарта" "RESTART"; assert_not "нет STUCK" "\[STUCK\]"
  assert_eq "init не вызывался" "" "$(cat "$T/init.calls")"
fi
if want W3; then begin "W3 старые таймауты не дают рестарта"
  reset; echo pay-provc2-US > "$T/state/selector_now"; storm 60 3600 4242 198.51.100.31 pay-provc2-US
  MOCK_PROBE_FAIL="pay-provc2-US"
  OUT=$(wd); OUT="${OUT}"$'\n'"$(wd)"
  assert_not "нет рестарта" "RESTART"; assert_not "нет STUCK" "\[STUCK\]"; assert_eq "init не вызывался" "" "$(cat "$T/init.calls")"
fi
if want W4; then begin "W4 шторм у соседа по пулу — не повод рвать сессии ноды выхода"
  reset; echo pay-provc-DE > "$T/state/selector_now"; storm 60 10 4242 198.51.100.31 pay-provc2-US
  OUT=$(wd); OUT="${OUT}"$'\n'"$(wd)"
  assert_not "нет рестарта" "RESTART"; assert_not "нет STUCK" "\[STUCK\]"; assert_eq "init не вызывался" "" "$(cat "$T/init.calls")"
fi
if want W5; then begin "W5 нет clash_api (1.12 после ребута): старое правило + мёртвый трафик -> RESTART"
  reset; MOCK_API_DOWN=1; MOCK_PROBE_FAIL="pay-provc-DE"; storm 40 10 4242 198.51.100.32 pay-provc-DE
  OUT=$(wd); OUT="${OUT}"$'\n'"$(wd)"
  assert_has "\[STUCK\]"; assert_has "\[RESTART\]"
fi

# ───────────────────────── governor v4.7: сервисы + скорость ─────────────────────────
if want A1; then begin "A1 сервис-проба: yt/tg/dc/gpt зелёные -> здоров, без переключения"
  reset; OUT=$(gov)
  assert_eq "селектор не тронут" "auto" "$(sel)"
  assert_not "нет API-DEGRADED" "API-DEGRADED"; assert_not "нет переключения" "API-SWITCH:"
  assert_eq "счётчики сервисов не заведены" "0" "$(ls /tmp/api-svc-fail.* 2>/dev/null | wc -l)"
fi
if want B1; then begin "B1 gpt=403 на тяжёлом тике -> сразу переключение на кандидата svc 4/4"
  reset; MOCK_CHATGPT="pay-provc-DE=403"
  OUT=""; for i in 1 2 3 4; do OUT="$OUT"$'\n'"$(gov)"; done
  assert_eq "тики 1-4 (обычные): без переключения" "auto" "$(sel)"; assert_not "API-SWITCH:"
  OUT=$(gov)
  assert_eq "тик 5 (тяжёлый): ушли" "pay-provc2-US" "$(sel)"
  assert_has "API-DEGRADED"; assert_lhas "в DEGRADED видно gpt=403" "gpt=403"; assert_has "svc 4/4"
fi
if want B2; then begin "B2 кандидат с svc 3/4 не выбирается"
  reset; MOCK_CHATGPT="pay-provc-DE=403" MOCK_DELAY_SVC_FAIL="pay-provc2-US=gpt"
  OUT=""; for i in 1 2 3 4; do OUT="$OUT"$'\n'"$(gov)"; done
  OUT="${OUT}"$'\n'"$(gov)"
  assert_eq "ушли на следующего пригодного" "pay-provb-3" "$(sel)"
fi
if want C1; then begin "C1 dc=000 один тик — антифлап, без переключения"
  reset; MOCK_DC="pay-provc-DE=000"; OUT=$(gov)
  assert_eq "селектор" "auto" "$(sel)"; assert_not "API-SWITCH:"
fi
if want C2; then begin "C2 dc=000 два тика подряд -> переключение"
  reset; MOCK_DC="pay-provc-DE=000"; OUT=$(gov); OUT="${OUT}"$'\n'"$(gov)"
  assert_eq "селектор" "pay-provc2-US" "$(sel)"
  assert_has "API-DEGRADED"; assert_has "dc=000"
fi
if want D1; then begin "D1 медленная нода 1 Мбит/с два тяжёлых тика -> разведка: кандидат 8 Мбит/с быстрее -> остаёмся"
  reset; echo pay-provc-DE > "$T/state/selector_now"; echo "pay-provc-DE pay-provc2-US 1" > /tmp/api-pin
  MOCK_SPEED_MBPS="pay-provc-DE=1 pay-provc2-US=8"; OUT=""
  for i in $(seq 10); do OUT="$OUT"$'\n'"$(gov)"; done
  assert_eq "селектор = быстрый кандидат" "pay-provc2-US" "$(sel)"
  assert_has "API-SPEED"; assert_has "остаёмся на pay-provc2-US"
fi
if want D2; then begin "D2 разведка: кандидат не быстрее (1 Мбит/с) -> вернулись"
  reset; echo pay-provc-DE > "$T/state/selector_now"; echo "pay-provc-DE pay-provc2-US 1" > /tmp/api-pin
  MOCK_SPEED_MBPS="pay-provc-DE=1 pay-provc2-US=1"; OUT=""
  for i in $(seq 10); do OUT="$OUT"$'\n'"$(gov)"; done
  assert_eq "вернулись на исходную" "pay-provc-DE" "$(sel)"
  assert_has "вернулись на pay-provc-DE"
fi
if want D3; then begin "D3 антифлап разведки: SCOUT_THROTTLE >= 90 мин, не чаще одного скаута за прогон (05.12)"
  th=$(sed -n 's/^SCOUT_THROTTLE=\([0-9]*\).*/\1/p' "$T/subhub-pool" | head -1)
  if [ -n "$th" ] && [ "$th" -ge 5400 ]; then ok "SCOUT_THROTTLE = $th с (>= 5400)"; else bad "SCOUT_THROTTLE = ${th:-нет} с (нужно >= 5400)"; fi
  reset; echo pay-provc-DE > "$T/state/selector_now"; echo "pay-provc-DE pay-provc2-US 1" > /tmp/api-pin
  MOCK_SPEED_MBPS="pay-provc-DE=1 pay-provc2-US=1.5"; OUT=""
  for i in $(seq 20); do OUT="$OUT"$'\n'"$(gov)"; done
  assert_eq "разведка ровно одна за 20 тиков" "1" "$(count_of 'API-SPEED')"
fi
if want E1; then begin "E1 скорость нормальная (8 Мбит/с) — разведки нет"
  reset; echo pay-provc-DE > "$T/state/selector_now"; echo "pay-provc-DE pay-provc2-US 1" > /tmp/api-pin
  MOCK_SPEED_MBPS="pay-provc-DE=8"; OUT=""
  for i in $(seq 10); do OUT="$OUT"$'\n'"$(gov)"; done
  assert_eq "селектор не тронут" "pay-provc-DE" "$(sel)"; assert_not "нет API-SPEED" "API-SPEED"
fi
if want F1; then begin "F1 после failover: скорость замерена и записана, в логе svc N/4"
  reset; echo pay-provc2-US > "$T/state/urltest_pick"; storm 15 20 4242 198.51.100.31 pay-provc2-US
  MOCK_SPEED_MBPS="pay-provc-DE=8"
  OUT=$(gov)
  assert_eq "селектор" "pay-provc-DE" "$(sel)"
  assert_has "svc 4/4"
  assert_eq "файл скорости записан" "1" "$([ -s /tmp/api-speed/pay-provc-DE ] && echo 1 || echo 0)"
  assert_eq "формат файла скорости" "1" "$(grep -Ec '^[0-9.]+ [0-9]+$' /tmp/api-speed/pay-provc-DE 2>/dev/null)"
fi
if want G1; then begin "G1 обычный тик НЕ запрашивает chatgpt.com (антифрод)"
  reset; export GOV_REQ_LOG="$T/req.log"; : > "$GOV_REQ_LOG"
  OUT=$(gov)
  assert_eq "тик 1: chatgpt.com запросов" "0" "$(grep -c 'chatgpt\.com' "$GOV_REQ_LOG")"
  : > "$GOV_REQ_LOG"; OUT=$(gov)
  assert_eq "тик 2: chatgpt.com запросов" "0" "$(grep -c 'chatgpt\.com' "$GOV_REQ_LOG")"
  assert_eq "тик 2: telegram.org ровно один" "1" "$(grep -c 'telegram\.org' "$GOV_REQ_LOG")"
  unset GOV_REQ_LOG
fi
if want S14; then begin "S14 SEL=free-auto, тяжёлый тик, платные кандидаты мертвы -> API-HOLD (раньше ветка молчала, 26.11 22:14-22:24)"
  reset; echo free-auto > "$T/state/selector_now"
  OUT=""; for i in 1 2 3 4; do OUT="$OUT"$'\n'"$(gov)"; done   # тики 1-4: не тяжёлые
  MOCK_PROBE_FAIL="pay-provc-DE pay-provc2-US pay-provc2-JP pay-provb-3"
  OUT="$OUT"$'\n'"$(gov)"                                      # тик 5: тяжёлый, RECOVER не удался
  assert_lhas "HOLD-строка с free-auto" "API-HOLD: free-auto резерв, пул мёртв — RECOVER не удался"
  assert_eq "селектор не тронут" "free-auto" "$(sel)"
  assert_not "RECOVER нет" "API-RECOVER"
  assert_eq "HOLD ровно один (не каждый тик)" "1" "$(count_of 'API-HOLD: free-auto')"
fi
if want S15; then begin "S15 SEL=free-auto, тяжёлый тик, есть живой платный кандидат -> API-RECOVER, HOLD не пишется"
  reset; echo free-auto > "$T/state/selector_now"
  OUT=""; for i in 1 2 3 4 5; do OUT="$OUT"$'\n'"$(gov)"; done   # тик 5: тяжёлый, кандидаты здоровы
  assert_has "API-RECOVER"
  assert_not "HOLD нет" "API-HOLD: free-auto"
  if [ "$(sel)" = free-auto ]; then bad "селектор остался на халяве"; else ok "селектор ушёл с халявы ($(sel))"; fi
fi
if want S16; then begin "S16 SEL=free-auto, обычный (не тяжёлый) тик -> ни HOLD, ни RECOVER"
  reset; echo free-auto > "$T/state/selector_now"
  MOCK_PROBE_FAIL="pay-provc-DE pay-provc2-US pay-provc2-JP pay-provb-3"
  OUT=""; for i in 1 2 3; do OUT="$OUT"$'\n'"$(gov)"; done
  assert_not "HOLD нет" "API-HOLD"
  assert_not "RECOVER нет" "API-RECOVER"
  assert_eq "селектор не тронут" "free-auto" "$(sel)"
fi

# ───────────────────────── probe204 (27.11: 3 curl параллельно, -m 2) ─────────────────────────
if want P1; then begin "P1 probe204: три 204 параллельно -> жив (0), ровно 3 запроса, без temp-хвостов"
  reset; OUT=$(probe_run A)
  assert_eq "код возврата" "RC=0" "$OUT"
  assert_eq "запросов generate_204" "3" "$(probe_reqs A)"
  assert_eq "temp-файлов $ST/probe.* осталось" "0" "$(probe_leftovers A)"
fi
if want P2; then begin "P2 probe204: один 204 из трёх (MAXOK=1) -> жив (0) — одиночный сбой не смерть"
  reset; MOCK_PROBE_204_MAXOK=1; OUT=$(probe_run B)
  assert_eq "код возврата" "RC=0" "$OUT"
  assert_eq "запросов generate_204" "3" "$(probe_reqs B)"
fi
if want P3; then begin "P3 probe204: три 000 -> мёртв (1)"
  reset; MOCK_PROBE_FAIL="pay-provc-DE"; OUT=$(probe_run C)
  assert_eq "код возврата" "RC=1" "$OUT"
  assert_eq "запросов generate_204" "3" "$(probe_reqs C)"
fi
if want P4; then begin "P4 probe204: ОДИН вызов = ровно 3 curl-запроса (антифрод-инвариант, и на тике governor'а)"
  reset; MOCK_PROBE_204_MAXOK=1; OUT=$(probe_run D)
  assert_eq "изоляция: запросов на вызов" "3" "$(probe_reqs D)"
  reset; export GOV_REQ_LOG="$T/req-p4.log"; : > "$GOV_REQ_LOG"
  OUT=$(gov); OUT="$OUT"$'\n'"$(gov)"   # два тика -> ровно 6 (3 на тик)
  assert_eq "тик governor'а: generate_204 за 2 тика" "6" "$(grep -c 'generate_204' "$GOV_REQ_LOG")"
  unset GOV_REQ_LOG
fi
if want P5; then begin "P5 probe204: temp-файлы убраны на ОБОИХ путях (успех и провал)"
  reset; OUT=$(probe_run E); assert_eq "успех: хвостов нет" "0" "$(probe_leftovers E)"
  reset; MOCK_PROBE_FAIL="pay-provc-DE"; OUT=$(probe_run F)
  assert_eq "провал: хвостов нет" "0" "$(probe_leftovers F)"
fi

echo; echo "═══ ИТОГ: ok=$PASS fail=$FAIL ═══"
[ "$FAIL" -eq 0 ]
