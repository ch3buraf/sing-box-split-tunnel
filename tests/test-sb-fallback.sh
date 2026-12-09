#!/bin/bash
# test-sb-fallback.sh — тесты sb-fallback на моках (ПК, без роутера).
# Моки: tests/fallback-mock/bin/ (nft/logread/ping/ip/curl/nslookup).
# Запуск: bash test-sb-fallback.sh   (из корня репо)
# Песочница УНИКАЛЬНА на каждый прогон (mktemp) — наложившиеся прогоны не портят
# друг другу файлы (раньше общий /tmp/sbfallback-test давал «No such file or directory»).
set -u
cd "$(dirname "$0")/.."   # корень репо

SB=./jeton/sb-fallback
MOCKBIN="$PWD/tests/fallback-mock/bin"
SBX=$(mktemp -d /tmp/sbfallback-test.XXXXXX)   # песочница скрипта (SBFALLBACK_TEST=1 + SBFALL_BASE)
trap 'rm -rf "$SBX"' EXIT
LOGF=$SBX/subhub.log
STATE=$SBX/nft-state.txt
RULES=$SBX/nft-rules.txt

ok=0; fail=0

# --- песочница и окружение ---
reset_sandbox() {
	rm -rf "$SBX"
	mkdir -p "$SBX"
	: > "$STATE"
	: > "$RULES"
	# ru-cidrs: RU-подсеть для теста исключений
	cat > "$SBX/ru-cidrs.txt" <<'EOF'
149.154.160.0/19
5.61.0.0/16
95.213.0.0/16
EOF
	# конфиг с IP-нодой (для исключения)
	echo '{"outbounds":[{"type":"vless","server":"198.51.100.10","server_port":443}]}' > "$SBX/config.json"
}
setup_env() {
	reset_sandbox
	export PATH="$MOCKBIN:$PATH"
	export SBFALLBACK_TEST=1
	export SBFALL_BASE="$SBX"
	export STORM_PAUSE=0
	export SBFALL_LOG="$LOGF"
	export SBFALL_RU_CIDRS="$SBX/ru-cidrs.txt"
	export SBFALL_NODE_CONF="$SBX/config.json"
	export SBFALL_NFT_STATE="$STATE"
	export SBFALL_NFT_RULES="$RULES"
	export SBFALL_LOGREAD_FILE="$SBX/logread.txt"
	export SBFALL_LOGREAD_HANG=0
	export SBFALL_LOGREAD_STICK=0
	export LOG_TIMEOUT=10
	export SBFALL_PING_RC=0
	export SBFALL_YARU_RC=0
	export SBFALL_CURL_IP_RC=28      # по умолчанию проба IP «мёртв»
	export SBFALL_NFT_FAIL=0
	export SBFALL_NO_WAN=0
	export SBFALL_GW=192.168.0.1
	export SBFALL_WAN=192.168.0.2
	export SBFALL_PERSIST_DIR="$SBX/persist"
	export HOSTLOOKUP=0
	unset SBFALL_CONN_FILE SBFALL_TUNNEL_RC
	: > "$LOGF"
}
unset_env() { unset LOG_TIMEOUT SBFALL_LOGREAD_STICK LOG_POLL POLL_ONCE SBFALLBACK_TEST SBFALL_BASE SBFALL_LOG SBFALL_RU_CIDRS SBFALL_NODE_CONF SBFALL_NFT_STATE SBFALL_NFT_RULES SBFALL_LOGREAD_FILE SBFALL_LOGREAD_HANG SBFALL_PING_RC SBFALL_YARU_RC SBFALL_CURL_IP_RC SBFALL_NFT_FAIL SBFALL_NO_WAN SBFALL_DNS_MAP TICK_STEP SBFALL_PERSIST_DIR SBFALL_CONN_FILE SBFALL_TUNNEL_RC HOSTLOOKUP PERSIST_DIR CLASH_API TUNNEL_SELECTOR TUNNEL_PROBE_TIMEOUT PERSIST_MAX_DAYS PERSIST_MAX_LINES; }

# --- помощники ---
ESC=$'\x1b'
line() {  # line <ip> <причина-текст> [outbound]  — реальный формат syslog sing-box с ESC-кодами
	local ip="$1" why="${2:-i/o timeout}" ob="${3:-direct}"
	echo -n "${ESC}[36mThu Nov 26 12:53:15 2026 daemon.err sing-box[1398]: +0300 2026-11-26 12:53:13 ERROR [${LID:-2392996502} 6.2s] connection: open connection to $ip:443 using outbound/$ob[$ob]: dial tcp $ip:443: $why${ESC}[0m"
}
handle() { "$SB" handle "$(line "$1" "${2:-i/o timeout}" "${3:-direct}")"; }
in_set()    { grep -q "^$1 " "$STATE"; }
set_to()    { awk -v ip="$1" '$1==ip{print $2}' "$STATE"; }
set_count() { if [ -f "$STATE" ]; then awk 'NF{n++} END{print n+0}' "$STATE"; else echo 0; fi; }
log_has()   { grep -q "$1" "$LOGF"; }
export -f in_set set_to set_count log_has
export STATE LOGF SBX

check() {  # check <описание> <rc-команда-проверки...> через функцию
	local desc="$1"; shift
	if "$@"; then ok=$((ok+1)); echo "ok   - $desc"
	else fail=$((fail+1)); echo "FAIL - $desc"; fi
}

# =====================================================================
echo "=== 1. одиночный сбой direct i/o timeout -> НЕ добавлен (нужно подтверждение) ==="
setup_env
handle 203.0.113.7
check "1. одиночный сбой: IP не в множестве" bash -c '! grep -q "^203.0.113.7 " '"$STATE"

echo "=== 2. два сбоя -> добавлен с T_FIRST=300; далее лестница 1800/21600 ==="
setup_env
handle 203.0.113.7; handle 203.0.113.7
check "2a. после двух сбоев IP в множестве" bash -c 'grep -q "^203.0.113.7 " '"$STATE"
check "2b. timeout = T_FIRST (300)" bash -c '[ "$(set_to 203.0.113.7)" = "300" ]'
handle 203.0.113.7; handle 203.0.113.7   # второе подтверждение -> ladder hits=2 -> 1800
check "2c. timeout = 1800" bash -c '[ "$(set_to 203.0.113.7)" = "1800" ]'
handle 203.0.113.7; handle 203.0.113.7   # третье подтверждение -> hits=3 -> 21600
check "2d. third+ = 21600" bash -c '[ "$(set_to 203.0.113.7)" = "21600" ]'
check "2e. лог содержит запись добавления" bash -c 'grep -q "203.0.113.7 -> тоннель (300с; i/o timeout)" '"$LOGF"

echo "=== 3. outbound/vless игнорируется (даже дважды) ==="
setup_env
handle 203.0.113.10 "i/o timeout" vless
handle 203.0.113.10 "i/o timeout" vless
check "3. vless-строки не влияют" bash -c '[ "$(set_count)" = "0" ]'

echo "=== 4. connection refused -> добавлен; reset by peer -> игнор ==="
setup_env
handle 203.0.113.11 "connect: connection refused"
handle 203.0.113.11 "connect: connection refused"
check "4a. refused (x2) добавлен" bash -c 'grep -q "^203.0.113.11 " '"$STATE"
handle 203.0.113.12 "connect: connection reset by peer"
handle 203.0.113.12 "connect: connection reset by peer"
check "4b. reset by peer игнор" bash -c '! grep -q "^203.0.113.12 " '"$STATE"

echo "=== 5. исключения: приватные / IP ноды / RU ==="
setup_env
handle 192.168.1.5; handle 192.168.1.5
handle 10.0.0.1; handle 10.0.0.1
handle 198.51.100.10; handle 198.51.100.10      # сервер ноды из config.json
handle 149.154.167.51; handle 149.154.167.51    # RU-подсеть
check "5a. приватные/нода/RU игнор" bash -c '[ "$(set_count)" = "0" ]'
handle 8.8.8.8; handle 8.8.8.8
check "5b. не-RU добавлен" bash -c 'grep -q "^8.8.8.8 " '"$STATE"

echo "=== 6. канал плох (ping rc!=0) -> игнор, лог «канал» ==="
setup_env
SBFALL_PING_RC=1 handle 203.0.113.20
SBFALL_PING_RC=1 handle 203.0.113.20
check "6a. не добавлен" bash -c '[ "$(set_count)" = "0" ]'
check "6b. в логе «пропуск: канал»" bash -c 'grep -q "пропуск: канал" '"$LOGF"

echo "=== 6c. ya.ru напрямую не отвечает -> пропуск «канал» ==="
setup_env
SBFALL_YARU_RC=7 handle 203.0.113.21
SBFALL_YARU_RC=7 handle 203.0.113.21
check "6c. не добавлен + «канал» в логе" bash -c '[ "$(set_count)" = "0" ] && grep -q "пропуск: канал" '"$LOGF"

echo "=== 7. ШТОРМ: 20 разных IP по 2 сбоя -> не больше 15 добавлений ==="
setup_env
for i in $(seq 1 20); do
	handle "203.0.115.$i"; handle "203.0.115.$i"
done
n=$(set_count)
check "7a. добавлено <= 15 (=$n)" bash -c '[ '"$n"' -le 15 ]'
check "7b. в логе «ШТОРМ»" bash -c 'grep -q "ШТОРМ" '"$LOGF"
# метки rate-limit: имена «секунды.PID.счётчик» — уникальны, в одну секунду не затираются
addfiles=$(ls "$SBX/adds" 2>/dev/null | grep -v '^\.' | wc -l)
uniq=$(ls "$SBX/adds" 2>/dev/null | grep -v '^\.' | sort -u | wc -l)
check "7c. меток добавлений $addfiles, все уникальны (= $uniq)" bash -c '[ '"$addfiles"' -ge 15 ] && [ '"$addfiles"' -eq '"$uniq"' ]'
check "7d. имена меток содержат PID/счётчик (не голые секунды)" bash -c 'ls '"$SBX"'/adds | grep -v "^\." | grep -qv "^[0-9]*$"'

echo "=== 7e. ШТОРМ без sleep в конвейере (01.12: sleep в rate_limit_ok глушил демон) ==="
if sed -n '/^rate_limit_ok()/,/^}/p' "$SB" | grep -q 'sleep .*STORM_PAUSE'; then
	check "7e. rate_limit_ok не спит на ШТОРМе (пауза = отказ, не sleep)" false
else
	check "7e. rate_limit_ok не спит на ШТОРМе (пауза = отказ, не sleep)" true
fi
setup_env
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
	handle "203.0.117.$i"; handle "203.0.117.$i"
done
log_has "приостановлены до опустошения окна" \
	&& check "7e2. при ШТОРМе: отказ, лог «приостановлены до опустошения окна»" true \
	|| check "7e2. при ШТОРМе: отказ, лог «приостановлены до опустошения окна»" false

echo "=== 8. ensure_nft идемпотентен ==="
setup_env
"$SB" ensure >/dev/null 2>&1
"$SB" ensure >/dev/null 2>&1
"$SB" ensure >/dev/null 2>&1
rules=$(grep -c '@tunnel_ips' "$RULES")
check "8. правило @tunnel_ips ровно одно (= $rules)" bash -c '[ '"$rules"' = "1" ]'

echo "=== 9. list/add/del/flush ==="
setup_env
"$SB" ensure >/dev/null 2>&1
export SBFALL_DNS_MAP="example.com=203.0.113.99"
"$SB" add example.com >/dev/null 2>&1          # вручную: без подтверждений
check "9a. add <домен> вручную добавил" bash -c 'grep -q "^203.0.113.99 " '"$STATE"
"$SB" del 203.0.113.99 >/dev/null 2>&1
check "9b. del удалил" bash -c '! grep -q "^203.0.113.99 " '"$STATE"
"$SB" add 203.0.113.50 >/dev/null 2>&1
"$SB" add 203.0.113.51 >/dev/null 2>&1
out=$("$SB" list)
check "9c. list показывает оба и счётчик" bash -c 'echo "'"$out"'" | grep -q "203.0.113.50" && echo "'"$out"'" | grep -q "всего: 2"'
"$SB" flush >/dev/null 2>&1
check "9d. flush очистил" bash -c '[ "$(set_count)" = "0" ]'

echo "=== 10. реальный формат строки (ESC-коды, +0300) парсится ==="
setup_env
"$SB" handle "$(line 203.0.113.60)"
"$SB" handle "$(line 203.0.113.60)"
check "10. IP из ESC-строки добавлен" bash -c 'grep -q "^203.0.113.60 " '"$STATE"

echo "=== 11. контрольная проба «напрямую отвечает» -> не учим, счётчик сброшен ==="
setup_env
SBFALL_CURL_IP_RC=0 handle 203.0.113.61
SBFALL_CURL_IP_RC=0 handle 203.0.113.61
check "11a. не добавлен" bash -c '[ "$(set_count)" = "0" ]'
check "11b. лог «отвечает напрямую»" bash -c 'grep -q "отвечает напрямую" '"$LOGF"
SBFALL_CURL_IP_RC=0 handle 203.0.113.61   # счётчик сброшен: снова одиночный
check "11c. счётчик сброшен (снова не добавлен)" bash -c '[ "$(set_count)" = "0" ]'

echo "=== 12. ошибки нод тоннеля в логе на решения не влияют ==="
setup_env
"$SB" handle "$(line 10.9.9.9 "i/o timeout" vless)"     # нода флапает
"$SB" handle "$(line 10.9.9.10 "i/o timeout" socks)"
handle 203.0.113.62; handle 203.0.113.62                # прямой сайт всё равно учится
check "12. прямой путь учится при флапани нод" bash -c 'grep -q "^203.0.113.62 " '"$STATE"
check "12b. ноды не попали в множество" bash -c '! grep -q "^10.9.9. " '"$STATE"

echo "=== 13. история сбоев старше 120 с не учитывается ==="
setup_env
mkdir -p "$SBX/strikes"
ts=$(( $(date +%s) - 200 ))
echo "1 $ts" > "$SBX/strikes/203.0.113.63"
handle 203.0.113.63
check "13. старый страйк протух: одиночный сбой не добавил" bash -c '[ "$(set_count)" = "0" ]'

echo "=== 14. старт демона: хвост старого лога только СЕЕТ, ничего не учит ==="
setup_env
"$SB" ensure >/dev/null 2>&1
printf '%s\n' "$(line 203.0.113.70)" > "$SBX/logread.txt"
printf '%s\n' "$(line 203.0.113.70)" >> "$SBX/logread.txt"
timeout 10 "$SB" daemon > /dev/null 2>&1
check "14a. IP из старого хвоста НЕ добавлен" bash -c '[ "$(set_count)" = "0" ]'
check "14b. счётчик сбоев посеян" bash -c '[ -f '"$SBX"'/strikes/203.0.113.70 ]'
check "14c. лок снят после выхода" bash -c '[ ! -d '"$SBX"'/sb-fallback.lock ]'
# повторный старт на том же старом логе: не учит и не надувает посев
timeout 10 "$SB" daemon > /dev/null 2>&1
check "14d. повторный старт: всё ещё НЕ добавлен" bash -c '[ "$(set_count)" = "0" ]'
check "14e. посев не надут (счётчик = 1)" bash -c '[ "$(cat '"$SBX"'/strikes/203.0.113.70)" = "1 '"$(date +%s)"'" ] || grep -q "^1 " '"$SBX"'/strikes/203.0.113.70'
# а живая ошибка после посева доводит до добавления (одна новая + посеянный одна = 2)
handle 203.0.113.70
check "14f. одна живая ошибка после посева подтверждает (2 сбоя)" bash -c 'grep -q "^203.0.113.70 " '"$STATE"

echo "=== 15. живой демон обновляет ts лока часто (не раз в 300 с) ==="
setup_env
export SBFALL_LOGREAD_HANG=1 TICK_STEP=1
"$SB" daemon >/dev/null 2>&1 &
DPID=$!
sleep 3
t1=$(date +%s)
lts=$(cat "$SBX/sb-fallback.lock/ts" 2>/dev/null || echo 0)
kill "$DPID" 2>/dev/null
wait "$DPID" 2>/dev/null
age=$(( t1 - lts ))
check "15a. ts лока свежий (возраст ${age}с <= 5)" bash -c '[ '"$age"' -le 5 ]'
check "15b. лок снят после убийства демона" bash -c '[ ! -d '"$SBX"'/sb-fallback.lock ]'

echo "=== 16. протухший лок отбирается, живой лок — нет ==="
setup_env
mkdir -p "$SBX/sb-fallback.lock"
echo $(( $(date +%s) - 120 )) > "$SBX/sb-fallback.lock/ts"
out=$(timeout 10 "$SB" daemon 2>&1)
check "16a. протухший лок отобран (демон стартовал)" bash -c '! echo "'"$out"'" | grep -q "уже запущен"'
check "16b. после выхода лок снят" bash -c '[ ! -d '"$SBX"'/sb-fallback.lock ]'
mkdir -p "$SBX/sb-fallback.lock"
echo "$(date +%s)" > "$SBX/sb-fallback.lock/ts"
out=$("$SB" daemon 2>&1); rc=$?
check "16c. свежий лок: второй экземпляр не запустился (rc=$rc)" bash -c 'echo "'"$out"'" | grep -q "уже запущен"'
rm -rf "$SBX/sb-fallback.lock"

echo "=== 17. нет WAN -> контрольная проба невозможна -> НЕ учим ==="
setup_env
SBFALL_NO_WAN=1 handle 203.0.113.71
SBFALL_NO_WAN=1 handle 203.0.113.71
check "17. без WAN адрес не добавлен" bash -c '[ "$(set_count)" = "0" ]'

check "17b. лог «пропуск: отвечает напрямую»" bash -c 'grep -q "пропуск: 203.0.113.71 отвечает напрямую" '"$LOGF"

echo "=== 18. неудачный nft add element НЕ наращивает лестницу ==="
setup_env
SBFALL_NFT_FAIL=1 handle 203.0.113.80
SBFALL_NFT_FAIL=1 handle 203.0.113.80
check "18a. при фейле nft адрес не добавлен" bash -c '[ "$(set_count)" = "0" ]'
SBFALL_NFT_FAIL=0 handle 203.0.113.80
SBFALL_NFT_FAIL=0 handle 203.0.113.80
check "18b. следующий успех даёт T_FIRST=300 (попадание не сожжено)" bash -c '[ "$(set_to 203.0.113.80)" = "300" ]'

echo "=== 19. smoke: daemon подхватывает ЖИВЫЕ ошибки (опрос буфера logread) ==="
setup_env
"$SB" ensure >/dev/null 2>&1
export SBFALL_LOGREAD_HANG=1 TICK_STEP=1 LOG_POLL=1
"$SB" daemon >/dev/null 2>&1 &
DPID=$!
sleep 2
# у живого sing-box в каждой строке свой id соединения; вторая ошибка — уже в следующем опросе
printf '%s\n' "$(LID=111 line 203.0.113.90)" >> "$SBX/logread.txt"
sleep 3
printf '%s\n' "$(LID=222 line 203.0.113.90)" >> "$SBX/logread.txt"
sleep 8   # путь learn порождает ~15 процессов — на ПК это секунды, даём запас
kill "$DPID" 2>/dev/null
wait "$DPID" 2>/dev/null
check "19. живая пара ошибок из опроса добавила IP" bash -c 'grep -q "^203.0.113.90 " '"$STATE"
check "19b. лок снят" bash -c '[ ! -d '"$SBX"'/sb-fallback.lock ]'

echo "=== 20. logread НЕ отдаёт EOF (поток записей) -> демон выживает, poll.ts тикает (02.12) ==="
# 02.12 21:33: конвейер logread|tail|awk висел вечно (busybox logread отдаёт EOF один раз,
# при потоке записей демон его проскакивает) -> poll.ts стоял -> рефлекс слепой.
# Читаем буфер под таймаутом + метку цикла обновляем на каждой строке.
setup_env
export SBFALL_LOGREAD_STICK=1 LOG_TIMEOUT=2 TICK_STEP=1
"$SB" daemon >/dev/null 2>&1 &
DPID=$!
sleep 6
alive=0; kill -0 "$DPID" 2>/dev/null && alive=1
pt=$(cat "$SBX/poll.ts" 2>/dev/null || echo 0)
kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null
age=$(( $(date +%s) - pt ))
check "20a. демон жив при зависшем logread" bash -c '[ '"$alive"' -eq 1 ]'
check "20b. poll.ts тикает (возраст ${age}с <= 5)" bash -c '[ '"$age"' -le 5 ]'
check "20c. метка цикла непустая" bash -c '[ '"$pt"' -gt 0 ]'

echo
echo "=== 21. каталога состояния нет (после ребута tmpfs пуст) -> скрипт создаёт его сам (05.12) ==="
# На роутере 05.12 после ребута /tmp/sb-fallback не существовал: демон стартовал и лок брал,
# но poll.ts / strikes / adds / log.mark не писались — рефлекс слеп, health красный, спам ru-cidrs.
setup_env
FRESH="$SBX/fresh-base"          # НЕ существует
: > "$SBX/logread.txt"
export SBFALL_BASE="$FRESH"
export SBFALL_LOGREAD_HANG=0 POLL_ONCE=1 TICK_STEP=1
"$SB" daemon >/dev/null 2>&1 &
DPID=$!
sleep 4
kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null
check "21a. каталог состояния создан" bash -c '[ -d '"$FRESH"' ]'
check "21b. poll.ts записан" bash -c '[ -s '"$FRESH"'/poll.ts ]'
check "21c. strikes и adds созданы" bash -c '[ -d '"$FRESH"'/strikes ] && [ -d '"$FRESH"'/adds ]'
check "21d. лок снят" bash -c '[ ! -d '"$FRESH"'/sb-fallback.lock ]'

echo
unset_env
echo "=== 22. память о доменах: первый сбой пишет домен в память (07.12) ==="
setup_env
export HOSTLOOKUP=1 SBFALL_TUNNEL_RC=0
cat > "$SBX/conn.json" <<'EOF'
{"connections":[{"chains":["direct"],"metadata":{"destinationIP":"203.0.113.111","destinationPort":"443","host":"api.example.org"}}]}
EOF
export SBFALL_CONN_FILE="$SBX/conn.json"
handle 203.0.113.111
check "22a. одиночный сбой НЕ учит (домен ещё не знаком)" bash -c '[ "$(set_count)" = "0" ]'
handle 203.0.113.111
check "22b. после подтверждения IP в множестве" bash -c 'grep -q "^203.0.113.111 " '"$STATE"
check "22c. домен записан в память" bash -c 'grep -q "^api.example.org|" '"$SBX"'/persist/hosts.tsv'

echo "=== 23. знакомый домен (после «ребута») уходит в тоннель с первого сбоя, другой IP ==="
KEEP=$(mktemp -d /tmp/sbfkeep.XXXXXX)
cp -r "$SBX/persist/." "$KEEP/" 2>/dev/null
setup_env
export SBFALL_PERSIST_DIR="$KEEP"
export HOSTLOOKUP=1 SBFALL_TUNNEL_RC=0
cat > "$SBX/conn.json" <<'EOF'
{"connections":[{"chains":["direct"],"metadata":{"destinationIP":"203.0.113.222","destinationPort":"443","host":"api.example.org"}}]}
EOF
export SBFALL_CONN_FILE="$SBX/conn.json"
handle 203.0.113.222
check "23a. один сбой знакомого домена -> сразу в множестве" bash -c 'grep -q "^203.0.113.222 " '"$STATE"
check "23b. в логе «знакомый домен»" bash -c 'grep -q "знакомый домен api.example.org" '"$LOGF"
rm -rf "$KEEP"

echo "=== 24. знакомый домен, но через тоннель не отвечает -> не учим ==="
setup_env
export HOSTLOOKUP=1 SBFALL_TUNNEL_RC=0
cat > "$SBX/conn.json" <<'EOF'
{"connections":[{"chains":["direct"],"metadata":{"destinationIP":"203.0.113.111","destinationPort":"443","host":"api.example.org"}}]}
EOF
export SBFALL_CONN_FILE="$SBX/conn.json"
handle 203.0.113.111; handle 203.0.113.111
KEEP=$(mktemp -d /tmp/sbfkeep.XXXXXX)
cp -r "$SBX/persist/." "$KEEP/" 2>/dev/null
setup_env
export SBFALL_PERSIST_DIR="$KEEP"
export HOSTLOOKUP=1 SBFALL_TUNNEL_RC=1
cat > "$SBX/conn.json" <<'EOF'
{"connections":[{"chains":["direct"],"metadata":{"destinationIP":"203.0.113.223","destinationPort":"443","host":"api.example.org"}}]}
EOF
export SBFALL_CONN_FILE="$SBX/conn.json"
handle 203.0.113.223
check "24a. при мёртвом тоннеле адрес не добавлен" bash -c '[ "$(set_count)" = "0" ]'
check "24b. в логе «через тоннель»" bash -c 'grep -q "через тоннель" '"$LOGF"
rm -rf "$KEEP"

echo "=== 25. forget убирает домен из памяти ==="
setup_env
export HOSTLOOKUP=1 SBFALL_TUNNEL_RC=0
cat > "$SBX/conn.json" <<'EOF'
{"connections":[{"chains":["direct"],"metadata":{"destinationIP":"203.0.113.111","destinationPort":"443","host":"api.example.org"}}]}
EOF
export SBFALL_CONN_FILE="$SBX/conn.json"
handle 203.0.113.111; handle 203.0.113.111
"$SB" forget api.example.org > /dev/null 2>&1
check "25a. домена нет в памяти" bash -c '! grep -q "api.example.org" '"$SBX"'/persist/hosts.tsv'
check "25b. known показывает пустую память" bash -c '"$0" known 2>&1 | grep -q "всего: 0"' "$SB"

echo "=== 26. домен не найден в /connections -> старое поведение (два сбоя) ==="
setup_env
export HOSTLOOKUP=1 SBFALL_TUNNEL_RC=0
export SBFALL_CONN_FILE="$SBX/conn-empty.json"
echo '{"connections":[]}' > "$SBX/conn-empty.json"
handle 203.0.113.131
check "26a. одиночный сбой не учит" bash -c '[ "$(set_count)" = "0" ]'
handle 203.0.113.131
check "26b. после второго — в множестве" bash -c 'grep -q "^203.0.113.131 " '"$STATE"

echo "ИТОГ: ok=$ok fail=$fail"
[ "$fail" = "0" ]
