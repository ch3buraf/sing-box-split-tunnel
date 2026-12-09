#!/bin/bash
# test-zapret.sh - тесты полосы zapret (движок tpws) на моках (ПК, без роутера).
# Моки: tests/zapret-mock/bin/ (nft, netstat, ip, nslookup, start-stop-daemon, tpws).
# Проверяется jeton/zapret.sh + jeton/zapret.hostlist + jeton/zapret.nft:
#   - старт движка в SOCKS-режиме (--socks, --bind-addr=127.0.0.1, --port=10900,
#     --connect-bind-addr=$WAN, --hostlist, --split-pos=1,midsld,1,endsld --disorder=tls --oob=tls,
#     --uid=65534:65534) - процесс от nobody;
#   - blanket-перехвата НЕТ: скрипт не применяет nft -f и не создаёт таблицу
#     inet zapret; правила "redirect to :10900" в исходниках нет;
#   - снятие наследия: таблица inet zapret снимается при старте и при стопе;
#   - writer rule-set'а: список доменов БЕЗ поля outbound (version 3, source);
#   - гард: без тега zapret-socks в живом конфиге полоса не включается;
#   - рубльник: таблица снята, tpws остановлен строго по PID;
#   - авто-рубльник по свободной памяти и по смерти движка;
#   - скрипт НЕ трогает штатные таблицы nft и таблицу inet ratdet;
#   - отказ при неверном хеше движка и при нехватке памяти;
#   - идемпотентность start/stop.
# Запуск: bash tests/test-zapret.sh   (из корня репо); код 0 = все проверки зелёные.
set -u
cd "$(dirname "$0")/.." || exit 1

SB="$PWD/jeton/zapret.sh"
NFT_SRC="$PWD/jeton/zapret.nft"
MOCKBIN="$PWD/tests/zapret-mock/bin"
RTX=$(mktemp -d /tmp/zapret-test.XXXXXX)
trap 'rm -rf "$RTX"' EXIT

chmod +x "$MOCKBIN"/* 2>/dev/null

ok=0; fail=0
pass() { ok=$((ok+1)); echo "  ok   - $1"; }
bad()  { fail=$((fail+1)); echo "  FAIL - $1"; }
chk()  { if [ "$2" = "$3" ]; then pass "$1"; else bad "$1 (ожидалось '$3', получено '$2')"; fi; }
chk_has() { case "$2" in *"$3"*) pass "$1";; *) bad "$1 (нет '$3' в '$2')";; esac; }
chk_no()  { case "$2" in *"$3"*) bad "$1 (лишнее '$3' в '$2')";; *) pass "$1";; esac; }

export PATH="$MOCKBIN:$PATH"
export ZAPRET_TEST=1
export ZAPRET_STATE="$RTX/state"
export ZAPRET_LOG="$RTX/zapret.log"
export ZAPRET_MOCK_STATE="$RTX/state"
export ZAPRET_TPWS="$MOCKBIN/tpws"
export ZAPRET_HOSTLIST="$PWD/jeton/zapret.hostlist"
export ZAPRET_SB_CONFIG="$RTX/sb-config.json"
export ZAPRET_RS="$RTX/rulesets/zapret-direct.json"
export ZAPRET_MEM_FILE="$RTX/meminfo"
export ZAPRET_MEM_MIN=50000
export ZAPRET_WATCH_INTERVAL=1
export ZAPRET_PORT=10900
# Арбитр полосы: интервал проб и порог неудач задаём тестом (на роутере 60 с / 3).
export ZAPRET_PROBE_INTERVAL=1
export ZAPRET_PROBE_FAIL_LIMIT=3

# Мок curl для пробы полосы. Лежит во временном каталоге теста (не в репо):
# поддерживает --socks5-hostname/--socks5, печатает код из ctl-файла.
CURL_CTL="$RTX/curl.ctl"
MOCKBIN2="$RTX/mockbin"
mkdir -p "$MOCKBIN2"
cat > "$MOCKBIN2/curl" <<'MOCKCURL'
#!/bin/sh
# мок curl для пробы полосы (роутерный busybox-curl).
# Поддерживает --socks5-hostname и --socks5 (как настоящий curl).
# ctl.rem  = NN -> следующие NN вызовов: код 000, rc=28 (обрыв/таймаут);
# ctl.mode = ok    -> код 200, rc=0 (по умолчанию);
#             fail  -> код 000, rc=28 (таймаут) на каждый вызов;
#             tls   -> код 000, rc=35 (TLS через полосу не идёт - SKIP);
#             nosocks -> без вывода, rc=1 (curl не умеет socks - SKIP);
# ctl.code = NNN  -> код NNN, rc=0 (например 301 или 503).
CTL="${ZAPRET_MOCK_CURL_CTL:-/tmp/zapret-curl.ctl}"
echo "$@" >> "$CTL.args"
rem=$(cat "$CTL.rem" 2>/dev/null)
[ -n "$rem" ] || rem=0
mode=$(cat "$CTL.mode" 2>/dev/null)
code=$(cat "$CTL.code" 2>/dev/null)
if [ "$mode" = "nosocks" ]; then
	# curl не умеет socks: ни кода, ни ответа (rc=1) - проба НЕ выполнена
	exit 1
fi
if [ "$rem" -gt 0 ] 2>/dev/null; then
	echo $((rem - 1)) > "$CTL.rem"
	printf '000'
	exit 28
fi
case "$mode" in
	fail) printf '000'; exit 28 ;;
	tls)  printf '000'; exit 35 ;;
esac
if [ -n "$code" ]; then
	printf '%s' "$code"
	exit 0
fi
printf '200'
exit 0
MOCKCURL
chmod +x "$MOCKBIN2/curl"
export PATH="$MOCKBIN2:$MOCKBIN:$PATH"
export ZAPRET_MOCK_CURL_CTL="$CURL_CTL"

# Сколько следующих проб должны провалиться (0 = все успешны)
curl_fail_times() { echo "$1" > "$CURL_CTL.rem"; }
curl_mode() { echo "$1" > "$CURL_CTL.mode"; }
curl_code() { echo "$1" > "$CURL_CTL.code"; }
curl_reset() { rm -f "$CURL_CTL.rem" "$CURL_CTL.mode" "$CURL_CTL.code"; }

# $1 - имя узла-домена (fail - не резолвится), $2 - "nosocks" -> без outbound zapret-socks
sb_config() {
	if [ "${2:-}" = "nosocks" ]; then
		printf '%s\n' \
			'{' \
			'  "outbounds": [' \
			'    {"type": "vless", "tag": "n1", "server": "203.0.113.5", "server_port": 443},' \
			'    {"type": "direct", "tag": "direct"}' \
			'  ],' \
			'  "dns": {"servers": [{"type": "https", "tag": "doh-direct", "server": "1.1.1.1"}]},' \
			'  "route": {"rule_set": [{"type": "local", "tag": "zapret-direct", "format": "source", "path": "/etc/sing-box/rulesets/zapret-direct.json"}]}' \
			'}' > "$ZAPRET_SB_CONFIG"
		return 0
	fi
	printf '%s\n' \
		'{' \
		'  "outbounds": [' \
		'    {"type": "vless", "tag": "n1", "server": "203.0.113.5", "server_port": 443},' \
		'    {"type": "vless", "tag": "n2", "server": "'"$1"'.example.com", "server_port": 443},' \
		'    {"type": "direct", "tag": "direct"},' \
		'    {"type": "socks", "tag": "zapret-socks", "server": "127.0.0.1", "server_port": 10900, "version": "5"}' \
		'  ],' \
		'  "dns": {"servers": [{"type": "https", "tag": "doh-direct", "server": "1.1.1.1"}]},' \
		'  "route": {' \
		'    "rules": [' \
		'      {"rule_set": ["zapret-direct"], "outbound": "zapret-socks"},' \
		'      {"rule_set": ["user-direct", "learned-direct"], "outbound": "direct"}' \
		'    ],' \
		'    "rule_set": [{"type": "local", "tag": "zapret-direct", "format": "source", "path": "/etc/sing-box/rulesets/zapret-direct.json"}]}' \
		'}' > "$ZAPRET_SB_CONFIG"
}

mem_set() { printf 'MemTotal:  262144 kB\nMemFree:  131072 kB\nMemAvailable: %s kB\n' "$1" > "$ZAPRET_MEM_FILE"; }

reset_sandbox() {
	# Гасим полосу и сторожа ПРЕЖДЕ чем чистим каталог состояния: иначе старый
	# сторож (фоновый процесс) живёт со старым PID-файлом и вмешивается
	# в следующий тест (убивает движок, пишет в тот же лог).
	"$SB" stop >/dev/null 2>&1
	rm -rf "$ZAPRET_STATE" "$ZAPRET_RS" "$RTX/rulesets"
	# Журнал тоже чистим: проверки "в логе НЕТ ..." смотрят на весь файл.
	: > "$ZAPRET_LOG"
	mkdir -p "$ZAPRET_STATE"
	sb_config node
	mem_set 100000
	curl_reset
}

applied() { cat "$ZAPRET_STATE/applied.nft" 2>/dev/null; }
calls()   { cat "$ZAPRET_STATE/nft.calls" 2>/dev/null; }
rsfile()  { cat "$ZAPRET_RS" 2>/dev/null; }
tpws_args() { cat "$ZAPRET_STATE/tpws.args" 2>/dev/null; }
tpws_alive() { [ -f "$ZAPRET_STATE/tpws.pid" ] && kill -0 "$(cat "$ZAPRET_STATE/tpws.pid" 2>/dev/null)" 2>/dev/null; }
table_exists() { [ -f "$ZAPRET_STATE/nft-table.marker" ]; }

echo "== 0. синтаксис =="
chk "sh -n jeton/zapret.sh" 0 "$(sh -n ./jeton/zapret.sh 2>&1; echo $?)"

echo "== 1. blanket-перехвата нет в исходниках =="
chk "в zapret.sh нет 'redirect to :10900'" "$(grep -c 'redirect to :10900' ./jeton/zapret.sh)" "0"
chk "в zapret.sh нет 'nft -f'" "$(grep -c 'nft -f' ./jeton/zapret.sh)" "0"
chk "в zapret.nft нет правил перехвата" "$(grep -c 'redirect' "$NFT_SRC")" "0"
chk_has "zapret.nft помечен как пустой" "$(cat "$NFT_SRC")" "НАМЕРЕННО ПУСТОЙ"

echo "== 2. once: проверка без применения =="
reset_sandbox
out=$("$SB" once 2>&1); rc=$?
chk "once вернул 0" "$rc" "0"
chk_has "once печатает команду в socks-режиме" "$out" "tpws --socks --bind-addr=127.0.0.1 --port=10900"
chk_has "once печатает стратегию" "$out" "--split-pos=1,midsld,1,endsld --disorder=tls --oob=tls"
chk_has "once печатает uid nobody" "$out" "--uid=65534:65534"
chk_has "once печатает тег zapret-socks" "$out" "тег zapret-socks в живом конфиге: есть"
chk_has "once печатает тег zapret-direct" "$out" "тег zapret-direct в живом конфиге: есть"
chk_has "once говорит, что blanket-перехвата нет" "$out" "blanket-перехвата нет"
chk "once ничего не применил (нет applied.nft)" "$(table_exists && echo yes || echo no)" "no"
chk "once не вызывал nft -f (только проверку)" "$(calls | grep -c '^-f ')" "0"

echo "== 3. неверный хеш движка - полоса не включается =="
reset_sandbox
out=$(ZAPRET_SKIP_HASH=0 "$SB" start 2>&1); rc=$?
chk "start отказался (rc != 0)" "$([ $rc -ne 0 ] && echo ne0 || echo 0)" "ne0"
chk_has "в логе - расхождение хеша" "$out" "хеш движка не совпал"
chk "таблица не создана" "$(table_exists && echo yes || echo no)" "no"
chk "движок не запущен" "$(tpws_alive && echo yes || echo no)" "no"
chk "rule-set не создан" "$([ -f "$ZAPRET_RS" ] && echo yes || echo no)" "no"

echo "== 4. start: движок в socks-режиме =="
reset_sandbox
out=$(ZAPRET_SKIP_HASH=1 "$SB" start 2>&1); rc=$?
chk "start вернул 0" "$rc" "0"
chk "движок жив" "$(tpws_alive && echo yes || echo no)" "yes"
chk_has "движок в socks-режиме" "$(tpws_args)" "--socks"
chk_has "движок слушает 127.0.0.1:10900" "$(tpws_args)" "--bind-addr=127.0.0.1 --port=10900"
chk_has "выход в сеть с WAN-адреса" "$(tpws_args)" "--connect-bind-addr=192.168.0.2"
chk_has "движок берёт hostlist полосы" "$(tpws_args)" "--hostlist="
chk_has "движок сбрасывает права на nobody" "$(tpws_args)" "--uid=65534:65534"
chk_has "движок запущен со стратегией" "$(tpws_args)" "--split-pos=1,midsld,1,endsld --disorder=tls --oob=tls"
chk "таблица inet zapret НЕ создана" "$(table_exists && echo yes || echo no)" "no"
chk "правила не применялись (нет applied.nft)" "$([ -f "$ZAPRET_STATE/applied.nft" ] && echo yes || echo no)" "no"
chk "в вызовах nft нет -f" "$(calls | grep -c '^-f ')" "0"
chk "сторож жив" "$([ -f "$ZAPRET_STATE/watch.pid" ] && kill -0 "$(cat "$ZAPRET_STATE/watch.pid")" 2>/dev/null && echo yes || echo no)" "yes"

echo "== 5. снятие наследия: таблица inet zapret =="
reset_sandbox
: > "$ZAPRET_STATE/nft-table.marker"
echo "table inet zapret { chain output { } }" > "$ZAPRET_STATE/applied.nft"
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
chk "старая таблица снята при старте" "$(table_exists && echo yes || echo no)" "no"
chk "старые правила удалены" "$([ -f "$ZAPRET_STATE/applied.nft" ] && echo yes || echo no)" "no"
chk_has "в вызовах nft есть удаление таблицы" "$(calls)" "delete table inet zapret"

echo "== 6. штатные таблицы nft и inet ratdet не тронуты =="
c=$(calls)
for w in ratdet fw4 filter mangle vpnredir udpmark syswan; do
	chk_no "в вызовах nft нет '$w'" "$c" "$w"
done

echo "== 7. writer rule-set: список доменов БЕЗ outbound =="
rs=$(rsfile)
chk_has "rule-set zapret-direct создан" "$rs" '"domain_suffix"'
chk_has "в rule-set есть youtube.com" "$rs" "youtube.com"
chk_has "в rule-set есть googlevideo.com" "$rs" "googlevideo.com"
chk_has "формат version 3 (source)" "$rs" '"version": 3'
chk_no "в rule-set НЕТ поля outbound" "$rs" "outbound"
chk_no "в rule-set НЕТ поля action" "$rs" "action"
chk_no "в rule-set нет заглушки (значит включено)" "$rs" "zapret-direct.invalid"

echo "== 8. гард: нет тега zapret-socks в живом конфиге =="
reset_sandbox
sb_config node nosocks
out=$(ZAPRET_SKIP_HASH=1 "$SB" start 2>&1); rc=$?
chk "start отказался (rc != 0)" "$([ $rc -ne 0 ] && echo ne0 || echo 0)" "ne0"
chk_has "в логе - нужен деплой конфига" "$out" "zapret-socks"
chk_has "в логе - сначала деплой конфига, потом полоса" "$out" "сначала деплой конфига, потом полоса"
chk "движок не запущен" "$(tpws_alive && echo yes || echo no)" "no"
chk "rule-set не создан" "$([ -f "$ZAPRET_RS" ] && echo yes || echo no)" "no"

echo "== 9. status печатает оба тега =="
reset_sandbox
out=$("$SB" status 2>&1)
chk_has "status: тег zapret-direct" "$out" "тег zapret-direct в живом конфиге"
chk_has "status: тег zapret-socks" "$out" "тег zapret-socks в живом конфиге"
chk_has "status: blanket-перехвата нет" "$out" "blanket-перехвата нет"

echo "== 10. stop: рубльник =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
: > "$ZAPRET_STATE/nft-table.marker"
out=$("$SB" stop 2>&1); rc=$?
chk "stop вернул 0" "$rc" "0"
chk "таблица inet zapret снята" "$(table_exists && echo yes || echo no)" "no"
chk "движок остановлен" "$(tpws_alive && echo yes || echo no)" "no"
chk "PID-файла движка нет" "$([ -f "$ZAPRET_STATE/tpws.pid" ] && echo yes || echo no)" "no"
chk "сторож остановлен" "$([ -f "$ZAPRET_STATE/watch.pid" ] && kill -0 "$(cat "$ZAPRET_STATE/watch.pid")" 2>/dev/null && echo yes || echo no)" "no"
rs=$(rsfile)
chk_has "rule-set вернулся в состояние выключено" "$rs" "zapret-direct.invalid"
chk_no "в rule-set не осталось youtube.com" "$rs" "youtube.com"

echo "== 11. идемпотентность start/stop =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
out=$(ZAPRET_SKIP_HASH=1 "$SB" start 2>&1); rc=$?
chk "повторный start вернул 0" "$rc" "0"
chk_has "повторный start - полоса уже работает" "$out" "полоса уже работает"
chk "движок всё ещё жив" "$(tpws_alive && echo yes || echo no)" "yes"
out=$("$SB" stop 2>&1); rc=$?
chk "повторный stop вернул 0" "$rc" "0"
out=$("$SB" stop 2>&1); rc=$?
chk "третий stop вернул 0" "$rc" "0"

echo "== 12. авто-рубльник по свободной памяти =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
chk "полоса поднялась" "$(tpws_alive && echo yes || echo no)" "yes"
mem_set 1000
sleep 4
chk "движок остановлен сторожем" "$(tpws_alive && echo yes || echo no)" "no"
chk "rule-set сторожем возвращён в тоннель" "$(rsfile | grep -c 'zapret-direct.invalid')" "1"

echo "== 13. авто-рубльник по смерти движка =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
chk "полоса поднялась" "$(tpws_alive && echo yes || echo no)" "yes"
kill "$(cat "$ZAPRET_STATE/tpws.pid")" 2>/dev/null
sleep 4
chk "сторож убрал rule-set" "$(rsfile | grep -c 'zapret-direct.invalid')" "1"

echo "== 14. отказ: нехватка памяти на старте =="
reset_sandbox
mem_set 1000
out=$(ZAPRET_SKIP_HASH=1 "$SB" start 2>&1); rc=$?
chk "start отказался (rc != 0)" "$([ $rc -ne 0 ] && echo ne0 || echo 0)" "ne0"
chk_has "в логе - мало памяти" "$out" "мало свободной памяти"
chk "движок не запущен" "$(tpws_alive && echo yes || echo no)" "no"

echo "== 15. арбитр: две неудачные пробы подряд - полосу НЕ гасит =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
chk "полоса поднялась" "$(tpws_alive && echo yes || echo no)" "yes"
curl_fail_times 2
sleep 6
chk "движок жив после двух неудач" "$(tpws_alive && echo yes || echo no)" "yes"
chk "rule-set остался включён" "$(rsfile | grep -c 'zapret-direct.invalid')" "0"
lg=$(cat "$ZAPRET_LOG" 2>/dev/null)
chk_has "в логе - две неудачи подряд" "$lg" "неудач подряд: 2 из 3"
chk_no "в логе НЕТ отключения полосы" "$lg" "полоса не отвечает"
chk "счётчик неудач обнулён успешной пробой" "$(cat "$ZAPRET_STATE/probe.fail" 2>/dev/null)" "0"
# Гасим полосу со сторожем - иначе он живёт и вмешивается в следующий тест.
"$SB" stop >/dev/null 2>&1

echo "== 16. арбитр: успешная проба сбрасывает счётчик =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
curl_fail_times 1
sleep 4
chk "счётчик неудач = 0 после успешной пробы" "$(cat "$ZAPRET_STATE/probe.fail" 2>/dev/null)" "0"
chk "движок жив" "$(tpws_alive && echo yes || echo no)" "yes"
chk_has "в логе - успешная проба" "$(cat "$ZAPRET_LOG" 2>/dev/null)" "полоса отвечает"
"$SB" stop >/dev/null 2>&1

echo "== 17. арбитр: три неудачные пробы подряд - полоса гасится =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
chk "полоса поднялась" "$(tpws_alive && echo yes || echo no)" "yes"
curl_mode fail
sleep 12
chk "движок остановлен арбитром" "$(tpws_alive && echo yes || echo no)" "no"
chk "rule-set возвращён в тоннель" "$(rsfile | grep -c 'zapret-direct.invalid')" "1"
lg=$(cat "$ZAPRET_LOG" 2>/dev/null)
chk_has "в логе - причина отключения" "$lg" "полоса не отвечает"
chk_has "в логе - число проб" "$lg" "3 проб подряд"
chk_has "в логе - коды проб" "$lg" "коды:"
chk "счётчик гашений арбитром = 1" "$(cat "$ZAPRET_STATE/probe.kills" 2>/dev/null)" "1"

echo "== 18. арбитр: проба не выполнена (curl не умеет socks) - счётчик не растёт =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
curl_mode nosocks
sleep 6
chk "движок жив" "$(tpws_alive && echo yes || echo no)" "yes"
chk "счётчик неудач = 0" "$(cat "$ZAPRET_STATE/probe.fail" 2>/dev/null)" "0"
lg=$(cat "$ZAPRET_LOG" 2>/dev/null)
chk_has "в логе - проба не выполнена" "$lg" "проба полосы не выполнена"
chk_no "в логе НЕТ отключения полосы" "$lg" "полоса не отвечает"
"$SB" stop >/dev/null 2>&1

echo "== 19. проба: http-URL и код 301 = OK =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
curl_code 301
sleep 4
lg=$(cat "$ZAPRET_LOG" 2>/dev/null)
chk_has "в логе - проба с кодом 301" "$lg" "код 301 - полоса отвечает"
chk "счётчик неудач = 0" "$(cat "$ZAPRET_STATE/probe.fail" 2>/dev/null)" "0"
chk "движок жив" "$(tpws_alive && echo yes || echo no)" "yes"
args=$(cat "$CURL_CTL.args" 2>/dev/null)
chk_has "проба идёт по http (не https)" "$args" "http://www.youtube.com/"
chk_no "проба НЕ идёт по https" "$args" "https://"
chk_has "проба идёт через socks 127.0.0.1:10900" "$args" "127.0.0.1:10900"
"$SB" stop >/dev/null 2>&1

echo "== 20. проба: код 503 = FAIL, полоса гасится после трёх подряд =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
curl_code 503
sleep 12
chk "движок остановлен арбитром" "$(tpws_alive && echo yes || echo no)" "no"
chk "rule-set возвращён в тоннель" "$(rsfile | grep -c 'zapret-direct.invalid')" "1"
lg=$(cat "$ZAPRET_LOG" 2>/dev/null)
chk_has "в логе - код 503 как неудача" "$lg" "код 503"
chk_has "в логе - причина отключения" "$lg" "полоса не отвечает"
chk "счётчик гашений арбитром = 1" "$(cat "$ZAPRET_STATE/probe.kills" 2>/dev/null)" "1"

echo "== 21. проба: rc=35 (TLS через полосу) = SKIP, счётчик не растёт =="
reset_sandbox
ZAPRET_SKIP_HASH=1 "$SB" start >/dev/null 2>&1
curl_mode tls
sleep 6
chk "движок жив" "$(tpws_alive && echo yes || echo no)" "yes"
chk "счётчик неудач = 0" "$(cat "$ZAPRET_STATE/probe.fail" 2>/dev/null)" "0"
lg=$(cat "$ZAPRET_LOG" 2>/dev/null)
chk_has "в логе - проба не выполнена (rc=35)" "$lg" "rc=35"
chk_no "в логе НЕТ отключения полосы" "$lg" "полоса не отвечает"
"$SB" stop >/dev/null 2>&1

echo "== 22. status показывает состояние арбитра =="
out=$("$SB" status 2>&1)
chk_has "status: раздел арбитра" "$out" "== арбитр полосы =="
chk_has "status: последняя проба" "$out" "последняя проба:"
chk_has "status: счётчик неудач" "$out" "неудач подряд:"
chk_has "status: число гашений арбитром" "$out" "полосу погасил арбитр:"

echo
echo "ИТОГ: ok=$ok fail=$fail"
[ "$fail" -eq 0 ]
