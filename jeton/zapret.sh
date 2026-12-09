#!/bin/sh
# /opt/etc/zapret.sh - боевая полоса zapret (движок tpws) на Jeton AX3000.
# Режим SOCKS (09.12.2026) - перехват перенесён из nft в sing-box.
#
# Слои:
#   1) tpws (zapret1) в socks-режиме: слушает 127.0.0.1:10900 (socks5), выход в сеть
#      с WAN-адреса, движок работает под nobody (65534) через --uid=65534:65534.
#      Стратегия: --split-pos=1,midsld,1,endsld --disorder=tls --oob=tls.
#      Основание (замеры 09.12.2026, клиентский путь sing-box -> zapret-socks -> tpws,
#      curl с ПК, тот же клиент, что у владельца): 22 из 25 проб 200 (88%) против
#      прежнего --split-pos=1,midsld --disorder=tls - 18 из 25 (72%). Отказы - RST от DPI:
#      SNI успевает собраться обратно. Без полосы YouTube напрямую 0 из 8 (блок провайдера),
#      т.е. расщепление обязательно; профили без --disorder (0 из 10) и с
#      --split-pos=2 (0 из 10) не работают вовсе, --tlsrec=2+sni (22 из 25) - не лучше.
#      Уточнение 09.12.2026 (ночь, A/B 25 раундов, пробы чередуются в одном окне):
#      + --oob=tls (внеполосный байт вместе с disorder) дает 25 из 25 против 18 из 25
#      у тройного дробления без OOB - отказы были RST от DPI (SNI успевал собраться).
#      --oob=tls БЕЗ --disorder - 0 из 10 (OOB работает только в паре с disorder),
#      --split-pos=2,midsld,1,endsld --disorder=tls - 0 из 10.
#      Процессу oom_score_adj=1000 (правило 11).
#   2) nft: blanket-перехват tcp/443 роутера УБРАН (09.12). Он ломал direct-leg
#      sing-box: перехватывал dial'ы самого sing-box, а tpws в прозрачном режиме
#      обслуживал только хосты из --hostlist, остальные висели (i/o timeout).
#      Таблица inet zapret со снята при старте (наследие прошлого запуска)
#      и при рубльнике; таблица НЕ создаётся.
#   3) маршрут: хосты полосы (YouTube) уходят в outbound zapret-socks (socks5
#      127.0.0.1:10900). Связку задаёт ПРАВИЛО sing-box в конфиге; файл rule-set
#      /etc/sing-box/rulesets/zapret-direct.json содержит ТОЛЬКО список доменов
#      (version 3, rules[{domain_suffix:[...]}]). Файл переписывает сам скрипт;
#      sing-box 1.10+ перечитывает такой файл сам, без рестарта
#      (правило 36: рестарт рвёт голос Discord).
#   4) сторож: при нехватке памяти или смерти tpws - сам гасит полосу (рубльник).
#
# Команды:
#   start   - включить полосу: движок (socks) -> маршрут хостов в zapret-socks
#   stop    - РУБЛЬНИК: хосты обратно в тоннель, inet zapret снята, tpws по PID
#   status  - что живо
#   once    - разовая проверка БЕЗ применения (хеш, память, конфиг, команда запуска)
#
# На роутере: /opt/etc/zapret.sh (путь - в router_files.py, единственная таблица путей).
# Движок: /opt/etc/tpws - сборка .work/zapret-stage2/tpws-backlog
#   (sha256 19528D29EE87AB91492C3A2DB50991E77DF36C7340CF0BCC32126E0D4B03345F);
#   та же пин-сборка, но с BACKLOG 256 вместо 10 (tpws/tpws_conn.h, DEFAULT_MAX_CONN 512).
#   Основание правки (замеры 08.12): отказы при параллельных соединениях с очередью приёма
#   НЕ связаны. SYN_SENT=0, открытых fd у tpws 6-10 при пачке, RSS 252 кБ; gstatic параллельно
#   8 из 8 и с полосой, и без неё; YouTube напрямую без полосы 0 из 8 даже ПОСЛЕДОВАТЕЛЬНО
#   (это блок провайдера, а не параллелизм). С полосой YouTube: последовательно 7 из 8,
#   пачка 8 - 3 из 8, все отказы "Recv failure: Connection reset by peer" (RST от DPI),
#   таймаутов нет. BACKLOG 256 - страховка, а не лечение; прохождение пачки упирается в
#   стратегию (--split-pos/--disorder), её подбор - отдельная задача.
#   кладётся на роутер вручную (scp), скрипт проверяет хеш и с чужим не работает.
# Тест на ПК: ZAPRET_TEST=1 + моки (tests/zapret-mock/bin/).
#
# Основание перехода в socks-режим (замеры 09.12.2026, 04:20-04:38 на живом роутере):
#   A/B: nft delete table inet zapret -> rungate.ru 200, app.rungate.ru 200, ya.ru 302,
#   2ip.ru 404 (0,10-0,18 с), dial-таймаутов в syslog нет. С blanket-перехватом 8/8 проб
#   "schannel: failed to receive handshake" за ~5,0 с, governor считал мёртвыми 6 нод.
#   tpws --socks --bind-addr=127.0.0.1 --port=10901 --connect-bind-addr=192.168.0.2
#   --hostlist=/opt/etc/zapret.hostlist --split-pos=1,midsld --disorder=tls
#   --uid=65534:65534 -> curl --socks5-hostname 127.0.0.1:10901 https://www.youtube.com/ = 200,
#   https://rungate.ru/ = 200. Значит фильтровать по доменам должен sing-box, а tpws
#   обслуживает только то, что sing-box ему послал.

if [ "${ZAPRET_TEST:-0}" = "1" ]; then
	STATE_DIR="${ZAPRET_STATE:-/tmp/zapret-test}"
	LOG_FILE="${ZAPRET_LOG:-$STATE_DIR/zapret.log}"
else
	STATE_DIR="${ZAPRET_STATE:-/tmp/zapret}"
	LOG_FILE="${ZAPRET_LOG:-/opt/var/log/zapret/zapret.log}"
fi

TPWS_BIN="${ZAPRET_TPWS:-/opt/etc/tpws}"
TPWS_SHA256="${ZAPRET_TPWS_SHA256:-19528D29EE87AB91492C3A2DB50991E77DF36C7340CF0BCC32126E0D4B03345F}"
HOSTLIST="${ZAPRET_HOSTLIST:-/opt/etc/zapret.hostlist}"
SB_CONFIG="${ZAPRET_SB_CONFIG:-/etc/sing-box/config.json}"
RS_FILE="${ZAPRET_RS:-/etc/sing-box/rulesets/zapret-direct.json}"
SB_BIN="${ZAPRET_SB_BIN:-}"
TABLE="zapret"
PORT="${ZAPRET_PORT:-10900}"
NOBODY="65534"
# 07.12: порог снижен с 55000 до 20000 кБ по решению владельца. Прежний порог взят от пробы
# sing-box (35-60 МБ), а tpws занимает ~1-2 МБ; на роутере с обоими бинарниками в /tmp
# свободно 22-33 МБ, то есть с порогом 55 МБ полоса не включилась бы никогда.
# Сторож при падении ниже порога по-прежнему гасит полосу сам.
MEM_MIN="${ZAPRET_MEM_MIN:-20000}"
# Стратегия десинка - ОДНА точка правды (правило 2): и запуск движка, и вывод в once
# берут её отсюда. Основание - A/B 09.12.2026 (см. шапку файла).
STRATEGY="${ZAPRET_STRATEGY:---split-pos=1,midsld,1,endsld --disorder=tls --oob=tls}"
MEM_FILE="${ZAPRET_MEM_FILE:-/proc/meminfo}"
WATCH_INTERVAL="${ZAPRET_WATCH_INTERVAL:-30}"
SKIP_HASH="${ZAPRET_SKIP_HASH:-0}"

# Арбитр полосы (09.12.2026, пункт E плана): сторож периодически проверяет,
# что полоса РЕАЛЬНО даёт доступ. Полоса может быть жива (tpws отвечает),
# но бесполезна (desync не помогает, hostlist битый) - тогда хосты полосы
# остаются в zapret-socks, а YouTube не идёт. N неудачных проб подряд ->
# арбитр сам гасит полосу (хосты в тоннель, таблица inet zapret снята,
# tpws остановлен по PID) - тот же путь, что kill_switch.
PROBE_INTERVAL="${ZAPRET_PROBE_INTERVAL:-60}"
PROBE_FAIL_LIMIT="${ZAPRET_PROBE_FAIL_LIMIT:-3}"
# Проба идёт по HTTP: с самого роутера TLS через полосу не идёт
# (проверено 09.12.2026: curl --socks5 ... https://www.youtube.com/ -> rc=35,
# та же команда по http -> 301 rc=0). HTTP достаточно, чтобы судить о полосе.
PROBE_URL="${ZAPRET_PROBE_URL:-http://www.youtube.com/}"
PROBE_TIMEOUT="${ZAPRET_PROBE_TIMEOUT:-10}"
PROBE_CURL="${ZAPRET_PROBE_CURL:-curl}"

PID_FILE="$STATE_DIR/tpws.pid"
WATCH_PID_FILE="$STATE_DIR/watch.pid"
TPWS_LOG="$STATE_DIR/tpws.log"
PROBE_CODE_FILE="$STATE_DIR/probe.code"
PROBE_REASON_FILE="$STATE_DIR/probe.reason"
PROBE_TS_FILE="$STATE_DIR/probe.ts"
PROBE_AT_FILE="$STATE_DIR/probe.at"
PROBE_FAIL_FILE="$STATE_DIR/probe.fail"
PROBE_CODES_FILE="$STATE_DIR/probe.codes"
PROBE_KILL_FILE="$STATE_DIR/probe.kills"

log() {
	printf '[ZAPRET] %s\n' "$*"
	printf '[ZAPRET] %s\n' "$*" >> "$LOG_FILE" 2>/dev/null
	return 0
}

# Ошибки из функций, вызываемых в командном подстановке, в stdout
# подстановки не попадают - пишем в stderr.
logerr() {
	printf '[ZAPRET] %s\n' "$*" >&2
	printf '[ZAPRET] %s\n' "$*" >> "$LOG_FILE" 2>/dev/null
	return 0
}

ensure_state() {
	mkdir -p "$STATE_DIR" 2>/dev/null || return 1
	mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null
	return 0
}

alive() { kill -0 "$1" 2>/dev/null; }

mem_kb() {
	[ -f "$MEM_FILE" ] || return 0
	awk '/^MemAvailable:/ { print $2; exit }' "$MEM_FILE" 2>/dev/null
}

wan_ip() {
	ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i == "src") print $(i + 1) }'
}

port_listening() {
	netstat -tln 2>/dev/null | grep -q ":$PORT "
}

sha_of() { sha256sum "$1" 2>/dev/null | awk '{ print toupper($1) }'; }

# Проба полосы через socks-путь: так же, как ходит клиент sing-box -> tpws.
# Печатает "OK:<код>" | "FAIL:<код>" | "SKIP:<причина>".
# SKIP - проба НЕ выполнена (нет curl, curl не умеет socks, нет сети):
# такую ошибку НЕ считаем за "полосу сломали", счётчик неудач не растёт.
probe_band() {
	command -v "$PROBE_CURL" >/dev/null 2>&1 || { echo "SKIP:нет $PROBE_CURL"; return 0; }
	out=$("$PROBE_CURL" --socks5-hostname "127.0.0.1:$PORT" -s -o /dev/null -w '%{http_code}' -m "$PROBE_TIMEOUT" "$PROBE_URL" 2>/dev/null)
	rc=$?
	# busybox-curl на Jeton не знает --socks5-hostname (curl --help пуст):
	# на любой ненулевой rc пробуем запасной вариант --socks5 (резолв локальный).
	case "$rc" in
		28|7) : ;;  # таймаут/отказ - это уже ответ про полосу, второй вариант не нужен
		0) : ;;
		*)
			out=$("$PROBE_CURL" --socks5 "127.0.0.1:$PORT" -s -o /dev/null -w '%{http_code}' -m "$PROBE_TIMEOUT" "$PROBE_URL" 2>/dev/null)
			rc=$?
			if { [ "$rc" = "1" ] || [ "$rc" = "2" ]; } && [ -z "$out" ]; then
				echo "SKIP:curl не умеет socks5 (rc=$rc)"
				return 0
			fi
			;;
	esac
	code="${out:-000}"
	case "$rc" in
		0)
			# ответ получен: 200/204/301/302 - полоса отвечает, прочие - полоса
			# жива, но доступа не даёт (FAIL).
			case "$code" in
				200|204|301|302) echo "OK:$code" ;;
				*) echo "FAIL:$code" ;;
			esac ;;
		28) echo "FAIL:000" ;;
		7)  echo "FAIL:000" ;;
		35) echo "SKIP:rc=35 (TLS через полосу не идёт)" ;;
		*)  echo "SKIP:rc=$rc" ;;
	esac
	return 0
}

# Арбитр полосы: не чаще раза в PROBE_INTERVAL секунд; N неудач подряд ->
# kill_switch (хосты в тоннель, таблица inet zapret снята, tpws по PID).
arbiter_probe() {
	now=$(date +%s)
	last=$(cat "$PROBE_AT_FILE" 2>/dev/null)
	[ -n "$last" ] || last=0
	if [ $((now - last)) -lt "$PROBE_INTERVAL" ]; then
		return 0
	fi
	echo "$now" > "$PROBE_AT_FILE"
	echo "$now" > "$PROBE_TS_FILE"
	res=$(probe_band)
	case "$res" in
		OK:*)
			echo 0 > "$PROBE_FAIL_FILE"
			echo "${res#OK:}" > "$PROBE_CODE_FILE"
			rm -f "$PROBE_REASON_FILE"
			log "проба полосы: код ${res#OK:} - полоса отвечает"
			;;
		SKIP:*)
			echo "n/a" > "$PROBE_CODE_FILE"
			echo "${res#SKIP:}" > "$PROBE_REASON_FILE"
			log "проба полосы не выполнена (${res#SKIP:}) - счётчик неудач не тронут"
			;;
		FAIL:*)
			code="${res#FAIL:}"
			echo "$code" > "$PROBE_CODE_FILE"
			rm -f "$PROBE_REASON_FILE"
			fails=$(cat "$PROBE_FAIL_FILE" 2>/dev/null)
			[ -n "$fails" ] || fails=0
			fails=$((fails + 1))
			echo "$fails" > "$PROBE_FAIL_FILE"
			echo "$code" >> "$PROBE_CODES_FILE"
			log "проба полосы: код $code (ожидался 200/204/301/302), неудач подряд: $fails из $PROBE_FAIL_LIMIT"
			if [ "$fails" -ge "$PROBE_FAIL_LIMIT" ]; then
				kills=$(cat "$PROBE_KILL_FILE" 2>/dev/null)
				[ -n "$kills" ] || kills=0
				echo $((kills + 1)) > "$PROBE_KILL_FILE"
				log "АРБИТР: полоса не отвечает: $fails проб подряд, коды: $(tail -n 3 "$PROBE_CODES_FILE" | tr '\n' ' ')"
				kill_switch 1
				exit 0
			fi
			;;
	esac
	return 0
}

hostlist_domains() {
	[ -f "$HOSTLIST" ] || return 1
	grep -v '^[[:space:]]*#' "$HOSTLIST" 2>/dev/null | sed 's/[[:space:]]//g' | grep -v '^$' | sort -u
}

# Снять наследие прежнего режима: таблица inet zapret с blanket-перехватом.
# В socks-режиме таблица не нужна - если она осталась, она ломает direct-leg.
nft_cleanup() {
	nft delete table inet $TABLE 2>/dev/null
	if nft list table inet $TABLE >/dev/null 2>&1; then
		log "таблица inet $TABLE всё ещё есть - снять не удалось"
		return 1
	fi
	return 0
}

# Перевести хосты полосы в zapret-socks (on) или вернуть в тоннель (off).
# Файл source-format rule-set sing-box; sing-box 1.10+ перечитывает его сам.
# В файле ТОЛЬКО список доменов (version 3, rules[{domain_suffix:[...]}]):
# outbound для хостов полосы задаёт ПРАВИЛО sing-box в конфиге.
route_write() {
	mode="$1"
	doms=$(hostlist_domains) || { log "нет hostlist $HOSTLIST"; return 1; }
	if [ "$mode" = "off" ] || [ -z "$doms" ]; then
		doms="zapret-direct.invalid"
	fi
	list=$(printf '%s\n' "$doms" | awk 'NF { printf "%s\"%s\"", (n++ ? ",\n    " : ""), $0 }')
	tmp="$RS_FILE.new"
	mkdir -p "$(dirname "$RS_FILE")" 2>/dev/null
	printf '{\n  "version": 3,\n  "rules": [\n   {\n    "domain_suffix": [\n    %s\n    ]\n   }\n  ]\n}\n' "$list" > "$tmp" || return 1
	if [ -n "$SB_BIN" ] && [ -x "$SB_BIN" ]; then
		if ! "$SB_BIN" rule-set compile --output "$STATE_DIR/check.srs" "$tmp" >/dev/null 2>&1; then
			rm -f "$tmp" "$STATE_DIR/check.srs"
			log "rule-set не прошёл проверку компиляцией - маршрут не тронут"
			return 1
		fi
		rm -f "$STATE_DIR/check.srs"
	fi
	mv "$tmp" "$RS_FILE" || return 1
	log "rule-set $RS_FILE: $mode (доменов: $(printf '%s\n' "$doms" | wc -l))"
	return 0
}

tpws_start() {
	WAN=$(wan_ip)
	[ -n "$WAN" ] || { log "не нашёл WAN-IP"; return 1; }
	rm -f "$TPWS_LOG"
	start-stop-daemon -S -b -m -p "$PID_FILE" -x /bin/sh -- -c "echo 1000 > /proc/self/oom_score_adj 2>/dev/null; exec $TPWS_BIN --socks --bind-addr=127.0.0.1 --port=$PORT --connect-bind-addr=$WAN --hostlist=$HOSTLIST $STRATEGY --uid=$NOBODY:$NOBODY > $TPWS_LOG 2>&1"
	sleep 2
	pid=$(cat "$PID_FILE" 2>/dev/null)
	if [ -z "$pid" ] || ! alive "$pid"; then
		log "tpws не запустился (pid ${pid:-нет})"
		return 1
	fi
	if ! port_listening; then
		log "порт $PORT не слушается - tpws гашу"
		kill "$pid" 2>/dev/null
		rm -f "$PID_FILE"
		return 1
	fi
	log "tpws запущен в socks-режиме (pid $pid), порт $PORT, wan=$WAN"
	return 0
}

tpws_stop() {
	if [ ! -f "$PID_FILE" ]; then
		log "PID-файла нет - tpws не запущен"
		return 0
	fi
	pid=$(cat "$PID_FILE" 2>/dev/null)
	if [ -z "$pid" ] || ! alive "$pid"; then
		log "процесса ${pid:-?} нет - tpws уже мёртв"
		rm -f "$PID_FILE"
		return 0
	fi
	kill "$pid" 2>/dev/null
	sleep 1
	if alive "$pid"; then
		kill -9 "$pid" 2>/dev/null
		sleep 1
	fi
	rm -f "$PID_FILE"
	if alive "$pid"; then
		log "не удалось остановить pid $pid"
		return 1
	fi
	log "tpws остановлен (pid $pid)"
	return 0
}

watch_stop() {
	[ -f "$WATCH_PID_FILE" ] || return 0
	pid=$(cat "$WATCH_PID_FILE" 2>/dev/null)
	[ -n "$pid" ] || { rm -f "$WATCH_PID_FILE"; return 0; }
	[ "$pid" = "$$" ] && { rm -f "$WATCH_PID_FILE"; return 0; }
	kill "$pid" 2>/dev/null
	sleep 1
	alive "$pid" && kill -9 "$pid" 2>/dev/null
	rm -f "$WATCH_PID_FILE"
	log "сторож остановлен (pid $pid)"
	return 0
}

watch_start() {
	rm -f "$WATCH_PID_FILE"
	start-stop-daemon -S -b -m -p "$WATCH_PID_FILE" -x /bin/sh -- -c "sh $0 watch" >> "$LOG_FILE" 2>&1
	sleep 1
	pid=$(cat "$WATCH_PID_FILE" 2>/dev/null)
	if [ -n "$pid" ] && alive "$pid"; then
		log "сторож запущен (pid $pid), интервал ${WATCH_INTERVAL}s, порог ${MEM_MIN} кБ"
		return 0
	fi
	log "сторож не запустился - полоса останется без авто-рубльника"
	return 1
}

# Рубльник: хосты в тоннель -> снять таблицу inet zapret -> остановить tpws по PID.
kill_switch() {
	from_watch="$1"
	log "РУБЛЬНИК: полоса выключается"
	route_write off || log "не смог вернуть хосты в тоннель"
	if nft_cleanup; then
		log "таблица inet $TABLE снята"
	else
		log "таблица inet $TABLE не снята"
	fi
	tpws_stop
	[ "$from_watch" = "1" ] || watch_stop
	log "рубльник выполнен: хосты в тоннеле, таблица снята, движок остановлен"
	return 0
}

cmd_start() {
	ensure_state || return 1
	if [ -f "$PID_FILE" ]; then
		pid=$(cat "$PID_FILE" 2>/dev/null)
		if [ -n "$pid" ] && alive "$pid"; then
			log "полоса уже работает (pid $pid)"
			return 0
		fi
	fi
	if [ "$SKIP_HASH" != "1" ]; then
		[ -x "$TPWS_BIN" ] || { log "нет движка $TPWS_BIN"; return 1; }
		have=$(sha_of "$TPWS_BIN")
		if [ "$have" != "$TPWS_SHA256" ]; then
			log "хеш движка не совпал (${have:-нет} вместо $TPWS_SHA256) - не запускаю"
			return 1
		fi
	fi
	mem=$(mem_kb)
	if [ -n "$mem" ] && [ "$mem" -lt "$MEM_MIN" ]; then
		log "мало свободной памяти ($mem кБ < $MEM_MIN кБ) - полосу не включаю"
		return 1
	fi
	# Гард: без outbound zapret-socks и без rule-set zapret-direct в живом конфиге
	# sing-box не сможет отдать хосты полосы в движок - сеть ляжет.
	if ! grep -q '"zapret-socks"' "$SB_CONFIG" 2>/dev/null; then
		log "в живом конфиге нет тега zapret-socks - сначала деплой конфига, потом полоса"
		return 1
	fi
	if ! grep -q '"zapret-direct"' "$SB_CONFIG" 2>/dev/null; then
		log "в живом конфиге нет тега zapret-direct - сначала деплой конфига, потом полоса"
		return 1
	fi
	[ -n "$(hostlist_domains)" ] || { log "пустой hostlist $HOSTLIST"; return 1; }
	# Наследие прежнего режима: blanket-перехват tcp/443 роутера должен быть снят.
	nft_cleanup || log "ВНИМАНИЕ: таблица inet $TABLE осталась"
	tpws_start || return 1
	route_write on || { log "не смог перевести хосты в zapret-socks - откатываю"; kill_switch 0; return 1; }
	# Арбитр полосы: счётчик неудач с нуля, первая проба - через PROBE_INTERVAL
	echo 0 > "$PROBE_FAIL_FILE"
	: > "$PROBE_CODES_FILE"
	rm -f "$PROBE_CODE_FILE" "$PROBE_TS_FILE" "$PROBE_REASON_FILE"
	# Первая проба - через PROBE_INTERVAL после старта (не сразу).
	echo "$(date +%s)" > "$PROBE_AT_FILE"
	watch_start
	log "полоса включена: tpws (socks) на 127.0.0.1:$PORT, хосты полосы - zapret-socks, blanket-перехвата нет"
	return 0
}

cmd_stop() {
	ensure_state || return 1
	kill_switch 0
	return 0
}

cmd_status() {
	echo "== движок =="
	if [ -f "$PID_FILE" ]; then
		pid=$(cat "$PID_FILE" 2>/dev/null)
		if [ -n "$pid" ] && alive "$pid"; then
			echo "tpws жив (pid $pid) [socks-режим]"
			[ -f "/proc/$pid/oom_score_adj" ] && echo "  oom_score_adj=$(cat "/proc/$pid/oom_score_adj" 2>/dev/null)"
		else
			echo "tpws мёртв (pid-файл есть, процесса нет)"
		fi
	else
		echo "tpws не запущен"
	fi
	port_listening && echo "порт $PORT слушается (socks5 127.0.0.1:$PORT)" || echo "порт $PORT не слушается"
	echo "== nft =="
	if nft list table inet $TABLE >/dev/null 2>&1; then
		echo "таблица inet $TABLE ЕСТЬ - это наследие blanket-режима, её надо снять (nft delete table inet $TABLE)"
	else
		echo "таблицы inet $TABLE нет (blanket-перехвата нет)"
	fi
	echo "== маршрут =="
	if grep -q '"zapret-direct"' "$SB_CONFIG" 2>/dev/null; then
		echo "тег zapret-direct в живом конфиге есть"
	else
		echo "тега zapret-direct в живом конфиге НЕТ (нужен деплой конфига)"
	fi
	if grep -q '"zapret-socks"' "$SB_CONFIG" 2>/dev/null; then
		echo "тег zapret-socks в живом конфиге есть"
	else
		echo "тега zapret-socks в живом конфиге НЕТ (нужен деплой конфига)"
	fi
	if [ -f "$RS_FILE" ]; then
		echo "rule-set $RS_FILE: доменов $(grep -c '^    "' "$RS_FILE" 2>/dev/null)"
		grep -q 'zapret-direct.invalid' "$RS_FILE" && echo "  состояние: выключено (хосты в тоннеле)" || echo "  состояние: включено (хосты в zapret-socks)"
	else
		echo "rule-set $RS_FILE нет"
	fi
	echo "== сторож =="
	if [ -f "$WATCH_PID_FILE" ]; then
		pid=$(cat "$WATCH_PID_FILE" 2>/dev/null)
		if [ -n "$pid" ] && alive "$pid"; then echo "жив (pid $pid)"; else echo "мёртв"; fi
	else
		echo "не запущен"
	fi
	echo "== арбитр полосы =="
	pcode=$(cat "$PROBE_CODE_FILE" 2>/dev/null)
	pts=$(cat "$PROBE_TS_FILE" 2>/dev/null)
	pfail=$(cat "$PROBE_FAIL_FILE" 2>/dev/null)
	pkill=$(cat "$PROBE_KILL_FILE" 2>/dev/null)
	[ -n "$pcode" ] || pcode="нет проб"
	[ -n "$pts" ] || pts="нет"
	[ -n "$pfail" ] || pfail=0
	[ -n "$pkill" ] || pkill=0
	echo "последняя проба: $pcode (в ${pts:-нет})"
	preason=$(cat "$PROBE_REASON_FILE" 2>/dev/null)
	[ -n "$preason" ] && echo "последняя проба не выполнена: $preason"
	echo "неудач подряд: $pfail (порог ${PROBE_FAIL_LIMIT}), интервал проб ${PROBE_INTERVAL}s"
	echo "полосу погасил арбитр: $pkill раз(а)"
	echo "== память =="
	echo "свободно $(mem_kb) кБ (порог ${MEM_MIN} кБ)"
	echo "== журнал (хвост) =="
	[ -f "$LOG_FILE" ] && tail -10 "$LOG_FILE" || echo "(нет)"
	return 0
}

# Разовая проверка БЕЗ применения: хеш, память, конфиг, команда запуска.
cmd_once() {
	ensure_state || return 1
	echo "== проверки =="
	if [ "$SKIP_HASH" = "1" ]; then
		echo "хеш движка: пропущен (ZAPRET_SKIP_HASH=1)"
	elif [ -x "$TPWS_BIN" ]; then
		have=$(sha_of "$TPWS_BIN")
		[ "$have" = "$TPWS_SHA256" ] && echo "хеш движка: совпал" || echo "хеш движка: НЕ совпал (${have:-нет})"
	else
		echo "хеш движка: нет $TPWS_BIN"
	fi
	echo "свободная память: $(mem_kb) кБ (порог ${MEM_MIN} кБ)"
	echo "WAN-IP: $(wan_ip)"
	echo "hostlist: $HOSTLIST ($(hostlist_domains | wc -l) домен(ов))"
	grep -q '"zapret-direct"' "$SB_CONFIG" 2>/dev/null && echo "тег zapret-direct в живом конфиге: есть" || echo "тег zapret-direct в живом конфиге: НЕТ"
	grep -q '"zapret-socks"' "$SB_CONFIG" 2>/dev/null && echo "тег zapret-socks в живом конфиге: есть" || echo "тег zapret-socks в живом конфиге: НЕТ"
	echo "== перехват =="
	if nft list table inet $TABLE >/dev/null 2>&1; then
		echo "таблица inet $TABLE ЕСТЬ (наследие blanket-режима) - будет снята при старте"
	else
		echo "blanket-перехвата нет: таблица inet $TABLE не создаётся"
	fi
	echo "== команда запуска (не выполняется) =="
	printf 'tpws --socks --bind-addr=127.0.0.1 --port=%s --connect-bind-addr=%s --hostlist=%s %s --uid=%s:%s\n' "$PORT" "$(wan_ip)" "$HOSTLIST" "$STRATEGY" "$NOBODY" "$NOBODY"
	return 0
}

# Сторож: свежесть цикла - единственный признак жизни (правило 39).
cmd_watch() {
	echo $$ > "$WATCH_PID_FILE"
	while :; do
		sleep "$WATCH_INTERVAL"
		mem=$(mem_kb)
		if [ -n "$mem" ] && [ "$mem" -lt "$MEM_MIN" ]; then
			log "авто-рубльник: свободно $mem кБ < $MEM_MIN кБ"
			kill_switch 1
			exit 0
		fi
		if [ ! -f "$PID_FILE" ]; then
			log "авто-рубльник: нет PID-файла tpws"
			kill_switch 1
			exit 0
		fi
		pid=$(cat "$PID_FILE" 2>/dev/null)
		if [ -z "$pid" ] || ! alive "$pid"; then
			log "авто-рубльник: tpws (pid ${pid:-?}) мёртв - полоса без движка"
			kill_switch 1
			exit 0
		fi
		# Арбитр полосы: полоса жива, но может не работать (desync не помогает).
		# Проба - раз в PROBE_INTERVAL, не чаще.
		arbiter_probe
	done
}

case "${1:-status}" in
	start) cmd_start ;;
	stop) cmd_stop ;;
	status) cmd_status ;;
	once) cmd_once ;;
	watch) cmd_watch ;;
	*) cmd_status ;;
esac
