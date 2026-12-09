#!/bin/sh
# sub-rotate.sh — router-side key rotation for paid nodes (Jeton / OpenWrt, busybox sh + awk).
# Called by sub-sync.sh apply with a directory of raw subscription lines:
#   raw.<provider>: sub|name|label|addr|port|sni|pbk|sid|SECRET   (full pbk, plaintext secret)
#
# Usage: sub-rotate.sh plan  <rawdir>   decisions only, nothing is changed (rc 0)
#        sub-rotate.sh apply <rawdir>   one transaction for all providers
#        sub-rotate.sh status           ledger: last status of every managed tag
# rc: 0 = applied or nothing to do, 1 = failed and rolled back, 2 = usage/input error,
#     3 = CRIT rollback did not restore a working state, 5 = deferred (retry next run).
#
# Managed nodes: outbounds whose tag starts with pay-<provider>[digits]- and whose
# provider has a raw file: native sing-box vless/trojan in config.json and Xray-bridge
# vless outbounds in xray-bridge.json (Xray is the backup path and is kept as is).
#
# Identity rule (measured on live data 27.11): a node keeps label, port and SNI; a
# rotation changes exactly ONE group: secret | address | REALITY key (pbk+sid).
#   exact tuple present            -> ok
#   exactly one distinct candidate differing in one group -> rotate that group
#   several such candidates        -> ambiguous, node is left untouched
#   none                           -> stale (node is not in the subscription), untouched
# Candidates already used verbatim by another managed node are never rotation targets.
#
# Transaction: governor lock -> splice edit by coordinates (jsonflat.awk) -> re-flatten
# proves that only the intended leaves changed -> sing-box check / xray -test (bridge only;
#   if MemAvailable is low the bridge is skipped for this cycle, the main config still rotates) ->
# pre-test of rotated tags via clash_api -> backup -> atomic mv -> restart only what
# changed (xray first, then sing-box) -> global + per-tag clash_api tests.
#   per-tag fail and the old key worked  -> regression: full rollback, tag cooldown 24h
#   per-tag fail and the old key was dead -> no regression: keep, status "unverified"
#   global fail (it worked before)        -> full rollback
# Secrets never reach the log or stdout; the ledger stores sha256[:8] of the live secret.

MODE=${1:-}
RAWDIR=${2:-}

CONF=${SR_CONF:-/etc/sing-box/config.json}
XB=${SR_XB:-/etc/sing-box/xray-bridge.json}
LEDGER=${SR_LEDGER:-/etc/sing-box/sub-rotate.state}
LOG=${SR_LOG:-/opt/var/log/subhub/subhub.log}
LOCK=${SR_LOCK:-/tmp/subhub-pool.lock}
FLAT=${SR_FLAT:-/opt/etc/jsonflat.awk}
SB=${SR_SB_BIN:-/tmp/sing-box}
XRAY=${SR_XRAY_BIN:-/tmp/xray}
API=${SR_API:-http://127.0.0.1:9090}
PROXY_GROUP=${SR_PROXY_GROUP:-proxy}
TEST_URL=${SR_TEST_URL:-https://www.gstatic.com/generate_204}
SLEEP=${SR_SLEEP:-1}            # 0 in tests: no waiting
COOL_REGRESS=86400              # tag broke after rotation -> do not retry for 24h
COOL_GLOBAL=21600               # global health broke -> do not retry these tags for 6h
MIN_AVAIL_KB=35000              # rule 11: below this MemAvailable a temporary probe is not run

umask 077
now() { echo "${SR_NOW:-$(date +%s)}"; }
ts() { date '+%Y-%m-%d %H:%M:%S'; }
log() { printf '%s [ROTATE] %s\n' "$(ts)" "$*" >> "$LOG" 2>/dev/null; }
say() { echo "$*"; log "$*"; }
nap() { [ "$SLEEP" = 0 ] || sleep "$1"; }

usage() { echo "usage: sub-rotate.sh plan|apply <rawdir> | status" >&2; exit 2; }

if [ "$MODE" = status ]; then
	[ -f "$LEDGER" ] || { echo "ledger пуст"; exit 0; }
	awk -F'|' '$1=="T"{printf "%-20s %-11s %s %s\n", $2, $3, $6, ($5>0?"cooldown-until=" $5:"")} $1=="G"{print "generation " $2 " (" $3 ")"}' "$LEDGER"
	exit 0
fi
[ "$MODE" = plan ] || [ "$MODE" = apply ] || usage
[ -d "$RAWDIR" ] || usage
[ -r "$FLAT" ] || { echo "sub-rotate: нет $FLAT" >&2; exit 2; }
[ -r "$CONF" ] || { echo "sub-rotate: нет $CONF" >&2; exit 2; }

W=$(mktemp -d "${SR_TMP:-/tmp}/sub-rotate.XXXXXX") || exit 2
HAVE_LOCK=0
cleanup() {
	rm -rf "$W"
	[ "$HAVE_LOCK" = 1 ] && rm -rf "$LOCK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# ---------------------------------------------------------------- extraction
flatten() { awk -f "$FLAT" "$1"; }

flatten "$CONF" > "$W/conf.flat" || { echo "sub-rotate: $CONF не разобран" >&2; exit 2; }
XB_ON=0
if [ -r "$XB" ]; then
	flatten "$XB" > "$W/xb.flat" || { echo "sub-rotate: $XB не разобран" >&2; exit 2; }
	XB_ON=1
else
	: > "$W/xb.flat"
fi

PROVIDERS=$(cd "$RAWDIR" && ls raw.* 2>/dev/null | sed 's/^raw\.//' | tr '\n' ' ')
[ -n "$PROVIDERS" ] || { echo "sub-rotate: в $RAWDIR нет raw.*"; exit 0; }

# managed line: M|file|idx|tag|prov|label|addr|port|sni|pbk|sid|secret|secretpath
# (file: sb = config.json, xr = xray-bridge.json)
extract() { # $1=kind $2=flatfile
	awk -F'\t' -v KIND="$1" -v PROVS=" $PROVIDERS " '
	function prov_of(t,   p) {
		if (t !~ /^pay-[a-z]+[0-9]*-/) return ""
		p = t; sub(/^pay-/, "", p); sub(/-.*/, "", p); sub(/[0-9]+$/, "", p)
		return p
	}
	{
		n = split($1, P, "/")
		if (P[1] != "outbounds" || n < 3) next
		i = P[2]; rest = substr($1, length("outbounds/" i "/") + 1)
		V[i, rest] = $6; IDX[i] = 1
	}
	END {
		for (i in IDX) {
			tag = V[i, "tag"]; pv = prov_of(tag)
			if (pv == "" || index(PROVS, " " pv " ") == 0) continue
			if (KIND == "sb") {
				ty = V[i, "type"]
				if (ty != "vless" && ty != "trojan") continue
				sec = ""
				if (V[i, "tls/reality/enabled"] == "true") sec = "reality"
				else if (V[i, "tls/enabled"] == "true") sec = "tls"
				net = V[i, "transport/type"]
				label = ty (sec != "" ? "-" sec : "") ((net != "" && net != "tcp") ? "-" net : "")
				sp = (ty == "vless") ? "uuid" : "password"
				printf "M|sb|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n", i, tag, pv, label, V[i, "server"], V[i, "server_port"], \
					V[i, "tls/server_name"], V[i, "tls/reality/public_key"], V[i, "tls/reality/short_id"], V[i, sp], sp
			} else {
				if (V[i, "protocol"] != "vless") continue
				sec = V[i, "streamSettings/security"]; net = V[i, "streamSettings/network"]
				label = "vless" ((sec != "" && sec != "none") ? "-" sec : "") ((net != "" && net != "tcp") ? "-" net : "")
				printf "M|xr|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n", i, tag, pv, label, \
					V[i, "settings/vnext/0/address"], V[i, "settings/vnext/0/port"], \
					V[i, "streamSettings/realitySettings/serverName"], V[i, "streamSettings/realitySettings/publicKey"], \
					V[i, "streamSettings/realitySettings/shortId"], V[i, "settings/vnext/0/users/0/id"], "settings/vnext/0/users/0/id"
			}
		}
	}' "$2"
}
{ extract sb "$W/conf.flat"; [ "$XB_ON" = 1 ] && extract xr "$W/xb.flat"; } | sort > "$W/managed"

# raw candidates of the providers handed over (dedup on the tuple, name ignored)
for _p in $PROVIDERS; do
	awk -F'|' -v P="$_p" 'NF == 9 && $1 == P {print}' "$RAWDIR/raw.$_p"
done | awk -F'|' '!seen[$1 FS $3 FS $4 FS $5 FS $6 FS $7 FS $8 FS $9]++' > "$W/cands"

# ---------------------------------------------------------------- decisions
# ledger: T|tag|status|ts|cooldown_until|note|secret_hash8 ; G|generation|ts
[ -f "$LEDGER" ] && cp "$LEDGER" "$W/ledger.old" || : > "$W/ledger.old"
NOW=$(now)
awk -F'|' -v NOW="$NOW" '
function valid(group, v1, v2, v3, label) {
	if (group == "secret") {
		if (label ~ /^vless/) return v1 ~ /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/
		return v1 ~ /^[A-Za-z0-9._~+=-]+$/ && length(v1) <= 128
	}
	if (group == "addr") return v1 ~ /^[A-Za-z0-9][A-Za-z0-9.-]*$/ && length(v1) <= 253
	if (group == "reality") return v2 ~ /^[A-Za-z0-9_-]+$/ && length(v2) >= 40 && length(v2) <= 64 && v3 ~ /^[0-9a-fA-F]*$/ && length(v3) <= 16
	return 0
}
FILENAME == ARGV[1] { if ($1 == "T") COOL[$2] = $5; next }
FILENAME == ARGV[2] {           # candidates: sub|name|label|addr|port|sni|pbk|sid|secret
	nc++; CP[nc] = $1; CL[nc] = $3; CA[nc] = $4; CPO[nc] = $5; CS[nc] = $6; CK[nc] = $7; CI[nc] = $8; CX[nc] = $9
	next
}
{                               # managed: M|file|idx|tag|prov|label|addr|port|sni|pbk|sid|secret|spath
	nm++; ML[nm] = $0
	USED[$5 FS $6 FS $7 FS $8 FS $9 FS $10 FS $11 FS $12] = USED[$5 FS $6 FS $7 FS $8 FS $9 FS $10 FS $11 FS $12] " " $4
}
END {
	for (m = 1; m <= nm; m++) {
		split(ML[m], F, "|")
		file = F[2]; idx = F[3]; tag = F[4]; pv = F[5]; lb = F[6]; ad = F[7]; po = F[8]; sn = F[9]; pk = F[10]; si = F[11]; sx = F[12]
		exact = 0; nt = 0; tsig = ""
		for (c = 1; c <= nc; c++) {
			if (CP[c] != pv || CL[c] != lb || CPO[c] != po || CS[c] != sn) continue
			g = 0; grp = ""
			if (CX[c] != sx) { g++; grp = "secret" }
			if (CA[c] != ad) { g++; grp = "addr" }
			if (CK[c] != pk || CI[c] != si) { g++; grp = "reality" }
			if (g == 0) { exact = 1; break }
			if (g != 1) continue
			key = pv FS lb FS CA[c] FS po FS sn FS CK[c] FS CI[c] FS CX[c]
			if (key in USED) continue                     # used verbatim by another managed node
			sig = grp SUBSEP CA[c] SUBSEP CK[c] SUBSEP CI[c] SUBSEP CX[c]
			if (sig == tsig) continue
			nt++; tsig = sig; tg = grp; ta = CA[c]; tk = CK[c]; ti = CI[c]; tx = CX[c]
		}
		if (exact) { printf "D|%s|%s|%s|ok\n", tag, file, idx; continue }
		if (nt == 0) { printf "D|%s|%s|%s|stale\n", tag, file, idx; continue }
		if (nt > 1) { printf "D|%s|%s|%s|ambiguous|%d\n", tag, file, idx, nt; continue }
		if (!valid(tg, (tg == "addr" ? ta : tx), tk, ti, lb)) { printf "D|%s|%s|%s|invalid|%s\n", tag, file, idx, tg; continue }
		if (((tag "@" file) in COOL) && COOL[tag "@" file] + 0 > NOW + 0) { printf "D|%s|%s|%s|cooldown|%s\n", tag, file, idx, tg; continue }
		printf "D|%s|%s|%s|rotate|%s|%s|%s|%s|%s|%s\n", tag, file, idx, tg, ta, tk, ti, tx, F[13]
	}
}' "$W/ledger.old" "$W/cands" "$W/managed" | sort > "$W/decisions"

group_ru() { case "$1" in secret) echo "секрет" ;; addr) echo "адрес" ;; reality) echo "ключ REALITY" ;; *) echo "$1" ;; esac; }
path_label() { [ "$1" = sb ] && echo "sing-box" || echo "xray-мост"; }

# report (no secrets)
N_ROT=0
while IFS='|' read -r _d _tag _file _idx _st _g _rest; do
	case "$_st" in
	rotate) N_ROT=$((N_ROT + 1)); echo "$_tag [$(path_label "$_file")]: сменился $(group_ru "$_g") — кандидат на ротацию" ;;
	ambiguous) echo "$_tag [$(path_label "$_file")]: неоднозначно ($_g кандидата) — нода не тронута" ;;
	stale) echo "$_tag [$(path_label "$_file")]: в подписке нет — нода не тронута" ;;
	invalid) echo "$_tag [$(path_label "$_file")]: новое значение ($(group_ru "$_g")) не прошло проверку формата — не тронута" ;;
	cooldown) echo "$_tag [$(path_label "$_file")]: ротация на паузе после прошлого сбоя" ;;
	esac
done < "$W/decisions"
N_OK=$(grep -c '|ok$' "$W/decisions")
echo "итог плана: управляемых $(wc -l < "$W/decisions" | tr -d ' '), совпадают $N_OK, к ротации $N_ROT"

# ledger rewrite helper: status for every decided tag (keeps generation line)
# $1 = file with lines tag|status|cooldown_until|note ; $2 = 1 to bump generation
ledger_write() {
	awk -F'|' -v NOW="$NOW" -v BUMP="$2" -v PROVS=" $PROVIDERS " '
	function prov_of(t,   p) {   # тот же разбор, что в extract(): pay-<prov>[N]-...
		p = t; sub(/@.*/, "", p)
		if (p !~ /^pay-[a-z]+[0-9]*-/) return ""
		sub(/^pay-/, "", p); sub(/-.*/, "", p); sub(/[0-9]+$/, "", p)
		return p
	}
	FILENAME == ARGV[1] { if ($1 == "G") G = $2; else if ($1 == "T") { OLD[$2] = $0; OST[$2] = $3; OTS[$2] = $4 } ; next }
	FILENAME == ARGV[2] { NS[$1] = $2; NC[$1] = $3; NN[$1] = $4; next }
	{ H[$1] = $2 }
	END {
		G = G + 0; if (BUMP == 1) G++
		printf "G|%d|%s\n", G, NOW
		for (t in NS) {
			tsv = (NS[t] == OST[t]) ? OTS[t] : NOW
			printf "T|%s|%s|%s|%s|%s|%s\n", t, NS[t], tsv, NC[t] + 0, NN[t], H[t]
		}
		# записи тегов вне этого прогона: провайдер в прогоне есть, а тега в конфиге уже нет — нода удалена,
		# запись выбрасываем (28.11: 11 удалённых 27.11 нод висели «stale» вечно); провайдера в прогоне нет — храним
		for (t in OLD) if (!(t in NS)) { pv = prov_of(t); if (pv == "" || index(PROVS, " " pv " ") == 0) print OLD[t] }
	}' "$W/ledger.old" "$1" "$W/hashes" | sort > "$W/ledger.new" &&
		cp "$W/ledger.new" "$LEDGER.tmp" && mv "$LEDGER.tmp" "$LEDGER"
}
secret_hashes() { # $1 = flat file of sb, $2 = of xr -> tag|hash8 of the live secret
	: > "$W/hashes"
	for _k in sb xr; do
		_f="$W/conf.flat"; [ "$_k" = xr ] && _f="$W/xb.flat"
		extract "$_k" "$_f" | while IFS='|' read -r _m _fi _ix _tg _pv _lb _ad _po _sn _pk _si _sx _sp; do
			printf '%s|%s\n' "$_tg@$_fi" "$(printf '%s' "$_sx" | sha256sum | cut -c1-8)"
		done >> "$W/hashes"
	done
}
status_file() { # decisions -> tag@file|status|cooldown|note (non-rotated part)
	awk -F'|' '{ st = $5; note = ""; if (st == "ambiguous") note = $6 " кандидата"; if (st == "invalid" || st == "cooldown") note = $6
		if (st == "rotate") next
		printf "%s|%s|0|%s\n", $2, st, note }' "$W/decisions"
}
cool_keep() { # keep an existing cooldown for tags in cooldown state
	awk -F'|' -v OFS='|' 'FILENAME == ARGV[1] { if ($1 == "T") C[$2] = $5; next } { if ($2 == "cooldown") $3 = C[$1]; print }' "$W/ledger.old" -
}
# ledger keys are tag@file so the same tag on both paths keeps separate status
sed -i 's/^D|\([^|]*\)|\([^|]*\)|/D|\1@\2|\2|/' "$W/decisions"

if [ "$MODE" = plan ] || [ "$N_ROT" -eq 0 ]; then
	if [ "$MODE" = apply ]; then
		secret_hashes
		status_file | cool_keep > "$W/st"
		ledger_write "$W/st" 0
		log "без ротации: управляемых $(wc -l < "$W/decisions" | tr -d ' '), совпадают $N_OK"
	fi
	exit 0
fi

# ---------------------------------------------------------------- apply
api_alive() { curl -s -m 3 "$API/version" >/dev/null 2>&1; }
api_test() { # $1 = outbound tag -> rc 0 if a real request through it succeeded
	curl -fsS -m 8 --get --data-urlencode 'timeout=5000' --data-urlencode "url=$TEST_URL" \
		"$API/proxies/$1/delay" 2>/dev/null | grep -Eq '"delay"[[:space:]]*:[[:space:]]*[1-9][0-9]*'
}
api_test3() { api_test "$1" && return 0; nap 3; api_test "$1" && return 0; nap 3; api_test "$1"; }
lock_take() {
	_waited=0
	while ! mkdir "$LOCK" 2>/dev/null; do
		_lts=$(cat "$LOCK/ts" 2>/dev/null)
		case "$_lts" in '' | *[!0-9]*) _lts=0 ;; esac
		if [ $(($(now) - _lts)) -ge 180 ]; then rm -rf "$LOCK"; continue; fi
		[ "$_waited" -ge 150 ] && return 1
		nap 3; _waited=$((_waited + 3))
		[ "$SLEEP" = 0 ] && return 1
	done
	HAVE_LOCK=1
	now > "$LOCK/ts"
	# the governor's legacy path (clash_api down during our sing-box restart) skips its tick
	# while this owner mark is fresh — see subhub-pool, «legacy-путь»
	echo sub-rotate > "$LOCK/owner"
}
lock_touch() { [ "$HAVE_LOCK" = 1 ] && now > "$LOCK/ts"; }

sb_restart() {
	if [ -n "${SR_SB_RESTART:-}" ]; then sh -c "$SR_SB_RESTART"; else /etc/init.d/sing-box restart >/dev/null 2>&1; fi
	_i=0
	while [ $_i -lt 20 ]; do api_alive && return 0; nap 2; _i=$((_i + 1)); [ "$SLEEP" = 0 ] && [ $_i -ge 2 ] && break; done
	api_alive
}
xray_restart() {
	if [ -n "${SR_XRAY_RESTART:-}" ]; then sh -c "$SR_XRAY_RESTART"; return $?; fi
	for _p in $(pidof xray 2>/dev/null); do kill "$_p" 2>/dev/null; done
	_i=0
	while pidof xray >/dev/null 2>&1 && [ $_i -lt 10 ]; do sleep 1; _i=$((_i + 1)); done
	for _p in $(pidof xray 2>/dev/null); do kill -9 "$_p" 2>/dev/null; done
	# same start as the subhub watchdog (interface = current WAN, see grabli 19.11)
	_if=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')
	[ -n "$_if" ] && sed -i "s|\"interface\": \"[^\"]*\"|\"interface\": \"$_if\"|" "$XB"
	# detached (start-stop-daemon -b): an Xray started from an SSH session dies with the
	# channel (grabli 27.11); from cron a plain & would do, but this works in both cases
	if command -v start-stop-daemon >/dev/null 2>&1; then
		# own pidfile: without it -x /bin/sh would match any running shell and refuse to start
		rm -f /tmp/sub-rotate-xray.pid
		start-stop-daemon -S -b -m -p /tmp/sub-rotate-xray.pid -x /bin/sh -- \
			-c "exec \"$XRAY\" run -c \"$XB\" >> /tmp/xray-bridge.log 2>&1"
	else
		"$XRAY" run -c "$XB" >> /tmp/xray-bridge.log 2>&1 &
	fi
	sleep 3
	pidof xray >/dev/null 2>&1
}

[ -x "$SB" ] || [ -n "${SR_TEST:-}" ] || { say "ОТЛОЖЕНО: нет $SB (после ребута ждём restore114)"; exit 5; }
if ! api_alive; then say "ОТЛОЖЕНО: clash_api недоступен (sing-box 1.12 после ребута или не запущен)"; exit 5; fi
if ! lock_take; then say "ОТЛОЖЕНО: governor держит блокировку"; exit 5; fi

# 1. edits: file|path|value
awk -F'|' '$5 == "rotate" {
	tag = $2; sub(/@.*/, "", tag); f = $3; i = $4; g = $6
	if (f == "sb") {
		if (g == "secret") print "sb|outbounds/" i "/" $11 "|" $10
		if (g == "addr") print "sb|outbounds/" i "/server|" $7
		if (g == "reality") { print "sb|outbounds/" i "/tls/reality/public_key|" $8; print "sb|outbounds/" i "/tls/reality/short_id|" $9 }
	} else {
		if (g == "secret") print "xr|outbounds/" i "/settings/vnext/0/users/0/id|" $10
		if (g == "addr") print "xr|outbounds/" i "/settings/vnext/0/address|" $7
		if (g == "reality") { print "xr|outbounds/" i "/streamSettings/realitySettings/publicKey|" $8; print "xr|outbounds/" i "/streamSettings/realitySettings/shortId|" $9 }
	}
}' "$W/decisions" > "$W/edits"

splice() { # $1=kind $2=src $3=flat $4=dst ; edits for kind from $W/edits
	awk -F'|' -v K="$1" '$1 == K {print $2 "|" $3}' "$W/edits" > "$W/edits.$1"
	[ -s "$W/edits.$1" ] || return 3
	# keep the file byte-identical outside the edited values, incl. a missing final newline
	# (no od in busybox: $(...) strips a trailing newline, so "" means the file ends with one)
	_eol=1
	[ -z "$(tail -c 1 "$2")" ] || _eol=0
	awk -v EF="$W/edits.$1" -v FF="$3" -v EOL="$_eol" '
	BEGIN {
		while ((getline l < EF) > 0) { p = index(l, "|"); NEWV[substr(l, 1, p - 1)] = substr(l, p + 1); NE++ }
		FS = "\t"
		while ((getline l < FF) > 0) {
			split(l, A, "\t")
			if ((A[1] in NEWV) && A[5] == "s") { n = ++CNT[A[2]]; LS[A[2], n] = A[3] + 0; LE[A[2], n] = A[4] + 0; LV[A[2], n] = NEWV[A[1]]; FOUND++ }
		}
		if (FOUND != NE) { print "splice: путь не найден" > "/dev/stderr"; bad = 1; exit 3 }
		FS = "\n"
	}
	{
		line = $0
		if (NR in CNT) {
			# apply right-to-left so earlier columns stay valid
			for (k = CNT[NR]; k >= 1; k--) {
				best = 0
				for (j = 1; j <= CNT[NR]; j++) if (!(NR SUBSEP j in DONE) && (best == 0 || LS[NR, j] > LS[NR, best])) best = j
				DONE[NR, best] = 1
				line = substr(line, 1, LS[NR, best] - 1) LV[NR, best] substr(line, LE[NR, best] + 1)
			}
		}
		if (NR > 1) print prev
		prev = line
	}
	END { if (bad) exit 3; if (NR > 0) printf "%s%s", prev, (EOL ? "\n" : "") }' "$2" > "$4"
}
prove() { # $1=kind $2=old flat $3=new file : only edited leaves changed, to the new values
	flatten "$3" > "$W/$1.flat.new" || return 1
	awk -F'\t' -v EF="$W/edits.$1" '
	BEGIN { while ((getline l < EF) > 0) { p = index(l, "|"); NEWV[substr(l, 1, p - 1)] = substr(l, p + 1); ne++ } }
	FILENAME == ARGV[1] { O[$1] = $5 FS $6; no++; next }
	{
		nn++
		if (!($1 in O)) { bad = 1; next }
		if ($1 in NEWV) { if ($6 != NEWV[$1] || $5 != "s") bad = 1; ch++ }
		else if (O[$1] != $5 FS $6) bad = 1
	}
	END { exit (bad || no != nn || ch != ne) ? 1 : 0 }' "$2" "$W/$1.flat.new"
}

# candidates keep the .json extension: Xray picks the config format by extension
# (live test 27.11: "xb.new" -> "Failed to get format", fail-closed before apply)
SB_CH=0; XR_CH=0
grep -q '^sb|' "$W/edits" && SB_CH=1
grep -q '^xr|' "$W/edits" && XR_CH=1
fail_pre() { say "ОТКАЗ до применения: $* — живые конфиги не тронуты"; exit 1; }
if [ "$SB_CH" = 1 ]; then
	splice sb "$CONF" "$W/conf.flat" "$W/conf-new.json" || fail_pre "правка config.json не собралась"
	prove sb "$W/conf.flat" "$W/conf-new.json" || fail_pre "config.json: изменилось не только нужное"
	"$SB" check -c "$W/conf-new.json" > "$W/sbcheck.out" 2>&1 || fail_pre "sing-box check: $(head -c 200 "$W/sbcheck.out")"
fi
XR_SKIP=0
if [ "$XR_CH" = 1 ]; then
	splice xr "$XB" "$W/xb.flat" "$W/xb-new.json" || fail_pre "правка xray-bridge.json не собралась"
	prove xr "$W/xb.flat" "$W/xb-new.json" || fail_pre "xray-bridge.json: изменилось не только нужное"
	# 09.12: память не должна блокировать ротацию основного пути матрёшки.
	# Мост Xray - запасной путь, и только его проверка требует отдельного процесса.
	# Если памяти не хватает: мост в этом цикле не трогаем (его ключ догонит позже),
	# а основной конфиг sing-box ротируем - иначе ключи матрёшки устаревают.
	_av=""
	if [ -n "$SR_AVAIL_KB" ]; then
		_av="$SR_AVAIL_KB"
	else
		_av=$(awk '/MemAvailable/ {print $2}' /proc/meminfo 2>/dev/null)
	fi
	if [ -n "$_av" ] && [ "$_av" -lt "$MIN_AVAIL_KB" ]; then
		XR_SKIP=1
		XR_CH=0
		say "мало памяти для xray -test ($_av КБ) - мост в этом цикле не трогаю, основной конфиг ротирую"
		awk -F'|' '!($5 == "rotate" && $2 ~ /@xr$/) {print}' "$W/decisions" > "$W/decisions.noxr" && mv "$W/decisions.noxr" "$W/decisions"
	fi
	if [ "$XR_SKIP" = 0 ]; then
		sh -c 'echo 1000 > /proc/self/oom_score_adj 2>/dev/null || true; exec "$@"' _ "$XRAY" run -test -c "$W/xb-new.json" > "$W/xrcheck.out" 2>&1 || fail_pre "xray -test: $(tail -c 200 "$W/xrcheck.out")"
	fi
fi
lock_touch

# 2. pre-test (old keys) of the rotated tags and of the global path
GLOBAL_PRE=0; api_test3 "$PROXY_GROUP" && GLOBAL_PRE=1
awk -F'|' '$5 == "rotate" {t = $2; sub(/@.*/, "", t); print t}' "$W/decisions" | sort -u > "$W/rtags"
: > "$W/pre"
while read -r _t; do
	# two tries: a false "old key dead" would hide a regression of the new key
	if api_test "$_t" || { nap 2; api_test "$_t"; }; then echo "$_t|1" >> "$W/pre"; else echo "$_t|0" >> "$W/pre"; fi
done < "$W/rtags"
lock_touch

# 3. backup + atomic switch
if [ "$SB_CH" = 1 ]; then cp "$CONF" "$CONF.rot-prev" && cp "$W/conf-new.json" "$CONF.rot-tmp" && mv "$CONF.rot-tmp" "$CONF" || fail_pre "не удалось записать config.json"; fi
if [ "$XR_CH" = 1 ]; then cp "$XB" "$XB.rot-prev" && cp "$W/xb-new.json" "$XB.rot-tmp" && mv "$XB.rot-tmp" "$XB" || {
	[ "$SB_CH" = 1 ] && cp "$CONF.rot-prev" "$CONF"; fail_pre "не удалось записать xray-bridge.json"; }; fi
log "применяю: $(tr '\n' ' ' < "$W/rtags")(sing-box: $SB_CH, xray: $XR_CH)"

restart_changed() {
	_ok=0
	if [ "$XR_CH" = 1 ]; then xray_restart || _ok=1; fi
	if [ "$SB_CH" = 1 ]; then sb_restart || _ok=1; fi
	lock_touch
	return $_ok
}
rollback() { # $1 = reason
	log "ОТКАТ: $1"
	[ "$SB_CH" = 1 ] && cp "$CONF.rot-prev" "$CONF"
	[ "$XR_CH" = 1 ] && cp "$XB.rot-prev" "$XB"
	restart_changed
	if api_alive && { [ "$GLOBAL_PRE" = 0 ] || api_test3 "$PROXY_GROUP"; }; then
		say "откат выполнен и проверен: $1"
		return 0
	fi
	say "CRIT: откат выполнен, но проверка после него не прошла ($1)"
	return 3
}

# 4. restart + verification
RC=0
if ! restart_changed; then
	rollback "процесс не поднялся после применения"; RC=$?; [ $RC -eq 0 ] && RC=1
	COOLSET=$COOL_GLOBAL
elif [ "$GLOBAL_PRE" = 1 ] && ! api_test3 "$PROXY_GROUP"; then
	rollback "основной путь ($PROXY_GROUP) перестал работать"; RC=$?; [ $RC -eq 0 ] && RC=1
	COOLSET=$COOL_GLOBAL
else
	: > "$W/post"
	while read -r _t; do
		if api_test3 "$_t"; then echo "$_t|1" >> "$W/post"; else echo "$_t|0" >> "$W/post"; fi
	done < "$W/rtags"
	REGR=$(awk -F'|' 'FILENAME == ARGV[1] {P[$1] = $2; next} $2 == 0 && P[$1] == 1 {printf "%s ", $1}' "$W/pre" "$W/post")
	if [ -n "$REGR" ]; then
		rollback "регрессия: $REGR(старый ключ работал, новый — нет)"; RC=$?; [ $RC -eq 0 ] && RC=1
		COOLSET=$COOL_REGRESS
	fi
fi

# 5. ledger
if [ "$RC" -eq 0 ]; then
	flatten "$CONF" > "$W/conf.flat"; [ "$XB_ON" = 1 ] && flatten "$XB" > "$W/xb.flat"
	secret_hashes
	{ status_file | cool_keep
	  awk -F'|' 'FILENAME == ARGV[1] {R[$1] = $2; next} $5 == "rotate" {t = $2; sub(/@.*/, "", t); g = $6
		st = (R[t] == 1) ? "rotated" : "unverified"; printf "%s|%s|0|%s\n", $2, st, g}' "$W/post" "$W/decisions"; } > "$W/st"
	ledger_write "$W/st" 1
	while IFS='|' read -r _t _r; do
		_g=$(awk -F'|' -v T="$_t" '$5 == "rotate" {t = $2; sub(/@.*/, "", t); if (t == T) {print $6; exit}}' "$W/decisions")
		if [ "$_r" = 1 ]; then say "$_t: $(group_ru "$_g") обновлён, трафик через ноду проверен"
		else say "$_t: $(group_ru "$_g") обновлён, нода не отвечает (старый ключ тоже не работал) — оставлено, статус unverified"; fi
	done < "$W/post"
else
	secret_hashes
	{ status_file | cool_keep
	  awk -F'|' -v U=$(($(now) + COOLSET)) -v REGR=" ${REGR:-} " -v ALL="${REGR:-}" '$5 == "rotate" {t = $2; sub(/@.*/, "", t)
		hit = (ALL == "" || index(REGR, " " t " ") > 0)
		printf "%s|%s|%s|%s\n", $2, (hit ? "failed" : "rolled-back"), (hit ? U : 0), $6}' "$W/decisions"; } > "$W/st"
	ledger_write "$W/st" 0
fi
exit "$RC"
