#!/bin/sh
# sub-sync.sh — router-side subscription sync (Jeton / OpenWrt, busybox sh).
# Pulls every sub from /etc/sing-box/subs.list twice (plain UA + Happ headers),
# merges, normalizes, diffs against previous state, reports / applies.
#
# Usage: sh sub-sync.sh [report|apply]   (default: report)
#   report: print diff only.  rc: 0=no changes, 10=changes, 20=fetch failure(s)
#   apply : same report + atomic state write + ONE call of sub-rotate.sh apply for all
#           providers fetched completely (rotator edits live configs transactionally).
#           rc 30 = inventory fine, rotation failed/rolled back (20 wins over 30).
# Shrink guard: < half of the known nodes (known >= 4) = incomplete answer -> provider
# is treated as failed (old state kept, not passed to the rotator).
#
# Output state line format (9 fields, NO plaintext secrets):
#   sub|name|proto-security[-net]|addr|port|sni|pbk8|sid|secret_hash8
# secret_hash8 = first 8 hex chars of sha256(uuid-or-password).
#
# Robustness: failed sub keeps its old state lines (fetch failure is never
# interpreted as "all nodes gone"). All subs failed -> nothing written, rc 20.

MODE="${1:-report}"
[ "$MODE" = "report" ] || [ "$MODE" = "apply" ] || {
	echo "usage: sh sub-sync.sh [report|apply]" >&2
	exit 2
}

if [ "${SUBSYNC_TEST:-0}" = "1" ]; then
	T="${SUBSYNC_T:-/tmp/subsync-test}"
	SUBS_LIST="$T/subs.list"
	HWID_FILE="$T/hwid"
	STATE="$T/sub-sync.state"
	LOG="$T/subhub.log"
	WORK_PARENT="$T"
else
	SUBS_LIST="/etc/sing-box/subs.list"
	HWID_FILE="/etc/sing-box/hwid"
	STATE="/etc/sing-box/sub-sync.state"
	LOG="/opt/var/log/subhub/subhub.log"
	WORK_PARENT=/tmp
fi
umask 077
WORK=$(mktemp -d "$WORK_PARENT/sub-sync.XXXXXX") || exit 20
STATE_TMP=
[ -d "$LOG" ] || mkdir -p "$(dirname "$LOG")" 2>/dev/null
trap 'rm -rf "$WORK"; [ -z "$STATE_TMP" ] || rm -f "$STATE_TMP"' EXIT
trap 'exit 20' INT TERM

WAN="${SUBSYNC_WAN:-}"
if [ -z "$WAN" ]; then
	WAN=$(ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -n1)
fi

logline() { printf '[SUBSYNC] %s\n' "$*" >> "$LOG" 2>/dev/null; }

# fetch <outfile> <url> <plain|happ> -> rc 0 only for complete HTTPS 2xx body
fetch() {
	_out=$1
	_url=$2
	_kind=$3
	_rc=0
	_ifargs=""
	[ -n "$WAN" ] && _ifargs="--interface $WAN"
	case "$_url" in https://*) ;; *) return 1 ;; esac
	# The PC test mock implements the historical stdout contract. Production uses
	# curl's output/status options so a partial body cannot masquerade as success.
	if [ "${SUBSYNC_TEST:-0}" = "1" ]; then
		if [ "$_kind" = "plain" ]; then
			curl -s -m 25 $_ifargs -A "v2rayNG/1.9.5" "$_url" > "$_out" 2>/dev/null || _rc=$?
		else
			_hwid=$(cat "$HWID_FILE" 2>/dev/null)
			[ -n "$_hwid" ] || return 1
			curl -s -m 25 $_ifargs -H "User-Agent: Happ/3.13.0" -H "X-Hwid: ${_hwid}" \
				-H "X-Device-Os: android" -H "X-Device-Model: Pixel 7" -H "X-Ver-Os: 15" \
				"$_url" > "$_out" 2>/dev/null || _rc=$?
		fi
		[ "$_rc" -eq 0 ] || return "$_rc"
		[ -s "$_out" ] || return 1
		printf '200' > "$_out.http"
		return 0
	fi
	_cfg="$_out.curl"
	_url_cfg=$(curl_cfg_escape "$_url")
	if [ "$_kind" = "plain" ]; then
		printf 'url = "%s"\nuser-agent = "v2rayNG/1.9.5"\n' "$_url_cfg" > "$_cfg"
	else
		_hwid=$(cat "$HWID_FILE" 2>/dev/null)
		[ -n "$_hwid" ] || return 1
		_hwid_cfg=$(curl_cfg_escape "$_hwid")
		printf 'url = "%s"\nuser-agent = "Happ/3.13.0"\nheader = "X-Hwid: %s"\nheader = "X-Device-Os: android"\nheader = "X-Device-Model: Pixel 7"\nheader = "X-Ver-Os: 15"\n' \
			"$_url_cfg" "$_hwid_cfg" > "$_cfg"
	fi
	curl -sS --fail --show-error --proto '=https' -m 25 $_ifargs \
		-w '%{http_code}' --config "$_cfg" -o "$_out" > "$_out.http" 2>/dev/null || _rc=$?
	[ "$_rc" -ne 0 ] && return "$_rc"
	[ -s "$_out" ] || return 1
	grep -Eq '^2[0-9][0-9]$' "$_out.http" || return 1
	return 0
}

# sanitize shared fields (| and control chars break the line format)
sanitize() { # in $1, out stdout
	printf '%s' "$1" | tr -d '|[:cntrl:]'
}

# Escape curl-config strings without placing URL or HWID in a child argv.
curl_cfg_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

# ---- link parser (vless:// / trojan:// one per line) -----------------------
parse_links() { # $1=subname $2=bodyfile ; raw lines: sub|name|label|addr|port|sni|pbk8|sid|SECRET
	awk -v SUB="$1" '
function urldec(s,   out,i,c,h1,h2,v) {
	out=""; i=1
	while (i <= length(s)) {
		c=substr(s,i,1)
		if (c=="%" && i+2<=length(s)) {
			h1=substr(s,i+1,1); h2=substr(s,i+2,1)
			if ((h1 ~ /[0-9A-Fa-f]/) && (h2 ~ /[0-9A-Fa-f]/)) {
				v=("0x" h1 h2)+0
				if (v < 128) { out = out sprintf("%c", v); i+=3; continue }
			}
		}
		out = out c; i++
	}
	return out
}
function qval(q,k,   n,i,pair) {
	n=split(q, A, "&")
	for(i=1;i<=n;i++){ pair=A[i]; if (index(pair,k"=")==1) return substr(pair,length(k)+2) }
	return ""
}
function clean(s) { gsub(/\|/,"",s); gsub(/[\r\n\t]/,"",s); return s }
{
	line=$0; sub(/\r$/,"",line)
	if (line !~ /^(vless|trojan):\/\//) next
	proto=line; sub(/:\/\/.*/,"",proto)
	rest=substr(line, length(proto)+4)
	frag=""
	if (match(rest, /#/)) { frag=substr(rest, RSTART+1); rest=substr(rest,1,RSTART-1) }
	query=""
	if (match(rest, /\?/)) { query=substr(rest, RSTART+1); rest=substr(rest,1,RSTART-1) }
	at=index(rest,"@"); if(at==0) next
	secret=substr(rest,1,at-1); hp=substr(rest,at+1)
	addr=""; port=""
	if (substr(hp,1,1)=="[") {
		if (!match(hp, /\]/)) next
		addr=substr(hp,2,RSTART-2)
		port=substr(hp,RSTART+1); sub(/^:/,"",port)
	} else {
		ci=0
		for(i=length(hp);i>=1;i--) if(substr(hp,i,1)==":"){ci=i;break}
		if(ci==0) next
		addr=substr(hp,1,ci-1); port=substr(hp,ci+1)
	}
	if (addr=="0.0.0.0" || port !~ /^[0-9]+$/ || port+0==0) next
	sec=qval(query,"security"); typ=qval(query,"type"); if(typ=="") typ="tcp"
	sni=qval(query,"sni"); if(sni=="") sni=qval(query,"host")
	pbk=qval(query,"pbk"); sid=qval(query,"sid")
	name=urldec(frag); if(name=="") name=addr
	label=proto
	if (sec!="" && sec!="none") label=label"-"sec
	if (typ!="tcp") label=label"-"typ
	printf "%s|%s|%s|%s|%s|%s|%s|%s|%s\n", SUB, clean(name), label, addr, port, clean(sni), clean(pbk), clean(sid), clean(secret)
}' "$2"
}

# ---- JSON parser (Xray config object or array of configs) ------------------
parse_json() { # $1=subname $2=bodyfile (already flattened: no newlines)
	awk -v SUB="$1" '
function match_bracket(s,   i,n,d,inq,esc,c) {
	n=length(s); d=1; inq=0; esc=0
	for(i=1;i<=n;i++){ c=substr(s,i,1)
		if(inq){ if(esc){esc=0} else if(c=="\\"){esc=1} else if(c=="\"") inq=0; continue }
		if(c=="\""){inq=1;continue}
		if(c=="["||c=="{") d++
		else if(c=="]"||c=="}"){ d--; if(d==0) return i }
	}
	return 0
}
function scan_groups(s,   i,n,d,inq,esc,st,c,gn) {
	gn=0; n=length(s); d=0; inq=0; esc=0; st=0
	for(i=1;i<=n;i++){ c=substr(s,i,1)
		if(inq){ if(esc){esc=0} else if(c=="\\"){esc=1} else if(c=="\"") inq=0; continue }
		if(c=="\""){inq=1;continue}
		if(c=="{"){ if(d==0) st=i; d++ }
		else if(c=="}"){ d--; if(d==0){ gn++; GB[gn]=substr(s,st,i-st+1) } }
	}
	return gn
}
function jstr(s,key,   m) {
	m="\"" key "\"[ ]*:[ ]*\""
	if (match(s,m)) { s=substr(s,RSTART+RLENGTH); if(match(s,/^([^"\\]|\\.)*"/)) return substr(s,1,RLENGTH-1) }
	return ""
}
function jnum(s,key,   m) {
	m="\"" key "\"[ ]*:[ ]*"
	if (match(s,m)) { s=substr(s,RSTART+RLENGTH); if(match(s,/^[0-9]+/)) return substr(s,1,RLENGTH) }
	return ""
}
function clean(s,   keep) {
	keep=s
	gsub(/\\\//,"/",keep); gsub(/\\n|\\r|\\t/," ",keep); gsub(/\|/,"",keep); gsub(/[\r\n\t]/,"",keep)
	return keep
}
function emit_config(cfg,   rem,M,p,v,s2,e,gn,ob,j,proto,addr,port,secret,sec,net,sni,pbk,sid,label) {
	rem=clean(jstr(cfg,"remarks"))
	if (!match(cfg, /"outbounds"[ ]*:[ ]*\[/)) return
	s2=substr(cfg, RSTART+RLENGTH)
	e=match_bracket(s2); if(e==0) e=length(s2)
	s2=substr(s2,1,e-1)
	gn=scan_groups(s2)
	for (j=1;j<=gn;j++) {
		ob=GB[j]
		proto=jstr(ob,"protocol")
		if (proto!="vless" && proto!="trojan") continue
		if (proto=="vless") {
			p=index(ob,"\"vnext\""); if(p==0) continue
			v=substr(ob,p)
			addr=jstr(v,"address"); port=jnum(v,"port"); secret=jstr(v,"id")
		} else {
			p=index(ob,"\"servers\""); if(p==0) continue
			v=substr(ob,p)
			addr=jstr(v,"address"); port=jnum(v,"port"); secret=jstr(v,"password")
		}
		if (addr=="" || addr=="0.0.0.0" || port !~ /^[0-9]+$/ || port+0==0) continue
		sec=jstr(ob,"security"); net=jstr(ob,"network")
		sni=jstr(ob,"serverName"); if(sni=="") sni=jstr(ob,"sni")
		if (net=="ws" && sni=="") sni=jstr(ob,"Host")
		pbk=jstr(ob,"publicKey"); sid=jstr(ob,"shortId")
		label=proto
		if (sec!="" && sec!="none") label=label"-"sec
		if (net!="" && net!="tcp") label=label"-"net
		printf "%s|%s|%s|%s|%s|%s|%s|%s|%s\n", SUB, clean(rem), label, clean(addr), port, clean(sni), clean(pbk), clean(sid), clean(secret)
	}
}
{
	txt = txt $0
}
END {
	n=length(txt); depth=0; inq=0; esc=0; st=0; NC=0
	for (i=1;i<=n;i++) {
		c=substr(txt,i,1)
		if (inq) {
			if (esc) esc=0
			else if (c=="\\") esc=1
			else if (c=="\"") inq=0
			continue
		}
		if (c=="\"") { inq=1; continue }
		if (c=="{") { depth++; if(depth==1) st=i; continue }
		if (c=="}") { depth--; if(depth==0){ NC++; CFG[NC]=substr(txt,st,i-st+1) }; continue }
	}
	for (k=1;k<=NC;k++) emit_config(CFG[k])
	if (depth!=0 || inq || NC==0 || (txt ~ /^ *\[/ && txt !~ /\] *$/)) exit 1
}' "${2:--}"
}

# parse_body <sub> <bodyfile> -> raw normalized lines on stdout (empty = unparseable)
parse_body() {
	_sub=$1
	_body=$2
	_c=$(awk 'NF {sub(/^[[:space:]]+/,"");print substr($0,1,1);exit}' "$_body")
	case "$_c" in
	"{" | "[")
		tr -d "\n\r\t" < "$_body" | parse_json "$_sub"
		return
		;;
	esac
	if grep -Eq "vless://|trojan://" "$_body" 2>/dev/null; then
		parse_links "$_sub" "$_body"
		return
	fi
	# try base64 (strip whitespace, fix padding, decode, check schemes)
	tr -d "\r\n\t " < "$_body" > "$WORK/b64.tmp" 2>/dev/null
	_len=$(wc -c < "$WORK/b64.tmp" 2>/dev/null)
	_len=${_len:-0}
	case $((_len % 4)) in
	2) printf '==' >> "$WORK/b64.tmp" ;;
	3) printf '=' >> "$WORK/b64.tmp" ;;
	esac
	if base64 -d "$WORK/b64.tmp" > "$WORK/dec.tmp" 2>/dev/null; then
		if grep -Eq "vless://|trojan://" "$WORK/dec.tmp" 2>/dev/null; then
			parse_links "$_sub" "$WORK/dec.tmp"
			return
		fi
	fi
	return 1
}

# raw lines (secret raw in last field) -> final lines (secret hashed)
finalize() {
	while IFS= read -r _line; do
		[ -z "$_line" ] && continue
		_sec=${_line##*|}
		_rest=${_line%|*}
		_h=$(printf '%s' "$_sec" | sha256sum 2>/dev/null | cut -c1-8)
		[ -z "$_h" ] && continue
		printf '%s|%s\n' "$_rest" "$_h"
	done | awk -F'|' 'BEGIN { OFS = "|" } { $7 = substr($7, 1, 8); print }'
	# raw field 7 = full REALITY public key (sub-rotate needs it); state keeps 8 chars
}

# sub_process <name> <url> -> writes $WORK/new.<name>; rc 0 = ok
sub_process() {
	_name=$1
	_url=$2
	_rc1=0
	_rc2=0
	fetch "$WORK/resp.plain" "$_url" plain || _rc1=$?
	fetch "$WORK/resp.happ" "$_url" happ || _rc2=$?
	if [ "$_rc1" -ne 0 ] || [ "$_rc2" -ne 0 ]; then return 1; fi
	parse_body "$_name" "$WORK/resp.happ" > "$WORK/happ.raw" || return 1
	parse_body "$_name" "$WORK/resp.plain" > "$WORK/plain.raw" || return 1
	# Reject truncated or malformed JSON instead of treating a partial inventory as deletion.
	case "$(awk 'NF{sub(/^[[:space:]]+/,"");print substr($0,1,1);exit}' "$WORK/resp.happ")" in
	"{" | "[")
		_last=$(tr -d '[:space:]' < "$WORK/resp.happ" | tail -c 1)
		case "$_last" in "}" | "]") ;; *) return 1 ;; esac
		;;
	esac
	case "$(awk 'NF{sub(/^[[:space:]]+/,"");print substr($0,1,1);exit}' "$WORK/resp.plain")" in
	"{" | "[")
		_last=$(tr -d '[:space:]' < "$WORK/resp.plain" | tail -c 1)
		case "$_last" in "}" | "]") ;; *) return 1 ;; esac
		;;
	esac
	awk -F"|" '{
		endpoint=$3 FS $4 FS $5 FS $6
		if (FILENAME==ARGV[1]) happ[endpoint]=1
		else if (endpoint in happ) next
		if (!seen[$0]++) print
	}' "$WORK/happ.raw" "$WORK/plain.raw" > "$WORK/raw.$_name"
	finalize < "$WORK/raw.$_name" > "$WORK/new.$_name"
	[ -s "$WORK/new.$_name" ] || return 1
	return 0
}

# run_rotate: ONE rotation transaction for all providers fetched OK in this run.
# $WORK/rotate/raw.<provider> = full raw lines (secrets inside, umask 077, removed by trap).
# The rotator compares the subscription with the LIVE configs (not with the state file),
# so a failed or deferred rotation is retried by the next run automatically.
# Its result never blocks the inventory: state = what the subscriptions say.
run_rotate() {
	_hook=${SUBSYNC_ROTATE_HOOK:-/opt/etc/sub-rotate.sh}
	if [ ! -x "$_hook" ]; then
		logline "sub-rotate недоступен ($_hook) — ротация ключей не выполняется"
		echo "ротация: sub-rotate недоступен"
		return 1
	fi
	mkdir -p "$WORK/rotate" || return 1
	for _n in $OK_SUBS; do cp "$WORK/raw.$_n" "$WORK/rotate/raw.$_n" || return 1; done
	_rr=0
	# SUBSYNC_ROTATE_MODE=plan: real subscriptions, decisions only (diagnostics, nothing changed)
	"$_hook" "${SUBSYNC_ROTATE_MODE:-apply}" "$WORK/rotate" > "$WORK/rotate.out" 2>&1 || _rr=$?
	sed 's/^/  /' "$WORK/rotate.out"
	echo "ротация: rc=$_rr"
	return "$_rr"
}

# diff_one <name> -> writes $WORK/diff.<name>; prints "N C G S"
diff_one() {
	_name=$1
	_oldf="$WORK/old.$_name"
	if [ -f "$STATE" ]; then
		awk -v n="$_name" -F"|" "\$1==n" "$STATE" > "$_oldf" 2>/dev/null
	else
		: > "$_oldf"
	fi
	awk -F"|" '
	FILENAME==ARGV[1] {
		if (NF==9) OLD[$1 FS $2 FS $3 FS $4 FS $5 FS $6] = $7 FS $8 FS $9
		next
	}
	{
		if (NF < 9) next
		k=$1 FS $2 FS $3 FS $4 FS $5 FS $6; v=$7 FS $8 FS $9
		if (!(k in OLD)) { printf "NEW\t%s\n", $0; N++; next }
		if (OLD[k] != v) { printf "CHANGED\t%s\t(was %s)\n", $0, OLD[k]; C++ }
		else S++
		delete OLD[k]
	}
	END {
		for (k in OLD) { printf "GONE\t%s|%s\n", k, OLD[k]; G++ }
		printf "SUMMARY %d %d %d %d\n", N, C, G, S
	}' "$_oldf" "$WORK/new.$_name" > "$WORK/diff.$_name"
	_sum=$(grep "^SUMMARY" "$WORK/diff.$_name" | awk '{print $2, $3, $4, $5}')
	echo "$_sum"
}

# ---------------- main ----------------
if [ ! -r "$SUBS_LIST" ]; then
	echo "sub-sync: $SUBS_LIST недоступен"
	logline "ОШИБКА: $SUBS_LIST недоступен"
	exit 20
fi

NEWALL="$WORK/new.all"
: > "$NEWALL"
OK_SUBS=""
FAIL_SUBS=""
SHRINK_FAILS=""

while IFS='|' read -r _sname _surl; do
	_sname=$(printf '%s' "$_sname" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
	_surl=$(printf '%s' "$_surl" | tr -d '\r')
	case "$_sname" in "" | "#"*) continue ;; esac
	[ -z "$_surl" ] && continue
	if sub_process "$_sname" "$_surl"; then
		# Shrink guard: a provider that suddenly lists less than half of its known nodes
		# (>= 4 before) is treated as an incomplete answer, not as a mass removal.
		_old_n=0
		[ -f "$STATE" ] && _old_n=$(awk -v n="$_sname" -F"|" '$1==n' "$STATE" | wc -l | tr -d ' ')
		_new_n=$(wc -l < "$WORK/new.$_sname" | tr -d ' ')
		if [ "$_old_n" -ge 4 ] && [ $((_new_n * 2)) -lt "$_old_n" ]; then
			logline "$_sname: подозрительно мало нод ($_new_n при было $_old_n) — ответ считаю неполным"
			FAIL_SUBS="$FAIL_SUBS $_sname"
			SHRINK_FAILS="$SHRINK_FAILS $_sname"
			continue
		fi
		cat "$WORK/new.$_sname" >> "$NEWALL"
		OK_SUBS="$OK_SUBS $_sname"
	else
		FAIL_SUBS="$FAIL_SUBS $_sname"
	fi
done < "$SUBS_LIST"

OK_SUBS=${OK_SUBS# }
FAIL_SUBS=${FAIL_SUBS# }

if [ -z "$OK_SUBS" ] && [ -z "$FAIL_SUBS" ]; then
	echo "sub-sync: subs.list пуст"
	logline "ОШИБКА: subs.list пуст"
	exit 20
fi

echo "=== sub-sync [$MODE] ok:${OK_SUBS:- —} fail:${FAIL_SUBS:- нет} ==="

TOTAL_N=0
TOTAL_C=0
TOTAL_G=0
_was() { # old node count for sub
	if [ -f "$STATE" ]; then
		awk -v n="$1" -F"|" "\$1==n" "$STATE" | wc -l | tr -d " "
	else
		echo 0
	fi
}

for _name in $OK_SUBS; do
	_counts=$(diff_one "$_name")
	_n=$(printf '%s' "$_counts" | awk '{print $1}')
	_c=$(printf '%s' "$_counts" | awk '{print $2}')
	_g=$(printf '%s' "$_counts" | awk '{print $3}')
	_s=$(printf '%s' "$_counts" | awk '{print $4}')
	TOTAL_N=$((TOTAL_N + _n))
	TOTAL_C=$((TOTAL_C + _c))
	TOTAL_G=$((TOTAL_G + _g))
	_cnt=$(wc -l < "$WORK/new.$_name" | tr -d " ")
	_was_n=$(_was "$_name")
	echo "$_name: $_cnt нод (was $_was_n): +$_n NEW, $_c CHANGED, $_g GONE"
	grep -v "^SUMMARY" "$WORK/diff.$_name" | while IFS= read -r _d; do
		[ -n "$_d" ] && echo "  $_d"
	done
	logline "$_name: $_cnt нод (was $_was_n): +$_n NEW, $_c CHANGED, $_g GONE"
done

for _name in $FAIL_SUBS; do
	_was_n=$(_was "$_name")
	case " $SHRINK_FAILS " in
	*" $_name "*) echo "$_name: НЕПОЛНЫЙ ОТВЕТ (мало нод) — старые $_was_n нод сохранены без изменений" ;;
	*) echo "$_name: ОШИБКА ЗАГРУЗКИ — старые $_was_n нод сохранены без изменений" ;;
	esac
	logline "$_name: ОШИБКА — $_was_n нод сохранены, пропуск обновления"
done

echo "ИТОГ: $TOTAL_N NEW, $TOTAL_C CHANGED, $TOTAL_G GONE"

RC=0
if [ -n "$FAIL_SUBS" ]; then
	RC=20
elif [ "$TOTAL_N" -gt 0 ] || [ "$TOTAL_C" -gt 0 ] || [ "$TOTAL_G" -gt 0 ]; then
	RC=10
fi

if [ "$MODE" = "apply" ]; then
	if [ -n "$FAIL_SUBS" ] && [ -z "$OK_SUBS" ]; then
		echo "apply: все подписки недоступны — состояние НЕ тронуто"
		exit 20
	fi
	if [ "$TOTAL_N" -eq 0 ] && [ "$TOTAL_C" -eq 0 ] && [ "$TOTAL_G" -eq 0 ] && [ -f "$STATE" ]; then
		echo "без изменений"
	else
		_TMP="$WORK/state.tmp"
		: > "$_TMP"
		cat "$NEWALL" >> "$_TMP"
		for _name in $FAIL_SUBS; do
			if [ -f "$STATE" ]; then
				awk -v n="$_name" -F"|" "\$1==n" "$STATE" >> "$_TMP"
			fi
		done
		STATE_TMP=$(mktemp "$STATE.XXXXXX") || exit 20
		sort -u "$_TMP" > "$STATE_TMP" && chmod 600 "$STATE_TMP" && mv "$STATE_TMP" "$STATE" || exit 20
		STATE_TMP=
		echo "state записан: $STATE ($(wc -l < "$STATE" | tr -d ' ') нод)"
	fi
	# Key rotation runs after the inventory and only for providers fetched completely.
	if ! run_rotate; then
		logline "ротация ключей не завершилась успешно (см. [ROTATE] в журнале)"
		[ "$RC" -lt 20 ] && RC=30
	fi
fi

exit "$RC"
