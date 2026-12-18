#!/bin/sh
# test-sub-rotate.sh — scenarios for sub-rotate.sh on synthetic copies (POSIX sh: runs in
# Git Bash on the PC and in busybox on the router). No network, no real configs, no secrets.
# The oracle tests/subrotate-mock/world.sh decides which keys "work" from $T/truth.
# Run on the router: SR_ROOT=/tmp/srtest sh test-sub-rotate.sh  (ROOT = dir with the files)
ROOT=${SR_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}   # корень репо
MOCK="$ROOT/tests/subrotate-mock"
FIX="$MOCK/fix"
T=${SR_T:-/tmp/subrotate-test}
ok=0
fail=0
t() { # <name> <expected> <actual>
	if [ "$2" = "$3" ]; then ok=$((ok + 1)); else fail=$((fail + 1)); echo "FAIL $1: expected [$2] got [$3]"; fi
}
UUID_PR=11111111-1111-4111-8111-111111111111
UUID_NL=22222222-2222-4222-8222-222222222222
UUID_J=44444444-4444-4444-8444-444444444444
NEW_PR=aaaaaaaa-1111-4111-8111-111111111111
NEW_NL=bbbbbbbb-2222-4222-8222-222222222222
PK_A=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
PK_B=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
PK_C=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC
PK_D=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD
PK_E=EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE
PK_F=FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
PK_G=GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG
PK_N=NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN

setup() { # fresh live copies, raw = exact match, all keys working
	rm -rf "$T"; mkdir -p "$T/live" "$T/raw"
	cp "$FIX/config.json" "$FIX/xray-bridge.json" "$T/live/"
	cp "$FIX"/raw.* "$T/raw/"
	cp "$T/live/config.json" "$T/conf.orig"; cp "$T/live/xray-bridge.json" "$T/xb.orig"
	: > "$T/api_up"; : > "$T/restarts"; : > "$T/log"; : > "$T/checks"
	cat > "$T/truth" <<EOF
pay-provc2-FI|$UUID_PR|fi.provc.example|$PK_A
pay-provc2-SE|$UUID_PR|se.provc.example|$PK_B
pay-provc2-PL|$UUID_PR|pl.provc.example|$PK_C
pay-provb-tr|oldTrojanPw1|198.51.100.7|
pay-prova-NL|$UUID_NL|nl.prova.example|$PK_D
pay-prova-SE|33333333-3333-4333-8333-333333333333|se.prova.example|$PK_E
pay-provb-2|$UUID_J|198.51.100.120|$PK_F
pay-provb-3|$UUID_J|198.51.100.106|$PK_G
EOF
	env_run sh "$MOCK/world.sh" init
	: > "$T/restarts"
}
env_run() {
	SR_TEST=1 SR_CONF="$T/live/config.json" SR_XB="$T/live/xray-bridge.json" SR_LEDGER="$T/live/ledger" \
		SR_LOG="$T/log" SR_LOCK="$T/lock" SR_FLAT="$ROOT/jeton/jsonflat.awk" SR_SB_BIN="$MOCK/bin/sing-box" \
		SR_XRAY_BIN="$MOCK/bin/xray" SR_SLEEP=0 SR_TMP="$T" \
		SR_SB_RESTART="sh $MOCK/world.sh sb" SR_XRAY_RESTART="sh $MOCK/world.sh xr" \
		MOCK_T="$T" MOCK_FLAT="$ROOT/jeton/jsonflat.awk" PATH="$MOCK/bin:$PATH" "$@"
}
rot() { env_run sh "$ROOT/jeton/sub-rotate.sh" "$@" "$T/raw" > "$T/out" 2>&1; echo $? > "$T/rc"; }
rc() { cat "$T/rc"; }
same_conf() { cmp -s "$T/live/config.json" "$T/conf.orig" && echo same || echo changed; }
same_xb() { cmp -s "$T/live/xray-bridge.json" "$T/xb.orig" && echo same || echo changed; }
restarts() { tr '\n' ' ' < "$T/restarts" | sed 's/ $//'; }
ledger() { awk -F'|' -v K="$1" '$2 == K {print $3}' "$T/live/ledger" 2>/dev/null; }
leaf() { awk -f "$ROOT/jeton/jsonflat.awk" "$1" | awk -F'\t' -v P="$2" '$1 == P {print $6}'; }
subst() { # file old new (literal: only . escaped — in BRE a bare | is literal, \| is not; no '#' in data)
	_o=$(printf '%s' "$2" | sed 's/[.]/\\&/g')
	cp "$1" "$T/subst.before"
	sed -i "s#$_o#$3#g" "$1"
	# a substitution that silently changes nothing makes a scenario test the wrong thing
	if cmp -s "$1" "$T/subst.before"; then fail=$((fail + 1)); echo "FAIL subst no-op: [$2] in $1"; fi
}
changed_lines() { # busybox has no diff: count differing lines (+ line-count mismatch)
	awk 'FNR == NR { a[FNR] = $0; n = FNR; next } { m = FNR; if (a[FNR] != $0) c++ } END { if (n != m) c += 1000; print c + 0 }' "$1" "$2"
}
no_secret_leak() { # secrets must not appear in stdout or log
	cat "$T/out" "$T/log" | grep -c -e "$NEW_PR" -e "$NEW_NL" -e "$UUID_PR" -e "$UUID_NL" -e "$UUID_J" -e oldTrojanPw1 -e newTrojanPw2
}

# ---- 1. nothing changed: no restart, files byte-identical, ledger written ----
setup
rot apply
t "1 rc" 0 "$(rc)"
t "1 conf untouched" same "$(same_conf)"
t "1 xb untouched" same "$(same_xb)"
t "1 no restarts" "" "$(restarts)"
t "1 ledger ok" ok "$(ledger pay-provc2-FI@sb)"
t "1 ledger ok xr" ok "$(ledger pay-prova-NL@xr)"
t "1 free node unmanaged" "" "$(ledger free-x-DE@sb)"
t "1 summary" 1 "$(grep -c 'совпадают 8, к ротации 0' "$T/out")"

# ---- 2. plan mode never touches anything ----
setup
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"
rot plan
t "2 rc" 0 "$(rc)"
t "2 reports candidate" 1 "$(grep -c 'pay-prova-NL \[xray-мост\]: сменился секрет' "$T/out")"
t "2 conf untouched" same "$(same_conf)"
t "2 xb untouched" same "$(same_xb)"
t "2 no ledger" no "$([ -f "$T/live/ledger" ] && echo yes || echo no)"

# ---- 3. prova secret rotation on the Xray path: only xray restarted, verified ----
setup
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"
subst "$T/truth" "$UUID_NL" "$NEW_NL"           # provider: only the new key works now
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "3 rc" 0 "$(rc)"
t "3 xb new id" "$NEW_NL" "$(leaf "$T/live/xray-bridge.json" outbounds/1/settings/vnext/0/users/0/id)"
t "3 other bridge node kept" "33333333-3333-4333-8333-333333333333" "$(leaf "$T/live/xray-bridge.json" outbounds/2/settings/vnext/0/users/0/id)"
t "3 conf untouched" same "$(same_conf)"
t "3 only xray restarted" xr "$(restarts)"
t "3 ledger rotated" rotated "$(ledger pay-prova-NL@xr)"
t "3 generation bumped" 1 "$(awk -F'|' '$1 == "G" {print $2}' "$T/live/ledger")"
t "3 backup kept" same "$(cmp -s "$T/live/xray-bridge.json.rot-prev" "$T/xb.orig" && echo same)"
t "3 verified message" 1 "$(grep -c 'pay-prova-NL: секрет обновлён, трафик через ноду проверен' "$T/log")"
t "3 no secret leak" 0 "$(no_secret_leak)"
t "3 xray -test ran on candidate" 1 "$(grep -c '^xtest ' "$T/checks")"
t "3 only one line changed" 1 "$(changed_lines "$T/xb.orig" "$T/live/xray-bridge.json")"
t "3 no final newline added" no "$([ -z "$(tail -c 1 "$T/live/xray-bridge.json")" ] && echo yes || echo no)"
t "3 size delta = value delta only" "$(wc -c < "$T/xb.orig" | tr -d ' ')" "$(wc -c < "$T/live/xray-bridge.json" | tr -d ' ')"
# idempotent second run
cp "$T/live/xray-bridge.json" "$T/xb.after"; : > "$T/restarts"
rot apply
t "3b rerun rc" 0 "$(rc)"
t "3b rerun no restart" "" "$(restarts)"
t "3b rerun no change" same "$(cmp -s "$T/live/xray-bridge.json" "$T/xb.after" && echo same)"
t "3b ledger now plain ok" ok "$(ledger pay-prova-NL@xr)"
t "3b generation not bumped by a no-op" 1 "$(awk -F'|' '$1 == "G" {print $2}' "$T/live/ledger")"

# ---- 4. account-wide secret rotation (provc): 3 native nodes, one sing-box restart ----
setup
subst "$T/raw/raw.provc" "$UUID_PR" "$NEW_PR"
subst "$T/truth" "$UUID_PR" "$NEW_PR"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "4 rc" 0 "$(rc)"
t "4 FI" "$NEW_PR" "$(leaf "$T/live/config.json" outbounds/2/uuid)"
t "4 SE" "$NEW_PR" "$(leaf "$T/live/config.json" outbounds/3/uuid)"
t "4 PL" "$NEW_PR" "$(leaf "$T/live/config.json" outbounds/4/uuid)"
t "4 one sing-box restart" sb "$(restarts)"
t "4 xb untouched" same "$(same_xb)"
t "4 three lines changed" 3 "$(changed_lines "$T/conf.orig" "$T/live/config.json")"
t "4 sing-box check ran" 1 "$(grep -c '^check ' "$T/checks")"
t "4 no secret leak" 0 "$(no_secret_leak)"

# ---- 5. address change with the same secret (provb-2/3 case of 27.11) ----
setup
subst "$T/raw/raw.provb" "198.51.100.106" "198.51.100.109"
subst "$T/truth" "198.51.100.106" "198.51.100.109"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "5 rc" 0 "$(rc)"
t "5 provb-3 address" 198.51.100.109 "$(leaf "$T/live/xray-bridge.json" outbounds/4/settings/vnext/0/address)"
t "5 provb-2 kept" 198.51.100.120 "$(leaf "$T/live/xray-bridge.json" outbounds/3/settings/vnext/0/address)"
t "5 ledger" rotated "$(ledger pay-provb-3@xr)"

# ---- 6. REALITY key rotation: pbk and sid change together ----
setup
subst "$T/raw/raw.provc" "$PK_B|c3d4" "$PK_N|9999"
subst "$T/truth" "$PK_B" "$PK_N"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "6 rc" 0 "$(rc)"
t "6 pbk" "$PK_N" "$(leaf "$T/live/config.json" outbounds/3/tls/reality/public_key)"
t "6 sid" 9999 "$(leaf "$T/live/config.json" outbounds/3/tls/reality/short_id)"
t "6 uuid kept" "$UUID_PR" "$(leaf "$T/live/config.json" outbounds/3/uuid)"

# ---- 7. trojan password rotation ----
setup
subst "$T/raw/raw.provb" oldTrojanPw1 newTrojanPw2
subst "$T/truth" oldTrojanPw1 newTrojanPw2
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "7 rc" 0 "$(rc)"
t "7 password" newTrojanPw2 "$(leaf "$T/live/config.json" outbounds/5/password)"
t "7 no secret leak" 0 "$(no_secret_leak)"

# ---- 8. ambiguous: two distinct candidates differ only by the secret ----
setup
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"
grep 'nl.prova' "$T/raw/raw.prova" | sed "s/$NEW_NL/cccccccc-2222-4222-8222-222222222222/" >> "$T/raw/raw.prova"
rot apply
t "8 rc" 0 "$(rc)"
t "8 xb untouched" same "$(same_xb)"
t "8 ledger ambiguous" ambiguous "$(ledger pay-prova-NL@xr)"
t "8 reported" 1 "$(grep -c 'pay-prova-NL \[xray-мост\]: неоднозначно' "$T/out")"

# ---- 9. two groups changed at once (secret + address) = stale, untouched ----
setup
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"
subst "$T/raw/raw.prova" "|nl.prova.example|443" "|nl2.prova.example|443"
rot apply
t "9 rc" 0 "$(rc)"
t "9 untouched" same "$(same_xb)"
t "9 stale" stale "$(ledger pay-prova-NL@xr)"
t "9 no restart" "" "$(restarts)"
t "9 fixture really changed two groups" 1 "$(grep -c "nl2.prova.example|443|nl.prova.example|.*|$NEW_NL$" "$T/raw/raw.prova")"

# ---- 10. node missing from the subscription = stale ----
setup
grep -v 'se.prova' "$T/raw/raw.prova" > "$T/raw/x" && mv "$T/raw/x" "$T/raw/raw.prova"
rot apply
t "10 stale" stale "$(ledger pay-prova-SE@xr)"
t "10 others ok" ok "$(ledger pay-prova-NL@xr)"

# ---- 11. target already used verbatim by another managed node -> not a rotation ----
setup
# provb-style shared REALITY params: PL gets FI's sni/pbk/sid and an old address; PL is gone
# from the subscription. FI's exact tuple is then PL's only one-group neighbour (address):
# without the guard PL would be "rotated" into a duplicate of FI.
grep -v 'pl.provc' "$T/raw/raw.provc" > "$T/raw/x" && mv "$T/raw/x" "$T/raw/raw.provc"
sed -i 's/"server": "pl.provc.example"/"server": "fi-old.provc.example"/; s/"server_name": "pl.provc.example"/"server_name": "fi.provc.example"/' "$T/live/config.json"
sed -i "s/\"public_key\": \"$PK_C\"/\"public_key\": \"$PK_A\"/; s/\"short_id\": \"e5f6\"/\"short_id\": \"a1b2\"/" "$T/live/config.json"
cp "$T/live/config.json" "$T/conf.orig"
rot apply
t "11 rc" 0 "$(rc)"
t "11 no duplicate created" same "$(same_conf)"
t "11 PL stale" stale "$(ledger pay-provc2-PL@sb)"

# ---- 12. invalid new value (would break JSON) is refused ----
setup
subst "$T/raw/raw.prova" "$UUID_NL" 'bad"uuid'
rot apply
t "12 rc" 0 "$(rc)"
t "12 untouched" same "$(same_xb)"
t "12 invalid" invalid "$(ledger pay-prova-NL@xr)"

# ---- 13. sing-box check fails: rc 1, nothing written, no restart ----
setup
subst "$T/raw/raw.provc" "$UUID_PR" "$NEW_PR"
: > "$T/sb_check_fail"
rot apply
t "13 rc" 1 "$(rc)"
t "13 conf untouched" same "$(same_conf)"
t "13 no restart" "" "$(restarts)"
t "13 reason" 1 "$(grep -c 'ОТКАЗ до применения: sing-box check' "$T/out")"

# ---- 14. xray -test fails: rc 1, nothing written ----
setup
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"
: > "$T/xr_test_fail"
rot apply
t "14 rc" 1 "$(rc)"
t "14 xb untouched" same "$(same_xb)"
t "14 no restart" "" "$(restarts)"

# ---- 15. regression: old key worked, new key does not -> full rollback + 24h cooldown ----
setup
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"            # truth keeps the OLD key working
rot apply
t "15 rc" 1 "$(rc)"
t "15 xb restored byte-identical" same "$(same_xb)"
t "15 restart + rollback restart" "xr xr" "$(restarts)"
t "15 ledger failed" failed "$(ledger pay-prova-NL@xr)"
t "15 cooldown set" 1 "$(awk -F'|' -v N="$(date +%s)" '$2 == "pay-prova-NL@xr" {print ($5 > N + 80000)}' "$T/live/ledger")"
t "15 rollback verified" 1 "$(grep -c 'откат выполнен и проверен' "$T/log")"
: > "$T/restarts"
rot apply
t "15b cooldown respected" cooldown "$(ledger pay-prova-NL@xr)"
t "15b no restart in cooldown" "" "$(restarts)"
t "15b still old" same "$(same_xb)"
t "15b cooldown kept" 1 "$(awk -F'|' -v N="$(date +%s)" '$2 == "pay-prova-NL@xr" {print ($5 > N + 80000)}' "$T/live/ledger")"

# ---- 16. old key already dead, new key dead too -> keep new, status unverified ----
setup
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"
grep -v '^pay-prova-NL|' "$T/truth" > "$T/x" && mv "$T/x" "$T/truth"   # node is down entirely
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "16 rc" 0 "$(rc)"
t "16 new key kept" "$NEW_NL" "$(leaf "$T/live/xray-bridge.json" outbounds/1/settings/vnext/0/users/0/id)"
t "16 unverified" unverified "$(ledger pay-prova-NL@xr)"

# ---- 17. global path breaks after apply -> full rollback ----
setup
subst "$T/raw/raw.provc" "$UUID_PR" "$NEW_PR"
subst "$T/truth" "$UUID_PR" "$NEW_PR"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
: > "$T/break_global_on_change"
rot apply
t "17 rc" 1 "$(rc)"
t "17 conf restored" same "$(same_conf)"
t "17 ledger failed" failed "$(ledger pay-provc2-FI@sb)"
t "17 reason" 1 "$(grep -c 'ОТКАТ: основной путь' "$T/log")"

# ---- 18. clash_api down (sing-box 1.12 after reboot) -> deferred, untouched ----
setup
subst "$T/raw/raw.provc" "$UUID_PR" "$NEW_PR"
rm -f "$T/api_up"
rot apply
t "18 rc deferred" 5 "$(rc)"
t "18 untouched" same "$(same_conf)"

# ---- 19. governor holds a fresh lock -> deferred; a stale lock is taken over ----
setup
subst "$T/raw/raw.provc" "$UUID_PR" "$NEW_PR"
subst "$T/truth" "$UUID_PR" "$NEW_PR"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
mkdir "$T/lock"; date +%s > "$T/lock/ts"
rot apply
t "19 fresh lock deferred" 5 "$(rc)"
t "19 lock left to its owner" yes "$([ -d "$T/lock" ] && echo yes)"
echo $(($(date +%s) - 600)) > "$T/lock/ts"
rot apply
t "19 stale lock taken" 0 "$(rc)"
t "19 lock released" no "$([ -d "$T/lock" ] && echo yes || echo no)"
t "19 applied" "$NEW_PR" "$(leaf "$T/live/config.json" outbounds/2/uuid)"

# ---- 20. both paths in one transaction: xray restarted before sing-box ----
setup
subst "$T/raw/raw.provc" "$UUID_PR" "$NEW_PR"; subst "$T/truth" "$UUID_PR" "$NEW_PR"
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"; subst "$T/truth" "$UUID_NL" "$NEW_NL"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "20 rc" 0 "$(rc)"
t "20 order" "xr sb" "$(restarts)"
t "20 both rotated" "rotated rotated" "$(ledger pay-provc2-FI@sb) $(ledger pay-prova-NL@xr)"

# ---- 21. minified single-line config: several edits on one line (right-to-left splice) ----
setup
tr -d '\n' < "$FIX/config.json" | sed 's/  */ /g' > "$T/live/config.json"; echo >> "$T/live/config.json"
cp "$T/live/config.json" "$T/conf.orig"
subst "$T/raw/raw.provc" "$UUID_PR" "$NEW_PR"; subst "$T/truth" "$UUID_PR" "$NEW_PR"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "21 rc" 0 "$(rc)"
t "21 FI" "$NEW_PR" "$(leaf "$T/live/config.json" outbounds/2/uuid)"
t "21 PL" "$NEW_PR" "$(leaf "$T/live/config.json" outbounds/4/uuid)"
t "21 final newline kept" yes "$([ -z "$(tail -c 1 "$T/live/config.json")" ] && echo yes)"
t "21 free node intact" 99999999-9999-4999-8999-999999999999 "$(leaf "$T/live/config.json" outbounds/10/uuid)"

# ---- 22. status command ----
t "22 status lists tags" 1 "$(env_run sh "$ROOT/jeton/sub-rotate.sh" status | grep -c '^pay-provc2-FI@sb  *rotated')"

# ---- 23. usage errors ----
env_run sh "$ROOT/jeton/sub-rotate.sh" bogus > /dev/null 2>&1
t "23 bad mode" 2 "$?"
env_run sh "$ROOT/jeton/sub-rotate.sh" apply /nonexistent > /dev/null 2>&1
t "23 bad dir" 2 "$?"
t "23 no temp leftovers" 0 "$(ls -d "$T"/sub-rotate.* 2>/dev/null | wc -l | tr -d ' ')"

# ---- 24. 27.11 prova twice: native sing-box copy (-sb) + Xray bridge — one UUID change rotates both ----
setup
awk -v U="$UUID_NL" -v K="$PK_D" '
	{ print }
	prev ~ /"server_port": 10881/ && $0 ~ /^    },$/ {
		print "    {"; print "      \"type\": \"vless\","; print "      \"tag\": \"pay-prova-NL-sb\","
		print "      \"server\": \"nl.prova.example\","; print "      \"server_port\": 443,"
		print "      \"uuid\": \"" U "\","; print "      \"flow\": \"xtls-rprx-vision\","
		print "      \"tls\": {"; print "        \"enabled\": true,"; print "        \"server_name\": \"nl.prova.example\","
		print "        \"utls\": {"; print "          \"enabled\": true,"; print "          \"fingerprint\": \"firefox\""; print "        },"
		print "        \"reality\": {"; print "          \"enabled\": true,"; print "          \"public_key\": \"" K "\","
		print "          \"short_id\": \"0a0b\""; print "        }"; print "      }"; print "    },"
	}
	{ prev = $0 }' "$FIX/config.json" > "$T/live/config.json"
cp "$T/live/config.json" "$T/conf.orig"
t "24 fixture has the copy" 1 "$(grep -c '"tag": "pay-prova-NL-sb"' "$T/live/config.json")"
echo "pay-prova-NL-sb|$UUID_NL|nl.prova.example|$PK_D" >> "$T/truth"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "24 baseline both ok" "ok ok" "$(ledger pay-prova-NL-sb@sb) $(ledger pay-prova-NL@xr)"
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"
subst "$T/truth" "$UUID_NL" "$NEW_NL"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
rot apply
t "24 rc" 0 "$(rc)"
t "24 both rotated" "rotated rotated" "$(ledger pay-prova-NL-sb@sb) $(ledger pay-prova-NL@xr)"
t "24 xb new id" "$NEW_NL" "$(leaf "$T/live/xray-bridge.json" outbounds/1/settings/vnext/0/users/0/id)"
t "24 sb copy new id" 1 "$(grep -c "\"uuid\": \"$NEW_NL\"" "$T/live/config.json")"
t "24 restarts" "xr sb" "$(restarts)"
t "24 both verified" 2 "$(grep -c 'pay-prova-NL[-sb]*: секрет обновлён, трафик через ноду проверен' "$T/log")"
t "24 no secret leak" 0 "$(no_secret_leak)"

# ---- 25. журнал: удалённая из конфига нода провайдера ЭТОГО прогона выбрасывается (28.11: 11 «stale» висели
#          вечно после prune-nodes 27.11); запись провайдера, которого в прогоне нет, и не-pay-тег — сохраняются ----
setup
printf 'G|3|1\nT|pay-provc-OLD@sb|stale|1|0||\nT|pay-zzz-KEEP@sb|ok|1|0||\nT|weird-tag@sb|ok|1|0||\n' > "$T/live/ledger"
rot apply
t "25 rc" 0 "$(rc)"
t "25 удалённая нода выброшена" "" "$(ledger pay-provc-OLD@sb)"
t "25 чужой провайдер сохранён" ok "$(ledger pay-zzz-KEEP@sb)"
t "25 не-pay тег сохранён" ok "$(ledger weird-tag@sb)"
t "25 живые ноды на месте" ok "$(ledger pay-provc2-FI@sb)"
t "25 поколение сохранено" 3 "$(awk -F'|' '$1 == "G" {print $2}' "$T/live/ledger")"
# ---- 26. мало памяти: мост пропущен, основной конфиг sing-box всё равно ротирован ----
setup
subst "$T/raw/raw.provc" "$UUID_PR" "$NEW_PR"; subst "$T/truth" "$UUID_PR" "$NEW_PR"
subst "$T/raw/raw.prova" "$UUID_NL" "$NEW_NL"; subst "$T/truth" "$UUID_NL" "$NEW_NL"
env_run sh "$MOCK/world.sh" init; : > "$T/restarts"
SR_AVAIL_KB=20000 rot apply
t "26 rc" 0 "$(rc)"
t "26 sing-box ротирован" "$NEW_PR" "$(leaf "$T/live/config.json" outbounds/2/uuid)"
t "26 мост не тронут" same "$(same_xb)"
t "26 рестарт только sing-box" sb "$(restarts)"
t "26 леджер: sing-box ротирован" rotated "$(ledger pay-provc2-FI@sb)"
t "26 леджер: мост не помечен ротированным" no "$([ "$(ledger pay-prova-NL@xr)" = rotated ] && echo yes || echo no)"
t "26 причина в выводе" 1 "$(grep -c 'мало памяти для xray -test' "$T/out")"
t "26 xray -test не запускался" 0 "$(grep -c '^xtest ' "$T/checks")"
t "26 секрет не утёк" 0 "$(no_secret_leak)"
# при достаточной памяти тот же цикл доводит мост до конца
SR_AVAIL_KB=60000 rot apply
t "26b rc" 0 "$(rc)"
t "26b мост ротирован" rotated "$(ledger pay-prova-NL@xr)"

echo
echo "═══ ИТОГ: ok=$ok fail=$fail ═══"
exit $((fail > 0))
