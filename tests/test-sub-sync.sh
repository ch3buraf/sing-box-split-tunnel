#!/usr/bin/env bash
# test-sub-sync.sh — PC-side test suite for sub-sync.sh (Git Bash / busybox-compatible).
# Sandbox: /tmp/subsync-test, mock curl in tests/subsync-mock/bin.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"   # корень репо
MOCKBIN="$ROOT/tests/subsync-mock/bin"
T=/tmp/subsync-test
FIX="$T/fix"

ok=0
fail=0
t() { # <name> <expected> <actual>
	if [ "$2" = "$3" ]; then
		ok=$((ok + 1))
	else
		fail=$((fail + 1))
		echo "FAIL $1: expected [$2] got [$3]"
	fi
}

run() { # run <mode>; extra env vars are inherited from caller
	MOCK_FIXDIR="$FIX" MOCK_REQLOG="$T/req.log" \
		SUBSYNC_TEST=1 SUBSYNC_T="$T" SUBSYNC_WAN=192.0.2.1 \
		SUBSYNC_ROTATE_HOOK="$T/sub-rotate-hook" SUBSYNC_HOOK_LOG="$T/hook.log" \
		PATH="$MOCKBIN:$PATH" \
		sh "$ROOT/jeton/sub-sync.sh" "$1" 2>"$T/stderr.txt"
}

# ---------- setup ----------
rm -rf "$T"
mkdir -p "$T" "$FIX"
printf 'hwid0123456789abcdef0123456789ab\n' > "$T/hwid"
# Mock rotator (contract: sub-rotate.sh apply <dir with raw.<provider>>): logs the call and
# the provider files it got, keeps a copy of the raw files, fails on MOCK_HOOK_FAIL=1.
printf '%s\n' '#!/bin/sh' '[ "$#" -eq 2 ] && [ "$1" = apply ] && [ -d "$2" ] || exit 2' \
	'printf "call|%s\n" "$(cd "$2" && ls | tr "\n" " ")" >> "$SUBSYNC_HOOK_LOG"' \
	'rm -rf "$SUBSYNC_HOOK_LOG.raw"; cp -r "$2" "$SUBSYNC_HOOK_LOG.raw"' \
	'echo "mock-rotate: ok"' \
	'[ "${MOCK_HOOK_FAIL:-0}" != 1 ]' > "$T/sub-rotate-hook"
chmod 700 "$T/sub-rotate-hook"
: > "$T/subhub.log"
cat > "$T/subs.list" <<'EOF'
provb|https://cdn.provider.invalid/sub/provb-token
provc|https://sub.provider.invalid/provc-token
prova|https://provider.invalid/subs/prova-token
EOF

# ---- fixtures: provb (happ = JSON array of 2 configs; plain = text links) ----
cat > "$FIX/provb.happ" <<'EOF'
[{"remarks":"Германия #1","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1","port":443,"users":[{"id":"aaaa1111-1111-1111-1111-111111111111","flow":"xtls-rprx-vision","encryption":"none","level":0}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":false,"fingerprint":"firefox","serverName":"de.example.com","publicKey":"JKKKKKKK111122223333444455556666","shortId":"12ab","spiderX":""}},"tag":"p1"},{"protocol":"vless","settings":{"vnext":[{"address":"2.2.2.2","port":443,"users":[{"id":"bbbb2222-2222-2222-2222-222222222222","flow":"xtls-rprx-vision","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"fingerprint":"firefox","serverName":"de2.example.com","publicKey":"NNNNNNNN888877776666555544443333","shortId":"cd34"}},"tag":"p2"}],"routing":{}},{"remarks":"Нидерланды","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"3.3.3.3","port":443,"users":[{"id":"cccc3333-3333-3333-3333-333333333333","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"fingerprint":"firefox","serverName":"nl.example.com","publicKey":"OOOOOOOO111122223333444455556666","shortId":"ef56"}},"tag":"p3"},{"protocol":"trojan","settings":{"servers":[{"address":"4.4.4.4","port":443,"password":"pwprovb"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"nl2.example.com","fingerprint":"firefox","alpn":["h2","http/1.1"]}},"tag":"p4"},{"protocol":"freedom","settings":{},"tag":"direct"}]}]
EOF
cat > "$FIX/provb.plain" <<'EOF'
vless://aaaa1111-1111-1111-1111-111111111111@1.1.1.1:443?type=tcp&security=reality&sni=de.example.com&fp=firefox&pbk=JKKKKKKK111122223333444455556666&sid=12ab&flow=xtls-rprx-vision#DE-link
vless://eeee5555-5555-5555-5555-555555555555@6.6.6.6:443?security=reality&sni=de3.example.com&pbk=PPPPPPPP12345678&sid=9900#DE3
vless://ffff6666-6666-6666-6666-666666666666@0.0.0.0:443?security=reality&sni=x.example.com&pbk=QQQQQQQQ&sid=01#App not supported
EOF

# ---- fixtures: provc (happ = JSON object; plain = base64) ----
cat > "$FIX/provc.happ" <<'EOF'
{"remarks":"Турция","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"198.51.100.36","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision","encryption":"none","level":0}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":false,"fingerprint":"firefox","serverName":"www.gstatic.com","publicKey":"AAAAAAAAbbbbCCCCddddEEEEFFFF1111","shortId":"abcdef12","spiderX":""}},"tag":"proxy"},{"protocol":"trojan","settings":{"servers":[{"address":"5.5.5.5","port":443,"password":"passw0rdTROJAN"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"cdn.example.com","fingerprint":"firefox","alpn":["h2","http/1.1"]}},"tag":"proxy2"},{"protocol":"hysteria","settings":{"up_mbps":50},"streamSettings":{"network":"udp","security":"none"},"tag":"hy"},{"protocol":"freedom","settings":{},"tag":"direct"},{"protocol":"blackhole","settings":{},"tag":"block"}]}
EOF
cat > "$FIX/provc.src" <<'EOF'
vless://99999999-8888-7777-6666-555555555555@7.7.7.7:443?type=ws&security=tls&sni=ws.example.com&host=ws.example.com&path=%2Fws#Польша-WS
vless://12121212-3434-5656-7878-909090909090@0.0.0.0:443?security=reality&pbk=ZZZZZZZZ11112222&sid=01#Достигнут лимит устройств
trojan://passw0rdTROJAN@5.5.5.5:443?security=tls&sni=cdn.example.com#Польша
EOF
base64 -w 76 "$FIX/provc.src" > "$FIX/provc.plain"

# ---- fixtures: prova (happ = JSON object 1 vless tls; plain = text trojans) ----
cat > "$FIX/prova.happ" <<'EOF'
{"remarks":"Британия","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"9.9.9.9","port":443,"users":[{"id":"bbbb9999-9999-9999-9999-999999999999","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"b3.example.com","fingerprint":"chrome","alpn":["h2","http/1.1"]}},"tag":"p1"},{"protocol":"freedom","settings":{},"tag":"direct"}]}
EOF
cat > "$FIX/prova.plain" <<'EOF'
trojan://pwprova1@7.7.7.9:443?security=tls&sni=b1.example.com#Б1
trojan://pwprova2@8.8.8.8:8443?security=tls&sni=b2.example.com#Б2
EOF

STATE="$T/sub-sync.state"


# ---------- O. syntax ----------
t "O sh -n clean" 0 "$(sh -n "$ROOT/jeton/sub-sync.sh" >/dev/null 2>&1; echo $?)"

# ---------- G. first run: all NEW, rc 10, state 600 ----------
out=$(run apply)
rc=$?
t "G rc=10" 10 "$rc"
t "G state exists" 0 "$([ -f "$STATE" ]; echo $?)"
case "$(uname -s)" in
	MINGW* | MSYS* | CYGWIN*) t "G state permissions are POSIX-only" 1 1 ;;
	*) t "G state perms 600" 600 "$(stat -c '%a' "$STATE")" ;;
esac
t "G state 11 nodes" 11 "$(wc -l < "$STATE" | tr -d ' ')"
t "G 11 NEW" 1 "$(printf '%s' "$out" | grep -c 'ИТОГ: 11 NEW, 0 CHANGED, 0 GONE')"
t "G provb=5" 1 "$(printf '%s' "$out" | grep -c '^provb: 5 нод (was 0): +5 NEW, 0 CHANGED, 0 GONE')"
t "G provc=3" 1 "$(printf '%s' "$out" | grep -c '^provc: 3 нод (was 0): +3 NEW, 0 CHANGED, 0 GONE')"
t "G prova=3" 1 "$(printf '%s' "$out" | grep -c '^prova: 3 нод (was 0): +3 NEW, 0 CHANGED, 0 GONE')"
case "$(uname -s)" in
	MINGW* | MSYS* | CYGWIN*) t "G router log check is POSIX-only" 1 1 ;;
	*) t "G log written" 0 "$(grep -q '^\[SUBSYNC\] provb: 5 нод' "$T/subhub.log"; echo $?)" ;;
esac

# ---------- A. base64 form parsed ----------
t "A ws node present" 1 "$(grep -c '^provc|Польша-WS|vless-tls-ws|7\.7\.7\.7|443|ws\.example\.com|' "$STATE")"
# ---------- B. plain-text links ----------
t "B trojan b1" 1 "$(grep -c '^prova|Б1|trojan-tls|7\.7\.7\.9|443|b1\.example\.com|||' "$STATE")"
# ---------- C. JSON object: reality + trojan kept, hysteria/freedom/blackhole dropped ----------
t "C vless reality" 1 "$(grep -c '^provc|Турция|vless-reality|198\.51\.100\.36|443|www\.gstatic\.com|AAAAAAAA|abcdef12|' "$STATE")"
t "C trojan tls" 1 "$(grep -c '^provc|Турция|trojan-tls|5\.5\.5\.5|443|cdn\.example\.com|||' "$STATE")"
t "C no hysteria" 0 "$(grep -ci 'hysteria' "$STATE")"
# ---------- D. JSON array: per-config remarks as names ----------
t "D name Германия" 2 "$(grep -c '^provb|Германия #1|' "$STATE")"
t "D name Нидерланды" 2 "$(grep -c '^provb|Нидерланды|' "$STATE")"
# ---------- E. two-UA merge counts ----------
t "E provb merged 5" 5 "$(grep -c '^provb|' "$STATE")"
t "E provc merged 3" 3 "$(grep -c '^provc|' "$STATE")"
t "E prova merged 3" 3 "$(grep -c '^prova|' "$STATE")"
t "E dedup trojan 5.5.5.5 once" 1 "$(grep -c '5\.5\.5\.5' "$STATE")"
t "E dedup 1.1.1.1 once" 1 "$(grep -c '^provb|.*|1\.1\.1\.1|' "$STATE")"
# ---------- F. 0.0.0.0 filtered ----------
t "F no 0.0.0.0" 0 "$(grep -c '|0\.0\.0\.0|' "$STATE")"

# ---------- M. no plaintext secrets ----------
for s in "aaaa1111-1111-1111" "bbbb9999-9999" "passw0rdTROJAN" "pwprova1" "99999999-8888"; do
	t "M no secret $s" 0 "$(grep -c "$s" "$STATE" "$T/subhub.log" | awk -F: '{s+=$2} END{print s+0}')"
done

# ---------- H. second identical run: no changes, rc 0 ----------
out=$(run apply)
rc=$?
t "H rc=0" 0 "$rc"
t "H без изменений" 1 "$(printf '%s' "$out" | grep -c 'без изменений')"
out=$(run report)
rc=$?
t "H report no-change rc=0" 0 "$rc"

# ---------- N. exactly 2 requests per sub, different UA ----------
: > "$T/req.log"
run report > /dev/null
for s in provb provc prova; do
	t "N $s plain UA" 1 "$(grep -c "^$s|v2rayNG/1.9.5$" "$T/req.log")"
	t "N $s happ UA" 1 "$(grep -c "^$s|Happ/3.13.0$" "$T/req.log")"
done
t "N total 6 requests" 6 "$(wc -l < "$T/req.log" | tr -d ' ')"

# ---------- I. one uuid changed -> exactly 1 CHANGED ----------
sed -i 's/aaaa1111-1111-1111-1111-111111111111/aaaa1111-2222-3333-4444-999999999999/' "$FIX/provb.happ"
out=$(run apply)
rc=$?
t "I rc=10" 10 "$rc"
t "I 1 CHANGED" 1 "$(printf '%s' "$out" | grep -c 'ИТОГ: 0 NEW, 1 CHANGED, 0 GONE')"
t "I provb count 5" 1 "$(printf '%s' "$out" | grep -c '^provb: 5 нод (was 5): +0 NEW, 1 CHANGED, 0 GONE')"
t "I state updated" 1 "$(grep -c '^provb|Германия #1|vless-reality|1\.1\.1\.1|443|de\.example\.com|JKKKKKKK|12ab|' "$STATE")"

# ---------- J. one node removed -> exactly 1 GONE ----------
cat > "$FIX/prova.happ" <<'EOF'
{"remarks":"none","outbounds":[{"protocol":"freedom","settings":{},"tag":"direct"}]}
EOF
out=$(run apply)
rc=$?
t "J rc=10" 10 "$rc"
t "J 1 GONE" 1 "$(printf '%s' "$out" | grep -c 'ИТОГ: 0 NEW, 0 CHANGED, 1 GONE')"
t "J prova count 2" 1 "$(printf '%s' "$out" | grep -c '^prova: 2 нод (was 3): +0 NEW, 0 CHANGED, 1 GONE')"
t "J 9.9.9.9 gone" 0 "$(grep -c '9\.9\.9\.9' "$STATE")"

# ---------- K. one sub timeout -> rc 20, its old data preserved, others update ----------
MD5_BEFORE=$(md5sum "$STATE" | cut -d' ' -f1)
out=$(MOCK_FAIL_provb=1 run apply)
rc=$?
t "K rc=20" 20 "$rc"
t "K provb 5 lines kept" 5 "$(grep -c '^provb|' "$STATE")"
t "K provb line intact" 1 "$(grep -c '^provb|Германия #1|vless-reality|1\.1\.1\.1|443|de\.example\.com|JKKKKKKK|12ab|' "$STATE")"
t "K provc intact" 3 "$(grep -c '^provc|' "$STATE")"

# ---------- L. all subs timeout -> rc 20, state untouched ----------
MD5_BEFORE=$(md5sum "$STATE" | cut -d' ' -f1)
out=$(MOCK_FAIL_provb=1 MOCK_FAIL_provc=1 MOCK_FAIL_prova=1 run apply)
rc=$?
t "L rc=20" 20 "$rc"
t "L state unchanged" "$MD5_BEFORE" "$(md5sum "$STATE" | cut -d' ' -f1)"
t "L msg" 1 "$(printf '%s' "$out" | grep -c 'состояние НЕ тронуто')"

# ---------- extra: happ request returns empty -> rc 20, old data kept ----------
out=$(MOCK_HAPP_EMPTY_provc=1 run apply)
rc=$?
t "X happ-empty rc=20" 20 "$rc"
t "X provc kept" 3 "$(grep -c '^provc|' "$STATE")"

# ---------- rotator: ONE call per apply run with raw files of the providers fetched OK ----------
: > "$T/hook.log"
out=$(run report)
t "report skips rotator" 0 "$(wc -l < "$T/hook.log" | tr -d ' ')"
out=$(run apply)
t "apply calls rotator once" 1 "$(wc -l < "$T/hook.log" | tr -d ' ')"
t "rotator gets all three providers" "call|raw.prova raw.provb raw.provc " "$(cat "$T/hook.log")"
t "rotator output relayed" 1 "$(printf '%s' "$out" | grep -c 'mock-rotate: ok')"
t "raw keeps full REALITY key" 1 "$(grep -c '|JKKKKKKK111122223333444455556666|' "$T/hook.log.raw/raw.provb")"
t "raw keeps the secret" 1 "$(grep -c '|1\.1\.1\.1|443|.*|aaaa1111-[0-9a-f-]\{27\}$' "$T/hook.log.raw/raw.provb")"
t "state keeps pbk8 only" 0 "$(grep -c 'JKKKKKKK1111' "$STATE")"
t "state has no secret" 0 "$(grep -c 'aaaa1111-\|pwprovb\|pwprova' "$STATE")"
t "raw files removed after run" 0 "$(ls -d "$T"/sub-sync.?????? 2>/dev/null | wc -l | tr -d ' ')"
: > "$T/hook.log"
out=$(MOCK_FAIL_provb=1 run apply)
t "failed provider is not passed to rotator" "call|raw.prova raw.provc " "$(cat "$T/hook.log")"

# ---------- rotator failure: inventory still written, rc 30 ----------
cp "$STATE" "$T/state.before-hook-failure"
: > "$T/hook.log"
out=$(MOCK_HOOK_FAIL=1 run apply)
rc=$?
t "rotator failure rc=30" 30 "$rc"
t "rotator failure keeps inventory intact" 0 "$(cmp -s "$T/state.before-hook-failure" "$STATE"; echo $?)"
t "rotator failure logged" 1 "$(grep -c 'ротация ключей не завершилась' "$T/subhub.log" | awk '{print ($1>0)}')"
rm "$T/sub-rotate-hook.off" 2>/dev/null
mv "$T/sub-rotate-hook" "$T/sub-rotate-hook.off"
out=$(run apply)
t "missing rotator rc=30" 30 "$?"
t "missing rotator reported" 1 "$(printf '%s' "$out" | grep -c 'sub-rotate недоступен')"
mv "$T/sub-rotate-hook.off" "$T/sub-rotate-hook"

# ---------- shrink guard: provider suddenly lists < half of known nodes ----------
cp "$STATE" "$T/state.before-shrink"
cp "$FIX/provb.happ" "$FIX/provb.full"; cp "$FIX/provb.plain" "$FIX/provb.fullp"
printf '%s\n' '{"remarks":"x","outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"4.4.4.4","port":443,"password":"pwprovb"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"nl2.example.com"}},"tag":"p4"}]}' > "$FIX/provb.happ"
printf '%s\n' 'trojan://pwprovb@4.4.4.4:443?security=tls&sni=nl2.example.com#x' > "$FIX/provb.plain"
: > "$T/hook.log"
out=$(run apply)
t "shrink guard rc=20" 20 "$?"
t "shrink guard keeps provb rows" "$(grep -c '^provb|' "$T/state.before-shrink")" "$(grep -c '^provb|' "$STATE")"
t "shrink guard reported" 1 "$(printf '%s' "$out" | grep -c 'НЕПОЛНЫЙ ОТВЕТ')"
t "shrunk provider not rotated" "call|raw.prova raw.provc " "$(cat "$T/hook.log")"
mv "$FIX/provb.full" "$FIX/provb.happ"; mv "$FIX/provb.fullp" "$FIX/provb.plain"

# ---------- idempotency after failures: normal apply -> rc 0 ----------
out=$(run apply)
rc=$?
t "idem rc=0" 0 "$rc"

MD5_BEFORE=$(md5sum "$STATE" | cut -d' ' -f1)
cp "$FIX/provb.happ" "$FIX/provb.valid"
sed 's/]$//' "$FIX/provb.valid" > "$FIX/provb.happ"
out=$(run apply)
t "truncated JSON with valid plain response" 20 "$?"
t "truncated JSON preserves snapshot" "$MD5_BEFORE" "$(md5sum "$STATE" | cut -d' ' -f1)"
mv "$FIX/provb.valid" "$FIX/provb.happ"
rm "$STATE"
out=$(MOCK_FAIL_provb=1 run apply)
t "cold start with one unavailable subscription" 20 "$?"
t "cold start retains healthy subscriptions" 5 "$(wc -l < "$STATE" | tr -d ' ')"

printf '%s\n' 'vless://test-credential@7.7.7.9:443?security=tls&sni=b1.example.com#Б1' >> "$FIX/prova.plain"
out=$(run apply)
t "distinct protocols at same endpoint" 2 "$(grep -c '^prova|Б1|' "$STATE")"
out=$(run report)
t "distinct protocols stable on second run" 0 "$?"

echo
echo "═══ ИТОГ: ok=$ok fail=$fail ═══"
exit $((fail > 0))
