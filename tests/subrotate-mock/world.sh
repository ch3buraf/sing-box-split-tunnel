#!/bin/sh
# world.sh — test oracle for test-sub-rotate.sh: "what the running processes see".
# Called on every (mock) restart. Reads the CURRENT live configs, independently extracts
# per tag the secret/address/REALITY key and compares them with $MOCK_T/truth
# (lines tag|secret|addr|pbk = the combination the provider's server accepts).
# Writes $MOCK_T/alive (tags that pass traffic) and appends to $MOCK_T/restarts.
# Usage: world.sh <sb|xr|init>
T=${MOCK_T:?}
[ "$1" = init ] || echo "$1" >> "$T/restarts"
awk -f "$MOCK_FLAT" "$SR_CONF" > "$T/w.conf.flat" || exit 1
awk -f "$MOCK_FLAT" "$SR_XB" > "$T/w.xb.flat" || exit 1
awk -F'\t' '
FILENAME == ARGV[1] { split($0, L, "|"); TR[L[1]] = L[2] "|" L[3] "|" L[4]; next }
{
	n = split($1, P, "/"); if (P[1] != "outbounds") next
	k = (FILENAME == ARGV[2] ? "sb" : "xr") SUBSEP P[2]
	r = substr($1, length(P[1] "/" P[2] "/") + 1)
	if (r == "tag") TAG[k] = $6
	if (r == "type") TY[k] = $6
	if (r == "uuid" || r == "password" || r == "settings/vnext/0/users/0/id") SEC[k] = $6
	if (r == "server" || r == "settings/vnext/0/address") AD[k] = $6
	if (r == "tls/reality/public_key" || r == "streamSettings/realitySettings/publicKey") PK[k] = $6
}
END {
	for (k in TAG) { split(k, Z, SUBSEP); if (Z[1] == "xr") XR[TAG[k]] = SEC[k] "|" AD[k] "|" PK[k] }
	for (k in TAG) {
		split(k, Z, SUBSEP); if (Z[1] != "sb") continue
		t = TAG[k]
		v = (TY[k] == "socks") ? XR[t] : SEC[k] "|" AD[k] "|" PK[k]
		if ((t in TR) && TR[t] == v) print t
	}
}' "$T/truth" "$T/w.conf.flat" "$T/w.xb.flat" > "$T/alive"
# global path: alive unless the test asked to break it once the config changed
if [ -f "$T/break_global_on_change" ] && ! cmp -s "$SR_CONF" "$T/conf.orig"; then :; else echo proxy >> "$T/alive"; fi
exit 0
