#!/bin/sh
# /opt/etc/unpin-check.sh — советчик снятия ручного пина (v2, 19.11).
# v1 ЛГАЛ: пробные инстансы с DNS-петлёй хоронили живые ноды (TP2-US «мёртв» при 21 Мбит/с).
# v2 = истина через ГЛАВНЫЙ sing-box: clash_api GET /proxies/<tag>/delay (реальный urltest
# через боевую машину). Вызывается ватчдогом при /tmp/api-pin.man.
# Delay measures reachability only. It cannot certify ChatGPT or OpenAI.

CONF=/etc/sing-box/config.json
LOG=/opt/var/log/subhub/subhub.log
API="http://127.0.0.1:9090"

ts() { date '+%F %T'; }
log() { printf '%s [POOL] %s\n' "$(ts)" "$*" >> "$LOG"; }

pool_now() {
  awk '/"type": "urltest"/{f=1} f && /"outbounds": \[/{p=1;next}
       p{if ($0 ~ /\]/) exit; gsub(/[ ",]/,""); if ($0 != "") print}' "$CONF"
}

ok_cnt=0; ok_list=""
for tag in $(pool_now); do
  case "$tag" in *-RU|free-parsabrg-*) continue ;; esac
  d=$(curl -s -m 8 "$API/proxies/$tag/delay?timeout=5000&url=https://www.gstatic.com/generate_204" 2>/dev/null \
      | grep -o '"delay":[0-9]*' | cut -d: -f2)
  if [ -n "$d" ]; then
    ok_cnt=$((ok_cnt + 1)); ok_list="$ok_list $tag(${d}ms)"
  fi
done

if [ "$ok_cnt" -ge 2 ]; then
  log "UNPIN-CHECK: delay отвечает ($ok_list ); перед снятием пина проверьте OpenAI и ChatGPT на выходе auto"
elif [ "$ok_cnt" -eq 1 ]; then
  log "UNPIN-WAIT: жив один член пула ($ok_list ) — держим ручной пин"
else
  log "UNPIN-HOLD: пул не отвечает delay-пробам — держим ручной пин"
fi
exit 0
