#!/bin/sh
# Сводка subhub.log за окно: события governor'а, LEARN, ротации, дайджест.
# Запуск с ПК: python diag-ax3000.py run diag-log-24h.sh --timeout 120 [ЧАСЫ]
# Окно: последние ЧАСЫ часов ($1, по умолчанию 24; имя скрипта историческое). Считается на роутере
# (busybox date @epoch; fallback — сегодня 00:00). 16.12: окно 24 ч было вшито, а `run` не передавал
# скрипту аргументы — сводка за другой период делалась копией скрипта.
LOG=/opt/var/log/subhub/subhub.log
HOURS=${1:-24}
[ "$HOURS" -ge 1 ] 2>/dev/null || { echo "окно: нужно целое число часов >= 1, получено '$HOURS'"; exit 2; }
SINCE=$(date -d "@$(( $(date +%s) - HOURS * 3600 ))" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
[ -z "$SINCE" ] && SINCE="$(date '+%Y-%m-%d') 00:00:00"
echo "== window: ${HOURS} ч, since: $SINCE =="
awk -v s="$SINCE" '
substr($0,1,19) >= s {
  n++
  if ($0 ~ /API-SWITCH/) sw++
  if ($0 ~ /API-RESWITCH/) rsw++
  if ($0 ~ /API-HOLD/) hold++
  if ($0 ~ /API-RELEASE/) rel++
  if ($0 ~ /API-RECOVER/) rec++
  if ($0 ~ /EMERG/) em++
  if ($0 ~ /OOM/) oom++
  if ($0 ~ /STUCK/) st++
  if ($0 ~ /RESTART/) rs++
  if ($0 ~ /ROTATE/) rot++
  if ($0 ~ /SUBSYNC/) subs++
  if ($0 ~ /XRAY/) xr++
  if ($0 ~ /LEARN/) ln++
  if ($0 ~ /sel=/) itog++
}
END {
  printf "lines=%d itog=%d sw=%d rsw=%d hold=%d rel=%d rec=%d em=%d oom=%d\n", n, itog, sw, rsw, hold, rel, rec, em, oom
  printf "stuck=%d restart=%d rot=%d subsync=%d xray=%d learn=%d\n", st, rs, rot, subs, xr, ln
}' "$LOG"
echo "--- SWITCH/RESWITCH ---"
grep -a "API-SWITCH\|API-RESWITCH" "$LOG" | awk -v s="$SINCE" 'substr($0,1,19) >= s' | cut -c1-150
echo "--- HOLD ---"
grep -a "API-HOLD" "$LOG" | awk -v s="$SINCE" 'substr($0,1,19) >= s' | cut -c1-150
echo "--- LEARN ---"
grep -a "LEARN" "$LOG" | awk -v s="$SINCE" 'substr($0,1,19) >= s' | cut -c1-160
echo "--- ROTATE (poslednie 8) ---"
grep -a "\[ROTATE\]" "$LOG" | awk -v s="$SINCE" 'substr($0,1,19) >= s' | tail -8 | cut -c1-150
echo "--- EMERG/OOM/STUCK/RESTART ---"
grep -a "EMERG\|OOM\|STUCK\|RESTART" "$LOG" | awk -v s="$SINCE" 'substr($0,1,19) >= s' | cut -c1-150
echo "--- DIGEST ---"
grep -a -i "айджест" "$LOG" | awk -v s="$SINCE" 'substr($0,1,19) >= s' | cut -c1-260
echo "--- poslednie stroki ---"
tail -3 "$LOG" | cut -c1-150
