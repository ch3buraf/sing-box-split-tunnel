#!/bin/sh
# /opt/etc/dns-pool.sh — governor пула plain-DNS для local-direct (2026-11-15)
#                + контур резервирования doh-direct (26.11).
# Крон */5. Фон: аплинк перехватывает весь plain-53 (UDP И TCP, любой резолвер) единым
# MITM-egress (детект: `python diag-ax3000.py dnsmatrix`, whoami-трюк) и в своих окнах
# может дропать конкретные резолверы (06.11 SkyDNS; 15.11 19:29 dial udp ... i/o timeout)
# или всё сразу (30.10 AAAA-only). Ручная смена IP local-direct бесполезна в принципе —
# вместо этого ротация по пулу, как у нод в subhub-pool:
#   текущий local-direct дважды подряд не ответил drill'ом (THRESH тиков) ->
#   кулдаун 6ч*2^strikes (потолок 48ч), первый живой кандидат вне кулдауна ->
#   перезапись ТОЛЬКО поля address блока local-direct (in-place) + sing-box check
#   + рестарт; check-fail -> откат. remote-doh (https://1.1.1.1/dns-query через тоннель)
#   от local-direct НЕ зависит (bootstrap убран 15.11) — при ALLDEAD foreign живёт на DoH.
# channel-guard (инцидент 11.10/08.11): при отвале аплинка ротация пропускается.
#
# КОНТУР doh-direct (26.11, split-режим `split-mode.py on`): dns.final = doh-direct
# (DoH 1.1.1.1 НАПРЯМУЮ, без detour — detour на пустой direct = FATAL 1.12+).
# Он единственный сервер прочего зарубежного резолва — резервируется тем же алгоритмом:
#   2 провала подряд end-to-end пробы ЧЕРЕЗ sing-box :5335 (dnsmasq-фолбэки 94.140/77.88
#   иначе маскируют смерть; успех = rcode NOERROR + A-запись; busybox nslookup 1.35
#   server#port не умеет — только drill) -> ПОДТВЕРЖДЕНИЕ wire-format DoH-запросом
#   (application/dns-message, готовый бинарный github.com A, curl --interface WAN):
#   ТЕКУЩИЙ сервер напрямую тоже мёртв И кандидат жив — иначе проблема не в сервере,
#   не крутим. JSON-API не используем (нет у Quad9/AdGuard/Яндекс). -> правка
#   "server" блока "tag": "doh-direct" + sing-box check + рестарт stop/start ->
#   верификация (слушатель :5335 + резолв через :5335); провал -> откат + рестарт.
# Ограничения: не чаще 1 смены / 30 мин; первые 180 с после старта sing-box — не крутим;
# ALLDEAD — ждём (лог один раз на эпизод). RU-гео резолверы (94.140.x, 77.88.x) в хвосте пула.
# Состояние — ОТДЕЛЬНЫЙ файл /opt/etc/dns-pool-doh-state (адрес strikes cooldown_until);
# журнал — тот же subhub.log, тег [DNSPOOL] с пометкой "doh:".
# Блока doh-direct в конфиге нет (split off) -> контур молчит.
#
# Тесты: POOLTEST=1 [DNSFORCETEST=1] sh /opt/etc/dns-pool.sh — песочница /tmp,
#   БЕЗ рестартов (контракт не менялся; DNSFORCETEST форсит смерть только local-direct,
#   для doh есть DOHFORCETEST). На ПК: test-dns-pool.sh (моки, DNSPOOL_TEST=1).

CONF=/etc/sing-box/config.json
STATE=/opt/etc/dns-pool-state
STATE_DOH=/opt/etc/dns-pool-doh-state
LOG=/opt/var/log/subhub/subhub.log
INIT=/etc/init.d/sing-box
TMPD=/tmp
THRESH=2        # подряд проваленных проверок -> ротация (2 тика cron = ~10 мин дед-окна)
BASECOOL=21600  # кулдаун возврата кандидата: 6ч
MAXCOOL=172800  # потолок: 48ч
# Порядок = приоритет: RU-дружелюбные первыми, big-anycast в хвосте.
# Обновляется вместе с RESOLVERS в diag-ax3000.py (проверка: dnsmatrix).
POOL="212.109.221.20 193.58.251.251 77.88.8.8 77.88.8.1 94.140.14.14 94.140.15.15 84.200.69.80 209.244.0.3 64.6.64.6 185.222.222.222 76.76.2.0 83.220.169.155 208.67.222.222 9.9.9.9 8.8.8.8 1.1.1.1"
# Пул doh-direct (все проверены с WAN роутера 26.11, 0.1-0.6 с; ре-промо в голову —
# 1.1.1.1 — по истечении кулдауна, как у local-direct). RU-гео последними:
# AdGuard/Яндекс отдают российский ге-DNS — только как последняя надежда.
DOH_POOL="1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 94.140.14.14 77.88.8.8"
DOH_MINCHANGE=1800  # не чаще одной смены doh-сервера за 30 мин (рестарт = ~5 с без интернета)
DOH_MINAGE=180      # не трогать первые 180 с после старта sing-box (бут/рестарт = ещё поднимается)
# Wire-format DoH-запрос (RFC 8484 ?dns=, base64url без паддинга) для github.com A,
# id 0x1234, RD=1. Сгенерирован как в .work/diag-20261126/gen_doh_probe.py (26.11).
DOH_WIRE_Q="EjQBAAABAAAAAAAABmdpdGh1YgNjb20AAAEAAQ"

if [ -n "$POOLTEST" ]; then
  CONF=/tmp/dnstest.json; STATE=/tmp/dnstest-state; STATE_DOH=/tmp/dnstest-doh-state; LOG=""
elif [ -n "$DNSPOOL_TEST" ]; then
  # песочница тестов на ПК (test-dns-pool.sh): всё в один каталог
  SB="${DNSPOOL_TEST_DIR:-/tmp/dnspool-test}"
  CONF="$SB/config.json"; STATE="$SB/state"; STATE_DOH="$SB/state-doh"
  LOG=""; TMPD="$SB"; INIT="$SB/init-mock"
fi
INIT="${SINGBOX_INIT:-$INIT}"

ts() { date '+%Y-%m-%d %H:%M:%S'; }
log() {
  if [ -n "$POOLTEST" ] || [ -n "$DNSPOOL_TEST" ]; then printf '%s [DNSPOOL] %s\n' "$(ts)" "$*"
  else printf '%s [DNSPOOL] %s\n' "$(ts)" "$*" >> "$LOG"; fi
}

cur_server_of() {  # $1 = tag; значение поля "server"/"address" его блока
  awk -v t="\"tag\": \"$1\"" 'index($0, t) > 0 {f=1}
       f && (/\"address\":/ || /\"server\":/) {gsub(/[\",]/,""); sub(/^[ \t]*(address|server): */,""); print; exit}' "$CONF"
}
cur_addr() { cur_server_of local-direct; }

set_dns_server() {  # $1 = tag, $2 = новый IP; правит только "server"/"address" внутри блока tag.
                    # Строка значения может кончаться И запятой (doh-direct: дальше "path"),
                    # И без неё (local-direct: "server" — последний ключ блока). 26.11: раньше
                    # вариант без запятой молча НЕ правился — замена анкерится на конец строки.
  cp "$CONF" "$CONF.dnsbak"
  awk -v t="\"tag\": \"$1\"" -v ip="$2" '
    index($0, t) > 0 {f=1}
    f && (/"address":/ || /"server":/) {
      if (match($0, /"[^"]*",[ \t]*$/)) sub(/"[^"]*",[ \t]*$/, "\"" ip "\",")
      else sub(/"[^"]*"[ \t]*$/, "\"" ip "\"")
      f=0
    }
    {print}' "$CONF.dnsbak" > "$CONF.new" && mv "$CONF.new" "$CONF"
}
set_dns() { set_dns_server local-direct "$1"; }

check_conf() {  # check тем ядром, которым работает (на роутере 1.14 живёт в /tmp/sing-box)
  sb=sing-box; [ -x /tmp/sing-box ] && sb=/tmp/sing-box
  "$sb" check -c "$CONF" >/dev/null 2>&1
}

dns_alive() {  # $1 = IP; 0 = ответил A на ya.ru (drill; nc/od на этом боксе сломаны)
  n=$(timeout 5 drill ya.ru @"$1" 2>&1 | grep -c 'IN[[:space:]]A[[:space:]][0-9]*\.')
  [ "${n:-0}" -ge 1 ]
}

alive() {  # двойная попытка: не бounce'ить ротацию от одиночного флапа
  dns_alive "$1" && return 0
  sleep 2
  dns_alive "$1"
}

# ---- контур doh-direct ----

doh_probe() {  # $1 = имя; end-to-end через sing-box :5335 (НЕ через dnsmasq :53 —
               # его plain-фолбэки маскируют смерть doh-direct). drill: busybox nslookup
               # 1.35 НЕ понимает server#port, drill уже обязателен (проверено 26.11).
               # Успех = rcode NOERROR И A-запись в ANSWER.
  out=$(timeout 5 drill @127.0.0.1 -p 5335 "$1" A 2>&1)
  printf '%s\n' "$out" | grep -q 'rcode: NOERROR' || return 1
  printf '%s\n' "$out" | grep -q 'IN[[:space:]]A[[:space:]][0-9]*\.'
}
doh_alive() { doh_probe github.com && return 0; doh_probe www.gnu.org; }
doh_alive2() { doh_alive && return 0; sleep 2; doh_alive; }

wan_ip() {  # WAN для bind'а прямых проб; override DNSWAN — для тестов на ПК
  if [ -n "$DNSWAN" ]; then echo "$DNSWAN"; return; fi
  ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -n1
}

doh_wire_alive() {  # $1 = IP; wire-format DoH НАПРЯМУЮ с WAN (plain-53 к нему MITM
                    # перехватывает — drill нечестен; JSON-API есть не у всех).
                    # Жив = HTTP 200 и тело-ответ DNS-сообщения (>=12 байт) не пусто.
  w=$(wan_ip); [ -z "$w" ] && return 1
  f="$TMPD/dohwire.bin"
  rm -f "$f"
  code=$(timeout 8 curl -s -m 6 --interface "$w" -H 'accept: application/dns-message' \
         -o "$f" -w '%{http_code}' "https://$1/dns-query?dns=$DOH_WIRE_Q" 2>/dev/null) || return 1
  [ "$code" = "200" ] || return 1
  sz=$(wc -c < "$f" 2>/dev/null); [ "${sz:-0}" -ge 12 ]
}

doh_listening() {  # слушатель :5335 после рестарта; netstat без поддержки -tln (ПК/Windows)
                   # или его отсутствие — НЕ мешаем верификации (резолв-проба главнее)
  command -v netstat >/dev/null 2>&1 || return 0
  o=$(netstat -tln 2>/dev/null)
  printf '%s\n' "$o" | grep -q 'Local Address' || return 0
  printf '%s\n' "$o" | grep -q ':5335[[:space:]]'
}

doh_age_ok() {  # 0 = после старта sing-box прошло >= DOH_MINAGE; переопределение SBSTART — для тестов
  if [ -n "$SBSTART" ]; then [ $((now - SBSTART)) -ge "$DOH_MINAGE" ]; return; fi
  pid=$(pidof sing-box 2>/dev/null | awk '{print $1}')
  [ -z "$pid" ] && return 0   # процесс не найден — guard не срабатывает (это не наш случай)
  up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null)
  st=$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)
  [ -z "$up" ] || [ -z "$st" ] && return 0
  [ $((up - st / 100)) -ge "$DOH_MINAGE" ]   # HZ=100 (OpenWrt/arm)
}

doh_restart() {
  [ -n "$POOLTEST" ] && return 0   # POOLTEST: контракт «без рестартов»; в DNSPOOL_TEST
                                   # INIT = мок в песочнице — вызовы записываются
  "$INIT" stop >/dev/null 2>&1
  sleep 2
  "$INIT" start >/dev/null 2>&1
  RESTARTED=1
}

doh_tick() {
  # split выключен (блока нет) или конфиг не читается — молча
  grep -q '"tag": "doh-direct"' "$CONF" 2>/dev/null || return 0
  DCUR=$(cur_server_of doh-direct)
  [ -z "$DCUR" ] && { log "doh: блок doh-direct без server — пропускаю"; return 0; }
  case " $DOH_POOL " in *" $DCUR "*) ;; *) log "doh: CUR $DCUR вне пула (деплой?) — вношу в голову"; DOH_POOL="$DCUR $DOH_POOL" ;; esac
  if [ -n "$DOHFORCETEST" ]; then
    DALIVE=0
  else
    if doh_alive2; then
      state_set "$STATE_DOH" "$DCUR" 0 0
      rm -f "$TMPD/dnspool-doh.alldead" 2>/dev/null
      lok=$(cat "$TMPD/dnspool-doh.lastok" 2>/dev/null || echo 0)
      if [ $((now - lok)) -ge 3500 ]; then
        echo "$now" > "$TMPD/dnspool-doh.lastok"
        log "doh: OK cur=$DCUR alive (час без ротаций)"
      fi
      return 0
    fi
    DALIVE=0
  fi
  S=$(( $(state_strikes "$STATE_DOH" "$DCUR") + 1 ))
  state_set "$STATE_DOH" "$DCUR" "$S" "$(state_cool "$STATE_DOH" "$DCUR")"
  if [ "$S" -lt "$THRESH" ]; then log "doh: DEAD x$S/$THRESH cur=$DCUR — жду следующий тик"; return 0; fi
  # рестарт = ~5 с без интернета для всей квартиры: строгие предохранители, по порядку
  if ! doh_age_ok; then log "doh: sing-box работает <${DOH_MINAGE}с — ротация отложена"; return 0; fi
  lc=$(cat "$TMPD/dnspool-doh.lastchange" 2>/dev/null || echo 0)
  if [ $((now - lc)) -lt "$DOH_MINCHANGE" ]; then
    log "doh: смена была <30 мин назад — лимит 1/30мин, жду"; return 0
  fi
  if channel_degraded; then log "doh: CHANNEL degraded — ротация пропущена"; return 0; fi
  # подтверждение (б): :5335 может врать (упал сам sing-box) — ТЕКУЩИЙ сервер напрямую
  # жив => проблема не в сервере, НЕ крутим (ложное срабатывание)
  if [ -z "$DOHFORCETEST" ] && doh_wire_alive "$DCUR"; then
    log "doh: :5335 не отвечает, но $DCUR напрямую жив (wire 200) — дело не в сервере, не кручу"
    return 0
  fi
  NEW=""
  for c in $DOH_POOL; do
    [ "$c" = "$DCUR" ] && continue
    cool=$(state_cool "$STATE_DOH" "$c"); [ -n "$cool" ] && [ "$now" -lt "$cool" ] && continue
    if doh_wire_alive "$c"; then NEW="$c"; break; fi
  done
  if [ -z "$NEW" ]; then
    [ -f "$TMPD/dnspool-doh.alldead" ] || { log "doh: ALLDEAD cur=$DCUR мёртв, живых кандидатов вне кулдауна нет — жду"; : > "$TMPD/dnspool-doh.alldead"; }
    return 0
  fi
  if set_dns_server doh-direct "$NEW" && check_conf; then
    c=$BASECOOL; i=1
    while [ "$i" -lt "$S" ] && [ "$c" -lt "$MAXCOOL" ]; do c=$((c * 2)); i=$((i + 1)); done
    [ "$c" -gt "$MAXCOOL" ] && c=$MAXCOOL
    state_set "$STATE_DOH" "$DCUR" "$S" $((now + c))
    echo "$now" > "$TMPD/dnspool-doh.lastchange"
    doh_restart
    log "doh: ROTATE $DCUR -> $NEW (кулдаун от ${BASECOOL}s, бэкофф x2)"
    if [ -z "$POOLTEST" ]; then
      sleep 3
      if doh_listening && doh_alive; then log "doh: VERIFY OK cur=$NEW"
      else
        log "doh: VERIFY FAIL после рестарта cur=$NEW — откат на $DCUR"
        cp "$CONF.dnsbak" "$CONF" 2>/dev/null
        doh_restart
        log "doh: ROLLBACK APPLY -> $DCUR (рестарт, разберусь следующим тиком)"
      fi
    fi
  else
    cp "$CONF.dnsbak" "$CONF" 2>/dev/null
    log "doh: CHECK FAIL при ротации $DCUR->$NEW — откатил конфиг"
  fi
  return 0
}

state_strikes() { awk -v t="$2" '$1==t{print $2}' "$1" 2>/dev/null; }
state_cool()    { awk -v t="$2" '$1==t{print $3}' "$1" 2>/dev/null; }
state_set() {   # $1=FILE $2=TAG $3=strikes $4=cool_until
  grep -v "^$2 " "$1" 2>/dev/null > "$1.tmp"; echo "$2 $3 $4" >> "$1.tmp"; mv "$1.tmp" "$1"
}

channel_degraded() {  # 0/1; при отвале аплинка всё дохнет разом — ротация невиновна.
                      # override для тестов: DNSGW=<ip>
  GW=${DNSGW:-$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}')}
  [ -z "$GW" ] && GW=192.168.0.1
  GP=$(ping -c 3 -W 1 $GW 2>/dev/null)
  GLOSS=$(printf '%s\n' "$GP" | sed -n 's/.*received, \([0-9]*\)% packet loss.*/\1/p')
  GAVG=$(printf '%s\n' "$GP" | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p')
  GLOSS=${GLOSS:-100}; GAVG=${GAVG:-9999}
  [ "$GLOSS" -gt 0 ] || [ "$(printf '%.0f' "$GAVG" 2>/dev/null || echo 9999)" -gt 100 ]
}

command -v drill >/dev/null 2>&1 || { log "CRIT: нет drill — выхожу без изменений"; exit 1; }

now=$(date +%s)
RESTARTED=0   # за тик максимум один рестарт sing-box (контур doh приоритетен)

doh_tick   # split-режим: сначала doh-direct (его рестарт не мешает drill-пробам local-direct;
           # наоборот — рестарт local-direct-контура сбил бы end-to-end пробу :5335)

CUR=$(cur_addr)
[ -z "$CUR" ] && { log "CRIT: local-direct не найден в конфиге — выхожу"; exit 1; }
case " $POOL " in *" $CUR "*) ;; *) log "CUR $CUR вне пула (деплой?) — вношу в голову"; POOL="$CUR $POOL" ;; esac

if [ -n "$DNSFORCETEST" ]; then
  ALIVE=0
else
  if alive "$CUR"; then
    state_set "$STATE" "$CUR" 0 0
    # 26.11: «OK» пишем раз в час (было каждые 5 мин — 288 строк/сутки шума в журнале на флеше)
    lok=$(cat "$TMPD/dnspool.lastok" 2>/dev/null || echo 0)
    if [ $((now - lok)) -ge 3500 ]; then
      echo "$now" > "$TMPD/dnspool.lastok"
      log "OK cur=$CUR alive (час без ротаций)"
    fi
    exit 0
  fi
  ALIVE=0
fi
S=$(( $(state_strikes "$STATE" "$CUR") + 1 ))
state_set "$STATE" "$CUR" "$S" "$(state_cool "$STATE" "$CUR")"
if [ "$S" -lt "$THRESH" ]; then log "DEAD x$S/$THRESH cur=$CUR — жду следующий тик"; exit 0; fi

# за тик максимум один рестарт: doh уже рестартовал — local-direct ждёт следующего тика
# (правка конфига БЕЗ рестарта = холостая правка, инцидент 18.11 — так не делаем)
if [ "$RESTARTED" = 1 ]; then
  log "REST SKIP: в этом тике уже был рестарт (doh) — ротация local-direct отложена"
  exit 0
fi

# channel-guard (инцидент 11.10): при отвале аплинка всё дохнет разом — ротация невиновна.
if channel_degraded; then
  log "CHANNEL degraded (gw loss=${GLOSS:-?}% avg=${GAVG:-?}ms) — ротация пропущена"
  exit 0
fi

# ротация: первый живой кандидат вне кулдауна
NEW=""
for c in $POOL; do
  [ "$c" = "$CUR" ] && continue
  cool=$(state_cool "$STATE" "$c"); [ -n "$cool" ] && [ "$now" -lt "$cool" ] && continue
  if alive "$c"; then NEW="$c"; break; fi
done
if [ -z "$NEW" ]; then
  log "ALLDEAD: cur=$CUR мёртв, живых кандидатов вне кулдауна нет — жду (foreign несёт DoH)"
  exit 0
fi

if set_dns "$NEW" && check_conf; then
  c=$BASECOOL; i=1
  while [ "$i" -lt "$S" ] && [ "$c" -lt "$MAXCOOL" ]; do c=$((c * 2)); i=$((i + 1)); done
  [ "$c" -gt "$MAXCOOL" ] && c=$MAXCOOL
  state_set "$STATE" "$CUR" "$S" $((now + c))
  case "$POOLTEST$DNSPOOL_TEST" in *"1"*) ;; *) /etc/init.d/sing-box restart >/dev/null 2>&1 ;; esac
  log "ROTATE $CUR -> $NEW (кулдаун от ${BASECOOL}s, бэкофф x2)"
else
  cp "$CONF.dnsbak" "$CONF" 2>/dev/null
  log "CHECK FAIL при ротации $CUR->$NEW — откатил конфиг"
fi
exit 0
