#!/bin/sh
# restore114.sh — самовосстановление ядра sing-box 1.14.4 после ребута роутера.
# Контекст (19.11): USB у Jeton НЕТ, /tmp стирается при ребуте, overlay 1.7М < бинаря (73М).
# Прошивочный 1.12 не умеет clash_api и новые REALITY-ноды (TP2-*) — после ребута сеть
# деградирует до TP-DE. Этот скрипт качает официальный armv5-билд с GitHub ЧЕРЕЗ
# собственный тоннель (loopback-прокси mx-in :9091; прямой foreign-трафик аплинк режет,
# зеркала тоже глухи — проверено 19.11) и перезапускает sing-box на 1.14.
# Пока качает — сеть живёт на 1.12/TP-DE (деградация ~2 мин).
# Запуск: rc.local (фон, +90с после бута) и крон 4:23 ежедневно (идемпотентно —
# при живом бинаре сразу exit 0). Лог: [RESTORE114] в subhub.log.
URL="https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-armv5.tar.gz"
SB_SHA256="c525bf543484f3342d29119ee4882b7ed3321193bcd1886519af92dd0d482b82"
# slim-ядро (37,9 МБ вместо 73,8): +36 МБ RAM на роутере. Из-за нехватки памяти
# (страницы ядра уезжали в zram) рвался Wi-Fi у клиентов. URL — публичный raw-файл
# с gzip-формой (репозиторий владельца, стоковый бинарь без секретов): роутер
# распаковывает сам и сверяет sha256 бинаря. Пустой URL = slim не восстанавливаем,
# после ребута встаёт официальное ядро (как раньше).
SB_SLIM_URL="https://raw.githubusercontent.com/ch3buraf/sing-box-slim/main/sing-box-1.14.4-slim-armv5.gz"
SB_SLIM_SHA256="f6a34fd4556d21ac9088ad2d16ba153a2aa1204a08ba1149b2a283bd79dd62c3"
PX="http://127.0.0.1:9091"
LOG=/opt/var/log/subhub/subhub.log
XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm32-v5.zip"
XRAY_SHA256="e59ec34b706e37068cb1e5f8df5767b1f31ab6edc4a87aa3316653754e439fc7"

ts() { date '+%F %T'; }
log() { echo "$(ts) [RESTORE114] $*" >> "$LOG"; }

# Jeton uses the firmware service while tmpfs is empty. Its boot configuration
# includes a loopback mixed listener so the release can be fetched via the VPN.
if [ "${1:-}" = --jeton-ram ]; then
  mkdir -p /tmp/jeton-core || exit 1
  dest=/tmp/jeton-core/sing-box
  [ ! -x "$dest" ] || exit 0
  lock=/tmp/restore-jeton.lock
  mkdir "$lock" || exit 0
  trap 'rm -f "$lock/candidate"; rmdir "$lock"' EXIT
  [ "$(df -k /tmp | awk 'END {print $4}')" -ge 74000 ] || exit 1
  curl -fsSL --max-time 300 -x "$PX" "$URL" |
    tar -xzO -f - sing-box-1.14.4-linux-armv5/sing-box > "$lock/candidate"
  [ "$(sha256sum "$lock/candidate" | cut -d' ' -f1)" = "$SB_SHA256" ] || exit 1
  chmod 755 "$lock/candidate" &&
    "$lock/candidate" check -D /usr/share/sing-box -c /etc/sing-box/config.json &&
    mv "$lock/candidate" "$dest" || exit 1
  /etc/init.d/singbox restart
  sleep 8
  if curl -fsS -m 10 -x "$PX" https://www.gstatic.com/generate_204 -o /dev/null &&
     curl -fsS -m 3 http://127.0.0.1:9090/version | grep -q '1.14.4'; then
    log "Jeton RAM release restored"
    exit 0
  fi
  rm -f "$dest"
  /etc/init.d/singbox restart
  log "Jeton RAM recovery returned to firmware"
  exit 1
fi

restore_xray() (
  [ -f /etc/sing-box/xray-bridge.json ] && [ ! -x /tmp/xray ] || exit 0
  free=$(df -k /tmp 2>/dev/null | awk 'NR==2 {print $4}')
  if [ "${free:-0}" -lt 36000 ]; then
    log "XRAY: недостаточно места для восстановления (${free:-0} КиБ)"
    exit 1
  fi
  lock=/tmp/restore-xray.lock
  mkdir "$lock" 2>/dev/null || exit 0
  trap 'rm -f "$lock/xray"; rmdir "$lock"' EXIT

  # Stream the ZIP so only the executable occupies tmpfs.
  curl -fsSL -x "$PX" -m 300 "$XRAY_URL" | unzip -p - xray > "$lock/xray"
  digest=$(sha256sum "$lock/xray" 2>/dev/null | awk '{print $1}')
  if [ "$digest" != "$XRAY_SHA256" ]; then
    log "XRAY: загрузка не прошла проверку SHA-256"
    exit 1
  fi
  chmod 755 "$lock/xray" && mv "$lock/xray" /tmp/xray || exit 1
  log "XRAY: бинарник восстановлен, запуск подхватит watchdog"
)

# --- slim-ядро: тянем gzip-форму, распаковываем на месте, сверяем sha256 бинаря.
# Возвращает 0, если slim-бинарь готов в $1. Любая неудача = откат к официальному.
fetch_slim() {
  dest="$1"
  [ -n "$SB_SLIM_URL" ] || return 1
  curl -fsSL -x "$PX" -m 600 "$SB_SLIM_URL" | gunzip -c > "$dest" 2>/dev/null || return 1
  digest=$(sha256sum "$dest" 2>/dev/null | awk '{print $1}')
  if [ "$digest" != "$SB_SLIM_SHA256" ]; then
    log "ОТКАЗ: slim-ядро не прошло проверку SHA-256 ($digest)"
    rm -f "$dest"; return 1
  fi
  chmod 755 "$dest" || return 1
  v=$("$dest" version 2>/dev/null | head -1)
  echo "$v" | grep -q "1.14.4" || { log "ОТКАЗ: slim-бинарь не исполняется ($v)"; rm -f "$dest"; return 1; }
  return 0
}

if [ -x /tmp/sing-box ]; then
  restore_xray
  exit $?
fi
log "старт: /tmp/sing-box нет — восстанавливаю (сеть сейчас на 1.12, TP-DE)"

# Only the executable occupies tmpfs during streamed extraction.
free_kb=$(df -k /tmp 2>/dev/null | awk 'NR==2{print $4}')
[ -z "$free_kb" ] && free_kb=0
# slim занимает 37,9 МБ (а не 73,8) — места нужно меньше
need_kb=74000
[ -n "$SB_SLIM_URL" ] && need_kb=40000
if [ "$free_kb" -lt "$need_kb" ]; then
  log "ОТКАЗ: в /tmp всего ${free_kb} КиБ свободно (нужно ${need_kb} КиБ)"
  exit 1
fi
sb_lock=/tmp/restore-sing-box.lock
mkdir "$sb_lock" 2>/dev/null || exit 0
trap 'rm -f "$sb_lock/sing-box"; rmdir "$sb_lock"' EXIT

# 1) ждём шлюз аплинка (до 5 мин)
GW=$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}')
[ -z "$GW" ] && GW=192.168.0.1
i=0
while [ $i -lt 30 ]; do
  ping -c1 -W2 "$GW" >/dev/null 2>&1 && break
  i=$((i+1)); sleep 10
done

# 2) ждём тоннель-прокси (sing-box поднялся и нода жива) — до 5 мин
# 06.12: было -m 4 при 30 попытках — проба :9091 отвечает ~5 с, поэтому всегда обрывалась по таймауту
# и ядро 1.14 после ребута не возвращалось (проверено: code=000 time=4.00 при -m 4, code=204 time=5.27 при -m 10).
# Теперь одна попытка до 15 с, а число попыток уменьшено до 12: худший случай по-прежнему ~5 минут.
i=0
while [ $i -lt 12 ]; do
  curl -s -m 15 -x "$PX" -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 2>/dev/null | grep -q 204 && break
  i=$((i+1)); sleep 10
done
if ! curl -s -m 15 -x "$PX" -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 2>/dev/null | grep -q 204; then
  log "ОТКАЗ: тоннель-прокси :9091 не отвечает — остаёмся на 1.12 (крон 4:23 повторит)"; exit 1
fi

# 3–4) потоковая распаковка, проверка и атомарная установка
# Сначала slim (37,9 МБ, экономит ~36 МБ RAM), при неудаче — официальное ядро (73,8 МБ).
slim_installed=""
if [ -n "$SB_SLIM_URL" ]; then
  log "качаю slim-ядро через тоннель (gzip ~13 МБ)"
  if fetch_slim "$sb_lock/sing-box"; then
    mv "$sb_lock/sing-box" /tmp/sing-box || exit 1
    v=$(/tmp/sing-box version 2>/dev/null | head -1)
    slim_installed=1
  else
    log "slim-ядро не получился — пробую официальное ядро"
    free_kb=$(df -k /tmp 2>/dev/null | awk 'NR==2{print $4}')
    [ -z "$free_kb" ] && free_kb=0
    if [ "$free_kb" -lt 74000 ]; then
      log "ОТКАЗ: slim не скачался, а для официального ядра места нет (${free_kb} КиБ)"
      exit 1
    fi
  fi
fi
if [ -z "$slim_installed" ]; then
  log "скачиваю sing-box через тоннель с потоковой распаковкой"
  curl -fsSL -x "$PX" -m 900 "$URL" |
    tar -xzO -f - sing-box-1.14.4-linux-armv5/sing-box > "$sb_lock/sing-box"
  digest=$(sha256sum "$sb_lock/sing-box" 2>/dev/null | awk '{print $1}')
  if [ "$digest" != "$SB_SHA256" ]; then
    log "ОТКАЗ: загрузка sing-box не прошла проверку SHA-256"
    exit 1
  fi
  chmod 755 "$sb_lock/sing-box" || exit 1
  v=$("$sb_lock/sing-box" version 2>/dev/null | head -1)
  echo "$v" | grep -q "1.14.4" || { log "ОТКАЗ: бинарь не исполняется ($v)"; exit 1; }
  mv "$sb_lock/sing-box" /tmp/sing-box || exit 1
fi

# 5) перезапуск и верификация clash_api
if [ -n "$slim_installed" ]; then
  log "slim-ядро ОК ($v) — перезапускаю sing-box (RAM-экономия ~36 МБ)"
else
  log "бинарь ОК ($v) — перезапускаю sing-box на 1.14"
fi
/etc/init.d/sing-box restart
sleep 8
if curl -s -m 3 http://127.0.0.1:9090/version 2>/dev/null | grep -q 1.14.4; then
  if [ -n "$slim_installed" ]; then
    log "ГОТОВО: slim-ядро 1.14.4 (RAM-экономия ~36 МБ)"
  else
    log "ГОТОВО: clash_api жив — полное восстановление (новые ноды + runtime-переключения)"
  fi
else
  log "ВНИМАНИЕ: 1.14 запущен, но clash_api не отвечает — глянуть diag status"
fi
restore_xray
