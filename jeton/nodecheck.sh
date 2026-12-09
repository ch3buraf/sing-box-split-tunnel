#!/bin/sh
# ============================================================
# nodecheck.sh — полная проверка нод VLESS на Jeton (по требованию).
# Кладётся в /etc/sing-box/nodecheck.sh. Запуск: /etc/sing-box/nodecheck.sh
#
# 1) TCP-матрица: curl --interface WAN ко всем server-IP конфига
#    (rc=7/28 TCP-DEAD; 35/56/60 TCP-OK; 0 — HTTP-OK)
# 2) Для TCP-OK: полный REALITY-тест — временный sing-box (mixed на 127.0.0.1:10821,
#    outbound с inet4_bind_address=WAN — ОБЯЗАТЕЛЬНО, иначе policy-routing
#    утащит сокет в tun10 и тест соврёт) + curl 20 МБ Cloudflare.
#
# Почему так: пинги/nc с роутера без bind всегда DEAD (маршрут в tun10),
# curl с ПК — тоже врёт (ПК сам за туннелем, редиректится обратно в sing-box).
# Единственно честное место проверки — роутер с bind на WAN-IP.
# ============================================================
CONFIG="/etc/sing-box/config.json"
# 18.11: новые REALITY-серверы (provc TP2, provb) проходят только на ядре 1.14+
# (в /tmp, деплоится руками/скриптом); fallback — системный 1.12
SB="/tmp/sing-box"; [ -x "$SB" ] || SB=sing-box
PDIR="/tmp/nodecheck"
PORT=10821

mkdir -p "$PDIR"
WAN=$(ip -4 route show default 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}' | head -1)
[ -z "$WAN" ] && { echo "WAN IP не найден"; exit 1; }
echo "WAN=$WAN  ($(date))"

cleanup() { kill -9 $(ps | grep 'run -c /tmp/nodecheck' | grep -v grep | awk '{print $1}') 2>/dev/null; }
trap cleanup EXIT
cleanup; sleep 1

# ── 1. TCP-матрица по всем vless server-IP ───────────────────
# вытащить IP: и числовые, и hostname (резолвим)
# local-direct — это DNS-тег из route, не нода: исключаем
servers=$(awk '/"type": "vless"/{w=1;next} w && /"server":/{gsub(/[ \",]/,""); sub(/^server:/,""); print; w=0}' "$CONFIG" | sort -u)
ok_list=""
for s in $servers; do
    case "$s" in
        *[0-9].[0-9]*|*.[0-9]) ip="$s" ;;
        *) ip=$(nslookup "$s" 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | grep -v '^127' | tail -1) ;;
    esac
    [ -z "$ip" ] && { echo "$s NXDOMAIN"; continue; }
    rc=0
    curl -s --interface "$WAN" -m 5 -o /dev/null "https://$ip/" 2>/dev/null || rc=$?
    case "$rc" in
        35|56|60|0) st=TCP-OK; ok_list="$ok_list $s" ;;
        *) st="TCP-DEAD(rc=$rc)" ;;
    esac
    echo "$s ($ip) $st"
done

[ -z "$ok_list" ] && { echo "Живых по TCP нет."; exit 0; }

# ── 2. REALITY + скорость для TCP-OK ─────────────────────────
echo ""
echo "=== REALITY-тест + скорость (20 МБ) для TCP-OK ==="
for s in $ok_list; do
    # вырезать outbound-объект ноды: элементы массива "outbounds" лежат
    # с отступом ровно 4 пробела ("    {"), вложенные (tls/reality) — глубже.
    # Считаем скобки от корня нельзя (корень закрывается только в EOF),
    # поэтому ловим границы по отступу. want+type отфильтровывают DNS/route.
    awk -v srv="\"$s\"" '
        substr($0,1,5)=="    {" { incap=1; buf="" }
        incap { buf=buf $0 "\n" }
        incap && index($0, "\"server\": " srv)>0 { want=1 }
        incap && substr($0,1,5)=="    }" {
            if (want && buf ~ /"type": "vless"/) { printf "%s", buf; exit }
            incap=0; want=0
        }
    ' "$CONFIG" > "$PDIR/node.json"
    [ -s "$PDIR/node.json" ] || { echo "$s: не смог вырезать блок"; continue; }
    tag=$(grep -oE '"tag": "[^"]+"' "$PDIR/node.json" | head -1 | sed 's/.*: "//; s/"//')

    cat > "$PDIR/probe.json" <<EOF
{
  "log": {"level": "error", "timestamp": false},
  "dns": {"servers": [{"type": "udp", "tag": "local", "server": "94.140.14.14", "detour": "direct"}]},
  "inbounds": [{"type": "mixed", "tag": "px-in", "listen": "127.0.0.1", "listen_port": $PORT}],
  "outbounds": [$(cat "$PDIR/node.json" | tr -d '\n' | sed -e "s/\"tag\": \"$tag\"/\"tag\": \"test\", \"inet4_bind_address\": \"$WAN\"/" -e "s/[,[:space:]]*\$//"), {"type": "direct", "tag": "direct"}],
  "route": {"final": "test", "auto_detect_interface": true, "default_domain_resolver": {"server": "local"}}
}
EOF
    $SB run -c "$PDIR/probe.json" >/dev/null 2>&1 &
    pid=$!
    sleep 3
    rc=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:$PORT -m 12 https://www.gstatic.com/generate_204 2>/dev/null)
    spd=$(curl -s -o /dev/null -w '%{speed_download}' -x http://127.0.0.1:$PORT -m 30 'https://speed.cloudflare.com/__down?bytes=20000000' 2>/dev/null)
    kill -9 $pid 2>/dev/null; sleep 1
    mbps=$(echo "$spd" | awk '{printf "%.1f", $1*8/1000000}')
    if [ "$rc" = "204" ]; then
        echo "$tag ($s): РАБОТАЕТ, $mbps Мбит/с"
    else
        echo "$tag ($s): TCP жив, REALITY/прокси НЕ работает (rc=$rc) — ключи сменились?"
    fi
done
