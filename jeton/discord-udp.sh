#!/bin/sh
# ============================================================
# discord-udp.sh — Discord voice UDP через tun10/sing-box (Jeton AX3000 Core).
# Идемпотентный: безопасно звать из rc.local (при буте) и из крона (self-heal).
#
# Что делает: UDP из br-lan к подсетям голосовых серверов Discord (Cloudflare)
# помечается (mark 0x2a) -> ip rule pref 250 -> table 100 -> tun10 -> sing-box.
# В sing-box этот UDP идёт по правилам: QUIC(443) reject, остальное -> proxy (vless, XUDP).
# Игры и прочий UDP НЕ помечаются — остаются прямыми.
#
# Диапазоны (DC_RANGES). История:
#   162.159.128.0/20, 188.114.96.0/20 — голос Discord исторически (до 11.2026)
#   104.29.152.0/21  — 26.11: голосовые серверы переехали (conntrack: 104.29.153.204:19315,
#                     104.29.158.100:19312; порты 193xx вместо 50000+; старые правила их
#                     не матчили -> голос напрямую с RU-IP почти без ответа)
# Проверять актуальность: python diag-ax3000.py discord (conntrack по mark/daddr);
# новые диапазоны искать в conntrack-потоках клиента с малым числом ответных пакетов.
#
# Пересборка цепочки каждый запуск (flush + insert): самозалечивание и безопасное
# изменение набора подсетей. Если tun10 лёг/рестартнулся: правило молча перестаёт
# матчиться, voice уходит direct — не блэкхол. Крон восстановит за <=5 мин.
# ============================================================
MARK=0x2a
#   104.29.144.0/20  — 27.11: «RTC отключено» в части каналов: 104.29.145.250, 104.29.148.78/.114
#                     (вне /21, шли напрямую: 114 пакетов туда / 5 обратно) -> /21 расширен до /20
DC_RANGES="162.159.128.0/20, 188.114.96.0/20, 104.29.128.0/19"   # 27.11 вечер: стримы (ошибка 2007) — 104.29.136.189, 104.29.142.124 вне /20

# ждать tun10 до 60с (ранний старт из rc.local)
i=0
while [ $i -lt 12 ]; do
    ip link show tun10 >/dev/null 2>&1 && break
    sleep 5
    i=$((i+1))
done
ip link show tun10 >/dev/null 2>&1 || exit 0

nft add table ip udpmark 2>/dev/null
nft add chain ip udpmark m '{ type filter hook prerouting priority mangle; }' 2>/dev/null
nft flush chain ip udpmark m
nft add rule ip udpmark m iifname br-lan meta l4proto udp ip daddr "{ $DC_RANGES }" meta mark set $MARK

ip route replace default dev tun10 table 100
ip rule show | grep -q "fwmark 0x2a" || ip rule add pref 250 fwmark $MARK lookup 100

exit 0
