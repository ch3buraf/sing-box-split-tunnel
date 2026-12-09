#!/bin/sh
# test-sb-learn.sh — сценарии jeton/sb-learn на моках (POSIX sh: годится и для busybox роутера).
# Моки: tests/learn-mock/bin (curl: /connections, ya.ru, clash delay, проба напрямую для ab; ip; sing-box compile).
#   bash tests/test-sb-learn.sh        код возврата 0 = все проверки зелёные
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SB="$ROOT/jeton/sb-learn"
MOCK="$ROOT/tests/learn-mock/bin"
T=/tmp/sblearn-test
ok=0; fail=0
# start соединений в моке = 2026-11-27T20:05:23+03:00 = 1795799123; «сейчас» — через 60 с (возраст 60 с)
START=1795799123; NOW0=$(( START + 60 ))
t() {  # имя ожидаемое фактическое
	if [ "$2" = "$3" ]; then ok=$((ok + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1: ждали [$2], получили [$3]"; fi
}
reset() {
	rm -rf "$T"; mkdir -p "$T"; echo "$NOW0" > "$T/now"
	echo '{"outbounds":[{"type":"vless","tag":"n1","server": "node.example.net"}]}' > "$T/config.json"
	echo '{"version":3,"rules":[{"domain_suffix":["direct-only.com"]}]}' > "$T/user-direct.json"
	echo '{"version":3,"rules":[{"domain_suffix":[]}]}' > "$T/user-tunnel.json"   # на роутере файл есть всегда (29.11: guard закрыт без него)
	echo "${1:-apply}" > "$T/sb-learn.mode"
}
run() {  # детектор банов в сценариях ВКЛЮЧён явно (в файле дефолт 0 — на роутер залит выключенным)
	env LEARN_TEST=1 LEARN_BASE="$T" LEARN_NOW_FILE="$T/now" MOCK_T="$T" PATH="$MOCK:$PATH" \
		BAN_ENABLE="${BAN_ENABLE:-1}" \
		LOCK_WAIT="${LOCK_WAIT:-0}" \
		POLLS="${POLLS:-2}" POLL_STEP=0 AB_GAP=30 LAN_PREFIX=192.168.1. sh "$SB" "$@"
}
run_wait() {  # как run, но с ожиданием чужого лока (09.12.2026: тяжёлая ветка ждёт, а не выходит молча)
	env LEARN_TEST=1 LEARN_BASE="$T" LEARN_NOW_FILE="$T/now" MOCK_T="$T" PATH="$MOCK:$PATH" \
		BAN_ENABLE="${BAN_ENABLE:-1}" \
		LOCK_WAIT=2 \
		POLLS="${POLLS:-2}" POLL_STEP=0 AB_GAP=30 LAN_PREFIX=192.168.1. sh "$SB" "$@"
}
run_off() {  # без BAN_ENABLE в окружении = как на роутере сейчас (дефолт из файла)
	env LEARN_TEST=1 LEARN_BASE="$T" LEARN_NOW_FILE="$T/now" MOCK_T="$T" PATH="$MOCK:$PATH" \
		LOCK_WAIT=0 \
		POLLS="${POLLS:-2}" POLL_STEP=0 AB_GAP=30 LAN_PREFIX=192.168.1. sh "$SB" "$@"
}
adv() { echo $(( $(cat "$T/now") + $1 )) > "$T/now"; }
conn() {  # id host chain upload download [port] [start]
	# порядок ключей как у живого sing-box 1.14 (отсортированы: chains первым, id в середине)
	printf '{"chains":["%s"],"download":%s,"id":"%s","metadata":{"destinationIP":"%s","destinationPort":"%s","host":"%s","network":"tcp","sourceIP":"%s","type":"redirect/redir-in"},"rule":"%s","rulePayload":"","start":"%s","upload":%s}' \
		"$3" "$5" "$1" "${CIP:-1.2.3.4}" "${6:-443}" "$2" "${CSIP:-192.168.1.230}" "${CRULE:-final}" "${7:-$OLD}" "$4"
}
# UDP-поток как у живого sing-box (вход tun-in, без host): id dst порт источник отправлено получено цепочка [start]
uconn() {
	ch='"direct"'; [ "$7" = "proxy" ] && ch='"pay-provc2-PL","proxy"'
	printf '{"chains":[%s],"download":%s,"id":"%s","metadata":{"destinationIP":"%s","destinationPort":"%s","network":"udp","sourceIP":"%s","type":"tun/tun-in"},"rule":"final","rulePayload":"","start":"%s","upload":%s}' \
		"$ch" "$6" "$1" "$2" "$3" "$4" "${8:-$OLD}" "$5"
}
OLD="2026-11-27T20:05:23+03:00"       # возраст 60 с при NOW0
YOUNG="2026-11-27T20:06:21+03:00"     # возраст 2 с при NOW0
conns() { printf '{"downloadTotal":1,"uploadTotal":1,"connections":[%s]}' "$(echo "$@" | sed 's/} {/},{/g')" > "$T/conns"; }
stall3() { conns "$(conn a1 github.com direct 600 0) $(conn a2 api.github.com direct 600 0) $(conn a3 github.com direct 517 4000)"; }
bad_direct() { printf '000 0 0.000 8.000' > "$T/direct.$1"; }
cnt() { if [ -f "$1" ]; then grep -c . "$1"; else echo 0; fi; }
lg() { if [ -f "$T/subhub.log" ]; then grep -c "$1" "$T/subhub.log"; else echo 0; fi; }

t "O sh -n" 0 "$(sh -n "$SB"; echo $?)"

# ===================== TCP: решения по реальному трафику =====================
st_of() { awk -F'|' -v d="$1" '$1 == d { print $3 }' "$T/learned.state" 2>/dev/null; }
until_of() { awk -F'|' -v d="$1" '$1 == d { print $4 }' "$T/learned.state" 2>/dev/null; }
lvl_of() { awk -F'|' -v d="$1" '$1 == d { print $5 }' "$T/learned.state" 2>/dev/null; }
in_rs() { grep -c "\"$1\"" "$T/learned-tunnel.json" 2>/dev/null || true; }
GH2="$(conn a1 github.com direct 600 0) $(conn a2 api.github.com direct 517 0)"

# P1: два зависших HS напрямую -> испытание с ОДНОГО опроса: состояние, rule-set, журнал
reset; conns "$GH2"; POLLS=1 run tick
t "P1 испытание" "probation" "$(st_of github.com)"
t "P1 домен в rule-set" 1 "$(in_rs github.com)"
t "P1 журнал с классами" 1 "$(lg 'github.com -> «тоннель» на испытание 10 мин (хост [a-z.]*; зависания «напрямую»: HS×2)')"
t "P1 синтетических проб нет" 0 "$(cnt "$T/probes.log")"
# P2: через тоннель пошло -> выучен, проба напрямую через сутки
conns "$(conn b1 github.com proxy 900 60000)"; adv 20; POLLS=1 run tick
t "P2 выучен" "learned" "$(st_of github.com)"
t "P2 ступень 1" 1 "$(lvl_of github.com)"
t "P2 проба напрямую через сутки" "$(( NOW0 + 20 + 86400 ))" "$(until_of github.com)"
t "P2 журнал" 1 "$(lg 'github.com выучен «тоннель»: там пошло')"
# P3: испытание, через тоннель тоже висит -> откат, NEG, rule-set без домена
reset; conns "$GH2"; POLLS=1 run tick
conns "$(conn c1 github.com proxy 600 0) $(conn c2 api.github.com proxy 600 0)"; adv 20; POLLS=1 run tick
t "P3 откат" "" "$(st_of github.com)"
t "P3 журнал" 1 "$(lg 'github.com -> обратно «напрямую»: «тоннель» тоже висит')"
t "P3 rule-set без домена" 0 "$(in_rs github.com)"
conns "$GH2"; adv 20; POLLS=1 run tick
t "P3 NEG: не уводит снова" "" "$(st_of github.com)"
# P4: испытание без трафика через тоннель -> откат с NEG 1 ч
reset; conns "$GH2"; POLLS=1 run tick; conns ""; adv 601; POLLS=1 run tick
t "P4 журнал: трафика не было" 1 "$(lg 'github.com -> обратно «напрямую»: за испытание трафика «тоннель» не было; не трогаем 1 ч')"
# P5: контраст — к тому же хосту напрямую что-то нормально идёт -> это простой, не блокировка
reset; conns "$GH2 $(conn ok1 github.com direct 900 300000) $(conn ok2 api.github.com direct 900 300000)"; POLLS=1 run tick
t "P5 контраст: не уводит" "" "$(st_of github.com)"
# P6: контраст по ХОСТУ — www висит, media работает -> уводим домен по зависшему хосту
reset; conns "$(conn g1 www.gq.com direct 900 16366) $(conn g2 www.gq.com direct 950 16366) $(conn g3 media.gq.com direct 900 300000)"
run tick
t "P6 испытание по зависшему хосту" 1 "$(lg 'gq.com -> «тоннель» на испытание 10 мин (хост www.gq.com; зависания «напрямую»: FREEZE×2)')"
# P7: DIAL (набор висит) с одного опроса; молодой набор — нет
reset; conns "$(conn d1 gnode.cloud direct 0 0) $(conn d2 www.gnode.cloud direct 0 0)"; POLLS=1 run tick
t "P7 DIAL -> испытание" "probation" "$(st_of gnode.cloud)"
reset; conns "$(conn d1 gnode.cloud direct 0 0 443 "$YOUNG") $(conn d2 www.gnode.cloud direct 0 0 443 "$YOUNG")"; POLLS=1 run tick
t "P7 молодой набор — нет" "" "$(st_of gnode.cloud)"
# P8: FREEZE только между двумя опросами
reset; conns "$(conn f1 www.gq.com direct 900 16366) $(conn f2 www.gq.com direct 950 16366)"; POLLS=1 run tick
t "P8 один опрос — не FREEZE" "" "$(st_of gq.com)"
# P9b: мелкий живой ответ (204 / long-poll, 300 байт) — не HS; докачанная картинка 20 КБ — не FREEZE
reset; conns "$(conn m1 connectivitycheck.gstatic.com direct 700 300) $(conn m2 connectivitycheck.gstatic.com direct 700 300) $(conn m3 yt3.ggpht.com proxy 900 20000)"; run tick
t "P9b мелкие ответы и картинки — не голоса" 0 "$(( $(cnt "$T/run/cand") + $(cnt "$T/run/candr") ))"
# P9: простаивающий keep-alive (получено много, не растёт) — не голос
reset; conns "$(conn k1 cdn.example.com direct 3000 250000) $(conn k2 cdn.example.com direct 3000 250000)"; run tick
t "P9 idle keep-alive — нет" 0 "$(cnt "$T/run/cand")"
# P10: одно зависшее соединение — мало
reset; conns "$(conn s1 push.example.com direct 300 50)"; run tick
t "P10 одно соединение — нет" "" "$(st_of example.com)"
# P11: plan — только журнал, одна строка
reset plan; conns "$GH2"; POLLS=1 run tick; adv 20; POLLS=1 run tick
t "P11 plan: одна строка" 1 "$(lg 'PLAN увёл бы github.com')"
t "P11 plan: состояния нет" "" "$(st_of github.com)"
t "P11 plan: rule-set не создан" 0 "$( [ -f "$T/learned-tunnel.json" ] && echo 1 || echo 0)"
# P12: guard'ы — канал мёртв / тоннель мёртв -> не уводим
reset; conns "$GH2"; MOCK_YARU_RC=7 POLLS=1 run tick
t "P12 канал мёртв — нет" "" "$(st_of github.com)"
t "P12 журнал guard" 1 "$(lg 'пропуск: канал напрямую не отвечает')"
reset; conns "$GH2"; MOCK_TUN204=000 POLLS=1 run tick
t "P12 тоннель мёртв — нет" "" "$(st_of github.com)"
# P13: исключения (.ru, домен ноды, user-direct), не-direct, не 443/80
reset; conns "$(conn j1 a.yandex.ru direct 600 0) $(conn j2 b.yandex.ru direct 600 0) $(conn j3 x.node.example.net direct 600 0) $(conn j4 y.node.example.net direct 600 0) $(conn j5 a.direct-only.com direct 600 0) $(conn j6 b.direct-only.com direct 600 0) $(conn i1 tun.example.org proxy 600 0) $(conn i2 tun.example.org proxy 600 0) $(conn i3 ssh.example.org direct 600 0 22) $(conn i4 ssh.example.org direct 600 0 22)"
POLLS=1 run tick
t "P13 исключения — голосов нет" 0 "$(cnt "$T/run/cand")"
# P14: eTLD+1 co.uk
reset; conns "$(conn k1 a.b.example.co.uk direct 600 0) $(conn k2 c.example.co.uk direct 600 0)"; POLLS=1 run tick
t "P14 домен второго уровня" "probation" "$(st_of example.co.uk)"
# P15: выученный, срок вышел -> проба напрямую (уходит из rule-set)
reset; echo "github.com|1|learned|$(( NOW0 - 1 ))|1|github.com" > "$T/learned.state"; conns ""; POLLS=1 run tick
t "P15 проба напрямую" "trial" "$(st_of github.com)"
t "P15 вне rule-set" 0 "$(in_rs github.com)"
# P16: проба напрямую, снова висит -> обратно, ступень 2 (3 сут)
conns "$GH2"; adv 20; POLLS=1 run tick
t "P16 обратно в тоннель" "learned" "$(st_of github.com)"
t "P16 ступень 2" 2 "$(lvl_of github.com)"
t "P16 следующая проба через 3 сут" "$(( NOW0 + 20 + 259200 ))" "$(until_of github.com)"
t "P16 снова в rule-set" 1 "$(in_rs github.com)"
# P17: проба напрямую, напрямую пошло (3 соединения) -> забыт
reset; echo "github.com|$NOW0|trial|$(( NOW0 + 1800 ))|1|github.com" > "$T/learned.state"
conns "$(conn o1 github.com direct 900 60000) $(conn o2 api.github.com direct 900 60000) $(conn o3 github.com direct 900 70000)"; adv 20; POLLS=1 run tick
t "P17 забыт" "" "$(st_of github.com)"
t "P17 журнал" 1 "$(lg 'github.com забыт: «напрямую» снова работает')"
# P18: проба напрямую без трафика: до 7 сут ждёт, после — забыт
reset; echo "github.com|$(( NOW0 - 3600 ))|trial|$(( NOW0 - 1 ))|1|github.com" > "$T/learned.state"; conns ""; POLLS=1 run tick
t "P18 ждёт трафика" "trial" "$(st_of github.com)"
echo "github.com|$(( NOW0 - 604801 ))|trial|$(( NOW0 - 1 ))|1|github.com" > "$T/learned.state"; POLLS=1 run tick
t "P18 неделя без трафика — забыт" "" "$(st_of github.com)"
# P19: миграция старого формата состояния
reset; echo "gnode.cloud|1795807562|1|2999999999|0|gnode.cloud" > "$T/learned.state"; conns ""; POLLS=1 run tick
t "P19 миграция -> learned" "learned" "$(st_of gnode.cloud)"
t "P19 срок сохранён" 2999999999 "$(until_of gnode.cloud)"
# P20: лимит доменов
reset; conns "$GH2"; MAX_LEARNED=0 POLLS=1 run tick
t "P20 лимит" 1 "$(lg 'лимит 0 доменов')"
# P21: сбой компиляции — ошибка в журнале
reset; conns "$GH2"; MOCK_SB_FAIL=1 POLLS=1 run tick
t "P21 сбой компиляции" 1 "$(lg 'learned-tunnel не прошёл проверку компиляцией')"
# P22: forget
reset; echo "github.com|1|learned|2999999999|1|github.com" > "$T/learned.state"
run forget github.com
t "P22 forget" "" "$(st_of github.com)"
t "P22 rule-set с заглушкой" 1 "$(grep -c 'learned.invalid' "$T/learned-tunnel.json")"
# P23: свежий лок без ожидания (LOCK_WAIT=0) — тик выходит молча, опросов нет
reset; conns "$GH2"; mkdir -p "$T/sb-learn.lock"; cat "$T/now" > "$T/sb-learn.lock/ts"; run tick
t "P23 лок: опросов не было" 0 "$(cat "$T/conns.cnt" 2>/dev/null || echo 0)"
# P27: свежий лок + ожидание — тик ждёт и сдаётся С ЗАПИСЬЮ в журнал (09.12: раньше выход был молчаливым)
reset; conns "$GH2"; mkdir -p "$T/sb-learn.lock"; cat "$T/now" > "$T/sb-learn.lock/ts"; run_wait tick
t "P27 ожидание лока: опросов не было" 0 "$(cat "$T/conns.cnt" 2>/dev/null || echo 0)"
t "P27 ожидание лока: сдача в журнале" 1 "$(lg 'лок занят')"
# P28: протухший лок (> LOCK_STALE) — вскрываем и работаем (владелец процесса упал)
reset; conns "$GH2"; mkdir -p "$T/sb-learn.lock"; echo $(( NOW0 - 200 )) > "$T/sb-learn.lock/ts"; run tick
t "P28 протухший лок: опросы были" 2 "$(cat "$T/conns.cnt" 2>/dev/null || echo 0)"
# P24: живой формат — соседнее соединение через прокси, > и экранирование в rule не сбивают разбор
reset
printf '{"connections":[{"chains":["pay-provc2-PL","proxy"],"download":45095331,"id":"w0","metadata":{"destinationIP":"185.199.111.133","destinationPort":"443","host":"x.example.org","type":"redirect/redir-in"},"rule":"rule_set=blocked-subnets =\\u003e route(proxy) \\"q\\" {[","rulePayload":"","start":"s","upload":11329},%s,%s],"downloadTotal":1,"memory":1,"uploadTotal":1}' \
	"$(conn w1 site.example.org direct 600 0)" "$(conn w2 b.site.example.org direct 600 0)" > "$T/conns"
POLLS=1 run tick
t "P24 живой формат: испытание" "probation" "$(st_of example.org)"
# P25: формат сменился (id первым) — запасная разбивка + одно предупреждение
reset
xc() { printf '{"id":"%s","metadata":{"destinationPort":"443","host":"%s","sourceIP":"192.168.1.230"},"upload":600,"download":0,"start":"2026-11-27T20:05:23+03:00","chains":["direct"]}' "$1" "$2"; }
printf '{"connections":[%s,%s]}' "$(xc x1 old-site.org)" "$(xc x2 a.old-site.org)" > "$T/conns"
POLLS=1 run tick
t "P25 запасной путь: испытание" "probation" "$(st_of old-site.org)"
t "P25 предупреждение" 1 "$(lg 'формат /connections сменился')"
reset; printf '{"connections":null,"downloadTotal":0,"memory":1,"uploadTotal":0}' > "$T/conns"; POLLS=1 run tick
t "P25 пусто: без предупреждения" 0 "$(lg 'формат /connections сменился')"
# P26: ручная ab — только для человека, ничего не учит
reset; bad_direct gq.com
t "P26 ab" 1 "$(run ab gq.com | grep -c 'gq.com: напрямую bad, тоннель good')"
t "P26 ab ничего не учит" 0 "$(cnt "$T/learned.state")"
t "P26 проба тоннеля — через clash delay, не через -x" 0 "$(grep -c proxy-x "$T/probes.log" 2>/dev/null || true)"



# P27: TCP-сканер — один источник висит на >= 8 разных доменах разом -> игнор, ни одного испытания
reset; SC=""; i=1; while [ $i -le 8 ]; do SC="$SC $(CSIP=192.168.1.227 conn x$i a.scan$i.co.uk direct 600 0) $(CSIP=192.168.1.227 conn y$i b.scan$i.co.uk direct 600 0)"; i=$((i + 1)); done
conns "$SC"; POLLS=1 run tick
t "P27 сканер в журнале" 1 "$(lg 'TCP: 192.168.1.227 за 1800с завис на >= 8 разных доменах')"
t "P27 испытаний нет" 0 "$(cnt "$T/learned.state")"
# P28: домен явно прописан в конфиге (правило владельца) — не учим
reset; echo '{"outbounds":[{"type":"vless","server": "node.example.net"}],"route":{"rules":[{"domain_suffix":["z.ai"],"outbound":"direct"}]}}' > "$T/config.json"
conns "$(conn z1 zcode.z.ai direct 600 0) $(conn z2 api.z.ai direct 600 0)"; POLLS=1 run tick
t "P28 явный домен конфига не учим" "" "$(st_of z.ai)"

# ===================== обратная сторона «напрямую» и маски зон =====================
sd_of() { awk -F'|' -v d="$1" '$1 == d { print $3 }' "$T/learned-direct.state" 2>/dev/null; }
# R1: через тоннель висит (HS×2), к хосту через тоннель ничего не идёт -> «напрямую» на испытание
reset; conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r1 lk.sber-like.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r2 lk.sber-like.com proxy 517 0)"; POLLS=1 run tick
t "R1 испытание «напрямую»" "probation" "$(sd_of sber-like.com)"
t "R1 в learned-direct" 1 "$(grep -c '"sber-like.com"' "$T/learned-direct.json")"
t "R1 журнал" 1 "$(lg 'sber-like.com -> «напрямую» на испытание')"
# R2: напрямую пошло (>= REV_MIN_CONNS соединений) -> выучен «напрямую»
conns "$(conn r3 lk.sber-like.com direct 900 80000) $(conn r4 lk.sber-like.com direct 900 80000)"; adv 20; POLLS=1 run tick
t "R2 выучен «напрямую»" "learned" "$(sd_of sber-like.com)"
# R2b: одно здоровое соединение за испытание — мало (29.11: google.com выучился по 1 соединению)
reset; conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r1 thin.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r2 thin.com proxy 517 0)"; POLLS=1 run tick
t "R2b испытание" "probation" "$(sd_of thin.com)"
conns "$(conn r3 thin.com direct 900 80000)"; adv 20; POLLS=1 run tick
t "R2b рано: не выучен" "probation" "$(sd_of thin.com)"
adv 700; conns ""; POLLS=1 run tick
t "R2b мало доказательств: откат" "" "$(sd_of thin.com)"
t "R2b журнал" 1 "$(lg 'thin.com -> обратно «в тоннель»: мало доказательств (соединений 1 < 2)')"
# R3: явный домен владельца в user-tunnel — обратная сторона не трогает
reset; echo '{"version":3,"rules":[{"domain_suffix":["owner-pick.com",".com"]}]}' > "$T/user-tunnel.json"
conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r1 owner-pick.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r2 www.owner-pick.com proxy 600 0)"; POLLS=1 run tick
t "R3 явный выбор владельца не трогаем" "" "$(sd_of owner-pick.com)"
# R3b: в user-tunnel только ПОДДОМЕН — родителя «напрямую» не учим (29.11: gemini.google.com vs google.com)
reset; echo '{"version":3,"rules":[{"domain_suffix":["gemini.protected.com"]}]}' > "$T/user-tunnel.json"
conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r1 history.protected.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r2 www.protected.com proxy 600 0)"; POLLS=1 run tick
t "R3b родитель защищённого поддомена не учим" "" "$(sd_of protected.com)"
# R4: контраст — к хосту через тоннель что-то нормально идёт -> не «напрямую»
reset; conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r1 api.mixed.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r2 api.mixed.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r3 api.mixed.com proxy 900 300000)"; POLLS=1 run tick
t "R4 контраст тоннеля" "" "$(sd_of mixed.com)"
# R5: домен, который мы сами увели в тоннель, обратная сторона не трогает
reset; echo "ours.com|$NOW0|learned|2999999999|1|ours.com" > "$T/learned.state"
conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r1 ours.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r2 www.ours.com proxy 600 0)"; POLLS=1 run tick
t "R5 свой «в тоннель» не дёргаем" "" "$(sd_of ours.com)"
# R6: в тоннеле по СПИСКАМ блокировок (не по зоне) — обратная сторона не трогает (telegram.org 28.11)
reset; BL="CRULE=rule_set=[ru-blocked itdog-inside up-telegram user-tunnel] => route(proxy)"
conns "$(CRULE='rule_set=[ru-blocked up-telegram] => route(proxy)' conn r1 web.telegram.org proxy 600 0) $(CRULE='rule_set=[ru-blocked up-telegram] => route(proxy)' conn r2 kws2.web.telegram.org proxy 600 0)"; POLLS=1 run tick
t "R6 списки блокировок не трогаем" "" "$(sd_of telegram.org)"
# R6b: слитое правило (списки + tunnel-default в одном) — td не засчитывается (29.11: регрессия конфига)
reset; conns "$(CRULE='rule_set=[ru-blocked user-tunnel tunnel-default] => route(proxy)' conn r1 web.telegram.org proxy 600 0) $(CRULE='rule_set=[ru-blocked user-tunnel tunnel-default] => route(proxy)' conn r2 kws2.web.telegram.org proxy 600 0)"; POLLS=1 run tick
t "R6b слитое правило не даёт td" "" "$(sd_of telegram.org)"
# R7: заморозка через тоннель (tunnel-default) — не повод уводить напрямую
reset; conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r1 img.zone-test.com proxy 900 16366) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r2 img.zone-test.com proxy 950 16366)"; run tick
t "R7 FREEZE через тоннель — нет" "" "$(sd_of zone-test.com)"
# R8: пауза «напрямую» после API-SWITCH governor'а (29.11: шторм нод — «в тоннеле висит всё»)
reset; echo "$(date -d "@$(( NOW0 - 300 ))" '+%Y-%m-%d %H:%M:%S') [POOL] API-SWITCH: pay-prova-US-sb деградировала -> селектор=pay-prova-FR-sb" >> "$T/subhub.log"
conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r1 storm.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r2 storm.com proxy 517 0)"; POLLS=1 run tick
t "R8 шторм: кандидата нет" 0 "$(cnt "$T/run/candr")"
t "R8 журнал паузы" 1 "$(lg 'пропуск: governor недавно переключал ноду')"
adv 1200; conns "$(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r3 calm.com proxy 600 0) $(CRULE='rule_set=[tunnel-default] => route(proxy)' conn r4 calm.com proxy 517 0)"; POLLS=1 run tick
t "R8b тихо: испытание появилось" "probation" "$(sd_of calm.com)"
# R9: окно голосов «напрямую»: протухшие строки candr вычищаются (30.11: копились с 28.11)
reset; mkdir -p "$T/run"; echo "$(( NOW0 - 3600 ))|stale.com|www.stale.com|zz1|HS|1.2.3.4|192.168.1.230" > "$T/run/candr"; conns ""; POLLS=1 run tick
t "R9 протухший голос вычищен" 0 "$(grep -c stale.com "$T/run/candr" 2>/dev/null || true)"
# M1: 5 выученных доменов зоны .xyz -> маска .xyz в learned-tunnel
reset; for i in 1 2 3 4 5; do echo "s$i.xyz|1|learned|2999999999|1|s$i.xyz"; done > "$T/learned.state"; conns ""; POLLS=1 run tick
t "M1 маска .xyz" "mask" "$(st_of .xyz)"
t "M1 маска в rule-set" 1 "$(grep -c '"\.xyz"' "$T/learned-tunnel.json")"
# M2: в зоне появился домен «напрямую» -> маска снимается
echo "odd.xyz|1|learned|2999999999|1|odd.xyz" > "$T/learned-direct.state"; POLLS=1 run tick
t "M2 маска снята" "" "$(st_of .xyz)"
t "M2 журнал" 1 "$(lg 'маска .xyz («тоннель») снята')"
# M3: RU-зоны и зоны, заданные владельцем, масками не трогаем
reset; for i in 1 2 3 4 5; do echo "s$i.kz|1|learned|2999999999|1|s$i.kz"; echo "z$i.dev|1|learned|2999999999|1|z$i.dev"; done > "$T/learned.state"
echo '{"version":3,"rules":[{"domain_suffix":[".dev"]}]}' > "$T/user-tunnel.json"; conns ""; POLLS=1 run tick
t "M3 .kz не маскируем" "" "$(st_of .kz)"
t "M3 .dev задан владельцем" "" "$(st_of .dev)"
# M4: plan — маски только в журнал
reset plan; for i in 1 2 3 4 5; do echo "s$i.xyz|1|learned|2999999999|1|s$i.xyz"; done > "$T/learned.state"; conns ""; POLLS=1 run tick
t "M4 plan: маски нет" "" "$(st_of .xyz)"
t "M4 plan: журнал" 1 "$(lg 'PLAN маска .xyz')"

# ===================== детектор банов через тоннель (этап 0) =====================
# мок: curl -x -> $MOCK_T/tunnel.<хост> (код размер ...), curl --interface -> $MOCK_T/direct.<хост>
sd2_of() { awk -F'|' -v d="$1" '$1 == d { print $3 }' "$T/learned-direct.state" 2>/dev/null; }
tun_probes() { grep -c '^tunnel ' "$T/probes.log" 2>/dev/null || echo 0; }
TDR="rule_set=[tunnel-default] => route(proxy)"
# B0: дефолт файла (без BAN_ENABLE в окружении) — детектор молчит: ни проб, ни состояния
reset; printf '403 120' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 120)"; POLLS=1 run_off tick
t "B0 дефолт выключен: состояния нет" "" "$(sd2_of reddit.com)"
t "B0 дефолт выключен: проб не было" 0 "$(tun_probes)"
# B1: через тоннель бан (403), напрямую нормально -> испытание «напрямую» (тот же state-машина)
reset; printf '403 120' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 120)"; POLLS=1 run tick
t "B1 испытание «напрямую»" "probation" "$(sd2_of reddit.com)"
t "B1 домен в learned-direct" 1 "$(grep -c '"reddit.com"' "$T/learned-direct.json")"
t "B1 журнал" 1 "$(lg 'reddit.com -> «напрямую» на испытание')"
# B2: через тоннель ответ нормальный -> не бан, не переводим
reset; printf '200 300000 0.200 1.500' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 2000)"; POLLS=1 run tick
t "B2 нормальный ответ — не бан" "" "$(sd2_of reddit.com)"
t "B2 проба была" 1 "$(tun_probes)"
t "B2 в learned-direct нет" 0 "$(if [ -f "$T/learned-direct.json" ]; then awk '/reddit.com/{c++} END{print c+0}' "$T/learned-direct.json"; else echo 0; fi)"
# B3: и напрямую плохо (сайт лежит сам) -> вердикта нет
reset; printf '403 120' > "$T/tunnel.www.reddit.com"; printf '403 90' > "$T/direct.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 120)"; POLLS=1 run tick
t "B3 напрямую тоже плохо — не бан" "" "$(sd2_of reddit.com)"
# B4: редирект на чужой домен -> бан
reset; printf '302 3000 0.100 0.200 https://blockpage.example.net/' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 3000)"; POLLS=1 run tick
t "B4 редирект на чужой домен — бан" "probation" "$(sd2_of reddit.com)"
# B4b: редирект на СВОЙ домен -> не бан
reset; printf '302 3000 0.100 0.200 https://www.reddit.com/login' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 3000)"; POLLS=1 run tick
t "B4b редирект на свой домен — не бан" "" "$(sd2_of reddit.com)"
# B5: домен владельца (user-tunnel) с баном -> только отчёт, не трогаем
reset; echo '{"version":3,"rules":[{"domain_suffix":["ownerban.com"]}]}' > "$T/user-tunnel.json"
printf '403 120' > "$T/tunnel.www.ownerban.com"
conns "$(CRULE='rule_set=[user-tunnel] => route(proxy)' conn b1 www.ownerban.com proxy 900 120)"; POLLS=1 run tick
t "B5 список владельца — не переучиваем" "" "$(sd2_of ownerban.com)"
t "B5 отчёт в журнале" 1 "$(lg 'ownerban.com: через тоннель бан, но домен в тоннеле по выбору владельца')"
# B6: наш собственный learned-tunnel хост -> не трогаем (уже решили сами)
reset; echo "reddit.com|1|learned|2999999999|1|reddit.com" > "$T/learned.state"
printf '403 120' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 120)"; POLLS=1 run tick
t "B6 свой learned-tunnel не трогаем" "" "$(sd2_of reddit.com)"
t "B6 проб не было" 0 "$(tun_probes)"
# B7: план-режим — только журнал
reset plan; printf '403 120' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 120)"; POLLS=1 run tick
t "B7 plan: состояния нет" "" "$(sd2_of reddit.com)"
t "B7 plan: журнал" 1 "$(lg 'PLAN увёл бы reddit.com «напрямую»')"
# B8: карантин — второй тик не пробует тот же домен заново
reset; printf '403 120' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 120)"; POLLS=1 run tick
n1=$(tun_probes); adv 30; conns "$(CRULE="$TDR" conn b2 www.reddit.com proxy 900 120)"; POLLS=1 run tick
t "B8 карантин: проб не добавилось" "$n1" "$(tun_probes)"
# B9: лимит проб за тик
reset; i=1; while [ $i -le 8 ]; do printf '200 300000 0.200 1.500' > "$T/tunnel.h$i.d$i.com"; i=$(( i + 1 )); done
CS=""; i=1; while [ $i -le 8 ]; do CS="$CS $(CRULE="$TDR" conn x$i h$i.d$i.com proxy 900 300)"; i=$(( i + 1 )); done
conns "$CS"; export BAN_MAX_PROBES=3; POLLS=1 run tick; unset BAN_MAX_PROBES
t "B9 лимит проб за тик" 3 "$(tun_probes)"
# B10: мало свободной памяти -> не проверяем
reset; printf 'MemAvailable: 20000' > "$T/meminfo"; printf '403 120' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 120)"
export LEARN_MEM_FILE="$T/meminfo"; POLLS=1 run tick; unset LEARN_MEM_FILE
t "B10 мало памяти — не бан" "" "$(sd2_of reddit.com)"
t "B10 журнал памяти" 1 "$(lg 'мало свободной памяти')"
# B11: не tunnel-default (списки блокировок) -> кандидатом бана не считаем
reset; printf '403 120' > "$T/tunnel.www.reddit.com"
conns "$(CRULE='rule_set=[ru-blocked up-telegram] => route(proxy)' conn b1 www.reddit.com proxy 900 120)"; POLLS=1 run tick
t "B11 не tunnel-default — не бан" "" "$(sd2_of reddit.com)"
t "B11 проб не было" 0 "$(tun_probes)"
# B12: прямой ответ 200, но через тоннель 403 -> бан (код важнее размера)
reset; printf '403 5000 0.100 0.200' > "$T/tunnel.www.reddit.com"
conns "$(CRULE="$TDR" conn b1 www.reddit.com proxy 900 5000)"; POLLS=1 run tick
t "B12 код 403 важнее размера" "probation" "$(sd2_of reddit.com)"

# ---------- UDP ----------
DC1="$(uconn u1 104.29.136.189 19327 192.168.1.164 9000 300 direct)"
DC2="$(uconn u2 104.29.136.25 19299 192.168.1.164 12000 0 direct)"
# U1: два мёртвых прямых потока к одной /24 -> испытание, сеть в learned-tunnel-ip, журнал
reset; conns "$DC1 $DC2"; run tick
t "U1 испытание в состоянии" "probation" "$(awk -F'|' '$1=="104.29.136.0/24"{print $3}' "$T/learned-udp.state")"
t "U1 сеть в rule-set" 1 "$(grep -c '"104.29.136.0/24"' "$T/learned-tunnel-ip.json")"
t "U1 журнал" 1 "$(lg 'UDP 104.29.136.0/24 -> тоннель на испытание')"
# U2: через тоннель ожило (поток через proxy, получено много) -> выучена
conns "$(uconn u3 104.29.136.189 19327 192.168.1.164 50000 900000 proxy)"; adv 30; run tick
t "U2 выучена" "learned" "$(awk -F'|' '$1=="104.29.136.0/24"{print $3}' "$T/learned-udp.state")"
t "U2 журнал" 1 "$(lg 'UDP 104.29.136.0/24 выучена')"
# U3: выученная остаётся после конца испытания и без новых голосов
conns ""; adv 700; run tick
t "U3 выученная не откатывается" "learned" "$(awk -F'|' '$1=="104.29.136.0/24"{print $3}' "$T/learned-udp.state")"
# U4: испытание, через тоннель тоже мёртво -> откат, NEG, сеть убрана из rule-set
reset; conns "$DC1 $DC2"; run tick
conns "$(uconn u5 104.29.136.189 19327 192.168.1.164 9000 0 proxy)"; adv 30; run tick
adv 600; conns ""; run tick
t "U4 откат: состояния нет" 0 "$(cnt "$T/learned-udp.state")"
t "U4 журнал: тоннель тоже без ответа" 1 "$(lg 'UDP 104.29.136.0/24 -> снова напрямую: через тоннель тоже без ответа')"
t "U4 сеть убрана из rule-set" 0 "$(grep -c '104.29.136.0' "$T/learned-tunnel-ip.json")"
conns "$DC1 $DC2"; adv 30; run tick
t "U4 NEG: повторно не уводит" 0 "$(cnt "$T/learned-udp.state")"
# U5: испытание без трафика через тоннель -> откат с коротким NEG (1 ч)
reset; conns "$DC1 $DC2"; run tick; conns ""; adv 601; run tick
t "U5 журнал: трафика не было" 1 "$(lg 'за испытание трафика через тоннель не было; повторно не раньше чем через 60 мин')"
# U6: фильтры — порт < 1024, не LAN-источник (tun роутера), молодой поток, много получено
reset
conns "$(uconn f1 31.24.231.76 554 192.168.1.227 16000 0 direct) $(uconn f2 31.24.231.9 554 192.168.1.227 16000 0 direct) \
$(uconn f3 45.1.1.1 40000 172.18.0.1 16000 0 direct) $(uconn f4 45.1.1.2 40000 172.18.0.1 16000 0 direct) \
$(uconn f5 46.1.1.1 40000 192.168.1.5 16000 0 direct "$YOUNG") $(uconn f6 46.1.1.2 40000 192.168.1.5 16000 0 direct "$YOUNG") \
$(uconn f7 47.1.1.1 40000 192.168.1.5 16000 9000 direct) $(uconn f8 47.1.1.2 40000 192.168.1.5 16000 9000 direct)"
run tick
t "U6 фильтры: голосов нет" 0 "$(cnt "$T/run/ucand")"
# U7: сканер — один источник шлёт в 8 разных /24 -> игнор, ни одной сети не уведено
reset; SC=""; i=1; while [ $i -le 8 ]; do SC="$SC $(uconn s$i 60.$i.1.1 3000$i 192.168.1.99 9000 0 direct) $(uconn z$i 60.$i.1.2 3000$i 192.168.1.99 9000 0 direct)"; i=$((i + 1)); done
conns "$SC"; run tick
t "U7 сканер в журнале" 1 "$(lg 'UDP: 192.168.1.99 шлёт в >= 8 недоступных сетей')"
t "U7 ни одной сети не уведено" 0 "$(cnt "$T/learned-udp.state")"
# U8: plan — только журнал
reset plan; conns "$DC1 $DC2"; run tick
t "U8 plan: журнал" 1 "$(lg 'PLAN увёл бы UDP 104.29.136.0/24')"
t "U8 plan: состояния нет" 0 "$(cnt "$T/learned-udp.state")"
# U9: выученная без трафика 30 сут -> забыта
reset; echo "104.29.136.0/24|1|learned|0|$(( NOW0 - 2592001 ))" > "$T/learned-udp.state"; conns ""
run tick
t "U9 забыта через 30 сут" 0 "$(cnt "$T/learned-udp.state")"
# U10: сбой компиляции rule-set — ошибка в журнале
reset; conns "$DC1 $DC2"; MOCK_SB_FAIL=1 run tick
t "U10 сбой компиляции в журнале" 1 "$(lg 'learned-tunnel-ip не прошёл проверку компиляцией')"
# U11: forget-udp
reset; echo "104.29.136.0/24|1|learned|0|$NOW0" > "$T/learned-udp.state"
run forget-udp 104.29.136.0/24
t "U11 forget-udp" 0 "$(cnt "$T/learned-udp.state")"
t "U11 rule-set с заглушкой" 1 "$(grep -c '192.0.2.255/32' "$T/learned-tunnel-ip.json")"
# U12: отметка тика для health
reset; conns ""; run tick
t "U12 last-tick записан" "$NOW0" "$(cat "$T/run/last-tick")"

# V: status печатает режим
reset; t "V status" 1 "$(run status | grep -c 'режим: apply')"

rm -rf "$T"
echo "═══ ИТОГ: ok=$ok fail=$fail ═══"
[ "$fail" = "0" ]
