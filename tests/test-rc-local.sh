#!/bin/sh
# Локальный тест загрузочного вызова: только моки, без выполнения остального rc.local.
# bash tests/test-rc-local.sh (также работает через POSIX sh).
ROOT=$(cd "$(dirname "$0")/.." && pwd) || exit 1
RC="$ROOT/jeton/rc.local"
ok=0; fail=0
t() {
    if [ "$2" = "$3" ]; then
        ok=$((ok + 1)); echo "ok   $1"
    else
        fail=$((fail + 1)); echo "FAIL $1: ждали [$2], получили [$3]"
    fi
}

t 'sh -n rc.local' 0 "$(sh -n "$RC"; echo $?)"
t 'sh -n теста' 0 "$(sh -n "$0"; echo $?)"
active=$(sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' "$RC")
boot=$(printf '%s\n' "$active" | grep '/opt/etc/zapret[.]sh')
t 'единственная строка запуска' 1 "$(printf '%s\n' "$boot" | grep -c .)"
# Строгий allowlist перед исполнением: без source/eval/exec, обхода гвардов,
# записи в конфиг/крон/rc.local, прямого запуска движка или перехвата nft.
expected='( sleep 120 && sh /opt/etc/zapret.sh start ) >/dev/null 2>&1 &'
t 'безопасный фоновый вызов штатного start' "$expected" "$boot"
t 'нет обхода гвардов и прямого управления полосой' 0 "$(printf '%s\n' "$active" | grep -Ec 'ZAPRET_|tpws|nfqws|zapret[.]nft|inet[[:space:]]+zapret|redirect to :10900')"

if [ "$boot" = "$expected" ]; then
    cd "$ROOT" || exit 1
    mkdir -p .work || exit 1
    T=$(mktemp -d .work/rc-local-test.XXXXXX) || exit 1
    # Удаляем только собственный каталог mktemp внутри .work.
    trap 'rm -rf "$T"' 0
    trap 'exit 1' 1 2 3 15
    export T
    before=$(cksum < "$RC")
    # Функции подменяют только sleep и sh в извлечённой строке.
    # Мок start моделирует существующий PID-гард; реальный zapret не запускается.
    harness='
sleep() { printf "%s\n" "$*" >> "$T/sleeps"; return "${SLEEP_RC:-0}"; }
sh() {
    printf "%s\n" "$*" >> "$T/calls"
    [ "$#" = 2 ] && [ "$1" = /opt/etc/zapret.sh ] && [ "$2" = start ] || return 99
    [ "${START_RC:-0}" = 0 ] || return "$START_RC"
    if [ ! -f "$T/alive" ]; then
        : > "$T/alive"
        echo started >> "$T/starts"
    fi
}
'
    run() {
        # -e проверяет, что ошибка ребёнка не прерывает загрузочный shell.
        command sh -e -c "$harness
$boot
echo continued
wait
"
    }
    t 'первый запуск продолжает rc.local' continued "$(run)"
    t 'повторный запуск продолжает rc.local' continued "$(run)"
    t 'оба вызова дошли до штатного start' 2 "$(wc -l < "$T/calls" | tr -d ' ')"
    t 'PID-гард не создаёт второй движок' 1 "$(wc -l < "$T/starts" | tr -d ' ')"
    t 'задержка перед каждым запуском' '120
120' "$(cat "$T/sleeps")"
    for code in 1 2 126 127 137; do
        t "ошибка start $code не прерывает rc.local" continued "$(START_RC=$code run)"
    done
    calls=$(cksum < "$T/calls")
    t 'ошибка sleep не прерывает rc.local' continued "$(SLEEP_RC=1 run)"
    t 'при ошибке sleep start не вызывается' "$calls" "$(cksum < "$T/calls")"
    t 'повторный запуск не дописывает строку в rc.local' "$before" "$(cksum < "$RC")"
fi

# 09.12: резолвер роутера - dnsmasq первым (чистые ответы для хостов полосы),
# апстрим провайдера остаётся вторым. Блок идемпотентен и ничего не теряет.
resolv_block=$(sed -n '/^if \[ -s \/etc\/resolv.conf \]/,/^fi$/p' "$RC")
if [ -n "$resolv_block" ]; then t 'блок резолвера найден' 1 1; else t 'блок резолвера найден' 1 0; fi
if [ -n "$resolv_block" ]; then
    cd "$ROOT" || exit 1
    printf 'nameserver 185.211.245.131\nnameserver 141.95.97.120\n' > "$T/resolv.conf"
    rblock=$(printf '%s\n' "$resolv_block" | sed "s#/etc/resolv.conf#$T/resolv.conf#g; s#/tmp/resolv.conf.new#$T/resolv.conf.new#g")
    ( cd "$ROOT" && sh -c "$rblock" ) >/dev/null 2>&1
    t 'резолвер dnsmasq добавлен' 3 "$(grep -c '^nameserver' "$T/resolv.conf")"
    t 'dnsmasq стал первым' 'nameserver 127.0.0.1' "$(head -1 "$T/resolv.conf")"
    t 'резолвер провайдера сохранён' 1 "$(grep -c '185.211.245.131' "$T/resolv.conf")"
    t 'второй резолвер провайдера сохранён' 1 "$(grep -c '141.95.97.120' "$T/resolv.conf")"
    rbefore=$(cksum < "$T/resolv.conf")
    ( cd "$ROOT" && sh -c "$rblock" ) >/dev/null 2>&1
    t 'повторный запуск не дублирует строку' "$rbefore" "$(cksum < "$T/resolv.conf")"
    t 'файл резолвера не пуст после блока' 3 "$(grep -c '^nameserver' "$T/resolv.conf")"
fi

echo "ИТОГ ok=$ok fail=$fail"
[ "$fail" -eq 0 ]
