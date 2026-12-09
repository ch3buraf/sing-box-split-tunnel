#!/usr/bin/env bash
# test-dns-pool.sh — тесты dns-pool.sh (local-direct + контур doh-direct) на моках, на ПК.
# Роутер и сеть не трогаются: drill / nslookup / sing-box / curl / ping / timeout подменены
# (tests/dnspool-mock/bin), init-скрипт — мок-файл в песочнице (в скрипте INIT переопределяется
# через SINGBOX_INIT; при DNSPOOL_TEST=1 песочница = DNSPOOL_TEST_DIR, по умолчанию /tmp/dnspool-test).
#
#   bash test-dns-pool.sh              все сценарии
#   bash test-dns-pool.sh A B DOH1     только перечисленные
#
# Сценарий = один или несколько тиков (тик = запуск dns-pool.sh). Каждый сценарий —
# инцидент из журнала или гарантия, которую нельзя потерять.
HERE=$(cd "$(dirname "$0")/.." && pwd)   # корень репо
MOCKBIN="$HERE/tests/dnspool-mock/bin"
T="/tmp/dnspool-test"          # песочница == DNSPOOL_TEST_DIR (код скрипта знает этот путь по умолчанию)
rm -rf "$T"; mkdir -p "$T"
export PATH="$MOCKBIN:$PATH"
export DNSPOOL_TEST=1 DNSPOOL_TEST_DIR="$T"

PASS=0; FAIL=0; OUT=""
ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; [ -n "$2" ] && printf '%s\n' "$2" | sed 's/^/       | /' | head -"${TRACE_LINES:-20}"; }
assert_eq()  { if [ "$2" = "$3" ]; then ok "$1 = $2"; else bad "$1: ожидалось '$2', факт '$3'" "$OUT"; fi; }
assert_has() { if grep -q -- "$2" <<<"$OUT"; then ok "$1: есть '$2'"; else bad "$1: нет '$2'" "$OUT"; fi; }
assert_not() { if grep -q -- "$2" <<<"$OUT"; then bad "$1: есть '$2'" "$OUT"; else ok "$1: нет '$2'"; fi; }
begin() { echo; echo "== $1"; }

json_ok() {  # фикстура остаётся валидным JSON; в WSL команды python нет — берём python3
  _py=$(command -v python || command -v python3) || return 1
  "$_py" -I -c "import json,sys; json.load(open(sys.argv[1], encoding='utf-8'))" "$T/config.json" 2>/dev/null
}

write_fixture() {  # $1 = "split" | "nosplit"
  local mode="$1" doh
  doh='      {
        "type": "https",
        "tag": "doh-direct",
        "server": "1.1.1.1",
        "path": "/dns-query"
      },
'
  {
    echo '{'
    echo '  "log": {'
    echo '    "level": "warn"'
    echo '  },'
    echo '  "dns": {'
    echo '    "servers": ['
    echo '      {'
    echo '        "type": "udp",'
    echo '        "tag": "local-direct",'
    echo '        "server": "212.109.221.20"'
    echo '      },'
    echo '      {'
    echo '        "type": "https",'
    echo '        "tag": "remote-doh",'
    echo '        "server": "1.1.1.1",'
    echo '        "path": "/dns-query",'
    echo '        "detour": "proxy"'
    echo '      },'
    [ "$mode" = "split" ] && printf '%s' "$doh"
    echo '      {'
    echo '        "type": "udp",'
    echo '        "tag": "ru-dns",'
    echo '        "server": "77.88.8.8"'
    echo '      }'
    echo '    ],'
    echo '    "rules": ['
    echo '      {'
    echo '        "domain_suffix": ['
    echo '          ".ru"'
    echo '        ],'
    echo '        "server": "local-direct"'
    echo '      }'
    echo '    ],'
    echo '    "final": "doh-direct"'
    echo '  },'
    echo '  "inbounds": ['
    echo '    {'
    echo '      "type": "redirect",'
    echo '      "tag": "redir-in",'
    echo '      "listen": "0.0.0.0",'
    echo '      "listen_port": 7878'
    echo '    },'
    echo '    {'
    echo '      "type": "direct",'
    echo '      "tag": "dns-in",'
    echo '      "listen": "127.0.0.1",'
    echo '      "listen_port": 5335'
    echo '    }'
    echo '  ],'
    echo '  "outbounds": ['
    echo '    {'
    echo '      "type": "direct",'
    echo '      "tag": "direct"'
    echo '    }'
    echo '  ]'
    echo '}'
  } > "$T/config.json"
}

# init-мок: пишет вызовы stop/start/restart
printf '%s\n' '#!/usr/bin/env bash' 'echo "$1" >> "'"$T"'/init.calls"' > "$T/init-mock"
chmod +x "$T/init-mock"

tick() {  # один тик governor'а; OUT = stdout (журнал в тестовом режиме)
  OUT=$(cd "$HERE" && sh jeton/dns-pool.sh 2>&1)
}
reset() {  # чистая песочница для сценария: управляющие файлы, состояние, вызовы моков
  rm -f "$T"/local-dead "$T"/local-dead-except "$T"/doh-dead "$T"/check-fail \
        "$T"/chan-dead "$T"/dohcand-dead "$T"/wire-dead "$T"/verify-fail \
        "$T"/init.calls "$T"/sing-box.calls "$T"/drill.calls "$T"/curl.calls \
        "$T"/state "$T"/state-doh "$T"/config.json.dnsbak "$T"/config.json.new \
        "$T"/dnspool.lastok "$T"/dnspool-doh.lastok \
        "$T"/dnspool-doh.lastchange "$T"/dnspool-doh.alldead "$T"/dohwire.bin
  unset SBSTART
  export DNSWAN="192.168.0.2"   # WAN для wire-проб (на роутере берётся из ip route)
}
srv_of() {  # $1 = tag -> "server" из живой фикстуры
  awk -v t="\"tag\": \"$1\"" 'index($0,t)>0 {f=1}
      f && /"server":/ {gsub(/[\",]/,""); sub(/^[ \t]*server: */,""); print; exit}' "$T/config.json"
}

SCEN="${*:-A B1 B2 B3 C D1 D2 E F G H I K L M POOLTEST DOH}"

# (a) всё живо — без изменений
case " $SCEN " in *" A "*)
begin "A: всё живо — скрипт молчит и ничего не меняет"
reset; write_fixture split
tick
assert_eq "local-direct server" "212.109.221.20" "$(srv_of local-direct)"
assert_eq "doh-direct server"   "1.1.1.1"        "$(srv_of doh-direct)"
assert_eq "init вызовов"        "0"              "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
assert_not "нет ROTATE" "ROTATE"
assert_has "часовой OK local" "OK cur=212.109.221.20"
assert_has "часовой OK doh" "doh: OK cur=1.1.1.1"
json_ok && ok "конфиг — валидный JSON" || bad "конфиг сломан"
;; esac

# (b) doh-direct умер: 1 тик ждём, 2-й — ротация на 1.0.0.1
case " $SCEN " in *" B1 "*)
begin "B1: doh-direct провален 1 тик — ждём"
reset; write_fixture split
touch "$T/doh-dead"
tick
assert_has "DEAD x1/2 doh" "doh: DEAD x1/2 cur=1.1.1.1"
assert_eq "doh-direct ещё 1.1.1.1" "1.1.1.1" "$(srv_of doh-direct)"
assert_eq "init вызовов" "0" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
;; esac

case " $SCEN " in *" B2 "*)
begin "B2: doh-direct провален 2 тика — ротация на 1.0.0.1"
reset; write_fixture split
touch "$T/doh-dead"
echo "1.1.1.1" > "$T/wire-dead"   # wire-format НАПРЯМУЮ к текущему тоже мёртв
tick; tick
assert_has "ROTATE doh" "doh: ROTATE 1.1.1.1 -> 1.0.0.1"
assert_eq "doh-direct = 1.0.0.1" "1.0.0.1" "$(srv_of doh-direct)"
assert_eq "local-direct не тронут" "212.109.221.20" "$(srv_of local-direct)"
grep -q "check" "$T/sing-box.calls" && ok "sing-box check вызван" || bad "check не вызван"
grep -q "stop"  "$T/init.calls" && ok "рестарт: stop" || bad "нет stop"
grep -q "start" "$T/init.calls" && ok "рестарт: start" || bad "нет start"
assert_has "VERIFY OK" "doh: VERIFY OK cur=1.0.0.1"
json_ok && ok "конфиг — валидный JSON" || bad "конфиг сломан"
;; esac

case " $SCEN " in *" B3 "*)
begin "B3: кулдаун — ре-промо 1.1.1.1 после ротации (первый живой вне кулдауна)"
reset; write_fixture split
touch "$T/doh-dead"
echo "1.1.1.1" > "$T/wire-dead"
tick; tick            # ротация на 1.0.0.1, кулдаун 6ч на 1.1.1.1
rm -f "$T/doh-dead"   # всё ожило: 1.0.0.1 жив (голова пула 1.1.1.1 в кулдауне)
OUT=$(cd "$HERE" && sh jeton/dns-pool.sh 2>&1)
assert_has "doh OK на 1.0.0.1" "doh: OK cur=1.0.0.1"
;; esac

# (c) check провален -> откат конфига, рестарта нет
case " $SCEN " in *" C "*)
begin "C: sing-box check fail -> откат конфига и без рестарта"
reset; write_fixture split
touch "$T/doh-dead" "$T/check-fail"
echo "1.1.1.1" > "$T/wire-dead"
tick; tick
assert_has "CHECK FAIL doh" "doh: CHECK FAIL при ротации 1.1.1.1->1.0.0.1"
assert_eq "doh-direct откатился на 1.1.1.1" "1.1.1.1" "$(srv_of doh-direct)"
assert_eq "init вызовов" "0" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
json_ok && ok "конфиг — валидный JSON" || bad "конфиг сломан"
;; esac

# (d) изоляция контуров
case " $SCEN " in *" D1 "*)
begin "D1: смерть local-direct не трогает doh-direct"
reset; write_fixture split
touch "$T/local-dead"
printf '193.58.251.251\n' > "$T/local-dead-except"   # живой кандидат для ротации
tick; tick
assert_has "ROTATE local" "ROTATE 212.109.221.20 -> 193.58.251.251"
assert_eq "doh-direct не тронут" "1.1.1.1" "$(srv_of doh-direct)"
;; esac

case " $SCEN " in *" D2 "*)
begin "D2: смерть doh-direct не трогает local-direct"
reset; write_fixture split
touch "$T/doh-dead"
tick; tick
assert_eq "local-direct не тронут" "212.109.221.20" "$(srv_of local-direct)"
;; esac

# (e) ALLDEAD doh -> ждём
case " $SCEN " in *" E "*)
begin "E: все doh-кандидаты мертвы -> ALLDEAD, конфиг не меняется"
reset; write_fixture split
touch "$T/doh-dead"
echo "ALL" > "$T/wire-dead"; echo "ALL" > "$T/dohcand-dead"
tick; tick
assert_eq "doh-direct не изменён" "1.1.1.1" "$(srv_of doh-direct)"
assert_eq "init вызовов" "0" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
[ -f "$T/dnspool-doh.alldead" ] && ok "ALLDEAD: маркер эпизода записан (лог один раз)" || bad "нет маркера ALLDEAD"
;; esac

# (f) split выключен (блока doh-direct нет) — doh-контур молчит
case " $SCEN " in *" F "*)
begin "F: split off — doh-контур молчит"
reset; write_fixture nosplit
touch "$T/doh-dead"
tick
assert_not "нет doh-строк в журнале" "doh:"
assert_eq "init вызовов" "0" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
assert_has "local-direct обслужен" "OK cur=212.109.221.20"
json_ok && ok "конфиг — валидный JSON" || bad "конфиг сломан"
;; esac

# (g) канал лежит — ротации нет
case " $SCEN " in *" G "*)
begin "G: канал лежит — doh-ротация пропущена (channel-guard)"
reset; write_fixture split
touch "$T/doh-dead" "$T/chan-dead"
tick; tick
assert_has "CHANNEL degraded doh" "doh: CHANNEL degraded"
assert_eq "doh-direct не изменён" "1.1.1.1" "$(srv_of doh-direct)"
assert_eq "init вызовов" "0" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
;; esac

# (h) идемпотентность правки: серия ротаций не ломает JSON
case " $SCEN " in *" H "*)
begin "H: серия правок (1.1.1.1->1.0.0.1->8.8.8.8) — JSON жив, блоки соседей целы"
reset; write_fixture split
touch "$T/doh-dead"
echo "1.1.1.1" > "$T/wire-dead"
tick; tick                                   # -> 1.0.0.1
printf '1.1.1.1\n1.0.0.1\n' > "$T/wire-dead"
rm -f "$T/doh-dead" "$T/dnspool-doh.lastchange"; touch "$T/doh-dead"   # 1.0.0.1 умер дважды
tick; tick                                   # -> 8.8.8.8
assert_eq "doh-direct = 8.8.8.8" "8.8.8.8" "$(srv_of doh-direct)"
assert_eq "remote-doh цел" "1.1.1.1" "$(awk -v t='"tag": "remote-doh"' 'index($0,t)>0{f=1} f&&/"server":/{gsub(/[\",]/,""); sub(/^[ \t]*server: */,""); print; exit}' "$T/config.json")"
json_ok && ok "конфиг — валидный JSON после 2 ротаций" || bad "конфиг сломан"
;; esac

# (и) ложное срабатывание: :5335 не отвечает, но текущий сервер жив wire-format'ом напрямую
case " $SCEN " in *" I "*)
begin "I: :5335 молчит, но 1.1.1.1 напрямую жив (wire 200) — НЕ переключаем"
reset; write_fixture split
touch "$T/doh-dead"          # wire-dead НЕ ставим: mock отвечает 200 на wire-пробу
tick; tick
assert_has "подтверждение напрямую" "напрямую жив (wire 200) — дело не в сервере"
assert_not "нет ротации" "doh: ROTATE"
assert_eq "doh-direct остался 1.1.1.1" "1.1.1.1" "$(srv_of doh-direct)"
assert_eq "init вызовов" "0" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
;; esac

# (к) не раньше 180 с после старта sing-box
case " $SCEN " in *" K "*)
begin "K: sing-box стартовал 60 с назад — ротация отложена; после 180 с — идёт"
reset; write_fixture split
touch "$T/doh-dead"; echo "1.1.1.1" > "$T/wire-dead"
export SBSTART=$(( $(date +%s) - 60 ))
tick; tick
assert_has "отложено (<180с)" "sing-box работает <180с — ротация отложена"
assert_eq "doh-direct ещё 1.1.1.1" "1.1.1.1" "$(srv_of doh-direct)"
assert_eq "init вызовов" "0" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
export SBSTART=$(( $(date +%s) - 300 ))
tick
assert_has "ROTATE после 180с" "doh: ROTATE 1.1.1.1 -> 1.0.0.1"
;; esac

# (л) не чаще одной смены за 30 мин
case " $SCEN " in *" L "*)
begin "L: смена 5 мин назад — лимит 1/30мин; после снятия лимита ротация идёт"
reset; write_fixture split
touch "$T/doh-dead"; echo "1.1.1.1" > "$T/wire-dead"
echo "$(date +%s)" > "$T/dnspool-doh.lastchange"   # смена была только что
tick; tick
assert_has "лимит 30мин" "лимит 1/30мин, жду"
assert_eq "doh-direct ещё 1.1.1.1" "1.1.1.1" "$(srv_of doh-direct)"
assert_eq "init вызовов" "0" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
rm -f "$T/dnspool-doh.lastchange"
tick
assert_has "ROTATE после лимита" "doh: ROTATE 1.1.1.1 -> 1.0.0.1"
;; esac

# (м) верификация после рестарта провалилась -> откат конфига + повторный рестарт
case " $SCEN " in *" M "*)
begin "M: VERIFY FAIL после рестарта -> откат на 1.1.1.1 и повторный рестарт"
reset; write_fixture split
touch "$T/doh-dead"; echo "1.1.1.1" > "$T/wire-dead"; touch "$T/verify-fail"
tick; tick
assert_has "VERIFY FAIL" "doh: VERIFY FAIL после рестарта cur=1.0.0.1"
assert_has "ROLLBACK APPLY" "doh: ROLLBACK APPLY -> 1.1.1.1"
assert_eq "doh-direct откатился" "1.1.1.1" "$(srv_of doh-direct)"
assert_eq "init вызовов (2 рестарта)" "4" "$(cat "$T/init.calls" 2>/dev/null | wc -l)"
json_ok && ok "конфиг — валидный JSON" || bad "конфиг сломан"
;; esac

# POOLTEST: контракт «форс-тест без рестартов» не сломан
case " $SCEN " in *" POOLTEST "*)
begin "POOLTEST: DNSFORCETEST форсит local-direct, рестартов нет, doh-контур тоже без рестартов"
reset
rm -f /tmp/dnstest-state /tmp/dnstest-doh-state /tmp/dnspool.lastok /tmp/dnspool-doh.lastok
write_fixture split
cp "$T/config.json" /tmp/dnstest.json
rm -f /tmp/dnstest-state   # strikes с нуля: форс-тест требует 2 тика до ротации
OUT=$(cd "$HERE" && env PATH="$MOCKBIN:$PATH" DNSGW="10.9.9.1" POOLTEST=1 DNSFORCETEST=1 sh jeton/dns-pool.sh 2>&1)
OUT="$OUT
$(cd "$HERE" && env PATH="$MOCKBIN:$PATH" DNSGW="10.9.9.1" POOLTEST=1 DNSFORCETEST=1 sh jeton/dns-pool.sh 2>&1)"
assert_has "ROTATE local (форс)" "ROTATE 212.109.221.20 ->"
assert_not "нет рестартов local" "restart"     # вызов /etc/init.d в POOLTEST подавлен (и мок-path не /etc)
assert_has "doh OK (не форсился)" "doh: OK cur=1.1.1.1"
assert_not "нет doh-ротации" "doh: ROTATE"
cp "$T/config.json" /tmp/dnstest.json   # вернуть fixture для повторного прогона
;; esac

case " $SCEN " in *" DOH "*)
begin "POOLTEST+DOHFORCETEST: doh-контур форсится в песочнице — ротация есть, рестартов нет"
reset
rm -f /tmp/dnstest-state /tmp/dnstest-doh-state /tmp/dnspool.lastok /tmp/dnspool-doh.lastok \
      /tmp/dnspool-doh.lastchange /tmp/dnspool-doh.alldead
write_fixture split
cp "$T/config.json" /tmp/dnstest.json
OUT=$(cd "$HERE" && env PATH="$MOCKBIN:$PATH" DNSGW="10.9.9.1" DNSWAN="192.168.0.2" \
      POOLTEST=1 DOHFORCETEST=1 sh jeton/dns-pool.sh 2>&1)
OUT="$OUT
$(cd "$HERE" && env PATH="$MOCKBIN:$PATH" DNSGW="10.9.9.1" DNSWAN="192.168.0.2" \
      POOLTEST=1 DOHFORCETEST=1 sh jeton/dns-pool.sh 2>&1)"
assert_has "DEAD x1/2 doh (форс)" "doh: DEAD x1/2 cur=1.1.1.1"
assert_has "ROTATE doh (форс)" "doh: ROTATE 1.1.1.1 -> 1.0.0.1"
assert_not "нет рестартов doh (POOLTEST)" "VERIFY"
grep -q '"server": "1.0.0.1"' /tmp/dnstest.json && ok "doh-direct в песочнице = 1.0.0.1" || bad "ротация не применилась"
cp "$T/config.json" /tmp/dnstest.json
;; esac

echo
echo "ИТОГ: ok=$PASS fail=$FAIL"
rm -rf "$T"
[ "$FAIL" = 0 ]
