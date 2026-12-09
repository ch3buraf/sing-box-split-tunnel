# Диагностика и устранение неисправностей

Команды запускаются из корня репозитория. Диагностика ходит на роутер по SSH
и **ничего на нём не меняет**, кроме временных файлов в /tmp.

```bash
export ROUTER_HOST=192.168.1.1
export ROUTER_PASS='<пароль root>'
```

Начните с одного экрана: python diag-ax3000.py health — процесс, слушатели,
тоннель, DNS, nft, крон, память. Код возврата 0 — всё живо.

---

## 1. Нет интернета

**Признаки:** клиенты не открывают страницы, curl с ПК не отвечает, но сам
роутер доступен по SSH.

**Шаг 1.** Тумблер VPN в веб-панели роутера — в положение OFF. Появился сырой
интернет → проблема в VPN-цепочке (шаг 2). Не появилось → канал/WAN (шаг 6).

**Шаг 2.** Нет слушателя :7878 при живом nft-редиректе = сеть мертва целиком.

- python diag-ax3000.py raw 'netstat -tln | grep -E "7878|5335|9090|9091"'
- python diag-ax3000.py raw 'logread | grep sing-box | tail -30'

Откат на предыдущий конфиг (ядро и формат конфига должны совпадать — 1.14 к 1.12):

- python diag-ax3000.py raw 'ls -t /etc/sing-box/config.json.bak-*'
- python diag-ax3000.py raw 'cp /etc/sing-box/config.json.bak-<ts> /etc/sing-box/config.json; /etc/init.d/sing-box stop; sleep 2; /etc/init.d/sing-box start'

**Шаг 3.** Имена не резолвятся: python diag-ax3000.py dns. Домены .ru работают,
зарубежное пустое → ноды мертвы (шаг 5).

**Шаг 4.** После ребута: подождите ~3 минуты (восстановление ядра 1.14.4); нет
таблиц nft vpnredir / udpmark → python diag-ax3000.py raw 'sh /etc/rc.local'.

**Шаг 5.** Ноды мертвы:

- python diag-ax3000.py raw 'sh /opt/etc/sub-rotate.sh status'
- python diag-ax3000.py raw 'sh /opt/etc/sub-sync.sh apply'

Ротатор подхватит новые ключи сам (раз в 6 часов). Свежую подписку скачивают
с ПК, у которого есть интернет.

**Шаг 6.** Канал (WAN):

- python diag-ax3000.py raw 'ip -4 route show default'
- python diag-ax3000.py raw 'curl --interface <WAN_IP> -m 5 http://ya.ru'

Если при остановленном sing-box канал тоже не работает — проблема вне стека
(провайдер, аплинк).

---

## 2. Сеть жива, но сервис отваливается / загрузка рвётся

**Признаки:** интернет в целом есть, но один сервис грузится медленно, рвётся
или не грузится. Часто это «видео не играет, а страницы открываются».

**Тоннель жив?** Ожидается 204.

- python diag-ax3000.py raw 'curl -s -o /dev/null -m 8 -w "%{http_code}" -x http://127.0.0.1:9091 https://www.youtube.com/generate_204'

**Governor мечется?** Переключение ноды на каждом тике при высокой нагрузке =
ложная деградация. Ноду вручную не трогайте: governor переключает без
рестарта sing-box.

- python diag-ax3000.py raw 'grep -a "API-DEGRADED|API-SWITCH|API-HOLD" /opt/var/log/subhub/subhub.log | tail -10'

**Лавина ошибок?** Много (сотни) строк outbound/direct = массовый исходящий
трафик LAN-клиента (закачка, скан): он занимает CPU роутера и ослепляет
рефлекс sb-fallback. Load выше 2× числа ядер или MemAvailable меньше 25 МБ →
пробы governor'а нельзя верить.

- python diag-ax3000.py raw 'logread | grep -c outbound/direct'
- python diag-ax3000.py raw 'uptime; free -m; ps w | grep -a sing-box'

**Действие.** Частая причина «видео не грузится» — полоса (обход DPI):

- python diag-ax3000.py raw 'sh /opt/etc/zapret.sh status'
- python diag-ax3000.py raw 'sh /opt/etc/zapret.sh start'
- python diag-ax3000.py raw 'nft delete table inet zapret'

tpws мёртв, а маршрут полосы включён — поднимите полосу. Если в статусе есть
строка про наличие наследной таблицы inet zapret — снимите её: в socks-режиме
она ломает прямой leg sing-box.

---

## 3. Роутер жив, но трафик идёт мимо тоннеля

**Признаки:** сервис, который должен идти через VPN, открывается напрямую
(российский IP вместо зарубежного), либо наоборот — всё уходит в тоннель.

- python diag-ax3000.py raw 'wget -qO- http://127.0.0.1:9090/proxies/proxy'
- python diag-ax3000.py raw 'curl -s -m 5 http://127.0.0.1:9090/proxies/auto/delay?timeout=5000&url=https%3A%2F%2Fapi.openai.com%2Fv1%2Fmodels'

delay — пустой или нет поля: нода не отвечает.

**Действие.**

* Селектор не закрепляют на одной ноде — только на auto (поле "now": "auto").
* Устарел список доменов: python build-rulesets.py, затем
  python deploy-ax3000.py out/FINAL/ax3000-config.json.
* Список ru-blocked стареет: python diag-ax3000.py raw 'sh /opt/etc/ru-blocked-refresh'.
* Адрес ушёл в тоннель принудительно — его добавил рефлекс sb-fallback:

  - python diag-ax3000.py raw 'nft list set ip vpnredir tunnel_ips'
  - python diag-ax3000.py raw 'grep -a FALLBACK /opt/var/log/subhub/subhub.log | tail -20'

---

## 4. После ребута ядро не вернулось

**Признаки:** sing-box работает, но это версия 1.12 (прошивочная): в health
красная строка версии, часть нод не подключается, clash_api не отвечает.

- python diag-ax3000.py raw 'curl -s -m 3 http://127.0.0.1:9090/version'
- python diag-ax3000.py raw 'ls -l /tmp/sing-box'

Ожидается 1.14.4. Размер — по ls -l, **не по хешу** (см. ниже).

**Действие.** С роутера: python diag-ax3000.py raw 'sh /etc/sing-box/restore114.sh'.
С ПК: python restore114-upload.py --variant slim.

**Почему автоматика не сработала:**

* восстановление стартует из rc.local через 90 секунд и повторяется по крону
  в 4:23 — если крон сбился, повтора не будет;
* восстановление идёт **через тоннель** (:9091): если тоннель не поднялся —
  качать нечего, скрипт откажется и повторит позже;
* не хватило свободной памяти для официального ядра (73,8 МБ) — скрипт сначала
  пробует slim (37,9 МБ).

**Грабля: хеши на зажатом роутере.** Ядро в tmpfs (= RAM). При нехватке памяти
страницы уходят в zram, чтение 73,8 МБ идёт минутами: рвётся Wi-Fi у всех
беспроводных клиентов одновременно. Проверяйте только размер:
python diag-ax3000.py raw 'ls -l /tmp/sing-box'.

---

## 5. Wi-Fi отваливается у клиентов

**Признаки:** беспроводные клиенты теряют связь одновременно; по кабелю всё
работает.

- python diag-ax3000.py raw 'free -m; uptime; logread | tail -40'
- python diag-ax3000.py raw 'grep -E "MemAvailable|SwapTotal|pgscan_direct" /proc/meminfo'

**Причина и действие.** Почти всегда — давление на память: ядро вытесняет
страницы в zram синхронно в обработчике пакетов.

1. Убедитесь, что стоит slim-ядро (экономия ~36 МБ):
   python restore114-upload.py --variant slim
2. Инвентаризация памяти: python diag-ax3000.py mem
3. Полоса гасится сама при нехватке памяти, но включённая полоса — это ещё
   ~1–2 МБ; при необходимости sh /opt/etc/zapret.sh stop.
4. Проверьте резерв свободной памяти:
   python diag-ax3000.py raw 'cat /proc/sys/vm/min_free_kbytes' — значение по
   умолчанию провоцирует синхронное вытеснение, заданный резерв переводит его
   в фоновый режим.
5. Не выполняйте на зажатом роутере операции с большими файлами — только
   проверку размера.

---

## 6. Память кончилась

**Признаки:** MemAvailable упал ниже 25 МБ, load высокий, пробы governor'а дают
ложные «мёртвые ноды», клиенты жалуются на зависания.

- python diag-ax3000.py mem
- python diag-ax3000.py raw 'free -m; grep -E "MemAvailable|Slab|SReclaimable" /proc/meminfo'

**Действие.**

1. **Не запускайте** пробный инстанс sing-box и xray -test, если свободно
   меньше ~55 МБ — это главная причина OOM-цикла.
2. Переключитесь на slim-ядро (п. 4).
3. Остановите полосу, если она не нужна прямо сейчас:
   python diag-ax3000.py raw 'sh /opt/etc/zapret.sh stop' (вернуть — start).
4. Проверьте защиту основного sing-box от OOM-killer:
   python diag-ax3000.py raw 'cat /proc/<pid>/oom_score_adj' — ожидается -1000
   (ставит ватчдог). Пробный инстанс должен иметь oom_score_adj=1000, чтобы
   его убило первым.
5. Тяжёлые исходящие потоки с LAN-клиентов — временная причина: найдите и
   остановите закачку/скан, а не перезапускайте стек.

---

## 7. Демон «жив», но ничего не делает

**Признаки:** процесс есть в списке, а функция не работает: рефлекс не
срабатывает, самообучение не учится, governor не переключает.

Живость = свежесть рабочего цикла, а не наличие процесса:

- python diag-ax3000.py raw 'cat /tmp/sb-fallback/poll.ts; date +%s'
- python diag-ax3000.py raw 'cat /tmp/sb-learn/last-tick; date +%s'
- python diag-ax3000.py raw 'cat /tmp/api-tick; date +%s'

Разница больше 60 секунд (для sb-learn — больше 11 минут) → цикл мёртв.

**Действие.** Ватчдог перезапускает такой демон сам; вручную:

- python diag-ax3000.py raw 'killall sb-fallback; /opt/etc/sb-fallback daemon >/dev/null 2>&1 &'
- python diag-ax3000.py raw 'sh /opt/etc/sb-learn status'
- python diag-ax3000.py raw 'grep -a "RESTART|START|OOM" /opt/var/log/subhub/subhub.log | tail -5'

---

## 8. Шпаргалка: журнал на роутере

Основной журнал: /opt/var/log/subhub/subhub.log.

- python diag-ax3000.py raw 'grep -a POOL /opt/var/log/subhub/subhub.log | tail -3'
- python diag-ax3000.py raw 'grep -a FALLBACK /opt/var/log/subhub/subhub.log | tail -20'
- python diag-ax3000.py raw 'grep -a LEARN /opt/var/log/subhub/subhub.log | tail -20'
- python diag-ax3000.py raw 'grep -a "RESTART|START|OOM" /opt/var/log/subhub/subhub.log | tail -10'
- python diag-ax3000.py raw 'grep -a ROTATE /opt/var/log/subhub/subhub.log | tail -10'
- python diag-ax3000.py raw 'grep -a SUBSYNC /opt/var/log/subhub/subhub.log | tail -10'
- python diag-ax3000.py raw 'grep -a XRAY /opt/var/log/subhub/subhub.log | tail -10'

| Метка | Что показывает |
|---|---|
| [POOL] | governor: переключения нод, пробы, деградации (API-SWITCH, API-DEGRADED, API-HOLD) |
| [FALLBACK] | рефлекс: какие адреса ушли в тоннель и почему |
| [LEARN] | самообучение: кандидаты, A/B-результаты, выученные домены |
| [ROTATE] / [SUBSYNC] | ротация ключей подписки / подтягивание подписки с откатом |
| [XRAY] | состояние Xray-моста |
| [RESTART] / [START] | рестарты и старты sing-box ватчдогом |
| [OOM] | установка защиты основного sing-box от OOM-killer |

Журнал sing-box (syslog): python diag-ax3000.py raw 'logread | grep sing-box |
tail -30'. Полоса: python diag-ax3000.py raw 'grep -a ZAPRET
/opt/var/log/zapret/zapret.log | tail -8'.

---

## 9. Ограничения диагностического канала

* python diag-ax3000.py raw '<команда>' — единственный SSH-канал для
  произвольных команд. Внутри raw работают ; и |, но **не работают внутренние
  двойные кавычки**.
* Команды длиннее ~20 КБ рвут SSH-сессию; большие файлы заливайте чанками
  (в diag-ax3000.py за это отвечает upload_text).
* Роутер — busybox: нет jq, python, od, diff, setsid, nohup. JSON разбирайте
  через jsonflat.awk, фон — через start-stop-daemon -b -m -p <pid>.
* Из Git Bash на Windows нативные exe переписывают пути /tmp/... — задавайте
  MSYS_NO_PATHCONV=1.
* Проверки с ПК нечестны: весь LAN-TCP идёт в тоннель. Честная проверка —
  только с роутера с bind на WAN-адрес.
* Не долбите ноды: серия из сотен TCP-проб с роутера включает rate-limit на
  WAN, после чего все ноды не отвечают 30–60 минут.
