#!/bin/sh
# Чистый снап clash API /connections: host [IP] -> chains по каждому соединению.
# Истина пути — chains (правило 40); один снапшот: склейка нескольких снапов
# перепутывает индексы connections/N — не делать.
# Запуск с ПК: python diag-ax3000.py run diag-chain.sh --timeout 60 [фрагмент-имени-хоста]
# Фильтр по фрагменту имени хоста (пусто = все соединения):
FILTER=""
curl -s -m 5 http://127.0.0.1:9090/connections > /tmp/dc.json || { echo "clash api fail"; exit 1; }
awk -f /opt/etc/jsonflat.awk /tmp/dc.json > /tmp/dc.flat
awk '
$1 ~ /^connections\/[0-9]+\/chains\// { split($1,a,"/"); c=a[2]; ch[c]=ch[c] (ch[c]!=""?"|":"") $6 }
$1 ~ /^connections\/[0-9]+\/metadata\/host$/ { split($1,a,"/"); c=a[2]; h[c]=$6 }
$1 ~ /^connections\/[0-9]+\/metadata\/destinationIP$/ { split($1,a,"/"); c=a[2]; ip[c]=$6 }
END { for (k in h) if (h[k] != "") print h[k] " [" ip[k] "] chains=" ch[k] }
' /tmp/dc.flat | grep -ai "$FILTER" | sort | uniq -c | sort -rn | head -30
rm -f /tmp/dc.json /tmp/dc.flat
