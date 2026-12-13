#!/bin/sh
# ytdpi-discover: подбор доменов для ytdpi по реальному трафику (Entware, busybox sh, нужен curl).
#
#   ytdpi-discover domains.txt                        по одному домену в строке
#   ytdpi-discover -l /opt/var/log/xray/access.log    домены из access.log Xray (топ TOP по частоте)
#
# Запускать на роутере в той сети, где живут устройства: блокировки зависят от оператора. Конфиги не меняет.
# Временный ytdpi слушает 127.0.0.1:18090 БЕЗ запасного пути, поэтому «обход сработал» здесь означает именно обход.
#
# Для каждого домена делается 15 запросов подряд в одном соединении (так счётчик пакетов у блокировки
# «замирание после ~25 пакетов» гарантированно набегает; одиночный запрос такую блокировку не видит):
#   DIRECT-OK  15 запросов прошли напрямую
#   BYPASS     напрямую замерзает или падает, через ytdpi проходит: добавлять в custom.txt
#   TUNNEL     обход не помогает, через туннель проходит: блокировка по IP/протоколу, оставить в VLESS
#   DEAD       нигде: сайт лежит, гео-блок или фильтрация, которую это не лечит
# Ограничение: если сервер закрывает соединение после каждого ответа, счётчик обнуляется и тест блокировку
# не увидит (DIRECT-OK не доказывает, что сайт открывается). Один прогон ненадёжен: прогони дважды и бери то,
# что совпало. Код 28 = таймаут (зависание); 52/56/35 могут значить, что сайт сам режет частые запросы.

# Платформа: entware (PREFIX=/opt) или openwrt (корень /); явные PREFIX/PLATFORM главнее.
if [ -z "${PLATFORM:-}" ]; then
  if [ -z "${PREFIX+x}" ] && [ -r /etc/openwrt_release ]; then PLATFORM=openwrt; else PLATFORM=entware; fi
fi
if [ "$PLATFORM" = openwrt ]; then PREFIX=${PREFIX-}; INIT_NAME=ytdpi; else PREFIX=${PREFIX:-/opt}; INIT_NAME=S52ytdpi; fi
PATH=/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin
BIN=${BIN:-$PREFIX/usr/bin/ytdpi}
TOP=${TOP:-60}
PORT=${PORT:-18090}
PAR=${PAR:-8}          # сколько доменов проверять одновременно
REQS=${REQS:-15}       # запросов в одном соединении
FB=${FB:-127.0.0.1:18081}   # запасной вход Xray (ytdpi-fallback, ведёт в туннель); нет его, TUNNEL не определится
DNS=${DNS:-}           # например 8.8.8.8,1.1.1.1, если провайдер подменяет DNS
# не проверяем: российские зоны и то, что уже заведено в профилях
SKIP=${SKIP:-'\.(ru|su|xn--p1ai)$|(^|\.)(youtube\.com|googlevideo\.com|ytimg\.com|ggpht\.com|facebook\.com|x\.com|linkedin\.com)$'}
TMP=${TMPDIR:-/tmp}/ytdpi-discover.$$

die() { echo "ОШИБКА: $*" >&2; exit 1; }
command -v curl > /dev/null 2>&1 || die "нет curl: opkg install curl"
[ -x "$BIN" ] || die "нет $BIN"

case "$1" in
  -l)
    [ -f "$2" ] || die "нет файла лога: $2"
    sed -n 's/.*accepted tcp:\([^:]*\):443.*/\1/p' "$2" | sort | uniq -c | sort -rn | awk '{print $2}' > "$TMP.all" ;;
  "" | -h | --help) echo "использование: ytdpi-discover domains.txt | ytdpi-discover -l /opt/var/log/xray/access.log"; exit 2 ;;
  *)
    [ -f "$1" ] || die "нет файла: $1"
    tr -d '\r' < "$1" > "$TMP.all" ;;
esac

grep -Ev '^[0-9.]+$|^$|:' "$TMP.all" | grep -Ev "$SKIP" | head -n "$TOP" > "$TMP.list"
N=$(wc -l < "$TMP.list")
[ "$N" -gt 0 ] || { rm -f "$TMP".*; die "нечего проверять (все домены отфильтрованы или список пуст)"; }
HOSTS=$(tr '\n' ',' < "$TMP.list" | sed 's/,$//')
DNSARG=""
[ -n "$DNS" ] && DNSARG="--dns $DNS"

# shellcheck disable=SC2086
"$BIN" --listen "127.0.0.1:$PORT" --hosts "$HOSTS" --sni --mark 255 --state "$TMP.state" $DNSARG > /dev/null 2>&1 &
P=$!
trap 'kill $P 2>/dev/null; rm -rf "$TMP".*' EXIT INT TERM
sleep 1
kill -0 "$P" 2> /dev/null || die "временный ytdpi не запустился (порт $PORT занят?)"

# $REQS запросов в одном соединении; остальные аргументы (-x ...) идут в curl
strong() {
  h=$1; shift
  U=""; i=0
  while [ $i -lt "$REQS" ]; do U="$U -o /dev/null https://$h/"; i=$((i + 1)); done
  curl -sS -m 12 "$@" $U > /dev/null 2>&1
}

check_one() {
  d=$1
  strong "$d"; a=$?
  if [ $a -eq 0 ]; then echo "DIRECT-OK $d"
  else
    strong "$d" -x "http://127.0.0.1:$PORT"; b=$?
    if [ $b -eq 0 ]; then echo "BYPASS $d (напрямую rc=$a)"
    else
      strong "$d" --socks5-hostname "$FB"; c=$?
      if [ $c -eq 0 ]; then echo "TUNNEL $d (напрямую rc=$a, обход rc=$b)"; else echo "DEAD $d (rc: $a/$b/$c)"; fi
    fi
  fi
}

echo "Проверяю $N доменов ($PAR одновременно, по $REQS запросов на домен) ..."
: > "$TMP.res"
n=0; pids=""
while read -r d; do
  check_one "$d" >> "$TMP.res" &
  pids="$pids $!"
  n=$((n + 1))
  if [ $((n % PAR)) -eq 0 ]; then wait $pids; pids=""; fi
done < "$TMP.list"
[ -n "$pids" ] && wait $pids

for k in BYPASS TUNNEL DEAD DIRECT-OK; do
  echo
  echo "=== $k ($(grep -c "^$k " "$TMP.res")) ==="
  grep "^$k " "$TMP.res" | sort | sed "s/^$k //"
done
if grep -q '^BYPASS ' "$TMP.res"; then
  echo
  echo "Добавь в $PREFIX/etc/ytdpi/custom.txt (сократи поддомены до нужного домена), затем:"
  echo "  $PREFIX/etc/init.d/$INIT_NAME restart && ytdpi-xray"
  echo "Прогони тест ещё раз и добавляй только то, что снова вышло BYPASS."
fi
