#!/bin/sh
# ytdpi-xray: правки Xray-конфигов под ytdpi (xkeen/Entware на Keenetic или OpenWrt). Нужен jq (opkg install jq).
# Домены берутся из тех же списков, что и у ytdpi (профили PROFILES + custom.txt), поэтому после смены
# профилей достаточно запустить этот скрипт ещё раз: правила обновятся, дублей не будет.
#
#   ytdpi-xray             применить (бэкап, проверка конфигов, перезапуск Xray, автооткат через 5 минут)
#   ytdpi-xray confirm     подтвердить: всё работает, автооткат отменить
#   ytdpi-xray status      что применено и совпадают ли правила со списками доменов
#   ytdpi-xray revert      вернуть состояние ДО последнего запуска скрипта
#   ytdpi-xray revert-all  вернуть состояние ДО первой установки ytdpi
#   ytdpi-xray remove      убрать из Xray всё, что добавил ytdpi (исходящее, правила, запасной вход), не трогая остальное
#
# Что вносится:
#   04_outbounds.json  исходящее "ytdpi" (http 127.0.0.1:18080)
#   05_routing.json    два правила (ruleTag ytdpi-quic-block: UDP/443 → block; ytdpi-tcp: TCP → ytdpi) для доменов из списков
#   (на OpenWrt имена файлов, теги входов, папки и команды перезапуска задаются переменными XRAY_*, см. README)
#   03_inbounds.json   запасной вход "ytdpi-fallback" (socks 127.0.0.1:18081, только localhost) и в 05 правило
#                      «вход ytdpi-fallback → туннель». Через него ytdpi отправляет соединения к узлам, на которых
#                      обход не сработал. Тег туннеля берётся из 04 сам (первый не freedom/blackhole) или из TUNNEL_OUT=тег.
#   Заодно заменяет правила, внесённые старыми версиями вручную или без ruleTag (по outboundTag ytdpi), и убирает
#   ручные правила «googlevideo.com+c.youtube.com → туннель» (временная заплатка), если они есть.

# Платформа: entware (Keenetic/Netcraze, PREFIX=/opt) или openwrt (корень /). Определяется сама;
# явно заданные PREFIX или PLATFORM главнее.
if [ -z "${PLATFORM:-}" ]; then
  if [ -z "${PREFIX+x}" ] && [ -r /etc/openwrt_release ]; then PLATFORM=openwrt; else PLATFORM=entware; fi
fi
if [ "$PLATFORM" = openwrt ]; then PREFIX=${PREFIX-}; else PREFIX=${PREFIX:-/opt}; fi
PATH="${EXTRA_PATH:+$EXTRA_PATH:}/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SELF=$(readlink -f "$0" 2>/dev/null || echo "$0")
HERE=$(cd "$(dirname "$SELF")" && pwd)
CONF=${CONF:-$PREFIX/etc/ytdpi/ytdpi.conf}
LISTEN="127.0.0.1:18080"
FALLBACK="127.0.0.1:18081"
# shellcheck source=/dev/null
[ -f "$CONF" ] && . "$CONF"
# shellcheck source=/dev/null
[ -f "$HERE/lib.sh" ] && . "$HERE/lib.sh"

if [ "$PLATFORM" = openwrt ]; then DEF_DIRS="$PREFIX/etc/xray/configs $PREFIX/etc/xray $PREFIX/usr/local/etc/xray"
else DEF_DIRS="$PREFIX/etc/xray/configs /storage/etc/xray/configs"; fi
DIRS=${XRAY_DIRS:-$DEF_DIRS}
IN_FILE=${XRAY_IN_FILE:-03_inbounds.json}
OUT_FILE=${XRAY_OUT_FILE:-04_outbounds.json}
RT_FILE=${XRAY_RT_FILE:-05_routing.json}
# уникальные имена файлов (в режиме одного config.json все три совпадают)
FILES=$(printf '%s\n' "$IN_FILE" "$OUT_FILE" "$RT_FILE" | awk '!s[$0]++')
SINGLE=0
[ "$IN_FILE" = "$OUT_FILE" ] && [ "$OUT_FILE" = "$RT_FILE" ] && SINGLE=1
# теги входов Xray, откуда приходит перехваченный трафик (у xkeen это redirect и tproxy)
INBOUND_TAGS=${XRAY_INBOUND_TAGS:-"redirect tproxy"}
REVERT_AFTER=${REVERT_AFTER:-300}
TIMER_PID=${TIMER_PID:-$PREFIX/var/run/ytdpi-revert.pid}
if [ "$PLATFORM" = openwrt ]; then YTDPI_INIT=${YTDPI_INIT:-$PREFIX/etc/init.d/ytdpi}
else YTDPI_INIT=${YTDPI_INIT:-$PREFIX/etc/init.d/S52ytdpi}; fi
FB_TAG=ytdpi-fallback
FB_PORT=${FB_PORT:-${FALLBACK##*:}}
YT_PORT=${LISTEN##*:}

die() { echo "ОШИБКА: $*" >&2; exit 1; }

# Как проверять и перезапускать Xray. XRAY_MODE: xkeen (Keenetic) или confdir (OpenWrt и прочий Linux:
# xray run -test и init-скрипт Xray). Выбирается само: есть команда xkeen, значит xkeen.
if [ -z "${XRAY_MODE:-}" ]; then
  if command -v xkeen > /dev/null 2>&1; then XRAY_MODE=xkeen; else XRAY_MODE=confdir; fi
fi
XRAY_BIN=${XRAY_BIN:-xray}
XRAY_RESTART=${XRAY_RESTART:-$PREFIX/etc/init.d/xray restart}
if [ "$XRAY_MODE" = xkeen ]; then TEST_NAME="xkeen -xtest"; else TEST_NAME="xray run -test"; fi

xray_ready() {
  if [ "$XRAY_MODE" = xkeen ]; then
    command -v xkeen > /dev/null 2>&1 || die "нет команды xkeen"
  else
    command -v "$XRAY_BIN" > /dev/null 2>&1 || [ -x "$XRAY_BIN" ] || die "не найден xray ($XRAY_BIN): задайте XRAY_BIN=путь"
    # shellcheck disable=SC2086
    set -- $XRAY_RESTART
    [ -x "$1" ] || command -v "$1" > /dev/null 2>&1 || die "не найдена команда перезапуска Xray ($XRAY_RESTART): задайте XRAY_RESTART='...'"
  fi
}

# xray_test ПАПКИ: проверка конфигов; в режиме confdir настоящим xray run -test
xray_test() {
  if [ "$XRAY_MODE" = xkeen ]; then xkeen -xtest; return; fi
  for xd in "$@"; do
    if [ "$SINGLE" = 1 ]; then out=$("$XRAY_BIN" run -test -config "$xd/$RT_FILE" 2>&1) || { echo "$out" >&2; return 1; }
    else out=$("$XRAY_BIN" run -test -confdir "$xd" 2>&1) || { echo "$out" >&2; return 1; }; fi
  done
  return 0
}

xray_restart() {
  if [ "$XRAY_MODE" = xkeen ]; then xkeen -restart; else sh -c "$XRAY_RESTART"; fi
}

# ytdpi запущен? (на OpenWrt смотрим порт, у procd-службы нет pid-файла)
ytdpi_up() {
  if [ "$PLATFORM" = openwrt ]; then netstat -ltn 2> /dev/null | grep -q "127.0.0.1:$YT_PORT "
  else "$YTDPI_INIT" status > /dev/null 2>&1; fi
}

# jedit ФАЙЛ [опции jq] ФИЛЬТР: правка рабочей копии "$w/ФАЙЛ" на месте (так же работает и режим одного config.json)
jedit() {
  jf=$1; shift
  jq "$@" "$w/$jf" > "$w/$jf.new" && mv "$w/$jf.new" "$w/$jf"
}

# определения для jq: какие правила считаем «нашими» (с ruleTag, по outboundTag ytdpi или старый UDP-блок YouTube)
JQ_DEFS='
def legacy_quic: (.outboundTag == "block") and (.network == "udp") and (((.domain // []) | index("domain:googlevideo.com")) != null);
def managed: (.ruleTag == "ytdpi-quic-block") or (.ruleTag == "ytdpi-tcp") or (.outboundTag == "ytdpi") or legacy_quic;
def legacy_patch: ((.domain // []) == ["domain:googlevideo.com","domain:c.youtube.com"]);
def isfb($t): ((.inboundTag // []) | index($t)) != null;
'

# каждая физическая папка один раз. Папки-псевдонимы (на Keenetic /storage/etc/xray/configs и /opt/etc/xray/configs
# могут быть одним и тем же каталогом под двумя путями) путь не склеивает, поэтому сравниваем ещё inode файлов
# 04/05 и содержимое: совпало всё, значит, это одна и та же папка.
list_dirs() {
  seen=""
  pairs=""
  for d in $DIRS; do
    [ -f "$d/$OUT_FILE" ] && [ -f "$d/$RT_FILE" ] || continue
    real=$(cd "$d" 2>/dev/null && pwd -P) || real="$d"
    case " $seen " in *" $real "*) continue ;; esac
    ino=$(ls -i "$d/$RT_FILE" "$d/$OUT_FILE" 2> /dev/null | awk '{printf "%s-", $1}')
    dup=0
    if [ -n "$ino" ]; then
      for p in $pairs; do
        [ "${p%%:*}" = "$ino" ] && cmp -s "${p#*:}/$RT_FILE" "$d/$RT_FILE" && dup=1
      done
    fi
    [ "$dup" = 1 ] && continue
    seen="$seen $real"
    pairs="$pairs $ino:$d"
    echo "$d"
  done
}

same() { [ "$(jq -S . "$1" 2> /dev/null)" = "$(jq -S . "$2" 2> /dev/null)" ]; }

tunnel_tag() {
  if [ -n "$TUNNEL_OUT" ]; then echo "$TUNNEL_OUT"; return; fi
  jq -r '[.outbounds[]? | . as $o | select($o.tag != "ytdpi" and (["freedom","blackhole","dns","loopback"] | index($o.protocol)) == null) | $o.tag][0] // empty' "$1/$OUT_FILE"
}

cancel_timer() {
  if [ -f "$TIMER_PID" ]; then
    tp=$(cat "$TIMER_PID" 2> /dev/null)
    # таймер сам вызывает revert и мог «стать» этим процессом (exec): себя не убиваем
    [ -n "$tp" ] && [ "$tp" != "$$" ] && kill "$tp" 2> /dev/null
    rm -f "$TIMER_PID"
  fi
}

# do_revert prev|bak
do_revert() {
  cancel_timer
  n=0
  for d in $(list_dirs); do
    src=""
    if [ "$1" = "prev" ] && [ -d "$d.ytdpi-prev" ]; then src="$d.ytdpi-prev"
    elif [ -d "$d.ytdpi-bak" ]; then src="$d.ytdpi-bak"; fi
    if [ -n "$src" ]; then
      cp -a "$src/." "$d/" && n=$((n + 1)) && echo "восстановлено: $d (из $src)"
    fi
  done
  [ "$n" -gt 0 ] || echo "бэкапов не найдено, откатывать нечего"
  xray_restart
}

# backup_dirs "папки": бэкапы всех папок до первой правки, чтобы ни один не захватил уже изменённое состояние
backup_dirs() {
  for d in $1; do
    [ -d "$d.ytdpi-bak" ] || cp -a "$d" "$d.ytdpi-bak" || die "не удалось сделать бэкап $d"
    rm -rf "$d.ytdpi-prev"
    cp -a "$d" "$d.ytdpi-prev" || die "не удалось сделать бэкап $d"
  done
}

# папка попадает в список изменённых один раз, сколько бы файлов в ней ни поменялось
add_change() { case " $CHANGES " in *" $1 "*) ;; *) CHANGES="$CHANGES $1" ;; esac; }

need_jq() { command -v jq > /dev/null 2>&1 || die "нет jq. Установи: opkg install jq"; }

case "$1" in
  confirm)
    cancel_timer
    echo "Подтверждено: автооткат отменён. Бэкапы оставлены: <папка конфигов>.ytdpi-bak (до ytdpi) и .ytdpi-prev (до последнего запуска)"
    exit 0 ;;
  revert) do_revert prev; exit 0 ;;
  revert-all) do_revert bak; exit 0 ;;
  status)
    need_jq
    DOMS=$(yt_xray_json 2> /dev/null)
    echo "профили: $PROFILES; доменов в списках: $(echo "$DOMS" | jq 'length')"
    for d in $(list_dirs); do
      echo "$d:"
      if jq -e 'any(.outbounds[]?; .tag == "ytdpi")' "$d/$OUT_FILE" > /dev/null 2>&1; then echo "  исходящее ytdpi:               есть"; else echo "  исходящее ytdpi:               НЕТ"; fi
      cur=$(jq -c '[.routing.rules[]? | select(.ruleTag == "ytdpi-tcp" or .outboundTag == "ytdpi") | .domain][0] // empty' "$d/$RT_FILE" 2> /dev/null)
      if [ -z "$cur" ]; then echo "  правила → ytdpi:               НЕТ"
      elif [ "$cur" = "$DOMS" ]; then echo "  правила → ytdpi:               есть, совпадают со списками"
      else echo "  правила → ytdpi:               есть, НО домены не совпадают со списками: запусти ytdpi-xray"; fi
      if [ -f "$d/$IN_FILE" ] && jq -e --arg t "$FB_TAG" 'any(.inbounds[]?; .tag == $t)' "$d/$IN_FILE" > /dev/null 2>&1; then echo "  запасной вход $FB_TAG:  есть"; else echo "  запасной вход $FB_TAG:  НЕТ"; fi
      if jq -e --arg t "$FB_TAG" 'any(.routing.rules[]?; ((.inboundTag // []) | index($t)) != null)' "$d/$RT_FILE" > /dev/null 2>&1; then
        echo "  правило запасного входа:       есть (туннель: $(jq -r --arg t "$FB_TAG" '[.routing.rules[] | select(((.inboundTag // []) | index($t)) != null) | .outboundTag][0]' "$d/$RT_FILE"))"
      else echo "  правило запасного входа:       НЕТ"; fi
    done
    [ -f "$TIMER_PID" ] && echo "автооткат ещё не подтверждён (pid $(cat "$TIMER_PID")): ytdpi-xray confirm"
    exit 0 ;;
  remove)
    DIRLIST=$(list_dirs)
    [ -n "$DIRLIST" ] || { echo "папки конфигов Xray не найдены, убирать нечего"; exit 0; }
    need_jq
    xray_ready
    cancel_timer
    W=$(mktemp -d) || die "mktemp"
    CHANGES=""
    for d in $DIRLIST; do
      w="$W/$(echo "$d" | tr / _)"; mkdir -p "$w"
      for f in $FILES; do [ -f "$d/$f" ] && cp "$d/$f" "$w/$f"; done
      jedit "$OUT_FILE" '.outbounds |= map(select(.tag != "ytdpi"))' || die "jq: $OUT_FILE"
      jedit "$RT_FILE" --arg fb "$FB_TAG" "$JQ_DEFS"' .routing.rules |= map(select((managed or isfb($fb)) | not))' || die "jq: $RT_FILE"
      if [ -f "$d/$IN_FILE" ]; then
        jedit "$IN_FILE" --arg fb "$FB_TAG" '.inbounds |= map(select(.tag != $fb))' || die "jq: $IN_FILE"
      fi
      for f in $FILES; do
        [ -f "$w/$f" ] && ! same "$d/$f" "$w/$f" && add_change "$d"
      done
    done
    if [ -z "$CHANGES" ]; then echo "В Xray нет правок ytdpi, убирать нечего."; rm -rf "$W"; exit 0; fi
    backup_dirs "$CHANGES"
    for d in $CHANGES; do
      w="$W/$(echo "$d" | tr / _)"
      for f in $FILES; do [ -f "$w/$f" ] && cp "$w/$f" "$d/$f"; done
      echo "$d: убраны исходящее ytdpi, правила и запасной вход"
    done
    rm -rf "$W"
    # shellcheck disable=SC2086
    if ! xray_test $CHANGES; then
      echo "$TEST_NAME НЕ прошёл, откатываю." >&2
      for d in $CHANGES; do [ -d "$d.ytdpi-prev" ] && cp -a "$d.ytdpi-prev/." "$d/"; done
      exit 1
    fi
    xray_restart
    exit 0 ;;
  "") ;;
  *) echo "Использование: ytdpi-xray [confirm|status|revert|revert-all|remove]"; exit 2 ;;
esac

# ---------------- применение ----------------
need_jq
xray_ready
ytdpi_up || die "ytdpi не запущен: $YTDPI_INIT start (без него выбранные сайты перестанут открываться)"

TAGS_JSON=$(printf '%s\n' $INBOUND_TAGS | jq -R . | jq -s -c .)
DOMS=$(yt_xray_json) || die "не удалось собрать список доменов"
[ "$(echo "$DOMS" | jq 'length')" -gt 0 ] || die "список доменов пуст (проверь PROFILES в $CONF)"
NEW_RULES=$(jq -n -c --argjson d "$DOMS" --argjson tags "$TAGS_JSON" '[
  {"type":"field","ruleTag":"ytdpi-quic-block","inboundTag":$tags,"outboundTag":"block","network":"udp","port":"443","domain":$d},
  {"type":"field","ruleTag":"ytdpi-tcp","inboundTag":$tags,"outboundTag":"ytdpi","network":"tcp","domain":$d}]')
OUT_OBJ=$(jq -n -c --argjson p "$YT_PORT" '{"tag":"ytdpi","protocol":"http","settings":{"servers":[{"address":"127.0.0.1","port":$p}]}}')
IN_OBJ=$(jq -n -c --argjson p "$FB_PORT" --arg t "$FB_TAG" '{"tag":$t,"listen":"127.0.0.1","port":$p,"protocol":"socks","settings":{"auth":"noauth","udp":false}}')

DIRLIST=$(list_dirs)
[ -n "$DIRLIST" ] || die "не найдены папки конфигов Xray ($DIRS) с $OUT_FILE и $RT_FILE"
[ -f "$TIMER_PID" ] && die "автооткат уже запущен: сначала ytdpi-xray confirm или revert"

# сначала всё считаем во временной папке и проверяем, что разбирается; в настоящие конфиги пока не пишем
W=$(mktemp -d) || die "mktemp"
CHANGES=""
for d in $DIRLIST; do
  w="$W/$(echo "$d" | tr / _)"; mkdir -p "$w"
  for f in $OUT_FILE $RT_FILE; do
    jq -e . "$d/$f" > /dev/null 2>&1 || die "$d/$f не разбирается как JSON (комментарии?): правь вручную"
  done
  if [ -f "$d/$IN_FILE" ]; then
    jq -e . "$d/$IN_FILE" > /dev/null 2>&1 || die "$d/$IN_FILE не разбирается как JSON (комментарии?): правь вручную"
    if ! jq -e --argjson tags "$TAGS_JSON" 'any(.inbounds[]?; (.tag as $t | $tags | index($t)) != null)' "$d/$IN_FILE" > /dev/null 2>&1; then
      echo "ВНИМАНИЕ: в $d/$IN_FILE нет входов с тегами $INBOUND_TAGS (есть: $(jq -r '[.inbounds[]?.tag] | join(", ")' "$d/$IN_FILE")). Правила привязаны к этим тегам и не сработают: задайте XRAY_INBOUND_TAGS=\"тег1 тег2\"." >&2
    fi
  fi
  for f in $FILES; do [ -f "$d/$f" ] && cp "$d/$f" "$w/$f"; done

  TUN=""
  if [ -f "$d/$IN_FILE" ]; then
    TUN=$(tunnel_tag "$d")
    if [ -z "$TUN" ]; then echo "$d: не нашёл исходящее-туннель в $OUT_FILE (задай TUNNEL_OUT=тег), запасной путь не настраиваю"; fi
  else
    echo "$d: нет $IN_FILE, запасной путь не настраиваю (ytdpi будет работать без запасного пути)"
  fi

  # исходящее ytdpi: заменить на месте или добавить в конец
  jedit "$OUT_FILE" --argjson o "$OUT_OBJ" 'if any(.outbounds[]?; .tag == "ytdpi") then .outbounds |= map(if .tag == "ytdpi" then $o else . end) else .outbounds += [$o] end' \
    || die "jq: $OUT_FILE"

  # запасной вход
  if [ -n "$TUN" ]; then
    jedit "$IN_FILE" --argjson i "$IN_OBJ" --arg t "$FB_TAG" 'if any(.inbounds[]?; .tag == $t) then .inbounds |= map(if .tag == $t then $i else . end) else .inbounds += [$i] end' \
      || die "jq: $IN_FILE"
  fi

  # правила: наши убираем и ставим заново сразу после правила запасного входа (оно первое), остальные не трогаем
  jedit "$RT_FILE" --argjson new "$NEW_RULES" --arg fb "$FB_TAG" --arg tun "$TUN" "$JQ_DEFS"'
    .routing.rules |= (
      map(select(managed | not)) as $r
      | ($r | map(select(isfb($fb)))) as $f0
      | (if ($f0 | length) == 0 and $tun != "" then [{"type":"field","inboundTag":[$fb],"outboundTag":$tun}] else $f0 end) as $f
      | ($r | map(select((isfb($fb) | not) and ((($tun != "") and legacy_patch) | not)))) as $o
      | $f + $new + $o)' \
    || die "jq: $RT_FILE"

  for f in $FILES; do
    [ -f "$w/$f" ] && ! same "$d/$f" "$w/$f" && add_change "$d"
  done
done

if [ -z "$CHANGES" ]; then echo "Всё уже применено и совпадает со списками доменов, нечего менять."; rm -rf "$W"; exit 0; fi

backup_dirs "$CHANGES"
for d in $CHANGES; do
  w="$W/$(echo "$d" | tr / _)"
  for f in $FILES; do
    if [ -f "$w/$f" ] && ! same "$d/$f" "$w/$f"; then
      cp "$w/$f" "$d/$f" || die "не удалось записать $d/$f"
      echo "$d: обновлён $f"
    fi
  done
  echo "$d: бэкапы: $d.ytdpi-bak (до ytdpi), $d.ytdpi-prev (до этого запуска)"
done
rm -rf "$W"

# shellcheck disable=SC2086
if ! xray_test $CHANGES; then
  echo "$TEST_NAME НЕ прошёл, откатываю." >&2
  for d in $CHANGES; do [ -d "$d.ytdpi-prev" ] && cp -a "$d.ytdpi-prev/." "$d/"; done
  exit 1
fi

mkdir -p "$(dirname "$TIMER_PID")"
nohup sh -c "sleep $REVERT_AFTER; exec sh '$SELF' revert" > /dev/null 2>&1 &
echo $! > "$TIMER_PID"

xray_restart
echo
echo "Применено: профили $PROFILES, доменов $(echo "$DOMS" | jq 'length'). Проверь сайты на устройстве в сети роутера."
echo "Всё работает → ytdpi-xray confirm   (иначе через $REVERT_AFTER с конфиги вернутся сами)"
