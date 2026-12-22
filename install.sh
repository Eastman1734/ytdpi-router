#!/bin/sh
# ytdpi-router: установщик для роутеров с Entware (Keenetic / Netcraze) и для OpenWrt (определяет сам).
#
#   Онлайн (одной командой, на роутере):
#     curl -fsSL https://raw.githubusercontent.com/Eastman1734/ytdpi-router/main/install.sh | sh
#     curl -fsSL https://raw.githubusercontent.com/Eastman1734/ytdpi-router/main/install.sh | sh -s -- --profiles "youtube meta" --xray
#   Офлайн: распакуй архив релиза на роутере и запусти  sh install.sh  из его папки.
#
# Параметры:
#   --profiles "youtube meta x"   какие профили доменов включить (по умолчанию youtube; список: <share>/ytdpi/lists/)
#   --xray                        сразу внести правки в Xray (ytdpi-xray, с автооткатом через 5 минут)
#   --watchdog                    поставить сторожа в cron (Entware; на OpenWrt не нужен: службу перезапускает procd)
#   --no-start                    не запускать сервис после установки
#   --version vX.Y.Z              поставить конкретную версию вместо последней
#   --uninstall [--purge]         удалить (сначала уберёт правки из Xray); --purge удалит ещё настройки и custom.txt
set -e

REPO=${REPO:-Eastman1734/ytdpi-router}
# Платформа: entware (Keenetic/Netcraze, PREFIX=/opt) или openwrt (корень /). Определяется сама;
# явно заданные PREFIX или PLATFORM главнее (так устроены и тесты).
if [ -z "${PLATFORM:-}" ]; then
  if [ -z "${PREFIX+x}" ] && [ -r /etc/openwrt_release ]; then PLATFORM=openwrt; else PLATFORM=entware; fi
fi
if [ "$PLATFORM" = openwrt ]; then
  PREFIX=${PREFIX-}
  SHARE=$PREFIX/usr/share/ytdpi; BINLINK=$PREFIX/usr/bin; INITSRC=ytdpi.openwrt; INITNAME=ytdpi
else
  PREFIX=${PREFIX:-/opt}
  SHARE=$PREFIX/share/ytdpi; BINLINK=$PREFIX/bin; INITSRC=S52ytdpi; INITNAME=S52ytdpi
fi
INIT=$PREFIX/etc/init.d/$INITNAME
VERSION=${VERSION:-latest}
BASE_URL=${YTDPI_BASE_URL:-}
ACTION=install

die() { echo "ОШИБКА: $*" >&2; exit 1; }
usage() {
  cat <<'USAGE'
ytdpi-router: установщик (Entware: Keenetic / Netcraze, и OpenWrt)
  sh install.sh [параметры]
  --profiles "youtube meta x"   профили доменов (по умолчанию youtube; список: <share>/ytdpi/lists/)
  --xray                        сразу внести правки в Xray (ytdpi-xray, автооткат через 5 минут)
  --watchdog                    сторож в cron (Entware): раз в минуту поднимает ytdpi, если он упал
  --no-start                    не запускать сервис после установки
  --version vX.Y.Z              конкретная версия вместо последней
  --uninstall [--purge]         удалить (сначала уберёт правки Xray); --purge: ещё настройки и custom.txt
USAGE
}

# ---- предварительный разбор (нужен до скачивания пакета)
prev=""
for a in "$@"; do
  [ "$prev" = "--version" ] && VERSION=$a
  case "$a" in
    --version=*) VERSION=${a#--version=} ;;
    --uninstall) ACTION=uninstall ;;
    -h | --help) usage; exit 0 ;;
  esac
  prev=$a
done

if [ ! -d "$PREFIX/etc/init.d" ]; then
  if [ "$PLATFORM" = openwrt ]; then die "не найден $PREFIX/etc/init.d: это точно OpenWrt?"
  else die "не найден Entware ($PREFIX/etc/init.d). Сначала установи Entware на роутер (инструкция для Keenetic/Netcraze в их документации)."; fi
fi

ARCH=${ARCH:-$(uname -m)}
case "$ARCH" in
  aarch64 | arm64) PKG_ARCH=aarch64 ;;
  armv7l | armv7 | armhf) PKG_ARCH=armv7 ;;
  x86_64 | amd64) PKG_ARCH=x86_64 ;;
  *) [ "$ACTION" = uninstall ] || die "для архитектуры '$ARCH' готового бинарника нет (есть aarch64, armv7, x86_64). Можно собрать из исходников, см. README." ;;
esac

SELF_DIR=""
case "$0" in */* | *.sh) [ -f "$0" ] && SELF_DIR=$(cd "$(dirname "$0")" && pwd) ;; esac
LOCAL=0
[ -n "$SELF_DIR" ] && [ -f "$SELF_DIR/bin/ytdpi" ] && [ -d "$SELF_DIR/share/ytdpi" ] && LOCAL=1

fetch() { # url файл
  if command -v curl > /dev/null 2>&1; then curl -fsSL --retry 2 -m 180 -o "$2" "$1"
  elif command -v wget > /dev/null 2>&1; then wget -q -O "$2" "$1"
  else return 127; fi
}

# ---- удаление
if [ "$ACTION" = uninstall ]; then
  PURGE=0
  for a in "$@"; do [ "$a" = "--purge" ] && PURGE=1; done
  if [ -f "$SHARE/apply-xray.sh" ] && { command -v xkeen > /dev/null 2>&1 || [ "$PLATFORM" = openwrt ]; }; then
    # сначала правки Xray: иначе трафик нужных сайтов продолжит идти в исчезнувший ytdpi
    sh "$SHARE/apply-xray.sh" remove || die "не удалось убрать правки из Xray, ничего не удалено (нужен jq: opkg install jq)"
  else
    echo "ВНИМАНИЕ: не нашёл xkeen или ytdpi-xray; если правки ytdpi остались в конфигах Xray, убери их вручную, иначе сайты из списка перестанут открываться."
  fi
  [ -x "$INIT" ] && { [ "$PLATFORM" = openwrt ] && "$INIT" disable > /dev/null 2>&1; "$INIT" stop; } || true
  if command -v crontab > /dev/null 2>&1; then
    cur=$(crontab -l 2> /dev/null || true)
    case "$cur" in *"S52ytdpi check"*) echo "$cur" | grep -v "S52ytdpi check" | crontab - ;; esac
  fi
  rm -f "$PREFIX/usr/bin/ytdpi" "$INIT"
  [ "$BINLINK/ytdpi" = "$PREFIX/usr/bin/ytdpi" ] || rm -f "$BINLINK/ytdpi"
  rm -f "$BINLINK/ytdpi-xray" "$BINLINK/ytdpi-discover"
  rm -rf "$SHARE"
  if [ "$PURGE" = 1 ]; then rm -rf "$PREFIX/etc/ytdpi" "$PREFIX/var/log/ytdpi.log"; echo "Настройки и state удалены (--purge)."
  else echo "Настройки оставлены в $PREFIX/etc/ytdpi (ytdpi.conf, custom.txt, state.txt); удалить: --uninstall --purge."; fi
  echo "ytdpi удалён."
  exit 0
fi

# ---- онлайн-режим: скачать релиз, проверить сумму, запустить установщик из пакета
if [ "$LOCAL" = 0 ]; then
  asset="ytdpi-router-$PKG_ARCH.tar.gz"
  if [ -n "$BASE_URL" ]; then base=$BASE_URL
  elif [ "$VERSION" = latest ]; then base="https://github.com/$REPO/releases/latest/download"
  else base="https://github.com/$REPO/releases/download/$VERSION"; fi
  tmp="$PREFIX/tmp/ytdpi-install.$$"
  mkdir -p "$tmp"
  echo "Скачиваю $asset ($VERSION) ..."
  fetch "$base/$asset" "$tmp/$asset" || die "не удалось скачать $base/$asset
Нужен curl с поддержкой HTTPS (opkg update && opkg install curl ca-bundle) и доступ роутера к github.com.
Если GitHub с роутера недоступен: скачай архив на компьютере, скопируй на роутер, распакуй и запусти sh install.sh из его папки."
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "не удалось скачать SHA256SUMS"
  want=$(grep "  $asset\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
  [ -n "$want" ] || die "в SHA256SUMS нет записи для $asset"
  have=$(sha256sum "$tmp/$asset" | cut -d' ' -f1)
  [ "$want" = "$have" ] || die "контрольная сумма $asset не совпала (ожидалась $want, получена $have), установка прервана"
  echo "Контрольная сумма совпала."
  tar -xzf "$tmp/$asset" -C "$tmp" || die "не удалось распаковать $asset"
  [ -f "$tmp/ytdpi-router-$PKG_ARCH/install.sh" ] || die "в архиве нет install.sh"
  YTDPI_CLEANUP="$tmp" exec sh "$tmp/ytdpi-router-$PKG_ARCH/install.sh" "$@"
fi

# ---- локальная установка из распакованного пакета
DO_XRAY=0; DO_WATCHDOG=0; NO_START=0; PROFILES_ARG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --xray) DO_XRAY=1 ;;
    --watchdog) DO_WATCHDOG=1 ;;
    --no-start) NO_START=1 ;;
    --profiles) shift; PROFILES_ARG=${1:-} ;;
    --profiles=*) PROFILES_ARG=${1#--profiles=} ;;
    --version) shift ;;
    --version=*) ;;
    *) die "неизвестный параметр: $1 (справка: sh install.sh --help)" ;;
  esac
  shift
done

PKG_VER=$(cat "$SELF_DIR/VERSION" 2> /dev/null || echo "неизвестная")
CONF="$PREFIX/etc/ytdpi/ytdpi.conf"

if [ -n "$PROFILES_ARG" ]; then
  case "$PROFILES_ARG" in *[!a-zA-Z0-9_\ -]*) die "в --profiles допустимы только имена профилей через пробел" ;; esac
  for p in $PROFILES_ARG; do
    [ -f "$SELF_DIR/share/ytdpi/lists/$p.txt" ] || die "нет профиля '$p' (есть: $(ls "$SELF_DIR/share/ytdpi/lists" | sed 's/\.txt$//' | tr '\n' ' '))"
  done
fi

# ---- автооткат обновления: копия прежней версии в ОЗУ (/tmp); любой сбой до успешной проверки возвращает её
RB=""
rollback() {
  trap '' PIPE HUP INT TERM  # откат доводим до конца, даже если оборвалась сессия
  trap - EXIT
  set +e
  echo "Обновление не удалось, возвращаю прежнюю версию ..." >&2
  "$INIT" stop > /dev/null 2>&1
  rm -f "$PREFIX/usr/bin/ytdpi" "$PREFIX/usr/bin/ytdpi.new"
  rm -rf "$SHARE"
  if cp -p "$RB/ytdpi" "$PREFIX/usr/bin/ytdpi" && cp -p "$RB/init" "$INIT" && cp -R "$RB/share" "$SHARE"; then
    [ "$NO_START" = 1 ] || "$INIT" start
    rm -rf "$RB"
    echo "Прежняя версия возвращена." >&2
  else
    echo "ОТКАТ НЕ УДАЛСЯ, копия прежней версии лежит в $RB" >&2
  fi
  [ -n "${YTDPI_CLEANUP:-}" ] && rm -rf "$YTDPI_CLEANUP"
  exit 1
}
# слушает ли кто-то порт ytdpi
listening() {
  hex=$(printf '%04X' "${1##*:}")
  cat /proc/net/tcp /proc/net/tcp6 2> /dev/null | awk -v p=":$hex" '$4 == "0A" && substr($2, length($2) - 4) == p { f = 1 } END { exit !f }'
}
# порт открылся за 10 секунд и всё ещё открыт через 3 секунды
healthy() {
  # shellcheck source=/dev/null
  l=$(LISTEN=127.0.0.1:18080; [ -f "$CONF" ] && . "$CONF" > /dev/null 2>&1; echo "$LISTEN")
  i=0
  while ! listening "$l"; do
    i=$((i + 1)); [ "$i" -ge 10 ] && return 1
    sleep 1
  done
  sleep 3
  listening "$l"
}

echo "Устанавливаю ytdpi-router $PKG_VER в $PREFIX ..."
if [ -x "$PREFIX/usr/bin/ytdpi" ] && [ -f "$INIT" ] && [ -d "$SHARE" ]; then
  RB=/tmp/ytdpi-rollback.$$
  { mkdir -p "$RB" && cp -p "$PREFIX/usr/bin/ytdpi" "$RB/ytdpi" && cp -p "$INIT" "$RB/init" && cp -R "$SHARE" "$RB/share"; } \
    || { rm -rf "$RB"; die "не удалось сохранить копию прежней версии, обновление не начато"; }
  trap rollback EXIT INT TERM HUP PIPE
fi
[ -x "$INIT" ] && "$INIT" stop > /dev/null 2>&1 || true

mkdir -p "$PREFIX/usr/bin" "$PREFIX/etc/ytdpi" "$SHARE" "$BINLINK" "$PREFIX/var/run"
cp -f "$SELF_DIR/bin/ytdpi" "$PREFIX/usr/bin/ytdpi.new"
chmod 755 "$PREFIX/usr/bin/ytdpi.new"
mv -f "$PREFIX/usr/bin/ytdpi.new" "$PREFIX/usr/bin/ytdpi"
cp -f "$SELF_DIR/etc/init.d/$INITSRC" "$INIT"
chmod 755 "$INIT"

rm -rf "$SHARE/lists"
cp -r "$SELF_DIR/share/ytdpi/." "$SHARE/"
cp -f "$SELF_DIR/VERSION" "$SHARE/VERSION" 2> /dev/null || true
chmod 755 "$SHARE/apply-xray.sh" "$SHARE/discover.sh"
# на OpenWrt бинарник уже лежит в /usr/bin: ссылку на самого себя не делаем
[ "$BINLINK/ytdpi" = "$PREFIX/usr/bin/ytdpi" ] || ln -sf "$PREFIX/usr/bin/ytdpi" "$BINLINK/ytdpi"
ln -sf "$SHARE/apply-xray.sh" "$BINLINK/ytdpi-xray"
ln -sf "$SHARE/discover.sh" "$BINLINK/ytdpi-discover"

# настройки пользователя не перезаписываем; в шаблонах пути Entware, на OpenWrt подставляем свои
conf_for_platform() {
  if [ "$PLATFORM" = openwrt ]; then
    sed -e 's|/opt/etc/init.d/S52ytdpi|/etc/init.d/ytdpi|g' -e 's|/opt/share/ytdpi|/usr/share/ytdpi|g' \
      -e 's|/opt/etc/ytdpi|/etc/ytdpi|g' -e 's|в /opt/var/log/ytdpi.log|в logread (logread -e ytdpi)|g' \
      -e 's|на маленьком /opt держи 0|лог в logread, на флеш не пишется|g' "$1"
  else cat "$1"; fi
}
[ -f "$CONF" ] || conf_for_platform "$SELF_DIR/etc/ytdpi/ytdpi.conf" > "$CONF"
[ -f "$PREFIX/etc/ytdpi/custom.txt" ] || conf_for_platform "$SELF_DIR/etc/ytdpi/custom.txt" > "$PREFIX/etc/ytdpi/custom.txt"
if [ -n "$PROFILES_ARG" ]; then
  if grep -q '^PROFILES=' "$CONF"; then sed -i "s|^PROFILES=.*|PROFILES=\"$PROFILES_ARG\"|" "$CONF"
  else echo "PROFILES=\"$PROFILES_ARG\"" >> "$CONF"; fi
  echo "Профили: $PROFILES_ARG"
fi
if grep -q '^EXTRA_HOSTS="..*"' "$CONF" 2> /dev/null; then
  echo "Заметка: в $CONF задан старый EXTRA_HOSTS. Он продолжает работать для ytdpi, но в правила Xray не попадает: перенеси эти домены в $PREFIX/etc/ytdpi/custom.txt."
fi

if [ "$DO_WATCHDOG" = 1 ] && [ "$PLATFORM" = openwrt ]; then
  echo "Сторож в cron на OpenWrt не нужен: службу перезапускает procd."
elif [ "$DO_WATCHDOG" = 1 ]; then
  if command -v crontab > /dev/null 2>&1; then
    cur=$(crontab -l 2> /dev/null || true)
    case "$cur" in
      *"S52ytdpi check"*) echo "Сторож уже стоит в cron." ;;
      *) { [ -n "$cur" ] && echo "$cur"; echo "*/1 * * * * $INIT check"; } | crontab - && echo "Сторож поставлен в cron (раз в минуту)." ;;
    esac
  else echo "crontab не найден, сторож не поставлен."; fi
fi

if [ "$NO_START" = 0 ]; then
  [ "$PLATFORM" = openwrt ] && "$INIT" enable
  "$INIT" start || die "ytdpi не запустился (см. сообщение выше)"
  healthy || die "ytdpi не слушает свой порт после запуска"
fi
if [ -n "$RB" ]; then trap - EXIT INT TERM HUP PIPE; rm -rf "$RB"; fi

if [ "$DO_XRAY" = 1 ]; then
  if ! command -v jq > /dev/null 2>&1; then
    if command -v opkg > /dev/null 2>&1; then opkg install jq
    elif command -v apk > /dev/null 2>&1; then apk add jq
    fi
    command -v jq > /dev/null 2>&1 || die "нужен jq: opkg install jq (OpenWrt 25.12 и новее: apk add jq)"
  fi
  sh "$SHARE/apply-xray.sh"
else
  echo
  echo "Готово. Дальше:"
  echo "  ytdpi --diagnose      проверить, ломается ли обход у твоего провайдера (с самого роутера)"
  echo "  ytdpi-xray            внести правки в Xray (бэкап, автооткат через 5 минут), затем ytdpi-xray confirm"
  echo "  Пока правок Xray нет, на трафик ytdpi не влияет."
fi
[ -n "${YTDPI_CLEANUP:-}" ] && rm -rf "$YTDPI_CLEANUP"
exit 0
