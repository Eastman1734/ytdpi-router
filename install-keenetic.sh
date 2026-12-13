#!/bin/sh
# ytdpi-router: установщик для Keenetic / Netcraze (Entware, Xray/xkeen).
# Запуск: curl -fsSL https://raw.githubusercontent.com/Eastman1734/ytdpi-router/main/install-keenetic.sh | sh
# Параметры установщика (профили, --no-start, --uninstall и другие) передаются после "sh -s --":
#   curl -fsSL .../install-keenetic.sh | sh -s -- --profiles "youtube meta"
# Это тонкая обёртка: вся работа в install.sh (из распакованного архива релиза берётся соседний install.sh,
# при запуске через curl | sh он скачивается из той же ветки: переменные REPO и REF, по умолчанию Eastman1734/ytdpi-router и main).
PLATFORM=entware
export PLATFORM
# на OpenWrt этот установщик не подходит (другая раскладка файлов и служба)
if [ -z "${PREFIX+x}" ] && [ -r /etc/openwrt_release ]; then
  echo "ОШИБКА: это OpenWrt, а не Keenetic. Используйте install-openwrt.sh." >&2
  exit 1
fi
REPO=${REPO:-Eastman1734/ytdpi-router}
REF=${REF:-main}

# запуск из распакованного архива: рядом лежит install.sh
case "$0" in
  */install-keenetic.sh | install-keenetic.sh)
    here=$(cd "$(dirname "$0")" 2> /dev/null && pwd)
    if [ -n "$here" ] && [ -f "$here/install.sh" ]; then exec sh "$here/install.sh" "$@"; fi
    ;;
esac

# запуск через curl | sh: скачиваем установщик той же ветки
ENGINE_URL=${ENGINE_URL:-https://raw.githubusercontent.com/$REPO/$REF/install.sh}
tmp=$(mktemp 2> /dev/null || echo "/tmp/ytdpi-engine.$$")
if command -v curl > /dev/null 2>&1; then
  curl -fsSL "$ENGINE_URL" -o "$tmp"
elif command -v wget > /dev/null 2>&1; then
  wget -q -O "$tmp" "$ENGINE_URL"
else
  echo "ОШИБКА: нужен curl или wget (на Keenetic: opkg install curl ca-bundle)" >&2
  exit 1
fi || { echo "ОШИБКА: не удалось скачать $ENGINE_URL" >&2; rm -f "$tmp"; exit 1; }
sh "$tmp" "$@"
rc=$?
rm -f "$tmp"
exit "$rc"
