#!/bin/sh
# Собирает архив релиза: scripts/make-release.sh TAG ARCH ПУТЬ_К_БИНАРНИКУ [ПАПКА_ВЫВОДА]
# Внутри архива: install.sh (+ install-keenetic.sh, install-openwrt.sh), bin/ytdpi, etc/, share/, VERSION. Рядом кладётся SHA256SUMS для всех архивов в папке.
set -e
[ $# -ge 3 ] || { echo "использование: $0 TAG ARCH BINARY [OUTDIR]" >&2; exit 2; }
TAG=$1; ARCH=$2; BIN=$3; OUT=${4:-dist}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NAME=ytdpi-router-$ARCH
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
D="$STAGE/$NAME"
mkdir -p "$D/bin" "$D/etc" "$D/share" "$OUT"
cp "$BIN" "$D/bin/ytdpi"; chmod 755 "$D/bin/ytdpi"
cp -r "$ROOT/router/etc/." "$D/etc/"
cp -r "$ROOT/router/share/." "$D/share/"
cp "$ROOT/install.sh" "$ROOT/install-keenetic.sh" "$ROOT/install-openwrt.sh" "$D/"; chmod 755 "$D/install.sh" "$D/install-keenetic.sh" "$D/install-openwrt.sh" "$D/etc/init.d/S52ytdpi" "$D/etc/init.d/ytdpi.openwrt" "$D/share/ytdpi/apply-xray.sh" "$D/share/ytdpi/discover.sh"
echo "$TAG" > "$D/VERSION"
# владелец root: распаковка на роутере под root не должна тащить чужой uid
tar --owner=0 --group=0 --numeric-owner -czf "$OUT/$NAME.tar.gz" -C "$STAGE" "$NAME"
( cd "$OUT" && sha256sum ./*.tar.gz | sed 's# \./# #' > SHA256SUMS )
echo "готово: $OUT/$NAME.tar.gz"
cat "$OUT/SHA256SUMS"
