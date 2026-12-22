#!/bin/sh
# Проверка install.sh и init-скрипта: онлайн-установка (из file://), офлайн-установка, обновление, удаление.
# Нужны: gcc (для заглушки ytdpi), curl, tar. Ничего не трогает вне временной папки (crontab подменён заглушкой).
#   sh tests/test-install.sh
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
T=$(mktemp -d)
trap 'for p in $(ls "$T"/opt*/var/run/ytdpi.pid 2>/dev/null); do kill "$(cat "$p")" 2>/dev/null; done; rm -rf "$T"' EXIT
FAIL=0; N=0
ok() { N=$((N + 1)); echo "ok   - $1"; }
bad() { N=$((N + 1)); FAIL=$((FAIL + 1)); echo "FAIL - $1"; }
check() { d=$1; shift; if "$@" > /dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
nocheck() { d=$1; shift; if "$@" > /dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }

cc -o "$T/fake-ytdpi" "$HERE/fake-ytdpi.c" || { echo "нужен gcc"; exit 2; }
sh "$ROOT/scripts/make-release.sh" v9.9.9 aarch64 "$T/fake-ytdpi" "$T/dist" > /dev/null || { echo "make-release.sh упал"; exit 1; }

# заглушка crontab (хранит «таблицу» в файле), чтобы не трогать настоящий
mkdir -p "$T/bin"
cat > "$T/bin/crontab" <<CR
#!/bin/sh
f="$T/crontab.txt"
case "\$1" in -l) [ -f "\$f" ] && cat "\$f" || exit 1 ;; -) cat > "\$f" ;; esac
CR
chmod +x "$T/bin/crontab"
export PATH="$T/bin:$PATH"

newprefix() { rm -rf "$T/opt"; mkdir -p "$T/opt/etc/init.d"; }
inst() { PREFIX="$T/opt" ARCH=aarch64 YTDPI_BASE_URL="file://$T/dist" sh "$ROOT/install.sh" "$@"; }
O="$T/opt"

echo "== онлайн-установка (скачивание, проверка суммы)"
newprefix
inst --profiles "youtube meta" --watchdog > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "установка завершилась с кодом 0" || { bad "установка: код $rc"; cat "$T/out.txt"; }
grep -q "Контрольная сумма совпала" "$T/out.txt" && ok "контрольная сумма проверена" || bad "сумма не проверялась"
check "бинарник установлен и исполняемый" test -x "$O/usr/bin/ytdpi"
check "init-скрипт установлен" test -x "$O/etc/init.d/S52ytdpi"
check "списки профилей на месте" test -f "$O/share/ytdpi/lists/meta.txt"
check "симлинк ytdpi в PATH Entware (/opt/bin)" test -L "$O/bin/ytdpi"
check "симлинк ytdpi-xray" test -L "$O/bin/ytdpi-xray"
check "симлинк ytdpi-discover" test -L "$O/bin/ytdpi-discover"
check "VERSION = v9.9.9" grep -qx v9.9.9 "$O/share/ytdpi/VERSION"
check "в конфиге PROFILES=\"youtube meta\"" grep -qx 'PROFILES="youtube meta"' "$O/etc/ytdpi/ytdpi.conf"
check "custom.txt создан" test -f "$O/etc/ytdpi/custom.txt"
check "сервис запущен" env PREFIX="$O" sh "$O/etc/init.d/S52ytdpi" status
check "в --add-hosts попал facebook.com (профиль meta)" sh -c "PREFIX='$O' sh '$O/etc/init.d/S52ytdpi' hosts | grep -qx facebook.com"
nocheck "x.com не включён (профиль x не выбран)" sh -c "PREFIX='$O' sh '$O/etc/init.d/S52ytdpi' hosts | grep -qx x.com"
check "сторож записан в cron" grep -q "S52ytdpi check" "$T/crontab.txt"
[ -z "$(ls "$O/tmp" 2> /dev/null)" ] && ok "временные файлы установщика убраны" || bad "остался мусор в $O/tmp: $(ls "$O/tmp")"
tar -tvzf "$T/dist/ytdpi-router-aarch64.tar.gz" | head -3 | grep -q ' 0/0 ' && ok "в архиве владелец root (0/0), чужой uid на роутер не попадёт" || bad "владелец файлов в архиве не 0/0"

echo "== init-скрипт"
I="env PREFIX=$O sh $O/etc/init.d/S52ytdpi"
$I start 2>&1 | grep -q "уже запущен" && ok "повторный start: уже запущен" || bad "повторный start"
$I stop > /dev/null 2>&1; nocheck "stop останавливает" $I status
$I check > /dev/null 2>&1; check "check поднимает упавший" $I status
$I restart > /dev/null 2>&1; check "restart работает" $I status
$I stop > /dev/null 2>&1

echo "== обновление: настройки пользователя сохраняются"
echo "mydomain.example" >> "$O/etc/ytdpi/custom.txt"
echo 'LOG=0' >> "$O/etc/ytdpi/ytdpi.conf"
touch "$O/share/ytdpi/lists/stale.txt"
cp "$O/etc/ytdpi/custom.txt" "$T/custom.before"; cp "$O/etc/ytdpi/ytdpi.conf" "$T/conf.before"
inst --no-start > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "повторная установка: код 0" || { bad "повторная установка: код $rc"; cat "$T/out.txt"; }
check "custom.txt не тронут" cmp "$T/custom.before" "$O/etc/ytdpi/custom.txt"
check "ytdpi.conf не тронут" cmp "$T/conf.before" "$O/etc/ytdpi/ytdpi.conf"
nocheck "устаревший файл списка удалён" test -e "$O/share/ytdpi/lists/stale.txt"

echo "== автооткат: новая версия не запускается"
cc -DBROKEN -o "$T/broken" "$HERE/fake-ytdpi.c"
sh "$ROOT/scripts/make-release.sh" v9.9.10 aarch64 "$T/broken" "$T/dist.broken" > /dev/null
newprefix; inst > /dev/null 2>&1; cp "$O/usr/bin/ytdpi" "$T/bin.good"
PREFIX="$O" ARCH=aarch64 YTDPI_BASE_URL="file://$T/dist.broken" sh "$ROOT/install.sh" > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "Прежняя версия возвращена" "$T/out.txt" && ok "сломанное обновление откатилось" || { bad "отката не было"; cat "$T/out.txt"; }
check "бинарник прежний" cmp "$T/bin.good" "$O/usr/bin/ytdpi"
check "VERSION прежняя" grep -qx v9.9.9 "$O/share/ytdpi/VERSION"
check "прежняя версия снова работает" env PREFIX="$O" sh "$O/etc/init.d/S52ytdpi" status
env PREFIX="$O" sh "$O/etc/init.d/S52ytdpi" stop > /dev/null 2>&1

echo "== защита от плохой загрузки"
newprefix; inst --no-start > /dev/null 2>&1; cp "$O/usr/bin/ytdpi" "$T/bin.before"
cp -r "$T/dist" "$T/dist.bad"; printf 'junk' >> "$T/dist.bad/ytdpi-router-aarch64.tar.gz"
PREFIX="$O" ARCH=aarch64 YTDPI_BASE_URL="file://$T/dist.bad" sh "$ROOT/install.sh" --no-start > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "контрольная сумма" "$T/out.txt" && ok "подменённый архив отвергнут по контрольной сумме" || bad "подменённый архив принят"
check "установленный бинарник не тронут" cmp "$T/bin.before" "$O/usr/bin/ytdpi"
newprefix
ARCH=mips PREFIX="$O" sh "$ROOT/install.sh" > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "готового бинарника нет" "$T/out.txt" && ok "неподдерживаемая архитектура: понятная ошибка" || bad "mips не отклонён"
PREFIX="$T/empty" ARCH=aarch64 sh "$ROOT/install.sh" > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "Entware" "$T/out.txt" && ok "без Entware: понятная ошибка" || bad "отсутствие Entware не замечено"
newprefix
inst --profiles nosuch --no-start > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "нет профиля 'nosuch'" "$T/out.txt" && [ ! -e "$O/usr/bin/ytdpi" ] && ok "несуществующий профиль: отказ до установки" || bad "плохой профиль не остановил установку"
inst --bogus > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "неизвестный параметр" "$T/out.txt" && ok "неизвестный параметр отвергнут" || bad "неизвестный параметр принят"

echo "== офлайн-установка из распакованного архива"
newprefix; mkdir -p "$T/pkg"; tar -xzf "$T/dist/ytdpi-router-aarch64.tar.gz" -C "$T/pkg"
PREFIX="$O" ARCH=aarch64 sh "$T/pkg/ytdpi-router-aarch64/install.sh" --no-start --profiles "youtube x" > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "офлайн-установка: код 0" || { bad "офлайн-установка: код $rc"; cat "$T/out.txt"; }
check "бинарник на месте" test -x "$O/usr/bin/ytdpi"
nocheck "--no-start: сервис не запущен" env PREFIX="$O" sh "$O/etc/init.d/S52ytdpi" status
check "профили youtube x в конфиге" grep -qx 'PROFILES="youtube x"' "$O/etc/ytdpi/ytdpi.conf"

echo "== удаление"
inst > /dev/null 2>&1
PREFIX="$O" sh "$ROOT/install.sh" --uninstall > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "uninstall: код 0" || { bad "uninstall: код $rc"; cat "$T/out.txt"; }
nocheck "бинарник удалён" test -e "$O/usr/bin/ytdpi"
nocheck "init-скрипт удалён" test -e "$O/etc/init.d/S52ytdpi"
nocheck "share удалён" test -e "$O/share/ytdpi"
nocheck "симлинки удалены" test -e "$O/bin/ytdpi-xray"
nocheck "симлинк ytdpi удалён" test -L "$O/bin/ytdpi"
nocheck "сторож убран из cron" grep -q "S52ytdpi check" "$T/crontab.txt"
check "настройки оставлены без --purge" test -f "$O/etc/ytdpi/ytdpi.conf"
grep -q "ВНИМАНИЕ" "$T/out.txt" && ok "без xkeen: предупреждение про правки Xray" || bad "нет предупреждения про Xray"
inst > /dev/null 2>&1; PREFIX="$O" sh "$ROOT/install.sh" --uninstall --purge > /dev/null 2>&1
nocheck "--purge удалил настройки" test -e "$O/etc/ytdpi"

if command -v jq > /dev/null 2>&1; then
  echo "== удаление убирает правки Xray"
  newprefix; inst --no-start > /dev/null 2>&1
  mkdir -p "$O/etc/xray/configs"
  for f in 03_inbounds 04_outbounds 05_routing; do cp "$HERE/fixtures/$f.legacy.json" "$O/etc/xray/configs/$f.json"; done
  cat > "$T/bin/xkeen" <<XK
#!/bin/sh
case "\$1" in -xtest) for f in "$O"/etc/xray/configs/*.json; do jq -e . "\$f" > /dev/null || exit 1; done ;; -restart) echo restart >> "$T/xkeen.log" ;; esac
XK
  chmod +x "$T/bin/xkeen"
  # apply-xray.sh задаёт свой PATH (как на роутере), поэтому заглушку xkeen и jq передаём через EXTRA_PATH
  EXTRA_PATH="$T/bin:$(dirname "$(command -v jq)")" PREFIX="$O" sh "$ROOT/install.sh" --uninstall > "$T/out.txt" 2>&1; rc=$?
  [ $rc -eq 0 ] && ok "uninstall с xkeen: код 0" || { bad "uninstall с xkeen: код $rc"; cat "$T/out.txt"; }
  check "из Xray убрано исходящее ytdpi" jq -e 'all(.outbounds[]; .tag != "ytdpi")' "$O/etc/xray/configs/04_outbounds.json"
  check "из Xray убран запасной вход" jq -e 'all(.inbounds[]; .tag != "ytdpi-fallback")' "$O/etc/xray/configs/03_inbounds.json"
  check "из Xray убраны правила ytdpi и запасного входа" jq -e 'all(.routing.rules[]; (.outboundTag != "ytdpi") and (((.inboundTag // []) | index("ytdpi-fallback")) == null))' "$O/etc/xray/configs/05_routing.json"
  check "xkeen перезапущен" test -s "$T/xkeen.log"
  rm -f "$T/bin/xkeen"
fi

echo
echo "проверок: $N, провалено: $FAIL"
[ "$FAIL" -eq 0 ]
