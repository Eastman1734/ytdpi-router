#!/bin/sh
# Проверки для OpenWrt: служба procd (init-скрипт), установка в корень, ytdpi-xray с папкой конфигов (confdir)
# и с одним config.json. Всё во временной папке; xray и перезапуск подменены заглушками.
# Нужны: jq, gcc (заглушка ytdpi), tar. Если задан XRAY_BIN (путь к настоящему xray), конфиги проверяются им.
#   sh tests/test-openwrt.sh
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
FX="$HERE/fixtures"
command -v jq > /dev/null 2>&1 || { echo "нужен jq"; exit 2; }
JQDIR=$(dirname "$(command -v jq)")
REAL_XRAY=${XRAY_BIN:-}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAIL=0; N=0
ok() { N=$((N + 1)); echo "ok   - $1"; }
bad() { N=$((N + 1)); FAIL=$((FAIL + 1)); echo "FAIL - $1"; }
check() { d=$1; shift; if "$@" > /dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
nocheck() { d=$1; shift; if "$@" > /dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
jqeq() { [ "$(jq -S . "$1")" = "$(jq -S . "$2")" ]; }

cc -o "$T/fake-ytdpi" "$HERE/fake-ytdpi.c" || { echo "нужен gcc"; exit 2; }
sh "$ROOT/scripts/make-release.sh" v9.9.9 aarch64 "$T/fake-ytdpi" "$T/dist" > /dev/null || { echo "make-release.sh упал"; exit 1; }

mkdir -p "$T/bin"
# заглушка xray: run -test -confdir ДИР | -config ФАЙЛ; если задан настоящий xray, зовём его
cat > "$T/bin/xray" <<XR
#!/bin/sh
echo "\$*" >> "$T/xray.calls"
[ -f "$T/xfail" ] && { echo "заглушка: конфиг плохой" >&2; exit 1; }
if [ -n "$REAL_XRAY" ]; then exec "$REAL_XRAY" "\$@"; fi
d=""; c=""
while [ \$# -gt 0 ]; do case "\$1" in -confdir) shift; d=\$1 ;; -config) shift; c=\$1 ;; esac; shift; done
[ -n "\$d" ] && for f in "\$d"/*.json; do jq -e . "\$f" > /dev/null || exit 1; done
[ -n "\$c" ] && { jq -e . "\$c" > /dev/null || exit 1; }
exit 0
XR
cat > "$T/bin/xray-restart" <<XR
#!/bin/sh
echo restart >> "$T/restart.log"
XR
# заглушка netstat: ytdpi «слушает» порт 18080, пока есть файл $T/listen
cat > "$T/bin/netstat" <<XR
#!/bin/sh
[ -f "$T/listen" ] && echo "tcp        0      0 127.0.0.1:18080         0.0.0.0:*               LISTEN"
exit 0
XR
chmod +x "$T/bin/xray" "$T/bin/xray-restart" "$T/bin/netstat"

# ------------------------------------------------------------------ служба procd
echo "== init-скрипт procd (ytdpi.openwrt)"
R1="$T/root1"
mkdir -p "$R1/usr/share" "$R1/etc"
cp -r "$ROOT/router/share/ytdpi" "$R1/usr/share/ytdpi"
cp -r "$ROOT/router/etc/ytdpi" "$R1/etc/ytdpi"
cat > "$T/procd-stubs.sh" <<PS
procd_open_instance() { echo "OPEN" >> "$T/procd.log"; }
procd_set_param() { echo "SET \$*" >> "$T/procd.log"; }
procd_append_param() { echo "APPEND \$*" >> "$T/procd.log"; }
procd_close_instance() { echo "CLOSE" >> "$T/procd.log"; }
PS
runinit() { # ДЕЙСТВИЕ: подгружает заглушки procd и init-скрипт, вызывает функцию
  : > "$T/procd.log"
  BIN="$T/fake-ytdpi" CONF="$R1/etc/ytdpi/ytdpi.conf" YT_SHARE="$R1/usr/share/ytdpi" YT_ETC="$R1/etc/ytdpi" \
    sh -c ". '$T/procd-stubs.sh'; . '$ROOT/router/etc/init.d/ytdpi.openwrt'; $1"
}
printf 'PROFILES="youtube meta"\n' > "$R1/etc/ytdpi/ytdpi.conf"
runinit start_service > "$T/init.out" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "start_service отработал" || { bad "start_service: код $rc"; cat "$T/init.out"; }
check "команда: --listen 127.0.0.1:18080 --sni" grep -q 'SET command .*--listen 127.0.0.1:18080 --sni' "$T/procd.log"
check "состояние и память о глухих узлах в ОЗУ (/tmp)" grep -q -e '--state /tmp/ytdpi-state.txt --dead-file /tmp/ytdpi-dead.txt' "$T/procd.log"
check "домены профиля meta (facebook.com) переданы" grep -q 'APPEND command --add-hosts .*facebook.com' "$T/procd.log"
nocheck "домены профиля x не попали" grep -q -e '[ ,]x\.com' "$T/procd.log"
check "метка 255 и запасной путь 127.0.0.1:18081" grep -q 'APPEND command --mark 255' "$T/procd.log" && grep -q 'APPEND command --fallback 127.0.0.1:18081' "$T/procd.log"
nocheck "без LOG=1 подробного режима нет" grep -q 'APPEND command -v' "$T/procd.log"
check "перезапуск при падении и вывод в logread" grep -q 'SET respawn' "$T/procd.log" && grep -q 'SET stdout 1' "$T/procd.log"
printf 'PROFILES="youtube"\nLOG=1\nEXTRA_ARGS="--hedge-ms 50"\nFALLBACK=""\nMARK=0\n' > "$R1/etc/ytdpi/ytdpi.conf"
echo "MessengeR.com" >> "$R1/etc/ytdpi/custom.txt"
runinit start_service > /dev/null 2>&1
check "LOG=1: добавлен -v" grep -q 'APPEND command -v' "$T/procd.log"
check "EXTRA_ARGS передан" grep -q 'APPEND command --hedge-ms 50' "$T/procd.log"
nocheck "FALLBACK пустой: запасной путь не передаётся" grep -q -e '--fallback' "$T/procd.log"
nocheck "MARK=0: метка не передаётся" grep -q -e '--mark' "$T/procd.log"
check "custom.txt попал в домены (в нижнем регистре)" grep -q 'add-hosts .*messenger.com' "$T/procd.log"
runinit hosts 2> /dev/null | grep -qx 'youtubei.googleapis.com' && ok "команда hosts печатает домены по одному в строке" || bad "команда hosts"
runinit start_service > /dev/null 2>&1; mv "$T/fake-ytdpi" "$T/fake-ytdpi.off"
runinit start_service > "$T/init.out" 2>&1; rc=$?; mv "$T/fake-ytdpi.off" "$T/fake-ytdpi"
[ $rc -ne 0 ] && grep -q "нет исполняемого файла" "$T/init.out" && ok "нет бинарника: понятная ошибка и ненулевой код" || bad "нет бинарника: код $rc"

# ------------------------------------------------------------------ установка в корень OpenWrt
echo "== установка на OpenWrt (PLATFORM=openwrt, корень во временной папке)"
O="$T/ow"; mkdir -p "$O/etc/init.d" "$O/usr/bin"
inst() { PLATFORM=openwrt PREFIX="$O" ARCH=aarch64 YTDPI_BASE_URL="file://$T/dist" sh "$ROOT/install.sh" "$@"; }
inst --no-start --profiles "youtube meta" > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "установка завершилась с кодом 0" || { bad "установка: код $rc"; cat "$T/out.txt"; }
check "бинарник в /usr/bin и это файл, а не ссылка на самого себя" sh -c "test -x '$O/usr/bin/ytdpi' && ! test -L '$O/usr/bin/ytdpi'"
check "init-скрипт procd установлен как /etc/init.d/ytdpi" sh -c "test -x '$O/etc/init.d/ytdpi' && head -n 1 '$O/etc/init.d/ytdpi' | grep -q rc.common"
nocheck "init-скрипта Entware (S52ytdpi) нет" test -e "$O/etc/init.d/S52ytdpi"
check "общие файлы в /usr/share/ytdpi" test -f "$O/usr/share/ytdpi/lists/meta.txt"
check "ytdpi-xray и ytdpi-discover в /usr/bin" sh -c "test -L '$O/usr/bin/ytdpi-xray' && test -L '$O/usr/bin/ytdpi-discover'"
check "ссылка ytdpi-xray ведёт на apply-xray.sh" sh -c "readlink '$O/usr/bin/ytdpi-xray' | grep -q 'usr/share/ytdpi/apply-xray.sh'"
check "в конфиге PROFILES=\"youtube meta\"" grep -qx 'PROFILES="youtube meta"' "$O/etc/ytdpi/ytdpi.conf"
nocheck "в конфиге и custom.txt нет путей /opt" grep -q '/opt' "$O/etc/ytdpi/ytdpi.conf" "$O/etc/ytdpi/custom.txt"
check "в конфиге пути OpenWrt (/etc/init.d/ytdpi)" grep -q '/etc/init.d/ytdpi' "$O/etc/ytdpi/ytdpi.conf"
check "VERSION = v9.9.9" grep -qx v9.9.9 "$O/usr/share/ytdpi/VERSION"
[ -z "$(ls "$O/tmp" 2> /dev/null)" ] && ok "временные файлы установщика убраны" || bad "остался мусор: $(ls "$O/tmp")"
echo 'PROFILES="meta"' > "$O/etc/ytdpi/ytdpi.conf"; echo "мой.домен" > "$O/etc/ytdpi/custom.txt"
inst --no-start > /dev/null 2>&1
grep -qx 'PROFILES="meta"' "$O/etc/ytdpi/ytdpi.conf" && grep -qx "мой.домен" "$O/etc/ytdpi/custom.txt" && ok "повторная установка не затирает настройки" || bad "настройки затёрты"
inst --no-start --watchdog 2>&1 | grep -q "не нужен" && ok "--watchdog на OpenWrt: сообщает, что сторож не нужен" || bad "--watchdog на OpenWrt"
inst --uninstall > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "удаление: код 0 (Xray-правок нет, убирать нечего)" || { bad "удаление: код $rc"; cat "$T/out.txt"; }
nocheck "бинарник и init удалены" sh -c "test -e '$O/usr/bin/ytdpi' || test -e '$O/etc/init.d/ytdpi'"
nocheck "общие файлы и ссылки удалены" sh -c "test -e '$O/usr/share/ytdpi' || test -e '$O/usr/bin/ytdpi-xray'"
check "настройки после удаления остались" test -f "$O/etc/ytdpi/ytdpi.conf"
inst --uninstall --purge > /dev/null 2>&1; nocheck "--purge убрал и настройки" test -e "$O/etc/ytdpi"

# ------------------------------------------------------------------ два установщика
echo "== install-keenetic.sh и install-openwrt.sh (тонкие обёртки)"
PK="$T/pk"; mkdir -p "$PK"; tar -xzf "$T/dist/ytdpi-router-aarch64.tar.gz" -C "$PK"; PK="$PK/ytdpi-router-aarch64"
check "в архиве релиза есть оба установщика и install.sh" sh -c "test -x '$PK/install-keenetic.sh' && test -x '$PK/install-openwrt.sh' && test -x '$PK/install.sh'"
wrap() { # ИМЯ ПАПКА [ПАРАМЕТРЫ]: офлайн-установка из распакованного архива в подставной корень
  n=$1; r=$2; shift 2; rm -rf "$r"; mkdir -p "$r/etc/init.d" "$r/usr/bin" "$r/bin"
  ARCH=aarch64 PREFIX="$r" sh "$PK/$n" --no-start "$@" > "$T/out.txt" 2>&1
}
wrap install-openwrt.sh "$T/w1"; rc=$?
[ $rc -eq 0 ] && ok "install-openwrt.sh: установка из архива, код 0" || { bad "install-openwrt.sh: код $rc"; cat "$T/out.txt"; }
check "install-openwrt.sh: раскладка OpenWrt (/etc/init.d/ytdpi, /usr/share/ytdpi)" sh -c "test -x '$T/w1/etc/init.d/ytdpi' && test -d '$T/w1/usr/share/ytdpi' && ! test -e '$T/w1/etc/init.d/S52ytdpi'"
wrap install-keenetic.sh "$T/w2"; rc=$?
[ $rc -eq 0 ] && ok "install-keenetic.sh: установка из архива, код 0" || { bad "install-keenetic.sh: код $rc"; cat "$T/out.txt"; }
check "install-keenetic.sh: раскладка Entware (S52ytdpi, share/ytdpi, bin/ytdpi-xray)" sh -c "test -x '$T/w2/etc/init.d/S52ytdpi' && test -d '$T/w2/share/ytdpi' && test -L '$T/w2/bin/ytdpi-xray' && ! test -e '$T/w2/etc/init.d/ytdpi'"
sh "$PK/install-openwrt.sh" --no-start > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "это не OpenWrt" "$T/out.txt" && ok "install-openwrt.sh отказывается работать не на OpenWrt" || bad "install-openwrt.sh не на OpenWrt: код $rc"
# запуск через curl | sh: обёртка читается из stdin, установщик скачивается (здесь из file://)
rm -rf "$T/w3"; mkdir -p "$T/w3/etc/init.d" "$T/w3/usr/bin" "$T/evil"
printf '#!/bin/sh\ntouch "%s/EVIL"\n' "$T" > "$T/evil/install.sh"
(cd "$T/evil" && cat "$ROOT/install-openwrt.sh" | ARCH=aarch64 PREFIX="$T/w3" ENGINE_URL="file://$ROOT/install.sh" YTDPI_BASE_URL="file://$T/dist" sh -s -- --no-start --profiles "youtube meta") > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "curl | sh: обёртка скачала установщик и поставила (код 0)" || { bad "curl | sh: код $rc"; cat "$T/out.txt"; }
check "curl | sh: параметры дошли до установщика (PROFILES youtube meta)" grep -qx 'PROFILES="youtube meta"' "$T/w3/etc/ytdpi/ytdpi.conf"
check "curl | sh: поставлена раскладка OpenWrt" test -x "$T/w3/etc/init.d/ytdpi"
nocheck "curl | sh: install.sh из текущей папки НЕ выполнялся" test -e "$T/EVIL"

# ------------------------------------------------------------------ ytdpi-xray: папка конфигов (confdir)
echo "== ytdpi-xray на OpenWrt: папка с конфигами (xray run -test -confdir)"
fresh_ow() { # ИМЯ
  R="$T/$1"; rm -rf "$R" "$T/xray.calls" "$T/restart.log" "$T/xfail"
  mkdir -p "$R/usr/share" "$R/etc/xray/configs" "$R/var/run" "$R/etc/init.d"
  cp -r "$ROOT/router/share/ytdpi" "$R/usr/share/ytdpi"
  cp -r "$ROOT/router/etc/ytdpi" "$R/etc/ytdpi"
  touch "$T/listen"
}
xrun() { # ДЕЙСТВИЕ...: окружение OpenWrt с заглушками
  PLATFORM=openwrt PREFIX="$R" XRAY_MODE=confdir XRAY_BIN="$T/bin/xray" XRAY_RESTART="$T/bin/xray-restart" \
    EXTRA_PATH="$T/bin:$JQDIR" REVERT_AFTER=300 sh "$R/usr/share/ytdpi/apply-xray.sh" "$@"
}
fresh_ow ow2
cp "$FX/03_inbounds.json" "$FX/04_outbounds.json" "$FX/05_routing.json" "$R/etc/xray/configs/"
printf 'PROFILES="youtube meta"\n' > "$R/etc/ytdpi/ytdpi.conf"
xrun > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "apply: код 0 (папки /etc/xray/configs найдены сами)" || { bad "apply: код $rc"; cat "$T/out.txt"; }
check "исходящее ytdpi добавлено" jq -e 'any(.outbounds[]; .tag == "ytdpi")' "$R/etc/xray/configs/04_outbounds.json"
check "запасной вход ytdpi-fallback добавлен" jq -e 'any(.inbounds[]; .tag == "ytdpi-fallback")' "$R/etc/xray/configs/03_inbounds.json"
check "правила привязаны к входам redirect и tproxy (по умолчанию)" jq -e '[.routing.rules[] | select(.ruleTag == "ytdpi-tcp")][0].inboundTag == ["redirect","tproxy"]' "$R/etc/xray/configs/05_routing.json"
grep -q -e '-confdir' "$T/xray.calls" && ok "конфиги проверены через xray run -test -confdir" || bad "xray -test не вызывался с -confdir"
[ "$(wc -l < "$T/restart.log")" = 1 ] && ok "Xray перезапущен один раз командой XRAY_RESTART" || bad "перезапусков: $(wc -l < "$T/restart.log" 2> /dev/null)"
[ -f "$R/var/run/ytdpi-revert.pid" ] && ok "автооткат запущен" || bad "нет таймера автоотката"
xrun confirm > /dev/null 2>&1
xrun 2>&1 | grep -q "нечего менять" && ok "повторный запуск ничего не меняет" || bad "повторный запуск что-то поменял"
xrun status 2>&1 | grep -q "есть, совпадают со списками" && ok "status: правила совпадают со списками" || bad "status"
xrun remove > /dev/null 2>&1
nocheck "remove убрал исходящее ytdpi" jq -e 'any(.outbounds[]; .tag == "ytdpi")' "$R/etc/xray/configs/04_outbounds.json"
nocheck "remove убрал запасной вход" jq -e 'any(.inbounds[]; .tag == "ytdpi-fallback")' "$R/etc/xray/configs/03_inbounds.json"
nocheck "remove убрал правила" jq -e 'any(.routing.rules[]; .ruleTag == "ytdpi-tcp")' "$R/etc/xray/configs/05_routing.json"

fresh_ow ow2b
cp "$FX/03_inbounds.json" "$FX/04_outbounds.json" "$FX/05_routing.json" "$R/etc/xray/configs/"
printf 'PROFILES="youtube"\nXRAY_INBOUND_TAGS="my-tproxy my-redirect"\n' > "$R/etc/ytdpi/ytdpi.conf"
xrun > "$T/out.txt" 2>&1
check "XRAY_INBOUND_TAGS (из ytdpi.conf): правила привязаны к вашим тегам" jq -e '[.routing.rules[] | select(.ruleTag == "ytdpi-tcp")][0].inboundTag == ["my-tproxy","my-redirect"]' "$R/etc/xray/configs/05_routing.json"
grep -q "нет входов с тегами my-tproxy my-redirect" "$T/out.txt" && ok "предупреждение, если таких входов в конфиге нет" || bad "нет предупреждения про теги"

fresh_ow ow2c
cp "$FX/03_inbounds.json" "$FX/04_outbounds.json" "$FX/05_routing.json" "$R/etc/xray/configs/"
printf 'PROFILES="youtube"\n' > "$R/etc/ytdpi/ytdpi.conf"
touch "$T/xfail"
xrun > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && ok "проверка xray не прошла: apply завершился с ошибкой" || bad "apply при плохом конфиге: код 0"
grep -q "xray run -test НЕ прошёл" "$T/out.txt" && ok "сообщение называет xray run -test" || bad "сообщение про проверку"
nocheck "конфиги откатились (исходящего ytdpi нет)" jq -e 'any(.outbounds[]; .tag == "ytdpi")' "$R/etc/xray/configs/04_outbounds.json"
[ ! -f "$T/restart.log" ] && ok "Xray при этом не перезапускался" || bad "Xray перезапущен несмотря на ошибку"
rm -f "$T/xfail"
XRAY_BIN=/nonexistent/xray PLATFORM=openwrt PREFIX="$R" XRAY_MODE=confdir XRAY_RESTART="$T/bin/xray-restart" EXTRA_PATH="$T/bin:$JQDIR" \
  sh "$R/usr/share/ytdpi/apply-xray.sh" > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "не найден xray" "$T/out.txt" && ok "нет xray: понятная ошибка" || bad "нет xray: код $rc"
rm -f "$T/listen"
xrun > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "ytdpi не запущен" "$T/out.txt" && ok "ytdpi не слушает порт: apply отказывается (трафик пропал бы)" || bad "apply без запущенного ytdpi: код $rc"
touch "$T/listen"

# ------------------------------------------------------------------ один config.json
echo "== ytdpi-xray на OpenWrt: один config.json (-config)"
fresh_ow ow3
cp "$FX/openwrt_single.json" "$R/etc/xray/config.json"
cp "$R/etc/xray/config.json" "$T/single.orig.json"
printf 'PROFILES="youtube"\n' > "$R/etc/ytdpi/ytdpi.conf"
sxrun() {
  XRAY_DIRS="$R/etc/xray" XRAY_IN_FILE=config.json XRAY_OUT_FILE=config.json XRAY_RT_FILE=config.json XRAY_INBOUND_TAGS=tproxy-in xrun "$@"
}
sxrun > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "apply на одном config.json: код 0" || { bad "apply: код $rc"; cat "$T/out.txt"; }
C="$R/etc/xray/config.json"
check "исходящее ytdpi добавлено ровно одно" jq -e '[.outbounds[] | select(.tag == "ytdpi")] | length == 1' "$C"
check "запасной вход добавлен (127.0.0.1:18081)" jq -e 'any(.inbounds[]; .tag == "ytdpi-fallback" and .port == 18081 and .listen == "127.0.0.1")' "$C"
check "первое правило: запасной вход → туннель proxy" jq -e '.routing.rules[0].inboundTag == ["ytdpi-fallback"] and .routing.rules[0].outboundTag == "proxy"' "$C"
check "правила ytdpi на теге tproxy-in" jq -e '[.routing.rules[] | select(.ruleTag == "ytdpi-tcp")][0].inboundTag == ["tproxy-in"]' "$C"
check "прежние правила целы" jq -e 'any(.routing.rules[]; .outboundTag == "direct" and (.domain // [] | index("domain:example.ru") != null))' "$C"
check "вход tproxy-in не тронут" jq -e 'any(.inbounds[]; .tag == "tproxy-in" and .port == 12345)' "$C"
grep -q -e '-config ' "$T/xray.calls" && ! grep -q -e '-confdir' "$T/xray.calls" && ok "проверка: xray run -test -config ФАЙЛ (не -confdir)" || bad "режим проверки одного файла: $(cat "$T/xray.calls")"
sxrun confirm > /dev/null 2>&1
sxrun 2>&1 | grep -q "нечего менять" && ok "повторный запуск ничего не меняет" || bad "повторный запуск что-то поменял"
sxrun revert > /dev/null 2>&1
jqeq "$C" "$T/single.orig.json" && ok "revert вернул config.json в исходное состояние" || bad "revert не вернул исходное"
sxrun > /dev/null 2>&1; sxrun confirm > /dev/null 2>&1
sxrun remove > /dev/null 2>&1
jqeq "$C" "$T/single.orig.json" && ok "remove убрал все правки ytdpi из config.json" || bad "после remove config.json отличается от исходного"

echo
echo "проверок: $N, провалено: $FAIL"
[ "$FAIL" -eq 0 ]
