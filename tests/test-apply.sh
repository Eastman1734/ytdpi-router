#!/bin/sh
# Проверка ytdpi-xray (apply-xray.sh) на конфигах-образцах из tests/fixtures.
# Нужен jq. Если задан XRAY_BIN (путь к xray), итоговые конфиги проверяются настоящим `xray run -test`.
#   sh tests/test-apply.sh            XRAY_BIN=/path/to/xray sh tests/test-apply.sh
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
FX="$HERE/fixtures"
command -v jq > /dev/null 2>&1 || { echo "нужен jq"; exit 2; }
JQDIR=$(dirname "$(command -v jq)")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAIL=0; N=0

ok() { N=$((N + 1)); echo "ok   - $1"; }
bad() { N=$((N + 1)); FAIL=$((FAIL + 1)); echo "FAIL - $1"; }
check() { d=$1; shift; if "$@" > /dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
jqeq() { [ "$(jq -S . "$1")" = "$(jq -S . "$2")" ]; }

# fresh [legacy|noinb]: свежий «роутер» во временной папке
fresh() {
  rm -rf "$T/opt" "$T/xray" "$T/bin" "$T/init" "$T/xkeen.log" "$T/fail"
  mkdir -p "$T/opt/etc" "$T/opt/share" "$T/opt/var/run" "$T/xray/configs" "$T/bin"
  cp -r "$ROOT/router/etc/ytdpi" "$T/opt/etc/ytdpi"
  cp -r "$ROOT/router/share/ytdpi" "$T/opt/share/ytdpi"
  mkdir -p "$T/init"
  printf '#!/bin/sh\nexit 0\n' > "$T/init/S52ytdpi"; chmod +x "$T/init/S52ytdpi"
  suf=""; [ "$1" = legacy ] && suf=".legacy"
  cp "$FX/04_outbounds$suf.json" "$T/xray/configs/04_outbounds.json"
  cp "$FX/05_routing$suf.json" "$T/xray/configs/05_routing.json"
  [ "$1" = noinb ] || cp "$FX/03_inbounds$suf.json" "$T/xray/configs/03_inbounds.json"
  cat > "$T/bin/xkeen" <<XK
#!/bin/sh
case "\$1" in
  -xtest)
    [ -f "$T/fail" ] && exit 1
    if [ -n "$XRAY_BIN" ]; then "$XRAY_BIN" run -test -confdir "$T/xray/configs" > "$T/xray-test.log" 2>&1 || { cat "$T/xray-test.log" >&2; exit 1; }
    else for f in "$T"/xray/configs/*.json; do jq -e . "\$f" > /dev/null || exit 1; done; fi ;;
  -restart) echo restart >> "$T/xkeen.log" ;;
esac
XK
  chmod +x "$T/bin/xkeen"
  mkdir -p "$T/orig"; cp "$T"/xray/configs/*.json "$T/orig/"
}
setprof() { printf 'PROFILES="%s"\n' "$1" > "$T/opt/etc/ytdpi/ytdpi.conf"; }
run() {
  PREFIX="$T/opt" XRAY_DIRS="${XDIRS:-$T/xray/configs}" YTDPI_INIT="$T/init/S52ytdpi" EXTRA_PATH="$T/bin:$JQDIR" REVERT_AFTER="${REVERT_AFTER:-300}" \
    sh "$T/opt/share/ytdpi/apply-xray.sh" "$@"
}
RT="$T/xray/configs/05_routing.json"
rules() { jq -r "$1" "$RT"; }

echo "== чистая установка"
fresh; setprof "youtube meta"
run > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "apply завершился с кодом 0" || { bad "apply завершился с кодом $rc"; cat "$T/out.txt"; }
check "исходящее ytdpi добавлено (порт 18080)" jq -e 'any(.outbounds[]; .tag == "ytdpi" and .settings.servers[0].port == 18080)' "$T/xray/configs/04_outbounds.json"
check "запасной вход ytdpi-fallback добавлен (127.0.0.1:18081)" jq -e 'any(.inbounds[]; .tag == "ytdpi-fallback" and .listen == "127.0.0.1" and .port == 18081)' "$T/xray/configs/03_inbounds.json"
[ "$(rules '.routing.rules | length')" = 8 ] && ok "правил 8 (5 исходных + 3 наших)" || bad "число правил: $(rules '.routing.rules | length')"
[ "$(rules '.routing.rules[0].inboundTag[0] + " " + .routing.rules[0].outboundTag')" = "ytdpi-fallback vless-reality-xhttp" ] && ok "первое правило: запасной вход → туннель" || bad "первое правило"
[ "$(rules '.routing.rules[1].ruleTag + " " + .routing.rules[2].ruleTag')" = "ytdpi-quic-block ytdpi-tcp" ] && ok "следом правила quic-block и tcp" || bad "порядок правил"
check "в TCP-правиле есть facebook и full:youtubei" jq -e '.routing.rules[2].domain | (index("domain:facebook.com") != null) and (index("full:youtubei.googleapis.com") != null)' "$RT"
check "исходные правила целы" jq -e '[.routing.rules[] | select(.outboundTag == "vless-reality-xhttp" and (.domain // [] | index("domain:instagram.com") != null))] | length == 1' "$RT"
[ "$(wc -l < "$T/xkeen.log")" = 1 ] && ok "xkeen перезапущен один раз" || bad "перезапусков xkeen: $(wc -l < "$T/xkeen.log" 2> /dev/null)"
[ -f "$T/opt/var/run/ytdpi-revert.pid" ] && ok "автооткат запущен" || bad "нет таймера автоотката"
run confirm > /dev/null 2>&1; [ ! -f "$T/opt/var/run/ytdpi-revert.pid" ] && ok "confirm отменил автооткат" || bad "confirm не снял таймер"

echo "== повторный запуск"
run 2>&1 | grep -q "нечего менять" && ok "повторный запуск ничего не меняет" || bad "повторный запуск что-то поменял"
run status 2>&1 | grep -q "есть, совпадают со списками" && ok "status: правила совпадают со списками" || bad "status после apply"

echo "== смена профилей и custom.txt"
setprof "youtube meta x misc"; echo "MessengeR.com" >> "$T/opt/etc/ytdpi/custom.txt"
run status 2>&1 | grep -q "не совпадают со списками" && ok "status замечает расхождение со списками" || bad "status не заметил расхождение"
run > "$T/out.txt" 2>&1; rc=$?; [ $rc -eq 0 ] && ok "обновление правил: код 0" || { bad "обновление правил: код $rc"; cat "$T/out.txt"; }
check "добавились medium.com, x.com, messenger.com" jq -e '.routing.rules[2].domain | (index("domain:medium.com") != null) and (index("domain:x.com") != null) and (index("domain:messenger.com") != null)' "$RT"
[ "$(rules '[.routing.rules[] | select(.ruleTag == "ytdpi-tcp")] | length')" = 1 ] && [ "$(rules '.routing.rules | length')" = 8 ] && ok "дублей правил нет" || bad "появились дубли правил"
check "UDP-блок получил те же домены" jq -e '.routing.rules[1].domain == .routing.rules[2].domain' "$RT"
run confirm > /dev/null 2>&1

echo "== обновление со старой установки 0.5.x"
fresh legacy; setprof "youtube meta"
run > "$T/out.txt" 2>&1; rc=$?; [ $rc -eq 0 ] && ok "apply на старой установке: код 0" || { bad "apply на старой установке: код $rc"; cat "$T/out.txt"; }
[ "$(rules '[.routing.rules[] | select(.outboundTag == "ytdpi")] | length')" = 1 ] && ok "старое правило → ytdpi заменено, дубля нет" || bad "дубль правила ytdpi"
[ "$(rules '[.routing.rules[] | select(.outboundTag == "block" and .port == "443" and has("domain"))] | length')" = 1 ] && ok "старое UDP-правило заменено, дубля нет" || bad "дубль UDP-правила"
[ "$(rules '[.routing.rules[] | select((.domain // []) == ["domain:googlevideo.com","domain:c.youtube.com"])] | length')" = 0 ] && ok "ручная заплатка googlevideo убрана" || bad "заплатка googlevideo осталась"
[ "$(rules '[.routing.rules[] | select((.inboundTag // []) | index("ytdpi-fallback") != null)] | length')" = 1 ] && ok "правило запасного входа одно" || bad "правил запасного входа не одно"
[ "$(jq '[.outbounds[] | select(.tag == "ytdpi")] | length' "$T/xray/configs/04_outbounds.json")" = 1 ] && ok "исходящее ytdpi одно" || bad "исходящих ytdpi не одно"
[ "$(jq '[.inbounds[] | select(.tag == "ytdpi-fallback")] | length' "$T/xray/configs/03_inbounds.json")" = 1 ] && ok "запасной вход один" || bad "запасных входов не один"
run confirm > /dev/null 2>&1

echo "== remove"
fresh; setprof "youtube meta"; run > /dev/null 2>&1; run confirm > /dev/null 2>&1
run remove > "$T/out.txt" 2>&1; rc=$?; [ $rc -eq 0 ] && ok "remove: код 0" || { bad "remove: код $rc"; cat "$T/out.txt"; }
for f in 03_inbounds 04_outbounds 05_routing; do check "после remove $f.json как до установки" jqeq "$T/xray/configs/$f.json" "$T/orig/$f.json"; done
run remove 2>&1 | grep -q "убирать нечего" && ok "повторный remove ничего не делает" || bad "повторный remove"

echo "== revert и автооткат"
fresh; setprof "youtube meta"; run > /dev/null 2>&1; run revert > /dev/null 2>&1
for f in 03_inbounds 04_outbounds 05_routing; do check "revert вернул $f.json" jqeq "$T/xray/configs/$f.json" "$T/orig/$f.json"; done
fresh; setprof "youtube meta"; REVERT_AFTER=2 run > /dev/null 2>&1; sleep 4
check "автооткат вернул конфиги сам (без confirm)" jqeq "$RT" "$T/orig/05_routing.json"
fresh; setprof "youtube meta"; REVERT_AFTER=2 run > /dev/null 2>&1; run confirm > /dev/null 2>&1; sleep 4
check "после confirm автооткат не срабатывает" jq -e 'any(.routing.rules[]; .ruleTag == "ytdpi-tcp")' "$RT"

echo "== защита"
fresh; setprof "youtube meta"; touch "$T/fail"
run > /dev/null 2>&1; rc=$?
[ $rc -ne 0 ] && ok "xkeen -xtest провалился: apply вернул ошибку" || bad "apply не заметил провал xtest"
for f in 03_inbounds 04_outbounds 05_routing; do check "после провала xtest $f.json откачен" jqeq "$T/xray/configs/$f.json" "$T/orig/$f.json"; done
fresh; setprof "nonexistent"
run > "$T/out.txt" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "список доменов пуст" "$T/out.txt" && ok "пустой список доменов: отказ" || bad "пустой список доменов не остановил apply"
fresh noinb; setprof "youtube"
run > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && grep -q "запасной путь не настраиваю" "$T/out.txt" && ok "без 03_inbounds.json: правила есть, запасной путь пропущен" || { bad "без 03_inbounds.json"; cat "$T/out.txt"; }
[ "$(rules '[.routing.rules[] | select((.inboundTag // []) | index("ytdpi-fallback") != null)] | length')" = 0 ] && ok "правила запасного входа не создано" || bad "создано правило запасного входа без входа"

echo "== папки-псевдонимы (один каталог под двумя путями)"
fresh; setprof "youtube meta"
mkdir -p "$T/xray/configs2"; for f in "$T"/xray/configs/*.json; do ln "$f" "$T/xray/configs2/$(basename "$f")"; done
XDIRS="$T/xray/configs $T/xray/configs2" run > "$T/out.txt" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "apply на папках-псевдонимах: код 0" || { bad "apply на папках-псевдонимах: код $rc"; cat "$T/out.txt"; }
[ "$(grep -c 'бэкапы:' "$T/out.txt")" = 1 ] && ok "папка обработана один раз (одна строка про бэкапы)" || bad "псевдоним обработан дважды"
[ ! -e "$T/xray/configs2.ytdpi-bak" ] && ok "лишнего комплекта бэкапов нет" || bad "создан бэкап псевдонима"
XDIRS="$T/xray/configs $T/xray/configs2" run status 2>&1 | grep -c '^/' | grep -qx 1 && ok "status показывает папку один раз" || bad "status показал папку дважды"
XDIRS="$T/xray/configs $T/xray/configs2" run confirm > /dev/null 2>&1
fresh; setprof "youtube meta"
mkdir -p "$T/xray/configs2"; cp "$T"/xray/configs/*.json "$T/xray/configs2/"
XDIRS="$T/xray/configs $T/xray/configs2" run > "$T/out.txt" 2>&1
[ "$(grep -c 'бэкапы:' "$T/out.txt")" = 2 ] && ok "две разные папки (копии) обрабатываются обе" || bad "разные папки склеились"
check "вторая настоящая папка тоже получила правила" jq -e 'any(.routing.rules[]; .ruleTag == "ytdpi-tcp")' "$T/xray/configs2/05_routing.json"
XDIRS="$T/xray/configs $T/xray/configs2" run confirm > /dev/null 2>&1

echo
echo "проверок: $N, провалено: $FAIL"
[ "$FAIL" -eq 0 ]
