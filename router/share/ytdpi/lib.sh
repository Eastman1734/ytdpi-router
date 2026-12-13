# Общие функции: списки доменов (профили + custom.txt). Подключается init-скриптом и apply-xray.sh,
# чтобы ytdpi и правила Xray всегда брали домены из одного места.
#
# Формат строки в списках: "example.com" (сам домен и поддомены) или "full:host.example.com" (ровно хост).
# Пустые строки и всё после # игнорируются. Допустимы только буквы, цифры, точка, дефис и подчёркивание.

# Платформа: entware (PREFIX=/opt) или openwrt (корень /, общие файлы в /usr/share/ytdpi); явные PREFIX/PLATFORM главнее.
if [ -z "${PLATFORM:-}" ]; then
  if [ -z "${PREFIX+x}" ] && [ -r /etc/openwrt_release ]; then PLATFORM=openwrt; else PLATFORM=entware; fi
fi
if [ "$PLATFORM" = openwrt ]; then PREFIX=${PREFIX-}; YT_SHARE=${YT_SHARE:-$PREFIX/usr/share/ytdpi}; else PREFIX=${PREFIX:-/opt}; fi
YT_SHARE=${YT_SHARE:-$PREFIX/share/ytdpi}
YT_ETC=${YT_ETC:-$PREFIX/etc/ytdpi}
PROFILES=${PROFILES:-youtube}

# yt_entries: уникальные записи из включённых профилей и custom.txt, по одной в строке
yt_entries() {
  {
    for p in $PROFILES; do
      case "$p" in *[!a-zA-Z0-9_-]*) echo "ytdpi: плохое имя профиля '$p', пропускаю" >&2; continue ;; esac
      if [ -f "$YT_SHARE/lists/$p.txt" ]; then
        cat "$YT_SHARE/lists/$p.txt"
      else
        echo "ytdpi: нет профиля '$p' ($YT_SHARE/lists/$p.txt), пропускаю" >&2
      fi
    done
    [ -f "$YT_ETC/custom.txt" ] && cat "$YT_ETC/custom.txt"
    return 0
  } | tr -d '\r' | sed 's/#.*//; s/^[[:space:]]*//; s/[[:space:]]*$//' | tr 'A-Z' 'a-z' | while read -r e; do
    [ -n "$e" ] || continue
    body=${e#full:}
    case "$body" in
      '' | .* | *. | *..* | *[!a-z0-9._-]*) echo "ytdpi: пропускаю некорректную запись '$e'" >&2 ;;
      *) echo "$e" ;;
    esac
  done | awk '!seen[$0]++'
}

# yt_hosts_csv: хосты через запятую для ytdpi --add-hosts (у ytdpi сопоставление по суффиксу, префикс full: не нужен)
yt_hosts_csv() { yt_entries | sed 's/^full://' | awk '!seen[$0]++' | tr '\n' ',' | sed 's/,$//'; }

# yt_xray_json: JSON-массив для поля "domain" правил Xray (нужен jq)
yt_xray_json() {
  yt_entries | jq -R -s -c 'split("\n") | map(select(length > 0)) | map(if startswith("full:") then . else "domain:" + . end)'
}
