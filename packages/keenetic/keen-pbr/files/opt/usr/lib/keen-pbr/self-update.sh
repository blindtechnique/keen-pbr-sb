#!/bin/sh

set -eu
umask 077

RUN_FILE=/opt/var/run/keen-pbr-self-update.pid
LOG_FILE=/opt/var/log/keen-pbr-self-update.log
STATE_FILE=/opt/var/run/keen-pbr-self-update.json
LOCK_HELPER=/opt/var/lib/keen-pbr/rescue/update-lock.sh
CHANNEL_FILE=/opt/usr/lib/keen-pbr/update-channel
CHANNEL_PREFERENCE=/opt/etc/keen-pbr/update-channel
RELEASE_API=https://api.github.com/repos/blindtechnique/keen-pbr-sb/releases
RELEASE_REPOSITORY=blindtechnique/keen-pbr-sb
RELEASE_VERIFIER=/opt/usr/lib/keen-pbr/release-verify.sh
RELEASE_PUBLIC_KEY=/opt/etc/keen-pbr/keys/release-public.pem

LOCK_OWNER_PID=$$
LOCK_TOKEN=
WORK_DIR=
RUN_FILE_OWNED=0
finished=0
HTTPS_WGET=
download_problem=
REQUESTED_CHANNEL=
REQUESTED_TAG=
EXPECTED_VERSION=
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || exit 2
    case "$1" in
        --channel) REQUESTED_CHANNEL=$2 ;;
        --release-tag) REQUESTED_TAG=$2 ;;
        --expected-version) EXPECTED_VERSION=$2 ;;
        *) exit 2 ;;
    esac
    shift 2
done
if [ -n "$REQUESTED_CHANNEL$REQUESTED_TAG$EXPECTED_VERSION" ]; then
    case "$REQUESTED_CHANNEL" in stable|alpha) ;; *) exit 2 ;; esac
    case "$REQUESTED_TAG" in ""|*[!A-Za-z0-9._-]*) exit 2 ;; esac
    case "$EXPECTED_VERSION" in v[0-9]*-[0-9]*) ;; *) exit 2 ;; esac
    case "$EXPECTED_VERSION" in *[!v0-9.-]*) exit 2 ;; esac
fi

space_failure_message() {
    local kind needed available extra
    [ -n "$WORK_DIR" ] && [ -f "$WORK_DIR/space-report" ] || return 1
    IFS=' ' read -r kind needed available extra < "$WORK_DIR/space-report" || return 1
    [ -z "$extra" ] || return 1
    case "$needed:$available" in *[!0-9:]*|:*|*:) return 1 ;; esac
    case "$kind" in
        storage) kind=/opt ;;
        temporary) kind=TMPDIR ;;
        memory) kind=RAM ;;
        *) return 1 ;;
    esac
    printf 'Недостаточно места в %s: нужно %s КиБ, доступно %s КиБ. Установленная версия не изменена. Освободите место и повторите обновление.\n' "$kind" "$needed" "$available"
}

write_state() {
    phase=$1
    percent=$2
    message=$3
    success=$4
    running=$5
    state_tmp="${STATE_FILE}.tmp.$$"
    if ! printf '{"phase":"%s","percent":%s,"message":"%s","success":%s,"running":%s,"updated_at":%s}\n' \
        "$phase" "$percent" "$message" "$success" "$running" "$(date +%s)" > "$state_tmp"; then
        rm -f "$state_tmp"
        return 1
    fi
    chmod 0600 "$state_tmp" || {
        rm -f "$state_tmp"
        return 1
    }
    mv -f "$state_tmp" "$STATE_FILE" || {
        rm -f "$state_tmp"
        return 1
    }
}

cleanup() {
    status=$?
    if [ "$status" -ne 0 ] && [ "$finished" -eq 0 ]; then
        failure_message=${download_problem:-"Обновление завершилось с ошибкой"}
        if [ "$status" -eq 28 ]; then
            failure_message=$(space_failure_message) || failure_message="Недостаточно места для обновления. Установленная версия не изменена. Освободите место и повторите обновление."
        fi
        write_state failed 100 "$failure_message" false false ||
            true
    fi
    if [ "$RUN_FILE_OWNED" -eq 1 ]; then
        rm -f "$RUN_FILE"
    fi
    case "$WORK_DIR" in
        /*/keen-pbr-sb-update.*) rm -rf "$WORK_DIR" ;;
    esac
    if [ -n "$LOCK_TOKEN" ] && [ -x "$LOCK_HELPER" ]; then
        "$LOCK_HELPER" release "$LOCK_OWNER_PID" "$LOCK_TOKEN" \
            >/dev/null 2>&1 || true
    fi
    trap - EXIT INT TERM
    exit "$status"
}

mkdir -p /opt/var/run /opt/var/log
if [ ! -x "$LOCK_HELPER" ]; then
    echo "keen-pbr update lock helper is missing" >&2
    exit 1
fi
LOCK_TOKEN=$("$LOCK_HELPER" acquire "$LOCK_OWNER_PID") || {
    echo "another keen-pbr update or rollback is active" >&2
    exit 75
}
trap cleanup EXIT
trap 'exit 130' INT TERM
export KEEN_PBR_UPDATE_LOCK_PID="$LOCK_OWNER_PID"
export KEEN_PBR_UPDATE_LOCK_TOKEN="$LOCK_TOKEN"

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/keen-pbr-sb-update.XXXXXX") || exit 1
case "$WORK_DIR" in
    /*/keen-pbr-sb-update.*) ;;
    *)
        echo "mktemp returned an unsafe update directory" >&2
        exit 1
        ;;
esac
chmod 0700 "$WORK_DIR"
INSTALLER="$WORK_DIR/install.sh"
RELEASE_JSON="$WORK_DIR/release.json"
printf '%s\n' "$$" > "$RUN_FILE"
chmod 0600 "$RUN_FILE"
RUN_FILE_OWNED=1

: > "$LOG_FILE"
chmod 0600 "$LOG_FILE"
exec >>"$LOG_FILE" 2>&1
write_state checking 5 "Проверяю опубликованную версию" null true
printf '[%s] Проверка обновления keen-pbr-sb\n' "$(date '+%Y-%m-%d %H:%M:%S')"

# Both the installer and the updater must work before the other is available.
# Probe local capabilities only; DNS, trust and HTTP errors belong to the download.
select_https_wget() {
    local tool info
    [ -z "${HTTPS_WGET:-}" ] || return 0
    for tool in /opt/bin/wget "$(command -v wget 2>/dev/null || true)"; do
        [ -n "$tool" ] || continue
        [ "$tool" != /opt/bin/wget ] || [ -x "$tool" ] || continue
        if info=$(LC_ALL=C "$tool" --version </dev/null 2>/dev/null); then
            # GNU Wget: match the feature token, not "-https" or a URL.
            printf '%s\n' "$info" | grep -Eq '(^|[[:space:]])[+]https([[:space:]]|$)' || continue
        else
            # BusyBox has no feature list. Its OpenSSL build advertises this
            # option in help; never pass the option to an actual download.
            info=$(LC_ALL=C "$tool" --help </dev/null 2>&1 || true)
            case "$info" in
                *BusyBox*--no-check-certificate*) command -v openssl >/dev/null 2>&1 || continue ;;
                *) continue ;;
            esac
        fi
        HTTPS_WGET=$tool
        return 0
    done
    return 1
}

fetch_url() {
    output=$1
    url=$2
    if [ "${KEEN_PBR_UPDATE_OUTBOUND+x}" = x ] ||
       [ -e /opt/etc/keen-pbr/update-outbound ] || [ -L /opt/etc/keen-pbr/update-outbound ]; then
        /opt/usr/bin/keen-pbr fetch-update "$url" "$output"
        return $?
    fi
    if [ -x /opt/bin/curl ]; then
        /opt/bin/curl -fsSL --connect-timeout 15 --max-time 90 \
            --retry 3 -o "$output" "$url"
    elif command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 90 \
            --retry 3 -o "$output" "$url"
    elif select_https_wget; then
        "$HTTPS_WGET" -T 30 -O "$output" "$url"
    else
        download_problem="Нет curl и не найдена версия wget с поддержкой HTTPS. Выполните opkg update, затем opkg install wget-ssl ca-certificates и повторите обновление."
        echo "ОШИБКА: $download_problem" >&2
        exit 1
    fi
}

if [ ! -r "$RELEASE_VERIFIER" ] || [ ! -r "$RELEASE_PUBLIC_KEY" ]; then
    echo "ОШИБКА: не найдены средства проверки подписи. Обновление не началось; восстановите файлы установленного пакета."
    exit 1
fi
if ! command -v openssl >/dev/null 2>&1 && [ ! -x /opt/bin/openssl ]; then
    echo "ОШИБКА: не найден OpenSSL. Установите пакет Entware openssl-util и повторите обновление."
    exit 1
fi

# The package marker identifies what is installed. The user preference is a
# separate config file, preserved by opkg and the rescue snapshots.
RELEASE_CHANNEL=$(cat "$CHANNEL_FILE") || exit 1
case "$RELEASE_CHANNEL" in stable|alpha) ;; *) exit 1 ;; esac
if [ -e "${CHANNEL_PREFERENCE:-/opt/etc/keen-pbr/update-channel}" ] ||
   [ -L "${CHANNEL_PREFERENCE:-/opt/etc/keen-pbr/update-channel}" ]; then
    [ -f "$CHANNEL_PREFERENCE" ] && [ ! -L "$CHANNEL_PREFERENCE" ] || exit 1
    RELEASE_CHANNEL=$(cat "$CHANNEL_PREFERENCE") || exit 1
fi
case "$RELEASE_CHANNEL" in stable|alpha) ;; *) exit 1 ;; esac
if [ -n "${REQUESTED_CHANNEL:-}" ]; then
    [ "$REQUESTED_CHANNEL" = "$RELEASE_CHANNEL" ] || {
        echo "ОШИБКА: канал изменился после подтверждения. Проверьте обновления ещё раз."
        exit 1
    }
fi
if [ -n "${REQUESTED_TAG:-}" ]; then
    release_tag=$REQUESTED_TAG
    fetch_url "$RELEASE_JSON" "$RELEASE_API/tags/$release_tag"
else
case "$RELEASE_CHANNEL" in
    alpha)
        fetch_url "$RELEASE_JSON" "$RELEASE_API?per_page=100"
        release_tag=$(tr ',' '\n' < "$RELEASE_JSON" \
            | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\(alpha-[0-9][0-9]*-[0-9][0-9]*\)".*/\1/p' \
            | LC_ALL=C sort -t- -k2,2nr -k3,3nr | head -n 1)
        [ -n "$release_tag" ] || {
            echo "ОШИБКА: опубликованный выпуск Alpha не найден; канал обновления не изменён."
            exit 1
        }
        fetch_url "$RELEASE_JSON" "$RELEASE_API/tags/$release_tag"
        ;;
    stable) fetch_url "$RELEASE_JSON" "$RELEASE_API/latest" ;;
    *)
        echo "ОШИБКА: канал установленного пакета неизвестен. Обновление не началось."
        exit 1
        ;;
esac
fi
selected_tag=${release_tag:-}
write_state release 15 "Проверяю выпуск GitHub" null true
# The GitHub API may answer with pretty-printed or compact JSON. Splitting on
# commas first makes the extraction work for both instead of relying on the
# tag sitting alone on its own line.
release_tag=$(tr ',' '\n' < "$RELEASE_JSON" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)
case "$release_tag" in
    ""|*[!A-Za-z0-9._-]*) echo "ОШИБКА: GitHub вернул некорректный тег выпуска"; exit 1 ;;
esac
if [ -n "$selected_tag" ] && [ "$release_tag" != "$selected_tag" ]; then
    echo "ОШИБКА: GitHub вернул другой выпуск Alpha. Обновление не началось."
    exit 1
fi
if ! tr ',' '\n' < "$RELEASE_JSON" | grep -Eq '^[[:space:]{]*"draft"[[:space:]]*:[[:space:]]*false[[:space:]}]*$'; then
    echo "ОШИБКА: выпуск не опубликован. Обновление не началось."
    exit 1
fi
RELEASE_BASE="https://github.com/$RELEASE_REPOSITORY/releases/download/$release_tag"
INSTALLER_URL="$RELEASE_BASE/install.sh"
fetch_url "$INSTALLER" "$INSTALLER_URL"
fetch_url "$WORK_DIR/release-manifest.tsv" "$RELEASE_BASE/release-manifest.tsv"
fetch_url "$WORK_DIR/release-manifest.sig" "$RELEASE_BASE/release-manifest.sig"
if ! /bin/sh "$RELEASE_VERIFIER" "$WORK_DIR/release-manifest.tsv" \
    "$WORK_DIR/release-manifest.sig" "$RELEASE_PUBLIC_KEY" \
    "$RELEASE_REPOSITORY" "$RELEASE_CHANNEL" "$release_tag" installer any any install.sh "$INSTALLER"; then
    echo "ОШИБКА: подпись установщика не подтверждена. Обновление не началось; установленная версия не изменена."
    exit 1
fi
# An older, even correctly signed installer may not understand the selected
# path. Refuse it before it can silently fetch the IPK through ordinary curl.
if { [ -n "${KEEN_PBR_UPDATE_OUTBOUND:-}" ] ||
     { [ "${KEEN_PBR_UPDATE_OUTBOUND+x}" != x ] && grep -q '[^[:space:]]' /opt/etc/keen-pbr/update-outbound 2>/dev/null; }; } &&
   ! grep -q '^KEEN_PBR_UPDATE_TRANSPORT_VERSION=1$' "$INSTALLER"; then
    echo "ОШИБКА: этот установщик не поддерживает загрузку через выбранный VPN. Пакет не изменён."
    exit 1
fi
if [ -n "${EXPECTED_VERSION:-}" ]; then
    # The signed manifest must name the package version the user confirmed.
    # Never let a moved tag silently substitute another build (or downgrade).
    awk -F '\t' -v expected="${EXPECTED_VERSION#v}" '
        $1 == "file" && $2 == "package" { count++; if ($5 != expected) bad=1 }
        END { exit !(count > 0 && !bad) }
    ' "$WORK_DIR/release-manifest.tsv" || {
        echo "ОШИБКА: подписанная версия отличается от подтверждённой. Установленная версия не изменена."
        exit 1
    }
fi
write_state installer 30 "Подпись установщика проверена" null true

write_state installing 40 "Устанавливаю пакет keen-pbr-sb" null true
set -- --update
[ "$RELEASE_CHANNEL" != alpha ] || set -- "$@" --alpha
KEEN_PBR_UPDATE_RELEASE_TAG="$release_tag" \
    KEEN_PBR_UPDATE_SPACE_REPORT="$WORK_DIR/space-report" \
    KEEN_PBR_UPDATE_LOCK_TRANSFER=1 /bin/sh "$INSTALLER" "$@"
write_state installed 90 "Пакет установлен, службы перезапущены" null true

# postinst starts keen-pbr through S80keen-pbr. That init script activates the
# managed resolver entry and performs the required dnsmasq restart. Repeating
# the activation here caused a second DNS interruption and opened a race with
# the freshly started daemon.

printf '[%s] Обновление завершено успешно\n' "$(date '+%Y-%m-%d %H:%M:%S')"
write_state completed 100 "Обновление завершено успешно" true false
finished=1
