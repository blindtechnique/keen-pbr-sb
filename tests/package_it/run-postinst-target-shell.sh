#!/bin/sh

set -eu

[ "${KEEN_PBR_PACKAGE_IT_CONTAINER:-0}" = "1" ] || {
    echo "This test must run inside its disposable package-test container" >&2
    exit 2
}

SOURCE_ROOT=${1:-/workspace}
VARIANT=${2:-full}
case "$VARIANT" in
    full) POSTINST="$SOURCE_ROOT/packages/keenetic/keen-pbr/files/postinst" ;;
    headless)
        POSTINST="$SOURCE_ROOT/packages/keenetic/keen-pbr/files/postinst-headless"
        ;;
    *) echo "Unknown package variant: $VARIANT" >&2; exit 2 ;;
esac

# Pin the exact router contract: the BusyBox stat applet is available, but
# there may be no standalone stat symlink after package replacement/removal.
mkdir -p /opt/bin
printf '%s\n' \
    '#!/bin/sh' \
    '[ "${1:-}" = stat ] || exit 127' \
    'shift' \
    'if [ "${1:-}" != -t ]; then' \
    '  printf "%s\n" "stat: invalid option -- ${1:-}" >&2' \
    '  exit 1' \
    'fi' \
    'exec /bin/stat "$@"' > /opt/bin/busybox
chmod 0755 /opt/bin/busybox
[ ! -e /opt/bin/stat ]
/opt/bin/busybox stat -t / >/dev/null
if /opt/bin/busybox stat -c '%u' / >/dev/null 2>&1; then
    echo "Target-shell test requires BusyBox stat without -c" >&2
    exit 2
fi

mkdir -p \
    /opt/etc/init.d \
    /opt/etc/keen-pbr \
    /opt/usr/lib/keen-pbr \
    /opt/var/lib/keen-pbr/rescue \
    /opt/var/run
chmod 0755 /opt/var/lib/keen-pbr/rescue
if [ "$VARIANT" = full ]; then
    # Reproduce first-install ancestors made private by install.sh's umask.
    chmod 0700 /opt/var /opt/var/lib
    mkdir -p /opt/var/lib/private-unrelated
    chmod 0700 /opt/var/lib/private-unrelated
fi

# Upgrades retain the conffile selected by opkg. Postinst must not replace it
# with the now-empty first-install seed, even when it contains old demo names.
printf '%s\n' \
    '{"lists":{"local_list":{"domains":["example.com","user.example"]}},' \
    '"route":{"rules":[{"list":["local_list"],"outbound":"user_vpn"}]}}' \
    > /opt/etc/keen-pbr/config.json
cp /opt/etc/keen-pbr/config.json /opt/var/run/package-it-config.before
printf '%s\n' 'user.example' > /opt/etc/keen-pbr/local.lst
cp /opt/etc/keen-pbr/local.lst /opt/var/run/package-it-local.before

for helper in \
    portable-stat.sh \
    nfqws-observer-update.sh \
    rescue-update.sh \
    rescue-startup-guard.sh \
    update-lock.sh; do
    cp "$SOURCE_ROOT/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/$helper" \
        "/opt/usr/lib/keen-pbr/$helper"
    chmod 0755 "/opt/usr/lib/keen-pbr/$helper"
done

if [ "$VARIANT" = full ]; then
    mkdir -p /opt/usr/share/keen-pbr/nfqws-lua
    cp "$SOURCE_ROOT/packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-lua/rotator-telemetry.lua" \
        /opt/usr/share/keen-pbr/nfqws-lua/rotator-telemetry.lua
    printf '%s\n' 'preserve learned slot zero' > \
        /opt/var/lib/keen-pbr/nfqws-rotator-learned-v1.0
    chmod 0644 /opt/var/lib/keen-pbr/nfqws-rotator-learned-v1.0
fi

for service in S79transport-manager S80keen-pbr; do
    printf '%s\n' \
        '#!/bin/sh' \
        '[ "${1:-}" = start ] || exit 2' \
        'printf "%s\n" "$0 $1" >> /opt/var/run/package-it-services.log' \
        'exit 0' > "/opt/etc/init.d/$service"
    chmod 0755 "/opt/etc/init.d/$service"
done

KEEN_PBR_REPLACE_DNSMASQ_DEFAULTS=N /bin/sh "$POSTINST"

cmp /opt/var/run/package-it-config.before /opt/etc/keen-pbr/config.json
cmp /opt/var/run/package-it-local.before /opt/etc/keen-pbr/local.lst

. /opt/var/lib/keen-pbr/rescue/portable-stat.sh
[ "$(keen_pbr_stat_value '%a:%u' /opt/var/lib/keen-pbr/rescue)" = \
    "700:$(id -u)" ]
[ -x /opt/etc/init.d/S00keen-pbr-rescue ]
[ -x /opt/var/lib/keen-pbr/rescue/portable-stat.sh ]
[ -x /opt/var/lib/keen-pbr/rescue/rescue-update.sh ]
[ -x /opt/var/lib/keen-pbr/rescue/update-lock.sh ]
[ ! -e /opt/var/lib/keen-pbr/rescue/pending ]
[ ! -e /opt/var/lib/keen-pbr/rescue/UNKNOWN ]

# During an interrupted package replacement the package copy can be absent.
# The early-boot guard must still validate and load its durable helper using
# only the BusyBox applet, without a standalone stat command.
rm -f /opt/usr/lib/keen-pbr/portable-stat.sh
/opt/etc/init.d/S00keen-pbr-rescue start

case "$VARIANT" in
    full)
        reporter_source="$SOURCE_ROOT/packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-lua/rotator-telemetry.lua"
        reporter_live=/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua
        [ -f "$reporter_live" ]
        [ ! -L "$reporter_live" ]
        [ "$(keen_pbr_stat_value '%a:%u' "$reporter_live")" = \
            "644:$(id -u)" ]
        cmp "$reporter_source" "$reporter_live"
        [ "$(keen_pbr_stat_value '%a' /opt/var)" = 711 ]
        [ "$(keen_pbr_stat_value '%a' /opt/var/lib)" = 711 ]
        [ "$(keen_pbr_stat_value '%a' /opt/var/lib/private-unrelated)" = 700 ]
        su -s /bin/sh nobody -c "test -r '$reporter_live'"
        learned_zero=/opt/var/lib/keen-pbr/nfqws-rotator-learned-v1.0
        learned_one=/opt/var/lib/keen-pbr/nfqws-rotator-learned-v1.1
        [ -f "$learned_zero" ]
        [ ! -L "$learned_zero" ]
        [ -f "$learned_one" ]
        [ ! -L "$learned_one" ]
        [ "$(keen_pbr_stat_value '%a:%u:%g' "$learned_zero")" = \
            "600:$(id -u nobody):$(id -g root)" ]
        [ "$(keen_pbr_stat_value '%a:%u:%g' "$learned_one")" = \
            "600:$(id -u nobody):$(id -g root)" ]
        [ "$(cat "$learned_zero")" = 'preserve learned slot zero' ]
        [ ! -s "$learned_one" ]
        # A first install can add the dedicated account after postinst.
        # Exercise the actual helper in the container, including a held init.
        helper=/opt/usr/lib/keen-pbr/nfqws-observer-update.sh
        init=/opt/etc/init.d/S51nfqws2
        printf '%s\n' 'identity="--uid=$RAW_SOCKET_UID:$NFQWS_GID"' > "$init"
        if [ ! -e /bin/ndmc ]; then
            touch /bin/ndmc
            chmod 0755 /bin/ndmc
        fi
        printf '%s\n' '#!/bin/sh' 'case "$*" in' \
            '  "id -u nfqws2") echo "${TEST_UID:-21984}" ;;' \
            '  "id -g nfqws2") echo 21984 ;;' \
            '  *) exit 127 ;;' 'esac' > /opt/bin/busybox
        printf '%s\n' 'preserve learned slot one' > "$learned_one"
        "$helper" rotator-slots
        mv "$init" /opt/etc/init.d/.S51nfqws2.kpbr-held
        "$helper" rotator-slots
        for f in "$learned_zero" "$learned_one"; do
            [ "$(stat -c '%a:%u:%g' "$f")" = "600:21984:0" ]
        done
        [ "$(cat "$learned_zero")" = 'preserve learned slot zero' ]
        [ "$(cat "$learned_one")" = 'preserve learned slot one' ]
        TEST_UID=0 "$helper" rotator-slots
        [ "$(stat -c '%u' "$learned_zero")" = "$(id -u nobody)" ]
        chmod 0775 /opt/var/lib/keen-pbr
        if "$helper" rotator-slots; then exit 1; fi
        chmod 0755 /opt/var/lib/keen-pbr
        ln "$learned_one" "$learned_one.hard"
        if "$helper" rotator-slots; then exit 1; fi
        rm "$learned_one.hard"
        mv "$learned_one" "$learned_one.saved"
        ln -s "$learned_one.saved" "$learned_one"
        if "$helper" rotator-slots; then exit 1; fi
        [ "$(stat -c '%u' "$learned_zero")" = "$(id -u nobody)" ]
        [ "$(cat "$learned_one.saved")" = 'preserve learned slot one' ]
        rm -f /opt/usr/share/keen-pbr/nfqws-lua/rotator-telemetry.lua
        cmp "$reporter_source" "$reporter_live"
        [ "$(grep -c 'S79transport-manager start' \
            /opt/var/run/package-it-services.log)" -eq 1 ]
        [ "$(grep -c 'S80keen-pbr start' \
            /opt/var/run/package-it-services.log)" -eq 1 ]
        ;;
    headless)
        [ "$(grep -c 'S79transport-manager start' \
            /opt/var/run/package-it-services.log || true)" -eq 0 ]
        [ "$(grep -c 'S80keen-pbr start' \
            /opt/var/run/package-it-services.log)" -eq 1 ]
        ;;
esac
