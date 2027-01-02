#!/bin/sh

# Use the same identity contract as installed_nfqws_startup. The daemon
# may be stopped, or not yet installed when keen-pbr's postinst runs.
kpbr_rotator_owner() (
    init=/opt/etc/init.d/S51nfqws2
    [ -f "$init" ] || init=/opt/etc/init.d/.S51nfqws2.kpbr-held
    if [ -x /bin/ndmc ] && [ -f "$init" ] &&
       grep -Fq -- '--uid=$RAW_SOCKET_UID:' "$init" &&
       uid=$(/opt/bin/busybox id -u nfqws2 2>/dev/null) &&
       gid=$(/opt/bin/busybox id -g nfqws2 2>/dev/null); then
        case "$uid" in ''|0*|65534|*[!0-9]*) ;; *)
            case "$gid" in ''|*[!0-9]*) ;; *) echo "$uid"; exit 0 ;; esac
        esac
    fi
    id -u nobody
)

kpbr_rotator_slots() (
    umask 077
    dir=/opt/var/lib/keen-pbr
    prefix=$dir/nfqws-rotator-learned-v1
    for parent in /opt/var /opt/var/lib "$dir"; do
        [ -d "$parent" ] && [ ! -L "$parent" ] || exit 1
    done
    # Also called outside postinst, e.g. after installing nfqws2 later.
    # Only root may create or replace names in the state directory.
    ls -ldn "$dir" | awk 'NR==1 && $3==0 && $1 ~ /^d....-..-./ {ok=1} END{exit !ok}' || exit 1
    owner=$(kpbr_rotator_owner) || exit 1
    case "$owner" in ''|0*|*[!0-9]*) exit 1 ;; esac
    # Validate both paths before touching either. Never follow an alias,
    # truncate a generation, or give the worker write access to its parent.
    for f in "$prefix.0" "$prefix.1"; do
        [ ! -L "$f" ] || exit 1
        [ -e "$f" ] || continue
        [ -f "$f" ] && [ "$(ls -ln "$f" | awk 'NR==1 {print $2}')" = 1 ] || exit 1
    done
    for f in "$prefix.0" "$prefix.1"; do
        [ -e "$f" ] || (set -C; : > "$f") || exit 1
        [ "$(ls -ln "$f" | awk 'NR==1 {print $1,$3,$4}')" = "-rw------- $owner 0" ] && continue
        chmod 0600 "$f" && chown "$owner:root" "$f" || exit 1
    done
)

if [ "${0##*/}" = nfqws-observer-update.sh ] && [ "${1:-}" = rotator-slots ]; then
    kpbr_rotator_slots
    exit $?
fi
# Sourced by the full package and by rescue while the current files still
# exist. Never source the operator's nfqws2 config or trust a pidfile alone.
kpbr_observer_identity() {
    local pid proc ticks queue
    pid=$(cat "$nf_root/opt/var/run/nfqws2.pid" 2>/dev/null) || return 1
    case "$pid" in ''|*[!0-9]*) return 1;; esac
    proc="$nf_root/proc/$pid"
    [ "$(cat "$proc/comm" 2>/dev/null)" = nfqws2 ] || return 1
    ticks=$(awk '$2=="(nfqws2)" && $3!="Z" {print $22}' "$proc/stat") || return 1
    case "$ticks" in ''|*[!0-9]*) return 1;; esac
    tr '\000' '\n' < "$proc/cmdline" |
        grep -Fxq -- '--lua-init=@/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua' || return 1
    queue=$(tr '\000' '\n' < "$proc/cmdline" | sed -n 's/^--qnum=\([0-9][0-9]*\)$/\1/p')
    case "$queue" in ''|*[!0-9]*) return 1;; esac
    [ "$queue" -le 65535 ] || return 1
    printf '%s-%s %s\n' "$pid" "$ticks" "$queue"
}

kpbr_observer_ready() {
    local identity directory now file
    identity=$(kpbr_observer_identity) || return 1
    [ "$identity" != "$nf_before" ] && [ "${identity#* }" = "$nf_queue" ] || return 1
    awk -v q="$nf_queue" '$1==q{ok=1} END{exit !ok}' \
        "$nf_root/proc/net/netfilter/nfnetlink_queue" 2>/dev/null || return 1
    # Rollback targets predate idle publication. They can be healthy without
    # video traffic. New releases publish an empty pair even on an idle LAN.
    [ "$nf_expect_video" = 1 ] || return 0
    directory="$nf_root/var/run/keen-pbr-nfqws"
    for file in "$directory/cdn-v1" "$directory/video-history-v1"; do
        [ -f "$file" ] && [ ! -L "$file" ] || return 1
    done
    now=$(date +%s) || return 1
    awk -v gen="${identity% *}" -v now="$now" '
        FNR==1 {
            if ($1!=gen || $2!~/^[0-9]+$/ || $2<now-8 || $2>now+1) exit 1
            if (NR==1) { if (NF!=3 || $3!~/^[0-9]+$/) exit 1; stamp=$2 }
            else { if (NF!=2 || $2!=stamp) exit 1; ok=1; exit }
        }
        END {if(!ok) exit 1}
    ' "$directory/cdn-v1" "$directory/video-history-v1"
}

kpbr_observer_wait() {
    local remaining=18
    while ! kpbr_observer_ready; do
        [ "$remaining" -gt 0 ] || return 1
        remaining=$((remaining - 1))
        sleep 1
    done
}

# Append, don't replace, the exact SHA256 of each released primary template.
# Bare rollback profiles, ver8, names and comments are NOT proof of ownership.
kpbr_stock_name() {
    case "$1" in
        b7725583bf0a54c3d6bf095c3ebef5118e5f1dc0eb8195aaaa20bb065f25aea8) echo '1.5.2 01 safe' ;;
        0f35b1c3e7535ec94366bc1d39ecc26c3056141c26006cd5d3ba85d5f9a2f0fe|\
        4391e653431d2484d6f46adbc54d05fe09f06e943068fec5d45718ccda456c45) echo '1.5.2 02 balanced' ;;
        7ece871ffce99f4c6d9b8f0ea3c59f2e98988341eb380a4e12be66d7a961a07e|\
        c40ba19142607c3473a650a67faf0e00a9d730a26d00e615eb949a8b8eb83df9) echo '1.5.2 03 max' ;;
        *) return 1 ;;
    esac
}

# Normalize only fields rendered by the panel or the firmware, in place.
# An extra line, duplicate key, edited argument or shell expansion won't match.
kpbr_stock_digest() {
    LC_ALL=C sed -e 's/^ISP_INTERFACE="[a-zA-Z0-9._:-][a-zA-Z0-9._: -]*"$/ISP_INTERFACE="eth3"/' \
        -e 's/^IPV6_ENABLED=[01]$/IPV6_ENABLED=0/' \
        -e 's/^CONFIG_VERSION=[0-9][0-9]*$/CONFIG_VERSION=1/' "$1" |
        sha256sum | cut -d ' ' -f1
}

# Only interpret a private byte-for-byte copy of a pinned package template.
# Never source nfqws2.conf, the rendered candidate or an operator override.
kpbr_stock_check() (
    set -f
    engine="$nf_root/opt/usr/bin/nfqws2"
    [ -x "$engine" ] || exit 1
    digest=$(sha256sum < "$nf_work/stock") || exit 1
    [ "$(kpbr_stock_name "${digest%% *}")" = "$nf_name" ] || exit 1
    # shellcheck disable=SC1090
    . "$nf_work/stock"
    [ "$NFQUEUE_NUM" = "$nf_queue" ] || exit 1
    set -- --dry-run "--qnum=$nf_queue"
    tr '\000' '\n' < "$nf_root/proc/${nf_before%%-*}/cmdline" > "$nf_work/argv" || exit 1
    while IFS= read -r arg; do
        case "$arg" in --uid=*|--user=*|--fastpath-workaround=*) set -- "$@" "$arg" ;; esac
    done < "$nf_work/argv"
    # As in the panel's dry-run, don't allow the test process to publish
    # telemetry over the real observer. Word splitting is intentional here.
    for arg in $NFQWS_BASE_ARGS; do
        [ "$arg" = --writable=/var/run/keen-pbr-nfqws ] || set -- "$@" "$arg"
    done
    # shellcheck disable=SC2086
    set -- "$@" $NFQWS_ARGS_CUSTOM --new $NFQWS_ARGS_UDP \
        --new '--hostlist-domains=@&()' --hostlist=/opt/etc/nfqws2/lists/exclude.list \
        --new $NFQWS_ARGS_QUIC $NFQWS_ARGS_IPSET --ipset-ip=0.0.0.0 \
        --new $NFQWS_ARGS_QUIC $NFQWS_EXTRA_ARGS \
        --new $NFQWS_ARGS $NFQWS_ARGS_IPSET --ipset-ip=0.0.0.0 \
        --new $NFQWS_ARGS $NFQWS_EXTRA_ARGS
    "$engine" "$@" >/dev/null 2>&1
)

kpbr_stock_refresh() {
    local old template user marker hash backup
    [ -f "$nf_config" ] && [ ! -L "$nf_config" ] || return 0
    marker="$nf_root/var/run/keen-pbr-nfqws-pending"
    if [ -f "$marker" ] && grep -Fq " ${nf_before% *} " "$marker"; then return 0; fi
    old=$(kpbr_stock_digest "$nf_config") || return 0
    nf_name=$(kpbr_stock_name "$old") || return 0
    template="$nf_root/opt/usr/share/keen-pbr/nfqws-strategies/$nf_name/nfqws2.conf"
    user="$nf_root/opt/etc/keen-pbr/nfqws-strategies"
    [ -f "$template" ] && [ ! -L "$template" ] && [ ! -L "$user" ] &&
        [ ! -e "$user/.deleted/$nf_name" ] && [ ! -L "$user/.deleted/$nf_name" ] &&
        [ ! -e "$user/$nf_name.conf" ] && [ ! -L "$user/$nf_name.conf" ] || return 0
    [ "$(kpbr_stock_digest "$template")" != "$old" ] || return 0
    nf_work=$(mktemp -d "$nf_config.update.XXXXXX") || return 1
    cp -p "$nf_config" "$nf_work/original" && cp "$template" "$nf_work/stock" || return 1
    [ "$(kpbr_stock_digest "$nf_work/original")" = "$old" ] || return 0
    if ! kpbr_stock_check; then
        echo "Keeping the current nfqws2 profile: cannot validate $nf_name on this engine." >&2
        return 0
    fi
    awk -F= '
        NR==FNR { if ($1 ~ /^(ISP_INTERFACE|IPV6_ENABLED|CONFIG_VERSION)$/) runtime[$1]=$0; next }
        { if ($1 in runtime) print runtime[$1]; else print }
    ' "$nf_work/original" "$nf_work/stock" > "$nf_work/new" || return 1
    [ "$(kpbr_stock_digest "$nf_work/new")" = "$(kpbr_stock_digest "$nf_work/stock")" ] || return 1
    chmod 0644 "$nf_work/new" || return 1
    hash=$(sha256sum < "$nf_work/original" | cut -c1-16) || return 1
    [ "${#hash}" = 16 ] || return 1
    backup="$user/before-edit-$hash.conf"
    mkdir -p "$user" || return 1
    if [ ! -e "$backup" ] && [ ! -L "$backup" ]; then
        cp "$nf_work/original" "$nf_work/snapshot" && chmod 0600 "$nf_work/snapshot" &&
            ln "$nf_work/snapshot" "$backup" || return 1
    fi
    [ -f "$backup" ] && [ ! -L "$backup" ] && cmp -s "$nf_work/original" "$backup" || return 1
    [ "$(kpbr_observer_identity)" = "$nf_before" ] && [ ! -L "$nf_config" ] &&
        cmp -s "$nf_work/original" "$nf_config" || return 0
    nf_updated=$(sha256sum < "$nf_work/new") || return 1
    mv -f "$nf_work/new" "$nf_config" || return 1
    echo "Updated built-in nfqws2 profile: $nf_name. Previous profile: before-edit-$hash"
}

# Run the replacement exactly once. A rescue operation can install a package
# whose own postinst handles reload, or an older one which only copies Lua.
kpbr_observer_replace() (
    nf_root=$1
    shift
    nf_init="$nf_root/opt/etc/init.d/S51nfqws2"
    nf_live="$nf_root/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua"
    if [ ! -x "$nf_init" ] || [ ! -f "$nf_live" ] || [ -L "$nf_live" ] ||
       ! nf_before=$(kpbr_observer_identity); then
        "$@"
        exit $?
    fi
    nf_queue=${nf_before#* }
    nf_saved=$(mktemp "$nf_live.previous.XXXXXX") || exit 1
    nf_config="$nf_root/opt/etc/nfqws2/nfqws2.conf"
    nf_work=
    nf_updated=
    trap 'rm -f "$nf_saved"
        if [ -n "$nf_work" ]; then
            rm -f "$nf_work/stock" "$nf_work/original" "$nf_work/new" "$nf_work/argv" "$nf_work/snapshot"
            rmdir "$nf_work"
        fi' EXIT
    cp -p "$nf_live" "$nf_saved" || exit 1
    "$@" || exit $?
    [ -f "$nf_live" ] && [ ! -L "$nf_live" ] || exit 1
    # Another postinst or the operator has already restarted/stopped it.
    [ "$(kpbr_observer_identity)" = "$nf_before" ] || exit 0
    if ! kpbr_stock_refresh; then
        echo "Could not safely save the previous nfqws2 profile." >&2
        mv -f "$nf_saved" "$nf_live" || exit 1
        exit 1
    fi
    if [ -z "$nf_updated" ] && cmp -s "$nf_saved" "$nf_live"; then exit 0; fi
    [ "$(kpbr_observer_identity)" = "$nf_before" ] || exit 0
    nf_expect_video=0
    if grep -Fqx -- '-- keen-pbr:idle-video-v1' "$nf_live"; then
        nf_expect_video=1
    fi
    echo "Reloading updated keen-pbr files in nfqws2..."
    if "$nf_init" restart >/dev/null 2>&1 && kpbr_observer_wait; then
        exit 0
    fi
    echo "nfqws2 failed to load the update; restoring previous files." >&2
    mv -f "$nf_saved" "$nf_live" || exit 1
    if [ -n "$nf_updated" ] && [ -f "$nf_config" ] && [ ! -L "$nf_config" ] &&
       [ "$(sha256sum < "$nf_config")" = "$nf_updated" ]; then
        mv -f "$nf_work/original" "$nf_config" || exit 1
    fi
    nf_expect_video=0
    if kpbr_observer_identity >/dev/null; then
        "$nf_init" restart >/dev/null 2>&1 || exit 1
    elif ! pidof nfqws2 >/dev/null 2>&1; then
        "$nf_init" start >/dev/null 2>&1 || exit 1
    fi
    kpbr_observer_wait || echo "Check nfqws2: the previous process could not be verified." >&2
    exit 1
)
