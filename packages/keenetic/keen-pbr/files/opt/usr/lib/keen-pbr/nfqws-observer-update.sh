#!/bin/sh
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
    trap 'rm -f "$nf_saved"' EXIT
    cp -p "$nf_live" "$nf_saved" || exit 1
    "$@" || exit $?
    [ -f "$nf_live" ] && [ ! -L "$nf_live" ] || exit 1
    cmp -s "$nf_saved" "$nf_live" && exit 0
    # Another postinst or the operator has already restarted/stopped it.
    [ "$(kpbr_observer_identity)" = "$nf_before" ] || exit 0
    nf_expect_video=0
    if grep -Fqx -- '-- keen-pbr:idle-video-v1' "$nf_live"; then
        nf_expect_video=1
    fi
    echo "Reloading the updated keen-pbr Lua module in nfqws2..."
    if "$nf_init" restart >/dev/null 2>&1 && kpbr_observer_wait; then
        exit 0
    fi
    echo "nfqws2 failed to load the updated module; restoring the previous Lua." >&2
    mv -f "$nf_saved" "$nf_live" || exit 1
    trap - EXIT
    nf_expect_video=0
    if kpbr_observer_identity >/dev/null; then
        "$nf_init" restart >/dev/null 2>&1 || exit 1
    elif ! pidof nfqws2 >/dev/null 2>&1; then
        "$nf_init" start >/dev/null 2>&1 || exit 1
    fi
    kpbr_observer_wait || echo "Check nfqws2: the previous process could not be verified." >&2
    exit 1
)
