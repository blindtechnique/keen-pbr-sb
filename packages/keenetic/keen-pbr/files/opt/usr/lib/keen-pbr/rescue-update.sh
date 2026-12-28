#!/bin/sh

set -u
umask 077

ROOT=${KEEN_PBR_RESCUE_ROOT:-}
case "$ROOT" in
    ""|/*) ;;
    *)
        echo "KEEN_PBR_RESCUE_ROOT must be an absolute path" >&2
        exit 2
        ;;
esac

RESCUE_DIR="${ROOT}/opt/var/lib/keen-pbr/rescue"
RUN_FILE="${ROOT}/opt/var/run/keen-pbr-self-update.pid"
LOG_FILE="${ROOT}/opt/var/log/keen-pbr-self-update.log"
STATE_FILE="${ROOT}/opt/var/run/keen-pbr-self-update.json"
CONFIG_DIR="${ROOT}/opt/etc/keen-pbr"
OPKG="${ROOT}/opt/bin/opkg"
KEEN_PBR_INIT="${ROOT}/opt/etc/init.d/S80keen-pbr"
TRANSPORT_INIT="${ROOT}/opt/etc/init.d/S79transport-manager"
OPT_CURL="${ROOT}/opt/bin/curl"
OPT_WGET="${ROOT}/opt/bin/wget"
LOCK_HELPER="${KEEN_PBR_UPDATE_LOCK_HELPER:-${RESCUE_DIR}/update-lock.sh}"

CURRENT_IPK="$RESCUE_DIR/current.ipk"
PREVIOUS_IPK="$RESCUE_DIR/previous.ipk"
CANDIDATE_IPK="$RESCUE_DIR/candidate.ipk"
PRE_UPDATE_CONFIG="$RESCUE_DIR/pre-update-config"
PREVIOUS_CONFIG="$RESCUE_DIR/previous-config"
PENDING_FILE="$RESCUE_DIR/pending"
UNKNOWN_FILE="$RESCUE_DIR/UNKNOWN"
PENDING_BASELINE_IPK="$RESCUE_DIR/pending-baseline.ipk"
PENDING_BASELINE_CONFIG="$RESCUE_DIR/pending-baseline-config"
PENDING_TARGET_IPK="$RESCUE_DIR/pending-target.ipk"
PENDING_TARGET_CONFIG="$RESCUE_DIR/pending-target-config"
TRANSPORT_UPGRADE_STATE="$RESCUE_DIR/transport-upgrade-state.json"
SNAPSHOT_MANIFEST=".snapshot-manifest"
SNAPSHOT_READY=".snapshot-ready"
STABLE_METADATA_HELPER="${RESCUE_DIR}/portable-stat.sh"
PACKAGE_METADATA_HELPER="${ROOT}/opt/usr/lib/keen-pbr/portable-stat.sh"

bootstrap_rescue_directory_is_private() {
    [ -d "$RESCUE_DIR" ] && [ ! -L "$RESCUE_DIR" ] || return 1
    if [ -x "${ROOT}/opt/bin/stat" ]; then
        bootstrap_output=$(
            LC_ALL=C "${ROOT}/opt/bin/stat" -t "$RESCUE_DIR" 2>/dev/null
        ) || return 1
    elif [ -x "${ROOT}/opt/bin/busybox" ]; then
        bootstrap_output=$(
            LC_ALL=C "${ROOT}/opt/bin/busybox" \
                stat -t "$RESCUE_DIR" 2>/dev/null
        ) || return 1
    elif command -v stat >/dev/null 2>&1; then
        bootstrap_output=$(
            LC_ALL=C stat -t "$RESCUE_DIR" 2>/dev/null
        ) || return 1
    elif command -v busybox >/dev/null 2>&1; then
        bootstrap_output=$(
            LC_ALL=C busybox stat -t "$RESCUE_DIR" 2>/dev/null
        ) || return 1
    else
        return 1
    fi
    case "$bootstrap_output" in
        "$RESCUE_DIR "*)
            bootstrap_fields=${bootstrap_output#"$RESCUE_DIR "}
            ;;
        *) return 1 ;;
    esac
    set -- $bootstrap_fields
    [ "$#" -ge 5 ] || return 1
    bootstrap_mode_hex=$3
    bootstrap_uid=$4
    case "$bootstrap_mode_hex" in
        ''|*[!0-9A-Fa-f]*) return 1 ;;
    esac
    [ "${#bootstrap_mode_hex}" -le 8 ] || return 1
    case "$bootstrap_uid" in
        ''|*[!0-9]*) return 1 ;;
    esac
    bootstrap_mode=$((0x$bootstrap_mode_hex & 4095))
    bootstrap_expected_uid=$(id -u 2>/dev/null) || return 1
    [ "$bootstrap_mode" -eq 448 ] 2>/dev/null &&
        [ "$bootstrap_uid" = "$bootstrap_expected_uid" ]
}

load_metadata_helper() {
    requested_helper=${KEEN_PBR_PORTABLE_STAT_HELPER:-}
    if [ -n "$requested_helper" ]; then
        metadata_helper=$requested_helper
    elif [ -f "$PACKAGE_METADATA_HELPER" ] &&
         [ ! -L "$PACKAGE_METADATA_HELPER" ]; then
        metadata_helper=$PACKAGE_METADATA_HELPER
    else
        bootstrap_rescue_directory_is_private || {
            echo "Refusing unsafe rescue metadata directory" >&2
            exit 2
        }
        metadata_helper=$STABLE_METADATA_HELPER
    fi
    [ -f "$metadata_helper" ] && [ ! -L "$metadata_helper" ] || {
        echo "Portable metadata helper is missing or unsafe" >&2
        exit 2
    }
    . "$metadata_helper" || exit 2
}

load_metadata_helper

[ ! -L "$RESCUE_DIR" ] &&
    { [ ! -e "$RESCUE_DIR" ] || [ -d "$RESCUE_DIR" ]; } || {
        echo "Refusing unsafe rescue directory: $RESCUE_DIR" >&2
        exit 1
    }
mkdir -p "$RESCUE_DIR" "${ROOT}/opt/var/run" "${ROOT}/opt/var/log" || exit 1
chmod 0700 "$RESCUE_DIR" || exit 1

write_state() {
    phase=$1
    percent=$2
    message=$3
    success=$4
    running=$5
    state_tmp="${STATE_FILE}.tmp.$$"
    if ! printf '{"phase":"%s","percent":%s,"message":"%s","success":%s,"running":%s,"updated_at":%s}\n' \
        "$phase" "$percent" "$message" "$success" "$running" "$(date +%s)" \
        > "$state_tmp"; then
        rm -f "$state_tmp"
        return 1
    fi
    chmod 0600 "$state_tmp" &&
        mv -f "$state_tmp" "$STATE_FILE"
}

managed_config_files() {
    # This is the single rescue inventory. Package rollback deliberately does
    # not include caches, generated *.json-opkg files, the downloadable backup
    # archive, or nfqws2's independently managed tree.
    printf '%s\n' \
        config.json \
        transports.json \
        auth.json \
        local.lst \
        defaults \
        dnsmasq-fallback.conf \
        hook.sh \
        catalog-source.json \
        logging.json \
        remote-access.json
}

managed_config_name() {
    candidate=${1:-}
    [ -n "$candidate" ] || return 1
    for managed_name in $(managed_config_files); do
        [ "$managed_name" != "$candidate" ] || return 0
    done
    return 1
}

valid_ipk_payload() {
    [ -f "$1" ] && [ -s "$1" ] && [ ! -L "$1" ] && [ -r "$1" ]
}

sha256_file() {
    target=$1
    if [ -x "${ROOT}/opt/bin/sha256sum" ]; then
        "${ROOT}/opt/bin/sha256sum" "$target"
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$target"
    else
        echo "sha256sum is required for rescue snapshots" >&2
        return 1
    fi
}

read_hash() {
    hash_line=$(sha256_file "$1") || return 1
    hash=${hash_line%%[[:space:]]*}
    [ "${#hash}" -eq 64 ] || return 1
    case "$hash" in
        *[!0-9a-f]*) return 1 ;;
    esac
    printf '%s\n' "$hash"
}

file_mode() {
    keen_pbr_stat_value '%a' "$1"
}

write_ipk_hash() {
    local archive=$1 digest sidecar sidecar_tmp
    valid_ipk_payload "$archive" || return 1
    digest=$(read_hash "$archive") || return 1
    sidecar="${archive}.sha256"
    sidecar_tmp="${sidecar}.tmp.$$"
    if ! printf '%s\n' "$digest" > "$sidecar_tmp" ||
       ! chmod 0600 "$sidecar_tmp" ||
       ! mv -f "$sidecar_tmp" "$sidecar"; then
        rm -f "$sidecar_tmp"
        return 1
    fi
}

valid_ipk_file() {
    local archive=$1 sidecar expected actual
    sidecar="${archive}.sha256"
    valid_ipk_payload "$archive" &&
        [ -f "$sidecar" ] && [ ! -L "$sidecar" ] ||
        return 1
    expected=""
    IFS= read -r expected < "$sidecar" || return 1
    [ "$(wc -l < "$sidecar" 2>/dev/null)" -eq 1 ] 2>/dev/null ||
        return 1
    [ "${#expected}" -eq 64 ] || return 1
    case "$expected" in
        *[!0-9a-f]*) return 1 ;;
    esac
    actual=$(read_hash "$archive") || return 1
    [ "$actual" = "$expected" ]
}

replace_directory() {
    prepared=$1
    destination=$2
    previous="${destination}.old.$$"
    rm -rf "$previous" || return 1
    if [ -e "$destination" ] || [ -L "$destination" ]; then
        [ -d "$destination" ] && [ ! -L "$destination" ] || return 1
        mv "$destination" "$previous" || return 1
    fi
    if mv "$prepared" "$destination"; then
        rm -rf "$previous" || return 1
        return 0
    fi
    [ ! -d "$previous" ] || mv "$previous" "$destination" 2>/dev/null || true
    return 1
}

validate_snapshot() {
    source_dir=$1
    [ -d "$source_dir" ] && [ ! -L "$source_dir" ] ||
        return 1
    manifest="$source_dir/$SNAPSHOT_MANIFEST"
    snapshot_ready="$source_dir/$SNAPSHOT_READY"
    [ -f "$manifest" ] && [ ! -L "$manifest" ] &&
        [ -f "$snapshot_ready" ] && [ ! -L "$snapshot_ready" ] ||
        return 1

    expected_manifest_hash=""
    IFS= read -r expected_manifest_hash < "$snapshot_ready" || return 1
    [ "$(wc -l < "$snapshot_ready" 2>/dev/null)" -eq 1 ] 2>/dev/null || return 1
    [ "${#expected_manifest_hash}" -eq 64 ] || return 1
    case "$expected_manifest_hash" in
        *[!0-9a-f]*) return 1 ;;
    esac
    actual_manifest_hash=$(read_hash "$manifest") || return 1
    [ "$actual_manifest_hash" = "$expected_manifest_hash" ] || return 1

    seen="|"
    line_number=0
    while IFS=' ' read -r state name declared_mode file_hash extra; do
        line_number=$((line_number + 1))
        if [ "$line_number" -eq 1 ]; then
            [ "$state" = "keen-pbr-snapshot-v2" ] &&
                [ -z "${name:-}${declared_mode:-}${file_hash:-}${extra:-}" ] ||
                return 1
            continue
        fi
        [ -n "${state:-}" ] && [ -n "${name:-}" ] &&
            [ -n "${declared_mode:-}" ] && [ -n "${file_hash:-}" ] &&
            [ -z "${extra:-}" ] ||
            return 1
        managed_config_name "$name" || return 1
        case "$seen" in
            *"|$name|"*) return 1 ;;
        esac
        seen="${seen}${name}|"
        case "$state" in
            present)
                case "$declared_mode" in
                    [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;;
                    *) return 1 ;;
                esac
                [ "${#file_hash}" -eq 64 ] || return 1
                case "$file_hash" in
                    *[!0-9a-f]*) return 1 ;;
                esac
                [ -f "$source_dir/$name" ] &&
                    [ ! -L "$source_dir/$name" ] ||
                    return 1
                actual_hash=$(read_hash "$source_dir/$name") || return 1
                [ "$actual_hash" = "$file_hash" ] || return 1
                actual_mode=$(file_mode "$source_dir/$name") || return 1
                [ "$actual_mode" = "$declared_mode" ] || return 1
                ;;
            absent)
                [ "$declared_mode" = "-" ] && [ "$file_hash" = "-" ] ||
                    return 1
                [ ! -e "$source_dir/$name" ] &&
                    [ ! -L "$source_dir/$name" ] ||
                    return 1
                ;;
            *)
                return 1
                ;;
        esac
    done < "$manifest"
    [ "$line_number" -gt 1 ] || return 1

    for name in $(managed_config_files); do
        case "$seen" in
            *"|$name|"*) ;;
            *) return 1 ;;
        esac
    done

    # The manifest is an exact inventory, not merely a list of files that
    # happened to be checked. Reject unmanifested sidecars or nested content.
    for entry in "$source_dir"/* "$source_dir"/.[!.]* "$source_dir"/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        entry_name=${entry##*/}
        case "$entry_name" in
            "$SNAPSHOT_MANIFEST"|"$SNAPSHOT_READY") ;;
            *)
                managed_config_name "$entry_name" || return 1
                [ -f "$entry" ] && [ ! -L "$entry" ] || return 1
                ;;
        esac
    done
    return 0
}

snapshot_config() {
    destination=$1
    [ ! -L "$CONFIG_DIR" ] &&
        { [ ! -e "$CONFIG_DIR" ] || [ -d "$CONFIG_DIR" ]; } ||
        return 1
    temporary="${destination}.tmp.$$"
    rm -rf "$temporary" || return 1
    mkdir -p "$temporary" || return 1
    chmod 0700 "$temporary" || {
        rm -rf "$temporary"
        return 1
    }
    manifest="$temporary/$SNAPSHOT_MANIFEST"
    printf '%s\n' "keen-pbr-snapshot-v2" > "$manifest" || {
        rm -rf "$temporary"
        return 1
    }

    for name in $(managed_config_files); do
        source="$CONFIG_DIR/$name"
        if [ -L "$source" ]; then
            echo "Refusing to snapshot symlink: $source" >&2
            rm -rf "$temporary"
            return 1
        fi
        if [ -f "$source" ]; then
            cp -p "$source" "$temporary/$name" || {
                rm -rf "$temporary"
                return 1
            }
            file_hash=$(read_hash "$temporary/$name") || {
                rm -rf "$temporary"
                return 1
            }
            copied_mode=$(file_mode "$temporary/$name") || {
                rm -rf "$temporary"
                return 1
            }
            printf 'present %s %s %s\n' "$name" "$copied_mode" \
                "$file_hash" >> "$manifest" || {
                rm -rf "$temporary"
                return 1
            }
        elif [ -e "$source" ]; then
            echo "Refusing to snapshot non-regular file: $source" >&2
            rm -rf "$temporary"
            return 1
        else
            printf 'absent %s - -\n' "$name" >> "$manifest" || {
                rm -rf "$temporary"
                return 1
            }
        fi
    done

    manifest_hash=$(read_hash "$manifest") || {
        rm -rf "$temporary"
        return 1
    }
    printf '%s\n' "$manifest_hash" > "$temporary/$SNAPSHOT_READY" || {
        rm -rf "$temporary"
        return 1
    }
    chmod 0600 "$manifest" "$temporary/$SNAPSHOT_READY" || {
        rm -rf "$temporary"
        return 1
    }
    validate_snapshot "$temporary" || {
        rm -rf "$temporary"
        return 1
    }
    replace_directory "$temporary" "$destination"
}

copy_snapshot() {
    source_dir=$1
    destination=$2
    validate_snapshot "$source_dir" || return 1
    temporary="${destination}.tmp.$$"
    rm -rf "$temporary" || return 1
    mkdir -p "$temporary" || return 1
    chmod 0700 "$temporary" || {
        rm -rf "$temporary"
        return 1
    }
    cp -p "$source_dir/$SNAPSHOT_MANIFEST" \
        "$source_dir/$SNAPSHOT_READY" "$temporary/" || {
        rm -rf "$temporary"
        return 1
    }
    for name in $(managed_config_files); do
        [ ! -f "$source_dir/$name" ] ||
            cp -p "$source_dir/$name" "$temporary/$name" || {
                rm -rf "$temporary"
                return 1
            }
    done
    validate_snapshot "$temporary" || {
        rm -rf "$temporary"
        return 1
    }
    replace_directory "$temporary" "$destination"
}

restore_config() {
    source_dir=$1
    validate_snapshot "$source_dir" || return 1
    [ ! -L "$CONFIG_DIR" ] &&
        { [ ! -e "$CONFIG_DIR" ] || [ -d "$CONFIG_DIR" ]; } ||
        return 1
    mkdir -p "$CONFIG_DIR" || return 1
    staging="$CONFIG_DIR/.rescue-restore.tmp.$$"
    rm -rf "$staging" || return 1
    mkdir -p "$staging" || return 1
    chmod 0700 "$staging" || {
        rm -rf "$staging"
        return 1
    }

    for name in $(managed_config_files); do
        record=$(grep -E "^(present|absent) ${name} " \
            "$source_dir/$SNAPSHOT_MANIFEST") || {
                rm -rf "$staging"
                return 1
            }
        set -- $record
        if [ "$1" = "present" ]; then
            cp -p "$source_dir/$name" "$staging/$name" || {
                rm -rf "$staging"
                return 1
            }
        fi
    done

    for name in $(managed_config_files); do
        record=$(grep -E "^(present|absent) ${name} " \
            "$source_dir/$SNAPSHOT_MANIFEST") || {
                rm -rf "$staging"
                return 1
            }
        set -- $record
        if [ "$1" = "present" ]; then
            mv -f "$staging/$name" "$CONFIG_DIR/$name" || {
                rm -rf "$staging"
                return 1
            }
        else
            rm -f "$CONFIG_DIR/$name" || {
                rm -rf "$staging"
                return 1
            }
        fi
    done
    rmdir "$staging" || return 1

    # Verify the live files after the multi-file replacement. If an external
    # writer raced the update, fail closed and let the caller compensate.
    for name in $(managed_config_files); do
        record=$(grep -E "^(present|absent) ${name} " \
            "$source_dir/$SNAPSHOT_MANIFEST") || return 1
        set -- $record
        if [ "$1" = "present" ]; then
            [ -f "$CONFIG_DIR/$name" ] && [ ! -L "$CONFIG_DIR/$name" ] ||
                return 1
            restored_hash=$(read_hash "$CONFIG_DIR/$name") || return 1
            [ "$restored_hash" = "$4" ] || return 1
            restored_mode=$(file_mode "$CONFIG_DIR/$name") || return 1
            [ "$restored_mode" = "$3" ] || return 1
        else
            [ ! -e "$CONFIG_DIR/$name" ] &&
                [ ! -L "$CONFIG_DIR/$name" ] ||
                return 1
        fi
    done
    return 0
}

replace_file_from() {
    local source=$1 destination=$2 temporary temporary_hash linked=0
    valid_ipk_file "$source" || return 1
    temporary="${destination}.tmp.$$"
    temporary_hash="${temporary}.sha256"
    # These archives are immutable: every replacement uses rename, never an
    # in-place write. Only link our private, verified rescue inventory. An IPK
    # supplied by the caller must still be copied by import_file_from().
    case "$source" in
        "$CURRENT_IPK"|"$PREVIOUS_IPK"|"$CANDIDATE_IPK"|"$PENDING_BASELINE_IPK"|"$PENDING_TARGET_IPK")
            ln "$source" "$temporary" 2>/dev/null && linked=1 ;;
    esac
    if { [ "$linked" -ne 1 ] && ! cp -p "$source" "$temporary"; } ||
       ! cp -p "${source}.sha256" "$temporary_hash" ||
       ! valid_ipk_file "$temporary"; then
        rm -f "$temporary" "$temporary_hash"
        return 1
    fi
    # Retrying a durable rotation can find both names on the same inode.
    # GNU mv rejects that no-op; rename alone would leave the extra name.
    if [ ! -L "$destination" ] && [ "$temporary" -ef "$destination" ]; then
        rm -f "$temporary" || return 1
    elif ! mv -f "$temporary" "$destination"; then
        rm -f "$temporary" "$temporary_hash"
        return 1
    fi
    if ! mv -f "$temporary_hash" "${destination}.sha256"; then
        rm -f "$temporary" "$temporary_hash"
        return 1
    fi
}

import_file_from() {
    local source=$1 destination=$2 temporary
    valid_ipk_payload "$source" || return 1
    temporary="${destination}.tmp.$$"
    if ! cp -p "$source" "$temporary" ||
       ! write_ipk_hash "$temporary" ||
       ! valid_ipk_file "$temporary"; then
        rm -f "$temporary" "${temporary}.sha256"
        return 1
    fi
    if ! mv -f "$temporary" "$destination" ||
       ! mv -f "${temporary}.sha256" "${destination}.sha256"; then
        rm -f "$temporary" "${temporary}.sha256"
        return 1
    fi
}

# Exit 28 means no package mutation has started. Both the console installer
# and self-update.sh use the same preflight and machine-readable explanation.
space_error() {
    local kind=$1 needed=$2 available=$3 location message
    case "$kind" in
        storage) location=/opt ;;
        memory) location=RAM ;;
        *) location=TMPDIR ;;
    esac
    if [ "${KEEN_PBR_INSTALL_LANGUAGE:-ru}" = en ]; then
        message="Not enough space in $location: need $needed KiB, available $available KiB. The installed version has not been changed. Free space and retry."
    else
        message="Недостаточно места в $location: нужно $needed КиБ, доступно $available КиБ. Установленная версия не изменена. Освободите место и повторите обновление."
    fi
    printf '%s\n' "$message" >&2
    if [ -n "${KEEN_PBR_UPDATE_SPACE_REPORT:-}" ]; then
        printf '%s %s %s\n' "$kind" "$needed" "$available" > "$KEEN_PBR_UPDATE_SPACE_REPORT" || true
    fi
    return 28
}

available_kib() {
    local observation
    observation=$(LC_ALL=C df -Pk "$1" 2>/dev/null) || {
        echo "Cannot determine free space; update stopped before package installation." >&2
        return 1
    }
    printf '%s\n' "$observation" | awk 'NR > 1 { n=$4 } END {
        if (n !~ /^[0-9]+$/) exit 1; print n
    }'
}

file_kib() {
    local bytes
    bytes=$(wc -c < "$1") || return 1
    printf '%s\n' "$bytes" | awk '$1 ~ /^[0-9]+$/ { print int(($1+1023)/1024); ok=1 } END { if (!ok) exit 1 }'
}

check_temporary_space() {
    local needed=$1 directory=${TMPDIR:-${ROOT}/tmp} available device memory
    available=$(available_kib "$directory") || return 1
    [ "$available" -ge "$needed" ] || { space_error temporary "$needed" "$available"; return 28; }
    device=$(LC_ALL=C df -Pk "$directory" | awk 'NR > 1 { device=$1 } END { print device }') || return 1
    case "$device" in
        tmpfs|rootfs)
            memory=$(awk '/^MemAvailable:/ { n=$2; found=1 } END { if (found) print n }' "${ROOT}/proc/meminfo" 2>/dev/null) || memory=
            case "$memory" in
                ''|*[!0-9]*) ;;
                *) [ "$memory" -ge "$((needed + 8192))" ] || {
                    space_error memory "$((needed + 8192))" "$memory"; return 28;
                } ;;
            esac ;;
    esac
}

read_package_space_metadata() {
    local archive=$1 directory status=0 values
    directory=$(mktemp -d "${TMPDIR:-${ROOT}/tmp}/kpbr-ipk-space.XXXXXX") || return 1
    if ! tar -xzOf "$archive" ./control.tar.gz > "$directory/control.tar.gz" ||
       ! tar -xzOf "$directory/control.tar.gz" ./control > "$directory/control"; then
        status=1
    else
        values=$(awk -F ': ' '
            /^Package: / { package=$2; packages++ }
            /^Version: / { version=$2; versions++ }
            /^Installed-Size: / { size=$2; sizes++ }
            END {
                if (packages!=1 || package!="keen-pbr" || versions!=1 ||
                    version !~ /^[A-Za-z0-9][A-Za-z0-9._+~-]*$/ || sizes!=1 ||
                    size !~ /^[0-9]+$/ || size<1 || size>1073741824) exit 1
                print version, int((size+1023)/1024)
            }' "$directory/control") || status=1
    fi
    rm -f "$directory/control.tar.gz" "$directory/control"
    rmdir "$directory" || return 1
    [ "$status" -eq 0 ] || {
        echo "Cannot read package size; update stopped before package installation." >&2
        return 1
    }
    set -- $values
    SPACE_PACKAGE_VERSION=$1
    SPACE_PACKAGE_KIB=$2
}

rescue_hardlinks_available() {
    local probe
    probe=$(mktemp "$RESCUE_DIR/.link-probe.XXXXXX") || return 1
    if ln "$probe" "$probe.link" 2>/dev/null; then
        rm -f "$probe" "$probe.link"
        return 0
    fi
    rm -f "$probe" "$probe.link"
    return 1
}

config_snapshot_kib() {
    local name size total=64
    for name in $(managed_config_files); do
        [ ! -f "$CONFIG_DIR/$name" ] || {
            size=$(file_kib "$CONFIG_DIR/$name") || return 1
            total=$((total + size + 4))
        }
    done
    printf '%s\n' "$total"
}

prepare_update_space() {
    local archive=$1 staged=${2:-0} archive_kib baseline_kib=0 installed_kib
    local config_kib needed available temporary_needed copy_kib=0
    local baseline_version= installed_version= reclaim=0 opt_device tmp_device legacy_copy=0
    valid_ipk_payload "$archive" || return 2
    # Metadata extraction is small and is checked before unpacking anything.
    check_temporary_space 1024 || return $?
    read_package_space_metadata "$archive" || return 2
    installed_kib=$SPACE_PACKAGE_KIB
    archive_kib=$(file_kib "$archive") || return 1
    if valid_ipk_payload "$CURRENT_IPK"; then
        read_package_space_metadata "$CURRENT_IPK" || return 2
        if valid_ipk_file "$CURRENT_IPK"; then
            baseline_version=$SPACE_PACKAGE_VERSION
        else
            # A legacy archive without a sidecar is migrated by copying it.
            legacy_copy=1
        fi
        [ "$installed_kib" -ge "$SPACE_PACKAGE_KIB" ] || installed_kib=$SPACE_PACKAGE_KIB
        baseline_kib=$(file_kib "$CURRENT_IPK") || return 1
    fi
    config_kib=$(config_snapshot_kib) || return 1
    # No credit for removing installed files: opkg must have enough space even
    # BEFORE prerm. This also covers rollback to a larger previous version.
    needed=$((installed_kib + 3 * config_kib + 1024))
    if [ "$staged" -eq 0 ]; then
        needed=$((needed + archive_kib))
        if rescue_hardlinks_available; then
            [ "$legacy_copy" -eq 0 ] || needed=$((needed + baseline_kib))
        else
            copy_kib=$baseline_kib
            [ "$copy_kib" -ge "$archive_kib" ] || copy_kib=$archive_kib
            needed=$((needed + baseline_kib + copy_kib))
        fi
    fi
    # Capture and opkg use the same private temporary filesystem, not /opt.
    temporary_needed=$((archive_kib + installed_kib + 1024))
    check_temporary_space "$temporary_needed" || return $?
    opt_device=$(LC_ALL=C df -Pk "${ROOT}/opt" | awk 'NR>1 {d=$1} END {print d}') || return 1
    tmp_device=$(LC_ALL=C df -Pk "${TMPDIR:-${ROOT}/tmp}" | awk 'NR>1 {d=$1} END {print d}') || return 1
    [ "$opt_device" != "$tmp_device" ] || needed=$((needed + temporary_needed))
    available=$(available_kib "${ROOT}/opt") || return 1
    [ "$available" -lt "$needed" ] || return 0

    # Only the older rollback slot is expendable, never the installed version
    # or its settings. Verify its replacement matches the installed package
    # before reclaiming anything; re-read df rather than assuming bytes freed
    # (hard links and compressed UBIFS can reclaim less than the file size).
    if [ "$staged" -eq 0 ] && [ -n "$baseline_version" ] &&
       valid_ipk_file "$PREVIOUS_IPK" && validate_snapshot "$PREVIOUS_CONFIG"; then
        installed_version=$("$OPKG" status keen-pbr 2>/dev/null | awk '
            /^Version: / { v=$2 }
            /^Status: / && $NF=="installed" { installed=1 }
            END { if (installed) print v }') || return 1
        reclaim=$(file_kib "$PREVIOUS_IPK") || return 1
        if [ "$installed_version" = "$baseline_version" ] &&
           [ "$((available + reclaim))" -ge "$needed" ]; then
            # Keep a checked snapshot of today's settings before rotating the
            # older rollback slot, even if staging is interrupted afterwards.
            snapshot_config "$PRE_UPDATE_CONFIG" &&
                validate_snapshot "$PRE_UPDATE_CONFIG" && sync || return 1
            rm -f "$PREVIOUS_IPK" "${PREVIOUS_IPK}.sha256" || return 1
            rm -rf "$PREVIOUS_CONFIG" || return 1
            sync || return 1
            if [ "${KEEN_PBR_INSTALL_LANGUAGE:-ru}" = en ]; then
                echo "Older rollback archive retired to free space; the verified installed IPK is retained for rollback." >&2
            else
                echo "Для освобождения места удалён устаревший резервный IPK. Проверенная копия установленной версии сохранена для отката." >&2
            fi
            available=$(available_kib "${ROOT}/opt") || return 1
        fi
    fi
    [ "$available" -ge "$needed" ] || { space_error storage "$needed" "$available"; return 28; }
}

stage_checked_candidate() {
    local archive=$1 status
    ensure_known_idle || return 3
    # Post-commit leftovers can be collected without touching either retained
    # release. No PENDING marker is published until all preparation succeeds.
    cleanup_pending_artifacts || return 1
    prepare_update_space "$archive" || return $?
    stage_candidate "$archive" || return $?
    if prepare_update_space "$CANDIDATE_IPK" 1; then
        return 0
    else
        status=$?
    fi
    # No opkg invocation or service stop has occurred; discard only this newly
    # staged attempt, so a low-space failure does not block subsequent updates.
    clear_pending || return 1
    return "$status"
}

pending_phase() {
    [ -f "$PENDING_FILE" ] && [ ! -L "$PENDING_FILE" ] || return 1
    phase=""
    IFS= read -r phase < "$PENDING_FILE" || return 1
    case "$phase" in
        candidate-staged|candidate-promoting|rollback-previous|rollback-swapping)
            printf '%s\n' "$phase"
            ;;
        *)
            return 1
            ;;
    esac
}

write_pending() {
    phase=$1
    pending_tmp="${PENDING_FILE}.tmp.$$"
    if ! printf '%s\n' "$phase" > "$pending_tmp" ||
       ! chmod 0600 "$pending_tmp"; then
        rm -f "$pending_tmp"
        return 1
    fi
    if ! mv -f "$pending_tmp" "$PENDING_FILE"; then
        rm -f "$pending_tmp"
        return 1
    fi

    # The rename above is the commit point. From here onward callers must
    # preserve every recovery artifact even if durability cannot be confirmed.
    # Returning a distinct code prevents a generic failure path from deleting
    # the payload referenced by the already-visible PENDING marker.
    if { [ -n "$ROOT" ] &&
         [ "${KEEN_PBR_RESCUE_TEST_FAIL_PENDING_AFTER_COMMIT:-0}" = "1" ]; } ||
       ! sync; then
        mark_unknown \
            "pending phase '${phase}' was committed but durability could not be confirmed" ||
            true
        return 74
    fi
    if [ -n "$ROOT" ] &&
       [ "${KEEN_PBR_RESCUE_TEST_STOP_AFTER_PHASE:-}" = "$phase" ]; then
        kill -9 "$$"
    fi
    return 0
}

mark_unknown() {
    reason=$1
    unknown_tmp="${UNKNOWN_FILE}.tmp.$$"
    if ! printf '%s\n' "$reason" > "$unknown_tmp" ||
       ! chmod 0600 "$unknown_tmp" ||
       ! mv -f "$unknown_tmp" "$UNKNOWN_FILE"; then
        rm -f "$unknown_tmp"
        return 1
    fi
    sync || return 1
    write_state unknown 100 \
        "Состояние пакета требует ручного восстановления" false false ||
        true
}

ensure_known_idle() {
    [ ! -e "$UNKNOWN_FILE" ] || {
        echo "Rescue state is UNKNOWN; recover it before another update" >&2
        return 1
    }
    [ ! -e "$PENDING_FILE" ] || {
        echo "An interrupted rescue transaction is pending; run recover-pending" >&2
        return 1
    }
}

installed_matches_pending_baseline() (
    # Read-only proof for a failed prerm: an intact old package needs no
    # reinstall and, especially, no restoration of a days-old config snapshot.
    valid_ipk_file "$PENDING_BASELINE_IPK" || exit 1
    proof=$(mktemp -d "$RESCUE_DIR/.installed-proof.XXXXXX") || exit 1
    trap 'rm -rf "$proof"' EXIT
    tar -xzOf "$PENDING_BASELINE_IPK" ./control.tar.gz > "$proof/control.tgz" || exit 1
    tar -xzOf "$proof/control.tgz" ./control > "$proof/control" || exit 1
    tar -xzOf "$proof/control.tgz" ./conffiles > "$proof/conffiles" || exit 1
    baseline_version=$(sed -n 's/^Version: //p' "$proof/control")
    [ -n "$baseline_version" ] || exit 1
    "$OPKG" status keen-pbr > "$proof/installed" || exit 1
    grep -Fqx "Version: $baseline_version" "$proof/installed" || exit 1
    grep -q '^Status:.* installed$' "$proof/installed" || exit 1
    # Only package-owned regular files/directories are accepted. No archive
    # symlink or traversal can redirect extraction or the installed comparison.
    tar -xzOf "$PENDING_BASELINE_IPK" ./data.tar.gz > "$proof/data.tgz" || exit 1
    tar -tzf "$proof/data.tgz" > "$proof/members" || exit 1
    while IFS= read -r member; do
        case "$member" in .|./|./opt|./opt/|opt|opt/|./opt/*|opt/*) ;; *) exit 1 ;; esac
        case "/${member#./}/" in *'/../'*|*'/./'*) exit 1 ;; esac
    done < "$proof/members"
    tar -tvzf "$proof/data.tgz" > "$proof/types" || exit 1
    awk 'substr($0,1,1) != "-" && substr($0,1,1) != "d" {bad=1} END {exit bad}' "$proof/types" || exit 1
    mkdir "$proof/payload" || exit 1
    tar -xzf "$proof/data.tgz" -C "$proof/payload" || exit 1
    [ -s "$proof/payload/opt/usr/bin/keen-pbr" ] &&
        [ -s "$proof/payload/opt/usr/bin/transport-manager" ] || exit 1
    find "$proof/payload" -type f > "$proof/files" || exit 1
    while IFS= read -r expected; do
        relative=${expected#"$proof/payload"}
        # The authenticated installer refreshes this guard before opkg. The
        # package's mutable conffiles belong to the user, not to this proof.
        [ "$relative" != /opt/etc/init.d/S00keen-pbr-rescue ] || continue
        grep -Fqx "$relative" "$proof/conffiles" && continue
        actual="$ROOT$relative"
        [ -f "$actual" ] && [ ! -L "$actual" ] &&
            cmp -s "$expected" "$actual" || exit 1
    done < "$proof/files"
)

prepare_explicit_update() {
    ensure_known_idle >/dev/null 2>&1 && return 0
    [ "$(pending_phase)" = candidate-staged ] &&
        installed_matches_pending_baseline && verify_runtime || {
        echo "Previous update did not finish and the installed baseline could not be verified; recovery files were retained." >&2
        return 3
    }
    # Only the old package was staged; it is still byte-for-byte installed and
    # running. Discard this failed attempt without opkg, stop or config restore.
    clear_package_unknown_after_recovery && clear_pending || return 1
    echo "Previous package is intact; retrying update without rolling back user settings." >&2
}

cleanup_pending_artifacts() {
    if [ -n "$ROOT" ] &&
       [ "${KEEN_PBR_RESCUE_TEST_FAIL_CLEANUP:-0}" = "1" ]; then
        return 1
    fi
    cleanup_status=0
    rm -f "$TRANSPORT_UPGRADE_STATE" \
        "$CANDIDATE_IPK" "${CANDIDATE_IPK}.sha256" \
        "$PENDING_BASELINE_IPK" "${PENDING_BASELINE_IPK}.sha256" \
        "$PENDING_TARGET_IPK" "${PENDING_TARGET_IPK}.sha256" ||
        cleanup_status=1
    rm -rf "$PRE_UPDATE_CONFIG" "$PENDING_BASELINE_CONFIG" \
        "$PENDING_TARGET_CONFIG" || cleanup_status=1
    for artifact in \
        "$TRANSPORT_UPGRADE_STATE" \
        "$CANDIDATE_IPK" "${CANDIDATE_IPK}.sha256" \
        "$PENDING_BASELINE_IPK" "${PENDING_BASELINE_IPK}.sha256" \
        "$PENDING_TARGET_IPK" "${PENDING_TARGET_IPK}.sha256" \
        "$PRE_UPDATE_CONFIG" "$PENDING_BASELINE_CONFIG" \
        "$PENDING_TARGET_CONFIG"
    do
        [ ! -e "$artifact" ] && [ ! -L "$artifact" ] || cleanup_status=1
    done
    return "$cleanup_status"
}

clear_pending() {
    # Removing and durably syncing PENDING is the transaction commit point.
    # Recovery payloads must remain available until after that point; otherwise
    # a crash can leave PENDING behind without the bytes needed to recover.
    rm -f "$PENDING_FILE" || return 1
    if ! sync; then
        mark_unknown \
            "rescue transaction commit could not be made durable" ||
            true
        return 1
    fi

    # Everything below is post-commit garbage collection. Failure can waste
    # disk space, but must not turn a completed transaction back into PENDING
    # or UNKNOWN. The next stage operation starts with the same idempotent GC.
    if ! cleanup_pending_artifacts; then
        echo "WARNING: rescue transaction committed, but stale recovery artifacts could not be removed" >&2
        return 0
    fi
    if ! sync; then
        echo "WARNING: rescue transaction committed, but recovery artifact cleanup durability was not confirmed" >&2
    fi
    return 0
}

LOCK_OWNER_PID=${KEEN_PBR_UPDATE_LOCK_PID:-}
LOCK_TOKEN=${KEEN_PBR_UPDATE_LOCK_TOKEN:-}
LOCK_OWNED=0
RUN_FILE_OWNED=0

acquire_update_lock() {
    [ -x "$LOCK_HELPER" ] || {
        echo "Update lock helper is missing or not executable: $LOCK_HELPER" >&2
        return 1
    }
    if [ -n "$LOCK_OWNER_PID" ] || [ -n "$LOCK_TOKEN" ]; then
        [ -n "$LOCK_OWNER_PID" ] && [ -n "$LOCK_TOKEN" ] &&
            "$LOCK_HELPER" held "$LOCK_OWNER_PID" "$LOCK_TOKEN" ||
            return 1
        return 0
    fi
    LOCK_OWNER_PID=$$
    LOCK_TOKEN=$("$LOCK_HELPER" acquire "$LOCK_OWNER_PID") || return $?
    LOCK_OWNED=1
    export KEEN_PBR_UPDATE_LOCK_PID="$LOCK_OWNER_PID"
    export KEEN_PBR_UPDATE_LOCK_TOKEN="$LOCK_TOKEN"
}

release_update_lock() {
    [ "$LOCK_OWNED" -eq 1 ] || return 0
    "$LOCK_HELPER" release "$LOCK_OWNER_PID" "$LOCK_TOKEN" || return 1
    LOCK_OWNED=0
}

cleanup_process() {
    status=$?
    [ "$RUN_FILE_OWNED" -eq 0 ] || rm -f "$RUN_FILE"
    release_update_lock || true
    trap - EXIT INT TERM
    exit "$status"
}

configured_api_health() {
    # Rescue can run an older restored binary, so do not depend on a new CLI
    # command. Select only the top-level api object and its direct settings
    # member; DNS listeners and braces/quotes in JSON strings are unrelated.
    awk '
    function string_done() {
        if (object[depth] && need_key[depth]) {
            key[depth] = token
            need_key[depth] = 0
            # nlohmann uses the last duplicate member, including null.
            if (depth == 1 && token == "api") {
                listen = ""
                enabled = 0
                api_depth = 0
            } else if (api_depth && depth == api_depth && token == "listen") {
                listen = ""
            } else if (api_depth && depth == api_depth && token == "enabled") {
                enabled = 0
            }
        } else if (api_depth && depth == api_depth && key[depth] == "listen") {
            listen = token
        }
    }
    {
        for (i = 1; i <= length($0); i++) {
            ch = substr($0, i, 1)
            if (in_comment) {
                if (ch == "*" && substr($0, i + 1, 1) == "/") {
                    in_comment = 0
                    i++
                }
                continue
            }
            if (in_string) {
                if (unicode_left) {
                    unicode = unicode * 16 + index("0123456789abcdef", tolower(ch)) - 1
                    if (--unicode_left == 0) {
                        # The selected keys and port are ASCII. Non-ASCII
                        # host characters cannot affect the trailing port.
                        token = token sprintf("%c", unicode < 128 ? unicode : 63)
                    }
                } else if (escaped) {
                    escaped = 0
                    if (ch == "u") { unicode_left = 4; unicode = 0 }
                    else if (ch == "n") token = token "\n"
                    else if (ch == "r") token = token "\r"
                    else if (ch == "t") token = token "\t"
                    else if (ch == "b") token = token sprintf("%c", 8)
                    else if (ch == "f") token = token sprintf("%c", 12)
                    else token = token ch
                } else if (ch == "\\") escaped = 1
                else if (ch == "\"") { in_string = 0; string_done() }
                else token = token ch
                continue
            }
            # parse_config also permits JSON comments.
            if (ch == "/") {
                next_ch = substr($0, i + 1, 1)
                if (next_ch == "/") break
                if (next_ch == "*") { in_comment = 1; i++; continue }
            }
            if (api_depth && depth == api_depth && key[depth] == "enabled" &&
                ch == "t" && substr($0, i, 4) == "true") enabled = 1
            if (ch == "\"") { in_string = 1; token = "" }
            else if (ch == "{" || ch == "[") {
                selected_api = depth == 1 && key[depth] == "api"
                depth++
                object[depth] = ch == "{"
                need_key[depth] = object[depth]
                key[depth] = ""
                if (selected_api) {
                    listen = ""
                    api_depth = object[depth] ? depth : 0
                }
            } else if (ch == "}" || ch == "]") {
                if (depth == api_depth) api_depth = 0
                delete object[depth]
                delete need_key[depth]
                delete key[depth]
                depth--
            } else if (ch == "," && object[depth]) {
                need_key[depth] = 1
                key[depth] = ""
            }
        }
    }
    END { printf "%d|%s\n", enabled, listen }
    ' "$CONFIG_DIR/config.json" 2>/dev/null
}

verify_runtime() {
    attempts=0
    stable=0
    auth_body_file="$RESCUE_DIR/.auth-status.$$"
    api_settings=$(configured_api_health)
    api_enabled=${api_settings%%|*}
    listen=${api_settings#*|}
    api_port=${listen##*:}
    case "$api_port" in
        ''|*[!0-9]*) api_port=12121 ;;
    esac
    health_url="http://127.0.0.1:${api_port}/api/auth/status"
    while [ "$attempts" -lt 15 ]; do
        if "$KEEN_PBR_INIT" check >/dev/null 2>&1 &&
           "$TRANSPORT_INIT" check >/dev/null 2>&1; then
            # API is optional even in a full package. With it disabled, the
            # same three stable service observations are the health contract.
            if [ "$api_enabled" = 0 ]; then
                stable=$((stable + 1))
                [ "$stable" -lt 3 ] || return 0
                attempts=$((attempts + 1))
                sleep 2
                continue
            fi
            http_code=""
            rm -f "$auth_body_file"
            if [ -x "$OPT_CURL" ]; then
                http_code=$("$OPT_CURL" -sS -o "$auth_body_file" \
                    -w '%{http_code}' --connect-timeout 2 \
                    --max-time 4 \
                    "$health_url" 2>/dev/null || true)
            elif command -v curl >/dev/null 2>&1; then
                http_code=$(curl -sS -o "$auth_body_file" \
                    -w '%{http_code}' --connect-timeout 2 \
                    --max-time 4 \
                    "$health_url" 2>/dev/null || true)
            elif [ -x "$OPT_WGET" ]; then
                "$OPT_WGET" -q -T 4 -O "$auth_body_file" \
                    "$health_url" 2>/dev/null &&
                    http_code=200
            elif command -v wget >/dev/null 2>&1; then
                wget -q -T 4 -O "$auth_body_file" \
                    "$health_url" 2>/dev/null &&
                    http_code=200
            fi
            auth_body=
            [ ! -f "$auth_body_file" ] ||
                auth_body=$(cat "$auth_body_file" 2>/dev/null || true)
            rm -f "$auth_body_file"
            case "$auth_body" in
                *auth_misconfigured*) auth_healthy=0 ;;
                *'"enabled"'*)
                    case "$auth_body" in
                        *'"authenticated"'*) auth_healthy=1 ;;
                        *) auth_healthy=0 ;;
                    esac
                    ;;
                *) auth_healthy=0 ;;
            esac
            if [ "$http_code" = "200" ] && [ "$auth_healthy" -eq 1 ]; then
                stable=$((stable + 1))
                [ "$stable" -lt 3 ] || return 0
            else
                stable=0
            fi
        else
            stable=0
        fi
        attempts=$((attempts + 1))
        sleep 2
    done
    rm -f "$auth_body_file"
    return 1
}

managed_runtime_absent() {
    local cmdline
    [ -d "${ROOT}/proc" ] || return 1
    for cmdline in "${ROOT}"/proc/[0-9]*/cmdline; do
        [ -r "$cmdline" ] || continue
        # Entware can start an executable through an ELF loader. Do not
        # confuse a shell merely inspecting a filename with a running daemon.
        if tr '\000' '\n' < "$cmdline" 2>/dev/null | awk '
            function base(v,a,n) {n=split(v,a,"/"); return a[n]}
            function managed(v) {return v=="keen-pbr" || v=="transport-manager"}
            NR==1 {
                b=base($0); if (managed(b)) found=1
                loader=(b ~ /^ld-linux/ || b ~ /^ld-musl/ || b ~ /^ld-[0-9]/ || b=="ld.so")
                next
            }
            loader && !program {
                if (skip) {skip=0; next}
                if ($0=="--library-path" || $0=="--preload" || $0=="--audit" || $0=="--inhibit-rpath" || $0=="--argv0" || $0=="--glibc-hwcaps-mask" || $0=="--glibc-hwcaps-prepend") {skip=1; next}
                if ($0 ~ /^-/) next
                program=1; if (managed(base($0))) found=1
            }
            END {exit !found}
        '; then
            echo "Cannot restore package while a managed daemon is still running ($cmdline)." >&2
            return 1
        fi
    done
}

stop_runtime() {
    local init missing=0
    for init in "$KEEN_PBR_INIT" "$TRANSPORT_INIT"; do
        if [ -x "$init" ]; then
            if ! "$init" stop >/dev/null 2>&1; then
                "$init" check >/dev/null 2>&1 && return 1
            fi
        elif [ -e "$init" ] || [ -L "$init" ]; then
            return 1
        else
            # opkg --force-reinstall can remove the old init scripts and then
            # fail to install the new package. Their absence must not prevent
            # reinstallation of the retained baseline after the old daemons
            # have already stopped.
            missing=1
        fi
    done
    [ "$missing" -eq 0 ] || managed_runtime_absent
}

restart_runtime() {
    "$TRANSPORT_INIT" restart >/dev/null 2>&1 || return 1
    "$KEEN_PBR_INIT" restart >/dev/null 2>&1 || return 1
}

rescue_opkg_install() {
    archive=$1
    valid_ipk_file "$archive" || return 2
    PKG_UPGRADE=1 \
        KEEN_PBR_REPLACE_DNSMASQ_DEFAULTS=N \
        "$OPKG" --force-reinstall --tmp-dir "${TMPDIR:-/tmp}" install "$archive"
}

opkg_install_archive() {
    local helper="${ROOT}/opt/usr/lib/keen-pbr/nfqws-observer-update.sh"
    # Load before opkg: downgrading to a pre-hook IPK removes this file.
    if [ -f "$helper" ] && [ ! -L "$helper" ]; then
        . "$helper" || return 1
        kpbr_observer_replace "$ROOT" rescue_opkg_install "$1"
    else
        rescue_opkg_install "$1"
    fi
}

INSTALL_COMPENSATED=0
install_archive() {
    archive=$1
    config_snapshot=$2
    compensation_archive=${3:-}
    compensation_snapshot=${4:-}
    INSTALL_COMPENSATED=0

    valid_ipk_file "$archive" || return 2
    validate_snapshot "$config_snapshot" || return 2
    if [ -n "$compensation_archive" ] || [ -n "$compensation_snapshot" ]; then
        valid_ipk_file "$compensation_archive" &&
            validate_snapshot "$compensation_snapshot" ||
            return 2
    fi

    # postinst starts both services while PENDING deliberately protects this
    # transaction. Let only descendants of this locked rescue operation bypass
    # the boot guard, otherwise postinst would recursively invoke recovery.
    export KEEN_PBR_RESCUE_TRANSACTION=1

    # The target snapshot must be live before opkg invokes the target package's
    # postinst. Otherwise an older daemon can be started with a newer schema.
    if stop_runtime &&
       restore_config "$config_snapshot" &&
       opkg_install_archive "$archive" &&
       restore_config "$config_snapshot" &&
       restart_runtime &&
       verify_runtime; then
        return 0
    fi

    echo "Target package did not become healthy; attempting compensation" >&2
    if [ -n "$compensation_archive" ]; then
        if stop_runtime &&
           restore_config "$compensation_snapshot" &&
           opkg_install_archive "$compensation_archive" &&
           restore_config "$compensation_snapshot" &&
           restart_runtime &&
           verify_runtime; then
            INSTALL_COMPENSATED=1
            return 1
        fi
    elif [ -n "$compensation_snapshot" ]; then
        restore_config "$compensation_snapshot" >/dev/null 2>&1 || true
        restart_runtime >/dev/null 2>&1 || true
    fi

    mark_unknown "package install or runtime verification failed and compensation was not verified"
    return 1
}

capture_candidate_transport_state() {
    local capture_dir capture_status=0
    # This runs before opkg/prerm stops anything. Use the already authenticated
    # candidate's static binary so the old installed manager needs no new CLI
    # or API. Extraction mirrors the installer's existing gzip IPK bootstrap.
    [ -x "${ROOT}/opt/usr/bin/transport-manager" ] &&
        [ -f "$CONFIG_DIR/transports.json" ] || return 0
    "$TRANSPORT_INIT" check >/dev/null 2>&1 || return 0
    capture_dir=$(mktemp -d "${TMPDIR:-${ROOT}/tmp}/kpbr-transport-upgrade.XXXXXX") || return 1
    chmod 0700 "$capture_dir" || return 1
    if tar -xzOf "$CANDIDATE_IPK" ./data.tar.gz > "$capture_dir/data.tar.gz" &&
       tar -xzOf "$capture_dir/data.tar.gz" ./opt/usr/bin/transport-manager \
           > "$capture_dir/transport-manager" &&
       chmod 0700 "$capture_dir/transport-manager"; then
        "$capture_dir/transport-manager" -config "$CONFIG_DIR/transports.json" \
            -capture-upgrade-state "$TRANSPORT_UPGRADE_STATE" || capture_status=1
    else
        capture_status=1
    fi
    rm -f "$capture_dir/data.tar.gz" "$capture_dir/transport-manager"
    rmdir "$capture_dir" 2>/dev/null || true
    if [ "$capture_status" -ne 0 ]; then
        echo "Cannot preserve VPN state; package upgrade stopped before services were stopped." >&2
    fi
    return "$capture_status"
}

stage_candidate() {
    source_ipk=$1
    ensure_known_idle || return 3
    valid_ipk_payload "$source_ipk" || {
        echo "Candidate IPK is missing, empty, or a symlink: $source_ipk" >&2
        return 2
    }

    cleanup_pending_artifacts || return 1
    import_file_from "$source_ipk" "$CANDIDATE_IPK" || return 1
    snapshot_config "$PRE_UPDATE_CONFIG" || {
        rm -f "$CANDIDATE_IPK" "${CANDIDATE_IPK}.sha256"
        return 1
    }
    if valid_ipk_file "$CURRENT_IPK"; then
        replace_file_from "$CURRENT_IPK" "$PENDING_BASELINE_IPK" || {
            cleanup_pending_artifacts
            return 1
        }
    elif valid_ipk_payload "$CURRENT_IPK"; then
        # One-time migration from releases predating at-rest hash sidecars.
        import_file_from "$CURRENT_IPK" "$PENDING_BASELINE_IPK" || {
            cleanup_pending_artifacts
            return 1
        }
    elif [ -e "$CURRENT_IPK" ] || [ -L "$CURRENT_IPK" ] ||
         [ -e "${CURRENT_IPK}.sha256" ] ||
         [ -L "${CURRENT_IPK}.sha256" ]; then
        cleanup_pending_artifacts
        echo "Current rescue IPK is incomplete or corrupted" >&2
        return 2
    fi
    capture_candidate_transport_state || {
        cleanup_pending_artifacts
        return 1
    }
    write_pending candidate-staged || {
        pending_status=$?
        [ "$pending_status" -eq 74 ] ||
            cleanup_pending_artifacts
        return 1
    }
    sync
}

promote_candidate() {
    phase=$(pending_phase) || return 2
    [ "$phase" = "candidate-staged" ] || return 2
    valid_ipk_file "$CANDIDATE_IPK" &&
        validate_snapshot "$PRE_UPDATE_CONFIG" ||
        return 2
    write_pending candidate-promoting || return 1

    if valid_ipk_file "$PENDING_BASELINE_IPK"; then
        replace_file_from "$PENDING_BASELINE_IPK" "$PREVIOUS_IPK" &&
            copy_snapshot "$PRE_UPDATE_CONFIG" "$PREVIOUS_CONFIG" ||
            return 1
    elif [ -e "$PENDING_BASELINE_IPK" ] ||
         [ -L "$PENDING_BASELINE_IPK" ] ||
         [ -e "${PENDING_BASELINE_IPK}.sha256" ] ||
         [ -L "${PENDING_BASELINE_IPK}.sha256" ]; then
        return 2
    else
        rm -f "$PREVIOUS_IPK" "${PREVIOUS_IPK}.sha256" || return 1
        rm -rf "$PREVIOUS_CONFIG" || return 1
    fi
    replace_file_from "$CANDIDATE_IPK" "$CURRENT_IPK" || return 1
    sync
    clear_pending
}

rollback_candidate() {
    phase=$(pending_phase) || return 2
    case "$phase" in
        candidate-staged|candidate-promoting) ;;
        *) return 2 ;;
    esac
    valid_ipk_file "$PENDING_BASELINE_IPK" &&
        validate_snapshot "$PRE_UPDATE_CONFIG" || {
            mark_unknown "candidate rollback has no verified baseline"
            return 2
        }

    if ! install_archive "$PENDING_BASELINE_IPK" "$PRE_UPDATE_CONFIG"; then
        return 1
    fi
    replace_file_from "$PENDING_BASELINE_IPK" "$CURRENT_IPK" || {
        mark_unknown "candidate rollback restored runtime but not package metadata"
        return 1
    }
    if [ "$phase" = "candidate-promoting" ]; then
        # Promotion may have replaced only one half of the previous pair.
        # Sacrifice the older history instead of advertising a mismatched pair.
        rm -f "$PREVIOUS_IPK" "${PREVIOUS_IPK}.sha256" || return 1
        rm -rf "$PREVIOUS_CONFIG" || return 1
    fi
    sync
    clear_pending
}

can_rollback_previous() {
    ensure_known_idle || return 3
    valid_ipk_file "$CURRENT_IPK" && valid_ipk_file "$PREVIOUS_IPK" ||
        return 2
    validate_snapshot "$PREVIOUS_CONFIG" || return 2
}

rollback_previous() {
    can_rollback_previous || return $?
    # A completed direct opkg upgrade can leave an inert handoff. An explicit
    # rollback selects another config snapshot, not that old runtime intent.
    rm -f "$TRANSPORT_UPGRADE_STATE" || return 1
    replace_file_from "$CURRENT_IPK" "$PENDING_BASELINE_IPK" || return 1
    snapshot_config "$PENDING_BASELINE_CONFIG" || {
        cleanup_pending_artifacts
        return 1
    }
    replace_file_from "$PREVIOUS_IPK" "$PENDING_TARGET_IPK" || {
        cleanup_pending_artifacts
        return 1
    }
    copy_snapshot "$PREVIOUS_CONFIG" "$PENDING_TARGET_CONFIG" || {
        cleanup_pending_artifacts
        return 1
    }
    write_pending rollback-previous || {
        pending_status=$?
        [ "$pending_status" -eq 74 ] ||
            cleanup_pending_artifacts
        return 1
    }
    sync

    printf '%s\n' "$$" > "$RUN_FILE" || return 1
    chmod 0600 "$RUN_FILE" || return 1
    RUN_FILE_OWNED=1
    : > "$LOG_FILE" || return 1
    chmod 0600 "$LOG_FILE" || return 1
    exec >>"$LOG_FILE" 2>&1
    write_state rollback 10 "Восстанавливаю предыдущий пакет" null true ||
        true
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Starting package rollback"
    # The lock and PID already exist, so the API can acknowledge the request
    # before this daemon is stopped by opkg.
    sleep 1

    if ! install_archive \
        "$PENDING_TARGET_IPK" "$PENDING_TARGET_CONFIG" \
        "$PENDING_BASELINE_IPK" "$PENDING_BASELINE_CONFIG"; then
        if [ "$INSTALL_COMPENSATED" -eq 1 ]; then
            clear_pending || true
            write_state failed 100 \
                "Откат не выполнен; текущий пакет восстановлен" false false ||
                true
        else
            write_state unknown 100 \
                "Откат не завершён; требуется ручное восстановление" false false ||
                true
        fi
        echo "Package rollback failed" >&2
        return 1
    fi

    write_pending rollback-swapping || {
        mark_unknown "runtime rollback succeeded but metadata swap could not start"
        return 1
    }
    replace_file_from "$PENDING_TARGET_IPK" "$CURRENT_IPK" &&
        replace_file_from "$PENDING_BASELINE_IPK" "$PREVIOUS_IPK" &&
        copy_snapshot "$PENDING_BASELINE_CONFIG" "$PREVIOUS_CONFIG" || {
            mark_unknown "runtime rollback succeeded but package metadata swap failed"
            return 1
        }
    sync
    clear_pending || {
        mark_unknown "package rollback completed but pending state could not be cleared"
        return 1
    }
    write_state completed 100 "Предыдущий пакет восстановлен" true false ||
        true
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Package rollback completed"
}

recover_pending() {
    phase=$(pending_phase) || return 2
    case "$phase" in
        candidate-staged|candidate-promoting)
            rollback_candidate
            ;;
        rollback-previous|rollback-swapping)
            valid_ipk_file "$PENDING_BASELINE_IPK" &&
                validate_snapshot "$PENDING_BASELINE_CONFIG" &&
                valid_ipk_file "$PENDING_TARGET_IPK" &&
                validate_snapshot "$PENDING_TARGET_CONFIG" || {
                    mark_unknown "interrupted package rollback has incomplete recovery artifacts"
                    return 2
                }
            if ! install_archive \
                "$PENDING_BASELINE_IPK" "$PENDING_BASELINE_CONFIG"; then
                return 1
            fi
            replace_file_from "$PENDING_BASELINE_IPK" "$CURRENT_IPK" &&
                replace_file_from "$PENDING_TARGET_IPK" "$PREVIOUS_IPK" &&
                copy_snapshot "$PENDING_TARGET_CONFIG" "$PREVIOUS_CONFIG" || {
                    mark_unknown "runtime recovered but rescue metadata could not be restored"
                    return 1
                }
            sync
            clear_pending
            ;;
        *)
            return 2
            ;;
    esac
}

clear_package_unknown_after_recovery() {
    [ ! -L "$UNKNOWN_FILE" ] || return 1
    [ -e "$UNKNOWN_FILE" ] || return 0
    [ -f "$UNKNOWN_FILE" ] || return 1
    rm -f "$UNKNOWN_FILE" || return 1
    if ! sync; then
        mark_unknown \
            "package recovery completed but UNKNOWN removal durability could not be confirmed" ||
            true
        return 1
    fi
}

recover_pending_explicit() {
    local recovery_status=0
    KEEN_PBR_PACKAGE_UNKNOWN_RECOVERY=recover-pending-v1
    export KEEN_PBR_PACKAGE_UNKNOWN_RECOVERY

    recover_pending || recovery_status=$?
    if [ "$recovery_status" -eq 0 ]; then
        clear_package_unknown_after_recovery || recovery_status=$?
    fi

    unset KEEN_PBR_PACKAGE_UNKNOWN_RECOVERY
    return "$recovery_status"
}

recover_startup() {
    [ ! -e "$UNKNOWN_FILE" ] && [ ! -L "$UNKNOWN_FILE" ] || return 3
    if [ ! -e "$PENDING_FILE" ] && [ ! -L "$PENDING_FILE" ]; then
        return 0
    fi
    if ! recover_pending; then
        if [ ! -e "$UNKNOWN_FILE" ] && [ ! -L "$UNKNOWN_FILE" ]; then
            mark_unknown "automatic startup recovery failed" || true
        fi
        return 1
    fi
    ensure_known_idle
}

status_json() {
    pending=false
    unknown=false
    [ ! -e "$PENDING_FILE" ] || pending=true
    [ ! -e "$UNKNOWN_FILE" ] || unknown=true
    ready=false
    valid_ipk_file "$CURRENT_IPK" && [ "$unknown" = false ] &&
        [ "$pending" = false ] && ready=true
    rollback_available=false
    if [ "$unknown" = false ] && [ "$pending" = false ] &&
       valid_ipk_file "$PREVIOUS_IPK" &&
       validate_snapshot "$PREVIOUS_CONFIG"; then
        rollback_available=true
    fi
    printf '{"ready":%s,"rollback_available":%s,"pending":%s,"unknown":%s}\n' \
        "$ready" "$rollback_available" "$pending" "$unknown"
}

command=${1:-}
case "$command" in
    status|can-rollback-previous|space-protocol)
        if [ "$command" = space-protocol ]; then
            [ "$#" -eq 1 ] || exit 2
            printf '1\n'
        elif [ "$command" = status ]; then
            [ "$#" -eq 1 ] || exit 2
            status_json
        else
            [ "$#" -eq 1 ] || exit 2
            can_rollback_previous
        fi
        exit $?
        ;;
    *)
        acquire_update_lock || {
            echo "Another keen-pbr update or rollback is active" >&2
            exit 75
        }
        trap cleanup_process EXIT
        trap 'exit 130' INT TERM
        ;;
esac

case "$command" in
    prepare-update)
        [ "$#" -eq 1 ] || exit 2
        prepare_explicit_update
        ;;
    stage-checked)
        [ "$#" -eq 2 ] || exit 2
        stage_checked_candidate "$2"
        ;;
    check-install-space)
        [ "$#" -eq 1 ] || exit 2
        prepare_update_space "$CANDIDATE_IPK" 1
        ;;
    stage)
        [ "$#" -eq 2 ] || exit 2
        stage_candidate "$2"
        ;;
    verify)
        [ "$#" -eq 1 ] || exit 2
        verify_runtime
        ;;
    promote)
        [ "$#" -eq 1 ] || exit 2
        promote_candidate
        ;;
    rollback-candidate)
        [ "$#" -eq 1 ] || exit 2
        rollback_candidate
        ;;
    rollback-previous)
        [ "$#" -eq 1 ] || exit 2
        rollback_previous
        ;;
    recover-startup)
        [ "$#" -eq 1 ] || exit 2
        recover_startup
        ;;
    recover-pending)
        [ "$#" -eq 1 ] || exit 2
        recover_pending_explicit
        ;;
    *)
        echo "Usage: $0 {prepare-update|stage-checked IPK|check-install-space|stage IPK|verify|promote|rollback-candidate|rollback-previous|recover-startup|recover-pending|can-rollback-previous|status}" >&2
        exit 2
        ;;
esac
