#!/bin/sh
# Read-only, single-window sample of the service PID. BusyBox sh + awk.
# No client requests, process control, command lines or configuration reads.
set -eu
LC_ALL=C
export LC_ALL
proc_root=${KPBR_PERF_PROC_ROOT:-/proc}
seconds=${1:-10}
case "$seconds" in
    [1-9]|[1-5][0-9]|60) ;;
    *) echo "usage: sh measure-keenetic-runtime.sh [1..60] [pid]" >&2; exit 2 ;;
esac
pid=${2:-}
if [ -z "$pid" ]; then
    read -r pid < /opt/var/run/keen-pbr.pid
fi
case "$pid" in
    ''|0|*[!0-9]*) echo "invalid pid" >&2; exit 2 ;;
esac
base="$proc_root/$pid"
sample() {
    # /proc/pid/stat after removing pid and (comm): field 12 = utime,
    # 13 = stime and 20 = starttime. Fields in comm can contain spaces.
    awk '
        FILENAME == ARGV[1] && $1 == "cpu" {
            for (i=2; i<=9; i++) total += $i
        }
        FILENAME == ARGV[2] {
            sub(/^.*\) /, "")
            if (NF >= 20) { ticks = $12 + $13; started = $20 }
        }
        FILENAME == ARGV[3] && $1 == "Name:" { name = $2 }
        $1 == "VmRSS:" { rss = $2 }
        $1 == "VmHWM:" { peak = $2 }
        $1 == "read_bytes:" { reads = $2 }
        $1 == "write_bytes:" { writes = $2 }
        END {
            if (name != "keen-pbr" || total <= 0 || !length(started) || !length(rss)) exit 1
            printf "%s %.0f %.0f %s %s %s %s\n", started, total, ticks, rss,
                length(peak) ? peak : "NA", length(reads) ? reads : "NA",
                length(writes) ? writes : "NA"
        }
    ' "$proc_root/stat" "$base/stat" "$base/status" "$io_file"
}

io_file=/dev/null
if [ -r "$base/io" ]; then io_file="$base/io"; fi
first=$(sample) || { echo "service counters unavailable" >&2; exit 1; }
sleep "$seconds"
last=$(sample) || { echo "service no longer measurable" >&2; exit 1; }
awk -v first="$first" -v last="$last" -v seconds="$seconds" '
    function delta(x,y) {
        return x == "NA" || y == "NA" || y < x ? "NA" : sprintf("%.0f", y-x)
    }
    BEGIN {
        split(first, a); split(last, b)
        if (a[1] != b[1] || b[2] <= a[2] || b[3] < a[3]) exit 1
        printf "window_s=%d cpu_machine_pct=%.2f rss_start_kib=%s rss_end_kib=%s hwm_kib=%s read_bytes=%s write_bytes=%s\n",
            seconds, 100*(b[3]-a[3])/(b[2]-a[2]), a[4], b[4], b[5], delta(a[6], b[6]), delta(a[7], b[7])
    }
' || { echo "process changed or counters reset; discard sample" >&2; exit 1; }
