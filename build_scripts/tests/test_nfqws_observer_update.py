"""Exercise package and rescue reloads with a private procfs and init stub."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

FILES = Path(__file__).resolve().parents[2] / "packages/keenetic/keen-pbr/files"
LIB = FILES / "opt/usr/lib/keen-pbr"
SHARE = FILES / "opt/usr/share/keen-pbr"
REPORTER = "opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua"
STOCK = SHARE / "nfqws-strategies"
MAX = "1.5.2 03 max"
BALANCED = "1.5.2 02 balanced"
ENGINE = r"""#!/bin/sh
set -eu
test "$1" = --dry-run || exit 1
case "$*" in *--writable=*) exit 1 ;; esac
case "$*" in *--qnum=300*--lua-init=*--filter-tcp=*--hostlist-auto=*) ;; *) exit 1 ;; esac
echo checked >> checks
test "$FAULT" != dry
"""
INIT = r"""#!/bin/sh
set -eu
echo "$1" >> calls
pid=$(cat opt/var/run/nfqws2.pid || echo 20)
if [ "$pid" = 10 ] && [ "$FAULT" = start ]; then
    rm opt/var/run/nfqws2.pid
    exit 1
fi
pid=$((pid + 1))
echo "$pid" > opt/var/run/nfqws2.pid
mkdir -p "proc/$pid"
echo nfqws2 > "proc/$pid/comm"
echo "$pid (nfqws2) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 99" > "proc/$pid/stat"
printf 'nfqws2\0--qnum=300\0--lua-init=@/%s\0' "$LIVE" > "proc/$pid/cmdline"
echo '300 1 0' > proc/net/netfilter/nfnetlink_queue
stamp=$(date +%s)
gen=$pid-99
second=$stamp
if [ "$pid" = 11 ]; then
    case "$FAULT" in
        queue) echo '301 1 0' > proc/net/netfilter/nfnetlink_queue ;;
        stale) stamp=1111111111; second=$stamp ;;
        generation) gen=10-99 ;;
        mismatch) second=$((stamp - 1)) ;;
        missing) exit 0 ;;
    esac
fi
echo "$gen $stamp 0" > var/run/keen-pbr-nfqws/cdn-v1
echo "$gen $second" > var/run/keen-pbr-nfqws/video-history-v1
"""
DRIVER = r"""
set -eu
. "$HELPER"
sleep() { :; }
pidof() { return 1; }
replace() {
    echo replace >> attempts
    if [ "$FAULT" = opkg ]; then return 7; fi
    cp new "$LIVE"
}
nested() { kpbr_observer_replace "$PWD" replace; }
kpbr_observer_replace "$PWD" "$1"
"""


@unittest.skipUnless(os.name == "posix", "target is a POSIX shell")
class ObserverUpdate(unittest.TestCase):
    def exercise(self, fault="", calls="restart", status=0, nested=False, profile=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in ("opt/var/run", "proc/net/netfilter", "opt/etc/init.d",
                         "var/run/keen-pbr-nfqws", "opt/var/lib/keen-pbr", "opt/etc/nfqws2"):
                (root / path).mkdir(parents=True)
            config = root / "opt/etc/nfqws2/nfqws2.conf"
            strategy = (SHARE / "nfqws-strategies/1.5.2 ver8 max aggressive/nfqws2.conf").read_bytes()
            helper = LIB / "nfqws-observer-update.sh"
            if profile:
                template = STOCK / profile / "nfqws2.conf"
                packaged = root / template.relative_to(FILES)
                packaged.parent.mkdir(parents=True)
                target = template.read_bytes()
                packaged.write_bytes(target)
                engine = root / "opt/usr/bin/nfqws2"
                engine.parent.mkdir(parents=True)
                engine.write_text(ENGINE)
                engine.chmod(0o755)
                saved = root / "opt/etc/keen-pbr/nfqws-strategies"
                (saved / ".deleted").mkdir(parents=True)
                # Exercise a previous known revision even in a shallow checkout.
                old = b"# fixture: preceding release\n" + target
                digest = hashlib.sha256(old).hexdigest()
                source = helper.read_text().replace('case "$1" in',
                    f'case "$1" in\n        {digest}) echo "{profile}" ;;', 1)
                helper = root / "helper.sh"
                helper.write_text(source)
                def wan(data):
                    return (data.replace(b'"eth3"', b'"ppp0 eth2.10"')
                                .replace(b"IPV6_ENABLED=0", b"IPV6_ENABLED=1")
                                .replace(b"CONFIG_VERSION=1", b"CONFIG_VERSION=42"))
                strategy = wan(target if fault == "current" else old)
                if fault == "edited":
                    strategy += b"touch not-allowed\n"
                if fault == "override":
                    (saved / (profile + ".conf")).write_bytes(b"custom")
                if fault == "deleted":
                    (saved / ".deleted" / profile).touch()
                if fault == "tampered":
                    packaged.write_bytes(target + b"touch not-allowed\n")
                if fault == "pending":
                    (root / "var/run/keen-pbr-nfqws-pending").write_text("- 10-99 ")
                snapshot = saved / ("before-edit-" + hashlib.sha256(strategy).hexdigest()[:16] + ".conf")
                if fault == "collision":
                    snapshot.write_bytes(b"unrelated user file")
            config.write_bytes(strategy)
            init = root / "opt/etc/init.d/S51nfqws2"
            init.write_text(INIT)
            init.chmod(0o755)
            env = dict(os.environ, LIVE=REPORTER, FAULT=fault, HELPER=str(helper))
            pidfile = root / "opt/var/run/nfqws2.pid"
            pidfile.write_text("9")
            subprocess.run([init, "start"], cwd=root, env=env, check=True)
            (root / "calls").write_text("")
            legacy = b"-- old observer\n"
            modern = (SHARE / "nfqws-lua/rotator-telemetry.lua").read_bytes()
            before = modern if fault in ("same", "downgrade") else legacy
            after = legacy if fault == "downgrade" else modern
            (root / REPORTER).write_bytes(before)
            (root / "new").write_bytes(after)
            if fault == "stopped":
                pidfile.unlink()
            if fault == "unrelated":
                (root / "proc/10/cmdline").write_bytes(b"nfqws2\0--qnum=300\0")
            shell = ["busybox", "ash"] if shutil.which("busybox") else ["/bin/sh"]
            run = subprocess.run([*shell, "-c", DRIVER, "runner", "nested" if nested else "replace"],
                                 cwd=root, env=env, capture_output=True, timeout=15)
            self.assertEqual(run.returncode, status, run.stderr)
            self.assertEqual((root / "attempts").read_text(), "replace\n")
            self.assertEqual((root / "calls").read_text().split(), calls.split(), fault)
            self.assertEqual((root / REPORTER).read_bytes(), before if status else after)
            changed = profile and fault in ("", "same")
            self.assertEqual(config.read_bytes(), wan(target) if changed else strategy)
            self.assertFalse((root / "not-allowed").exists())
            self.assertEqual(list(config.parent.glob("*.update.*")), [])
            if changed or (profile and fault in ("queue", "start")):
                self.assertEqual(snapshot.read_bytes(), strategy)
                self.assertEqual((root / "checks").read_text(), "checked\n")
            elif profile and fault == "collision":
                self.assertEqual(snapshot.read_bytes(), b"unrelated user file")
            elif profile:
                self.assertFalse(snapshot.exists())
            self.assertEqual(list((root / REPORTER).parent.glob("*.previous.*")), [])

    def test_reload_and_downgrade(self):
        self.exercise()
        self.exercise(nested=True)
        self.exercise("downgrade")

    def test_primary_upgrade_preserves_wan_and_saves_old_profile(self):
        for profile in (MAX, BALANCED, "1.5.2 01 safe"):
            self.exercise(profile=profile, nested=True)
            self.exercise("same", profile=profile)

    def test_preserve_other_profiles_and_declined_candidates(self):
        for fault in ("current", "edited", "override", "deleted", "tampered", "pending", "dry"):
            with self.subTest(fault=fault):
                self.exercise(fault, profile=MAX)
        for fault in ("stopped", "unrelated"):
            self.exercise(fault, "", profile=MAX)

    def test_profile_and_lua_recover_together(self):
        self.exercise("collision", "", 1, profile=MAX)
        self.exercise("start", "restart start", 1, profile=MAX)
        self.exercise("queue", "restart restart", 1, profile=MAX)

    def test_no_spurious_restart(self):
        for fault in ("same", "stopped", "unrelated"):
            with self.subTest(fault=fault):
                self.exercise(fault, "")
        self.exercise("opkg", "", 7)

    def test_failed_reload_restores_reporter(self):
        self.exercise("start", "restart start", 1)
        for fault in ("generation", "queue", "stale", "mismatch", "missing"):
            with self.subTest(fault=fault):
                self.exercise(fault, "restart restart", 1)
