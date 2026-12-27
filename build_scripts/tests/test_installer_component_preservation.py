"""Run real installer functions against temporary binaries and fake opkg only."""

from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(os.environ.get("KPBR_TEST_INSTALLER", ROOT / "install.sh")).read_text()


def function(name, source=SOURCE):
    start = source.index(name + "() {\n")
    return source[start:source.index("\n}\n", start) + 3]


@unittest.skipUnless(shutil.which("busybox"), "BusyBox shell required")
class InstallerComponentPreservationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kpbr-installer-components-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.opt = self.root / "opt"
        self.work = self.root / "mykeenpbr-install.test"
        self.work.mkdir()
        for directory in ("bin", "lib", "etc/opkg", "etc/keen-pbr"):
            (self.opt / directory).mkdir(parents=True, exist_ok=True)
        self.binary = self.opt / "bin/sing-box"
        self.real = self.opt / "bin/sing-box.real"
        self.candidate = self.root / "candidate"
        self.feed = self.opt / "etc/opkg/nfqws2-keenetic.conf"
        self.old_feed = b"# custom feed\nsrc/gz nfqws2 https://example.test/custom\n"

    def executable(self, path, body):
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)

    def old_pair(self):
        self.executable(self.binary, 'exec "$0.real" "$@"')
        self.executable(self.real, "echo old-working-version")
        self.before = (self.binary.read_bytes(), self.real.read_bytes())

    def loader(self):
        self.executable(self.opt / "lib/ld-test.so", 'shift 2\nexport TEST_LOADER=1\nexec "$@"')

    def run_shell(self, names, tail, overrides=""):
        body = "\n".join(function(name) for name in names)
        body = body.replace("/opt/", str(self.opt) + "/")
        script = f"""set -eu
TMP_DIR='{self.work}'
FALLBACK_CLEANUP_OWNED=0
LOCK_OWNED=0
UPDATE_ONLY=0
PROJECT_REPOSITORY=blindtechnique/keen-pbr-sb
TRUSTED_RELEASE_REPOSITORY=$PROJECT_REPOSITORY
say() {{ :; }}
die() {{ printf '%s\\n' "$*" >&2; exit 1; }}
{body}
{overrides}
{tail}
"""
        return subprocess.run([shutil.which("busybox"), "sh", "-c", script],
                              capture_output=True, text=True, timeout=10)

    def publish(self, overrides=""):
        return self.run_shell(
            ("make_entware_sing_box_wrapper", "publish_sing_box_candidate"),
            f"publish_sing_box_candidate '{self.candidate}'", overrides)

    def assert_old_pair(self):
        self.assertEqual((self.binary.read_bytes(), self.real.read_bytes()), self.before)
        result = subprocess.run([str(self.binary), "version"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "old-working-version")
        self.assertEqual(list((self.opt / "bin").glob(".keen-pbr-sing-box.*")), [])

    def run_wget(self, updater, *, opt="", path="", openssl=True, wget_status=0, language="ru"):
        """Extract only the real download and error paths; all tools are local fixtures."""
        installed = self.opt / "bin/wget"
        fallback = self.root / "system-wget"
        for binary, variant in ((installed, opt), (fallback, path)):
            binary.unlink(missing_ok=True)
            if variant:
                self.executable(binary, f"""echo "${{0##*/}}:$*" >&3
case "$1" in
    --version)
        case '{variant}' in
            ssl) printf 'GNU Wget 1.24\\n+digest +https\\n+ipv6 +ssl/openssl\\n' ;;
            nossl) echo 'GNU Wget 1.24 -https -ssl https://example.invalid' ;;
            *) exit 1 ;;
        esac ;;
    --help)
        echo 'BusyBox: wget [URL]' >&2
        if [ '{variant}' = busyssl ]; then echo '[--no-check-certificate]' >&2; fi ;;
    *) exit {wget_status} ;;
esac
""")
        if updater:
            source = (ROOT / "packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/self-update.sh").read_text()
            names = ("select_https_wget", "fetch_url", "cleanup")
            setup = """finished=0 RUN_FILE_OWNED=0 WORK_DIR= LOCK_TOKEN= download_problem=
write_state() { echo "state:$3"; }
trap cleanup EXIT"""
            call = 'fetch_url "test path" https://example.invalid/file'
        else:
            source = SOURCE
            names = ("select_https_wget", "fetch", "say", "die")
            setup = "UPDATE_DOWNLOAD_OVERRIDE_PRESENT="
            call = 'fetch https://example.invalid/file "test path"'
        functions = "\n".join(function(name, source) for name in names).replace("/opt/", str(self.opt) + "/")
        script = f"""set -eu
unset KEEN_PBR_UPDATE_OUTBOUND
# Trace calls separately even when a feature probe suppresses stderr.
exec 3>&2
HTTPS_WGET= INSTALL_LANGUAGE={language}
command() {{
    case "$2" in
        wget) [ -x '{fallback}' ] && echo '{fallback}' ;;
        openssl) {'true' if openssl else 'false'} ;;
        *) return 1 ;;
    esac
}}
{functions}
{setup}
{call}
{call}
"""
        return subprocess.run([shutil.which("busybox"), "sh", "-c", script],
                              capture_output=True, text=True, timeout=5)

    def test_https_wget_prefers_entware_and_checks_the_actual_tool_once(self):
        for updater in (False, True):
            with self.subTest(updater=updater):
                result = self.run_wget(updater, opt="ssl", path="nossl")
                self.assertEqual(result.returncode, 0, result.stderr)
                timeout = 30 if updater else 60
                self.assertEqual(result.stderr.count("wget:--version"), 1)
                self.assertNotIn("system-wget", result.stderr)
                self.assertEqual(result.stderr.count(
                    f"wget:-T {timeout} -O test path https://example.invalid/file"), 2)
                self.assertNotIn("no-check-certificate", result.stderr)

    def test_https_wget_rejects_plain_http_before_download_and_surfaces_fix(self):
        for updater in (False, True):
            for opt, path, openssl in (("nossl", "", True), ("", "busy", True),
                                        ("nossl", "busyssl", False), ("", "", True)):
                with self.subTest(updater=updater, opt=opt, path=path, openssl=openssl):
                    result = self.run_wget(updater, opt=opt, path=path, openssl=openssl)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(":-T ", result.stderr)
                    self.assertIn("opkg install wget-ssl ca-certificates", result.stderr)
                    if updater:
                        self.assertIn("state:", result.stdout)
                        self.assertIn("wget-ssl", result.stdout)
        error = self.run_wget(False, path="nossl", language="en")
        self.assertIn("HTTPS-capable wget", error.stderr)

    def test_https_wget_path_fallback_and_busybox_openssl(self):
        for updater in (False, True):
            for path in ("ssl", "busyssl"):
                with self.subTest(updater=updater, path=path):
                    result = self.run_wget(updater, opt="nossl", path=path)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr.count("system-wget:-T "), 2)
                    self.assertNotIn("no-check-certificate", result.stderr)

    def test_https_wget_network_or_tls_failure_is_not_a_capability_error(self):
        for updater in (False, True):
            for code in (4, 5, 8):
                with self.subTest(updater=updater, code=code):
                    result = self.run_wget(updater, opt="ssl", path="ssl", wget_status=code)
                    self.assertEqual(result.returncode, code)
                    self.assertNotIn("wget-ssl", result.stdout + result.stderr)
                    self.assertNotIn("system-wget", result.stderr)
                    self.assertEqual(result.stderr.count("wget:-T "), 1)

    def test_download_curl_hides_progress_but_preserves_errors_and_exit_status(self):
        updater = (ROOT / "packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/self-update.sh").read_text()
        url = "https://example.invalid/release.ipk?fixture=1&version=2"
        destination = str(self.root / "download with spaces.ipk")
        captured_args = self.root / "curl-arguments"
        for source, name, max_time, arguments in (
            (SOURCE, "fetch", "180", f"'{url}' '{destination}'"),
            (updater, "fetch_url", "90", f"'{destination}' '{url}'"),
        ):
            for branch in ("path", "opt"):
                for exit_code in (0, 22, 7):
                    with self.subTest(function=name, branch=branch, exit_code=exit_code):
                        fake_curl = self.root / "fake-curl"
                        self.executable(fake_curl, f'''printf '%s\\n' "$@" > '{captured_args}'
if [ {exit_code} -ne 0 ]; then
    printf 'curl: ({exit_code}) fixture download failure\\n' >&2
fi
exit {exit_code}''')
                        opt_curl = self.opt / "bin/curl"
                        opt_curl.unlink(missing_ok=True)
                        if branch == "opt":
                            shutil.copy2(fake_curl, opt_curl)
                        body = function(name, source).replace("/opt/", str(self.opt) + "/")
                        # Control both discovery branches; the real host's
                        # curl/wget and network must never be used by this test.
                        script = f'''set -eu
command() {{ [ "$1" = -v ] && [ "$2" = curl ] && [ '{branch}' = path ]; }}
curl() {{ '{fake_curl}' "$@"; }}
die() {{ printf '%s\\n' "$*" >&2; exit 99; }}
{body}
{name} {arguments}
printf 'continued\\n'
'''
                        result = subprocess.run(
                            [shutil.which("busybox"), "sh", "-c", script],
                            capture_output=True, text=True, timeout=10)
                        self.assertEqual(result.returncode, exit_code, result.stderr)
                        self.assertEqual(captured_args.read_text().splitlines(), [
                            "-fsSL", "--connect-timeout", "15", "--max-time", max_time,
                            "--retry", "3", "-o", destination, url])
                        self.assertEqual(result.stdout, "continued\n" if exit_code == 0 else "")
                        self.assertEqual(result.stderr, "" if exit_code == 0 else
                                         f"curl: ({exit_code}) fixture download failure\n")

    def test_bad_candidate_preserves_working_binary_and_wrapper(self):
        self.old_pair()
        self.executable(self.candidate, "exit 1")
        self.assertNotEqual(self.publish().returncode, 0)
        self.assert_old_pair()

    def test_bad_candidate_with_loader_preserves_old_pair(self):
        self.old_pair()
        self.loader()
        self.executable(self.candidate, "exit 1")
        self.assertNotEqual(self.publish().returncode, 0)
        self.assert_old_pair()

    def test_full_install_function_preserves_core_after_downloaded_candidate_fails(self):
        self.old_pair()
        self.executable(self.candidate, "exit 1")
        archive = self.root / "sing-box-1.13.14-linux-arm64-musl.tar.gz"
        with tarfile.open(archive, "w:gz") as stream:
            stream.add(self.candidate, arcname="sing-box-1.13.14-linux-arm64-musl/sing-box")
        sums = self.root / "checksums.txt"
        sums.write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n")
        metadata = self.root / "release.json"
        metadata.write_text(json.dumps({"assets": [
            {"browser_download_url": "https://fixture/" + archive.name},
            {"browser_download_url": "https://fixture/sing-box-1.13.14-checksums.txt"},
        ]}))
        overrides = f"""SING_BOX_PINNED_VERSION=1.13.14
KEEN_ARCH=aarch64
GITHUB_API=https://fixture/api
fetch() {{
    case "$1" in
        *releases/tags*) cp '{metadata}' "$2";;
        *.tar.gz) cp '{archive}' "$2";;
        *checksums.txt) cp '{sums}' "$2";;
        *) exit 99;;
    esac
}}"""
        result = self.run_shell(("github_asset_urls", "make_entware_sing_box_wrapper",
                                 "publish_sing_box_candidate", "install_sing_box"),
                                "install_sing_box 1.13.14", overrides)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sing-box", result.stderr)
        self.assert_old_pair()
        self.assertFalse((self.opt / "etc/keen-pbr/sing-box-managed.path").exists())

    def test_bad_candidate_on_first_install_leaves_no_binary(self):
        self.executable(self.candidate, "exit 1")
        self.assertNotEqual(self.publish().returncode, 0)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.real.exists())

    def test_full_install_selects_the_entware_compatible_asset(self):
        self.executable(self.candidate, "echo 'sing-box version 1.13.14'")
        for keen_arch, asset_arch in (
            ("aarch64", "arm64-musl"), ("armv7", "armv7"),
            ("mipsel", "mipsle-softfloat"), ("mips", "mips-softfloat"),
            ("x64", "amd64-musl"),
        ):
            with self.subTest(architecture=keen_arch):
                self.old_pair()
                shutil.rmtree(self.work / "sing-box", ignore_errors=True)
                name = f"sing-box-1.13.14-linux-{asset_arch}"
                archive = self.root / (name + ".tar.gz")
                with tarfile.open(archive, "w:gz") as stream:
                    stream.add(self.candidate, arcname=name + "/sing-box")
                sums = self.root / "checksums.txt"
                sums.write_text(hashlib.sha256(archive.read_bytes()).hexdigest()
                                + "  " + archive.name + "\n")
                url = "https://fixture/" + archive.name
                metadata = self.root / "release.json"
                metadata.write_text(json.dumps({"assets": [
                    {"browser_download_url": "https://fixture/sing-box-1.13.14-linux-arm64.tar.gz"},
                    {"browser_download_url": "https://fixture/sing-box-1.13.14-linux-amd64.tar.gz"},
                    {"browser_download_url": url},
                    {"browser_download_url": "https://fixture/sing-box-1.13.14-checksums.txt"},
                ]}))
                overrides = f"""SING_BOX_PINNED_VERSION=1.13.14
KEEN_ARCH={keen_arch}
GITHUB_API=https://fixture/api
fetch() {{
    case "$1" in
        *releases/tags*) cp '{metadata}' "$2";;
        '{url}') cp '{archive}' "$2";;
        *checksums.txt) cp '{sums}' "$2";;
        *) printf 'wrong asset: %s\\n' "$1" >&2; exit 99;;
    esac
}}"""
                result = self.run_shell(
                    ("github_asset_urls", "make_entware_sing_box_wrapper",
                     "publish_sing_box_candidate", "install_sing_box"),
                    "install_sing_box 1.13.14", overrides)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(self.real.exists())
                self.assertEqual(subprocess.check_output(
                    [str(self.binary), "version"], text=True).strip(),
                    "sing-box version 1.13.14")
                self.assertEqual((self.opt / "etc/keen-pbr/sing-box-managed.path").read_text(),
                                 str(self.binary) + "\n")

    def test_candidate_copy_failure_preserves_old_pair(self):
        self.old_pair()
        self.executable(self.candidate, "echo new-version")
        fail_copy = f'cp() {{ [ "$1" != "{self.candidate}" ] || return 1; command cp "$@"; }}'
        self.assertNotEqual(self.publish(fail_copy).returncode, 0)
        self.assert_old_pair()

    def test_publication_failure_restores_pair(self):
        self.old_pair()
        self.loader()
        self.executable(self.candidate, '[ "${TEST_LOADER:-}" = 1 ] || exit 1\necho new-version')
        fault = self.root / "fault-fired"
        fail_move = f"""mv() {{
    for last do :; done
    if [ "$last" = '{self.binary}' ] && [ ! -f '{fault}' ]; then
        touch '{fault}'
        return 1
    fi
    command mv "$@"
}}"""
        self.assertNotEqual(self.publish(fail_move).returncode, 0)
        self.assertTrue(fault.exists())
        self.assert_old_pair()

    def test_failed_final_launch_restores_pair(self):
        self.old_pair()
        self.executable(self.candidate, 'case "$0" in */.keen-pbr-sing-box.*/sing-box) exit 0;; *) exit 1;; esac')
        self.assertNotEqual(self.publish().returncode, 0)
        self.assert_old_pair()

    def test_existing_symlink_and_its_target_survive_failed_publication(self):
        target = self.root / "user-sing-box"
        self.executable(target, "echo user-working-version")
        self.binary.symlink_to(target)
        before = target.read_bytes()
        self.executable(self.candidate, 'case "$0" in */.keen-pbr-sing-box.*/sing-box) exit 0;; *) exit 1;; esac')
        self.assertNotEqual(self.publish().returncode, 0)
        self.assertTrue(self.binary.is_symlink())
        self.assertEqual(self.binary.resolve(), target)
        self.assertEqual(target.read_bytes(), before)

    def test_good_direct_candidate_replaces_old_pair_and_removes_old_payload(self):
        self.old_pair()
        self.executable(self.candidate, "echo new-version")
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.real.exists())
        self.assertEqual(subprocess.check_output([str(self.binary), "version"], text=True).strip(), "new-version")

    def test_good_wrapped_candidate_still_works_after_stage_cleanup(self):
        self.old_pair()
        self.loader()
        self.executable(self.candidate, '[ "${TEST_LOADER:-}" = 1 ] || exit 1\necho new-wrapped-version')
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(subprocess.check_output([str(self.binary), "version"], text=True).strip(), "new-wrapped-version")
        self.assertEqual(list((self.opt / "bin").glob(".keen-pbr-sing-box.*")), [])

    def prepare_feed(self):
        self.feed.write_bytes(self.old_feed)
        self.feed.chmod(0o640)

    def repair(self, tail="repair_interrupted_nfqws_bootstrap", overrides=""):
        return self.run_shell(("cleanup", "repair_interrupted_nfqws_bootstrap", "ensure_release_verifier"),
                              "trap cleanup EXIT\ntrap 'exit 129' HUP\n" + tail, overrides)

    def test_feed_restored_when_update_or_install_fails(self):
        self.prepare_feed()
        for phase in ("update", "install"):
            with self.subTest(phase=phase):
                self.work.mkdir(exist_ok=True)
                self.executable(self.opt / "bin/opkg", f'[ "$1" != "{phase}" ] || exit 1\nexit 0')
                result = self.repair()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.feed.read_bytes(), self.old_feed)
                self.assertEqual(self.feed.stat().st_mode & 0o777, 0o640)
                self.assertFalse(self.work.exists())

    def test_feed_restored_after_successful_https_repair(self):
        self.prepare_feed()
        self.executable(self.opt / "bin/opkg", "exit 0")
        result = self.repair()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.feed.read_bytes(), self.old_feed)
        self.assertFalse(self.work.exists())

    def configure_nfqws(self, overrides=""):
        return self.run_shell(("cleanup", "configure_nfqws2"),
                              "trap cleanup EXIT\ntrap 'exit 129' HUP\nNFQWS_SETUP_CHOICE=y\nconfigure_nfqws2",
                              'ask() { printf "y\\n"; }\n' + overrides)

    def test_configure_feed_restored_when_update_or_dependencies_fail(self):
        self.prepare_feed()
        for phase in ("update", "install"):
            with self.subTest(phase=phase):
                self.work.mkdir(exist_ok=True)
                self.executable(self.opt / "bin/opkg", f'''case "$1" in
status) echo 'Status: install ok installed'; exit 0;;
update|install) [ ! -e '{self.feed}' ] || exit 99;;
esac
[ "$1" != "{phase}" ] || exit 1
exit 0''')
                result = self.configure_nfqws()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.feed.read_bytes(), self.old_feed)
                self.assertEqual(self.feed.stat().st_mode & 0o777, 0o640)
                self.assertFalse(self.work.exists())

    def test_configure_feed_symlink_restored_after_dependency_failure(self):
        target = self.root / "user-feed.conf"
        target.write_bytes(self.old_feed)
        self.feed.symlink_to(target)
        self.executable(self.opt / "bin/opkg", '[ "$1" != install ] || exit 1\nexit 0')
        result = self.configure_nfqws()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.feed.is_symlink())
        self.assertEqual(self.feed.resolve(), target)
        self.assertEqual(target.read_bytes(), self.old_feed)
        self.assertFalse(self.work.exists())

    def test_configure_hangup_after_feed_move_restores_original(self):
        self.prepare_feed()
        self.executable(self.opt / "bin/opkg", "exit 0")
        fault = self.root / "configure-move-interrupted"
        move_then_hangup = f'''mv() {{
    command mv "$@" || return 1
    if [ ! -f '{fault}' ]; then
        touch '{fault}'
        kill -HUP $$
    fi
}}'''
        result = self.configure_nfqws(move_then_hangup)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.feed.read_bytes(), self.old_feed)
        self.assertFalse(self.work.exists())

    def test_configure_success_keeps_new_canonical_feed(self):
        self.prepare_feed()
        self.executable(self.opt / "bin/opkg", "echo 'Status: install ok installed'\nexit 0")
        result = self.configure_nfqws()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.feed.read_bytes(),
                         b"src/gz nfqws2-keenetic https://nfqws.github.io/nfqws2-keenetic/all\n")
        self.assertFalse(self.work.exists())

    def test_hangup_after_feed_move_restores_original(self):
        self.prepare_feed()
        self.executable(self.opt / "bin/opkg", "exit 0")
        fault = self.root / "move-interrupted"
        move_then_hangup = f"""mv() {{
    command mv "$@" || return 1
    if [ ! -f '{fault}' ]; then
        touch '{fault}'
        kill -HUP $$
    fi
}}"""
        result = self.repair(overrides=move_then_hangup)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.feed.read_bytes(), self.old_feed)
        self.assertFalse(self.work.exists())

    def test_existing_feed_does_not_block_openssl_bootstrap(self):
        self.prepare_feed()
        ssl = self.root / "ssl-ready"
        self.executable(self.opt / "bin/opkg", f"""case "$1" in
status) [ -f '{ssl}' ] && echo 'Status: install ok installed';;
update) if [ -f '{self.feed}' ] && [ ! -f '{ssl}' ]; then exit 1; fi;;
install) case "$*" in *wget-ssl*) touch '{ssl}';; esac;;
esac
exit 0""")
        # Exercise the real ordered block before the first verifier dependency.
        start = SOURCE.index('\nif [ "$UPDATE_ONLY" = "0" ]; then\n', SOURCE.index('\ndetect_target\n'))
        end = SOURCE.index('\nensure_release_verifier\n', start) + len('\nensure_release_verifier')
        result = self.repair(SOURCE[start:end], 'command() { return 1; }\nprepare_release_verifier() { :; }')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(ssl.exists())
        self.assertEqual(self.feed.read_bytes(), self.old_feed)

    def test_update_path_does_not_repair_optional_feed(self):
        start = SOURCE.index('\nif [ "$UPDATE_ONLY" = "0" ]; then\n', SOURCE.index('\ndetect_target\n'))
        end = SOURCE.index('\nensure_release_verifier\n', start) + len('\nensure_release_verifier')
        result = self.run_shell((), SOURCE[start:end],
            'UPDATE_ONLY=1\nrepair_interrupted_nfqws_bootstrap() { exit 99; }\nensure_release_verifier() { :; }')
        self.assertEqual(result.returncode, 0, result.stderr)

    def release_dependency(self, *, present=False, fail_phase="", update=True):
        self.prepare_feed()
        self.old_pair()
        config = self.opt / "etc/keen-pbr/config.json"
        config.write_bytes(b'{"user_configuration":"preserve"}\n')
        effects = self.root / "effects"
        openssl = self.opt / "bin/openssl"
        if present:
            self.executable(openssl, "exit 0")
        self.executable(self.opt / "bin/opkg", f'''printf 'opkg %s\\n' "$*" >> '{effects}'
[ "$1" != '{fail_phase}' ] || exit 1
case "$*" in
    update) exit 0;;
    'install openssl-util')
        printf '#!/bin/sh\\nexit 0\\n' > '{openssl}'
        chmod 0755 '{openssl}'
        exit 0;;
    *) exit 99;;
esac''')
        # Hide the host's OpenSSL; only our temporary /opt executable exists
        # after fake Entware successfully installs the verifier dependency.
        overrides = f'''UPDATE_ONLY={1 if update else 0}
command() {{ return 1; }}
prepare_release_verifier() {{ printf 'prepare verifier\\n' >> '{effects}'; }}'''
        result = self.run_shell(("ensure_release_verifier",),
            f"ensure_release_verifier\nprintf 'package verification phase\\n' >> '{effects}'", overrides)
        self.assertEqual(self.feed.read_bytes(), self.old_feed)
        self.assertEqual(self.feed.stat().st_mode & 0o777, 0o640)
        self.assertEqual(config.read_bytes(), b'{"user_configuration":"preserve"}\n')
        self.assert_old_pair()
        return result, effects.read_text().splitlines() if effects.exists() else []

    def test_legacy_update_bootstraps_only_openssl_before_package_verification(self):
        result, effects = self.release_dependency()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(effects, ["opkg update", "opkg install openssl-util",
                                   "prepare verifier", "package verification phase"])
        self.assertTrue((self.opt / "bin/openssl").exists())

    def test_existing_openssl_needs_no_entware_mutation_on_update(self):
        result, effects = self.release_dependency(present=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(effects, ["prepare verifier", "package verification phase"])

    def test_openssl_bootstrap_failure_stops_before_verifier_or_package_actions(self):
        for phase in ("update", "install"):
            with self.subTest(phase=phase):
                effects_path = self.root / "effects"
                effects_path.unlink(missing_ok=True)
                result, effects = self.release_dependency(fail_phase=phase)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Установка keen-pbr-sb не началась", result.stderr)
                expected = ["opkg update"]
                if phase == "install":
                    expected.append("opkg install openssl-util")
                self.assertEqual(effects, expected)
                self.assertFalse((self.opt / "bin/openssl").exists())

    def test_first_install_keeps_existing_openssl_bootstrap_behavior(self):
        result, effects = self.release_dependency(update=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(effects[:2], ["opkg update", "opkg install openssl-util"])

    def test_signed_self_updater_still_requires_preinstalled_openssl(self):
        source = (ROOT / "packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/self-update.sh").read_text()
        start = source.index('if [ ! -r "$RELEASE_VERIFIER" ]')
        end = source.index('\n# The package marker identifies what is installed.', start)
        verifier = self.root / "verifier"
        key = self.root / "key"
        verifier.write_text("fixture")
        key.write_text("fixture")
        effects = self.root / "signed-effects"
        self.executable(self.opt / "bin/opkg", f"printf opkg >> '{effects}'")
        check = source[start:end].replace("/opt/", str(self.opt) + "/")
        result = self.run_shell((), check + f"\nprintf package >> '{effects}'",
            f"command() {{ return 1; }}\nRELEASE_VERIFIER='{verifier}'\nRELEASE_PUBLIC_KEY='{key}'")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("не найден OpenSSL", result.stdout)
        self.assertFalse(effects.exists())


if __name__ == "__main__":
    unittest.main()
