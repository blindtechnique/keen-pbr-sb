"""Offline signed-update wiring tests; no network, opkg, or service operations."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "install.sh"
LIB = ROOT / "packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr"
VERIFIER = LIB / "release-verify.sh"
SELF_UPDATE = LIB / "self-update.sh"
EMBEDDER = ROOT / "build_scripts/embed-release-verifier.py"
PACKAGE = "keen-pbr_3.3.1-test_keenetic_aarch64-3.10.ipk"
REPOSITORY = "blindtechnique/keen-pbr-sb"
RELEASE = "v3.3.1"
BUSYBOX = os.environ.get("BUSYBOX") or shutil.which("busybox")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def shell_function(text, name, next_name):
    return name + "() {" + text.split(name + "() {", 1)[1].split(
        "\n" + next_name + "() {", 1)[0]


@unittest.skipUnless(BUSYBOX, "BusyBox tar is required")
class InstallerBootstrapArchiveTest(unittest.TestCase):
    def test_gzip_ipk_helpers_extract_with_busybox_tar(self):
        source = INSTALLER.read_text(encoding="utf8")
        # Execute the real bootstrap extraction, stopping before helper execution
        # or publication under /opt. GNU tar's gzip autodetection hid this bug.
        extraction = source.split("bootstrap_rescue_helpers() {", 1)[1].split(
            '\n    rescue_source=', 1)[0]
        helpers = ("portable-stat.sh", "rescue-update.sh",
                   "rescue-startup-guard.sh", "update-lock.sh")
        content = b"#!/bin/sh\n# Extraction-only fixture; never executed.\n"
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as archive:
            for helper in helpers:
                member = tarfile.TarInfo(f"./opt/usr/lib/keen-pbr/{helper}")
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
        payload = data.getvalue()

        with tempfile.TemporaryDirectory(prefix="kpbr-bootstrap-busybox-") as temporary:
            work = Path(temporary)
            package = work / PACKAGE
            with tarfile.open(package, mode="w:gz") as archive:
                member = tarfile.TarInfo("./data.tar.gz")
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
            script = r'''
set -eu
die() { printf '%s\n' "$*" >&2; exit 1; }
tar() { "$BUSYBOX" tar "$@"; }
''' + shell_function(source, "check_bootstrap_space", "find_existing_sing_box") + extraction
            result = subprocess.run(
                [BUSYBOX, "sh", "-c", script],
                env={**os.environ, "BUSYBOX": BUSYBOX, "TMP_DIR": str(work),
                     "PACKAGE_FILE": str(package)},
                capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((work / "data.tar.gz").read_bytes(), payload)
            for helper in helpers:
                self.assertEqual(
                    (work / "package-helpers/opt/usr/lib/keen-pbr" / helper).read_bytes(),
                    content)


@unittest.skipUnless(BUSYBOX, "BusyBox sh and tar are required")
class InstallerBootstrapSyntaxTest(unittest.TestCase):
    HELPERS = ("portable-stat.sh", "rescue-update.sh",
               "rescue-startup-guard.sh", "update-lock.sh")
    SHELLS = ("/opt/bin/sh", "/opt/bin/ash", "/bin/sh", "/bin/ash")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="kpbr-bootstrap-syntax-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.rescue = self.root / "rescue"
        self.rescue.mkdir()
        self.init = self.root / "init.d"
        self.init.mkdir()
        self.published = [self.rescue / name for name in self.HELPERS
                          if name != "rescue-startup-guard.sh"]
        self.published.append(self.init / "S00keen-pbr-rescue")
        for path in self.published:
            path.write_text("previous helper\n")

    def bootstrap(self, available, rejecting=(), invalid=None):
        # Exercise the complete production bootstrap in a temporary filesystem,
        # including all four syntax checks, publication, and mocked lock handoff.
        # No helper under test is executed and no host /opt path is written.
        source = INSTALLER.read_text(encoding="utf8")
        function = shell_function(source, "bootstrap_rescue_helpers",
                                  "find_existing_sing_box")
        shell_paths = []
        for index, original in enumerate(self.SHELLS):
            shell = self.root / f"shell-{index}"
            shell_paths.append(str(shell))
            if original in available:
                body = '#!/bin/sh\nprintf "%s\\n" "$0 $*" >> "$TEST_ROOT/shell-calls"\n'
                if original in rejecting:
                    body += 'echo \'Invalid option "-n"\' >&2\nexit 245\n'
                else:
                    body += 'exec "$BUSYBOX" sh "$@"\n'
                shell.write_text(body)
                shell.chmod(0o755)
        candidates = "for rescue_shell_candidate in " + " ".join(self.SHELLS) + "; do"
        self.assertIn(candidates, function)
        function = function.replace(candidates, "for rescue_shell_candidate in " +
                                    " ".join(f'"{path}"' for path in shell_paths) + "; do")
        function = function.replace("/opt/etc/init.d", str(self.init))
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as archive:
            for helper in self.HELPERS:
                content = b'#!/bin/sh\nprintf executed > "$TEST_ROOT/helper-executed"\n'
                if helper == invalid:
                    content += b"if\n"
                member = tarfile.TarInfo(f"./opt/usr/lib/keen-pbr/{helper}")
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
        payload = data.getvalue()
        package = self.root / PACKAGE
        with tarfile.open(package, mode="w:gz") as archive:
            member = tarfile.TarInfo("./data.tar.gz")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
        lock = self.root / "mock-lock"
        lock.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_ROOT/lock-calls"\n')
        lock.chmod(0o755)
        script = r'''
set -eu
die() { printf '%s\n' "$*" >&2; exit 1; }
tar() { "$BUSYBOX" tar "$@"; }
sync() { :; }
''' + function + "\nbootstrap_rescue_helpers\n"
        result = subprocess.run([BUSYBOX, "sh", "-c", script], capture_output=True,
                                text=True, timeout=10, env={**os.environ,
            "BUSYBOX": BUSYBOX, "TMP_DIR": str(self.root), "TEST_ROOT": str(self.root),
            "PACKAGE_FILE": str(package), "RESCUE_DIR": str(self.rescue),
            "LOCK_HELPER": str(lock), "LOCK_OWNER_PID": "123", "LOCK_TOKEN": "fixture"})
        self.assertFalse((self.root / "helper-executed").exists())
        return result

    def assert_not_published(self):
        for path in self.published:
            self.assertEqual(path.read_text(), "previous helper\n")
        self.assertFalse((self.root / "lock-calls").exists())

    def test_entware_shell_works_when_firmware_rejects_noexec(self):
        result = self.bootstrap(available=("/opt/bin/sh", "/bin/sh"), rejecting=("/bin/sh",))
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root / "shell-calls").read_text().splitlines()
        self.assertEqual(len(calls), 5)  # Capability probe and all four helpers.
        self.assertTrue(all("shell-0 -n " in call for call in calls))
        self.assertEqual((self.root / "lock-calls").read_text().splitlines(),
                         ["held 123 fixture", "transfer 123 fixture 123"])
        for path in self.published:
            self.assertIn("helper-executed", path.read_text())

    def test_ash_fallback_after_unsupported_entware_sh(self):
        result = self.bootstrap(available=("/opt/bin/sh", "/opt/bin/ash"),
                                rejecting=("/opt/bin/sh",))
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root / "shell-calls").read_text().splitlines()
        self.assertIn("shell-0 -n -c :", calls[0])
        self.assertTrue(all("shell-1 -n " in call for call in calls[1:]))

    def test_firmware_shell_remains_supported_without_entware_shell(self):
        result = self.bootstrap(available=("/bin/sh",))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("shell-2 -n ", (self.root / "shell-calls").read_text())

    def test_unsupported_shells_are_not_reported_as_corrupt_helpers(self):
        result = self.bootstrap(available=self.SHELLS, rejecting=self.SHELLS)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("не найдена оболочка для проверки синтаксиса", result.stderr)
        self.assertNotIn("повреждённый", result.stderr)
        self.assert_not_published()

    def test_missing_shells_do_not_publish_helpers(self):
        result = self.bootstrap(available=())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("не найдена оболочка для проверки синтаксиса", result.stderr)
        self.assert_not_published()

    def test_syntax_error_in_any_helper_prevents_all_publication(self):
        for helper in self.HELPERS:
            with self.subTest(helper=helper):
                # Each complete bootstrap needs its own extraction directory.
                shutil.rmtree(self.root / "package-helpers", ignore_errors=True)
                (self.root / "shell-calls").unlink(missing_ok=True)
                result = self.bootstrap(available=("/opt/bin/sh", "/bin/sh"), invalid=helper)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("повреждённый", result.stderr)
                self.assertNotIn("shell-2", (self.root / "shell-calls").read_text())
                self.assert_not_published()


@unittest.skipUnless(shutil.which("sh") and shutil.which("openssl"),
                     "POSIX shell and OpenSSL are required")
class SignedUpdateIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory(prefix="kpbr-test-only-signing-")
        cls.key = Path(cls.keys.name) / "test-only-private.pem"
        cls.public_key = Path(cls.keys.name) / "test-only-public.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                        "rsa_keygen_bits:3072", "-out", str(cls.key)],
                       check=True, capture_output=True, timeout=30)
        subprocess.run(["openssl", "pkey", "-in", str(cls.key), "-pubout", "-out",
                        str(cls.public_key)], check=True, capture_output=True, timeout=10)
        cls.signer = load_module("release_signer_integration",
                                 ROOT / "build_scripts/sign-keenetic-release.py")

    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kpbr-signed-integration-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.assets = self.root / "assets"
        self.assets.mkdir()
        self.work = self.root / "work"
        self.work.mkdir()
        (self.assets / PACKAGE).write_bytes(b"test fixture, not an installable IPK\n")
        self.source_installer = self.root / "trusted-fixture-installer.sh"
        self.source_installer.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$KEEN_PBR_UPDATE_RELEASE_TAG" > "$WORK_DIR/executed"\n'
            'printf "%s\\n" "$@" > "$WORK_DIR/installer-args"\n'
            'printf "%s\\n" "$KEEN_PBR_UPDATE_LOCK_TRANSFER" > "$WORK_DIR/lock-transfer"\n',
            encoding="utf8")
        self.args = argparse.Namespace(
            assets=self.assets, installer=self.source_installer, key=self.key,
            public_key=self.public_key, repository=REPOSITORY, channel="stable",
            release=RELEASE, source="a" * 40, build="3.3.1-test")
        self.signer.sign(self.args)

    def metadata(self, tag=RELEASE, draft=False):
        (self.assets / "metadata").write_text(json.dumps({
            "tag_name": tag, "draft": draft, "prerelease": tag.startswith("alpha-"),
            "assets": [{"browser_download_url":
                        f"https://github.com/{REPOSITORY}/releases/download/{RELEASE}/{name}"}
                       for name in (PACKAGE, "SHA256SUMS")],
        }), encoding="utf8")
        digest = hashlib.sha256((self.assets / PACKAGE).read_bytes()).hexdigest()
        (self.assets / "SHA256SUMS").write_text(f"{digest}  {PACKAGE}\n", encoding="utf8")

    def run_shell(self, script, **variables):
        env = {**os.environ, "WORK_DIR": str(self.work), "TMP_DIR": str(self.work),
               "FIXTURE_ASSETS": str(self.assets), "RELEASE_VERIFIER": str(VERIFIER),
               "RELEASE_PUBLIC_KEY": str(self.public_key), **variables}
        return subprocess.run(getattr(self, "shell_command", ["sh"]) + ["-c", script], env=env,
                              capture_output=True, text=True, timeout=15)

    def download(self, repository=REPOSITORY, interrupt=""):
        self.metadata()
        source = INSTALLER.read_text(encoding="utf8")
        functions = shell_function(source, "github_asset_urls", "detect_target") + "\n" + \
            shell_function(source, "download_package", "bootstrap_rescue_helpers")
        script = r'''
set -eu
REQUESTED_RELEASE_TAG=v3.3.1
TRUSTED_RELEASE_REPOSITORY=blindtechnique/keen-pbr-sb
GITHUB_API=https://api.github.com/repos
KEEN_ARCH=aarch64
KEEN_ABI=3.10
die() { printf '%s\n' "$*" >&2; exit 1; }
fetch() {
    printf '%s\n' "$1" >> "$TMP_DIR/requests"
    case "$1" in
        */releases/tags/*) cp "$FIXTURE_ASSETS/metadata" "$2" ;;
        *.ipk)
            if [ -n "$INTERRUPT" ]; then
                head -c 10 "$FIXTURE_ASSETS/${1##*/}" > "$2"
                printf interrupted > "$TMP_DIR/partial-transfer"
                [ "$INTERRUPT" = truncated ] && return 0
                return 18
            fi
            cp "$FIXTURE_ASSETS/${1##*/}" "$2" ;;
        *) cp "$FIXTURE_ASSETS/${1##*/}" "$2" ;;
    esac
}
''' + functions + '\ndownload_package\nprintf done > "$TMP_DIR/bootstrap-reached"\n'
        return self.run_shell(script, PROJECT_REPOSITORY=repository, INTERRUPT=interrupt)

    def self_update(self, channel="stable", tag=RELEASE, releases=None, draft=False,
                    network_failure=False, preference=None, requested_channel="",
                    requested_tag="", expected_version=""):
        self.metadata(tag, draft=draft)
        if channel is not None:
            (self.work / "update-channel").write_text(channel + "\n", encoding="utf8")
        if releases is not None:
            (self.assets / "releases").write_text(json.dumps(releases), encoding="utf8")
        if preference is not None:
            (self.work / "preferred-channel").write_text(preference + "\n", encoding="utf8")
        source = SELF_UPDATE.read_text(encoding="utf8")
        segment = source[source.index('if [ ! -r "$RELEASE_VERIFIER" ]'):
                         source.index('write_state installed 90')]
        script = r'''
set -eu
RELEASE_REPOSITORY=blindtechnique/keen-pbr-sb
RELEASE_API=https://api.github.com/repos/blindtechnique/keen-pbr-sb/releases
CHANNEL_FILE="$WORK_DIR/update-channel"
CHANNEL_PREFERENCE="$WORK_DIR/preferred-channel"
RELEASE_JSON="$WORK_DIR/release.json"
INSTALLER="$WORK_DIR/install.sh"
write_state() { printf '%s\n' "$1" >> "$WORK_DIR/phases"; }
fetch_url() {
    printf '%s\n' "$2" >> "$WORK_DIR/requests"
    [ "$TEST_NETWORK_FAILURE" != 1 ] || return 28
    case "$2" in
        *'/releases?per_page=100') cp "$FIXTURE_ASSETS/releases" "$1" ;;
        */releases/latest|*/releases/tags/*) cp "$FIXTURE_ASSETS/metadata" "$1" ;;
        *) cp "$FIXTURE_ASSETS/${2##*/}" "$1" ;;
    esac
}
''' + segment
        return self.run_shell(script, TEST_NETWORK_FAILURE="1" if network_failure else "0",
                              REQUESTED_CHANNEL=requested_channel, REQUESTED_TAG=requested_tag,
                              EXPECTED_VERSION=expected_version)

    def test_preference_overrides_marker_but_pins_the_confirmed_signed_release(self):
        result = self.self_update("alpha", preference="stable", requested_channel="stable",
                                 requested_tag=RELEASE, expected_version="v3.3.1-test")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.work / "executed").read_text().strip(), RELEASE)
        requests = (self.work / "requests").read_text()
        self.assertIn("/releases/tags/" + RELEASE, requests)
        self.assertNotIn("/releases/latest", requests)
        self.assertEqual((self.work / "preferred-channel").read_text(), "stable\n")

    def test_changed_preference_after_confirmation_does_not_fetch_or_install(self):
        result = self.self_update("alpha", preference="alpha", requested_channel="stable",
                                 requested_tag=RELEASE, expected_version="v3.3.1-test")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "requests").exists())
        self.assertFalse((self.work / "executed").exists())

    def test_signed_version_must_match_confirmation(self):
        result = self.self_update(requested_channel="stable", requested_tag=RELEASE,
                                 expected_version="v3.3.2-20260919120000")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "executed").exists())

    def test_pinned_stable_tag_must_match_returned_metadata(self):
        result = self.self_update(tag="v3.3.2-20260919120000",
                                 requested_channel="stable", requested_tag=RELEASE,
                                 expected_version="v3.3.1-test")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "executed").exists())
        self.assertEqual(len((self.work / "requests").read_text().splitlines()), 1)

    def test_invalid_preference_never_falls_back_to_installed_channel(self):
        result = self.self_update(preference="next")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "requests").exists())

    def test_authenticated_package_reaches_only_the_bootstrap_sentinel(self):
        result = self.download()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.work / "bootstrap-reached").exists())

    def test_interrupted_transfer_can_retry_with_a_complete_signed_package(self):
        for failure in ("disconnect", "truncated"):
            with self.subTest(failure=failure):
                # The downloader can either fail or report success on a short file.
                self.work = self.root / failure
                self.work.mkdir()
                failed = self.download(interrupt=failure)
                self.assertTrue((self.work / "partial-transfer").exists(), failed.stderr)
                self.assertNotEqual(failed.returncode, 0)
                self.assertFalse((self.work / "bootstrap-reached").exists())
                retry = self.download()
                self.assertEqual(retry.returncode, 0, retry.stderr)
                self.assertTrue((self.work / "bootstrap-reached").exists())

    def test_changed_package_with_matching_unsigned_sums_is_not_extracted(self):
        (self.assets / PACKAGE).write_bytes(b"modified package\n")
        result = self.download()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Подпись пакета", result.stderr)
        self.assertFalse((self.work / "bootstrap-reached").exists())

    def test_missing_manifest_signature_does_not_reach_bootstrap(self):
        (self.assets / "release-manifest.sig").unlink()
        result = self.download()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "bootstrap-reached").exists())

    def test_other_repository_is_rejected_before_download(self):
        result = self.download(repository="someone/another-project")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "requests").exists())

    def test_authenticated_installer_runs_with_the_same_release_handoff(self):
        result = self.self_update()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.work / "executed").read_text().strip(), RELEASE)
        self.assertIn("installing", (self.work / "phases").read_text().splitlines())
        self.assertFalse(any("raw.githubusercontent.com" in url for url in
                             (self.work / "requests").read_text().splitlines()))
        self.assertEqual((self.work / "installer-args").read_text().splitlines(), ["--update"])
        self.assertEqual((self.work / "lock-transfer").read_text().strip(), "1")

    def test_alpha_uses_its_signed_installer_and_keeps_the_channel_handoff(self):
        tag = "alpha-100-10"
        self.args.channel = "alpha"
        self.args.release = tag
        self.signer.sign(self.args)
        releases = [{"tag_name": value} for value in
                    ("alpha-99-9", "v3.3.2-20260918174022", "alpha-100-2", tag)]
        result = self.self_update("alpha", tag, releases)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.work / "executed").read_text().strip(), tag)
        self.assertEqual((self.work / "installer-args").read_text().splitlines(),
                         ["--update", "--alpha"])
        self.assertEqual((self.work / "lock-transfer").read_text().strip(), "1")
        requests = (self.work / "requests").read_text()
        self.assertIn("/releases?per_page=100", requests)
        self.assertIn("/releases/tags/alpha-100-10", requests)
        self.assertNotIn("/releases/latest", requests)

    def test_alpha_never_falls_back_to_latest_without_a_matching_release(self):
        result = self.self_update("alpha", releases=[{"tag_name": RELEASE}])
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "executed").exists())
        requests = (self.work / "requests").read_text().splitlines()
        self.assertEqual(len(requests), 1)
        self.assertNotIn("/latest", requests[0])

    @unittest.skipUnless(BUSYBOX, "BusyBox is required")
    def test_alpha_handoff_with_busybox_shell(self):
        self.shell_command = [BUSYBOX, "sh"]
        self.test_alpha_uses_its_signed_installer_and_keeps_the_channel_handoff()

    def test_alpha_network_failure_does_not_start_installer_or_fetch_latest(self):
        result = self.self_update("alpha", network_failure=True)
        self.assertEqual(result.returncode, 28)
        self.assertFalse((self.work / "executed").exists())
        requests = (self.work / "requests").read_text().splitlines()
        self.assertEqual(len(requests), 1)
        self.assertTrue(requests[0].endswith("/releases?per_page=100"))

    def test_missing_installed_channel_does_not_fetch_or_execute(self):
        result = self.self_update(None)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "requests").exists())
        self.assertFalse((self.work / "executed").exists())

    def test_unknown_installed_channel_does_not_fetch_or_execute(self):
        result = self.self_update("unknown")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "requests").exists())
        self.assertFalse((self.work / "executed").exists())

    def test_alpha_rejects_wrong_tag_and_draft_before_asset_download(self):
        for tag, draft in ((RELEASE, False), ("alpha-100-1", True)):
            with self.subTest(tag=tag, draft=draft):
                (self.work / "requests").unlink(missing_ok=True)
                result = self.self_update("alpha", tag,
                                         [{"tag_name": "alpha-100-1"}], draft=draft)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len((self.work / "requests").read_text().splitlines()), 2)
                self.assertFalse((self.work / "executed").exists())

    def test_alpha_rejects_a_stable_manifest_even_with_a_valid_signature(self):
        self.args.release = "alpha-100-1"
        self.signer.sign(self.args)  # Deliberately signed for stable, not Alpha.
        result = self.self_update("alpha", self.args.release,
                                 [{"tag_name": self.args.release, "draft": False}])
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "executed").exists())
        self.assertNotIn("installing", (self.work / "phases").read_text().splitlines())

    def test_modified_installer_never_executes_or_starts_install_phase(self):
        with (self.assets / "install.sh").open("a", encoding="utf8") as stream:
            stream.write("# downloaded script was changed\n")
        result = self.self_update()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "executed").exists())
        self.assertNotIn("installing", (self.work / "phases").read_text().splitlines())

    def test_bad_signature_never_executes_installer(self):
        (self.assets / "release-manifest.sig").write_bytes(b"0" * 384)
        result = self.self_update()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "executed").exists())

    def test_embed_generator_uses_canonical_script_and_public_key_only(self):
        installer = self.root / "installer-with-test-key.sh"
        shutil.copyfile(INSTALLER, installer)
        args = [sys.executable, str(EMBEDDER), "--installer", str(installer),
                "--public-key", str(self.public_key), "--verifier", str(VERIFIER)]
        subprocess.run(args, check=True, capture_output=True, timeout=10)
        subprocess.run(args + ["--check"], check=True, capture_output=True, timeout=10)
        subprocess.run(["sh", "-n", str(installer)], check=True, capture_output=True, timeout=10)
        source = installer.read_text(encoding="utf8")
        self.assertIn(VERIFIER.read_text(encoding="utf8"), source)
        self.assertIn(self.public_key.read_text(encoding="utf8"), source)
        self.assertNotIn(self.key.read_text(encoding="utf8"), source)
        extract = shell_function(source, "prepare_release_verifier", "ensure_release_verifier")
        result = self.run_shell("set -eu\n" + extract + "\nprepare_release_verifier\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.work / "release-verify.sh").read_text(),
                         VERIFIER.read_text(encoding="utf8"))

    def test_embed_check_rejects_stale_or_missing_canonical_block(self):
        installer = self.root / "stale.sh"
        installer.write_text("#!/bin/sh\nexit 0\n", encoding="utf8")
        result = subprocess.run([sys.executable, str(EMBEDDER), "--installer", str(installer),
                                 "--public-key", str(self.public_key), "--check"],
                                capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exactly one", result.stderr)

        shutil.copyfile(INSTALLER, installer)
        args = [sys.executable, str(EMBEDDER), "--installer", str(installer),
                "--public-key", str(self.public_key), "--verifier", str(VERIFIER)]
        subprocess.run(args, check=True, capture_output=True, timeout=10)
        installer.write_bytes(installer.read_bytes().replace(b"\n", b"\r\n"))
        result = subprocess.run(args + ["--check"], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("stale", result.stderr)

    def test_installer_authentication_precedes_rescue_extraction_and_opkg(self):
        source = INSTALLER.read_text(encoding="utf8")
        tail = source[source.index('[ "$(id -u)" = "0" ]'):]
        self.assertLess(tail.index("ensure_release_verifier\n"), tail.index("download_package\n"))
        self.assertLess(tail.index("download_package\n"), tail.index("bootstrap_rescue_helpers\n"))
        self.assertLess(tail.index("bootstrap_rescue_helpers\n"),
                        tail.index("install_package_transactionally\n"))
        makefile = (ROOT / "packages/keenetic/keen-pbr/Makefile").read_text()
        for variant in ("keen-pbr", "keen-pbr-headless"):
            package = makefile.split(f"define Package/{variant}\n", 1)[1].split("endef", 1)[0]
            install = makefile.split(f"define Package/{variant}/install\n", 1)[1].split("endef", 1)[0]
            self.assertIn("+openssl-util", package)
            self.assertIn("release-verify.sh", install)
            self.assertIn("keys/release-public.pem", install)


if __name__ == "__main__":
    unittest.main()
