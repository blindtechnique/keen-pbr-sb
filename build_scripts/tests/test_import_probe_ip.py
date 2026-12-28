import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from build_scripts.import_probe_ip import HEADER, prepare, verify_records


OPENSSL = shutil.which("openssl")
if not OPENSSL and Path("C:/Program Files/Git/usr/bin/openssl.exe").exists():
    OPENSSL = "C:/Program Files/Git/usr/bin/openssl.exe"


class EvidenceTest(unittest.TestCase):
    def test_exact_fresh_ip_only(self):
        now = 1797110670
        line = b"8.8.8.8\t1797110670\n"
        self.assertEqual(verify_records(HEADER + line + b"2606:4700:4700::1111\t1797110670\n", now), 2)
        for invalid in [line, HEADER, HEADER + line * 2, HEADER + line + b"bad\n",
                        HEADER + line.replace(b"8.8.8.8", b"127.0.0.1"),
                        HEADER + line.replace(b"8.8.8.8", b"8.8.8.8/32"),
                        HEADER + line.replace(b"8.8.8.8", b"example.org")]:
            with self.assertRaises(ValueError):
                verify_records(invalid, now)
        for clock in (now - 1, now + 86401):
            with self.assertRaises(ValueError):
                verify_records(HEADER + line, clock)

    @unittest.skipUnless(OPENSSL, "openssl required")
    def test_bad_signature_cannot_replace_verified_file(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            private, pub, data, sig = (root / f for f in ("key", "pub", "data", "sig"))
            valid = HEADER + f"8.8.8.8\t{int(time.time())}\n".encode()
            data.write_bytes(valid)
            def run(*cmd):
                subprocess.run([OPENSSL, *cmd], check=True, capture_output=True)
            run("genrsa", "-out", private, "2048")
            run("pkey", "-in", private, "-pubout", "-out", pub)
            run("dgst", "-sha256", "-sign", private, "-out", sig, data)
            self.assertEqual(prepare(data, sig, pub, root, OPENSSL), 1)
            data.write_bytes(valid.replace(b"8.8.8.8", b"9.9.9.9"))
            with self.assertRaises(subprocess.CalledProcessError):
                prepare(data, sig, pub, root, OPENSSL)
            self.assertEqual((root / "probe-ip-registry.tsv").read_bytes(), valid)
