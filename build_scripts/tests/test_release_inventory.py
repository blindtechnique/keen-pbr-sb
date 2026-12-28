import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from build_scripts import release_inventory as report
from build_scripts.tests.test_validate_keenetic_ipk import make_ipk


class InventoryTest(unittest.TestCase):
    def test_build_inputs_separate(self):
        source = report.inputs(report.ROOT, "test")
        self.assertIn("doctest", source["vendorNotices"])
        self.assertTrue(source["frontend"]["dependencies"]["react"].startswith("react@"))
        self.assertIn("typescript", source["frontend"]["devDependencies"])

    @patch.object(report, "needed", return_value=["libc.so.6"])
    def test_actual_payload_and_dependency_sources(self, needed):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.ipk"
            for outer_tar in (True, False):
                make_ipk(path, outer_tar=outer_tar)
                result = report.inventory(path, "aarch64", "local")
                ipk = result["metadata"]["component"]
                self.assertEqual(ipk["hashes"][0]["content"], hashlib.sha256(path.read_bytes()).hexdigest())
                self.assertTrue(any(f["name"].endswith("/keen-pbr") for f in ipk["components"]))
                deps = result["dependencies"][0]["dependsOn"]
                self.assertIn("opkg-required:dnsmasq", deps)
                self.assertIn("elf-needed:libc.so.6", deps)
                self.assertFalse(any("doctest" in key for key in deps))
                self.assertEqual(result, report.inventory(path, "aarch64", "local"))

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("readelf"), "Linux readelf")
    def test_real_dynamic_elf(self):
        self.assertTrue(report.needed(Path(sys.executable).read_bytes()))
