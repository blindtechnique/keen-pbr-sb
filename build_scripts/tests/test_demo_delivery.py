import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from build_scripts.preview_site import ASSETS, integrate, publication_files, write_bundle


class DemoDeliveryTest(unittest.TestCase):
    def test_only_reviewed_files_and_idempotent_links(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            with ZipFile(root / "pages.zip", "w") as archive:
                archive.writestr("index.html", '<a class="btn btn--ghost" href="#shots">Посмотреть панель</a>')
                archive.writestr("install.html", '<p class="guide__help">')
                archive.writestr("untouched.txt", "do not publish")
            with ZipFile(root / "pages.zip") as archive:
                files = publication_files(archive)
            for name in ("index.html", "install.html"):
                page = files[name].decode()
                self.assertEqual(integrate(name, page), page)
                self.assertEqual(page.count('href="demo.html"'), 1)
            with ZipFile(write_bundle(root, "base", files)) as delivery:
                metadata = json.loads((root / "demo-pages.json").read_text())
                self.assertEqual(metadata["gh-pages"], "base")
                self.assertEqual(set(delivery.namelist()), {"index.html", "install.html", *ASSETS})
                for name in delivery.namelist():
                    self.assertEqual(metadata["sha256"][name], hashlib.sha256(delivery.read(name)).hexdigest())

    def test_changed_page_requires_review(self):
        with self.assertRaises(ValueError):
            integrate("index.html", "<html>new layout</html>")
