import hashlib
import json
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from build_scripts.preview_site import ASSETS, integrate, publication_files, snapshot_archive, write_bundle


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

    def test_offline_snapshot_bundles_only_referenced_screens_and_records_base(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            base = root / "base"
            refresh = root / "refresh"
            (base / "assets/img").mkdir(parents=True)
            (refresh / "images").mkdir(parents=True)
            name = "assets/img/rules.webp"
            index = ('<a class="btn btn--ghost" href="#shots">Посмотреть панель</a>'
                     f'<img src="{name}?v=1">')
            for doc in (base, refresh):
                (doc / "index.html").write_text(index, encoding="utf-8")
                (doc / "install.html").write_text('<p class="guide__help">', encoding="utf-8")
            (base / name).write_bytes(b"old")
            (base / "assets/releases.js").write_bytes(b"old news")
            (refresh / "assets").mkdir()
            (refresh / "assets/releases.js").write_bytes(b"new news")
            (refresh / "assets/app.js").write_bytes(b"never copy")
            (base / "install.sh").write_bytes(b"not in bundle")
            (refresh / "install.sh").write_bytes(b"never copy")
            (refresh / "images/other.webp").write_bytes(b"never copy")
            photo = refresh / "images/rules.webp"
            photo.write_bytes(b"RIFF1234WEBPdata")
            with ZipFile(BytesIO(snapshot_archive(base))) as archive:
                files = publication_files(archive, refresh)
                bundle = write_bundle(root, None, files, archive)
                photo.write_bytes(b"wrong file")
                with self.assertRaises(ValueError):
                    publication_files(archive, refresh)
                (refresh / "index.html").write_text(index.replace("rules", "missing"), encoding="utf-8")
                with self.assertRaises(ValueError):
                    publication_files(archive, refresh)
            with ZipFile(bundle) as delivery:
                self.assertEqual(set(delivery.namelist()), {"index.html", "install.html", name, "assets/releases.js", *ASSETS})
                self.assertEqual(delivery.read("assets/releases.js"), b"new news")
                self.assertIn(b"./index.html#shots", delivery.read("demo.html"))
                self.assertEqual(delivery.read(name), b"RIFF1234WEBPdata")
            meta = json.loads((root / "demo-pages.json").read_text())
            self.assertIsNone(meta["gh-pages"])
            self.assertIsNone(meta["before"]["demo.html"])
            self.assertEqual(meta["before"][name], hashlib.sha256(b"old").hexdigest())
            for bad in ["install.sh", "assets/app.js", "../bad", "assets/img/../../test.webp"]:
                with self.assertRaises(ValueError):
                    write_bundle(root, None, {**files, bad: b""})

    def test_changed_page_requires_review(self):
        with self.assertRaises(ValueError):
            integrate("index.html", "<html>new layout</html>")
