"""Build a fresh local Pages preview without switching branches or publishing."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import re
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ("demo.html", "demo.css", "demo.js")


def integrate(name, html):
    if name == "index.html":
        anchor = '<a class="btn btn--ghost" href="#shots">Посмотреть панель</a>'
        extra = '<a class="btn btn--ghost" href="demo.html">Попробовать демо</a>'
        replacement = anchor + "\n          " + extra
    elif name == "install.html":
        anchor = '<p class="guide__help">'
        extra = """<details class="guide-details">
      <summary>Как проверить правила и подготовить отчёт без паролей?</summary>
      <p><a href="demo.html">Попробовать демо без роутера</a>: выберите устройство, измените расписание и проверьте переход на резервный VPN.</p>
      <p>Если вопрос о своей установке, выполните <code>keen-pbr doctor</code> в SSH Entware и просмотрите отчёт перед отправкой. Команда не отправляет его автоматически. Не прикладывайте конфигурацию, резервную копию или полный журнал.</p>
    </details>"""
        replacement = extra + "\n    " + anchor
    else:
        return html
    if extra in html:
        return html
    if html.count(anchor) != 1 or 'href="demo.html"' in html:
        raise ValueError(f"Check the insertion point in {name}")
    return html.replace(anchor, replacement)


PAGES = ("index.html", "install.html")
IMAGE = re.compile(r"assets/img/[a-z0-9-]+\.webp")
RELEASES = "assets/releases.js"


def publication_files(pages, refresh=None):
    files = {}
    for name in PAGES:
        original = pages.read(name)
        source = (refresh / name).read_bytes() if refresh else original
        files[name] = integrate(name, source.decode()).encode()
    if refresh:
        if (refresh / RELEASES).is_file():
            pages.getinfo(RELEASES)
            files[RELEASES] = (refresh / RELEASES).read_bytes()
        # Only replace WebP files referenced by the reviewed homepage. Never
        # collect an entire staging directory (it may also hold test data).
        names = set(IMAGE.findall(files["index.html"].decode()))
        if not names or names != set(IMAGE.findall(pages.read("index.html").decode())):
            raise ValueError("Check gallery changes against the base homepage")
        for name in sorted(names):
            pages.getinfo(name)
            image = (refresh / "images" / Path(name).name).read_bytes()
            if image[:4] != b"RIFF" or image[8:12] != b"WEBP":
                raise ValueError(f"{name}: expected a WebP screenshot")
            files[name] = image
    files.update({name: (ROOT / "site" / name).read_bytes() for name in ASSETS})
    files["demo.html"] = files["demo.html"].replace(
        b"<!-- pages-navigation -->",
        '<p><a href="./index.html#shots">Посмотреть панель</a> · <a href="./install.html#prepare">Как установить</a></p>'.encode())
    for name in PAGES:
        if b'href="demo.html"' not in files[name]:
            raise ValueError(f"{name}: missing demo link")
    for asset in ASSETS[1:]:
        if f'"{asset}"'.encode() not in files["demo.html"]:
            raise ValueError(f"demo.html: missing {asset}")
    if b"connect-src 'none'" not in files["demo.html"]:
        raise ValueError("The demo must remain offline")
    return files


def write_bundle(directory, base, files, pages=None):
    required = {*PAGES, *ASSETS}
    if not required <= files.keys() or any(not IMAGE.fullmatch(k) for k in files.keys() - required - {RELEASES}):
        raise ValueError("unexpected Pages payload")
    manifest = {"gh-pages": base, "sha256": {}}
    if pages is not None:
        manifest["before"] = {name: sha256(pages.read(name)).hexdigest() if name in pages.namelist()
                              else None for name in sorted(files)}
    path = directory / "demo-pages.zip"
    with ZipFile(path, "x", ZIP_DEFLATED) as out:
        for name, body in sorted(files.items()):
            manifest["sha256"][name] = sha256(body).hexdigest()
            out.writestr(name, body)
    (directory / "demo-pages.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                              encoding="utf-8")
    return path


def snapshot_archive(directory):
    """Read an exported Pages tree without adding local scripts or Git metadata."""
    data = BytesIO()
    with ZipFile(data, "w") as archive:
        for path in sorted(directory.rglob("*")):
            name = path.relative_to(directory).as_posix()
            if name not in {*PAGES, *ASSETS, ".nojekyll", "install.sh", "robots.txt", "sitemap.xml"} and not name.startswith("assets/"):
                continue
            if path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(directory.resolve()):
                archive.write(path, name)
    return data.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", action="store_true", help="prepare reviewed changes only")
    parser.add_argument("--snapshot", type=Path, help="local Pages export instead of origin/gh-pages")
    parser.add_argument("--refresh", type=Path, help="edited HTML and matching images/ directory")
    options = parser.parse_args()
    if options.snapshot:
        archive = snapshot_archive(options.snapshot)
        base = None
    else:
        base = subprocess.check_output(
            ["git", "rev-parse", "--verify", "origin/gh-pages^{commit}"], cwd=ROOT, text=True).strip()
        archive = subprocess.check_output(
            ["git", "archive", "--format=zip", base], cwd=ROOT)
    (ROOT / "build").mkdir(exist_ok=True)
    with ZipFile(BytesIO(archive)) as pages:
        files = publication_files(pages, options.refresh)
        if options.bundle:
            bundle = Path(tempfile.mkdtemp(prefix="site-delivery-", dir=ROOT / "build"))
            print(write_bundle(bundle, base, files, pages))
        dest = Path(tempfile.mkdtemp(prefix="site-preview-", dir=ROOT / "build"))
        for item in pages.infolist():
            if item.filename not in files:
                pages.extract(item, dest)
        for name, content in files.items():
            (dest / name).parent.mkdir(parents=True, exist_ok=True)
            (dest / name).write_bytes(content)
        print(dest / "index.html")
