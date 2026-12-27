"""Build a fresh local Pages preview without switching branches or publishing."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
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
        extra = """<details>
      <summary>Как проверить архитектуру и подготовить отчёт?</summary>
      <p>В SSH Entware выполните <code>/opt/bin/opkg print-architecture</code>. Сверьте результат с IPK выбранного выпуска. Не подменяйте mipsel-3.10 на mipsel-3.4.</p>
      <p>Если в вашей версии есть <code>keen-pbr doctor</code>, выполните команду и просмотрите JSON перед отправкой. Не прикладывайте вывод status, конфиги или полный журнал.</p>
      <p><a href="demo.html">Проверить приоритет правил без роутера</a></p>
    </details>"""
        replacement = extra + "\n    " + anchor
    else:
        return html
    if extra in html:
        return html
    if html.count(anchor) != 1:
        raise ValueError(f"Check the insertion point in {name}")
    return html.replace(anchor, replacement)


def publication_files(pages):
    files = {name: integrate(name, pages.read(name).decode()).encode()
             for name in ("index.html", "install.html")}
    files.update({name: (ROOT / "site" / name).read_bytes() for name in ASSETS})
    for name in ("index.html", "install.html"):
        if b'href="demo.html"' not in files[name]:
            raise ValueError(f"{name}: missing demo link")
    for asset in ASSETS[1:]:
        if f'"{asset}"'.encode() not in files["demo.html"]:
            raise ValueError(f"demo.html: missing {asset}")
    if b"connect-src 'none'" not in files["demo.html"]:
        raise ValueError("The demo must remain offline")
    return files


def write_bundle(directory, base, files):
    if set(files) != {"index.html", "install.html", *ASSETS}:
        raise ValueError("unexpected Pages payload")
    manifest = {"gh-pages": base, "sha256": {}}
    path = directory / "demo-pages.zip"
    with ZipFile(path, "x", ZIP_DEFLATED) as out:
        for name, body in sorted(files.items()):
            manifest["sha256"][name] = sha256(body).hexdigest()
            out.writestr(name, body)
    (directory / "demo-pages.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                              encoding="utf-8")
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", action="store_true", help="prepare a five-file Pages overlay")
    options = parser.parse_args()
    base = subprocess.check_output(
        ["git", "rev-parse", "--verify", "origin/gh-pages^{commit}"], cwd=ROOT, text=True).strip()
    archive = subprocess.check_output(
        ["git", "archive", "--format=zip", base], cwd=ROOT)
    (ROOT / "build").mkdir(exist_ok=True)
    with ZipFile(BytesIO(archive)) as pages:
        files = publication_files(pages)
        if options.bundle:
            bundle = Path(tempfile.mkdtemp(prefix="site-delivery-", dir=ROOT / "build"))
            print(write_bundle(bundle, base, files))
        dest = Path(tempfile.mkdtemp(prefix="site-preview-", dir=ROOT / "build"))
        for item in pages.infolist():
            if item.filename not in files:
                pages.extract(item, dest)
        for name, content in files.items():
            (dest / name).write_bytes(content)
        print(dest / "index.html")
