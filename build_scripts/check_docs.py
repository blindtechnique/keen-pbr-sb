"""Offline checks for repository links, release examples and license inventory."""
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
LINK = re.compile(r'\]\(\s*(?:<([^>\n]+)>|([^\s)]+))|^\s*\[[^]]+\]:\s*(\S+)|\b(?:href|src)="([^"]+)"')


def prose(text):
    fence = None
    for line_no, line in enumerate(text.splitlines(), 1):
        marker = FENCE.match(line)
        if marker:
            if not fence:
                fence = marker[1]
            elif marker[1].startswith(fence):
                fence = None
        elif not fence:
            yield line_no, line


def anchors(text):
    result = set()
    for _, line in prose(text):
        result.update(re.findall(r'<(?:a|h[1-6])\s+(?:name|id)="([^"]+)"', line))
        heading = re.match(r'^#{1,6}\s+(.+)$', line)
        if not heading:
            continue
        label = re.sub(r'\[([^]]+)\]\([^)]+\)', r'\1', heading[1]).strip().lower()
        slug = re.sub(r'[^\w -]', '', label).replace(' ', '-')
        name = slug
        i = 0
        while name in result:
            i += 1
            name = f"{slug}-{i}"
        result.add(name)
    return result


def link_target(root, page, path):
    if not path:
        return page
    if path.startswith("/"):
        if page.is_relative_to(root / "docs/content"):
            if path.startswith("/docs/"):
                base = root / "docs/content" / path.lstrip("/")
                suffix = ".ru.md" if page.name.endswith(".ru.md") else ".md"
                return (base / ("_index" + suffix) if base.is_dir()
                        else base.with_suffix(suffix)).resolve()
            return (root / "docs/static" / path.lstrip("/")).resolve()
        return (root / path.lstrip("/")).resolve()
    return (page.parent / path).resolve()


def check_links(root, files):
    index = {}
    for page in files:
        for num, line in prose(page.read_text(encoding="utf-8")):
            line = re.sub(r'\{\{<\s+relref\s+"([^"]+)"\s*>\}\}', r'\1', line)
            for match in LINK.finditer(line):
                link = next(group for group in match.groups() if group)
                ref = urlsplit(link)
                if ref.scheme or ref.netloc:
                    continue
                path = unquote(ref.path)
                target = link_target(root, page, path)
                prefix = f"{page.relative_to(root)}:{num}: {link}"
                if not target.is_relative_to(root) or not target.exists():
                    yield f"{prefix}: missing local target"
                elif ref.fragment and target.suffix == ".md":
                    if target not in index:
                        index[target] = anchors(target.read_text(encoding="utf-8"))
                    if unquote(ref.fragment) not in index[target]:
                        yield f"{prefix}: missing heading"


def check_examples(readme, version, workflow):
    heading = re.search(r"^# keen-pbr-sb(.*)$", readme, re.M)
    if not heading:
        heading = re.search(r'^<h1 align="center">keen-pbr-sb([^<\n]*)</h1>$', readme, re.M)
    if not heading:
        yield "README.md: missing package heading"
        return
    title = heading[1]
    declared = re.search(r"\d+\.\d+\.\d+", title)
    if declared and declared[0] != version:
        yield "README.md: headline version differs from version.mk"
    alpha = "alpha" in title.lower()
    if alpha:
        if not declared:
            yield "README.md: missing Alpha version"
        if "установка-alpha" not in anchors(readme):
            yield "README.md: missing release-notes installation anchor"
        if "/keen-pbr-sb/alpha/install.sh" not in readme:
            yield "README.md: missing Alpha installer"
        commands = re.findall(r'^[ \t]*TMPDIR=.*?\bsh\s+[^\n]+', readme, re.M)
        if not commands or any(not re.search(r" --alpha(?:\s|$)", cmd) for cmd in commands):
            yield "README.md: Alpha command does not select Alpha"
    elif STABLE_INSTALLER not in readme:
        yield "README.md: missing GitHub Latest installer"
    elif re.search(r"(?m)^[^\n]*\bsh\b[^\n]* --alpha\b", readme):
        yield "README.md: Stable instructions must not select Alpha"
    targets = set(re.findall(r"\b(?:aarch64|mipsel|mips)-\d+\.\d+\b", workflow))
    if not targets:
        yield "Release workflow: cannot find target architectures"
    for arch in sorted(targets):
        if arch not in readme:
            yield f"README.md: missing release target {arch}"


VENDOR_NOTICES = {
    "cpp-httplib": "LICENSE", "cpptrace": "LICENSE",
    "doctest": "LICENSE.txt", "fmt": "LICENSE",
    "nlohmann_json": "LICENSE.MIT", "rapidxml": "license.txt",
}


def check_licenses(root):
    expected = VENDOR_NOTICES
    vendor = root / "third_party"
    for component, notice in sorted(expected.items()):
        path = vendor / component / notice
        if not path.is_file() or path.stat().st_size == 0:
            yield f"{component}: missing or empty {notice}"
    for path in sorted(vendor.iterdir()):
        if path.is_dir() and not path.name.startswith(".") and path.name not in expected:
            yield f"{path.name}: record license notice for new dependency"


def check_support(root, workflow):
    templates = root / ".github/ISSUE_TEMPLATE"
    settings = (templates / "config.yml").read_text(encoding="utf-8")
    for token in ("blank_issues_enabled: false", "/security/policy", "/docs/compatibility.md"):
        if token not in settings:
            yield f"Issue chooser: missing {token}"
    for name in ("installation.md", "bug.md"):
        header = (templates / name).read_text(encoding="utf-8").split("---", 2)
        if len(header) != 3 or not all(f"\n{key}:" in header[1] for key in ("name", "about", "title")):
            yield f"{name}: incomplete Issue template"
    english = (root / "README.en.md").read_text(encoding="utf-8")
    matrix = (root / "docs/compatibility.md").read_text(encoding="utf-8")
    for arch in sorted(set(re.findall(r"\b(?:aarch64|mipsel|mips)-\d+\.\d+\b", workflow))):
        if arch not in english or arch not in matrix:
            yield f"Support docs: missing {arch}"
    for path in ["README.md", "README.en.md", "docs/compatibility.md", "CONTRIBUTING.md",
                 ".github/ISSUE_TEMPLATE/bug.md"]:
        if "keen-pbr doctor" not in (root / path).read_text(encoding="utf-8"):
            yield f"{path}: missing doctor instructions"
    for lang in ("", ".ru"):
        cli = root / f"docs/content/docs/cli{lang}.md"
        if "| `doctor` |" not in cli.read_text(encoding="utf-8"):
            yield f"{cli.name}: missing doctor reference"
    yield from check_stable_commands(english, "README.en.md")
    russian = (root / "README.md").read_text(encoding="utf-8")
    if "установка-alpha" not in anchors(russian):
        yield from check_stable_commands(russian, "README.md")


STABLE_INSTALLER = "https://github.com/blindtechnique/keen-pbr-sb/releases/latest/download/install.sh"
PAGES_INSTALLER = "https://blindtechnique.github.io/keen-pbr-sb/install.sh"


def check_stable_commands(text, name):
    """Check executable examples, not just URL fragments in the surrounding prose."""
    blocks = re.findall(r"^\s*```sh\n(.*?)^\s*```", text, re.M | re.S)
    urls = [url for block in blocks for url in re.findall(r"https?://\S+/install\.sh\S*", block)]
    if sorted(urls) != sorted([PAGES_INSTALLER, STABLE_INSTALLER]):
        yield f"{name}: expected the Pages installer and GitHub Latest fallback"
    if any(" --alpha" in block for block in blocks):
        yield f"{name}: Alpha command in Stable instructions"


def main():
    docs = [ROOT / "README.md", ROOT / "CHANGELOG.md", *sorted((ROOT / "docs").rglob("*.md"))]
    version = re.search(r"^KEEN_PBR_VERSION=(\S+)", (ROOT / "version.mk").read_text(), re.M)[1]
    workflow = (ROOT / ".github/workflows/release-keenetic.yml").read_text(encoding="utf-8")
    docs.extend(ROOT / name for name in ("README.en.md", "SECURITY.md", "CONTRIBUTING.md",
                ".github/ISSUE_TEMPLATE/installation.md", ".github/ISSUE_TEMPLATE/bug.md"))
    errors = list(check_links(ROOT, docs))
    errors.extend(check_support(ROOT, workflow))
    errors.extend(check_examples(docs[0].read_text(encoding="utf-8"), version, workflow))
    errors.extend(check_licenses(ROOT))
    for error in errors:
        print(error, file=sys.stderr)
    print(f"Checked {len(docs)} Markdown files and release examples for {version}: {len(errors)} errors")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
