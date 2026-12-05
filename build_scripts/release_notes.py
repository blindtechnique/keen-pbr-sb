"""Render release descriptions from the pinned source. Never edit tags or files."""
import argparse
from pathlib import Path
import re
import subprocess
from urllib.parse import urljoin


def sections(markdown):
    result = {}
    current = None
    fence = ""
    for line in markdown.splitlines():
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)", line)
        if marker:
            mark, rest = marker.groups()
            if not fence:
                fence = mark
            elif mark.startswith(fence) and not rest.strip():
                fence = ""
        if not fence and re.match(r"^##(?:\s|$)", line):
            match = re.match(r"^##\s+\[([^\]]+)\](?:\([^)]+\))?(?:\s|$)", line)
            current = None
            if match:
                key = match[1].split(" · ", 1)[0].removeprefix("v")
                if key not in result:
                    current = result[key] = []
        elif current is not None:
            current.append(line)
    return {key: "\n".join(lines).strip() for key, lines in result.items()}


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=True).stdout.strip()


def previous_release(channel, source):
    if not Path(".git").exists():
        return ""
    pattern = "alpha-[0-9]*-[0-9]*" if channel == "alpha" else "v[0-9]*"
    # First parent avoids treating a merged side branch as the last release.
    try:
        return git("describe", "--first-parent", "--tags", "--abbrev=0",
                   "--match", pattern, source + "^")
    except subprocess.CalledProcessError:
        return ""


def changes(current, old, version):
    if version in current:
        return current[version]
    pending = current.get("Unreleased", "")
    prior = old.get("Unreleased", "")
    if not pending or pending == prior:
        return ""
    if not prior:
        return pending
    # Pending items can be prepended or reordered before the next tag.
    def items(text):
        return [item.strip() for item in re.split(r"(?m)(?=^[-*+] )", text) if item.strip()]

    seen = {" ".join(item.split()) for item in items(prior)}
    added = []
    for item in items(pending):
        key = " ".join(item.split())
        if key not in seen:
            seen.add(key)
            added.append(item)
    return "\n".join(added)


def legacy_summary(current, old, version):
    if version in current:
        return ""
    # Legacy journals used a base section. Never reuse a historical series
    # summary when there are already separate timestamped entries.
    match = re.fullmatch(r"(\d+\.\d+\.\d+)-\d{14}", version)
    if match:
        base = match[1]
        if not any(re.fullmatch(re.escape(base) + r"-\d{14}", key) for key in current):
            summary = current.get(base, "")
            if summary != old.get(base, ""):
                return summary
    return ""


def commit_summary(source, previous):
    if not Path(".git").exists():
        return ""
    span = previous + ".." + source if previous else source
    subjects = git("log", "--no-merges", "--format=%s", "-n", "100" if previous else "1", span)
    lines = []
    for subject in subjects.splitlines():
        subject = re.sub(r"\[(?:skip ci|ci skip)\]", "", subject, flags=re.I).strip()
        if subject:
            # Code spans keep commit subjects literal, including mentions and links.
            lines.append("- `" + subject.replace("`", "'") + "`")
    return "\n".join(lines)


def render(channel, version, source, repository):
    base = "https://github.com/" + repository
    pinned = f"{base}/blob/{source}/"
    journal = Path("CHANGELOG.md")
    current = sections(journal.read_text(encoding="utf-8-sig")) if journal.is_file() else {}
    previous = previous_release(channel, source)
    old = {}
    if previous:
        try:
            old = sections(git("show", previous + ":CHANGELOG.md"))
        except subprocess.CalledProcessError:
            pass  # Some early source revisions have no journal.
    body = changes(current, old, version)
    per_version = bool(body)
    if not body:
        body = legacy_summary(current, old, version)
    if body:
        body = re.sub(r"(\]\()([^\s()]+)(\))",
                      lambda m: m[1] + urljoin(pinned + "CHANGELOG.md", m[2]) + m[3], body)
    else:
        body = commit_summary(source, previous)
        per_version = bool(body and previous)
        body = body or "Подробности — в журнале изменений."
    if len(body.encode()) > 48000:
        body = body.encode()[:48000].decode(errors="ignore").rstrip() + "\n\n… См. полный журнал."
    # Contract with update_version.cpp. A series recap is for GitHub only.
    if per_version:
        body = "### Изменения этой версии\n\n" + body + "\n\n---"
    links = [f"[Полный журнал изменений]({base}/blob/{channel}/CHANGELOG.md)"]
    if previous:
        links.append(f"[Все коммиты]({base}/compare/{previous}...{source})")
    anchor = "#установка-alpha" if channel == "alpha" else ""
    links.append(f"[Установка и обновление]({pinned}README.md{anchor})")
    notice = ("Это тестовый выпуск Alpha. Он не меняет стабильный канал. "
              "Наличие пакета не означает проверку на каждой модели роутера."
              if channel == "alpha" else
              "Для обычного обновления используется выпуск с отметкой Latest.")
    return "\n\n".join([
        body, " · ".join(links), "---",
        f"**keen-pbr-sb {version}** · aarch64-3.10, mips-3.4, mipsel-3.4.",
        notice,
        "К пакетам приложены `SHA256SUMS`, `release-manifest.tsv` и `release-manifest.sig`.",
        f"[Исходный код]({base}/commit/{source}) · `{source}`.",
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--channel", choices=("alpha", "main"), required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--repository", required=True)
    print(render(**vars(parser.parse_args())))
