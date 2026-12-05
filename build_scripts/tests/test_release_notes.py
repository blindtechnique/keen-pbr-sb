"""No network, signing key, or real remote is needed to exercise both channels."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from build_scripts.release_notes import changes, render, sections


class ReleaseNotesTest(unittest.TestCase):
    version = "3.3.2-20261207000100"

    def test_exact_linked_heading_beats_pending_and_ignores_fenced_examples(self):
        journal = sections(f"""## [Unreleased]
Pending
## [v{self.version} · Alpha](url) — title
**Exact**
~~~
## [Other]
~~~
## [3.3.1]
Wrong""")
        self.assertEqual(changes(journal, {}, self.version), "**Exact**\n~~~\n## [Other]\n~~~")

    def test_never_reuse_old_series_summary_or_unchanged_pending(self):
        journal = {"3.3.2": "Historical", "3.3.2-20261205000000": "Old", "Unreleased": "- A"}
        self.assertEqual(changes(journal, journal, self.version), "")
        self.assertEqual(changes(dict(journal, Unreleased="- A\n- B"), journal, self.version), "- B")

    def test_pending_can_be_reordered_without_republishing_old_items(self):
        old = {"Unreleased": "- First\n  continued\n- Second"}
        current = {"Unreleased": "- New\n- Second\n- First continued\n- New"}
        self.assertEqual(changes(current, old, self.version), "- New")

    def test_same_channel_history_and_fallback_use_pinned_git_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = Path.cwd()
            try:
                os.chdir(tmp)
                def git(*args):
                    return subprocess.check_output(
                        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                         "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                        text=True, stderr=subprocess.STDOUT).strip()

                git("init", "-q")
                journal = Path("CHANGELOG.md")
                journal.write_text("## [Unreleased]\n- Old\n", encoding="utf-8")
                git("add", "CHANGELOG.md")
                git("commit", "-qm", "Before")
                git("tag", "v3.3.1")
                journal.write_text("## [Unreleased]\n- Old\n- [New](docs/new.md)\n", encoding="utf-8")
                git("commit", "-qam", "Alpha change")
                git("tag", "alpha-234-1")
                git("commit", "--allow-empty", "-qm", "A fix for @someone [skip ci]")
                source = git("rev-parse", "HEAD")
                main = render("main", self.version, source, "owner/repo")
                self.assertTrue(main.startswith("### Изменения этой версии\n\n- [New]("))
                self.assertIn("\n\n---\n\n[Полный журнал", main)
                self.assertIn(f"/blob/{source}/docs/new.md", main)
                self.assertIn("/compare/v3.3.1...", main)
                self.assertNotIn("- Old", main)
                alpha = render("alpha", self.version, source, "owner/repo")
                self.assertIn("/compare/alpha-234-1...", alpha)
                self.assertIn("`A fix for @someone`", alpha)
                self.assertNotIn("skip ci", alpha)
                self.assertNotIn("Alpha change", alpha)
                self.assertNotIn("docs/new.md", alpha)
            finally:
                os.chdir(original)

    def test_long_notes_keep_the_links_and_valid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = Path.cwd()
            try:
                os.chdir(tmp)
                Path("CHANGELOG.md").write_text("## [Unreleased]\n" + "Ж" * 60000, encoding="utf-8")
                body = render("main", self.version, "a" * 40, "owner/repo")
                self.assertLess(len(body.encode()), 50000)
                self.assertIn("/blob/main/CHANGELOG.md", body)
                self.assertIn("release-manifest.sig", body)
            finally:
                os.chdir(original)
