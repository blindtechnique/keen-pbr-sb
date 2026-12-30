from pathlib import Path
import tempfile
import unittest

from build_scripts.check_docs import check_examples, check_links, check_licenses, check_stable_commands


class CheckDocsTest(unittest.TestCase):
    def test_links_skip_examples_and_resolve_localized_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            page = root / "docs/content/docs/setup.ru.md"
            page.parent.mkdir(parents=True)
            page.with_name("help.ru.md").write_text("## Не работает\n", encoding="utf-8")
            (root / "file name.md").write_text("## A\n## A\n", encoding="utf-8")
            page.write_text(
                '[ru]({{< relref "/docs/help#не-работает" >}})\n'
                '[notes](../../../file%20name.md#a-1)\n'
                '~~~\n[ignore](bad.md)\n~~~\n[external](https://example.com)\n',
                encoding="utf-8")
            self.assertEqual(list(check_links(root, [page])), [])
            page.write_text('[broken](help.ru.md#wrong)\n[missing](other.md)\n'
                            '[outside](../../../../)\n', encoding="utf-8")
            self.assertEqual(len(list(check_links(root, [page]))), 3)

    def test_version_architecture_and_channel(self):
        examples = ('# keen-pbr-sb 3.5.0 · Alpha\n## Установка Alpha\n'
                    'mipsel-3.4\nhttps://raw.githubusercontent.com/blindtechnique/'
                    'keen-pbr-sb/alpha/install.sh\nTMPDIR=/tmp sh "$installer" --alpha\n')
        check = lambda s: list(check_examples(s, "3.5.0", "mipsel-3.4"))
        self.assertEqual(check(examples), [])
        centered = examples.replace('# keen-pbr-sb 3.5.0 · Alpha',
                                    '<h1 align="center">keen-pbr-sb 3.5.0 · Alpha</h1>')
        self.assertEqual(check(centered), [])
        self.assertTrue(check(centered.replace('3.5.0', '3.4.0')))
        self.assertTrue(check(centered.replace('--alpha', '--stable')))
        for stale in ("3.5.0", "mipsel-3.4", "Установка Alpha", "--alpha", "alpha/install.sh"):
            with self.subTest(stale=stale):
                self.assertTrue(check(examples.replace(stale, "obsolete")))
        self.assertEqual(check('# keen-pbr-sb\nmipsel-3.4\n'
                               'https://github.com/blindtechnique/keen-pbr-sb/releases/latest/download/install.sh'), [])

    def test_stable_download_url_is_not_a_raw_branch(self):
        text = ("   ```sh\n   curl https://blindtechnique.github.io/keen-pbr-sb/install.sh | sh\n   ```\n"
                "```sh\ncurl https://github.com/blindtechnique/keen-pbr-sb/releases/latest/download/install.sh\n```\n")
        self.assertEqual(list(check_stable_commands(text, "test")), [])
        for bad in (text.replace("github.com", "raw.githubusercontent.com"),
                    text.replace(" | sh", " | sh -s -- --alpha"), text.replace("https:", "http:")):
            self.assertTrue(list(check_stable_commands(bad, "test")))

    def test_untracked_component_is_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "third_party/extra").mkdir(parents=True)
            errors = list(check_licenses(root))
            self.assertTrue(any("extra:" in error for error in errors))
            self.assertTrue(any("fmt:" in error for error in errors))
