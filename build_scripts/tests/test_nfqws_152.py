"""Guard both the opt-in set and the local profiles it extends."""
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "build_scripts"
GEN = BUILD / "build-nfqws-strategies.py"
SHARE = ROOT / "packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies"
parse = runpy.run_path(str(BUILD / "check-nfqws-assets.py"))["parse_shell_assignments"]


def block(words, marker):
    start = words.index(marker)
    return words[start:next((i for i in range(start+1, len(words))
                             if words[i].startswith("--new")), len(words))]


class ModernProfiles(unittest.TestCase):
    def test_operational_differences_are_not_just_filenames(self):
        audit = runpy.run_path(str(BUILD / "compare_nfqws_editions.py"))
        pairs = list(audit["compare"]())
        self.assertEqual(len(pairs), 16)
        for label, _, changes in pairs:
            self.assertTrue(any("arguments/order" in c or "selectors/order" in c
                                for c in changes), label)
        plan = audit["plan"]
        compare = audit["changes"]
        sample = 'NFQWS_ARGS="--filter-tcp=443 --lua-desync=one --new --skip --filter-udp=443"'
        self.assertEqual(plan(sample), plan('NFQWS_ARGS="--filter-tcp=443 --lua-desync=one"'))
        self.assertEqual(list(compare(plan(sample), plan(sample.replace("=443", "=853")))),
                         ["NFQWS_ARGS:selectors/order"])
        self.assertEqual(list(compare(plan(sample), plan(sample.replace("one", "two")))),
                         ["NFQWS_ARGS:arguments/order"])

    def test_circular_owns_only_numbered_actions(self):
        for path in SHARE.glob("1.5.2 */nfqws2.conf"):
            fields = parse(path.read_text(encoding="utf8"))
            for key in ("NFQWS_ARGS", "NFQWS_ARGS_QUIC", "NFQWS_ARGS_UDP", "NFQWS_ARGS_CUSTOM"):
                with self.subTest(profile=path.parent.name, key=key):
                    for section in re.split(r"--new(?:=\S+)?\s+", fields[key]):
                        _, found, plan = section.partition("--lua-desync=circular:")
                        if not found:
                            continue
                        slots = set()
                        for action in plan.split()[1:]:
                            if action.startswith("--lua-desync="):
                                match = re.search(r":strategy=(\d+)(?::|$)", action)
                                self.assertIsNotNone(match, action)
                                slots.add(int(match[1]))
                        self.assertTrue(slots)
                        self.assertEqual(slots, set(range(1, max(slots) + 1)))

    def test_projection_and_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run([sys.executable, str(GEN), "--modern", d], check=True)
            files = lambda root: {p.relative_to(root): p.read_bytes()
                                  for p in root.glob("1.5.2 */*") if p.is_file()}
            self.assertEqual(files(Path(d)), files(SHARE))
        profiles = sorted(SHARE.glob("1.5.2 */nfqws2.conf"))
        self.assertEqual(len(profiles), 16)
        for path in profiles:
            with self.subTest(profile=path.parent.name):
                raw = path.read_text(encoding="utf8")
                source = raw.splitlines()[0].split("rollback: ")[1]
                old = parse((SHARE / source / path.name).read_text(encoding="utf8"))
                new = parse(raw)
                a = old["NFQWS_ARGS_CUSTOM"].split()
                b = new["NFQWS_ARGS_CUSTOM"].split()
                self.assertIn("853", new["TCP_PORTS"].split(","))
                for marker in ("--new=dns_dot_ip", "--new=webrtc_passthrough"):
                    if marker == "--new=webrtc_passthrough" and marker not in a:
                        continue
                    self.assertEqual(block(a, marker), block(b, marker))
                # The first profile may be unnamed. The entire contiguous
                # DNS pair must still have its exact old selectors/actions.
                start = next(i for i,t in enumerate(a) if t == "--filter-tcp=443,853")
                end = a.index("--new=dns_dot_ip")
                self.assertIn(" ".join(a[start:end]), " ".join(b))
                if "--new=discord_udp" in a:
                    for marker in (x for x in a if x.startswith("--new=discord")):
                        def actions(words):
                            return [x.split(":kpbr_watch=")[0] for x in block(words, marker)
                                    if x.startswith(("--filter-", "--hostlist", "--lua-desync="))]
                        self.assertEqual(actions(a), actions(b))
                self.assertEqual("kpbr_discord_fullsession=" in " ".join(b), source == "03 max")
                enabled = source.startswith(("02 ", "03 ", "ver8 ", "ver9 ", "ver10 "))
                self.assertEqual("success_detector=keen_pbr_video_progress" in raw, enabled)
                if enabled:
                    self.assertRegex(raw, r"key=yt_quic:hostkey=host_ip:success_detector=keen_pbr_video_progress")
                tcp = new["NFQWS_ARGS"]
                self.assertLess(tcp.index("--payload=http_req"), tcp.index("--lua-desync=circular:"))
                self.assertNotIn("--ipset-exclude=", new["NFQWS_ARGS_QUIC"])
                for key in ("MODE_ALL", "MODE_LIST", "NFQWS_ARGS_IPSET"):
                    self.assertIn("ipset_exclude.list", new[key])
