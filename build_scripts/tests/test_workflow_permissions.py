"""Guard the repository's workflow format without requiring a YAML package."""

import re
import unittest
from pathlib import Path


WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
PUBLISHERS = {
    ("probe-ip.yml", "publish"),
    ("release-keenetic.yml", "publish-release"),
    ("release-keenetic.yml", "upload-stable-candidate-artifact"),
    ("release-keenetic.yml", "upload-alpha-artifact"),
    ("repair-keenetic-installer.yml", "repair-installer"),
}


class WorkflowPermissionsTest(unittest.TestCase):
    def test_ip_signer_is_separate_from_collector_and_package_build(self):
        source = (WORKFLOWS / "probe-ip.yml").read_text(encoding="utf-8")
        collect, publish = source.split("\n  publish:\n")
        self.assertIn("github.ref == 'refs/heads/main'", collect)
        self.assertNotIn("secrets.", collect)
        self.assertIn("needs: collect", publish)
        self.assertIn("ref=refs/heads/probe-ip-data", publish)
        self.assertIn('git push origin "HEAD:$ref"', publish)
        self.assertNotIn("--force", publish)
        release = (WORKFLOWS / "release-keenetic.yml").read_text(encoding="utf-8")
        self.assertNotIn("PROBE_IP_SIGNING_KEY", release)
        self.assertIn("--check-published-for-release", release)
        self.assertIn('workflows: ["Release Keenetic IPK"]', collect)
        self.assertIn('types: [in_progress]', collect)
        self.assertIn("github.event.workflow_run.head_repository.full_name == github.repository", collect)
        self.assertIn("github.event.workflow_run.event == 'push'", collect)
        self.assertIn("github.event.workflow_run.event == 'workflow_dispatch'", collect)
        self.assertNotIn("github.event.workflow_run.head_sha", source)
        self.assertIn("probe_ip_feed.py --if-needed", collect)
        self.assertNotIn("actions: write", release)
        checks = [step for step in release.split("      - name: ")
                  if "python3 build_scripts/validate-keenetic-ipk.py" in step]
        self.assertTrue(checks)
        for step in checks:
            self.assertIn("PROBE_IP_PUBLIC_KEY: ${{ vars.PROBE_IP_PUBLIC_KEY }}", step)

    def test_pins_and_permissions(self):
        for path in WORKFLOWS.glob("*.y*ml"):
            with self.subTest(path=path.name):
                source = path.read_text(encoding="utf-8")
                header, jobs = source.split("\njobs:\n", 1)
                self.assertRegex(header, r"(?m)^permissions:\n  contents: read\n(?!  )")
                for step in re.split(r"(?m)^      - ", jobs):
                    for action in re.findall(r"(?m)^\s*uses:\s*(\S+)", step):
                        if not action.startswith("./"):
                            self.assertRegex(action, r"^[^@]+@[a-f0-9]{40}$")
                        if action.startswith("actions/checkout@"):
                            self.assertEqual(step.count("persist-credentials:"), 1)
                            self.assertIn("persist-credentials: false", step)
                for job in re.split(r"(?m)(?=^  [\w-]+:\s*$)", jobs):
                    if not job.strip():
                        continue
                    name = job.split(":", 1)[0].strip()
                    permissions = re.findall(r"(?m)^    permissions:.*(?:\n      .+)*", job)
                    expected = ["    permissions:\n      contents: write"] if (
                        path.name, name
                    ) in PUBLISHERS else []
                    self.assertEqual(permissions, expected, name)
