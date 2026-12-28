"""Produce a per-IPK CycloneDX inventory and a separate build-input record."""
import argparse
from email.parser import Parser
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from .check_docs import ROOT, VENDOR_NOTICES, check_licenses

spec = importlib.util.spec_from_file_location("ipk", ROOT / "build_scripts/validate-keenetic-ipk.py")
ipk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipk)


def digest(content):
    return [{"alg": "SHA-256", "content": hashlib.sha256(content).hexdigest()}]


def needed(content):
    # Never execute the target binary (including via ldd).
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work) / "target"
        binary.write_bytes(content)
        out = subprocess.check_output(["readelf", "-dW", binary], text=True,
                                      env={**os.environ, "LC_ALL": "C"}, timeout=30)
    return sorted(set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", out)))


def inventory(path, arch, source):
    members = ipk.read_ipk(path)
    with ipk.open_tar(ipk.find_archive(members, "control.tar")) as archive:
        entries = ipk.indexed_tar_members(archive, "control")
        control = Parser().parsestr(archive.extractfile(entries["control"]).read().decode())
    if not control["Version"] or control["Package"] != "keen-pbr" or not control["Depends"]:
        raise ValueError("incomplete package metadata")
    if control["Architecture"] and control["Architecture"].split("-")[0] != arch:
        raise ValueError("wrong architecture")
    files, libs = [], set()
    with ipk.open_tar(ipk.find_archive(members, "data.tar")) as archive:
        for name, entry in sorted(ipk.indexed_tar_members(archive, "data").items()):
            if not entry.isfile():
                continue
            content = archive.extractfile(entry).read()
            item = {"type": "file", "name": "/" + name, "hashes": digest(content)}
            if content.startswith(b"\x7fELF"):
                sonames = needed(content)
                libs.update(sonames)
                item["properties"] = [{"name": "elf:needed", "value": lib} for lib in sonames]
            files.append(item)
    deps = sorted({v.strip() for v in control["Depends"].replace("\n", " ").split(",") if v.strip()})
    components = [{"type": "library", "name": name, "bom-ref": kind + ":" + name,
                   "properties": [{"name": "keen-pbr:source", "value": kind}]}
                  for kind, names in (("opkg-required", deps), ("elf-needed", sorted(libs)))
                  for name in names]
    package = {"type": "application", "name": control["Package"], "version": control["Version"],
               "bom-ref": "ipk", "hashes": digest(path.read_bytes()), "components": files,
               "properties": [{"name": "opkg:architecture", "value": arch},
                              {"name": "git:source", "value": source}]}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": package}, "components": components,
            "dependencies": [{"ref": "ipk", "dependsOn": [c["bom-ref"] for c in components]}]}


def inputs(root, source):
    errors = list(check_licenses(root))
    if errors:
        raise ValueError("; ".join(errors))
    notices = {name: {"path": notice, "sha256": digest((root / "third_party" / name / notice)
                                                        .read_bytes())[0]["content"]}
               for name, notice in VENDOR_NOTICES.items()}
    manifest = json.loads((root / "frontend/package.json").read_text(encoding="utf-8"))
    lock = (root / "frontend/bun.lock").read_bytes()
    # Bun's text format in this project is JSON with trailing commas.
    clean = re.sub(r'("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])',
                   lambda m: m[1] or "", lock.decode())
    packages = json.loads(clean)["packages"]
    return {"source": source, "vendorNotices": notices,
            "bunLockSha256": digest(lock)[0]["content"],
            "frontend": {group: {k: packages[k][0] for k in manifest[group]}
                         for group in ("dependencies", "devDependencies")},
            "lockedPackages": sorted({row[0] for row in packages.values()}),
            "goModule": (root / "extensions/transport-manager/go.mod").read_text(encoding="utf-8")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipk", type=Path)
    parser.add_argument("--arch", required=True, choices=ipk.ELF_MACHINES)
    parser.add_argument("--source", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    reports = {"package.cdx.json": inventory(args.ipk, args.arch, args.source),
               "build-inputs.json": inputs(ROOT, args.source)}
    args.output.mkdir(parents=True, exist_ok=True)
    for name, report in reports.items():
        (args.output / name).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
