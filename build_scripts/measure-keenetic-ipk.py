#!/usr/bin/env python3
"""Compare on-disk IPK payloads without installing them or executing binaries."""

from pathlib import Path
import argparse
import runpy


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory with one IPK per architecture")
    args = parser.parse_args()
    validator = runpy.run_path(str(Path(__file__).with_name("validate-keenetic-ipk.py")))
    print("arch\tipk_bytes\tregular_payload_bytes\tdaemon_bytes")
    profiles = runpy.run_path(str(Path(__file__).with_name("resolve-release-source.py")))
    for target in profiles["ARCHITECTURES"]:
        arch = target["config"]
        matches = list(args.directory.glob(f"keen-pbr_*_keenetic_{arch}.ipk"))
        if len(matches) != 1:
            parser.error(f"{arch}: expected one package, got {len(matches)}")
        path = matches[0]
        members = validator["read_ipk"](path)
        with validator["open_tar"](validator["find_archive"](members, "data.tar")) as data:
            files = validator["indexed_tar_members"](data, "data archive")
            daemon = files["opt/usr/bin/keen-pbr"]
            if not daemon.isfile():
                parser.error(f"{arch}: no daemon executable")
            with data.extractfile(daemon) as stream:
                validator["validate_elf"](daemon, stream.read(20), target["arch"])
            payload = sum(entry.size for entry in files.values() if entry.isfile())
            print(arch, path.stat().st_size, payload, daemon.size, sep="\t")


if __name__ == "__main__":
    main()
