"""Verify an independent, signed exact-IP snapshot on the operator's machine."""
import argparse
import ipaddress
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


HEADER = b"# keen-pbr-ip-evidence-v1\n"
LIMIT = 65536


def verify_records(data, now):
    if not data.startswith(HEADER) or not data.endswith(b"\n") or len(data) > LIMIT:
        raise ValueError("invalid IP evidence format or size")
    seen = set()
    for row in data[len(HEADER):-1].split(b"\n"):
        address, stamp = row.decode("ascii").split("\t")
        ip = ipaddress.ip_address(address)
        if (address != str(ip) or "%" in address or not ip.is_global or ip.is_multicast
                or ip.is_reserved or ip in seen or
                (ip.version == 6 and (ip.packed[0] >> 5 != 1 or ip.sixtofour or ip.teredo))):
            raise ValueError("expected unique canonical public IP")
        if len(stamp) != 10 or not stamp.isdecimal() or not 0 <= now - int(stamp) <= 86400:
            raise ValueError("expired or future IP confirmation")
        seen.add(ip)
    return len(seen)


def prepare(snapshot, signature, key, directory, openssl="openssl"):
    with snapshot.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT or not 0 < signature.stat().st_size <= 8192:
        raise ValueError("invalid input size")
    # Verify the exact bytes that will be installed; never re-read the input.
    subprocess.run([openssl, "dgst", "-sha256", "-verify", str(key),
                    "-signature", str(signature)], input=data, check=True,
                   stdout=subprocess.DEVNULL, timeout=15)
    count = verify_records(data, int(time.time()))
    target = directory / "probe-ip-registry.tsv"
    if target.is_symlink() or any(target.resolve() == p.resolve() for p in (snapshot, signature, key)):
        raise ValueError("use a separate output directory")
    stream = tempfile.NamedTemporaryFile(dir=directory, delete=False)
    temp = Path(stream.name)
    try:
        with stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("snapshot", "signature", "trusted-key", "output-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        print("Verified IPs:", prepare(args.snapshot, args.signature, args.trusted_key,
                                       args.output_dir, shutil.which("openssl") or "openssl"))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
