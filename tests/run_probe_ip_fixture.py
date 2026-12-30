"""Local-only handoff: the CI collector signs, the native probe consumes."""
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_scripts import probe_ip_feed as feed


def fixture(directory):
    def openssl(*args, data=None):
        return subprocess.run(["openssl", *args], input=data, capture_output=True,
                              check=True, timeout=10).stdout

    secret = openssl("genpkey", "-algorithm", "Ed25519")
    public = openssl("pkey", "-pubout", "-outform", "DER", data=secret)[-32:].hex()
    stamp = int(time.time()) - 60
    # A range contributes to the reference count, never to exact lookups.
    ips = [str(ipaddress.IPv4Address("8.8.8.0") + i) for i in range(1000)]
    ips.extend(["2607:f8b0::1234/128", "9.9.9.0/24"])
    row = dict(status="1", domains=[], urls=[], ips=ips)
    with patch.object(feed, "MIN_RECORDS", 1):
        payload = feed.build([row], stamp, 1256)
    blob = feed.sign(payload, secret.decode("ascii"), public)
    (directory / "exact-v1.bin").write_bytes(blob)
    (directory / "source").write_text(f"{stamp} {public}\n", encoding="ascii")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="kpbr-ip-handoff-") as work:
        fixture(Path(work))
        subprocess.run([sys.argv[1], "--test-case=signed collector to applied list*",
                        "--no-skip", "--no-version"], check=True, timeout=40,
                       env={**os.environ, "KPBR_TEST_IP_FEED": work})
        if not (Path(work) / "probe-ip-v1.bin").is_file():
            raise SystemExit("test did not consume the signed fixture")
