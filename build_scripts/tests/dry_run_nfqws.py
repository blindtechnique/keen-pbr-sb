"""Optional offline engine test: point at extracted 1.5.2 config tree and matching native nfqws2."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

share = Path(__file__).resolve().parents[2] / "packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr"


def command(source, stock, temp):
    fields = dict(re.findall(r'(?m)^(\w+)="([^"]*)"', source))
    def args(key):
        words = re.sub(r'(?m)^\s*#.*$', '', fields[key]).split()
        return [v for w in words for v in (args(w[1:]) if w.startswith('$') else [w])]
    result = ["--dry-run", "--qnum=300", *args("NFQWS_BASE_ARGS")]
    for field in ("NFQWS_ARGS_CUSTOM", "NFQWS_ARGS_UDP"):
        if args(field):
            result.extend([*args(field), "--new"])
    # S51nfqws2 inserts this guard before both IP branches, even when
    # exclude.list is empty. Exercise the actual order and profile count.
    if args("NFQWS_ARGS_IPSET"):
        result.extend(["--hostlist-domains=@&()", "--hostlist=/opt/etc/nfqws2/lists/exclude.list", "--new"])
    for field in ("NFQWS_ARGS_QUIC", "NFQWS_ARGS"):
        if field == "NFQWS_ARGS_QUIC" and not args(field):
            continue
        if args("NFQWS_ARGS_IPSET"):
            result.extend([*args(field), *args("NFQWS_ARGS_IPSET"), "--ipset-ip=0.0.0.0", "--new"])
        result.extend([*args(field), *args("NFQWS_EXTRA_ARGS"), "--new"])
    (temp / "lists").mkdir(exist_ok=True)
    for arg in result:
        for name in re.findall(r'/opt/etc/nfqws2/lists/([\w.\-]+)',arg):
            (temp / "lists" / name).touch()
    blobs = temp / "blobs"
    blobs.mkdir(exist_ok=True)
    for folder in (share / "nfqws-blobs", stock / "blobs"):
        for blob in folder.glob("*.bin"):
            if not (blobs / blob.name).exists():
                (blobs / blob.name).symlink_to(blob.resolve())
    (temp / "lua").symlink_to((stock / "lua").resolve())
    return [s.replace("/opt/etc/nfqws2/", str(temp) + "/")
             .replace("/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua", str(share / "nfqws-lua/rotator-telemetry.lua"))
             .replace("/opt/var/run/keen-pbr-nfqws", str(temp))
             .replace("/var/run/keen-pbr-nfqws", str(temp))
             .replace("/opt/var/log/", str(temp) + "/") for s in result[:-1]]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine")
    parser.add_argument("stock", type=Path)
    opts = parser.parse_args()
    configs = sorted((share / "nfqws-strategies").glob("1.5.2 */nfqws2.conf"))
    if not configs:
        raise SystemExit("Missing profiles")
    for conf in configs:
        with tempfile.TemporaryDirectory() as tmp:
            args = command(conf.read_text(encoding="utf8"), opts.stock, Path(tmp))
            job = subprocess.run([opts.engine, *args], capture_output=True, text=True, timeout=15)
            if job.returncode:
                raise SystemExit(conf.parent.name + ": " + (job.stdout + job.stderr)[-1200:])
    print(f"Engine accepted {len(configs)} profiles")
