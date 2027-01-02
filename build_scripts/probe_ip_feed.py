"""Build the exact-IP probe index on CI. Never send router observations upstream."""
import argparse
import datetime as dt
import email.utils
import gzip
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time
import urllib.request


SOURCE = "https://blockedin.org/api/v3/snapshot/"
COUNTER = "https://usher2.club/d1_ipblock.json"
COUNTER_HISTORY = "https://usher2.club/d15_ipblock.json"
PUBLISHED = "https://raw.githubusercontent.com/blindtechnique/keen-pbr-sb/probe-ip-data/exact-v1.bin"
HEADER = struct.Struct("!8sQIIII")
MAGIC = b"KPBRIP01"
LIMIT = 65536
MIN_RECORDS = 1_000_000
DAY = 86400
MAX_COUNTER_AGE = 4 * DAY
MAX_SNAPSHOT_DATE_LAG = 4  # UTC calendar days, not the lifetime of the downloaded index
# Do not route a shared proxy just because it has an IP-only register entry.
# https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
SHARED = tuple(map(ipaddress.ip_network, """
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20
197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13
104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32
2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
2a06:98c0::/29 2c0f:f248::/32
""".split()))


def distinct_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous JSON")
    return result


def records(stream, stamp):
    """Stream one {date: [objects...]} without loading a 1 GiB JSON tree."""
    decoder = json.JSONDecoder(object_pairs_hook=distinct_keys)
    remaining = 1536 * 1024**2
    buf = ""
    pos = 0

    def refill():
        nonlocal buf, pos, remaining
        chunk = stream.read(256 * 1024)
        remaining -= len(chunk.encode("utf-8"))
        if remaining < 0 or len(buf) - pos > 8 * 1024**2:
            raise ValueError("oversized snapshot or record")
        buf = buf[pos:] + chunk
        pos = 0
        return bool(chunk)

    def peek():
        nonlocal pos
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n":
                pos += 1
            if pos < len(buf) or not refill():
                return buf[pos:pos + 1]

    def expect(char):
        nonlocal pos
        if peek() != char:
            raise ValueError("invalid or truncated snapshot")
        pos += 1

    def value():
        nonlocal pos
        while True:
            try:
                item, pos = decoder.raw_decode(buf, pos)
                return item
            except json.JSONDecodeError:
                if not refill():
                    raise ValueError("invalid snapshot JSON") from None

    expect("{")
    if peek() != '"':
        raise ValueError("missing snapshot date")
    day = dt.date.fromisoformat(value())
    published = dt.datetime.fromtimestamp(stamp, dt.timezone.utc).date()
    if not 0 <= (published - day).days <= MAX_SNAPSHOT_DATE_LAG:
        raise ValueError(f"snapshot date {day} disagrees with Last-Modified {published}")
    expect(":")
    expect("[")
    while True:
        if peek() != "{":
            raise ValueError("expected record")
        yield value()
        if peek() == "]":
            break
        expect(",")
    expect("]")
    expect("}")
    if peek():
        raise ValueError("trailing data")


def latest_sample(points, now):
    if not isinstance(points, list) or not points:
        raise ValueError("missing Usher II data")
    values = {}
    for point in points:
        x, y = point["x"], point["y"]
        if (type(x) is not int or type(y) is not int or not 0 < y <= 2**32
                or not 0 < x <= now or x in values):
            raise ValueError("invalid Usher II data")
        values[x] = y
    latest = max(values)
    return latest, values[latest]


def agree(total, reference):
    # The feeds do not refresh at the same instant (observed 32544 vs 32540).
    return 0 < reference < 2**32 and abs(total - reference) <= min(64, reference // 1000)


def eligible(ip):
    """Apply the same public-address policy before export and before signing."""
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and (ip.version == 4 or (ip.packed[0] >> 5 == 1 and not ip.sixtofour and not ip.teredo))
            and not any(ip in prefix for prefix in SHARED))


def build(rows, stamp, counter):
    exact, ranges, associated = set(), set(), set()
    count = hits = 0
    for row in rows:
        count += 1
        ips, names, urls = row.get("ips"), row.get("domains"), row.get("urls")
        if not all(isinstance(a, list) for a in (ips, names, urls)):
            raise ValueError("missing/malformed source arrays")
        if row.get("status") != "1" or not ips:
            continue
        if names or urls:
            # Even one association with a named record makes it ambiguous.
            associated.update(ips)
            continue
        if row.get("blockType", "ip") != "ip":
            raise ValueError("conflicting IP-only record")
        hits += 1
        for literal in ips:
            if not isinstance(literal, str) or "%" in literal:
                raise ValueError("invalid literal")
            if "/" in literal:
                network = ipaddress.ip_network(literal)
                if network.prefixlen != network.max_prefixlen:
                    ranges.add(network)
                    continue
                address = network.network_address
            else:
                address = ipaddress.ip_address(literal)
            exact.add(address)

    # Count the IPv4 union for Usher II before applying our stricter policy.
    # Never expand a CIDR into a list of candidates, even a small one.
    ipv4 = [net for net in ranges if net.version == 4]
    ipv4.extend(ipaddress.ip_network(ip) for ip in exact if ip.version == 4)
    total = sum(net.num_addresses for net in ipaddress.collapse_addresses(ipv4))
    if count < MIN_RECORDS or not agree(total, counter):
        raise ValueError(f"incomplete or inconsistent: records={count}, IPv4={total}, Usher II={counter}")

    # Normalize alternate spellings of IPv6 (and explicit host prefixes).
    # A named CIDR also disqualifies IP-only records inside it. Check only
    # existing candidates, without expanding large networks (especially IPv6).
    named_ranges = {4: {}, 6: {}}
    for raw in associated:
        if ":" in raw or "/" in raw:
            net = ipaddress.ip_network(raw)
            if net.prefixlen == net.max_prefixlen:
                exact.discard(net.network_address)
            else:
                prefixes = named_ranges[net.version].setdefault(int(net.netmask), set())
                prefixes.add(int(net.network_address))
    addresses = {4: [], 6: []}
    for ip in exact:
        if str(ip) in associated or not eligible(ip):
            continue
        if any((int(ip) & mask) in prefixes for mask, prefixes in named_ranges[ip.version].items()):
            continue
        addresses[ip.version].append(ip.packed)
    v4, v6 = addresses[4], addresses[6]
    data = (HEADER.pack(MAGIC, stamp, len(v4), len(v6), total, counter)
            + b"".join(sorted(v4)) + b"".join(sorted(v6)))
    print(f"rows={count} IP-only={hits} IPv4 union={total} Usher II={counter} "
          f"eligible: IPv4={len(v4)} IPv6={len(v6)} signed size={len(data)+64}")
    return data


class ExpiredIndex(ValueError):
    """Otherwise valid data that must not be used by a router or signer."""


def validate(data, now):
    if not HEADER.size <= len(data) <= LIMIT - 64:
        raise ValueError("invalid index size")
    magic, stamp, n4, n6, total, counter = HEADER.unpack_from(data)
    if (magic != MAGIC or not 0 < stamp <= now or not 1000 <= n4 <= total
            or not agree(total, counter) or len(data) != HEADER.size + n4 * 4 + n6 * 16):
        raise ValueError("invalid IP index")
    offset = HEADER.size
    for size, count in ((4, n4), (16, n6)):
        last = b""
        for _ in range(count):
            key = data[offset:offset+size]
            ip = ipaddress.ip_address(key)
            if key <= last or not eligible(ip):
                raise ValueError("invalid IP index contents")
            last = key
            offset += size
    # Only a structurally valid index may be classified as merely expired.
    if now - stamp >= DAY:
        raise ExpiredIndex("stale IP index")
    return stamp


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def get(url, *, method="GET"):
    headers = {"User-Agent": "keen-pbr-sb/1 (+https://github.com/blindtechnique/keen-pbr-sb)"}
    if url == SOURCE:
        headers["Accept-Encoding"] = "gzip"
    request = urllib.request.Request(url, headers=headers, method=method)
    response = urllib.request.build_opener(NoRedirect).open(request, timeout=50)
    if response.status != 200 or response.url != url:
        response.close()
        raise ValueError("unexpected upstream response")
    return response


def read_counter(url):
    with get(url) as response:
        raw = response.read(65537)
        if len(raw) > 65536:
            raise ValueError("oversized Usher II response")
        points = json.loads(raw, object_pairs_hook=distinct_keys)
        return points, response.headers.get("Last-Modified")


def current_counter(now):
    # Both files are Usher II, not two independent IP registries. A single
    # fresh observation is sufficient; a delayed one needs corroboration.
    try:
        daily, modified = read_counter(COUNTER)
    except (OSError, EOFError, http.client.IncompleteRead) as error:
        print(f"Usher II daily unavailable ({error}); checking 15-day series", flush=True)
        history, _ = read_counter(COUNTER_HISTORY)
        # A stale fallback alone cannot confirm the daily value. Keep the
        # primary transport failure retryable; never treat it as agreement.
        latest, value = latest_sample(history, now)
        if now - latest >= DAY:
            raise
        return value

    latest, value = latest_sample(daily, now)
    if now - latest < DAY:
        return value
    if now - latest > MAX_COUNTER_AGE:
        raise ValueError("stale Usher II counter")
    history, history_modified = read_counter(COUNTER_HISTORY)
    if latest_sample(history, now) != (latest, value):
        raise ValueError("Usher II latest samples disagree")
    for date in (modified, history_modified):
        if not date:
            raise ValueError("missing Usher II report date")
        when = email.utils.parsedate_to_datetime(date)
        if when.tzinfo is None or not 0 <= now - when.timestamp() <= MAX_COUNTER_AGE:
            raise ValueError("stale Usher II report")
    print(f"Usher II: both reports agree, sample age {(now-latest)/3600:.1f}h")
    return value


def fetch():
    # Resolve the small upstreams before opening a ~1 GiB snapshot.
    reference = current_counter(int(time.time()))
    with get(SOURCE) as response:
        stamp = int(email.utils.parsedate_to_datetime(response.headers["Last-Modified"]).timestamp())
        now = int(time.time())
        if not 0 <= now - stamp < DAY:
            raise ValueError("stale or future BlockedIn snapshot")
        encoding = response.headers.get("Content-Encoding", "identity")
        if encoding not in ("gzip", "identity"):
            raise ValueError("unexpected compression")
        body = gzip.GzipFile(fileobj=response) if encoding == "gzip" else response
        with io.TextIOWrapper(body, encoding="utf-8") as text:
            payload = build(records(text, stamp), stamp, reference)
    validate(payload, int(time.time()))
    return payload


def verify_signed(blob, public):
    """Same URL, key, size and format as the router, plus a freshness check."""
    if not re.fullmatch("[0-9a-f]{64}", public) or not HEADER.size + 64 <= len(blob) <= LIMIT:
        raise ValueError("invalid IP index size or public key")
    data = blob[:-64]
    with tempfile.TemporaryDirectory() as work:
        key, unsigned, signature = [Path(work) / n for n in ("pub.der", "unsigned", "signature")]
        key.write_bytes(bytes.fromhex("302a300506032b6570032100" + public))
        unsigned.write_bytes(data)
        signature.write_bytes(blob[-64:])
        verified = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                                   "-keyform", "DER", "-inkey", str(key), "-in", str(unsigned),
                                   "-sigfile", str(signature)], capture_output=True, timeout=10)
        if verified.returncode:
            raise ValueError("published IP registry signature does not match package key")
    return validate(data, int(time.time()))


def already_published(public):
    """Retries must not re-read a GiB or re-date a previously signed snapshot."""
    try:
        with get(SOURCE, method="HEAD") as source:
            stamp = int(email.utils.parsedate_to_datetime(source.headers["Last-Modified"]).timestamp())
        with get(PUBLISHED) as response:
            blob = response.read(LIMIT + 1)
    except (OSError, EOFError, http.client.IncompleteRead, TypeError, ValueError):
        # A first publication, HEAD unsupported, or temporary outage:
        # run the original collector with all freshness and counter checks.
        return False
    if len(blob) < HEADER.size or HEADER.unpack_from(blob)[1] != stamp:
        return False
    # A matching timestamp alone is not sufficient. In particular a bad
    # signature or an expired snapshot must not turn a retry green.
    return verify_signed(blob, public) == stamp


def check_published(public, *, for_release=False):
    if not public:
        print("::warning::PROBE_IP_PUBLIC_KEY missing: package will not include automatic IP registry")
        return
    if not re.fullmatch("[0-9a-f]{64}", public):
        raise ValueError("invalid PROBE_IP_PUBLIC_KEY")
    try:
        with get(PUBLISHED) as response:
            data = response.read(LIMIT+1)
    except (OSError, http.client.IncompleteRead) as error:
        # A direct operator check still reports a missing publication.
        code = getattr(error, "code", 500)
        if code < 500 and code not in (408, 429) and not (for_release and 400 <= code < 500):
            raise
        print("::warning::IP registry unreachable: readiness not confirmed; router verification still required")
        return
    try:
        stamp = verify_signed(data, public)
    except ExpiredIndex:
        if not for_release:
            raise
        print("::warning::Signed IP registry expired; packaging without using it. "
              "The router requires a fresh signed index for new IP confirmations.")
        return
    print(f"Verified published IP registry: source timestamp {stamp}")


def sign(data, secret, public):
    """The protected step sees only the bounded binary index, not upstream JSON."""
    validate(data, int(time.time()))
    if not re.fullmatch("[0-9a-f]{64}", public):
        raise ValueError("missing or invalid Ed25519 public key")
    with tempfile.TemporaryDirectory() as work:
        key, unsigned = Path(work) / "key", Path(work) / "payload"
        with open(key, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
            f.write(secret.encode("ascii"))
        unsigned.write_bytes(data)
        der = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout",
                                       "-outform", "DER"], timeout=10)
        if der.hex() != "302a300506032b6570032100" + public:
            raise ValueError("signing key does not match the pinned public key")
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin",
                                             "-inkey", str(key), "-in", str(unsigned)], timeout=10)
        if len(signature) != 64:
            raise ValueError("invalid signature size")
        blob = data + signature
        verify_signed(blob, public)
        return blob


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    action = cli.add_mutually_exclusive_group()
    action.add_argument("--sign", type=Path, help="unsigned index from the read-only collector")
    action.add_argument("--check-published", action="store_true", help="check the router download with only the package public key")
    action.add_argument("--check-published-for-release", action="store_true",
                        help="allow missing or expired data, never ignore a bad signature or invalid contents")
    action.add_argument("--if-needed", action="store_true", help="skip an identical verified publication")
    cli.add_argument("--output", type=Path, help="omit for a live check without file writes")
    args = cli.parse_args()
    if args.check_published or args.check_published_for_release:
        check_published(os.environ.get("PROBE_IP_PUBLIC_KEY", ""), for_release=args.check_published_for_release)
        raise SystemExit(0)
    if args.if_needed and already_published(os.environ["PROBE_IP_PUBLIC_KEY"]):
        print("Signed IP index is current; no snapshot download or new signature needed")
        raise SystemExit(0)
    if args.sign:
        with args.sign.open("rb") as f:
            result = sign(f.read(LIMIT+1), os.environ.pop("PROBE_IP_SIGNING_KEY"),
                          os.environ["PROBE_IP_PUBLIC_KEY"])
    else:
        for attempt in range(3):
            try:
                result = fetch()
                break
            except (OSError, EOFError, http.client.IncompleteRead) as error:
                if attempt == 2:
                    raise
                print("Transient fetch failure:", type(error).__name__, flush=True)
                time.sleep(3 * (attempt + 1))
    if args.output:
        args.output.write_bytes(result)
