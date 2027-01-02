import datetime as dt
import email.utils
import urllib.error
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import call, patch

from build_scripts import probe_ip_feed as feed


class FeedTest(unittest.TestCase):
    def setUp(self):
        self.stamp = int(time.time()) - 17
        self.date = dt.datetime.fromtimestamp(self.stamp, dt.timezone.utc).date().isoformat()
        self.ip = dict(status="1", domains=[], urls=[], ips=["8.8.8.8"], entryType="3")

    def test_published_outage_is_not_a_valid_signature_or_a_release_dependency(self):
        with patch.object(feed, "get", side_effect=TimeoutError()) as get, patch("builtins.print") as log:
            feed.check_published("10"*32)
            self.assertIn("::warning::", log.call_args.args[0])
            with self.assertRaises(ValueError):
                feed.check_published("bad-key")
            get.assert_called_once_with(feed.PUBLISHED)
        with patch.object(feed, "get", return_value=io.BytesIO(b"short")):
            with self.assertRaises(ValueError):
                feed.check_published("10"*32)

    def test_optional_release_feed_distinguishes_outage_from_invalid_data(self):
        public = "10"*32
        missing = urllib.error.HTTPError(feed.PUBLISHED, 404, "Not Found", {}, None)
        with patch.object(feed, "get", side_effect=missing), patch("builtins.print") as log:
            with self.assertRaises(urllib.error.HTTPError):
                feed.check_published(public)
            feed.check_published(public, for_release=True)
            self.assertIn("::warning::", log.call_args.args[0])
        with patch.object(feed, "get", return_value=io.BytesIO(b"short")):
            with self.assertRaises(ValueError):
                feed.check_published(public, for_release=True)
        with self.assertRaises(ValueError):
            feed.check_published("bad-key", for_release=True)

    def test_strict_stream_schema_including_chunk_boundary(self):
        row = dict(self.ip, note='a"}b' * 80000)
        raw = json.dumps({self.date: [row, self.ip]}, indent=2)
        self.assertEqual(list(feed.records(io.StringIO(raw), self.stamp)), [row, self.ip])
        for bad in [raw[:-8], raw + "[]", '{}', '{"2001-01-01":[{}]}',
                    '{"%s":[{"ips":[],"ips":["8.8.8.8"]}]}' % self.date,
                    '{"%s":[{},]}' % self.date]:
            with self.assertRaises(ValueError):
                list(feed.records(io.StringIO(bad), self.stamp))
        for value in [dict(self.ip, domains=None), dict(self.ip, urls=""),
                      dict(self.ip, blockType="domain"), dict(self.ip, ips=["invalid"])]:
            with self.assertRaisesRegex(ValueError, "malformed|conflicting|address"):
                feed.build([value], self.stamp, 1)

    def test_snapshot_date_lag_in_utc_calendar_days(self):
        stamp = int(dt.datetime(2027, 1, 2, 23, 59, tzinfo=dt.timezone.utc).timestamp())
        for day in ("2027-01-02", "2026-12-31", "2026-12-29"):
            stream = io.StringIO(json.dumps({day: [self.ip]}))
            self.assertEqual(list(feed.records(stream, stamp)), [self.ip])
        for day in ("2026-12-28", "2027-01-03"):
            stream = io.StringIO(json.dumps({day: [self.ip]}))
            with self.assertRaisesRegex(ValueError, "snapshot date"):
                list(feed.records(stream, stamp))

    def test_snapshot_publication_must_still_be_less_than_a_day_old(self):
        for stamp in (self.stamp - feed.DAY, self.stamp + 1):
            response = io.BytesIO()
            response.headers = {"Last-Modified": email.utils.formatdate(stamp, usegmt=True)}
            with patch.object(feed, "current_counter", return_value=32540), \
                    patch.object(feed, "get", return_value=response), \
                    patch.object(feed.time, "time", return_value=self.stamp):
                with self.assertRaisesRegex(ValueError, "stale or future BlockedIn"):
                    feed.fetch()

    def test_counter_needs_current_valid_sample(self):
        sample = {"x": self.stamp, "y": 32540}
        points = [sample, {"x": self.stamp-10, "y": 1}]
        with patch.object(feed, "read_counter", return_value=(points, None)) as get:
            self.assertEqual(feed.current_counter(self.stamp), 32540)
            get.assert_called_once_with(feed.COUNTER)
        for bad in [[], [dict(sample, y=True)], [sample, sample],
                    [dict(sample, x=self.stamp + 1)], [dict(sample, x=self.stamp-feed.DAY)]]:
            with patch.object(feed, "read_counter", return_value=(bad, None)):
                with self.assertRaises(ValueError):
                    feed.current_counter(self.stamp)
        self.assertTrue(feed.agree(32544, 32540))
        self.assertFalse(feed.agree(32573, 32540))

    def test_delayed_counter_requires_two_matching_reports_no_older_than_96h(self):
        now = self.stamp
        for age in (feed.DAY, 40 * 3600, 96 * 3600):
            report_date = email.utils.formatdate(now - age, usegmt=True)
            sample = {"x": now - age, "y": 32540}
            day = [sample], report_date
            history = [sample, {"x": now - age - 300, "y": 32541}], report_date
            with patch.object(feed, "read_counter", side_effect=[day, history]):
                self.assertEqual(feed.current_counter(now), 32540)
            for invalid in [([dict(sample, y=32539)], report_date),
                            ([dict(sample, x=sample["x"] - 1)], report_date),
                            ([sample], email.utils.formatdate(now - 96*3600 - 1, usegmt=True)),
                            ([sample], email.utils.formatdate(now + 1, usegmt=True)),
                            ([sample], None)]:
                for reports in ([day, invalid], [invalid, history]):
                    with patch.object(feed, "read_counter", side_effect=reports):
                        with self.assertRaises(ValueError):
                            feed.current_counter(now)
        with patch.object(feed, "read_counter", return_value=(
                [dict(sample, x=now-96*3600-1)], report_date)):
            with self.assertRaisesRegex(ValueError, "stale"):
                feed.current_counter(now)

    def test_http_502_falls_back_only_to_a_recent_sample(self):
        failure = urllib.error.HTTPError(feed.COUNTER, 502, "Bad Gateway", {}, None)
        for age in (0, 2 * feed.DAY):
            history = [{"x": self.stamp - age, "y": 32540}], None
            with patch.object(feed, "read_counter", side_effect=[failure, history]) as get:
                if not age:
                    self.assertEqual(feed.current_counter(self.stamp), 32540)
                else:
                    with self.assertRaises(urllib.error.HTTPError):
                        feed.current_counter(self.stamp)
                self.assertEqual([x.args[0] for x in get.call_args_list],
                                 [feed.COUNTER, feed.COUNTER_HISTORY])

    def test_only_exact_active_ips_and_no_cdn_or_dns(self):
        include = ["8.8.8.8", "8.8.8.8", "9.9.9.9/32", "2607:f8b0::1234",
                   "104.16.9.218", "192.168.1.1", "4.3.2.1", "3.2.1.4", "2607:f8b0::1235",
                   "8.8.8.0/24", "8.8.8.0/25", "2607:ffff::/32"]
        rows = [dict(self.ip, ips=include), dict(self.ip, status="0", ips=["1.2.3.4"]),
                dict(self.ip, ips=["4.3.2.1"], domains=["site.example"]),
                dict(self.ip, ips=["3.2.1.4", "2607:f8b0:0:0:0:0:0:1235"], urls=["https://site.example/"])]
        # 256 addresses of the /24 once, plus 5 distinct IPv4. No range expansion.
        with patch.object(feed, "MIN_RECORDS", 4):
            blob = feed.build(rows, self.stamp, 261)
            with self.assertRaises(ValueError):
                feed.build(rows, self.stamp, 350)
        self.assertEqual(feed.HEADER.unpack_from(blob), (feed.MAGIC, self.stamp, 2, 1, 261, 261))
        self.assertEqual(blob[feed.HEADER.size:], b"".join(feed.ipaddress.ip_address(x).packed
                                                          for x in ("8.8.8.8", "9.9.9.9", "2607:f8b0::1234")))
        with self.assertRaises(ValueError):  # incomplete even if count matches
            feed.build(rows, self.stamp, 261)

    def test_named_ranges_disqualify_exact_addresses_for_both_families(self):
        rows = [dict(self.ip, ips=["8.8.8.8", "9.9.9.9", "2607:f8b0::1234"]),
                dict(self.ip, domains=["shared.example"], ips=["8.8.8.0/24", "2607:f8b0::/32"])]
        with patch.object(feed, "MIN_RECORDS", 2):
            blob = feed.build(rows, self.stamp, 2)
        self.assertEqual(blob[feed.HEADER.size:], bytes([9]*4))

    def test_publisher_rechecks_ipv6_before_signing(self):
        prefix = feed.HEADER.pack(feed.MAGIC, self.stamp, 1000, 1, 2000, 2000)
        prefix += b"".join((0x08080000+i).to_bytes(4, "big") for i in range(1000))
        feed.validate(prefix + feed.ipaddress.ip_address("2607:f8b0::1234").packed, self.stamp)
        for bad in ("2002:808:808::1", "2606:4700::1111", "ff02::1", "::1"):
            with self.assertRaises(ValueError):
                feed.validate(prefix + feed.ipaddress.ip_address(bad).packed, self.stamp)

    def test_signing_accepts_only_the_expected_public_key(self):
        openssl = shutil.which("openssl")
        if not openssl:
            openssl = "C:/Program Files/Git/usr/bin/openssl.exe"
        if not Path(openssl).is_file():
            self.skipTest("OpenSSL 3 required")
        def run(*cmd, data=None):
            return subprocess.run([openssl, *cmd], check=True, input=data, capture_output=True).stdout
        if not run("version").startswith(b"OpenSSL 3"):
            self.skipTest("OpenSSL 3 required")
        secret = run("genpkey", "-algorithm", "Ed25519")
        der = run("pkey", "-pubout", "-outform", "DER", data=secret)
        public = der[-32:].hex()
        payload = feed.HEADER.pack(feed.MAGIC, self.stamp, 1000, 0, 2000, 2000)
        payload += b"".join((0x08080000+i).to_bytes(4, "big") for i in range(1000))
        for bad in (payload[:-1], payload + b"bad", payload[:-4] + payload[-8:-4]):
            with self.assertRaises(ValueError):
                feed.validate(bad, self.stamp)
        with self.assertRaises(ValueError):
            feed.validate(payload, self.stamp + feed.DAY)
        with tempfile.TemporaryDirectory() as work, patch.dict(
                os.environ, PATH=str(Path(openssl).parent)+os.pathsep+os.environ["PATH"]):
            with self.assertRaises(ValueError):
                feed.sign(payload, secret.decode(), "00"*32)
            blob = feed.sign(payload, secret.decode(), public)

            def compare(stamp, data=blob):
                headers = io.BytesIO()
                headers.headers = {"Last-Modified": email.utils.formatdate(stamp, usegmt=True)}
                with patch.object(feed, "get", side_effect=[headers, io.BytesIO(data)]) as get:
                    result = feed.already_published(public)
                    self.assertEqual(get.call_args_list, [call(feed.SOURCE, method="HEAD"), call(feed.PUBLISHED)])
                    return result

            self.assertTrue(compare(self.stamp))
            self.assertFalse(compare(self.stamp + 1))
            with self.assertRaises(ValueError):
                compare(self.stamp, blob[:-1] + bytes([blob[-1] ^ 1]))
            with patch.object(feed.time, "time", return_value=self.stamp + feed.DAY):
                with self.assertRaises(ValueError):
                    compare(self.stamp)
            with patch.object(feed, "get", side_effect=TimeoutError()):
                self.assertFalse(feed.already_published(public))
            with patch.object(feed, "get", return_value=io.BytesIO(blob)) as get:
                feed.check_published(public)
                get.assert_called_once_with(feed.PUBLISHED)
            for damaged in (blob[:-1], blob[:-1]+bytes([blob[-1]^1]), blob + b"x"*feed.LIMIT):
                with self.assertRaises(ValueError):
                    feed.verify_signed(damaged, public)
            with patch.object(feed.time, "time", return_value=self.stamp + feed.DAY):
                with self.assertRaises(feed.ExpiredIndex):
                    feed.verify_signed(blob, public)
                with patch.object(feed, "get", return_value=io.BytesIO(blob)):
                    with self.assertRaises(feed.ExpiredIndex):
                        feed.check_published(public)
                with patch.object(feed, "get", return_value=io.BytesIO(blob)), patch("builtins.print") as log:
                    feed.check_published(public, for_release=True)
                    self.assertIn("::warning::Signed IP registry expired", log.call_args.args[0])
                with patch.object(feed, "get", return_value=io.BytesIO(blob[:-1] + bytes([blob[-1] ^ 1]))):
                    with self.assertRaisesRegex(ValueError, "signature"):
                        feed.check_published(public, for_release=True)
                with self.assertRaisesRegex(ValueError, "contents"):
                    feed.validate(payload[:-4] + payload[-8:-4], self.stamp + feed.DAY)
                with self.assertRaises(feed.ExpiredIndex):
                    feed.sign(payload, secret.decode(), public)
            self.assertEqual(len(blob), len(payload)+64)
            self.assertEqual(blob[:-64], payload)
            files = [Path(work)/name for name in ("pub", "payload", "signature")]
            for path, data in zip(files, (der, payload, blob[-64:])):
                path.write_bytes(data)
            run("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                "-inkey", str(files[0]), "-in", str(files[1]), "-sigfile", str(files[2]))
