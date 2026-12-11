"""GeoIP tests. Run from analyzer/: python -m unittest discover tests

The .mmdb files in tests/fixtures are tiny made-up databases, not real
GeoLite2 data (see tests/fixtures/make_geoip_fixtures.py).
"""

import builtins
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from src.alerts import build_payload
from src.geoip import GeoIPError, describe, enrich
from src.report import generate_html_report

HERE = os.path.dirname(__file__)
ANALYZER = os.path.join(HERE, "..")
COUNTRY_DB = os.path.join(HERE, "fixtures", "test-country.mmdb")
ASN_DB = os.path.join(HERE, "fixtures", "test-asn.mmdb")
SAMPLE = os.path.join(ANALYZER, "sample_data", "cowrie_sample.jsonl")


def _s(sid, ip, **extra):
    base = {"session_id": sid, "src_ip": ip, "start": "2026-08-18T00:00:00Z", "category": "Reconnaissance",
            "severity": 2, "is_anomaly": False, "anomaly_score": 0.0, "commands": ["uname -a"],
            "duration": 1.0, "num_commands": 1, "num_failed_logins": 0, "login_success": True,
            "session_ids": []}
    base.update(extra)
    return base


class EnrichTest(unittest.TestCase):
    def test_country_and_asn(self):
        sessions = [_s("a", "62.171.177.100"), _s("b", "192.241.220.187"), _s("c", "5.188.62.140")]
        self.assertEqual(enrich(sessions, COUNTRY_DB, ASN_DB), 3)
        a, b, c = sessions
        self.assertEqual((a["country_code"], a["country"], a["asn_org"]), ("DE", "Germany", "Test Hosting DE (fixture)"))
        self.assertEqual((b["country_code"], b["asn"]), ("US", 64497))
        self.assertEqual(c["country_code"], "RU")
        self.assertNotIn("asn_org", c)  # in the country db but not the ASN one
        self.assertEqual(describe(a), "DE, Test Hosting DE (fixture)")

    def test_private_reserved_and_unknown_ips_are_left_alone(self):
        sessions = [_s("a", "10.0.0.5"), _s("b", "127.0.0.1"), _s("c", "203.0.113.7"),
                    _s("d", "8.8.8.8"), _s("e", None), _s("f", "not an ip")]
        self.assertEqual(enrich(sessions, COUNTRY_DB, ASN_DB), 0)
        for s in sessions:
            self.assertNotIn("country_code", s)

    def test_ipv6_and_one_lookup_per_ip(self):
        sessions = [_s("a", "2001:db8:1::5")]
        # 2001:db8::/32 is documentation space, so it isn't global and is skipped...
        self.assertEqual(enrich(sessions, COUNTRY_DB), 0)
        # ...while repeated public IPs are looked up once and shared
        many = [_s(str(i), "62.171.177.100") for i in range(50)]
        self.assertEqual(enrich(many, COUNTRY_DB), 1)
        self.assertTrue(all(s["country_code"] == "DE" for s in many))

    def test_errors_are_clear(self):
        with self.assertRaisesRegex(GeoIPError, "not found"):
            enrich([_s("a", "1.1.1.1")], "/nope/GeoLite2-Country.mmdb")
        with tempfile.NamedTemporaryFile(suffix=".mmdb") as junk:
            junk.write(b"not a database")
            junk.flush()
            with self.assertRaisesRegex(GeoIPError, "not a readable"):
                enrich([_s("a", "1.1.1.1")], junk.name)

    def test_missing_package_explains_itself(self):
        real_import = builtins.__import__

        def no_maxminddb(name, *args, **kwargs):
            if name == "maxminddb":
                raise ImportError(name)
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", no_maxminddb):
            with self.assertRaisesRegex(GeoIPError, "pip install maxminddb"):
                enrich([_s("a", "1.1.1.1")], COUNTRY_DB)

    def test_nothing_requested_does_nothing(self):
        self.assertEqual(enrich([_s("a", "62.171.177.100")]), 0)


class ReportTest(unittest.TestCase):
    def test_report_shows_origin_when_geo_is_present(self):
        sessions = [_s("a", "62.171.177.100", is_anomaly=True), _s("b", "62.171.177.100"), _s("c", "192.241.220.187")]
        enrich(sessions, COUNTRY_DB, ASN_DB)
        clusters = [{"cluster_id": 0, "size": 3, "dominant_category": "Reconnaissance", "signature_terms": ["uname"],
                     "src_ip_count": 2, "src_ips": ["62.171.177.100", "192.241.220.187"], "session_ids": ["a", "b", "c"]}]
        doc = generate_html_report(sessions, clusters, "log.jsonl")
        self.assertIn("<th>Origin</th>", doc)
        self.assertIn("Top Source Countries", doc)
        self.assertIn("Germany (DE)", doc)
        self.assertIn("DE · Test Hosting DE (fixture)", doc)
        self.assertIn("from DE, US", doc)  # campaign footline
        self.assertIn(">2</div><div class=\"l\">Countries", doc)

    def test_report_without_geo_is_unchanged(self):
        doc = generate_html_report([_s("a", "62.171.177.100")], [], "log.jsonl")
        for absent in ("<th>Origin</th>", "Top Source Countries", "Countries</div>"):
            self.assertNotIn(absent, doc)

    def test_geo_values_are_escaped(self):
        s = _s("a", "62.171.177.100", country_code="DE", country="<script>x</script>", asn_org="<b>evil</b>")
        doc = generate_html_report([s], [], "log.jsonl")
        self.assertNotIn("<script>x</script>", doc)
        self.assertNotIn("<b>evil</b>", doc)


class AlertTest(unittest.TestCase):
    def test_alert_line_and_payload_carry_origin(self):
        s = _s("a", "62.171.177.100", severity=5, category="Malware Download")
        enrich([s], COUNTRY_DB, ASN_DB)
        payload = build_payload([s])
        self.assertIn("from `62.171.177.100` (DE, Test Hosting DE (fixture))", payload["text"])
        sent = payload["sessions"][0]
        self.assertEqual((sent["country_code"], sent["country"], sent["asn_org"]), ("DE", "Germany", "Test Hosting DE (fixture)"))

    def test_alert_without_geo_is_unchanged(self):
        payload = build_payload([_s("a", "62.171.177.100", severity=5)])
        self.assertNotIn("country_code", payload["sessions"][0])
        self.assertIn("from `62.171.177.100`: ", payload["text"])


class CliTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "analyze.py", "--log", SAMPLE, *args], cwd=ANALYZER,
                              capture_output=True, text=True)

    def test_geoip_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.html")
            r = self.run_cli("--out", out, "--geoip", COUNTRY_DB, "--geoip-asn", ASN_DB, "--alert-dry-run")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("GeoIP: located 4 public source IP(s)", r.stdout)
            self.assertIn("(DE, Test Hosting DE (fixture))", r.stdout)  # dry-run alert text
            with open(out, encoding="utf-8") as f:
                self.assertIn("Top Source Countries", f.read())

    def test_bad_database_fails_before_doing_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.html")
            r = self.run_cli("--out", out, "--geoip", os.path.join(tmp, "missing.mmdb"))
            self.assertEqual(r.returncode, 1)
            self.assertIn("error: GeoIP: database not found", r.stderr)
            self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
