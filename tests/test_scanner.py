import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import open_issues
import scan


class TestWatchtower(unittest.TestCase):
    def test_brands_config_valid(self):
        cfg = json.loads(Path("brands.json").read_text(encoding="utf-8"))
        self.assertIn("brands", cfg)
        self.assertGreaterEqual(len(cfg["brands"]), 1)
        for item in cfg["brands"]:
            self.assertIn("domain", item)
            self.assertIn(".", item["domain"])

    def test_extract_and_validate_domain(self):
        self.assertEqual(scan.extract_domain("https://Bad-Login.Example.COM/path?a=1"), "bad-login.example.com")
        self.assertEqual(scan.extract_domain("# comment line"), "")
        self.assertEqual(scan.extract_domain("scam-site.xyz:8443/login"), "scam-site.xyz")
        self.assertTrue(scan.is_valid_domain("examp1e.com"))
        self.assertFalse(scan.is_valid_domain("192.0.2.10"))
        self.assertFalse(scan.is_valid_domain("localhost"))

    def test_parse_iso_date(self):
        utc_z = scan.parse_iso_date("2026-12-01T10:00:00Z")
        offset = scan.parse_iso_date("2026-12-01T06:00:00-04:00")
        self.assertEqual(utc_z, offset)
        self.assertIsNone(scan.parse_iso_date("not-a-date"))

    def test_parse_threatfox_and_urlhaus(self):
        tf_payload = {
            "query_status": "ok",
            "data": [
                {"ioc": "login-m365.bad.example", "tags": ["device-code-phishing"], "malware_printable": "Phishing"},
                {"ioc": "198.51.100.7:443", "tags": ["Microsoft365"], "malware_printable": "C2"},
            ],
        }
        tf_hits = scan.parse_threatfox_iocs(tf_payload, {"acme"}, {"device-code-phishing", "microsoft365"})
        self.assertEqual(len(tf_hits), 1)
        self.assertEqual(tf_hits[0]["domain"], "login-m365.bad.example")

        uh_payload = {
            "query_status": "ok",
            "urls": [
                {"url": "https://acme-verify.example/pay", "host": "acme-verify.example", "tags": ["loader"], "threat": "malware_download"},
            ],
        }
        uh_hits = scan.parse_urlhaus_urls(uh_payload, {"acme"}, {"phishing"})
        self.assertEqual(len(uh_hits), 1)
        self.assertEqual(uh_hits[0]["domain"], "acme-verify.example")

    def test_score_candidate(self):
        score_bec, level_bec, _ = scan.score_candidate(
            in_feed=False, has_mx=True, age_days=5, keyword_hit=False
        )
        self.assertEqual(score_bec, 70)
        self.assertEqual(level_bec, "HIGH")

        score_tf, level_tf, reasons_tf = scan.score_candidate(
            in_feed=False,
            has_mx=False,
            age_days=None,
            keyword_hit=False,
            abusech_sources={"threatfox"},
            abusech_tags={"device-code-phishing"},
        )
        self.assertEqual(score_tf, 70)
        self.assertEqual(level_tf, "HIGH")
        self.assertIn("m365_or_device_code_tag", reasons_tf)

    def test_format_blocklists(self):
        plain, hosts, adblock = scan.format_blocklists(
            ["b.example", "198.51.100.5", "a.example"],
            "2026-12-22 09:00 UTC",
        )
        self.assertEqual(plain, "a.example\nb.example\n")
        self.assertIn("0.0.0.0 a.example", hosts)
        self.assertNotIn("198.51.100.5", hosts)
        self.assertIn("||b.example^", adblock)

    def test_new_mx_diff_and_issue_dedupe(self):
        prev = {
            "findings": [
                {"domain": "old-mx.example", "fuzzer": "omission", "has_mx": True},
            ]
        }
        curr = [
            {"domain": "old-mx.example", "brand": "target.example", "fuzzer": "omission", "has_mx": True, "score": 70, "level": "HIGH"},
            {"domain": "new-mx.example", "brand": "target.example", "fuzzer": "homoglyph", "has_mx": True, "score": 70, "level": "HIGH"},
            {"domain": "intel-only.example", "brand": "community-m365-intel", "fuzzer": "abusech_intel", "has_mx": True, "score": 70, "level": "HIGH"},
        ]
        fresh = scan.find_new_mx_lookalikes(curr, prev, max_issues=5)
        self.assertEqual([x["domain"] for x in fresh], ["new-mx.example"])

        existing = [{"title": "[MX Lookalike] new-mx.example (target.example)"}]
        self.assertTrue(open_issues.has_existing_issue(existing, "new-mx.example"))
        self.assertFalse(open_issues.has_existing_issue(existing, "new-mx.example.other"))


if __name__ == "__main__":
    unittest.main()
