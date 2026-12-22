import datetime as dt
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import scan


class TestWatchtower(unittest.TestCase):
    def test_brands_config_valid(self):
        cfg = json.loads(Path("brands.json").read_text(encoding="utf-8"))
        self.assertIn("brands", cfg)
        self.assertGreaterEqual(len(cfg["brands"]), 1)
        for item in cfg["brands"]:
            self.assertIn("domain", item)
            self.assertIn(".", item["domain"])

    def test_extract_domain(self):
        self.assertEqual(scan.extract_domain("https://Bad-Login.Example.COM/path?a=1"), "bad-login.example.com")
        self.assertEqual(scan.extract_domain("# comment line"), "")
        self.assertEqual(scan.extract_domain("scam-site.xyz:8443/login"), "scam-site.xyz")

    def test_parse_iso_date(self):
        utc_z = scan.parse_iso_date("2026-12-01T10:00:00Z")
        offset = scan.parse_iso_date("2026-12-01T06:00:00-04:00")
        self.assertEqual(utc_z, offset)
        self.assertIsNone(scan.parse_iso_date("not-a-date"))

    def test_score_candidate(self):
        score_bec, level_bec, _ = scan.score_candidate(
            in_feed=False, has_mx=True, age_days=5, keyword_hit=False
        )
        self.assertEqual(score_bec, 70)
        self.assertEqual(level_bec, "HIGH")

        score_parked, level_parked, _ = scan.score_candidate(
            in_feed=False, has_mx=False, age_days=400, keyword_hit=False
        )
        self.assertEqual(score_parked, 20)
        self.assertEqual(level_parked, "LOW")


if __name__ == "__main__":
    unittest.main()
