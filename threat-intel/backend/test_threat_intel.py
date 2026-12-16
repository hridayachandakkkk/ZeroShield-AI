"""Focused tests for SQLite storage and threat source normalization."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import db
from collector import collect_cisa_kev, collect_threatfox_iocs, run_collection_cycle


class ThreatIntelDatabaseTests(unittest.TestCase):
    """Test local database deduplication, filtering, and summary counts."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "threats.db"
        self.path_patch = patch.dict(
            os.environ,
            {"THREAT_INTEL_DB_PATH": str(self.database_path)},
        )
        self.path_patch.start()
        db.init_db()

    def tearDown(self) -> None:
        self.path_patch.stop()
        self.temp_dir.cleanup()

    def test_insert_ignore_and_query_type_are_parameterized(self) -> None:
        threat = {
            "source": "CISA KEV",
            "type": "vulnerability",
            "title": "CVE-2099-0001: Test issue",
            "severity": "critical",
            "published": "2099-01-03T00:00:00+00:00",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-0001",
            "tags": "ransomware",
        }
        self.assertEqual(db.save_threats([threat]), 1)
        self.assertEqual(db.save_threats([threat]), 0)
        self.assertEqual(len(db.query_threats("vulnerability", 10)), 1)
        self.assertEqual(db.query_threats("news", 10), [])

    def test_stats_count_ransomware_recent_vulnerabilities_and_news_today(self) -> None:
        published = datetime.now(timezone.utc).isoformat()
        db.save_threats(
            [
                {
                    "source": "CISA KEV",
                    "type": "vulnerability",
                    "title": "Recent ransomware CVE",
                    "severity": "critical",
                    "published": published,
                    "url": "https://example.test/recent",
                    "tags": "ransomware",
                },
                {
                    "source": "The Hacker News",
                    "type": "news",
                    "title": "Security story",
                    "severity": "info",
                    "published": published,
                    "url": "https://example.test/news",
                    "tags": "",
                },
            ]
        )
        stats = db.get_stats()
        self.assertEqual(stats["exploited_vulnerabilities_7d"], 1)
        self.assertEqual(stats["ransomware_linked"], 1)
        self.assertEqual(stats["news_today"], 1)
        self.assertIsNone(stats["last_updated"])
        self.assertIsNotNone(db.mark_collection_complete())
        self.assertIsNotNone(db.get_stats()["last_updated"])


class CollectorTests(unittest.TestCase):
    """Test source conversion and optional ThreatFox configuration."""

    def test_cisa_collects_only_newest_thirty_and_marks_ransomware(self) -> None:
        vulnerabilities = [
            {
                "cveID": f"CVE-2099-{index:04d}",
                "dateAdded": f"2099-01-{index + 1:02d}",
                "vulnerabilityName": f"Test vulnerability {index}",
                "knownRansomwareCampaignUse": "Known" if index == 29 else "Unknown",
            }
            for index in range(31)
        ]
        response = unittest.mock.Mock()
        response.json.return_value = {"vulnerabilities": vulnerabilities}
        response.raise_for_status.return_value = None
        with (
            patch("collector.requests.get", return_value=response),
            patch("collector.save_threats", return_value=30) as save,
        ):
            self.assertEqual(collect_cisa_kev(), 30)
        threats = save.call_args.args[0]
        self.assertEqual(len(threats), 30)
        self.assertEqual(threats[0]["title"], "CVE-2099-0030: Test vulnerability 30")
        self.assertTrue(any(item["tags"] == "ransomware" for item in threats))
        self.assertTrue(all(item["severity"] == "critical" for item in threats))

    def test_threatfox_is_skipped_when_api_key_is_missing(self) -> None:
        with (
            patch.dict(os.environ, {"ABUSECH_KEY": ""}),
            patch("collector.requests.post") as post,
            patch("collector.save_threats") as save,
        ):
            self.assertEqual(collect_threatfox_iocs(), 0)
        post.assert_not_called()
        save.assert_not_called()

    def test_one_collector_failure_does_not_stop_the_cycle(self) -> None:
        with (
            patch("collector.collect_cisa_kev", return_value=0),
            patch("collector.collect_hacker_news", side_effect=RuntimeError("feed down")),
            patch("collector.collect_bleeping_computer", return_value=1),
            patch("collector.collect_threatfox_iocs", return_value=0),
            patch("collector.mark_collection_complete", return_value="2099-01-01T00:00:00+00:00"),
            patch("collector.LOGGER.exception") as log_error,
        ):
            result = run_collection_cycle()
        self.assertEqual(result["cisa_kev"], 0)
        self.assertEqual(result["the_hacker_news"], "error")
        self.assertEqual(result["bleeping_computer"], 1)
        self.assertEqual(result["threatfox_iocs"], 0)
        log_error.assert_called_once()


if __name__ == "__main__":
    unittest.main()
