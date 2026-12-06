from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import update_download_stats as uds


class UpdateDownloadStatsTests(unittest.TestCase):
    def _sample_inputs(self):
        repo_info = {"stargazers_count": 10, "forks_count": 6}
        releases = [
            {
                "tag_name": "v1.7.7",
                "draft": False,
                "prerelease": False,
                "assets": [
                    {"name": "Gold-VM-Manager-1.7.7-arm64.dmg", "download_count": 7},
                    {"name": "SHA256SUMS.txt", "download_count": 1},
                ],
            },
            {
                "tag_name": "v1.7.5",
                "draft": False,
                "prerelease": False,
                "assets": [
                    {"name": "Gold-VM-Manager-1.7.5-arm64.dmg", "download_count": 6},
                    {"name": "clash.template.yaml", "download_count": 9},
                ],
            },
        ]
        clones = {
            "count": 184,
            "uniques": 90,
            "clones": [
                {"timestamp": "2026-12-04T00:00:00Z", "count": 117, "uniques": 60},
                {"timestamp": "2026-12-05T00:00:00Z", "count": 132, "uniques": 67},
                # Partial current UTC day should NOT replace latest complete UTC day in chart/badge
                {"timestamp": "2026-12-06T00:00:00Z", "count": 3, "uniques": 2},
            ],
        }
        views = {
            "count": 402,
            "uniques": 149,
            "views": [
                {"timestamp": "2026-12-04T00:00:00Z", "count": 26, "uniques": 20},
                {"timestamp": "2026-12-05T00:00:00Z", "count": 26, "uniques": 14},
            ],
        }
        return repo_info, releases, clones, views

    def test_merge_excludes_partial_today_from_latest_complete_day_and_renders_valid_svg(self):
        repo_info, releases, clones, views = self._sample_inputs()
        now = datetime(2026, 12, 6, 14, 0, tzinfo=timezone.utc)
        stats = uds.merge_stats(
            {"daily": {}},
            repo="wbw20000/gold-vm-manager",
            now_utc=now,
            repo_info=repo_info,
            releases=releases,
            clones_resp=clones,
            views_resp=views,
        )
        self.assertEqual(stats["release_downloads_total"], 23)
        self.assertEqual(stats["release_dmg_total"], 13)
        self.assertEqual(stats["latest_release"], "v1.7.7")
        self.assertTrue(stats["traffic_available"])

        badges = uds.build_shields_badges(stats)
        self.assertIn("132", badges["badge-clones-zh.json"]["message"])
        self.assertIn("12-05", badges["badge-clones-zh.json"]["message"])
        self.assertNotIn("12-06", badges["badge-clones-zh.json"]["message"])

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            uds.write_outputs(out, stats)
            for fname in (
                "history.json",
                "badge-clones-zh.json",
                "badge-clones-en.json",
                "daily-trend-zh-light.svg",
                "daily-trend-zh-dark.svg",
                "daily-trend-en-light.svg",
                "daily-trend-en-dark.svg",
            ):
                p = out / fname
                self.assertTrue(p.is_file(), f"missing {fname}")
                if fname.endswith(".svg"):
                    root = ET.fromstring(p.read_text(encoding="utf-8"))
                    self.assertTrue(root.tag.endswith("svg"))
                else:
                    json.loads(p.read_text(encoding="utf-8"))

    def test_graceful_fallback_without_traffic_preserves_history_and_tracks_release_delta(self):
        repo_info, releases, clones, views = self._sample_inputs()
        day1 = datetime(2026, 12, 6, 14, 0, tzinfo=timezone.utc)
        stats1 = uds.merge_stats(
            {"daily": {}},
            repo="wbw20000/gold-vm-manager",
            now_utc=day1,
            repo_info=repo_info,
            releases=releases,
            clones_resp=clones,
            views_resp=views,
        )
        # Next day: release downloads grow by +12, traffic token unavailable (None)
        releases_day2 = json.loads(json.dumps(releases))
        releases_day2[0]["assets"][0]["download_count"] += 12
        day2 = datetime(2026, 12, 7, 1, 23, tzinfo=timezone.utc)
        stats2 = uds.merge_stats(
            stats1,
            repo="wbw20000/gold-vm-manager",
            now_utc=day2,
            repo_info=repo_info,
            releases=releases_day2,
            clones_resp=None,
            views_resp=None,
        )
        self.assertFalse(stats2["traffic_available"])
        self.assertEqual(stats2["release_downloads_total"], 35)
        self.assertEqual(stats2["daily"]["2026-12-07"]["release_delta"], 12)
        # Prior traffic history & 14d totals are preserved
        self.assertEqual(stats2["clones_14d_count"], 184)
        self.assertEqual(stats2["daily"]["2026-12-05"]["clones"], 132)

    def test_validate_repo_rejects_injection(self):
        with self.assertRaises(ValueError):
            uds._validate_repo("wbw20000/gold-vm-manager/../../evil")


if __name__ == "__main__":
    unittest.main()
