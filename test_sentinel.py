import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from sentinel import analyze, load_events


class SentinelTests(unittest.TestCase):
    def test_detects_threshold_and_success(self):
        events = load_events(Path(__file__).parent / "auth.jsonl")
        findings = analyze(events, threshold=3)
        self.assertEqual([item["type"] for item in findings], ["brute_force_threshold", "success_after_failures"])

    def test_old_failures_expire(self):
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        events = [
            {"_time": base, "source_ip": "1.1.1.1", "username": "a", "success": False},
            {"_time": base.replace(minute=20), "source_ip": "1.1.1.1", "username": "a", "success": False},
        ]
        self.assertEqual(analyze(events, threshold=2), [])


if __name__ == "__main__":
    unittest.main()
