"""Unit tests for Phase 2 components: Target normalization, Deduplication, and Runner."""

import json
import tempfile
import unittest
from pathlib import Path

from recon.core.target import sanitize_target, setup_target_workspace
from recon.parsers.dedup import (
    FingerprintItem,
    compute_dedup_key,
    parse_and_deduplicate,
)


class TestTargetSanitization(unittest.TestCase):
    """Test Requirement 1: Target normalization."""

    def test_sanitize_target_various_schemes(self):
        self.assertEqual(sanitize_target("http://10.10.11.23:8080"), "10.10.11.23_8080")
        self.assertEqual(sanitize_target("https://10.10.11.23:8080/app/v1/"), "10.10.11.23_8080_app_v1")
        self.assertEqual(sanitize_target("http://target.htb/"), "target.htb")
        self.assertEqual(sanitize_target("target.htb:443"), "target.htb_443")
        self.assertEqual(sanitize_target("https://sub.domain.com?param=1#frag"), "sub.domain.com")

    def test_setup_target_workspace(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            ws = setup_target_workspace(base_dir, "http://10.10.11.23:8080/test")
            self.assertEqual(ws.sanitized_name, "10.10.11.23_8080_test")
            self.assertTrue(ws.raw_dir.is_dir())
            self.assertEqual(ws.report_file, ws.target_dir / "report.md")


class TestDeduplication(unittest.TestCase):
    """Test Requirement 3: Deduplication edge cases and duplicate tracking."""

    def test_compute_dedup_key_with_empty_title(self):
        item_no_title = FingerprintItem(
            url="http://target/api",
            status_code=200,
            content_length=150,
            title="",
        )
        item_none_title = FingerprintItem(
            url="http://target/v1",
            status_code=200,
            content_length=150,
            title=None,
        )
        self.assertEqual(compute_dedup_key(item_no_title), compute_dedup_key(item_none_title))

    def test_empty_title_and_unknown_length_not_falsely_merged(self):
        item1 = FingerprintItem(url="http://target/a", status_code=0, content_length=None, title=None)
        item2 = FingerprintItem(url="http://target/b", status_code=0, content_length=None, title=None)
        self.assertNotEqual(compute_dedup_key(item1), compute_dedup_key(item2))

    def test_parse_and_deduplicate_tracks_all_urls(self):
        entries = [
            # Canonical 1
            {"url": "http://target.htb/", "status_code": 200, "content_length": 500, "title": "Home", "tech": ["PHP"]},
            # Duplicate of Canonical 1
            {"url": "http://target.htb/index.php", "status_code": 200, "content_length": 500, "title": "Home", "tech": ["Apache"]},
            # Canonical 2: No title
            {"url": "http://target.htb/api/v1", "status_code": 200, "content_length": 120, "title": "", "tech": ["Node.js"]},
            # Duplicate of Canonical 2 (empty title, same length)
            {"url": "http://target.htb/api/v2", "status_code": 200, "content_length": 120, "title": None, "tech": ["Express"]},
            # Canonical 3: 404 page
            {"url": "http://target.htb/missing1", "status_code": 404, "content_length": 300, "title": "404 Not Found"},
            # Duplicate of Canonical 3
            {"url": "http://target.htb/missing2", "status_code": 404, "content_length": 300, "title": "404 Not Found"},
            {"url": "http://target.htb/missing3", "status_code": 404, "content_length": 300, "title": "404 Not Found"},
        ]

        with tempfile.NamedTemporaryFile("w+", suffix=".jsonl", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            for entry in entries:
                tmp.write(json.dumps(entry) + "\n")

        try:
            report = parse_and_deduplicate(tmp_path)

            self.assertEqual(report.total_scanned, 7)
            self.assertEqual(report.unique_count, 3)
            self.assertEqual(report.duplicate_count, 4)

            # Check Canonical 1
            group1 = report.groups[0]
            self.assertEqual(group1.canonical.url, "http://target.htb/")
            self.assertIn("http://target.htb/index.php", group1.duplicate_urls)
            self.assertIn("PHP", group1.canonical.tech)
            self.assertIn("Apache", group1.canonical.tech)

            # Check Canonical 2 (Empty title)
            group2 = report.groups[1]
            self.assertEqual(group2.canonical.url, "http://target.htb/api/v1")
            self.assertEqual(group2.canonical.display_title, "[No Title]")
            self.assertIn("http://target.htb/api/v2", group2.duplicate_urls)
            self.assertIn("Node.js", group2.canonical.tech)
            self.assertIn("Express", group2.canonical.tech)

            # Check Canonical 3 (404 with multiple duplicates)
            group3 = report.groups[2]
            self.assertEqual(group3.canonical.url, "http://target.htb/missing1")
            self.assertEqual(len(group3.duplicate_urls), 2)
            self.assertIn("http://target.htb/missing2", group3.duplicate_urls)
            self.assertIn("http://target.htb/missing3", group3.duplicate_urls)
            self.assertEqual(group3.total_count, 3)

        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
