"""Unit tests for Phase 4 components: Katana crawling, JS extraction, endpoint classification, and reporting."""

import json
import tempfile
import unittest
from pathlib import Path

from recon.config import CrawlConfig, GeneralConfig, ProfileConfig
from recon.core.target import setup_target_workspace
from recon.modules.crawl import CrawlModule, normalize_target_url
from recon.parsers.crawl import (
    CrawlReport,
    classify_crawl_endpoint,
    is_static_asset,
    parse_crawl_output,
)
from recon.parsers.dedup import DedupGroup, DedupReport, FingerprintItem
from recon.parsers.directory import DirectoryReport
from recon.parsers.vhost import VhostReport
from recon.reporting.generator import ReportGenerator


class TestCrawlModule(unittest.TestCase):
    """Test Katana command line argument construction."""

    def test_normalize_target_url(self):
        self.assertEqual(normalize_target_url("10.10.11.23"), "http://10.10.11.23")
        self.assertEqual(normalize_target_url("https://target.htb:8080/"), "https://target.htb:8080/")

    def test_build_command_htb_profile(self):
        profile = ProfileConfig(
            general=GeneralConfig(threads=25, timeout=12, rate_limit=0),
            crawl=CrawlConfig(depth=3, threads=25, js_crawl=True, automatic_form_fill=False),
        )
        module = CrawlModule(profile)
        cmd = module.build_command("http://target.htb", Path("/tmp/katana.jsonl"))

        self.assertIn("katana", cmd)
        self.assertIn("-u", cmd)
        self.assertIn("http://target.htb", cmd)
        self.assertIn("-d", cmd)
        self.assertIn("3", cmd)
        self.assertIn("-jc", cmd)
        self.assertIn("-ef", cmd)
        self.assertIn("-silent", cmd)
        self.assertIn("-j", cmd)
        # Rate limit flag should not be present when rate_limit is 0
        self.assertNotIn("-rl", cmd)

    def test_build_command_realworld_profile(self):
        profile = ProfileConfig(
            general=GeneralConfig(
                threads=10,
                timeout=15,
                rate_limit=30,
                custom_headers={"X-Test": "Pentest"},
            ),
            crawl=CrawlConfig(depth=2, threads=10, js_crawl=True, automatic_form_fill=True),
        )
        module = CrawlModule(profile)
        cmd = module.build_command("http://target.htb", Path("/tmp/katana.jsonl"))

        self.assertIn("-d", cmd)
        self.assertIn("2", cmd)
        self.assertIn("-rl", cmd)
        self.assertIn("30", cmd)
        self.assertIn("-aff", cmd)
        self.assertIn("-H", cmd)
        self.assertIn("X-Test: Pentest", cmd)


class TestCrawlParser(unittest.TestCase):
    """Test static asset filtering and endpoint classification."""

    def test_static_asset_filtering(self):
        self.assertTrue(is_static_asset("/images/logo.png"))
        self.assertTrue(is_static_asset("/assets/main.css?v=1.2"))
        self.assertTrue(is_static_asset("/fonts/roboto.woff2"))
        self.assertTrue(is_static_asset("/favicon.ico"))
        self.assertTrue(is_static_asset("/media/intro.mp4"))

        self.assertFalse(is_static_asset("/app.js"))
        self.assertFalse(is_static_asset("/api/v1/users"))
        self.assertFalse(is_static_asset("/dashboard"))
        self.assertFalse(is_static_asset("/index.php"))

    def test_classify_crawl_endpoint(self):
        # JavaScript files
        self.assertEqual(classify_crawl_endpoint("http://target.htb/static/js/app.js"), "javascript")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/dist/bundle.mjs"), "javascript")

        # API & High-Interest endpoints
        self.assertEqual(classify_crawl_endpoint("http://target.htb/api/v1/users"), "api_interesting")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/v2/items"), "api_interesting")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/graphql"), "api_interesting")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/admin/settings"), "api_interesting")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/auth/login"), "api_interesting")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/user/profile?id=5"), "api_interesting")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/download?file=notes.txt"), "api_interesting")

        # Standard navigation URLs
        self.assertEqual(classify_crawl_endpoint("http://target.htb/"), "standard")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/about-us"), "standard")
        self.assertEqual(classify_crawl_endpoint("http://target.htb/contact"), "standard")

    def test_parse_crawl_output_integration(self):
        entries = [
            # 1. Static image (should be filtered out)
            {
                "request": {"method": "GET", "endpoint": "http://target.htb/img/hero.png"},
                "response": {"status_code": 200},
            },
            # 2. Static CSS (should be filtered out)
            {
                "request": {"method": "GET", "endpoint": "http://target.htb/css/style.css"},
                "response": {"status_code": 200},
            },
            # 3. JavaScript file 1
            {
                "request": {
                    "method": "GET",
                    "endpoint": "http://target.htb/static/app.js",
                    "source": "http://target.htb/",
                    "tag": "script",
                },
                "response": {"status_code": 200},
            },
            # 4. JavaScript file 2
            {
                "request": {
                    "method": "GET",
                    "endpoint": "http://target.htb/static/runtime.js",
                    "source": "http://target.htb/",
                    "tag": "script",
                },
                "response": {"status_code": 200},
            },
            # 5. API endpoint 1
            {
                "request": {
                    "method": "GET",
                    "endpoint": "http://target.htb/api/v1/login",
                    "source": "http://target.htb/static/app.js",
                },
                "response": {"status_code": 401},
            },
            # 6. API endpoint 2 (GraphQL)
            {
                "request": {
                    "method": "POST",
                    "endpoint": "http://target.htb/graphql",
                    "source": "http://target.htb/static/app.js",
                },
                "response": {"status_code": 200},
            },
            # 7. Standard page
            {
                "request": {
                    "method": "GET",
                    "endpoint": "http://target.htb/about",
                    "source": "http://target.htb/",
                    "tag": "a",
                },
                "response": {"status_code": 200},
            },
            # 8. Duplicate entry of JS file 1 (should be deduplicated)
            {
                "request": {
                    "method": "GET",
                    "endpoint": "http://target.htb/static/app.js",
                    "source": "http://target.htb/about",
                },
                "response": {"status_code": 200},
            },
        ]

        with tempfile.NamedTemporaryFile("w+", suffix=".jsonl", delete=False) as tmp:
            for e in entries:
                tmp.write(json.dumps(e) + "\n")
            tmp_path = Path(tmp.name)

        try:
            report = parse_crawl_output(tmp_path, target="http://target.htb")

            self.assertEqual(report.total_found, 5)
            self.assertEqual(len(report.javascript_files), 2)
            self.assertEqual(len(report.api_endpoints), 2)
            self.assertEqual(len(report.standard_urls), 1)

            # Check JS files
            js_urls = [item.url for item in report.javascript_files]
            self.assertIn("http://target.htb/static/app.js", js_urls)
            self.assertIn("http://target.htb/static/runtime.js", js_urls)

            # Check API endpoints
            api_paths = [item.path for item in report.api_endpoints]
            self.assertIn("/api/v1/login", api_paths)
            self.assertIn("/graphql", api_paths)

            # Check Standard URL
            self.assertEqual(report.standard_urls[0].path, "/about")
        finally:
            tmp_path.unlink(missing_ok=True)


class TestCumulativeReportingPhase4(unittest.TestCase):
    """Test full 4-stage cumulative reporting without overwriting."""

    def test_cumulative_report_merges_all_four_modules(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            ws = setup_target_workspace(base_dir, "http://target.htb")
            reporter = ReportGenerator(ws, profile_name="htb")

            # 1. Save Phase 2: Fingerprint
            fp_item = FingerprintItem(
                url="http://target.htb/",
                status_code=200,
                title="HTB Portal",
                webserver="nginx",
                content_length=1200,
                tech=["PHP", "Nginx"],
            )
            dedup_report = DedupReport(
                groups=[DedupGroup(canonical=fp_item, duplicate_urls=[])],
                total_scanned=1,
                unique_count=1,
                duplicate_count=0,
                all_technologies=["PHP", "Nginx"],
            )
            reporter.generate(dedup_report=dedup_report)

            # 2. Save Phase 3: VHost
            vhost_report = VhostReport(
                target="http://target.htb",
                domain="target.htb",
                ip_or_host="10.10.11.50",
                items=[{"vhost": "admin.target.htb", "fuzz_keyword": "admin", "status": 200, "content_length": 500, "words": 40, "lines": 10}],
                total_found=1,
            )
            reporter.generate(vhost_report=vhost_report)

            # 3. Save Phase 3: Directory
            dir_report = DirectoryReport(
                target="http://target.htb",
                tool_used="feroxbuster",
                items=[{"url": "http://target.htb/backup.sql", "path": "/backup.sql", "status_code": 200, "content_length": 8000, "is_sensitive": True, "category": "Sensitive / Backup"}],
                total_found=1,
            )
            reporter.generate(directory_report=dir_report)

            # 4. Save Phase 4: Crawl
            from recon.parsers.crawl import CrawlItem
            crawl_report = CrawlReport(
                target="http://target.htb",
                total_found=2,
                javascript_files=[CrawlItem(url="http://target.htb/app.js", path="/app.js", category="javascript", status_code=200)],
                api_endpoints=[CrawlItem(url="http://target.htb/api/v1/auth", path="/api/v1/auth", method="POST", category="api_interesting", status_code=200)],
                standard_urls=[],
            )
            rep_path = reporter.generate(crawl_report=crawl_report)

            # Verify all 4 JSON files exist
            self.assertTrue((ws.target_dir / "fingerprint.json").is_file())
            self.assertTrue((ws.target_dir / "vhost.json").is_file())
            self.assertTrue((ws.target_dir / "directory.json").is_file())
            self.assertTrue((ws.target_dir / "crawl.json").is_file())

            # Read report.md and verify all 4 stages are present simultaneously
            content = rep_path.read_text(encoding="utf-8")
            self.assertIn("HTB Portal", content, "Fingerprint data missing")
            self.assertIn("admin.target.htb", content, "VHost data missing")
            self.assertIn("/backup.sql", content, "Directory data missing")
            self.assertIn("Web Crawl & JavaScript Endpoints", content, "Crawl section missing")
            self.assertIn("/api/v1/auth", content, "API endpoint missing")
            self.assertIn("/app.js", content, "JS file missing")


if __name__ == "__main__":
    unittest.main()
