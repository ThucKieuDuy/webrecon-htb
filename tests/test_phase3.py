"""Unit tests for Phase 3 components: Wordlist validation, VHost parser, Directory parser, and Cumulative reporting."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recon.config import DirectoryConfig, GeneralConfig, ProfileConfig, VhostConfig
from recon.core.runner import WordlistNotFoundError, validate_wordlist
from recon.core.target import setup_target_workspace
from recon.modules.vhost import VhostModule, resolve_domain_and_target
from recon.modules.directory import DirectoryModule
from recon.parsers.dedup import DedupGroup, DedupReport, FingerprintItem
from recon.parsers.vhost import VhostReport, parse_vhost_output
from recon.parsers.directory import (
    DirectoryReport,
    classify_entry,
    parse_directory_output,
    parse_feroxbuster_output,
    parse_ffuf_dir_output,
)
from recon.reporting.generator import ReportGenerator


class TestWordlistValidation(unittest.TestCase):
    """Test Requirement 2: Strict wordlist file existence checking."""

    def test_missing_wordlist_raises_error(self):
        with self.assertRaises(WordlistNotFoundError) as ctx:
            validate_wordlist("/nonexistent/seclists/wordlist_fake_123.txt")
        self.assertIn("Wordlist file not found", str(ctx.exception))

    def test_empty_wordlist_raises_error(self):
        with self.assertRaises(WordlistNotFoundError) as ctx:
            validate_wordlist("")
        self.assertIn("cannot be empty", str(ctx.exception))

    def test_valid_wordlist_resolves(self):
        with tempfile.NamedTemporaryFile("w+", suffix=".txt", delete=False) as tmp:
            tmp.write("admin\napi\n")
            tmp_path = Path(tmp.name)
        try:
            resolved = validate_wordlist(str(tmp_path))
            self.assertEqual(resolved, tmp_path.resolve())
            self.assertTrue(resolved.is_file())
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_vhost_module_checks_wordlist_before_subprocess(self):
        profile = ProfileConfig(
            general=GeneralConfig(),
            vhost=VhostConfig(wordlist="/missing/vhost/list.txt"),
        )
        module = VhostModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_file = Path(tmp_dir) / "vhost.json"
            with self.assertRaises(WordlistNotFoundError):
                module.run(target="http://target.htb", raw_output_file=out_file)

    def test_directory_module_checks_wordlist_before_subprocess(self):
        profile = ProfileConfig(
            general=GeneralConfig(),
            directory=DirectoryConfig(wordlist="/missing/dir/list.txt"),
        )
        module = DirectoryModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_file = Path(tmp_dir) / "dir.json"
            with self.assertRaises(WordlistNotFoundError):
                module.run(target="http://target.htb", raw_output_file=out_file)


class TestVhostParser(unittest.TestCase):
    """Test VHost parser and /etc/hosts generation."""

    def test_domain_and_target_resolution(self):
        # Without domain, IP target raises VhostTargetIsIPError
        from recon.modules.vhost import VhostTargetIsIPError
        with self.assertRaises(VhostTargetIsIPError):
            resolve_domain_and_target("10.10.11.23", domain=None)

        t_url, dom, ip = resolve_domain_and_target("http://target.htb:8080", domain=None)
        self.assertEqual(t_url, "http://target.htb:8080")
        self.assertEqual(dom, "target.htb")
        self.assertEqual(ip, "target.htb")

        t_url, dom, ip = resolve_domain_and_target("10.10.11.23", domain="box.htb")
        self.assertEqual(dom, "box.htb")

    def test_parse_ffuf_vhost_json(self):
        sample_ffuf = {
            "commandline": "ffuf -u http://10.10.11.23 -H Host: FUZZ.target.htb -w wordlist.txt -of json",
            "time": "2026-11-19T02:00:00-05:00",
            "results": [
                {
                    "input": {"FUZZ": "admin"},
                    "position": 1,
                    "status": 200,
                    "length": 1500,
                    "words": 120,
                    "lines": 35,
                    "redirectlocation": "",
                    "url": "http://10.10.11.23",
                },
                {
                    "input": {"FUZZ": "dev"},
                    "position": 2,
                    "status": 302,
                    "length": 250,
                    "words": 15,
                    "lines": 5,
                    "redirectlocation": "http://dev.target.htb/login",
                    "url": "http://10.10.11.23",
                },
                # Duplicate entry (should be filtered)
                {
                    "input": {"FUZZ": "admin"},
                    "position": 3,
                    "status": 200,
                    "length": 1500,
                    "words": 120,
                    "lines": 35,
                    "redirectlocation": "",
                    "url": "http://10.10.11.23",
                },
            ],
        }

        with tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False) as tmp:
            json.dump(sample_ffuf, tmp)
            tmp_path = Path(tmp.name)

        try:
            report = parse_vhost_output(
                raw_file=tmp_path,
                target="http://10.10.11.23",
                domain="target.htb",
                ip_or_host="10.10.11.23",
            )

            self.assertEqual(report.total_found, 2)
            self.assertEqual(report.discovered_vhosts, ["admin.target.htb", "dev.target.htb"])

            item1 = report.items[0]
            self.assertEqual(item1.vhost, "admin.target.htb")
            self.assertEqual(item1.status, 200)
            self.assertEqual(item1.content_length, 1500)
            self.assertIsNone(item1.redirect_location)

            item2 = report.items[1]
            self.assertEqual(item2.vhost, "dev.target.htb")
            self.assertEqual(item2.status, 302)
            self.assertEqual(item2.redirect_location, "http://dev.target.htb/login")

            # Check /etc/hosts entry formatting
            hosts_line = report.get_etc_hosts_entry()
            self.assertIn("10.10.11.23", hosts_line)
            self.assertIn("target.htb", hosts_line)
            self.assertIn("admin.target.htb", hosts_line)
            self.assertIn("dev.target.htb", hosts_line)
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_parse_ffuf_filters_empty_200_false_positives(self):
        """Transient 200 OK with 0-byte body should be dropped, while 302/204/403 with 0-byte body are kept."""
        sample_ffuf = {
            "results": [
                {"input": {"FUZZ": "www11-sit"}, "status": 200, "length": 0, "words": 1, "lines": 1, "redirectlocation": ""},
                {"input": {"FUZZ": "www02-staging"}, "status": 200, "length": 0, "words": 1, "lines": 1, "redirectlocation": ""},
                {"input": {"FUZZ": "admin"}, "status": 200, "length": 1500, "words": 120, "lines": 35, "redirectlocation": ""},
                {"input": {"FUZZ": "portal"}, "status": 302, "length": 0, "words": 1, "lines": 1, "redirectlocation": "http://portal.takeoff.htb/login"},
                {"input": {"FUZZ": "api"}, "status": 204, "length": 0, "words": 1, "lines": 1, "redirectlocation": ""},
                {"input": {"FUZZ": "internal"}, "status": 403, "length": 0, "words": 1, "lines": 1, "redirectlocation": ""},
            ],
        }

        with tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False) as tmp:
            json.dump(sample_ffuf, tmp)
            tmp_path = Path(tmp.name)

        try:
            report = parse_vhost_output(
                raw_file=tmp_path,
                target="http://takeoff.htb",
                domain="takeoff.htb",
                ip_or_host="takeoff.htb",
            )
            self.assertEqual(report.total_found, 4)
            self.assertEqual(
                report.discovered_vhosts,
                ["admin.takeoff.htb", "portal.takeoff.htb", "api.takeoff.htb", "internal.takeoff.htb"],
            )
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_verify_vhosts_filters_baseline_and_empty_responses(self):
        """Active verification should drop candidates matching baseline or returning 200/0B, and keep real VHosts."""
        from recon.parsers.vhost import VhostItem

        profile = ProfileConfig(
            general=GeneralConfig(),
            vhost=VhostConfig(wordlist="/tmp/wl.txt"),
        )
        module = VhostModule(profile)
        report = VhostReport(
            target="http://takeoff.htb",
            domain="takeoff.htb",
            ip_or_host="takeoff.htb",
            items=[
                VhostItem(vhost="www11-sit.takeoff.htb", fuzz_keyword="www11-sit", status=200, content_length=4096, words=50, lines=5),
                VhostItem(vhost="www02-qa.takeoff.htb", fuzz_keyword="www02-qa", status=200, content_length=120, words=5, lines=1),
                VhostItem(vhost="admin.takeoff.htb", fuzz_keyword="admin", status=200, content_length=1500, words=120, lines=35),
                VhostItem(vhost="dev.takeoff.htb", fuzz_keyword="dev", status=302, content_length=0, words=1, lines=1, redirect_location="http://dev.takeoff.htb/login"),
            ],
            total_found=4,
        )

        def fake_probe(target_url, host_header, timeout=10, custom_headers=None):
            if host_header.startswith("nonexistent-"):
                return (200, 9356, None)  # default takeoff.htb homepage
            if host_header == "www11-sit.takeoff.htb":
                return (200, 9356, None)  # matches baseline -> false positive
            if host_header == "www02-qa.takeoff.htb":
                return (200, 0, None)  # empty 200 -> false positive
            if host_header == "admin.takeoff.htb":
                return (200, 1520, None)  # distinct real vhost
            if host_header == "dev.takeoff.htb":
                return (302, 0, "http://dev.takeoff.htb/login")  # distinct redirect
            return None

        with patch("recon.modules.vhost._probe_vhost", side_effect=fake_probe):
            verified, dropped = module.verify_vhosts(report)

        self.assertEqual(dropped, 2)
        self.assertEqual(verified.total_found, 2)
        self.assertEqual(verified.discovered_vhosts, ["admin.takeoff.htb", "dev.takeoff.htb"])
        self.assertEqual(verified.items[0].content_length, 1520)

    def test_verify_vhosts_fails_open_when_baseline_unreachable(self):
        """If baseline probe fails (target unreachable), verify_vhosts should keep original items safely."""
        from recon.parsers.vhost import VhostItem

        profile = ProfileConfig(
            general=GeneralConfig(),
            vhost=VhostConfig(wordlist="/tmp/wl.txt"),
        )
        module = VhostModule(profile)
        report = VhostReport(
            target="http://takeoff.htb",
            domain="takeoff.htb",
            ip_or_host="takeoff.htb",
            items=[
                VhostItem(vhost="admin.takeoff.htb", fuzz_keyword="admin", status=200, content_length=1500, words=120, lines=35),
            ],
            total_found=1,
        )

        with patch("recon.modules.vhost._probe_vhost", return_value=None):
            verified, dropped = module.verify_vhosts(report)

        self.assertEqual(dropped, 0)
        self.assertEqual(verified.total_found, 1)
        self.assertEqual(verified.discovered_vhosts, ["admin.takeoff.htb"])


class TestDirectoryParser(unittest.TestCase):
    """Test Directory parser and category/noise filtering for feroxbuster and ffuf."""

    def test_classification_logic(self):
        cat1, is_sens1 = classify_entry("/backup.zip", 200)
        self.assertEqual(cat1, "Sensitive / Backup")
        self.assertTrue(is_sens1)

        cat2, is_sens2 = classify_entry("/config.php.bak", 200)
        self.assertEqual(cat2, "Sensitive / Backup")
        self.assertTrue(is_sens2)

        cat3, is_sens3 = classify_entry("/.git/HEAD", 200)
        self.assertEqual(cat3, "Sensitive / Backup")
        self.assertTrue(is_sens3)

        cat4, is_sens4 = classify_entry("/about.html", 200)
        self.assertEqual(cat4, "200 OK")
        self.assertFalse(is_sens4)

        cat5, is_sens5 = classify_entry("/admin/dashboard", 302)
        self.assertEqual(cat5, "Sensitive / Backup")
        self.assertTrue(is_sens5)

        cat6, is_sens6 = classify_entry("/secret", 403)
        self.assertEqual(cat6, "403 Forbidden")
        self.assertFalse(is_sens6)

    def test_parse_feroxbuster_output(self):
        lines = [
            # Config entry (should be ignored)
            json.dumps({"type": "configuration", "wordlist": "/list.txt"}),
            # Wildcard entry (should be ignored by noise filter)
            json.dumps({
                "type": "response",
                "url": "http://target.htb/wildcard123",
                "path": "/wildcard123",
                "wildcard": True,
                "status": 200,
                "content_length": 500,
            }),
            # Valid 200 OK
            json.dumps({
                "type": "response",
                "url": "http://target.htb/index.html",
                "path": "/index.html",
                "wildcard": False,
                "status": 200,
                "content_length": 1200,
                "word_count": 80,
                "line_count": 25,
            }),
            # Valid 301 Redirect with Location header
            json.dumps({
                "type": "response",
                "url": "http://target.htb/blog",
                "path": "/blog",
                "wildcard": False,
                "status": 301,
                "content_length": 180,
                "headers": {"location": "/blog/"},
            }),
            # Sensitive backup file
            json.dumps({
                "type": "response",
                "url": "http://target.htb/database.sql.bak",
                "path": "/database.sql.bak",
                "wildcard": False,
                "status": 200,
                "content_length": 50000,
            }),
            # 403 Forbidden endpoint
            json.dumps({
                "type": "response",
                "url": "http://target.htb/internal",
                "path": "/internal",
                "wildcard": False,
                "status": 403,
                "content_length": 90,
            }),
        ]

        with tempfile.NamedTemporaryFile("w+", suffix=".jsonl", delete=False) as tmp:
            tmp.write("\n".join(lines))
            tmp_path = Path(tmp.name)

        try:
            report = parse_feroxbuster_output(tmp_path, target="http://target.htb")
            self.assertEqual(report.tool_used, "feroxbuster")
            self.assertEqual(report.total_found, 4)

            # Check sensitive findings
            sens = report.sensitive_items
            self.assertEqual(len(sens), 1)
            self.assertEqual(sens[0].path, "/database.sql.bak")
            self.assertEqual(sens[0].category, "Sensitive / Backup")

            # Check 200 OK
            ok = report.ok_items
            self.assertEqual(len(ok), 1)
            self.assertEqual(ok[0].path, "/index.html")

            # Check Redirect
            redir = report.redirect_items
            self.assertEqual(len(redir), 1)
            self.assertEqual(redir[0].path, "/blog")
            self.assertEqual(redir[0].redirect_location, "/blog/")

            # Check Forbidden
            forbid = report.forbidden_items
            self.assertEqual(len(forbid), 1)
            self.assertEqual(forbid[0].path, "/internal")
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_parse_ffuf_dir_output(self):
        sample_ffuf_dir = {
            "commandline": "ffuf -u http://target.htb/FUZZ -w wordlist.txt -of json",
            "results": [
                {
                    "input": {"FUZZ": "api"},
                    "status": 200,
                    "length": 340,
                    "words": 20,
                    "lines": 5,
                    "url": "http://target.htb/api",
                },
                {
                    "input": {"FUZZ": "db.backup"},
                    "status": 200,
                    "length": 9500,
                    "words": 150,
                    "lines": 20,
                    "url": "http://target.htb/db.backup",
                },
            ],
        }

        with tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False) as tmp:
            json.dump(sample_ffuf_dir, tmp)
            tmp_path = Path(tmp.name)

        try:
            report = parse_ffuf_dir_output(tmp_path, target="http://target.htb")
            self.assertEqual(report.tool_used, "ffuf")
            self.assertEqual(report.total_found, 2)
            self.assertEqual(len(report.sensitive_items), 1)
            self.assertEqual(report.sensitive_items[0].path, "/db.backup")
        finally:
            tmp_path.unlink(missing_ok=True)


class TestCumulativeReportingAndJSONPersistence(unittest.TestCase):
    """Test Requirement 1: Per-module JSON persistence and cumulative Markdown report generation."""

    def test_cumulative_report_preserves_previous_results(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            ws = setup_target_workspace(base_dir, "http://target.htb")
            reporter = ReportGenerator(ws)

            # --- Step 1: Run Fingerprint module ---
            fp_item = FingerprintItem(
                url="http://target.htb/",
                status_code=200,
                title="HTB Target Portal",
                webserver="Apache/2.4.52",
                content_length=1500,
                tech=["PHP", "Apache", "Ubuntu"],
            )
            dedup_report = DedupReport(
                groups=[DedupGroup(canonical=fp_item, duplicate_urls=["http://target.htb/index.php"])],
                total_scanned=2,
                unique_count=1,
                duplicate_count=1,
                all_technologies=["Apache", "PHP", "Ubuntu"],
            )

            # Generate report after fingerprint
            rep_path = reporter.generate(dedup_report=dedup_report)
            self.assertTrue(rep_path.is_file())

            # Verify fingerprint.json was saved
            fp_json = ws.target_dir / "fingerprint.json"
            self.assertTrue(fp_json.is_file())

            # Read report.md content
            content_step1 = rep_path.read_text(encoding="utf-8")
            self.assertIn("HTB Target Portal", content_step1)
            self.assertIn("Apache/2.4.52", content_step1)
            self.assertIn("PHP", content_step1)
            self.assertIn("Pending", content_step1)  # VHost & Directory pending

            # --- Step 2: Run VHost module WITHOUT passing dedup_report ---
            vhost_report = VhostReport(
                target="http://target.htb",
                domain="target.htb",
                ip_or_host="10.10.11.50",
                items=[
                    {
                        "vhost": "admin.target.htb",
                        "fuzz_keyword": "admin",
                        "status": 200,
                        "content_length": 800,
                        "words": 50,
                        "lines": 12,
                    }
                ],
                total_found=1,
            )

            # Generate report with only vhost_report
            reporter.generate(vhost_report=vhost_report)

            # Verify vhost.json was saved
            vhost_json = ws.target_dir / "vhost.json"
            self.assertTrue(vhost_json.is_file())

            # Read report.md: MUST contain BOTH fingerprint findings AND vhost findings!
            content_step2 = rep_path.read_text(encoding="utf-8")
            self.assertIn("HTB Target Portal", content_step2, "Fingerprint data was overwritten by vhost!")
            self.assertIn("PHP", content_step2)
            self.assertIn("admin.target.htb", content_step2, "VHost data missing from cumulative report!")
            self.assertIn("10.10.11.50\ttarget.htb admin.target.htb", content_step2, "hosts entry missing!")

            # --- Step 3: Run Directory module WITHOUT passing fingerprint or vhost ---
            dir_report = DirectoryReport(
                target="http://target.htb",
                tool_used="feroxbuster",
                items=[
                    {
                        "url": "http://target.htb/backup.zip",
                        "path": "/backup.zip",
                        "status_code": 200,
                        "content_length": 45000,
                        "is_sensitive": True,
                        "category": "Sensitive / Backup",
                    }
                ],
                total_found=1,
            )

            reporter.generate(directory_report=dir_report)

            # Verify directory.json was saved
            dir_json = ws.target_dir / "directory.json"
            self.assertTrue(dir_json.is_file())

            # Read report.md: MUST contain Fingerprint + VHost + Directory!
            content_step3 = rep_path.read_text(encoding="utf-8")
            self.assertIn("HTB Target Portal", content_step3, "Fingerprint data lost at step 3!")
            self.assertIn("admin.target.htb", content_step3, "VHost data lost at step 3!")
            self.assertIn("/backup.zip", content_step3, "Directory findings missing from cumulative report!")
            self.assertIn("Sensitive & High-Value Findings", content_step3)


if __name__ == "__main__":
    unittest.main()
