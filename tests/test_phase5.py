"""Unit tests for Phase 5 components: Targeted Nuclei scanning, Smart Tagging, and 5-stage cumulative reporting."""

import json
import tempfile
import unittest
from pathlib import Path

from recon.config import GeneralConfig, ProfileConfig, VulnConfig
from recon.core.target import setup_target_workspace
from recon.modules.vuln import VulnModule, map_technologies_to_tags
from recon.parsers.crawl import CrawlItem, CrawlReport
from recon.parsers.dedup import DedupGroup, DedupReport, FingerprintItem
from recon.parsers.directory import DirectoryItem, DirectoryReport
from recon.parsers.vhost import VhostItem, VhostReport
from recon.parsers.vuln import VulnItem, VulnReport, parse_vuln_output
from recon.reporting.generator import ReportGenerator


class TestVulnModule(unittest.TestCase):
    """Test smart tag mapping, fallback protection, and Nuclei command construction."""

    def test_map_technologies_to_tags(self):
        techs = ["Apache:2.4.52", "PHP:8.1.2", "WordPress", "Node.js", "Express", "Flask"]
        tags = map_technologies_to_tags(techs)

        self.assertIn("apache", tags)
        self.assertIn("php", tags)
        self.assertIn("wordpress", tags)
        self.assertIn("wp-plugin", tags)
        self.assertIn("nodejs", tags)
        self.assertIn("express", tags)
        self.assertIn("flask", tags)
        self.assertIn("python", tags)

    def test_resolve_scan_tags_fallback_when_no_fingerprint(self):
        profile = ProfileConfig(
            vuln=VulnConfig(fallback_tags=["misconfig", "exposure", "default-login"])
        )
        module = VulnModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://target.htb")
            tags = module.resolve_scan_tags(workspace=ws, manual_tags=None)

            self.assertEqual(tags, ["misconfig", "exposure", "default-login"])

    def test_resolve_scan_tags_from_fingerprint_json(self):
        profile = ProfileConfig(
            vuln=VulnConfig(fallback_tags=["fallback"])
        )
        module = VulnModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://target.htb")
            fp_json = ws.target_dir / "fingerprint.json"
            fp_json.write_text(json.dumps({"all_technologies": ["Nginx", "Django"]}))

            tags = module.resolve_scan_tags(workspace=ws, manual_tags=None)
            self.assertIn("nginx", tags)
            self.assertIn("django", tags)
            self.assertIn("python", tags)
            self.assertNotIn("fallback", tags)

    def test_resolve_scan_tags_manual_override(self):
        profile = ProfileConfig()
        module = VulnModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://target.htb")
            tags = module.resolve_scan_tags(workspace=ws, manual_tags=["cve", "rce", "cve"])
            self.assertEqual(tags, ["cve", "rce"])

    def test_build_command_nuclei_flags(self):
        profile = ProfileConfig(
            general=GeneralConfig(timeout=12, rate_limit=25, custom_headers={"X-Test": "Audit"}),
            vuln=VulnConfig(
                rate_limit=40,
                concurrency=15,
                severity=["critical", "high"],
                extra_flags=["-no-interactsh"],
            ),
        )
        module = VulnModule(profile)
        cmd = module.build_command(
            target_url="http://target.htb",
            tags=["apache", "php"],
            raw_output_file=Path("/tmp/out.jsonl"),
            severity=["critical", "high"],
        )

        self.assertIn("nuclei", cmd)
        self.assertIn("-u", cmd)
        self.assertIn("http://target.htb", cmd)
        self.assertIn("-tags", cmd)
        self.assertIn("apache,php", cmd)
        self.assertIn("-s", cmd)
        self.assertIn("critical,high", cmd)
        self.assertIn("-c", cmd)
        self.assertIn("15", cmd)
        self.assertIn("-rl", cmd)
        self.assertIn("40", cmd)
        self.assertIn("-no-interactsh", cmd)
        self.assertIn("-H", cmd)
        self.assertIn("X-Test: Audit", cmd)
        self.assertIn("-j", cmd)
        self.assertIn("-silent", cmd)


class TestVulnParser(unittest.TestCase):
    """Test Nuclei JSONL parsing, deduplication, and severity ranking."""

    def test_parse_nuclei_output_and_severity_ordering(self):
        entries = [
            # 1. Medium severity
            {
                "template-id": "swagger-ui-exposure",
                "info": {"name": "Swagger UI Exposure", "severity": "medium", "description": "Swagger UI is publicly accessible."},
                "matched-at": "http://target.htb/swagger-ui/",
                "curl-command": "curl http://target.htb/swagger-ui/",
            },
            # 2. Critical severity
            {
                "template-id": "cve-2021-44228",
                "info": {
                    "name": "Apache Log4j RCE",
                    "severity": "critical",
                    "description": "Log4j Remote Code Execution",
                    "classification": {"cve-id": ["CVE-2021-44228"], "cvss-score": 10.0},
                },
                "matched-at": "http://target.htb/login",
                "curl-command": "curl -X POST -d '${jndi:...}' http://target.htb/login",
            },
            # 3. High severity
            {
                "template-id": "git-config-exposure",
                "info": {
                    "name": "Git Config Exposure",
                    "severity": "high",
                    "description": "Git repository configuration file exposed",
                    "reference": ["https://owasp.org/"],
                },
                "matched-at": "http://target.htb/.git/config",
                "curl-command": "curl http://target.htb/.git/config",
            },
            # 4. Duplicate of High severity (same template-id and matched-at)
            {
                "template-id": "git-config-exposure",
                "info": {"name": "Git Config Exposure", "severity": "high"},
                "matched-at": "http://target.htb/.git/config",
            },
            # 5. Low severity
            {
                "template-id": "robots-txt-disclosure",
                "info": {"name": "Robots.txt Path Disclosure", "severity": "low"},
                "matched-at": "http://target.htb/robots.txt",
            },
            # 6. Info severity
            {
                "template-id": "tech-detect-apache",
                "info": {"name": "Apache Tech Detect", "severity": "info"},
                "matched-at": "http://target.htb/",
            },
        ]

        with tempfile.NamedTemporaryFile("w+", suffix=".jsonl", delete=False) as tmp:
            for e in entries:
                tmp.write(json.dumps(e) + "\n")
            tmp_path = Path(tmp.name)

        try:
            report = parse_vuln_output(tmp_path, target="http://target.htb", scanned_tags=["apache", "php"])

            # Verify deduplication
            self.assertEqual(report.total_findings, 5)

            # Verify severity counts
            self.assertEqual(report.severity_counts["critical"], 1)
            self.assertEqual(report.severity_counts["high"], 1)
            self.assertEqual(report.severity_counts["medium"], 1)
            self.assertEqual(report.severity_counts["low"], 1)
            self.assertEqual(report.severity_counts["info"], 1)

            # Verify strict ordering: Critical -> High -> Medium -> Low -> Info
            severities = [item.severity for item in report.items]
            self.assertEqual(severities, ["critical", "high", "medium", "low", "info"])

            # Verify Critical item fields
            crit = report.items[0]
            self.assertEqual(crit.template_id, "cve-2021-44228")
            self.assertEqual(crit.cve_id, "CVE-2021-44228")
            self.assertEqual(crit.cvss_score, 10.0)
            self.assertIn("curl", crit.curl_command)

            # Verify High item fields
            high = report.items[1]
            self.assertEqual(high.template_id, "git-config-exposure")
            self.assertEqual(high.matched_at, "http://target.htb/.git/config")
            self.assertEqual(high.reference, ["https://owasp.org/"])
        finally:
            tmp_path.unlink(missing_ok=True)


class TestCumulativeReportingAllFivePhases(unittest.TestCase):
    """Test full 5-stage cumulative reporting without overwriting."""

    def test_cumulative_report_merges_all_five_modules(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            ws = setup_target_workspace(base_dir, "http://target.htb")
            reporter = ReportGenerator(ws, profile_name="htb")

            # 1. Save Phase 2: Fingerprint
            fp_item = FingerprintItem(
                url="http://target.htb/",
                status_code=200,
                title="HTB Target",
                webserver="Apache",
                content_length=1500,
                tech=["Apache", "PHP"],
            )
            dedup_report = DedupReport(
                groups=[DedupGroup(canonical=fp_item, duplicate_urls=[])],
                total_scanned=1,
                unique_count=1,
                duplicate_count=0,
                all_technologies=["Apache", "PHP"],
            )
            reporter.generate(dedup_report=dedup_report)

            # 2. Save Phase 3: VHost
            vhost_report = VhostReport(
                target="http://target.htb",
                domain="target.htb",
                ip_or_host="10.10.11.23",
                items=[VhostItem(vhost="admin.target.htb", fuzz_keyword="admin", status=200, content_length=500, words=30, lines=8)],
                total_found=1,
            )
            reporter.generate(vhost_report=vhost_report)

            # 3. Save Phase 3: Directory
            dir_report = DirectoryReport(
                target="http://target.htb",
                tool_used="feroxbuster",
                items=[DirectoryItem(url="http://target.htb/backup.zip", path="/backup.zip", status_code=200, content_length=4000, is_sensitive=True, category="Sensitive / Backup")],
                total_found=1,
            )
            reporter.generate(directory_report=dir_report)

            # 4. Save Phase 4: Crawl
            crawl_report = CrawlReport(
                target="http://target.htb",
                total_found=2,
                javascript_files=[CrawlItem(url="http://target.htb/app.js", path="/app.js", category="javascript")],
                api_endpoints=[CrawlItem(url="http://target.htb/api/v1/auth", path="/api/v1/auth", method="POST", category="api_interesting")],
                standard_urls=[],
            )
            reporter.generate(crawl_report=crawl_report)

            # 5. Save Phase 5: Vuln
            vuln_report = VulnReport(
                target="http://target.htb",
                total_findings=1,
                severity_counts={"critical": 1},
                items=[
                    VulnItem(
                        template_id="cve-2021-44228",
                        name="Log4j RCE",
                        severity="critical",
                        matched_at="http://target.htb/login",
                        description="Critical Remote Code Execution in Log4j",
                        cve_id="CVE-2021-44228",
                        cvss_score=10.0,
                        curl_command="curl -X POST http://target.htb/login",
                    )
                ],
                scanned_tags=["apache", "php"],
            )
            rep_path = reporter.generate(vuln_report=vuln_report)

            # Verify all 5 JSON files exist
            self.assertTrue((ws.target_dir / "fingerprint.json").is_file())
            self.assertTrue((ws.target_dir / "vhost.json").is_file())
            self.assertTrue((ws.target_dir / "directory.json").is_file())
            self.assertTrue((ws.target_dir / "crawl.json").is_file())
            self.assertTrue((ws.target_dir / "vuln.json").is_file())

            # Verify report.md contains all 5 stages
            content = rep_path.read_text(encoding="utf-8")
            self.assertIn("HTB Target", content, "Fingerprint missing")
            self.assertIn("admin.target.htb", content, "VHost missing")
            self.assertIn("/backup.zip", content, "Directory missing")
            self.assertIn("/api/v1/auth", content, "Crawl API missing")
            self.assertIn("Security Vulnerabilities & Findings", content, "Vuln section missing")
            self.assertIn("Log4j RCE", content, "Vuln finding name missing")
            self.assertIn("CVE-2021-44228", content, "CVE missing")
            self.assertIn("Reproduction Command", content, "Reproduction command missing")


if __name__ == "__main__":
    unittest.main()
