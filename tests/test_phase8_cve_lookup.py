"""Unit tests for Phase 8: Passive CVE Lookup (NVD API v2 & OSV.dev).

Covers:
1. CPE 2.2 to CPE 2.3 conversion and validation.
2. Component extraction from nmap.json, fingerprint.json, crawl.json.
3. Mocked NVD API v2 querying, rate limiting, and HTTP error resilience.
4. Mocked OSV.dev API querying and alias resolution.
5. Passive correlation run, severity filtering, and JSON persistence.
6. Cumulative Markdown report generation with backporting alerts.
"""

import io
import json
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

from recon.config import AppConfig, CVELookupConfig, ProfileConfig
from recon.core.target import TargetWorkspace
from recon.modules.cve_lookup import CVELookupModule
from recon.parsers.cve import (
    CVEItem,
    CVEReport,
    ExtractedComponent,
    cpe22_to_cpe23,
    extract_components_from_workspace,
)
from recon.reporting.generator import ReportGenerator


class TestCPEConversion(unittest.TestCase):
    """Test converting CPE 2.2 format to CPE 2.3 format."""

    def test_cpe22_standard_conversion(self):
        cpe22 = "cpe:/a:apache:http_server:2.4.41"
        cpe23 = cpe22_to_cpe23(cpe22)
        self.assertEqual(cpe23, "cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*")

    def test_cpe22_with_default_version_fallback(self):
        cpe22 = "cpe:/a:apache:http_server"
        cpe23 = cpe22_to_cpe23(cpe22, default_version="2.4.41")
        self.assertEqual(cpe23, "cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*")

    def test_cpe23_already_formatted_passthrough(self):
        cpe23_in = "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"
        cpe23_out = cpe22_to_cpe23(cpe23_in)
        self.assertEqual(cpe23_out, cpe23_in)

    def test_invalid_or_empty_cpe(self):
        self.assertIsNone(cpe22_to_cpe23(""))
        self.assertIsNone(cpe22_to_cpe23("invalid-cpe-string"))


class TestComponentExtraction(unittest.TestCase):
    """Test extracting software components from local workspace JSON artifacts."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace_path = Path(self.temp_dir.name)
        self.workspace = TargetWorkspace(
            target="http://example.htb",
            sanitized_name="example.htb",
            target_dir=self.workspace_path,
            raw_dir=self.workspace_path / "raw",
            report_file=self.workspace_path / "report.md",
        )
        self.workspace.raw_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_extract_components_from_all_artifacts(self):
        # 1. Mock nmap.json
        nmap_data = {
            "target": "example.htb",
            "ports": [
                {
                    "port": 80,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "http",
                    "product": "Apache httpd",
                    "version": "2.4.41",
                    "cpe": ["cpe:/a:apache:http_server:2.4.41"],
                },
                {
                    "port": 22,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "ssh",
                    "product": "OpenSSH",
                    "version": "8.2p1",
                    "cpe": ["cpe:/a:openbsd:openssh:8.2p1"],
                },
            ],
        }
        (self.workspace_path / "nmap.json").write_text(json.dumps(nmap_data), encoding="utf-8")

        # 2. Mock fingerprint.json
        fp_data = {
            "all_technologies": [
                "PHP:7.4.3",
                "Ubuntu",
                "Apache",
            ]
        }
        (self.workspace_path / "fingerprint.json").write_text(json.dumps(fp_data), encoding="utf-8")

        # 3. Mock crawl.json
        crawl_data = {
            "javascript_files": [
                {"path": "/js/jquery-3.3.1.min.js", "url": "http://example.htb/js/jquery-3.3.1.min.js"},
                {"path": "/assets/bootstrap-4.5.0.js?v=1", "url": "http://example.htb/assets/bootstrap-4.5.0.js?v=1"},
            ]
        }
        (self.workspace_path / "crawl.json").write_text(json.dumps(crawl_data), encoding="utf-8")

        components = extract_components_from_workspace(self.workspace)
        comp_map = {c.component.lower(): c for c in components}

        # Verify Nmap components
        self.assertIn("apache httpd", comp_map)
        self.assertEqual(comp_map["apache httpd"].version, "2.4.41")
        self.assertEqual(comp_map["apache httpd"].cpe23, "cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*")

        self.assertIn("openssh", comp_map)
        self.assertEqual(comp_map["openssh"].version, "8.2p1")

        # Verify Fingerprint components
        self.assertIn("php", comp_map)
        self.assertEqual(comp_map["php"].version, "7.4.3")

        # Verify Crawl JS components
        self.assertIn("jquery", comp_map)
        self.assertEqual(comp_map["jquery"].version, "3.3.1")
        self.assertEqual(comp_map["jquery"].source, "crawl_js")

        self.assertIn("bootstrap", comp_map)
        self.assertEqual(comp_map["bootstrap"].version, "4.5.0")


class TestCVELookupModuleAPIs(unittest.TestCase):
    """Test NVD API v2 and OSV.dev querying with mocked network responses."""

    def setUp(self):
        self.profile = ProfileConfig(
            cve=CVELookupConfig(
                enabled=True,
                severity=["high", "critical"],
                timeout=10,
                delay_with_key=0.01,
                delay_without_key=0.01,
            )
        )
        self.module = CVELookupModule(self.profile)

    @patch("urllib.request.urlopen")
    def test_query_nvd_success(self, mock_urlopen):
        # Mock NVD API response
        nvd_response_data = {
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-41773",
                        "descriptions": [
                            {"lang": "en", "value": "A flaw was found in path normalization in Apache HTTP Server 2.4.49."}
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "cvssData": {
                                        "version": "3.1",
                                        "baseScore": 7.5,
                                        "baseSeverity": "HIGH",
                                    }
                                }
                            ]
                        },
                        "references": [{"url": "https://httpd.apache.org/security/vulnerabilities_24.html"}],
                    }
                }
            ],
        }

        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(nvd_response_data).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        mock_urlopen.return_value = mock_resp

        items = self.module.query_nvd(
            cpe23="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            comp_name="Apache httpd",
            version="2.4.49",
        )

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].cve_id, "CVE-2021-41773")
        self.assertEqual(items[0].severity, "HIGH")
        self.assertEqual(items[0].cvss_score, 7.5)
        self.assertEqual(items[0].source_api, "NVD")
        self.assertIn("path normalization", items[0].summary)

    @patch("urllib.request.urlopen")
    def test_query_nvd_rate_limit_and_error_handling(self, mock_urlopen):
        # Mock HTTP 429 Rate Limit
        mock_urlopen.side_effect = urllib.error.HTTPError(
            url="https://services.nvd.nist.gov",
            code=429,
            msg="Too Many Requests",
            hdrs={},
            fp=io.BytesIO(b"Rate limit exceeded"),
        )

        # Ensure no exception is raised and empty list returned
        items = self.module.query_nvd(
            cpe23="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            comp_name="Apache httpd",
            version="2.4.49",
        )
        self.assertEqual(items, [])

    @patch("urllib.request.urlopen")
    def test_query_osv_success(self, mock_urlopen):
        # Mock OSV.dev response
        osv_response_data = {
            "vulns": [
                {
                    "id": "GHSA-jpcq-cgw6-v4j6",
                    "summary": "Prototype Pollution in jQuery",
                    "details": "All versions of package jQuery are vulnerable to Prototype Pollution.",
                    "aliases": ["CVE-2020-11022"],
                    "database_specific": {"severity": "HIGH"},
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2020-11022"}],
                }
            ]
        }

        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(osv_response_data).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        mock_urlopen.return_value = mock_resp

        items = self.module.query_osv(package_name="jquery", version="3.3.1")

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].cve_id, "CVE-2020-11022")
        self.assertEqual(items[0].severity, "HIGH")
        self.assertEqual(items[0].component, "jquery")
        self.assertEqual(items[0].source_api, "OSV")

    def test_nvd_rate_limit_delay(self):
        # Test delay mechanism with mock sleep
        self.profile.cve.delay_without_key = 0.05
        self.profile.cve.nvd_api_key = None

        with patch("time.sleep") as mock_sleep:
            self.module._last_nvd_time = time.time()
            self.module._apply_nvd_rate_limit()
            mock_sleep.assert_called()


class TestCVELookupIntegration(unittest.TestCase):
    """Test full run method and Markdown report generator integration."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace_path = Path(self.temp_dir.name)
        self.workspace = TargetWorkspace(
            target="http://example.htb",
            sanitized_name="example.htb",
            target_dir=self.workspace_path,
            raw_dir=self.workspace_path / "raw",
            report_file=self.workspace_path / "report.md",
        )
        self.workspace.raw_dir.mkdir(parents=True, exist_ok=True)

        self.profile = ProfileConfig(
            cve=CVELookupConfig(
                enabled=True,
                severity=["high", "critical"],
                delay_with_key=0.001,
                delay_without_key=0.001,
            )
        )
        self.module = CVELookupModule(self.profile)

    def tearDown(self):
        self.temp_dir.cleanup()

    @patch("recon.modules.cve_lookup.CVELookupModule.query_nvd")
    @patch("recon.modules.cve_lookup.CVELookupModule.query_osv")
    def test_run_cve_lookup_and_report_generation(self, mock_osv, mock_nvd):
        # Setup mock nmap.json
        nmap_data = {
            "target": "example.htb",
            "ports": [
                {
                    "port": 80,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "http",
                    "product": "Apache httpd",
                    "version": "2.4.49",
                    "cpe": ["cpe:/a:apache:http_server:2.4.49"],
                }
            ],
        }
        (self.workspace_path / "nmap.json").write_text(json.dumps(nmap_data), encoding="utf-8")

        # Setup mock crawl.json
        crawl_data = {
            "javascript_files": [
                {"path": "/js/jquery-3.3.1.min.js", "url": "http://example.htb/js/jquery-3.3.1.min.js"}
            ]
        }
        (self.workspace_path / "crawl.json").write_text(json.dumps(crawl_data), encoding="utf-8")

        # Mock API responses
        mock_nvd.return_value = [
            CVEItem(
                cve_id="CVE-2021-41773",
                cvss_score=7.5,
                severity="HIGH",
                component="Apache httpd",
                version="2.4.49",
                summary="Path Traversal in Apache HTTP Server 2.4.49",
                source_api="NVD",
            ),
            CVEItem(
                cve_id="CVE-2021-42013",
                cvss_score=9.8,
                severity="CRITICAL",
                component="Apache httpd",
                version="2.4.49",
                summary="RCE in Apache HTTP Server 2.4.49",
                source_api="NVD",
            ),
        ]

        mock_osv.return_value = [
            CVEItem(
                cve_id="CVE-2020-11022",
                cvss_score=6.5,
                severity="MEDIUM",  # Will be filtered out since profile is high, critical
                component="jquery",
                version="3.3.1",
                summary="Prototype pollution in jQuery",
                source_api="OSV",
            )
        ]

        # Execute run
        cve_json_file, cve_report = self.module.run(self.workspace)

        # Assertions on JSON and report
        self.assertTrue(cve_json_file.is_file())
        self.assertEqual(cve_report.total_components_checked, 2)
        # Medium should be filtered out by default severity filter (high, critical)
        self.assertEqual(cve_report.total_cves, 2)
        self.assertEqual(len(cve_report.critical_items), 1)
        self.assertEqual(len(cve_report.high_items), 1)
        self.assertEqual(len(cve_report.medium_items), 0)

        # First item should be CRITICAL (sorted by priority)
        self.assertEqual(cve_report.items[0].severity, "CRITICAL")
        self.assertEqual(cve_report.items[0].cve_id, "CVE-2021-42013")

        # Generate cumulative Markdown report
        generator = ReportGenerator(self.workspace, profile_name="htb")
        report_path = generator.generate(cve_report=cve_report)

        report_md = report_path.read_text(encoding="utf-8")

        # Verify Backporting Warning Alert
        self.assertIn("7. Potential CVEs (Version-Based — Cần xác minh thủ công)", report_md)
        self.assertIn("Rủi ro Backporting (Debian / Ubuntu / RHEL)", report_md)
        self.assertIn("CVE-2021-42013", report_md)
        self.assertIn("CVE-2021-41773", report_md)
        self.assertIn("cve.json", report_md)
        self.assertIn("Executive Summary", report_md)
        self.assertIn("Potential CVEs", report_md)


if __name__ == "__main__":
    unittest.main()
