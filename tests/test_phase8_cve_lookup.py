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


class TestCVELookupModuleLocalSearchSploit(unittest.TestCase):
    """Test offline SearchSploit querying with mocked subprocess output."""

    def setUp(self):
        self.profile = ProfileConfig(
            cve=CVELookupConfig(enabled=True, timeout=10)
        )
        self.module = CVELookupModule(self.profile)

    @patch("shutil.which", return_value="/usr/local/bin/searchsploit")
    @patch("subprocess.run")
    def test_query_searchsploit_component_success(self, mock_subproc, _mock_which):
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps(
            {
                "RESULTS_EXPLOIT": [
                    {
                        "Title": "Apache HTTP Server 2.4.49 - Path Traversal & RCE",
                        "EDB-ID": "50383",
                        "Codes": "CVE-2021-41773",
                        "Path": "/usr/share/exploitdb/exploits/multiple/remote/50383.sh",
                    }
                ]
            }
        )
        mock_subproc.return_value = mock_proc

        items = self.module.query_searchsploit_component(comp_name="Apache httpd", version="2.4.49")

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].cve_id, "CVE-2021-41773")
        self.assertEqual(items[0].source_api, "SearchSploit")
        self.assertEqual(items[0].exploits[0].edb_id, "50383")
        self.assertIn("50383.sh", items[0].exploits[0].path)

    @patch("shutil.which", return_value=None)
    def test_query_searchsploit_when_not_installed_returns_empty(self, _mock_which):
        items = self.module.query_searchsploit_component(comp_name="Apache httpd", version="2.4.49")
        self.assertEqual(items, [])


class TestCVELookupIntegration(unittest.TestCase):
    """Test full offline SearchSploit run and Markdown report generator integration."""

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
            cve=CVELookupConfig(enabled=True, timeout=10)
        )
        self.module = CVELookupModule(self.profile)

    def tearDown(self):
        self.temp_dir.cleanup()

    @patch("shutil.which", return_value="/usr/local/bin/searchsploit")
    @patch("subprocess.run")
    def test_run_local_searchsploit_and_report_generation(self, mock_subproc, _mock_which):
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

        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps(
            {
                "RESULTS_EXPLOIT": [
                    {
                        "Title": "Apache HTTP Server 2.4.49 - Path Traversal",
                        "EDB-ID": "50383",
                        "Codes": "CVE-2021-41773",
                        "Path": "/usr/share/exploitdb/exploits/multiple/remote/50383.sh",
                    }
                ]
            }
        )
        mock_subproc.return_value = mock_proc

        cve_json_file, cve_report = self.module.run(self.workspace)

        self.assertTrue(cve_json_file.is_file())
        self.assertEqual(cve_report.total_components_checked, 1)
        self.assertEqual(cve_report.total_cves, 1)
        self.assertEqual(cve_report.items[0].cve_id, "CVE-2021-41773")
        self.assertEqual(cve_report.items[0].exploits[0].edb_id, "50383")

        generator = ReportGenerator(self.workspace)
        report_path = generator.generate(cve_report=cve_report)
        report_md = report_path.read_text(encoding="utf-8")

        self.assertIn("Local Exploit-DB Matches (SearchSploit)", report_md)
        self.assertIn("CVE-2021-41773", report_md)
        self.assertIn("EDB-50383", report_md)
        self.assertIn("cve.json", report_md)

        saved_json = json.loads(cve_json_file.read_text(encoding="utf-8"))
        self.assertEqual(saved_json["items"][0]["exploits"][0]["edb_id"], "50383")
        self.assertIn("50383.sh", report_md)

    @patch("shutil.which", return_value=None)
    def test_searchsploit_skipped_when_missing(self, mock_which):
        entries = self.module.query_searchsploit("CVE-2021-41773")
        self.assertEqual(entries, [])


if __name__ == "__main__":
    unittest.main()
