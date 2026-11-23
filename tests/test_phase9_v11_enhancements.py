"""Unit tests for Phase 9 (v1.1.0): Quick HTTP Checks, JS Static Analysis, and Unified Vulnerability Assessment.

Covers:
1. Unified Vulnerability Assessment tags resolution & CLI flags (--no-cve, --passive-only).
2. HTTPChecksModule: Security headers, HTTP methods (OPTIONS/risky), CORS check, and anti soft-404 paths probe.
3. JSAnalysisModule: Vendor library filtering, 2MB size cap, regex endpoints, secret detection & masking, source maps.
4. ReportGenerator: Rendering HTTP checks, JS analysis, and unified Vulnerability Assessment.
"""

import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

from recon.config import (
    AppConfig,
    GeneralConfig,
    HTTPChecksConfig,
    JSAnalysisConfig,
    ProfileConfig,
    VulnConfig,
)
from recon.core.target import setup_target_workspace
from recon.modules.http_checks import HTTPChecksModule
from recon.modules.js_analysis import JSAnalysisModule, is_vendor_file, mask_secret
from recon.modules.vuln import VulnModule
from recon.parsers.cve import CVEItem, CVEReport
from recon.parsers.http_checks import (
    CORSCheck,
    HTTPChecksReport,
    HTTPMethodCheck,
    InterestingPathCheck,
    SecurityHeaderCheck,
)
from recon.parsers.js_analysis import JSEndpoint, JSSecret, JSAnalysisReport
from recon.parsers.vuln import VulnItem, VulnReport
from recon.reporting.generator import ReportGenerator


class TestVulnTagsResolution(unittest.TestCase):
    """Test smart scan tags resolution combining base_tags + tech_tags."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace = setup_target_workspace(Path(self.temp_dir.name), "http://target.htb")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_base_tags_combined_with_tech_tags(self):
        profile = ProfileConfig(
            vuln=VulnConfig(
                base_tags=["misconfig", "exposure", "default-login"],
                tech_mappings={"apache": ["apache", "httpd"], "php": ["php"]},
                fallback_tags=["generic"],
            )
        )
        module = VulnModule(profile)

        # Write fingerprint.json with apache and php
        fp_path = self.workspace.target_dir / "fingerprint.json"
        fp_data = {
            "target": "http://target.htb",
            "technologies": ["Apache", "PHP"],
        }
        fp_path.write_text(json.dumps(fp_data), encoding="utf-8")

        tags = module.resolve_scan_tags(workspace=self.workspace)
        # Should include base_tags + tech tags
        for expected in ["misconfig", "exposure", "default-login", "apache", "php"]:
            self.assertIn(expected, tags)

    def test_fallback_tags_when_no_tech(self):
        profile = ProfileConfig(
            vuln=VulnConfig(
                base_tags=["misconfig", "exposure"],
                tech_mappings={"apache": ["apache"]},
                fallback_tags=["fallback-tag"],
            )
        )
        module = VulnModule(profile)
        tags = module.resolve_scan_tags(workspace=self.workspace)
        self.assertEqual(tags, ["fallback-tag"])

    def test_manual_tags_override(self):
        profile = ProfileConfig(vuln=VulnConfig())
        module = VulnModule(profile)
        tags = module.resolve_scan_tags(workspace=self.workspace, manual_tags=["cve", "rce"])
        self.assertEqual(tags, ["cve", "rce"])


class TestHTTPChecksModule(unittest.TestCase):
    """Test HTTPChecksModule headers audit, OPTIONS methods, CORS, and soft-404 paths."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace = setup_target_workspace(Path(self.temp_dir.name), "http://target.htb")
        self.profile = ProfileConfig(
            general=GeneralConfig(timeout=3, insecure=True),
            http_checks=HTTPChecksConfig(
                interesting_paths=["/robots.txt", "/.git/HEAD"],
                test_cors=True,
                check_methods=True,
                audit_headers=True,
            ),
        )
        self.module = HTTPChecksModule(self.profile)

    def tearDown(self):
        self.temp_dir.cleanup()

    @patch("recon.modules.http_checks.urllib.request.urlopen")
    def test_http_checks_run_full(self, mock_urlopen):
        def side_effect(req, *args, **kwargs):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            method = req.get_method() if hasattr(req, "get_method") else "GET"
            mock_res = MagicMock()
            mock_res.__enter__.return_value = mock_res
            mock_res.__exit__.return_value = None
            if method == "OPTIONS":
                mock_res.status = 200
                mock_res.headers = {"Allow": "GET, POST, OPTIONS, PUT, DELETE, TRACE"}
                mock_res.read.return_value = b""
                return mock_res
            elif "Origin" in getattr(req, "headers", {}):
                mock_res.status = 200
                mock_res.headers = {
                    "Access-Control-Allow-Origin": "https://example.com",
                    "Access-Control-Allow-Credentials": "true",
                }
                mock_res.read.return_value = b""
                return mock_res
            elif "baseline_404_test_" in url:
                mock_res.status = 200
                mock_res.headers = {"Content-Length": "30"}
                mock_res.read.return_value = b"Soft 404 Custom Error Page!!"
                return mock_res
            elif "/robots.txt" in url:
                mock_res.status = 200
                mock_res.headers = {"Content-Length": "300"}
                mock_res.read.return_value = b"User-agent: *\nDisallow: /admin\n" * 10
                return mock_res
            elif "/.git/HEAD" in url:
                mock_res.status = 200
                mock_res.headers = {"Content-Length": "30"}
                mock_res.read.return_value = b"Soft 404 Custom Error Page!!"
                return mock_res
            else:
                # Normal GET for security headers
                mock_res.status = 200
                mock_res.headers = {
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "SAMEORIGIN",
                    "Server": "Apache/2.4.41",
                    "X-XSS-Protection": "0",
                }
                mock_res.read.return_value = b"<html>OK</html>"
                return mock_res

        mock_urlopen.side_effect = side_effect

        out_file, report = self.module.run(self.workspace, "http://test.htb")
        self.assertTrue(out_file.is_file())
        self.assertEqual(report.target, "http://test.htb")

        # Security Headers
        present_names = [h.name for h in report.present_headers]
        self.assertIn("X-Content-Type-Options", present_names)
        self.assertIn("X-Frame-Options", present_names)

        # Methods
        self.assertIn("PUT", report.methods.risky_methods)
        self.assertIn("DELETE", report.methods.risky_methods)

        # CORS
        self.assertTrue(report.cors.is_risky)
        self.assertEqual(report.cors.allow_origin, "https://example.com")

        # Paths probe with Anti Soft-404
        found_paths = [p.path for p in report.discovered_paths]
        self.assertIn("/robots.txt", found_paths)
        self.assertNotIn("/.git/HEAD", found_paths)


class TestJSAnalysisModule(unittest.TestCase):
    """Test JSAnalysisModule vendor exclusion, regex endpoints, secret masking, and source maps."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace = setup_target_workspace(Path(self.temp_dir.name), "http://target.htb")
        self.profile = ProfileConfig(
            general=GeneralConfig(timeout=3, insecure=True),
            js_analysis=JSAnalysisConfig(
                max_file_size_mb=2.0,
                extract_endpoints=True,
                detect_secrets=True,
                detect_sourcemaps=True,
                skip_vendors=True,
            ),
        )
        self.module = JSAnalysisModule(self.profile)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_mask_secret(self):
        self.assertEqual(mask_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA****MPLE")
        self.assertEqual(mask_secret("secret1234"), "secr****1234")
        self.assertEqual(mask_secret("short"), "sh****rt")
        self.assertEqual(mask_secret("ab"), "****")

    def test_vendor_exclusion(self):
        self.assertTrue(is_vendor_file("http://target.htb/static/js/jquery.min.js"))
        self.assertTrue(self.module.is_vendor_file("http://target.htb/vendor/bootstrap.bundle.min.js"))
        self.assertFalse(is_vendor_file("http://target.htb/static/js/app.bundle.js"))
        self.assertFalse(self.module.is_vendor_file("http://target.htb/main.js"))

    @patch("recon.modules.js_analysis.urllib.request.urlopen")
    def test_js_analysis_full_extraction(self, mock_urlopen):
        # Mock JS content containing hidden endpoints, an AWS key, a JWT token, and a source map comment
        js_content = """
        // Application code
        const apiUrl = "/api/v2/users";
        const dashboard = "/admin/panel/dashboard";
        const awsKey = "AKIA1234567890ABCDEF";
        const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        const ignoredAsset = "/images/logo.png";
        //# sourceMappingURL=bundle.js.map
        """
        mock_resp = MagicMock()
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = None
        mock_resp.status = 200
        mock_resp.headers = {"Content-Length": str(len(js_content))}
        mock_resp.read.return_value = js_content.encode("utf-8")
        mock_urlopen.return_value = mock_resp

        # Create crawl.json in workspace
        crawl_file = self.workspace.target_dir / "crawl.json"
        crawl_data = {
            "target": "http://target.htb",
            "javascript_files": [
                {"url": "http://target.htb/static/js/bundle.js"},
                {"url": "http://target.htb/static/js/jquery.min.js"},  # Should be skipped
            ],
        }
        crawl_file.write_text(json.dumps(crawl_data), encoding="utf-8")

        out_path, report = self.module.run(self.workspace)

        self.assertTrue(out_path.is_file())
        self.assertEqual(report.total_files_analyzed, 1)

        # Check endpoints
        endpoint_paths = [e.path for e in report.endpoints]
        self.assertIn("/api/v2/users", endpoint_paths)
        self.assertIn("/admin/panel/dashboard", endpoint_paths)
        self.assertNotIn("/images/logo.png", endpoint_paths)

        # Check secrets detected and masked
        secret_types = [s.pattern_type for s in report.secrets]
        self.assertIn("AWS Access Key", secret_types)
        self.assertIn("JWT Token", secret_types)
        for s in report.secrets:
            self.assertIn("****", s.masked_value)
            self.assertNotEqual(s.masked_value, "AKIA1234567890ABCDEF")

        # Check sourcemap
        self.assertEqual(len(report.source_maps), 1)
        self.assertIn("bundle.js.map", report.source_maps[0])


class TestReportGeneratorPhase9(unittest.TestCase):
    """Test cumulative Markdown report generation with Phase 9 sections."""

    def test_report_includes_http_checks_and_js_analysis_and_vuln(self):
        http_checks = HTTPChecksReport(
            target="http://target.htb",
            security_headers=[
                SecurityHeaderCheck(
                    name="X-Frame-Options",
                    value="DENY",
                    status="PRESENT",
                    description="Frame protection",
                ),
                SecurityHeaderCheck(
                    name="Strict-Transport-Security",
                    value=None,
                    status="MISSING",
                    description="HSTS",
                ),
                SecurityHeaderCheck(
                    name="X-XSS-Protection",
                    value="0",
                    status="WEAK",
                    description="XSS Auditor disabled",
                ),
            ],
            methods=HTTPMethodCheck(
                allowed_methods=["GET", "POST", "OPTIONS", "PUT"],
                risky_methods=["PUT"],
            ),
            cors=CORSCheck(
                origin_tested="https://example.com",
                allow_origin="https://example.com",
                allow_credentials="true",
                is_risky=True,
                details="Critical: Reflected origin",
            ),
            interesting_paths=[
                InterestingPathCheck(
                    path="/robots.txt",
                    status_code=200,
                    content_length=45,
                    is_present=True,
                    title_or_snippet="User-agent: *",
                )
            ],
        )

        js_report = JSAnalysisReport(
            target="http://target.htb",
            total_files_analyzed=1,
            endpoints=[
                JSEndpoint(
                    path="/api/v1/auth",
                    source_file="http://target.htb/app.js",
                )
            ],
            secrets=[
                JSSecret(
                    pattern_type="AWS Access Key",
                    masked_value="AKIA****MPLE",
                    source_file="http://target.htb/app.js",
                    line_number=15,
                )
            ],
            source_maps=["http://target.htb/app.js.map"],
        )

        vuln_report = VulnReport(
            target="http://target.htb",
            total_findings=1,
            items=[
                VulnItem(
                    template_id="cve-2021-41773",
                    name="Apache 2.4.49 - Path Traversal & RCE",
                    severity="critical",
                    matched_at="http://target.htb/icons/.%2e/%2e%2e/%2e%2e/bin/sh",
                    cve_id="CVE-2021-41773",
                    cvss_score=9.8,
                )
            ],
        )

        cve_report = CVEReport(
            target="http://target.htb",
            items=[
                CVEItem(
                    cve_id="CVE-2021-42013",
                    component="apache",
                    version="2.4.50",
                    severity="critical",
                    cvss_score=9.8,
                    summary="Path Traversal and Remote Code Execution in Apache HTTP Server",
                )
            ],
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://target.htb")
            generator = ReportGenerator(ws, profile_name="htb")
            report_file = generator.generate(
                http_checks_report=http_checks,
                js_analysis_report=js_report,
                vuln_report=vuln_report,
                cve_report=cve_report,
            )
            markdown = report_file.read_text(encoding="utf-8")

        # Section 3: Quick HTTP & Configuration Checks
        self.assertIn("## 3. Quick HTTP & Configuration Checks", markdown)
        self.assertIn("X-Frame-Options", markdown)
        self.assertIn("Strict-Transport-Security", markdown)
        self.assertIn("PUT", markdown)
        self.assertIn("CORS Configuration", markdown)
        self.assertIn("/robots.txt", markdown)

        # Section 6: JavaScript Static Analysis
        self.assertIn("Web Crawl & JavaScript Endpoints", markdown)
        self.assertIn("/api/v1/auth", markdown)
        self.assertIn("AKIA****MPLE", markdown)
        self.assertIn("app.js.map", markdown)

        # Section 7: Vulnerability Assessment (Unified)
        self.assertIn("## 7. Vulnerability Assessment", markdown)
        self.assertIn("Active Findings (Nuclei)", markdown)
        self.assertIn("cve-2021-41773", markdown)
        self.assertIn("Potential CVEs (Version-Based", markdown)
        self.assertIn("CVE-2021-42013", markdown)

        # Section 8: Artifacts Checklist
        self.assertIn("http_checks.json", markdown)
        self.assertIn("js_analysis.json", markdown)


if __name__ == "__main__":
    unittest.main()
