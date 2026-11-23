"""Unit tests for the upgraded Multi-layer Tech Stack Fingerprinting Engine.

Covers:
- MurmurHash3_32 and Favicon hash calculation
- Response headers detection & version extraction
- HTML DOM & Meta generator detection
- Hidden inputs detection (__VIEWSTATE, _token)
- YAML signatures loading & confidence scoring
- Concurrent online probing & error handling
"""

import unittest
from recon.core.tech_detector import (
    TechDetector,
    compute_favicon_hash,
    detect_technologies,
    murmurhash3_32,
)


class TestTechFingerprintEngine(unittest.TestCase):
    """Test suite for multi-layer fingerprinting engine."""

    def setUp(self):
        self.detector = TechDetector()

    def test_murmurhash3_and_favicon_hash(self):
        # Known test vectors
        self.assertEqual(murmurhash3_32(b""), 0)
        self.assertEqual(murmurhash3_32(b"hello world"), 1586663183)

        # Favicon hash with dummy content
        dummy_content = b"\x00\x00\x01\x00"
        h = compute_favicon_hash(dummy_content)
        self.assertIsInstance(h, int)

    def test_header_detection_and_version_extraction(self):
        headers = {
            "Server": "nginx/1.24.0",
            "X-Powered-By": "Echo",
            "X-AspNet-Version": "4.0.30319",
        }
        results = self.detector.analyze(headers=headers)
        res_map = {t.name: t for t in results}

        # Nginx with extracted version
        self.assertIn("Nginx", res_map)
        self.assertEqual(res_map["Nginx"].version, "1.24.0")
        self.assertEqual(res_map["Nginx"].category, "Web Server")
        self.assertGreaterEqual(res_map["Nginx"].confidence, 90)

        # Echo (Go)
        self.assertIn("Echo (Go)", res_map)
        self.assertEqual(res_map["Echo (Go)"].category, "Backend Framework")
        self.assertEqual(res_map["Echo (Go)"].confidence, 100)

        # ASP.NET with version
        self.assertIn("ASP.NET", res_map)
        self.assertEqual(res_map["ASP.NET"].version, "4.0.30319")

    def test_dom_hidden_inputs_and_meta_tags(self):
        # 1. Laravel form with _token
        laravel_html = """
        <html>
        <head><title>App</title></head>
        <body>
            <form action="/login" method="POST">
                <input type="hidden" name="_token" value="abc123xyz">
                <input type="text" name="email">
            </form>
        </body>
        </html>
        """
        results = self.detector.analyze(body=laravel_html)
        names = [t.name for t in results]
        self.assertIn("Laravel", names)

        # 2. ASP.NET WebForms with __VIEWSTATE
        aspnet_html = """
        <html>
        <body>
            <input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwULLTExOD...">
        </body>
        </html>
        """
        results = self.detector.analyze(body=aspnet_html)
        names = [t.name for t in results]
        self.assertIn("ASP.NET", names)

        # 3. WordPress with meta generator tag
        wp_html = """
        <html>
        <head>
            <meta name="generator" content="WordPress 6.4.2" />
        </head>
        <body></body>
        </html>
        """
        results = self.detector.analyze(body=wp_html)
        wp_tech = next((t for t in results if t.name == "WordPress"), None)
        self.assertIsNotNone(wp_tech)
        self.assertEqual(wp_tech.version, "6.4.2")
        self.assertEqual(wp_tech.category, "CMS")

    def test_favicon_hash_matching(self):
        # Spring Boot favicon hash: 116323821
        results = self.detector.analyze(favicon_hash=116323821)
        names = [t.name for t in results]
        self.assertIn("Spring Boot", names)
        spring_tech = next(t for t in results if t.name == "Spring Boot")
        self.assertGreaterEqual(spring_tech.confidence, 90)
        self.assertEqual(spring_tech.evidences[0].rule_type, "favicon_hash")

    def test_multi_layer_evidence_aggregation(self):
        headers = {"Server": "nginx", "X-Powered-By": "Echo"}
        cookies = "session_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoyfQ.test"
        body = '<html><script src="/static/js/htmx.min.js"></script><body hx-boost="true"></body></html>'

        results = self.detector.analyze(headers=headers, body=body, cookies=cookies)
        res_map = {t.name: t for t in results}

        self.assertIn("Nginx", res_map)
        self.assertIn("Echo (Go)", res_map)
        self.assertIn("JWT Authentication", res_map)
        self.assertIn("HTMX", res_map)

        # Verify evidence list is populated
        htmx_ev = res_map["HTMX"].evidences
        self.assertTrue(len(htmx_ev) > 0)
        self.assertEqual(htmx_ev[0].rule_type, "dom")

    def test_backward_compatible_detect_technologies(self):
        headers = {"Server": "nginx/1.22.1", "X-Powered-By": "Echo"}
        cookies = "session_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def"
        tech_list = detect_technologies(headers=headers, cookies=cookies)

        self.assertIn("Nginx 1.22.1", tech_list)
        self.assertIn("Echo (Go)", tech_list)
        self.assertIn("JWT Authentication", tech_list)

    def test_concurrent_probing_handles_exceptions_gracefully(self):
        # Test concurrent execution on unreachable/non-existent targets
        targets = [
            "http://127.0.0.1:59999",  # Closed port
            "http://nonexistent-domain-test-12345.htb",  # Unresolvable DNS
        ]
        reports = self.detector.probe_targets_concurrent(
            urls=targets,
            concurrency=2,
            timeout=1.0,
            fetch_favicon=False,
        )
        self.assertEqual(len(reports), 2)
        # Should not raise exception and return report objects
        for r in reports:
            self.assertIsNotNone(r.target)


if __name__ == "__main__":
    unittest.main()
