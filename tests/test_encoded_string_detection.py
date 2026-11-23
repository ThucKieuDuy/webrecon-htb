"""Unit tests for Encoded String Detection & Analysis Module.

Verifies:
1. Detection and classification of Base64 strings including Go gob serialization:
   e.g. 'ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5'
2. Detection without relying on sensitive variable names (token, secret, etc.)
3. JWT detection, decoding, and classification as Confirmed Secret
4. Hex decoding and High-Entropy token detection
5. HTML attribute and inline JS extraction
6. Shannon entropy calculation
7. Safe masking of values in reports
"""

import json
import tempfile
import unittest
from pathlib import Path

from recon.config import GeneralConfig, JSAnalysisConfig, ProfileConfig
from recon.core.encoded_detector import (
    EncodedStringDetector,
    mask_string,
    shannon_entropy,
    try_decode_base64,
    try_decode_hex,
    try_decode_jwt,
)
from recon.core.target import setup_target_workspace
from recon.modules.js_analysis import JSAnalysisModule
from recon.parsers.js_analysis import EncodedFinding, JSAnalysisReport


class TestShannonEntropyAndMasking(unittest.TestCase):
    """Test Shannon entropy calculation and string masking."""

    def test_shannon_entropy(self):
        # Empty string has 0 entropy
        self.assertEqual(shannon_entropy(""), 0.0)

        # Repetitive string has low entropy (0 bits for all identical chars)
        self.assertEqual(shannon_entropy("AAAAAAAAAAAAAAAA"), 0.0)

        # Go gob sample string has high entropy (~4.45 bits/char)
        s = "ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5"
        ent = shannon_entropy(s)
        self.assertGreater(ent, 4.0)
        self.assertLess(ent, 5.0)

    def test_mask_string(self):
        self.assertEqual(mask_string("ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5"), "ThAA****aXR5")
        self.assertEqual(mask_string("1234567890"), "1234****7890")
        self.assertEqual(mask_string("short"), "sh****rt")


class TestDecoders(unittest.TestCase):
    """Test decoding and semantic payload inspection."""

    def test_try_decode_base64_gob_object(self):
        gob_b64 = "ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5"
        raw = try_decode_base64(gob_b64)
        self.assertIsNotNone(raw)
        self.assertIn(b"gob.VerifyTicketAuthenticity", raw)

    def test_try_decode_jwt(self):
        jwt_token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwidXNlciI6ImFkbWluIiwicm9sZSI6InN1cGVydXNlciJ9."
            "4flKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        res = try_decode_jwt(jwt_token)
        self.assertIsNotNone(res)
        header, payload = res
        self.assertEqual(header.get("alg"), "HS256")
        self.assertEqual(payload.get("user"), "admin")
        self.assertEqual(payload.get("role"), "superuser")

    def test_try_decode_hex(self):
        # Hex of 'SecretDatabasePassword123'
        hex_str = "536563726574446174616261736550617373776f7264313233"
        raw = try_decode_hex(hex_str)
        self.assertIsNotNone(raw)
        self.assertEqual(raw, b"SecretDatabasePassword123")


class TestEncodedStringDetector(unittest.TestCase):
    """Test extraction and classification across HTML, JS, and attributes."""

    def test_detect_gob_in_unnamed_variable(self):
        """Must detect the Go gob string even in an obscurely named variable."""
        code = """
        const payload_state = "ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5";
        console.log("Loaded state");
        """
        findings = EncodedStringDetector.analyze_text(code, source_file="http://takeoff.htb/main.js")
        self.assertTrue(len(findings) > 0)

        gob_finding = next((f for f in findings if "ThAA" in f.raw_value), None)
        self.assertIsNotNone(gob_finding, "Should find the Go gob Base64 string")
        self.assertEqual(gob_finding.encoding_type, "base64")
        self.assertEqual(gob_finding.classification, "Encoded Data")
        self.assertIn("gob.VerifyTicketAuthenticity", gob_finding.decoded_preview)
        self.assertGreaterEqual(gob_finding.confidence, 85)

    def test_detect_gob_in_html_hidden_input(self):
        """Must detect Base64 gob inside HTML input tag."""
        html = """
        <html>
        <body>
            <form action="/verify" method="POST">
                <input type="hidden" name="v_state" value="ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5">
                <button type="submit">Verify</button>
            </form>
        </body>
        </html>
        """
        findings = EncodedStringDetector.analyze_text(html, source_file="http://takeoff.htb/ticket", is_html=True)
        gob_finding = next((f for f in findings if "ThAA" in f.raw_value), None)
        self.assertIsNotNone(gob_finding)
        self.assertEqual(gob_finding.detection_method, "attribute_scan")
        self.assertEqual(gob_finding.classification, "Encoded Data")

    def test_detect_jwt_as_confirmed_secret(self):
        jwt_token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJ1c2VyX2lkIjoxMDEsImVtYWlsIjoidXNlckB0YWtlb2ZmLmh0YiJ9."
            "X0X_SIGNATURE_HERE_ABCDEFG123456789"
        )
        html = f"""
        <script>
            var authSession = "{jwt_token}";
        </script>
        """
        findings = EncodedStringDetector.analyze_text(html, source_file="http://takeoff.htb/dashboard", is_html=True)
        jwt_finding = next((f for f in findings if f.encoding_type == "jwt"), None)
        self.assertIsNotNone(jwt_finding)
        self.assertEqual(jwt_finding.classification, "Confirmed Secret")
        self.assertIn("HS256", jwt_finding.decoded_preview)
        self.assertIn("user_id", jwt_finding.decoded_preview)

    def test_detect_high_entropy_hex_token(self):
        # 64-char random hex string (SHA256)
        hex_token = "4f8a3c2e1b4d5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a"
        code = f"""
        let integrityToken = "{hex_token}";
        """
        findings = EncodedStringDetector.analyze_text(code, source_file="http://takeoff.htb/app.js")
        hex_finding = next((f for f in findings if f.raw_value == hex_token), None)
        self.assertIsNotNone(hex_finding)
        self.assertEqual(hex_finding.encoding_type, "hex")
        self.assertEqual(hex_finding.classification, "Potential Secret")

    def test_filter_benign_data_uri_and_uuid(self):
        code = """
        const img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        const id = "123e4567-e89b-12d3-a456-426614174000";
        """
        findings = EncodedStringDetector.analyze_text(code, source_file="http://takeoff.htb/main.js")
        # Image data URIs and UUIDs should not be classified as secrets or actionable encoded data
        actionable = [f for f in findings if f.classification in ("Confirmed Secret", "Potential Secret", "Encoded Data")]
        self.assertEqual(len(actionable), 0)


class TestJSAnalysisIntegration(unittest.TestCase):
    """Test JSAnalysisModule integration with katana crawled HTML and JS bundles."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace = setup_target_workspace(Path(self.temp_dir.name), "http://takeoff.htb")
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

    def test_run_analyzes_both_katana_html_and_js_bundles(self):
        # 1. Simulate Katana output with HTML response containing the Go gob token
        katana_file = self.workspace.raw_dir / "katana_output.jsonl"
        html_body = """
        <!DOCTYPE html>
        <html>
        <head><title>Takeoff Ticket Preview</title></head>
        <body>
            <div class="ticket-box">
                <input type="hidden" id="pnr_auth" value="ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5">
            </div>
            <script>
                const downloadUrl = "/tickets/" + pnr + "/download";
            </script>
        </body>
        </html>
        """
        katana_entries = [
            {
                "request": {"endpoint": "http://takeoff.htb/tickets/preview"},
                "response": {"status_code": 200, "body": html_body},
            }
        ]
        with open(katana_file, "w", encoding="utf-8") as f:
            for e in katana_entries:
                f.write(json.dumps(e) + "\n")

        # 2. Run analysis
        out_path, report = self.module.run(self.workspace)

        self.assertTrue(out_path.is_file())
        self.assertTrue(len(report.encoded_findings) > 0)

        # Check that the Go gob token was captured and properly categorized
        gob_finding = next((f for f in report.encoded_findings if "ThAA" in f.raw_value), None)
        self.assertIsNotNone(gob_finding, "Go gob token must be detected from Katana HTML response")
        self.assertEqual(gob_finding.classification, "Encoded Data")
        self.assertIn("gob.VerifyTicketAuthenticity", gob_finding.decoded_preview)

        # Check endpoints were also extracted from HTML inline scripts
        ep_paths = [e.path for e in report.endpoints]
        self.assertIn("/tickets/<pnr>/download", ep_paths)


if __name__ == "__main__":
    unittest.main()
