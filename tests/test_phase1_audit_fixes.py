"""Unit tests for Phase 1 Audit Fixes (Quick Wins & Logic Fixes)."""

import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from recon.config import GeneralConfig, HTTPChecksConfig, ProfileConfig, VulnConfig
from recon.core.encoded_detector import EncodedStringDetector, is_benign_media_bytes
from recon.core.target import setup_target_workspace
from recon.modules.vuln import (
    PROXY_BROAD_FALLBACK_TAGS,
    VulnModule,
    map_technologies_to_tags,
    split_tech_name_version,
)
from recon.parsers.cve import extract_components_from_workspace
from recon.parsers.portscan import NmapReport, PortItem


class TestTechVersionAndNucleiTags(unittest.TestCase):
    """Verify space-separated version parsing, multi-source tech, and proxy/WAF fallback."""

    def test_split_tech_name_version_formats(self):
        self.assertEqual(split_tech_name_version("Nginx 1.18.0"), ("Nginx", "1.18.0"))
        self.assertEqual(split_tech_name_version("PHP:8.1.2"), ("PHP", "8.1.2"))
        self.assertEqual(split_tech_name_version("Apache/2.4.52"), ("Apache", "2.4.52"))
        self.assertEqual(split_tech_name_version("Node.js"), ("Node.js", None))
        self.assertEqual(split_tech_name_version("Echo (Go)"), ("Echo (Go)", None))

    def test_map_technologies_space_version_does_not_corrupt_tag(self):
        tags = map_technologies_to_tags(["Nginx 1.18.0", "Apache 2.4.41"])
        self.assertIn("nginx", tags)
        self.assertIn("apache", tags)
        self.assertNotIn("nginx1180", tags)
        self.assertNotIn("apache2441", tags)

    def test_resolve_scan_tags_proxy_only_adds_broad_fallback(self):
        profile = ProfileConfig(vuln=VulnConfig(base_tags=["misconfig", "exposure"]))
        module = VulnModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://proxy.htb")
            (ws.target_dir / "fingerprint.json").write_text(
                json.dumps({"all_technologies": ["Nginx 1.18.0", "HAProxy"]}),
                encoding="utf-8",
            )
            tags = module.resolve_scan_tags(ws)
            self.assertIn("nginx", tags)
            self.assertIn("haproxy", tags)
            for bt in PROXY_BROAD_FALLBACK_TAGS:
                self.assertIn(bt, tags)

    def test_resolve_scan_tags_aggregates_crawl_and_nmap(self):
        profile = ProfileConfig(vuln=VulnConfig(base_tags=["misconfig"]))
        module = VulnModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://app.htb")
            (ws.target_dir / "fingerprint.json").write_text(
                json.dumps({"all_technologies": ["Nginx 1.18.0"]}),
                encoding="utf-8",
            )
            (ws.target_dir / "crawl.json").write_text(
                json.dumps({"technologies": ["Flask"]}),
                encoding="utf-8",
            )
            (ws.target_dir / "nmap.json").write_text(
                json.dumps({"ports": [{"port": 6379, "product": "Redis"}]}),
                encoding="utf-8",
            )
            tags = module.resolve_scan_tags(ws)
            self.assertIn("nginx", tags)
            self.assertIn("flask", tags)
            self.assertIn("python", tags)
            self.assertIn("redis", tags)
            # Backend tech was found, so proxy-only broad fallback is not needed
            self.assertNotIn("takeover", tags)

    def test_resolve_scan_tags_respects_tags_only_false(self):
        profile = ProfileConfig(vuln=VulnConfig(tags_only=False))
        module = VulnModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://app.htb")
            (ws.target_dir / "fingerprint.json").write_text(
                json.dumps({"all_technologies": ["Nginx"]}),
                encoding="utf-8",
            )
            self.assertEqual(module.resolve_scan_tags(ws), [])
            # Manual tags still override
            self.assertEqual(module.resolve_scan_tags(ws, manual_tags=["cve"]), ["cve"])

    def test_cve_parser_extracts_space_separated_version(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://app.htb")
            (ws.target_dir / "fingerprint.json").write_text(
                json.dumps({"all_technologies": ["Nginx 1.18.0", "PHP:8.1.2"]}),
                encoding="utf-8",
            )
            comps = extract_components_from_workspace(ws)
            pairs = {(c.component, c.version) for c in comps}
            self.assertIn(("Nginx", "1.18.0"), pairs)
            self.assertIn(("PHP", "8.1.2"), pairs)


class TestEncodedDetectorNoiseFilters(unittest.TestCase):
    """Verify SRI hashes, Webpack chunk hex hashes, and raw media Base64 are filtered."""

    def test_filters_sri_integrity_hash(self):
        html = (
            '<script src="/app.js" '
            'integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" '
            'crossorigin="anonymous"></script>'
        )
        findings = EncodedStringDetector.analyze_text(html, source_file="index.html", is_html=True)
        actionable = [f for f in findings if f.classification != "Benign String"]
        self.assertEqual(actionable, [])

    def test_filters_webpack_chunk_hex_hash(self):
        js = 'const chunkMap = {"101": "a1b2c3d4e5f67890123456789abcdef0", "102": "9f8e7d6c5b4a3210fedcba9876543210"};'
        findings = EncodedStringDetector.analyze_text(js, source_file="runtime.js")
        secrets = [f for f in findings if "Secret" in f.classification]
        self.assertEqual(secrets, [])

    def test_filters_raw_png_and_svg_base64_without_data_prefix(self):
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
        svg_bytes = b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"></svg>'
        self.assertTrue(is_benign_media_bytes(png_bytes))
        self.assertTrue(is_benign_media_bytes(svg_bytes))

        png_b64 = base64.b64encode(png_bytes).decode()
        svg_b64 = base64.b64encode(svg_bytes).decode()
        js = f'const logo = "{png_b64}"; const icon = "{svg_b64}";'
        findings = EncodedStringDetector.analyze_text(js, source_file="assets.js")
        self.assertEqual(findings, [])


class TestCliPhase1Fixes(unittest.TestCase):
    """Verify cmd_scan multi-web-port + split-workspace sync and cmd_fingerprint header propagation."""

    def test_cmd_scan_scans_all_web_ports_and_syncs_nmap_json(self):
        from recon import cli

        with tempfile.TemporaryDirectory() as tmp_dir:
            cfg_path = Path(tmp_dir) / "config.yaml"
            out_dir = Path(tmp_dir) / "output"
            cfg_path.write_text(
                f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n",
                encoding="utf-8",
            )

            mock_nmap_report = NmapReport(
                target="10.10.10.10",
                ip="10.10.10.10",
                ports=[
                    PortItem(port=80, service="http", product="Nginx", version="1.18.0"),
                    PortItem(port=8080, service="http", product="Tomcat", version="9.0"),
                ],
                web_ports=[80, 8080],
                web_urls=["http://10.10.10.10", "http://10.10.10.10:8080"],
            )

            fp_targets = []
            with patch.object(cli, "cmd_nmap", return_value=mock_nmap_report), \
                 patch.object(cli, "cmd_fingerprint", side_effect=lambda **kw: fp_targets.append(kw["target"])), \
                 patch.object(cli, "cmd_http_checks"), \
                 patch.object(cli, "cmd_vhost"), \
                 patch.object(cli, "cmd_dir"), \
                 patch.object(cli, "cmd_crawl"), \
                 patch.object(cli, "cmd_js_analyze"), \
                 patch.object(cli, "cmd_vuln"):
                cli.cmd_scan(
                    target="10.10.10.10",
                    domain="app.htb",
                    headers=None,
                    update_hosts=False,
                    no_cve=True,
                    passive_only=False,
                    config_file=cfg_path,
                    verbose=False,
                )

            self.assertEqual(fp_targets, ["http://app.htb", "http://app.htb:8080"])
            self.assertTrue((out_dir / "app.htb" / "nmap.json").is_file())
            self.assertTrue((out_dir / "app.htb_8080" / "nmap.json").is_file())

    def test_cmd_fingerprint_passes_headers_and_ssl_to_tech_detector(self):
        from recon import cli

        with tempfile.TemporaryDirectory() as tmp_dir:
            cfg_path = Path(tmp_dir) / "config.yaml"
            out_dir = Path(tmp_dir) / "output"
            cfg_path.write_text(
                f"general:\n  threads: 5\n"
                f"http_checks:\n  insecure: false\n"
                f"output:\n  base_dir: '{out_dir}'\n",
                encoding="utf-8",
            )

            mock_detector = MagicMock()
            mock_detector.probe_target.return_value = MagicMock(names=[])

            with patch.object(cli.FingerprintModule, "run", return_value=out_dir / "example.com" / "raw" / "httpx_output.jsonl"), \
                 patch("recon.core.tech_detector.get_default_detector", return_value=mock_detector):
                cli.cmd_fingerprint(
                    target="https://example.com",
                    headers=["Authorization: Bearer tok123"],
                    update_hosts=False,
                    config_file=cfg_path,
                    verbose=False,
                )

            mock_detector.probe_target.assert_called_once()
            _, kwargs = mock_detector.probe_target.call_args
            self.assertTrue(kwargs["verify_ssl"])
            self.assertEqual(kwargs["headers"].get("Authorization"), "Bearer tok123")


if __name__ == "__main__":
    unittest.main()
