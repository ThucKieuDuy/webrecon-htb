"""Unit tests for Phase 2: PipelineOrchestrator, TargetQueue, 2-tier Nuclei, HTTP Fallback Probe, and Resume."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from recon.config import GeneralConfig, ProfileConfig, VulnConfig
from recon.core.orchestrator import (
    PipelineOrchestrator,
    TargetQueue,
    collect_fallback_http_candidates,
    should_skip_step,
)
from recon.core.runner import RunnerResult
from recon.core.target import setup_target_workspace
from recon.modules.fingerprint import FingerprintModule
from recon.modules.vuln import ENDPOINT_DAST_TAGS, VulnModule, build_endpoint_target_list
from recon.parsers.crawl import CrawlItem, CrawlReport
from recon.parsers.dedup import DedupGroup, DedupReport, FingerprintItem
from recon.parsers.directory import DirectoryItem, DirectoryReport, merge_discovered_paths_into_directory
from recon.parsers.js_analysis import JSAnalysisReport, JSEndpoint
from recon.parsers.portscan import NmapReport, PortItem
from recon.parsers.vhost import VhostItem, VhostReport
from recon.reporting.generator import ReportGenerator


class TestTargetQueueAndHelpers(unittest.TestCase):
    """Test TargetQueue deduplication, max_vhosts cap, checkpointing, and fallback port selection."""

    def test_target_queue_dedup_and_max_vhosts(self):
        q = TargetQueue(max_vhosts=2)
        self.assertTrue(q.enqueue("http://target.htb/"))
        self.assertFalse(q.enqueue("http://TARGET.HTB"))  # duplicate
        self.assertTrue(q.enqueue("http://dev.target.htb", is_vhost=True))
        self.assertTrue(q.enqueue("http://admin.target.htb", is_vhost=True))
        # 3rd vhost exceeds max_vhosts=2
        self.assertFalse(q.enqueue("http://staging.target.htb", is_vhost=True))

        self.assertEqual(len(q), 3)
        self.assertEqual(q.pop().url, "http://target.htb/")
        self.assertEqual(q.pop().url, "http://dev.target.htb")
        self.assertEqual(q.pop().url, "http://admin.target.htb")
        self.assertIsNone(q.pop())

    def test_should_skip_step_validates_pydantic_schema(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://target.htb")
            rep = ReportGenerator(ws)
            rep.save_module_data("nmap", NmapReport(target="target.htb", ports=[]))
            # Corrupted JSON for crawl
            (ws.target_dir / "crawl.json").write_text("{not valid json", encoding="utf-8")

            self.assertFalse(should_skip_step(ws, "nmap", NmapReport, resume=False, force=False))
            self.assertTrue(should_skip_step(ws, "nmap", NmapReport, resume=True, force=False))
            self.assertFalse(should_skip_step(ws, "nmap", NmapReport, resume=True, force=True))
            self.assertFalse(should_skip_step(ws, "crawl", CrawlReport, resume=True, force=False))

    def test_collect_fallback_http_candidates_filters_non_http_and_web_ports(self):
        nmap_rep = NmapReport(
            target="10.10.10.10",
            ip="10.10.10.10",
            ports=[
                PortItem(port=22, service="ssh"),
                PortItem(port=80, service="http"),
                PortItem(port=3306, service="mysql"),
                PortItem(port=1337, service="unknown"),
                PortItem(port=9443, service="tcpwrapped"),
            ],
            web_ports=[80],
            web_urls=["http://10.10.10.10"],
        )
        candidates = collect_fallback_http_candidates(nmap_rep)
        self.assertEqual(candidates, ["10.10.10.10:1337", "10.10.10.10:9443"])


class TestFingerprintAndTwoTierNuclei(unittest.TestCase):
    """Test FingerprintModule -l flag and two-tier Nuclei scanning."""

    def test_fingerprint_build_command_list_mode(self):
        mod = FingerprintModule(ProfileConfig())
        cmd = mod.build_command(
            target="10.10.10.10",
            raw_output_file=Path("/tmp/out.jsonl"),
            targets_file=Path("/tmp/ports.txt"),
        )
        self.assertIn("-l", cmd)
        self.assertIn("/tmp/ports.txt", cmd)
        self.assertNotIn("-u", cmd)

    def test_build_endpoint_target_list_aggregates_and_filters(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://target.htb")
            (ws.target_dir / "directory.json").write_text(
                json.dumps({
                    "target": "http://target.htb",
                    "tool_used": "feroxbuster",
                    "items": [
                        {"url": "http://target.htb/admin", "path": "/admin", "status_code": 200, "content_length": 100},
                        {"url": "http://target.htb/logo.png", "path": "/logo.png", "status_code": 200, "content_length": 500},
                    ],
                }),
                encoding="utf-8",
            )
            (ws.target_dir / "crawl.json").write_text(
                json.dumps({
                    "target": "http://target.htb",
                    "api_endpoints": [
                        {"url": "http://target.htb/api/users", "path": "/api/users", "category": "api_interesting"},
                        {"url": "http://evil.com/out-of-scope", "path": "/out-of-scope", "category": "api_interesting"},
                    ],
                    "standard_urls": [{"url": "http://target.htb/", "path": "/", "category": "standard"}],
                }),
                encoding="utf-8",
            )
            (ws.target_dir / "js_analysis.json").write_text(
                json.dumps({
                    "target": "http://target.htb",
                    "endpoints": [
                        {"path": "/internal/export", "source_file": "app.js"},
                        {"path": "/tickets/<pnr>/download", "source_file": "app.js"},
                    ],
                }),
                encoding="utf-8",
            )

            urls = build_endpoint_target_list(ws, "http://target.htb")
            self.assertIn("http://target.htb/admin", urls)
            self.assertIn("http://target.htb/api/users", urls)
            self.assertIn("http://target.htb/internal/export", urls)
            # Root, static media, placeholders, and out-of-scope URLs must be excluded
            self.assertNotIn("http://target.htb/", urls)
            self.assertNotIn("http://target.htb/logo.png", urls)
            self.assertNotIn("http://evil.com/out-of-scope", urls)
            self.assertFalse(any("<pnr>" in u for u in urls))

    def test_vuln_module_runs_two_tiers_and_merges_output(self):
        profile = ProfileConfig(vuln=VulnConfig(base_tags=["misconfig"]))
        mod = VulnModule(profile)
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "http://target.htb")
            (ws.target_dir / "crawl.json").write_text(
                json.dumps({
                    "target": "http://target.htb",
                    "api_endpoints": [{"url": "http://target.htb/api/search?q=1", "path": "/api/search", "category": "api_interesting"}],
                }),
                encoding="utf-8",
            )

            cmds_called = []

            def fake_run(cmd, timeout=None, verbose=False):
                cmds_called.append(cmd)
                out_idx = cmd.index("-o") + 1
                out_path = Path(cmd[out_idx])
                if "-u" in cmd:
                    out_path.write_text('{"template-id":"host-check","info":{"name":"Host","severity":"info"},"matched-at":"http://target.htb"}\n', encoding="utf-8")
                else:
                    out_path.write_text('{"template-id":"sqli-check","info":{"name":"SQLi","severity":"high"},"matched-at":"http://target.htb/api/search?q=1"}\n', encoding="utf-8")
                return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

            raw_out = ws.raw_dir / "nuclei_output.jsonl"
            with patch("recon.modules.vuln.CommandRunner.run", side_effect=fake_run):
                mod.run(target="http://target.htb", workspace=ws, raw_output_file=raw_out, scan_endpoints=True)

            self.assertEqual(len(cmds_called), 2)
            self.assertIn("-u", cmds_called[0])
            self.assertIn("-l", cmds_called[1])
            self.assertIn("-dast", cmds_called[1])
            self.assertNotIn("-tags", cmds_called[1])

            merged_text = raw_out.read_text(encoding="utf-8")
            self.assertIn("host-check", merged_text)
            self.assertIn("sqli-check", merged_text)


class TestDirectorySyncAndOrchestrator(unittest.TestCase):
    """Test Crawl/JS -> Directory sync and full PipelineOrchestrator flows."""

    def test_merge_discovered_paths_into_directory(self):
        existing = DirectoryReport(
            target="http://target.htb",
            tool_used="feroxbuster",
            items=[
                DirectoryItem(url="http://target.htb/login", path="/login", status_code=200, content_length=120)
            ],
            total_found=1,
        )
        candidates = [
            {"url": "http://target.htb/login", "path": "/login", "status_code": 200},  # dup
            {"url": "http://target.htb/.env", "path": "/.env", "status_code": 200},  # sensitive
            {"url": "http://target.htb/img/bg.png", "path": "/img/bg.png", "status_code": 200},  # media
            {"path": "/api/secret", "status_code": 200},
        ]
        merged, added = merge_discovered_paths_into_directory(existing, candidates, "http://target.htb", source="crawl")
        self.assertEqual(added, 2)
        self.assertEqual(merged.total_found, 3)
        env_item = next(i for i in merged.items if i.path == "/.env")
        self.assertTrue(env_item.is_sensitive)
        self.assertEqual(env_item.source, "crawl")

    def test_orchestrator_auto_scans_discovered_vhosts_on_htb_and_syncs_crawl(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = Path(tmp_dir) / "output"
            cfg_path = Path(tmp_dir) / "config.yaml"
            cfg_path.write_text(
                f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n",
                encoding="utf-8",
            )

            executed = []

            def fake_nmap(**kw):
                executed.append(("nmap", kw["target"]))
                return NmapReport(
                    target="10.10.10.10",
                    ip="10.10.10.10",
                    ports=[PortItem(port=80, service="http")],
                    web_ports=[80],
                    web_urls=["http://10.10.10.10"],
                )

            def fake_vhost(**kw):
                executed.append(("vhost", kw["target"]))
                return VhostReport(
                    target=kw["target"],
                    domain="box.htb",
                    ip_or_host="10.10.10.10",
                    items=[
                        VhostItem(vhost="admin.box.htb", fuzz_keyword="admin", status=200, content_length=500, words=50, lines=10),
                        VhostItem(vhost="dev.box.htb", fuzz_keyword="dev", status=200, content_length=300, words=30, lines=8),
                    ],
                    total_found=2,
                )

            def fake_crawl(**kw):
                executed.append(("crawl", kw["target"]))
                ws = setup_target_workspace(out_dir, kw["target"])
                rep = CrawlReport(
                    target=kw["target"],
                    total_found=1,
                    api_endpoints=[
                        CrawlItem(url=f"{kw['target']}/backup.sql", path="/backup.sql", category="api_interesting", status_code=200)
                    ],
                )
                ReportGenerator(ws).save_module_data("crawl", rep)

            def fake_js(**kw):
                executed.append(("js", kw["target"]))
                ws = setup_target_workspace(out_dir, kw["target"])
                rep = JSAnalysisReport(
                    target=kw["target"],
                    endpoints=[JSEndpoint(path="/api/internal", source_file="app.js")],
                )
                ReportGenerator(ws).save_module_data("js_analysis", rep)

            steps = {
                "nmap": fake_nmap,
                "fingerprint": lambda **kw: executed.append(("fingerprint", kw["target"])),
                "http_checks": lambda **kw: executed.append(("http_checks", kw["target"])),
                "vhost": fake_vhost,
                "dir": lambda **kw: executed.append(("dir", kw["target"])),
                "crawl": fake_crawl,
                "js_analyze": fake_js,
                "vuln": lambda **kw: executed.append(("vuln", kw["target"])),
            }

            orch = PipelineOrchestrator(
                target="10.10.10.10",
                domain="box.htb",
                config_file=cfg_path,
                max_vhosts=1,  # cap to 1 vhost
                steps=steps,
            )
            result = orch.run()

            # Primary target + 1 vhost (capped by max_vhosts=1)
            self.assertEqual(result["scanned_targets"], ["http://box.htb", "http://admin.box.htb"])
            self.assertEqual(result["discovered_vhosts"], ["http://admin.box.htb"])
            # VHost fuzzing should NOT run recursively on admin.box.htb
            vhost_calls = [t for step, t in executed if step == "vhost"]
            self.assertEqual(vhost_calls, ["http://box.htb"])

            # Verify crawl + js paths were synced into directory.json for box.htb
            box_ws = setup_target_workspace(out_dir, "http://box.htb")
            synced_dir = ReportGenerator(box_ws).load_module_data("directory", DirectoryReport)
            self.assertIsNotNone(synced_dir)
            synced_paths = {i.path for i in synced_dir.items}
            self.assertIn("/backup.sql", synced_paths)
            self.assertIn("/api/internal", synced_paths)

    def test_orchestrator_resume_skips_valid_steps_and_reruns_corrupted(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = Path(tmp_dir) / "output"
            cfg_path = Path(tmp_dir) / "config.yaml"
            cfg_path.write_text(
                f"general:\n  threads: 5\noutput:\n  base_dir: '{out_dir}'\n",
                encoding="utf-8",
            )

            ws = setup_target_workspace(out_dir, "http://site.com")
            rep = ReportGenerator(ws)
            rep.save_module_data("nmap", NmapReport(target="http://site.com", web_urls=["http://site.com"]))
            rep.save_module_data("fingerprint", DedupReport(total_scanned=1, unique_count=1))
            # Corrupted directory.json -> must NOT be skipped
            (ws.target_dir / "directory.json").write_text("{corrupt", encoding="utf-8")

            ran = []
            steps = {
                "nmap": lambda **kw: ran.append("nmap"),
                "fingerprint": lambda **kw: ran.append("fingerprint"),
                "http_checks": lambda **kw: ran.append("http_checks"),
                "vhost": lambda **kw: ran.append("vhost"),
                "dir": lambda **kw: ran.append("dir"),
                "crawl": lambda **kw: ran.append("crawl"),
                "js_analyze": lambda **kw: ran.append("js_analyze"),
                "vuln": lambda **kw: ran.append("vuln"),
            }

            orch = PipelineOrchestrator(
                target="http://site.com",
                config_file=cfg_path,
                resume=True,
                steps=steps,
            )
            result = orch.run()

            self.assertNotIn("nmap", ran)
            self.assertNotIn("fingerprint", ran)
            self.assertIn("dir", ran)
            self.assertIn("http_checks", ran)
            self.assertIn("http://site.com:nmap", result["skipped_steps"])
            self.assertIn("http://site.com:fingerprint", result["skipped_steps"])


if __name__ == "__main__":
    unittest.main()
