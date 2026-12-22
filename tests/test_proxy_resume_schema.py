"""Tests for Burp Suite proxy integration, native intra-module resume, and defensive JSONL parsing."""

import json
import logging
import signal
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from recon.cli import app
from recon.config import DirectoryConfig, GeneralConfig, ProfileConfig, VhostConfig, VulnConfig
from recon.core.orchestrator import PipelineOrchestrator
from recon.core.proxy import ProxyConnectionError, check_proxy_reachable, parse_proxy_url
from recon.core.runner import CommandRunner, RunnerResult
from recon.core.target import setup_target_workspace
from recon.core.tech_detector import TechDetector
from recon.modules.crawl import CrawlModule
from recon.modules.directory import (
    DirectoryModule,
    cleanup_feroxbuster_state_files,
    find_feroxbuster_state_file,
)
from recon.modules.fingerprint import FingerprintModule
from recon.modules.http_checks import HTTPChecksModule, verify_auth_session
from recon.modules.js_analysis import JSAnalysisModule
from recon.modules.vhost import VhostModule
from recon.modules.vuln import VulnModule
from recon.parsers.crawl import CrawlItem, CrawlReport, parse_crawl_output
from recon.parsers.cve import CVEReport
from recon.parsers.dedup import DedupReport, FingerprintItem, parse_and_deduplicate
from recon.parsers.directory import DirectoryItem, DirectoryReport, parse_feroxbuster_output
from recon.parsers.http_checks import HTTPChecksReport
from recon.parsers.js_analysis import JSAnalysisReport
from recon.parsers.params import ParamsReport
from recon.parsers.portscan import NmapReport
from recon.parsers.vhost import VhostItem, VhostReport
from recon.parsers.vuln import VulnItem, VulnReport, parse_vuln_output


# ==============================================================================
# 1. Proxy Command-Line Generation Across 3 States
# ==============================================================================


class TestProxyCommandGeneration:
    """Verify CLI flags for httpx, katana, nuclei, ffuf, and feroxbuster across 3 proxy states."""

    PROXY = "http://127.0.0.1:8080"

    def test_httpx_three_proxy_states(self):
        mod = FingerprintModule(ProfileConfig())
        out = Path("/tmp/httpx.jsonl")

        cmd_none = mod.build_command("http://target.htb", out)
        assert "-proxy" not in cmd_none

        cmd_proxy = mod.build_command("http://target.htb", out, proxy=self.PROXY)
        assert "-proxy" in cmd_proxy
        assert cmd_proxy[cmd_proxy.index("-proxy") + 1] == self.PROXY

        # GeneralConfig proxy fallback
        mod_cfg = FingerprintModule(ProfileConfig(general=GeneralConfig(proxy=self.PROXY)))
        cmd_cfg = mod_cfg.build_command("http://target.htb", out)
        assert "-proxy" in cmd_cfg
        assert cmd_cfg[cmd_cfg.index("-proxy") + 1] == self.PROXY

    def test_katana_three_proxy_states(self):
        mod = CrawlModule(ProfileConfig())
        out = Path("/tmp/katana.jsonl")

        cmd_none = mod.build_command("http://target.htb", out)
        assert "-proxy" not in cmd_none

        cmd_proxy = mod.build_command("http://target.htb", out, proxy=self.PROXY)
        assert "-proxy" in cmd_proxy
        assert cmd_proxy[cmd_proxy.index("-proxy") + 1] == self.PROXY

        mod_cfg = CrawlModule(ProfileConfig(general=GeneralConfig(proxy=self.PROXY)))
        cmd_cfg = mod_cfg.build_command("http://target.htb", out)
        assert "-proxy" in cmd_cfg
        assert cmd_cfg[cmd_cfg.index("-proxy") + 1] == self.PROXY

    def test_nuclei_always_runs_direct(self):
        mod = VulnModule(
            ProfileConfig(
                general=GeneralConfig(proxy=self.PROXY),
                vuln=VulnConfig(base_tags=["misconfig"]),
            )
        )
        out = Path("/tmp/nuclei.jsonl")

        cmd = mod.build_command("http://target.htb", ["misconfig"], out)
        assert "-proxy" not in cmd

    def test_ffuf_vhost_replay_proxy_only(self):
        profile = ProfileConfig(vhost=VhostConfig(wordlist="/tmp/wl.txt"))
        mod = VhostModule(profile)
        wl = Path("/tmp/wl.txt")
        out = Path("/tmp/vhost.json")

        cmd_none = mod.build_command("http://10.10.10.10", "target.htb", wl, out)
        assert "-replay-proxy" not in cmd_none
        assert "-x" not in cmd_none

        cmd_replay = mod.build_command("http://10.10.10.10", "target.htb", wl, out, proxy=self.PROXY)
        assert "-replay-proxy" in cmd_replay
        assert cmd_replay[cmd_replay.index("-replay-proxy") + 1] == self.PROXY
        assert "-x" not in cmd_replay

    def test_ffuf_dir_replay_proxy_only(self):
        profile = ProfileConfig(directory=DirectoryConfig(tool="ffuf", wordlist="/tmp/wl.txt"))
        mod = DirectoryModule(profile)
        wl = Path("/tmp/wl.txt")
        out = Path("/tmp/dir.json")

        cmd_none = mod.build_ffuf_cmd("http://target.htb", wl, out)
        assert "-replay-proxy" not in cmd_none
        assert "-x" not in cmd_none

        cmd_replay = mod.build_ffuf_cmd("http://target.htb", wl, out, proxy=self.PROXY)
        assert "-replay-proxy" in cmd_replay
        assert cmd_replay[cmd_replay.index("-replay-proxy") + 1] == self.PROXY
        assert "-x" not in cmd_replay

    def test_feroxbuster_dir_replay_proxy_and_tls_skip(self):
        profile = ProfileConfig(directory=DirectoryConfig(tool="feroxbuster", wordlist="/tmp/wl.txt", insecure=False))
        mod = DirectoryModule(profile)
        wl = Path("/tmp/wl.txt")
        out = Path("/tmp/dir.json")

        cmd_none = mod.build_feroxbuster_cmd("https://target.htb", wl, out)
        assert "--replay-proxy" not in cmd_none
        assert "--proxy" not in cmd_none
        assert "--no-state" not in cmd_none
        assert "-k" not in cmd_none

        cmd_replay = mod.build_feroxbuster_cmd("https://target.htb", wl, out, proxy=self.PROXY)
        assert "--replay-proxy" in cmd_replay
        assert cmd_replay[cmd_replay.index("--replay-proxy") + 1] == self.PROXY
        assert "--proxy" not in cmd_replay
        assert "-k" in cmd_replay


# ==============================================================================
# 2. Proxy TCP Healthcheck & Python Internal HTTP Proxy Integration
# ==============================================================================


class TestProxyHealthcheckAndPythonHTTP:
    """Verify TCP proxy healthcheck, fail-fast CLI/Orchestrator behavior, and Python HTTP clients."""

    def test_parse_proxy_url_and_healthcheck_success(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            host, resolved_port = check_proxy_reachable(f"http://127.0.0.1:{port}", timeout=1.0)
            assert host == "127.0.0.1"
            assert resolved_port == port
        finally:
            srv.close()

    def test_healthcheck_fail_fast_on_closed_port_and_invalid_url(self):
        # Bind and close to guarantee an unreachable port
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
        s.close()

        with pytest.raises(ProxyConnectionError):
            check_proxy_reachable(f"http://127.0.0.1:{closed_port}", timeout=0.5)

        with pytest.raises(ProxyConnectionError):
            parse_proxy_url("ftp://127.0.0.1:8080")

    def test_orchestrator_fail_fast_before_running_any_step(self, tmp_path):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
        s.close()

        cfg = tmp_path / "config.yaml"
        cfg.write_text(
            f"general:\n  threads: 5\noutput:\n  base_dir: '{tmp_path / 'out'}'\n",
            encoding="utf-8",
        )
        ran = []
        orch = PipelineOrchestrator(
            target="http://target.htb",
            config_file=cfg,
            proxy=f"http://127.0.0.1:{closed_port}",
            steps={"nmap": lambda **kw: ran.append("nmap")},
        )
        with pytest.raises(ProxyConnectionError):
            orch.run()
        assert ran == []

    def test_cli_global_proxy_fail_fast_exit_code(self, tmp_path):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
        s.close()

        cfg = tmp_path / "config.yaml"
        cfg.write_text(
            f"general:\n  threads: 5\noutput:\n  base_dir: '{tmp_path / 'out'}'\n",
            encoding="utf-8",
        )
        runner = CliRunner()
        res = runner.invoke(
            app,
            ["--proxy", f"http://127.0.0.1:{closed_port}", "dir", "-u", "http://target.htb", "-c", str(cfg)],
        )
        assert res.exit_code == 1
        assert "Proxy" in res.output

    def test_verify_auth_session_applies_proxy_and_disables_ssl_verify(self):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.headers = {}
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)

        mock_opener = MagicMock()
        mock_opener.open.return_value = mock_resp

        captured_handlers = []

        def fake_build_opener(*handlers):
            captured_handlers.extend(handlers)
            return mock_opener

        with patch("urllib.request.build_opener", side_effect=fake_build_opener):
            status = verify_auth_session(
                "https://target.htb",
                {"Cookie": "sid=123"},
                insecure=False,
                proxy="http://127.0.0.1:8080",
            )
        assert status["valid"] is True
        proxy_handlers = [h for h in captured_handlers if h.__class__.__name__ == "ProxyHandler"]
        https_handlers = [h for h in captured_handlers if h.__class__.__name__ == "HTTPSHandler"]
        assert len(proxy_handlers) == 1
        assert proxy_handlers[0].proxies["http"] == "http://127.0.0.1:8080"
        assert https_handlers[0]._context.verify_mode == ssl.CERT_NONE

    def test_http_checks_and_js_analysis_use_proxy_opener(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "https://target.htb")
        profile = ProfileConfig()

        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.headers = {"Content-Type": "text/html"}
        mock_resp.read.return_value = b"fetch('/api/v1/secret')"
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)

        mock_opener = MagicMock()
        mock_opener.open.return_value = mock_resp

        with patch("recon.modules.http_checks.build_urllib_opener", return_value=mock_opener) as mk_hc:
            hc = HTTPChecksModule(profile)
            hc.run(ws, "https://target.htb", proxy="http://127.0.0.1:8080")
            assert mk_hc.called
            assert mk_hc.call_args.kwargs["proxy"] == "http://127.0.0.1:8080"
            assert mk_hc.call_args.kwargs["insecure"] is True

        (ws.target_dir / "crawl.json").write_text(
            json.dumps({"target": "https://target.htb", "javascript_files": [{"url": "https://target.htb/app.js", "path": "/app.js", "category": "javascript"}]}),
            encoding="utf-8",
        )
        with patch("recon.modules.js_analysis.build_urllib_opener", return_value=mock_opener) as mk_js:
            js_mod = JSAnalysisModule(profile)
            _, rep = js_mod.run(ws, proxy="http://127.0.0.1:8080")
            assert mk_js.called
            assert mk_js.call_args.kwargs["proxy"] == "http://127.0.0.1:8080"
            assert rep.total_files_analyzed == 1

    def test_tech_detector_probe_target_applies_proxy_and_disables_verify(self):
        detector = TechDetector()
        mock_session = MagicMock()
        mock_resp = MagicMock(status_code=200, headers={"Server": "nginx"}, text="<html></html>", content=b"")
        mock_session.get.return_value = mock_resp
        mock_session.cookies = []
        mock_session.proxies = {}

        with patch("requests.Session", return_value=mock_session):
            detector.probe_target("https://target.htb", verify_ssl=True, proxy="http://127.0.0.1:8080", fetch_favicon=False)
        assert mock_session.proxies == {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}
        assert mock_session.get.call_args.kwargs["verify"] is False


# ==============================================================================
# 3. Native Intra-Module Resume (feroxbuster & nuclei) + Signal Handling
# ==============================================================================


class TestNativeResumeAndSignalHandling:
    """Verify SIGINT forwarding, feroxbuster .state management, nuclei 2-tier resume, and --force."""

    def test_runner_terminate_process_group_forwards_sigint_with_grace_wait(self):
        mock_proc = MagicMock(spec=subprocess.Popen)
        mock_proc.pid = 424242

        with patch("recon.core.runner.os.getpgid", return_value=424242), \
             patch("recon.core.runner.os.killpg") as mock_killpg:
            CommandRunner._terminate_process_group(mock_proc)

        mock_killpg.assert_called_once_with(424242, signal.SIGINT)
        mock_proc.wait.assert_called_once_with(timeout=5.0)

    def test_feroxbuster_state_discovery_resume_preserve_and_cleanup(self, tmp_path):
        wl = tmp_path / "wordlist.txt"
        wl.write_text("admin\nlogin\n", encoding="utf-8")
        ws = setup_target_workspace(tmp_path, "http://target.htb")
        raw_out = ws.raw_dir / "dir_search.json"

        # Pre-existing partial output from first 80%
        partial_line = json.dumps({
            "type": "response",
            "url": "http://target.htb/admin",
            "path": "/admin",
            "status": 200,
            "content_length": 150,
        })
        raw_out.write_text(partial_line + "\n", encoding="utf-8")

        # Stale state for a DIFFERENT target must be ignored
        other_state = ws.raw_dir / "ferox-http_other_htb_-100.state"
        other_state.write_text(
            json.dumps({"scans": [{"url": "http://other.htb/"}], "config": {"target_url": "http://other.htb/"}}),
            encoding="utf-8",
        )
        # Valid matching state for http://target.htb/
        matching_state = ws.raw_dir / "ferox-http_target_htb_-200.state"
        matching_state.write_text(
            json.dumps({"scans": [{"url": "http://target.htb/", "status": "Running"}], "config": {"target_url": "http://target.htb/"}}),
            encoding="utf-8",
        )

        found = find_feroxbuster_state_file(ws.raw_dir, "http://target.htb")
        assert found == matching_state

        profile = ProfileConfig(directory=DirectoryConfig(tool="feroxbuster", wordlist=str(wl)))
        mod = DirectoryModule(profile)

        captured = {}

        def fake_run(cmd, timeout=None, verbose=False, cwd=None):
            captured["cmd"] = cmd
            captured["cwd"] = cwd
            # Simulate feroxbuster overwriting -o with remaining 20% results
            new_line = json.dumps({
                "type": "response",
                "url": "http://target.htb/secret",
                "path": "/secret",
                "status": 200,
                "content_length": 220,
            })
            raw_out.write_text(new_line + "\n", encoding="utf-8")
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.directory.CommandRunner.run", side_effect=fake_run):
            mod.run("http://target.htb", raw_out, resume=True, force=False)

        assert captured["cwd"] == ws.raw_dir.resolve()
        assert "--resume-from" in captured["cmd"]
        assert str(matching_state.resolve()) in captured["cmd"]
        assert "-u" not in captured["cmd"]
        # Matching state cleaned up on success; unrelated target's state untouched
        assert not matching_state.exists()
        assert other_state.exists()
        # Both partial and resumed findings preserved and parsable
        parsed = parse_feroxbuster_output(raw_out, "http://target.htb")
        assert {i.path for i in parsed.items} == {"/admin", "/secret"}

    def test_feroxbuster_keeps_state_on_nonzero_and_deletes_on_force(self, tmp_path):
        wl = tmp_path / "wordlist.txt"
        wl.write_text("admin\n", encoding="utf-8")
        ws = setup_target_workspace(tmp_path, "http://target.htb")
        raw_out = ws.raw_dir / "dir_search.json"

        state_file = ws.raw_dir / "ferox-http_target_htb_-300.state"
        state_file.write_text(
            json.dumps({"scans": [{"url": "http://target.htb/", "status": "Running"}], "config": {"target_url": "http://target.htb/"}}),
            encoding="utf-8",
        )

        profile = ProfileConfig(directory=DirectoryConfig(tool="feroxbuster", wordlist=str(wl)))
        mod = DirectoryModule(profile)

        # Non-zero exit must NOT delete .state
        with patch(
            "recon.modules.directory.CommandRunner.run",
            return_value=RunnerResult(command=[], returncode=1, stdout="", stderr="", duration_seconds=0.1),
        ):
            mod.run("http://target.htb", raw_out, resume=True, force=False)
        assert state_file.exists()

        # --force must delete .state BEFORE running and launch fresh with -u
        captured = {}

        def fake_force_run(cmd, timeout=None, verbose=False, cwd=None):
            captured["existed_during_run"] = state_file.exists()
            captured["cmd"] = cmd
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.directory.CommandRunner.run", side_effect=fake_force_run):
            mod.run("http://target.htb", raw_out, resume=True, force=True)

        assert captured["existed_during_run"] is False
        assert "-u" in captured["cmd"]
        assert "--resume-from" not in captured["cmd"]

    def test_nuclei_two_tier_resume_and_force_cleanup(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "http://target.htb")
        (ws.target_dir / "crawl.json").write_text(
            json.dumps({
                "target": "http://target.htb",
                "api_endpoints": [{"url": "http://target.htb/api/items?id=1", "path": "/api/items", "category": "api_interesting"}],
            }),
            encoding="utf-8",
        )
        raw_out = ws.raw_dir / "nuclei_output.jsonl"
        t1_resume = ws.raw_dir / "nuclei_tier1.resume"
        t2_resume = ws.raw_dir / "nuclei_tier2.resume"
        t1_done = ws.raw_dir / ".nuclei_tier1.done"

        # Case 1: Tier 1 already finished, Tier 2 interrupted with resume file
        t1_done.touch()
        raw_out.write_text('{"template-id":"t1-host","info":{"name":"Host","severity":"info"},"matched-at":"http://target.htb"}\n', encoding="utf-8")
        t2_resume.write_text("tier2-checkpoint", encoding="utf-8")
        ep_raw = ws.raw_dir / "nuclei_endpoints_output.jsonl"
        ep_raw.write_text('{"template-id":"t2-part1","info":{"name":"Part1","severity":"medium"},"matched-at":"http://target.htb/api/items?id=1"}\n', encoding="utf-8")

        mod = VulnModule(ProfileConfig(vuln=VulnConfig(base_tags=["misconfig"])))
        cmds_run = []

        def fake_t2_run(cmd, timeout=None, verbose=False):
            cmds_run.append(cmd)
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text(
                '{"template-id":"t2-part2","info":{"name":"Part2","severity":"high"},"matched-at":"http://target.htb/api/items?id=1"}\n',
                encoding="utf-8",
            )
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.vuln.CommandRunner.run", side_effect=fake_t2_run):
            mod.run("http://target.htb", ws, raw_out, scan_endpoints=True, resume=True, force=False)

        # Tier 1 skipped; only Tier 2 executed with -resume nuclei_tier2.resume
        assert len(cmds_run) == 1
        assert "-l" in cmds_run[0]
        assert "-resume" in cmds_run[0]
        assert str(t2_resume) in cmds_run[0]
        # Tier 2 resume file cleaned up after completion
        assert not t2_resume.exists()
        # Both Tier 1 and Tier 2 (partial + resumed) items present
        parsed = parse_vuln_output(raw_out, "http://target.htb")
        assert {i.template_id for i in parsed.items} == {"t1-host", "t2-part1", "t2-part2"}

        # Case 2: --force clears stale resume files & .done markers and runs both tiers fresh
        t1_resume.write_text("stale-t1", encoding="utf-8")
        t2_resume.write_text("stale-t2", encoding="utf-8")
        seen_state = []

        def fake_force_run(cmd, timeout=None, verbose=False):
            seen_state.append((t1_resume.exists(), t2_resume.exists(), list(cmd)))
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("", encoding="utf-8")
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.vuln.CommandRunner.run", side_effect=fake_force_run):
            mod.run("http://target.htb", ws, raw_out, scan_endpoints=True, resume=True, force=True)

        assert len(seen_state) == 2
        assert seen_state[0][0] is False and seen_state[0][1] is False
        assert "-u" in seen_state[0][2]
        assert "-l" in seen_state[1][2]


# ==============================================================================
# 4. Defensive JSON/JSONL Parsing & Pydantic extra="ignore"
# ==============================================================================


class TestDefensiveSchemaAndJSONLParsing:
    """Verify extra='ignore' on Pydantic models and truncated/malformed JSONL resilience."""

    def test_pydantic_models_ignore_unknown_extra_fields(self):
        fp = FingerprintItem(url="http://target.htb", future_field="v2", nested_unknown={"a": 1})
        assert fp.url == "http://target.htb"
        assert DedupReport.model_validate({"total_scanned": 1, "new_pd_metric": 99}).total_scanned == 1

        d_item = DirectoryItem(url="http://target.htb/a", path="/a", status_code=200, content_length=10, extra_x=123)
        assert d_item.path == "/a"
        assert DirectoryReport.model_validate({"target": "http://t", "tool_used": "ffuf", "extra": True}).tool_used == "ffuf"

        c_item = CrawlItem(url="http://target.htb/api", path="/api", category="api_interesting", extra_col="abc")
        assert c_item.path == "/api"
        assert CrawlReport.model_validate({"target": "http://t", "unknown": []}).target == "http://t"

        v_item = VulnItem(template_id="cve-1", name="Test", severity="high", matched_at="http://t", extra_meta={})
        assert v_item.template_id == "cve-1"
        assert VulnReport.model_validate({"target": "http://t", "extra_field": "ok"}).target == "http://t"

        vh = VhostItem(vhost="a.t.htb", fuzz_keyword="a", status=200, content_length=1, words=1, lines=1, extra=1)
        assert vh.vhost == "a.t.htb"
        assert VhostReport.model_validate({"target": "t", "domain": "d", "ip_or_host": "1.1.1.1", "extra": 1}).domain == "d"

        assert NmapReport.model_validate({"target": "t", "extra": 1}).target == "t"
        assert HTTPChecksReport.model_validate({"target": "t", "extra": 1}).target == "t"
        assert JSAnalysisReport.model_validate({"target": "t", "extra": 1}).target == "t"
        assert ParamsReport.model_validate({"target": "t", "extra": 1}).target == "t"
        assert CVEReport.model_validate({"target": "t", "extra": 1}).target == "t"

    def test_httpx_jsonl_ignores_extra_fields_and_skips_truncated_line_with_warning(self, tmp_path, caplog):
        raw = tmp_path / "httpx_output.jsonl"
        raw.write_text(
            json.dumps({
                "url": "http://target.htb",
                "status_code": 200,
                "content_length": 512,
                "title": "Home",
                "brand_new_httpx_field": {"nested": True},
            })
            + '\n{"url": "http://target.htb/cut_off", "status_code": 200\n',
            encoding="utf-8",
        )
        with caplog.at_level(logging.WARNING, logger="recon.parsers"):
            report = parse_and_deduplicate(raw)

        assert report.total_scanned == 1
        assert report.groups[0].canonical.url == "http://target.htb"
        assert any("httpx_output.jsonl" in rec.message and "2" in rec.message for rec in caplog.records)

    def test_katana_jsonl_ignores_extra_fields_and_skips_truncated_line_with_warning(self, tmp_path, caplog):
        raw = tmp_path / "katana_output.jsonl"
        raw.write_text(
            json.dumps({
                "request": {"endpoint": "http://target.htb/api/users", "method": "GET", "new_katana_req_field": 1},
                "response": {"status_code": 200, "new_katana_resp_field": "abc"},
                "future_top_level": [1, 2, 3],
            })
            + '\n{"request": {"endpoint": "http://target.htb/broken\n',
            encoding="utf-8",
        )
        with caplog.at_level(logging.WARNING, logger="recon.parsers"):
            report = parse_crawl_output(raw, "http://target.htb")

        assert report.total_found == 1
        assert report.api_endpoints[0].path == "/api/users"
        assert any("katana_output.jsonl" in rec.message and "2" in rec.message for rec in caplog.records)

    def test_nuclei_jsonl_ignores_extra_fields_and_skips_truncated_line_with_warning(self, tmp_path, caplog):
        raw = tmp_path / "nuclei_output.jsonl"
        raw.write_text(
            json.dumps({
                "template-id": "exposed-env",
                "info": {"name": "Exposed .env", "severity": "high", "new_info_field": "xyz"},
                "matched-at": "http://target.htb/.env",
                "new_nuclei_field": {"foo": "bar"},
            })
            + '\n{"template-id": "truncated-entry", "info": {\n',
            encoding="utf-8",
        )
        with caplog.at_level(logging.WARNING, logger="recon.parsers"):
            report = parse_vuln_output(raw, "http://target.htb")

        assert report.total_findings == 1
        assert report.items[0].template_id == "exposed-env"
        assert any("nuclei_output.jsonl" in rec.message and "2" in rec.message for rec in caplog.records)

    def test_feroxbuster_jsonl_ignores_extra_fields_and_skips_truncated_line_with_warning(self, tmp_path, caplog):
        raw = tmp_path / "dir_search.json"
        raw.write_text(
            json.dumps({
                "type": "response",
                "url": "http://target.htb/backup.zip",
                "path": "/backup.zip",
                "status": 200,
                "content_length": 1024,
                "new_ferox_field": "extra_value",
            })
            + '\n{"type": "response", "url": "http://target.htb/partial\n',
            encoding="utf-8",
        )
        with caplog.at_level(logging.WARNING, logger="recon.parsers"):
            report = parse_feroxbuster_output(raw, "http://target.htb")

        assert report.total_found == 1
        assert report.items[0].path == "/backup.zip"
        assert any("dir_search.json" in rec.message and "2" in rec.message for rec in caplog.records)
