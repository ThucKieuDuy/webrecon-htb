"""Tests for Nuclei optimization, katana/feroxbuster time caps, --auth-fast, and HTML Base64 detection."""

import base64
import json
import socket
from pathlib import Path
from unittest.mock import patch

from recon.config import CrawlConfig, DirectoryConfig, GeneralConfig, ProfileConfig, VulnConfig, load_config
from recon.core.encoded_detector import EncodedStringDetector
from recon.core.orchestrator import PipelineOrchestrator
from recon.core.runner import RunnerResult
from recon.core.target import setup_target_workspace
from recon.modules.crawl import CrawlModule
from recon.modules.directory import DirectoryModule
from recon.modules.js_analysis import JSAnalysisModule
from recon.modules.vuln import VulnModule, build_endpoint_target_list
from recon.parsers.crawl import CrawlItem, CrawlReport
from recon.parsers.js_analysis import JSAnalysisReport
from recon.parsers.params import ParamsReport
from recon.reporting.generator import ReportGenerator


# ==============================================================================
# 1. Nuclei Optimization: --proxy-vuln opt-in, DAST Filtering/Dedup, --skip-dast
# ==============================================================================


class TestNucleiOptimizationAndDASTLimits:
    """Verify Nuclei runs direct, safe lab flags, DAST filtering/dedup, and --dast opt-in."""

    def test_nuclei_always_runs_direct_even_when_proxy_configured(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "http://target.htb")
        raw_out = ws.raw_dir / "nuclei_output.jsonl"
        mod = VulnModule(
            ProfileConfig(
                general=GeneralConfig(proxy="http://127.0.0.1:8080"),
                vuln=VulnConfig(base_tags=["misconfig"]),
            )
        )

        cmds = []

        def fake_run(cmd, timeout=None, verbose=False):
            cmds.append(cmd)
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("", encoding="utf-8")
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.vuln.CommandRunner.run", side_effect=fake_run):
            mod.run("http://target.htb", ws, raw_out)
        assert len(cmds) == 1
        assert "-proxy" not in cmds[0]

    def test_htb_config_nuclei_safe_lab_flags(self):
        cfg = load_config(Path("config.yaml"))
        mod = VulnModule(cfg)
        cmd = mod.build_command("http://target.htb", ["misconfig"], Path("/tmp/n.jsonl"))

        assert cmd[cmd.index("-rl") + 1] == "35"
        assert cmd[cmd.index("-c") + 1] == "10"
        assert cmd[cmd.index("-timeout") + 1] == "6"
        assert cmd[cmd.index("-retries") + 1] == "1"
        assert cmd[cmd.index("-mhe") + 1] == "30"
        assert cfg.vuln.max_dast_urls == 30

    def test_build_endpoint_target_list_filters_static_dedups_struct_and_caps(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "http://target.htb")

        (ws.target_dir / "directory.json").write_text(
            json.dumps({
                "target": "http://target.htb",
                "tool_used": "feroxbuster",
                "items": [
                    {"url": "http://target.htb/static/app.js", "path": "/static/app.js", "status_code": 200, "content_length": 100},
                    {"url": "http://target.htb/static/main.css", "path": "/static/main.css", "status_code": 200, "content_length": 100},
                    {"url": "http://target.htb/app.js.map", "path": "/app.js.map", "status_code": 200, "content_length": 100},
                    {"url": "http://target.htb/docs/manual.pdf", "path": "/docs/manual.pdf", "status_code": 200, "content_length": 100},
                    {"url": "http://target.htb/dashboard", "path": "/dashboard", "status_code": 200, "content_length": 100},
                    {"url": "http://target.htb/settings", "path": "/settings", "status_code": 200, "content_length": 100},
                ],
            }),
            encoding="utf-8",
        )
        (ws.target_dir / "crawl.json").write_text(
            json.dumps({
                "target": "http://target.htb",
                "api_endpoints": [
                    {"url": "http://target.htb/item?id=1", "path": "/item", "category": "api_interesting"},
                    {"url": "http://target.htb/item?id=2", "path": "/item", "category": "api_interesting"},
                    {"url": "http://target.htb/item?id=3&sort=asc", "path": "/item", "category": "api_interesting"},
                    {"url": "http://target.htb/api/profile", "path": "/api/profile", "category": "api_interesting"},
                ],
                "standard_urls": [
                    {"url": "http://target.htb/about", "path": "/about", "category": "standard"},
                ],
            }),
            encoding="utf-8",
        )
        (ws.target_dir / "params.json").write_text(
            json.dumps({
                "target": "http://target.htb",
                "items": [
                    {"url": "http://target.htb/search", "method": "GET", "params": [{"name": "q"}]},
                ],
            }),
            encoding="utf-8",
        )

        # Full structural list (before tighter cap)
        urls_all = build_endpoint_target_list(ws, "http://target.htb", max_urls=20)
        assert not any(u.endswith((".js", ".css", ".map", ".pdf")) for u in urls_all)
        # /item?id=1 and /item?id=2 share (path='/item', params=('id',)) -> only 1 kept
        item_single_id = [u for u in urls_all if "/item?id=" in u and "sort=" not in u]
        assert item_single_id == ["http://target.htb/item?id=1"]
        # /item?id=3&sort=asc has different param tuple ('id', 'sort') -> kept
        assert "http://target.htb/item?id=3&sort=asc" in urls_all
        # Query/params URLs prioritized ahead of plain directory endpoints
        assert urls_all.index("http://target.htb/search?q=1") < urls_all.index("http://target.htb/dashboard")
        assert urls_all.index("http://target.htb/item?id=1") < urls_all.index("http://target.htb/dashboard")

        # Strict max_dast_urls cap
        urls_capped = build_endpoint_target_list(ws, "http://target.htb", max_urls=3)
        assert len(urls_capped) == 3
        assert all("?" in u for u in urls_capped)

    def test_tier2_dast_disabled_by_default_and_enabled_with_opt_in(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "http://target.htb")
        (ws.target_dir / "crawl.json").write_text(
            json.dumps({
                "target": "http://target.htb",
                "api_endpoints": [{"url": "http://target.htb/item?id=1", "path": "/item", "category": "api_interesting"}],
            }),
            encoding="utf-8",
        )
        raw_out = ws.raw_dir / "nuclei_output.jsonl"
        mod = VulnModule(ProfileConfig(vuln=VulnConfig(base_tags=["misconfig"])))
        cmds_default = []

        def fake_run_default(cmd, timeout=None, verbose=False):
            cmds_default.append(cmd)
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("", encoding="utf-8")
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.vuln.CommandRunner.run", side_effect=fake_run_default):
            mod.run("http://target.htb", ws, raw_out)

        # Default: Tier 2 DAST is OFF (only Tier 1 -u runs)
        assert len(cmds_default) == 1
        assert "-u" in cmds_default[0]
        assert "-l" not in cmds_default[0]

        # Opt-in: scan_endpoints=True (--dast) runs Tier 1 + Tier 2 DAST
        cmds_dast = []

        def fake_run_dast(cmd, timeout=None, verbose=False):
            cmds_dast.append(cmd)
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("", encoding="utf-8")
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.vuln.CommandRunner.run", side_effect=fake_run_dast):
            mod.run("http://target.htb", ws, raw_out, scan_endpoints=True)

        assert len(cmds_dast) == 2
        assert "-u" in cmds_dast[0]
        assert "-l" in cmds_dast[1]
        assert "-dast" in cmds_dast[1]


# ==============================================================================
# 2. Time & Resource Caps for Katana and Feroxbuster
# ==============================================================================


class TestKatanaAndFeroxbusterTimeCaps:
    """Verify -ct duration, headless thread/depth caps on katana, and --time-limit on feroxbuster."""

    def test_katana_duration_and_headless_resource_caps(self):
        profile = ProfileConfig(
            general=GeneralConfig(threads=20, timeout=10),
            crawl=CrawlConfig(
                depth=4,
                threads=20,
                crawl_duration="90s",
                headless_crawl_duration="60s",
                headless_threads=4,
                headless_depth=2,
            ),
        )
        mod = CrawlModule(profile)

        cmd_norm = mod.build_command("http://target.htb", Path("/tmp/k.jsonl"))
        assert "-ct" in cmd_norm
        assert cmd_norm[cmd_norm.index("-ct") + 1] == "90s"
        assert cmd_norm[cmd_norm.index("-c") + 1] == "20"
        assert cmd_norm[cmd_norm.index("-d") + 1] == "4"

        cmd_hl = mod.build_command("http://target.htb", Path("/tmp/k.jsonl"), headless=True)
        assert "-hl" in cmd_hl
        assert cmd_hl[cmd_hl.index("-ct") + 1] == "60s"
        assert cmd_hl[cmd_hl.index("-c") + 1] == "4"
        assert cmd_hl[cmd_hl.index("-d") + 1] == "2"

    def test_feroxbuster_time_limit_flag(self):
        profile = ProfileConfig(
            directory=DirectoryConfig(tool="feroxbuster", wordlist="/tmp/wl.txt", time_limit="3m"),
        )
        mod = DirectoryModule(profile)
        cmd = mod.build_feroxbuster_cmd("http://target.htb", Path("/tmp/wl.txt"), Path("/tmp/dir.json"))
        assert "--time-limit" in cmd
        assert cmd[cmd.index("--time-limit") + 1] == "3m"


# ==============================================================================
# 3. --auth-fast Mode & Burp Cookie Warning
# ==============================================================================


class TestAuthFastAndProxyCookieWarning:
    """Verify --auth-fast flow and Burp Proxy cookie warning behavior."""

    def test_auth_fast_runs_only_lightweight_authenticated_steps_and_ignores_stale_checkpoint(self, tmp_path):
        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(
            f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n",
            encoding="utf-8",
        )

        # Pre-populate stale unauthenticated crawl.json & js_analysis.json
        ws = setup_target_workspace(out_dir, "http://app.htb")
        rep = ReportGenerator(ws)
        rep.save_module_data("crawl", CrawlReport(target="http://app.htb", total_found=1))
        rep.save_module_data("js_analysis", JSAnalysisReport(target="http://app.htb", total_files_analyzed=0))

        ran = []

        def fake_crawl(**kw):
            ran.append(("crawl", kw.get("headers")))
            c_rep = CrawlReport(
                target="http://app.htb",
                total_found=4,
                api_endpoints=[
                    CrawlItem(
                        url="http://app.htb/profile/update",
                        path="/profile/update",
                        method="POST",
                        category="api_interesting",
                        params=["email"],
                        hidden_params=["csrf_token"],
                        context="form",
                    )
                ],
            )
            ReportGenerator(ws).save_module_data("crawl", c_rep)

        def fake_js(**kw):
            ran.append(("js_analyze", kw.get("headers")))
            ReportGenerator(ws).save_module_data("js_analysis", JSAnalysisReport(target="http://app.htb", total_files_analyzed=2))

        steps = {
            "nmap": lambda **kw: ran.append(("nmap", None)),
            "fingerprint": lambda **kw: ran.append(("fingerprint", None)),
            "http_checks": lambda **kw: ran.append(("http_checks", None)),
            "vhost": lambda **kw: ran.append(("vhost", None)),
            "dir": lambda **kw: ran.append(("dir", None)),
            "crawl": fake_crawl,
            "js_analyze": fake_js,
            "vuln": lambda **kw: ran.append(("vuln", None)),
        }

        with patch("recon.core.orchestrator.verify_auth_session", return_value={"checked": True, "valid": True}) as mk_verify:
            orch = PipelineOrchestrator(
                target="http://app.htb",
                cookie="session=abc123",
                config_file=cfg,
                resume=True,  # Even with resume=True, --auth-fast must refresh crawl & js_analyze
                auth_fast=True,
                steps=steps,
            )
            result = orch.run()

        mk_verify.assert_called_once()
        step_names = [s[0] for s in ran]
        assert step_names == ["crawl", "js_analyze"]
        for forbidden in ("nmap", "fingerprint", "http_checks", "vhost", "dir", "vuln"):
            assert forbidden not in step_names
        assert result["scanned_targets"] == ["http://app.htb"]
        assert result["auth_failed"] is False
        # params.json & report.md updated
        params_loaded = ReportGenerator(ws).load_module_data("params", ParamsReport)
        assert params_loaded is not None
        assert params_loaded.total_params_found == 2
        assert ws.report_file.is_file()

    def test_auth_fast_fails_fast_when_session_returns_401_or_login_redirect(self, tmp_path):
        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(
            f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n",
            encoding="utf-8",
        )
        ran = []
        steps = {
            k: (lambda _k=k, **kw: ran.append(_k))
            for k in ("nmap", "fingerprint", "http_checks", "vhost", "dir", "crawl", "js_analyze", "vuln")
        }

        # Case 1: 401 Unauthorized -> fail-fast
        with patch(
            "recon.core.orchestrator.verify_auth_session",
            return_value={"checked": True, "valid": False, "status_code": 401, "warning": "HTTP 401 Unauthorized"},
        ):
            orch = PipelineOrchestrator(
                target="http://app.htb",
                cookie="session=expired",
                config_file=cfg,
                auth_fast=True,
                steps=steps,
            )
            res = orch.run()

        assert res["auth_failed"] is True
        assert ran == []
        assert len(res["auth_warnings"]) == 1

        # Case 2: 302 Redirect to /login -> fail-fast
        with patch(
            "recon.core.orchestrator.verify_auth_session",
            return_value={
                "checked": True,
                "valid": False,
                "status_code": 302,
                "redirect_location": "/login",
                "warning": "Redirected to /login",
            },
        ):
            orch2 = PipelineOrchestrator(
                target="http://app.htb",
                cookie="session=expired2",
                config_file=cfg,
                auth_fast=True,
                steps=steps,
            )
            res2 = orch2.run()

        assert res2["auth_failed"] is True
        assert ran == []

    def test_proxy_without_auth_prints_burp_cookie_warning(self, tmp_path):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        cfg = tmp_path / "config.yaml"
        cfg.write_text(
            f"general:\n  threads: 5\noutput:\n  base_dir: '{tmp_path / 'out'}'\n",
            encoding="utf-8",
        )
        steps = {k: (lambda **kw: None) for k in ("nmap", "fingerprint", "http_checks", "vhost", "dir", "crawl", "js_analyze", "vuln")}

        try:
            with patch("recon.core.orchestrator.console.print") as mk_print:
                orch = PipelineOrchestrator(
                    target="http://app.htb",
                    config_file=cfg,
                    proxy=f"http://127.0.0.1:{port}",
                    auth_fast=True,
                    steps=steps,
                )
                orch.run()
            printed = " ".join(str(c.args[0]) for c in mk_print.call_args_list if c.args)
            assert "Cookie Jar" in printed or "Session Handling" in printed

            # With --cookie, warning should NOT be emitted
            with patch("recon.core.orchestrator.verify_auth_session", return_value={"checked": True, "valid": True}), \
                 patch("recon.core.orchestrator.console.print") as mk_print_auth:
                orch_auth = PipelineOrchestrator(
                    target="http://app.htb",
                    config_file=cfg,
                    proxy=f"http://127.0.0.1:{port}",
                    cookie="session=xyz",
                    auth_fast=True,
                    steps=steps,
                )
                orch_auth.run()
            printed_auth = " ".join(str(c.args[0]) for c in mk_print_auth.call_args_list if c.args)
            assert "Cookie Jar" not in printed_auth
        finally:
            srv.close()


# ==============================================================================
# 4. EncodedStringDetector HTML Base64 / URL-encoded / Base64URL & Noise Filter
# ==============================================================================


class TestEncodedDetectorHTMLAndVariants:
    """Verify Base64, URL-encoded Base64 (%3D), and Base64URL in HTML + noise filtering."""

    def test_detects_standard_urlencoded_and_base64url_in_html(self):
        std_b64 = base64.b64encode(b'{"user":"admin","role":"superuser"}').decode()
        url_b64 = base64.b64encode(b"user=admin&secret_key=topsecret123").decode().replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
        b64url_nopad = base64.urlsafe_b64encode(b'{"ticket_id":999,"sig":"\xfb\xff\xfe"}').decode().rstrip("=")
        assert "-" in b64url_nopad or "_" in b64url_nopad

        html = f"""
        <div class="dashboard" data-profile="{std_b64}">
            <!-- debug_token={b64url_nopad} -->
            <a href="/verify?state={url_b64}">Verify</a>
            <code id="raw_blob">{std_b64}</code>
        </div>
        """
        findings = EncodedStringDetector.analyze_text(html, source_file="http://app.htb/dashboard", is_html=True)
        raw_values = {f.raw_value for f in findings}

        assert std_b64 in raw_values
        assert url_b64 in raw_values
        assert b64url_nopad in raw_values

        url_finding = next(f for f in findings if f.raw_value == url_b64)
        assert url_finding.classification == "Confirmed Secret"
        assert url_finding.details.get("url_encoded") is True

        b64url_finding = next(f for f in findings if f.raw_value == b64url_nopad)
        assert b64url_finding.encoding_type == "base64url"
        assert "ticket_id" in (b64url_finding.decoded_preview or "")

    def test_still_filters_sri_webpack_and_image_base64_in_html(self):
        png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32).decode()
        html = f"""
        <html>
        <head>
            <script src="/static/main.4f8a3c2e1b4d5f6a7b8c9d0e1f2a3b4c.js"
                    integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"></script>
        </head>
        <body>
            <img src="data:image/png;base64,{png_b64}">
            <script>const chunk = "4f8a3c2e1b4d5f6a7b8c9d0e1f2a3b4c";</script>
        </body>
        </html>
        """
        findings = EncodedStringDetector.analyze_text(html, source_file="http://app.htb/home", is_html=True)
        actionable = [f for f in findings if f.classification != "Benign String"]
        assert actionable == []

    def test_js_analysis_phase_a_scans_htmx_html_fragments(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "http://app.htb")
        b64_payload = base64.b64encode(b'{"api_key":"secret_token_99999"}').decode()
        # HTMX fragment without <html> or <body> tags
        fragment = f'<div data-state="{b64_payload}"><!-- note --></div>'
        (ws.raw_dir / "katana_output.jsonl").write_text(
            json.dumps({
                "request": {"endpoint": "http://app.htb/partials/profile"},
                "response": {"status_code": 200, "headers": {"Content-Type": "text/html"}, "body": fragment},
            }) + "\n",
            encoding="utf-8",
        )
        mod = JSAnalysisModule(ProfileConfig())
        _, rep = mod.run(ws)
        assert any(f.raw_value == b64_payload for f in rep.encoded_findings)
