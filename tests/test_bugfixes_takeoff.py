"""Regression unit tests for the 6 real-world bug fixes discovered on takeoff.htb."""

import base64
import io
import json
import logging
from pathlib import Path
from unittest.mock import patch

from recon import cli
from recon.config import DirectoryConfig, GeneralConfig, NmapConfig, ProfileConfig, VulnConfig
from recon.core.encoded_detector import EncodedStringDetector, try_decode_base64
from recon.core.orchestrator import PipelineOrchestrator
from recon.core.runner import RunnerResult
from recon.core.target import setup_target_workspace
from recon.modules.directory import DirectoryModule
from recon.modules.fingerprint import FingerprintModule
from recon.modules.js_analysis import JSAnalysisModule, is_vendor_file
from recon.modules.portscan import PortscanModule
from recon.modules.vuln import VulnModule, build_endpoint_target_list
from recon.parsers.dedup import parse_and_deduplicate
from recon.parsers.directory import parse_feroxbuster_output
from recon.parsers.portscan import NmapReport, parse_nmap_xml


class TestNucleiTier2DastAndRestfulDedup:
    """Fix 1: Tier 2 uses -dast only on ?k=v URLs and normalizes RESTful segments."""

    def test_build_endpoint_target_list_query_only_and_restful_dedup(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "http://takeoff.htb")
        (ws.target_dir / "crawl.json").write_text(
            json.dumps({
                "target": "http://takeoff.htb",
                "standard_urls": [
                    {"url": "http://takeoff.htb/sign-up"},
                    {"url": "http://takeoff.htb/airports/CRN"},
                    {"url": "http://takeoff.htb/airports/ATR"},
                    {"url": "http://takeoff.htb/trips/S3D7A3?view=summary"},
                    {"url": "http://takeoff.htb/trips/B9K2P1?view=full"},
                    {"url": "http://takeoff.htb/airports/CRN?tab=info"},
                    {"url": "http://takeoff.htb/airports/BOG?tab=flights"},
                ],
            }),
            encoding="utf-8",
        )

        # query_only=True excludes path-only endpoints and collapses RESTful codes
        q_urls = build_endpoint_target_list(ws, "http://takeoff.htb", query_only=True)
        assert len(q_urls) == 2
        assert any("/trips/S3D7A3?view=summary" in u for u in q_urls)
        assert any("/airports/CRN?tab=info" in u for u in q_urls)
        assert not any("/sign-up" in u for u in q_urls)

    def test_vuln_module_skips_tier2_when_no_query_urls(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "http://takeoff.htb")
        (ws.target_dir / "crawl.json").write_text(
            json.dumps({
                "target": "http://takeoff.htb",
                "standard_urls": [
                    {"url": "http://takeoff.htb/sign-up"},
                    {"url": "http://takeoff.htb/airports/CRN"},
                ],
            }),
            encoding="utf-8",
        )
        mod = VulnModule(ProfileConfig(vuln=VulnConfig(base_tags=["misconfig"])))
        cmds_called = []

        def fake_run(cmd, timeout=None, verbose=False):
            cmds_called.append(cmd)
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("", encoding="utf-8")
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        raw_out = ws.raw_dir / "nuclei_output.jsonl"
        with patch("recon.modules.vuln.CommandRunner.run", side_effect=fake_run):
            mod.run(target="http://takeoff.htb", workspace=ws, raw_output_file=raw_out)

        assert len(cmds_called) == 1
        assert "-u" in cmds_called[0]
        assert not (ws.raw_dir / "nuclei_endpoints.txt").exists()


class TestBase64DetectorVendorAndHtmlScan:
    """Fix 2: Reject JS identifier false positives, filter vendor libs in Phase A, scan HTML in Phase C."""

    def test_rejects_js_identifiers_and_kebab_css_keeps_real_base64(self):
        assert try_decode_base64("encodeURIComponent") is None
        assert try_decode_base64("encodeParameters") is None
        assert try_decode_base64("landing-brand-name") is None

        secret_b64 = base64.b64encode(b'{"secret_key":"super_secret_val"}').decode()
        html = """
        <html>
          <body class="landing-brand-name">
            <script>
              const fn = encodeURIComponent("hello");
              const fn2 = encodeParameters("abc");
              const cfg = "%s";
            </script>
          </body>
        </html>
        """ % secret_b64
        findings = EncodedStringDetector.analyze_text(html, source_file="http://takeoff.htb/dashboard", is_html=True)
        raw_vals = {f.raw_value for f in findings}
        assert "encodeURIComponent" not in raw_vals
        assert "encodeParameters" not in raw_vals
        assert "landing-brand-name" not in raw_vals
        assert secret_b64 in raw_vals

    def test_js_analysis_filters_vendor_in_phase_a_and_scans_directory_html_phase_c(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "http://takeoff.htb")
        assert is_vendor_file("http://takeoff.htb/static/htmx.min.js") is True
        assert is_vendor_file("http://takeoff.htb/static/alpine.min.js") is True

        # Phase A has htmx.min.js (must be ignored)
        (ws.raw_dir / "katana_output.jsonl").write_text(
            json.dumps({
                "request": {"endpoint": "http://takeoff.htb/static/htmx.min.js"},
                "response": {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/javascript"},
                    "body": 'function encodeParameters(x){return encodeURIComponent(x);} // <div data-hx>',
                },
            }) + "\n",
            encoding="utf-8",
        )

        # Phase C has 200 OK HTML endpoint from directory.json containing base64 secret
        secret_b64 = base64.b64encode(b'{"api_key":"takeoff_auth_secret_999"}').decode()
        (ws.target_dir / "directory.json").write_text(
            json.dumps({
                "target": "http://takeoff.htb",
                "tool_used": "feroxbuster",
                "items": [
                    {"url": "http://takeoff.htb/partials/profile", "path": "/partials/profile", "status_code": 200},
                    {"url": "http://takeoff.htb/static/app.css", "path": "/static/app.css", "status_code": 200},
                ],
            }),
            encoding="utf-8",
        )

        class _FakeResp:
            def __init__(self, body_bytes: bytes, content_type: str = "text/html"):
                self._buf = io.BytesIO(body_bytes)
                self.headers = {"Content-Type": content_type}

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        html_body = f'<div data-ticket="{secret_b64}">Profile</div>'.encode("utf-8")
        mod = JSAnalysisModule(ProfileConfig())
        with patch("recon.modules.js_analysis.urllib.request.urlopen", return_value=_FakeResp(html_body)) as mk_open:
            _, report = mod.run(ws, custom_headers={"Cookie": "session=abc"})

        # Only /partials/profile should be fetched (app.css skipped)
        assert mk_open.call_count == 1
        req_arg = mk_open.call_args[0][0]
        assert req_arg.full_url == "http://takeoff.htb/partials/profile"
        assert req_arg.headers.get("Cookie") == "session=abc"

        raw_vals = {f.raw_value for f in report.encoded_findings}
        assert "encodeURIComponent" not in raw_vals
        assert "encodeParameters" not in raw_vals
        assert secret_b64 in raw_vals


class TestDirectoryTruncationAndResumeMerge:
    """Fix 3: Truncate stale dir_search.json on fresh runs & cleanly merge JSONL on resume."""

    def test_fresh_run_truncates_stale_dir_search_json(self, tmp_path):
        wl = tmp_path / "wl.txt"
        wl.write_text("admin\n", encoding="utf-8")
        ws = setup_target_workspace(tmp_path, "http://takeoff.htb")
        raw_out = ws.raw_dir / "dir_search.json"
        raw_out.write_text('{"type":"statistics","old":true}', encoding="utf-8")

        mod = DirectoryModule(ProfileConfig(directory=DirectoryConfig(tool="feroxbuster", wordlist=str(wl))))

        def fake_run(cmd, timeout=None, verbose=False, cwd=None):
            # File must already be unlinked before feroxbuster starts
            assert not raw_out.exists()
            raw_out.write_text(
                json.dumps({"type": "response", "url": "http://takeoff.htb/login", "path": "/login", "status": 200, "content_length": 100}) + "\n",
                encoding="utf-8",
            )
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.directory.CommandRunner.run", side_effect=fake_run):
            mod.run("http://takeoff.htb", raw_out, resume=False, force=False)

        parsed = parse_feroxbuster_output(raw_out, "http://takeoff.htb")
        assert [i.path for i in parsed.items] == ["/login"]

    def test_resume_uses_temp_file_and_separates_glued_jsonl(self, tmp_path):
        wl = tmp_path / "wl.txt"
        wl.write_text("admin\n", encoding="utf-8")
        ws = setup_target_workspace(tmp_path, "http://takeoff.htb")
        raw_out = ws.raw_dir / "dir_search.json"
        # Simulate pre-existing output ending with a glued JSON line
        line1 = json.dumps({"type": "response", "url": "http://takeoff.htb/a", "path": "/a", "status": 200, "content_length": 10})
        line2 = json.dumps({"type": "statistics", "total": 1})
        raw_out.write_text(line1 + line2, encoding="utf-8")

        state_file = ws.raw_dir / "ferox-http_takeoff_htb_-123.state"
        state_file.write_text(
            json.dumps({"scans": [{"url": "http://takeoff.htb/", "status": "Running"}], "config": {"target_url": "http://takeoff.htb/"}}),
            encoding="utf-8",
        )

        mod = DirectoryModule(ProfileConfig(directory=DirectoryConfig(tool="feroxbuster", wordlist=str(wl))))

        def fake_run(cmd, timeout=None, verbose=False, cwd=None):
            out_path = Path(cmd[cmd.index("-o") + 1])
            assert out_path.name == "dir_search.resume_part.json"
            line3 = json.dumps({"type": "response", "url": "http://takeoff.htb/b", "path": "/b", "status": 200, "content_length": 20})
            out_path.write_text(line3 + "\n", encoding="utf-8")
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        with patch("recon.modules.directory.CommandRunner.run", side_effect=fake_run):
            mod.run("http://takeoff.htb", raw_out, resume=True, force=False)

        assert not (ws.raw_dir / "dir_search.resume_part.json").exists()
        # Every line must be valid JSON on its own line
        lines = [ln for ln in raw_out.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) == 3
        for ln in lines:
            json.loads(ln)
        parsed = parse_feroxbuster_output(raw_out, "http://takeoff.htb")
        assert {i.path for i in parsed.items} == {"/a", "/b"}


class TestHttpxNoFallbackAndBurpFilter:
    """Fix 4: Keep explicit URL scheme (-nfs) and filter Burp error pages from dedup."""

    def test_fingerprint_adds_nfs_when_scheme_explicit(self, tmp_path):
        mod = FingerprintModule(ProfileConfig())
        cmd_explicit = mod.build_command("http://takeoff.htb", tmp_path / "httpx.jsonl")
        assert "-nfs" in cmd_explicit

        cmd_bare = mod.build_command("takeoff.htb", tmp_path / "httpx.jsonl")
        assert "-nfs" not in cmd_bare

    def test_dedup_filters_burp_proxy_error_page_with_warning(self, tmp_path, caplog):
        raw_jsonl = tmp_path / "httpx_output.jsonl"
        burp_err = json.dumps({
            "url": "https://takeoff.htb",
            "input": "http://takeoff.htb",
            "title": "Burp Suite Professional",
            "status_code": 200,
            "content_length": 1366,
            "body": "<html><title>Burp Suite Professional</title>Failed to connect to takeoff.htb:443</html>",
        })
        real_resp = json.dumps({
            "url": "http://takeoff.htb",
            "input": "http://takeoff.htb",
            "title": "Takeoff",
            "status_code": 200,
            "content_length": 4200,
            "webserver": "nginx",
        })
        raw_jsonl.write_text(burp_err + "\n" + real_resp + "\n", encoding="utf-8")

        with caplog.at_level(logging.WARNING):
            report = parse_and_deduplicate(raw_jsonl)

        assert report.total_scanned == 1
        assert len(report.groups) == 1
        assert report.groups[0].canonical.url == "http://takeoff.htb"
        assert any("Burp" in rec.message or "proxy" in rec.message.lower() for rec in caplog.records)


class TestNmapHardeningAndXmlRecovery:
    """Fix 5: Always include -Pn and recover/warn on partial or missing Nmap XML."""

    def test_build_command_enforces_pn(self, tmp_path):
        cfg = ProfileConfig(nmap=NmapConfig(extra_flags=["-n"]))
        cmd = PortscanModule(cfg).build_command("takeoff.htb", tmp_path / "nmap.xml")
        assert "-Pn" in cmd
        assert "-n" in cmd

    def test_parse_nmap_xml_recovers_unclosed_root_and_warns_on_empty(self, tmp_path, caplog):
        partial_xml = tmp_path / "partial_nmap.xml"
        partial_xml.write_text(
            '<?xml version="1.0"?>\n'
            '<nmaprun scanner="nmap">\n'
            '  <host><status state="up"/>\n'
            '    <address addr="10.129.250.248" addrtype="ipv4"/>\n'
            '    <hostnames><hostname name="takeoff.htb" type="user"/></hostnames>\n'
            '    <ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port></ports>\n'
            '  </host>\n',
            encoding="utf-8",
        )
        with caplog.at_level(logging.WARNING):
            rep = parse_nmap_xml(partial_xml, target="http://takeoff.htb")
        assert rep.total_open_ports == 1
        assert rep.ports[0].port == 80
        assert rep.web_urls == ["http://takeoff.htb"]

        empty_xml = tmp_path / "empty_nmap.xml"
        empty_xml.write_text("", encoding="utf-8")
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            rep_empty = parse_nmap_xml(empty_xml, target="http://takeoff.htb")
        assert rep_empty.total_open_ports == 0
        assert any("rỗng" in rec.message for rec in caplog.records)


class TestProxyCookieWarningDeduplication:
    """Fix 6: webrecon scan prints Burp Proxy cookie warning only once."""

    def test_orchestrator_suppresses_nested_proxy_cookie_warnings(self, tmp_path):
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text(
            f"output:\n  base_dir: {tmp_path}\ngeneral:\n  threads: 5\n",
            encoding="utf-8",
        )
        warnings_printed = []

        def fake_fp(**kwargs):
            cli._warn_proxy_cookie_if_needed(kwargs.get("proxy"), {})

        def fake_dir(**kwargs):
            cli._warn_proxy_cookie_if_needed(kwargs.get("proxy"), {})

        def fake_crawl(**kwargs):
            cli._warn_proxy_cookie_if_needed(kwargs.get("proxy"), {})

        def fake_js(**kwargs):
            cli._warn_proxy_cookie_if_needed(kwargs.get("proxy"), {})

        orch = PipelineOrchestrator(
            target="http://takeoff.htb",
            config_file=cfg_file,
            proxy="http://127.0.0.1:8080",
            steps={
                "nmap": lambda **kw: NmapReport(target="http://takeoff.htb"),
                "fingerprint": fake_fp,
                "http_checks": lambda **kw: None,
                "vhost": lambda **kw: None,
                "dir": fake_dir,
                "crawl": fake_crawl,
                "js_analyze": fake_js,
                "vuln": lambda **kw: None,
            },
        )

        def capture_print(*args, **kwargs):
            msg = " ".join(str(a) for a in args)
            if "Lưu ý Burp Proxy" in msg:
                warnings_printed.append(msg)

        with patch("recon.core.orchestrator.check_proxy_reachable", return_value=None), \
             patch.object(cli.console, "print", side_effect=capture_print), \
             patch("recon.core.orchestrator.console.print", side_effect=capture_print):
            orch.run()

        assert len(warnings_printed) == 1

        # Outside orchestrator context, standalone warning still fires once
        cli._warn_proxy_cookie_if_needed("http://127.0.0.1:8080", {})
        # Capture via patch on cli.console.print to verify restored state
        standalone_msgs = []
        with patch.object(cli.console, "print", side_effect=lambda *a, **kw: standalone_msgs.append(str(a))):
            cli._warn_proxy_cookie_if_needed("http://127.0.0.1:8080", {})
        assert len(standalone_msgs) == 1
