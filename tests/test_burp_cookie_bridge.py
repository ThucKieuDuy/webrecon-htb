"""Unit tests for Burp Cookie Bridge client, auth priority rules, and CLI/Orchestrator integration."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from recon import cli
from recon.config import DirectoryConfig, GeneralConfig, ProfileConfig, load_config
from recon.core.burp_bridge import (
    BurpSession,
    extract_hostname,
    fetch_session_from_burp,
    has_explicit_auth,
)
from recon.core.orchestrator import PipelineOrchestrator
from recon.core.runner import RunnerResult
from recon.parsers.portscan import NmapReport


class TestBurpBridgeHostnameAndClient:
    """Verify hostname extraction and fail-safe HTTP client behavior."""

    def test_extract_hostname_strips_scheme_port_and_path(self):
        assert extract_hostname("http://takeoff.htb:8080/dashboard") == "takeoff.htb"
        assert extract_hostname("https://APP.HTB/login?next=/profile") == "app.htb"
        assert extract_hostname("10.129.250.248:8000/api") == "10.129.250.248"
        assert extract_hostname("takeoff.htb") == "takeoff.htb"
        assert extract_hostname("") == ""

    def test_fetch_session_from_burp_success_not_found_and_unreachable(self):
        captured_paths = []
        response_map = {
            "takeoff.htb": {
                "host": "takeoff.htb",
                "found": True,
                "cookie": "session=abc123; csrf=xyz",
                "authorization": "Bearer jwt-token-1",
                "cookie_names": ["session", "csrf"],
                "source": "set-cookie+cookie_jar+authorization",
            },
            "unknown.htb": {
                "host": "unknown.htb",
                "found": False,
                "cookie": "",
                "authorization": "",
                "cookie_names": [],
                "source": "",
            },
        }

        class _BridgeHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                captured_paths.append(self.path)
                host = self.path.split("host=")[-1] if "host=" in self.path else ""
                payload = response_map.get(host, {"host": host, "found": False, "cookie": "", "authorization": ""})
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _BridgeHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            bridge_url = f"http://127.0.0.1:{port}"
            sess = fetch_session_from_burp("http://takeoff.htb:8080/dashboard", bridge_url=bridge_url, timeout=1.0)
            assert sess is not None
            assert sess.host == "takeoff.htb"
            assert sess.cookie == "session=abc123; csrf=xyz"
            assert sess.authorization == "Bearer jwt-token-1"
            assert sess.cookie_names == ["session", "csrf"]
            assert captured_paths[-1] == "/session?host=takeoff.htb"

            missing = fetch_session_from_burp("http://unknown.htb/login", bridge_url=bridge_url, timeout=1.0)
            assert missing is None
        finally:
            server.shutdown()
            server.server_close()

        # Closed port / unreachable bridge must fail-safe to None without raising
        unreachable = fetch_session_from_burp("http://takeoff.htb", bridge_url=f"http://127.0.0.1:{port}", timeout=0.3)
        assert unreachable is None

    def test_fetch_session_handles_timeout_gracefully(self):
        with patch("urllib.request.OpenerDirector.open", side_effect=TimeoutError("timed out")):
            assert fetch_session_from_burp("http://takeoff.htb", timeout=0.1) is None


class TestBurpBridgeAuthPriorityAndIntegration:
    """Verify precedence rules, --no-burp-cookie, warning suppression, and propagation."""

    def _write_cfg(self, tmp_path: Path) -> Path:
        wl = tmp_path / "wl.txt"
        wl.write_text("admin\n", encoding="utf-8")
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text(
            f"""
output:
  base_dir: {tmp_path}
general:
  threads: 5
  burp_bridge_url: "http://127.0.0.1:8899"
  auto_burp_cookie: true
vhost:
  wordlist: "{wl}"
directory:
  tool: "feroxbuster"
  wordlist: "{wl}"
""",
            encoding="utf-8",
        )
        return cfg_file

    def test_explicit_cookie_wins_and_skips_burp_bridge(self, tmp_path):
        cfg_file = self._write_cfg(tmp_path)
        seen_headers = {}

        def fake_fp(**kwargs):
            seen_headers["fp"] = kwargs.get("headers")

        orch = PipelineOrchestrator(
            target="http://takeoff.htb",
            config_file=cfg_file,
            cookie="session=manual_override",
            steps={
                "nmap": lambda **kw: NmapReport(target="http://takeoff.htb"),
                "fingerprint": fake_fp,
                "http_checks": lambda **kw: None,
                "vhost": lambda **kw: None,
                "dir": lambda **kw: None,
                "crawl": lambda **kw: None,
                "js_analyze": lambda **kw: None,
                "vuln": lambda **kw: None,
            },
        )
        with patch("recon.core.orchestrator.fetch_session_for_target") as mk_bridge:
            orch.run()
        mk_bridge.assert_not_called()
        assert "Cookie: session=manual_override" in (seen_headers["fp"] or [])

    def test_no_burp_cookie_flag_skips_bridge(self, tmp_path):
        cfg_file = self._write_cfg(tmp_path)
        orch = PipelineOrchestrator(
            target="http://takeoff.htb",
            config_file=cfg_file,
            auto_burp_cookie=False,
            steps={
                "nmap": lambda **kw: NmapReport(target="http://takeoff.htb"),
                "fingerprint": lambda **kw: None,
                "http_checks": lambda **kw: None,
                "vhost": lambda **kw: None,
                "dir": lambda **kw: None,
                "crawl": lambda **kw: None,
                "js_analyze": lambda **kw: None,
                "vuln": lambda **kw: None,
            },
        )
        with patch("recon.core.orchestrator.fetch_session_for_target") as mk_bridge:
            orch.run()
        mk_bridge.assert_not_called()
        assert orch.headers is None

    def test_orchestrator_auto_fetches_cookie_silences_proxy_warning_and_propagates(self, tmp_path):
        cfg_file = self._write_cfg(tmp_path)
        captured_headers = {}
        printed = []

        def fake_crawl(**kwargs):
            captured_headers["crawl"] = kwargs.get("headers")

        def fake_js(**kwargs):
            captured_headers["js"] = kwargs.get("headers")

        orch = PipelineOrchestrator(
            target="http://takeoff.htb:8080/dashboard",
            config_file=cfg_file,
            proxy="http://127.0.0.1:8080",
            steps={
                "nmap": lambda **kw: NmapReport(target="http://takeoff.htb:8080/dashboard"),
                "fingerprint": lambda **kw: None,
                "http_checks": lambda **kw: None,
                "vhost": lambda **kw: None,
                "dir": lambda **kw: None,
                "crawl": fake_crawl,
                "js_analyze": fake_js,
                "vuln": lambda **kw: None,
            },
        )
        fake_session = BurpSession(
            host="takeoff.htb",
            found=True,
            cookie="session=burp_fresh_999",
            authorization="Bearer tok_abc",
            cookie_names=["session"],
            source="set-cookie+authorization",
        )

        with patch("recon.core.orchestrator.check_proxy_reachable", return_value=None), \
             patch("recon.core.orchestrator.fetch_session_for_target", return_value=fake_session) as mk_bridge, \
             patch("recon.core.orchestrator.console.print", side_effect=lambda *a, **kw: printed.append(str(a[0]) if a else "")):
            orch.run()

        mk_bridge.assert_called_once()
        assert "Cookie: session=burp_fresh_999" in (captured_headers["crawl"] or [])
        assert "Authorization: Bearer tok_abc" in (captured_headers["js"] or [])

        bridge_msgs = [m for m in printed if "Đã tự động lấy" in m and "takeoff.htb" in m]
        assert len(bridge_msgs) == 1
        # Proxy cookie warning must NOT appear once Burp Bridge supplied credentials
        assert not any("Lưu ý Burp Proxy" in m for m in printed)

    def test_subcommand_auto_fetches_cookie_into_module_when_missing(self, tmp_path):
        from typer.testing import CliRunner

        cfg_file = self._write_cfg(tmp_path)
        fake_session = BurpSession(
            host="takeoff.htb",
            found=True,
            cookie="session=sub_cookie_1",
            cookie_names=["session"],
            source="cookie_jar",
        )
        captured_cmd = {}

        def fake_run(cmd, timeout=None, verbose=False, cwd=None):
            captured_cmd["cmd"] = cmd
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("", encoding="utf-8")
            return RunnerResult(command=cmd, returncode=0, stdout="", stderr="", duration_seconds=0.1)

        runner = CliRunner()
        with patch("recon.cli.fetch_session_for_target", return_value=fake_session) as mk_bridge, \
             patch("recon.modules.directory.CommandRunner.run", side_effect=fake_run):
            res = runner.invoke(
                cli.app,
                ["dir", "-u", "http://takeoff.htb", "-c", str(cfg_file)],
            )

        assert res.exit_code == 0, res.output
        mk_bridge.assert_called_once()
        assert "Cookie:session=sub_cookie_1" in captured_cmd["cmd"]
        assert has_explicit_auth(headers_dict={"Cookie": "x"}) is True

        # Passing --no-burp-cookie skips querying Burp Bridge on subcommand
        with patch("recon.cli.fetch_session_for_target", return_value=fake_session) as mk_no_bridge, \
             patch("recon.modules.directory.CommandRunner.run", side_effect=fake_run):
            res2 = runner.invoke(
                cli.app,
                ["dir", "-u", "http://takeoff.htb", "-c", str(cfg_file), "--no-burp-cookie"],
            )
        assert res2.exit_code == 0, res2.output
        mk_no_bridge.assert_not_called()

    def test_config_yaml_loads_burp_bridge_defaults(self):
        cfg = load_config(Path("config.yaml"))
        assert cfg.general.burp_bridge_url == "http://127.0.0.1:8899"
        assert cfg.general.auto_burp_cookie is True
