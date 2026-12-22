"""Unit tests covering 6 real-world HTB fixes (FreePBX / connected.htb & takeoff.htb)."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import typer
from typer.testing import CliRunner

from recon import cli
from recon.config import CVELookupConfig, CrawlConfig, GeneralConfig, ProfileConfig, VulnConfig
from recon.core.hosts import (
    _extract_domain_from_cert_dict,
    _is_valid_discovered_domain,
    discover_domain_from_ip,
)
from recon.core.orchestrator import PipelineOrchestrator
from recon.core.target import sanitize_target, setup_target_workspace
from recon.core.tech_detector import TechDetector, detect_technologies
from recon.modules.crawl import AUTH_LOGOUT_EXCLUDE_REGEX, CrawlModule
from recon.modules.cve_lookup import CVELookupModule
from recon.modules.vuln import VulnModule
from recon.parsers.cve import extract_components_from_workspace
from recon.parsers.dedup import DedupReport, FingerprintItem, DedupGroup
from recon.parsers.portscan import NmapReport, PortItem
from recon.reporting.generator import ReportGenerator


# ==============================================================================
# Fix 1: Auto-discover domain from HTTP Location redirect & TLS cert
# ==============================================================================


class TestAutoDomainDiscovery:
    def test_valid_domain_filter_rejects_ip_and_localhost(self):
        assert _is_valid_discovered_domain("connected.htb") is True
        assert _is_valid_discovered_domain("sub.connected.local") is True
        assert _is_valid_discovered_domain("10.129.245.100") is False
        assert _is_valid_discovered_domain("localhost") is False
        assert _is_valid_discovered_domain("app.localhost") is False
        assert _is_valid_discovered_domain("intranet") is False
        assert _is_valid_discovered_domain("*.htb") is False

    def test_discover_domain_from_http_redirect_location(self):
        mock_resp = MagicMock()
        mock_resp.status = 302
        mock_resp.getheader.return_value = "http://connected.htb/login"

        mock_conn = MagicMock()
        mock_conn.getresponse.return_value = mock_resp

        with patch("http.client.HTTPConnection", return_value=mock_conn):
            found = discover_domain_from_ip("10.129.245.100", ["http://10.129.245.100"])

        assert found == "connected.htb"

    def test_discover_domain_from_https_tls_cert_san_and_cn(self):
        cert_san = {
            "subjectAltName": (("DNS", "localhost"), ("DNS", "freepbx.connected.htb")),
            "subject": ((("commonName", "10.129.245.100"),),),
        }
        assert _extract_domain_from_cert_dict(cert_san) == "freepbx.connected.htb"

        cert_cn_only = {
            "subjectAltName": (),
            "subject": ((("commonName", "connected.htb"),),),
        }
        assert _extract_domain_from_cert_dict(cert_cn_only) == "connected.htb"

        with patch("recon.core.hosts._extract_domain_from_http_redirect", return_value=None), \
             patch("recon.core.hosts._extract_domain_from_tls_cert", return_value="connected.htb") as mk_tls:
            found = discover_domain_from_ip("10.129.245.100", ["https://10.129.245.100"])

        assert found == "connected.htb"
        mk_tls.assert_called_once_with("10.129.245.100", 443, timeout=3.0)

    def test_orchestrator_auto_discovers_domain_updates_hosts_and_rewrites_queue(self, tmp_path):
        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n", encoding="utf-8")

        seen_fp_targets = []
        seen_vhost_domains = []

        steps = {
            "nmap": lambda **kw: NmapReport(
                target="10.129.245.100",
                ip="10.129.245.100",
                ports=[PortItem(port=80, service="http")],
                web_ports=[80],
                web_urls=["http://10.129.245.100"],
            ),
            "fingerprint": lambda **kw: seen_fp_targets.append(kw["target"]),
            "http_checks": lambda **kw: None,
            "vhost": lambda **kw: seen_vhost_domains.append(kw.get("domain")),
            "dir": lambda **kw: None,
            "crawl": lambda **kw: None,
            "js_analyze": lambda **kw: None,
            "vuln": lambda **kw: None,
        }

        with patch("recon.core.orchestrator.discover_domain_from_ip", return_value="connected.htb"), \
             patch("recon.core.orchestrator.check_host_entry", return_value=False), \
             patch("recon.core.orchestrator.add_host_entry", return_value=True) as mk_add_host, \
             patch("recon.core.orchestrator.socket.gethostbyname", return_value="10.129.245.100"):
            orch = PipelineOrchestrator(
                target="10.129.245.100",
                domain=None,
                update_hosts=True,
                config_file=cfg,
                steps=steps,
            )
            res = orch.run()

        assert orch.domain == "connected.htb"
        mk_add_host.assert_called_once_with(domain="connected.htb", ip="10.129.245.100")
        assert seen_fp_targets == ["http://connected.htb"]
        assert seen_vhost_domains == ["connected.htb"]
        assert res["scanned_targets"] == ["http://connected.htb"]


# ==============================================================================
# Fix 2: Skip Steps 2-7a when Step 1 (Fingerprint) finds 0 live endpoints
# ==============================================================================


class TestDeadTargetShortCircuit:
    def test_orchestrator_skips_steps_2_to_7_when_fingerprint_has_zero_endpoints(self, tmp_path):
        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n", encoding="utf-8")

        executed = []

        def fake_fp(**kw):
            executed.append(("fingerprint", kw["target"]))
            ws = setup_target_workspace(out_dir, kw["target"])
            if kw["target"].startswith("http://"):
                # Dead target: 0 live endpoints
                ReportGenerator(ws).save_module_data("fingerprint", DedupReport(total_scanned=0, unique_count=0, groups=[]))
            else:
                # Alive target: 1 live endpoint
                item = FingerprintItem(url=kw["target"], status_code=200, title="FreePBX Administration")
                ReportGenerator(ws).save_module_data(
                    "fingerprint",
                    DedupReport(total_scanned=1, unique_count=1, groups=[DedupGroup(canonical=item)]),
                )

        steps = {
            "nmap": lambda **kw: NmapReport(
                target="connected.htb",
                web_ports=[80, 443],
                web_urls=["http://connected.htb", "https://connected.htb"],
            ),
            "fingerprint": fake_fp,
            "http_checks": lambda **kw: executed.append(("http_checks", kw["target"])),
            "vhost": lambda **kw: executed.append(("vhost", kw["target"])),
            "dir": lambda **kw: executed.append(("dir", kw["target"])),
            "crawl": lambda **kw: executed.append(("crawl", kw["target"])),
            "js_analyze": lambda **kw: executed.append(("js_analyze", kw["target"])),
            "vuln": lambda **kw: executed.append(("vuln", kw["target"])),
        }

        orch = PipelineOrchestrator(target="connected.htb", config_file=cfg, steps=steps)
        res = orch.run()

        assert res["skipped_dead_targets"] == ["http://connected.htb"]
        # Dead HTTP target must only run fingerprint and skip Steps 2-7a
        http_steps = [step for step, tgt in executed if tgt == "http://connected.htb"]
        assert http_steps == ["fingerprint"]
        # Alive HTTPS target must still run full Steps 1-7
        https_steps = [step for step, tgt in executed if tgt == "https://connected.htb"]
        assert https_steps == ["fingerprint", "http_checks", "vhost", "dir", "crawl", "js_analyze", "vuln"]


# ==============================================================================
# Fix 3: Workspace normalization (strip path & separate http_80 / https_443)
# ==============================================================================


class TestWorkspaceNormalization:
    def test_sanitize_target_strips_path_and_supports_scheme_port(self):
        assert sanitize_target("http://10.129.250.248/dashboard") == "10.129.250.248"
        assert sanitize_target("http://10.129.250.248:8080/api/v1?x=1") == "10.129.250.248_8080"
        assert sanitize_target("http://10.129.245.100", include_scheme_port=True) == "10.129.245.100_http_80"
        assert sanitize_target("https://10.129.245.100", include_scheme_port=True) == "10.129.245.100_https_443"

    def test_orchestrator_separates_http_80_and_https_443_workspaces(self, tmp_path):
        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n", encoding="utf-8")

        created_ws_names = []

        def fake_fp(**kw):
            ws = setup_target_workspace(out_dir, kw["target"])
            created_ws_names.append(ws.sanitized_name)

        steps = {
            "nmap": lambda **kw: NmapReport(
                target="10.129.245.100",
                web_ports=[80, 443],
                web_urls=["http://10.129.245.100", "https://10.129.245.100"],
            ),
            "fingerprint": fake_fp,
            "http_checks": lambda **kw: None,
            "vhost": lambda **kw: None,
            "dir": lambda **kw: None,
            "crawl": lambda **kw: None,
            "js_analyze": lambda **kw: None,
            "vuln": lambda **kw: None,
        }

        with patch("recon.core.orchestrator.discover_domain_from_ip", return_value=None):
            orch = PipelineOrchestrator(target="10.129.245.100", config_file=cfg, steps=steps)
            orch.run()

        assert created_ws_names == ["10.129.245.100_http_80", "10.129.245.100_https_443"]
        assert (out_dir / "10.129.245.100_http_80" / "nmap.json").is_file()
        assert (out_dir / "10.129.245.100_https_443" / "nmap.json").is_file()


# ==============================================================================
# Fix 4: Local SearchSploit False Positive Filtering
# ==============================================================================


class TestSearchSploitFalsePositiveFilter:
    @patch("shutil.which", return_value="/usr/bin/searchsploit")
    @patch("subprocess.run")
    def test_php_filters_out_webapps_and_cms_false_positives(self, mock_run, _mock_which):
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({
            "RESULTS_EXPLOIT": [
                {"EDB-ID": "1001", "Title": "Drupal 7.x (PHP) - Remote Code Execution", "Path": "php/webapps/1001.py"},
                {"EDB-ID": "1002", "Title": "cPanel 11.x PHP - Privilege Escalation", "Path": "php/local/1002.txt"},
                {"EDB-ID": "1003", "Title": "Concrete5 8.5 - PHP File Upload", "Path": "php/webapps/1003.txt"},
                {"EDB-ID": "1004", "Title": "Axigen Mail Server - PHP Injection", "Path": "php/remote/1004.txt"},
                {"EDB-ID": "1005", "Title": "PHP 7.4.16 - Buffer Overflow", "Path": "php/remote/1005.c", "Codes": "CVE-2021-21703"},
            ]
        })
        mock_run.return_value = mock_proc

        mod = CVELookupModule(ProfileConfig(cve=CVELookupConfig(enabled=True)))
        items = mod.query_searchsploit_component("PHP", "7.4.16")

        cmd_called = mock_run.call_args[0][0]
        assert "--exclude=/webapps/" in cmd_called
        assert [i.exploits[0].edb_id for i in items] == ["1005"]
        assert items[0].cve_id == "CVE-2021-21703"

    @patch("shutil.which", return_value="/usr/bin/searchsploit")
    @patch("subprocess.run")
    def test_apache_normalizes_query_and_filters_tomcat_cxf_openmeetings(self, mock_run, _mock_which):
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({
            "RESULTS_EXPLOIT": [
                {"EDB-ID": "2001", "Title": "Apache Tomcat 9.0 - Ghostcat", "Path": "java/remote/2001.py"},
                {"EDB-ID": "2002", "Title": "Apache CXF 2.4.6 - SSRF", "Path": "java/remote/2002.txt"},
                {"EDB-ID": "2003", "Title": "Apache OpenMeetings 2.4 - Auth Bypass", "Path": "java/webapps/2003.txt"},
                {"EDB-ID": "2004", "Title": "Apache HTTP Server 2.4.6 - Mod_Rewrite RCE", "Path": "linux/remote/2004.py"},
            ]
        })
        mock_run.return_value = mock_proc

        mod = CVELookupModule(ProfileConfig(cve=CVELookupConfig(enabled=True)))
        items = mod.query_searchsploit_component("Apache", "2.4.6")

        cmd_called = mock_run.call_args[0][0]
        assert "Apache HTTP Server" in cmd_called
        assert "--exclude=/webapps/" in cmd_called
        assert [i.exploits[0].edb_id for i in items] == ["2004"]


# ==============================================================================
# Fix 5: HTB App Signatures (FreePBX from Title & JS) -> Smart Tags & SearchSploit
# ==============================================================================


class TestHTBAppSignatures:
    def test_tech_detector_detects_freepbx_from_title_and_js_version(self):
        techs_title = detect_technologies(title="FreePBX Administration")
        assert "FreePBX" in techs_title

        techs_js = detect_technologies(
            title="FreePBX Administration",
            urls=["https://connected.htb/admin/assets/js/FreePBX.js?load_version=16.0.40.7"],
        )
        assert "FreePBX 16.0.40.7" in techs_js

    def test_vuln_smart_tags_and_cve_extract_pick_up_freepbx(self, tmp_path):
        ws = setup_target_workspace(tmp_path, "https://connected.htb")
        (ws.target_dir / "fingerprint.json").write_text(
            json.dumps({
                "all_technologies": ["Apache", "PHP", "FreePBX"],
                "groups": [
                    {"canonical": {"url": "https://connected.htb", "title": "FreePBX Administration", "tech": ["Apache", "PHP"]}}
                ],
            }),
            encoding="utf-8",
        )
        (ws.target_dir / "crawl.json").write_text(
            json.dumps({
                "javascript_files": [
                    {"url": "https://connected.htb/admin/assets/js/FreePBX.js?load_version=16.0.40.7", "path": "/admin/assets/js/FreePBX.js"}
                ]
            }),
            encoding="utf-8",
        )

        mod = VulnModule(ProfileConfig(vuln=VulnConfig(base_tags=["misconfig"])))
        tags = mod.resolve_scan_tags(ws)
        assert "freepbx" in tags

        comps = extract_components_from_workspace(ws)
        pairs = {(c.component, c.version) for c in comps}
        assert ("FreePBX", "16.0.40.7") in pairs


# ==============================================================================
# Fix 6: Katana Logout Exclusion (-cos) & Ctrl+C Pipeline Hard Stop
# ==============================================================================


class TestKatanaLogoutExcludeAndCtrlCStop:
    def test_katana_adds_logout_exclude_only_when_authenticated(self):
        # Unauthenticated -> no -cos
        mod_anon = CrawlModule(ProfileConfig(general=GeneralConfig(custom_headers={"User-Agent": "Test"}), crawl=CrawlConfig()))
        cmd_anon = mod_anon.build_command("http://takeoff.htb", Path("/tmp/k.jsonl"))
        assert "-cos" not in cmd_anon

        # Cookie auth -> adds -cos logout|sign-out|signout|logoff
        mod_cookie = CrawlModule(
            ProfileConfig(general=GeneralConfig(custom_headers={"Cookie": "session=abc"}), crawl=CrawlConfig())
        )
        cmd_cookie = mod_cookie.build_command("http://takeoff.htb", Path("/tmp/k.jsonl"))
        assert "-cos" in cmd_cookie
        assert cmd_cookie[cmd_cookie.index("-cos") + 1] == AUTH_LOGOUT_EXCLUDE_REGEX

        # Authorization header -> also adds -cos
        mod_bearer = CrawlModule(
            ProfileConfig(general=GeneralConfig(custom_headers={"Authorization": "Bearer tok"}), crawl=CrawlConfig())
        )
        cmd_bearer = mod_bearer.build_command("http://takeoff.htb", Path("/tmp/k.jsonl"))
        assert "-cos" in cmd_bearer

    def test_keyboard_interrupt_and_exit_130_stop_pipeline_immediately(self, tmp_path):
        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n", encoding="utf-8")

        ran = []

        def interrupt_dir(**kw):
            ran.append("dir")
            raise KeyboardInterrupt()

        steps = {
            "nmap": lambda **kw: NmapReport(target="http://takeoff.htb", web_urls=["http://takeoff.htb"]),
            "fingerprint": lambda **kw: ran.append("fingerprint"),
            "http_checks": lambda **kw: ran.append("http_checks"),
            "vhost": lambda **kw: ran.append("vhost"),
            "dir": interrupt_dir,
            "crawl": lambda **kw: ran.append("crawl"),
            "js_analyze": lambda **kw: ran.append("js_analyze"),
            "vuln": lambda **kw: ran.append("vuln"),
        }

        orch = PipelineOrchestrator(target="http://takeoff.htb", config_file=cfg, steps=steps)
        with pytest.raises(KeyboardInterrupt):
            orch.run()

        # Steps after dir must NEVER run
        assert ran == ["fingerprint", "http_checks", "vhost", "dir"]

        # Same if subcommand raises typer.Exit(code=130)
        ran2 = []

        def exit130_dir(**kw):
            ran2.append("dir")
            raise typer.Exit(code=130)

        steps2 = dict(steps, fingerprint=lambda **kw: ran2.append("fingerprint"), http_checks=lambda **kw: None, vhost=lambda **kw: None, dir=exit130_dir, crawl=lambda **kw: ran2.append("crawl"))
        orch2 = PipelineOrchestrator(target="http://takeoff.htb", config_file=cfg, steps=steps2)
        with pytest.raises(KeyboardInterrupt):
            orch2.run()
        assert ran2 == ["fingerprint", "dir"]

        # CLI cmd_scan catches KeyboardInterrupt and exits with code 130
        runner = CliRunner()
        with patch("recon.core.orchestrator.PipelineOrchestrator.run", side_effect=KeyboardInterrupt()):
            res = runner.invoke(cli.app, ["scan", "-u", "http://takeoff.htb", "-c", str(cfg)])
        assert res.exit_code == 130


# ==============================================================================
# Round 2 Fixes (connected.htb): Scheme Dedup, sudo -n & DNS Fallback, OpenSSL FP, JS Garbage URLs
# ==============================================================================


class TestSameHostSchemeDedup:
    def test_skips_duplicate_https_when_same_status_title_and_length(self, tmp_path):
        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n", encoding="utf-8")

        executed = []

        def fake_fp(**kw):
            executed.append(("fingerprint", kw["target"]))
            ws = setup_target_workspace(out_dir, kw["target"])
            length = 10430 if kw["target"].startswith("http://") else 10450  # < 5% diff
            item = FingerprintItem(
                url=kw["target"],
                status_code=200,
                title="FreePBX Administration",
                content_length=length,
            )
            ReportGenerator(ws).save_module_data(
                "fingerprint",
                DedupReport(total_scanned=1, unique_count=1, groups=[DedupGroup(canonical=item)]),
            )

        steps = {
            "nmap": lambda **kw: NmapReport(
                target="connected.htb",
                web_ports=[80, 443],
                web_urls=["http://connected.htb", "https://connected.htb"],
            ),
            "fingerprint": fake_fp,
            "http_checks": lambda **kw: executed.append(("http_checks", kw["target"])),
            "vhost": lambda **kw: executed.append(("vhost", kw["target"])),
            "dir": lambda **kw: executed.append(("dir", kw["target"])),
            "crawl": lambda **kw: executed.append(("crawl", kw["target"])),
            "js_analyze": lambda **kw: executed.append(("js_analyze", kw["target"])),
            "vuln": lambda **kw: executed.append(("vuln", kw["target"])),
        }

        orch = PipelineOrchestrator(target="connected.htb", config_file=cfg, steps=steps)
        res = orch.run()

        assert res["skipped_duplicate_schemes"] == ["https://connected.htb"]
        assert [s for s, t in executed if t == "http://connected.htb"] == [
            "fingerprint", "http_checks", "vhost", "dir", "crawl", "js_analyze", "vuln"
        ]
        assert [s for s, t in executed if t == "https://connected.htb"] == ["fingerprint"]

    def test_scans_both_schemes_when_title_or_length_differs_or_no_dedup_flag_set(self, tmp_path):
        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n", encoding="utf-8")

        executed = []

        def fake_fp_diff(**kw):
            executed.append(("fingerprint", kw["target"]))
            ws = setup_target_workspace(out_dir, kw["target"])
            title = "Public Portal" if kw["target"].startswith("http://") else "Admin Console"
            length = 2000 if kw["target"].startswith("http://") else 8000
            item = FingerprintItem(url=kw["target"], status_code=200, title=title, content_length=length)
            ReportGenerator(ws).save_module_data(
                "fingerprint",
                DedupReport(total_scanned=1, unique_count=1, groups=[DedupGroup(canonical=item)]),
            )

        steps = {
            "nmap": lambda **kw: NmapReport(
                target="connected.htb",
                web_ports=[80, 443],
                web_urls=["http://connected.htb", "https://connected.htb"],
            ),
            "fingerprint": fake_fp_diff,
            "http_checks": lambda **kw: executed.append(("http_checks", kw["target"])),
            "vhost": lambda **kw: None,
            "dir": lambda **kw: None,
            "crawl": lambda **kw: None,
            "js_analyze": lambda **kw: None,
            "vuln": lambda **kw: None,
        }

        orch = PipelineOrchestrator(target="connected.htb", config_file=cfg, steps=steps)
        res = orch.run()
        assert res["skipped_duplicate_schemes"] == []
        assert ("http_checks", "http://connected.htb") in executed
        assert ("http_checks", "https://connected.htb") in executed


class TestSudoNonInteractiveAndDNSFallback:
    def test_add_host_entry_checks_sudo_n_true_and_skips_sudo_tee_on_failure(self):
        from recon.core.hosts import add_host_entry

        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            m = MagicMock()
            m.returncode = 1  # sudo -n true fails (password required)
            return m

        with patch("recon.core.hosts.check_host_entry", return_value=False), \
             patch("recon.core.hosts.os.access", return_value=False), \
             patch("recon.core.hosts.shutil.which", return_value="/usr/bin/sudo"), \
             patch("recon.core.hosts.subprocess.run", side_effect=fake_run):
            ok = add_host_entry("connected.htb", "10.129.245.100", hosts_path=Path("/etc/hosts"))

        assert ok is False
        assert calls == [["sudo", "-n", "true"]]

    def test_orchestrator_keeps_raw_ip_in_queue_when_discovered_domain_unresolvable(self, tmp_path):
        import socket as _sock

        out_dir = tmp_path / "output"
        cfg = tmp_path / "config.yaml"
        cfg.write_text(f"general:\n  threads: 10\noutput:\n  base_dir: '{out_dir}'\n", encoding="utf-8")

        seen_fp_targets = []
        steps = {
            "nmap": lambda **kw: NmapReport(
                target="10.129.245.100",
                ip="10.129.245.100",
                web_ports=[80],
                web_urls=["http://10.129.245.100"],
            ),
            "fingerprint": lambda **kw: seen_fp_targets.append(kw["target"]),
            "http_checks": lambda **kw: None,
            "vhost": lambda **kw: None,
            "dir": lambda **kw: None,
            "crawl": lambda **kw: None,
            "js_analyze": lambda **kw: None,
            "vuln": lambda **kw: None,
        }

        with patch("recon.core.orchestrator.discover_domain_from_ip", return_value="connected.htb"), \
             patch("recon.core.orchestrator.check_host_entry", return_value=False), \
             patch("recon.core.orchestrator.socket.gethostbyname", side_effect=_sock.gaierror("not found")):
            orch = PipelineOrchestrator(
                target="10.129.245.100",
                domain=None,
                update_hosts=False,
                config_file=cfg,
                steps=steps,
            )
            res = orch.run()

        assert seen_fp_targets == ["http://10.129.245.100"]
        assert res["scanned_targets"] == ["http://10.129.245.100"]


class TestOpenSSLFilterAndJSGarbageURLFilter:
    @patch("shutil.which", return_value="/usr/bin/searchsploit")
    @patch("subprocess.run")
    def test_openssl_filters_mod_ssl_and_php_extension(self, mock_run, _mock_which):
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({
            "RESULTS_EXPLOIT": [
                {"EDB-ID": "3001", "Title": "Apache mod_ssl < 2.8.7 OpenSSL - 'OpenFuck.c'", "Path": "unix/remote/3001.c"},
                {"EDB-ID": "3002", "Title": "PHP < 5.3.6 'OpenSSL' Extension - Denial of Service", "Path": "php/dos/3002.php"},
                {"EDB-ID": "3003", "Title": "OpenSSL 1.0.2k - Memory Corruption", "Path": "linux/remote/3003.py", "Codes": "CVE-2017-3735"},
            ]
        })
        mock_run.return_value = mock_proc

        mod = CVELookupModule(ProfileConfig(cve=CVELookupConfig(enabled=True)))
        items = mod.query_searchsploit_component("OpenSSL", "1.0.2k")

        assert [i.exploits[0].edb_id for i in items] == ["3003"]
        assert items[0].cve_id == "CVE-2017-3735"

    def test_garbage_js_urls_filtered_in_crawl_and_js_analysis(self, tmp_path):
        from recon.core.extractor import is_garbage_js_url
        from recon.modules.js_analysis import JSAnalysisModule
        from recon.parsers.crawl import parse_crawl_output

        assert is_garbage_js_url('/admin/assets/js/%5C%22%22+urlStr+%22%5C%22') is True
        assert is_garbage_js_url("/<window.location.host>") is True
        assert is_garbage_js_url("/<window.location.host>", allow_simple_placeholders=True) is True
        assert is_garbage_js_url("/api/this.endpoint") is True
        assert is_garbage_js_url("/tickets/<id>/notes", allow_simple_placeholders=True) is False
        assert is_garbage_js_url("/admin/config.php") is False

        # Verify parse_crawl_output drops garbage URLs from katana JSONL
        raw_crawl = tmp_path / "katana.jsonl"
        raw_crawl.write_text(
            "\n".join([
                json.dumps({"request": {"endpoint": "https://connected.htb/admin/assets/js/%5C%22%22+urlStr+%22%5C%22", "method": "GET"}}),
                json.dumps({"request": {"endpoint": "https://connected.htb/<window.location.host>", "method": "GET"}}),
                json.dumps({"request": {"endpoint": "https://connected.htb/admin/config.php", "method": "GET"}}),
            ]) + "\n",
            encoding="utf-8",
        )
        rep = parse_crawl_output(raw_crawl, "https://connected.htb")
        all_paths = [i.path for i in (rep.api_endpoints + rep.standard_urls + rep.javascript_files)]
        assert "/admin/config.php" in all_paths
        assert not any("urlStr" in p or "window.location" in p for p in all_paths)

        # Verify JSAnalysisModule drops garbage routes from JS content
        js_mod = JSAnalysisModule(ProfileConfig())
        js_code = (
            'fetch("/admin/assets/js/%5C%22%22+urlStr+%22%5C%22");\n'
            'fetch(`/${window.location.host}`);\n'
            'fetch("/api/v1/extensions");\n'
        )
        eps, _, _, _ = js_mod.analyze_content(js_code, source_url="https://connected.htb/app.js")
        ep_paths = [e.path for e in eps]
        assert "/api/v1/extensions" in ep_paths
        assert not any("urlStr" in p or "window.location" in p for p in ep_paths)
