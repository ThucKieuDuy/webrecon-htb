"""Unit tests for Lab Fixes (IP vhost skip, DNS redirect handling, per-module timeout) and Nmap Module."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from recon.config import AppConfig, load_config
from recon.core.target import setup_target_workspace
from recon.modules.vhost import VhostModule, VhostTargetIsIPError, is_ip_address, resolve_domain_and_target
from recon.parsers.dedup import parse_and_deduplicate, is_domain_resolvable
from recon.parsers.portscan import parse_nmap_xml, PortItem, NmapReport
from recon.modules.portscan import PortscanModule, extract_host_from_target
from recon.reporting.generator import ReportGenerator


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -p 80,443,8080,22 -sV -oX nmap.xml 10.129.71.113" start="1710000000" version="7.94">
<scaninfo type="syn" protocol="tcp" numservices="4" services="22,80,443,8080"/>
<host starttime="1710000001" endtime="1710000010">
  <status state="up" reason="echo-reply" reason_ttl="63"/>
  <address addr="10.129.71.113" addrtype="ipv4"/>
  <hostnames>
    <hostname name="board.htb" type="PTR"/>
  </hostnames>
  <ports>
    <port protocol="tcp" portid="22">
      <state state="open" reason="syn-ack" reason_ttl="63"/>
      <service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.5" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10">
        <cpe>cpe:/a:openbsd:openssh:8.2p1</cpe>
        <cpe>cpe:/o:canonical:ubuntu_linux</cpe>
      </service>
    </port>
    <port protocol="tcp" portid="80">
      <state state="open" reason="syn-ack" reason_ttl="63"/>
      <service name="http" product="Apache httpd" version="2.4.41" extrainfo="(Ubuntu)" method="probed" conf="10">
        <cpe>cpe:/a:apache:http_server:2.4.41</cpe>
      </service>
    </port>
    <port protocol="tcp" portid="443">
      <state state="closed" reason="reset" reason_ttl="63"/>
      <service name="https" method="table" conf="3"/>
    </port>
    <port protocol="tcp" portid="8080">
      <state state="open" reason="syn-ack" reason_ttl="63"/>
      <service name="http-proxy" product="Werkzeug" version="2.0.2" extrainfo="Python 3.8.10" method="probed" conf="10"/>
    </port>
  </ports>
</host>
</nmaprun>
"""


SAMPLE_HTTPX_REDIRECT_JSONL = """{"timestamp":"2026-11-19T20:00:00Z","url":"http://10.129.71.113","input":"http://10.129.71.113","location":"http://board.htb/","status_code":301,"content_length":178,"host":"10.129.71.113","host_ip":"10.129.71.113"}
{"timestamp":"2026-11-19T20:00:01Z","url":"http://10.129.71.113:8080","input":"http://10.129.71.113:8080","status_code":200,"title":"API Portal","content_length":512,"tech":["Python","Werkzeug"],"host":"10.129.71.113","host_ip":"10.129.71.113"}
"""


class TestPhase6FixesAndNmap(unittest.TestCase):
    """Test suite for lab fixes and Nmap integration."""

    def test_ip_address_detection(self):
        """Test IPv4 and IPv6 detection using ipaddress library."""
        self.assertTrue(is_ip_address("10.129.71.113"))
        self.assertTrue(is_ip_address("127.0.0.1"))
        self.assertTrue(is_ip_address("192.168.1.1"))
        self.assertTrue(is_ip_address("::1"))
        self.assertFalse(is_ip_address("board.htb"))
        self.assertFalse(is_ip_address("sub.domain.target.com"))
        self.assertFalse(is_ip_address("not_an_ip"))

    def test_vhost_ip_without_domain_raises_error(self):
        """Ensure resolve_domain_and_target raises VhostTargetIsIPError when target is raw IP without domain."""
        with self.assertRaises(VhostTargetIsIPError):
            resolve_domain_and_target("http://10.129.71.113")

        with self.assertRaises(VhostTargetIsIPError):
            resolve_domain_and_target("192.168.1.50")

        # But if domain is explicitly passed, it succeeds
        target_url, domain, ip_or_host = resolve_domain_and_target("http://10.129.71.113", domain="board.htb")
        self.assertEqual(domain, "board.htb")
        self.assertEqual(ip_or_host, "10.129.71.113")

        # And if target is a hostname, it succeeds without explicit domain
        target_url, domain, ip_or_host = resolve_domain_and_target("http://board.htb")
        self.assertEqual(domain, "board.htb")

    def test_httpx_redirect_unresolved_host_detection(self):
        """Ensure 301 redirect to unresolvable domain is extracted and flagged for /etc/hosts."""
        with TemporaryDirectory() as tmp_dir:
            jsonl_file = Path(tmp_dir) / "httpx.jsonl"
            jsonl_file.write_text(SAMPLE_HTTPX_REDIRECT_JSONL, encoding="utf-8")

            # Mock DNS resolver so board.htb is unresolvable
            with patch("recon.parsers.dedup.is_domain_resolvable") as mock_dns:
                def fake_resolve(host):
                    if host == "board.htb":
                        return False
                    return True

                mock_dns.side_effect = fake_resolve
                report = parse_and_deduplicate(jsonl_file)

                self.assertEqual(len(report.unresolved_redirects), 1)
                unres = report.unresolved_redirects[0]
                self.assertEqual(unres.target_domain, "board.htb")
                self.assertEqual(unres.suggested_ip, "10.129.71.113")
                self.assertEqual(unres.status_code, 301)

    def test_nmap_xml_parser(self):
        """Test parsing nmap XML output extracting open ports, versions, and web URLs."""
        with TemporaryDirectory() as tmp_dir:
            xml_file = Path(tmp_dir) / "nmap.xml"
            xml_file.write_text(SAMPLE_NMAP_XML, encoding="utf-8")

            nmap_report = parse_nmap_xml(xml_file, target="10.129.71.113")

            self.assertEqual(nmap_report.target, "10.129.71.113")
            self.assertEqual(nmap_report.ip, "10.129.71.113")
            self.assertEqual(nmap_report.hostname, "board.htb")

            # Open ports should be 22, 80, 8080 (443 is closed)
            self.assertEqual(nmap_report.total_open_ports, 3)
            ports = [p.port for p in nmap_report.ports]
            self.assertEqual(ports, [22, 80, 8080])

            # Port 80 service banner
            p80 = next(p for p in nmap_report.ports if p.port == 80)
            self.assertEqual(p80.service, "http")
            self.assertIn("Apache httpd", p80.full_version)
            self.assertTrue(p80.is_web)

            # Web ports should be 80 and 8080
            self.assertEqual(nmap_report.web_ports, [80, 8080])
            self.assertIn("http://board.htb", nmap_report.web_urls)
            self.assertIn("http://board.htb:8080", nmap_report.web_urls)

    def test_nmap_command_builder(self):
        """Test Nmap command generation with config parameters."""
        cfg = load_config(Path("config.yaml"))
        profile = cfg.profiles["htb"]
        nmap_mod = PortscanModule(profile)

        cmd = nmap_mod.build_command("10.129.71.113", Path("/tmp/nmap.xml"))
        self.assertIn("nmap", cmd)
        self.assertIn("-sV", cmd)
        self.assertIn("-T4", cmd)
        self.assertIn("-oX", cmd)
        self.assertIn("10.129.71.113", cmd)

    def test_host_extraction_from_target(self):
        """Test extracting bare host/IP from target strings."""
        self.assertEqual(extract_host_from_target("http://10.129.71.113:8080/path"), "10.129.71.113")
        self.assertEqual(extract_host_from_target("https://board.htb/login"), "board.htb")
        self.assertEqual(extract_host_from_target("10.129.71.113"), "10.129.71.113")

    def test_report_generator_with_nmap(self):
        """Test cumulative Markdown reporting includes Nmap open ports section."""
        with TemporaryDirectory() as tmp_dir:
            ws = setup_target_workspace(Path(tmp_dir), "10.129.71.113")
            reporter = ReportGenerator(ws, profile_name="htb")

            # Mock NmapReport
            p_items = [
                PortItem(port=22, protocol="tcp", state="open", service="ssh", product="OpenSSH", version="8.2p1"),
                PortItem(port=80, protocol="tcp", state="open", service="http", product="Apache", version="2.4.41"),
            ]
            nmap_report = NmapReport(
                target="10.129.71.113",
                ip="10.129.71.113",
                hostname="board.htb",
                ports=p_items,
                web_ports=[80],
                web_urls=["http://board.htb"],
            )

            report_file = reporter.generate(nmap_report=nmap_report)
            self.assertTrue(report_file.is_file())
            content = report_file.read_text(encoding="utf-8")

            # Check for Nmap sections
            self.assertIn("Open Ports", content)
            self.assertIn("`2` open", content)
            self.assertIn("Open Ports & Services (Nmap)", content)
            self.assertIn("OpenSSH 8.2p1", content)
            self.assertIn("http://board.htb", content)


if __name__ == "__main__":
    unittest.main()
