"""Unit tests for /etc/hosts management, custom header parsing, and 401/feroxbuster optimizations."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from recon.cli import parse_custom_headers, merge_headers
from recon.core.hosts import check_host_entry, get_host_ip, add_host_entry, format_add_hosts_command
from recon.modules.directory import resolve_smart_extensions, DirectoryModule
from recon.config import ProfileConfig, GeneralConfig, DirectoryConfig


SAMPLE_HOSTS_CONTENT = """127.0.0.1\tlocalhost
127.0.1.1\tworkstation
# Lab Targets
10.129.71.113\tboard.htb api.board.htb
10.10.11.23\ttarget.htb
"""


class TestHostsManagement(unittest.TestCase):
    """Test suite for /etc/hosts parser and safe modification."""

    def test_check_host_entry_existing(self):
        """Test checking for existing host entries."""
        with TemporaryDirectory() as tmp_dir:
            hosts_file = Path(tmp_dir) / "hosts"
            hosts_file.write_text(SAMPLE_HOSTS_CONTENT, encoding="utf-8")

            self.assertTrue(check_host_entry("board.htb", "10.129.71.113", hosts_path=hosts_file))
            self.assertTrue(check_host_entry("api.board.htb", "10.129.71.113", hosts_path=hosts_file))
            self.assertTrue(check_host_entry("target.htb", "10.10.11.23", hosts_path=hosts_file))
            self.assertTrue(check_host_entry("localhost", "127.0.0.1", hosts_path=hosts_file))

    def test_check_host_entry_non_existing(self):
        """Test checking for non-existent host entries."""
        with TemporaryDirectory() as tmp_dir:
            hosts_file = Path(tmp_dir) / "hosts"
            hosts_file.write_text(SAMPLE_HOSTS_CONTENT, encoding="utf-8")

            # Wrong IP or unmapped domain
            self.assertFalse(check_host_entry("dev.board.htb", "10.129.71.113", hosts_path=hosts_file))
            self.assertFalse(check_host_entry("board.htb", "10.10.11.99", hosts_path=hosts_file))
            self.assertFalse(check_host_entry("unknown.htb", "10.129.71.113", hosts_path=hosts_file))

    def test_get_host_ip(self):
        """Test retrieving mapped IP for a domain."""
        with TemporaryDirectory() as tmp_dir:
            hosts_file = Path(tmp_dir) / "hosts"
            hosts_file.write_text(SAMPLE_HOSTS_CONTENT, encoding="utf-8")

            self.assertEqual(get_host_ip("board.htb", hosts_path=hosts_file), "10.129.71.113")
            self.assertEqual(get_host_ip("api.board.htb", hosts_path=hosts_file), "10.129.71.113")
            self.assertIsNone(get_host_ip("nonexistent.htb", hosts_path=hosts_file))

    def test_add_host_entry_safe(self):
        """Test adding new domain to hosts file without duplicating."""
        with TemporaryDirectory() as tmp_dir:
            hosts_file = Path(tmp_dir) / "hosts"
            hosts_file.write_text(SAMPLE_HOSTS_CONTENT, encoding="utf-8")

            # Add new subdomain
            res = add_host_entry("staging.board.htb", "10.129.71.113", hosts_path=hosts_file)
            self.assertTrue(res)
            self.assertTrue(check_host_entry("staging.board.htb", "10.129.71.113", hosts_path=hosts_file))

            # Adding duplicate should return True and not duplicate lines
            res2 = add_host_entry("staging.board.htb", "10.129.71.113", hosts_path=hosts_file)
            self.assertTrue(res2)

            content = hosts_file.read_text(encoding="utf-8")
            self.assertEqual(content.count("staging.board.htb"), 1)

    def test_format_add_hosts_command(self):
        """Test generating sudo tee command."""
        cmd = format_add_hosts_command("10.129.71.113", "board.htb")
        self.assertIn("10.129.71.113", cmd)
        self.assertIn("board.htb", cmd)
        self.assertIn("sudo tee -a /etc/hosts", cmd)


class TestCustomHeaderParsing(unittest.TestCase):
    """Test custom HTTP header parsing from CLI."""

    def test_parse_custom_headers(self):
        headers_input = [
            "Cookie: session=xyz123; user=admin",
            "Authorization: Bearer test_token_value",
            "X-Custom-Header: value with spaces : colons",
        ]
        parsed = parse_custom_headers(headers_input)
        self.assertEqual(parsed["Cookie"], "session=xyz123; user=admin")
        self.assertEqual(parsed["Authorization"], "Bearer test_token_value")
        self.assertEqual(parsed["X-Custom-Header"], "value with spaces : colons")

    def test_merge_headers(self):
        profile_hdrs = {"User-Agent": "DefaultAgent", "X-Scope": "lab"}
        cli_hdrs = {"Authorization": "Basic 1234", "User-Agent": "CustomAgent"}
        merged = merge_headers(profile_hdrs, cli_hdrs)
        self.assertEqual(merged["User-Agent"], "CustomAgent")
        self.assertEqual(merged["X-Scope"], "lab")
        self.assertEqual(merged["Authorization"], "Basic 1234")


class TestDirectoryOptimizations(unittest.TestCase):
    """Test feroxbuster optimization and dynamic smart extension resolution."""

    def test_resolve_smart_extensions(self):
        # 1. Configured extensions take explicit priority
        self.assertEqual(resolve_smart_extensions(["php", "html"], ["Python", "Flask"]), ["php", "html"])

        # 2. No configured extensions -> infer from tech stack
        exts_php = resolve_smart_extensions([], ["Apache", "PHP", "WordPress"])
        self.assertEqual(exts_php, ["php"])

        exts_iis = resolve_smart_extensions([], ["Microsoft-IIS", "ASP.NET"])
        self.assertEqual(exts_iis, ["asp", "aspx"])

        # 3. No match -> empty list (fuzz directories first)
        exts_unknown = resolve_smart_extensions([], ["Nginx", "Cloudflare"])
        self.assertEqual(exts_unknown, [])

    def test_build_feroxbuster_cmd_no_recursion(self):
        """Ensure --no-recursion flag is appended if configured."""
        profile = ProfileConfig(
            general=GeneralConfig(),
            directory=DirectoryConfig(
                wordlist="/fake/wordlist.txt",
                no_recursion=True,
                extensions=[],
            ),
        )
        mod = DirectoryModule(profile)
        cmd = mod.build_feroxbuster_cmd(
            target_url="http://board.htb",
            wordlist_path=Path("/fake/wordlist.txt"),
            raw_output_file=Path("/fake/out.json"),
        )
        self.assertIn("--no-recursion", cmd)

    def test_build_feroxbuster_cmd_insecure_flag(self):
        """Ensure -k (--insecure) flag is appended when insecure=True, and omitted when insecure=False."""
        # 1. insecure=True
        profile_insecure = ProfileConfig(
            general=GeneralConfig(),
            directory=DirectoryConfig(
                wordlist="/fake/wordlist.txt",
                insecure=True,
                extensions=[],
            ),
        )
        mod_insecure = DirectoryModule(profile_insecure)
        cmd_insecure = mod_insecure.build_feroxbuster_cmd(
            target_url="https://board.htb",
            wordlist_path=Path("/fake/wordlist.txt"),
            raw_output_file=Path("/fake/out.json"),
        )
        self.assertIn("-k", cmd_insecure)

        # 2. insecure=False
        profile_secure = ProfileConfig(
            general=GeneralConfig(),
            directory=DirectoryConfig(
                wordlist="/fake/wordlist.txt",
                insecure=False,
                extensions=[],
            ),
        )
        mod_secure = DirectoryModule(profile_secure)
        cmd_secure = mod_secure.build_feroxbuster_cmd(
            target_url="https://board.htb",
            wordlist_path=Path("/fake/wordlist.txt"),
            raw_output_file=Path("/fake/out.json"),
        )
        self.assertNotIn("-k", cmd_secure)


if __name__ == "__main__":
    unittest.main()
