import ipaddress
import re
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from recon.config import ProfileConfig
from recon.core.runner import CommandRunner, RunnerResult, WordlistNotFoundError, validate_wordlist


class VhostTargetIsIPError(Exception):
    """Raised when target is a raw IP and no --domain flag is provided."""
    pass


def is_ip_address(host: str) -> bool:
    """Check if the string is a valid IPv4 or IPv6 address using standard ipaddress library."""
    if not host:
        return False
    # Strip brackets if IPv6 [::1]
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def resolve_domain_and_target(target: str, domain: Optional[str] = None) -> tuple[str, str, str]:
    """Extract full URL, base domain, and host/IP from target string.

    Returns:
        (target_url, domain, ip_or_host)

    Raises:
        VhostTargetIsIPError: If target is a raw IP and domain is not provided.
    """
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        # Default to http:// for recon if not specified
        raw = f"http://{raw}"

    parsed = urlparse(raw)
    hostname = parsed.hostname or "target"
    port_str = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    target_url = f"{parsed.scheme}://{hostname}{port_str}"

    if domain and domain.strip():
        base_domain = domain.strip()
    else:
        # If target hostname is an IP, we must not auto-append FUZZ.<ip>.htb
        if is_ip_address(hostname):
            raise VhostTargetIsIPError(
                f"Mục tiêu '{hostname}' là địa chỉ IP thuần. Cần cung cấp cờ --domain (ví dụ: --domain target.htb) để thực hiện VHost fuzzing."
            )
        base_domain = hostname

    ip_or_host = hostname
    return target_url, base_domain, ip_or_host


class VhostModule:
    """Wrapper for ffuf Virtual Host discovery."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile

    def build_command(
        self,
        target_url: str,
        domain: str,
        wordlist_path: Path,
        raw_output_file: Path,
    ) -> List[str]:
        """Construct ffuf command for virtual host fuzzing."""
        cmd: List[str] = [
            "ffuf",
            "-u", target_url,
            "-H", f"Host: FUZZ.{domain}",
            "-w", str(wordlist_path),
            "-of", "json",
            "-o", str(raw_output_file),
            "-s",
        ]

        vhost_cfg = self.profile.vhost
        gen_cfg = self.profile.general

        if vhost_cfg and vhost_cfg.auto_calibrate:
            cmd.append("-ac")

        if vhost_cfg and vhost_cfg.match_status:
            match_str = ",".join(str(s) for s in vhost_cfg.match_status)
            cmd.extend(["-mc", match_str])

        threads = (vhost_cfg.threads if vhost_cfg else 0) or gen_cfg.threads
        if threads > 0:
            cmd.extend(["-t", str(threads)])

        timeout = (vhost_cfg.timeout if vhost_cfg else 0) or gen_cfg.timeout
        if timeout > 0:
            cmd.extend(["-timeout", str(timeout)])

        if gen_cfg.rate_limit > 0:
            cmd.extend(["-rate", str(gen_cfg.rate_limit)])

        # Custom headers (skip Host as it is being fuzzed)
        for h_name, h_val in gen_cfg.custom_headers.items():
            if h_name.strip().lower() != "host":
                cmd.extend(["-H", f"{h_name}: {h_val}"])

        return cmd

    def run(
        self,
        target: str,
        raw_output_file: Path,
        domain: Optional[str] = None,
        verbose: bool = False,
    ) -> tuple[Path, str, str]:
        """Execute ffuf vhost fuzzing after verifying wordlist existence.

        Args:
            target: Target URL or IP.
            raw_output_file: Path where ffuf JSON output should be written.
            domain: Domain name for Host header fuzzing (optional).
            verbose: If True, prints verbose execution details.

        Returns:
            (raw_output_file, base_domain, ip_or_host)
        """
        vhost_cfg = self.profile.vhost
        wordlist_str = vhost_cfg.wordlist if vhost_cfg else ""

        # Requirement 2: Check wordlist existence before running subprocess
        valid_wordlist = validate_wordlist(wordlist_str)

        target_url, base_domain, ip_or_host = resolve_domain_and_target(target, domain)

        raw_output_file.parent.mkdir(parents=True, exist_ok=True)

        cmd = self.build_command(
            target_url=target_url,
            domain=base_domain,
            wordlist_path=valid_wordlist,
            raw_output_file=raw_output_file,
        )

        # Set execution timeout based on module config or general config
        vhost_timeout = vhost_cfg.timeout if (vhost_cfg and vhost_cfg.timeout) else (self.profile.general.timeout * 10)
        # Give ample ceiling for complete wordlist iteration
        execution_timeout = max(vhost_timeout * 30, 300)

        CommandRunner.run(
            cmd=cmd,
            timeout=execution_timeout,
            verbose=verbose,
        )

        if not raw_output_file.is_file():
            # If ffuf exited without creating the file, create an empty json structure
            raw_output_file.write_text('{"results": []}', encoding="utf-8")

        return raw_output_file, base_domain, ip_or_host
