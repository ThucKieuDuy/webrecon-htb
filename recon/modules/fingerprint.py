"""Fingerprinting module using ProjectDiscovery httpx."""

from pathlib import Path
from typing import List, Optional
from rich.console import Console

from recon.config import ProfileConfig
from recon.core.runner import CommandRunner, RunnerResult

console = Console()


class FingerprintModule:
    """Wrapper for ProjectDiscovery httpx binary."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile

    def build_command(
        self,
        target: str,
        raw_output_file: Path,
        targets_file: Optional[Path] = None,
        proxy: Optional[str] = None,
    ) -> List[str]:
        """Construct verified httpx arguments based on profile settings.

        Supports either a single target (-u) or a target list file (-l) for fallback port probing.
        """
        cmd: List[str] = ["httpx"]
        if targets_file is not None:
            cmd.extend(["-l", str(targets_file)])
        else:
            cmd.extend(["-u", target])
            if target.strip().lower().startswith(("http://", "https://")):
                # Keep explicit scheme instead of falling back to https:// (avoids Burp MITM connect errors)
                cmd.append("-nfs")

        cmd.extend([
            "-o", str(raw_output_file),
            "-json",
            "-silent",
        ])

        fp_cfg = self.profile.fingerprint
        gen_cfg = self.profile.general

        # Status code & Content length (essential for filtering & deduplication)
        if fp_cfg.status_code:
            cmd.append("-status-code")
        cmd.append("-content-length")
        cmd.append("-location")

        if fp_cfg.title:
            cmd.append("-title")

        if fp_cfg.tech_detect:
            cmd.append("-tech-detect")
            cmd.append("-irh")
            cmd.append("-irr")
            cmd.append("-favicon")

        if fp_cfg.web_server:
            cmd.append("-web-server")

        if fp_cfg.cdn:
            cmd.append("-cdn")

        if fp_cfg.extract_cname:
            cmd.append("-cname")

        if fp_cfg.follow_redirects:
            cmd.append("-follow-redirects")

        # Performance & limits
        threads = fp_cfg.threads or gen_cfg.threads
        if threads > 0:
            cmd.extend(["-threads", str(threads)])

        timeout = fp_cfg.timeout or gen_cfg.timeout
        if timeout > 0:
            cmd.extend(["-timeout", str(timeout)])

        # Rate limit flag (-rl) when rate_limit > 0
        if gen_cfg.rate_limit > 0:
            cmd.extend(["-rate-limit", str(gen_cfg.rate_limit)])

        # Proxy (httpx v1.9.0 accepts -proxy; TLS cert verification is skipped by default)
        effective_proxy = proxy if proxy is not None else gen_cfg.proxy
        if effective_proxy:
            cmd.extend(["-proxy", effective_proxy])

        # Custom headers (User-Agent, Bug Bounty Auth, etc.)
        for header_name, header_value in gen_cfg.custom_headers.items():
            cmd.extend(["-H", f"{header_name}: {header_value}"])

        return cmd

    def run(
        self,
        target: str,
        raw_output_file: Path,
        verbose: bool = False,
        targets_file: Optional[Path] = None,
        proxy: Optional[str] = None,
    ) -> Path:
        """Execute httpx fingerprint scan and return the raw output file path."""
        # Ensure parent directory exists
        raw_output_file.parent.mkdir(parents=True, exist_ok=True)

        cmd = self.build_command(target, raw_output_file, targets_file=targets_file, proxy=proxy)

        # Timeout buffer: allow extra 15 seconds beyond the tool timeout
        execution_timeout = (self.profile.general.timeout * 3) + 30

        result: RunnerResult = CommandRunner.run(
            cmd=cmd,
            timeout=execution_timeout,
            verbose=verbose,
        )

        if not raw_output_file.is_file():
            # If target was unreachable, httpx might exit without creating the file
            raw_output_file.touch()

        return raw_output_file
