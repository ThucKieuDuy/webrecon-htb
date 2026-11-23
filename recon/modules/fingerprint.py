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

    def build_command(self, target: str, raw_output_file: Path) -> List[str]:
        """Construct verified httpx arguments based on profile settings."""
        cmd: List[str] = [
            "httpx",
            "-u", target,
            "-o", str(raw_output_file),
            "-json",
            "-silent",
        ]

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

        # Requirement 2: Rate limit flag (-rate-limit or -rl) for realworld profile or when rate_limit > 0
        if gen_cfg.rate_limit > 0:
            cmd.extend(["-rate-limit", str(gen_cfg.rate_limit)])

        # Custom headers (User-Agent, Bug Bounty Auth, etc.)
        for header_name, header_value in gen_cfg.custom_headers.items():
            cmd.extend(["-H", f"{header_name}: {header_value}"])

        return cmd

    def run(
        self,
        target: str,
        raw_output_file: Path,
        verbose: bool = False,
    ) -> Path:
        """Execute httpx fingerprint scan and return the raw output file path."""
        # Ensure parent directory exists
        raw_output_file.parent.mkdir(parents=True, exist_ok=True)

        cmd = self.build_command(target, raw_output_file)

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
