"""Port scanning module using Nmap (Step 0 in pipeline)."""

import re
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from recon.config import ProfileConfig
from recon.core.runner import CommandRunner, RunnerResult
from recon.core.target import TargetWorkspace


def extract_host_from_target(target: str) -> str:
    """Extract clean hostname or IP from target input (which might include http:// or ports)."""
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"

    parsed = urlparse(raw)
    return parsed.hostname or target.strip()


class PortscanModule:
    """Wrapper for Nmap port scanner."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile

    def build_command(self, host: str, raw_xml_file: Path) -> List[str]:
        """Construct Nmap arguments based on profile settings."""
        cmd: List[str] = ["nmap"]

        nmap_cfg = self.profile.nmap

        # Ports configuration
        if nmap_cfg and nmap_cfg.ports:
            cmd.extend(["-p", str(nmap_cfg.ports)])
        elif nmap_cfg and nmap_cfg.top_ports:
            cmd.extend(["--top-ports", str(nmap_cfg.top_ports)])
        else:
            cmd.extend(["--top-ports", "1000"])

        # Service detection
        if nmap_cfg and nmap_cfg.service_detection:
            cmd.append("-sV")

        # Timing
        timing = (nmap_cfg.timing if nmap_cfg else 4) or 4
        cmd.append(f"-T{timing}")

        # Extra flags (e.g., -Pn, -n)
        if nmap_cfg and nmap_cfg.extra_flags:
            for flag in nmap_cfg.extra_flags:
                if flag not in cmd:
                    cmd.append(flag)
        else:
            cmd.extend(["-Pn", "-n"])

        # XML output
        cmd.extend(["-oX", str(raw_xml_file)])

        # Target host
        cmd.append(host)

        return cmd

    def run(
        self,
        target: str,
        raw_xml_file: Path,
        verbose: bool = False,
    ) -> tuple[Path, str]:
        """Execute Nmap scan and output XML report.

        Args:
            target: Target URL, hostname, or IP.
            raw_xml_file: Path where Nmap XML report (-oX) will be saved.
            verbose: Enable verbose logging.

        Returns:
            (raw_xml_file, host_scanned)
        """
        host = extract_host_from_target(target)
        raw_xml_file.parent.mkdir(parents=True, exist_ok=True)

        cmd = self.build_command(host=host, raw_xml_file=raw_xml_file)

        nmap_cfg = self.profile.nmap
        timeout = (nmap_cfg.timeout if (nmap_cfg and nmap_cfg.timeout) else 300)

        CommandRunner.run(
            cmd=cmd,
            timeout=timeout,
            verbose=verbose,
        )

        if not raw_xml_file.is_file():
            raw_xml_file.touch()

        return raw_xml_file, host
