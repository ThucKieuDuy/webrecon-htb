"""Port scanning module using Nmap (Step 0 in pipeline)."""

import logging
import re
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from rich.console import Console

from recon.config import ProfileConfig
from recon.core.runner import CommandRunner, RunnerResult
from recon.core.target import TargetWorkspace

logger = logging.getLogger(__name__)
console = Console()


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

        # Extra flags (e.g., -Pn, -n); ensure -Pn is included for firewalled/lab hosts
        if nmap_cfg and nmap_cfg.extra_flags:
            for flag in nmap_cfg.extra_flags:
                if flag not in cmd:
                    cmd.append(flag)
            if "-Pn" not in cmd:
                cmd.append("-Pn")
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
        raw_xml_file.unlink(missing_ok=True)

        cmd = self.build_command(host=host, raw_xml_file=raw_xml_file)

        nmap_cfg = self.profile.nmap
        timeout = (nmap_cfg.timeout if (nmap_cfg and nmap_cfg.timeout) else 300)

        res: RunnerResult = CommandRunner.run(
            cmd=cmd,
            timeout=timeout,
            verbose=verbose,
        )
        if res.returncode != 0:
            err_tail = (res.stderr or "").strip().splitlines()[-1:]
            logger.warning("Nmap trả về mã lỗi %s: %s", res.returncode, err_tail[0] if err_tail else "")
            console.print(
                f"[yellow]⚠️ Nmap thoát với mã {res.returncode}"
                + (f": {err_tail[0]}" if err_tail else "")
                + "[/yellow]"
            )

        if not raw_xml_file.is_file():
            raw_xml_file.touch()

        return raw_xml_file, host
