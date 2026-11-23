"""Domain and /etc/hosts management module for lab environments and virtual hosts."""

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple


def read_hosts_file(hosts_path: Path = Path("/etc/hosts")) -> str:
    """Read the contents of /etc/hosts safely."""
    if not hosts_path.exists():
        return ""
    try:
        return hosts_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def check_host_entry(domain: str, ip: str, hosts_path: Path = Path("/etc/hosts")) -> bool:
    """Check if a domain is already mapped to the given IP address in /etc/hosts.

    Args:
        domain: Target hostname/subdomain (e.g., 'board.htb').
        ip: Target IP address (e.g., '10.129.71.113').
        hosts_path: Path to hosts file (default: /etc/hosts).

    Returns:
        True if exact (ip, domain) mapping exists, False otherwise.
    """
    domain = domain.strip().lower()
    ip = ip.strip()

    content = read_hosts_file(hosts_path)
    if not content:
        return False

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        parts = line.split()
        if len(parts) >= 2:
            line_ip = parts[0]
            line_domains = [d.lower() for d in parts[1:]]
            if line_ip == ip and domain in line_domains:
                return True

    return False


def get_host_ip(domain: str, hosts_path: Path = Path("/etc/hosts")) -> Optional[str]:
    """Find the IP address mapped to a domain in /etc/hosts."""
    domain = domain.strip().lower()
    content = read_hosts_file(hosts_path)
    if not content:
        return None

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        parts = line.split()
        if len(parts) >= 2:
            line_ip = parts[0]
            line_domains = [d.lower() for d in parts[1:]]
            if domain in line_domains:
                return line_ip

    return None


def format_add_hosts_command(ip: str, domain: str) -> str:
    """Generate safe shell command for adding host entry to /etc/hosts."""
    return f"echo '{ip.strip()}    {domain.strip()}' | sudo tee -a /etc/hosts"


def add_host_entry(domain: str, ip: str, hosts_path: Path = Path("/etc/hosts")) -> bool:
    """Add a domain mapping to /etc/hosts if writable or using sudo tee -a.

    Args:
        domain: Domain name to add.
        ip: IP address.
        hosts_path: Path to hosts file.

    Returns:
        True if successfully added or already exists, False if write failed.
    """
    domain = domain.strip().lower()
    ip = ip.strip()

    if check_host_entry(domain, ip, hosts_path):
        return True

    new_line = f"{ip}\t{domain}\n"

    # If hosts_path is writable by current process (e.g. in test env or root)
    if os.access(hosts_path, os.W_OK) or (not hosts_path.exists() and os.access(hosts_path.parent, os.W_OK)):
        try:
            with open(hosts_path, "a", encoding="utf-8") as f:
                f.write(new_line)
            return True
        except Exception:
            return False

    # Otherwise, try sudo tee -a if sudo is available and user ran with sudo/root permissions
    if shutil.which("sudo") and shutil.which("tee") and hosts_path == Path("/etc/hosts"):
        try:
            cmd = ["sudo", "tee", "-a", str(hosts_path)]
            proc = subprocess.run(
                cmd,
                input=new_line,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
            return proc.returncode == 0
        except Exception:
            return False

    return False
