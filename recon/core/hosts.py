"""Domain and /etc/hosts management module for lab environments and virtual hosts."""

import http.client
import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


def read_hosts_file(hosts_path: Path = Path("/etc/hosts")) -> str:
    """Read the contents of /etc/hosts safely."""
    if not hosts_path.exists():
        return ""
    try:
        return hosts_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def check_host_entry(domain: str, ip: str, hosts_path: Path = Path("/etc/hosts")) -> bool:
    """Check if a domain is already mapped to the given IP address in /etc/hosts."""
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
    """Add a domain mapping to /etc/hosts if writable or using sudo tee -a."""
    domain = domain.strip().lower()
    ip = ip.strip()

    if check_host_entry(domain, ip, hosts_path):
        return True

    new_line = f"{ip}\t{domain}\n"

    if os.access(hosts_path, os.W_OK) or (not hosts_path.exists() and os.access(hosts_path.parent, os.W_OK)):
        try:
            with open(hosts_path, "a", encoding="utf-8") as f:
                f.write(new_line)
            return True
        except Exception:
            return False

    if shutil.which("sudo") and shutil.which("tee") and hosts_path == Path("/etc/hosts"):
        try:
            # Verify passwordless/cached sudo before invoking sudo tee to avoid hanging password prompts
            check_proc = subprocess.run(
                ["sudo", "-n", "true"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=3,
            )
            if check_proc.returncode != 0:
                return False

            cmd = ["sudo", "-n", "tee", "-a", str(hosts_path)]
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


_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_valid_discovered_domain(hostname: Optional[str]) -> bool:
    """Return True if hostname is a valid domain name (not IP, not localhost, contains a dot)."""
    if not hostname:
        return False
    host = hostname.strip().lower().rstrip(".")
    if not host or "." not in host:
        return False
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        pass
    if "*" in host:
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    return all(bool(_DOMAIN_LABEL_RE.match(lbl)) for lbl in labels)


def _extract_domain_from_cert_dict(cert: Dict[str, Any]) -> Optional[str]:
    """Extract the first valid domain name from a decoded TLS certificate dict (SAN DNS -> CN)."""
    if not cert:
        return None
    for kind, val in cert.get("subjectAltName", ()):
        if str(kind).upper() == "DNS" and _is_valid_discovered_domain(str(val)):
            return str(val).strip().lower().rstrip(".")
    for rdn in cert.get("subject", ()):
        for attr_name, attr_val in rdn:
            if attr_name == "commonName" and _is_valid_discovered_domain(str(attr_val)):
                return str(attr_val).strip().lower().rstrip(".")
    return None


def _extract_domain_from_tls_cert(host: str, port: int, timeout: float = 3.0) -> Optional[str]:
    """Connect directly via TLS (no proxy, no cert verification) and inspect SAN/CN for a domain."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    found = _extract_domain_from_cert_dict(cert)
                    if found:
                        return found
                # Python returns empty dict for getpeercert() when CERT_NONE; decode DER cert locally
                der = ssock.getpeercert(binary_form=True)
                if der and hasattr(ssl, "_ssl") and hasattr(ssl._ssl, "_test_decode_cert"):
                    pem = ssl.DER_cert_to_PEM_cert(der)
                    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                        tf.write(pem)
                        tmp_pem = tf.name
                    try:
                        decoded = ssl._ssl._test_decode_cert(tmp_pem)
                        return _extract_domain_from_cert_dict(decoded)
                    finally:
                        try:
                            os.unlink(tmp_pem)
                        except OSError:
                            pass
    except Exception:
        return None
    return None


def _extract_domain_from_http_redirect(url: str, timeout: float = 3.0) -> Optional[str]:
    """Send a direct GET / (no proxy, no redirect following, no SSL verify) and inspect Location header."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname
    if not host:
        return None
    port = parsed.port or (443 if scheme == "https" else 80)

    conn: Optional[http.client.HTTPConnection] = None
    try:
        if scheme == "https":
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "WebRecon/1.1", "Connection": "close"})
        resp = conn.getresponse()
        location = resp.getheader("Location")
        if location and resp.status in (301, 302, 303, 307, 308):
            loc_host = urlparse(location).hostname
            if _is_valid_discovered_domain(loc_host):
                return loc_host.strip().lower().rstrip(".")
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return None


def discover_domain_from_ip(
    ip: str,
    web_urls: List[str],
    timeout: float = 3.0,
) -> Optional[str]:
    """Discover a real domain name for a raw IP from HTTP Location redirects and HTTPS TLS certificates.

    Never uses a proxy, disables redirect following and SSL verification, and ignores
    raw IP addresses, ``localhost``, or invalid hostnames.
    """
    candidates = list(web_urls) if web_urls else [f"http://{ip}", f"https://{ip}"]

    # 1. Check HTTP Location redirect headers first (most reliable on HTB boxes)
    for url in candidates:
        found = _extract_domain_from_http_redirect(url, timeout=timeout)
        if found:
            return found

    # 2. For HTTPS URLs, inspect TLS certificate SAN DNS / CN
    for url in candidates:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        if (parsed.scheme or "").lower() != "https":
            continue
        host = parsed.hostname or ip
        port = parsed.port or 443
        found = _extract_domain_from_tls_cert(host, port, timeout=timeout)
        if found:
            return found

    return None
