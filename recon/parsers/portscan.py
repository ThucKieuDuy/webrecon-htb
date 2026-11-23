"""Parser for Nmap XML output (-oX) using xml.etree.ElementTree."""

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional
from pydantic import BaseModel, Field


class PortItem(BaseModel):
    """Normalized port information extracted from Nmap XML."""

    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    cpe: List[str] = Field(default_factory=list)

    @property
    def full_version(self) -> str:
        """Combine product, version, and extra_info into a friendly banner string."""
        parts = []
        if self.product:
            parts.append(self.product)
        if self.version:
            parts.append(self.version)
        if self.extra_info:
            parts.append(f"({self.extra_info})")
        return " ".join(parts) if parts else self.service

    @property
    def is_web(self) -> bool:
        """Check if service or port likely represents a Web service."""
        svc = self.service.lower()
        if "http" in svc or "https" in svc or "ssl/http" in svc:
            return True
        if self.port in (80, 443, 8000, 8080, 8443, 8888, 3000, 5000, 9000, 9090, 8081, 8088):
            return True
        return False

    @property
    def web_scheme(self) -> str:
        """Return scheme (http or https) based on service or port."""
        svc = self.service.lower()
        if "https" in svc or "ssl" in svc or self.port in (443, 8443):
            return "https"
        return "http"


class NmapReport(BaseModel):
    """Normalized Nmap report model containing discovered open ports and services."""

    target: str
    ip: Optional[str] = None
    hostname: Optional[str] = None
    ports: List[PortItem] = Field(default_factory=list)
    web_ports: List[int] = Field(default_factory=list)
    web_urls: List[str] = Field(default_factory=list)

    @property
    def total_open_ports(self) -> int:
        return len(self.ports)


def parse_nmap_xml(xml_file: Path, target: str) -> NmapReport:
    """Parse Nmap XML output file (-oX) using xml.etree.ElementTree.

    Args:
        xml_file: Path to nmap.xml file.
        target: Target identifier (host or IP).

    Returns:
        NmapReport with parsed ports, services, and web URL candidates.
    """
    if not xml_file.is_file():
        return NmapReport(target=target)

    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
    except (ET.ParseError, OSError):
        return NmapReport(target=target)

    ports: List[PortItem] = []
    web_ports: List[int] = []
    web_urls: List[str] = []
    ip_addr: Optional[str] = None
    hostname: Optional[str] = None

    for host in root.findall("host"):
        # Extract IP address
        for address in host.findall("address"):
            addr_type = address.get("addrtype", "")
            if addr_type in ("ipv4", "ipv6"):
                ip_addr = address.get("addr")
                break

        # Extract hostname
        hostnames_el = host.find("hostnames")
        if hostnames_el is not None:
            hostname_el = hostnames_el.find("hostname")
            if hostname_el is not None:
                hostname = hostname_el.get("name")

        # Extract ports
        ports_el = host.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                protocol = port_el.get("protocol", "tcp")
                portid_str = port_el.get("portid", "")
                if not portid_str.isdigit():
                    continue
                portid = int(portid_str)

                state_el = port_el.find("state")
                state = state_el.get("state", "") if state_el is not None else ""
                if state != "open":
                    continue

                service_el = port_el.find("service")
                service_name = "unknown"
                product = None
                version = None
                extra_info = None
                cpes: List[str] = []

                if service_el is not None:
                    service_name = service_el.get("name", "unknown")
                    product = service_el.get("product")
                    version = service_el.get("version")
                    extra_info = service_el.get("extrainfo")
                    for cpe_el in service_el.findall("cpe"):
                        if cpe_el.text:
                            cpes.append(cpe_el.text.strip())

                item = PortItem(
                    port=portid,
                    protocol=protocol,
                    state=state,
                    service=service_name,
                    product=product,
                    version=version,
                    extra_info=extra_info,
                    cpe=cpes,
                )
                ports.append(item)

                if item.is_web:
                    web_ports.append(portid)
                    host_to_use = hostname or ip_addr or target
                    scheme = item.web_scheme
                    if (scheme == "http" and portid == 80) or (scheme == "https" and portid == 443):
                        url = f"{scheme}://{host_to_use}"
                    else:
                        url = f"{scheme}://{host_to_use}:{portid}"
                    if url not in web_urls:
                        web_urls.append(url)

    # Sort ports in ascending order
    ports.sort(key=lambda p: p.port)

    return NmapReport(
        target=target,
        ip=ip_addr,
        hostname=hostname,
        ports=ports,
        web_ports=sorted(list(set(web_ports))),
        web_urls=web_urls,
    )
