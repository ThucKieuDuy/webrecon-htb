"""Parser for ffuf VHost fuzzing JSON output."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class VhostItem(BaseModel):
    """Represents a discovered Virtual Host entry."""
    model_config = ConfigDict(extra="ignore")

    vhost: str
    fuzz_keyword: str
    status: int
    content_length: int
    words: int
    lines: int
    redirect_location: Optional[str] = None
    raw: Dict[str, Any] = Field(default_factory=dict)


class VhostReport(BaseModel):
    """Aggregated VHost discovery report."""
    model_config = ConfigDict(extra="ignore")

    target: str
    domain: str
    ip_or_host: str
    items: List[VhostItem] = Field(default_factory=list)
    total_found: int = 0

    @property
    def discovered_vhosts(self) -> List[str]:
        """List of all discovered unique vhost hostnames."""
        return [item.vhost for item in self.items]

    def get_etc_hosts_entry(self) -> str:
        """Generate a formatted /etc/hosts entry containing the target host and all discovered vhosts."""
        if not self.items:
            return f"{self.ip_or_host} {self.domain}".strip()

        vhost_names = [item.vhost for item in self.items if item.vhost != self.domain]
        all_hosts = [self.domain] + vhost_names
        return f"{self.ip_or_host}\t" + " ".join(all_hosts)


def parse_vhost_output(
    raw_file: Path,
    target: str,
    domain: str,
    ip_or_host: str,
    filter_empty_200: bool = True,
) -> VhostReport:
    """Parse ffuf output JSON file into a VhostReport.

    Args:
        raw_file: Path to ffuf JSON output file.
        target: Scanned target URL or IP.
        domain: Base domain used for Host header fuzzing (e.g. target.htb).
        ip_or_host: IP or base host for /etc/hosts generation.
        filter_empty_200: Drop transient HTTP 200 responses with 0-byte body and no
            redirect (common ffuf false positive when VPN/server drops body mid-stream).

    Returns:
        VhostReport containing all discovered vhost items.
    """
    if not raw_file.is_file():
        return VhostReport(
            target=target,
            domain=domain,
            ip_or_host=ip_or_host,
            items=[],
            total_found=0,
        )

    try:
        with open(raw_file, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read().strip()
            if not content:
                return VhostReport(
                    target=target,
                    domain=domain,
                    ip_or_host=ip_or_host,
                    items=[],
                    total_found=0,
                )
            data = json.loads(content)
    except (json.JSONDecodeError, OSError):
        return VhostReport(
            target=target,
            domain=domain,
            ip_or_host=ip_or_host,
            items=[],
            total_found=0,
        )

    raw_results = data.get("results") or []
    items: List[VhostItem] = []
    seen_vhosts = set()

    for entry in raw_results:
        # Extract keyword fuzzed
        input_data = entry.get("input") or {}
        keyword = ""
        if isinstance(input_data, dict):
            keyword = input_data.get("FUZZ") or input_data.get("fuzz") or ""
            if not keyword and input_data:
                # Fallback to first string value
                first_val = next(iter(input_data.values()), "")
                if isinstance(first_val, str):
                    keyword = first_val
        elif isinstance(input_data, str):
            keyword = input_data

        keyword = str(keyword).strip()
        if not keyword:
            continue

        # Form full vhost name: e.g. admin.target.htb
        vhost_full = f"{keyword}.{domain}" if domain else keyword

        # Deduplication check
        if vhost_full in seen_vhosts:
            continue
        seen_vhosts.add(vhost_full)

        redirect_loc = entry.get("redirectlocation") or None
        status_code = int(entry.get("status", 0))
        content_len = int(entry.get("length", 0))

        # Drop transient 200 OK with empty 0-byte body (typical VPN/upstream drop false positive)
        if filter_empty_200 and status_code == 200 and content_len == 0 and not redirect_loc:
            continue

        item = VhostItem(
            vhost=vhost_full,
            fuzz_keyword=keyword,
            status=status_code,
            content_length=content_len,
            words=int(entry.get("words", 0)),
            lines=int(entry.get("lines", 0)),
            redirect_location=redirect_loc if redirect_loc else None,
            raw=entry,
        )
        items.append(item)

    return VhostReport(
        target=target,
        domain=domain,
        ip_or_host=ip_or_host,
        items=items,
        total_found=len(items),
    )
