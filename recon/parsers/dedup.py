"""Parser for httpx JSONL output and deduplication engine."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


import socket
from urllib.parse import urlparse

from recon.core.tech_detector import detect_technologies


class UnresolvedRedirect(BaseModel):
    """Tracks redirect to domain that cannot be resolved via DNS."""
    source_url: str
    target_location: str
    target_domain: str
    status_code: Optional[int] = None
    suggested_ip: Optional[str] = None


class FingerprintItem(BaseModel):
    """Normalized data model for a single HTTP fingerprint entry."""

    url: str
    input: Optional[str] = None
    status_code: Optional[int] = None
    title: Optional[str] = None
    webserver: Optional[str] = None
    content_length: Optional[int] = None
    tech: List[str] = Field(default_factory=list)
    host: Optional[str] = None
    host_ip: Optional[str] = None
    cname: Optional[Any] = None
    cdn: Optional[bool] = None
    cdn_name: Optional[str] = None
    location: Optional[str] = None
    raw: Dict[str, Any] = Field(default_factory=dict)

    @property
    def display_title(self) -> str:
        """Safe title display handling empty/missing titles."""
        if self.title and self.title.strip():
            return self.title.strip()
        return "[No Title]"


class DedupGroup(BaseModel):
    """Represents a unique response signature with all matching URLs tracked."""

    canonical: FingerprintItem
    duplicate_urls: List[str] = Field(default_factory=list)

    @property
    def total_count(self) -> int:
        """Total occurrences of this signature (1 canonical + duplicates)."""
        return 1 + len(self.duplicate_urls)


class DedupReport(BaseModel):
    """Complete results of deduplication and parsing."""

    groups: List[DedupGroup] = Field(default_factory=list)
    total_scanned: int = 0
    unique_count: int = 0
    duplicate_count: int = 0
    all_technologies: List[str] = Field(default_factory=list)
    unresolved_redirects: List[UnresolvedRedirect] = Field(default_factory=list)


def compute_dedup_key(item: FingerprintItem) -> str:
    """Generate a signature key for deduplication.

    Handles empty/missing title safely without false-positive grouping.
    Key structure: status_code | content_length | normalized_title
    """
    sc = item.status_code if item.status_code is not None else 0
    cl = item.content_length if item.content_length is not None else -1

    raw_title = (item.title or "").strip().lower()
    title_key = raw_title if raw_title else "__no_title__"

    # If both length is unknown (-1) and title is empty, keep them separate by URL
    if cl == -1 and title_key == "__no_title__":
        return f"unique:{item.url}"

    return f"sc:{sc}|cl:{cl}|title:{title_key}"


def is_domain_resolvable(hostname: str) -> bool:
    """Check if domain name can be resolved by system DNS."""
    if not hostname:
        return True
    try:
        socket.gethostbyname(hostname)
        return True
    except socket.gaierror:
        return False
    except Exception:
        return True


def parse_and_deduplicate(jsonl_file: Path) -> DedupReport:
    """Read httpx output JSONL file, parse entries and group duplicates.

    - Retains all duplicate URLs in `duplicate_urls` list so no trace is lost.
    - Merges detected technologies into the canonical record.
    - Detects HTTP 301/302 redirects to unresolvable domains (/etc/hosts alert).
    """
    if not jsonl_file.is_file():
        return DedupReport()

    groups_map: Dict[str, DedupGroup] = {}
    total_scanned = 0
    tech_set = set()
    unresolved_redirects: List[UnresolvedRedirect] = []
    seen_unresolved_domains = set()

    with open(jsonl_file, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            # Build FingerprintItem
            tech_list = data.get("tech") or []
            if isinstance(tech_list, str):
                tech_list = [tech_list]

            # Multi-layer detection: Extract headers, body, cookies, and favicon from httpx output
            raw_h = data.get("header") or data.get("headers") or {}
            norm_h = {}
            if isinstance(raw_h, dict):
                for k, v in raw_h.items():
                    k_str = str(k).lower()
                    norm_h[k_str] = str(v)
                    norm_h[k_str.replace("_", "-")] = str(v)

            body_content = data.get("body")
            cookie_content = norm_h.get("set-cookie") or norm_h.get("cookie")
            fav_hash = data.get("favicon") or data.get("favicon_hash")

            enriched_techs = detect_technologies(
                headers=norm_h if norm_h else None,
                body=body_content if isinstance(body_content, str) else None,
                cookies=cookie_content,
                favicon_hash=fav_hash if isinstance(fav_hash, int) else None,
                existing_tech=tech_list,
            )

            loc = data.get("location")

            item = FingerprintItem(
                url=data.get("url") or data.get("input") or "",
                input=data.get("input"),
                status_code=data.get("status_code"),
                title=data.get("title"),
                webserver=data.get("webserver"),
                content_length=data.get("content_length"),
                tech=enriched_techs,
                host=data.get("host"),
                host_ip=data.get("host_ip"),
                cname=data.get("cname"),
                cdn=data.get("cdn"),
                cdn_name=data.get("cdn_name"),
                location=loc,
                raw=data,
            )

            if not item.url:
                continue

            total_scanned += 1
            for t in item.tech:
                tech_set.add(t)

            # Check if this response is a 301/302 redirect with a Location pointing to an unresolvable domain
            if loc and item.status_code in (301, 302, 307, 308):
                parsed_loc = urlparse(loc)
                loc_host = parsed_loc.hostname
                if loc_host and not is_domain_resolvable(loc_host):
                    if loc_host not in seen_unresolved_domains:
                        seen_unresolved_domains.add(loc_host)
                        # Suggest IP from host_ip or item.host
                        suggested_ip = item.host_ip or item.host
                        unresolved_redirects.append(
                            UnresolvedRedirect(
                                source_url=item.url,
                                target_location=loc,
                                target_domain=loc_host,
                                status_code=item.status_code,
                                suggested_ip=suggested_ip,
                            )
                        )

            dedup_key = compute_dedup_key(item)

            if dedup_key not in groups_map:
                groups_map[dedup_key] = DedupGroup(canonical=item, duplicate_urls=[])
            else:
                group = groups_map[dedup_key]
                # Keep track of duplicate URL if not already tracked
                if item.url != group.canonical.url and item.url not in group.duplicate_urls:
                    group.duplicate_urls.append(item.url)

                # Merge any newly discovered tech tags into the canonical entry
                for t in item.tech:
                    if t not in group.canonical.tech:
                        group.canonical.tech.append(t)

    groups_list = list(groups_map.values())
    unique_count = len(groups_list)
    duplicate_count = total_scanned - unique_count

    return DedupReport(
        groups=groups_list,
        total_scanned=total_scanned,
        unique_count=unique_count,
        duplicate_count=duplicate_count,
        all_technologies=sorted(list(tech_set)),
        unresolved_redirects=unresolved_redirects,
    )
