"""Unified parser for feroxbuster and ffuf directory/file fuzzing output."""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from pydantic import BaseModel, ConfigDict, Field

from recon.parsers.jsonl_utils import iter_jsonl_records

SENSITIVE_PATTERNS = [
    r"\.(?:bak|old|orig|backup|save|swp|tmp|temp)$",
    r"\.(?:zip|tar\.gz|tar|gz|7z|rar|bz2)$",
    r"\.(?:sql|db|sqlite|dump)$",
    r"\.(?:env|config|conf|ini|yml|yaml|properties)$",
    r"\.(?:git|svn|hg)(?:/.*)?$",
    r"\.(?:log|key|pem|crt)$",
    r"/(?:admin|administrator|manager|cpanel|phpmyadmin|dashboard)(?:/.*)?$",
    r"/(?:robots\.txt|sitemap\.xml|\.htaccess|\.htpasswd|web\.config)$",
]

STATIC_MEDIA_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".bmp", ".tiff",
    ".css",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg",
}


def is_static_media(path_or_url: str) -> bool:
    """Return True if path or URL points to a static media or style asset."""
    parsed = urlparse(path_or_url)
    clean_path = (parsed.path or path_or_url).lower().split("?")[0].split("#")[0]
    return any(clean_path.endswith(ext) for ext in STATIC_MEDIA_EXTENSIONS)


class DirectoryItem(BaseModel):
    """Normalized representation of a discovered directory or file endpoint."""
    model_config = ConfigDict(extra="ignore")

    url: str
    path: str
    status_code: int
    content_length: int
    word_count: Optional[int] = None
    line_count: Optional[int] = None
    redirect_location: Optional[str] = None
    category: str = "Other"
    is_sensitive: bool = False
    source: str = "fuzz"
    raw: Dict[str, Any] = Field(default_factory=dict)


class DirectoryReport(BaseModel):
    """Aggregated report of directory and file discovery results."""
    model_config = ConfigDict(extra="ignore")

    target: str
    tool_used: str
    items: List[DirectoryItem] = Field(default_factory=list)
    total_found: int = 0
    status_summary: Dict[str, int] = Field(default_factory=dict)

    @property
    def sensitive_items(self) -> List[DirectoryItem]:
        return [i for i in self.items if i.is_sensitive]

    @property
    def logic_items(self) -> List[DirectoryItem]:
        """Endpoints excluding static media and styling files (.jpg, .png, .css, .woff...)."""
        return [i for i in self.items if not is_static_media(i.path)]

    @property
    def media_items(self) -> List[DirectoryItem]:
        """Discovered static media and styling files."""
        return [i for i in self.items if is_static_media(i.path)]

    @property
    def ok_items(self) -> List[DirectoryItem]:
        return [i for i in self.items if 200 <= i.status_code < 300 and not i.is_sensitive]

    @property
    def redirect_items(self) -> List[DirectoryItem]:
        return [i for i in self.items if 300 <= i.status_code < 400]

    @property
    def forbidden_items(self) -> List[DirectoryItem]:
        return [i for i in self.items if i.status_code in (401, 403)]


def classify_entry(path: str, status_code: int) -> tuple[str, bool]:
    """Classify the endpoint into actionable pentesting categories."""
    lower_path = path.lower()
    is_sensitive = False

    for pat in SENSITIVE_PATTERNS:
        if re.search(pat, lower_path):
            is_sensitive = True
            break

    if is_sensitive:
        category = "Sensitive / Backup"
    elif 200 <= status_code < 300:
        category = "200 OK"
    elif 300 <= status_code < 400:
        category = "30x Redirect"
    elif status_code in (401, 403):
        category = "403 Forbidden"
    elif status_code >= 500:
        category = "50x Error"
    else:
        category = f"{status_code} Response"

    return category, is_sensitive


def extract_path(url: str) -> str:
    """Extract clean URL path from a full URL."""
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return path


def parse_feroxbuster_output(raw_file: Path, target: str) -> DirectoryReport:
    """Parse feroxbuster JSONL output file."""
    if not raw_file.is_file():
        return DirectoryReport(target=target, tool_used="feroxbuster")

    items: List[DirectoryItem] = []
    seen = set()
    summary: Dict[str, int] = {}

    for _, data in iter_jsonl_records(raw_file):
        # Only process lines where type is "response"
        if data.get("type") != "response":
            continue

        # Filter out wildcard/soft-404 responses
        if data.get("wildcard") is True:
            continue

        url = data.get("url") or ""
        if not url:
            continue

        status = int(data.get("status", 0))
        content_length = int(data.get("content_length", 0))
        path = data.get("path") or extract_path(url)

        # Deduplication key: normalized path + status
        norm_key = (path.rstrip("/") or "/", status)
        if norm_key in seen:
            continue
        seen.add(norm_key)

        # Check redirect headers
        headers = data.get("headers")
        headers = headers if isinstance(headers, dict) else {}
        redirect_loc = headers.get("location") or headers.get("Location")

        category, is_sensitive = classify_entry(path, status)
        summary[category] = summary.get(category, 0) + 1

        item = DirectoryItem(
            url=url,
            path=path,
            status_code=status,
            content_length=content_length,
            word_count=data.get("word_count"),
            line_count=data.get("line_count"),
            redirect_location=redirect_loc,
            category=category,
            is_sensitive=is_sensitive,
            raw=data,
        )
        items.append(item)

    return DirectoryReport(
        target=target,
        tool_used="feroxbuster",
        items=items,
        total_found=len(items),
        status_summary=summary,
    )


def parse_ffuf_dir_output(raw_file: Path, target: str) -> DirectoryReport:
    """Parse ffuf directory fuzzing JSON output file."""
    if not raw_file.is_file():
        return DirectoryReport(target=target, tool_used="ffuf")

    try:
        with open(raw_file, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read().strip()
            if not content:
                return DirectoryReport(target=target, tool_used="ffuf")
            data = json.loads(content)
    except (json.JSONDecodeError, OSError):
        return DirectoryReport(target=target, tool_used="ffuf")

    raw_results = data.get("results") or []
    items: List[DirectoryItem] = []
    seen = set()
    summary: Dict[str, int] = {}

    for entry in raw_results:
        url = entry.get("url") or ""
        input_data = entry.get("input") or {}
        fuzz_val = input_data.get("FUZZ") if isinstance(input_data, dict) else str(input_data)

        path = extract_path(url) if url else f"/{fuzz_val}"
        status = int(entry.get("status", 0))
        content_length = int(entry.get("length", 0))

        # Deduplication key: normalized path + status
        norm_key = (path.rstrip("/") or "/", status)
        if norm_key in seen:
            continue
        seen.add(norm_key)

        redirect_loc = entry.get("redirectlocation") or None

        category, is_sensitive = classify_entry(path, status)
        summary[category] = summary.get(category, 0) + 1

        item = DirectoryItem(
            url=url or f"{target.rstrip('/')}{path}",
            path=path,
            status_code=status,
            content_length=content_length,
            word_count=entry.get("words"),
            line_count=entry.get("lines"),
            redirect_location=redirect_loc if redirect_loc else None,
            category=category,
            is_sensitive=is_sensitive,
            raw=entry,
        )
        items.append(item)

    return DirectoryReport(
        target=target,
        tool_used="ffuf",
        items=items,
        total_found=len(items),
        status_summary=summary,
    )


def parse_directory_output(raw_file: Path, target: str, tool: str) -> DirectoryReport:
    """Unified entry point to parse directory fuzzing results."""
    if tool.lower() == "ffuf":
        return parse_ffuf_dir_output(raw_file, target)
    return parse_feroxbuster_output(raw_file, target)


def merge_discovered_paths_into_directory(
    report: Optional[DirectoryReport],
    candidates: List[Dict[str, Any]],
    target: str,
    source: str = "crawl",
) -> tuple[DirectoryReport, int]:
    """Merge newly discovered URLs/paths (e.g. from crawl or js_analysis) into a DirectoryReport.

    Classifies each new path via classify_entry so sensitive files discovered during crawling
    are highlighted alongside directory fuzzing results without duplicating existing entries.
    """
    if report is None:
        report = DirectoryReport(target=target, tool_used=source)

    existing_paths = {(i.path.rstrip("/") or "/") for i in report.items}
    base_clean = target.rstrip("/")
    added = 0

    for entry in candidates:
        raw_url = str(entry.get("url") or "").strip()
        raw_path = str(entry.get("path") or "").strip()
        if not raw_path and raw_url:
            raw_path = extract_path(raw_url)
        if not raw_path or "<" in raw_path or ">" in raw_path:
            continue
        if is_static_media(raw_path):
            continue

        norm_path = raw_path.split("?")[0].split("#")[0].rstrip("/") or "/"
        if norm_path in existing_paths:
            continue

        status_code = int(entry.get("status_code") or 200)
        category, is_sensitive = classify_entry(norm_path, status_code)
        full_url = raw_url if raw_url.startswith(("http://", "https://")) else f"{base_clean}{norm_path}"

        report.items.append(
            DirectoryItem(
                url=full_url,
                path=norm_path,
                status_code=status_code,
                content_length=int(entry.get("content_length") or 0),
                category=category,
                is_sensitive=is_sensitive,
                source=source,
                raw={"synced_from": source},
            )
        )
        existing_paths.add(norm_path)
        report.status_summary[category] = report.status_summary.get(category, 0) + 1
        added += 1

    report.total_found = len(report.items)
    return report, added
