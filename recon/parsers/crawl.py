"""Parser for Katana JSONL output, extracting and classifying endpoints and JS files."""

import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urljoin, urlparse
from pydantic import BaseModel, ConfigDict, Field

from recon.core.extractor import extract_from_html, extract_from_js, is_garbage_js_url, is_noise
from recon.core.tech_detector import detect_technologies
from recon.parsers.jsonl_utils import iter_jsonl_records

STATIC_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "tiff",
    "css", "woff", "woff2", "ttf", "eot", "otf",
    "mp4", "avi", "mov", "wmv", "mp3", "wav", "ogg", "flac",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "zip", "tar", "gz", "7z", "rar",
}

API_PATTERNS = [
    r"/(?:api|v[0-9]+|rest|graphql|swagger|openapi)(?:/.*)?$",
    r"/(?:admin|administrator|manager|dashboard|cpanel|panel)(?:/.*)?$",
    r"/(?:auth|login|logout|register|signup|signin|signout|oauth|token|user|users|session|password|reset)(?:/.*)?$",
    r"/(?:partials|cities|airports|tickets|trips|search|newsletter|check-in|profile|billing|payment|boards|notifications)(?:/.*)?$",
]

SENSITIVE_PARAM_KEYS = {
    "id", "user", "file", "page", "url", "redirect", "token", "key",
    "cmd", "exec", "path", "dest", "view", "load", "debug", "admin", "q",
}


class CrawlItem(BaseModel):
    """Normalized entry for a crawled URL/endpoint."""
    model_config = ConfigDict(extra="ignore")

    url: str
    path: str
    method: str = "GET"
    category: str  # "javascript", "api_interesting", "standard"
    source: Optional[str] = None
    status_code: Optional[int] = None
    tag: Optional[str] = None
    params: List[str] = Field(default_factory=list)
    hidden_params: List[str] = Field(default_factory=list)
    context: Optional[str] = None  # form, htmx, fetch, axios, xhr, etc.
    raw: Dict[str, Any] = Field(default_factory=dict)


class CrawlReport(BaseModel):
    """Aggregated crawler report separating JS files, API/interesting endpoints, and standard URLs."""
    model_config = ConfigDict(extra="ignore")

    target: str
    total_found: int = 0
    javascript_files: List[CrawlItem] = Field(default_factory=list)
    api_endpoints: List[CrawlItem] = Field(default_factory=list)
    standard_urls: List[CrawlItem] = Field(default_factory=list)
    technologies: List[str] = Field(default_factory=list)


def is_static_asset(path: str) -> bool:
    """Check if the path points to an unwanted static resource."""
    clean_path = path.lower().split("?")[0].split("#")[0]
    parts = clean_path.rsplit(".", 1)
    if len(parts) > 1 and parts[1] in STATIC_EXTENSIONS:
        return True
    return False


def classify_crawl_endpoint(url: str) -> str:
    """Classify crawled URL into: 'javascript', 'api_interesting', or 'standard'."""
    parsed = urlparse(url)
    clean_path = parsed.path or "/"
    lower_path = clean_path.lower()

    # 1. JavaScript Files
    if lower_path.endswith((".js", ".mjs")):
        return "javascript"

    # 2. API / High-Interest path regex patterns
    for pattern in API_PATTERNS:
        if re.search(pattern, lower_path):
            return "api_interesting"

    # 3. Sensitive Query Parameters (potential SQLi, IDOR, SSRF, LFI)
    if parsed.query:
        params = parse_qs(parsed.query)
        for param_key in params.keys():
            if param_key.lower() in SENSITIVE_PARAM_KEYS:
                return "api_interesting"

    # 4. Standard application URL
    return "standard"


def parse_crawl_output(raw_file: Path, target: str) -> CrawlReport:
    """Parse katana JSONL output stream, extract endpoints from response bodies, and categorize."""
    if not raw_file.is_file():
        return CrawlReport(target=target)

    js_items: List[CrawlItem] = []
    api_items: List[CrawlItem] = []
    standard_items: List[CrawlItem] = []
    seen_map: Dict[tuple, CrawlItem] = {}
    tech_set = set()

    def register_item(
        url_val: str,
        path_val: str,
        method_val: str,
        cat_val: str,
        source_val: Optional[str] = None,
        status_val: Optional[int] = None,
        tag_val: Optional[str] = None,
        params_val: Optional[List[str]] = None,
        hidden_val: Optional[List[str]] = None,
        ctx_val: Optional[str] = None,
        raw_val: Optional[Dict[str, Any]] = None,
    ):
        # Reject JS expression garbage URLs before registering
        if is_garbage_js_url(path_val, allow_simple_placeholders=True) or is_garbage_js_url(url_val, allow_simple_placeholders=True):
            return

        # 1. Normalize path to clean base_path (removing query strings)
        parsed_p = urlparse(path_val if "://" in path_val else f"http://dummy{path_val}")
        base_path = parsed_p.path or "/"

        # Extract any query parameters present in the URL / path
        extracted_params = list(parse_qs(parsed_p.query).keys()) if parsed_p.query else []
        all_params = list(params_val or [])
        for ep in extracted_params:
            if ep not in all_params:
                all_params.append(ep)

        # Build clean base URL without trailing query string
        parsed_u = urlparse(url_val)
        clean_url = f"{parsed_u.scheme}://{parsed_u.netloc}{base_path}" if parsed_u.netloc else url_val.split("?")[0]

        norm_key = (method_val.upper(), base_path)
        if norm_key in seen_map:
            existing = seen_map[norm_key]
            for p in all_params:
                if p not in existing.params:
                    existing.params.append(p)
            for hp in (hidden_val or []):
                if hp not in existing.hidden_params:
                    existing.hidden_params.append(hp)
            if (not existing.context or existing.context == "crawl_request") and ctx_val and ctx_val != "crawl_request":
                existing.context = ctx_val
            if not existing.status_code and status_val:
                existing.status_code = status_val
            if not existing.tag and tag_val:
                existing.tag = tag_val
            if cat_val == "api_interesting" and existing.category == "standard":
                existing.category = "api_interesting"
                if existing in standard_items:
                    standard_items.remove(existing)
                if existing not in api_items:
                    api_items.append(existing)
            return

        item = CrawlItem(
            url=clean_url,
            path=base_path,
            method=method_val.upper(),
            category=cat_val,
            source=source_val,
            status_code=status_val,
            tag=tag_val,
            params=all_params,
            hidden_params=hidden_val or [],
            context=ctx_val,
            raw=raw_val or {},
        )
        seen_map[norm_key] = item

        if cat_val == "javascript":
            js_items.append(item)
        elif cat_val == "api_interesting":
            api_items.append(item)
        else:
            standard_items.append(item)

    for _, data in iter_jsonl_records(raw_file):
        req_raw = data.get("request")
        req = req_raw if isinstance(req_raw, dict) else {}
        resp_raw = data.get("response")
        resp = resp_raw if isinstance(resp_raw, dict) else {}

        url = req.get("endpoint") or data.get("endpoint") or data.get("url") or ""
        url = str(url).strip()
        if not url:
            continue

        parsed = urlparse(url)
        path = parsed.path or "/"

        # Filter out static assets and JS garbage URLs (e.g. /%5C%22+urlStr+%22, /<window.location.host>)
        if (
            is_static_asset(path)
            or is_garbage_js_url(url, allow_simple_placeholders=False)
            or is_garbage_js_url(path, allow_simple_placeholders=False)
            or is_noise(path)
        ):
            continue

        method = str(req.get("method") or data.get("method") or "GET")
        category = classify_crawl_endpoint(url)
        status_code = resp.get("status_code") if isinstance(resp, dict) else None
        source = req.get("source") or data.get("source") or None
        tag = req.get("tag") or data.get("tag") or None

        register_item(
            url_val=url,
            path_val=url,
            method_val=method,
            cat_val=category,
            source_val=source,
            status_val=status_code,
            tag_val=tag,
            ctx_val="crawl_request",
            raw_val=data,
        )

        # Deep response body extraction & tech detection
        body = resp.get("body") if isinstance(resp, dict) else None
        headers = resp.get("headers") if isinstance(resp, dict) else {}

        # Tech detection on response headers, body, and request cookies
        c_cookies = None
        if isinstance(req, dict):
            c_cookies = req.get("raw")
            if not c_cookies and isinstance(req.get("headers"), dict):
                c_cookies = req.get("headers").get("cookie") or req.get("headers").get("Cookie")

        found_tech = detect_technologies(
            headers=headers if isinstance(headers, dict) else None,
            body=body if isinstance(body, str) else None,
            cookies=c_cookies if isinstance(c_cookies, str) else None,
        )
        for t in found_tech:
            tech_set.add(t)

        if body and isinstance(body, str):
            content_type = ""
            if isinstance(headers, dict):
                content_type = (headers.get("content-type") or headers.get("Content-Type") or "").lower()

            discovered_eps = []
            if "javascript" in content_type or url.endswith((".js", ".mjs")):
                discovered_eps = extract_from_js(body, source_url=url)
            elif (
                "html" in content_type
                or "<html" in body.lower()
                or "<form" in body.lower()
                or "hx-" in body.lower()
                or "<script" in body.lower()
            ):
                html_eps, _ = extract_from_html(body, source_url=url)
                discovered_eps = html_eps
            elif "<form" in body.lower() or "hx-" in body.lower():
                html_eps, _ = extract_from_html(body, source_url=url)
                discovered_eps = html_eps
            elif "fetch(" in body or "axios." in body or "function(" in body:
                discovered_eps = extract_from_js(body, source_url=url)

            for ep in discovered_eps:
                ep_path = ep.path
                if is_noise(ep_path) or is_static_asset(ep_path):
                    continue

                # Construct full absolute URL
                if ep_path.startswith(("http://", "https://")):
                    full_ep_url = ep_path
                else:
                    base_join = url or target
                    full_ep_url = urljoin(base_join, ep_path)

                ep_cat = classify_crawl_endpoint(full_ep_url)
                if ep.context in ("htmx", "form", "fetch", "axios", "xhr", "ajax"):
                    ep_cat = "api_interesting"

                register_item(
                    url_val=full_ep_url,
                    path_val=ep_path,
                    method_val=ep.method,
                    cat_val=ep_cat,
                    source_val=url,
                    tag_val=ep.tag or ep.context,
                    params_val=ep.params,
                    hidden_val=ep.hidden_params,
                    ctx_val=ep.context,
                    raw_val={"extracted": True, "context": ep.context},
                )

    total = len(js_items) + len(api_items) + len(standard_items)

    return CrawlReport(
        target=target,
        total_found=total,
        javascript_files=js_items,
        api_endpoints=api_items,
        standard_urls=standard_items,
        technologies=sorted(list(tech_set)),
    )
