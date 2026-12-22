"""JavaScript Static Analysis module for extracting hidden API endpoints and secrets."""

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from rich.console import Console

from recon.config import ProfileConfig
from recon.core.extractor import JSEndpointExtractor, is_garbage_js_url, is_noise
from recon.core.encoded_detector import EncodedStringDetector
from recon.core.proxy import build_urllib_opener, build_urllib_ssl_context
from recon.core.target import TargetWorkspace
from recon.parsers.js_analysis import JSEndpoint, JSSecret, EncodedFinding, JSAnalysisReport
from recon.parsers.jsonl_utils import iter_jsonl_records

console = Console()

VENDOR_KEYWORDS = [
    "jquery",
    "bootstrap",
    "react-dom",
    "react.production",
    "vue.runtime",
    "vue.global",
    "vue.min",
    "angular",
    "lodash",
    "moment",
    "fontawesome",
    "font-awesome",
    "core-js",
    "polyfill",
    "popper",
    "modernizr",
    "chart.js",
    "htmx",
    "alpine",
    "tailwind",
    "axios",
    "datatables",
    "select2",
    "swiper",
    "sweetalert",
    "toastr",
    "highlight.js",
    "prism",
    "tinymce",
    "ckeditor",
    "gsap",
    "underscore",
    "backbone",
    "rxjs",
]

_HTML_STATIC_EXTS = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map",
    ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3",
)
_PRIORITY_HTML_HINTS = (
    "/partials", "/profile", "/dashboard", "/preview",
    "/boards", "/tickets", "/admin", "/check-in", "/account", "/settings",
)

# Static Secrets Patterns
SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"""\b(AKIA[0-9A-Z]{16})\b""")),
    (
        "JWT Token",
        re.compile(r"""\b(eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]+)\b"""),
    ),
    (
        "Hardcoded API Key / Secret",
        re.compile(
            r"""(?i)(?:api_key|apikey|app_key|secret|token|auth_token|access_token|client_secret)\s*[:=]\s*['"]([a-zA-Z0-9_\-\.]{16,})['"]"""
        ),
    ),
]

SOURCE_MAP_REGEX = re.compile(r"""(?i)//[#@]\s*sourceMappingURL=([a-zA-Z0-9_\-\./]+\.map)""")


def mask_secret(value: str) -> str:
    """Mask sensitive string to prevent leakage in terminals and markdown reports."""
    val = value.strip()
    if len(val) <= 8:
        return f"{val[:2]}****{val[-2:]}" if len(val) >= 4 else "****"
    return f"{val[:4]}****{val[-4:]}"


def is_vendor_file(filename_or_url: str) -> bool:
    """Check if the JavaScript/asset file is a standard third-party vendor library."""
    raw = (filename_or_url or "").strip()
    if not raw:
        return False
    parsed_path = urllib.parse.urlparse(raw).path if "://" in raw else raw.split("?", 1)[0]
    lower = parsed_path.lower()
    basename = lower.rsplit("/", 1)[-1]
    # Only match against asset filenames or full library paths containing vendor names
    for kw in VENDOR_KEYWORDS:
        if kw in basename or (f"/{kw}" in lower and basename.endswith((".js", ".mjs", ".css", ".map"))):
            return True
    return False


class JSAnalysisModule:
    """Extracts hidden routes and potential secrets from client-side JS bundles."""

    is_vendor_file = staticmethod(is_vendor_file)

    def __init__(self, profile: ProfileConfig):
        self.profile = profile
        self.config = profile.js_analysis

    def _get_ssl_context(self, insecure: bool, proxy: Optional[str] = None) -> ssl.SSLContext:
        return build_urllib_ssl_context(insecure=insecure, proxy=proxy)

    @staticmethod
    def _open_request(
        req: urllib.request.Request,
        timeout: int,
        ssl_ctx: ssl.SSLContext,
        proxy: Optional[str] = None,
    ):
        """Open HTTP request using proxy opener when proxy is set, else standard urlopen."""
        if proxy:
            opener = build_urllib_opener(proxy=proxy, insecure=True)
            return opener.open(req, timeout=timeout)
        return urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx)

    def analyze_content(
        self,
        js_text: str,
        source_url: str,
        is_html: bool = False,
    ) -> Tuple[List[JSEndpoint], List[JSSecret], List[str], List[EncodedFinding]]:
        """Run deep endpoint, secret, and encoded/high-entropy string extraction on code."""
        endpoints: List[JSEndpoint] = []
        secrets: List[JSSecret] = []
        source_maps: List[str] = []

        seen_endpoints: Set[Tuple[str, str]] = set()
        seen_secrets: Set[Tuple[str, str]] = set()

        # 1. Endpoints via JSEndpointExtractor (Template literals, String concat, fetch, axios, xhr, etc.)
        extracted = JSEndpointExtractor.extract(js_text, source_url=source_url)
        for ep in extracted:
            if is_noise(ep.path) or is_garbage_js_url(ep.path, allow_simple_placeholders=True):
                continue
            key = (ep.method.upper(), ep.path)
            if key not in seen_endpoints:
                seen_endpoints.add(key)
                endpoints.append(
                    JSEndpoint(
                        path=ep.path,
                        source_file=source_url,
                        method=ep.method,
                        params=ep.params,
                        hidden_params=ep.hidden_params,
                        context=ep.context,
                    )
                )

        # 2. Legacy Secrets via Pattern Matching
        for label, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(js_text):
                raw_secret = match.group(1).strip()
                masked = mask_secret(raw_secret)
                key = (label, masked)
                if key not in seen_secrets:
                    seen_secrets.add(key)
                    secrets.append(
                        JSSecret(
                            pattern_type=label,
                            masked_value=masked,
                            raw_value=raw_secret,
                            source_file=source_url,
                        )
                    )

        # 3. Source maps
        for match in SOURCE_MAP_REGEX.finditer(js_text):
            map_name = match.group(1).strip()
            if map_name and map_name not in source_maps:
                source_maps.append(map_name)

        # 4. Deep Encoded, Serialized, & High-Entropy Strings Analysis
        encoded_findings = EncodedStringDetector.analyze_text(
            content=js_text,
            source_file=source_url,
            is_html=is_html,
        )

        return endpoints, secrets, source_maps, encoded_findings

    def run(
        self,
        workspace: TargetWorkspace,
        custom_headers: Optional[Dict[str, str]] = None,
        verbose: bool = False,
        proxy: Optional[str] = None,
    ) -> Tuple[Path, JSAnalysisReport]:
        """Analyze discovered JS files and HTML responses from crawl artifacts."""
        crawl_file = workspace.target_dir / "crawl.json"
        katana_file = workspace.raw_dir / "katana_output.jsonl"
        js_urls: List[str] = []

        all_endpoints: List[JSEndpoint] = []
        all_secrets: List[JSSecret] = []
        all_maps: List[str] = []
        all_encoded: List[EncodedFinding] = []
        seen_enc_keys: Set[Tuple[str, str]] = set()
        seen_ep_keys: Set[Tuple[str, str]] = set()
        seen_sec_keys: Set[Tuple[str, str]] = set()
        analyzed_urls: Set[str] = set()

        def merge_results(
            eps: List[JSEndpoint],
            secs: List[JSSecret],
            maps: List[str],
            encs: List[EncodedFinding],
        ) -> None:
            for ep in eps:
                k = (ep.method, ep.path)
                if k not in seen_ep_keys:
                    seen_ep_keys.add(k)
                    all_endpoints.append(ep)
            for sec in secs:
                k = (sec.pattern_type, sec.masked_value)
                if k not in seen_sec_keys:
                    seen_sec_keys.add(k)
                    all_secrets.append(sec)
            all_maps.extend(maps)
            for enc in encs:
                k = (enc.encoding_type, enc.raw_value)
                if k not in seen_enc_keys:
                    seen_enc_keys.add(k)
                    all_encoded.append(enc)

        files_analyzed = 0

        # Phase A: Analyze HTML responses collected during crawl (forms, inline scripts, attributes)
        if katana_file.is_file():
            try:
                for _, data in iter_jsonl_records(katana_file):
                    req_obj = data.get("request")
                    req_obj = req_obj if isinstance(req_obj, dict) else {}
                    resp_obj = data.get("response")
                    resp_obj = resp_obj if isinstance(resp_obj, dict) else {}
                    ep_url = req_obj.get("endpoint") or data.get("url") or workspace.target
                    ep_norm = str(ep_url).rstrip("/")
                    ep_path = urllib.parse.urlparse(str(ep_url)).path.lower()

                    if is_vendor_file(str(ep_url)):
                        continue
                    # Skip static assets/JS in Phase A (non-vendor JS files are handled by Phase B)
                    resp_headers = resp_obj.get("headers") if isinstance(resp_obj.get("headers"), dict) else {}
                    ct = str(resp_headers.get("content-type") or resp_headers.get("Content-Type") or "").lower()
                    if "javascript" in ct or ep_path.endswith(_HTML_STATIC_EXTS):
                        continue

                    body = resp_obj.get("body")
                    if body and isinstance(body, str):
                        analyzed_urls.add(ep_norm)
                        lower_body = body.lower()
                        is_html = (
                            "html" in ct
                            or "<html" in lower_body
                            or "<body" in lower_body
                            or "<form" in lower_body
                            or "<script" in lower_body
                            or "<input" in lower_body
                            or "<div" in lower_body
                            or "<!--" in lower_body
                            or "data-" in lower_body
                        )
                        eps, secs, maps, encs = self.analyze_content(body, ep_url, is_html=is_html)
                        merge_results(eps, secs, maps, encs)
            except Exception:
                pass

        # Phase B: Analyze external JavaScript bundles
        if crawl_file.is_file():
            try:
                crawl_data = json.loads(crawl_file.read_text(encoding="utf-8"))
                raw_items = crawl_data.get("javascript_files") or crawl_data.get("js_files") or []
                for item in raw_items:
                    if isinstance(item, str):
                        u = item
                    elif isinstance(item, dict):
                        u = item.get("url") or item.get("path")
                    else:
                        u = getattr(item, "url", None)
                    if u and u not in js_urls:
                        js_urls.append(u)
            except Exception:
                pass

        effective_proxy = proxy if proxy is not None else (self.profile.general.proxy if self.profile.general else None)
        timeout = self.config.timeout if self.config else 15
        insecure = (self.config.insecure if self.config else True) or bool(effective_proxy)
        max_size = self.config.max_file_size_bytes if self.config else 2 * 1024 * 1024
        ssl_ctx = self._get_ssl_context(insecure=insecure, proxy=effective_proxy)

        headers: Dict[str, str] = {
            "User-Agent": "WebRecon/1.1 (JS Analyzer)",
            "Accept": "*/*",
        }
        if self.profile.general and self.profile.general.custom_headers:
            headers.update(self.profile.general.custom_headers)
        if custom_headers:
            headers.update(custom_headers)

        for url in js_urls:
            # Skip known vendor bundles to avoid lag and false positives
            if is_vendor_file(url):
                if verbose:
                    console.print(f"[dim]Skipping vendor library: {url}[/dim]")
                continue

            # Ensure valid scheme
            full_url = url
            if not full_url.startswith(("http://", "https://")):
                target_base = workspace.target.rstrip("/")
                full_url = f"{target_base}/{full_url.lstrip('/')}"

            try:
                if verbose:
                    console.print(f"[dim]Downloading and analyzing JS: {full_url}...[/dim]")
                req = urllib.request.Request(full_url, headers=headers, method="GET")
                with self._open_request(req, timeout=timeout, ssl_ctx=ssl_ctx, proxy=effective_proxy) as resp:
                    raw_bytes = resp.read(max_size)
                    js_text = raw_bytes.decode("utf-8", errors="replace")

                analyzed_urls.add(full_url.rstrip("/"))
                eps, secs, maps, encs = self.analyze_content(js_text, full_url, is_html=False)
                merge_results(eps, secs, maps, encs)
                files_analyzed += 1

            except Exception as e:
                if verbose:
                    console.print(f"[dim]Error fetching JS {full_url}: {e}[/dim]")

        # Phase C: Fallback fetch & scan of 200 OK HTML endpoints from directory.json not seen in Phase A
        dir_file = workspace.target_dir / "directory.json"
        if dir_file.is_file():
            html_candidates: List[Tuple[int, int, str]] = []
            seen_html: Set[str] = set(analyzed_urls)
            idx_counter = 0
            try:
                dir_data = json.loads(dir_file.read_text(encoding="utf-8"))
                target_base = workspace.target.rstrip("/")
                for item in dir_data.get("items") or []:
                    if item.get("status_code") != 200:
                        continue
                    raw_u = str(item.get("url") or item.get("path") or "").strip()
                    if not raw_u:
                        continue
                    full_u = raw_u if raw_u.startswith(("http://", "https://")) else f"{target_base}/{raw_u.lstrip('/')}"
                    norm_u = full_u.rstrip("/")
                    if norm_u in seen_html or is_vendor_file(full_u):
                        continue
                    u_path = urllib.parse.urlparse(full_u).path.lower()
                    if u_path.endswith(_HTML_STATIC_EXTS):
                        continue
                    seen_html.add(norm_u)
                    prio = 0 if any(h in u_path for h in _PRIORITY_HTML_HINTS) else 1
                    html_candidates.append((prio, idx_counter, full_u))
                    idx_counter += 1
            except Exception:
                pass

            html_candidates.sort(key=lambda entry: (entry[0], entry[1]))
            for _, _, page_url in html_candidates[:25]:
                try:
                    req = urllib.request.Request(page_url, headers=headers, method="GET")
                    with self._open_request(req, timeout=timeout, ssl_ctx=ssl_ctx, proxy=effective_proxy) as resp:
                        ct_hdr = ""
                        resp_hdrs = getattr(resp, "headers", None)
                        if resp_hdrs is not None:
                            ct_hdr = str(resp_hdrs.get("Content-Type") or resp_hdrs.get("content-type") or "").lower()
                        raw_bytes = resp.read(max_size)
                        page_text = raw_bytes.decode("utf-8", errors="replace")

                    if "javascript" in ct_hdr:
                        continue
                    lower_page = page_text.lower()
                    is_html = (
                        "html" in ct_hdr
                        or "<html" in lower_page
                        or "<body" in lower_page
                        or "<form" in lower_page
                        or "<div" in lower_page
                        or "data-" in lower_page
                    )
                    if not is_html:
                        continue

                    eps, secs, maps, encs = self.analyze_content(page_text, page_url, is_html=True)
                    merge_results(eps, secs, maps, encs)
                    files_analyzed += 1
                except Exception:
                    continue

        report = JSAnalysisReport(
            target=workspace.target,
            total_files_analyzed=files_analyzed,
            endpoints=all_endpoints,
            secrets=all_secrets,
            encoded_findings=all_encoded,
            source_maps=list(set(all_maps)),
        )

        out_file = workspace.target_dir / "js_analysis.json"
        out_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

        return out_file, report

