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
from recon.core.extractor import JSEndpointExtractor, is_noise
from recon.core.encoded_detector import EncodedStringDetector
from recon.core.target import TargetWorkspace
from recon.parsers.js_analysis import JSEndpoint, JSSecret, EncodedFinding, JSAnalysisReport

console = Console()

VENDOR_KEYWORDS = [
    "jquery",
    "bootstrap",
    "react-dom",
    "react.production",
    "vue.runtime",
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
]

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
    """Check if the JavaScript file is a standard third-party vendor library."""
    lower = filename_or_url.lower()
    for kw in VENDOR_KEYWORDS:
        if kw in lower:
            return True
    return False


class JSAnalysisModule:
    """Extracts hidden routes and potential secrets from client-side JS bundles."""

    is_vendor_file = staticmethod(is_vendor_file)

    def __init__(self, profile: ProfileConfig):
        self.profile = profile
        self.config = profile.js_analysis

    def _get_ssl_context(self, insecure: bool) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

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
            if is_noise(ep.path):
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

        files_analyzed = 0

        # Phase A: Analyze HTML responses collected during crawl (forms, inline scripts, attributes)
        if katana_file.is_file():
            try:
                with open(katana_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            data = json.loads(line)
                        except Exception:
                            continue

                        req_obj = data.get("request") or {}
                        resp_obj = data.get("response") or {}
                        ep_url = req_obj.get("endpoint") or data.get("url") or workspace.target
                        body = resp_obj.get("body")

                        if body and isinstance(body, str):
                            is_html = (
                                "<html" in body.lower()
                                or "<body" in body.lower()
                                or "<form" in body.lower()
                                or "<script" in body.lower()
                            )
                            eps, secs, maps, encs = self.analyze_content(body, ep_url, is_html=is_html)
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

        timeout = self.config.timeout if self.config else 15
        insecure = self.config.insecure if self.config else True
        max_size = self.config.max_file_size_bytes if self.config else 2 * 1024 * 1024
        ssl_ctx = self._get_ssl_context(insecure=insecure)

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
                with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
                    raw_bytes = resp.read(max_size)
                    js_text = raw_bytes.decode("utf-8", errors="replace")

                eps, secs, maps, encs = self.analyze_content(js_text, full_url, is_html=False)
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
                files_analyzed += 1

            except Exception as e:
                if verbose:
                    console.print(f"[dim]Error fetching JS {full_url}: {e}[/dim]")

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

