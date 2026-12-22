"""Technology Fingerprinting Engine.

Multi-layered, declarative technology stack detection combining:
1. HTTP Response Headers (Server, X-Powered-By, Set-Cookie, etc.)
2. HTML / DOM analysis (meta generator, hidden inputs, framework DOM markers, static paths)
3. Favicon MurmurHash3 calculation matching Shodan & FavFreak databases
4. Nmap service banners & OS fingerprints

Signatures are externalized into YAML/JSON files for easy extensibility.
"""

import codecs
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

import urllib3
from pydantic import BaseModel, Field

# Suppress insecure SSL warnings for pentesting CTF/labs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ==============================================================================
# 1. Pure-Python MurmurHash3 (32-bit signed x86) for Favicon Hashing
# ==============================================================================

def murmurhash3_32(key: bytes, seed: int = 0) -> int:
    """Pure-Python implementation of 32-bit MurmurHash3 (x86), matching mmh3.hash()."""
    c1 = 0xcc9e2d51
    c2 = 0x1b873593
    length = len(key)
    h = seed & 0xffffffff

    n_blocks = length // 4
    for i in range(n_blocks):
        k = int.from_bytes(key[i * 4:(i + 1) * 4], byteorder="little", signed=False)
        k = (k * c1) & 0xffffffff
        k = ((k << 15) | (k >> 17)) & 0xffffffff
        k = (k * c2) & 0xffffffff

        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xffffffff
        h = ((h * 5) + 0xe6546b64) & 0xffffffff

    tail = key[n_blocks * 4:]
    k = 0
    tail_len = len(tail)
    if tail_len == 3:
        k ^= tail[2] << 16
    if tail_len >= 2:
        k ^= tail[1] << 8
    if tail_len >= 1:
        k ^= tail[0]
        k = (k * c1) & 0xffffffff
        k = ((k << 15) | (k >> 17)) & 0xffffffff
        k = (k * c2) & 0xffffffff
        h ^= k

    h ^= length
    h ^= (h >> 16)
    h = (h * 0x85ebca6b) & 0xffffffff
    h ^= (h >> 13)
    h = (h * 0xc2b2ae35) & 0xffffffff
    h ^= (h >> 16)

    # Return signed 32-bit integer standard in Shodan / FavFreak
    if h >= 0x80000000:
        return h - 0x100000000
    return h


def compute_favicon_hash(content: bytes) -> int:
    """Compute Shodan-compatible MurmurHash3 of base64-encoded favicon content."""
    if not content:
        return 0
    # Standard Shodan favicon hash encodes base64 with newlines every 76 chars (RFC 2045)
    b64_content = codecs.encode(content, "base64")
    return murmurhash3_32(b64_content)


# ==============================================================================
# 2. Data Models (Signatures, Evidences, Reports)
# ==============================================================================

class Evidence(BaseModel):
    """Specific evidence that triggered a technology detection rule."""
    rule_type: str  # header, cookie, dom, meta, favicon_hash, banner
    source: str     # name of header, tag, or url
    matched_value: str
    confidence: int = 100


class DetectedTech(BaseModel):
    """Detailed fingerprint result for a single detected technology."""
    name: str
    version: Optional[str] = None
    category: str = "General"
    confidence: int = 100
    evidences: List[Evidence] = Field(default_factory=list)

    @property
    def display_name(self) -> str:
        """Formatted name with version if available."""
        if self.version:
            return f"{self.name} {self.version}".strip()
        return self.name


class TechFingerprintReport(BaseModel):
    """Aggregated report of tech stack fingerprinting for a target."""
    target: str
    technologies: List[DetectedTech] = Field(default_factory=list)
    favicon_hash: Optional[int] = None
    favicon_url: Optional[str] = None
    status_code: Optional[int] = None
    raw_headers: Dict[str, str] = Field(default_factory=dict)

    @property
    def names(self) -> List[str]:
        """Convenient list of technology display names."""
        return [t.display_name for t in self.technologies]


class TechRule(BaseModel):
    """Individual detection rule."""
    type: str  # header, cookie, dom, meta, favicon_hash, banner, body
    name: Optional[str] = None  # header name, meta name
    pattern: Optional[str] = None
    hash: Optional[int] = None
    version_group: Optional[int] = None
    confidence: int = 80


class Signature(BaseModel):
    """Signature entry mapping rules to a technology."""
    id: str
    name: str
    category: str = "General"
    rules: List[TechRule] = Field(default_factory=list)


# ==============================================================================
# 3. Default In-Memory Fallback Signatures
# ==============================================================================

DEFAULT_SIGNATURES_FILE = Path(__file__).resolve().parent.parent / "rules" / "tech_signatures.yaml"

# Lightweight HTB application/CMS signatures matched against HTML <title>, JS filenames, and paths
HTB_APP_SIGNATURES: List[Dict[str, Any]] = [
    {"name": "FreePBX", "category": "Web Application", "title_re": r"(?i)\bfreepbx\b", "asset_re": r"(?i)\bfreepbx(?:\.min)?\.js(?:\?[^\"'\s]*?(?:load_version|ver|version)=v?([0-9]+(?:\.[0-9]+)+))?"},
    {"name": "Grafana", "category": "Monitoring", "title_re": r"(?i)\bgrafana\b", "asset_re": r"(?i)(?:grafana\.|public/build/grafana)"},
    {"name": "GitLab", "category": "DevOps", "title_re": r"(?i)\bgitlab\b", "asset_re": r"(?i)/assets/webpack/gitlab"},
    {"name": "Jenkins", "category": "CI/CD", "title_re": r"(?i)\bjenkins\b", "asset_re": r"(?i)(?:/static/[a-f0-9]+/scripts/hudson-behavior\.js|/j_acegi_security_check)"},
    {"name": "Gitea", "category": "DevOps", "title_re": r"(?i)\bgitea\b", "asset_re": r"(?i)gitea\.js"},
    {"name": "WordPress", "category": "CMS", "title_re": r"(?i)\bwordpress\b", "asset_re": r"(?i)/wp-(?:content|includes)/"},
    {"name": "Joomla", "category": "CMS", "title_re": r"(?i)\bjoomla\b", "asset_re": r"(?i)/media/jui/js/|/administrator/index\.php"},
    {"name": "Drupal", "category": "CMS", "title_re": r"(?i)\bdrupal\b", "asset_re": r"(?i)drupal\.js|/sites/default/files/"},
    {"name": "Moodle", "category": "LMS", "title_re": r"(?i)\bmoodle\b", "asset_re": r"(?i)/lib/javascript\.php|moodle-core"},
    {"name": "Nextcloud", "category": "Collaboration", "title_re": r"(?i)\bnextcloud\b", "asset_re": r"(?i)/apps/files/|nextcloud\.js"},
    {"name": "OwnCloud", "category": "Collaboration", "title_re": r"(?i)\bowncloud\b", "asset_re": r"(?i)owncloud\.js|/core/js/oc\.js"},
    {"name": "Roundcube", "category": "Webmail", "title_re": r"(?i)\broundcube\b", "asset_re": r"(?i)rcmail\.js|program/js/app\.min\.js"},
    {"name": "phpMyAdmin", "category": "Database Admin", "title_re": r"(?i)\bphpmyadmin\b", "asset_re": r"(?i)phpmyadmin|js/dist/ajax\.js"},
    {"name": "Zabbix", "category": "Monitoring", "title_re": r"(?i)\bzabbix\b", "asset_re": r"(?i)zabbix\.php|jsLoader\.php"},
    {"name": "Nagios XI", "category": "Monitoring", "title_re": r"(?i)\bnagios\s*xi\b", "asset_re": r"(?i)/nagiosxi/"},
    {"name": "Nagios", "category": "Monitoring", "title_re": r"(?i)\bnagios\b", "asset_re": r"(?i)/nagios/cgi-bin/"},
    {"name": "Webmin", "category": "Admin Panel", "title_re": r"(?i)\bwebmin\b", "asset_re": r"(?i)session_login\.cgi"},
    {"name": "Plesk", "category": "Admin Panel", "title_re": r"(?i)\bplesk\b", "asset_re": r"(?i)/cp/javascript/plesk"},
    {"name": "Splunk", "category": "SIEM", "title_re": r"(?i)\bsplunk\b", "asset_re": r"(?i)/en-US/static/@|splunk\.js"},
    {"name": "Kibana", "category": "Monitoring", "title_re": r"(?i)\bkibana\b", "asset_re": r"(?i)kibana\.bundle\.js|/app/kibana"},
    {"name": "Metabase", "category": "BI", "title_re": r"(?i)\bmetabase\b", "asset_re": r"(?i)app/dist/app-main\..*\.js|metabase"},
    {"name": "Keycloak", "category": "IAM", "title_re": r"(?i)\bkeycloak\b", "asset_re": r"(?i)/auth/realms/|keycloak\.js"},
    {"name": "ArgoCD", "category": "DevOps", "title_re": r"(?i)\bargo\s*cd\b", "asset_re": r"(?i)/assets/argo"},
    {"name": "Portainer", "category": "Containers", "title_re": r"(?i)\bportainer\b", "asset_re": r"(?i)portainer\..*\.js"},
]

_HTML_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")

INLINE_DEFAULT_SIGNATURES: List[Dict[str, Any]] = [
    {
        "id": "nginx",
        "name": "Nginx",
        "category": "Web Server",
        "rules": [
            {"type": "header", "name": "server", "pattern": r"(?i)\bnginx(?:/([0-9\.]+))?", "version_group": 1, "confidence": 95}
        ]
    },
    {
        "id": "apache",
        "name": "Apache",
        "category": "Web Server",
        "rules": [
            {"type": "header", "name": "server", "pattern": r"(?i)\bapache(?:/([0-9\.]+))?", "version_group": 1, "confidence": 95}
        ]
    },
    {
        "id": "echo-go",
        "name": "Echo (Go)",
        "category": "Backend Framework",
        "rules": [
            {"type": "header", "name": "x-powered-by", "pattern": r"(?i)\becho\b", "confidence": 100}
        ]
    },
    {
        "id": "go",
        "name": "Go",
        "category": "Programming Language",
        "rules": [
            {"type": "header", "name": "x-powered-by", "pattern": r"(?i)\becho\b", "confidence": 95}
        ]
    },
    {
        "id": "htmx",
        "name": "HTMX",
        "category": "Frontend Framework",
        "rules": [
            {"type": "dom", "pattern": r"(?i)(?:src=[\"'][^\"']*htmx(?:\.min)?\.js|hx-(?:get|post|target|swap|boost)=)", "confidence": 95}
        ]
    },
    {
        "id": "jwt",
        "name": "JWT Authentication",
        "category": "Authentication",
        "rules": [
            {"type": "cookie", "pattern": r"(?i)\b(?:session_)?token=eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\.", "confidence": 90}
        ]
    },
    {
        "id": "spring-boot",
        "name": "Spring Boot",
        "category": "Backend Framework",
        "rules": [
            {"type": "header", "name": "x-application-context", "pattern": r".*", "confidence": 95},
            {"type": "body", "pattern": r"(?i)Whitelabel Error Page", "confidence": 95},
            {"type": "favicon_hash", "hash": 116323821, "confidence": 95},
            {"type": "favicon_hash", "hash": 1356885820, "confidence": 95}
        ]
    },
    {
        "id": "laravel",
        "name": "Laravel",
        "category": "Backend Framework",
        "rules": [
            {"type": "cookie", "pattern": r"(?i)\blaravel_session=", "confidence": 90},
            {"type": "dom", "pattern": r"(?i)<input[^>]+name=[\"']_token[\"']", "confidence": 85},
            {"type": "favicon_hash", "hash": 986506307, "confidence": 95},
            {"type": "favicon_hash", "hash": 427005470, "confidence": 95}
        ]
    },
    {
        "id": "django",
        "name": "Django",
        "category": "Backend Framework",
        "rules": [
            {"type": "cookie", "pattern": r"(?i)\bcsrftoken=", "confidence": 85},
            {"type": "dom", "pattern": r"(?i)<input[^>]+name=[\"']csrfmiddlewaretoken[\"']", "confidence": 95}
        ]
    },
    {
        "id": "asp-net",
        "name": "ASP.NET",
        "category": "Backend Framework",
        "rules": [
            {"type": "header", "name": "x-powered-by", "pattern": r"(?i)\basp\.net\b", "confidence": 90},
            {"type": "header", "name": "x-aspnet-version", "pattern": r"([0-9\.]+)", "version_group": 1, "confidence": 95},
            {"type": "dom", "pattern": r"(?i)id=[\"']__VIEWSTATE[\"']", "confidence": 95},
            {"type": "cookie", "pattern": r"(?i)\basp\.net_sessionid=", "confidence": 90}
        ]
    },
    {
        "id": "debian-linux",
        "name": "Debian Linux",
        "category": "Operating System",
        "rules": [
            {"type": "banner", "pattern": r"(?i)\bdebian\b", "confidence": 95}
        ]
    },
    {
        "id": "openssh",
        "name": "OpenSSH",
        "category": "Service",
        "rules": [
            {"type": "banner", "pattern": r"(?i)\bopenssh(?:[\s/]([0-9\.]+[a-z0-9]*))?", "version_group": 1, "confidence": 95}
        ]
    }
]


# ==============================================================================
# 4. TechDetector Core Engine
# ==============================================================================

class TechDetector:
    """Multi-layer Tech Stack Fingerprinting Engine with externalized signatures."""

    def __init__(self, signatures_file: Optional[Path] = None):
        self.signatures: List[Signature] = []
        self._compiled_regexes: Dict[str, re.Pattern] = {}
        self.load_signatures(signatures_file or DEFAULT_SIGNATURES_FILE)

    def load_signatures(self, file_path: Path):
        """Load technology signatures from YAML/JSON file or fallback to inline defaults."""
        raw_list = None
        if file_path and file_path.is_file():
            try:
                import yaml
                with open(file_path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                    if isinstance(data, dict):
                        raw_list = data.get("signatures", [])
                    elif isinstance(data, list):
                        raw_list = data
            except Exception:
                raw_list = None

        if not raw_list:
            raw_list = INLINE_DEFAULT_SIGNATURES

        self.signatures = []
        for item in raw_list:
            try:
                sig = Signature(**item)
                self.signatures.append(sig)
                # Precompile regex patterns for performance
                for r in sig.rules:
                    if r.pattern and r.pattern not in self._compiled_regexes:
                        try:
                            self._compiled_regexes[r.pattern] = re.compile(r.pattern)
                        except re.error:
                            pass
            except Exception:
                continue

    def analyze(
        self,
        headers: Optional[Dict[str, Any]] = None,
        body: Optional[str] = None,
        cookies: Optional[str] = None,
        favicon_hash: Optional[int] = None,
        service_banners: Optional[List[str]] = None,
        existing_tech: Optional[List[str]] = None,
        title: Optional[str] = None,
        urls: Optional[List[str]] = None,
    ) -> List[DetectedTech]:
        """Perform multi-layer fingerprinting against loaded signatures."""
        detected_map: Dict[str, DetectedTech] = {}

        # 1. Seed with existing technologies if provided
        if existing_tech:
            for t in existing_tech:
                if t and t.strip():
                    name_clean = t.strip()
                    # Check if version is embedded in string (e.g., "Nginx 1.24")
                    parts = name_clean.split(" ", 1)
                    if len(parts) == 2 and re.match(r"^[0-9\.]+$", parts[1]):
                        base_name, ver = parts[0], parts[1]
                    else:
                        base_name, ver = name_clean, None

                    detected_map[base_name] = DetectedTech(
                        name=base_name,
                        version=ver,
                        confidence=80,
                        evidences=[Evidence(rule_type="existing", source="cli/httpx", matched_value=t, confidence=80)]
                    )

        norm_headers: Dict[str, str] = {}
        if headers:
            norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}

        # 2. Extract meta tags from HTML body
        meta_tags: Dict[str, str] = {}
        if body:
            # Quick regex extraction of <meta name="..." content="...">
            for m in re.finditer(r"""(?i)<meta\s+[^>]*name=["']([^"']+)["'][^>]*content=["']([^"']*)["']""", body):
                meta_tags[m.group(1).lower()] = m.group(2)
            for m in re.finditer(r"""(?i)<meta\s+[^>]*content=["']([^"']*)["'][^>]*name=["']([^"']+)["']""", body):
                meta_tags[m.group(2).lower()] = m.group(1)

        # 3. Match against each signature
        for sig in self.signatures:
            matches_for_sig: List[Evidence] = []
            extracted_version: Optional[str] = None

            for rule in sig.rules:
                # Rule Type: Header
                if rule.type == "header" and rule.name:
                    h_val = norm_headers.get(rule.name.lower(), "")
                    if h_val and rule.pattern:
                        rx = self._compiled_regexes.get(rule.pattern) or re.compile(rule.pattern)
                        m = rx.search(h_val)
                        if m:
                            matches_for_sig.append(Evidence(
                                rule_type="header",
                                source=rule.name,
                                matched_value=h_val,
                                confidence=rule.confidence
                            ))
                            if rule.version_group and m.lastindex and m.lastindex >= rule.version_group:
                                extracted_version = m.group(rule.version_group)

                # Rule Type: Cookie
                elif rule.type == "cookie" and rule.pattern:
                    rx = self._compiled_regexes.get(rule.pattern) or re.compile(rule.pattern)
                    # Test Set-Cookie header
                    set_cookie = norm_headers.get("set-cookie", "")
                    if set_cookie and rx.search(set_cookie):
                        matches_for_sig.append(Evidence(
                            rule_type="cookie",
                            source="Set-Cookie",
                            matched_value=set_cookie[:60],
                            confidence=rule.confidence
                        ))
                    # Test provided cookies string
                    elif cookies and rx.search(cookies):
                        matches_for_sig.append(Evidence(
                            rule_type="cookie",
                            source="Cookie",
                            matched_value=cookies[:60],
                            confidence=rule.confidence
                        ))

                # Rule Type: DOM / Body
                elif rule.type in ("dom", "body") and body and rule.pattern:
                    rx = self._compiled_regexes.get(rule.pattern) or re.compile(rule.pattern)
                    m = rx.search(body)
                    if m:
                        snippet = m.group(0)[:60]
                        matches_for_sig.append(Evidence(
                            rule_type=rule.type,
                            source="html_body",
                            matched_value=snippet,
                            confidence=rule.confidence
                        ))
                        if rule.version_group and m.lastindex and m.lastindex >= rule.version_group:
                            extracted_version = m.group(rule.version_group)

                # Rule Type: Meta Tag
                elif rule.type == "meta" and rule.name and rule.pattern:
                    meta_val = meta_tags.get(rule.name.lower(), "")
                    if meta_val:
                        rx = self._compiled_regexes.get(rule.pattern) or re.compile(rule.pattern)
                        m = rx.search(meta_val)
                        if m:
                            matches_for_sig.append(Evidence(
                                rule_type="meta",
                                source=f"meta[name={rule.name}]",
                                matched_value=meta_val,
                                confidence=rule.confidence
                            ))
                            if rule.version_group and m.lastindex and m.lastindex >= rule.version_group:
                                extracted_version = m.group(rule.version_group)

                # Rule Type: Favicon Hash
                elif rule.type == "favicon_hash" and favicon_hash is not None and rule.hash is not None:
                    if int(favicon_hash) == int(rule.hash):
                        matches_for_sig.append(Evidence(
                            rule_type="favicon_hash",
                            source="MurmurHash3",
                            matched_value=str(favicon_hash),
                            confidence=rule.confidence
                        ))

                # Rule Type: Service Banner (from Nmap)
                elif rule.type == "banner" and service_banners and rule.pattern:
                    rx = self._compiled_regexes.get(rule.pattern) or re.compile(rule.pattern)
                    for banner in service_banners:
                        if not banner:
                            continue
                        m = rx.search(banner)
                        if m:
                            matches_for_sig.append(Evidence(
                                rule_type="banner",
                                source="nmap_service",
                                matched_value=banner[:60],
                                confidence=rule.confidence
                            ))
                            if rule.version_group and m.lastindex and m.lastindex >= rule.version_group:
                                extracted_version = m.group(rule.version_group)

            # If any rule matched, merge into detected_map
            if matches_for_sig:
                max_conf = max(e.confidence for e in matches_for_sig)
                if sig.name in detected_map:
                    existing = detected_map[sig.name]
                    existing.evidences.extend(matches_for_sig)
                    existing.confidence = max(existing.confidence, max_conf)
                    if not existing.version and extracted_version:
                        existing.version = extracted_version
                else:
                    detected_map[sig.name] = DetectedTech(
                        name=sig.name,
                        version=extracted_version,
                        category=sig.category,
                        confidence=max_conf,
                        evidences=matches_for_sig
                    )

        # 3.5. Match HTB application/CMS signatures against HTML <title>, JS filenames, and paths
        effective_title = (title or "").strip()
        if not effective_title and body:
            tm = _HTML_TITLE_RE.search(body)
            if tm:
                effective_title = tm.group(1).strip()

        asset_haystack_parts: List[str] = []
        if urls:
            asset_haystack_parts.extend(str(u) for u in urls if u)
        if body:
            asset_haystack_parts.append(body)
        asset_haystack = "\n".join(asset_haystack_parts)

        for app_sig in HTB_APP_SIGNATURES:
            app_name = app_sig["name"]
            app_cat = app_sig["category"]
            app_evidences: List[Evidence] = []
            app_ver: Optional[str] = None

            if effective_title and app_sig.get("title_re"):
                m_t = re.search(app_sig["title_re"], effective_title)
                if m_t:
                    app_evidences.append(
                        Evidence(
                            rule_type="title",
                            source="html_title",
                            matched_value=effective_title[:60],
                            confidence=95,
                        )
                    )

            if asset_haystack and app_sig.get("asset_re"):
                m_a = re.search(app_sig["asset_re"], asset_haystack)
                if m_a:
                    app_evidences.append(
                        Evidence(
                            rule_type="asset",
                            source="js/path",
                            matched_value=m_a.group(0)[:60],
                            confidence=95,
                        )
                    )
                    if m_a.lastindex and m_a.lastindex >= 1 and m_a.group(1):
                        app_ver = m_a.group(1)

            if app_evidences:
                if app_name in detected_map:
                    existing = detected_map[app_name]
                    existing.evidences.extend(app_evidences)
                    existing.confidence = max(existing.confidence, 95)
                    if not existing.version and app_ver:
                        existing.version = app_ver
                else:
                    detected_map[app_name] = DetectedTech(
                        name=app_name,
                        version=app_ver,
                        category=app_cat,
                        confidence=95,
                        evidences=app_evidences,
                    )

        # 4. Clean up generic duplicates if versioned or more specific ones exist
        results = list(detected_map.values())
        return self._deduplicate_techs(results)

    def _deduplicate_techs(self, techs: List[DetectedTech]) -> List[DetectedTech]:
        """Eliminate redundant entries (e.g. keep 'Nginx' with version over generic)."""
        by_name: Dict[str, DetectedTech] = {}
        for t in techs:
            if t.name not in by_name:
                by_name[t.name] = t
            else:
                existing = by_name[t.name]
                if not existing.version and t.version:
                    existing.version = t.version
                existing.confidence = max(existing.confidence, t.confidence)
                existing.evidences.extend(t.evidences)

        return sorted(list(by_name.values()), key=lambda x: x.name)

    # --------------------------------------------------------------------------
    # Online & Asynchronous / Concurrent Probing
    # --------------------------------------------------------------------------

    def probe_target(
        self,
        url: str,
        timeout: float = 8.0,
        verify_ssl: bool = False,
        headers: Optional[Dict[str, str]] = None,
        fetch_favicon: bool = True,
        proxy: Optional[str] = None,
    ) -> TechFingerprintReport:
        """Fetch target homepage & favicon, then run full multi-layer fingerprinting."""
        import requests

        if not url.startswith(("http://", "https://")):
            url = f"http://{url}"

        custom_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 WebRecon/1.1",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        if headers:
            custom_headers.update(headers)

        session = requests.Session()
        session.headers.update(custom_headers)
        if proxy:
            session.proxies.update({"http": proxy, "https": proxy})
            verify_ssl = False

        resp_headers: Dict[str, str] = {}
        resp_body: str = ""
        cookies_str: str = ""
        status_code = None
        fav_hash: Optional[int] = None
        fav_url: Optional[str] = None

        # 1. Fetch Homepage
        try:
            r = session.get(url, timeout=timeout, verify=verify_ssl, allow_redirects=True)
            status_code = r.status_code
            resp_headers = dict(r.headers)
            resp_body = r.text
            cookies_str = "; ".join(f"{c.name}={c.value}" for c in session.cookies)
        except Exception:
            pass

        # 2. Fetch Favicon if enabled
        if fetch_favicon:
            fav_candidates = []
            # Check for <link rel="icon" href="...">
            if resp_body:
                m = re.search(r"""(?i)<link\s+[^>]*rel=["'](?:shortcut\s+)?icon["'][^>]*href=["']([^"']+)["']""", resp_body)
                if not m:
                    m = re.search(r"""(?i)<link\s+[^>]*href=["']([^"']+)["'][^>]*rel=["'](?:shortcut\s+)?icon["']""", resp_body)
                if m:
                    fav_candidates.append(urljoin(url, m.group(1)))

            # Fallback to /favicon.ico
            fav_candidates.append(urljoin(url, "/favicon.ico"))

            for c_url in fav_candidates:
                try:
                    f_resp = session.get(c_url, timeout=timeout, verify=verify_ssl, allow_redirects=True)
                    if f_resp.status_code == 200 and f_resp.content:
                        fav_hash = compute_favicon_hash(f_resp.content)
                        fav_url = c_url
                        break
                except Exception:
                    continue

        # 3. Analyze all collected artifacts
        techs = self.analyze(
            headers=resp_headers,
            body=resp_body,
            cookies=cookies_str,
            favicon_hash=fav_hash,
        )

        return TechFingerprintReport(
            target=url,
            technologies=techs,
            favicon_hash=fav_hash,
            favicon_url=fav_url,
            status_code=status_code,
            raw_headers=resp_headers,
        )

    def probe_targets_concurrent(
        self,
        urls: List[str],
        concurrency: int = 10,
        timeout: float = 8.0,
        verify_ssl: bool = False,
        headers: Optional[Dict[str, str]] = None,
        fetch_favicon: bool = True,
    ) -> List[TechFingerprintReport]:
        """Probes multiple URLs concurrently using a thread pool with exception handling."""
        reports: List[TechFingerprintReport] = []
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            future_to_url = {
                executor.submit(
                    self.probe_target,
                    url=u,
                    timeout=timeout,
                    verify_ssl=verify_ssl,
                    headers=headers,
                    fetch_favicon=fetch_favicon,
                ): u
                for u in urls
            }
            for future in as_completed(future_to_url):
                try:
                    rep = future.result()
                    reports.append(rep)
                except Exception as e:
                    u = future_to_url[future]
                    reports.append(TechFingerprintReport(target=u))

        return reports


# ==============================================================================
# 5. Backward Compatible Function Interface
# ==============================================================================

# Global singleton detector instance
_GLOBAL_DETECTOR: Optional[TechDetector] = None


def get_default_detector() -> TechDetector:
    """Get or initialize the global TechDetector instance."""
    global _GLOBAL_DETECTOR
    if _GLOBAL_DETECTOR is None:
        _GLOBAL_DETECTOR = TechDetector()
    return _GLOBAL_DETECTOR


def detect_technologies(
    headers: Optional[Dict[str, Any]] = None,
    body: Optional[str] = None,
    cookies: Optional[str] = None,
    service_banners: Optional[List[str]] = None,
    existing_tech: Optional[List[str]] = None,
    favicon_hash: Optional[int] = None,
    title: Optional[str] = None,
    urls: Optional[List[str]] = None,
) -> List[str]:
    """Inspect all available artifacts to detect technologies comprehensively.

    Maintains 100% backward compatibility with all modules and unit tests,
    returning a sorted list of clean technology display names.
    """
    detector = get_default_detector()
    results = detector.analyze(
        headers=headers,
        body=body,
        cookies=cookies,
        favicon_hash=favicon_hash,
        service_banners=service_banners,
        existing_tech=existing_tech,
        title=title,
        urls=urls,
    )
    return [t.display_name for t in results]
