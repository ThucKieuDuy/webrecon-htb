"""Data models and local artifact parsers for Passive CVE Lookup."""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field

from recon.core.target import TargetWorkspace
from recon.parsers.portscan import NmapReport
from recon.parsers.dedup import DedupReport
from recon.parsers.crawl import CrawlReport


def cpe22_to_cpe23(cpe22: str, default_version: Optional[str] = None) -> Optional[str]:
    """Convert CPE 2.2 URI string (cpe:/a:vendor:product:version:...) to CPE 2.3 formatted string.

    Example:
        cpe:/a:apache:http_server:2.4.41 -> cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*
    """
    if not cpe22:
        return None

    raw = cpe22.strip()
    if raw.startswith("cpe:2.3:"):
        return raw

    if not raw.startswith("cpe:/"):
        return None

    # Strip prefix "cpe:/"
    body = raw[5:]
    parts = body.split(":")
    if not parts or not parts[0]:
        return None

    part_type = parts[0]  # 'a', 'o', 'h'
    vendor = parts[1] if len(parts) > 1 and parts[1] else "*"
    product = parts[2] if len(parts) > 2 and parts[2] else "*"
    version = parts[3] if len(parts) > 3 and parts[3] else "*"
    update = parts[4] if len(parts) > 4 and parts[4] else "*"
    edition = parts[5] if len(parts) > 5 and parts[5] else "*"
    language = parts[6] if len(parts) > 6 and parts[6] else "*"

    if (version == "*" or not version) and default_version:
        version = default_version.strip().replace(" ", "_")

    return f"cpe:2.3:{part_type}:{vendor}:{product}:{version}:{update}:{edition}:{language}:*:*:*:*"


class ExtractedComponent(BaseModel):
    """Normalized software or library component with detected version."""
    model_config = ConfigDict(extra="ignore")

    component: str
    version: Optional[str] = None
    cpe22: Optional[str] = None
    cpe23: Optional[str] = None
    source: str  # 'nmap', 'fingerprint', 'crawl_js'
    details: Optional[str] = None


class ExploitDBEntry(BaseModel):
    """Reference to a local Exploit-DB / SearchSploit entry."""
    model_config = ConfigDict(extra="ignore")

    edb_id: str
    title: str = ""
    path: str = ""


class CVEItem(BaseModel):
    """Normalized CVE finding correlated with a software component."""
    model_config = ConfigDict(extra="ignore")

    cve_id: str
    cvss_score: Optional[float] = None
    severity: str = "UNKNOWN"  # 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
    component: str
    version: Optional[str] = None
    summary: str = ""
    references: List[str] = Field(default_factory=list)
    exploits: List[ExploitDBEntry] = Field(default_factory=list)
    source_api: str = "SearchSploit"


class CVEReport(BaseModel):
    """Aggregated report of passive CVE correlation."""
    model_config = ConfigDict(extra="ignore")

    target: str
    total_components_checked: int = 0
    total_cves: int = 0
    components: List[ExtractedComponent] = Field(default_factory=list)
    items: List[CVEItem] = Field(default_factory=list)

    @property
    def critical_items(self) -> List[CVEItem]:
        return [i for i in self.items if i.severity.upper() == "CRITICAL"]

    @property
    def high_items(self) -> List[CVEItem]:
        return [i for i in self.items if i.severity.upper() == "HIGH"]

    @property
    def medium_items(self) -> List[CVEItem]:
        return [i for i in self.items if i.severity.upper() == "MEDIUM"]

    @property
    def low_items(self) -> List[CVEItem]:
        return [i for i in self.items if i.severity.upper() == "LOW"]


JS_LIBRARY_REGEX = re.compile(
    r"(?:/|^)([a-zA-Z0-9_\-]+?)[.-]v?([0-9]+(?:\.[0-9]+)+(?:-[a-zA-Z0-9_.]*)?)(?:\.(?:min|bundle|production|development))*\.js$",
    re.IGNORECASE,
)

# High-value HTB web applications that should be extracted & searched on SearchSploit even without version
HTB_NOTABLE_APPS = {
    "FreePBX", "Grafana", "GitLab", "Jenkins", "Gitea", "WordPress", "Joomla",
    "Drupal", "Moodle", "Nextcloud", "OwnCloud", "Roundcube", "phpMyAdmin",
    "Zabbix", "Nagios", "Nagios XI", "Webmin", "Plesk", "Splunk", "Kibana",
    "Metabase", "Keycloak", "ArgoCD", "Portainer",
}
_HTB_NOTABLE_APPS_LOW = {a.lower(): a for a in HTB_NOTABLE_APPS}
_JS_QUERY_VERSION_RE = re.compile(
    r"(?i)([a-zA-Z0-9_\-]+)\.js\?(?:[^#]*&)?(?:load_version|ver|version|v)=v?(\d+(?:\.\d+)+[a-zA-Z0-9_.\-]*)"
)


def extract_components_from_workspace(workspace: TargetWorkspace) -> List[ExtractedComponent]:
    """Parse local JSON artifacts (nmap.json, fingerprint.json, crawl.json) and extract software versions."""
    components: List[ExtractedComponent] = []
    seen_keys = set()

    def add_comp(comp_name: str, ver: Optional[str], cpe: Optional[str], src: str, det: Optional[str] = None):
        if not comp_name:
            return
        c_clean = comp_name.strip()
        v_clean = ver.strip() if ver else None
        key = (c_clean.lower(), v_clean.lower() if v_clean else "", cpe or "")
        if key in seen_keys:
            return
        seen_keys.add(key)

        cpe23_str = cpe22_to_cpe23(cpe, default_version=v_clean) if cpe else None
        components.append(
            ExtractedComponent(
                component=c_clean,
                version=v_clean,
                cpe22=cpe,
                cpe23=cpe23_str,
                source=src,
                details=det,
            )
        )

    # 1. From nmap.json
    nmap_file = workspace.target_dir / "nmap.json"
    if nmap_file.is_file():
        try:
            nmap_data = json.loads(nmap_file.read_text(encoding="utf-8"))
            for p in nmap_data.get("ports", []):
                prod = p.get("product") or p.get("service")
                ver = p.get("version")
                cpes = p.get("cpe") or []
                cpe_to_use = cpes[0] if cpes else None

                if prod and prod != "unknown":
                    det = f"Port {p.get('port')}/{p.get('protocol')} ({p.get('service')})"
                    add_comp(prod, ver, cpe_to_use, "nmap", det)
        except Exception:
            pass

    # 2. From fingerprint.json
    fp_file = workspace.target_dir / "fingerprint.json"
    if fp_file.is_file():
        try:
            fp_data = json.loads(fp_file.read_text(encoding="utf-8"))
            tech_list = fp_data.get("all_technologies", [])
            space_ver_re = re.compile(r"^(.+?)\s+v?(\d+(?:\.\d+)*[a-zA-Z0-9_\-\.]*)$")
            for t in tech_list:
                # Look for Name:Version, Name/Version, or Name Version
                if ":" in t:
                    parts = t.split(":", 1)
                    add_comp(parts[0], parts[1], None, "fingerprint")
                elif "/" in t:
                    parts = t.split("/", 1)
                    add_comp(parts[0], parts[1], None, "fingerprint")
                else:
                    m = space_ver_re.match(t.strip())
                    if m:
                        add_comp(m.group(1), m.group(2), None, "fingerprint")
                    elif t.strip().lower() in _HTB_NOTABLE_APPS_LOW:
                        add_comp(_HTB_NOTABLE_APPS_LOW[t.strip().lower()], None, None, "fingerprint")
        except Exception:
            pass

    # 3. From crawl.json (JavaScript files)
    crawl_file = workspace.target_dir / "crawl.json"
    if crawl_file.is_file():
        try:
            crawl_data = json.loads(crawl_file.read_text(encoding="utf-8"))
            for js_item in crawl_data.get("javascript_files", []):
                raw_url = js_item.get("url") or js_item.get("path") or ""
                # Check query-versioned JS assets (e.g. FreePBX.js?load_version=16.0.40.7)
                qm = _JS_QUERY_VERSION_RE.search(raw_url)
                if qm:
                    q_name, q_ver = qm.groups()
                    canonical_name = _HTB_NOTABLE_APPS_LOW.get(q_name.lower(), q_name)
                    add_comp(canonical_name, q_ver, None, "crawl_js", f"URL: {raw_url}")
                    continue
                # Strip query parameters
                path_only = raw_url.split("?")[0].split("#")[0]
                filename = path_only.split("/")[-1]
                match = JS_LIBRARY_REGEX.search(filename)
                if match:
                    lib_name, lib_ver = match.groups()
                    add_comp(lib_name, lib_ver, None, "crawl_js", f"File: {filename}")
        except Exception:
            pass

    return components
