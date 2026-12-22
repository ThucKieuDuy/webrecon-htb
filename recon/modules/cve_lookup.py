"""Local Exploit/CVE Lookup module using offline SearchSploit (Exploit-DB) for HTB labs."""

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from rich.console import Console

from recon.config import ProfileConfig
from recon.core.target import TargetWorkspace
from recon.parsers.cve import (
    CVEItem,
    CVEReport,
    ExploitDBEntry,
    HTB_NOTABLE_APPS,
    extract_components_from_workspace,
)

console = Console()

_CVE_CODE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Core runtime/web-server components prone to noisy /webapps/ or sibling-product false positives
CORE_RUNTIME_QUERY_MAP: Dict[str, str] = {
    "apache": "Apache HTTP Server",
    "apache httpd": "Apache HTTP Server",
    "httpd": "Apache HTTP Server",
    "php": "PHP",
    "nginx": "Nginx",
    "openssl": "OpenSSL",
    "openssh": "OpenSSH",
}

CORE_REQUIRED_TITLE_TOKENS: Dict[str, Tuple[str, ...]] = {
    "apache": ("apache", "httpd"),
    "apache httpd": ("apache", "httpd"),
    "httpd": ("apache", "httpd"),
    "php": ("php",),
    "nginx": ("nginx",),
    "openssl": ("openssl",),
    "openssh": ("openssh",),
}

CORE_EXCLUDED_TITLE_TOKENS: Dict[str, Set[str]] = {
    "apache": {
        "tomcat", "cxf", "openmeetings", "xerces", "struts", "hadoop", "superset",
        "solr", "activemq", "flink", "kafka", "airflow", "druid", "nifi", "sling",
        "ofbiz", "guacamole", "pulsar", "spark", "zookeeper", "camel", "axis",
        "subversion", "cassandra", "couchdb", "ignite", "james", "jspwiki", "karaf",
        "kylin", "mesos", "roller", "shiro", "tapestry", "tika", "traffic server",
    },
    "apache httpd": {
        "tomcat", "cxf", "openmeetings", "xerces", "struts", "hadoop", "superset",
        "solr", "activemq", "flink", "kafka", "airflow", "druid", "nifi", "sling",
        "ofbiz", "guacamole", "pulsar", "spark", "zookeeper", "camel", "axis",
        "subversion", "cassandra", "couchdb", "ignite", "james", "jspwiki", "karaf",
        "kylin", "mesos", "roller", "shiro", "tapestry", "tika", "traffic server",
    },
    "httpd": {
        "tomcat", "cxf", "openmeetings", "xerces", "struts", "hadoop", "superset",
        "solr", "activemq", "flink", "kafka", "airflow", "druid", "nifi", "sling",
    },
    "php": {
        "drupal", "wordpress", "cpanel", "joomla", "concrete5", "axigen", "phpmyadmin",
        "moodle", "laravel", "symfony", "codeigniter", "magento", "prestashop",
        "opencart", "oscommerce", "roundcube", "nextcloud", "owncloud", "freepbx",
        "vbulletin", "phpbb", "mybb", "smf", "mediawiki", "typo3", "glpi", "zabbix",
        "cacti", "nagios", "sugarcrm", "suitecrm", "vtiger", "dolibarr", "osticket",
        "cms", "plugin", "theme", "shopping cart", "billing", "portal", "forum",
    },
    "nginx": {"ingress", "openresty", "kong"},
    "openssl": {"mod_ssl", "apache", "php"},
    "openssh": set(),
}


def _normalize_core_key(comp_name: str) -> Optional[str]:
    low = (comp_name or "").strip().lower()
    if low in CORE_RUNTIME_QUERY_MAP:
        return low
    for key in ("apache httpd", "apache", "openssh", "openssl", "nginx", "php"):
        if low == key or low.startswith(f"{key} "):
            return key
    return None


def _is_false_positive_exploit(core_key: Optional[str], title: str, path: str) -> bool:
    """Return True if an Exploit-DB result is a false positive for a core runtime/web server."""
    if not core_key:
        return False

    path_low = (path or "").replace("\\", "/").lower()
    if "/webapps/" in path_low:
        return True

    title_low = (title or "").lower()
    req_tokens = CORE_REQUIRED_TITLE_TOKENS.get(core_key, ())
    if req_tokens and not any(tok in title_low for tok in req_tokens):
        return True

    excluded = CORE_EXCLUDED_TITLE_TOKENS.get(core_key, set())
    for bad in excluded:
        if re.search(rf"\b{re.escape(bad)}\b", title_low):
            return True

    # For PHP core runtime, reject titles where PHP is only a suffix/parenthetical (e.g. "FooApp 1.0 (PHP)")
    if core_key == "php":
        if not re.match(r"^\s*php(?:\s+\d|\s+-|\s+core|\s+fpm|\s+cgi|\s+cli|\b)", title_low):
            return True

    # For OpenSSL, title must start with "openssl" and not reference mod_ssl / php < / apache
    if core_key == "openssl":
        if "php <" in title_low or not re.match(r"^\s*openssl\b", title_low):
            return True

    return False


class CVELookupModule:
    """Correlates detected software versions against local SearchSploit (Exploit-DB) offline."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile
        self.cve_cfg = profile.cve
        self._component_cache: Dict[str, List[CVEItem]] = {}
        self._exploit_cache: Dict[str, List[ExploitDBEntry]] = {}

    def query_searchsploit(
        self,
        cve_id: str,
        timeout: int = 10,
        verbose: bool = False,
    ) -> List[ExploitDBEntry]:
        """Query local searchsploit (--cve --json) for available Exploit-DB PoC paths."""
        if not cve_id or not cve_id.upper().startswith("CVE-"):
            return []

        cache_key = cve_id.upper()
        if cache_key in self._exploit_cache:
            return self._exploit_cache[cache_key]

        searchsploit_bin = shutil.which("searchsploit")
        if not searchsploit_bin:
            return []

        entries: List[ExploitDBEntry] = []
        seen_edb = set()

        try:
            if verbose:
                console.print(f"[dim]Checking local searchsploit for {cache_key}...[/dim]")
            proc = subprocess.run(
                [searchsploit_bin, "--cve", cache_key, "--json"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                for item in data.get("RESULTS_EXPLOIT", []):
                    edb_id = str(item.get("EDB-ID", "")).strip()
                    if not edb_id or edb_id in seen_edb:
                        continue
                    seen_edb.add(edb_id)
                    entries.append(
                        ExploitDBEntry(
                            edb_id=edb_id,
                            title=str(item.get("Title", "")).strip(),
                            path=str(item.get("Path", "")).strip(),
                        )
                    )
        except Exception as e:
            if verbose:
                console.print(f"[dim]SearchSploit lookup error for {cache_key}: {e}[/dim]")

        self._exploit_cache[cache_key] = entries
        return entries

    def query_searchsploit_component(
        self,
        comp_name: str,
        version: Optional[str] = None,
        timeout: int = 15,
        verbose: bool = False,
        max_results: int = 15,
    ) -> List[CVEItem]:
        """Query local searchsploit (--json) for a detected software component & version."""
        clean_name = (comp_name or "").strip()
        clean_ver = (version or "").strip() if version and version != "*" else ""
        if not clean_name:
            return []

        core_key = _normalize_core_key(clean_name)
        search_term = CORE_RUNTIME_QUERY_MAP[core_key] if core_key else clean_name

        cache_key = f"{search_term.lower()}::{clean_ver.lower()}"
        if cache_key in self._component_cache:
            return self._component_cache[cache_key]

        searchsploit_bin = shutil.which("searchsploit")
        if not searchsploit_bin:
            return []

        cmd = [searchsploit_bin, "--json"]
        if core_key:
            cmd.append("--exclude=/webapps/")
        cmd.append(search_term)
        if clean_ver:
            cmd.append(clean_ver)

        items: List[CVEItem] = []
        seen_ids = set()

        try:
            if verbose:
                console.print(f"[dim]Running local searchsploit for {search_term} {clean_ver}...[/dim]")
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                for entry in data.get("RESULTS_EXPLOIT", []):
                    edb_id = str(entry.get("EDB-ID", "")).strip()
                    title = str(entry.get("Title", "")).strip()
                    path = str(entry.get("Path", "")).strip()
                    codes = str(entry.get("Codes", "") or "")
                    if not edb_id:
                        continue

                    if _is_false_positive_exploit(core_key, title, path):
                        continue

                    cve_match = _CVE_CODE_RE.search(codes) or _CVE_CODE_RE.search(title)
                    finding_id = cve_match.group(0).upper() if cve_match else f"EDB-{edb_id}"
                    dedup_key = (finding_id, edb_id)
                    if dedup_key in seen_ids:
                        continue
                    seen_ids.add(dedup_key)

                    items.append(
                        CVEItem(
                            cve_id=finding_id,
                            cvss_score=None,
                            severity="HIGH",
                            component=clean_name,
                            version=clean_ver or None,
                            summary=title,
                            references=[],
                            exploits=[ExploitDBEntry(edb_id=edb_id, title=title, path=path)],
                            source_api="SearchSploit",
                        )
                    )
                    if len(items) >= max_results:
                        break
        except Exception as e:
            if verbose:
                console.print(f"[dim]SearchSploit lookup error for {search_term} {clean_ver}: {e}[/dim]")

        self._component_cache[cache_key] = items
        return items

    def run(
        self,
        workspace: TargetWorkspace,
        verbose: bool = False,
        on_progress: Optional[Callable[[str], None]] = None,
    ) -> Tuple[Path, CVEReport]:
        """Perform offline SearchSploit lookup for all extracted software components."""
        components = extract_components_from_workspace(workspace)
        all_items: List[CVEItem] = []
        timeout = self.cve_cfg.timeout if self.cve_cfg else 15

        if (self.cve_cfg and not self.cve_cfg.enabled) or not shutil.which("searchsploit"):
            report = CVEReport(
                target=workspace.target,
                total_components_checked=len(components),
                total_cves=0,
                components=components,
                items=[],
            )
            out_file = workspace.target_dir / "cve.json"
            out_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")
            return out_file, report

        notable_low = {a.lower() for a in HTB_NOTABLE_APPS}

        for comp in components:
            has_ver = bool(comp.version and comp.version != "*")
            is_notable_app = comp.component.strip().lower() in notable_low
            if not has_ver and not is_notable_app:
                continue
            if on_progress:
                on_progress(f"SearchSploit: {comp.component} {comp.version or ''}...")
            found = self.query_searchsploit_component(
                comp_name=comp.component,
                version=comp.version if has_ver else None,
                timeout=timeout,
                verbose=verbose,
            )
            all_items.extend(found)

        # Deduplicate by (cve_id, component, version, first edb_id)
        unique_items: List[CVEItem] = []
        seen_keys = set()
        for item in all_items:
            edb_first = item.exploits[0].edb_id if item.exploits else ""
            key = (item.cve_id, item.component.lower(), (item.version or "").lower(), edb_first)
            if key not in seen_keys:
                seen_keys.add(key)
                unique_items.append(item)

        report = CVEReport(
            target=workspace.target,
            total_components_checked=len(components),
            total_cves=len(unique_items),
            components=components,
            items=unique_items,
        )

        out_file = workspace.target_dir / "cve.json"
        out_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

        return out_file, report
