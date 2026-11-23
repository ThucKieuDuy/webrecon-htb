"""Passive CVE Lookup module querying NVD API v2 and OSV.dev APIs without sending traffic to the target."""

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from rich.console import Console

from recon.config import ProfileConfig
from recon.core.target import TargetWorkspace
from recon.parsers.cve import (
    CVEItem,
    CVEReport,
    ExtractedComponent,
    extract_components_from_workspace,
)

console = Console()

NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API_BASE_URL = "https://api.osv.dev/v1/query"

SEVERITY_ORDER = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
    "UNKNOWN": 0,
}


class CVELookupModule:
    """Performs passive software vulnerability correlation using official CVE and open-source APIs."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile
        self.cve_cfg = profile.cve
        self._cache: Dict[str, List[CVEItem]] = {}
        self._last_nvd_time: float = 0.0

    def _apply_nvd_rate_limit(self, verbose: bool = False) -> None:
        """Enforce NVD API v2 delay: 0.6s with API key, 6.0s without API key (5 req/30s)."""
        has_key = bool(self.cve_cfg and self.cve_cfg.nvd_api_key)
        delay = self.cve_cfg.delay_with_key if has_key else (self.cve_cfg.delay_without_key if self.cve_cfg else 6.0)

        elapsed = time.time() - self._last_nvd_time
        if self._last_nvd_time > 0 and elapsed < delay:
            wait_time = delay - elapsed
            if verbose:
                console.print(f"[dim]⏳ NVD rate limit delay: {wait_time:.2f}s...[/dim]")
            time.sleep(wait_time)

    def query_nvd(
        self,
        cpe23: str,
        comp_name: str,
        version: Optional[str] = None,
        timeout: int = 15,
        verbose: bool = False,
    ) -> List[CVEItem]:
        """Query NVD API v2 with a CPE 2.3 formatted string."""
        if not cpe23:
            return []

        cache_key = f"nvd:{cpe23}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        self._apply_nvd_rate_limit(verbose=verbose)

        query_params = urllib.parse.urlencode({"cpeName": cpe23})
        url = f"{NVD_API_BASE_URL}?{query_params}"

        headers = {
            "User-Agent": "WebRecon-SecurityAudit/1.0 (Passive CVE Scanner)",
            "Accept": "application/json",
        }
        if self.cve_cfg and self.cve_cfg.nvd_api_key:
            headers["apiKey"] = self.cve_cfg.nvd_api_key

        req = urllib.request.Request(url, headers=headers, method="GET")
        results: List[CVEItem] = []

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                self._last_nvd_time = time.time()
                data = json.loads(resp.read().decode("utf-8"))

            vulnerabilities = data.get("vulnerabilities", [])
            for v_entry in vulnerabilities:
                cve_obj = v_entry.get("cve", {})
                cve_id = cve_obj.get("id")
                if not cve_id:
                    continue

                # Parse CVSS metric and severity
                score: Optional[float] = None
                sev = "UNKNOWN"
                metrics = cve_obj.get("metrics", {})

                if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                    m_data = metrics["cvssMetricV31"][0].get("cvssData", {})
                    score = m_data.get("baseScore")
                    sev = m_data.get("baseSeverity") or metrics["cvssMetricV31"][0].get("baseSeverity") or "UNKNOWN"
                elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
                    m_data = metrics["cvssMetricV30"][0].get("cvssData", {})
                    score = m_data.get("baseScore")
                    sev = m_data.get("baseSeverity") or metrics["cvssMetricV30"][0].get("baseSeverity") or "UNKNOWN"
                elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
                    m_data = metrics["cvssMetricV2"][0].get("cvssData", {})
                    score = m_data.get("baseScore")
                    sev = metrics["cvssMetricV2"][0].get("baseSeverity") or "UNKNOWN"
                    if sev == "UNKNOWN" and score is not None:
                        sev = "HIGH" if score >= 7.0 else ("MEDIUM" if score >= 4.0 else "LOW")

                # Parse Description (English)
                descriptions = cve_obj.get("descriptions", [])
                summary = ""
                for d in descriptions:
                    if d.get("lang") == "en":
                        summary = d.get("value", "")
                        break
                if not summary and descriptions:
                    summary = descriptions[0].get("value", "")

                # Parse References
                refs = [r.get("url") for r in cve_obj.get("references", []) if r.get("url")]

                results.append(
                    CVEItem(
                        cve_id=cve_id,
                        cvss_score=score,
                        severity=str(sev).upper(),
                        component=comp_name,
                        version=version,
                        summary=summary.strip(),
                        references=refs[:5],
                        source_api="NVD",
                    )
                )

        except urllib.error.HTTPError as e:
            self._last_nvd_time = time.time()
            if e.code == 403:
                console.print(f"[yellow]⚠️ NVD API returned 403 (Forbidden/Invalid Key or Cloudflare block) for {cpe23}[/yellow]")
            elif e.code == 429:
                console.print(f"[yellow]⚠️ NVD API returned 429 (Rate Limit Exceeded) for {cpe23}[/yellow]")
            elif e.code != 404:
                console.print(f"[dim]NVD API HTTP {e.code} for {cpe23}[/dim]")
        except (urllib.error.URLError, TimeoutError) as e:
            console.print(f"[dim]NVD API connection error: {e}[/dim]")
        except Exception as e:
            console.print(f"[dim]NVD API parsing error: {e}[/dim]")

        self._cache[cache_key] = results
        return results

    def query_osv(
        self,
        package_name: str,
        version: str,
        timeout: int = 15,
        verbose: bool = False,
    ) -> List[CVEItem]:
        """Query OSV.dev API for open-source library vulnerabilities."""
        if not package_name or not version:
            return []

        cache_key = f"osv:{package_name}:{version}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        payload = {
            "package": {"name": package_name},
            "version": version,
        }
        data_bytes = json.dumps(payload).encode("utf-8")

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "WebRecon-SecurityAudit/1.0",
        }

        req = urllib.request.Request(OSV_API_BASE_URL, data=data_bytes, headers=headers, method="POST")
        results: List[CVEItem] = []

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            vulns = data.get("vulns", [])
            for v_entry in vulns:
                raw_id = v_entry.get("id", "")
                aliases = v_entry.get("aliases", [])

                # Prefer CVE identifier if present in aliases
                cve_id = raw_id
                for a in aliases:
                    if a.startswith("CVE-"):
                        cve_id = a
                        break

                # Extract severity
                sev = "UNKNOWN"
                score: Optional[float] = None

                db_spec = v_entry.get("database_specific", {})
                if db_spec and "severity" in db_spec:
                    sev = db_spec["severity"]

                # Extract summary
                summary = v_entry.get("summary") or v_entry.get("details", "")
                if len(summary) > 300:
                    summary = summary[:297] + "..."

                # Extract references
                refs = [r.get("url") for r in v_entry.get("references", []) if r.get("url")]

                results.append(
                    CVEItem(
                        cve_id=cve_id,
                        cvss_score=score,
                        severity=str(sev).upper(),
                        component=package_name,
                        version=version,
                        summary=summary.strip(),
                        references=refs[:5],
                        source_api="OSV",
                    )
                )

        except urllib.error.HTTPError as e:
            if e.code != 404:
                console.print(f"[dim]OSV API HTTP {e.code} for {package_name}@{version}[/dim]")
        except (urllib.error.URLError, TimeoutError) as e:
            console.print(f"[dim]OSV API connection error: {e}[/dim]")
        except Exception as e:
            console.print(f"[dim]OSV API parsing error: {e}[/dim]")

        self._cache[cache_key] = results
        return results

    def run(
        self,
        workspace: TargetWorkspace,
        severity_filter: Optional[List[str]] = None,
        verbose: bool = False,
        on_progress: Optional[Callable[[str], None]] = None,
    ) -> Tuple[Path, CVEReport]:
        """Perform passive correlation for all extracted software components from workspace artifacts."""
        components = extract_components_from_workspace(workspace)
        all_items: List[CVEItem] = []
        timeout = self.cve_cfg.timeout if self.cve_cfg else 15

        # Check if enabled
        if self.cve_cfg and not self.cve_cfg.enabled:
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

        for comp in components:
            if on_progress:
                on_progress(f"Checking {comp.component} {comp.version or ''}...")

            # 1. If CPE 2.3 is present and has specific version -> Query NVD API v2
            if comp.cpe23 and comp.version and comp.version != "*":
                if verbose:
                    console.print(f"[dim]Querying NVD API v2 for {comp.component} ({comp.cpe23})...[/dim]")
                nvd_items = self.query_nvd(
                    cpe23=comp.cpe23,
                    comp_name=comp.component,
                    version=comp.version,
                    timeout=timeout,
                    verbose=verbose,
                )
                all_items.extend(nvd_items)

            # 2. If open-source / JS component or no CPE but has version -> Query OSV.dev
            elif comp.version and (comp.source in ("crawl_js", "fingerprint") or not comp.cpe23):
                if verbose:
                    console.print(f"[dim]Querying OSV.dev API for {comp.component}@{comp.version}...[/dim]")
                osv_items = self.query_osv(
                    package_name=comp.component,
                    version=comp.version,
                    timeout=timeout,
                    verbose=verbose,
                )
                all_items.extend(osv_items)

        # Deduplicate items by (cve_id, component, version)
        unique_items: List[CVEItem] = []
        seen_keys = set()
        for item in all_items:
            key = (item.cve_id, item.component.lower(), (item.version or "").lower())
            if key not in seen_keys:
                seen_keys.add(key)
                unique_items.append(item)

        # Severity filter
        target_severities = severity_filter or (self.cve_cfg.severity if self.cve_cfg else ["high", "critical"])
        target_severities_upper = [s.upper() for s in target_severities]

        filtered_items = [
            item for item in unique_items if item.severity.upper() in target_severities_upper
        ]

        # Sort by severity priority (CRITICAL -> HIGH -> MEDIUM -> LOW -> UNKNOWN)
        filtered_items.sort(
            key=lambda x: SEVERITY_ORDER.get(x.severity.upper(), 0),
            reverse=True,
        )

        report = CVEReport(
            target=workspace.target,
            total_components_checked=len(components),
            total_cves=len(filtered_items),
            components=components,
            items=filtered_items,
        )

        out_file = workspace.target_dir / "cve.json"
        out_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

        return out_file, report
