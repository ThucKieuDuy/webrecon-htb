"""Markdown report generator for Web Reconnaissance results (Obsidian / Notion friendly).

Supports cumulative multi-module reporting across all assessment phases (v1.1.0).
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Type, TypeVar
from pydantic import BaseModel

from recon.core.target import TargetWorkspace
from recon.core.tech_detector import detect_technologies
from recon.parsers.portscan import NmapReport
from recon.parsers.dedup import DedupReport
from recon.parsers.http_checks import HTTPChecksReport
from recon.parsers.vhost import VhostReport
from recon.parsers.directory import DirectoryReport
from recon.parsers.crawl import CrawlReport
from recon.parsers.js_analysis import JSAnalysisReport
from recon.parsers.vuln import VulnReport
from recon.parsers.cve import CVEReport
from recon.parsers.params import ParamsReport

T = TypeVar("T", bound=BaseModel)


class ReportGenerator:
    """Generates structured Markdown reports accumulating results across all recon modules."""

    def __init__(self, workspace: TargetWorkspace):
        self.workspace = workspace

    def save_module_data(self, module_name: str, data: BaseModel) -> Path:
        """Save parsed module results to a dedicated JSON file in output/<target>/."""
        file_path = self.workspace.target_dir / f"{module_name}.json"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(data.model_dump_json(indent=2))
        return file_path

    def load_module_data(self, module_name: str, model_cls: Type[T]) -> Optional[T]:
        """Load previously saved module JSON from output/<target>/ if it exists."""
        file_path = self.workspace.target_dir / f"{module_name}.json"
        if not file_path.is_file():
            return None
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
                return model_cls.model_validate_json(content)
        except Exception:
            return None

    def generate(
        self,
        nmap_report: Optional[NmapReport] = None,
        dedup_report: Optional[DedupReport] = None,
        http_checks_report: Optional[HTTPChecksReport] = None,
        vhost_report: Optional[VhostReport] = None,
        directory_report: Optional[DirectoryReport] = None,
        crawl_report: Optional[CrawlReport] = None,
        js_analysis_report: Optional[JSAnalysisReport] = None,
        vuln_report: Optional[VulnReport] = None,
        cve_report: Optional[CVEReport] = None,
        params_report: Optional[ParamsReport] = None,
    ) -> Path:
        """Render a cumulative Markdown report merging newly passed data with saved module JSONs."""
        # 1. Update / Save newly passed data, otherwise load from disk
        if nmap_report is not None:
            self.save_module_data("nmap", nmap_report)
        else:
            nmap_report = self.load_module_data("nmap", NmapReport)

        if dedup_report is not None:
            self.save_module_data("fingerprint", dedup_report)
        else:
            dedup_report = self.load_module_data("fingerprint", DedupReport)

        if http_checks_report is not None:
            self.save_module_data("http_checks", http_checks_report)
        else:
            http_checks_report = self.load_module_data("http_checks", HTTPChecksReport)

        if vhost_report is not None:
            self.save_module_data("vhost", vhost_report)
        else:
            vhost_report = self.load_module_data("vhost", VhostReport)

        if directory_report is not None:
            self.save_module_data("directory", directory_report)
        else:
            directory_report = self.load_module_data("directory", DirectoryReport)

        if crawl_report is not None:
            self.save_module_data("crawl", crawl_report)
        else:
            crawl_report = self.load_module_data("crawl", CrawlReport)

        if js_analysis_report is not None:
            self.save_module_data("js_analysis", js_analysis_report)
        else:
            js_analysis_report = self.load_module_data("js_analysis", JSAnalysisReport)

        if vuln_report is not None:
            self.save_module_data("vuln", vuln_report)
        else:
            vuln_report = self.load_module_data("vuln", VulnReport)

        if cve_report is not None:
            self.save_module_data("cve", cve_report)
        else:
            cve_report = self.load_module_data("cve", CVEReport)

        if params_report is not None:
            self.save_module_data("params", params_report)
        else:
            params_report = self.load_module_data("params", ParamsReport)

        # 2. Build Markdown content
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines: List[str] = []

        # Title & Metadata
        lines.append(f"# Web Reconnaissance Report: `{self.workspace.target}`\n")
        lines.append("> 🛡️ **Automated HTB Recon & Exploitation Notes**  ")
        lines.append(f"> **Date & Time:** {now_str}  ")
        lines.append(f"> **Target Workspace:** `{self.workspace.target_dir.name}`\n")
        lines.append("---\n")

        # Executive Metrics Summary
        lines.append("## 1. Executive Summary\n")
        lines.append("| Category | Findings | Status / Details |")
        lines.append("|---|:---:|---|")
        lines.append(f"| **Target Scope** | `{self.workspace.target}` | Base assessment target |")

        if nmap_report:
            web_p_str = ", ".join(str(p) for p in nmap_report.web_ports) if nmap_report.web_ports else "None"
            lines.append(f"| **Open Ports** | `{nmap_report.total_open_ports}` open | Web ports: `{web_p_str}` |")
        else:
            lines.append("| **Open Ports** | `Pending` | Port scanning module (nmap) not executed yet |")

        # Unified Vulnerabilities Summary
        if vuln_report or cve_report:
            nuclei_total = vuln_report.total_findings if vuln_report else 0
            cve_total = cve_report.total_cves if cve_report else 0
            lines.append(f"| **Vulnerabilities** | **`{nuclei_total + cve_total}`** total | Active Nuclei: `{nuclei_total}`, Potential CVEs: `{cve_total}` |")
        else:
            lines.append("| **Vulnerabilities** | `Pending` | Vulnerability assessment module not executed yet |")

        if http_checks_report:
            cors_badge = "⚠️ Risky" if http_checks_report.cors.is_risky else "Safe"
            path_count = len(http_checks_report.discovered_paths)
            risky_m = len(http_checks_report.methods.risky_methods)
            lines.append(f"| **HTTP Checks** | `{path_count}` metadata paths | CORS: `{cors_badge}` | Risky methods: `{risky_m}` |")
        else:
            lines.append("| **HTTP Checks** | `Pending` | Quick HTTP checks not executed yet |")

        if dedup_report:
            lines.append(f"| **HTTP Endpoints** | `{dedup_report.unique_count}` unique | {dedup_report.total_scanned} scanned, {dedup_report.duplicate_count} duplicates filtered |")

        # Aggregate tech stacks from all available sources
        all_techs = set()
        if dedup_report:
            all_techs.update(dedup_report.all_technologies)
        if crawl_report and getattr(crawl_report, "technologies", None):
            all_techs.update(crawl_report.technologies)
        if nmap_report:
            # Enrich from nmap banners via tech_detector
            banners = [f"{p.service} {p.full_version} {p.product}".strip() for p in nmap_report.ports]
            nmap_techs = detect_technologies(service_banners=[b for b in banners if b])
            all_techs.update(nmap_techs)
        if all_techs:
            tech_sorted = sorted(all_techs)
            tech_preview = ", ".join(tech_sorted[:6])
            suffix = f" +{len(tech_sorted)-6} more" if len(tech_sorted) > 6 else ""
            lines.append(f"| **Tech Stack** | `{len(tech_sorted)}` detected | {tech_preview}{suffix} |")
        elif not dedup_report:
            lines.append("| **HTTP Endpoints** | `Pending` | Fingerprinting module not executed yet |")

        if vhost_report:
            lines.append(f"| **Virtual Hosts** | `{vhost_report.total_found}` discovered | Domain: `{vhost_report.domain}` |")
        else:
            lines.append("| **Virtual Hosts** | `Pending` | VHost fuzzing module not executed yet |")

        if directory_report:
            sensitive_count = len(directory_report.sensitive_items)
            sens_text = f" ({sensitive_count} sensitive/backup)" if sensitive_count else ""
            lines.append(f"| **Directories & Files** | `{directory_report.total_found}` discovered | Tool: `{directory_report.tool_used}`{sens_text} |")
        else:
            lines.append("| **Directories & Files** | `Pending` | Directory fuzzing module not executed yet |")

        if crawl_report or js_analysis_report:
            c_items = crawl_report.total_found if crawl_report else 0
            js_endpoints = len(js_analysis_report.endpoints) if js_analysis_report else 0
            js_secrets = len(js_analysis_report.secrets) if js_analysis_report else 0
            lines.append(f"| **Crawled & JS Assets** | `{c_items}` crawled | {js_endpoints} hidden APIs, {js_secrets} secrets in JS |")
        else:
            lines.append("| **Crawled & JS Assets** | `Pending` | Web Crawler / JS Analysis not executed yet |")

        if params_report:
            lines.append(f"| **Hidden Parameters** | `{params_report.total_params_found}` found | Tested `{params_report.total_endpoints_tested}` endpoints (`{params_report.tool_used}`) |")

        lines.append("")

        # Section 1.5: Unresolved Redirects Notice (/etc/hosts alert)
        if dedup_report and dedup_report.unresolved_redirects:
            lines.append("> [!WARNING]")
            lines.append("> **Unresolved Host Redirects Detected:** Target redirects to hosts not present in DNS or `/etc/hosts`:")
            for unres in dedup_report.unresolved_redirects:
                ip_hint = unres.suggested_ip or "<target_ip>"
                lines.append(f"> - Redirect from `{unres.source_url}` -> `{unres.target_location}`")
                lines.append(f">   **Suggested action:** Add `{ip_hint} {unres.target_domain}` to `/etc/hosts`")
            lines.append("")

        # Section 2: Port Scanning & Services (Step 0)
        if nmap_report and nmap_report.ports:
            lines.append("## 2. Open Ports & Services (Nmap)\n")
            lines.append(f"> Scanned host `{nmap_report.target}` (IP: `{nmap_report.ip or 'Unknown'}`). Found **{nmap_report.total_open_ports}** open ports.\n")
            lines.append("| Port | Protocol | State | Service | Product / Version | Web Service |")
            lines.append("|:---:|:---:|:---:|---|---|:---:|")
            for p in nmap_report.ports:
                web_badge = "✅ Web" if p.is_web else "-"
                lines.append(
                    f"| **`{p.port}`** | {p.protocol} | `{p.state}` | `{p.service}` | {p.full_version} | {web_badge} |"
                )
            lines.append("")

            if nmap_report.web_urls:
                lines.append("### Discovered Web URLs for Assessment Pipeline\n")
                for w_url in nmap_report.web_urls:
                    lines.append(f"- [{w_url}]({w_url})")
                lines.append("")

        # Section 3: Quick HTTP Checks (OPTIONS, CORS, Anti Soft-404)
        if http_checks_report:
            lines.append("## 3. Quick HTTP Checks\n")

            # HTTP Methods & CORS
            lines.append("### 🌐 HTTP Methods & CORS Configuration\n")
            if http_checks_report.methods.allowed_methods:
                m_str = ", ".join(f"`{m}`" for m in http_checks_report.methods.allowed_methods)
                lines.append(f"- **Allowed Methods:** {m_str}")
            if http_checks_report.methods.risky_methods:
                r_str = ", ".join(f"**`{m}`**" for m in http_checks_report.methods.risky_methods)
                lines.append(f"- ⚠️ **Potentially Risky Methods Enabled:** {r_str}")
            if http_checks_report.cors:
                cors = http_checks_report.cors
                c_status = f"`ACAO: {cors.allow_origin or 'None'}`"
                if cors.allow_credentials:
                    c_status += f", `ACAC: {cors.allow_credentials}`"
                lines.append(f"- **CORS Assessment:** {c_status} ({cors.details or 'Standard'})")
            lines.append("")

            # Discovered Metadata / Sensitive Files
            if http_checks_report.discovered_paths:
                lines.append(f"### 📂 Discovered Metadata & Sensitive Paths ({len(http_checks_report.discovered_paths)})\n")
                lines.append("| Status | Path | Length | Content Preview |")
                lines.append("|:---:|---|:---:|---|")
                for item in http_checks_report.discovered_paths:
                    snippet = item.title_or_snippet.replace("|", "-")
                    lines.append(f"| `{item.status_code}` | [{item.path}]({item.path}) | {item.content_length} B | `{snippet}` |")
                lines.append("")

        # Section 4: Virtual Host Discovery
        if vhost_report and vhost_report.items:
            lines.append("## 4. Discovered Virtual Hosts\n")
            lines.append(f"> Identified **{vhost_report.total_found}** virtual hosts on `{vhost_report.target}` using base domain `{vhost_report.domain}`.\n")
            lines.append("| Status | Virtual Host | Word Count | Length | Redirect Location |")
            lines.append("|:---:|---|:---:|:---:|---|")

            for item in vhost_report.items:
                sc_badge = f"`{item.status}`"
                redir = f"`{item.redirect_location}`" if item.redirect_location else "-"
                lines.append(
                    f"| {sc_badge} | **`{item.vhost}`** | {item.words} | {item.content_length} B | {redir} |"
                )
            lines.append("")

            lines.append("### 💡 Recommended `/etc/hosts` Configuration\n")
            lines.append("Add the following entry to `/etc/hosts` to access discovered hosts directly:")
            lines.append("```text")
            lines.append(vhost_report.get_etc_hosts_entry())
            lines.append("```\n")

        # Section 5: Directory & Sensitive File Fuzzing
        if directory_report and directory_report.total_found > 0:
            logic_items = directory_report.logic_items
            media_items = directory_report.media_items
            lines.append("## 5. Directory & File Fuzzing Results\n")
            lines.append(f"> Fuzzed `{directory_report.target}` using `{directory_report.tool_used}` (Discovered **{directory_report.total_found}** paths, **{len(logic_items)}** logic endpoints, **{len(media_items)}** static assets).\n")

            if media_items:
                lines.append(f"> ℹ️ **{len(media_items)}** file tài nguyên media/tĩnh (.jpg, .png, .svg, .css, .woff...) đã được ẩn mặc định. Xem đầy đủ trong `directory.json`.\n")

            if directory_report.sensitive_items:
                lines.append("### 🚨 Sensitive & High-Value Findings (Immediate Inspection)\n")
                lines.append("> [!IMPORTANT]")
                lines.append("> These paths match high-value targets (backups, configs, git metadata, admin consoles) requiring prioritized inspection:\n")
                lines.append("| Status | Path | Length | Category |")
                lines.append("|:---:|---|:---:|---|")
                for item in directory_report.sensitive_items:
                    lines.append(
                        f"| **`{item.status_code}`** | [{item.path}]({item.url}) | {item.content_length} B | **`{item.category}`** |"
                    )
                lines.append("")

            success_items = [i for i in logic_items if i.status_code in (200, 204) and not i.is_sensitive]
            if success_items:
                lines.append(f"### Accessible Logic Endpoints ({len(success_items)})\n")
                lines.append("| Status | Path | Length | Redirect |")
                lines.append("|:---:|---|:---:|---|")
                for item in success_items[:40]:
                    redir = f"`{item.redirect_location}`" if item.redirect_location else "-"
                    lines.append(f"| `{item.status_code}` | [{item.path}]({item.url}) | {item.content_length} B | {redir} |")
                if len(success_items) > 40:
                    lines.append(f"- _... and {len(success_items) - 40} more endpoints (view `directory.json`)_")
                lines.append("")

            forbidden_items = [i for i in logic_items if i.status_code in (401, 403)]
            if forbidden_items:
                lines.append("### Protected Endpoints (`401 / 403 Forbidden` - Potential Bypass Candidates)\n")
                lines.append("| Status | Path | Length | Note |")
                lines.append("|:---:|---|:---:|---|")
                for item in forbidden_items:
                    lines.append(f"| `{item.status_code}` | [{item.path}]({item.url}) | {item.content_length} B | Inspect for 403 bypass / header spoofing |")
                lines.append("")

        # Section 6: Web Crawling & Client-Side JavaScript Analysis
        if (crawl_report and crawl_report.total_found > 0) or (js_analysis_report and js_analysis_report.total_findings > 0):
            lines.append("## 6. Web Crawl & JavaScript Endpoints (Static Analysis)\n")

            if crawl_report and crawl_report.api_endpoints:
                lines.append("### ⚡ API & High-Interest Endpoints (Forms, HTMX & JS)\n")
                lines.append("| Method | Path / URL | Context | Parameters & Inputs | Source | Status |")
                lines.append("|:---:|---|:---:|---|---|:---:|")
                for item in crawl_report.api_endpoints:
                    m_badge = f"`{item.method}`"
                    sc_badge = f"`{item.status_code}`" if item.status_code else "-"
                    source_str = f"`{item.source}`" if item.source else "-"
                    ctx_str = f"`{item.context or item.tag or '-'}`"

                    param_parts = []
                    if getattr(item, "params", None):
                        param_parts.append(", ".join(item.params[:6]))
                        if len(item.params) > 6:
                            param_parts.append(f"+{len(item.params)-6} more")
                    if getattr(item, "hidden_params", None):
                        hidden_str = ", ".join(f"[hidden: {hp}]" for hp in item.hidden_params[:4])
                        param_parts.append(hidden_str)

                    param_display = "; ".join(param_parts) if param_parts else "-"
                    lines.append(f"| {m_badge} | [{item.path}]({item.url}) | {ctx_str} | {param_display} | {source_str} | {sc_badge} |")
                lines.append("")

            # JS Analysis findings
            if js_analysis_report:
                if js_analysis_report.secrets:
                    lines.append("### 🔑 Discovered Secrets & Credentials in Client-Side JS\n")
                    lines.append("> [!CAUTION]")
                    lines.append("> The following potential credentials or tokens were found hardcoded in client-accessible JavaScript files:\n")
                    lines.append("| Pattern Type | Masked Value | Source JS File |")
                    lines.append("|---|---|---|")
                    for sec in js_analysis_report.secrets:
                        lines.append(f"| **`{sec.pattern_type}`** | `{sec.masked_value}` | `{sec.source_file}` |")
                    lines.append("")

                # Encoded Strings, Go gob objects, JWTs & High-Entropy Findings
                if getattr(js_analysis_report, "actionable_findings", None):
                    lines.append(f"### 🔐 Encoded Strings & Serialized Payloads (Base64/Hex/JWT/Gob) ({len(js_analysis_report.actionable_findings)})\n")
                    lines.append("| Type | Classification | Method | Masked Value | Entropy | Decoded Insight / Payload | Source |")
                    lines.append("|:---:|:---:|:---:|---|:---:|---|---|")
                    for finding in js_analysis_report.actionable_findings[:35]:
                        badge_cls = f"**`{finding.classification}`**"
                        badge_type = f"`{finding.encoding_type}`"
                        badge_m = f"`{finding.detection_method}`"
                        preview = f"`{finding.decoded_preview[:55]}`" if finding.decoded_preview else "-"
                        src_name = finding.source_file.split("/")[-1] or finding.source_file
                        lines.append(
                            f"| {badge_type} | {badge_cls} | {badge_m} | `{finding.masked_value}` | {finding.entropy} | {preview} | `{src_name}` |"
                        )
                    if len(js_analysis_report.actionable_findings) > 35:
                        lines.append(f"- _... and {len(js_analysis_report.actionable_findings) - 35} more findings (view `js_analysis.json`)_")
                    lines.append("")

                if js_analysis_report.endpoints:
                    lines.append(f"### 🔍 Hidden Routes & API Endpoints in JavaScript ({len(js_analysis_report.endpoints)})\n")
                    lines.append("| Method | Discovered Route | Parameters | Context | Source JS File |")
                    lines.append("|:---:|---|---|:---:|---|")
                    for ep in js_analysis_report.endpoints[:30]:
                        m_badge = f"`{getattr(ep, 'method', 'GET')}`"
                        ctx_badge = f"`{getattr(ep, 'context', 'js_string')}`"
                        p_list = getattr(ep, "params", [])
                        p_str = ", ".join(p_list[:5]) if p_list else "-"
                        lines.append(f"| {m_badge} | `{ep.path}` | {p_str} | {ctx_badge} | `{ep.source_file}` |")
                    if len(js_analysis_report.endpoints) > 30:
                        lines.append(f"- _... and {len(js_analysis_report.endpoints) - 30} more routes (view `js_analysis.json`)_")
                    lines.append("")

                if js_analysis_report.source_maps:
                    lines.append("### 🗺️ Exposed Source Maps (`.map`)\n")
                    for sm in js_analysis_report.source_maps:
                        lines.append(f"- `{sm}`")
                    lines.append("")

            if crawl_report and crawl_report.javascript_files:
                lines.append("### 📜 Discovered JavaScript Files\n")
                lines.append("| Script URL | Source Page | Status |")
                lines.append("|---|---|:---:|")
                for item in crawl_report.javascript_files:
                    sc_badge = f"`{item.status_code}`" if item.status_code else "-"
                    source_str = f"`{item.source}`" if item.source else "-"
                    lines.append(f"| [{item.path}]({item.url}) | {source_str} | {sc_badge} |")
                lines.append("")

            if crawl_report and crawl_report.standard_urls:
                lines.append(f"### 🌐 Standard Application URLs ({len(crawl_report.standard_urls)})\n")
                for item in crawl_report.standard_urls[:15]:
                    lines.append(f"- `{item.method}` [{item.path}]({item.url})")
                if len(crawl_report.standard_urls) > 15:
                    lines.append(f"- _... and {len(crawl_report.standard_urls) - 15} more standard URLs (view `crawl.json`)_")
                lines.append("")

        # Section 6.5: Discovered Hidden Parameters
        if params_report and params_report.items:
            lines.append("## 6.5. Discovered Hidden Parameters\n")
            lines.append(f"> Tested **{params_report.total_endpoints_tested}** endpoints using `{params_report.tool_used}` — found **{params_report.total_params_found}** accepted parameters.\n")
            lines.append("| Method | Endpoint URL | Discovered Parameters | Location |")
            lines.append("|:---:|---|---|:---:|")
            for ep in params_report.items:
                p_names = ", ".join(f"`{p.name}`" for p in ep.params)
                locs = ", ".join(sorted(set(p.location for p in ep.params)))
                lines.append(f"| `{ep.method}` | [{ep.url}]({ep.url}) | {p_names} | `{locs}` |")
            lines.append("")

        # Section 7: Unified Vulnerability Assessment (Active Nuclei + Passive CVE)
        if (vuln_report and vuln_report.total_findings > 0) or (cve_report and (cve_report.items or cve_report.components)):
            lines.append("## 7. Vulnerability Assessment\n")

            # 7.1 Active Findings (Nuclei)
            if vuln_report and vuln_report.total_findings > 0:
                lines.append("### 🎯 Active Findings (Nuclei) — Security Vulnerabilities & Findings\n")

                has_high_risk = bool(vuln_report.critical_items or vuln_report.high_items)
                if has_high_risk:
                    lines.append("> [!CAUTION]")
                    lines.append(f"> **High Risk Security Findings Detected:** Found {len(vuln_report.critical_items)} Critical and {len(vuln_report.high_items)} High severity vulnerabilities requiring immediate remediation!\n")

                lines.append("| Severity | Vulnerability Name | Matched URL | CVE / CVSS | Template ID |")
                lines.append("|:---:|---|---|:---:|---|")

                for item in vuln_report.items:
                    sev_upper = item.severity.upper()
                    cve_cvss = item.cve_id or (f"CVSS {item.cvss_score}" if item.cvss_score else "-")
                    lines.append(
                        f"| **`{sev_upper}`** | {item.name} | [{item.matched_at}]({item.matched_at}) | {cve_cvss} | `{item.template_id}` |"
                    )
                lines.append("")

                critical_and_high = vuln_report.critical_items + vuln_report.high_items
                if critical_and_high:
                    lines.append("#### 🔍 Critical & High Severity Details\n")
                    for item in critical_and_high:
                        lines.append(f"##### [{item.severity.upper()}] {item.name}\n")
                        if item.description:
                            lines.append(f"> **Description:** {item.description.strip()}\n")
                        lines.append(f"- **Matched URL:** `{item.matched_at}`")
                        if item.cve_id:
                            lines.append(f"- **CVE ID:** `{item.cve_id}`")
                        if item.cvss_score:
                            lines.append(f"- **CVSS Score:** `{item.cvss_score}`")
                        if item.curl_command:
                            lines.append("\n**Reproduction Command:**")
                            lines.append("```bash")
                            lines.append(item.curl_command.strip())
                            lines.append("```")
                        if item.reference:
                            lines.append("\n**References:**")
                            for ref in item.reference[:3]:
                                lines.append(f"- [{ref}]({ref})")
                        lines.append("")

            # 7.2 Local Exploit-DB / SearchSploit Lookup
            if cve_report and (cve_report.items or cve_report.components):
                lines.append("### 🔍 Local Exploit-DB Matches (SearchSploit)\n")

                if cve_report.items:
                    lines.append("| ID / CVE | Component | Version | PoC (SearchSploit) | Title |")
                    lines.append("|---|---|:---:|---|---|")
                    for item in cve_report.items:
                        ver_str = f"`{item.version}`" if item.version else "-"
                        if getattr(item, "exploits", None):
                            poc_parts = [
                                f"`EDB-{e.edb_id}` (`{e.path}`)" if e.path else f"`EDB-{e.edb_id}`"
                                for e in item.exploits[:3]
                            ]
                            if len(item.exploits) > 3:
                                poc_parts.append(f"+{len(item.exploits) - 3} more")
                            poc_str = "<br>".join(poc_parts)
                        else:
                            poc_str = "-"
                        clean_sum = (item.summary or "").replace("|", "-").replace("\n", " ")
                        if len(clean_sum) > 120:
                            clean_sum = clean_sum[:117] + "..."
                        lines.append(f"| `{item.cve_id}` | `{item.component}` | {ver_str} | {poc_str} | {clean_sum} |")
                    lines.append("")

                if cve_report.components:
                    lines.append("#### 📦 Extracted Software Components\n")
                    lines.append("| Component | Version | Source | CPE 2.3 | Details |")
                    lines.append("|---|:---:|:---:|---|---|")
                    for comp in cve_report.components:
                        ver_str = f"`{comp.version}`" if comp.version else "-"
                        cpe_str = f"`{comp.cpe23}`" if comp.cpe23 else "-"
                        det_str = comp.details or "-"
                        lines.append(f"| `{comp.component}` | {ver_str} | `{comp.source}` | {cpe_str} | {det_str} |")
                    lines.append("")

        # Section 8: HTTP Fingerprinting & Tech Stack
        if dedup_report and dedup_report.groups:
            lines.append("## 8. HTTP Fingerprint & Technology Stack\n")
            if dedup_report.all_technologies:
                tech_badges = [f"`{t}`" for t in dedup_report.all_technologies]
                lines.append("**Identified Technologies:** " + ", ".join(tech_badges) + "\n")

            lines.append("### Discovered HTTP Endpoints (Deduplicated)\n")
            lines.append("| Status | URL | Page Title | Web Server | Length | Tech | Dups |")
            lines.append("|:---:|---|---|---|:---:|---|:---:|")

            for group in dedup_report.groups:
                c = group.canonical
                status_badge = f"`{c.status_code}`" if c.status_code else "`?`"
                title = c.display_title.replace("|", "-")
                server = c.webserver or "-"
                length = f"{c.content_length} B" if c.content_length is not None else "-"
                tech_str = ", ".join(c.tech[:3]) if c.tech else "-"
                if len(c.tech) > 3:
                    tech_str += f" (+{len(c.tech)-3})"
                dup_count = f"+{len(group.duplicate_urls)}" if group.duplicate_urls else "0"

                lines.append(
                    f"| {status_badge} | [{c.url}]({c.url}) | {title} | {server} | {length} | {tech_str} | {dup_count} |"
                )
            lines.append("")

        # Section 9: Artifacts & Raw Evidence
        lines.append("## 9. Artifacts & Evidence Files\n")
        lines.append("Structured JSON datasets for automated workflows:")
        for mod_name in ("nmap", "vuln", "cve", "http_checks", "fingerprint", "vhost", "directory", "crawl", "js_analysis", "params"):
            json_file = self.workspace.target_dir / f"{mod_name}.json"
            if json_file.is_file():
                lines.append(f"- **Parsed `{mod_name}` Data:** [`{json_file.name}`]({json_file.name})")

        lines.append("\nRaw subprocess outputs:")
        if self.workspace.raw_dir.is_dir():
            for raw_file in sorted(self.workspace.raw_dir.iterdir()):
                if raw_file.is_file():
                    rel_p = f"raw/{raw_file.name}"
                    lines.append(f"- `{rel_p}`")

        lines.append("\n---\n*Report generated automatically by Web Recon CLI.*")

        content = "\n".join(lines)
        with open(self.workspace.report_file, "w", encoding="utf-8") as f:
            f.write(content)

        return self.workspace.report_file
