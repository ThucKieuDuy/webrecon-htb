"""Targeted vulnerability scanning module using ProjectDiscovery Nuclei (Smart Tagged Scan)."""

import json
import re
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urljoin, urlparse

from rich.console import Console

from recon.config import ProfileConfig
from recon.core.runner import CommandRunner, RunnerResult
from recon.core.target import TargetWorkspace

console = Console()

TECH_TAG_MAP: Dict[str, List[str]] = {
    "apache": ["apache"],
    "nginx": ["nginx"],
    "php": ["php"],
    "wordpress": ["wordpress", "wp-plugin"],
    "laravel": ["laravel"],
    "flask": ["flask", "python"],
    "django": ["django", "python"],
    "nodejs": ["nodejs", "node"],
    "express": ["express", "nodejs"],
    "tomcat": ["tomcat"],
    "spring": ["spring", "springboot"],
    "jenkins": ["jenkins"],
    "drupal": ["drupal"],
    "joomla": ["joomla"],
    "iis": ["iis", "windows"],
    "aspnet": ["aspnet"],
    "grafana": ["grafana"],
    "jira": ["jira"],
    "gitlab": ["gitlab"],
    "freepbx": ["freepbx"],
    "gitea": ["gitea"],
    "moodle": ["moodle"],
    "nextcloud": ["nextcloud"],
    "owncloud": ["owncloud"],
    "roundcube": ["roundcube"],
    "phpmyadmin": ["phpmyadmin"],
    "zabbix": ["zabbix"],
    "nagios": ["nagios"],
    "nagiosxi": ["nagios", "nagiosxi"],
    "webmin": ["webmin"],
    "plesk": ["plesk"],
    "splunk": ["splunk"],
    "kibana": ["kibana"],
    "metabase": ["metabase"],
    "keycloak": ["keycloak"],
    "argocd": ["argocd"],
    "portainer": ["portainer"],
    "mysql": ["mysql"],
    "postgres": ["postgres"],
    "redis": ["redis"],
    "mongodb": ["mongodb"],
}

# Internal reverse-proxy tags that often mask backend application frameworks on HTB boxes
PROXY_WAF_ONLY_TAGS = {
    "nginx",
    "apache",
    "haproxy",
    "varnish",
    "envoy",
    "traefik",
    "iis",
    "windows",
}

# Additional tags added when only a reverse proxy is visible (reduces False Negatives)
PROXY_BROAD_FALLBACK_TAGS: List[str] = ["cve", "panel", "token", "takeover"]

# Endpoint/DAST tags appropriate for scanning discovered paths/APIs via nuclei -l
ENDPOINT_DAST_TAGS: List[str] = ["lfi", "sqli", "ssrf", "xss", "rce", "ssti", "redirect", "traversal"]

_STATIC_EXTS_NUCLEI = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".css", ".js", ".mjs", ".map",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".wav", ".pdf", ".zip", ".tar", ".gz",
)

_SPACE_VERSION_RE = re.compile(r"^(.+?)\s+v?(\d+(?:\.\d+)*[a-zA-Z0-9_\-\.]*)$")


def split_tech_name_version(raw: str) -> tuple[str, Optional[str]]:
    """Split 'Name:Version', 'Name/Version', or 'Name Version' into (name, version)."""
    s = raw.strip()
    if not s:
        return "", None
    if ":" in s:
        name, ver = s.split(":", 1)
        return name.strip(), (ver.strip() or None)
    if "/" in s:
        name, ver = s.split("/", 1)
        return name.strip(), (ver.strip() or None)
    m = _SPACE_VERSION_RE.match(s)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    return s, None


def normalize_target_url(target: str) -> str:
    """Ensure target string has http:// or https:// scheme."""
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    return raw


def map_technologies_to_tags(technologies: List[str]) -> List[str]:
    """Map detected web technologies into verified Nuclei tags."""
    matched_tags = set()

    for tech in technologies:
        name, _ = split_tech_name_version(tech)
        clean = re.sub(r"[^a-z0-9]", "", name.lower())

        if not clean:
            continue

        if clean in TECH_TAG_MAP:
            for t in TECH_TAG_MAP[clean]:
                matched_tags.add(t)
        elif len(clean) >= 3 and not clean.isdigit():
            matched_tags.add(clean)

    return sorted(list(matched_tags))


_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_UPPER_CODE_RE = re.compile(r"^[A-Z0-9_-]{2,10}$")
_MIXED_ID_RE = re.compile(r"^(?=.*[a-zA-Z])(?=.*\d)[a-zA-Z0-9_-]{3,24}$")
_API_VERSION_RE = re.compile(r"^v\d+$", re.IGNORECASE)


def _normalize_struct_path(raw_path: str) -> str:
    """Normalize dynamic RESTful path segments (numeric IDs, UUIDs, codes) for structural dedup."""
    segments = [seg for seg in raw_path.split("/") if seg]
    norm_segs: List[str] = []
    for seg in segments:
        low = seg.lower()
        if seg.isdigit():
            norm_segs.append("{id}")
        elif _UUID_RE.match(seg):
            norm_segs.append("{uuid}")
        elif _API_VERSION_RE.match(seg):
            norm_segs.append(low)
        elif _UPPER_CODE_RE.match(seg) and any(ch.isalpha() for ch in seg):
            norm_segs.append("{code}")
        elif _MIXED_ID_RE.match(seg) and "." not in seg:
            norm_segs.append("{id}")
        else:
            norm_segs.append(low)
    return "/" + "/".join(norm_segs) if norm_segs else "/"


def build_endpoint_target_list(
    workspace: TargetWorkspace,
    base_url: str,
    max_urls: int = 30,
    query_only: bool = False,
) -> List[str]:
    """Aggregate, prioritize, and structurally deduplicate non-static endpoint URLs for Tier 2 DAST."""
    root_norm = normalize_target_url(base_url).rstrip("/")
    parsed_root = urlparse(root_norm)
    root_netloc = parsed_root.netloc.lower()

    candidates: List[tuple[int, int, str]] = []  # (priority_tier, order, url)
    seen_urls = {root_norm, f"{root_norm}/"}
    seen_struct: set[tuple[str, tuple[str, ...]]] = set()
    counter = 0

    def add_url(candidate: str, base_priority: int = 2) -> None:
        nonlocal counter
        if not candidate or "<" in candidate or ">" in candidate:
            return
        full = candidate.strip()
        if not full.startswith(("http://", "https://")):
            full = urljoin(f"{root_norm}/", full.lstrip("/"))
        p = urlparse(full)
        if p.netloc.lower() != root_netloc:
            return
        raw_path = p.path or "/"
        clean_path = raw_path.lower()
        if clean_path.endswith(_STATIC_EXTS_NUCLEI):
            return
        norm = full.rstrip("/")
        if norm in seen_urls or full in seen_urls:
            return

        param_names = tuple(sorted(parse_qs(p.query, keep_blank_values=True).keys()))
        if query_only and not param_names:
            return

        struct_path = _normalize_struct_path(raw_path)
        struct_key = (struct_path, param_names)
        if struct_key in seen_struct:
            return

        seen_urls.add(norm)
        seen_urls.add(full)
        seen_struct.add(struct_key)

        effective_priority = 0 if param_names else base_priority
        candidates.append((effective_priority, counter, full))
        counter += 1

    # 1. params.json (highest priority: discovered accepted query/body parameters)
    params_file = workspace.target_dir / "params.json"
    if params_file.is_file():
        try:
            data = json.loads(params_file.read_text(encoding="utf-8"))
            for item in data.get("items") or []:
                ep_url = str(item.get("url") or "").strip()
                ep_method = str(item.get("method") or "GET").upper()
                p_objs = item.get("params") or []
                p_names = [str(po.get("name")).strip() for po in p_objs if isinstance(po, dict) and po.get("name")]
                if ep_url and p_names and ep_method == "GET" and "?" not in ep_url:
                    qs = "&".join(f"{name}=1" for name in p_names[:5])
                    ep_url = f"{ep_url}?{qs}"
                if ep_url:
                    add_url(ep_url, base_priority=0)
        except Exception:
            pass

    # 2. crawl.json (prioritize query URLs & api_endpoints, then standard_urls)
    crawl_file = workspace.target_dir / "crawl.json"
    if crawl_file.is_file():
        try:
            data = json.loads(crawl_file.read_text(encoding="utf-8"))
            for item in data.get("api_endpoints") or []:
                add_url(item.get("url") or item.get("path") or "", base_priority=1)
            for item in data.get("standard_urls") or []:
                add_url(item.get("url") or item.get("path") or "", base_priority=2)
        except Exception:
            pass

    # 3. js_analysis.json (hidden API routes)
    js_file = workspace.target_dir / "js_analysis.json"
    if js_file.is_file():
        try:
            data = json.loads(js_file.read_text(encoding="utf-8"))
            for ep in data.get("endpoints") or []:
                add_url(ep.get("path") or "", base_priority=1)
        except Exception:
            pass

    # 4. directory.json
    dir_file = workspace.target_dir / "directory.json"
    if dir_file.is_file():
        try:
            data = json.loads(dir_file.read_text(encoding="utf-8"))
            for item in data.get("items") or []:
                if item.get("status_code") in (200, 204, 301, 302, 307, 401, 403, 500):
                    add_url(item.get("url") or item.get("path") or "", base_priority=2)
        except Exception:
            pass

    # 5. fingerprint.json
    fp_file = workspace.target_dir / "fingerprint.json"
    if fp_file.is_file():
        try:
            data = json.loads(fp_file.read_text(encoding="utf-8"))
            for grp in data.get("groups") or []:
                c = grp.get("canonical") or {}
                if c.get("url"):
                    add_url(c["url"], base_priority=2)
        except Exception:
            pass

    candidates.sort(key=lambda entry: (entry[0], entry[1]))
    return [entry[2] for entry in candidates[:max_urls]]


class VulnModule:
    """Targeted Vulnerability Scanner wrapper for Nuclei."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile

    def resolve_scan_tags(
        self,
        workspace: TargetWorkspace,
        manual_tags: Optional[List[str]] = None,
    ) -> List[str]:
        """Resolve Nuclei tags: Manual override -> Base tags + Smart tech tags -> Safe fallback."""
        # 1. Manual user override
        if manual_tags:
            return sorted(list(set(manual_tags)))

        vuln_cfg = self.profile.vuln
        base_tags = (
            vuln_cfg.base_tags
            if vuln_cfg and getattr(vuln_cfg, "base_tags", None)
            else (vuln_cfg.fallback_tags if vuln_cfg else ["misconfig", "exposure", "default-login"])
        )

        # 2. Respect tags_only=False (run unrestricted by tags, filtered by severity)
        if vuln_cfg and getattr(vuln_cfg, "tags_only", True) is False:
            return []

        # 3. Smart Tagging aggregated from fingerprint.json, crawl.json, and nmap.json
        all_techs: List[str] = []

        fp_json = workspace.target_dir / "fingerprint.json"
        if fp_json.is_file():
            try:
                data = json.loads(fp_json.read_text(encoding="utf-8"))
                all_techs.extend(data.get("all_technologies") or data.get("technologies") or [])
                # Also infer HTB web apps from saved page titles/URLs in fingerprint groups
                from recon.core.tech_detector import detect_technologies
                for grp in data.get("groups") or []:
                    c = grp.get("canonical") or {}
                    t_str = c.get("title")
                    u_str = c.get("url")
                    if t_str or u_str:
                        all_techs.extend(detect_technologies(title=t_str, urls=[u_str] if u_str else None))
            except Exception:
                pass

        crawl_json = workspace.target_dir / "crawl.json"
        if crawl_json.is_file():
            try:
                c_data = json.loads(crawl_json.read_text(encoding="utf-8"))
                all_techs.extend(c_data.get("technologies") or [])
                js_urls = [
                    j.get("url") or j.get("path")
                    for j in (c_data.get("javascript_files") or [])
                    if isinstance(j, dict) and (j.get("url") or j.get("path"))
                ]
                if js_urls:
                    from recon.core.tech_detector import detect_technologies
                    all_techs.extend(detect_technologies(urls=js_urls))
            except Exception:
                pass

        nmap_json = workspace.target_dir / "nmap.json"
        if nmap_json.is_file():
            try:
                n_data = json.loads(nmap_json.read_text(encoding="utf-8"))
                for p in n_data.get("ports") or []:
                    prod = p.get("product")
                    if prod and prod.lower() != "unknown":
                        all_techs.append(prod)
            except Exception:
                pass

        tech_tags = map_technologies_to_tags(all_techs)

        if tech_tags:
            combined = list(base_tags)
            for t in tech_tags:
                if t not in combined:
                    combined.append(t)

            # If only reverse proxy / WAF tags were detected, broaden scan to avoid missing masked backend vulns
            if all(t in PROXY_WAF_ONLY_TAGS for t in tech_tags):
                for bt in PROXY_BROAD_FALLBACK_TAGS:
                    if bt not in combined:
                        combined.append(bt)

            return combined

        # 4. Safe fallback tags from profile configuration
        if vuln_cfg and vuln_cfg.fallback_tags:
            return list(vuln_cfg.fallback_tags)

        return ["misconfig", "exposure", "default-login"]

    def build_command(
        self,
        target_url: str,
        tags: Optional[List[str]],
        raw_output_file: Path,
        severity: Optional[List[str]] = None,
        targets_file: Optional[Path] = None,
        resume_file: Optional[Path] = None,
        dast: bool = False,
    ) -> List[str]:
        """Construct verified Nuclei v3.8.0 command arguments.

        Supports either single host/root scan (-u) or endpoint list scan (-l).
        """
        cmd: List[str] = ["nuclei"]
        if targets_file is not None:
            cmd.extend(["-l", str(targets_file)])
        else:
            cmd.extend(["-u", target_url])

        cmd.extend([
            "-o", str(raw_output_file),
            "-j",
            "-silent",
            "-duc",
            "-nc",
        ])

        vuln_cfg = self.profile.vuln
        gen_cfg = self.profile.general

        if dast:
            cmd.append("-dast")

        # Tags filter (Mandatory for Tier 1; optional override in Tier 2 DAST)
        if tags:
            cmd.extend(["-tags", ",".join(tags)])

        # Severity filter
        sev_list = severity or (vuln_cfg.severity if vuln_cfg else ["critical", "high", "medium", "low", "info"])
        if sev_list:
            cmd.extend(["-s", ",".join(sev_list)])

        # Concurrency & Rate limit
        concurrency = (vuln_cfg.concurrency if vuln_cfg else 0) or 20
        if concurrency > 0:
            cmd.extend(["-c", str(concurrency)])

        rate_limit = (vuln_cfg.rate_limit if vuln_cfg else 0) or gen_cfg.rate_limit
        if rate_limit > 0:
            cmd.extend(["-rl", str(rate_limit)])

        # Request timeout, retries & max-host-error
        req_timeout = (
            vuln_cfg.request_timeout
            if (vuln_cfg and getattr(vuln_cfg, "request_timeout", None))
            else gen_cfg.timeout
        )
        if req_timeout > 0:
            cmd.extend(["-timeout", str(req_timeout)])

        if vuln_cfg and getattr(vuln_cfg, "retries", None) is not None:
            cmd.extend(["-retries", str(vuln_cfg.retries)])

        if vuln_cfg and getattr(vuln_cfg, "max_host_error", None) is not None:
            cmd.extend(["-mhe", str(vuln_cfg.max_host_error)])

        # Nuclei always runs direct (never routed through Burp Proxy)

        # Native resume file (nuclei -resume saves on interrupt & resumes if file exists)
        if resume_file is not None:
            cmd.extend(["-resume", str(resume_file)])

        # Extra flags (e.g. -no-interactsh for private lab isolation)
        if vuln_cfg and vuln_cfg.extra_flags:
            for flag in vuln_cfg.extra_flags:
                if flag not in cmd and flag != "-silent":
                    cmd.append(flag)

        # Custom headers
        for h_name, h_val in gen_cfg.custom_headers.items():
            cmd.extend(["-H", f"{h_name}: {h_val}"])

        return cmd

    @staticmethod
    def _merge_preserved_jsonl(output_file: Path, preserved_text: str) -> None:
        """Preserve previously recorded JSONL lines across resumed Nuclei runs."""
        preserved_clean = preserved_text.strip()
        if not preserved_clean:
            return
        current_text = output_file.read_text(encoding="utf-8", errors="ignore") if output_file.is_file() else ""
        if not current_text.strip():
            output_file.write_text(preserved_clean + "\n", encoding="utf-8")
        elif preserved_clean not in current_text:
            output_file.write_text(preserved_clean + "\n" + current_text.lstrip("\n"), encoding="utf-8")

    def run(
        self,
        target: str,
        workspace: TargetWorkspace,
        raw_output_file: Path,
        tags: Optional[List[str]] = None,
        severity: Optional[List[str]] = None,
        verbose: bool = False,
        scan_endpoints: bool = False,
        resume: bool = False,
        force: bool = False,
    ) -> tuple[Path, List[str]]:
        """Execute Nuclei targeted scan (Tier 1: host/root; optional Tier 2: endpoint DAST via --dast)."""
        target_url = normalize_target_url(target)
        raw_output_file.parent.mkdir(parents=True, exist_ok=True)

        resolved_tags = self.resolve_scan_tags(workspace=workspace, manual_tags=tags)

        vuln_cfg = self.profile.vuln
        gen_cfg = self.profile.general
        timeout = vuln_cfg.timeout if (vuln_cfg and vuln_cfg.timeout) else ((gen_cfg.timeout * 25) + 180)

        tier1_resume = workspace.raw_dir / "nuclei_tier1.resume"
        tier2_resume = workspace.raw_dir / "nuclei_tier2.resume"
        tier1_done = workspace.raw_dir / ".nuclei_tier1.done"
        tier2_done = workspace.raw_dir / ".nuclei_tier2.done"
        ep_raw_out = workspace.raw_dir / "nuclei_endpoints_output.jsonl"

        if force or not resume:
            for stale_file in (tier1_resume, tier2_resume, tier1_done, tier2_done, ep_raw_out):
                stale_file.unlink(missing_ok=True)

        # Tier 1: Host/Root level templates on Base URL (-u)
        skip_tier1 = (
            resume
            and not force
            and tier1_done.is_file()
            and raw_output_file.is_file()
            and not tier1_resume.is_file()
        )
        if not skip_tier1:
            resuming_t1 = resume and not force and tier1_resume.is_file() and raw_output_file.is_file()
            preserved_t1 = raw_output_file.read_text(encoding="utf-8", errors="ignore") if resuming_t1 else ""

            cmd = self.build_command(
                target_url=target_url,
                tags=resolved_tags,
                raw_output_file=raw_output_file,
                severity=severity,
                resume_file=tier1_resume,
            )
            res_t1 = CommandRunner.run(
                cmd=cmd,
                timeout=timeout,
                verbose=verbose,
            )
            if preserved_t1:
                self._merge_preserved_jsonl(raw_output_file, preserved_t1)
            if res_t1.returncode == 0:
                tier1_resume.unlink(missing_ok=True)
                tier1_done.touch()

        if not raw_output_file.is_file():
            raw_output_file.touch()

        # Tier 2: Endpoint/DAST templates on discovered query-parameter URLs (-l, opt-in via --dast)
        if scan_endpoints:
            max_dast = vuln_cfg.max_dast_urls if (vuln_cfg and getattr(vuln_cfg, "max_dast_urls", None)) else 30
            endpoint_urls = build_endpoint_target_list(
                workspace=workspace,
                base_url=target_url,
                max_urls=max_dast,
                query_only=True,
            )
            if not endpoint_urls:
                console.print("[dim]ℹ️ Không phát hiện URL có tham số query (?k=v), bỏ qua Tier 2 DAST.[/dim]")
            else:
                ep_list_file = workspace.raw_dir / "nuclei_endpoints.txt"
                ep_list_file.write_text("\n".join(endpoint_urls) + "\n", encoding="utf-8")

                skip_tier2 = (
                    resume
                    and not force
                    and tier2_done.is_file()
                    and ep_raw_out.is_file()
                    and not tier2_resume.is_file()
                )
                if not skip_tier2:
                    resuming_t2 = resume and not force and tier2_resume.is_file() and ep_raw_out.is_file()
                    preserved_t2 = ep_raw_out.read_text(encoding="utf-8", errors="ignore") if resuming_t2 else ""

                    ep_tags = list(tags) if tags else []
                    ep_cmd = self.build_command(
                        target_url=target_url,
                        tags=ep_tags,
                        raw_output_file=ep_raw_out,
                        severity=severity,
                        targets_file=ep_list_file,
                        resume_file=tier2_resume,
                        dast=not bool(tags),
                    )
                    try:
                        res_t2 = CommandRunner.run(
                            cmd=ep_cmd,
                            timeout=timeout,
                            verbose=verbose,
                        )
                        if preserved_t2:
                            self._merge_preserved_jsonl(ep_raw_out, preserved_t2)
                        if res_t2.returncode == 0:
                            tier2_resume.unlink(missing_ok=True)
                            tier2_done.touch()
                    except Exception:
                        # Endpoint tier failure must not invalidate Tier 1 host scan results
                        pass

                if ep_raw_out.is_file():
                    ep_content = ep_raw_out.read_text(encoding="utf-8", errors="ignore").strip()
                    if ep_content:
                        existing_t1 = raw_output_file.read_text(encoding="utf-8", errors="ignore")
                        if ep_content not in existing_t1:
                            with open(raw_output_file, "a", encoding="utf-8") as f:
                                f.write("\n" + ep_content + "\n")

        return raw_output_file, resolved_tags
