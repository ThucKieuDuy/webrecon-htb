"""Targeted vulnerability scanning module using ProjectDiscovery Nuclei (Smart Tagged Scan)."""

import json
import re
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from recon.config import ProfileConfig
from recon.core.runner import CommandRunner, RunnerResult
from recon.core.target import TargetWorkspace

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
    "mysql": ["mysql"],
    "postgres": ["postgres"],
    "redis": ["redis"],
    "mongodb": ["mongodb"],
}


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
        clean = tech.split(":")[0].strip().lower()
        clean = re.sub(r"[^a-z0-9]", "", clean)

        if not clean:
            continue

        if clean in TECH_TAG_MAP:
            for t in TECH_TAG_MAP[clean]:
                matched_tags.add(t)
        elif len(clean) >= 3 and not clean.isdigit():
            matched_tags.add(clean)

    return sorted(list(matched_tags))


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

        # 2. Smart Tagging from fingerprint.json
        tech_tags: List[str] = []
        fp_json = workspace.target_dir / "fingerprint.json"
        if fp_json.is_file():
            try:
                with open(fp_json, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    techs = data.get("all_technologies") or data.get("technologies") or []
                    tech_tags = map_technologies_to_tags(techs)
            except Exception:
                pass

        if tech_tags:
            base_tags = (
                vuln_cfg.base_tags
                if vuln_cfg and getattr(vuln_cfg, "base_tags", None)
                else ["misconfig", "exposure", "default-login"]
            )
            combined = list(base_tags)
            for t in tech_tags:
                if t not in combined:
                    combined.append(t)
            return combined

        # 3. Safe fallback tags from profile configuration
        if vuln_cfg and vuln_cfg.fallback_tags:
            return list(vuln_cfg.fallback_tags)

        return ["misconfig", "exposure", "default-login"]

    def build_command(
        self,
        target_url: str,
        tags: List[str],
        raw_output_file: Path,
        severity: Optional[List[str]] = None,
    ) -> List[str]:
        """Construct verified Nuclei v3.8.0 command arguments."""
        cmd: List[str] = [
            "nuclei",
            "-u", target_url,
            "-o", str(raw_output_file),
            "-j",
            "-silent",
            "-duc",
            "-nc",
        ]

        vuln_cfg = self.profile.vuln
        gen_cfg = self.profile.general

        # Tags filter (Mandatory: never run unrestricted)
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

        # Timeout
        timeout = gen_cfg.timeout
        if timeout > 0:
            cmd.extend(["-timeout", str(timeout)])

        # Extra flags (e.g. -no-interactsh for private lab isolation)
        if vuln_cfg and vuln_cfg.extra_flags:
            for flag in vuln_cfg.extra_flags:
                if flag not in cmd and flag != "-silent":
                    cmd.append(flag)

        # Custom headers
        for h_name, h_val in gen_cfg.custom_headers.items():
            cmd.extend(["-H", f"{h_name}: {h_val}"])

        return cmd

    def run(
        self,
        target: str,
        workspace: TargetWorkspace,
        raw_output_file: Path,
        tags: Optional[List[str]] = None,
        severity: Optional[List[str]] = None,
        verbose: bool = False,
    ) -> tuple[Path, List[str]]:
        """Execute Nuclei targeted scan and return raw output file and tags used."""
        target_url = normalize_target_url(target)
        raw_output_file.parent.mkdir(parents=True, exist_ok=True)

        resolved_tags = self.resolve_scan_tags(workspace=workspace, manual_tags=tags)

        cmd = self.build_command(
            target_url=target_url,
            tags=resolved_tags,
            raw_output_file=raw_output_file,
            severity=severity,
        )

        # Respect configured timeout or fall back to calculation
        vuln_cfg = self.profile.vuln
        timeout = vuln_cfg.timeout if (vuln_cfg and vuln_cfg.timeout) else ((self.profile.general.timeout * 25) + 180)

        CommandRunner.run(
            cmd=cmd,
            timeout=timeout,
            verbose=verbose,
        )

        if not raw_output_file.is_file():
            raw_output_file.touch()

        return raw_output_file, resolved_tags
