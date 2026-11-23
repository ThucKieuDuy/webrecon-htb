"""Directory and file discovery module supporting feroxbuster and ffuf."""

from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from recon.config import ProfileConfig
from recon.core.runner import CommandRunner, RunnerResult, WordlistNotFoundError, validate_wordlist


def normalize_target_url(target: str) -> str:
    """Ensure target has an HTTP scheme."""
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    return raw


TECH_EXTENSION_MAP = {
    "php": ["php"],
    "wordpress": ["php"],
    "laravel": ["php"],
    "asp.net": ["aspx", "asp"],
    "iis": ["aspx", "asp"],
    "java": ["jsp"],
    "tomcat": ["jsp"],
    "python": ["py", "html"],
    "django": ["html"],
    "flask": ["html"],
    "ruby": ["rb"],
    "rails": ["rb"],
    "node": ["js", "json"],
    "express": ["js", "json"],
}


def resolve_smart_extensions(
    configured_extensions: List[str],
    technologies: Optional[List[str]] = None,
) -> List[str]:
    """Determine file extensions dynamically based on discovered tech stacks.

    If extensions are explicitly provided in config or CLI, use them.
    Otherwise, add relevant extensions if tech stacks match.
    """
    if configured_extensions:
        return configured_extensions

    if not technologies:
        return []

    ext_set = set()
    for tech in technologies:
        t_low = tech.lower()
        for key, exts in TECH_EXTENSION_MAP.items():
            if key in t_low:
                for e in exts:
                    ext_set.add(e)

    return sorted(list(ext_set))


class DirectoryModule:
    """Wrapper for directory fuzzing using feroxbuster or ffuf."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile

    def build_feroxbuster_cmd(
        self,
        target_url: str,
        wordlist_path: Path,
        raw_output_file: Path,
        extensions: Optional[List[str]] = None,
        status_codes: Optional[List[int]] = None,
    ) -> List[str]:
        """Construct feroxbuster command arguments."""
        dir_cfg = self.profile.directory
        gen_cfg = self.profile.general

        cmd: List[str] = [
            "feroxbuster",
            "-u", target_url,
            "-w", str(wordlist_path),
            "--json",
            "-o", str(raw_output_file),
            "--silent",
            "--no-state",
        ]

        # Handle recursion / depth
        if dir_cfg and getattr(dir_cfg, "no_recursion", False):
            cmd.append("--no-recursion")
        elif dir_cfg and dir_cfg.depth > 0:
            cmd.extend(["-d", str(dir_cfg.depth)])

        # Handle insecure / self-signed TLS certificates
        if dir_cfg and getattr(dir_cfg, "insecure", False):
            cmd.append("-k")

        threads = (dir_cfg.threads if dir_cfg else 0) or gen_cfg.threads
        if threads > 0:
            cmd.extend(["-t", str(threads)])

        timeout = (gen_cfg.timeout if gen_cfg else 10)
        if timeout > 0:
            cmd.extend(["-T", str(timeout)])

        # Extensions
        active_exts = extensions if extensions is not None else (dir_cfg.extensions if dir_cfg else [])
        if active_exts:
            cmd.extend(["-x", ",".join(active_exts)])

        # Status codes
        active_statuses = status_codes if status_codes is not None else (dir_cfg.status_codes if dir_cfg else [])
        if active_statuses:
            cmd.append("-s")
            cmd.extend([str(s) for s in active_statuses])

        if dir_cfg and dir_cfg.stop_on_error:
            cmd.append("--auto-bail")

        if gen_cfg.rate_limit > 0:
            cmd.extend(["--rate-limit", str(gen_cfg.rate_limit)])

        for h_name, h_val in gen_cfg.custom_headers.items():
            cmd.extend(["-H", f"{h_name}:{h_val}"])

        return cmd

    def build_ffuf_cmd(
        self,
        target_url: str,
        wordlist_path: Path,
        raw_output_file: Path,
        extensions: Optional[List[str]] = None,
        status_codes: Optional[List[int]] = None,
    ) -> List[str]:
        """Construct ffuf command arguments for directory fuzzing."""
        dir_cfg = self.profile.directory
        gen_cfg = self.profile.general

        fuzz_url = f"{target_url.rstrip('/')}/FUZZ"
        cmd: List[str] = [
            "ffuf",
            "-u", fuzz_url,
            "-w", str(wordlist_path),
            "-of", "json",
            "-o", str(raw_output_file),
            "-s",
        ]

        if dir_cfg and dir_cfg.auto_calibrate:
            cmd.append("-ac")

        active_exts = extensions if extensions is not None else (dir_cfg.extensions if dir_cfg else [])
        if active_exts:
            ext_list = [("." + e.lstrip(".")) for e in active_exts]
            cmd.extend(["-e", ",".join(ext_list)])

        active_statuses = status_codes if status_codes is not None else (dir_cfg.status_codes if dir_cfg else [])
        if active_statuses:
            cmd.extend(["-mc", ",".join(str(s) for s in active_statuses)])

        threads = (dir_cfg.threads if dir_cfg else 0) or gen_cfg.threads
        if threads > 0:
            cmd.extend(["-t", str(threads)])

        timeout = (gen_cfg.timeout if gen_cfg else 10)
        if timeout > 0:
            cmd.extend(["-timeout", str(timeout)])

        if gen_cfg.rate_limit > 0:
            cmd.extend(["-rate", str(gen_cfg.rate_limit)])

        for h_name, h_val in gen_cfg.custom_headers.items():
            cmd.extend(["-H", f"{h_name}: {h_val}"])

        return cmd

    def run(
        self,
        target: str,
        raw_output_file: Path,
        tool: Optional[str] = None,
        technologies: Optional[List[str]] = None,
        status_codes: Optional[List[int]] = None,
        verbose: bool = False,
    ) -> tuple[Path, str]:
        """Execute directory discovery after validating wordlist existence.

        Args:
            target: Target URL.
            raw_output_file: Path for raw output logs.
            tool: Override tool choice ('feroxbuster' or 'ffuf').
            technologies: List of detected tech stacks (to infer extensions).
            status_codes: Override status codes to match.
            verbose: Enable verbose logging.

        Returns:
            (raw_output_file, tool_used)
        """
        dir_cfg = self.profile.directory
        tool_name = (tool or (dir_cfg.tool if dir_cfg else "feroxbuster")).lower()
        wordlist_str = dir_cfg.wordlist if dir_cfg else ""

        # Validate wordlist existence prior to subprocess invocation
        valid_wordlist = validate_wordlist(wordlist_str)

        target_url = normalize_target_url(target)
        raw_output_file.parent.mkdir(parents=True, exist_ok=True)

        configured_exts = dir_cfg.extensions if dir_cfg else []
        active_exts = resolve_smart_extensions(configured_exts, technologies)

        if tool_name == "ffuf":
            cmd = self.build_ffuf_cmd(
                target_url=target_url,
                wordlist_path=valid_wordlist,
                raw_output_file=raw_output_file,
                extensions=active_exts,
                status_codes=status_codes,
            )
        else:
            tool_name = "feroxbuster"
            cmd = self.build_feroxbuster_cmd(
                target_url=target_url,
                wordlist_path=valid_wordlist,
                raw_output_file=raw_output_file,
                extensions=active_exts,
                status_codes=status_codes,
            )

        # Respect configured timeout or fall back to sensible duration
        dir_timeout = (dir_cfg.timeout if (dir_cfg and dir_cfg.timeout) else (self.profile.general.timeout * 20 + 180))

        CommandRunner.run(
            cmd=cmd,
            timeout=dir_timeout,
            verbose=verbose,
        )

        if not raw_output_file.is_file():
            raw_output_file.touch()

        return raw_output_file, tool_name
