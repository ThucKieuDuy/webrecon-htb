"""Directory and file discovery module supporting feroxbuster and ffuf."""

import json
import re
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


def _normalize_url_key(url: str) -> str:
    """Normalize URL for state-file target matching."""
    return normalize_target_url(url).rstrip("/").lower()


def _state_file_matches_target(state_file: Path, target_url: str) -> bool:
    """Return True if a feroxbuster .state file belongs to target_url."""
    target_key = _normalize_url_key(target_url)
    try:
        data = json.loads(state_file.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            cfg = data.get("config")
            state_target = ""
            if isinstance(cfg, dict) and cfg.get("target_url"):
                state_target = str(cfg["target_url"])
            elif isinstance(data.get("scans"), list) and data["scans"]:
                first_scan = data["scans"][0]
                if isinstance(first_scan, dict) and first_scan.get("url"):
                    state_target = str(first_scan["url"])
            if state_target:
                return _normalize_url_key(state_target) == target_key
    except Exception:
        pass
    return False


def find_feroxbuster_state_file(raw_dir: Path, target_url: str) -> Optional[Path]:
    """Locate the newest valid feroxbuster .state file in raw_dir matching target_url."""
    if not raw_dir.is_dir():
        return None
    candidates = sorted(
        raw_dir.glob("*.state"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for state_file in candidates:
        try:
            data = json.loads(state_file.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(data, dict) or "scans" not in data or "config" not in data:
            continue
        if _state_file_matches_target(state_file, target_url):
            return state_file
    return None


def cleanup_feroxbuster_state_files(raw_dir: Path, target_url: Optional[str] = None) -> int:
    """Remove feroxbuster .state files in raw_dir (filtered by target_url if provided)."""
    if not raw_dir.is_dir():
        return 0
    removed = 0
    target_slug = re.sub(r"[^a-zA-Z0-9]+", "_", _normalize_url_key(target_url)).strip("_") if target_url else ""
    for state_file in raw_dir.glob("*.state"):
        should_remove = False
        if target_url is None:
            should_remove = True
        elif _state_file_matches_target(state_file, target_url):
            should_remove = True
        elif target_slug and state_file.name.lower().startswith(f"ferox-{target_slug}"):
            should_remove = True
        if should_remove:
            try:
                state_file.unlink()
                removed += 1
            except OSError:
                pass
    return removed


def _split_and_dedup_jsonl_lines(text: str) -> List[str]:
    """Split JSONL text into clean single-line JSON strings, separating glued '}{' objects."""
    lines: List[str] = []
    seen: set[str] = set()
    decoder = json.JSONDecoder()
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        pos = 0
        length = len(stripped)
        parsed_any = False
        while pos < length:
            while pos < length and stripped[pos].isspace():
                pos += 1
            if pos >= length:
                break
            try:
                _, next_pos = decoder.raw_decode(stripped, pos)
                chunk = stripped[pos:next_pos].strip()
                if chunk and chunk not in seen:
                    seen.add(chunk)
                    lines.append(chunk)
                pos = next_pos
                parsed_any = True
            except json.JSONDecodeError:
                if not parsed_any and stripped not in seen:
                    seen.add(stripped)
                    lines.append(stripped)
                break
    return lines


def _merge_preserved_jsonl(output_file: Path, preserved_text: str, extra_text: Optional[str] = None) -> None:
    """Merge previously captured JSONL lines with new lines cleanly separated by newlines."""
    current_text = extra_text if extra_text is not None else (
        output_file.read_text(encoding="utf-8", errors="ignore") if output_file.is_file() else ""
    )
    merged_lines = _split_and_dedup_jsonl_lines(preserved_text)
    seen = set(merged_lines)
    for line in _split_and_dedup_jsonl_lines(current_text):
        if line not in seen:
            seen.add(line)
            merged_lines.append(line)
    if merged_lines:
        output_file.write_text("\n".join(merged_lines) + "\n", encoding="utf-8")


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
        proxy: Optional[str] = None,
        resume_state_file: Optional[Path] = None,
    ) -> List[str]:
        """Construct feroxbuster command arguments."""
        dir_cfg = self.profile.directory
        gen_cfg = self.profile.general

        # feroxbuster forbids combining --url (-u) with --resume-from
        if resume_state_file is not None:
            cmd: List[str] = [
                "feroxbuster",
                "--resume-from", str(resume_state_file),
            ]
        else:
            cmd = [
                "feroxbuster",
                "-u", target_url,
            ]

        cmd.extend([
            "-w", str(wordlist_path),
            "--json",
            "-o", str(raw_output_file),
            "--silent",
        ])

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

        if dir_cfg and getattr(dir_cfg, "time_limit", None):
            cmd.extend(["--time-limit", str(dir_cfg.time_limit)])

        # Proxy routing: always use --replay-proxy for hits (+ -k for MITM cert)
        effective_proxy = proxy if proxy is not None else gen_cfg.proxy
        if effective_proxy:
            cmd.extend(["--replay-proxy", effective_proxy])
            if "-k" not in cmd:
                cmd.append("-k")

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
        proxy: Optional[str] = None,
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

        # Proxy routing: always use -replay-proxy for hits
        effective_proxy = proxy if proxy is not None else gen_cfg.proxy
        if effective_proxy:
            cmd.extend(["-replay-proxy", effective_proxy])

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
        proxy: Optional[str] = None,
        resume: bool = False,
        force: bool = False,
    ) -> tuple[Path, str]:
        """Execute directory discovery after validating wordlist existence.

        Args:
            target: Target URL.
            raw_output_file: Path for raw output logs.
            tool: Override tool choice ('feroxbuster' or 'ffuf').
            technologies: List of detected tech stacks (to infer extensions).
            status_codes: Override status codes to match.
            verbose: Enable verbose logging.
            proxy: Optional proxy URL override (always uses replay-proxy for hits).
            resume: Enable native intra-module resume from .state file (feroxbuster).
            force: Clear any stale .state files and run fresh.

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

        dir_timeout = (dir_cfg.timeout if (dir_cfg and dir_cfg.timeout) else (self.profile.general.timeout * 20 + 180))

        if tool_name == "ffuf":
            if force or not resume:
                raw_output_file.unlink(missing_ok=True)
            cmd = self.build_ffuf_cmd(
                target_url=target_url,
                wordlist_path=valid_wordlist,
                raw_output_file=raw_output_file,
                extensions=active_exts,
                status_codes=status_codes,
                proxy=proxy,
            )
            CommandRunner.run(
                cmd=cmd,
                timeout=dir_timeout,
                verbose=verbose,
            )
        else:
            tool_name = "feroxbuster"
            abs_raw_output = raw_output_file.resolve()
            abs_wordlist = valid_wordlist.resolve()
            state_dir = abs_raw_output.parent
            tmp_resume_out = state_dir / "dir_search.resume_part.json"
            tmp_resume_out.unlink(missing_ok=True)

            resume_state_file: Optional[Path] = None
            preserved_output = ""
            if force or not resume:
                cleanup_feroxbuster_state_files(state_dir, target_url)
                abs_raw_output.unlink(missing_ok=True)
            else:
                found_state = find_feroxbuster_state_file(state_dir, target_url)
                if found_state is not None:
                    resume_state_file = found_state.resolve()
                    if abs_raw_output.is_file() and abs_raw_output.stat().st_size > 0:
                        preserved_output = abs_raw_output.read_text(encoding="utf-8", errors="ignore")
                else:
                    # Starting a fresh feroxbuster scan without an active .state file
                    abs_raw_output.unlink(missing_ok=True)

            ferox_out_target = tmp_resume_out if resume_state_file is not None else abs_raw_output
            cmd = self.build_feroxbuster_cmd(
                target_url=target_url,
                wordlist_path=abs_wordlist,
                raw_output_file=ferox_out_target,
                extensions=active_exts,
                status_codes=status_codes,
                proxy=proxy,
                resume_state_file=resume_state_file,
            )
            # Run with cwd=raw_dir so feroxbuster writes .state files inside output/<target>/raw/
            result: RunnerResult = CommandRunner.run(
                cmd=cmd,
                timeout=dir_timeout,
                verbose=verbose,
                cwd=state_dir,
            )
            resumed_extra = (
                tmp_resume_out.read_text(encoding="utf-8", errors="ignore")
                if tmp_resume_out.is_file() and tmp_resume_out.stat().st_size > 0
                else None
            )
            if preserved_output or resumed_extra is not None:
                _merge_preserved_jsonl(abs_raw_output, preserved_output, extra_text=resumed_extra)
            tmp_resume_out.unlink(missing_ok=True)
            if result.returncode == 0:
                cleanup_feroxbuster_state_files(state_dir, target_url)

        if not raw_output_file.is_file():
            raw_output_file.touch()

        return raw_output_file, tool_name
