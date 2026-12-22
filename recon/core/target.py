"""Target normalization and workspace directory management."""

from contextlib import contextmanager
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

_FORCE_INCLUDE_SCHEME_PORT: bool = False


@contextmanager
def workspace_scheme_port_scope(enabled: bool):
    """Temporarily force setup_target_workspace() to include scheme and port in directory names."""
    global _FORCE_INCLUDE_SCHEME_PORT
    prev = _FORCE_INCLUDE_SCHEME_PORT
    _FORCE_INCLUDE_SCHEME_PORT = bool(enabled)
    try:
        yield
    finally:
        _FORCE_INCLUDE_SCHEME_PORT = prev


def sanitize_target(target: str, include_scheme_port: bool = False) -> str:
    """Normalize target URL/host into a safe filesystem directory name.

    Always strips URL paths, query parameters, and fragments so sub-paths
    (e.g. ``http://10.129.250.248/dashboard``) share the host workspace.

    When ``include_scheme_port=True``, encodes scheme and effective port
    (e.g. ``10.129.245.100_http_80``, ``10.129.245.100_https_443``) so
    HTTP and HTTPS services on the same host never overwrite each other.
    """
    raw = target.strip()
    if not raw:
        return "target"

    has_scheme = bool(re.match(r"^https?://", raw, flags=re.IGNORECASE))
    parsed = urlparse(raw if has_scheme else f"http://{raw}")
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").strip().lower()
    port = parsed.port

    if not host:
        cleaned = re.sub(r"^https?://", "", raw, flags=re.IGNORECASE)
        cleaned = cleaned.split("?")[0].split("#")[0].split("/")[0]
        host = cleaned.strip()

    if include_scheme_port:
        effective_port = port if port is not None else (443 if scheme == "https" else 80)
        name = f"{host}_{scheme}_{effective_port}"
    else:
        if port is not None:
            if has_scheme and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
                name = host
            else:
                name = f"{host}_{port}"
        else:
            name = host

    name = re.sub(r"[/:]+", "_", name)
    name = re.sub(r"[^a-zA-Z0-9._-]", "_", name)
    name = re.sub(r"_+", "_", name).strip("_")
    return name or "target"


@dataclass
class TargetWorkspace:
    """Workspace directories for a given target."""

    target: str
    sanitized_name: str
    target_dir: Path
    raw_dir: Path
    report_file: Path


def setup_target_workspace(
    base_dir: Path,
    target: str,
    include_scheme_port: Optional[bool] = None,
) -> TargetWorkspace:
    """Create and return the target workspace hierarchy."""
    use_scheme_port = _FORCE_INCLUDE_SCHEME_PORT if include_scheme_port is None else include_scheme_port
    sanitized = sanitize_target(target, include_scheme_port=use_scheme_port)
    target_dir = base_dir / sanitized
    raw_dir = target_dir / "raw"

    raw_dir.mkdir(parents=True, exist_ok=True)
    report_file = target_dir / "report.md"

    return TargetWorkspace(
        target=target,
        sanitized_name=sanitized,
        target_dir=target_dir,
        raw_dir=raw_dir,
        report_file=report_file,
    )
