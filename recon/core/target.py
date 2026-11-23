"""Target normalization and workspace directory management."""

import re
from dataclasses import dataclass
from pathlib import Path


def sanitize_target(target: str) -> str:
    """Normalize target into a safe filesystem directory name.

    Examples:
        http://10.10.11.23:8080/api -> 10.10.11.23_8080_api
        https://example.com/ -> example.com
        10.10.11.50 -> 10.10.11.50
    """
    cleaned = target.strip()
    # Strip URL schemes
    cleaned = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE)
    # Strip query parameters and anchors
    cleaned = cleaned.split("?")[0].split("#")[0]
    # Strip trailing slashes
    cleaned = cleaned.rstrip("/")
    # Replace colons and slashes with underscores
    cleaned = re.sub(r"[/:]+", "_", cleaned)
    # Replace any other character that is not alphanumeric, dot, dash, or underscore
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", cleaned)
    # Collapse multiple consecutive underscores
    cleaned = re.sub(r"_+", "_", cleaned)
    cleaned = cleaned.strip("_")

    return cleaned or "target"


@dataclass
class TargetWorkspace:
    """Workspace directories for a given target."""

    target: str
    sanitized_name: str
    target_dir: Path
    raw_dir: Path
    report_file: Path


def setup_target_workspace(base_dir: Path, target: str) -> TargetWorkspace:
    """Create and return the target workspace hierarchy."""
    sanitized = sanitize_target(target)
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
