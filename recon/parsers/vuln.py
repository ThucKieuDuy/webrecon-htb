"""Parser for ProjectDiscovery Nuclei JSONL output with deduplication and severity ranking."""

from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field

from recon.parsers.jsonl_utils import iter_jsonl_records

SEVERITY_ORDER = {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 4,
    "info": 5,
    "unknown": 6,
}


class VulnItem(BaseModel):
    """Normalized entry for a detected vulnerability or misconfiguration."""
    model_config = ConfigDict(extra="ignore")

    template_id: str
    name: str
    severity: str  # critical, high, medium, low, info, unknown
    matched_at: str
    description: Optional[str] = None
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    curl_command: Optional[str] = None
    extracted_results: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    reference: List[str] = Field(default_factory=list)
    raw: Dict[str, Any] = Field(default_factory=dict)

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity.lower(), 6)


class VulnReport(BaseModel):
    """Aggregated vulnerability scanning report."""
    model_config = ConfigDict(extra="ignore")

    target: str
    total_findings: int = 0
    severity_counts: Dict[str, int] = Field(default_factory=dict)
    items: List[VulnItem] = Field(default_factory=list)
    scanned_tags: List[str] = Field(default_factory=list)

    @property
    def critical_items(self) -> List[VulnItem]:
        return [i for i in self.items if i.severity == "critical"]

    @property
    def high_items(self) -> List[VulnItem]:
        return [i for i in self.items if i.severity == "high"]

    @property
    def medium_items(self) -> List[VulnItem]:
        return [i for i in self.items if i.severity == "medium"]

    @property
    def low_items(self) -> List[VulnItem]:
        return [i for i in self.items if i.severity == "low"]

    @property
    def info_items(self) -> List[VulnItem]:
        return [i for i in self.items if i.severity == "info"]


def normalize_cve(classification: Dict[str, Any], metadata: Dict[str, Any]) -> Optional[str]:
    """Extract CVE ID string if available."""
    cve_val = classification.get("cve-id") or metadata.get("cve-id")
    if isinstance(cve_val, list) and cve_val:
        return str(cve_val[0]).strip().upper()
    elif isinstance(cve_val, str) and cve_val.strip():
        return cve_val.strip().upper()
    return None


def normalize_cvss(classification: Dict[str, Any]) -> Optional[float]:
    """Extract CVSS numeric score if available."""
    score = classification.get("cvss-score")
    if score is not None:
        try:
            return float(score)
        except (ValueError, TypeError):
            pass
    return None


def parse_vuln_output(
    raw_file: Path,
    target: str,
    scanned_tags: Optional[List[str]] = None,
) -> VulnReport:
    """Parse nuclei output JSONL, deduplicate by (template_id, matched_at), and sort by severity."""
    if not raw_file.is_file():
        return VulnReport(
            target=target,
            scanned_tags=scanned_tags or [],
        )

    items_map: Dict[tuple, VulnItem] = {}
    severity_counts: Dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    for _, data in iter_jsonl_records(raw_file):
        template_id = data.get("template-id") or data.get("templateID") or data.get("template") or ""
        if not template_id:
            continue

        info = data.get("info")
        info = info if isinstance(info, dict) else {}
        name = str(info.get("name") or template_id)
        severity = str(info.get("severity") or "unknown").strip().lower()
        matched_at = str(data.get("matched-at") or data.get("matched") or data.get("url") or data.get("host") or "")

        # Deduplication key: (template_id, matched_at)
        dedup_key = (template_id, matched_at)
        if dedup_key in items_map:
            continue

        metadata = info.get("metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        classification = info.get("classification")
        classification = classification if isinstance(classification, dict) else {}
        cve_id = normalize_cve(classification, metadata)
        cvss_score = normalize_cvss(classification)

        # References
        ref_raw = info.get("reference") or []
        if isinstance(ref_raw, str):
            references = [ref_raw.strip()]
        elif isinstance(ref_raw, list):
            references = [str(r).strip() for r in ref_raw if r]
        else:
            references = []

        # Tags
        tags_raw = info.get("tags") or []
        if isinstance(tags_raw, str):
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
        elif isinstance(tags_raw, list):
            tags = [str(t).strip() for t in tags_raw if t]
        else:
            tags = []

        # Extracted results
        ext_raw = data.get("extracted-results") or []
        if isinstance(ext_raw, str):
            ext_results = [ext_raw]
        elif isinstance(ext_raw, list):
            ext_results = [str(e) for e in ext_raw if e is not None]
        else:
            ext_results = []

        item = VulnItem(
            template_id=template_id,
            name=name,
            severity=severity,
            matched_at=matched_at,
            description=info.get("description"),
            cve_id=cve_id,
            cvss_score=cvss_score,
            curl_command=data.get("curl-command"),
            extracted_results=ext_results,
            tags=tags,
            reference=references,
            raw=data,
        )

        items_map[dedup_key] = item
        if severity in severity_counts:
            severity_counts[severity] += 1
        else:
            severity_counts[severity] = 1

    # Requirement 3: Sort findings by severity priority: Critical -> High -> Medium -> Low -> Info
    sorted_items = sorted(
        items_map.values(),
        key=lambda x: (x.severity_rank, -(x.cvss_score or 0.0), x.name.lower()),
    )

    return VulnReport(
        target=target,
        total_findings=len(sorted_items),
        severity_counts=severity_counts,
        items=sorted_items,
        scanned_tags=scanned_tags or [],
    )
