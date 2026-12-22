"""Pydantic data models and parsers for HTTP parameter discovery results."""

import json
from pathlib import Path
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class DiscoveredParam(BaseModel):
    """Represents a single accepted HTTP parameter discovered on an endpoint."""
    model_config = ConfigDict(extra="ignore")

    name: str
    method: str = "GET"
    location: str = "query"  # query, body, json
    reason: str = "response_diff"
    status_code: Optional[int] = None
    content_length: Optional[int] = None


class EndpointParams(BaseModel):
    """Aggregated parameters discovered for a specific endpoint URL."""
    model_config = ConfigDict(extra="ignore")

    url: str
    method: str = "GET"
    params: List[DiscoveredParam] = Field(default_factory=list)


class ParamsReport(BaseModel):
    """Complete parameter discovery report stored in params.json."""
    model_config = ConfigDict(extra="ignore")

    target: str
    tool_used: str = "baseline_diff"
    total_endpoints_tested: int = 0
    total_params_found: int = 0
    items: List[EndpointParams] = Field(default_factory=list)


def parse_arjun_json(raw_file: Path, target: str, method: str = "GET") -> ParamsReport:
    """Parse Arjun JSON output (-oJ) into a normalized ParamsReport."""
    if not raw_file.is_file():
        return ParamsReport(target=target, tool_used="arjun")

    try:
        data = json.loads(raw_file.read_text(encoding="utf-8", errors="ignore"))
    except (json.JSONDecodeError, OSError):
        return ParamsReport(target=target, tool_used="arjun")

    if not isinstance(data, dict):
        return ParamsReport(target=target, tool_used="arjun")

    items: List[EndpointParams] = []
    total_params = 0

    for url, entry in data.items():
        if isinstance(entry, dict):
            param_names = entry.get("params") or []
            ep_method = str(entry.get("method") or method).upper()
        elif isinstance(entry, list):
            param_names = entry
            ep_method = method.upper()
        else:
            continue

        loc = "query" if ep_method == "GET" else "body"
        discovered = [
            DiscoveredParam(name=str(p).strip(), method=ep_method, location=loc, reason="arjun")
            for p in param_names
            if str(p).strip()
        ]
        if discovered:
            items.append(EndpointParams(url=url, method=ep_method, params=discovered))
            total_params += len(discovered)

    return ParamsReport(
        target=target,
        tool_used="arjun",
        total_endpoints_tested=len(data),
        total_params_found=total_params,
        items=items,
    )
