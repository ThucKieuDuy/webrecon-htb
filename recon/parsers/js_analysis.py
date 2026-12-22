"""Data models for JavaScript Static Analysis & Secret Extraction."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class JSEndpoint(BaseModel):
    """Hidden or internal API route discovered inside client-side JS or HTML."""
    model_config = ConfigDict(extra="ignore")

    path: str
    source_file: str
    method: str = "GET"
    params: List[str] = Field(default_factory=list)
    hidden_params: List[str] = Field(default_factory=list)
    context: str = "js_string"  # fetch, axios, xhr, form, htmx, inline_js, js_string
    line_preview: Optional[str] = None


class JSSecret(BaseModel):
    """Potential sensitive credential, key, or token found via static regex matching."""
    model_config = ConfigDict(extra="ignore")

    pattern_type: str
    masked_value: str
    raw_value: Optional[str] = None
    source_file: str
    line_number: Optional[int] = None


class EncodedFinding(BaseModel):
    """Record of an encoded, serialized, or high-entropy string discovered in HTML or JS."""
    model_config = ConfigDict(extra="ignore")

    source_file: str
    line_number: Optional[int] = None
    column_number: Optional[int] = None
    encoding_type: str  # base64, base64url, hex, jwt
    detection_method: str  # regex_pattern, entropy_analysis, attribute_scan, variable_scan, jwt_parser
    confidence: int = 80  # 0 - 100
    classification: str  # Confirmed Secret, Potential Secret, Encoded Data, Benign String
    entropy: float = 0.0
    raw_value: str
    masked_value: str
    context: Optional[str] = None
    decoded_preview: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class JSAnalysisReport(BaseModel):
    """Aggregated findings from client-side JavaScript bundle and HTML analysis."""
    model_config = ConfigDict(extra="ignore")

    target: str
    total_files_analyzed: int = 0
    endpoints: List[JSEndpoint] = Field(default_factory=list)
    secrets: List[JSSecret] = Field(default_factory=list)
    encoded_findings: List[EncodedFinding] = Field(default_factory=list)
    source_maps: List[str] = Field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return len(self.endpoints) + len(self.secrets) + len(self.actionable_findings)

    @property
    def confirmed_secrets(self) -> List[EncodedFinding]:
        return [f for f in self.encoded_findings if f.classification == "Confirmed Secret"]

    @property
    def potential_secrets(self) -> List[EncodedFinding]:
        return [f for f in self.encoded_findings if f.classification == "Potential Secret"]

    @property
    def encoded_data(self) -> List[EncodedFinding]:
        return [f for f in self.encoded_findings if f.classification == "Encoded Data"]

    @property
    def actionable_findings(self) -> List[EncodedFinding]:
        """Findings that are non-benign (Confirmed Secret + Potential Secret + Encoded Data)."""
        return [f for f in self.encoded_findings if f.classification != "Benign String"]
