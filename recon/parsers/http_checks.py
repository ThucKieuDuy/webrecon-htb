"""Data models for Quick HTTP Checks (OPTIONS, CORS, Anti Soft-404)."""

from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field


class HTTPMethodCheck(BaseModel):
    """Result of HTTP methods assessment (OPTIONS / Allow header)."""
    model_config = ConfigDict(extra="ignore")

    allowed_methods: List[str] = Field(default_factory=list)
    risky_methods: List[str] = Field(default_factory=list)
    raw_allow_header: Optional[str] = None


class CORSCheck(BaseModel):
    """Result of Cross-Origin Resource Sharing (CORS) check."""
    model_config = ConfigDict(extra="ignore")

    origin_tested: str = "https://example.com"
    allow_origin: Optional[str] = None
    allow_credentials: Optional[str] = None
    is_risky: bool = False
    details: str = ""


class InterestingPathCheck(BaseModel):
    """Status of sensitive/metadata path probe (anti soft-404 verified)."""
    model_config = ConfigDict(extra="ignore")

    path: str
    status_code: int
    content_length: int
    is_present: bool = False
    title_or_snippet: str = ""


class HTTPChecksReport(BaseModel):
    """Complete report of Quick HTTP Checks (OPTIONS, CORS, Anti Soft-404)."""
    model_config = ConfigDict(extra="ignore")

    target: str
    methods: HTTPMethodCheck = Field(default_factory=HTTPMethodCheck)
    cors: CORSCheck = Field(default_factory=lambda: CORSCheck(origin_tested="https://example.com"))
    interesting_paths: List[InterestingPathCheck] = Field(default_factory=list)

    @property
    def discovered_paths(self) -> List[InterestingPathCheck]:
        return [p for p in self.interesting_paths if p.is_present]
