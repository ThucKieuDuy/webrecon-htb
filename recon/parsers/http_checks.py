"""Data models for Quick HTTP & Configuration Checks."""

from typing import List, Optional
from pydantic import BaseModel, Field


class SecurityHeaderCheck(BaseModel):
    """Result of an individual security header evaluation."""

    name: str
    status: str  # "PRESENT", "MISSING", "WEAK"
    value: Optional[str] = None
    description: str = ""


class HTTPMethodCheck(BaseModel):
    """Result of HTTP methods assessment (OPTIONS / Allow header)."""

    allowed_methods: List[str] = Field(default_factory=list)
    risky_methods: List[str] = Field(default_factory=list)
    raw_allow_header: Optional[str] = None


class CORSCheck(BaseModel):
    """Result of Cross-Origin Resource Sharing (CORS) check."""

    origin_tested: str = "https://example.com"
    allow_origin: Optional[str] = None
    allow_credentials: Optional[str] = None
    is_risky: bool = False
    details: str = ""


class InterestingPathCheck(BaseModel):
    """Status of sensitive/metadata path probe (anti soft-404 verified)."""

    path: str
    status_code: int
    content_length: int
    is_present: bool = False
    title_or_snippet: str = ""


class HTTPChecksReport(BaseModel):
    """Complete report of Quick HTTP & Configuration checks."""

    target: str
    security_headers: List[SecurityHeaderCheck] = Field(default_factory=list)
    methods: HTTPMethodCheck = Field(default_factory=HTTPMethodCheck)
    cors: CORSCheck = Field(default_factory=lambda: CORSCheck(origin_tested="https://example.com"))
    interesting_paths: List[InterestingPathCheck] = Field(default_factory=list)

    @property
    def missing_headers(self) -> List[SecurityHeaderCheck]:
        return [h for h in self.security_headers if h.status == "MISSING"]

    @property
    def present_headers(self) -> List[SecurityHeaderCheck]:
        return [h for h in self.security_headers if h.status in ("PRESENT", "WEAK")]

    @property
    def discovered_paths(self) -> List[InterestingPathCheck]:
        return [p for p in self.interesting_paths if p.is_present]
